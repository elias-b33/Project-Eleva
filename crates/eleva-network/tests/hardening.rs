//! Zero-mock P2P hardening integration tests for `eleva-network`.
//!
//! Exercises real localhost `libp2p` sockets (`TCP+Noise+Yamux`) with:
//! - Automatic peer strike accumulation and instant `allow_block_list` banning/disconnection
//! - Active refusal of subsequent redial attempts from banned peers (`ListenError::Denied`)
//! - Automatic strike & ban on malformed Gossipsub frames over `/eleva/v1/txs`
//! - Peer unbanning and reconnection recovery
//! - Kademlia DHT routing table population via Identify handshake alongside Gossipsub & Sync

use eleva_crypto::{Hash384, Network};
use eleva_network::{
    DEFAULT_MAX_PEER_STRIKES, Multiaddr, P2pConfig, P2pEvent, P2pHandle, SyncRequest, SyncResponse,
    TOPIC_TXS, spawn_p2p,
};
use futures_util::StreamExt;
use libp2p::gossipsub::{self, IdentTopic};
use libp2p::swarm::SwarmEvent;
use libp2p::{PeerId, SwarmBuilder};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

async fn wait_for_listen_addr(rx: &mut mpsc::Receiver<P2pEvent>) -> Multiaddr {
    timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::ListeningOn(addr)) => return addr,
                Some(_) => continue,
                None => panic!("P2P event channel closed before ListeningOn"),
            }
        }
    })
    .await
    .expect("timed out waiting for ListeningOn")
}

async fn wait_for_peer_connected(rx: &mut mpsc::Receiver<P2pEvent>, expected: PeerId) {
    timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::PeerConnected(peer)) if peer == expected => return,
                Some(_) => continue,
                None => panic!("P2P event channel closed before PeerConnected({expected})"),
            }
        }
    })
    .await
    .expect("timed out waiting for PeerConnected");
}

async fn drain_until(
    timeout_dur: Duration,
    rxs: &mut [&mut mpsc::Receiver<P2pEvent>],
    mut predicate: impl FnMut() -> bool,
    desc: &str,
) {
    let deadline = Instant::now() + timeout_dur;
    loop {
        if predicate() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {desc}");
        for rx in rxs.iter_mut() {
            while rx.try_recv().is_ok() {}
        }
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn misbehaving_peer_reaches_strike_limit_and_is_banned_and_disconnected() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    let cfg_a = P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![]).with_max_peer_strikes(2);
    assert_eq!(cfg_a.max_peer_strikes, 2);

    let cfg_b = P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]);
    assert_eq!(cfg_b.max_peer_strikes, DEFAULT_MAX_PEER_STRIKES);

    let (handle_a, mut rx_a) = spawn_p2p(cfg_a).expect("spawn node A");
    let (handle_b, mut rx_b) = spawn_p2p(cfg_b).expect("spawn node B");

    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let _addr_b = wait_for_listen_addr(&mut rx_b).await;

    let peer_a = handle_a.local_peer_id();
    let peer_b = handle_b.local_peer_id();

    handle_b
        .dial(addr_a.clone())
        .await
        .expect("node B dials node A");

    wait_for_peer_connected(&mut rx_a, peer_b).await;
    wait_for_peer_connected(&mut rx_b, peer_a).await;

    assert_eq!(handle_a.connected_peers_count(), 1);
    assert_eq!(handle_b.connected_peers_count(), 1);
    assert_eq!(handle_a.banned_peers_count(), 0);

    // Strike 1 (below max_peer_strikes = 2): peer remains connected and unbanned.
    handle_a
        .report_peer_misbehavior(peer_b, "invalid ML-DSA-87 signature #1")
        .await
        .expect("report strike 1");

    sleep(Duration::from_millis(150)).await;
    while let Ok(ev) = rx_a.try_recv() {
        assert!(
            !matches!(ev, P2pEvent::PeerBanned { .. }),
            "peer must not be banned after only 1 strike (limit is 2)"
        );
    }
    assert_eq!(handle_a.banned_peers_count(), 0);
    assert_eq!(handle_a.connected_peers_count(), 1);

    // Strike 2 (reaches max_peer_strikes = 2): must emit PeerBanned, disconnect, and block redials.
    let expected_reason = "invalid ML-DSA-87 signature #2";
    handle_a
        .report_peer_misbehavior(peer_b, expected_reason)
        .await
        .expect("report strike 2");

    let mut saw_banned = false;
    let mut saw_disconnected = false;
    timeout(Duration::from_secs(10), async {
        while !(saw_banned && saw_disconnected) {
            match rx_a.recv().await {
                Some(P2pEvent::PeerBanned { peer, reason }) => {
                    assert_eq!(peer, peer_b);
                    assert_eq!(reason, expected_reason);
                    saw_banned = true;
                }
                Some(P2pEvent::PeerDisconnected(peer)) if peer == peer_b => {
                    saw_disconnected = true;
                }
                Some(_) => continue,
                None => panic!("node A event channel closed before ban + disconnect"),
            }
        }
    })
    .await
    .expect("timed out waiting for PeerBanned and PeerDisconnected on node A");

    assert_eq!(handle_a.connected_peers_count(), 0);
    assert_eq!(handle_a.banned_peers_count(), 1);
    assert_eq!(handle_a.kademlia_routing_peers_count(), 0);

    drain_until(
        Duration::from_secs(10),
        &mut [&mut rx_a, &mut rx_b],
        || handle_b.connected_peers_count() == 0,
        "node B to observe disconnection after ban",
    )
    .await;

    // Banned Peer B attempts to redial Node A; block_list must actively deny the connection.
    handle_b
        .dial(addr_a)
        .await
        .expect("node B issues redial command");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        while let Ok(ev) = rx_a.try_recv() {
            assert!(
                !matches!(ev, P2pEvent::PeerConnected(peer) if peer == peer_b),
                "banned peer must NEVER be permitted to reconnect"
            );
        }
        while rx_b.try_recv().is_ok() {}
        if handle_a.denied_connections_count() >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for block_list to actively deny banned peer's redial"
        );
        sleep(Duration::from_millis(20)).await;
    }

    // Confirm over a short settling window that no connection is ever established.
    sleep(Duration::from_millis(250)).await;
    while let Ok(ev) = rx_a.try_recv() {
        assert!(
            !matches!(ev, P2pEvent::PeerConnected(peer) if peer == peer_b),
            "banned peer unexpectedly reconnected during settling window"
        );
    }
    while rx_b.try_recv().is_ok() {}

    assert_eq!(handle_a.connected_peers_count(), 0);
    assert_eq!(handle_b.connected_peers_count(), 0);
    assert_eq!(handle_a.banned_peers_count(), 1);
    assert!(handle_a.denied_connections_count() >= 1);

    handle_a.shutdown().await.expect("shutdown node A");
    handle_b.shutdown().await.expect("shutdown node B");
}

#[tokio::test]
async fn kademlia_populates_routing_table_on_identify_exchange() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    let (handle_a, mut rx_a) =
        spawn_p2p(P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![]))
            .expect("spawn node A");
    let (handle_b, mut rx_b) =
        spawn_p2p(P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]))
            .expect("spawn node B");

    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let _addr_b = wait_for_listen_addr(&mut rx_b).await;

    let peer_a = handle_a.local_peer_id();
    handle_b.dial(addr_a).await.expect("node B dials node A");

    // Wait until connection, Identify -> Kademlia routing table population, AND Gossipsub
    // subscription all complete cleanly on BOTH nodes.
    drain_until(
        TEST_TIMEOUT,
        &mut [&mut rx_a, &mut rx_b],
        || {
            handle_a.connected_peers_count() == 1
                && handle_b.connected_peers_count() == 1
                && handle_a.gossip_ready_peers_count() == 1
                && handle_b.gossip_ready_peers_count() == 1
                && handle_a.kademlia_routing_peers_count() >= 1
                && handle_b.kademlia_routing_peers_count() >= 1
        },
        "both nodes to connect, populate Kademlia routing tables via Identify, and become gossip-ready",
    )
    .await;

    assert_eq!(handle_a.banned_peers_count(), 0);
    assert_eq!(handle_b.banned_peers_count(), 0);

    // Also verify `/eleva/v1/sync/1.0.0` works cleanly alongside Kademlia + Identify + Gossipsub + block_list.
    let expected_status = SyncResponse::Status {
        chain_id,
        genesis_hash: Hash384([0xAB; 48]),
        tip_height: 12,
        tip_hash: Hash384([0xCD; 48]),
    };

    handle_b
        .request_sync(peer_a, SyncRequest::GetStatus)
        .await
        .expect("node B requests sync status");

    let received = timeout(Duration::from_secs(10), async {
        loop {
            tokio::select! {
                Some(ev_a) = rx_a.recv() => {
                    if let P2pEvent::SyncRequestReceived { request, channel, .. } = ev_a {
                        assert_eq!(request, SyncRequest::GetStatus);
                        handle_a
                            .respond_sync(channel, expected_status.clone())
                            .await
                            .expect("node A responds to status request");
                    }
                }
                Some(ev_b) = rx_b.recv() => {
                    if let P2pEvent::SyncResponseReceived { peer, response } = ev_b {
                        assert_eq!(peer, peer_a);
                        return response;
                    }
                }
            }
        }
    })
    .await
    .expect("timed out exchanging SyncRequest::GetStatus alongside Kademlia");

    assert_eq!(received, expected_status);
    assert!(handle_a.kademlia_routing_peers_count() >= 1);
    assert!(handle_b.kademlia_routing_peers_count() >= 1);

    handle_a.shutdown().await.expect("shutdown node A");
    handle_b.shutdown().await.expect("shutdown node B");
}

#[tokio::test]
async fn unbanned_peer_can_reconnect_with_cleared_strikes() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    let cfg_a = P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![]).with_max_peer_strikes(1);
    let cfg_b = P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]);

    let (handle_a, mut rx_a) = spawn_p2p(cfg_a).expect("spawn node A");
    let (handle_b, mut rx_b) = spawn_p2p(cfg_b).expect("spawn node B");

    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let _addr_b = wait_for_listen_addr(&mut rx_b).await;

    let peer_a = handle_a.local_peer_id();
    let peer_b = handle_b.local_peer_id();

    handle_b.dial(addr_a.clone()).await.expect("initial dial");
    wait_for_peer_connected(&mut rx_a, peer_b).await;
    wait_for_peer_connected(&mut rx_b, peer_a).await;

    // 1 strike reaches max_peer_strikes = 1 -> immediate ban + disconnect.
    handle_a
        .report_peer_misbehavior(peer_b, "temporary ban test")
        .await
        .expect("report strike");

    timeout(Duration::from_secs(10), async {
        loop {
            match rx_a.recv().await {
                Some(P2pEvent::PeerBanned { peer, .. }) if peer == peer_b => return,
                Some(_) => continue,
                None => panic!("node A closed before PeerBanned"),
            }
        }
    })
    .await
    .expect("timed out waiting for PeerBanned");

    drain_until(
        Duration::from_secs(10),
        &mut [&mut rx_a, &mut rx_b],
        || {
            handle_a.connected_peers_count() == 0
                && handle_b.connected_peers_count() == 0
                && handle_a.banned_peers_count() == 1
        },
        "both peers to disconnect after ban",
    )
    .await;

    // Unban Peer B and verify clean reconnection.
    handle_a.unban_peer(peer_b).await.expect("unban peer B");
    drain_until(
        Duration::from_secs(5),
        &mut [&mut rx_a, &mut rx_b],
        || handle_a.banned_peers_count() == 0,
        "banned_peers_count to drop to 0 after unban",
    )
    .await;

    handle_b.dial(addr_a).await.expect("redial after unban");
    wait_for_peer_connected(&mut rx_a, peer_b).await;
    wait_for_peer_connected(&mut rx_b, peer_a).await;

    assert_eq!(handle_a.connected_peers_count(), 1);
    assert_eq!(handle_b.connected_peers_count(), 1);
    assert_eq!(handle_a.banned_peers_count(), 0);

    handle_a.shutdown().await.expect("shutdown node A");
    handle_b.shutdown().await.expect("shutdown node B");
}

#[tokio::test]
async fn malformed_gossipsub_frames_trigger_automatic_strike_and_ban() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    let cfg_a = P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]).with_max_peer_strikes(2);
    let (handle_a, mut rx_a): (P2pHandle, _) = spawn_p2p(cfg_a).expect("spawn honest node A");
    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let peer_a = handle_a.local_peer_id();

    // Spin up a raw libp2p Gossipsub swarm that injects garbage bytes onto `/eleva/v1/txs`.
    let mut rogue_swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .expect("rogue tcp transport")
        .with_behaviour(|key| {
            let cfg = gossipsub::ConfigBuilder::default()
                .heartbeat_initial_delay(Duration::from_millis(50))
                .heartbeat_interval(Duration::from_millis(150))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .build()
                .expect("rogue gossipsub config");
            let behaviour: gossipsub::Behaviour = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Signed(key.clone()),
                cfg,
            )
            .expect("rogue gossipsub behaviour");
            behaviour
        })
        .expect("rogue behaviour")
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();

    let tx_topic = IdentTopic::new(TOPIC_TXS);
    rogue_swarm
        .behaviour_mut()
        .subscribe(&tx_topic)
        .expect("rogue subscribe");
    let rogue_peer_id = *rogue_swarm.local_peer_id();

    rogue_swarm.dial(addr_a).expect("rogue dials honest node A");

    // Drive the rogue swarm in a background task: once Node A's subscription arrives, publish
    // two distinct malformed ECBE payloads onto `/eleva/v1/txs`.
    let rogue_task = tokio::spawn(async move {
        let mut subscribed_to_a = false;
        let mut sent_first = false;
        let mut sent_second = false;
        let mut second_send_at: Option<Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(50));

        loop {
            tokio::select! {
                ev = rogue_swarm.select_next_some() => match ev {
                    SwarmEvent::Behaviour(gossipsub::Event::Subscribed { peer_id, topic })
                        if peer_id == peer_a && topic == tx_topic.hash() =>
                    {
                        subscribed_to_a = true;
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. }
                        if peer_id == peer_a && sent_second =>
                    {
                        break;
                    }
                    _ => {}
                },
                _ = tick.tick() => {
                    if subscribed_to_a && !sent_first {
                        if rogue_swarm
                            .behaviour_mut()
                            .publish(tx_topic.clone(), b"corrupted-ecbe-tx-frame-1".to_vec())
                            .is_ok()
                        {
                            sent_first = true;
                            second_send_at = Some(Instant::now() + Duration::from_millis(120));
                        }
                    } else if let Some(at) = second_send_at
                        && !sent_second
                        && Instant::now() >= at
                        && rogue_swarm
                            .behaviour_mut()
                            .publish(tx_topic.clone(), b"corrupted-ecbe-tx-frame-2".to_vec())
                            .is_ok()
                    {
                        sent_second = true;
                    }
                }
            }
        }
    });

    let mut saw_banned = false;
    let mut saw_disconnected = false;
    timeout(TEST_TIMEOUT, async {
        while !(saw_banned && saw_disconnected) {
            match rx_a.recv().await {
                Some(P2pEvent::PeerBanned { peer, reason }) => {
                    assert_eq!(peer, rogue_peer_id);
                    assert!(
                        reason.contains("malformed canonical transaction frame"),
                        "unexpected ban reason: {reason}"
                    );
                    saw_banned = true;
                }
                Some(P2pEvent::PeerDisconnected(peer)) if peer == rogue_peer_id => {
                    saw_disconnected = true;
                }
                Some(_) => continue,
                None => panic!("node A closed before banning rogue gossipsub peer"),
            }
        }
    })
    .await
    .expect("timed out waiting for automatic strike-and-ban on malformed gossipsub frames");

    assert_eq!(handle_a.connected_peers_count(), 0);
    assert_eq!(handle_a.banned_peers_count(), 1);

    let _ = timeout(Duration::from_secs(5), rogue_task).await;
    handle_a.shutdown().await.expect("shutdown honest node A");
}
