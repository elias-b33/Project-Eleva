//! Audit finding #8 (P2P stall): gossip is validated before it is forwarded, and transaction
//! gossip arrives on its own queue, separate from consensus/sync traffic.
//!
//! Topology `A — B — C` (A and C are not connected). B runs with application validation: a
//! transaction B reports `Reject` is never forwarded to C (and counts against A's peer score);
//! one B reports `Accept` is.

use eleva_core::{DEFAULT_MIN_TX_FEE, Transaction, UnsignedTransaction};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_network::{
    MessageAcceptance, Multiaddr, P2pConfig, P2pEvent, P2pHandle, spawn_p2p, spawn_p2p_prioritized,
};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

async fn listen_addr(rx: &mut mpsc::Receiver<P2pEvent>) -> Multiaddr {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(P2pEvent::ListeningOn(addr)) = rx.recv().await {
                return addr;
            }
        }
    })
    .await
    .expect("ListeningOn")
}

fn transfer(nonce: u64) -> Transaction {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x5A; 32]).unwrap();
    let addr = Address::from_public_key(kp.public_key());
    UnsignedTransaction::new_transfer(
        Network::Testnet.chain_id(),
        addr,
        addr,
        1,
        DEFAULT_MIN_TX_FEE,
        nonce,
        vec![],
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&kp)
    .unwrap()
}

async fn wait_ready(
    handles: &[&P2pHandle],
    expected: &[usize],
    rxs: &mut [&mut mpsc::Receiver<P2pEvent>],
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if handles
            .iter()
            .zip(expected)
            .all(|(h, &n)| h.gossip_ready_peers_count() >= n)
        {
            return;
        }
        assert!(Instant::now() < deadline, "gossip mesh did not form");
        for rx in rxs.iter_mut() {
            while rx.try_recv().is_ok() {}
        }
        sleep(Duration::from_millis(25)).await;
    }
}

/// Waits for B to receive `expected` on its transaction queue and returns its message id.
async fn next_tx_at_b(
    b_txs: &mut mpsc::Receiver<P2pEvent>,
    expected: &Transaction,
) -> (eleva_network::MessageId, eleva_network::PeerId) {
    timeout(Duration::from_secs(10), async {
        loop {
            match b_txs.recv().await {
                Some(P2pEvent::GossipTransaction {
                    from,
                    tx,
                    message_id,
                }) if &tx == expected => return (message_id, from),
                Some(P2pEvent::GossipTransaction { .. }) => continue,
                Some(other) => panic!("non-transaction event on the transaction queue: {other:?}"),
                None => panic!("B transaction queue closed"),
            }
        }
    })
    .await
    .expect("B receives the transaction")
}

async fn c_receives(
    c_rx: &mut mpsc::Receiver<P2pEvent>,
    expected: &Transaction,
    within: Duration,
) -> bool {
    timeout(within, async {
        loop {
            match c_rx.recv().await {
                Some(P2pEvent::GossipTransaction { tx, .. }) if &tx == expected => return,
                Some(_) => continue,
                None => panic!("C event stream closed"),
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn rejected_gossip_is_not_forwarded_and_accepted_gossip_is() {
    let chain_id = Network::Testnet.chain_id();
    let tcp: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();

    let (a, mut a_rx) = spawn_p2p(
        P2pConfig::new(chain_id, vec![tcp.clone()], vec![]).with_max_peer_strikes(1),
    )
    .unwrap();
    let mut b_cfg = P2pConfig::new(chain_id, vec![tcp.clone()], vec![]);
    b_cfg.application_validation = true;
    let (b, mut b_streams) = spawn_p2p_prioritized(b_cfg, Arc::new(AtomicUsize::new(0))).unwrap();
    let (c, mut c_rx) =
        spawn_p2p(P2pConfig::new(chain_id, vec![tcp], vec![]).with_max_peer_strikes(1)).unwrap();

    let _ = listen_addr(&mut a_rx).await;
    let b_addr = listen_addr(&mut b_streams.priority).await;
    let _ = listen_addr(&mut c_rx).await;
    // Kademlia discovery would otherwise let A and C find and dial each other through B's
    // routing table. The test needs the line topology A - B - C, so A and C block each other
    // at the connection layer (one strike = ban) before any connection exists.
    a.report_peer_misbehavior(c.local_peer_id(), "test topology: keep A and C apart")
        .await
        .unwrap();
    c.report_peer_misbehavior(a.local_peer_id(), "test topology: keep A and C apart")
        .await
        .unwrap();
    a.dial(b_addr.clone()).await.unwrap();
    c.dial(b_addr).await.unwrap();
    wait_ready(
        &[&a, &b, &c],
        &[1, 2, 1],
        &mut [&mut a_rx, &mut b_streams.priority, &mut c_rx],
    )
    .await;
    // Let the gossipsub meshes settle (heartbeat 250 ms).
    sleep(Duration::from_millis(1_000)).await;

    // 1. B rejects: C must never see the message.
    let rejected = transfer(0);
    a.broadcast_tx(rejected.clone()).await.unwrap();
    let (msg_id, from) = next_tx_at_b(&mut b_streams.transactions, &rejected).await;
    assert_eq!(from, a.local_peer_id());
    b.report_tx_validation(msg_id, from, MessageAcceptance::Reject)
        .unwrap();
    assert!(
        !c_receives(&mut c_rx, &rejected, Duration::from_secs(3)).await,
        "a rejected message must not be forwarded"
    );

    // 2. B accepts: C receives it through B.
    let accepted = transfer(1);
    a.broadcast_tx(accepted.clone()).await.unwrap();
    let (msg_id, from) = next_tx_at_b(&mut b_streams.transactions, &accepted).await;
    b.report_tx_validation(msg_id, from, MessageAcceptance::Accept)
        .unwrap();
    assert!(
        c_receives(&mut c_rx, &accepted, Duration::from_secs(10)).await,
        "an accepted message is forwarded"
    );

    // Transaction gossip never appeared on B's priority queue.
    while let Ok(ev) = b_streams.priority.try_recv() {
        assert!(!matches!(ev, P2pEvent::GossipTransaction { .. }));
    }
}
