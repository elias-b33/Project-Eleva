//! Real localhost multi-node `libp2p` integration tests for `eleva-network`.
//!
//! Zero mocks: exercises real TCP+Noise+Yamux and QUIC sockets, Gossipsub mesh
//! dissemination of ML-DSA-87 signed transactions and Tendermint BFT consensus traffic,
//! and Request-Response catch-up block synchronization with independent QC verification
//! against persistent `redb` ledger storage.

use eleva_consensus::{
    ConsensusMessage, FinalizedBlock, TendermintEngine, ValidatorInfo, ValidatorSet,
    load_finalized_block,
};
use eleva_core::{
    BASE_UNITS_PER_ELV, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, UnsignedTransaction, validate_and_apply_block,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_network::{
    Multiaddr, P2pConfig, P2pEvent, P2pHandle, SyncRequest, SyncResponse, spawn_p2p,
    spawn_p2p_with_peers_counter,
};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

const TEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    .expect("timed out waiting for P2P ListeningOn event")
}

async fn drain_until_gossip_ready(
    handles: &[P2pHandle],
    rxs: &mut [mpsc::Receiver<P2pEvent>],
    expected_peers: usize,
) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        let all_ready = handles.iter().all(|h| {
            h.connected_peers_count() >= expected_peers
                && h.gossip_ready_peers_count() >= expected_peers
        });
        if all_ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_peers} gossip-ready peers (connected: {:?}, gossip_ready: {:?})",
            handles
                .iter()
                .map(P2pHandle::connected_peers_count)
                .collect::<Vec<_>>(),
            handles
                .iter()
                .map(P2pHandle::gossip_ready_peers_count)
                .collect::<Vec<_>>(),
        );
        for rx in rxs.iter_mut() {
            while rx.try_recv().is_ok() {}
        }
        sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn two_nodes_discover_and_gossip_ml_dsa_87_transaction() {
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

    handle_b.dial(addr_a).await.expect("node B dials node A");

    let handles = [handle_a.clone(), handle_b.clone()];
    let mut rxs = [rx_a, rx_b];
    drain_until_gossip_ready(&handles, &mut rxs, 1).await;

    assert_eq!(handle_a.connected_peers_count(), 1);
    assert_eq!(handle_b.connected_peers_count(), 1);
    assert_eq!(handle_a.active_peers_handle().load(Ordering::Relaxed), 1);
    assert_eq!(handle_b.active_peers_handle().load(Ordering::Relaxed), 1);

    // Construct and sign a genuine FIPS 204 ML-DSA-87 transaction.
    let alice = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice ML-DSA-87 keypair");
    let bob = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob ML-DSA-87 keypair");
    let alice_addr = Address::from_public_key(alice.public_key());
    let bob_addr = Address::from_public_key(bob.public_key());

    let unsigned = UnsignedTransaction::new_transfer(
        chain_id,
        alice_addr,
        bob_addr,
        42 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"Eleva P2P Gossipsub ML-DSA-87 TX".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("build unsigned tx");
    let signed_tx = unsigned.sign(&alice).expect("sign ML-DSA-87 tx");
    let expected_tx_id = signed_tx.tx_id().expect("tx_id");

    handle_a
        .broadcast_tx(signed_tx.clone())
        .await
        .expect("broadcast tx on /eleva/v1/txs");

    let (from_peer, received_tx) = timeout(Duration::from_secs(10), async {
        loop {
            match rxs[1].recv().await {
                Some(P2pEvent::GossipTransaction { from, tx, .. }) => return (from, tx),
                Some(_) => continue,
                None => panic!("node B event stream closed unexpectedly"),
            }
        }
    })
    .await
    .expect("node B timed out waiting for GossipTransaction");

    assert_eq!(from_peer, handle_a.local_peer_id());
    assert_eq!(received_tx, signed_tx);
    assert_eq!(received_tx.tx_id().expect("received tx_id"), expected_tx_id);
    received_tx
        .verify_stateless(chain_id, DEFAULT_MIN_TX_FEE)
        .expect("received ML-DSA-87 signature must verify independently");

    // Shut down Node A and verify Node B observes disconnect and decrements active_peers to 0.
    handle_a.shutdown().await.expect("shutdown node A");
    timeout(Duration::from_secs(10), async {
        loop {
            if handle_b.connected_peers_count() == 0 {
                return;
            }
            match rxs[1].recv().await {
                Some(P2pEvent::PeerDisconnected(peer)) if peer == handle_a.local_peer_id() => {
                    assert_eq!(handle_b.connected_peers_count(), 0);
                    return;
                }
                Some(_) => continue,
                None => panic!("node B closed before disconnect event"),
            }
        }
    })
    .await
    .expect("node B timed out waiting for disconnect");

    handle_b.shutdown().await.expect("shutdown node B");
}

#[tokio::test]
async fn four_nodes_run_tendermint_bft_over_libp2p_and_fifth_node_syncs() {
    let chain_id = Network::Testnet.chain_id();
    let chain_config = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    // 1. Generate 4 ML-DSA-87 validator identities + funded treasury + recipient.
    let mut val_kps = Vec::with_capacity(4);
    let mut val_infos = Vec::with_capacity(4);
    for _ in 0..4 {
        let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("validator keypair");
        let info = ValidatorInfo::new(kp.public_key().clone(), 1).expect("validator info");
        val_infos.push(info);
        val_kps.push(kp);
    }
    let validators = ValidatorSet::new(val_infos).expect("valid 4-validator set");
    assert_eq!(validators.quorum_threshold(), 3);

    let treasury_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("treasury keypair");
    let treasury_addr = Address::from_public_key(treasury_kp.public_key());
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("recipient keypair");
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let genesis_config = GenesisConfig {
        chain_id,
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: treasury_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Testnet Genesis Treasury".into(),
        }],
    };
    let (genesis_block, genesis_state) = genesis_config.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    // 2. Initialize 4 persistent RedbLedgerStore + TendermintEngine nodes & 4 real libp2p swarms.
    let mut _temp_dirs = Vec::with_capacity(5);
    let mut engines = Vec::with_capacity(4);
    let mut handles = Vec::with_capacity(4);
    let mut rxs = Vec::with_capacity(4);
    let mut listen_addrs = Vec::with_capacity(4);

    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    for kp in val_kps {
        let dir = TempDir::new().expect("tempdir");
        let store = RedbLedgerStore::open_or_create(dir.path().join("ledger.redb"))
            .expect("open redb");
        let engine = TendermintEngine::initialize_or_load(
            store,
            &genesis_config,
            validators.clone(),
            kp,
        )
        .expect("init TendermintEngine");
        let (handle, mut rx) =
            spawn_p2p(P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![]))
                .expect("spawn validator p2p");
        let addr = wait_for_listen_addr(&mut rx).await;

        _temp_dirs.push(dir);
        engines.push(engine);
        handles.push(handle);
        rxs.push(rx);
        listen_addrs.push(addr);
    }

    // 3. Connect all 4 validators into a full P2P mesh over TCP+Noise+Yamux.
    for (i, handle) in handles.iter().enumerate().skip(1) {
        for addr in listen_addrs.iter().take(i) {
            handle
                .dial(addr.clone())
                .await
                .expect("validator mesh dial");
        }
    }
    drain_until_gossip_ready(&handles, &mut rxs, 3).await;

    // 4. Sign a real ML-DSA-87 transfer to include in Block 1.
    let transfer_amount = 250 * BASE_UNITS_PER_ELV;
    let tx = UnsignedTransaction::new_transfer(
        chain_id,
        treasury_addr,
        recipient_addr,
        transfer_amount,
        DEFAULT_MIN_TX_FEE,
        0,
        b"Tendermint BFT Block 1 over libp2p".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx")
    .sign(&treasury_kp)
    .expect("sign ML-DSA-87 tx");

    let proposer_addr = validators.proposer_for(1, 0).address;
    let block_ts = genesis_config.timestamp_ms + 1_000;

    // Start height 1, round 0 on all 4 validators; proposer emits Proposal + Prevote over Gossipsub.
    for i in 0..4 {
        let outbound = engines[i]
            .start_round(0, vec![tx.clone()], block_ts)
            .expect("start_round(0)");
        for msg in outbound {
            handles[i]
                .broadcast_consensus(msg)
                .await
                .expect("broadcast consensus msg");
        }
    }

    // 5. Drive the 4-node Tendermint BFT Gossipsub message loop until ALL 4 validators finalize Block 1.
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if engines.iter().all(|e| e.height() == 2) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all 4 validators to finalize Block 1 (heights: {:?})",
            engines.iter().map(TendermintEngine::height).collect::<Vec<_>>()
        );

        let mut progressed = false;
        for i in 0..4 {
            while let Ok(ev) = rxs[i].try_recv() {
                progressed = true;
                if let P2pEvent::GossipConsensus { message, .. } = ev {
                    // Skip finalized block announcements for heights we have already committed.
                    if matches!(
                        &message,
                        ConsensusMessage::FinalizedBlock(fb)
                            if fb.block.header.height < engines[i].height()
                    ) {
                        continue;
                    }
                    let step_res = engines[i]
                        .on_message(message)
                        .expect("valid BFT consensus message must process cleanly");
                    for out_msg in step_res.outbound {
                        handles[i]
                            .broadcast_consensus(out_msg)
                            .await
                            .expect("broadcast BFT outbound");
                    }
                }
            }
        }
        if !progressed {
            sleep(Duration::from_millis(10)).await;
        }
    }

    // Confirm all 4 validators reached byte-identical Block 1 hash, state_root, and valid ML-DSA-87 QC.
    let node0_tip = engines[0].store().get_tip_block().expect("node 0 tip");
    let node0_hash = node0_tip.hash().expect("node 0 tip hash");
    let node0_qc = engines[0]
        .qc_for_height(1)
        .expect("read stored QC")
        .expect("node 0 must retain Block 1 QC");
    node0_qc
        .verify(&validators, chain_id)
        .expect("node 0 Block 1 ML-DSA-87 QC must verify");

    for (idx, eng) in engines.iter().enumerate() {
        let tip = eng.store().get_tip_block().expect("validator tip");
        assert_eq!(tip.header.height, 1, "validator {idx} height");
        assert_eq!(tip.hash().expect("tip hash"), node0_hash, "validator {idx} hash");
        assert_eq!(
            tip.header.state_root, node0_tip.header.state_root,
            "validator {idx} state_root"
        );
        eng.qc_for_height(1)
            .expect("read stored QC")
            .expect("validator must retain Block 1 QC")
            .verify(&validators, chain_id)
            .expect("validator QC must verify");
        eng.store()
            .verify_integrity(Some(genesis_hash))
            .expect("validator redb integrity audit");
    }

    // 6. Spawn a 5th syncing full node initialized ONLY at genesis (height 0).
    let dir_5 = TempDir::new().expect("node 5 tempdir");
    let store_5 = RedbLedgerStore::open_or_create(dir_5.path().join("ledger.redb"))
        .expect("open node 5 redb");
    store_5
        .commit_genesis(&genesis_block, &genesis_state, genesis_config.min_tx_fee)
        .expect("commit genesis on node 5");
    assert_eq!(store_5.chain_meta().expect("node 5 meta").tip_height, 0);
    _temp_dirs.push(dir_5);

    let (handle_5, mut rx_5) =
        spawn_p2p(P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]))
            .expect("spawn syncing node 5");
    let _addr_5 = wait_for_listen_addr(&mut rx_5).await;

    // Node 5 dials Node 0 directly and requests Block 1 via `/eleva/v1/sync/1.0.0`.
    handle_5
        .dial(listen_addrs[0].clone())
        .await
        .expect("node 5 dials node 0");

    let node0_peer_id = handles[0].local_peer_id();
    timeout(Duration::from_secs(10), async {
        loop {
            match rx_5.recv().await {
                Some(P2pEvent::PeerConnected(peer)) if peer == node0_peer_id => return,
                Some(_) => continue,
                None => panic!("node 5 channel closed before connecting to node 0"),
            }
        }
    })
    .await
    .expect("node 5 timed out connecting to node 0");

    handle_5
        .request_sync(
            node0_peer_id,
            SyncRequest::GetBlocks {
                from_height: 1,
                max_blocks: 10,
            },
        )
        .await
        .expect("node 5 sends SyncRequest::GetBlocks");

    // Node 0 serves the inbound SyncRequest from its committed RedbLedgerStore + QC map.
    let synced_blocks: Vec<FinalizedBlock> = timeout(Duration::from_secs(15), async {
        loop {
            tokio::select! {
                Some(ev0) = rxs[0].recv() => {
                    if let P2pEvent::SyncRequestReceived { request, channel, .. } = ev0 {
                        let response = match request {
                            SyncRequest::GetStatus => {
                                let meta = engines[0].store().chain_meta().expect("meta");
                                SyncResponse::Status {
                                    chain_id: meta.chain_id,
                                    genesis_hash: meta.genesis_hash,
                                    tip_height: meta.tip_height,
                                    tip_hash: meta.tip_hash,
                                }
                            }
                            SyncRequest::GetBlocks { from_height, max_blocks } => {
                                let mut out = Vec::new();
                                let meta = engines[0].store().chain_meta().expect("meta");
                                let end = meta
                                    .tip_height
                                    .min(from_height.saturating_add(u64::from(max_blocks)).saturating_sub(1));
                                for h in from_height..=end {
                                    // Served from storage: the QC is persisted with the block.
                                    if let Some(fb) = load_finalized_block(engines[0].store(), h)
                                        .expect("load finalized block")
                                    {
                                        out.push(fb);
                                    }
                                }
                                SyncResponse::Blocks(out)
                            }
                        };
                        handles[0]
                            .respond_sync(channel, response)
                            .await
                            .expect("node 0 sends SyncResponse");
                    }
                }
                Some(ev5) = rx_5.recv() => {
                    if let P2pEvent::SyncResponseReceived { peer, response } = ev5 {
                        assert_eq!(peer, node0_peer_id);
                        match response {
                            SyncResponse::Blocks(blocks) => return blocks,
                            other => panic!("unexpected SyncResponse: {other:?}"),
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("timed out completing block sync with node 5");

    assert_eq!(synced_blocks.len(), 1, "expected exactly Block 1");
    let synced_fb = &synced_blocks[0];
    assert_eq!(synced_fb.block.header.height, 1);
    assert_eq!(
        synced_fb.block.hash().expect("synced block hash"),
        synced_fb.qc.block_hash
    );

    // 7. Node 5 independently verifies the ML-DSA-87 QC (zero trust in libp2p PeerId)
    //    and deterministically executes + commits Block 1 to its own RedbLedgerStore.
    synced_fb
        .qc
        .verify(&validators, chain_id)
        .expect("node 5 independent ML-DSA-87 QC verification must pass");

    let prev_tip = store_5.get_tip_block().expect("node 5 genesis tip");
    let prev_state = store_5.load_world_state().expect("node 5 genesis state");
    let next_state =
        validate_and_apply_block(&prev_tip.header, &prev_state, &synced_fb.block, &chain_config)
            .expect("node 5 deterministic STF execution must succeed");
    store_5
        .commit_block(&synced_fb.block, &next_state)
        .expect("node 5 ACID redb commit");
    let verified_meta = store_5
        .verify_integrity(Some(genesis_hash))
        .expect("node 5 cold integrity audit must pass");

    // 8. Prove byte-identical state_root, block hash, and exact account balances across Node 0 & Node 5.
    let node5_tip = store_5.get_tip_block().expect("node 5 tip");
    assert_eq!(verified_meta.tip_height, 1);
    assert_eq!(node5_tip.hash().expect("node 5 tip hash"), node0_hash);
    assert_eq!(node5_tip.header.state_root, node0_tip.header.state_root);

    assert_eq!(
        store_5.get_account(&recipient_addr).expect("recipient").balance,
        transfer_amount
    );
    assert_eq!(
        store_5.get_account(&proposer_addr).expect("proposer").balance,
        DEFAULT_MIN_TX_FEE
    );
    assert_eq!(
        store_5.get_account(&treasury_addr).expect("treasury").balance,
        MAX_SUPPLY_ATOMIC - transfer_amount - DEFAULT_MIN_TX_FEE
    );
    assert_eq!(
        store_5.get_account(&treasury_addr).expect("treasury").balance,
        engines[0]
            .store()
            .get_account(&treasury_addr)
            .expect("node 0 treasury")
            .balance
    );

    for h in handles {
        h.shutdown().await.expect("shutdown validator");
    }
    handle_5.shutdown().await.expect("shutdown syncing node 5");
}

#[tokio::test]
async fn quic_transport_connects_and_exchanges_sync_status_with_shared_peer_counter() {
    let chain_id = Network::Testnet.chain_id();
    let quic_ephemeral: Multiaddr = "/ip4/127.0.0.1/udp/0/quic-v1"
        .parse()
        .expect("valid QUIC multiaddr");

    let shared_peers_a = Arc::new(AtomicUsize::new(0));
    let shared_peers_b = Arc::new(AtomicUsize::new(0));

    let (handle_a, mut rx_a) = spawn_p2p_with_peers_counter(
        P2pConfig::new(chain_id, vec![quic_ephemeral.clone()], vec![]),
        Arc::clone(&shared_peers_a),
    )
    .expect("spawn QUIC node A");
    let (handle_b, mut rx_b) = spawn_p2p_with_peers_counter(
        P2pConfig::new(chain_id, vec![quic_ephemeral], vec![]),
        Arc::clone(&shared_peers_b),
    )
    .expect("spawn QUIC node B");

    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let _addr_b = wait_for_listen_addr(&mut rx_b).await;

    handle_b
        .dial(addr_a)
        .await
        .expect("node B dials node A over QUIC");

    let peer_a = handle_a.local_peer_id();
    timeout(Duration::from_secs(10), async {
        loop {
            match rx_b.recv().await {
                Some(P2pEvent::PeerConnected(peer)) if peer == peer_a => return,
                Some(_) => continue,
                None => panic!("node B closed before QUIC connect"),
            }
        }
    })
    .await
    .expect("timed out waiting for QUIC PeerConnected");

    assert_eq!(shared_peers_b.load(Ordering::Relaxed), 1);

    let expected_status = SyncResponse::Status {
        chain_id,
        genesis_hash: Hash384([0x33; 48]),
        tip_height: 7,
        tip_hash: Hash384([0x77; 48]),
    };

    handle_b
        .request_sync(peer_a, SyncRequest::GetStatus)
        .await
        .expect("node B sends GetStatus over QUIC");

    let received_status = timeout(Duration::from_secs(10), async {
        loop {
            tokio::select! {
                Some(ev_a) = rx_a.recv() => {
                    if let P2pEvent::SyncRequestReceived { request, channel, .. } = ev_a {
                        assert_eq!(request, SyncRequest::GetStatus);
                        handle_a
                            .respond_sync(channel, expected_status.clone())
                            .await
                            .expect("node A responds to GetStatus");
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
    .expect("timed out exchanging GetStatus over QUIC");

    assert_eq!(received_status, expected_status);
    assert_eq!(shared_peers_a.load(Ordering::Relaxed), 1);

    handle_a.shutdown().await.expect("shutdown QUIC node A");
    handle_b.shutdown().await.expect("shutdown QUIC node B");
}
