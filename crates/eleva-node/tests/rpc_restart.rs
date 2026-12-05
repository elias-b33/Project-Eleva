use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};
use eleva_rpc::{FaucetConfig, RpcConfig, RpcService};

#[test]
fn rpc_faucet_transfer_seal_drop_and_cold_restart_preserves_full_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("eleva-rpc-restart");

    let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("validator kp");
    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("faucet kp");
    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice kp");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob kp");

    let faucet_addr = Address::from_public_key(faucet_kp.public_key());
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let validator_addr = Address::from_public_key(validator_kp.public_key());

    let alice_bech32m = alice_addr.to_bech32m(Network::Devnet).unwrap();
    let bob_bech32m = bob_addr.to_bech32m(Network::Devnet).unwrap();
    let validator_bech32m = validator_addr.to_bech32m(Network::Devnet).unwrap();

    let genesis = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: current_unix_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: faucet_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Devnet Faucet Treasury".into(),
        }],
    };

    let drip_amount = 100 * BASE_UNITS_PER_ELV;
    let transfer_amount = 37 * BASE_UNITS_PER_ELV;

    // --- Phase 1: Start node & RpcService, drip faucet -> Alice, submit Alice -> Bob tx, seal ---
    let (
        faucet_tx_id,
        transfer_tx_id,
        expected_status,
        expected_b1,
        expected_b2,
    ) = {
        let node = ElevaNode::start(
            NodeConfig {
                data_dir: data_dir.clone(),
                network: Network::Devnet,
                genesis,
            },
            validator_kp.clone(),
        )
        .expect("start node");
        let (network, engine) = node.into_engine();
        let rpc = RpcService::new(
            engine,
            RpcConfig::new(network),
            Some(FaucetConfig {
                keypair: faucet_kp.clone(),
                drip_amount,
                cooldown_secs: 60,
            }),
        )
        .expect("build RpcService");

        // 1. Faucet funds Alice via real ML-DSA-87 tx (seals block #1)
        let drip = rpc.request_faucet(&alice_bech32m).expect("faucet drip");
        assert_eq!(drip.amount_atomic, drip_amount);
        assert_eq!(drip.block_height, Some(1));

        // 2. Alice signs real ML-DSA-87 transfer to Bob & submits via raw ECBE hex
        let tx = UnsignedTransaction::new_transfer(
            Network::Devnet.chain_id(),
            alice_addr,
            bob_addr,
            transfer_amount,
            DEFAULT_MIN_TX_FEE,
            0,
            b"persisted across restart".to_vec(),
            SignatureAlgorithm::MlDsa87,
        )
        .unwrap()
        .sign(&alice_kp)
        .unwrap();
        let raw_hex = hex::encode(tx.encode_canonical().unwrap());

        let sub = rpc.submit_raw_tx_hex(&raw_hex).expect("submit raw tx");
        assert_eq!(sub.status, "pending");
        assert_eq!(sub.block_height, None);

        // 3. Seal pending block #2
        let sealed = rpc
            .seal_pending_block()
            .expect("seal block 2")
            .expect("must produce block 2");
        assert_eq!(sealed.height, 2);
        assert_eq!(sealed.tx_count, 1);

        let status = rpc.status().expect("status before drop");
        let b1 = rpc.block_by_id("1").expect("block 1 before drop");
        let b2 = rpc.block_by_id("2").expect("block 2 before drop");

        assert_eq!(status.tip_height, 2);
        assert_eq!(status.circulating_supply_atomic, MAX_SUPPLY_ATOMIC);

        (drip.tx_id, sub.tx_id, status, b1, b2)
        // `rpc` (and underlying `RedbLedgerStore`) is completely dropped here!
    };

    // --- Phase 2: Cold-restart ElevaNode::restart + fresh RpcService from the same data_dir ---
    let restarted_node = ElevaNode::restart(&data_dir, validator_kp).expect("cold restart");
    restarted_node
        .verify_integrity()
        .expect("cold integrity audit must pass");
    let (network, engine) = restarted_node.into_engine();
    let restarted_rpc = RpcService::new(
        engine,
        RpcConfig::new(network),
        Some(FaucetConfig {
            keypair: faucet_kp,
            drip_amount,
            cooldown_secs: 60,
        }),
    )
    .expect("restarted RpcService");

    // Verify status persisted identically
    let post_status = restarted_rpc.status().expect("post-restart status");
    assert_eq!(post_status.network, expected_status.network);
    assert_eq!(post_status.chain_id, expected_status.chain_id);
    assert_eq!(post_status.tip_height, expected_status.tip_height);
    assert_eq!(post_status.tip_hash, expected_status.tip_hash);
    assert_eq!(post_status.genesis_hash, expected_status.genesis_hash);
    assert_eq!(post_status.state_root, expected_status.state_root);
    assert_eq!(
        post_status.circulating_supply_atomic,
        MAX_SUPPLY_ATOMIC
    );
    assert_eq!(post_status.mempool_tx_count, 0);

    // Verify exact balances, nonces, and confirmed histories via account_by_address
    let alice_acct = restarted_rpc
        .account_by_address(&alice_bech32m)
        .expect("alice account");
    assert_eq!(
        alice_acct.balance_atomic,
        drip_amount - transfer_amount - DEFAULT_MIN_TX_FEE
    );
    assert_eq!(alice_acct.nonce, 1);
    assert_eq!(alice_acct.confirmed_tx_count, 2);
    assert_eq!(alice_acct.confirmed_txs.len(), 2);
    assert!(alice_acct.pending_txs.is_empty());

    let bob_acct = restarted_rpc
        .account_by_address(&bob_bech32m)
        .expect("bob account");
    assert_eq!(bob_acct.balance_atomic, transfer_amount);
    assert_eq!(bob_acct.nonce, 0);
    assert_eq!(bob_acct.confirmed_tx_count, 1);
    assert_eq!(bob_acct.confirmed_txs[0].tx_id, transfer_tx_id);

    let val_acct = restarted_rpc
        .account_by_address(&validator_bech32m)
        .expect("validator account");
    assert_eq!(val_acct.balance_atomic, 2 * DEFAULT_MIN_TX_FEE);
    assert_eq!(val_acct.nonce, 0);

    // Verify transactions persisted identically via transaction_by_id
    let tx1 = restarted_rpc
        .transaction_by_id(&faucet_tx_id)
        .expect("faucet tx after restart");
    assert_eq!(tx1.status, "confirmed");
    assert_eq!(tx1.block_height, Some(1));
    assert_eq!(tx1.amount_atomic, drip_amount);

    let tx2 = restarted_rpc
        .transaction_by_id(&transfer_tx_id)
        .expect("transfer tx after restart");
    assert_eq!(tx2.status, "confirmed");
    assert_eq!(tx2.block_height, Some(2));
    assert_eq!(tx2.amount_atomic, transfer_amount);
    assert_eq!(tx2.memo_utf8_lossy, "persisted across restart");

    // Verify blocks persisted identically via block_by_id (both height and hash)
    let b1_by_height = restarted_rpc.block_by_id("1").expect("block 1 by height");
    let b1_by_hash = restarted_rpc
        .block_by_id(&expected_b1.hash)
        .expect("block 1 by hash");
    assert_eq!(b1_by_height, expected_b1);
    assert_eq!(b1_by_hash, expected_b1);

    let b2_by_height = restarted_rpc.block_by_id("2").expect("block 2 by height");
    let b2_by_hash = restarted_rpc
        .block_by_id(&expected_b2.hash)
        .expect("block 2 by hash");
    assert_eq!(b2_by_height, expected_b2);
    assert_eq!(b2_by_hash, expected_b2);
}
