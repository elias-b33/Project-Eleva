use eleva_core::{
    BASE_UNITS_PER_ELV, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC,
    UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};

#[test]
fn node_transfer_reject_forged_cold_restart_and_continue() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("eleva-node-data");

    let alice = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice keypair");
    let bob = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob keypair");
    let validator = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("validator keypair");

    let alice_addr = Address::from_public_key(alice.public_key());
    let bob_addr = Address::from_public_key(bob.public_key());
    let validator_addr = Address::from_public_key(validator.public_key());

    let genesis = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: current_unix_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: alice_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Alice Testnet Genesis".into(),
        }],
    };

    // 1. Start node and verify genesis state
    let node = ElevaNode::start(
        NodeConfig {
            data_dir: data_dir.clone(),
            network: Network::Devnet,
            genesis,
        },
        validator.clone(),
    )
    .expect("start node");

    assert_eq!(node.balance(&alice_addr).unwrap(), MAX_SUPPLY_ATOMIC);
    assert_eq!(node.balance(&bob_addr).unwrap(), 0);

    // 2. Valid ML-DSA-87 transfer Alice -> Bob
    let amount_1 = 500 * BASE_UNITS_PER_ELV;
    let tx1 = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        alice_addr,
        bob_addr,
        amount_1,
        DEFAULT_MIN_TX_FEE,
        0,
        b"tx1".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&alice)
    .unwrap();
    let tx1_id = tx1.tx_id().unwrap();
    let b1 = node.submit_transaction(tx1.clone()).expect("seal block 1");
    assert_eq!(b1.block.header.height, 1);

    // 3. Forged signature and replay MUST be rejected
    let mut forged = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        alice_addr,
        bob_addr,
        10 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"forged".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&alice)
    .unwrap();
    forged.signature[0] ^= 0x80;
    assert!(node.submit_transaction(forged).is_err());
    assert!(node.submit_transaction(tx1).is_err());

    let expected_b1_hash = b1.block.hash().unwrap();
    let expected_b1_state_root = b1.block.header.state_root;
    node.shutdown();

    // 4. Cold-restart node strictly from disk and verify full persistence + integrity
    let restarted = ElevaNode::restart(&data_dir, validator.clone()).expect("cold restart");
    restarted.verify_integrity().expect("integrity check");
    let st = restarted.status().unwrap();
    assert_eq!(st.tip_height, 1);
    assert_eq!(st.tip_hash, expected_b1_hash);
    assert_eq!(st.state_root, expected_b1_state_root);
    assert_eq!(st.circulating_supply, MAX_SUPPLY_ATOMIC);
    assert_eq!(
        restarted.balance(&alice_addr).unwrap(),
        MAX_SUPPLY_ATOMIC - amount_1 - DEFAULT_MIN_TX_FEE
    );
    assert_eq!(restarted.balance(&bob_addr).unwrap(), amount_1);
    assert_eq!(restarted.balance(&validator_addr).unwrap(), DEFAULT_MIN_TX_FEE);
    assert_eq!(restarted.nonce(&alice_addr).unwrap(), 1);
    assert!(restarted.transaction(&tx1_id).unwrap().is_some());

    // 5. Continue transacting after restart (Bob spends newly received ELV back to Alice)
    let amount_2 = 125 * BASE_UNITS_PER_ELV;
    let tx2 = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        bob_addr,
        alice_addr,
        amount_2,
        DEFAULT_MIN_TX_FEE,
        0,
        b"bob->alice post-restart".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&bob)
    .unwrap();
    let b2 = restarted.submit_transaction(tx2).expect("seal block 2");
    assert_eq!(b2.block.header.height, 2);
    restarted.shutdown();

    // 6. Second cold restart proves multi-block continuity
    let restarted2 = ElevaNode::restart(&data_dir, validator).expect("second restart");
    restarted2.verify_integrity().expect("second integrity");
    assert_eq!(restarted2.status().unwrap().tip_height, 2);
    assert_eq!(
        restarted2.balance(&bob_addr).unwrap(),
        amount_1 - amount_2 - DEFAULT_MIN_TX_FEE
    );
    assert_eq!(restarted2.nonce(&bob_addr).unwrap(), 1);
    assert_eq!(
        restarted2.balance(&validator_addr).unwrap(),
        2 * DEFAULT_MIN_TX_FEE
    );
    assert_eq!(restarted2.status().unwrap().circulating_supply, MAX_SUPPLY_ATOMIC);
}
