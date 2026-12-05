use eleva_consensus::{ConsensusError, ConsensusMode, FinalityStatus, SingleNodeEngine};
use eleva_core::{
    CoreError, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, UnsignedTransaction,
};
use eleva_crypto::{Address, CryptoError, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore, StorageError};
use tempfile::tempdir;

fn deterministic_keypair(seed_byte: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair generation must succeed")
}

fn sample_genesis(alice: Address, bob: Address) -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 100_000_000,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 25_000_000,
                label: "bob".into(),
            },
        ],
    }
}

#[test]
fn end_to_end_seal_reject_forged_and_cold_restart() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("node").join("ledger.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let attacker_kp = deterministic_keypair(0x99);

    let proposer = Address::from_public_key(proposer_kp.public_key());
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);

    let block1_hash;
    let block2_hash;
    let tx0_id;
    let tx1_id;

    // Session 1: initialize from genesis, seal block 1, reject forged/invalid txs, seal block 2.
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        let engine = SingleNodeEngine::initialize_or_load(store, &genesis_cfg, proposer_kp.clone())
            .expect("initialize engine");

        assert_eq!(engine.mode(), ConsensusMode::SingleNodeDev);
        assert_eq!(engine.proposer_address(), proposer);
        assert_eq!(engine.chain_meta().expect("meta").tip_height, 0);
        assert_eq!(engine.balance(&alice).expect("alice bal"), 100_000_000);
        assert_eq!(engine.balance(&bob).expect("bob bal"), 25_000_000);
        assert_eq!(engine.nonce(&alice).expect("alice nonce"), 0);

        // 1. Valid ML-DSA-87 transfer: Alice -> Bob.
        let tx0 = UnsignedTransaction::new_transfer(
            genesis_cfg.chain_id,
            alice,
            bob,
            12_500_000,
            DEFAULT_MIN_TX_FEE,
            0,
            b"eleva-m1-transfer".to_vec(),
            SignatureAlgorithm::MlDsa87,
        )
        .expect("unsigned tx0")
        .sign(&alice_kp)
        .expect("sign tx0");
        tx0_id = tx0.tx_id().expect("tx0 id");

        // verify_transaction must succeed WITHOUT mutating balances, nonces, or height.
        engine
            .verify_transaction(&tx0)
            .expect("valid tx0 must pass verify_transaction");
        assert_eq!(engine.chain_meta().expect("meta").tip_height, 0);
        assert_eq!(engine.balance(&alice).expect("alice unchanged"), 100_000_000);
        assert_eq!(engine.nonce(&alice).expect("nonce unchanged"), 0);

        // Seal block 1.
        let sealed1 = engine
            .seal_block(vec![tx0.clone()], genesis_cfg.timestamp_ms + 1_000)
            .expect("seal block 1");
        block1_hash = sealed1.block.hash().expect("block1 hash");
        assert_eq!(
            sealed1.finality,
            FinalityStatus::SingleNodeCommitted {
                height: 1,
                block_hash: block1_hash,
            }
        );
        assert_eq!(sealed1.tx_ids, vec![tx0_id]);

        let expected_alice_after_b1 = 100_000_000 - 12_500_000 - DEFAULT_MIN_TX_FEE;
        let expected_bob_after_b1 = 25_000_000 + 12_500_000;
        assert_eq!(engine.balance(&alice).expect("alice"), expected_alice_after_b1);
        assert_eq!(engine.nonce(&alice).expect("alice nonce"), 1);
        assert_eq!(engine.balance(&bob).expect("bob"), expected_bob_after_b1);
        assert_eq!(engine.balance(&proposer).expect("proposer"), DEFAULT_MIN_TX_FEE);

        // 2. Forged transaction: bit-flip inside ML-DSA-87 signature.
        let mut forged_sig_tx = UnsignedTransaction::new_transfer(
            genesis_cfg.chain_id,
            alice,
            bob,
            1_000_000,
            DEFAULT_MIN_TX_FEE,
            1,
            b"forged-sig".to_vec(),
            SignatureAlgorithm::MlDsa87,
        )
        .expect("unsigned forged")
        .sign(&alice_kp)
        .expect("sign before forge");
        forged_sig_tx.signature[0] ^= 0xFF;

        let verify_err = engine
            .verify_transaction(&forged_sig_tx)
            .expect_err("forged sig must fail verify_transaction");
        assert!(matches!(
            verify_err,
            ConsensusError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
        ));

        let seal_err = engine
            .seal_block(vec![forged_sig_tx], genesis_cfg.timestamp_ms + 2_000)
            .expect_err("forged sig must fail seal_block");
        assert!(matches!(
            seal_err,
            ConsensusError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
        ));

        // 3. Spoofed sender: Attacker attaches Attacker's pubkey & signature to a tx claiming sender == Alice.
        let mut spoofed_tx = UnsignedTransaction::new_transfer(
            genesis_cfg.chain_id,
            Address::from_public_key(attacker_kp.public_key()),
            bob,
            1_000_000,
            DEFAULT_MIN_TX_FEE,
            1,
            Vec::new(),
            SignatureAlgorithm::MlDsa87,
        )
        .expect("unsigned spoof")
        .sign(&attacker_kp)
        .expect("attacker sign");
        spoofed_tx.unsigned.sender = alice;

        let spoof_err = engine
            .seal_block(vec![spoofed_tx], genesis_cfg.timestamp_ms + 2_000)
            .expect_err("spoofed sender must fail seal_block");
        assert!(matches!(
            spoof_err,
            ConsensusError::Core(CoreError::SenderAddressMismatch)
        ));

        // 4. Replay of already-committed tx0 must fail cleanly.
        let replay_err = engine
            .verify_transaction(&tx0)
            .expect_err("replayed tx0 must fail");
        assert!(matches!(
            replay_err,
            ConsensusError::Core(CoreError::InvalidNonce {
                expected: 1,
                actual: 0,
                ..
            })
        ));

        // Confirm none of the rejected transactions altered height, tip hash, balances, or nonces.
        assert_eq!(engine.chain_meta().expect("meta").tip_height, 1);
        assert_eq!(engine.chain_meta().expect("meta").tip_hash, block1_hash);
        assert_eq!(engine.balance(&alice).expect("alice"), expected_alice_after_b1);
        assert_eq!(engine.nonce(&alice).expect("alice nonce"), 1);
        assert_eq!(engine.balance(&bob).expect("bob"), expected_bob_after_b1);
        assert_eq!(engine.balance(&proposer).expect("proposer"), DEFAULT_MIN_TX_FEE);

        // 5. Seal block 2: Bob -> Alice.
        let tx1 = UnsignedTransaction::new_transfer(
            genesis_cfg.chain_id,
            bob,
            alice,
            5_000_000,
            20_000,
            0,
            b"refund".to_vec(),
            SignatureAlgorithm::MlDsa87,
        )
        .expect("unsigned tx1")
        .sign(&bob_kp)
        .expect("sign tx1");
        tx1_id = tx1.tx_id().expect("tx1 id");

        engine
            .verify_transaction(&tx1)
            .expect("tx1 must pass verify_transaction");
        let sealed2 = engine
            .seal_block(vec![tx1], genesis_cfg.timestamp_ms + 3_000)
            .expect("seal block 2");
        block2_hash = sealed2.block.hash().expect("block2 hash");
        assert_eq!(
            sealed2.finality,
            FinalityStatus::SingleNodeCommitted {
                height: 2,
                block_hash: block2_hash,
            }
        );
        assert_eq!(sealed2.tx_ids, vec![tx1_id]);
    } // Engine and RedbLedgerStore dropped here!

    // Session 2: Cold restart from disk.
    let reopened_store = RedbLedgerStore::open_or_create(&db_path).expect("reopen store");
    let reloaded =
        SingleNodeEngine::initialize_or_load(reopened_store, &genesis_cfg, proposer_kp)
            .expect("cold reload engine with integrity verification");

    let meta = reloaded.chain_meta().expect("meta after reload");
    assert_eq!(meta.tip_height, 2);
    assert_eq!(meta.tip_hash, block2_hash);
    assert_eq!(reloaded.tip_block().expect("tip").hash().expect("hash"), block2_hash);

    // Final expected balances after both blocks:
    // Alice: 100_000_000 - 12_500_000 - 10_000 + 5_000_000 = 92_490_000, nonce 1
    // Bob:    25_000_000 + 12_500_000 - 5_000_000 - 20_000 = 32_480_000, nonce 1
    // Proposer: 10_000 + 20_000 = 30_000, nonce 0
    assert_eq!(reloaded.balance(&alice).expect("alice"), 92_490_000);
    assert_eq!(reloaded.nonce(&alice).expect("alice nonce"), 1);
    assert_eq!(reloaded.balance(&bob).expect("bob"), 32_480_000);
    assert_eq!(reloaded.nonce(&bob).expect("bob nonce"), 1);
    assert_eq!(reloaded.balance(&proposer).expect("proposer"), 30_000);
    assert_eq!(reloaded.nonce(&proposer).expect("proposer nonce"), 0);

    let state = reloaded.world_state().expect("world state");
    state
        .verify_supply_invariant()
        .expect("supply conservation after cold restart");
    assert_eq!(
        reloaded
            .store()
            .get_account_tx_ids(&alice)
            .expect("alice history"),
        vec![tx0_id, tx1_id]
    );
    assert_eq!(
        reloaded
            .store()
            .get_account_tx_ids(&bob)
            .expect("bob history"),
        vec![tx0_id, tx1_id]
    );
}

#[test]
fn cold_restart_rejects_mismatched_genesis_and_fee_config() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("config_mismatch.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_a = sample_genesis(alice, bob);
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        let _engine = SingleNodeEngine::initialize_or_load(store, &genesis_a, proposer_kp.clone())
            .expect("init genesis A");
    }

    // Mismatched genesis allocation -> GenesisMismatch.
    let mut genesis_b = genesis_a.clone();
    genesis_b.allocations[0].amount += 1;
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("reopen");
        let err = SingleNodeEngine::initialize_or_load(store, &genesis_b, proposer_kp.clone())
            .expect_err("mismatched genesis allocations must fail");
        assert!(matches!(
            err,
            ConsensusError::Storage(StorageError::GenesisMismatch { .. })
        ));
    }

    // Same genesis block hash, mismatched min_tx_fee -> ChainConfigMismatch.
    let mut genesis_c = genesis_a.clone();
    genesis_c.min_tx_fee += 5_000;
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("reopen");
        let err = SingleNodeEngine::initialize_or_load(store, &genesis_c, proposer_kp)
            .expect_err("mismatched min_tx_fee must fail");
        assert!(matches!(
            err,
            ConsensusError::ChainConfigMismatch {
                field: "min_tx_fee",
                ..
            }
        ));
    }
}

#[test]
fn atomic_batch_rejection_and_empty_block_sealing() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("batch.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);
    let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
    let engine = SingleNodeEngine::initialize_or_load(store, &genesis_cfg, proposer_kp)
        .expect("init engine");

    // Seal an empty block (height 1).
    let empty_sealed = engine
        .seal_block(Vec::new(), genesis_cfg.timestamp_ms + 500)
        .expect("seal empty block");
    assert_eq!(empty_sealed.finality.height(), 1);
    assert_eq!(empty_sealed.finality.mode(), ConsensusMode::SingleNodeDev);
    assert!(empty_sealed.tx_ids.is_empty());

    // Build a batch with 1 valid tx (nonce 0) + 1 forged tx (nonce 1) -> ENTIRE block must fail atomically.
    let valid_tx0 = UnsignedTransaction::new_transfer(
        genesis_cfg.chain_id,
        alice,
        bob,
        2_000_000,
        DEFAULT_MIN_TX_FEE,
        0,
        b"batch-0".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx0")
    .sign(&alice_kp)
    .expect("sign tx0");

    let mut forged_tx1 = UnsignedTransaction::new_transfer(
        genesis_cfg.chain_id,
        alice,
        bob,
        3_000_000,
        DEFAULT_MIN_TX_FEE,
        1,
        b"batch-1-forged".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx1")
    .sign(&alice_kp)
    .expect("sign tx1");
    forged_tx1.signature[42] ^= 0x01;

    let batch_err = engine
        .seal_block(
            vec![valid_tx0.clone(), forged_tx1],
            genesis_cfg.timestamp_ms + 1_000,
        )
        .expect_err("batch with one forged tx must fail atomically");
    assert!(matches!(
        batch_err,
        ConsensusError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
    ));

    // Neither tx0 nor tx1 was persisted; tip remains at height 1 with original genesis balances.
    assert_eq!(engine.chain_meta().expect("meta").tip_height, 1);
    assert_eq!(engine.balance(&alice).expect("alice"), 100_000_000);
    assert_eq!(engine.nonce(&alice).expect("alice nonce"), 0);
    assert_eq!(engine.balance(&bob).expect("bob"), 25_000_000);

    // Now seal a valid 2-tx batch from Alice (nonce 0 then nonce 1 in the same block).
    let valid_tx1 = UnsignedTransaction::new_transfer(
        genesis_cfg.chain_id,
        alice,
        bob,
        3_000_000,
        DEFAULT_MIN_TX_FEE,
        1,
        b"batch-1-valid".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx1")
    .sign(&alice_kp)
    .expect("sign tx1");

    let sealed2 = engine
        .seal_block(vec![valid_tx0, valid_tx1], genesis_cfg.timestamp_ms + 2_000)
        .expect("seal valid 2-tx batch");
    assert_eq!(sealed2.finality.height(), 2);
    assert_eq!(sealed2.tx_ids.len(), 2);
    assert_eq!(
        engine.balance(&alice).expect("alice"),
        100_000_000 - 5_000_000 - 2 * DEFAULT_MIN_TX_FEE
    );
    assert_eq!(engine.nonce(&alice).expect("alice nonce"), 2);
    assert_eq!(engine.balance(&bob).expect("bob"), 30_000_000);
}

