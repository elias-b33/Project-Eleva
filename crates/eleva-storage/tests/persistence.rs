use eleva_core::{
    AccountState, CanonicalCodec, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE, GenesisAllocation,
    GenesisConfig, UnsignedTransaction, produce_block,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{
    ACCOUNTS, BLOCKS_BY_HEIGHT, CHAIN_META, ChainMetadata, LedgerStore, META_KEY, RedbLedgerStore,
    StorageError, TxLocation,
};
use redb::{Database, ReadableDatabase};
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
                amount: 50_000_000,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 10_000_000,
                label: "bob".into(),
            },
        ],
    }
}

#[test]
fn redb_store_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RedbLedgerStore>();
}

#[test]
fn genesis_init_and_double_init_rejected() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("nested").join("ledger.redb");

    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let store = RedbLedgerStore::open_or_create(&db_path).expect("open fresh store");
    assert!(!store.is_initialized().expect("check initialized"));
    assert!(matches!(store.chain_meta(), Err(StorageError::NotInitialized)));
    assert!(matches!(store.get_tip_block(), Err(StorageError::NotInitialized)));
    assert!(matches!(
        store.load_world_state(),
        Err(StorageError::NotInitialized)
    ));
    assert_eq!(store.get_account(&alice).expect("zero account"), AccountState::ZERO);
    assert!(
        store
            .get_account_tx_ids(&alice)
            .expect("empty history")
            .is_empty()
    );

    let genesis_cfg = sample_genesis(alice, bob);
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    store
        .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
        .expect("commit genesis");

    assert!(store.is_initialized().expect("initialized after genesis"));
    let meta = store
        .verify_integrity(Some(genesis_hash))
        .expect("verify integrity after genesis");
    assert_eq!(meta.chain_id, genesis_cfg.chain_id);
    assert_eq!(meta.min_tx_fee, genesis_cfg.min_tx_fee);
    assert_eq!(meta.genesis_hash, genesis_hash);
    assert_eq!(meta.genesis_supply, 60_000_000);
    assert_eq!(meta.total_burned, 0);
    assert_eq!(meta.tip_height, 0);
    assert_eq!(meta.tip_hash, genesis_hash);

    assert_eq!(
        store.get_block_by_height(0).expect("by height"),
        Some(genesis_block.clone())
    );
    assert_eq!(
        store.get_block_by_hash(&genesis_hash).expect("by hash"),
        Some(genesis_block.clone())
    );
    assert_eq!(store.get_tip_block().expect("tip"), genesis_block);
    assert_eq!(store.load_world_state().expect("world state"), genesis_state);

    // Double initialization must be explicitly rejected.
    let err = store
        .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
        .expect_err("double genesis init must fail");
    assert!(matches!(err, StorageError::AlreadyInitialized));
}

#[test]
fn blocks_transactions_and_cold_restart_persistence() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("chain.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let charlie_kp = deterministic_keypair(0x33);

    let proposer = Address::from_public_key(proposer_kp.public_key());
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());
    let charlie = Address::from_public_key(charlie_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);
    let chain_cfg = ChainConfig {
        chain_id: genesis_cfg.chain_id,
        min_tx_fee: genesis_cfg.min_tx_fee,
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    // Block 1: Alice -> Bob AND Alice -> Alice (self-transfer deduplication test).
    let tx0 = UnsignedTransaction::new_transfer(
        chain_cfg.chain_id,
        alice,
        bob,
        5_000_000,
        10_000,
        0,
        b"payment-1".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx0")
    .sign(&alice_kp)
    .expect("sign tx0");
    let tx0_id = tx0.tx_id().expect("tx0 id");

    let tx1 = UnsignedTransaction::new_transfer(
        chain_cfg.chain_id,
        alice,
        alice,
        1_000_000,
        15_000,
        1,
        b"self-transfer".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx1")
    .sign(&alice_kp)
    .expect("sign tx1");
    let tx1_id = tx1.tx_id().expect("tx1 id");

    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx0.clone(), tx1.clone()],
        &proposer_kp,
        genesis_cfg.timestamp_ms + 1_000,
        &chain_cfg,
    )
    .expect("produce block 1");
    let block1_hash = block1.hash().expect("block 1 hash");

    // Block 2: Bob -> Charlie (brand-new account).
    let tx2 = UnsignedTransaction::new_transfer(
        chain_cfg.chain_id,
        bob,
        charlie,
        2_000_000,
        12_000,
        0,
        b"to-charlie".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned tx2")
    .sign(&bob_kp)
    .expect("sign tx2");
    let tx2_id = tx2.tx_id().expect("tx2 id");

    let (block2, state2) = produce_block(
        &block1.header,
        &state1,
        vec![tx2.clone()],
        &proposer_kp,
        genesis_cfg.timestamp_ms + 2_000,
        &chain_cfg,
    )
    .expect("produce block 2");
    let block2_hash = block2.hash().expect("block 2 hash");

    // Commit genesis, block 1, and block 2 in initial session, then drop store completely.
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.commit_block(&block1, &state1).expect("commit block 1");

        // Reject out-of-order block commit (height replay).
        let replay_err = store
            .commit_block(&block1, &state1)
            .expect_err("replaying block 1 height must fail");
        assert!(matches!(
            replay_err,
            StorageError::Core(CoreError::InvalidBlockHeight {
                expected: 2,
                actual: 1
            })
        ));

        store.commit_block(&block2, &state2).expect("commit block 2");
        store.close().expect("clean close");
    }

    // Cold reopen from the exact same disk file.
    let reopened = RedbLedgerStore::open_or_create(&db_path).expect("cold reopen");
    let meta = reopened
        .verify_integrity(Some(genesis_hash))
        .expect("cold verify_integrity must pass");

    assert_eq!(meta.tip_height, 2);
    assert_eq!(meta.tip_hash, block2_hash);
    assert_eq!(meta.genesis_hash, genesis_hash);
    assert_eq!(meta.genesis_supply, 60_000_000);
    assert_eq!(meta.total_burned, 0);

    // Verify balances & nonces survived cold restart identically.
    // Alice: 50_000_000 - 5_000_000 - 10_000 - 15_000 (self-transfer net fee only) = 44_975_000, nonce 2
    assert_eq!(
        reopened.get_account(&alice).expect("alice"),
        AccountState {
            balance: 44_975_000,
            nonce: 2,
        }
    );
    // Bob: 10_000_000 + 5_000_000 - 2_000_000 - 12_000 = 12_988_000, nonce 1
    assert_eq!(
        reopened.get_account(&bob).expect("bob"),
        AccountState {
            balance: 12_988_000,
            nonce: 1,
        }
    );
    // Charlie: 2_000_000, nonce 0
    assert_eq!(
        reopened.get_account(&charlie).expect("charlie"),
        AccountState {
            balance: 2_000_000,
            nonce: 0,
        }
    );
    // Proposer fees: 10_000 + 15_000 + 12_000 = 37_000, nonce 0
    assert_eq!(
        reopened.get_account(&proposer).expect("proposer"),
        AccountState {
            balance: 37_000,
            nonce: 0,
        }
    );

    let loaded_state = reopened.load_world_state().expect("load world state");
    assert_eq!(loaded_state.state_root(), block2.header.state_root);
    loaded_state
        .verify_supply_invariant()
        .expect("supply invariant holds");

    // Verify blocks by height and hash.
    assert_eq!(reopened.get_tip_block().expect("tip"), block2);
    assert_eq!(
        reopened.get_block_by_height(1).expect("h1"),
        Some(block1.clone())
    );
    assert_eq!(
        reopened.get_block_by_hash(&block1_hash).expect("hash1"),
        Some(block1)
    );
    assert_eq!(
        reopened.get_block_by_hash(&block2_hash).expect("hash2"),
        Some(block2)
    );

    // Verify tx lookups by txid.
    assert_eq!(
        reopened.get_transaction(&tx0_id).expect("tx0 lookup"),
        Some((
            tx0,
            TxLocation {
                block_height: 1,
                tx_index: 0,
                block_hash: block1_hash,
            }
        ))
    );
    assert_eq!(
        reopened.get_transaction(&tx1_id).expect("tx1 lookup"),
        Some((
            tx1,
            TxLocation {
                block_height: 1,
                tx_index: 1,
                block_hash: block1_hash,
            }
        ))
    );
    assert_eq!(
        reopened.get_transaction(&tx2_id).expect("tx2 lookup"),
        Some((
            tx2,
            TxLocation {
                block_height: 2,
                tx_index: 0,
                block_hash: block2_hash,
            }
        ))
    );

    // Verify exact chronological per-account tx history (including self-transfer deduplication).
    assert_eq!(
        reopened.get_account_tx_ids(&alice).expect("alice history"),
        vec![tx0_id, tx1_id]
    );
    assert_eq!(
        reopened.get_account_tx_ids(&bob).expect("bob history"),
        vec![tx0_id, tx2_id]
    );
    assert_eq!(
        reopened
            .get_account_tx_ids(&charlie)
            .expect("charlie history"),
        vec![tx2_id]
    );
    assert!(
        reopened
            .get_account_tx_ids(&proposer)
            .expect("proposer history")
            .is_empty()
    );
}

#[test]
fn tampered_account_balance_fails_verify_integrity() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("tamper_balance.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);
    let chain_cfg = ChainConfig {
        chain_id: genesis_cfg.chain_id,
        min_tx_fee: genesis_cfg.min_tx_fee,
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    let tx = UnsignedTransaction::new_transfer(
        chain_cfg.chain_id,
        alice,
        bob,
        1_000_000,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("unsigned")
    .sign(&alice_kp)
    .expect("sign");

    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx],
        &proposer_kp,
        genesis_cfg.timestamp_ms + 1_000,
        &chain_cfg,
    )
    .expect("produce block 1");

    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.commit_block(&block1, &state1).expect("commit block 1");
        store.close().expect("close");
    }

    // Tamper directly with Alice's balance in redb ACCOUNTS table.
    {
        let raw_db = Database::open(&db_path).expect("open raw redb");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut accounts = write_txn.open_table(ACCOUNTS).expect("open accounts");
            let tampered = AccountState {
                balance: 99_999_999,
                nonce: 1,
            };
            let encoded = tampered.encode_canonical().expect("encode tampered");
            accounts
                .insert(alice.as_bytes().as_slice(), encoded.as_slice())
                .expect("overwrite alice");
        }
        write_txn.commit().expect("commit tamper");
        raw_db.close().expect("close raw db");
    }

    let reopened = RedbLedgerStore::open_or_create(&db_path).expect("reopen tampered db");
    let err = reopened
        .verify_integrity(Some(genesis_hash))
        .expect_err("tampered balance must fail integrity verification");
    assert!(matches!(err, StorageError::CorruptedStateRoot { height: 1, .. }));
}

#[test]
fn tampered_genesis_supply_fails_supply_invariant() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("tamper_supply.redb");

    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.close().expect("close");
    }

    // Tamper genesis_supply in CHAIN_META while leaving ACCOUNTS and state_root untouched.
    {
        let raw_db = Database::open(&db_path).expect("open raw redb");
        let mut meta = {
            let read_txn = raw_db.begin_read().expect("begin read");
            let tbl = read_txn.open_table(CHAIN_META).expect("open meta");
            let guard = tbl.get_owned(META_KEY).expect("get").expect("meta exists");
            ChainMetadata::decode_canonical(guard.value()).expect("decode meta")
        };
        meta.genesis_supply += 1;
        let encoded = meta.encode_canonical().expect("encode tampered meta");

        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn.open_table(CHAIN_META).expect("open meta");
            tbl.insert(META_KEY, encoded.as_slice())
                .expect("overwrite meta");
        }
        write_txn.commit().expect("commit tamper");
        raw_db.close().expect("close raw db");
    }

    let reopened = RedbLedgerStore::open_or_create(&db_path).expect("reopen");
    let err = reopened
        .verify_integrity(Some(genesis_hash))
        .expect_err("tampered genesis_supply must fail supply invariant");
    assert!(matches!(err, StorageError::SupplyInvariantFailed(_)));
}

#[test]
fn genesis_mismatch_and_missing_tip_fail_verify_integrity() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("mismatch.redb");

    let proposer_kp = deterministic_keypair(0x01);
    let alice_kp = deterministic_keypair(0x11);
    let bob_kp = deterministic_keypair(0x22);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = sample_genesis(alice, bob);
    let chain_cfg = ChainConfig {
        chain_id: genesis_cfg.chain_id,
        min_tx_fee: genesis_cfg.min_tx_fee,
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        Vec::new(),
        &proposer_kp,
        genesis_cfg.timestamp_ms + 1_000,
        &chain_cfg,
    )
    .expect("produce empty block 1");

    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.commit_block(&block1, &state1).expect("commit block 1");

        // Wrong expected_genesis_hash must return GenesisMismatch.
        let wrong_hash = Hash384([0xAB; 48]);
        let err = store
            .verify_integrity(Some(wrong_hash))
            .expect_err("wrong genesis hash must fail");
        assert!(matches!(
            err,
            StorageError::GenesisMismatch { expected, actual }
                if expected == wrong_hash && actual == genesis_hash
        ));
        store.close().expect("close");
    }

    // Delete tip block at height 1 directly from redb and assert MissingTipBlock.
    {
        let raw_db = Database::open(&db_path).expect("open raw redb");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut blocks = write_txn.open_table(BLOCKS_BY_HEIGHT).expect("open blocks");
            blocks.remove(1u64).expect("remove tip block");
        }
        write_txn.commit().expect("commit delete");
        raw_db.close().expect("close");
    }

    let reopened = RedbLedgerStore::open_or_create(&db_path).expect("reopen");
    let err = reopened
        .verify_integrity(None)
        .expect_err("missing tip block must fail verify_integrity");
    assert!(matches!(err, StorageError::MissingTipBlock { height: 1 }));
}
