//! Real-disk crash-recovery and cold-restart hardening tests for `eleva-storage`.
//!
//! Uses real `tempfile::tempdir()` storage files, `redb` ACID transactions, and real ML-DSA-87
//! signed transactions & blocks to verify:
//! 1. Multi-block persistence & repeated cold restarts across 8 sequential blocks between 3 wallets,
//!    dropping and reopening `RedbLedgerStore::open_existing` after every 2 blocks and validating
//!    `verify_integrity(Some(genesis_hash))`, exact balances, nonces, block lookups by height &
//!    hash, transaction lookups, chronological `get_account_tx_ids`, and full chain replay.
//! 2. Simulated abrupt crash / power loss via an uncommitted `redb::WriteTransaction` mutating all
//!    ledger tables and dropped WITHOUT `.commit()`, proving `RedbLedgerStore::open_existing` and
//!    `verify_integrity` recover cleanly with Block 1 intact and zero corruption.
//! 3. ACID rollback of a mid-write failing `commit_block` and clean rejection of `open_existing`
//!    on a non-existent path.

use eleva_core::{
    AccountState, BASE_UNITS_PER_ELV, Block, BlockHeader, CanonicalCodec, ChainConfig, CoreError,
    DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, PROTOCOL_VERSION_V1, Transaction,
    UnsignedTransaction, WorldState, compute_tx_merkle_root, produce_block,
    validate_and_apply_block,
};
use eleva_crypto::{ADDRESS_RAW_LEN, Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{
    ACCOUNT_TX_HISTORY, ACCOUNTS, BLOCK_HASH_TO_HEIGHT, BLOCKS_BY_HEIGHT, CHAIN_META,
    ChainMetadata, LedgerStore, META_KEY, RedbLedgerStore, StorageError, TX_INDEX, TxLocation,
};
use redb::Database;
use std::collections::HashMap;
use tempfile::tempdir;

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

fn wallet(seed_byte: u8) -> (KeyPair, Address) {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair must succeed");
    let addr = Address::from_public_key(kp.public_key());
    (kp, addr)
}

fn signed_transfer(
    sender_kp: &KeyPair,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    memo: &[u8],
) -> Transaction {
    let sender = Address::from_public_key(sender_kp.public_key());
    UnsignedTransaction::new_transfer(
        DEVNET_CHAIN_ID,
        sender,
        recipient,
        amount,
        fee,
        nonce,
        memo.to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("construct unsigned transfer")
    .sign(sender_kp)
    .expect("sign ML-DSA-87 transfer")
}

#[derive(Clone, Copy)]
enum WalletId {
    Alice,
    Bob,
    Charlie,
}

struct TransferSpec {
    from: WalletId,
    to: WalletId,
    amount: u64,
    fee: u64,
    memo: &'static [u8],
}

#[test]
fn multi_block_persistence_and_repeated_cold_restarts_across_eight_blocks() {
    let dir = tempdir().expect("create temp directory");
    let db_path = dir.path().join("crash_recovery_8blocks.redb");

    let (proposer_kp, proposer) = wallet(0x01);
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (charlie_kp, charlie) = wallet(0x33);

    let keypair_for = |id: WalletId| -> &KeyPair {
        match id {
            WalletId::Alice => &alice_kp,
            WalletId::Bob => &bob_kp,
            WalletId::Charlie => &charlie_kp,
        }
    };
    let addr_for = |id: WalletId| -> Address {
        match id {
            WalletId::Alice => alice,
            WalletId::Bob => bob,
            WalletId::Charlie => charlie,
        }
    };

    let genesis_supply = 800 * BASE_UNITS_PER_ELV;
    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 500 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 200 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
            GenesisAllocation {
                address: charlie,
                amount: 100 * BASE_UNITS_PER_ELV,
                label: "charlie".into(),
            },
        ],
    };
    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    // Initialize database on real disk and commit genesis.
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("create redb ledger");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store
            .verify_integrity(Some(genesis_hash))
            .expect("verify genesis integrity");
        drop(store);
    }

    // Independent ground-truth trackers across all 8 blocks.
    let mut expected_balances: HashMap<Address, u64> = HashMap::from([
        (alice, 500 * BASE_UNITS_PER_ELV),
        (bob, 200 * BASE_UNITS_PER_ELV),
        (charlie, 100 * BASE_UNITS_PER_ELV),
        (proposer, 0),
    ]);
    let mut expected_nonces: HashMap<Address, u64> = HashMap::from([
        (alice, 0),
        (bob, 0),
        (charlie, 0),
        (proposer, 0),
    ]);
    let mut expected_history: HashMap<Address, Vec<Hash384>> = HashMap::from([
        (alice, Vec::new()),
        (bob, Vec::new()),
        (charlie, Vec::new()),
        (proposer, Vec::new()),
    ]);
    let mut expected_blocks: Vec<(Block, Hash384)> = vec![(genesis_block.clone(), genesis_hash)];
    let mut expected_txs: Vec<(Hash384, Transaction, TxLocation)> = Vec::new();

    // 8 sequential blocks: inter-wallet transfers, self-transfers, same-sender multi-tx, and an empty block.
    let block_plan: Vec<Vec<TransferSpec>> = vec![
        // Block 1
        vec![
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Bob,
                amount: 10 * BASE_UNITS_PER_ELV,
                fee: 10_000,
                memo: b"b1-a-to-b",
            },
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Charlie,
                amount: 5 * BASE_UNITS_PER_ELV,
                fee: 12_000,
                memo: b"b1-b-to-c",
            },
        ],
        // Block 2 (includes self-transfer for deduplication verification)
        vec![
            TransferSpec {
                from: WalletId::Charlie,
                to: WalletId::Alice,
                amount: 3 * BASE_UNITS_PER_ELV,
                fee: 15_000,
                memo: b"b2-c-to-a",
            },
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Alice,
                amount: 2 * BASE_UNITS_PER_ELV,
                fee: 11_000,
                memo: b"b2-a-self",
            },
        ],
        // Block 3
        vec![
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Alice,
                amount: 7 * BASE_UNITS_PER_ELV,
                fee: 10_500,
                memo: b"b3-b-to-a",
            },
            TransferSpec {
                from: WalletId::Charlie,
                to: WalletId::Bob,
                amount: 4 * BASE_UNITS_PER_ELV,
                fee: 20_000,
                memo: b"b3-c-to-b",
            },
        ],
        // Block 4
        vec![
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Charlie,
                amount: 12 * BASE_UNITS_PER_ELV,
                fee: 18_000,
                memo: b"b4-a-to-c",
            },
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Alice,
                amount: BASE_UNITS_PER_ELV,
                fee: 10_000,
                memo: b"b4-b-to-a",
            },
            TransferSpec {
                from: WalletId::Charlie,
                to: WalletId::Charlie,
                amount: BASE_UNITS_PER_ELV,
                fee: 13_000,
                memo: b"b4-c-self",
            },
        ],
        // Block 5 (empty block)
        vec![],
        // Block 6 (two consecutive nonces from Alice in one block + Bob -> Charlie)
        vec![
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Bob,
                amount: 8 * BASE_UNITS_PER_ELV,
                fee: 25_000,
                memo: b"b6-a-to-b",
            },
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Charlie,
                amount: 6 * BASE_UNITS_PER_ELV,
                fee: 14_000,
                memo: b"b6-a-to-c",
            },
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Charlie,
                amount: 9 * BASE_UNITS_PER_ELV,
                fee: 16_000,
                memo: b"b6-b-to-c",
            },
        ],
        // Block 7
        vec![
            TransferSpec {
                from: WalletId::Charlie,
                to: WalletId::Alice,
                amount: 11 * BASE_UNITS_PER_ELV,
                fee: 19_000,
                memo: b"b7-c-to-a",
            },
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Bob,
                amount: 3 * BASE_UNITS_PER_ELV,
                fee: 10_000,
                memo: b"b7-b-self",
            },
        ],
        // Block 8
        vec![
            TransferSpec {
                from: WalletId::Alice,
                to: WalletId::Bob,
                amount: 15 * BASE_UNITS_PER_ELV,
                fee: 30_000,
                memo: b"b8-a-to-b",
            },
            TransferSpec {
                from: WalletId::Bob,
                to: WalletId::Charlie,
                amount: 2 * BASE_UNITS_PER_ELV,
                fee: 11_000,
                memo: b"b8-b-to-c",
            },
            TransferSpec {
                from: WalletId::Charlie,
                to: WalletId::Alice,
                amount: 5 * BASE_UNITS_PER_ELV,
                fee: 22_000,
                memo: b"b8-c-to-a",
            },
        ],
    ];
    assert_eq!(block_plan.len(), 8);

    let mut store = RedbLedgerStore::open_existing(&db_path).expect("reopen after genesis");
    let mut current_state = store.load_world_state().expect("load initial state");
    let mut current_header = store.get_tip_block().expect("load genesis tip").header;

    for (idx, specs) in block_plan.iter().enumerate() {
        let height = (idx + 1) as u64;
        let mut block_txs = Vec::with_capacity(specs.len());

        for spec in specs {
            let sender = addr_for(spec.from);
            let recipient = addr_for(spec.to);
            let nonce = *expected_nonces.get(&sender).expect("sender nonce");

            let tx = signed_transfer(
                keypair_for(spec.from),
                recipient,
                spec.amount,
                spec.fee,
                nonce,
                spec.memo,
            );
            block_txs.push(tx);

            // Advance independent balance & nonce ground truth.
            *expected_nonces.get_mut(&sender).unwrap() += 1;
            *expected_balances.get_mut(&sender).unwrap() -= spec.amount + spec.fee;
            *expected_balances.get_mut(&recipient).unwrap() += spec.amount;
            *expected_balances.get_mut(&proposer).unwrap() += spec.fee;
        }

        let (block, next_state) = produce_block(
            &current_header,
            &current_state,
            block_txs.clone(),
            &proposer_kp,
            GENESIS_TS_MS + height * 1_000,
            &chain_cfg,
        )
        .expect("produce sequential block");
        let block_hash = block.hash().expect("block hash");

        store
            .commit_block(&block, &next_state)
            .expect("commit sequential block");

        // Record expected block, tx index locations, and chronological account histories.
        expected_blocks.push((block.clone(), block_hash));
        for (tx_idx, tx) in block_txs.into_iter().enumerate() {
            let tx_id = tx.tx_id().expect("tx id");
            let loc = TxLocation {
                block_height: height,
                tx_index: tx_idx as u32,
                block_hash,
            };
            expected_history
                .get_mut(&tx.unsigned.sender)
                .unwrap()
                .push(tx_id);
            if tx.unsigned.recipient != tx.unsigned.sender {
                expected_history
                    .get_mut(&tx.unsigned.recipient)
                    .unwrap()
                    .push(tx_id);
            }
            expected_txs.push((tx_id, tx, loc));
        }

        current_header = block.header.clone();
        current_state = next_state;

        // Drop and cold-reopen via open_existing after every 2 blocks (heights 2, 4, 6, 8).
        if height.is_multiple_of(2) {
            drop(store);
            store = RedbLedgerStore::open_existing(&db_path)
                .expect("cold reopen via open_existing must succeed");

            let meta = store
                .verify_integrity(Some(genesis_hash))
                .expect("verify_integrity after cold restart must pass");
            assert_eq!(meta.chain_id, DEVNET_CHAIN_ID);
            assert_eq!(meta.min_tx_fee, DEFAULT_MIN_TX_FEE);
            assert_eq!(meta.genesis_hash, genesis_hash);
            assert_eq!(meta.genesis_supply, genesis_supply);
            assert_eq!(meta.total_burned, 0);
            assert_eq!(meta.tip_height, height);
            assert_eq!(meta.tip_hash, block_hash);

            // Verify persisted world state matches live state and header commitment.
            let loaded_state = store.load_world_state().expect("load_world_state");
            assert_eq!(loaded_state, current_state);
            assert_eq!(loaded_state.state_root(), current_header.state_root);
            loaded_state
                .verify_supply_invariant()
                .expect("supply invariant must hold after cold restart");

            // Verify exact balances & nonces for all 3 wallets + proposer.
            for addr in [alice, bob, charlie, proposer] {
                let actual = store.get_account(&addr).expect("get_account");
                assert_eq!(
                    actual,
                    AccountState {
                        balance: expected_balances[&addr],
                        nonce: expected_nonces[&addr],
                    },
                    "account mismatch after cold restart at height {height}"
                );
            }

            // Verify tip and every committed block by height AND by hash.
            assert_eq!(
                store.get_tip_block().expect("get_tip_block"),
                expected_blocks[height as usize].0
            );
            assert_eq!(
                store
                    .get_block_by_height(height + 1)
                    .expect("height beyond tip"),
                None
            );
            for (h, (exp_blk, exp_hash)) in expected_blocks.iter().enumerate() {
                assert_eq!(
                    store
                        .get_block_by_height(h as u64)
                        .expect("get_block_by_height"),
                    Some(exp_blk.clone())
                );
                assert_eq!(
                    store.get_block_by_hash(exp_hash).expect("get_block_by_hash"),
                    Some(exp_blk.clone())
                );
            }

            // Verify every committed transaction lookup by tx_id.
            for (tx_id, exp_tx, exp_loc) in &expected_txs {
                assert_eq!(
                    store.get_tx_location(tx_id).expect("get_tx_location"),
                    Some(*exp_loc)
                );
                assert_eq!(
                    store.get_transaction(tx_id).expect("get_transaction"),
                    Some((exp_tx.clone(), *exp_loc))
                );
            }

            // Verify exact chronological account transaction histories.
            for addr in [alice, bob, charlie, proposer] {
                assert_eq!(
                    store
                        .get_account_tx_ids(&addr)
                        .expect("get_account_tx_ids"),
                    expected_history[&addr],
                    "account history mismatch at height {height}"
                );
            }

            // Continue building next blocks from the reloaded disk state & header.
            current_state = loaded_state;
            current_header = store.get_tip_block().expect("reload tip").header;
        }
    }

    // Final full cryptographic & execution replay directly from persisted blocks 0..=8.
    let persisted_genesis = store
        .get_block_by_height(0)
        .expect("read genesis")
        .expect("genesis exists");
    let mut replay_state = genesis_state;
    let mut prev_header = persisted_genesis.header;
    for h in 1..=8u64 {
        let persisted_block = store
            .get_block_by_height(h)
            .expect("read block")
            .expect("block exists");
        replay_state =
            validate_and_apply_block(&prev_header, &replay_state, &persisted_block, &chain_cfg)
                .expect("persisted block must replay cleanly");
        prev_header = persisted_block.header;
    }
    assert_eq!(replay_state, store.load_world_state().expect("final state"));
    assert_eq!(expected_txs.len(), 17);
}

#[test]
fn abrupt_crash_uncommitted_write_transaction_rolls_back_cleanly() {
    let dir = tempdir().expect("create temp directory");
    let db_path = dir.path().join("uncommitted_crash.redb");

    let (proposer_kp, proposer) = wallet(0x01);
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (_, charlie) = wallet(0x33);

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 100 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 50 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
        ],
    };
    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    // Block 1 (committed cleanly before crash).
    let tx1 = signed_transfer(
        &alice_kp,
        bob,
        10 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"block1-alice-to-bob",
    );
    let tx1_id = tx1.tx_id().expect("tx1 id");
    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx1.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce block 1");
    let block1_hash = block1.hash().expect("block 1 hash");

    // Block 2 (will be partially written in an uncommitted transaction, then later committed cleanly).
    let tx2 = signed_transfer(
        &bob_kp,
        charlie,
        5 * BASE_UNITS_PER_ELV,
        15_000,
        0,
        b"block2-bob-to-charlie",
    );
    let tx2_id = tx2.tx_id().expect("tx2 id");
    let (block2, state2) = produce_block(
        &block1.header,
        &state1,
        vec![tx2.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 2_000,
        &chain_cfg,
    )
    .expect("produce block 2");
    let block2_hash = block2.hash().expect("block 2 hash");

    // Commit Genesis + Block 1, then close/drop cleanly.
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.commit_block(&block1, &state1).expect("commit block 1");
        drop(store);
    }

    // Simulate abrupt power loss / SIGKILL mid-write:
    // Open raw redb::Database, mutate ALL ledger tables inside a WriteTransaction,
    // and drop BOTH the WriteTransaction (WITHOUT calling .commit()) AND the Database handle.
    {
        let raw_db = Database::open(&db_path).expect("open raw redb");
        let write_txn = raw_db.begin_write().expect("begin uncommitted write_txn");
        {
            let mut meta_table = write_txn.open_table(CHAIN_META).expect("open chain_meta");
            let mut blocks_table = write_txn
                .open_table(BLOCKS_BY_HEIGHT)
                .expect("open blocks_by_height");
            let mut hash_idx_table = write_txn
                .open_table(BLOCK_HASH_TO_HEIGHT)
                .expect("open block_hash_to_height");
            let mut tx_idx_table = write_txn.open_table(TX_INDEX).expect("open tx_index");
            let mut acct_tx_table = write_txn
                .open_table(ACCOUNT_TX_HISTORY)
                .expect("open account_tx_history");
            let mut accounts_table = write_txn.open_table(ACCOUNTS).expect("open accounts");

            let block2_bytes = block2.encode_canonical().expect("encode block 2");
            blocks_table
                .insert(2u64, block2_bytes.as_slice())
                .expect("write uncommitted block 2");
            hash_idx_table
                .insert(block2_hash.as_bytes().as_slice(), 2u64)
                .expect("write uncommitted block 2 hash");

            let loc2 = TxLocation {
                block_height: 2,
                tx_index: 0,
                block_hash: block2_hash,
            };
            let loc2_bytes = loc2.encode_canonical().expect("encode loc2");
            tx_idx_table
                .insert(tx2_id.as_bytes().as_slice(), loc2_bytes.as_slice())
                .expect("write uncommitted tx2");

            let mut hist_key = [0u8; ADDRESS_RAW_LEN + 8 + 4];
            hist_key[..ADDRESS_RAW_LEN].copy_from_slice(bob.as_bytes());
            hist_key[ADDRESS_RAW_LEN..ADDRESS_RAW_LEN + 8].copy_from_slice(&2u64.to_be_bytes());
            hist_key[ADDRESS_RAW_LEN + 8..].copy_from_slice(&0u32.to_be_bytes());
            acct_tx_table
                .insert(hist_key.as_slice(), tx2_id.as_bytes().as_slice())
                .expect("write uncommitted history");

            // Also write a deliberately corrupted partial account state & advanced tip metadata.
            let corrupted_alice = AccountState {
                balance: 1,
                nonce: 99,
            };
            let corrupted_alice_bytes = corrupted_alice
                .encode_canonical()
                .expect("encode corrupted alice");
            accounts_table
                .insert(alice.as_bytes().as_slice(), corrupted_alice_bytes.as_slice())
                .expect("write uncommitted corrupted alice");

            let partial_meta = ChainMetadata {
                chain_id: DEVNET_CHAIN_ID,
                min_tx_fee: DEFAULT_MIN_TX_FEE,
                genesis_hash,
                genesis_supply: genesis_state.genesis_supply,
                total_burned: 0,
                tip_height: 2,
                tip_hash: block2_hash,
            };
            let partial_meta_bytes = partial_meta.encode_canonical().expect("encode partial meta");
            meta_table
                .insert(META_KEY, partial_meta_bytes.as_slice())
                .expect("write uncommitted meta");
        }
        // Explicitly drop without committing to simulate abrupt crash mid-write.
        drop(write_txn);
        drop(raw_db);
    }

    // Reopen via RedbLedgerStore::open_existing (with redb integrity verification on open).
    let recovered = RedbLedgerStore::open_existing(&db_path)
        .expect("reopen after uncommitted write crash must succeed");
    let meta = recovered
        .verify_integrity(Some(genesis_hash))
        .expect("verify_integrity must pass with zero corruption");

    // Tip must remain at Block 1, with zero trace of the uncommitted Block 2 mutations.
    assert_eq!(meta.tip_height, 1);
    assert_eq!(meta.tip_hash, block1_hash);
    assert_eq!(meta.genesis_hash, genesis_hash);
    assert_eq!(recovered.get_tip_block().expect("tip"), block1);
    assert_eq!(
        recovered.get_block_by_height(1).expect("h1"),
        Some(block1.clone())
    );
    assert_eq!(
        recovered.get_block_by_hash(&block1_hash).expect("hash1"),
        Some(block1)
    );
    assert_eq!(recovered.get_block_by_height(2).expect("h2"), None);
    assert_eq!(recovered.get_block_by_hash(&block2_hash).expect("hash2"), None);

    // Block 1 tx is intact; uncommitted Block 2 tx is absent.
    assert_eq!(
        recovered.get_transaction(&tx1_id).expect("tx1"),
        Some((
            tx1,
            TxLocation {
                block_height: 1,
                tx_index: 0,
                block_hash: block1_hash,
            }
        ))
    );
    assert_eq!(recovered.get_transaction(&tx2_id).expect("tx2"), None);

    // Balances, nonces, world state, and account tx histories must match Block 1 identically.
    assert_eq!(
        recovered.get_account(&alice).expect("alice"),
        AccountState {
            balance: 90 * BASE_UNITS_PER_ELV - DEFAULT_MIN_TX_FEE,
            nonce: 1,
        }
    );
    assert_eq!(
        recovered.get_account(&bob).expect("bob"),
        AccountState {
            balance: 60 * BASE_UNITS_PER_ELV,
            nonce: 0,
        }
    );
    assert_eq!(recovered.get_account(&charlie).expect("charlie"), AccountState::ZERO);
    assert_eq!(
        recovered.get_account(&proposer).expect("proposer"),
        AccountState {
            balance: DEFAULT_MIN_TX_FEE,
            nonce: 0,
        }
    );
    assert_eq!(recovered.load_world_state().expect("state"), state1);
    assert_eq!(recovered.get_account_tx_ids(&alice).expect("alice hist"), vec![tx1_id]);
    assert_eq!(recovered.get_account_tx_ids(&bob).expect("bob hist"), vec![tx1_id]);
    assert!(recovered.get_account_tx_ids(&charlie).expect("charlie hist").is_empty());

    // Prove the recovered store remains fully writable: commit real Block 2 cleanly and reopen.
    recovered
        .commit_block(&block2, &state2)
        .expect("committing real block 2 after crash recovery must succeed");
    drop(recovered);

    let after_block2 = RedbLedgerStore::open_existing(&db_path).expect("reopen after block 2");
    let meta2 = after_block2
        .verify_integrity(Some(genesis_hash))
        .expect("verify_integrity at height 2 must pass");
    assert_eq!(meta2.tip_height, 2);
    assert_eq!(meta2.tip_hash, block2_hash);
    assert_eq!(after_block2.load_world_state().expect("state2"), state2);
    assert_eq!(
        after_block2.get_transaction(&tx2_id).expect("tx2 committed"),
        Some((
            tx2,
            TxLocation {
                block_height: 2,
                tx_index: 0,
                block_hash: block2_hash,
            }
        ))
    );
}

#[test]
fn failed_commit_block_is_atomic_and_open_existing_rejects_missing_file() {
    let dir = tempdir().expect("create temp directory");
    let missing_path = dir.path().join("does_not_exist.redb");

    // open_existing must fail on a non-existent file and must NOT create it.
    assert!(RedbLedgerStore::open_existing(&missing_path).is_err());
    assert!(!missing_path.exists());

    let db_path = dir.path().join("atomic_rollback.redb");
    let (proposer_kp, proposer) = wallet(0x01);
    let (alice_kp, alice) = wallet(0x11);
    let (_, bob) = wallet(0x22);

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: alice,
            amount: 100 * BASE_UNITS_PER_ELV,
            label: "alice".into(),
        }],
    };
    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");

    let tx1 = signed_transfer(
        &alice_kp,
        bob,
        5 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"tx1",
    );
    let tx1_id = tx1.tx_id().expect("tx1 id");
    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx1.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce block 1");
    let block1_hash = block1.hash().expect("block 1 hash");

    // Craft a block at height 2 that reuses already-committed tx1_id so commit_block writes to
    // BLOCKS_BY_HEIGHT and BLOCK_HASH_TO_HEIGHT inside its write transaction before failing on TX_INDEX.
    let mut bad_header = BlockHeader {
        version: PROTOCOL_VERSION_V1,
        chain_id: DEVNET_CHAIN_ID,
        height: 2,
        timestamp_ms: GENESIS_TS_MS + 2_000,
        prev_hash: block1_hash,
        tx_merkle_root: compute_tx_merkle_root(std::slice::from_ref(&tx1)).expect("merkle root"),
        state_root: state1.state_root(),
        proposer,
        tx_count: 1,
        total_fees: DEFAULT_MIN_TX_FEE,
        proposer_alg: SignatureAlgorithm::MlDsa87,
        proposer_pubkey: Vec::new(),
        proposer_sig: Vec::new(),
    };
    bad_header.sign(&proposer_kp).expect("sign bad header");
    let bad_block2 = Block {
        header: bad_header,
        transactions: vec![tx1],
    };
    let bad_block2_hash = bad_block2.hash().expect("bad block 2 hash");

    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");
        store.commit_block(&block1, &state1).expect("commit block 1");

        let err = store
            .commit_block(&bad_block2, &state1)
            .expect_err("duplicate tx_id inside commit_block must fail");
        assert!(matches!(
            err,
            StorageError::Core(CoreError::DuplicateTransaction(id)) if id == tx1_id
        ));
        drop(store);
    }

    // Reopen from disk and prove failed commit_block rolled back completely (no dangling height-2 block).
    let reopened = RedbLedgerStore::open_existing(&db_path).expect("reopen after failed commit");
    let meta = reopened
        .verify_integrity(Some(genesis_hash))
        .expect("integrity must remain valid after failed commit");
    assert_eq!(meta.tip_height, 1);
    assert_eq!(meta.tip_hash, block1_hash);
    assert_eq!(reopened.get_block_by_height(2).expect("h2"), None);
    assert_eq!(
        reopened
            .get_block_by_hash(&bad_block2_hash)
            .expect("bad hash2"),
        None
    );
    let loaded_state: WorldState = reopened.load_world_state().expect("state1 intact");
    assert_eq!(loaded_state, state1);
}
