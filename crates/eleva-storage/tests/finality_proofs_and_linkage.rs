//! Regression tests for audit finding #2 (storage side): finality proofs (BFT quorum
//! certificates) are stored in the same write transaction as their block and survive restarts,
//! the on-disk schema is versioned, and `verify_integrity` re-checks `prev_hash` linkage over the
//! most recent blocks instead of only genesis and tip.

use eleva_core::{
    Block, CanonicalCodec, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    WorldState, produce_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{
    BLOCK_HASH_TO_HEIGHT, BLOCKS_BY_HEIGHT, CHAIN_META, FINALITY_PROOFS, LedgerStore,
    MAX_FINALITY_PROOF_BYTES, RedbLedgerStore, SCHEMA_VERSION_KEY, STORAGE_SCHEMA_VERSION,
    StorageError,
};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::path::Path;
use tempfile::tempdir;

const TS: u64 = 1_700_000_000_000;

fn kp(seed: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed; 32]).expect("keypair")
}

fn genesis_cfg() -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: TS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp(0x01).public_key()),
            amount: 1_000_000_000,
            label: "holder".into(),
        }],
    }
}

/// Creates a store at `path` with genesis plus `n` empty blocks, each committed with a
/// distinct finality proof `b"proof-<height>"`. Returns all blocks (index = height).
fn build_chain(path: &Path, n: u64) -> Vec<(Block, WorldState)> {
    let cfg = genesis_cfg();
    let chain_cfg = ChainConfig {
        chain_id: cfg.chain_id,
        min_tx_fee: cfg.min_tx_fee,
    };
    let proposer = kp(0x02);
    let store = RedbLedgerStore::open_or_create(path).expect("open store");
    let (g_block, g_state) = cfg.build_genesis().expect("genesis");
    store
        .commit_genesis(&g_block, &g_state, cfg.min_tx_fee)
        .expect("commit genesis");
    let mut chain = vec![(g_block, g_state)];
    for h in 1..=n {
        let (parent, state) = chain.last().expect("parent");
        let (block, new_state) = produce_block(
            &parent.header,
            state,
            vec![],
            &proposer,
            TS + h * 1_000,
            &chain_cfg,
        )
        .expect("produce block");
        store
            .commit_finalized_block(&block, &new_state, format!("proof-{h}").as_bytes())
            .expect("commit finalized block");
        chain.push((block, new_state));
    }
    store.close().expect("close store");
    chain
}

#[test]
fn finality_proof_is_committed_with_block_and_survives_restart() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("ledger.redb");
    let chain = build_chain(&path, 3);
    let genesis_hash = chain[0].0.hash().expect("hash");

    let store = RedbLedgerStore::open_existing(&path).expect("reopen");
    assert_eq!(
        store.schema_version().expect("schema"),
        STORAGE_SCHEMA_VERSION
    );
    store
        .verify_integrity(Some(genesis_hash))
        .expect("integrity after restart");
    for h in 1..=3u64 {
        assert_eq!(
            store.get_finality_proof(h).expect("read proof"),
            Some(format!("proof-{h}").into_bytes()),
            "proof for height {h} survives restart"
        );
    }
    assert_eq!(store.get_finality_proof(0).expect("genesis"), None);
    assert_eq!(store.get_finality_proof(4).expect("future"), None);

    // A plain `commit_block` (single-node devnet path) stores no proof.
    let cfg = genesis_cfg();
    let chain_cfg = ChainConfig {
        chain_id: cfg.chain_id,
        min_tx_fee: cfg.min_tx_fee,
    };
    let (parent, state) = chain.last().expect("tip");
    let (b4, s4) = produce_block(
        &parent.header,
        state,
        vec![],
        &kp(0x02),
        TS + 9_000,
        &chain_cfg,
    )
    .expect("block 4");
    store.commit_block(&b4, &s4).expect("commit without proof");
    assert_eq!(store.get_finality_proof(4).expect("read"), None);
}

#[test]
fn failed_commit_stores_neither_block_nor_proof_and_bad_proofs_are_refused() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("ledger.redb");
    let chain = build_chain(&path, 1);
    let store = RedbLedgerStore::open_existing(&path).expect("reopen");

    let cfg = genesis_cfg();
    let chain_cfg = ChainConfig {
        chain_id: cfg.chain_id,
        min_tx_fee: cfg.min_tx_fee,
    };
    // Block at the wrong height (parent = genesis again): the whole transaction must roll back.
    let (wrong, wrong_state) = produce_block(
        &chain[0].0.header,
        &chain[0].1,
        vec![],
        &kp(0x02),
        TS + 7_000,
        &chain_cfg,
    )
    .expect("produce");
    assert!(
        store
            .commit_finalized_block(&wrong, &wrong_state, b"bogus")
            .is_err()
    );
    assert_eq!(
        store.get_finality_proof(1).expect("read"),
        Some(b"proof-1".to_vec())
    );

    let (parent, state) = chain.last().expect("tip");
    let (b2, s2) = produce_block(
        &parent.header,
        state,
        vec![],
        &kp(0x02),
        TS + 8_000,
        &chain_cfg,
    )
    .expect("block 2");
    assert!(matches!(
        store.commit_finalized_block(&b2, &s2, &[]),
        Err(StorageError::FinalityProofTooLarge { .. })
    ));
    let oversized = vec![0u8; MAX_FINALITY_PROOF_BYTES + 1];
    assert!(matches!(
        store.commit_finalized_block(&b2, &s2, &oversized),
        Err(StorageError::FinalityProofTooLarge { .. })
    ));
    assert_eq!(store.chain_meta().expect("meta").tip_height, 1);
}

#[test]
fn schema_version_is_recorded_legacy_is_readable_and_newer_is_refused() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("ledger.redb");
    let chain = build_chain(&path, 2);
    let genesis_hash = chain[0].0.hash().expect("hash");

    // Simulate a legacy v1 database: no schema version key.
    {
        let db = Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("write txn");
        {
            let mut meta = txn.open_table(CHAIN_META).expect("meta table");
            meta.remove(SCHEMA_VERSION_KEY).expect("remove key");
        }
        txn.commit().expect("commit");
    }
    {
        let store = RedbLedgerStore::open_existing(&path).expect("legacy v1 opens");
        assert_eq!(store.schema_version().expect("schema"), 1);
        store
            .verify_integrity(Some(genesis_hash))
            .expect("legacy v1 is readable");
    }

    // A database written by a newer build is refused with a clear error.
    {
        let db = Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("write txn");
        {
            let mut meta = txn.open_table(CHAIN_META).expect("meta table");
            meta.insert(SCHEMA_VERSION_KEY, 99u32.to_le_bytes().as_slice())
                .expect("insert");
        }
        txn.commit().expect("commit");
    }
    let err = RedbLedgerStore::open_existing(&path).expect_err("newer schema refused");
    assert!(
        matches!(
            err,
            StorageError::UnsupportedSchemaVersion {
                found: 99,
                supported: STORAGE_SCHEMA_VERSION
            }
        ),
        "got {err:?}"
    );
    assert!(err.to_string().contains("newer or incompatible"));
}

#[test]
fn verify_integrity_detects_broken_prev_hash_linkage_below_the_tip() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("ledger.redb");
    let chain = build_chain(&path, 3);
    let genesis_hash = chain[0].0.hash().expect("hash");

    // Replace block 2 (not genesis, not tip) with a different, validly signed block at the same
    // height and keep the hash index consistent. Genesis and tip checks alone cannot see this.
    let cfg = genesis_cfg();
    let chain_cfg = ChainConfig {
        chain_id: cfg.chain_id,
        min_tx_fee: cfg.min_tx_fee,
    };
    let (impostor, _) = produce_block(
        &chain[1].0.header,
        &chain[1].1,
        vec![],
        &kp(0x02),
        TS + 2_500,
        &chain_cfg,
    )
    .expect("impostor block 2");
    let impostor_hash = impostor.hash().expect("hash");
    assert_ne!(impostor_hash, chain[2].0.hash().expect("hash"));
    {
        let db = Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("write txn");
        {
            let mut blocks = txn.open_table(BLOCKS_BY_HEIGHT).expect("blocks");
            let bytes = impostor.encode_canonical().expect("encode");
            blocks
                .insert(2u64, bytes.as_slice())
                .expect("overwrite block 2");
            let mut index = txn.open_table(BLOCK_HASH_TO_HEIGHT).expect("index");
            index
                .remove(chain[2].0.hash().expect("hash").as_bytes().as_slice())
                .expect("remove old index");
            index
                .insert(impostor_hash.as_bytes().as_slice(), 2u64)
                .expect("index impostor");
        }
        txn.commit().expect("commit");
    }

    let store = RedbLedgerStore::open_existing(&path).expect("reopen");
    let err = store
        .verify_integrity(Some(genesis_hash))
        .expect_err("broken linkage must be detected");
    assert!(
        matches!(&err, StorageError::CorruptedIndex(msg) if msg.contains("prev_hash linkage at height 3")),
        "got {err:?}"
    );
}

/// A v0.2.0-testnet database kept QCs in a separate `block_qcs` table (written after the block,
/// not with it) and had no schema version. Opening it migrates those QCs into the single
/// finality-proof store and deletes the legacy table, so exactly one QC store remains.
#[test]
fn legacy_block_qcs_table_is_migrated_into_the_single_finality_proof_store() {
    const LEGACY_BLOCK_QCS: TableDefinition<u64, &[u8]> = TableDefinition::new("block_qcs");
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("ledger.redb");
    let chain = build_chain(&path, 3);
    let genesis_hash = chain[0].0.hash().expect("hash");

    // Rewrite the database into the v0.2.0 layout: QCs only in `block_qcs` (plus one stray entry
    // for a height that has no block), no finality proofs, no schema version.
    {
        let db = Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("write txn");
        {
            let mut meta = txn.open_table(CHAIN_META).expect("meta table");
            meta.remove(SCHEMA_VERSION_KEY).expect("remove key");
            let mut legacy = txn.open_table(LEGACY_BLOCK_QCS).expect("legacy table");
            for h in 1..=3u64 {
                legacy
                    .insert(h, format!("legacy-qc-{h}").as_bytes())
                    .expect("insert legacy qc");
            }
            legacy.insert(99u64, b"orphan".as_slice()).expect("orphan");
        }
        txn.delete_table(FINALITY_PROOFS).expect("drop proofs");
        txn.commit().expect("commit");
    }

    let store = RedbLedgerStore::open_existing(&path).expect("v0.2.0 database opens");
    for h in 1..=3u64 {
        assert_eq!(
            store.get_finality_proof(h).expect("read proof"),
            Some(format!("legacy-qc-{h}").into_bytes())
        );
    }
    assert_eq!(store.get_finality_proof(99).expect("orphan"), None);
    store
        .verify_integrity(Some(genesis_hash))
        .expect("migrated database verifies");
    store.close().expect("close");

    let db = Database::open(&path).expect("raw reopen");
    let read = db.begin_read().expect("read txn");
    assert!(
        matches!(
            read.open_table(LEGACY_BLOCK_QCS),
            Err(redb::TableError::TableDoesNotExist(_))
        ),
        "legacy block_qcs table must be gone after migration"
    );
}
