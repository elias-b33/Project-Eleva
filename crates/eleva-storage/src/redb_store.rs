use crate::error::StorageError;
use crate::store::{
    ChainMetadata, LedgerStore, TxLocation, decode_staking_config_canonical,
    decode_unbonding_entry_canonical, decode_validator_stake_canonical,
    encode_staking_config_canonical, encode_unbonding_entry_canonical,
    encode_validator_stake_canonical, validate_qc_bytes,
};
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, HybridVault, StakingConfig, StakingState,
    Transaction, VestingSchedule, WorldState, compute_tx_merkle_root,
};
use eleva_crypto::{ADDRESS_RAW_LEN, Address, Hash384};
use redb::{
    Database, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable, Table,
    TableDefinition, WriteTransaction,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Singleton metadata table storing canonical [`ChainMetadata`] under key `"meta"`,
/// [`StakingConfig`] under key `"staking_config"`, and optional fast-sync anchor height
/// under key `"snapshot_height"`.
pub const CHAIN_META: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_meta");

/// Primary block table mapping `block_height: u64 -> ECBE canonical Block`.
pub const BLOCKS_BY_HEIGHT: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks_by_height");

/// Secondary block index mapping `block_hash[48] -> block_height: u64`.
pub const BLOCK_HASH_TO_HEIGHT: TableDefinition<&[u8], u64> =
    TableDefinition::new("block_hash_to_height");

/// Transaction index mapping `tx_id[48] -> ECBE canonical TxLocation`.
pub const TX_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_index");

/// Chronological per-account transaction index:
/// `address[34] || height_be[8] || tx_idx_be[4] -> tx_id[48]`.
pub const ACCOUNT_TX_HISTORY: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("account_tx_history");

/// Current world state account table mapping `address[34] -> ECBE canonical AccountState[16]`.
pub const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");

/// Finality proof table mapping `block_height: u64 -> opaque finality proof bytes` (the canonical
/// BFT quorum certificate of that block), written in the same write transaction as the block.
/// This is the ONLY quorum-certificate store: blocks are committed together with their QC via
/// [`LedgerStore::commit_finalized_block`], a fast-sync snapshot import writes its tip QC here in
/// the same transaction as the tip block, and block sync / snapshot export read it back from here.
pub const FINALITY_PROOFS: TableDefinition<u64, &[u8]> = TableDefinition::new("finality_proofs");

/// Consensus-enforced vesting schedules mapping `beneficiary_address[34] -> ECBE VestingSchedule`.
pub const VESTING_SCHEDULES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("vesting_schedules");

/// Dual-assumption Hybrid Quantum Vaults mapping `vault_id[48] -> ECBE HybridVault`.
pub const HYBRID_VAULTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("hybrid_vaults");

/// Proof-of-Stake validators mapping `validator_address[34] -> ECBE ValidatorStake`.
pub const STAKING_VALIDATORS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("staking_validators");

/// Pending Proof-of-Stake unbonding queue mapping `index: u64 -> ECBE UnbondingEntry`.
pub const STAKING_UNBONDINGS: TableDefinition<u64, &[u8]> =
    TableDefinition::new("staking_unbondings");

/// Processed Byzantine equivocation evidence digests mapping `evidence_hash[48] -> 1u8`.
pub const STAKING_EVIDENCE: TableDefinition<&[u8], u8> = TableDefinition::new("staking_evidence");

/// Legacy (v0.2.0-testnet) quorum-certificate table, written in a separate, non-atomic write
/// transaction after the block. Never written by this build: on open its entries are migrated
/// once into [`FINALITY_PROOFS`] and the table is deleted (see `migrate_legacy_block_qcs`).
const LEGACY_BLOCK_QCS: TableDefinition<u64, &[u8]> = TableDefinition::new("block_qcs");

/// Key inside [`CHAIN_META`] storing the chain's authoritative metadata.
pub const META_KEY: &str = "meta";

/// Key inside [`CHAIN_META`] storing the on-disk schema version (`u32` little-endian).
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

/// Key inside [`CHAIN_META`] storing canonical ECBE [`StakingConfig`].
pub const STAKING_CONFIG_KEY: &str = "staking_config";

/// Key inside [`CHAIN_META`] recording the starting height when initialized via fast-sync snapshot.
pub const SNAPSHOT_HEIGHT_KEY: &str = "snapshot_height";

/// Current on-disk schema version written by this build.
///
/// - v1 (no [`SCHEMA_VERSION_KEY`]): blocks, indexes, accounts, chain metadata. Databases
///   written by v0.2.0-testnet are also v1: they may additionally hold vesting / vault / staking
///   tables, a snapshot anchor and a legacy `block_qcs` table, which is migrated into
///   [`FINALITY_PROOFS`] on open.
/// - v2: adds [`FINALITY_PROOFS`] (QC stored atomically with its block).
/// - v3: additionally persists vesting schedules, hybrid vaults and staking state
///   ([`VESTING_SCHEDULES`], [`HYBRID_VAULTS`], [`STAKING_VALIDATORS`], [`STAKING_UNBONDINGS`],
///   [`STAKING_EVIDENCE`], [`STAKING_CONFIG_KEY`]) and may carry a fast-sync anchor
///   ([`SNAPSHOT_HEIGHT_KEY`]).
///
/// v1 and v2 databases are still readable (missing tables read as empty / default state) and are
/// upgraded in place on their next write; databases with a version newer than this are refused
/// with [`StorageError::UnsupportedSchemaVersion`], so an older build can never silently ignore
/// state it does not know how to read.
pub const STORAGE_SCHEMA_VERSION: u32 = 3;

/// Upper bound for a single stored finality proof (a QC of 128 ML-DSA-87 precommits is ~600 KiB).
pub const MAX_FINALITY_PROOF_BYTES: usize = 1 << 20;

/// Number of most recent blocks whose header linkage (`prev_hash`, height, chain id, hash index,
/// proposer signature) [`LedgerStore::verify_integrity`] re-checks on every open.
pub const INTEGRITY_LINKAGE_WINDOW: u64 = 64;

/// Fixed composite key byte length for [`ACCOUNT_TX_HISTORY`]: `34 + 8 + 4 = 46`.
const ACCOUNT_TX_KEY_LEN: usize = ADDRESS_RAW_LEN + 8 + 4;

/// Encodes a chronological composite key for [`ACCOUNT_TX_HISTORY`].
fn encode_account_tx_key(
    addr: &Address,
    block_height: u64,
    tx_index: u32,
) -> [u8; ACCOUNT_TX_KEY_LEN] {
    let mut key = [0u8; ACCOUNT_TX_KEY_LEN];
    key[..ADDRESS_RAW_LEN].copy_from_slice(addr.as_bytes());
    key[ADDRESS_RAW_LEN..ADDRESS_RAW_LEN + 8].copy_from_slice(&block_height.to_be_bytes());
    key[ADDRESS_RAW_LEN + 8..].copy_from_slice(&tx_index.to_be_bytes());
    key
}

/// Opens a read-only `redb` table, returning `Ok(None)` if the table has not been created yet.
fn open_table_opt<K, V>(
    read_txn: &ReadTransaction,
    def: TableDefinition<'_, K, V>,
) -> Result<Option<ReadOnlyTable<K, V>>, StorageError>
where
    K: redb::Key + 'static,
    V: redb::Value + 'static,
{
    match read_txn.open_table(def) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(StorageError::from(err)),
    }
}

fn read_meta_from_txn(read_txn: &ReadTransaction) -> Result<ChainMetadata, StorageError> {
    let Some(table) = open_table_opt(read_txn, CHAIN_META)? else {
        return Err(StorageError::NotInitialized);
    };
    let Some(guard) = table.get_owned(META_KEY)? else {
        return Err(StorageError::NotInitialized);
    };
    Ok(ChainMetadata::decode_canonical(guard.value())?)
}

fn decode_schema_version(raw: &[u8]) -> Result<u32, StorageError> {
    let bytes: [u8; 4] = raw.try_into().map_err(|_| {
        StorageError::CorruptedIndex(format!(
            "schema version entry has {} bytes, expected 4",
            raw.len()
        ))
    })?;
    let version = u32::from_le_bytes(bytes);
    if version == 0 || version > STORAGE_SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchemaVersion {
            found: version,
            supported: STORAGE_SCHEMA_VERSION,
        });
    }
    Ok(version)
}

/// Reads the on-disk schema version: the stored value, `1` for an initialized legacy database
/// without the key, or [`STORAGE_SCHEMA_VERSION`] for an empty database.
fn read_schema_version_from_txn(read_txn: &ReadTransaction) -> Result<u32, StorageError> {
    let Some(table) = open_table_opt(read_txn, CHAIN_META)? else {
        return Ok(STORAGE_SCHEMA_VERSION);
    };
    if let Some(guard) = table.get_owned(SCHEMA_VERSION_KEY)? {
        return decode_schema_version(guard.value());
    }
    if table.get_owned(META_KEY)?.is_some() {
        Ok(1)
    } else {
        Ok(STORAGE_SCHEMA_VERSION)
    }
}

fn read_block_by_height_from_txn(
    read_txn: &ReadTransaction,
    height: u64,
) -> Result<Option<Block>, StorageError> {
    let Some(table) = open_table_opt(read_txn, BLOCKS_BY_HEIGHT)? else {
        return Ok(None);
    };
    let Some(guard) = table.get_owned(height)? else {
        return Ok(None);
    };
    Ok(Some(Block::decode_canonical(guard.value())?))
}

fn read_staking_state_from_txn(read_txn: &ReadTransaction) -> Result<StakingState, StorageError> {
    let config = if let Some(table) = open_table_opt(read_txn, CHAIN_META)? {
        if let Some(guard) = table.get_owned(STAKING_CONFIG_KEY)? {
            decode_staking_config_canonical(guard.value())?
        } else {
            StakingConfig::default()
        }
    } else {
        StakingConfig::default()
    };

    let mut validators = BTreeMap::new();
    if let Some(table) = open_table_opt(read_txn, STAKING_VALIDATORS)? {
        for entry in table.iter()? {
            let (k, v) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid address key in staking_validators table: {e}"
                ))
            })?;
            let validator = decode_validator_stake_canonical(v.value())?;
            if validator.address != addr {
                return Err(StorageError::CorruptedIndex(format!(
                    "staking_validators key mismatch: key {addr}, record {}",
                    validator.address
                )));
            }
            validators.insert(addr, validator);
        }
    }

    let mut unbondings = Vec::new();
    if let Some(table) = open_table_opt(read_txn, STAKING_UNBONDINGS)? {
        for entry in table.iter()? {
            let (_idx, v) = entry?;
            let unbonding = decode_unbonding_entry_canonical(v.value())?;
            unbondings.push(unbonding);
        }
    }

    let mut processed_evidence = BTreeSet::new();
    if let Some(table) = open_table_opt(read_txn, STAKING_EVIDENCE)? {
        for entry in table.iter()? {
            let (k, v) = entry?;
            let evidence_hash = Hash384::try_from_slice(k.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid evidence hash key in staking_evidence table: {e}"
                ))
            })?;
            if v.value() != 1u8 {
                return Err(StorageError::CorruptedIndex(format!(
                    "invalid marker byte {} in staking_evidence for {evidence_hash}",
                    v.value()
                )));
            }
            processed_evidence.insert(evidence_hash);
        }
    }

    Ok(StakingState {
        config,
        validators,
        unbondings,
        processed_evidence,
    })
}

fn read_world_state_from_txn(
    read_txn: &ReadTransaction,
    meta: &ChainMetadata,
) -> Result<WorldState, StorageError> {
    let mut accounts = BTreeMap::new();
    if let Some(table) = open_table_opt(read_txn, ACCOUNTS)? {
        for entry in table.iter()? {
            let (k, v) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!("invalid address key in accounts table: {e}"))
            })?;
            let acct = AccountState::decode_canonical(v.value())?;
            if !acct.is_empty() {
                accounts.insert(addr, acct);
            }
        }
    }

    let mut vesting_schedules = BTreeMap::new();
    if let Some(table) = open_table_opt(read_txn, VESTING_SCHEDULES)? {
        for entry in table.iter()? {
            let (k, v) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid beneficiary key in vesting_schedules table: {e}"
                ))
            })?;
            let schedule = VestingSchedule::decode_canonical(v.value())?;
            if schedule.beneficiary != addr {
                return Err(StorageError::CorruptedIndex(format!(
                    "vesting_schedules key mismatch: key {addr}, record {}",
                    schedule.beneficiary
                )));
            }
            vesting_schedules.insert(addr, schedule);
        }
    }

    let mut hybrid_vaults = BTreeMap::new();
    if let Some(table) = open_table_opt(read_txn, HYBRID_VAULTS)? {
        for entry in table.iter()? {
            let (k, v) = entry?;
            let vault_id = Hash384::try_from_slice(k.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid vault_id key in hybrid_vaults table: {e}"
                ))
            })?;
            let vault = HybridVault::decode_canonical(v.value())?;
            if vault.vault_id != vault_id {
                return Err(StorageError::CorruptedIndex(format!(
                    "hybrid_vaults key mismatch: key {vault_id}, record {}",
                    vault.vault_id
                )));
            }
            hybrid_vaults.insert(vault_id, vault);
        }
    }

    let staking = read_staking_state_from_txn(read_txn)?;

    Ok(WorldState {
        accounts,
        genesis_supply: meta.genesis_supply,
        total_burned: meta.total_burned,
        vesting_schedules,
        hybrid_vaults,
        staking,
    })
}

/// Atomically synchronizes all world state tables (`ACCOUNTS`, `VESTING_SCHEDULES`,
/// `HYBRID_VAULTS`, `STAKING_VALIDATORS`, `STAKING_UNBONDINGS`, `STAKING_EVIDENCE`, and
/// `CHAIN_META["staking_config"]`) within the caller's open `WriteTransaction`.
fn write_world_state_to_txn(
    write_txn: &WriteTransaction,
    meta_table: &mut Table<'_, &str, &[u8]>,
    state: &WorldState,
    is_genesis: bool,
) -> Result<(), StorageError> {
    // 1. Persist canonical StakingConfig into CHAIN_META.
    let staking_cfg_bytes = encode_staking_config_canonical(&state.staking.config)?;
    meta_table.insert(STAKING_CONFIG_KEY, staking_cfg_bytes.as_slice())?;

    // 2. Synchronize ACCOUNTS so removed or emptied accounts never linger on disk.
    let mut accounts_table = write_txn.open_table(ACCOUNTS)?;
    let stale_account_keys: Vec<[u8; ADDRESS_RAW_LEN]> = {
        let mut stale = Vec::new();
        for entry in accounts_table.iter()? {
            let (k, _) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!("invalid address key in accounts table: {e}"))
            })?;
            let keep = state
                .accounts
                .get(&addr)
                .is_some_and(|acct| !acct.is_empty());
            if !keep {
                stale.push(*addr.as_bytes());
            }
        }
        stale
    };
    for key in &stale_account_keys {
        accounts_table.remove(key.as_slice())?;
    }
    for (addr, acct) in &state.accounts {
        if acct.is_empty() {
            accounts_table.remove(addr.as_bytes().as_slice())?;
        } else {
            if addr.is_zero() {
                if is_genesis {
                    return Err(CoreError::InvalidGenesis(
                        "genesis state cannot contain zero address account".into(),
                    )
                    .into());
                }
                return Err(StorageError::CorruptedIndex(
                    "cannot persist zero address in accounts table".into(),
                ));
            }
            let encoded_acct = acct.encode_canonical()?;
            accounts_table.insert(addr.as_bytes().as_slice(), encoded_acct.as_slice())?;
        }
    }

    // 3. Synchronize VESTING_SCHEDULES.
    let mut vesting_table = write_txn.open_table(VESTING_SCHEDULES)?;
    let stale_vesting_keys: Vec<[u8; ADDRESS_RAW_LEN]> = {
        let mut stale = Vec::new();
        for entry in vesting_table.iter()? {
            let (k, _) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid beneficiary key in vesting_schedules table: {e}"
                ))
            })?;
            if !state.vesting_schedules.contains_key(&addr) {
                stale.push(*addr.as_bytes());
            }
        }
        stale
    };
    for key in &stale_vesting_keys {
        vesting_table.remove(key.as_slice())?;
    }
    for (addr, schedule) in &state.vesting_schedules {
        if schedule.beneficiary != *addr {
            return Err(StorageError::CorruptedIndex(format!(
                "vesting schedule key mismatch: map key {addr}, beneficiary {}",
                schedule.beneficiary
            )));
        }
        let encoded = schedule.encode_canonical()?;
        vesting_table.insert(addr.as_bytes().as_slice(), encoded.as_slice())?;
    }

    // 4. Synchronize HYBRID_VAULTS.
    let mut vaults_table = write_txn.open_table(HYBRID_VAULTS)?;
    let stale_vault_keys: Vec<[u8; 48]> = {
        let mut stale = Vec::new();
        for entry in vaults_table.iter()? {
            let (k, _) = entry?;
            let id = Hash384::try_from_slice(k.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid vault_id key in hybrid_vaults table: {e}"
                ))
            })?;
            if !state.hybrid_vaults.contains_key(&id) {
                stale.push(*id.as_bytes());
            }
        }
        stale
    };
    for key in &stale_vault_keys {
        vaults_table.remove(key.as_slice())?;
    }
    for (vault_id, vault) in &state.hybrid_vaults {
        if vault.vault_id != *vault_id {
            return Err(StorageError::CorruptedIndex(format!(
                "hybrid vault key mismatch: map key {vault_id}, vault_id {}",
                vault.vault_id
            )));
        }
        let encoded = vault.encode_canonical()?;
        vaults_table.insert(vault_id.as_bytes().as_slice(), encoded.as_slice())?;
    }

    // 5. Synchronize STAKING_VALIDATORS.
    let mut validators_table = write_txn.open_table(STAKING_VALIDATORS)?;
    let stale_validator_keys: Vec<[u8; ADDRESS_RAW_LEN]> = {
        let mut stale = Vec::new();
        for entry in validators_table.iter()? {
            let (k, _) = entry?;
            let addr = Address::try_from_slice(k.value(), false).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid address key in staking_validators table: {e}"
                ))
            })?;
            if !state.staking.validators.contains_key(&addr) {
                stale.push(*addr.as_bytes());
            }
        }
        stale
    };
    for key in &stale_validator_keys {
        validators_table.remove(key.as_slice())?;
    }
    for (addr, validator) in &state.staking.validators {
        if validator.address != *addr {
            return Err(StorageError::CorruptedIndex(format!(
                "staking validator key mismatch: map key {addr}, validator {}",
                validator.address
            )));
        }
        let encoded = encode_validator_stake_canonical(validator)?;
        validators_table.insert(addr.as_bytes().as_slice(), encoded.as_slice())?;
    }

    // 6. Synchronize STAKING_UNBONDINGS (dense 0..len u64 indices preserving Vec order).
    let mut unbondings_table = write_txn.open_table(STAKING_UNBONDINGS)?;
    let new_len = state.staking.unbondings.len() as u64;
    let stale_unbonding_indices: Vec<u64> = {
        let mut stale = Vec::new();
        for entry in unbondings_table.iter()? {
            let (k, _) = entry?;
            let idx = k.value();
            if idx >= new_len {
                stale.push(idx);
            }
        }
        stale
    };
    for idx in stale_unbonding_indices {
        unbondings_table.remove(idx)?;
    }
    for (idx, entry) in state.staking.unbondings.iter().enumerate() {
        let encoded = encode_unbonding_entry_canonical(entry)?;
        unbondings_table.insert(idx as u64, encoded.as_slice())?;
    }

    // 7. Synchronize STAKING_EVIDENCE.
    let mut evidence_table = write_txn.open_table(STAKING_EVIDENCE)?;
    let stale_evidence_keys: Vec<[u8; 48]> = {
        let mut stale = Vec::new();
        for entry in evidence_table.iter()? {
            let (k, _) = entry?;
            let hash = Hash384::try_from_slice(k.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid hash key in staking_evidence table: {e}"
                ))
            })?;
            if !state.staking.processed_evidence.contains(&hash) {
                stale.push(*hash.as_bytes());
            }
        }
        stale
    };
    for key in &stale_evidence_keys {
        evidence_table.remove(key.as_slice())?;
    }
    for evidence_hash in &state.staking.processed_evidence {
        evidence_table.insert(evidence_hash.as_bytes().as_slice(), 1u8)?;
    }

    Ok(())
}

/// Embedded ACID ledger store backed by `redb` 5.0.1.
pub struct RedbLedgerStore {
    db: Database,
    path: PathBuf,
}

impl fmt::Debug for RedbLedgerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbLedgerStore")
            .field("path", &self.path)
            .finish()
    }
}

impl RedbLedgerStore {
    /// Opens an existing `redb` database at `path` or creates a new one (creating parent directories
    /// automatically if necessary).
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .create(&path)?;
        let store = Self { db, path };
        store.schema_version()?;
        store.migrate_legacy_block_qcs()?;
        Ok(store)
    }

    /// Opens an existing `redb` database at `path` without creating a new file.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .open(&path)?;
        let store = Self { db, path };
        store.schema_version()?;
        store.migrate_legacy_block_qcs()?;
        Ok(store)
    }

    /// One-time migration for databases written by v0.2.0-testnet, which kept quorum certificates
    /// in a separate `block_qcs` table written after (not with) the block. Each well-formed entry
    /// whose block is stored is copied into [`FINALITY_PROOFS`] (never overwriting a proof that is
    /// already there) and the legacy table is deleted, all in one write transaction, so only one
    /// QC store remains. The migrated QCs are not trusted blindly: consensus re-verifies the tip's
    /// QC against the validator set at boot, and every QC served over sync is verified by the
    /// receiving node.
    fn migrate_legacy_block_qcs(&self) -> Result<(), StorageError> {
        {
            let read_txn = self.db.begin_read()?;
            if open_table_opt(&read_txn, LEGACY_BLOCK_QCS)?.is_none() {
                return Ok(());
            }
        }
        let write_txn = self.db.begin_write()?;
        {
            let legacy = write_txn.open_table(LEGACY_BLOCK_QCS)?;
            let blocks = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut proofs = write_txn.open_table(FINALITY_PROOFS)?;
            let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
            for entry in legacy.iter()? {
                let (height, bytes) = entry?;
                entries.push((height.value(), bytes.value().to_vec()));
            }
            for (height, bytes) in entries {
                if bytes.is_empty() || bytes.len() > MAX_FINALITY_PROOF_BYTES {
                    continue;
                }
                if blocks.get(height)?.is_none() || proofs.get(height)?.is_some() {
                    continue;
                }
                proofs.insert(height, bytes.as_slice())?;
            }
        }
        write_txn.delete_table(LEGACY_BLOCK_QCS)?;
        write_txn.commit()?;
        Ok(())
    }

    /// Returns the on-disk schema version (see [`STORAGE_SCHEMA_VERSION`]), failing with
    /// [`StorageError::UnsupportedSchemaVersion`] for databases written by a newer build.
    pub fn schema_version(&self) -> Result<u32, StorageError> {
        let read_txn = self.db.begin_read()?;
        read_schema_version_from_txn(&read_txn)
    }

    /// Returns the filesystem path of the underlying `redb` database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly closes the database and surfaces any close error.
    pub fn close(self) -> Result<(), StorageError> {
        self.db.close()?;
        Ok(())
    }
}

impl LedgerStore for RedbLedgerStore {
    fn is_initialized(&self) -> Result<bool, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, CHAIN_META)? else {
            return Ok(false);
        };
        Ok(table.get_owned(META_KEY)?.is_some())
    }

    fn chain_meta(&self) -> Result<ChainMetadata, StorageError> {
        let read_txn = self.db.begin_read()?;
        read_meta_from_txn(&read_txn)
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        read_block_by_height_from_txn(&read_txn, height)
    }

    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(index_table) = open_table_opt(&read_txn, BLOCK_HASH_TO_HEIGHT)? else {
            return Ok(None);
        };
        let Some(height_guard) = index_table.get_owned(hash.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let height = height_guard.value();
        let block = read_block_by_height_from_txn(&read_txn, height)?.ok_or_else(|| {
            StorageError::CorruptedIndex(format!(
                "block hash index points to missing block at height {height}"
            ))
        })?;
        let actual_hash = block.hash()?;
        if actual_hash != *hash {
            return Err(StorageError::CorruptedIndex(format!(
                "block hash index mismatch at height {height}: indexed {hash}, actual {actual_hash}"
            )));
        }
        Ok(Some(block))
    }

    fn get_tip_block(&self) -> Result<Block, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_meta_from_txn(&read_txn)?;
        read_block_by_height_from_txn(&read_txn, meta.tip_height)?.ok_or(
            StorageError::MissingTipBlock {
                height: meta.tip_height,
            },
        )
    }

    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, TX_INDEX)? else {
            return Ok(None);
        };
        let Some(guard) = table.get_owned(tx_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        Ok(Some(TxLocation::decode_canonical(guard.value())?))
    }

    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(tx_table) = open_table_opt(&read_txn, TX_INDEX)? else {
            return Ok(None);
        };
        let Some(loc_guard) = tx_table.get_owned(tx_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let loc = TxLocation::decode_canonical(loc_guard.value())?;
        let block = read_block_by_height_from_txn(&read_txn, loc.block_height)?.ok_or_else(|| {
            StorageError::CorruptedIndex(format!(
                "tx index for {tx_id} references missing block at height {}",
                loc.block_height
            ))
        })?;
        let actual_block_hash = block.hash()?;
        if actual_block_hash != loc.block_hash {
            return Err(StorageError::CorruptedIndex(format!(
                "tx index block hash mismatch for {tx_id} at height {}: indexed {}, actual {actual_block_hash}",
                loc.block_height, loc.block_hash
            )));
        }
        let tx = block
            .transactions
            .get(loc.tx_index as usize)
            .ok_or_else(|| {
                StorageError::CorruptedIndex(format!(
                    "tx index for {tx_id} out of bounds: index {} in block height {} with {} txs",
                    loc.tx_index,
                    loc.block_height,
                    block.transactions.len()
                ))
            })?;
        let actual_tx_id = tx.tx_id()?;
        if actual_tx_id != *tx_id {
            return Err(StorageError::CorruptedIndex(format!(
                "tx index hash mismatch at height {} index {}: indexed {tx_id}, actual {actual_tx_id}",
                loc.block_height, loc.tx_index
            )));
        }
        Ok(Some((tx.clone(), loc)))
    }

    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, ACCOUNTS)? else {
            return Ok(AccountState::ZERO);
        };
        let Some(guard) = table.get_owned(addr.as_bytes().as_slice())? else {
            return Ok(AccountState::ZERO);
        };
        Ok(AccountState::decode_canonical(guard.value())?)
    }

    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, ACCOUNT_TX_HISTORY)? else {
            return Ok(Vec::new());
        };
        let mut start = [0u8; ACCOUNT_TX_KEY_LEN];
        start[..ADDRESS_RAW_LEN].copy_from_slice(addr.as_bytes());
        let mut end = [0xFFu8; ACCOUNT_TX_KEY_LEN];
        end[..ADDRESS_RAW_LEN].copy_from_slice(addr.as_bytes());

        let mut tx_ids = Vec::new();
        for entry in table.range(start.as_slice()..=end.as_slice())? {
            let (k, v) = entry?;
            let key_bytes = k.value();
            if key_bytes.len() != ACCOUNT_TX_KEY_LEN
                || &key_bytes[..ADDRESS_RAW_LEN] != addr.as_bytes()
            {
                return Err(StorageError::CorruptedIndex(format!(
                    "malformed account_tx_history key of length {}",
                    key_bytes.len()
                )));
            }
            let tx_id = Hash384::try_from_slice(v.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid tx_id in account_tx_history: {e}"
                ))
            })?;
            tx_ids.push(tx_id);
        }
        Ok(tx_ids)
    }

    fn load_world_state(&self) -> Result<WorldState, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_meta_from_txn(&read_txn)?;
        read_world_state_from_txn(&read_txn, &meta)
    }

    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError> {
        // Validate genesis block & state before acquiring a write transaction.
        if genesis_block.header.height != 0 {
            return Err(CoreError::InvalidGenesis(format!(
                "genesis block must have height 0, got {}",
                genesis_block.header.height
            ))
            .into());
        }
        if !genesis_block.header.prev_hash.is_zero() {
            return Err(CoreError::InvalidGenesis(
                "genesis block must have zero prev_hash".into(),
            )
            .into());
        }
        if !genesis_block.transactions.is_empty() || genesis_block.header.tx_count != 0 {
            return Err(CoreError::InvalidGenesis(
                "genesis block must contain zero transactions".into(),
            )
            .into());
        }
        genesis_block.header.verify_proposer_signature()?;
        genesis_state.staking.config.validate()?;

        let computed_state_root = genesis_state.state_root();
        if computed_state_root != genesis_block.header.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: 0,
                expected: genesis_block.header.state_root,
                actual: computed_state_root,
            });
        }
        genesis_state
            .verify_supply_invariant()
            .map_err(StorageError::SupplyInvariantFailed)?;

        let genesis_hash = genesis_block.hash()?;
        let block_bytes = genesis_block.encode_canonical()?;
        let meta = ChainMetadata {
            chain_id: genesis_block.header.chain_id,
            min_tx_fee,
            genesis_hash,
            genesis_supply: genesis_state.genesis_supply,
            total_burned: genesis_state.total_burned,
            tip_height: 0,
            tip_hash: genesis_hash,
        };
        let meta_bytes = meta.encode_canonical()?;

        let write_txn = self.db.begin_write()?;
        {
            let mut meta_table = write_txn.open_table(CHAIN_META)?;
            if meta_table.get(META_KEY)?.is_some() {
                return Err(StorageError::AlreadyInitialized);
            }

            let mut blocks_table = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut hash_index_table = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let _tx_index_table = write_txn.open_table(TX_INDEX)?;
            let _account_tx_table = write_txn.open_table(ACCOUNT_TX_HISTORY)?;
            let _finality_proofs_table = write_txn.open_table(FINALITY_PROOFS)?;

            meta_table.insert(META_KEY, meta_bytes.as_slice())?;
            meta_table.insert(
                SCHEMA_VERSION_KEY,
                STORAGE_SCHEMA_VERSION.to_le_bytes().as_slice(),
            )?;
            blocks_table.insert(0u64, block_bytes.as_slice())?;
            hash_index_table.insert(genesis_hash.as_bytes().as_slice(), 0u64)?;

            write_world_state_to_txn(&write_txn, &mut meta_table, genesis_state, true)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError> {
        self.commit_block_with_proof(block, new_state, None)
    }

    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError> {
        self.commit_block_with_proof(block, new_state, Some(finality_proof))
    }

    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, FINALITY_PROOFS)? else {
            return Ok(None);
        };
        Ok(table.get_owned(height)?.map(|guard| guard.value().to_vec()))
    }

    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        self.verify_integrity_impl(expected_genesis_hash)
    }

    fn list_hybrid_vaults(&self) -> Result<Vec<HybridVault>, StorageError> {
        self.list_hybrid_vaults_page(0, usize::MAX)
    }

    fn list_hybrid_vaults_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HybridVault>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, HYBRID_VAULTS)? else {
            return Ok(Vec::new());
        };
        let mut vaults = Vec::new();
        // Skipped entries are not decoded, so a page costs O(offset) key steps plus `limit` decodes.
        for entry in table.iter()?.skip(offset).take(limit) {
            let (k, v) = entry?;
            let vault_id = Hash384::try_from_slice(k.value()).map_err(|e| {
                StorageError::CorruptedIndex(format!(
                    "invalid vault_id key in hybrid_vaults table: {e}"
                ))
            })?;
            let vault = HybridVault::decode_canonical(v.value())?;
            if vault.vault_id != vault_id {
                return Err(StorageError::CorruptedIndex(format!(
                    "hybrid_vaults key mismatch: key {vault_id}, record {}",
                    vault.vault_id
                )));
            }
            vaults.push(vault);
        }
        Ok(vaults)
    }

    fn get_hybrid_vault(&self, vault_id: &Hash384) -> Result<Option<HybridVault>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, HYBRID_VAULTS)? else {
            return Ok(None);
        };
        let Some(guard) = table.get_owned(vault_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let vault = HybridVault::decode_canonical(guard.value())?;
        if vault.vault_id != *vault_id {
            return Err(StorageError::CorruptedIndex(format!(
                "hybrid_vaults key mismatch: key {vault_id}, record {}",
                vault.vault_id
            )));
        }
        Ok(Some(vault))
    }

    fn get_vesting_schedule(
        &self,
        beneficiary: &Address,
    ) -> Result<Option<VestingSchedule>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let Some(table) = open_table_opt(&read_txn, VESTING_SCHEDULES)? else {
            return Ok(None);
        };
        let Some(guard) = table.get_owned(beneficiary.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let schedule = VestingSchedule::decode_canonical(guard.value())?;
        if schedule.beneficiary != *beneficiary {
            return Err(StorageError::CorruptedIndex(format!(
                "vesting_schedules key mismatch: key {beneficiary}, record {}",
                schedule.beneficiary
            )));
        }
        Ok(Some(schedule))
    }

    fn load_staking_state(&self) -> Result<StakingState, StorageError> {
        let read_txn = self.db.begin_read()?;
        read_staking_state_from_txn(&read_txn)
    }

    fn commit_state_snapshot(
        &self,
        tip_block: &Block,
        state: &WorldState,
        meta: &ChainMetadata,
        tip_qc_bytes: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        // 1. Validate snapshot block, metadata, state root, supply invariant, and optional QC
        //    before acquiring the redb write lock.
        if tip_block.header.chain_id != meta.chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: meta.chain_id,
                actual: tip_block.header.chain_id,
            }
            .into());
        }
        if tip_block.header.height != meta.tip_height {
            return Err(CoreError::InvalidBlockHeight {
                expected: meta.tip_height,
                actual: tip_block.header.height,
            }
            .into());
        }
        if tip_block.header.tx_count as usize != tip_block.transactions.len() {
            return Err(CoreError::TxCountMismatch {
                header: tip_block.header.tx_count,
                actual: tip_block.transactions.len(),
            }
            .into());
        }
        if tip_block.header.height == 0 {
            if !tip_block.header.prev_hash.is_zero() {
                return Err(CoreError::InvalidGenesis(
                    "genesis snapshot block must have zero prev_hash".into(),
                )
                .into());
            }
            if !tip_block.transactions.is_empty() || tip_block.header.tx_count != 0 {
                return Err(CoreError::InvalidGenesis(
                    "genesis snapshot block must contain zero transactions".into(),
                )
                .into());
            }
        }
        tip_block.header.verify_proposer_signature()?;

        let computed_tx_root = compute_tx_merkle_root(&tip_block.transactions)?;
        if computed_tx_root != tip_block.header.tx_merkle_root {
            return Err(CoreError::TxMerkleRootMismatch {
                header: tip_block.header.tx_merkle_root,
                computed: computed_tx_root,
            }
            .into());
        }

        let actual_tip_hash = tip_block.hash()?;
        if actual_tip_hash != meta.tip_hash {
            return Err(StorageError::InvalidSnapshot(format!(
                "tip block hash mismatch at height {}: meta {}, actual {actual_tip_hash}",
                meta.tip_height, meta.tip_hash
            )));
        }
        if meta.tip_height == 0 && actual_tip_hash != meta.genesis_hash {
            return Err(StorageError::GenesisMismatch {
                expected: meta.genesis_hash,
                actual: actual_tip_hash,
            });
        }

        if state.genesis_supply != meta.genesis_supply {
            return Err(StorageError::SupplyInvariantFailed(
                CoreError::SupplyInvariantViolated {
                    expected: meta.genesis_supply as u128,
                    actual: state.genesis_supply as u128,
                },
            ));
        }
        if state.total_burned != meta.total_burned {
            return Err(StorageError::SupplyInvariantFailed(
                CoreError::SupplyInvariantViolated {
                    expected: meta.total_burned as u128,
                    actual: state.total_burned as u128,
                },
            ));
        }
        state.staking.config.validate()?;

        let computed_state_root = state.state_root();
        if computed_state_root != tip_block.header.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: meta.tip_height,
                expected: tip_block.header.state_root,
                actual: computed_state_root,
            });
        }
        state
            .verify_supply_invariant()
            .map_err(StorageError::SupplyInvariantFailed)?;

        if let Some(qc_bytes) = tip_qc_bytes {
            validate_qc_bytes(qc_bytes)?;
        }

        let block_bytes = tip_block.encode_canonical()?;
        let meta_bytes = meta.encode_canonical()?;

        let mut seen_tx_ids = HashSet::with_capacity(tip_block.transactions.len());
        let mut tx_records: Vec<(u32, Hash384, Address, Address, Vec<u8>)> =
            Vec::with_capacity(tip_block.transactions.len());
        for (idx, tx) in tip_block.transactions.iter().enumerate() {
            let tx_index = u32::try_from(idx)
                .map_err(|_| CoreError::Encoding("tx index exceeds u32".into()))?;
            let tx_id = tx.tx_id()?;
            if !seen_tx_ids.insert(tx_id) {
                return Err(CoreError::DuplicateTransaction(tx_id).into());
            }
            let loc = TxLocation {
                block_height: tip_block.header.height,
                tx_index,
                block_hash: actual_tip_hash,
            };
            let loc_bytes = loc.encode_canonical()?;
            tx_records.push((
                tx_index,
                tx_id,
                tx.unsigned.sender,
                tx.unsigned.recipient,
                loc_bytes,
            ));
        }

        // 2. Atomically initialize all ledger tables from the verified snapshot.
        let write_txn = self.db.begin_write()?;
        {
            let mut meta_table = write_txn.open_table(CHAIN_META)?;
            if meta_table.get(META_KEY)?.is_some() {
                return Err(StorageError::AlreadyInitialized);
            }

            let mut blocks_table = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut hash_index_table = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let mut tx_index_table = write_txn.open_table(TX_INDEX)?;
            let mut account_tx_table = write_txn.open_table(ACCOUNT_TX_HISTORY)?;
            let mut proofs_table = write_txn.open_table(FINALITY_PROOFS)?;

            meta_table.insert(META_KEY, meta_bytes.as_slice())?;
            meta_table.insert(
                SCHEMA_VERSION_KEY,
                STORAGE_SCHEMA_VERSION.to_le_bytes().as_slice(),
            )?;
            if meta.tip_height > 0 {
                let snap_height_bytes = meta.tip_height.to_le_bytes();
                meta_table.insert(SNAPSHOT_HEIGHT_KEY, snap_height_bytes.as_slice())?;
            }

            blocks_table.insert(meta.tip_height, block_bytes.as_slice())?;
            hash_index_table.insert(actual_tip_hash.as_bytes().as_slice(), meta.tip_height)?;

            for (tx_index, tx_id, sender, recipient, loc_bytes) in &tx_records {
                tx_index_table.insert(tx_id.as_bytes().as_slice(), loc_bytes.as_slice())?;

                let sender_key = encode_account_tx_key(sender, tip_block.header.height, *tx_index);
                account_tx_table.insert(sender_key.as_slice(), tx_id.as_bytes().as_slice())?;

                if recipient != sender {
                    let recipient_key =
                        encode_account_tx_key(recipient, tip_block.header.height, *tx_index);
                    account_tx_table
                        .insert(recipient_key.as_slice(), tx_id.as_bytes().as_slice())?;
                }
            }

            write_world_state_to_txn(&write_txn, &mut meta_table, state, meta.tip_height == 0)?;

            // The tip QC goes into the single finality-proof store, in the same transaction as
            // the tip block. It is re-verified against the validator set when consensus boots.
            if let Some(qc_bytes) = tip_qc_bytes {
                proofs_table.insert(meta.tip_height, qc_bytes)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }
}

impl RedbLedgerStore {
    /// Commits `block`/`new_state` and (optionally) its finality proof in ONE write transaction.
    fn commit_block_with_proof(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        if let Some(proof) = finality_proof
            && (proof.is_empty() || proof.len() > MAX_FINALITY_PROOF_BYTES)
        {
            return Err(StorageError::FinalityProofTooLarge {
                actual: proof.len(),
                max: MAX_FINALITY_PROOF_BYTES,
            });
        }
        if block.header.tx_count as usize != block.transactions.len() {
            return Err(CoreError::TxCountMismatch {
                header: block.header.tx_count,
                actual: block.transactions.len(),
            }
            .into());
        }
        new_state.staking.config.validate()?;
        let computed_state_root = new_state.state_root();
        if computed_state_root != block.header.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: block.header.height,
                expected: block.header.state_root,
                actual: computed_state_root,
            });
        }
        new_state
            .verify_supply_invariant()
            .map_err(StorageError::SupplyInvariantFailed)?;

        let block_hash = block.hash()?;
        let block_bytes = block.encode_canonical()?;

        // Precompute transaction IDs and locations before taking the write lock.
        let mut tx_records: Vec<(u32, Hash384, Address, Address, Vec<u8>)> =
            Vec::with_capacity(block.transactions.len());
        for (idx, tx) in block.transactions.iter().enumerate() {
            let tx_index = u32::try_from(idx)
                .map_err(|_| CoreError::Encoding("tx index exceeds u32".into()))?;
            let tx_id = tx.tx_id()?;
            let loc = TxLocation {
                block_height: block.header.height,
                tx_index,
                block_hash,
            };
            let loc_bytes = loc.encode_canonical()?;
            tx_records.push((
                tx_index,
                tx_id,
                tx.unsigned.sender,
                tx.unsigned.recipient,
                loc_bytes,
            ));
        }

        let write_txn = self.db.begin_write()?;
        {
            let mut meta_table = write_txn.open_table(CHAIN_META)?;
            let meta = {
                let Some(guard) = meta_table.get(META_KEY)? else {
                    return Err(StorageError::NotInitialized);
                };
                ChainMetadata::decode_canonical(guard.value())?
            };

            if block.header.chain_id != meta.chain_id {
                return Err(CoreError::ChainIdMismatch {
                    expected: meta.chain_id,
                    actual: block.header.chain_id,
                }
                .into());
            }

            let expected_height = meta
                .tip_height
                .checked_add(1)
                .ok_or(CoreError::ArithmeticOverflow)?;
            if block.header.height != expected_height {
                return Err(CoreError::InvalidBlockHeight {
                    expected: expected_height,
                    actual: block.header.height,
                }
                .into());
            }

            if block.header.prev_hash != meta.tip_hash {
                return Err(CoreError::InvalidPrevHash {
                    expected: meta.tip_hash,
                    actual: block.header.prev_hash,
                }
                .into());
            }

            if new_state.genesis_supply != meta.genesis_supply {
                return Err(StorageError::SupplyInvariantFailed(
                    CoreError::SupplyInvariantViolated {
                        expected: meta.genesis_supply as u128,
                        actual: new_state.genesis_supply as u128,
                    },
                ));
            }
            if new_state.total_burned < meta.total_burned {
                return Err(StorageError::SupplyInvariantFailed(
                    CoreError::SupplyInvariantViolated {
                        expected: meta.total_burned as u128,
                        actual: new_state.total_burned as u128,
                    },
                ));
            }

            let mut blocks_table = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut hash_index_table = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let mut tx_index_table = write_txn.open_table(TX_INDEX)?;
            let mut account_tx_table = write_txn.open_table(ACCOUNT_TX_HISTORY)?;

            blocks_table.insert(block.header.height, block_bytes.as_slice())?;
            hash_index_table.insert(block_hash.as_bytes().as_slice(), block.header.height)?;

            for (tx_index, tx_id, sender, recipient, loc_bytes) in &tx_records {
                if tx_index_table.get(tx_id.as_bytes().as_slice())?.is_some() {
                    return Err(CoreError::DuplicateTransaction(*tx_id).into());
                }
                tx_index_table.insert(tx_id.as_bytes().as_slice(), loc_bytes.as_slice())?;

                let sender_key = encode_account_tx_key(sender, block.header.height, *tx_index);
                account_tx_table.insert(sender_key.as_slice(), tx_id.as_bytes().as_slice())?;

                // Deduplicate self-transfers so each account sees a tx at most once.
                if recipient != sender {
                    let recipient_key =
                        encode_account_tx_key(recipient, block.header.height, *tx_index);
                    account_tx_table
                        .insert(recipient_key.as_slice(), tx_id.as_bytes().as_slice())?;
                }
            }

            // Atomically synchronize all extended world state tables + staking config.
            write_world_state_to_txn(&write_txn, &mut meta_table, new_state, false)?;

            let updated_meta = ChainMetadata {
                chain_id: meta.chain_id,
                min_tx_fee: meta.min_tx_fee,
                genesis_hash: meta.genesis_hash,
                genesis_supply: new_state.genesis_supply,
                total_burned: new_state.total_burned,
                tip_height: block.header.height,
                tip_hash: block_hash,
            };
            let updated_meta_bytes = updated_meta.encode_canonical()?;
            meta_table.insert(META_KEY, updated_meta_bytes.as_slice())?;

            // Upgrade v1/v2 databases in place: v2 only added the finality proof table and v3 only
            // adds the extended-state tables written just above (absent tables read as empty).
            let stored_version = match meta_table.get(SCHEMA_VERSION_KEY)? {
                Some(guard) => Some(decode_schema_version(guard.value())?),
                None => None,
            };
            if stored_version != Some(STORAGE_SCHEMA_VERSION) {
                meta_table.insert(
                    SCHEMA_VERSION_KEY,
                    STORAGE_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )?;
            }

            let mut proofs_table = write_txn.open_table(FINALITY_PROOFS)?;
            if let Some(proof) = finality_proof {
                proofs_table.insert(block.header.height, proof)?;
            } else {
                // Never leave a stale proof from a different block at this height.
                proofs_table.remove(block.header.height)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    fn verify_integrity_impl(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        let read_txn = self.db.begin_read()?;
        read_schema_version_from_txn(&read_txn)?;
        let meta = read_meta_from_txn(&read_txn)?;

        // Check whether this store was bootstrapped via a fast-sync state snapshot at height > 0.
        let snapshot_height: Option<u64> = {
            let meta_table =
                open_table_opt(&read_txn, CHAIN_META)?.ok_or(StorageError::NotInitialized)?;
            match meta_table.get_owned(SNAPSHOT_HEIGHT_KEY)? {
                Some(guard) => {
                    let bytes: [u8; 8] = guard.value().try_into().map_err(|_| {
                        StorageError::CorruptedIndex(format!(
                            "invalid snapshot_height byte length: {}",
                            guard.value().len()
                        ))
                    })?;
                    Some(u64::from_le_bytes(bytes))
                }
                None => None,
            }
        };

        let hash_index_table = open_table_opt(&read_txn, BLOCK_HASH_TO_HEIGHT)?.ok_or_else(|| {
            StorageError::CorruptedIndex("missing block_hash_to_height table".into())
        })?;

        // 1. Verify genesis block at height 0 (or fast-sync snapshot anchor if block 0 was pruned).
        let genesis_block_for_tip_zero =
            if let Some(genesis_block) = read_block_by_height_from_txn(&read_txn, 0)? {
                if genesis_block.header.height != 0 || genesis_block.header.chain_id != meta.chain_id
                {
                    return Err(StorageError::CorruptedIndex(format!(
                        "genesis block header metadata mismatch: height={}, chain_id=0x{:016x}",
                        genesis_block.header.height, genesis_block.header.chain_id
                    )));
                }
                genesis_block.header.verify_proposer_signature()?;
                let actual_genesis_hash = genesis_block.hash()?;
                if actual_genesis_hash != meta.genesis_hash {
                    return Err(StorageError::GenesisMismatch {
                        expected: meta.genesis_hash,
                        actual: actual_genesis_hash,
                    });
                }
                if let Some(expected) = expected_genesis_hash
                    && actual_genesis_hash != expected
                {
                    return Err(StorageError::GenesisMismatch {
                        expected,
                        actual: actual_genesis_hash,
                    });
                }
                match hash_index_table.get_owned(actual_genesis_hash.as_bytes().as_slice())? {
                    Some(guard) if guard.value() == 0 => {}
                    _ => {
                        return Err(StorageError::CorruptedIndex(
                            "genesis block missing or mismatched in block_hash_to_height index"
                                .into(),
                        ));
                    }
                }
                Some(genesis_block)
            } else if let Some(anchor_height) = snapshot_height {
                if anchor_height == 0 || meta.tip_height < anchor_height {
                    return Err(StorageError::CorruptedIndex(format!(
                        "invalid snapshot anchor height {anchor_height} for tip height {}",
                        meta.tip_height
                    )));
                }
                if let Some(expected) = expected_genesis_hash
                    && meta.genesis_hash != expected
                {
                    return Err(StorageError::GenesisMismatch {
                        expected,
                        actual: meta.genesis_hash,
                    });
                }
                if anchor_height < meta.tip_height {
                    let anchor_block = read_block_by_height_from_txn(&read_txn, anchor_height)?
                        .ok_or_else(|| {
                            StorageError::CorruptedIndex(format!(
                                "missing snapshot anchor block at height {anchor_height}"
                            ))
                        })?;
                    if anchor_block.header.height != anchor_height
                        || anchor_block.header.chain_id != meta.chain_id
                    {
                        return Err(StorageError::CorruptedIndex(format!(
                            "snapshot anchor header metadata mismatch at height {anchor_height}"
                        )));
                    }
                    anchor_block.header.verify_proposer_signature()?;
                    let anchor_hash = anchor_block.hash()?;
                    match hash_index_table.get_owned(anchor_hash.as_bytes().as_slice())? {
                        Some(guard) if guard.value() == anchor_height => {}
                        _ => {
                            return Err(StorageError::CorruptedIndex(format!(
                                "snapshot anchor block missing or mismatched in block_hash_to_height index at height {anchor_height}"
                            )));
                        }
                    }
                }
                None
            } else if meta.tip_height == 0 {
                return Err(StorageError::MissingTipBlock { height: 0 });
            } else {
                return Err(StorageError::CorruptedIndex(
                    "missing genesis block at height 0".into(),
                ));
            };

        // Lowest child height whose parent linkage can be checked: a store bootstrapped from a
        // fast-sync snapshot holds no blocks below its anchor, so linkage is checked down to it.
        let linkage_floor = if genesis_block_for_tip_zero.is_some() {
            1
        } else {
            snapshot_height.map_or(1, |anchor| anchor.saturating_add(1))
        };

        // 2. Verify tip block at meta.tip_height.
        let tip_block = if meta.tip_height == 0 {
            genesis_block_for_tip_zero.ok_or(StorageError::MissingTipBlock { height: 0 })?
        } else {
            read_block_by_height_from_txn(&read_txn, meta.tip_height)?.ok_or(
                StorageError::MissingTipBlock {
                    height: meta.tip_height,
                },
            )?
        };
        if tip_block.header.height != meta.tip_height || tip_block.header.chain_id != meta.chain_id
        {
            return Err(StorageError::CorruptedIndex(format!(
                "tip block header metadata mismatch at height {}",
                meta.tip_height
            )));
        }
        tip_block.header.verify_proposer_signature()?;
        let tip_prev_hash = tip_block.header.prev_hash;
        let actual_tip_hash = tip_block.hash()?;
        if actual_tip_hash != meta.tip_hash {
            return Err(StorageError::CorruptedIndex(format!(
                "tip block hash mismatch at height {}: meta {}, actual {actual_tip_hash}",
                meta.tip_height, meta.tip_hash
            )));
        }
        match hash_index_table.get_owned(actual_tip_hash.as_bytes().as_slice())? {
            Some(guard) if guard.value() == meta.tip_height => {}
            _ => {
                return Err(StorageError::CorruptedIndex(format!(
                    "tip block missing or mismatched in block_hash_to_height index at height {}",
                    meta.tip_height
                )));
            }
        }

        // 3. Re-check header linkage over the most recent INTEGRITY_LINKAGE_WINDOW blocks:
        //    every parent exists at its height, belongs to this chain, is correctly indexed, is
        //    signed by its proposer, and hashes to its child's `prev_hash` (down to the snapshot
        //    anchor for a fast-synced store).
        let window_start = meta
            .tip_height
            .saturating_sub(INTEGRITY_LINKAGE_WINDOW)
            .max(linkage_floor);
        let mut child_prev_hash = tip_prev_hash;
        for child_height in (window_start..=meta.tip_height).rev() {
            let parent_height = child_height - 1;
            let parent = read_block_by_height_from_txn(&read_txn, parent_height)?.ok_or_else(|| {
                StorageError::CorruptedIndex(format!("missing block at height {parent_height}"))
            })?;
            if parent.header.height != parent_height || parent.header.chain_id != meta.chain_id {
                return Err(StorageError::CorruptedIndex(format!(
                    "block header metadata mismatch at height {parent_height}"
                )));
            }
            let parent_hash = parent.hash()?;
            if parent_hash != child_prev_hash {
                return Err(StorageError::CorruptedIndex(format!(
                    "broken prev_hash linkage at height {child_height}: prev_hash {child_prev_hash}, \
                     stored parent at height {parent_height} hashes to {parent_hash}"
                )));
            }
            match hash_index_table.get_owned(parent_hash.as_bytes().as_slice())? {
                Some(guard) if guard.value() == parent_height => {}
                _ => {
                    return Err(StorageError::CorruptedIndex(format!(
                        "block missing or mismatched in block_hash_to_height index at height \
                         {parent_height}"
                    )));
                }
            }
            if parent_height > 0 {
                parent.header.verify_proposer_signature()?;
            }
            child_prev_hash = parent.header.prev_hash;
        }

        // 4. Reconstruct full WorldState (accounts, vesting, hybrid vaults, staking),
        //    and verify state root and global supply conservation invariant.
        let world_state = read_world_state_from_txn(&read_txn, &meta)?;
        let computed_state_root = world_state.state_root();
        if computed_state_root != tip_block.header.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: meta.tip_height,
                expected: tip_block.header.state_root,
                actual: computed_state_root,
            });
        }
        world_state
            .verify_supply_invariant()
            .map_err(StorageError::SupplyInvariantFailed)?;

        Ok(meta)
    }
}
