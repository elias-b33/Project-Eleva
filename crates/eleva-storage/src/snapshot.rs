use crate::error::StorageError;
use crate::store::{
    ChainMetadata, LedgerStore, MAX_QC_BYTES, decode_validator_stake, encode_validator_stake,
    validate_qc_bytes,
};
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, Decoder, Encoder, HybridVault,
    MAX_SUPPLY_ATOMIC, StakingConfig, StakingState, UnbondingEntry, VestingSchedule, WorldState,
    compute_tx_merkle_root,
};
use eleva_crypto::{ADDRESS_RAW_LEN, Address, CryptoError, Hash384, tagged_hash};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Current canonical ECBE schema version for [`StateSnapshot`].
pub const STATE_SNAPSHOT_VERSION_V1: u8 = 1;

/// Domain separation tag for [`StateSnapshot::snapshot_digest`] (`SHA-384`).
pub const TAG_STATE_SNAPSHOT: &str = "STATE_SNAPSHOT";

/// Maximum serialized [`StateSnapshot`] byte size accepted from disk/network (256 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;

/// Anti-DoS upper bounds on state snapshot collection cardinalities during decoding.
const MAX_SNAPSHOT_ACCOUNTS: usize = 1_000_000;
const MAX_SNAPSHOT_VESTING: usize = 1_000_000;
const MAX_SNAPSHOT_VAULTS: usize = 1_000_000;
const MAX_SNAPSHOT_VALIDATORS: usize = 100_000;
const MAX_SNAPSHOT_UNBONDINGS: usize = 1_000_000;
const MAX_SNAPSHOT_EVIDENCE: usize = 1_000_000;

/// Monotonic counter used to disambiguate sibling temporary files during atomic snapshot saves.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Self-verifying fast-sync state snapshot containing complete world state, tip block,
/// optional BFT Quorum Certificate, chain metadata, and end-to-end SHA-384 integrity digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub version: u8,
    pub meta: ChainMetadata,
    pub tip_block: Block,
    pub tip_qc_bytes: Option<Vec<u8>>,
    pub world_state: WorldState,
    pub state_root: Hash384,
    pub snapshot_digest: Hash384,
}

impl StateSnapshot {
    /// Exports a verified [`StateSnapshot`] from an initialized [`LedgerStore`].
    pub fn export<S: LedgerStore>(store: &S) -> Result<Self, StorageError> {
        let meta = store.chain_meta()?;
        let tip_block = store.get_tip_block()?;
        let world_state = store.load_world_state()?;
        let tip_qc_bytes = store.get_finality_proof(meta.tip_height)?;
        let state_root = world_state.state_root();

        let mut snapshot = Self {
            version: STATE_SNAPSHOT_VERSION_V1,
            meta,
            tip_block,
            tip_qc_bytes,
            world_state,
            state_root,
            snapshot_digest: Hash384::ZERO,
        };
        snapshot.snapshot_digest = snapshot.compute_digest()?;
        snapshot.verify()?;
        Ok(snapshot)
    }

    /// Encodes every payload field prior to [`Self::snapshot_digest`] in deterministic ECBE order.
    fn encode_payload_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        if self.version != STATE_SNAPSHOT_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: STATE_SNAPSHOT_VERSION_V1,
                actual: self.version,
            });
        }

        enc.write_u8(self.version);
        self.meta.encode_to(enc)?;
        self.tip_block.encode_to(enc)?;

        match &self.tip_qc_bytes {
            None => enc.write_u8(0),
            Some(qc_bytes) => {
                validate_qc_bytes(qc_bytes)?;
                enc.write_u8(1);
                enc.write_bytes(qc_bytes)?;
            }
        }

        // WorldState canonical encoding.
        enc.write_u64(self.world_state.genesis_supply);
        enc.write_u64(self.world_state.total_burned);

        if self.world_state.accounts.len() > MAX_SNAPSHOT_ACCOUNTS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.accounts",
                actual: self.world_state.accounts.len(),
                max: MAX_SNAPSHOT_ACCOUNTS,
            });
        }
        let account_count = u32::try_from(self.world_state.accounts.len())
            .map_err(|_| CoreError::Encoding("account count exceeds u32".into()))?;
        enc.write_u32(account_count);
        for (addr, acct) in &self.world_state.accounts {
            if addr.is_zero() {
                return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                    "zero address not permitted in state snapshot accounts".into(),
                )));
            }
            enc.write_fixed(addr.as_bytes());
            acct.encode_to(enc)?;
        }

        if self.world_state.vesting_schedules.len() > MAX_SNAPSHOT_VESTING {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.vesting_schedules",
                actual: self.world_state.vesting_schedules.len(),
                max: MAX_SNAPSHOT_VESTING,
            });
        }
        let vesting_count = u32::try_from(self.world_state.vesting_schedules.len())
            .map_err(|_| CoreError::Encoding("vesting schedule count exceeds u32".into()))?;
        enc.write_u32(vesting_count);
        for (addr, schedule) in &self.world_state.vesting_schedules {
            if schedule.beneficiary != *addr {
                return Err(CoreError::Encoding(
                    "vesting schedule map key does not match beneficiary".into(),
                ));
            }
            schedule.encode_to(enc)?;
        }

        if self.world_state.hybrid_vaults.len() > MAX_SNAPSHOT_VAULTS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.hybrid_vaults",
                actual: self.world_state.hybrid_vaults.len(),
                max: MAX_SNAPSHOT_VAULTS,
            });
        }
        let vault_count = u32::try_from(self.world_state.hybrid_vaults.len())
            .map_err(|_| CoreError::Encoding("hybrid vault count exceeds u32".into()))?;
        enc.write_u32(vault_count);
        for (vault_id, vault) in &self.world_state.hybrid_vaults {
            if vault.vault_id != *vault_id {
                return Err(CoreError::Encoding(
                    "hybrid vault map key does not match vault_id".into(),
                ));
            }
            vault.encode_to(enc)?;
        }

        // StakingState canonical encoding.
        self.world_state.staking.config.encode_to(enc)?;

        if self.world_state.staking.validators.len() > MAX_SNAPSHOT_VALIDATORS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.validators",
                actual: self.world_state.staking.validators.len(),
                max: MAX_SNAPSHOT_VALIDATORS,
            });
        }
        let val_count = u32::try_from(self.world_state.staking.validators.len())
            .map_err(|_| CoreError::Encoding("validator count exceeds u32".into()))?;
        enc.write_u32(val_count);
        for (addr, validator) in &self.world_state.staking.validators {
            if validator.address != *addr {
                return Err(CoreError::Encoding(
                    "staking validator map key does not match validator address".into(),
                ));
            }
            encode_validator_stake(validator, enc)?;
        }

        if self.world_state.staking.unbondings.len() > MAX_SNAPSHOT_UNBONDINGS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.unbondings",
                actual: self.world_state.staking.unbondings.len(),
                max: MAX_SNAPSHOT_UNBONDINGS,
            });
        }
        let unbonding_count = u32::try_from(self.world_state.staking.unbondings.len())
            .map_err(|_| CoreError::Encoding("unbonding count exceeds u32".into()))?;
        enc.write_u32(unbonding_count);
        for entry in &self.world_state.staking.unbondings {
            if entry.delegator.is_zero() || entry.validator.is_zero() {
                return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                    "unbonding entry addresses cannot be zero".into(),
                )));
            }
            if entry.amount > MAX_SUPPLY_ATOMIC {
                return Err(CoreError::SupplyCapExceeded {
                    attempted: entry.amount as u128,
                    max_supply: MAX_SUPPLY_ATOMIC,
                });
            }
            entry.encode_to(enc)?;
        }

        if self.world_state.staking.processed_evidence.len() > MAX_SNAPSHOT_EVIDENCE {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.processed_evidence",
                actual: self.world_state.staking.processed_evidence.len(),
                max: MAX_SNAPSHOT_EVIDENCE,
            });
        }
        let evidence_count = u32::try_from(self.world_state.staking.processed_evidence.len())
            .map_err(|_| CoreError::Encoding("evidence count exceeds u32".into()))?;
        enc.write_u32(evidence_count);
        for evidence_hash in &self.world_state.staking.processed_evidence {
            enc.write_fixed(evidence_hash.as_bytes());
        }

        enc.write_fixed(self.state_root.as_bytes());
        Ok(())
    }

    /// Computes the deterministic domain-separated SHA-384 digest covering every field in this
    /// snapshot prior to `snapshot_digest`.
    pub fn compute_digest(&self) -> Result<Hash384, CoreError> {
        let mut enc = Encoder::new();
        self.encode_payload_to(&mut enc)?;
        Ok(tagged_hash(TAG_STATE_SNAPSHOT, enc.as_bytes()))
    }

    /// Cryptographically and structurally verifies the entire snapshot:
    /// - Recomputes and verifies the domain-separated SHA-384 `snapshot_digest`,
    /// - Verifies `tip_block` height, chain ID, tx count, tx Merkle root, block hash, and
    ///   post-quantum `ML-DSA-87` proposer signature,
    /// - Recomputes `world_state.state_root()` and verifies equality with both `self.state_root`
    ///   and `tip_block.header.state_root`,
    /// - Verifies global monetary conservation (`world_state.verify_supply_invariant()`).
    pub fn verify(&self) -> Result<(), StorageError> {
        if self.version != STATE_SNAPSHOT_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: STATE_SNAPSHOT_VERSION_V1,
                actual: self.version,
            }
            .into());
        }

        // 1. Verify end-to-end SHA-384 snapshot digest covering every field.
        let expected_digest = self.compute_digest()?;
        if self.snapshot_digest != expected_digest {
            return Err(StorageError::SnapshotDigestMismatch {
                expected: self.snapshot_digest,
                actual: expected_digest,
            });
        }

        // 2. Verify tip_block metadata, tx Merkle root, hash, and ML-DSA-87 proposer signature.
        if self.tip_block.header.chain_id != self.meta.chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: self.meta.chain_id,
                actual: self.tip_block.header.chain_id,
            }
            .into());
        }
        if self.tip_block.header.height != self.meta.tip_height {
            return Err(CoreError::InvalidBlockHeight {
                expected: self.meta.tip_height,
                actual: self.tip_block.header.height,
            }
            .into());
        }
        if self.tip_block.header.tx_count as usize != self.tip_block.transactions.len() {
            return Err(CoreError::TxCountMismatch {
                header: self.tip_block.header.tx_count,
                actual: self.tip_block.transactions.len(),
            }
            .into());
        }
        if self.tip_block.header.height == 0 {
            if !self.tip_block.header.prev_hash.is_zero() {
                return Err(CoreError::InvalidGenesis(
                    "genesis snapshot block must have zero prev_hash".into(),
                )
                .into());
            }
            if !self.tip_block.transactions.is_empty() || self.tip_block.header.tx_count != 0 {
                return Err(CoreError::InvalidGenesis(
                    "genesis snapshot block must contain zero transactions".into(),
                )
                .into());
            }
        }

        let computed_tx_root = compute_tx_merkle_root(&self.tip_block.transactions)?;
        if computed_tx_root != self.tip_block.header.tx_merkle_root {
            return Err(CoreError::TxMerkleRootMismatch {
                header: self.tip_block.header.tx_merkle_root,
                computed: computed_tx_root,
            }
            .into());
        }

        let actual_tip_hash = self.tip_block.hash()?;
        if actual_tip_hash != self.meta.tip_hash {
            return Err(StorageError::InvalidSnapshot(format!(
                "tip block hash mismatch at height {}: meta {}, actual {actual_tip_hash}",
                self.meta.tip_height, self.meta.tip_hash
            )));
        }
        if self.meta.tip_height == 0 && actual_tip_hash != self.meta.genesis_hash {
            return Err(StorageError::GenesisMismatch {
                expected: self.meta.genesis_hash,
                actual: actual_tip_hash,
            });
        }

        self.tip_block.header.verify_proposer_signature()?;

        if let Some(qc_bytes) = &self.tip_qc_bytes {
            validate_qc_bytes(qc_bytes)?;
        }

        // 3. Verify world state consistency with metadata, state_root, and supply conservation.
        if self.world_state.genesis_supply != self.meta.genesis_supply {
            return Err(StorageError::SupplyInvariantFailed(
                CoreError::SupplyInvariantViolated {
                    expected: self.meta.genesis_supply as u128,
                    actual: self.world_state.genesis_supply as u128,
                },
            ));
        }
        if self.world_state.total_burned != self.meta.total_burned {
            return Err(StorageError::SupplyInvariantFailed(
                CoreError::SupplyInvariantViolated {
                    expected: self.meta.total_burned as u128,
                    actual: self.world_state.total_burned as u128,
                },
            ));
        }
        self.world_state.staking.config.validate()?;

        let computed_state_root = self.world_state.state_root();
        if computed_state_root != self.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: self.meta.tip_height,
                expected: self.state_root,
                actual: computed_state_root,
            });
        }
        if computed_state_root != self.tip_block.header.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: self.meta.tip_height,
                expected: self.tip_block.header.state_root,
                actual: computed_state_root,
            });
        }

        self.world_state
            .verify_supply_invariant()
            .map_err(StorageError::SupplyInvariantFailed)?;

        Ok(())
    }

    /// Verifies this snapshot, imports it atomically into an uninitialized `target_store`,
    /// and re-verifies the persisted state root immediately after commit.
    pub fn restore_into<S: LedgerStore>(
        &self,
        target_store: &S,
    ) -> Result<ChainMetadata, StorageError> {
        self.verify()?;
        target_store.commit_state_snapshot(
            &self.tip_block,
            &self.world_state,
            &self.meta,
            self.tip_qc_bytes.as_deref(),
        )?;
        let reloaded_state = target_store.load_world_state()?;
        let reloaded_root = reloaded_state.state_root();
        if reloaded_root != self.state_root {
            return Err(StorageError::CorruptedStateRoot {
                height: self.meta.tip_height,
                expected: self.state_root,
                actual: reloaded_root,
            });
        }
        Ok(self.meta.clone())
    }

    /// Verifies and atomically writes the canonical ECBE snapshot file to `path`
    /// (suitable for `elevad snapshot-export`).
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), StorageError> {
        self.verify()?;
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = self.encode_canonical()?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "state_snapshot",
                actual: bytes.len(),
                max: MAX_SNAPSHOT_BYTES,
            }
            .into());
        }

        let nonce = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot");
        let tmp_path = path.with_file_name(format!(
            ".{file_name}.tmp.{}.{nonce}",
            std::process::id()
        ));

        let write_result = (|| -> Result<(), StorageError> {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if path.exists() {
            std::fs::remove_file(path)?;
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(StorageError::from(err));
        }

        Ok(())
    }

    /// Reads and canonically decodes a [`StateSnapshot`] from `path`
    /// (suitable for `elevad snapshot-restore`; callers must run [`Self::verify`] or
    /// [`Self::restore_into`] before trusting the loaded snapshot).
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let bytes = std::fs::read(path.as_ref())?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "state_snapshot",
                actual: bytes.len(),
                max: MAX_SNAPSHOT_BYTES,
            }
            .into());
        }
        Ok(Self::decode_canonical(&bytes)?)
    }
}

impl CanonicalCodec for StateSnapshot {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        let start_len = enc.as_bytes().len();
        self.encode_payload_to(enc)?;
        enc.write_fixed(self.snapshot_digest.as_bytes());
        let written = enc.as_bytes().len().saturating_sub(start_len);
        if written > MAX_SNAPSHOT_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "state_snapshot",
                actual: written,
                max: MAX_SNAPSHOT_BYTES,
            });
        }
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let start_rem = dec.remaining();
        if start_rem > MAX_SNAPSHOT_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "state_snapshot",
                actual: start_rem,
                max: MAX_SNAPSHOT_BYTES,
            });
        }

        let version = dec.read_u8("snapshot.version")?;
        if version != STATE_SNAPSHOT_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: STATE_SNAPSHOT_VERSION_V1,
                actual: version,
            });
        }

        let meta = ChainMetadata::decode_from(dec)?;
        let tip_block = Block::decode_from(dec)?;

        let has_qc = dec.read_u8("snapshot.has_tip_qc")?;
        let tip_qc_bytes = match has_qc {
            0 => None,
            1 => {
                let bytes = dec.read_bytes("snapshot.tip_qc_bytes", MAX_QC_BYTES)?;
                validate_qc_bytes(&bytes)?;
                Some(bytes)
            }
            other => {
                return Err(CoreError::Encoding(format!(
                    "invalid snapshot.has_tip_qc flag: {other}"
                )));
            }
        };

        // Decode WorldState with strict pre-allocation bounds and canonical key ordering.
        let genesis_supply = dec.read_u64("snapshot.world_state.genesis_supply")?;
        let total_burned = dec.read_u64("snapshot.world_state.total_burned")?;

        // Accounts (34B address + 16B AccountState = 50B each).
        let account_count = dec.read_u32("snapshot.accounts.len")? as usize;
        if account_count > MAX_SNAPSHOT_ACCOUNTS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.accounts",
                actual: account_count,
                max: MAX_SNAPSHOT_ACCOUNTS,
            });
        }
        let min_acct_bytes = account_count
            .checked_mul(ADDRESS_RAW_LEN + 16)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_acct_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof("snapshot.accounts"));
        }
        let mut accounts = BTreeMap::new();
        let mut prev_acct: Option<Address> = None;
        for _ in 0..account_count {
            let addr_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("snapshot.account.address")?;
            let addr = Address::from_raw_bytes(addr_raw, false)?;
            if let Some(prev) = prev_acct
                && addr <= prev
            {
                return Err(CoreError::Encoding(
                    "snapshot accounts must be strictly ascending and unique".into(),
                ));
            }
            prev_acct = Some(addr);
            let acct = AccountState::decode_from(dec)?;
            accounts.insert(addr, acct);
        }

        // Vesting schedules (34B beneficiary + 4 * 8B = 66B each).
        let vesting_count = dec.read_u32("snapshot.vesting_schedules.len")? as usize;
        if vesting_count > MAX_SNAPSHOT_VESTING {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.vesting_schedules",
                actual: vesting_count,
                max: MAX_SNAPSHOT_VESTING,
            });
        }
        let min_vesting_bytes = vesting_count
            .checked_mul(ADDRESS_RAW_LEN + 32)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_vesting_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof("snapshot.vesting_schedules"));
        }
        let mut vesting_schedules = BTreeMap::new();
        let mut prev_vesting: Option<Address> = None;
        for _ in 0..vesting_count {
            let schedule = VestingSchedule::decode_from(dec)?;
            if let Some(prev) = prev_vesting
                && schedule.beneficiary <= prev
            {
                return Err(CoreError::Encoding(
                    "snapshot vesting schedules must be strictly ascending and unique".into(),
                ));
            }
            prev_vesting = Some(schedule.beneficiary);
            vesting_schedules.insert(schedule.beneficiary, schedule);
        }

        // Hybrid vaults (48B id + 34B primary + 34B secondary + 24B u64s = 140B each).
        let vault_count = dec.read_u32("snapshot.hybrid_vaults.len")? as usize;
        if vault_count > MAX_SNAPSHOT_VAULTS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.hybrid_vaults",
                actual: vault_count,
                max: MAX_SNAPSHOT_VAULTS,
            });
        }
        let min_vault_bytes = vault_count
            .checked_mul(48 + ADDRESS_RAW_LEN * 2 + 24)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_vault_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof("snapshot.hybrid_vaults"));
        }
        let mut hybrid_vaults = BTreeMap::new();
        let mut prev_vault: Option<Hash384> = None;
        for _ in 0..vault_count {
            let vault = HybridVault::decode_from(dec)?;
            if let Some(prev) = prev_vault
                && vault.vault_id <= prev
            {
                return Err(CoreError::Encoding(
                    "snapshot hybrid vaults must be strictly ascending and unique".into(),
                ));
            }
            prev_vault = Some(vault.vault_id);
            hybrid_vaults.insert(vault.vault_id, vault);
        }

        // Staking config + validators + unbondings + processed evidence.
        let staking_config = StakingConfig::decode_from(dec)?;

        let val_count = dec.read_u32("snapshot.staking.validators.len")? as usize;
        if val_count > MAX_SNAPSHOT_VALIDATORS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.validators",
                actual: val_count,
                max: MAX_SNAPSHOT_VALIDATORS,
            });
        }
        // Minimum possible ValidatorStake size: 34B addr + 4B pk_len + 8B + 8B + 1B + 8B + 4B = 67B.
        let min_val_bytes = val_count
            .checked_mul(ADDRESS_RAW_LEN + 33)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_val_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof("snapshot.staking.validators"));
        }
        let mut validators = BTreeMap::new();
        let mut prev_val: Option<Address> = None;
        for _ in 0..val_count {
            let validator = decode_validator_stake(dec)?;
            if let Some(prev) = prev_val
                && validator.address <= prev
            {
                return Err(CoreError::Encoding(
                    "snapshot staking validators must be strictly ascending and unique".into(),
                ));
            }
            prev_val = Some(validator.address);
            validators.insert(validator.address, validator);
        }

        // Unbondings (34B + 34B + 8B + 8B = 84B each).
        let unbonding_count = dec.read_u32("snapshot.staking.unbondings.len")? as usize;
        if unbonding_count > MAX_SNAPSHOT_UNBONDINGS {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.unbondings",
                actual: unbonding_count,
                max: MAX_SNAPSHOT_UNBONDINGS,
            });
        }
        let min_unbond_bytes = unbonding_count
            .checked_mul(ADDRESS_RAW_LEN * 2 + 16)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_unbond_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof("snapshot.staking.unbondings"));
        }
        let mut unbondings = Vec::with_capacity(unbonding_count);
        for _ in 0..unbonding_count {
            let entry = UnbondingEntry::decode_from(dec)?;
            if entry.amount > MAX_SUPPLY_ATOMIC {
                return Err(CoreError::SupplyCapExceeded {
                    attempted: entry.amount as u128,
                    max_supply: MAX_SUPPLY_ATOMIC,
                });
            }
            unbondings.push(entry);
        }

        // Processed evidence (48B each).
        let evidence_count = dec.read_u32("snapshot.staking.processed_evidence.len")? as usize;
        if evidence_count > MAX_SNAPSHOT_EVIDENCE {
            return Err(CoreError::SizeLimitExceeded {
                field: "snapshot.staking.processed_evidence",
                actual: evidence_count,
                max: MAX_SNAPSHOT_EVIDENCE,
            });
        }
        let min_ev_bytes = evidence_count
            .checked_mul(48)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if min_ev_bytes > dec.remaining() {
            return Err(CoreError::UnexpectedEof(
                "snapshot.staking.processed_evidence",
            ));
        }
        let mut processed_evidence = BTreeSet::new();
        let mut prev_ev: Option<Hash384> = None;
        for _ in 0..evidence_count {
            let ev = Hash384(dec.read_fixed::<48>("snapshot.staking.evidence_hash")?);
            if let Some(prev) = prev_ev
                && ev <= prev
            {
                return Err(CoreError::Encoding(
                    "snapshot processed evidence must be strictly ascending and unique".into(),
                ));
            }
            prev_ev = Some(ev);
            processed_evidence.insert(ev);
        }

        let state_root = Hash384(dec.read_fixed::<48>("snapshot.state_root")?);
        let snapshot_digest = Hash384(dec.read_fixed::<48>("snapshot.snapshot_digest")?);

        let consumed = start_rem.saturating_sub(dec.remaining());
        if consumed > MAX_SNAPSHOT_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "state_snapshot",
                actual: consumed,
                max: MAX_SNAPSHOT_BYTES,
            });
        }

        Ok(Self {
            version,
            meta,
            tip_block,
            tip_qc_bytes,
            world_state: WorldState {
                accounts,
                genesis_supply,
                total_burned,
                vesting_schedules,
                hybrid_vaults,
                staking: StakingState {
                    config: staking_config,
                    validators,
                    unbondings,
                    processed_evidence,
                },
            },
            state_root,
            snapshot_digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redb_store::RedbLedgerStore;
    use eleva_core::{DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig};
    use eleva_crypto::{KeyPair, Network, SignatureAlgorithm};
    use tempfile::tempdir;

    #[test]
    fn genesis_snapshot_roundtrip_strict_decode_and_restore() {
        let dir = tempdir().expect("create tempdir");
        let src_path = dir.path().join("src_genesis.redb");
        let dst_path = dir.path().join("dst_genesis.redb");

        let alice_kp =
            KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x91; 32]).expect("alice kp");
        let alice = Address::from_public_key(alice_kp.public_key());

        let genesis_cfg = GenesisConfig {
            chain_id: Network::Devnet.chain_id(),
            timestamp_ms: 1_700_000_000_000,
            min_tx_fee: DEFAULT_MIN_TX_FEE,
            allocations: vec![GenesisAllocation {
                address: alice,
                amount: 25_000_000,
                label: "alice".into(),
            }],
        };
        let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
        let genesis_hash = genesis_block.hash().expect("genesis hash");

        let src_store = RedbLedgerStore::open_or_create(&src_path).expect("open src");
        src_store
            .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
            .expect("commit genesis");

        let snap = StateSnapshot::export(&src_store).expect("export genesis snapshot");
        assert!(snap.tip_qc_bytes.is_none());
        snap.verify().expect("verify genesis snapshot");

        let encoded = snap.encode_canonical().expect("encode snapshot");
        let decoded = StateSnapshot::decode_canonical(&encoded).expect("decode snapshot");
        assert_eq!(decoded, snap);

        // Trailing bytes must be rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            StateSnapshot::decode_canonical(&with_trailing),
            Err(CoreError::TrailingBytes(1))
        ));

        // Unsupported version must be rejected.
        let mut wrong_ver = encoded.clone();
        wrong_ver[0] = 42;
        assert!(matches!(
            StateSnapshot::decode_canonical(&wrong_ver),
            Err(CoreError::UnsupportedVersion {
                expected: STATE_SNAPSHOT_VERSION_V1,
                actual: 42
            })
        ));

        // Truncated bytes must be rejected.
        assert!(matches!(
            StateSnapshot::decode_canonical(&encoded[..encoded.len() - 1]),
            Err(CoreError::UnexpectedEof(_))
        ));

        // Restore genesis snapshot into fresh store and verify full integrity (height 0).
        let dst_store = RedbLedgerStore::open_or_create(&dst_path).expect("open dst");
        let restored_meta = snap.restore_into(&dst_store).expect("restore genesis snap");
        assert_eq!(restored_meta.genesis_hash, genesis_hash);
        dst_store
            .verify_integrity(Some(genesis_hash))
            .expect("verify integrity after genesis snapshot restore");
        assert_eq!(
            dst_store.load_world_state().expect("load state"),
            genesis_state
        );
    }
}
