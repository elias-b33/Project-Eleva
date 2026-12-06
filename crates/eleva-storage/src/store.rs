use crate::error::StorageError;
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, Decoder, Encoder, HybridVault,
    MAX_SUPPLY_ATOMIC, StakingConfig, StakingState, Transaction, UnbondingEntry, ValidatorStake,
    VestingSchedule, WorldState,
};
use eleva_crypto::{ADDRESS_RAW_LEN, Address, CryptoError, Hash384, PublicKey};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Canonical schema version for persisted [`ChainMetadata`] records.
const CHAIN_META_VERSION_V1: u8 = 1;

/// Anti-DoS upper bound on canonical serialized BFT QuorumCertificate payloads. Identical to
/// [`crate::MAX_FINALITY_PROOF_BYTES`] (1 MiB): snapshots and the finality-proof store share it.
pub const MAX_QC_BYTES: usize = crate::redb_store::MAX_FINALITY_PROOF_BYTES;

/// Anti-DoS upper bound on delegator entries per validator record.
pub const MAX_DELEGATORS_PER_VALIDATOR: usize = 1_000_000;

/// Validates size bounds for opaque canonical ECBE `QuorumCertificate` bytes.
pub(crate) fn validate_qc_bytes(qc_bytes: &[u8]) -> Result<(), CoreError> {
    if qc_bytes.is_empty() {
        return Err(CoreError::Encoding(
            "quorum certificate bytes cannot be empty".into(),
        ));
    }
    if qc_bytes.len() > MAX_QC_BYTES {
        return Err(CoreError::SizeLimitExceeded {
            field: "block_qc",
            actual: qc_bytes.len(),
            max: MAX_QC_BYTES,
        });
    }
    Ok(())
}

/// Canonical ECBE encoder for [`ValidatorStake`] into an existing [`Encoder`].
///
/// Enforces non-zero addresses, exact public-key-to-address binding, supply cap bounds,
/// and exact `sum(delegators) == delegated_stake` accounting before encoding.
pub fn encode_validator_stake(
    validator: &ValidatorStake,
    enc: &mut Encoder,
) -> Result<(), CoreError> {
    if validator.address.is_zero() {
        return Err(CoreError::Crypto(CryptoError::InvalidAddress(
            "validator address cannot be zero".into(),
        )));
    }
    let alg = validator.address.algorithm()?;
    let pk = PublicKey::from_bytes(alg, validator.pubkey_bytes.clone())?;
    if Address::from_public_key(&pk) != validator.address {
        return Err(CoreError::ValidatorAddressMismatch);
    }

    let total_stake = validator.total_stake()?;
    if total_stake > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: total_stake as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }
    if validator.slashed_total > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: validator.slashed_total as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }
    if validator.delegators.len() > MAX_DELEGATORS_PER_VALIDATOR {
        return Err(CoreError::SizeLimitExceeded {
            field: "validator.delegators",
            actual: validator.delegators.len(),
            max: MAX_DELEGATORS_PER_VALIDATOR,
        });
    }

    let mut delegator_sum: u128 = 0;
    for (delegator, &amt) in &validator.delegators {
        if delegator.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "delegator address cannot be zero".into(),
            )));
        }
        delegator_sum = delegator_sum
            .checked_add(amt as u128)
            .ok_or(CoreError::ArithmeticOverflow)?;
    }
    if delegator_sum != validator.delegated_stake as u128 {
        return Err(CoreError::SupplyInvariantViolated {
            expected: validator.delegated_stake as u128,
            actual: delegator_sum,
        });
    }

    enc.write_fixed(validator.address.as_bytes());
    enc.write_bytes(&validator.pubkey_bytes)?;
    enc.write_u64(validator.self_stake);
    enc.write_u64(validator.delegated_stake);
    enc.write_u8(u8::from(validator.jailed));
    enc.write_u64(validator.slashed_total);
    let count = u32::try_from(validator.delegators.len())
        .map_err(|_| CoreError::Encoding("delegator count exceeds u32".into()))?;
    enc.write_u32(count);
    for (delegator, &amt) in &validator.delegators {
        enc.write_fixed(delegator.as_bytes());
        enc.write_u64(amt);
    }
    Ok(())
}

/// Strict bounds-checked canonical ECBE decoder for [`ValidatorStake`].
pub fn decode_validator_stake(dec: &mut Decoder<'_>) -> Result<ValidatorStake, CoreError> {
    let addr_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("validator.address")?;
    let address = Address::from_raw_bytes(addr_raw, false)?;
    let alg = address.algorithm()?;
    let expected_pk_len = alg.expected_pubkey_len()?;
    let pubkey_bytes = dec.read_bytes("validator.pubkey_bytes", expected_pk_len)?;
    let pk = PublicKey::from_bytes(alg, pubkey_bytes.clone())?;
    if Address::from_public_key(&pk) != address {
        return Err(CoreError::ValidatorAddressMismatch);
    }

    let self_stake = dec.read_u64("validator.self_stake")?;
    let delegated_stake = dec.read_u64("validator.delegated_stake")?;
    let jailed_byte = dec.read_u8("validator.jailed")?;
    let jailed = match jailed_byte {
        0 => false,
        1 => true,
        other => {
            return Err(CoreError::Encoding(format!(
                "invalid validator.jailed boolean byte: {other}"
            )));
        }
    };
    let slashed_total = dec.read_u64("validator.slashed_total")?;
    if slashed_total > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: slashed_total as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }

    let delegator_count = dec.read_u32("validator.delegators.len")? as usize;
    if delegator_count > MAX_DELEGATORS_PER_VALIDATOR {
        return Err(CoreError::SizeLimitExceeded {
            field: "validator.delegators",
            actual: delegator_count,
            max: MAX_DELEGATORS_PER_VALIDATOR,
        });
    }
    let min_bytes = delegator_count
        .checked_mul(ADDRESS_RAW_LEN + 8)
        .ok_or(CoreError::ArithmeticOverflow)?;
    if min_bytes > dec.remaining() {
        return Err(CoreError::UnexpectedEof("validator.delegators"));
    }

    let mut delegators = BTreeMap::new();
    let mut prev_delegator: Option<Address> = None;
    let mut delegator_sum: u128 = 0;
    for _ in 0..delegator_count {
        let del_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("validator.delegator.address")?;
        let del_addr = Address::from_raw_bytes(del_raw, false)?;
        if let Some(prev) = prev_delegator
            && del_addr <= prev
        {
            return Err(CoreError::Encoding(
                "validator delegators must be strictly ascending and unique".into(),
            ));
        }
        prev_delegator = Some(del_addr);
        let amt = dec.read_u64("validator.delegator.amount")?;
        delegator_sum = delegator_sum
            .checked_add(amt as u128)
            .ok_or(CoreError::ArithmeticOverflow)?;
        delegators.insert(del_addr, amt);
    }

    if delegator_sum != delegated_stake as u128 {
        return Err(CoreError::SupplyInvariantViolated {
            expected: delegated_stake as u128,
            actual: delegator_sum,
        });
    }

    let validator = ValidatorStake {
        address,
        pubkey_bytes,
        self_stake,
        delegated_stake,
        delegators,
        jailed,
        slashed_total,
    };
    let total_stake = validator.total_stake()?;
    if total_stake > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: total_stake as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }
    Ok(validator)
}

/// Encodes a [`ValidatorStake`] into standalone canonical ECBE bytes.
pub fn encode_validator_stake_canonical(validator: &ValidatorStake) -> Result<Vec<u8>, CoreError> {
    let mut enc = Encoder::new();
    encode_validator_stake(validator, &mut enc)?;
    Ok(enc.into_bytes())
}

/// Decodes a [`ValidatorStake`] from standalone canonical ECBE bytes (rejecting trailing bytes).
pub fn decode_validator_stake_canonical(bytes: &[u8]) -> Result<ValidatorStake, CoreError> {
    let mut dec = Decoder::new(bytes);
    let value = decode_validator_stake(&mut dec)?;
    dec.finish()?;
    Ok(value)
}

/// Encodes an [`UnbondingEntry`] into canonical ECBE bytes after validating non-zero addresses.
pub fn encode_unbonding_entry_canonical(entry: &UnbondingEntry) -> Result<Vec<u8>, CoreError> {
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
    entry.encode_canonical()
}

/// Decodes an [`UnbondingEntry`] from canonical ECBE bytes (rejecting trailing bytes).
pub fn decode_unbonding_entry_canonical(bytes: &[u8]) -> Result<UnbondingEntry, CoreError> {
    let entry = UnbondingEntry::decode_canonical(bytes)?;
    if entry.amount > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: entry.amount as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }
    Ok(entry)
}

/// Encodes a [`StakingConfig`] into canonical ECBE bytes.
pub fn encode_staking_config_canonical(config: &StakingConfig) -> Result<Vec<u8>, CoreError> {
    config.encode_canonical()
}

/// Decodes a [`StakingConfig`] from canonical ECBE bytes (rejecting trailing bytes).
pub fn decode_staking_config_canonical(bytes: &[u8]) -> Result<StakingConfig, CoreError> {
    StakingConfig::decode_canonical(bytes)
}

/// Authoritative chain metadata persisted atomically alongside blocks and world state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMetadata {
    pub chain_id: u64,
    pub min_tx_fee: u64,
    pub genesis_hash: Hash384,
    pub genesis_supply: u64,
    pub total_burned: u64,
    pub tip_height: u64,
    pub tip_hash: Hash384,
}

impl CanonicalCodec for ChainMetadata {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(CHAIN_META_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.min_tx_fee);
        enc.write_fixed(self.genesis_hash.as_bytes());
        enc.write_u64(self.genesis_supply);
        enc.write_u64(self.total_burned);
        enc.write_u64(self.tip_height);
        enc.write_fixed(self.tip_hash.as_bytes());
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("chain_meta.version")?;
        if version != CHAIN_META_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: CHAIN_META_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("chain_meta.chain_id")?;
        let min_tx_fee = dec.read_u64("chain_meta.min_tx_fee")?;
        let genesis_hash = Hash384(dec.read_fixed::<48>("chain_meta.genesis_hash")?);
        let genesis_supply = dec.read_u64("chain_meta.genesis_supply")?;
        let total_burned = dec.read_u64("chain_meta.total_burned")?;
        let tip_height = dec.read_u64("chain_meta.tip_height")?;
        let tip_hash = Hash384(dec.read_fixed::<48>("chain_meta.tip_hash")?);
        Ok(Self {
            chain_id,
            min_tx_fee,
            genesis_hash,
            genesis_supply,
            total_burned,
            tip_height,
            tip_hash,
        })
    }
}

/// On-disk index entry locating a committed transaction inside a finalized block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxLocation {
    pub block_height: u64,
    pub tx_index: u32,
    pub block_hash: Hash384,
}

impl CanonicalCodec for TxLocation {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u64(self.block_height);
        enc.write_u32(self.tx_index);
        enc.write_fixed(self.block_hash.as_bytes());
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let block_height = dec.read_u64("tx_location.block_height")?;
        let tx_index = dec.read_u32("tx_location.tx_index")?;
        let block_hash = Hash384(dec.read_fixed::<48>("tx_location.block_hash")?);
        Ok(Self {
            block_height,
            tx_index,
            block_hash,
        })
    }
}

/// Pluggable ACID ledger persistence trait (implemented by `redb` today, extensible to RocksDB).
pub trait LedgerStore {
    fn is_initialized(&self) -> Result<bool, StorageError>;
    fn chain_meta(&self) -> Result<ChainMetadata, StorageError>;
    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError>;
    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError>;
    fn get_tip_block(&self) -> Result<Block, StorageError>;
    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError>;
    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError>;
    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError>;
    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError>;
    fn load_world_state(&self) -> Result<WorldState, StorageError>;
    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError>;
    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError>;
    /// Commits `block` and `new_state` exactly like [`LedgerStore::commit_block`] and stores the
    /// opaque `finality_proof` (e.g. a canonical BFT quorum certificate) for the block's height
    /// in the SAME atomic write transaction, so a committed block can never lack its proof.
    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError>;
    /// Returns the finality proof stored with the block at `height`, if any.
    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError>;
    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError>;
    fn list_hybrid_vaults(&self) -> Result<Vec<HybridVault>, StorageError>;
    /// Returns at most `limit` vaults in key order, skipping the first `offset`.
    fn list_hybrid_vaults_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HybridVault>, StorageError>;
    fn get_hybrid_vault(&self, vault_id: &Hash384) -> Result<Option<HybridVault>, StorageError>;
    fn get_vesting_schedule(
        &self,
        beneficiary: &Address,
    ) -> Result<Option<VestingSchedule>, StorageError>;
    fn load_staking_state(&self) -> Result<StakingState, StorageError>;
    fn commit_state_snapshot(
        &self,
        tip_block: &Block,
        state: &WorldState,
        meta: &ChainMetadata,
        tip_qc_bytes: Option<&[u8]>,
    ) -> Result<(), StorageError>;
}

impl<S: LedgerStore + ?Sized> LedgerStore for &S {
    fn is_initialized(&self) -> Result<bool, StorageError> {
        (**self).is_initialized()
    }

    fn chain_meta(&self) -> Result<ChainMetadata, StorageError> {
        (**self).chain_meta()
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_height(height)
    }

    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_hash(hash)
    }

    fn get_tip_block(&self) -> Result<Block, StorageError> {
        (**self).get_tip_block()
    }

    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError> {
        (**self).get_tx_location(tx_id)
    }

    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        (**self).get_transaction(tx_id)
    }

    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        (**self).get_account(addr)
    }

    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError> {
        (**self).get_account_tx_ids(addr)
    }

    fn load_world_state(&self) -> Result<WorldState, StorageError> {
        (**self).load_world_state()
    }

    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError> {
        (**self).commit_genesis(genesis_block, genesis_state, min_tx_fee)
    }

    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError> {
        (**self).commit_block(block, new_state)
    }

    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError> {
        (**self).commit_finalized_block(block, new_state, finality_proof)
    }

    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError> {
        (**self).get_finality_proof(height)
    }

    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        (**self).verify_integrity(expected_genesis_hash)
    }

    fn list_hybrid_vaults(&self) -> Result<Vec<HybridVault>, StorageError> {
        (**self).list_hybrid_vaults()
    }

    fn list_hybrid_vaults_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HybridVault>, StorageError> {
        (**self).list_hybrid_vaults_page(offset, limit)
    }

    fn get_hybrid_vault(&self, vault_id: &Hash384) -> Result<Option<HybridVault>, StorageError> {
        (**self).get_hybrid_vault(vault_id)
    }

    fn get_vesting_schedule(
        &self,
        beneficiary: &Address,
    ) -> Result<Option<VestingSchedule>, StorageError> {
        (**self).get_vesting_schedule(beneficiary)
    }

    fn load_staking_state(&self) -> Result<StakingState, StorageError> {
        (**self).load_staking_state()
    }

    fn commit_state_snapshot(
        &self,
        tip_block: &Block,
        state: &WorldState,
        meta: &ChainMetadata,
        tip_qc_bytes: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        (**self).commit_state_snapshot(tip_block, state, meta, tip_qc_bytes)
    }
}

impl<S: LedgerStore + ?Sized> LedgerStore for Arc<S> {
    fn is_initialized(&self) -> Result<bool, StorageError> {
        (**self).is_initialized()
    }

    fn chain_meta(&self) -> Result<ChainMetadata, StorageError> {
        (**self).chain_meta()
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_height(height)
    }

    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_hash(hash)
    }

    fn get_tip_block(&self) -> Result<Block, StorageError> {
        (**self).get_tip_block()
    }

    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError> {
        (**self).get_tx_location(tx_id)
    }

    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        (**self).get_transaction(tx_id)
    }

    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        (**self).get_account(addr)
    }

    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError> {
        (**self).get_account_tx_ids(addr)
    }

    fn load_world_state(&self) -> Result<WorldState, StorageError> {
        (**self).load_world_state()
    }

    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError> {
        (**self).commit_genesis(genesis_block, genesis_state, min_tx_fee)
    }

    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError> {
        (**self).commit_block(block, new_state)
    }

    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError> {
        (**self).commit_finalized_block(block, new_state, finality_proof)
    }

    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError> {
        (**self).get_finality_proof(height)
    }

    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        (**self).verify_integrity(expected_genesis_hash)
    }

    fn list_hybrid_vaults(&self) -> Result<Vec<HybridVault>, StorageError> {
        (**self).list_hybrid_vaults()
    }

    fn list_hybrid_vaults_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HybridVault>, StorageError> {
        (**self).list_hybrid_vaults_page(offset, limit)
    }

    fn get_hybrid_vault(&self, vault_id: &Hash384) -> Result<Option<HybridVault>, StorageError> {
        (**self).get_hybrid_vault(vault_id)
    }

    fn get_vesting_schedule(
        &self,
        beneficiary: &Address,
    ) -> Result<Option<VestingSchedule>, StorageError> {
        (**self).get_vesting_schedule(beneficiary)
    }

    fn load_staking_state(&self) -> Result<StakingState, StorageError> {
        (**self).load_staking_state()
    }

    fn commit_state_snapshot(
        &self,
        tip_block: &Block,
        state: &WorldState,
        meta: &ChainMetadata,
        tip_qc_bytes: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        (**self).commit_state_snapshot(tip_block, state, meta, tip_qc_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eleva_core::BASE_UNITS_PER_ELV;
    use eleva_crypto::{KeyPair, SignatureAlgorithm};

    #[test]
    fn chain_metadata_canonical_roundtrip_and_strict_decode() {
        let meta = ChainMetadata {
            chain_id: 0x454C_5641_0000_0001,
            min_tx_fee: 10_000,
            genesis_hash: Hash384([0x11; 48]),
            genesis_supply: 100_000_000,
            total_burned: 250,
            tip_height: 42,
            tip_hash: Hash384([0x22; 48]),
        };
        let encoded = meta.encode_canonical().expect("encode meta");
        assert_eq!(encoded.len(), 1 + 8 + 8 + 48 + 8 + 8 + 8 + 48);
        let decoded = ChainMetadata::decode_canonical(&encoded).expect("decode meta");
        assert_eq!(decoded, meta);

        // Trailing bytes must be rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            ChainMetadata::decode_canonical(&with_trailing),
            Err(CoreError::TrailingBytes(1))
        ));

        // Unsupported version must be rejected.
        let mut wrong_ver = encoded;
        wrong_ver[0] = 99;
        assert!(matches!(
            ChainMetadata::decode_canonical(&wrong_ver),
            Err(CoreError::UnsupportedVersion {
                expected: 1,
                actual: 99
            })
        ));
    }

    #[test]
    fn tx_location_canonical_roundtrip_and_strict_decode() {
        let loc = TxLocation {
            block_height: 7,
            tx_index: 3,
            block_hash: Hash384([0xAA; 48]),
        };
        let encoded = loc.encode_canonical().expect("encode loc");
        assert_eq!(encoded.len(), 8 + 4 + 48);
        let decoded = TxLocation::decode_canonical(&encoded).expect("decode loc");
        assert_eq!(decoded, loc);

        assert!(matches!(
            TxLocation::decode_canonical(&encoded[..encoded.len() - 1]),
            Err(CoreError::UnexpectedEof(_))
        ));
    }

    #[test]
    fn staking_codecs_canonical_roundtrip_and_strict_validation() {
        let val_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x41; 32]).expect("val kp");
        let del1_kp =
            KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x42; 32]).expect("del1 kp");
        let del2_kp =
            KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x43; 32]).expect("del2 kp");

        let val_addr = Address::from_public_key(val_kp.public_key());
        let del1 = Address::from_public_key(del1_kp.public_key());
        let del2 = Address::from_public_key(del2_kp.public_key());

        let mut delegators = BTreeMap::new();
        delegators.insert(del1, 3_000 * BASE_UNITS_PER_ELV);
        delegators.insert(del2, 7_000 * BASE_UNITS_PER_ELV);

        let validator = ValidatorStake {
            address: val_addr,
            pubkey_bytes: val_kp.public_key().as_bytes().to_vec(),
            self_stake: 20_000 * BASE_UNITS_PER_ELV,
            delegated_stake: 10_000 * BASE_UNITS_PER_ELV,
            delegators,
            jailed: true,
            slashed_total: 500 * BASE_UNITS_PER_ELV,
        };

        let encoded_val = encode_validator_stake_canonical(&validator).expect("encode validator");
        let decoded_val =
            decode_validator_stake_canonical(&encoded_val).expect("decode validator");
        assert_eq!(decoded_val, validator);

        // Trailing bytes rejected.
        let mut with_trailing = encoded_val.clone();
        with_trailing.push(0xFF);
        assert!(matches!(
            decode_validator_stake_canonical(&with_trailing),
            Err(CoreError::TrailingBytes(1))
        ));

        // Invalid boolean byte for `jailed` rejected.
        let mut bad_bool = encoded_val;
        let jailed_offset = ADDRESS_RAW_LEN + 4 + val_kp.public_key().as_bytes().len() + 8 + 8;
        bad_bool[jailed_offset] = 2;
        assert!(matches!(
            decode_validator_stake_canonical(&bad_bool),
            Err(CoreError::Encoding(_))
        ));

        // UnbondingEntry canonical roundtrip.
        let unbonding = UnbondingEntry {
            delegator: del1,
            validator: val_addr,
            amount: 1_500 * BASE_UNITS_PER_ELV,
            release_height: 150,
        };
        let encoded_u = encode_unbonding_entry_canonical(&unbonding).expect("encode unbonding");
        let decoded_u = decode_unbonding_entry_canonical(&encoded_u).expect("decode unbonding");
        assert_eq!(decoded_u, unbonding);

        // StakingConfig canonical roundtrip.
        let cfg = StakingConfig {
            min_validator_stake: 5_000 * BASE_UNITS_PER_ELV,
            unbonding_blocks: 42,
            equivocation_slash_bps: 2_500,
        };
        let encoded_cfg = encode_staking_config_canonical(&cfg).expect("encode staking config");
        let decoded_cfg = decode_staking_config_canonical(&encoded_cfg).expect("decode config");
        assert_eq!(decoded_cfg, cfg);
    }
}
