use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{BASE_UNITS_PER_ELV, MAX_SUPPLY_ATOMIC};
use crate::error::CoreError;
use eleva_crypto::{ADDRESS_RAW_LEN, Address, Hash384, tagged_hash_parts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Basis-point denominator (10,000 bps = 100%).
pub const MAX_SLASH_BPS: u64 = 10_000;

/// Default minimum total stake required for an active Proof-of-Stake validator (10,000 ELV).
pub const DEFAULT_MIN_VALIDATOR_STAKE: u64 = 10_000 * BASE_UNITS_PER_ELV;

/// Default unbonding lock duration in blocks (100 blocks).
pub const DEFAULT_UNBONDING_BLOCKS: u64 = 100;

/// Default slashing penalty for Byzantine equivocation (2,000 bps = 20%).
pub const DEFAULT_EQUIVOCATION_SLASH_BPS: u64 = 2_000;

/// Domain separation tag for validator stake leaves in `WorldState::state_root()`.
pub const TAG_STAKING_VAL_LEAF: &str = "STAKING_VAL_LEAF";

/// Domain separation tag for pending unbonding leaves in `WorldState::state_root()`.
pub const TAG_STAKING_UNBOND_LEAF: &str = "STAKING_UNBOND_LEAF";

/// Domain separation tag for processed equivocation evidence leaves in `WorldState::state_root()`.
pub const TAG_STAKING_EVIDENCE_LEAF: &str = "STAKING_EVIDENCE_LEAF";

/// Deterministic Proof-of-Stake parameters enforced by the state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakingConfig {
    /// Minimum combined (`self_stake + delegated_stake`) atomic units required to enter the active validator set.
    pub min_validator_stake: u64,
    /// Number of blocks unstaked funds remain locked and slashable before maturing.
    pub unbonding_blocks: u64,
    /// Equivocation slashing fraction in basis points (`0..=10_000`; default `2_000` = 20%).
    pub equivocation_slash_bps: u64,
}

impl Default for StakingConfig {
    fn default() -> Self {
        Self {
            min_validator_stake: DEFAULT_MIN_VALIDATOR_STAKE,
            unbonding_blocks: DEFAULT_UNBONDING_BLOCKS,
            equivocation_slash_bps: DEFAULT_EQUIVOCATION_SLASH_BPS,
        }
    }
}

impl StakingConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.min_validator_stake == 0 {
            return Err(CoreError::InvalidStakingConfig(
                "min_validator_stake must be greater than zero".into(),
            ));
        }
        if self.min_validator_stake > MAX_SUPPLY_ATOMIC {
            return Err(CoreError::SupplyCapExceeded {
                attempted: self.min_validator_stake as u128,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        if self.equivocation_slash_bps > MAX_SLASH_BPS {
            return Err(CoreError::InvalidStakingConfig(format!(
                "equivocation_slash_bps ({}) exceeds max ({MAX_SLASH_BPS})",
                self.equivocation_slash_bps
            )));
        }
        Ok(())
    }
}

impl CanonicalCodec for StakingConfig {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        self.validate()?;
        enc.write_u64(self.min_validator_stake);
        enc.write_u64(self.unbonding_blocks);
        enc.write_u64(self.equivocation_slash_bps);
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let cfg = Self {
            min_validator_stake: dec.read_u64("staking_config.min_validator_stake")?,
            unbonding_blocks: dec.read_u64("staking_config.unbonding_blocks")?,
            equivocation_slash_bps: dec.read_u64("staking_config.equivocation_slash_bps")?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// On-chain Proof-of-Stake validator staking record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorStake {
    pub address: Address,
    pub pubkey_bytes: Vec<u8>,
    pub self_stake: u64,
    pub delegated_stake: u64,
    pub delegators: BTreeMap<Address, u64>,
    pub jailed: bool,
    pub slashed_total: u64,
}

impl ValidatorStake {
    /// Returns exact total bonded atomic units (`self_stake + delegated_stake`).
    pub fn total_stake(&self) -> Result<u64, CoreError> {
        self.self_stake
            .checked_add(self.delegated_stake)
            .ok_or(CoreError::ArithmeticOverflow)
    }

    /// Returns whole-ELV Tendermint BFT voting power (`total_stake / BASE_UNITS_PER_ELV`).
    pub fn voting_power(&self) -> Result<u64, CoreError> {
        Ok(self.total_stake()? / BASE_UNITS_PER_ELV)
    }

    /// Deterministic domain-separated SHA-384 commitment leaf for `WorldState::state_root()`.
    pub fn leaf_hash(&self) -> Hash384 {
        let pk_len = (self.pubkey_bytes.len() as u64).to_le_bytes();
        let delegator_count = (self.delegators.len() as u64).to_le_bytes();
        let mut delegators_buf = Vec::with_capacity(self.delegators.len() * (ADDRESS_RAW_LEN + 8));
        for (delegator, amt) in &self.delegators {
            delegators_buf.extend_from_slice(delegator.as_bytes());
            delegators_buf.extend_from_slice(&amt.to_le_bytes());
        }
        let jailed_byte = [u8::from(self.jailed)];
        tagged_hash_parts(
            TAG_STAKING_VAL_LEAF,
            &[
                self.address.as_bytes(),
                &pk_len,
                &self.pubkey_bytes,
                &self.self_stake.to_le_bytes(),
                &self.delegated_stake.to_le_bytes(),
                &jailed_byte,
                &self.slashed_total.to_le_bytes(),
                &delegator_count,
                &delegators_buf,
            ],
        )
    }
}

/// Pending unstaked balance locked during the unbonding period (remains slashable against
/// equivocation committed by `validator`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnbondingEntry {
    pub delegator: Address,
    pub validator: Address,
    pub amount: u64,
    pub release_height: u64,
}

impl UnbondingEntry {
    /// Deterministic domain-separated SHA-384 commitment leaf for `WorldState::state_root()`.
    pub fn leaf_hash(&self) -> Hash384 {
        tagged_hash_parts(
            TAG_STAKING_UNBOND_LEAF,
            &[
                self.delegator.as_bytes(),
                self.validator.as_bytes(),
                &self.amount.to_le_bytes(),
                &self.release_height.to_le_bytes(),
            ],
        )
    }
}

impl CanonicalCodec for UnbondingEntry {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_fixed(self.delegator.as_bytes());
        enc.write_fixed(self.validator.as_bytes());
        enc.write_u64(self.amount);
        enc.write_u64(self.release_height);
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let delegator_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("unbonding.delegator")?;
        let delegator = Address::from_raw_bytes(delegator_raw, false)?;
        let validator_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("unbonding.validator")?;
        let validator = Address::from_raw_bytes(validator_raw, false)?;
        let amount = dec.read_u64("unbonding.amount")?;
        let release_height = dec.read_u64("unbonding.release_height")?;
        Ok(Self {
            delegator,
            validator,
            amount,
            release_height,
        })
    }
}

/// Complete on-chain Proof-of-Stake staking, delegation, unbonding, and slashing state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StakingState {
    pub config: StakingConfig,
    pub validators: BTreeMap<Address, ValidatorStake>,
    pub unbondings: Vec<UnbondingEntry>,
    /// Set of processed equivocation evidence digests preventing double-slashing.
    pub processed_evidence: BTreeSet<Hash384>,
}

impl StakingState {
    /// Returns true if no validators, unbondings, or processed slashing records exist.
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
            && self.unbondings.is_empty()
            && self.processed_evidence.is_empty()
    }

    /// Computes pure integer slash amount `floor(amount * bps / 10_000)`.
    #[inline]
    pub const fn compute_slash_amount(amount: u64, bps: u64) -> u64 {
        ((amount as u128 * bps as u128) / (MAX_SLASH_BPS as u128)) as u64
    }

    /// Computes exact sum of all bonded validator stakes and pending unbonding amounts,
    /// additionally verifying per-validator `sum(delegators) == delegated_stake` accounting.
    pub fn total_staked_and_unbonding(&self) -> Result<u128, CoreError> {
        let mut sum: u128 = 0;
        for validator in self.validators.values() {
            let mut delegator_sum: u128 = 0;
            for &amt in validator.delegators.values() {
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
            let total = validator.total_stake()? as u128;
            sum = sum
                .checked_add(total)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }
        for entry in &self.unbondings {
            sum = sum
                .checked_add(entry.amount as u128)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }
        Ok(sum)
    }

    /// Appends deterministic Merkle commitment leaves for all staking state entries.
    /// Produces zero leaves when `self.is_empty()` for full backwards compatibility.
    pub fn append_state_leaves(&self, leaves: &mut Vec<Hash384>) {
        if self.is_empty() {
            return;
        }
        for validator in self.validators.values() {
            leaves.push(validator.leaf_hash());
        }
        let mut sorted_unbondings = self.unbondings.clone();
        sorted_unbondings.sort();
        for entry in &sorted_unbondings {
            leaves.push(entry.leaf_hash());
        }
        for evidence in &self.processed_evidence {
            leaves.push(tagged_hash_parts(
                TAG_STAKING_EVIDENCE_LEAF,
                &[evidence.as_bytes()],
            ));
        }
    }
}
