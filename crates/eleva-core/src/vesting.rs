use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::MAX_SUPPLY_ATOMIC;
use crate::error::CoreError;
use eleva_crypto::{ADDRESS_RAW_LEN, Address, Hash384, tagged_hash_parts};
use serde::{Deserialize, Serialize};

/// Domain separation tag for on-chain vesting schedule Merkle leaves in `WorldState::state_root()`.
pub const TAG_VESTING_LEAF: &str = "VESTING_LEAF";

/// Consensus-enforced linear vesting lock with cliff protection.
///
/// Guarantees that `beneficiary` cannot spend below `locked_amount(current_height)` at any block
/// height, eliminating insider/founder rugpull risk at the protocol state-machine layer using pure
/// deterministic integer arithmetic (zero floating point).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingSchedule {
    pub beneficiary: Address,
    /// Total atomic units subject to this vesting schedule.
    pub total_locked: u64,
    /// Block height at which linear vesting begins.
    pub start_height: u64,
    /// Block height before which zero coins are vested (`start_height <= cliff_height <= end_height`).
    pub cliff_height: u64,
    /// Block height at which 100% of `total_locked` is vested (`end_height > start_height`).
    pub end_height: u64,
}

impl VestingSchedule {
    /// Validates structural invariants of this vesting schedule.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.beneficiary.is_zero() {
            return Err(CoreError::InvalidVestingSchedule(
                "beneficiary cannot be the zero address".into(),
            ));
        }
        if self.total_locked == 0 {
            return Err(CoreError::InvalidVestingSchedule(
                "total_locked must be greater than zero".into(),
            ));
        }
        if self.total_locked > MAX_SUPPLY_ATOMIC {
            return Err(CoreError::SupplyCapExceeded {
                attempted: self.total_locked as u128,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        if self.end_height <= self.start_height {
            return Err(CoreError::InvalidVestingSchedule(format!(
                "end_height ({}) must be strictly greater than start_height ({})",
                self.end_height, self.start_height
            )));
        }
        if self.cliff_height < self.start_height || self.cliff_height > self.end_height {
            return Err(CoreError::InvalidVestingSchedule(format!(
                "cliff_height ({}) must satisfy start_height ({}) <= cliff_height <= end_height ({})",
                self.cliff_height, self.start_height, self.end_height
            )));
        }
        Ok(())
    }

    /// Computes exact vested atomic units at `current_height` using pure `u128` integer floor division.
    ///
    /// - `current_height < cliff_height` -> `0`
    /// - `current_height >= end_height` -> `total_locked`
    /// - Otherwise -> `floor(total_locked * (current_height - start_height) / (end_height - start_height))`
    pub fn vested_amount(&self, current_height: u64) -> u64 {
        if current_height < self.cliff_height {
            return 0;
        }
        if current_height >= self.end_height {
            return self.total_locked;
        }
        if self.end_height <= self.start_height {
            return self.total_locked;
        }
        let elapsed = (current_height - self.start_height) as u128;
        let duration = (self.end_height - self.start_height) as u128;
        ((self.total_locked as u128 * elapsed) / duration) as u64
    }

    /// Computes remaining unvested (locked) atomic units at `current_height`.
    pub fn locked_amount(&self, current_height: u64) -> u64 {
        self.total_locked
            .saturating_sub(self.vested_amount(current_height))
    }

    /// Deterministic domain-separated SHA-384 commitment leaf for `WorldState::state_root()`.
    pub fn leaf_hash(&self) -> Hash384 {
        tagged_hash_parts(
            TAG_VESTING_LEAF,
            &[
                self.beneficiary.as_bytes(),
                &self.total_locked.to_le_bytes(),
                &self.start_height.to_le_bytes(),
                &self.cliff_height.to_le_bytes(),
                &self.end_height.to_le_bytes(),
            ],
        )
    }
}

impl CanonicalCodec for VestingSchedule {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        self.validate()?;
        enc.write_fixed(self.beneficiary.as_bytes());
        enc.write_u64(self.total_locked);
        enc.write_u64(self.start_height);
        enc.write_u64(self.cliff_height);
        enc.write_u64(self.end_height);
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let beneficiary_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("vesting.beneficiary")?;
        let beneficiary = Address::from_raw_bytes(beneficiary_raw, false)?;
        let total_locked = dec.read_u64("vesting.total_locked")?;
        let start_height = dec.read_u64("vesting.start_height")?;
        let cliff_height = dec.read_u64("vesting.cliff_height")?;
        let end_height = dec.read_u64("vesting.end_height")?;
        let schedule = Self {
            beneficiary,
            total_locked,
            start_height,
            cliff_height,
            end_height,
        };
        schedule.validate()?;
        Ok(schedule)
    }
}
