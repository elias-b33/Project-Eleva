//! Project Eleva (`ELV`) — Core Protocol, Canonical Encoding & Deterministic State Machine.

pub mod block;
pub mod codec;
pub mod constants;
pub mod error;
pub mod execution;
pub mod genesis;
pub mod offline;
pub mod staking;
pub mod state;
pub mod transaction;
pub mod vault;
pub mod vesting;

pub use block::{Block, BlockHeader, compute_tx_merkle_root};
pub use codec::{CanonicalCodec, Decoder, Encoder};
pub use constants::{
    ASSET_NAME, ASSET_SYMBOL, BASE_UNITS_PER_ELV, DECIMALS, DEFAULT_MIN_TX_FEE, MAX_ANY_TX_BYTES,
    MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_MEMO_BYTES, MAX_SLH_DSA_TX_BYTES, MAX_SUPPLY_ATOMIC,
    MAX_SUPPLY_ELV, MAX_TX_BYTES, PROTOCOL_VERSION_V1, format_elv, max_tx_bytes_for, parse_elv,
};
pub use error::CoreError;
pub use execution::{ChainConfig, produce_block, validate_and_apply_block};
pub use genesis::{GenesisAllocation, GenesisConfig};
pub use offline::{
    SIGNED_TX_FORMAT, SignedBroadcastPackage, UNSIGNED_TX_FORMAT, UNSIGNED_VAULT_FORMAT,
    UnsignedSigningPackage, UnsignedVaultAirGapPackage, VAULT_PARTIAL_SIG_FORMAT,
    VaultPartialSignature, VaultSignerRole, WATCH_ONLY_FORMAT, WatchOnlyAccount,
    combine_vault_offline_signatures, format_sas_fingerprint,
};
pub use staking::{
    DEFAULT_EQUIVOCATION_SLASH_BPS, DEFAULT_MIN_VALIDATOR_STAKE, DEFAULT_UNBONDING_BLOCKS,
    MAX_SLASH_BPS, StakingConfig, StakingState, TAG_STAKING_EVIDENCE_LEAF, TAG_STAKING_UNBOND_LEAF,
    TAG_STAKING_VAL_LEAF, UnbondingEntry, ValidatorStake,
};
pub use state::{AccountState, WorldState};
pub use transaction::{Transaction, TxType, UnsignedTransaction};
pub use vault::{
    HybridVault, HybridVaultWithdrawal, MAX_VAULT_WITHDRAWAL_BYTES, TAG_VAULT_ID, TAG_VAULT_LEAF,
    UnsignedVaultWithdrawal, is_slh_dsa, vault_primary_context, vault_secondary_context,
};
pub use vesting::{TAG_VESTING_LEAF, VestingSchedule};
