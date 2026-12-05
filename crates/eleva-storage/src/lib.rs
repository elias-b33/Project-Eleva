//! Project Eleva (`ELV`) — ACID Persistent Ledger Storage, Extended State & Fast-Sync Snapshots.

pub mod error;
pub mod redb_store;
pub mod snapshot;
pub mod store;

pub use error::StorageError;
pub use redb_store::{
    ACCOUNT_TX_HISTORY, ACCOUNTS, BLOCK_HASH_TO_HEIGHT, BLOCK_QCS, BLOCKS_BY_HEIGHT, CHAIN_META,
    HYBRID_VAULTS, META_KEY, RedbLedgerStore, SNAPSHOT_HEIGHT_KEY, STAKING_CONFIG_KEY,
    STAKING_EVIDENCE, STAKING_UNBONDINGS, STAKING_VALIDATORS, TX_INDEX, VESTING_SCHEDULES,
};
pub use snapshot::{
    MAX_SNAPSHOT_BYTES, STATE_SNAPSHOT_VERSION_V1, StateSnapshot, TAG_STATE_SNAPSHOT,
};
pub use store::{
    ChainMetadata, LedgerStore, MAX_DELEGATORS_PER_VALIDATOR, MAX_QC_BYTES, TxLocation,
    decode_staking_config_canonical, decode_unbonding_entry_canonical, decode_validator_stake,
    decode_validator_stake_canonical, encode_staking_config_canonical,
    encode_unbonding_entry_canonical, encode_validator_stake, encode_validator_stake_canonical,
};
