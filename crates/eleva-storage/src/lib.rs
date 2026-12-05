//! Project Eleva (`ELV`) — ACID Persistent Ledger Storage & Startup Integrity Verification.

pub mod error;
pub mod redb_store;
pub mod store;

pub use error::StorageError;
pub use redb_store::{
    ACCOUNT_TX_HISTORY, ACCOUNTS, BLOCK_HASH_TO_HEIGHT, BLOCKS_BY_HEIGHT, CHAIN_META,
    FINALITY_PROOFS, INTEGRITY_LINKAGE_WINDOW, MAX_FINALITY_PROOF_BYTES, META_KEY,
    RedbLedgerStore, SCHEMA_VERSION_KEY, STORAGE_SCHEMA_VERSION, TX_INDEX,
};
pub use store::{ChainMetadata, LedgerStore, TxLocation};
