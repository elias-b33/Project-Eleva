use eleva_core::CoreError;
use eleva_crypto::{CryptoError, Hash384};
use thiserror::Error;

/// Errors returned by `eleva-storage` persistence backends and integrity verification.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("redb error: {0}")]
    Redb(#[from] redb::Error),

    #[error("redb database error: {0}")]
    RedbDatabase(#[from] redb::DatabaseError),

    #[error("redb transaction error: {0}")]
    RedbTransaction(#[from] redb::TransactionError),

    #[error("redb table error: {0}")]
    RedbTable(#[from] redb::TableError),

    #[error("redb storage error: {0}")]
    RedbStorage(#[from] redb::StorageError),

    #[error("redb commit error: {0}")]
    RedbCommit(#[from] redb::CommitError),

    #[error("protocol core error: {0}")]
    Core(#[from] CoreError),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("ledger storage is already initialized")]
    AlreadyInitialized,

    #[error("ledger storage is not initialized")]
    NotInitialized,

    #[error("genesis block hash mismatch: expected {expected}, actual {actual}")]
    GenesisMismatch { expected: Hash384, actual: Hash384 },

    #[error("corrupted state root at height {height}: header {expected}, recomputed {actual}")]
    CorruptedStateRoot {
        height: u64,
        expected: Hash384,
        actual: Hash384,
    },

    #[error("supply conservation invariant failed: {0}")]
    SupplyInvariantFailed(#[source] CoreError),

    #[error("missing tip block at height {height}")]
    MissingTipBlock { height: u64 },

    #[error("corrupted ledger index: {0}")]
    CorruptedIndex(String),

    #[error(
        "unsupported ledger schema version {found} (this build supports up to {supported}); \
         the database was written by a newer or incompatible eleva build"
    )]
    UnsupportedSchemaVersion { found: u32, supported: u32 },

    #[error("finality proof of {actual} bytes exceeds the {max}-byte limit")]
    FinalityProofTooLarge { actual: usize, max: usize },

    #[error("snapshot digest mismatch: expected {expected}, actual {actual}")]
    SnapshotDigestMismatch { expected: Hash384, actual: Hash384 },

    #[error("invalid state snapshot: {0}")]
    InvalidSnapshot(String),
}
