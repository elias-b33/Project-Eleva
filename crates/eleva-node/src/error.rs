use eleva_consensus::ConsensusError;
use eleva_core::CoreError;
use eleva_crypto::CryptoError;
use eleva_storage::StorageError;
use thiserror::Error;

/// Errors returned by `eleva-node` lifecycle and execution operations.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("core protocol error: {0}")]
    Core(#[from] CoreError),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("node configuration error: {0}")]
    Config(String),
}
