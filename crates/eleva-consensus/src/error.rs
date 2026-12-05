use eleva_core::CoreError;
use eleva_crypto::CryptoError;
use eleva_storage::StorageError;
use thiserror::Error;

/// Errors returned by `eleva-consensus` block production, validation, and finality engines.
#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("protocol core error: {0}")]
    Core(#[from] CoreError),

    #[error("ledger storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("persisted chain config mismatch for '{field}': expected {expected}, actual {actual}")]
    ChainConfigMismatch {
        field: &'static str,
        expected: u64,
        actual: u64,
    },

    #[error("defense-in-depth block re-verification diverged: {0}")]
    VerificationDivergence(String),
}
