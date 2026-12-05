use eleva_core::CoreError;
use eleva_crypto::{Address, CryptoError};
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

    #[error("invalid validator set: {0}")]
    InvalidValidatorSet(String),

    #[error("unknown validator address: {0}")]
    UnknownValidator(Address),

    #[error("unexpected proposer for height {height} round {round}: expected {expected}, got {actual}")]
    UnexpectedProposer {
        height: u64,
        round: u32,
        expected: Address,
        actual: Address,
    },

    #[error("invalid BFT message: {0}")]
    InvalidBftMessage(String),

    #[error("insufficient BFT quorum voting power: got {actual}, required >= {required}")]
    InsufficientQuorum { actual: u64, required: u64 },

    #[error("invalid equivocation evidence: {0}")]
    InvalidEquivocationEvidence(String),

    #[error("consensus WAL I/O error: {0}")]
    WalIo(String),

    #[error("corrupted consensus WAL: {0}")]
    CorruptedWal(String),
}
