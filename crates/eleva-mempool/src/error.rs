use eleva_core::CoreError;
use eleva_crypto::{Address, CryptoError, Hash384};
use thiserror::Error;

/// Errors returned by `eleva-mempool` admission and management operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MempoolError {
    #[error("core validation error: {0}")]
    Core(#[from] CoreError),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("transaction {0} is already present in the mempool")]
    DuplicateTransaction(Hash384),

    #[error("nonce too low for {address}: committed={committed}, got={actual}")]
    NonceTooLow {
        address: Address,
        committed: u64,
        actual: u64,
    },

    #[error("nonce gap for {address}: expected next contiguous nonce {expected}, got {actual}")]
    NonceGap {
        address: Address,
        expected: u64,
        actual: u64,
    },

    #[error("replace-by-fee rejected for nonce {nonce}: new fee {new_fee} < required minimum {min_replacement_fee}")]
    ReplacementFeeTooLow {
        nonce: u64,
        new_fee: u64,
        min_replacement_fee: u64,
    },

    #[error("sender {address} reached per-sender mempool limit ({max_per_sender})")]
    SenderQueueFull {
        address: Address,
        max_per_sender: usize,
    },

    #[error("insufficient balance for {address} across queued transactions: balance={balance}, total_required={required}")]
    InsufficientBalanceForQueue {
        address: Address,
        balance: u64,
        required: u128,
    },

    #[error("mempool is full and incoming fee {incoming_fee} is not high enough to evict lowest-fee entry ({lowest_fee})")]
    PoolFullFeeTooLow { incoming_fee: u64, lowest_fee: u64 },

    #[error("mempool byte limit ({max_bytes} B) exceeded")]
    ByteLimitExceeded { max_bytes: usize },
}
