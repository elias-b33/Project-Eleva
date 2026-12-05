use eleva_crypto::{Address, CryptoError, Hash384, SignatureAlgorithm};
use thiserror::Error;

/// Errors returned by `eleva-core` encoding, validation, and state execution.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("canonical encoding error: {0}")]
    Encoding(String),

    #[error("unexpected end of input while decoding {0}")]
    UnexpectedEof(&'static str),

    #[error("trailing {0} unconsumed bytes after canonical decode")]
    TrailingBytes(usize),

    #[error("field '{field}' exceeds max size: {actual} > {max}")]
    SizeLimitExceeded {
        field: &'static str,
        actual: usize,
        max: usize,
    },

    #[error("unsupported protocol version: expected {expected}, got {actual}")]
    UnsupportedVersion { expected: u8, actual: u8 },

    #[error("unsupported transaction type discriminant: 0x{0:02x}")]
    UnsupportedTxType(u8),

    #[error("invalid ELV amount string: '{0}'")]
    InvalidAmountFormat(String),

    #[error("chain_id mismatch: expected 0x{expected:016x}, got 0x{actual:016x}")]
    ChainIdMismatch { expected: u64, actual: u64 },

    #[error("transaction amount must be greater than zero")]
    ZeroAmount,

    #[error("transaction fee too low: got {actual}, minimum required {min_required}")]
    FeeTooLow { actual: u64, min_required: u64 },

    #[error("sender public key does not derive sender address")]
    SenderAddressMismatch,

    #[error("proposer public key does not derive header proposer address")]
    ProposerAddressMismatch,

    #[error("invalid nonce for {address}: expected {expected}, got {actual}")]
    InvalidNonce {
        address: Address,
        expected: u64,
        actual: u64,
    },

    #[error("insufficient balance for {address}: balance {balance}, required {required}")]
    InsufficientBalance {
        address: Address,
        balance: u64,
        required: u64,
    },

    #[error("checked integer arithmetic overflow or underflow")]
    ArithmeticOverflow,

    #[error("supply cap exceeded: attempted {attempted} > max {max_supply}")]
    SupplyCapExceeded { attempted: u128, max_supply: u64 },

    #[error("supply conservation invariant violated: expected {expected}, actual {actual}")]
    SupplyInvariantViolated { expected: u128, actual: u128 },

    #[error("invalid genesis configuration: {0}")]
    InvalidGenesis(String),

    #[error("invalid block height: expected {expected}, got {actual}")]
    InvalidBlockHeight { expected: u64, actual: u64 },

    #[error("invalid previous block hash: expected {expected}, got {actual}")]
    InvalidPrevHash { expected: Hash384, actual: Hash384 },

    #[error("block timestamp {actual} precedes parent timestamp {parent}")]
    TimestampRegression { parent: u64, actual: u64 },

    #[error("block tx_count header mismatch: header={header}, actual={actual}")]
    TxCountMismatch { header: u32, actual: usize },

    #[error("duplicate transaction ID in block: {0}")]
    DuplicateTransaction(Hash384),

    #[error("block total_fees mismatch: header={header}, computed={computed}")]
    TotalFeesMismatch { header: u64, computed: u64 },

    #[error("block tx_merkle_root mismatch: header={header}, computed={computed}")]
    TxMerkleRootMismatch { header: Hash384, computed: Hash384 },

    #[error("block state_root mismatch: header={header}, computed={computed}")]
    StateRootMismatch { header: Hash384, computed: Hash384 },

    // ---- On-Chain Vesting Locks ----
    #[error("invalid vesting schedule: {0}")]
    InvalidVestingSchedule(String),

    #[error("duplicate vesting schedule for beneficiary {0}")]
    DuplicateVestingSchedule(Address),

    #[error(
        "vesting lock prevents spend for {address}: available {available}, locked {locked}, required {required}"
    )]
    VestingLocked {
        address: Address,
        available: u64,
        locked: u64,
        required: u64,
    },

    // ---- Native Hybrid Quantum Vaults (ML-DSA-87 + SLH-DSA) ----
    #[error("invalid hybrid vault {role} signature algorithm: {alg:?}")]
    InvalidVaultAlgorithm {
        role: &'static str,
        alg: SignatureAlgorithm,
    },

    #[error("hybrid vault already exists: {0}")]
    DuplicateVault(Hash384),

    #[error("hybrid vault not found: {0}")]
    VaultNotFound(Hash384),

    #[error("hybrid vault ID mismatch: expected {expected}, got {actual}")]
    VaultIdMismatch { expected: Hash384, actual: Hash384 },

    #[error("primary ML-DSA-87 public key does not derive vault primary address")]
    VaultPrimaryAddressMismatch,

    #[error("secondary SLH-DSA public key does not derive vault secondary address")]
    VaultSecondaryAddressMismatch,

    #[error(
        "hybrid vault {vault_id} is timelocked until height {unlock_height} (current height {current_height})"
    )]
    VaultTimelocked {
        vault_id: Hash384,
        current_height: u64,
        unlock_height: u64,
    },

    #[error("invalid nonce for hybrid vault {vault_id}: expected {expected}, got {actual}")]
    InvalidVaultNonce {
        vault_id: Hash384,
        expected: u64,
        actual: u64,
    },

    #[error(
        "insufficient balance in hybrid vault {vault_id}: balance {balance}, required {required}"
    )]
    InsufficientVaultBalance {
        vault_id: Hash384,
        balance: u64,
        required: u64,
    },

    // ---- Proof-of-Stake Staking, Delegation & Slashing ----
    #[error("invalid staking configuration: {0}")]
    InvalidStakingConfig(String),

    #[error("validator public key does not derive validator address")]
    ValidatorAddressMismatch,

    #[error("validator not found: {0}")]
    ValidatorNotFound(Address),

    #[error("validator {0} is permanently jailed")]
    ValidatorJailed(Address),

    #[error(
        "insufficient stake for {staker} on validator {validator}: staked {staked}, required {required}"
    )]
    InsufficientStake {
        staker: Address,
        validator: Address,
        staked: u64,
        required: u64,
    },

    #[error("equivocation evidence already processed: {0}")]
    DuplicateEquivocationEvidence(Hash384),
}
