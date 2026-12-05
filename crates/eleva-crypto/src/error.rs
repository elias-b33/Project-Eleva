use thiserror::Error;

/// Errors returned by `eleva-crypto` operations.
///
/// Security invariant: Error variants NEVER embed private keys, seeds, passphrases, or mnemonics.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unsupported or unrecognized signature algorithm id: 0x{0:02x}")]
    UnsupportedAlgorithm(u8),

    #[error("algorithm mismatch: expected {expected:?}, got {actual:?}")]
    AlgorithmMismatch { expected: u8, actual: u8 },

    #[error("invalid public key length: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength { expected: usize, actual: usize },

    #[error("invalid public key encoding")]
    InvalidPublicKeyEncoding,

    #[error("invalid secret key length: expected {expected} bytes, got {actual}")]
    InvalidSecretKeyLength { expected: usize, actual: usize },

    #[error("invalid secret key encoding")]
    InvalidSecretKeyEncoding,

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("FIPS 204 context string exceeds 255 bytes (got {0})")]
    ContextTooLong(usize),

    #[error("signature generation failed")]
    SigningFailed,

    #[error("signature verification failed")]
    VerificationFailed,

    #[error("OS CSPRNG failure")]
    RngFailure,

    #[error("invalid hash hex encoding")]
    InvalidHashHex,

    #[error("invalid hash length: expected 48 bytes, got {0}")]
    InvalidHashLength(usize),

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid mnemonic phrase")]
    InvalidMnemonic,

    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,

    #[error("keystore encryption failed")]
    KeystoreEncryptionFailed,

    #[error("keystore decryption failed (wrong password or tampered ciphertext)")]
    KeystoreDecryptionFailed,

    #[error("invalid keystore format: {0}")]
    InvalidKeystore(String),

    #[error("keystore I/O error: {0}")]
    IoError(String),
}
