use crate::error::CryptoError;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// NIST FIPS 204 ML-DSA-87 exact parameter sizes.
pub const ML_DSA_87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2,592 bytes
pub const ML_DSA_87_SK_LEN: usize = ml_dsa_87::SK_LEN; // 4,896 bytes
pub const ML_DSA_87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4,627 bytes

/// Maximum FIPS 204 context string length in bytes.
pub const MAX_FIPS204_CONTEXT_LEN: usize = 255;

/// Agile signature algorithm identifier embedded in addresses, transactions, and headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-87 (NIST Security Category 5 — primary active scheme).
    MlDsa87 = 0x01,
    /// Reserved NIST FIPS 205 SLH-DSA-SHA2-256s secondary scheme slot (M6 optional).
    SlhDsaSha2_256s = 0x02,
    /// Reserved NIST FIPS 205 SLH-DSA-SHAKE-256s secondary scheme slot (M6 optional).
    SlhDsaShake256s = 0x03,
}

impl SignatureAlgorithm {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Result<Self, CryptoError> {
        match value {
            0x01 => Ok(Self::MlDsa87),
            0x02 => Ok(Self::SlhDsaSha2_256s),
            0x03 => Ok(Self::SlhDsaShake256s),
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::MlDsa87)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87 (NIST FIPS 204)",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s (NIST FIPS 205, reserved)",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s (NIST FIPS 205, reserved)",
        }
    }

    pub fn expected_pubkey_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_PK_LEN),
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub fn expected_secret_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_SK_LEN),
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub fn expected_signature_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_SIG_LEN),
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }
}

/// Builds the 20-byte FIPS 204 context string for Eleva transactions:
/// `b"ELEVA-TX-v1:" || chain_id.to_le_bytes()`.
pub fn tx_signing_context(chain_id: u64) -> [u8; 20] {
    let mut ctx = [0u8; 20];
    ctx[..12].copy_from_slice(b"ELEVA-TX-v1:");
    ctx[12..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Builds the 21-byte FIPS 204 context string for Eleva block headers:
/// `b"ELEVA-BLK-v1:" || chain_id.to_le_bytes()`.
pub fn block_signing_context(chain_id: u64) -> [u8; 21] {
    let mut ctx = [0u8; 21];
    ctx[..13].copy_from_slice(b"ELEVA-BLK-v1:");
    ctx[13..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Builds the 22-byte FIPS 204 context string for Eleva consensus votes (M4):
/// `b"ELEVA-VOTE-v1:" || chain_id.to_le_bytes()`.
pub fn vote_signing_context(chain_id: u64) -> [u8; 22] {
    let mut ctx = [0u8; 22];
    ctx[..14].copy_from_slice(b"ELEVA-VOTE-v1:");
    ctx[14..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Validated post-quantum public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Validates length and FIPS 204 encoding before constructing a `PublicKey`.
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let expected = alg.expected_pubkey_len()?;
        if bytes.len() != expected {
            return Err(CryptoError::InvalidPublicKeyLength {
                expected,
                actual: bytes.len(),
            });
        }
        match alg {
            SignatureAlgorithm::MlDsa87 => {
                let arr: [u8; ML_DSA_87_PK_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyLength {
                        expected: ML_DSA_87_PK_LEN,
                        actual: bytes.len(),
                    })?;
                let _parsed = ml_dsa_87::PublicKey::try_from_bytes(arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                Ok(Self { alg, bytes })
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Verifies `signature` over `message` under FIPS 204 domain-separation `context`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if self.alg != signature.alg {
            return Err(CryptoError::AlgorithmMismatch {
                expected: self.alg.to_u8(),
                actual: signature.alg.to_u8(),
            });
        }
        if context.len() > MAX_FIPS204_CONTEXT_LEN {
            return Err(CryptoError::ContextTooLong(context.len()));
        }
        match self.alg {
            SignatureAlgorithm::MlDsa87 => {
                let pk_arr: [u8; ML_DSA_87_PK_LEN] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                let sig_arr: [u8; ML_DSA_87_SIG_LEN] = signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignatureLength {
                        expected: ML_DSA_87_SIG_LEN,
                        actual: signature.bytes.len(),
                    })?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                if pk.verify(message, &sig_arr, context) {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey {{ alg: {:?}, len: {}, prefix: {}.. }}",
            self.alg,
            self.bytes.len(),
            hex::encode(&self.bytes[..self.bytes.len().min(8)])
        )
    }
}

/// Post-quantum digital signature.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let expected = alg.expected_signature_len()?;
        if bytes.len() != expected {
            return Err(CryptoError::InvalidSignatureLength {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self { alg, bytes })
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature {{ alg: {:?}, len: {}, prefix: {}.. }}",
            self.alg,
            self.bytes.len(),
            hex::encode(&self.bytes[..self.bytes.len().min(8)])
        )
    }
}

/// Post-quantum secret signing key wrapper with automatic zeroization on drop and redacted `Debug`.
#[derive(Clone)]
pub struct SecretKey {
    alg: SignatureAlgorithm,
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretKey {
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let expected = alg.expected_secret_len()?;
        let actual = bytes.len();
        if actual != expected {
            let mut wipe = Zeroizing::new(bytes);
            wipe.clear();
            return Err(CryptoError::InvalidSecretKeyLength { expected, actual });
        }
        let zbytes = Zeroizing::new(bytes);
        match alg {
            SignatureAlgorithm::MlDsa87 => {
                let mut arr = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let _sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
                Ok(Self { alg, bytes: zbytes })
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// Access secret key bytes (callers must never log or transmit).
    pub(crate) fn expose_secret_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey {{ alg: {:?}, bytes: <REDACTED> }}", self.alg)
    }
}

/// Post-quantum keypair (`PublicKey` + zeroizing `SecretKey`).
#[derive(Clone)]
pub struct KeyPair {
    public: PublicKey,
    secret: SecretKey,
}

impl KeyPair {
    /// Generates a fresh post-quantum keypair from 32 bytes of OS CSPRNG entropy.
    pub fn generate(alg: SignatureAlgorithm) -> Result<Self, CryptoError> {
        let mut xi = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *xi).map_err(|_| CryptoError::RngFailure)?;
        Self::from_seed(alg, &xi)
    }

    /// Deterministically derives a keypair from a 32-byte FIPS 204 seed `xi`.
    pub fn from_seed(alg: SignatureAlgorithm, xi: &[u8; 32]) -> Result<Self, CryptoError> {
        match alg {
            SignatureAlgorithm::MlDsa87 => {
                let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(xi);
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_arr = Zeroizing::new(sk.into_bytes());
                let sk_bytes = Zeroizing::new(sk_arr.to_vec());
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk_bytes,
                    },
                    secret: SecretKey {
                        alg,
                        bytes: sk_bytes,
                    },
                })
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    /// Reconstructs a `KeyPair` from raw serialized secret key bytes, recovering the matching public key.
    pub fn from_secret_bytes(
        alg: SignatureAlgorithm,
        sk_bytes: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let expected = alg.expected_secret_len()?;
        let actual = sk_bytes.len();
        if actual != expected {
            let _wipe = Zeroizing::new(sk_bytes);
            return Err(CryptoError::InvalidSecretKeyLength { expected, actual });
        }
        let zbytes = Zeroizing::new(sk_bytes);
        match alg {
            SignatureAlgorithm::MlDsa87 => {
                let mut arr = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
                let pk = sk.get_public_key();
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk.into_bytes().to_vec(),
                    },
                    secret: SecretKey {
                        alg,
                        bytes: zbytes,
                    },
                })
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.public.alg
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub(crate) fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Signs `message` using hedged FIPS 204 signing (fresh 32-byte OS CSPRNG randomness)
    /// and explicit FIPS 204 domain-separation `context`.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *rnd).map_err(|_| CryptoError::RngFailure)?;
        self.sign_with_rnd(&rnd, message, context)
    }

    /// Signs `message` deterministically (`rnd = [0u8; 32]`, FIPS 204 deterministic variant).
    /// Useful for reproducible test vectors; prefer [`KeyPair::sign`] (hedged) for production/wallet signing.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, CryptoError> {
        let zero_rnd = [0u8; 32];
        self.sign_with_rnd(&zero_rnd, message, context)
    }

    /// Signs `message` with an explicit 32-byte `rnd` seed (used for NIST ACVP verification).
    pub fn sign_with_rnd(
        &self,
        rnd: &[u8; 32],
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, CryptoError> {
        if context.len() > MAX_FIPS204_CONTEXT_LEN {
            return Err(CryptoError::ContextTooLong(context.len()));
        }
        match self.public.alg {
            SignatureAlgorithm::MlDsa87 => {
                let mut arr = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
                arr.copy_from_slice(self.secret.expose_secret_bytes());
                let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
                let sig = sk
                    .try_sign_with_seed(rnd, message, context)
                    .map_err(|_| CryptoError::SigningFailed)?;
                Ok(Signature {
                    alg: SignatureAlgorithm::MlDsa87,
                    bytes: sig.to_vec(),
                })
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .field("secret", &"<REDACTED>")
            .finish()
    }
}
