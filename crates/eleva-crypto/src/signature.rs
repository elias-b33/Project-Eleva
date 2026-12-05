use crate::error::CryptoError;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
#[cfg(feature = "slh-dsa")]
use fips205::{
    slh_dsa_sha2_256s, slh_dsa_shake_256s,
    traits::{
        KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer,
        Verifier as Fips205Verifier,
    },
};
#[cfg(feature = "slh-dsa")]
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
#[cfg(feature = "slh-dsa")]
use sha2::Sha384;
use std::fmt;
use zeroize::Zeroizing;

/// NIST FIPS 204 ML-DSA-87 exact parameter sizes.
pub const ML_DSA_87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2,592 bytes
pub const ML_DSA_87_SK_LEN: usize = ml_dsa_87::SK_LEN; // 4,896 bytes
pub const ML_DSA_87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4,627 bytes

/// NIST FIPS 205 SLH-DSA-SHA2-256s exact parameter sizes (Category 5, compact signatures).
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHA2_256S_PK_LEN: usize = slh_dsa_sha2_256s::PK_LEN; // 64 bytes
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHA2_256S_SK_LEN: usize = slh_dsa_sha2_256s::SK_LEN; // 128 bytes
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHA2_256S_SIG_LEN: usize = slh_dsa_sha2_256s::SIG_LEN; // 29,792 bytes

/// NIST FIPS 205 SLH-DSA-SHAKE-256s exact parameter sizes (Category 5, compact signatures).
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHAKE_256S_PK_LEN: usize = slh_dsa_shake_256s::PK_LEN; // 64 bytes
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHAKE_256S_SK_LEN: usize = slh_dsa_shake_256s::SK_LEN; // 128 bytes
#[cfg(feature = "slh-dsa")]
pub const SLH_DSA_SHAKE_256S_SIG_LEN: usize = slh_dsa_shake_256s::SIG_LEN; // 29,792 bytes

/// HKDF-SHA384 domain-separation salt for expanding 32-byte Eleva seeds into 96-byte FIPS 205 seeds.
#[cfg(feature = "slh-dsa")]
const FIPS205_SEED_SALT: &[u8] = b"ELEVA-FIPS205-SEED-v1";

/// Maximum FIPS 204 / FIPS 205 context string length in bytes.
pub const MAX_FIPS204_CONTEXT_LEN: usize = 255;

/// Agile signature algorithm identifier embedded in addresses, transactions, and headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-87 (NIST Security Category 5 — primary active scheme).
    MlDsa87 = 0x01,
    /// NIST FIPS 205 SLH-DSA-SHA2-256s secondary scheme (enabled via `--features slh-dsa`).
    SlhDsaSha2_256s = 0x02,
    /// NIST FIPS 205 SLH-DSA-SHAKE-256s secondary scheme (enabled via `--features slh-dsa`).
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
        match self {
            Self::MlDsa87 => true,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => true,
            #[cfg(not(feature = "slh-dsa"))]
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => false,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87 (NIST FIPS 204)",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s (NIST FIPS 205)",
            #[cfg(not(feature = "slh-dsa"))]
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s (NIST FIPS 205, reserved)",
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s (NIST FIPS 205)",
            #[cfg(not(feature = "slh-dsa"))]
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s (NIST FIPS 205, reserved)",
        }
    }

    pub fn expected_pubkey_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_PK_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s => Ok(SLH_DSA_SHA2_256S_PK_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => Ok(SLH_DSA_SHAKE_256S_PK_LEN),
            #[cfg(not(feature = "slh-dsa"))]
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub fn expected_secret_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_SK_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s => Ok(SLH_DSA_SHA2_256S_SK_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => Ok(SLH_DSA_SHAKE_256S_SK_LEN),
            #[cfg(not(feature = "slh-dsa"))]
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    pub fn expected_signature_len(self) -> Result<usize, CryptoError> {
        match self {
            Self::MlDsa87 => Ok(ML_DSA_87_SIG_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaSha2_256s => Ok(SLH_DSA_SHA2_256S_SIG_LEN),
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsaShake256s => Ok(SLH_DSA_SHAKE_256S_SIG_LEN),
            #[cfg(not(feature = "slh-dsa"))]
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }
}

/// Deterministically expands a 32-byte Eleva seed `xi` into the 3 x 32-byte FIPS 205 seed triple
/// `[SK.seed, SK.prf, PK.seed]` via `HKDF-SHA384(ikm=xi, salt="ELEVA-FIPS205-SEED-v1", info=[alg_id])`.
#[cfg(feature = "slh-dsa")]
fn expand_fips205_seed(
    alg: SignatureAlgorithm,
    xi: &[u8; 32],
) -> Result<Zeroizing<[[u8; 32]; 3]>, CryptoError> {
    let hk = Hkdf::<Sha384>::new(Some(FIPS205_SEED_SALT), xi);
    let mut okm = Zeroizing::new([0u8; 96]);
    hk.expand(&[alg.to_u8()], &mut *okm)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut seeds = Zeroizing::new([[0u8; 32]; 3]);
    seeds[0].copy_from_slice(&okm[0..32]);
    seeds[1].copy_from_slice(&okm[32..64]);
    seeds[2].copy_from_slice(&okm[64..96]);
    Ok(seeds)
}

/// One-shot zeroizing RNG adapter supplying an explicit 32-byte `addrnd` into `fips205::traits::Signer::try_sign_with_rng`.
#[cfg(feature = "slh-dsa")]
struct FixedSeedRng {
    seed: Zeroizing<[u8; 32]>,
    used: bool,
}

#[cfg(feature = "slh-dsa")]
impl fips205::RngCore for FixedSeedRng {
    fn next_u32(&mut self) -> u32 {
        unimplemented!("FixedSeedRng only serves FIPS 205 try_fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unimplemented!("FixedSeedRng only serves FIPS 205 try_fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("FixedSeedRng::fill_bytes called with invalid length or twice");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips205::RngError> {
        if self.used || dest.len() != self.seed.len() {
            return Err(fips205::RngError::from(
                std::num::NonZeroU32::new(1).expect("non-zero error code"),
            ));
        }
        dest.copy_from_slice(&*self.seed);
        self.used = true;
        Ok(())
    }
}

#[cfg(feature = "slh-dsa")]
impl fips205::CryptoRng for FixedSeedRng {}

/// Builds the 20-byte FIPS 204/205 context string for Eleva transactions:
/// `b"ELEVA-TX-v1:" || chain_id.to_le_bytes()`.
pub fn tx_signing_context(chain_id: u64) -> [u8; 20] {
    let mut ctx = [0u8; 20];
    ctx[..12].copy_from_slice(b"ELEVA-TX-v1:");
    ctx[12..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Builds the 21-byte FIPS 204/205 context string for Eleva block headers:
/// `b"ELEVA-BLK-v1:" || chain_id.to_le_bytes()`.
pub fn block_signing_context(chain_id: u64) -> [u8; 21] {
    let mut ctx = [0u8; 21];
    ctx[..13].copy_from_slice(b"ELEVA-BLK-v1:");
    ctx[13..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Builds the 22-byte FIPS 204/205 context string for Eleva consensus votes (M4):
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
    /// Validates length and FIPS 204/205 encoding before constructing a `PublicKey`.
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
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s => {
                let arr: [u8; SLH_DSA_SHA2_256S_PK_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyLength {
                        expected: SLH_DSA_SHA2_256S_PK_LEN,
                        actual: bytes.len(),
                    })?;
                let _parsed = slh_dsa_sha2_256s::PublicKey::try_from_bytes(arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                Ok(Self { alg, bytes })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                let arr: [u8; SLH_DSA_SHAKE_256S_PK_LEN] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyLength {
                        expected: SLH_DSA_SHAKE_256S_PK_LEN,
                        actual: bytes.len(),
                    })?;
                let _parsed = slh_dsa_shake_256s::PublicKey::try_from_bytes(arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                Ok(Self { alg, bytes })
            }
            #[cfg(not(feature = "slh-dsa"))]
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

    /// Verifies `signature` over `message` under FIPS 204/205 domain-separation `context`.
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
                let sig_ref: &[u8; ML_DSA_87_SIG_LEN] = signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignatureLength {
                        expected: ML_DSA_87_SIG_LEN,
                        actual: signature.bytes.len(),
                    })?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                if pk.verify(message, sig_ref, context) {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s => {
                let pk_arr: [u8; SLH_DSA_SHA2_256S_PK_LEN] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                let sig_ref: &[u8; SLH_DSA_SHA2_256S_SIG_LEN] = signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignatureLength {
                        expected: SLH_DSA_SHA2_256S_SIG_LEN,
                        actual: signature.bytes.len(),
                    })?;
                let pk = slh_dsa_sha2_256s::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                if pk.verify(message, sig_ref, context) {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                let pk_arr: [u8; SLH_DSA_SHAKE_256S_PK_LEN] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                let sig_ref: &[u8; SLH_DSA_SHAKE_256S_SIG_LEN] = signature
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSignatureLength {
                        expected: SLH_DSA_SHAKE_256S_SIG_LEN,
                        actual: signature.bytes.len(),
                    })?;
                let pk = slh_dsa_shake_256s::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
                if pk.verify(message, sig_ref, context) {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
            }
            #[cfg(not(feature = "slh-dsa"))]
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

/// Cached validated FIPS 205 private key so signing does not re-run `slh_keygen_internal`
/// on every signature (each `fips205::PrivateKey` implements `ZeroizeOnDrop`).
#[cfg(feature = "slh-dsa")]
#[derive(Clone)]
enum SlhDsaPrivateKey {
    Sha2_256s(slh_dsa_sha2_256s::PrivateKey),
    Shake256s(slh_dsa_shake_256s::PrivateKey),
}

/// Post-quantum secret signing key wrapper with automatic zeroization on drop and redacted `Debug`.
///
/// For ML-DSA-87 the parsed FIPS 204 private key is cached on the heap (`ml_key`,
/// `ZeroizeOnDrop`), so signing never copies the secret key into by-value stack temporaries.
#[derive(Clone)]
pub struct SecretKey {
    alg: SignatureAlgorithm,
    bytes: Zeroizing<Vec<u8>>,
    ml_key: Option<Box<ml_dsa_87::PrivateKey>>,
    #[cfg(feature = "slh-dsa")]
    slh_key: Option<Box<SlhDsaPrivateKey>>,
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
                let sk = parse_ml_dsa_secret(&zbytes)?;
                Ok(Self {
                    alg,
                    bytes: zbytes,
                    ml_key: Some(sk),
                    #[cfg(feature = "slh-dsa")]
                    slh_key: None,
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s => {
                let mut arr = Zeroizing::new([0u8; SLH_DSA_SHA2_256S_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let sk = slh_dsa_sha2_256s::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
                Ok(Self {
                    alg,
                    bytes: zbytes,
                    ml_key: None,
                    slh_key: Some(Box::new(SlhDsaPrivateKey::Sha2_256s(sk))),
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                let mut arr = Zeroizing::new([0u8; SLH_DSA_SHAKE_256S_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let sk = slh_dsa_shake_256s::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
                Ok(Self {
                    alg,
                    bytes: zbytes,
                    ml_key: None,
                    slh_key: Some(Box::new(SlhDsaPrivateKey::Shake256s(sk))),
                })
            }
            #[cfg(not(feature = "slh-dsa"))]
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

/// Parses ML-DSA-87 secret key bytes into a heap-allocated FIPS 204 private key.
///
/// `try_from_bytes` takes the array by value, so one stack copy is unavoidable here; it is
/// built inside a `Box` so the long-lived parsed key never sits on the stack, and this runs once
/// per key load instead of once per signature.
fn parse_ml_dsa_secret(bytes: &[u8]) -> Result<Box<ml_dsa_87::PrivateKey>, CryptoError> {
    let mut arr = Zeroizing::new([0u8; ML_DSA_87_SK_LEN]);
    arr.copy_from_slice(bytes);
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(core::mem::replace(
        &mut *arr,
        [0u8; ML_DSA_87_SK_LEN],
    ))
    .map_err(|_| CryptoError::InvalidSecretKeyEncoding)?;
    Ok(Box::new(sk))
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
        if !alg.is_active() {
            return Err(CryptoError::UnsupportedAlgorithm(alg.to_u8()));
        }
        let mut xi = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *xi).map_err(|_| CryptoError::RngFailure)?;
        Self::from_seed(alg, &xi)
    }

    /// Deterministically derives a keypair from a 32-byte seed `xi`.
    ///
    /// - For `MlDsa87`: passes `xi` directly to FIPS 204 `ML-DSA.KeyGen_internal`.
    /// - For `SlhDsa*` (when `--features slh-dsa` is enabled): deterministically expands `xi`
    ///   via `HKDF-SHA384(ikm=xi, salt="ELEVA-FIPS205-SEED-v1", info=[alg_id])` into 96 bytes
    ///   `(SK.seed || SK.prf || PK.seed)` and invokes FIPS 205 `SLH-DSA.KeyGen_internal`.
    pub fn from_seed(alg: SignatureAlgorithm, xi: &[u8; 32]) -> Result<Self, CryptoError> {
        match alg {
            SignatureAlgorithm::MlDsa87 => {
                let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(xi);
                let sk = Box::new(sk);
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_arr = Zeroizing::new(sk.clone().into_bytes());
                let sk_bytes = Zeroizing::new(sk_arr.to_vec());
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk_bytes,
                    },
                    secret: SecretKey {
                        alg,
                        bytes: sk_bytes,
                        ml_key: Some(sk),
                        #[cfg(feature = "slh-dsa")]
                        slh_key: None,
                    },
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s => {
                let seeds = expand_fips205_seed(alg, xi)?;
                let (pk, sk) =
                    slh_dsa_sha2_256s::KG::keygen_from_seed(&seeds[0], &seeds[1], &seeds[2]);
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_arr = Zeroizing::new(sk.clone().into_bytes());
                let sk_bytes = Zeroizing::new(sk_arr.to_vec());
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk_bytes,
                    },
                    secret: SecretKey {
                        alg,
                        bytes: sk_bytes,
                        ml_key: None,
                        slh_key: Some(Box::new(SlhDsaPrivateKey::Sha2_256s(sk))),
                    },
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                let seeds = expand_fips205_seed(alg, xi)?;
                let (pk, sk) =
                    slh_dsa_shake_256s::KG::keygen_from_seed(&seeds[0], &seeds[1], &seeds[2]);
                let pk_bytes = pk.into_bytes().to_vec();
                let sk_arr = Zeroizing::new(sk.clone().into_bytes());
                let sk_bytes = Zeroizing::new(sk_arr.to_vec());
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk_bytes,
                    },
                    secret: SecretKey {
                        alg,
                        bytes: sk_bytes,
                        ml_key: None,
                        slh_key: Some(Box::new(SlhDsaPrivateKey::Shake256s(sk))),
                    },
                })
            }
            #[cfg(not(feature = "slh-dsa"))]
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
                let sk = parse_ml_dsa_secret(&zbytes)?;
                let pk = sk.get_public_key();
                Ok(Self {
                    public: PublicKey {
                        alg,
                        bytes: pk.into_bytes().to_vec(),
                    },
                    secret: SecretKey {
                        alg,
                        bytes: zbytes,
                        ml_key: Some(sk),
                        #[cfg(feature = "slh-dsa")]
                        slh_key: None,
                    },
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s => {
                let mut arr = Zeroizing::new([0u8; SLH_DSA_SHA2_256S_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let sk = slh_dsa_sha2_256s::PrivateKey::try_from_bytes(*arr)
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
                        ml_key: None,
                        slh_key: Some(Box::new(SlhDsaPrivateKey::Sha2_256s(sk))),
                    },
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaShake256s => {
                let mut arr = Zeroizing::new([0u8; SLH_DSA_SHAKE_256S_SK_LEN]);
                arr.copy_from_slice(&zbytes);
                let sk = slh_dsa_shake_256s::PrivateKey::try_from_bytes(*arr)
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
                        ml_key: None,
                        slh_key: Some(Box::new(SlhDsaPrivateKey::Shake256s(sk))),
                    },
                })
            }
            #[cfg(not(feature = "slh-dsa"))]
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

    /// Signs `message` using hedged FIPS 204/205 signing (fresh 32-byte OS CSPRNG randomness)
    /// and explicit domain-separation `context`.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Signature, CryptoError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *rnd).map_err(|_| CryptoError::RngFailure)?;
        self.sign_with_rnd(&rnd, message, context)
    }

    /// Signs `message` deterministically (FIPS 204 `rnd = [0u8; 32]` / FIPS 205 `hedged = false`).
    /// Useful for reproducible test vectors; prefer [`KeyPair::sign`] (hedged) for production/wallet signing.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, CryptoError> {
        if context.len() > MAX_FIPS204_CONTEXT_LEN {
            return Err(CryptoError::ContextTooLong(context.len()));
        }
        match self.public.alg {
            SignatureAlgorithm::MlDsa87 => {
                let zero_rnd = [0u8; 32];
                self.sign_with_rnd(&zero_rnd, message, context)
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s | SignatureAlgorithm::SlhDsaShake256s => {
                self.sign_slh_dsa(message, context, None)
            }
            #[cfg(not(feature = "slh-dsa"))]
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    /// Signs `message` with an explicit 32-byte `rnd` seed (used for hedged signing and NIST ACVP verification).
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
                let sk = self
                    .secret
                    .ml_key
                    .as_deref()
                    .ok_or(CryptoError::InvalidSecretKeyEncoding)?;
                let sig = sk
                    .try_sign_with_seed(rnd, message, context)
                    .map_err(|_| CryptoError::SigningFailed)?;
                Ok(Signature {
                    alg: SignatureAlgorithm::MlDsa87,
                    bytes: sig.to_vec(),
                })
            }
            #[cfg(feature = "slh-dsa")]
            SignatureAlgorithm::SlhDsaSha2_256s | SignatureAlgorithm::SlhDsaShake256s => {
                self.sign_slh_dsa(message, context, Some(rnd))
            }
            #[cfg(not(feature = "slh-dsa"))]
            other => Err(CryptoError::UnsupportedAlgorithm(other.to_u8())),
        }
    }

    #[cfg(feature = "slh-dsa")]
    fn sign_slh_dsa(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> Result<Signature, CryptoError> {
        let hedged = rnd.is_some();
        let mut rng = FixedSeedRng {
            seed: Zeroizing::new(rnd.copied().unwrap_or([0u8; 32])),
            used: false,
        };
        match (self.public.alg, self.secret.slh_key.as_deref()) {
            (SignatureAlgorithm::SlhDsaSha2_256s, Some(SlhDsaPrivateKey::Sha2_256s(sk))) => {
                let sig = sk
                    .try_sign_with_rng(&mut rng, message, context, hedged)
                    .map_err(|_| CryptoError::SigningFailed)?;
                Ok(Signature {
                    alg: SignatureAlgorithm::SlhDsaSha2_256s,
                    bytes: sig.to_vec(),
                })
            }
            (SignatureAlgorithm::SlhDsaShake256s, Some(SlhDsaPrivateKey::Shake256s(sk))) => {
                let sig = sk
                    .try_sign_with_rng(&mut rng, message, context, hedged)
                    .map_err(|_| CryptoError::SigningFailed)?;
                Ok(Signature {
                    alg: SignatureAlgorithm::SlhDsaShake256s,
                    bytes: sig.to_vec(),
                })
            }
            _ => Err(CryptoError::InvalidSecretKeyEncoding),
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
