//! Hybrid Post-Quantum Transport Key Exchange & Encrypted Session Framing
//! (`NIST FIPS 203 ML-KEM-1024 + X25519 + NIST FIPS 204 ML-DSA-87 + HKDF-SHA384 + AES-256-GCM`).
//!
//! Provides a fail-closed, mutually authenticated hybrid post-quantum handshake and
//! strict-order AEAD session framing that protects Project Eleva P2P traffic against
//! both classical and "Harvest Now, Decrypt Later" (HNDL) quantum adversaries:
//!
//! - **Key Exchange**: Hybrid `ML-KEM-1024` (NIST FIPS 203, Category 5) combined with
//!   ephemeral `X25519` (RFC 7748, contributory check enforced to reject low-order points).
//! - **Mutual Authentication**: Ephemeral handshake transcripts are signed by both peers
//!   using `ML-DSA-87` (NIST FIPS 204, Category 5) under the chain-scoped domain-separation
//!   context `b"ELEVA-PQ-NET-v1:" || chain_id_le64`.
//! - **Key Schedule**: `HKDF-SHA384` over `IKM = pq_ss (32 B) || x25519_ss (32 B)` with
//!   `salt = full_transcript_hash (48 B)`, deriving distinct directional `AES-256-GCM` keys,
//!   4-byte IV salts, and a 48-byte `session_id`.
//! - **Session Framing**: `AES-256-GCM` with 12-byte deterministic nonces
//!   (`iv_salt (4 B) || seq_be64 (8 B)`), `AAD = session_id (48 B) || seq_be64 (8 B)`,
//!   constant-time `session_id` comparison (`subtle::ConstantTimeEq`), and strictly
//!   monotonic sequence numbers preventing replay, truncation, and reordering attacks.

use crate::address::Address;
use crate::error::CryptoError;
use crate::hash::{Hash384, tagged_hash_parts};
use crate::signature::{KeyPair, PublicKey, Signature, SignatureAlgorithm};
use aes_gcm::aead::{Aead, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use std::fmt;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

/// Hybrid PQ transport wire protocol version.
pub const PQ_TRANSPORT_VERSION_V1: u8 = 1;

/// NIST FIPS 203 ML-KEM-1024 encapsulation key length in bytes.
pub const ML_KEM_1024_EK_LEN: usize = ml_kem_1024::EK_LEN;

/// NIST FIPS 203 ML-KEM-1024 ciphertext length in bytes.
pub const ML_KEM_1024_CT_LEN: usize = ml_kem_1024::CT_LEN;

/// RFC 7748 X25519 public key length in bytes.
pub const X25519_PK_LEN: usize = 32;

/// Handshake random nonce length in bytes.
pub const PQ_NONCE_LEN: usize = 32;

/// Maximum plaintext payload length per encrypted PQ transport frame (4 MiB).
pub const MAX_PQ_FRAME_PLAINTEXT: usize = 4 * 1024 * 1024;

/// AES-256-GCM authentication tag length in bytes.
pub const AES_256_GCM_TAG_LEN: usize = 16;

/// Maximum ciphertext length per encrypted PQ transport frame (`4 MiB + 16 B` AEAD tag).
pub const MAX_PQ_FRAME_CIPHERTEXT: usize = MAX_PQ_FRAME_PLAINTEXT + AES_256_GCM_TAG_LEN;

/// Hard anti-DoS cap on a binary-serialized handshake message (32 KiB).
pub const MAX_PQ_HANDSHAKE_BYTES: usize = 32 * 1024;

const _: () = {
    assert!(ML_KEM_1024_EK_LEN == 1568);
    assert!(ML_KEM_1024_CT_LEN == 1568);
};

/// Domain-separation prefix for FIPS 204 handshake signatures.
const PQ_NET_CONTEXT_PREFIX: &[u8] = b"ELEVA-PQ-NET-v1:";

/// Transcript domain-separation tags (hashed via `tagged_hash_parts`).
const TAG_PQ_NET_INIT: &str = "PQ_NET_INIT_v1";
const TAG_PQ_NET_FULL: &str = "PQ_NET_FULL_v1";

/// HKDF-SHA384 expansion labels for independent session key derivation.
const HKDF_INFO_SESSION_ID: &[u8] = b"ELEVA-PQ-NET-v1:session_id";
const HKDF_INFO_C2S_KEY: &[u8] = b"ELEVA-PQ-NET-v1:c2s_key";
const HKDF_INFO_S2C_KEY: &[u8] = b"ELEVA-PQ-NET-v1:s2c_key";
const HKDF_INFO_C2S_IV_SALT: &[u8] = b"ELEVA-PQ-NET-v1:c2s_iv_salt";
const HKDF_INFO_S2C_IV_SALT: &[u8] = b"ELEVA-PQ-NET-v1:s2c_iv_salt";

/// Builds the 24-byte FIPS 204 domain-separation context string for PQ transport handshakes:
/// `b"ELEVA-PQ-NET-v1:" || chain_id.to_le_bytes()`.
pub fn pq_transport_signing_context(chain_id: u64) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(PQ_NET_CONTEXT_PREFIX.len() + 8);
    ctx.extend_from_slice(PQ_NET_CONTEXT_PREFIX);
    ctx.extend_from_slice(&chain_id.to_le_bytes());
    ctx
}

mod serde_public_key {
    use crate::signature::{PublicKey, SignatureAlgorithm};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct PublicKeyWire {
        alg: SignatureAlgorithm,
        bytes_hex: String,
    }

    pub fn serialize<S: Serializer>(pk: &PublicKey, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PublicKeyWire {
            alg: pk.algorithm(),
            bytes_hex: pk.to_hex(),
        };
        wire.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
        let wire = PublicKeyWire::deserialize(deserializer)?;
        let bytes = hex::decode(&wire.bytes_hex).map_err(serde::de::Error::custom)?;
        PublicKey::from_bytes(wire.alg, bytes).map_err(serde::de::Error::custom)
    }
}

mod serde_signature {
    use crate::signature::{Signature, SignatureAlgorithm};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct SignatureWire {
        alg: SignatureAlgorithm,
        bytes_hex: String,
    }

    pub fn serialize<S: Serializer>(sig: &Signature, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = SignatureWire {
            alg: sig.algorithm(),
            bytes_hex: sig.to_hex(),
        };
        wire.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Signature, D::Error> {
        let wire = SignatureWire::deserialize(deserializer)?;
        let bytes = hex::decode(&wire.bytes_hex).map_err(serde::de::Error::custom)?;
        Signature::from_bytes(wire.alg, bytes).map_err(serde::de::Error::custom)
    }
}

/// Initiator's first handshake flight carrying ephemeral ML-KEM-1024 + X25519 keys,
/// freshness nonce, and an ML-DSA-87 signature over the Init transcript.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHandshakeInit {
    pub version: u8,
    pub chain_id: u64,
    #[serde(with = "serde_public_key")]
    pub initiator_mldsa_pk: PublicKey,
    pub ml_kem_ek: Vec<u8>,
    pub x25519_pk: [u8; X25519_PK_LEN],
    pub client_nonce: [u8; PQ_NONCE_LEN],
    #[serde(with = "serde_signature")]
    pub signature: Signature,
}

impl fmt::Debug for PqHandshakeInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqHandshakeInit")
            .field("version", &self.version)
            .field("chain_id", &self.chain_id)
            .field("initiator_mldsa_pk", &self.initiator_mldsa_pk)
            .field("ml_kem_ek_len", &self.ml_kem_ek.len())
            .field("x25519_pk_prefix", &hex::encode(&self.x25519_pk[..8]))
            .field("client_nonce_prefix", &hex::encode(&self.client_nonce[..8]))
            .field("signature", &self.signature)
            .finish()
    }
}

impl PqHandshakeInit {
    /// Serializes this handshake message into a deterministic, length-prefixed binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        encode_handshake_wire(
            self.version,
            self.chain_id,
            &self.initiator_mldsa_pk,
            &self.ml_kem_ek,
            &self.x25519_pk,
            &self.client_nonce,
            &self.signature,
        )
    }

    /// Parses a binary-encoded `PqHandshakeInit`, enforcing strict bounds before allocation
    /// and rejecting any trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (version, chain_id, initiator_mldsa_pk, ml_kem_ek, x25519_pk, client_nonce, signature) =
            decode_handshake_wire(bytes)?;
        Ok(Self {
            version,
            chain_id,
            initiator_mldsa_pk,
            ml_kem_ek,
            x25519_pk,
            client_nonce,
            signature,
        })
    }
}

/// Responder's second handshake flight carrying the ML-KEM-1024 ciphertext, ephemeral
/// X25519 public key, server freshness nonce, and an ML-DSA-87 signature binding the
/// complete two-flight handshake transcript.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHandshakeResponse {
    pub version: u8,
    pub chain_id: u64,
    #[serde(with = "serde_public_key")]
    pub responder_mldsa_pk: PublicKey,
    pub ml_kem_ct: Vec<u8>,
    pub x25519_pk: [u8; X25519_PK_LEN],
    pub server_nonce: [u8; PQ_NONCE_LEN],
    #[serde(with = "serde_signature")]
    pub signature: Signature,
}

impl fmt::Debug for PqHandshakeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqHandshakeResponse")
            .field("version", &self.version)
            .field("chain_id", &self.chain_id)
            .field("responder_mldsa_pk", &self.responder_mldsa_pk)
            .field("ml_kem_ct_len", &self.ml_kem_ct.len())
            .field("x25519_pk_prefix", &hex::encode(&self.x25519_pk[..8]))
            .field("server_nonce_prefix", &hex::encode(&self.server_nonce[..8]))
            .field("signature", &self.signature)
            .finish()
    }
}

impl PqHandshakeResponse {
    /// Serializes this handshake response into a deterministic, length-prefixed binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        encode_handshake_wire(
            self.version,
            self.chain_id,
            &self.responder_mldsa_pk,
            &self.ml_kem_ct,
            &self.x25519_pk,
            &self.server_nonce,
            &self.signature,
        )
    }

    /// Parses a binary-encoded `PqHandshakeResponse`, enforcing strict bounds before allocation
    /// and rejecting any trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (version, chain_id, responder_mldsa_pk, ml_kem_ct, x25519_pk, server_nonce, signature) =
            decode_handshake_wire(bytes)?;
        Ok(Self {
            version,
            chain_id,
            responder_mldsa_pk,
            ml_kem_ct,
            x25519_pk,
            server_nonce,
            signature,
        })
    }
}

/// Authenticated `AES-256-GCM` transport frame bound to `session_id` and monotonic `seq`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEncryptedFrame {
    pub session_id: Hash384,
    pub seq: u64,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for PqEncryptedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqEncryptedFrame")
            .field("session_id", &self.session_id)
            .field("seq", &self.seq)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Ephemeral initiator handshake state holding one-shot ML-KEM-1024 and X25519 secret keys.
///
/// Both secret keys are automatically zeroized on drop (`fips203::DecapsKey` and
/// `x25519_dalek::EphemeralSecret` implement `ZeroizeOnDrop`), and `Debug` redacts all secrets.
pub struct PqInitiatorState {
    ml_kem_dk: ml_kem_1024::DecapsKey,
    x25519_sk: EphemeralSecret,
    chain_id: u64,
    init_transcript_hash: Hash384,
    init_msg: PqHandshakeInit,
}

impl fmt::Debug for PqInitiatorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqInitiatorState")
            .field("chain_id", &self.chain_id)
            .field("init_transcript_hash", &self.init_transcript_hash)
            .field("ml_kem_dk", &"<REDACTED>")
            .field("x25519_sk", &"<REDACTED>")
            .field("init_msg", &self.init_msg)
            .finish()
    }
}

impl PqInitiatorState {
    /// Generates fresh ephemeral `ML-KEM-1024` and `X25519` keys plus a 32-byte CSPRNG nonce,
    /// signs the Init transcript with `identity_kp` (strictly requiring `ML-DSA-87`), and returns
    /// the local initiator state paired with the outbound [`PqHandshakeInit`].
    pub fn initiate(
        chain_id: u64,
        identity_kp: &KeyPair,
    ) -> Result<(Self, PqHandshakeInit), CryptoError> {
        ensure_mldsa87(identity_kp.algorithm())?;

        let (ml_kem_ek, ml_kem_dk) =
            ml_kem_1024::KG::try_keygen().map_err(|_| CryptoError::RngFailure)?;
        let ml_kem_ek_bytes = ml_kem_ek.into_bytes().to_vec();

        let x25519_sk = EphemeralSecret::random();
        let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();

        let mut client_nonce = [0u8; PQ_NONCE_LEN];
        getrandom::fill(&mut client_nonce).map_err(|_| CryptoError::RngFailure)?;

        let initiator_mldsa_pk = identity_kp.public_key().clone();
        let init_transcript_hash = compute_init_transcript_hash(
            PQ_TRANSPORT_VERSION_V1,
            chain_id,
            &initiator_mldsa_pk,
            &ml_kem_ek_bytes,
            &x25519_pk,
            &client_nonce,
        );

        let context = pq_transport_signing_context(chain_id);
        let signature = identity_kp.sign(init_transcript_hash.as_bytes(), &context)?;

        let init_msg = PqHandshakeInit {
            version: PQ_TRANSPORT_VERSION_V1,
            chain_id,
            initiator_mldsa_pk,
            ml_kem_ek: ml_kem_ek_bytes,
            x25519_pk,
            client_nonce,
            signature,
        };

        let state = Self {
            ml_kem_dk,
            x25519_sk,
            chain_id,
            init_transcript_hash,
            init_msg: init_msg.clone(),
        };

        Ok((state, init_msg))
    }

    /// Returns a reference to the original [`PqHandshakeInit`] emitted by this initiator.
    pub fn init_msg(&self) -> &PqHandshakeInit {
        &self.init_msg
    }

    /// Completes the hybrid PQ handshake upon receiving the responder's [`PqHandshakeResponse`].
    ///
    /// Strictly validates protocol version, `chain_id`, responder ML-DSA-87 identity and full
    /// transcript signature, ML-KEM-1024 ciphertext length and decapsulation, and contributory
    /// X25519 Diffie-Hellman agreement before deriving the directional [`PqSessionCipher`].
    pub fn complete(self, resp: &PqHandshakeResponse) -> Result<PqSessionCipher, CryptoError> {
        if resp.version != PQ_TRANSPORT_VERSION_V1 || resp.chain_id != self.chain_id {
            return Err(CryptoError::VerificationFailed);
        }
        ensure_mldsa87(resp.responder_mldsa_pk.algorithm())?;
        ensure_mldsa87(resp.signature.algorithm())?;

        if resp.ml_kem_ct.len() != ML_KEM_1024_CT_LEN {
            return Err(CryptoError::VerificationFailed);
        }

        let full_transcript_hash = compute_full_transcript_hash(
            &self.init_msg,
            &self.init_transcript_hash,
            resp.version,
            resp.chain_id,
            &resp.responder_mldsa_pk,
            &resp.ml_kem_ct,
            &resp.x25519_pk,
            &resp.server_nonce,
        );

        let context = pq_transport_signing_context(self.chain_id);
        resp.responder_mldsa_pk.verify(
            full_transcript_hash.as_bytes(),
            &resp.signature,
            &context,
        )?;

        let ct_arr: [u8; ML_KEM_1024_CT_LEN] = resp
            .ml_kem_ct
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::VerificationFailed)?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| CryptoError::VerificationFailed)?;
        let pq_ssk = self
            .ml_kem_dk
            .try_decaps(&ct)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        let pq_ss = Zeroizing::new(pq_ssk.into_bytes());

        let peer_x25519_pk = X25519PublicKey::from(resp.x25519_pk);
        let x25519_ss = self.x25519_sk.diffie_hellman(&peer_x25519_pk);
        if !x25519_ss.was_contributory() {
            return Err(CryptoError::VerificationFailed);
        }

        derive_session_cipher(
            &pq_ss,
            x25519_ss.as_bytes(),
            &full_transcript_hash,
            resp.responder_mldsa_pk.clone(),
            SessionRole::Initiator,
        )
    }
}

/// Processes an inbound [`PqHandshakeInit`] on the responder side, authenticating the initiator,
/// performing hybrid `ML-KEM-1024` encapsulation + ephemeral `X25519` key agreement, signing the
/// full two-flight transcript with `responder_kp`, and returning the outbound [`PqHandshakeResponse`]
/// alongside the responder's directional [`PqSessionCipher`].
pub fn respond_pq_handshake(
    chain_id: u64,
    responder_kp: &KeyPair,
    init: &PqHandshakeInit,
) -> Result<(PqHandshakeResponse, PqSessionCipher), CryptoError> {
    ensure_mldsa87(responder_kp.algorithm())?;

    if init.version != PQ_TRANSPORT_VERSION_V1 || init.chain_id != chain_id {
        return Err(CryptoError::VerificationFailed);
    }
    ensure_mldsa87(init.initiator_mldsa_pk.algorithm())?;
    ensure_mldsa87(init.signature.algorithm())?;

    if init.ml_kem_ek.len() != ML_KEM_1024_EK_LEN {
        return Err(CryptoError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_EK_LEN,
            actual: init.ml_kem_ek.len(),
        });
    }

    let init_transcript_hash = compute_init_transcript_hash(
        init.version,
        init.chain_id,
        &init.initiator_mldsa_pk,
        &init.ml_kem_ek,
        &init.x25519_pk,
        &init.client_nonce,
    );

    let context = pq_transport_signing_context(chain_id);
    init.initiator_mldsa_pk.verify(
        init_transcript_hash.as_bytes(),
        &init.signature,
        &context,
    )?;

    let ek_arr: [u8; ML_KEM_1024_EK_LEN] = init
        .ml_kem_ek
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_EK_LEN,
            actual: init.ml_kem_ek.len(),
        })?;
    let encaps_key = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
    let (pq_ssk, ml_kem_ct) = encaps_key
        .try_encaps()
        .map_err(|_| CryptoError::RngFailure)?;
    let pq_ss = Zeroizing::new(pq_ssk.into_bytes());
    let ml_kem_ct_bytes = ml_kem_ct.into_bytes().to_vec();

    let resp_x25519_sk = EphemeralSecret::random();
    let resp_x25519_pk = X25519PublicKey::from(&resp_x25519_sk).to_bytes();
    let init_x25519_pk = X25519PublicKey::from(init.x25519_pk);
    let x25519_ss = resp_x25519_sk.diffie_hellman(&init_x25519_pk);
    if !x25519_ss.was_contributory() {
        return Err(CryptoError::VerificationFailed);
    }

    let mut server_nonce = [0u8; PQ_NONCE_LEN];
    getrandom::fill(&mut server_nonce).map_err(|_| CryptoError::RngFailure)?;

    let responder_mldsa_pk = responder_kp.public_key().clone();
    let full_transcript_hash = compute_full_transcript_hash(
        init,
        &init_transcript_hash,
        PQ_TRANSPORT_VERSION_V1,
        chain_id,
        &responder_mldsa_pk,
        &ml_kem_ct_bytes,
        &resp_x25519_pk,
        &server_nonce,
    );

    let signature = responder_kp.sign(full_transcript_hash.as_bytes(), &context)?;

    let cipher = derive_session_cipher(
        &pq_ss,
        x25519_ss.as_bytes(),
        &full_transcript_hash,
        init.initiator_mldsa_pk.clone(),
        SessionRole::Responder,
    )?;

    let resp = PqHandshakeResponse {
        version: PQ_TRANSPORT_VERSION_V1,
        chain_id,
        responder_mldsa_pk,
        ml_kem_ct: ml_kem_ct_bytes,
        x25519_pk: resp_x25519_pk,
        server_nonce,
        signature,
    };

    Ok((resp, cipher))
}

/// Authenticated directional `AES-256-GCM` session cipher derived from a completed hybrid
/// `ML-KEM-1024 + X25519 + ML-DSA-87` handshake.
///
/// All key material (`tx_key`, `rx_key`, `tx_iv_salt`, `rx_iv_salt`) is wrapped in
/// [`Zeroizing`] buffers for automatic wiping on drop and strictly redacted in `Debug`.
pub struct PqSessionCipher {
    session_id: Hash384,
    peer_address: Address,
    peer_mldsa_pk: PublicKey,
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    tx_iv_salt: Zeroizing<[u8; 4]>,
    rx_iv_salt: Zeroizing<[u8; 4]>,
    tx_seq: u64,
    rx_expected_seq: u64,
}

impl fmt::Debug for PqSessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSessionCipher")
            .field("session_id", &self.session_id)
            .field("peer_address", &self.peer_address)
            .field("peer_mldsa_pk", &self.peer_mldsa_pk)
            .field("tx_key", &"<REDACTED>")
            .field("rx_key", &"<REDACTED>")
            .field("tx_iv_salt", &"<REDACTED>")
            .field("rx_iv_salt", &"<REDACTED>")
            .field("tx_seq", &self.tx_seq)
            .field("rx_expected_seq", &self.rx_expected_seq)
            .finish()
    }
}

impl PqSessionCipher {
    /// Returns the 48-byte transcript-bound session identifier.
    pub const fn session_id(&self) -> Hash384 {
        self.session_id
    }

    /// Returns the Eleva address derived from the authenticated peer's `ML-DSA-87` public key.
    pub const fn peer_address(&self) -> Address {
        self.peer_address
    }

    /// Returns the authenticated peer's `ML-DSA-87` public key.
    pub fn peer_mldsa_pk(&self) -> &PublicKey {
        &self.peer_mldsa_pk
    }

    /// Returns the next outbound sequence number to be assigned by [`PqSessionCipher::encrypt`].
    pub const fn tx_seq(&self) -> u64 {
        self.tx_seq
    }

    /// Returns the next inbound sequence number required by [`PqSessionCipher::decrypt`].
    pub const fn rx_expected_seq(&self) -> u64 {
        self.rx_expected_seq
    }

    /// Encrypts and authenticates `plaintext` under the outbound directional `AES-256-GCM` key.
    ///
    /// Enforces `plaintext.len() <= MAX_PQ_FRAME_PLAINTEXT`, constructs the 12-byte nonce
    /// `tx_iv_salt || tx_seq_be64`, binds `AAD = session_id || tx_seq_be64`, and rejects
    /// sequence counter overflow (`u64::MAX`).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<PqEncryptedFrame, CryptoError> {
        if plaintext.len() > MAX_PQ_FRAME_PLAINTEXT {
            return Err(CryptoError::KeystoreEncryptionFailed);
        }
        let seq = self.tx_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or(CryptoError::KeyDerivationFailed)?;

        let nonce_bytes = build_frame_nonce(&self.tx_iv_salt, seq);
        let aad = build_frame_aad(&self.session_id, seq);

        let cipher = Aes256Gcm::new_from_slice(&*self.tx_key)
            .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;
        let nonce = Nonce::<U12>::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;

        self.tx_seq = next_seq;
        Ok(PqEncryptedFrame {
            session_id: self.session_id,
            seq,
            ciphertext,
        })
    }

    /// Verifies and decrypts `frame` under the inbound directional `AES-256-GCM` key.
    ///
    /// Enforces constant-time `session_id` equality, strict monotonic sequence ordering
    /// (`frame.seq == rx_expected_seq`), bounded ciphertext length, and AEAD tag verification.
    /// The receive sequence counter advances *only* after authentication succeeds.
    pub fn decrypt(&mut self, frame: &PqEncryptedFrame) -> Result<Vec<u8>, CryptoError> {
        if !bool::from(frame.session_id.as_bytes().ct_eq(self.session_id.as_bytes())) {
            return Err(CryptoError::VerificationFailed);
        }
        if frame.seq != self.rx_expected_seq {
            return Err(CryptoError::VerificationFailed);
        }
        let next_expected = self
            .rx_expected_seq
            .checked_add(1)
            .ok_or(CryptoError::KeyDerivationFailed)?;

        if frame.ciphertext.len() < AES_256_GCM_TAG_LEN
            || frame.ciphertext.len() > MAX_PQ_FRAME_CIPHERTEXT
        {
            return Err(CryptoError::VerificationFailed);
        }

        let nonce_bytes = build_frame_nonce(&self.rx_iv_salt, frame.seq);
        let aad = build_frame_aad(&self.session_id, frame.seq);

        let cipher = Aes256Gcm::new_from_slice(&*self.rx_key)
            .map_err(|_| CryptoError::VerificationFailed)?;
        let nonce = Nonce::<U12>::from(nonce_bytes);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &frame.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::VerificationFailed)?;

        self.rx_expected_seq = next_expected;
        Ok(plaintext)
    }
}

#[derive(Clone, Copy)]
enum SessionRole {
    Initiator,
    Responder,
}

fn ensure_mldsa87(alg: SignatureAlgorithm) -> Result<(), CryptoError> {
    if alg != SignatureAlgorithm::MlDsa87 {
        return Err(CryptoError::AlgorithmMismatch {
            expected: SignatureAlgorithm::MlDsa87.to_u8(),
            actual: alg.to_u8(),
        });
    }
    Ok(())
}

fn compute_init_transcript_hash(
    version: u8,
    chain_id: u64,
    initiator_mldsa_pk: &PublicKey,
    ml_kem_ek: &[u8],
    x25519_pk: &[u8; X25519_PK_LEN],
    client_nonce: &[u8; PQ_NONCE_LEN],
) -> Hash384 {
    let chain_le = chain_id.to_le_bytes();
    let pk_alg = [initiator_mldsa_pk.algorithm().to_u8()];
    let pk_len = (initiator_mldsa_pk.as_bytes().len() as u32).to_le_bytes();
    let ek_len = (ml_kem_ek.len() as u32).to_le_bytes();

    tagged_hash_parts(
        TAG_PQ_NET_INIT,
        &[
            &[version],
            &chain_le,
            &pk_alg,
            &pk_len,
            initiator_mldsa_pk.as_bytes(),
            &ek_len,
            ml_kem_ek,
            x25519_pk,
            client_nonce,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_full_transcript_hash(
    init: &PqHandshakeInit,
    init_transcript_hash: &Hash384,
    resp_version: u8,
    resp_chain_id: u64,
    responder_mldsa_pk: &PublicKey,
    ml_kem_ct: &[u8],
    resp_x25519_pk: &[u8; X25519_PK_LEN],
    server_nonce: &[u8; PQ_NONCE_LEN],
) -> Hash384 {
    let init_sig_alg = [init.signature.algorithm().to_u8()];
    let init_sig_len = (init.signature.as_bytes().len() as u32).to_le_bytes();
    let resp_chain_le = resp_chain_id.to_le_bytes();
    let resp_pk_alg = [responder_mldsa_pk.algorithm().to_u8()];
    let resp_pk_len = (responder_mldsa_pk.as_bytes().len() as u32).to_le_bytes();
    let ct_len = (ml_kem_ct.len() as u32).to_le_bytes();

    tagged_hash_parts(
        TAG_PQ_NET_FULL,
        &[
            init_transcript_hash.as_bytes(),
            &init_sig_alg,
            &init_sig_len,
            init.signature.as_bytes(),
            &[resp_version],
            &resp_chain_le,
            &resp_pk_alg,
            &resp_pk_len,
            responder_mldsa_pk.as_bytes(),
            &ct_len,
            ml_kem_ct,
            resp_x25519_pk,
            server_nonce,
        ],
    )
}

fn derive_session_cipher(
    pq_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    full_transcript_hash: &Hash384,
    peer_mldsa_pk: PublicKey,
    role: SessionRole,
) -> Result<PqSessionCipher, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(pq_ss);
    ikm[32..].copy_from_slice(x25519_ss);

    let hk = Hkdf::<Sha384>::new(Some(full_transcript_hash.as_bytes()), &*ikm);

    let mut session_id_bytes = [0u8; Hash384::LEN];
    hk.expand(HKDF_INFO_SESSION_ID, &mut session_id_bytes)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut c2s_key = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_C2S_KEY, &mut *c2s_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut s2c_key = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_S2C_KEY, &mut *s2c_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut c2s_iv_salt = Zeroizing::new([0u8; 4]);
    hk.expand(HKDF_INFO_C2S_IV_SALT, &mut *c2s_iv_salt)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut s2c_iv_salt = Zeroizing::new([0u8; 4]);
    hk.expand(HKDF_INFO_S2C_IV_SALT, &mut *s2c_iv_salt)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let (tx_key, rx_key, tx_iv_salt, rx_iv_salt) = match role {
        SessionRole::Initiator => (c2s_key, s2c_key, c2s_iv_salt, s2c_iv_salt),
        SessionRole::Responder => (s2c_key, c2s_key, s2c_iv_salt, c2s_iv_salt),
    };

    let peer_address = Address::from_public_key(&peer_mldsa_pk);

    Ok(PqSessionCipher {
        session_id: Hash384(session_id_bytes),
        peer_address,
        peer_mldsa_pk,
        tx_key,
        rx_key,
        tx_iv_salt,
        rx_iv_salt,
        tx_seq: 0,
        rx_expected_seq: 0,
    })
}

#[inline]
fn build_frame_nonce(iv_salt: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(iv_salt);
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[inline]
fn build_frame_aad(session_id: &Hash384, seq: u64) -> [u8; Hash384::LEN + 8] {
    let mut aad = [0u8; Hash384::LEN + 8];
    aad[..Hash384::LEN].copy_from_slice(session_id.as_bytes());
    aad[Hash384::LEN..].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn encode_handshake_wire(
    version: u8,
    chain_id: u64,
    pk: &PublicKey,
    kem_payload: &[u8],
    x25519_pk: &[u8; X25519_PK_LEN],
    nonce: &[u8; PQ_NONCE_LEN],
    signature: &Signature,
) -> Result<Vec<u8>, CryptoError> {
    let pk_bytes = pk.as_bytes();
    let sig_bytes = signature.as_bytes();
    let total_len = 1usize
        .saturating_add(8)
        .saturating_add(1 + 4 + pk_bytes.len())
        .saturating_add(4 + kem_payload.len())
        .saturating_add(X25519_PK_LEN)
        .saturating_add(PQ_NONCE_LEN)
        .saturating_add(1 + 4 + sig_bytes.len());
    if total_len > MAX_PQ_HANDSHAKE_BYTES {
        return Err(CryptoError::InvalidPublicKeyLength {
            expected: MAX_PQ_HANDSHAKE_BYTES,
            actual: total_len,
        });
    }

    let mut out = Vec::with_capacity(total_len);
    out.push(version);
    out.extend_from_slice(&chain_id.to_le_bytes());
    out.push(pk.algorithm().to_u8());
    out.extend_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(pk_bytes);
    out.extend_from_slice(&(kem_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(kem_payload);
    out.extend_from_slice(x25519_pk);
    out.extend_from_slice(nonce);
    out.push(signature.algorithm().to_u8());
    out.extend_from_slice(&(sig_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(sig_bytes);
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn decode_handshake_wire(
    bytes: &[u8],
) -> Result<
    (
        u8,
        u64,
        PublicKey,
        Vec<u8>,
        [u8; X25519_PK_LEN],
        [u8; PQ_NONCE_LEN],
        Signature,
    ),
    CryptoError,
> {
    if bytes.len() > MAX_PQ_HANDSHAKE_BYTES {
        return Err(CryptoError::VerificationFailed);
    }
    let mut offset = 0usize;

    let take = |off: &mut usize, n: usize| -> Result<&[u8], CryptoError> {
        let end = off
            .checked_add(n)
            .ok_or(CryptoError::VerificationFailed)?;
        if end > bytes.len() {
            return Err(CryptoError::VerificationFailed);
        }
        let slice = &bytes[*off..end];
        *off = end;
        Ok(slice)
    };

    let version = take(&mut offset, 1)?[0];
    let chain_id = u64::from_le_bytes(
        take(&mut offset, 8)?
            .try_into()
            .map_err(|_| CryptoError::VerificationFailed)?,
    );

    let pk_alg = SignatureAlgorithm::from_u8(take(&mut offset, 1)?[0])?;
    let pk_len = u32::from_le_bytes(
        take(&mut offset, 4)?
            .try_into()
            .map_err(|_| CryptoError::VerificationFailed)?,
    ) as usize;
    let pk_bytes = take(&mut offset, pk_len)?.to_vec();
    let pk = PublicKey::from_bytes(pk_alg, pk_bytes)?;

    let kem_len = u32::from_le_bytes(
        take(&mut offset, 4)?
            .try_into()
            .map_err(|_| CryptoError::VerificationFailed)?,
    ) as usize;
    let kem_payload = take(&mut offset, kem_len)?.to_vec();

    let x25519_pk: [u8; X25519_PK_LEN] = take(&mut offset, X25519_PK_LEN)?
        .try_into()
        .map_err(|_| CryptoError::VerificationFailed)?;
    let nonce: [u8; PQ_NONCE_LEN] = take(&mut offset, PQ_NONCE_LEN)?
        .try_into()
        .map_err(|_| CryptoError::VerificationFailed)?;

    let sig_alg = SignatureAlgorithm::from_u8(take(&mut offset, 1)?[0])?;
    let sig_len = u32::from_le_bytes(
        take(&mut offset, 4)?
            .try_into()
            .map_err(|_| CryptoError::VerificationFailed)?,
    ) as usize;
    let sig_bytes = take(&mut offset, sig_len)?.to_vec();
    let signature = Signature::from_bytes(sig_alg, sig_bytes)?;

    if offset != bytes.len() {
        return Err(CryptoError::VerificationFailed);
    }

    Ok((version, chain_id, pk, kem_payload, x25519_pk, nonce, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Network;

    #[test]
    fn pq_handshake_wire_serde_and_redacted_debug_invariants() {
        let chain_id = Network::Testnet.chain_id();
        let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice kp");
        let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob kp");

        let (initiator_state, init) =
            PqInitiatorState::initiate(chain_id, &alice_kp).expect("initiate");

        // Verify binary & JSON roundtrips for PqHandshakeInit.
        let init_wire = init.to_bytes().expect("init to_bytes");
        assert!(init_wire.len() < MAX_PQ_HANDSHAKE_BYTES);
        assert_eq!(
            PqHandshakeInit::from_bytes(&init_wire).expect("init from_bytes"),
            init
        );
        let init_json = serde_json::to_string(&init).expect("init json");
        assert_eq!(
            serde_json::from_str::<PqHandshakeInit>(&init_json).expect("init from json"),
            init
        );

        // Verify PqInitiatorState Debug redacts secrets.
        let init_state_dbg = format!("{initiator_state:?}");
        assert!(init_state_dbg.contains("ml_kem_dk: \"<REDACTED>\""));
        assert!(init_state_dbg.contains("x25519_sk: \"<REDACTED>\""));

        let (resp, mut bob_cipher) =
            respond_pq_handshake(chain_id, &bob_kp, &init).expect("respond");

        let resp_wire = resp.to_bytes().expect("resp to_bytes");
        assert!(resp_wire.len() < MAX_PQ_HANDSHAKE_BYTES);
        assert_eq!(
            PqHandshakeResponse::from_bytes(&resp_wire).expect("resp from_bytes"),
            resp
        );
        let resp_json = serde_json::to_string(&resp).expect("resp json");
        assert_eq!(
            serde_json::from_str::<PqHandshakeResponse>(&resp_json).expect("resp from json"),
            resp
        );

        let mut alice_cipher = initiator_state.complete(&resp).expect("complete");
        assert_eq!(alice_cipher.session_id(), bob_cipher.session_id());
        assert_eq!(
            alice_cipher.peer_address(),
            Address::from_public_key(bob_kp.public_key())
        );
        assert_eq!(
            bob_cipher.peer_address(),
            Address::from_public_key(alice_kp.public_key())
        );

        // Verify PqSessionCipher Debug contains zero secret key / IV salt material.
        for cipher in [&alice_cipher, &bob_cipher] {
            let dbg = format!("{cipher:?}");
            assert!(dbg.contains("tx_key: \"<REDACTED>\""));
            assert!(dbg.contains("rx_key: \"<REDACTED>\""));
            assert!(dbg.contains("tx_iv_salt: \"<REDACTED>\""));
            assert!(dbg.contains("rx_iv_salt: \"<REDACTED>\""));
            assert!(!dbg.contains(&hex::encode(*cipher.tx_key)));
            assert!(!dbg.contains(&hex::encode(*cipher.rx_key)));
            assert!(!dbg.contains(&hex::encode(*cipher.tx_iv_salt)));
            assert!(!dbg.contains(&hex::encode(*cipher.rx_iv_salt)));
            assert!(!dbg.contains(&format!("{:?}", *cipher.tx_key)));
            assert!(!dbg.contains(&format!("{:?}", *cipher.rx_key)));
        }

        // Verify directional encryption roundtrip and sequence overflow guard.
        let frame = alice_cipher
            .encrypt(b"hello post-quantum world")
            .expect("encrypt");
        assert_eq!(
            bob_cipher.decrypt(&frame).expect("decrypt"),
            b"hello post-quantum world"
        );

        // Verify low-order X25519 point (all zeros) is strictly rejected even with valid signature.
        let mut bad_init = init;
        bad_init.x25519_pk = [0u8; X25519_PK_LEN];
        let bad_hash = compute_init_transcript_hash(
            bad_init.version,
            bad_init.chain_id,
            &bad_init.initiator_mldsa_pk,
            &bad_init.ml_kem_ek,
            &bad_init.x25519_pk,
            &bad_init.client_nonce,
        );
        bad_init.signature = alice_kp
            .sign(bad_hash.as_bytes(), &pq_transport_signing_context(chain_id))
            .expect("sign low-order point");
        assert_eq!(
            respond_pq_handshake(chain_id, &bob_kp, &bad_init).unwrap_err(),
            CryptoError::VerificationFailed
        );
    }

    #[test]
    fn pq_cipher_rejects_sequence_overflow_and_oversized_plaintext() {
        let chain_id = Network::Testnet.chain_id();
        let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice kp");
        let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob kp");
        let (init_state, init) =
            PqInitiatorState::initiate(chain_id, &alice_kp).expect("initiate");
        let (resp, _bob_cipher) = respond_pq_handshake(chain_id, &bob_kp, &init).expect("respond");
        let mut alice_cipher = init_state.complete(&resp).expect("complete");

        let oversized = vec![0u8; MAX_PQ_FRAME_PLAINTEXT + 1];
        assert!(alice_cipher.encrypt(&oversized).is_err());

        alice_cipher.tx_seq = u64::MAX;
        assert_eq!(
            alice_cipher.encrypt(b"overflow").unwrap_err(),
            CryptoError::KeyDerivationFailed
        );
        assert_eq!(alice_cipher.tx_seq(), u64::MAX);
    }
}
