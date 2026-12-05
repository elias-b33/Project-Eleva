//! Project Eleva (`ELV`) — Post-Quantum Cryptographic Primitives & Keystore.
//!
//! Standards implemented:
//! - **NIST FIPS 204** (`ML-DSA-87`): Primary digital signatures with domain-separation context strings.
//! - **NIST FIPS 205** (`SLH-DSA-SHA2-256s` / `SLH-DSA-SHAKE-256s`, opt-in `--features slh-dsa`):
//!   Stateless hash-based secondary signature schemes for cryptographic agility.
//! - **NIST FIPS 180-4** (`SHA-384`): Cryptographic hashing and binary Merkle trees.
//! - **BIP-350** (`Bech32m`): Cryptographically agile account addresses.
//! - **BIP-39 + RFC 5869** (`HKDF-SHA384`): Deterministic post-quantum HD key derivation.
//! - **RFC 9106 + NIST SP 800-38D** (`Argon2id` + `AES-256-GCM`): Encrypted local keystores.

pub mod address;
pub mod error;
pub mod hash;
pub mod pq_transport;
pub mod side_channel;
pub mod signature;
pub mod signer;
pub mod wallet;

pub use address::{ADDRESS_RAW_LEN, ADDRESS_VERSION_V1, Address, Network};
pub use error::CryptoError;
pub use hash::{
    HASH_DOMAIN_PREFIX, Hash384, TAG_ADDR, TAG_BLOCK_HDR, TAG_GENESIS, TAG_MERKLE_LEAF,
    TAG_MERKLE_NODE, TAG_STATE_LEAF, TAG_TXID, TAG_VOTE, merkle_root, raw_sha384, tagged_hash,
    tagged_hash_parts,
};
pub use pq_transport::{
    MAX_PQ_FRAME_CIPHERTEXT, MAX_PQ_FRAME_PLAINTEXT, MAX_PQ_HANDSHAKE_BYTES, ML_KEM_1024_CT_LEN,
    ML_KEM_1024_EK_LEN, PQ_TRANSPORT_VERSION_V1, PqEncryptedFrame, PqHandshakeInit,
    PqHandshakeResponse, PqInitiatorState, PqSessionCipher, pq_transport_signing_context,
    respond_pq_handshake,
};
pub use side_channel::{
    DUDECT_THRESHOLD, TimingAuditCase, TimingAuditReport, WelchAccumulator, ct_eq_bytes,
    ct_eq_hash384, ct_select_u64, run_dudect_timing_suite,
};
pub use signature::{
    KeyPair, MAX_FIPS204_CONTEXT_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN,
    PublicKey, SecretKey, Signature, SignatureAlgorithm, block_signing_context, tx_signing_context,
    vote_signing_context,
};
pub use signer::ExternalSigner;
#[cfg(feature = "slh-dsa")]
pub use signature::{
    SLH_DSA_SHA2_256S_PK_LEN, SLH_DSA_SHA2_256S_SIG_LEN, SLH_DSA_SHA2_256S_SK_LEN,
    SLH_DSA_SHAKE_256S_PK_LEN, SLH_DSA_SHAKE_256S_SIG_LEN, SLH_DSA_SHAKE_256S_SK_LEN,
};
pub use wallet::{
    DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, EncryptedKeystore,
    HdWallet, KdfParams, MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST,
    MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST, MnemonicPhrase,
    write_private_file_atomic,
};
