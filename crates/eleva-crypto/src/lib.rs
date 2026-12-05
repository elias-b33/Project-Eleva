//! Project Eleva (`ELV`) — Post-Quantum Cryptographic Primitives & Keystore.
//!
//! Standards implemented:
//! - **NIST FIPS 204** (`ML-DSA-87`): Digital signatures with domain-separation context strings.
//! - **NIST FIPS 180-4** (`SHA-384`): Cryptographic hashing and binary Merkle trees.
//! - **BIP-350** (`Bech32m`): Cryptographically agile account addresses.
//! - **BIP-39 + RFC 5869** (`HKDF-SHA384`): Deterministic post-quantum HD key derivation.
//! - **RFC 9106 + NIST SP 800-38D** (`Argon2id` + `AES-256-GCM`): Encrypted local keystores.

pub mod address;
pub mod error;
pub mod hash;
pub mod signature;
pub mod wallet;

pub use address::{ADDRESS_RAW_LEN, ADDRESS_VERSION_V1, Address, Network};
pub use error::CryptoError;
pub use hash::{
    HASH_DOMAIN_PREFIX, Hash384, TAG_ADDR, TAG_BLOCK_HDR, TAG_GENESIS, TAG_MERKLE_LEAF,
    TAG_MERKLE_NODE, TAG_STATE_LEAF, TAG_TXID, TAG_VOTE, merkle_root, raw_sha384, tagged_hash,
    tagged_hash_parts,
};
pub use signature::{
    KeyPair, MAX_FIPS204_CONTEXT_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN,
    PublicKey, SecretKey, Signature, SignatureAlgorithm, block_signing_context, tx_signing_context,
    vote_signing_context,
};
pub use wallet::{
    DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, EncryptedKeystore,
    HdWallet, KdfParams, MIN_ARGON2_M_COST_KIB, MnemonicPhrase,
};
