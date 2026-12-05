use crate::error::CryptoError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha384};
use std::fmt;
use std::str::FromStr;

/// Global domain prefix for all Project Eleva protocol hashes.
pub const HASH_DOMAIN_PREFIX: &[u8] = b"ELEVA-v1:";

/// Domain separation tags (PROTOCOL.md Section 4.1).
pub const TAG_ADDR: &str = "ADDR";
pub const TAG_TXID: &str = "TXID";
pub const TAG_MERKLE_LEAF: &str = "MERKLE_LEAF";
pub const TAG_MERKLE_NODE: &str = "MERKLE_NODE";
pub const TAG_STATE_LEAF: &str = "STATE_LEAF";
pub const TAG_BLOCK_HDR: &str = "BLOCK_HDR";
pub const TAG_GENESIS: &str = "GENESIS";
pub const TAG_VOTE: &str = "VOTE";

/// A 48-byte (384-bit) SHA-384 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash384(pub [u8; 48]);

impl Default for Hash384 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Hash384 {
    pub const ZERO: Self = Self([0u8; 48]);
    pub const LEN: usize = 48;

    #[inline]
    pub const fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; 48] = slice
            .try_into()
            .map_err(|_| CryptoError::InvalidHashLength(slice.len()))?;
        Ok(Self(arr))
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 48]
    }
}

impl fmt::Display for Hash384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash384({})", self.to_hex())
    }
}

impl FromStr for Hash384 {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|_| CryptoError::InvalidHashHex)?;
        Self::try_from_slice(&bytes)
    }
}

impl Serialize for Hash384 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash384 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Computes raw NIST FIPS 180-4 SHA-384 over `data`.
pub fn raw_sha384(data: &[u8]) -> Hash384 {
    let mut hasher = Sha384::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut bytes = [0u8; 48];
    bytes.copy_from_slice(&out);
    Hash384(bytes)
}

/// Computes domain-separated SHA-384:
/// `SHA-384("ELEVA-v1:" || tag || 0x00 || data)`.
pub fn tagged_hash(tag: &str, data: &[u8]) -> Hash384 {
    tagged_hash_parts(tag, &[data])
}

/// Computes domain-separated SHA-384 over a sequence of byte slices without intermediate allocation.
pub fn tagged_hash_parts(tag: &str, parts: &[&[u8]]) -> Hash384 {
    let mut hasher = Sha384::new();
    hasher.update(HASH_DOMAIN_PREFIX);
    hasher.update(tag.as_bytes());
    hasher.update([0x00u8]);
    for part in parts {
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 48];
    bytes.copy_from_slice(&out);
    Hash384(bytes)
}

/// Computes a deterministic SHA-384 binary Merkle root over `leaves`.
///
/// - Empty slice returns `Hash384::ZERO`.
/// - Leaves are hashed with `TAG_MERKLE_LEAF` and internal nodes with `TAG_MERKLE_NODE`
///   to prevent second-preimage attacks between leaf and internal levels.
/// - Odd levels duplicate the final node (and callers commit exact item counts in headers).
pub fn merkle_root(leaves: &[Hash384]) -> Hash384 {
    if leaves.is_empty() {
        return Hash384::ZERO;
    }

    let mut level: Vec<Hash384> = leaves
        .iter()
        .map(|leaf| tagged_hash(TAG_MERKLE_LEAF, leaf.as_bytes()))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                left
            };
            next.push(tagged_hash_parts(
                TAG_MERKLE_NODE,
                &[left.as_bytes(), right.as_bytes()],
            ));
            idx += 2;
        }
        level = next;
    }

    level[0]
}
