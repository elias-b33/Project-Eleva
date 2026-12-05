use crate::error::CryptoError;
use crate::hash::{TAG_ADDR, tagged_hash_parts};
use crate::signature::{PublicKey, SignatureAlgorithm};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Current binary address version byte.
pub const ADDRESS_VERSION_V1: u8 = 0x01;

/// Raw binary address length: `version (1) || alg_id (1) || pk_hash (32)`.
pub const ADDRESS_RAW_LEN: usize = 34;

/// Project Eleva networks with distinct chain IDs and Bech32m HRPs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Network {
    /// Local single-node development and demos (`delv1...`).
    Devnet,
    /// Multi-node experimental Tendermint testnet (`telv1...`).
    Testnet,
    /// Reserved mainnet identifier (`elv1...`) — NOT launched.
    MainnetReserved,
}

impl Network {
    pub const fn chain_id(self) -> u64 {
        match self {
            Self::Devnet => 0x454C_5641_0000_0001,
            Self::Testnet => 0x454C_5641_0000_0002,
            Self::MainnetReserved => 0x454C_5641_0000_0000,
        }
    }

    pub const fn hrp_str(self) -> &'static str {
        match self {
            Self::Devnet => "delv",
            Self::Testnet => "telv",
            Self::MainnetReserved => "elv",
        }
    }

    pub fn from_hrp(hrp: &str) -> Result<Self, CryptoError> {
        match hrp {
            "delv" => Ok(Self::Devnet),
            "telv" => Ok(Self::Testnet),
            "elv" => Ok(Self::MainnetReserved),
            other => Err(CryptoError::InvalidAddress(format!(
                "unknown network HRP '{other}'"
            ))),
        }
    }

    pub fn from_chain_id(chain_id: u64) -> Option<Self> {
        match chain_id {
            0x454C_5641_0000_0001 => Some(Self::Devnet),
            0x454C_5641_0000_0002 => Some(Self::Testnet),
            0x454C_5641_0000_0000 => Some(Self::MainnetReserved),
            _ => None,
        }
    }
}

/// 34-byte cryptographically agile Eleva account address:
/// `[version: u8][alg_id: u8][SHA-384("ELEVA-v1:ADDR\0" || version || alg_id || pk)[0..32]]`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address([u8; ADDRESS_RAW_LEN]);

impl Address {
    /// Sentinel zero address used solely as genesis block proposer.
    pub const ZERO: Self = Self([0u8; ADDRESS_RAW_LEN]);

    /// Derives a version-1 Eleva address from a validated post-quantum public key.
    pub fn from_public_key(pk: &PublicKey) -> Self {
        let version = ADDRESS_VERSION_V1;
        let alg_id = pk.algorithm().to_u8();
        let digest = tagged_hash_parts(TAG_ADDR, &[&[version], &[alg_id], pk.as_bytes()]);
        let mut raw = [0u8; ADDRESS_RAW_LEN];
        raw[0] = version;
        raw[1] = alg_id;
        raw[2..].copy_from_slice(&digest.as_bytes()[..32]);
        Self(raw)
    }

    /// Constructs an `Address` from 34 raw bytes, validating version and algorithm discriminant
    /// unless `allow_zero` is true and all bytes are zero.
    pub fn from_raw_bytes(bytes: [u8; ADDRESS_RAW_LEN], allow_zero: bool) -> Result<Self, CryptoError> {
        if bytes == [0u8; ADDRESS_RAW_LEN] {
            if allow_zero {
                return Ok(Self::ZERO);
            }
            return Err(CryptoError::InvalidAddress(
                "zero address is not valid in this context".into(),
            ));
        }
        if bytes[0] != ADDRESS_VERSION_V1 {
            return Err(CryptoError::InvalidAddress(format!(
                "unsupported address version 0x{:02x}",
                bytes[0]
            )));
        }
        let _ = SignatureAlgorithm::from_u8(bytes[1])?;
        Ok(Self(bytes))
    }

    pub fn try_from_slice(slice: &[u8], allow_zero: bool) -> Result<Self, CryptoError> {
        let arr: [u8; ADDRESS_RAW_LEN] = slice.try_into().map_err(|_| {
            CryptoError::InvalidAddress(format!(
                "expected {ADDRESS_RAW_LEN} raw bytes, got {}",
                slice.len()
            ))
        })?;
        Self::from_raw_bytes(arr, allow_zero)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; ADDRESS_RAW_LEN] {
        &self.0
    }

    #[inline]
    pub const fn version(&self) -> u8 {
        self.0[0]
    }

    #[inline]
    pub fn algorithm(&self) -> Result<SignatureAlgorithm, CryptoError> {
        SignatureAlgorithm::from_u8(self.0[1])
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; ADDRESS_RAW_LEN]
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Encodes the address as a BIP-350 **Bech32m** string for `network`.
    pub fn to_bech32m(&self, network: Network) -> Result<String, CryptoError> {
        if self.is_zero() {
            return Err(CryptoError::InvalidAddress(
                "cannot Bech32m-encode the sentinel zero address".into(),
            ));
        }
        let hrp = Hrp::parse(network.hrp_str())
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        bech32::encode::<Bech32m>(hrp, &self.0)
            .map_err(|e| CryptoError::InvalidAddress(e.to_string()))
    }

    /// Decodes a BIP-350 **Bech32m** address string, strictly rejecting legacy Bech32 checksums.
    pub fn from_bech32m(encoded: &str) -> Result<(Network, Self), CryptoError> {
        let checked = CheckedHrpstring::new::<Bech32m>(encoded)
            .map_err(|e| CryptoError::InvalidAddress(format!("invalid Bech32m encoding: {e}")))?;
        let hrp_str = checked.hrp().as_str().to_ascii_lowercase();
        let network = Network::from_hrp(&hrp_str)?;
        let raw: Vec<u8> = checked.byte_iter().collect();
        let addr = Self::try_from_slice(&raw, false)?;
        Ok((network, addr))
    }

    /// Decodes a Bech32m address and requires it to belong to `expected` network.
    ///
    /// Prefer this over [`Self::from_bech32m`] whenever the caller knows which network it serves:
    /// it rejects addresses for other networks (wrong HRP) and, like `from_bech32m`, the zero
    /// address. Surrounding whitespace is ignored.
    pub fn from_bech32m_for(encoded: &str, expected: Network) -> Result<Self, CryptoError> {
        let (network, addr) = Self::from_bech32m(encoded.trim())?;
        if network != expected {
            return Err(CryptoError::InvalidAddress(format!(
                "address is for network {network:?} (HRP '{}'), expected {expected:?} (HRP '{}')",
                network.hrp_str(),
                expected.hrp_str()
            )));
        }
        Ok(addr)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            write!(f, "Address(ZERO)")
        } else {
            write!(f, "Address(0x{})", self.to_hex())
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            f.write_str("0x00000000000000000000000000000000000000000000000000000000000000000000")
        } else {
            f.write_str(&self.to_hex())
        }
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

/// Network-agnostic deserialization: accepts Bech32m for *any* network as well as raw hex
/// (including the zero sentinel, which genesis and block headers need). Code that handles
/// user-supplied addresses must re-check the network, e.g. via [`Address::from_bech32m_for`].
impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if let Ok((_net, addr)) = Self::from_bech32m(&s) {
            return Ok(addr);
        }
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        Self::try_from_slice(&bytes, true).map_err(serde::de::Error::custom)
    }
}
