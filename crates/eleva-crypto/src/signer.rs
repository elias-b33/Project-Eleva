//! Hardware-wallet & air-gapped external signer abstraction (`ExternalSigner`).
//!
//! Decouples transaction, block, vault, and handshake signing from raw in-memory secret keys
//! so software [`KeyPair`]s, offline air-gapped USB/QR signers, and future FIPS 204/205
//! hardware wallets / PKCS#11 HSMs share one unified zero-secret-leakage signing boundary.

use crate::address::Address;
use crate::error::CryptoError;
use crate::signature::{KeyPair, PublicKey, Signature, SignatureAlgorithm};

/// Abstract post-quantum signing backend (software keypair, air-gapped offline signer, or hardware device).
pub trait ExternalSigner {
    /// Returns the signer's public verification key.
    fn public_key(&self) -> &PublicKey;

    /// Returns the post-quantum signature algorithm implemented by this signer.
    fn algorithm(&self) -> SignatureAlgorithm {
        self.public_key().algorithm()
    }

    /// Returns the canonical Eleva [`Address`] bound to this signer's public key and algorithm.
    fn address(&self) -> Address {
        Address::from_public_key(self.public_key())
    }

    /// Signs `message` with FIPS 204/205 domain-separation `context`.
    fn sign_domain_separated(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, CryptoError>;
}

impl ExternalSigner for KeyPair {
    fn public_key(&self) -> &PublicKey {
        KeyPair::public_key(self)
    }

    fn sign_domain_separated(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature, CryptoError> {
        KeyPair::sign(self, message, context)
    }
}
