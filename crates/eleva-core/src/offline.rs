//! Air-Gapped Cold-Signing Protocol (PSBT-style), Watch-Only Account Export,
//! and Dual-Device Hybrid Quantum Vault Offline Co-Signing.
//!
//! ## Security Design (Fail-Closed & Anti-Deception)
//! - **Watch-Only Accounts (`ELEVA-WATCH-ONLY-v1`)**: Export public verification keys and
//!   Bech32m addresses with SHA-384 integrity binding. Never contain secret material.
//! - **Unsigned Air-Gap Packages (`ELEVA-OFFLINE-TX-v1`)**: Bind canonical ECBE bytes
//!   alongside human-readable transaction fields and a visual Short Authentication String
//!   (`SAS` fingerprint, `XXXX-XXXX`) derived from the exact FIPS 204/205 signing digest.
//!   On verification (`verify_and_extract`), every single human-readable field is recomputed
//!   from the decoded canonical ECBE bytes and compared byte-for-byte, defeating a
//!   compromised online host attempting display deception even if it forges the envelope
//!   checksum.
//! - **Signed Broadcast Packages (`ELEVA-SIGNED-TX-v1`)**: Produced strictly offline via
//!   [`eleva_crypto::ExternalSigner`] after verifying the unsigned package; verified before
//!   broadcast with optional cross-checking against the originating unsigned package to
//!   prevent package-swap attacks.
//! - **Dual-Device Hybrid Quantum Vault Co-Signing (`ELEVA-OFFLINE-VAULT-v1` /
//!   `ELEVA-VAULT-PARTIAL-SIG-v1`)**: Allows an ML-DSA-87 cold signer and an independent
//!   SLH-DSA cold signer to co-sign a [`HybridVaultWithdrawal`] without private keys ever
//!   meeting on the same machine.

use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{MAX_MEMO_BYTES, PROTOCOL_VERSION_V1, format_elv};
use crate::error::CoreError;
use crate::transaction::{Transaction, UnsignedTransaction};
use crate::vault::{
    HybridVault, HybridVaultWithdrawal, UnsignedVaultWithdrawal, is_slh_dsa, vault_primary_context,
    vault_secondary_context,
};
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, CryptoError, ExternalSigner, Hash384, Network, PublicKey, Signature,
    SignatureAlgorithm, tagged_hash, tagged_hash_parts, tx_signing_context,
};
use serde::{Deserialize, Serialize};

/// Format tag for watch-only account export envelopes.
pub const WATCH_ONLY_FORMAT: &str = "ELEVA-WATCH-ONLY-v1";

/// Format tag for unsigned offline transaction signing packages.
pub const UNSIGNED_TX_FORMAT: &str = "ELEVA-OFFLINE-TX-v1";

/// Format tag for signed offline broadcast packages.
pub const SIGNED_TX_FORMAT: &str = "ELEVA-SIGNED-TX-v1";

/// Format tag for unsigned hybrid quantum vault withdrawal air-gap packages.
pub const UNSIGNED_VAULT_FORMAT: &str = "ELEVA-OFFLINE-VAULT-v1";

/// Format tag for individual cold-signer partial signatures on a hybrid quantum vault withdrawal.
pub const VAULT_PARTIAL_SIG_FORMAT: &str = "ELEVA-VAULT-PARTIAL-SIG-v1";

const TAG_WATCH_ONLY_CHECKSUM: &str = "OFFLINE_WATCH_ONLY";
const TAG_OFFLINE_TX_DIGEST: &str = "OFFLINE_TX_DIGEST";
const TAG_OFFLINE_TX_ENVELOPE: &str = "OFFLINE_TX_ENVELOPE";
const TAG_SIGNED_TX_ENVELOPE: &str = "OFFLINE_SIGNED_ENVELOPE";
const TAG_OFFLINE_VAULT_DIGEST: &str = "OFFLINE_VAULT_DIGEST";
const TAG_OFFLINE_VAULT_ENVELOPE: &str = "OFFLINE_VAULT_ENVELOPE";
const TAG_VAULT_PARTIAL_ENVELOPE: &str = "OFFLINE_VAULT_PARTIAL";

/// Formats the visual Short Authentication String (`XXXX-XXXX`) from the first 8 hex characters
/// of a SHA-384 signing digest for out-of-band air-gap verification.
pub fn format_sas_fingerprint(digest_hex: &str) -> String {
    let prefix: String = digest_hex
        .chars()
        .take(8)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if prefix.len() >= 8 {
        format!("{}-{}", &prefix[..4], &prefix[4..8])
    } else {
        prefix
    }
}

fn network_canonical_label(network: Network) -> &'static str {
    match network {
        Network::Devnet => "Devnet",
        Network::Testnet => "Testnet",
        Network::MainnetReserved => "MainnetReserved",
    }
}

/// Computes a collision-free domain-separated SHA-384 digest over length-prefixed byte fields.
fn hash_canonical_fields(tag: &str, fields: &[&[u8]]) -> Result<Hash384, CoreError> {
    let total_hint: usize = fields.iter().map(|f| 4 + f.len()).sum();
    let mut enc = Encoder::with_capacity(total_hint);
    for field in fields {
        enc.write_bytes(field)?;
    }
    Ok(tagged_hash(tag, enc.as_bytes()))
}

fn decode_canonical_hex(field: &str, hex_str: &str) -> Result<Vec<u8>, CoreError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| CoreError::Encoding(format!("invalid hex in {field}: {e}")))?;
    if hex::encode(&bytes) != hex_str {
        return Err(CoreError::Encoding(format!(
            "non-canonical hex encoding in {field} (must be lowercase hex without whitespace)"
        )));
    }
    Ok(bytes)
}

fn compute_tx_signing_digest(tx: &UnsignedTransaction) -> Result<(Vec<u8>, Hash384), CoreError> {
    let unsigned_bytes = tx.encode_signing_bytes()?;
    let ctx = tx_signing_context(tx.chain_id);
    let digest = tagged_hash_parts(TAG_OFFLINE_TX_DIGEST, &[&ctx, &unsigned_bytes]);
    Ok((unsigned_bytes, digest))
}

fn validate_unsigned_tx_structure(
    tx: &UnsignedTransaction,
    network: Network,
) -> Result<(), CoreError> {
    if tx.version != PROTOCOL_VERSION_V1 {
        return Err(CoreError::UnsupportedVersion {
            expected: PROTOCOL_VERSION_V1,
            actual: tx.version,
        });
    }
    let expected_chain_id = network.chain_id();
    if tx.chain_id != expected_chain_id {
        return Err(CoreError::ChainIdMismatch {
            expected: expected_chain_id,
            actual: tx.chain_id,
        });
    }
    if tx.memo.len() > MAX_MEMO_BYTES {
        return Err(CoreError::SizeLimitExceeded {
            field: "tx.memo",
            actual: tx.memo.len(),
            max: MAX_MEMO_BYTES,
        });
    }
    if tx.sender.is_zero() || tx.recipient.is_zero() {
        return Err(CoreError::Crypto(CryptoError::InvalidAddress(
            "zero address not permitted in air-gap transaction".into(),
        )));
    }
    if tx.sender.algorithm()? != tx.sig_alg {
        return Err(CoreError::SenderAddressMismatch);
    }
    if tx.amount == 0 {
        return Err(CoreError::ZeroAmount);
    }
    tx.amount
        .checked_add(tx.fee)
        .ok_or(CoreError::ArithmeticOverflow)?;
    Ok(())
}

/// Public watch-only account export for online/hot coordinators.
///
/// Contains strictly public verification material and a SHA-384 integrity checksum;
/// never carries private keys, seeds, or mnemonics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchOnlyAccount {
    pub format: String,
    pub network: Network,
    pub address_bech32m: String,
    pub algorithm: SignatureAlgorithm,
    pub public_key_hex: String,
    pub label: String,
    pub checksum_sha384: String,
}

impl WatchOnlyAccount {
    /// Builds a verified watch-only account export from a post-quantum [`PublicKey`].
    pub fn from_public_key(
        pk: &PublicKey,
        network: Network,
        label: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let addr = Address::from_public_key(pk);
        let address_bech32m = addr.to_bech32m(network)?;
        let algorithm = pk.algorithm();
        let public_key_hex = hex::encode(pk.as_bytes());
        let label = label.into();
        let checksum_sha384 = Self::compute_checksum(
            WATCH_ONLY_FORMAT,
            network,
            &address_bech32m,
            algorithm,
            &public_key_hex,
            &label,
        )?
        .to_hex();

        Ok(Self {
            format: WATCH_ONLY_FORMAT.to_string(),
            network,
            address_bech32m,
            algorithm,
            public_key_hex,
            label,
            checksum_sha384,
        })
    }

    fn compute_checksum(
        format: &str,
        network: Network,
        address_bech32m: &str,
        algorithm: SignatureAlgorithm,
        public_key_hex: &str,
        label: &str,
    ) -> Result<Hash384, CoreError> {
        hash_canonical_fields(
            TAG_WATCH_ONLY_CHECKSUM,
            &[
                format.as_bytes(),
                network_canonical_label(network).as_bytes(),
                &network.chain_id().to_le_bytes(),
                address_bech32m.as_bytes(),
                &[algorithm.to_u8()],
                public_key_hex.as_bytes(),
                label.as_bytes(),
            ],
        )
    }

    /// Strictly validates format tag, SHA-384 checksum, public key decoding, algorithm binding,
    /// and re-derived Bech32m address equivalence.
    pub fn verify(&self) -> Result<(Address, PublicKey), CoreError> {
        if self.format != WATCH_ONLY_FORMAT {
            return Err(CoreError::Encoding(format!(
                "invalid watch-only format '{}', expected '{WATCH_ONLY_FORMAT}'",
                self.format
            )));
        }

        let expected_checksum = Self::compute_checksum(
            &self.format,
            self.network,
            &self.address_bech32m,
            self.algorithm,
            &self.public_key_hex,
            &self.label,
        )?
        .to_hex();
        if self.checksum_sha384 != expected_checksum {
            return Err(CoreError::Encoding(
                "watch-only account SHA-384 checksum mismatch".into(),
            ));
        }

        let pk_bytes = decode_canonical_hex("watch_only.public_key_hex", &self.public_key_hex)?;
        let pk = PublicKey::from_bytes(self.algorithm, pk_bytes)?;
        if pk.algorithm() != self.algorithm {
            return Err(CoreError::Encoding(
                "watch-only account public key algorithm mismatch".into(),
            ));
        }

        let derived_addr = Address::from_public_key(&pk);
        let derived_bech32m = derived_addr.to_bech32m(self.network)?;
        if derived_bech32m != self.address_bech32m {
            return Err(CoreError::Encoding(format!(
                "watch-only address mismatch: declared '{}' does not match derived '{}'",
                self.address_bech32m, derived_bech32m
            )));
        }

        let (parsed_net, parsed_addr) = Address::from_bech32m(&self.address_bech32m)?;
        if parsed_net != self.network || parsed_addr != derived_addr {
            return Err(CoreError::Encoding(
                "watch-only Bech32m address network or payload mismatch".into(),
            ));
        }

        Ok((derived_addr, pk))
    }

    /// Serializes this watch-only account to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Encoding(e.to_string()))
    }
}

/// Unsigned air-gap signing package (`ELEVA-OFFLINE-TX-v1`) transferred from an online
/// watch-only host to an air-gapped cold signer.
///
/// Every human-readable field is cryptographically cross-checked against the canonical ECBE
/// payload during [`Self::verify_and_extract`], defeating display-deception attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedSigningPackage {
    pub format: String,
    pub network: Network,
    pub chain_id: u64,
    pub sender_bech32m: String,
    pub recipient_bech32m: String,
    pub amount_atomic: u64,
    pub amount_elv: String,
    pub fee_atomic: u64,
    pub fee_elv: String,
    pub nonce: u64,
    pub memo_utf8_lossy: String,
    pub algorithm: SignatureAlgorithm,
    pub unsigned_ecbe_hex: String,
    pub signing_digest_sha384: String,
    pub sas_fingerprint: String,
    pub envelope_checksum_sha384: String,
}

impl UnsignedSigningPackage {
    /// Builds a fail-closed unsigned air-gap signing package from a canonical [`UnsignedTransaction`].
    pub fn from_unsigned_tx(
        tx: &UnsignedTransaction,
        network: Network,
    ) -> Result<Self, CoreError> {
        validate_unsigned_tx_structure(tx, network)?;

        let (unsigned_bytes, signing_digest) = compute_tx_signing_digest(tx)?;
        let unsigned_ecbe_hex = hex::encode(&unsigned_bytes);
        let signing_digest_sha384 = signing_digest.to_hex();
        let sas_fingerprint = format_sas_fingerprint(&signing_digest_sha384);

        let sender_bech32m = tx.sender.to_bech32m(network)?;
        let recipient_bech32m = tx.recipient.to_bech32m(network)?;
        let amount_atomic = tx.amount;
        let amount_elv = format_elv(tx.amount);
        let fee_atomic = tx.fee;
        let fee_elv = format_elv(tx.fee);
        let nonce = tx.nonce;
        let memo_utf8_lossy = String::from_utf8_lossy(&tx.memo).into_owned();
        let algorithm = tx.sig_alg;

        let mut pkg = Self {
            format: UNSIGNED_TX_FORMAT.to_string(),
            network,
            chain_id: tx.chain_id,
            sender_bech32m,
            recipient_bech32m,
            amount_atomic,
            amount_elv,
            fee_atomic,
            fee_elv,
            nonce,
            memo_utf8_lossy,
            algorithm,
            unsigned_ecbe_hex,
            signing_digest_sha384,
            sas_fingerprint,
            envelope_checksum_sha384: String::new(),
        };
        pkg.envelope_checksum_sha384 = pkg.compute_envelope_checksum()?.to_hex();
        Ok(pkg)
    }

    fn compute_envelope_checksum(&self) -> Result<Hash384, CoreError> {
        hash_canonical_fields(
            TAG_OFFLINE_TX_ENVELOPE,
            &[
                self.format.as_bytes(),
                network_canonical_label(self.network).as_bytes(),
                &self.chain_id.to_le_bytes(),
                self.sender_bech32m.as_bytes(),
                self.recipient_bech32m.as_bytes(),
                &self.amount_atomic.to_le_bytes(),
                self.amount_elv.as_bytes(),
                &self.fee_atomic.to_le_bytes(),
                self.fee_elv.as_bytes(),
                &self.nonce.to_le_bytes(),
                self.memo_utf8_lossy.as_bytes(),
                &[self.algorithm.to_u8()],
                self.unsigned_ecbe_hex.as_bytes(),
                self.signing_digest_sha384.as_bytes(),
                self.sas_fingerprint.as_bytes(),
            ],
        )
    }

    /// Strictly verifies envelope integrity, canonical ECBE decoding, chain ID binding,
    /// SHA-384 signing digest, SAS fingerprint, AND byte-for-byte equality of every
    /// human-readable field against the decoded [`UnsignedTransaction`].
    pub fn verify_and_extract(&self) -> Result<UnsignedTransaction, CoreError> {
        if self.format != UNSIGNED_TX_FORMAT {
            return Err(CoreError::Encoding(format!(
                "invalid unsigned package format '{}', expected '{UNSIGNED_TX_FORMAT}'",
                self.format
            )));
        }

        let expected_chain_id = self.network.chain_id();
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            });
        }

        let expected_checksum = self.compute_envelope_checksum()?.to_hex();
        if self.envelope_checksum_sha384 != expected_checksum {
            return Err(CoreError::Encoding(
                "unsigned air-gap package SHA-384 envelope checksum mismatch".into(),
            ));
        }

        let raw_bytes = decode_canonical_hex("unsigned_pkg.unsigned_ecbe_hex", &self.unsigned_ecbe_hex)?;
        let tx = UnsignedTransaction::decode_canonical(&raw_bytes)?;
        validate_unsigned_tx_structure(&tx, self.network)?;

        let (reencoded, computed_digest) = compute_tx_signing_digest(&tx)?;
        if reencoded != raw_bytes {
            return Err(CoreError::Encoding(
                "unsigned ECBE bytes are not in canonical form".into(),
            ));
        }

        // Anti-deception verification: EVERY human-readable field must match decoded ECBE bytes.
        let expected_sender = tx.sender.to_bech32m(self.network)?;
        if self.sender_bech32m != expected_sender {
            return Err(CoreError::Encoding(format!(
                "display deception detected: sender_bech32m '{}' != ECBE sender '{}'",
                self.sender_bech32m, expected_sender
            )));
        }
        let expected_recipient = tx.recipient.to_bech32m(self.network)?;
        if self.recipient_bech32m != expected_recipient {
            return Err(CoreError::Encoding(format!(
                "display deception detected: recipient_bech32m '{}' != ECBE recipient '{}'",
                self.recipient_bech32m, expected_recipient
            )));
        }
        if self.amount_atomic != tx.amount {
            return Err(CoreError::Encoding(format!(
                "display deception detected: amount_atomic {} != ECBE amount {}",
                self.amount_atomic, tx.amount
            )));
        }
        let expected_amount_elv = format_elv(tx.amount);
        if self.amount_elv != expected_amount_elv {
            return Err(CoreError::Encoding(format!(
                "display deception detected: amount_elv '{}' != ECBE '{}'",
                self.amount_elv, expected_amount_elv
            )));
        }
        if self.fee_atomic != tx.fee {
            return Err(CoreError::Encoding(format!(
                "display deception detected: fee_atomic {} != ECBE fee {}",
                self.fee_atomic, tx.fee
            )));
        }
        let expected_fee_elv = format_elv(tx.fee);
        if self.fee_elv != expected_fee_elv {
            return Err(CoreError::Encoding(format!(
                "display deception detected: fee_elv '{}' != ECBE '{}'",
                self.fee_elv, expected_fee_elv
            )));
        }
        if self.nonce != tx.nonce {
            return Err(CoreError::Encoding(format!(
                "display deception detected: nonce {} != ECBE nonce {}",
                self.nonce, tx.nonce
            )));
        }
        let expected_memo = String::from_utf8_lossy(&tx.memo);
        if self.memo_utf8_lossy != expected_memo {
            return Err(CoreError::Encoding(
                "display deception detected: memo_utf8_lossy != ECBE memo".into(),
            ));
        }
        if self.algorithm != tx.sig_alg {
            return Err(CoreError::Encoding(format!(
                "display deception detected: algorithm {:?} != ECBE {:?}",
                self.algorithm, tx.sig_alg
            )));
        }

        let computed_digest_hex = computed_digest.to_hex();
        if self.signing_digest_sha384 != computed_digest_hex {
            return Err(CoreError::Encoding(
                "display deception detected: signing_digest_sha384 mismatch".into(),
            ));
        }
        let computed_sas = format_sas_fingerprint(&computed_digest_hex);
        if self.sas_fingerprint != computed_sas {
            return Err(CoreError::Encoding(format!(
                "display deception detected: sas_fingerprint '{}' != computed '{}'",
                self.sas_fingerprint, computed_sas
            )));
        }

        Ok(tx)
    }

    /// Serializes this unsigned package to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Encoding(e.to_string()))
    }
}

/// Signed air-gap broadcast package (`ELEVA-SIGNED-TX-v1`) returned from a cold signer
/// to an online watch-only host for verification and RPC broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBroadcastPackage {
    pub format: String,
    pub network: Network,
    pub chain_id: u64,
    pub tx_id: String,
    pub source_signing_digest_sha384: String,
    pub sas_fingerprint: String,
    pub signed_ecbe_hex: String,
    pub envelope_checksum_sha384: String,
}

impl SignedBroadcastPackage {
    /// Verifies `unsigned_pkg` completely, confirms `signer` owns the sender address and
    /// signature algorithm, signs strictly via [`ExternalSigner`], self-verifies the resulting
    /// [`Transaction`], and wraps it in a checksummed [`SignedBroadcastPackage`].
    pub fn sign_offline<S: ExternalSigner>(
        unsigned_pkg: &UnsignedSigningPackage,
        signer: &S,
    ) -> Result<Self, CoreError> {
        let unsigned_tx = unsigned_pkg.verify_and_extract()?;

        if signer.address() != unsigned_tx.sender || signer.algorithm() != unsigned_tx.sig_alg {
            return Err(CoreError::SenderAddressMismatch);
        }

        let payload = unsigned_tx.encode_signing_bytes()?;
        let ctx = tx_signing_context(unsigned_tx.chain_id);
        let sig = signer.sign_domain_separated(&payload, &ctx)?;

        let signed_tx = Transaction {
            unsigned: unsigned_tx,
            sender_pubkey: signer.public_key().as_bytes().to_vec(),
            signature: sig.as_bytes().to_vec(),
        };

        // Fail closed: locally verify the complete PQ signature & protocol invariants before returning.
        signed_tx.verify_stateless(unsigned_pkg.chain_id, 0)?;

        let signed_bytes = signed_tx.encode_canonical()?;
        let signed_ecbe_hex = hex::encode(&signed_bytes);
        let tx_id = signed_tx.tx_id()?.to_hex();

        let mut pkg = Self {
            format: SIGNED_TX_FORMAT.to_string(),
            network: unsigned_pkg.network,
            chain_id: unsigned_pkg.chain_id,
            tx_id,
            source_signing_digest_sha384: unsigned_pkg.signing_digest_sha384.clone(),
            sas_fingerprint: unsigned_pkg.sas_fingerprint.clone(),
            signed_ecbe_hex,
            envelope_checksum_sha384: String::new(),
        };
        pkg.envelope_checksum_sha384 = pkg.compute_envelope_checksum()?.to_hex();
        Ok(pkg)
    }

    fn compute_envelope_checksum(&self) -> Result<Hash384, CoreError> {
        hash_canonical_fields(
            TAG_SIGNED_TX_ENVELOPE,
            &[
                self.format.as_bytes(),
                network_canonical_label(self.network).as_bytes(),
                &self.chain_id.to_le_bytes(),
                self.tx_id.as_bytes(),
                self.source_signing_digest_sha384.as_bytes(),
                self.sas_fingerprint.as_bytes(),
                self.signed_ecbe_hex.as_bytes(),
            ],
        )
    }

    /// Strictly verifies envelope checksum, canonical ECBE decoding, stateless PQ signature
    /// verification, `tx_id`, signing digest & SAS binding, and (when provided) exact
    /// equivalence against `expected_unsigned` to prevent package-swap attacks.
    pub fn verify_and_extract(
        &self,
        expected_unsigned: Option<&UnsignedSigningPackage>,
    ) -> Result<Transaction, CoreError> {
        if self.format != SIGNED_TX_FORMAT {
            return Err(CoreError::Encoding(format!(
                "invalid signed package format '{}', expected '{SIGNED_TX_FORMAT}'",
                self.format
            )));
        }

        let expected_chain_id = self.network.chain_id();
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            });
        }

        let expected_checksum = self.compute_envelope_checksum()?.to_hex();
        if self.envelope_checksum_sha384 != expected_checksum {
            return Err(CoreError::Encoding(
                "signed broadcast package SHA-384 envelope checksum mismatch".into(),
            ));
        }

        let signed_bytes =
            decode_canonical_hex("signed_pkg.signed_ecbe_hex", &self.signed_ecbe_hex)?;
        let signed_tx = Transaction::decode_canonical(&signed_bytes)?;
        if signed_tx.encode_canonical()? != signed_bytes {
            return Err(CoreError::Encoding(
                "signed ECBE bytes are not in canonical form".into(),
            ));
        }

        signed_tx.verify_stateless(self.chain_id, 0)?;

        let computed_tx_id = signed_tx.tx_id()?.to_hex();
        if self.tx_id != computed_tx_id {
            return Err(CoreError::Encoding(format!(
                "signed package tx_id '{}' != computed '{}'",
                self.tx_id, computed_tx_id
            )));
        }

        let (_raw_unsigned, computed_digest) = compute_tx_signing_digest(&signed_tx.unsigned)?;
        let computed_digest_hex = computed_digest.to_hex();
        if self.source_signing_digest_sha384 != computed_digest_hex {
            return Err(CoreError::Encoding(
                "signed package source_signing_digest_sha384 mismatch".into(),
            ));
        }
        let computed_sas = format_sas_fingerprint(&computed_digest_hex);
        if self.sas_fingerprint != computed_sas {
            return Err(CoreError::Encoding(format!(
                "signed package sas_fingerprint '{}' != computed '{}'",
                self.sas_fingerprint, computed_sas
            )));
        }

        if let Some(unsigned_pkg) = expected_unsigned {
            let expected_tx = unsigned_pkg.verify_and_extract()?;
            if self.network != unsigned_pkg.network {
                return Err(CoreError::Encoding(
                    "signed package network does not match expected unsigned package".into(),
                ));
            }
            if self.chain_id != unsigned_pkg.chain_id {
                return Err(CoreError::ChainIdMismatch {
                    expected: unsigned_pkg.chain_id,
                    actual: self.chain_id,
                });
            }
            if self.source_signing_digest_sha384 != unsigned_pkg.signing_digest_sha384
                || self.sas_fingerprint != unsigned_pkg.sas_fingerprint
                || signed_tx.unsigned != expected_tx
            {
                return Err(CoreError::Encoding(
                    "package swap detected: signed transaction does not match expected unsigned package"
                        .into(),
                ));
            }
        }

        Ok(signed_tx)
    }

    /// Serializes this signed broadcast package to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Encoding(e.to_string()))
    }
}

// =============================================================================
// Dual-Device Hybrid Quantum Vault Offline Co-Signing (ML-DSA-87 + SLH-DSA)
// =============================================================================

/// Identifies which independent post-quantum device produced a [`VaultPartialSignature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VaultSignerRole {
    /// Primary lattice device (`ML-DSA-87`, NIST FIPS 204).
    PrimaryMlDsa87,
    /// Secondary stateless hash-based device (`SLH-DSA-SHA2-256s` or `SLH-DSA-SHAKE-256s`, NIST FIPS 205).
    SecondarySlhDsa,
}

impl VaultSignerRole {
    const fn tag_byte(self) -> u8 {
        match self {
            Self::PrimaryMlDsa87 => 0x01,
            Self::SecondarySlhDsa => 0x02,
        }
    }
}

fn decode_vault_signing_bytes(
    bytes: &[u8],
) -> Result<(UnsignedVaultWithdrawal, SignatureAlgorithm, SignatureAlgorithm), CoreError> {
    let mut dec = Decoder::new(bytes);
    let version = dec.read_u8("vault_airgap.version")?;
    if version != PROTOCOL_VERSION_V1 {
        return Err(CoreError::UnsupportedVersion {
            expected: PROTOCOL_VERSION_V1,
            actual: version,
        });
    }
    let chain_id = dec.read_u64("vault_airgap.chain_id")?;
    let vault_id = Hash384(dec.read_fixed::<48>("vault_airgap.vault_id")?);
    let recipient_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("vault_airgap.recipient")?;
    let recipient = Address::from_raw_bytes(recipient_raw, false)?;
    let amount = dec.read_u64("vault_airgap.amount")?;
    let fee = dec.read_u64("vault_airgap.fee")?;
    let nonce = dec.read_u64("vault_airgap.nonce")?;
    let memo = dec.read_bytes("vault_airgap.memo", MAX_MEMO_BYTES)?;
    let primary_alg = SignatureAlgorithm::from_u8(dec.read_u8("vault_airgap.primary_alg")?)?;
    let secondary_alg = SignatureAlgorithm::from_u8(dec.read_u8("vault_airgap.secondary_alg")?)?;
    dec.finish()?;

    if primary_alg != SignatureAlgorithm::MlDsa87 {
        return Err(CoreError::InvalidVaultAlgorithm {
            role: "primary",
            alg: primary_alg,
        });
    }
    if !is_slh_dsa(secondary_alg) {
        return Err(CoreError::InvalidVaultAlgorithm {
            role: "secondary",
            alg: secondary_alg,
        });
    }

    let unsigned = UnsignedVaultWithdrawal {
        version,
        chain_id,
        vault_id,
        recipient,
        amount,
        fee,
        nonce,
        memo,
    };
    Ok((unsigned, primary_alg, secondary_alg))
}

fn compute_vault_signing_digest(
    unsigned: &UnsignedVaultWithdrawal,
    primary_alg: SignatureAlgorithm,
    secondary_alg: SignatureAlgorithm,
) -> Result<(Vec<u8>, Hash384), CoreError> {
    let signing_bytes = unsigned.encode_signing_bytes(primary_alg, secondary_alg)?;
    let primary_ctx = vault_primary_context(unsigned.chain_id);
    let secondary_ctx = vault_secondary_context(unsigned.chain_id);
    let digest = tagged_hash_parts(
        TAG_OFFLINE_VAULT_DIGEST,
        &[&primary_ctx, &secondary_ctx, &signing_bytes],
    );
    Ok((signing_bytes, digest))
}

/// Unsigned air-gap package (`ELEVA-OFFLINE-VAULT-v1`) for dual-device co-signing of a
/// [`HybridVaultWithdrawal`] across an isolated ML-DSA-87 device and an isolated SLH-DSA device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedVaultAirGapPackage {
    pub format: String,
    pub network: Network,
    pub chain_id: u64,
    pub vault_id: Hash384,
    pub primary_mldsa_bech32m: String,
    pub secondary_slhdsa_bech32m: String,
    pub primary_alg: SignatureAlgorithm,
    pub secondary_alg: SignatureAlgorithm,
    pub recipient_bech32m: String,
    pub amount_atomic: u64,
    pub amount_elv: String,
    pub fee_atomic: u64,
    pub fee_elv: String,
    pub nonce: u64,
    pub memo_utf8_lossy: String,
    pub unsigned_signing_bytes_hex: String,
    pub signing_digest_sha384: String,
    pub sas_fingerprint: String,
    pub envelope_checksum_sha384: String,
}

impl UnsignedVaultAirGapPackage {
    /// Builds a verified air-gap withdrawal package bound to `vault` on `network`.
    pub fn from_unsigned_withdrawal(
        unsigned: &UnsignedVaultWithdrawal,
        vault: &HybridVault,
        network: Network,
    ) -> Result<Self, CoreError> {
        vault.validate()?;
        if unsigned.version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: unsigned.version,
            });
        }
        let expected_chain_id = network.chain_id();
        if unsigned.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: unsigned.chain_id,
            });
        }
        if unsigned.vault_id != vault.vault_id {
            return Err(CoreError::VaultIdMismatch {
                expected: vault.vault_id,
                actual: unsigned.vault_id,
            });
        }
        if unsigned.recipient.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "zero recipient address not permitted in vault withdrawal".into(),
            )));
        }
        if unsigned.amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        unsigned
            .amount
            .checked_add(unsigned.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if unsigned.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal.memo",
                actual: unsigned.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }

        let primary_alg = vault.primary_mldsa_addr.algorithm()?;
        let secondary_alg = vault.secondary_slhdsa_addr.algorithm()?;
        let (signing_bytes, digest) =
            compute_vault_signing_digest(unsigned, primary_alg, secondary_alg)?;
        let signing_digest_sha384 = digest.to_hex();
        let sas_fingerprint = format_sas_fingerprint(&signing_digest_sha384);

        let mut pkg = Self {
            format: UNSIGNED_VAULT_FORMAT.to_string(),
            network,
            chain_id: unsigned.chain_id,
            vault_id: unsigned.vault_id,
            primary_mldsa_bech32m: vault.primary_mldsa_addr.to_bech32m(network)?,
            secondary_slhdsa_bech32m: vault.secondary_slhdsa_addr.to_bech32m(network)?,
            primary_alg,
            secondary_alg,
            recipient_bech32m: unsigned.recipient.to_bech32m(network)?,
            amount_atomic: unsigned.amount,
            amount_elv: format_elv(unsigned.amount),
            fee_atomic: unsigned.fee,
            fee_elv: format_elv(unsigned.fee),
            nonce: unsigned.nonce,
            memo_utf8_lossy: String::from_utf8_lossy(&unsigned.memo).into_owned(),
            unsigned_signing_bytes_hex: hex::encode(&signing_bytes),
            signing_digest_sha384,
            sas_fingerprint,
            envelope_checksum_sha384: String::new(),
        };
        pkg.envelope_checksum_sha384 = pkg.compute_envelope_checksum()?.to_hex();
        Ok(pkg)
    }

    fn compute_envelope_checksum(&self) -> Result<Hash384, CoreError> {
        hash_canonical_fields(
            TAG_OFFLINE_VAULT_ENVELOPE,
            &[
                self.format.as_bytes(),
                network_canonical_label(self.network).as_bytes(),
                &self.chain_id.to_le_bytes(),
                self.vault_id.as_bytes(),
                self.primary_mldsa_bech32m.as_bytes(),
                self.secondary_slhdsa_bech32m.as_bytes(),
                &[self.primary_alg.to_u8()],
                &[self.secondary_alg.to_u8()],
                self.recipient_bech32m.as_bytes(),
                &self.amount_atomic.to_le_bytes(),
                self.amount_elv.as_bytes(),
                &self.fee_atomic.to_le_bytes(),
                self.fee_elv.as_bytes(),
                &self.nonce.to_le_bytes(),
                self.memo_utf8_lossy.as_bytes(),
                self.unsigned_signing_bytes_hex.as_bytes(),
                self.signing_digest_sha384.as_bytes(),
                self.sas_fingerprint.as_bytes(),
            ],
        )
    }

    /// Verifies envelope checksum, canonical signing bytes, vault address algorithm bindings,
    /// SHA-384 signing digest, SAS fingerprint, and all anti-deception human-readable fields.
    ///
    /// Returns `(unsigned_withdrawal, primary_mldsa_addr, secondary_slhdsa_addr)`.
    pub fn verify_and_extract(
        &self,
    ) -> Result<(UnsignedVaultWithdrawal, Address, Address), CoreError> {
        if self.format != UNSIGNED_VAULT_FORMAT {
            return Err(CoreError::Encoding(format!(
                "invalid unsigned vault package format '{}', expected '{UNSIGNED_VAULT_FORMAT}'",
                self.format
            )));
        }

        let expected_chain_id = self.network.chain_id();
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            });
        }

        let expected_checksum = self.compute_envelope_checksum()?.to_hex();
        if self.envelope_checksum_sha384 != expected_checksum {
            return Err(CoreError::Encoding(
                "unsigned vault air-gap package SHA-384 checksum mismatch".into(),
            ));
        }

        let raw_bytes = decode_canonical_hex(
            "vault_pkg.unsigned_signing_bytes_hex",
            &self.unsigned_signing_bytes_hex,
        )?;
        let (unsigned, primary_alg, secondary_alg) = decode_vault_signing_bytes(&raw_bytes)?;

        if unsigned.chain_id != self.chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: self.chain_id,
                actual: unsigned.chain_id,
            });
        }
        if unsigned.amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        unsigned
            .amount
            .checked_add(unsigned.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let (reencoded, computed_digest) =
            compute_vault_signing_digest(&unsigned, primary_alg, secondary_alg)?;
        if reencoded != raw_bytes {
            return Err(CoreError::Encoding(
                "unsigned vault signing bytes are not in canonical form".into(),
            ));
        }

        let (primary_net, primary_addr) = Address::from_bech32m(&self.primary_mldsa_bech32m)?;
        if primary_net != self.network || primary_addr.to_bech32m(self.network)? != self.primary_mldsa_bech32m {
            return Err(CoreError::Encoding(
                "vault primary Bech32m address network or canonical encoding mismatch".into(),
            ));
        }
        if primary_addr.algorithm()? != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: primary_addr.algorithm()?,
            });
        }

        let (secondary_net, secondary_addr) =
            Address::from_bech32m(&self.secondary_slhdsa_bech32m)?;
        if secondary_net != self.network
            || secondary_addr.to_bech32m(self.network)? != self.secondary_slhdsa_bech32m
        {
            return Err(CoreError::Encoding(
                "vault secondary Bech32m address network or canonical encoding mismatch".into(),
            ));
        }
        let secondary_addr_alg = secondary_addr.algorithm()?;
        if !is_slh_dsa(secondary_addr_alg) || secondary_addr_alg != secondary_alg {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: secondary_addr_alg,
            });
        }

        // Anti-deception checks against decoded signing bytes.
        if self.vault_id != unsigned.vault_id {
            return Err(CoreError::VaultIdMismatch {
                expected: unsigned.vault_id,
                actual: self.vault_id,
            });
        }
        if self.primary_alg != primary_alg {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: self.primary_alg,
            });
        }
        if self.secondary_alg != secondary_alg {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: self.secondary_alg,
            });
        }

        let expected_recipient = unsigned.recipient.to_bech32m(self.network)?;
        if self.recipient_bech32m != expected_recipient {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: recipient '{}' != ECBE '{}'",
                self.recipient_bech32m, expected_recipient
            )));
        }
        if self.amount_atomic != unsigned.amount {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: amount_atomic {} != ECBE {}",
                self.amount_atomic, unsigned.amount
            )));
        }
        let expected_amount_elv = format_elv(unsigned.amount);
        if self.amount_elv != expected_amount_elv {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: amount_elv '{}' != ECBE '{}'",
                self.amount_elv, expected_amount_elv
            )));
        }
        if self.fee_atomic != unsigned.fee {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: fee_atomic {} != ECBE {}",
                self.fee_atomic, unsigned.fee
            )));
        }
        let expected_fee_elv = format_elv(unsigned.fee);
        if self.fee_elv != expected_fee_elv {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: fee_elv '{}' != ECBE '{}'",
                self.fee_elv, expected_fee_elv
            )));
        }
        if self.nonce != unsigned.nonce {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: nonce {} != ECBE {}",
                self.nonce, unsigned.nonce
            )));
        }
        let expected_memo = String::from_utf8_lossy(&unsigned.memo);
        if self.memo_utf8_lossy != expected_memo {
            return Err(CoreError::Encoding(
                "vault display deception detected: memo_utf8_lossy != ECBE memo".into(),
            ));
        }

        let computed_digest_hex = computed_digest.to_hex();
        if self.signing_digest_sha384 != computed_digest_hex {
            return Err(CoreError::Encoding(
                "vault display deception detected: signing_digest_sha384 mismatch".into(),
            ));
        }
        let computed_sas = format_sas_fingerprint(&computed_digest_hex);
        if self.sas_fingerprint != computed_sas {
            return Err(CoreError::Encoding(format!(
                "vault display deception detected: sas_fingerprint '{}' != computed '{}'",
                self.sas_fingerprint, computed_sas
            )));
        }

        Ok((unsigned, primary_addr, secondary_addr))
    }

    /// Serializes this unsigned vault package to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Encoding(e.to_string()))
    }
}

/// Independent offline partial signature (`ELEVA-VAULT-PARTIAL-SIG-v1`) produced on either
/// Cold Signer A (`ML-DSA-87`) or Cold Signer B (`SLH-DSA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPartialSignature {
    pub format: String,
    pub network: Network,
    pub chain_id: u64,
    pub vault_id: Hash384,
    pub role: VaultSignerRole,
    pub algorithm: SignatureAlgorithm,
    pub signer_address_bech32m: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub source_signing_digest_sha384: String,
    pub sas_fingerprint: String,
    pub envelope_checksum_sha384: String,
}

impl VaultPartialSignature {
    /// Signs `pkg` offline as the primary `ML-DSA-87` cold signer.
    pub fn sign_primary_offline<S: ExternalSigner>(
        pkg: &UnsignedVaultAirGapPackage,
        primary_signer: &S,
    ) -> Result<Self, CoreError> {
        Self::sign_offline(pkg, VaultSignerRole::PrimaryMlDsa87, primary_signer)
    }

    /// Signs `pkg` offline as the secondary `SLH-DSA` cold signer.
    pub fn sign_secondary_offline<S: ExternalSigner>(
        pkg: &UnsignedVaultAirGapPackage,
        secondary_signer: &S,
    ) -> Result<Self, CoreError> {
        Self::sign_offline(pkg, VaultSignerRole::SecondarySlhDsa, secondary_signer)
    }

    /// Signs `pkg` offline for the specified vault `role` using `signer`.
    pub fn sign_offline<S: ExternalSigner>(
        pkg: &UnsignedVaultAirGapPackage,
        role: VaultSignerRole,
        signer: &S,
    ) -> Result<Self, CoreError> {
        let (unsigned, primary_addr, secondary_addr) = pkg.verify_and_extract()?;
        let payload = unsigned.encode_signing_bytes(pkg.primary_alg, pkg.secondary_alg)?;

        let alg = signer.algorithm();
        let signer_addr = signer.address();
        let sig = match role {
            VaultSignerRole::PrimaryMlDsa87 => {
                if alg != SignatureAlgorithm::MlDsa87 {
                    return Err(CoreError::InvalidVaultAlgorithm {
                        role: "primary",
                        alg,
                    });
                }
                if signer_addr != primary_addr {
                    return Err(CoreError::VaultPrimaryAddressMismatch);
                }
                let ctx = vault_primary_context(unsigned.chain_id);
                let s = signer.sign_domain_separated(&payload, &ctx)?;
                signer.public_key().verify(&payload, &s, &ctx)?;
                s
            }
            VaultSignerRole::SecondarySlhDsa => {
                if !is_slh_dsa(alg) || alg != pkg.secondary_alg {
                    return Err(CoreError::InvalidVaultAlgorithm {
                        role: "secondary",
                        alg,
                    });
                }
                if signer_addr != secondary_addr {
                    return Err(CoreError::VaultSecondaryAddressMismatch);
                }
                let ctx = vault_secondary_context(unsigned.chain_id);
                let s = signer.sign_domain_separated(&payload, &ctx)?;
                signer.public_key().verify(&payload, &s, &ctx)?;
                s
            }
        };

        let mut partial = Self {
            format: VAULT_PARTIAL_SIG_FORMAT.to_string(),
            network: pkg.network,
            chain_id: pkg.chain_id,
            vault_id: pkg.vault_id,
            role,
            algorithm: alg,
            signer_address_bech32m: signer_addr.to_bech32m(pkg.network)?,
            public_key_hex: hex::encode(signer.public_key().as_bytes()),
            signature_hex: hex::encode(sig.as_bytes()),
            source_signing_digest_sha384: pkg.signing_digest_sha384.clone(),
            sas_fingerprint: pkg.sas_fingerprint.clone(),
            envelope_checksum_sha384: String::new(),
        };
        partial.envelope_checksum_sha384 = partial.compute_envelope_checksum()?.to_hex();
        Ok(partial)
    }

    fn compute_envelope_checksum(&self) -> Result<Hash384, CoreError> {
        hash_canonical_fields(
            TAG_VAULT_PARTIAL_ENVELOPE,
            &[
                self.format.as_bytes(),
                network_canonical_label(self.network).as_bytes(),
                &self.chain_id.to_le_bytes(),
                self.vault_id.as_bytes(),
                &[self.role.tag_byte()],
                &[self.algorithm.to_u8()],
                self.signer_address_bech32m.as_bytes(),
                self.public_key_hex.as_bytes(),
                self.signature_hex.as_bytes(),
                self.source_signing_digest_sha384.as_bytes(),
                self.sas_fingerprint.as_bytes(),
            ],
        )
    }

    /// Independently verifies this partial signature's envelope checksum, vault & package binding,
    /// address derivation, and FIPS 204/205 cryptographic signature.
    pub fn verify_against(
        &self,
        pkg: &UnsignedVaultAirGapPackage,
    ) -> Result<(PublicKey, Signature), CoreError> {
        if self.format != VAULT_PARTIAL_SIG_FORMAT {
            return Err(CoreError::Encoding(format!(
                "invalid vault partial signature format '{}', expected '{VAULT_PARTIAL_SIG_FORMAT}'",
                self.format
            )));
        }

        let expected_checksum = self.compute_envelope_checksum()?.to_hex();
        if self.envelope_checksum_sha384 != expected_checksum {
            return Err(CoreError::Encoding(
                "vault partial signature SHA-384 envelope checksum mismatch".into(),
            ));
        }

        let (unsigned, primary_addr, secondary_addr) = pkg.verify_and_extract()?;
        if self.network != pkg.network {
            return Err(CoreError::Encoding(
                "vault partial signature network mismatch".into(),
            ));
        }
        if self.chain_id != pkg.chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: pkg.chain_id,
                actual: self.chain_id,
            });
        }
        if self.vault_id != pkg.vault_id {
            return Err(CoreError::VaultIdMismatch {
                expected: pkg.vault_id,
                actual: self.vault_id,
            });
        }
        if self.source_signing_digest_sha384 != pkg.signing_digest_sha384
            || self.sas_fingerprint != pkg.sas_fingerprint
        {
            return Err(CoreError::Encoding(
                "vault partial signature digest/SAS does not match unsigned vault package".into(),
            ));
        }

        let pk_bytes = decode_canonical_hex("vault_partial.public_key_hex", &self.public_key_hex)?;
        let sig_bytes = decode_canonical_hex("vault_partial.signature_hex", &self.signature_hex)?;
        let pk = PublicKey::from_bytes(self.algorithm, pk_bytes)?;
        let sig = Signature::from_bytes(self.algorithm, sig_bytes)?;
        let derived_addr = Address::from_public_key(&pk);
        let payload = unsigned.encode_signing_bytes(pkg.primary_alg, pkg.secondary_alg)?;

        match self.role {
            VaultSignerRole::PrimaryMlDsa87 => {
                if self.algorithm != SignatureAlgorithm::MlDsa87 {
                    return Err(CoreError::InvalidVaultAlgorithm {
                        role: "primary",
                        alg: self.algorithm,
                    });
                }
                if derived_addr != primary_addr
                    || self.signer_address_bech32m != pkg.primary_mldsa_bech32m
                {
                    return Err(CoreError::VaultPrimaryAddressMismatch);
                }
                let ctx = vault_primary_context(unsigned.chain_id);
                pk.verify(&payload, &sig, &ctx)?;
            }
            VaultSignerRole::SecondarySlhDsa => {
                if !is_slh_dsa(self.algorithm) || self.algorithm != pkg.secondary_alg {
                    return Err(CoreError::InvalidVaultAlgorithm {
                        role: "secondary",
                        alg: self.algorithm,
                    });
                }
                if derived_addr != secondary_addr
                    || self.signer_address_bech32m != pkg.secondary_slhdsa_bech32m
                {
                    return Err(CoreError::VaultSecondaryAddressMismatch);
                }
                let ctx = vault_secondary_context(unsigned.chain_id);
                pk.verify(&payload, &sig, &ctx)?;
            }
        }

        Ok((pk, sig))
    }

    /// Serializes this partial signature to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::Encoding(e.to_string()))
    }
}

/// Verifies independent offline partial signatures from Cold Signer A (`ML-DSA-87`) and
/// Cold Signer B (`SLH-DSA`), assembles the complete [`HybridVaultWithdrawal`], and runs
/// full dual-signature verification before returning.
pub fn combine_vault_offline_signatures(
    pkg: &UnsignedVaultAirGapPackage,
    primary: &VaultPartialSignature,
    secondary: &VaultPartialSignature,
) -> Result<HybridVaultWithdrawal, CoreError> {
    let (unsigned, primary_addr, secondary_addr) = pkg.verify_and_extract()?;

    if primary.role != VaultSignerRole::PrimaryMlDsa87 {
        return Err(CoreError::Encoding(
            "expected PrimaryMlDsa87 partial signature for primary role".into(),
        ));
    }
    if primary.algorithm != SignatureAlgorithm::MlDsa87 {
        return Err(CoreError::InvalidVaultAlgorithm {
            role: "primary",
            alg: primary.algorithm,
        });
    }
    if secondary.role != VaultSignerRole::SecondarySlhDsa {
        return Err(CoreError::Encoding(
            "expected SecondarySlhDsa partial signature for secondary role".into(),
        ));
    }
    if !is_slh_dsa(secondary.algorithm) {
        return Err(CoreError::InvalidVaultAlgorithm {
            role: "secondary",
            alg: secondary.algorithm,
        });
    }

    let (primary_pk, primary_sig) = primary.verify_against(pkg)?;
    let (secondary_pk, secondary_sig) = secondary.verify_against(pkg)?;

    let withdrawal = HybridVaultWithdrawal {
        version: unsigned.version,
        chain_id: unsigned.chain_id,
        vault_id: unsigned.vault_id,
        recipient: unsigned.recipient,
        amount: unsigned.amount,
        fee: unsigned.fee,
        nonce: unsigned.nonce,
        memo: unsigned.memo,
        primary_alg: primary.algorithm,
        primary_pubkey: primary_pk.as_bytes().to_vec(),
        primary_signature: primary_sig.as_bytes().to_vec(),
        secondary_alg: secondary.algorithm,
        secondary_pubkey: secondary_pk.as_bytes().to_vec(),
        secondary_signature: secondary_sig.as_bytes().to_vec(),
    };

    // Final end-to-end dual-signature protocol check against the package's bound vault keys.
    let binding_vault = HybridVault {
        vault_id: pkg.vault_id,
        primary_mldsa_addr: primary_addr,
        secondary_slhdsa_addr: secondary_addr,
        balance: 0,
        nonce: withdrawal.nonce,
        unlock_height: 0,
    };
    withdrawal.verify_dual_signatures(&binding_vault, pkg.chain_id, 0)?;
    Ok(withdrawal)
}
