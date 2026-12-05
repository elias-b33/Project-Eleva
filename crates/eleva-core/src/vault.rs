use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{MAX_MEMO_BYTES, MAX_SUPPLY_ATOMIC, PROTOCOL_VERSION_V1};
use crate::error::CoreError;
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, CryptoError, Hash384, KeyPair, PublicKey, Signature,
    SignatureAlgorithm, tagged_hash_parts,
};
use serde::{Deserialize, Serialize};

/// Domain separation tag for deriving deterministic `HybridVault` IDs.
pub const TAG_VAULT_ID: &str = "VAULT_ID";

/// Domain separation tag for `HybridVault` Merkle leaves in `WorldState::state_root()`.
pub const TAG_VAULT_LEAF: &str = "VAULT_LEAF";

/// Maximum serialized canonical byte size for a dual-signed `HybridVaultWithdrawal`.
///
/// Exact ceiling covers fixed fields + 128B memo + ML-DSA-87 (2,592B PK + 4,627B Sig)
/// + SLH-DSA-256s (64B PK + 29,792B Sig) = ~37.4 KiB, with a 64 KiB anti-DoS cap.
pub const MAX_VAULT_WITHDRAWAL_BYTES: usize = 65_536;

/// Builds the 26-byte NIST FIPS 204 domain-separation context for hybrid vault primary ML-DSA-87
/// signatures: `b"ELEVA-VAULT-MLDSA:" || chain_id.to_le_bytes()`.
pub fn vault_primary_context(chain_id: u64) -> [u8; 26] {
    let mut ctx = [0u8; 26];
    ctx[..18].copy_from_slice(b"ELEVA-VAULT-MLDSA:");
    ctx[18..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Builds the 27-byte NIST FIPS 205 domain-separation context for hybrid vault secondary SLH-DSA
/// signatures: `b"ELEVA-VAULT-SLHDSA:" || chain_id.to_le_bytes()`.
pub fn vault_secondary_context(chain_id: u64) -> [u8; 27] {
    let mut ctx = [0u8; 27];
    ctx[..19].copy_from_slice(b"ELEVA-VAULT-SLHDSA:");
    ctx[19..].copy_from_slice(&chain_id.to_le_bytes());
    ctx
}

/// Returns true iff `alg` is a NIST FIPS 205 stateless hash-based SLH-DSA scheme.
#[inline]
pub const fn is_slh_dsa(alg: SignatureAlgorithm) -> bool {
    matches!(
        alg,
        SignatureAlgorithm::SlhDsaSha2_256s | SignatureAlgorithm::SlhDsaShake256s
    )
}

/// Native dual-assumption Post-Quantum Hybrid Vault (`ML-DSA-87 + SLH-DSA`).
///
/// Spending from a `HybridVault` requires **both** a valid NIST FIPS 204 lattice signature
/// (`ML-DSA-87`) **and** a valid NIST FIPS 205 stateless hash-based signature (`SLH-DSA-SHA2-256s`
/// or `SLH-DSA-SHAKE-256s`). Custody remains cryptographically secure even if an entire
/// post-quantum mathematical family is broken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridVault {
    pub vault_id: Hash384,
    pub primary_mldsa_addr: Address,
    pub secondary_slhdsa_addr: Address,
    pub balance: u64,
    pub nonce: u64,
    /// Optional timelock block height (`0` = immediately withdrawable).
    pub unlock_height: u64,
}

impl HybridVault {
    /// Computes the deterministic SHA-384 vault identifier:
    /// `tagged_hash_parts("VAULT_ID", &[primary_addr, secondary_addr, creation_nonce_le])`.
    pub fn derive_id(
        primary_mldsa_addr: &Address,
        secondary_slhdsa_addr: &Address,
        creation_nonce: u64,
    ) -> Hash384 {
        tagged_hash_parts(
            TAG_VAULT_ID,
            &[
                primary_mldsa_addr.as_bytes(),
                secondary_slhdsa_addr.as_bytes(),
                &creation_nonce.to_le_bytes(),
            ],
        )
    }

    /// Validates that primary address binds `ML-DSA-87`, secondary address binds `SLH-DSA`,
    /// and balance does not exceed the hard monetary cap.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.primary_mldsa_addr.is_zero() || self.secondary_slhdsa_addr.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "vault addresses cannot be zero".into(),
            )));
        }
        let primary_alg = self.primary_mldsa_addr.algorithm()?;
        if primary_alg != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: primary_alg,
            });
        }
        let secondary_alg = self.secondary_slhdsa_addr.algorithm()?;
        if !is_slh_dsa(secondary_alg) {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: secondary_alg,
            });
        }
        if self.balance > MAX_SUPPLY_ATOMIC {
            return Err(CoreError::SupplyCapExceeded {
                attempted: self.balance as u128,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        Ok(())
    }

    /// Deterministic domain-separated SHA-384 commitment leaf for `WorldState::state_root()`.
    pub fn leaf_hash(&self) -> Hash384 {
        tagged_hash_parts(
            TAG_VAULT_LEAF,
            &[
                self.vault_id.as_bytes(),
                self.primary_mldsa_addr.as_bytes(),
                self.secondary_slhdsa_addr.as_bytes(),
                &self.balance.to_le_bytes(),
                &self.nonce.to_le_bytes(),
                &self.unlock_height.to_le_bytes(),
            ],
        )
    }
}

impl CanonicalCodec for HybridVault {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        self.validate()?;
        enc.write_fixed(self.vault_id.as_bytes());
        enc.write_fixed(self.primary_mldsa_addr.as_bytes());
        enc.write_fixed(self.secondary_slhdsa_addr.as_bytes());
        enc.write_u64(self.balance);
        enc.write_u64(self.nonce);
        enc.write_u64(self.unlock_height);
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let vault_id = Hash384(dec.read_fixed::<48>("vault.vault_id")?);
        let primary_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("vault.primary_mldsa_addr")?;
        let primary_mldsa_addr = Address::from_raw_bytes(primary_raw, false)?;
        let secondary_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("vault.secondary_slhdsa_addr")?;
        let secondary_slhdsa_addr = Address::from_raw_bytes(secondary_raw, false)?;
        let balance = dec.read_u64("vault.balance")?;
        let nonce = dec.read_u64("vault.nonce")?;
        let unlock_height = dec.read_u64("vault.unlock_height")?;
        let vault = Self {
            vault_id,
            primary_mldsa_addr,
            secondary_slhdsa_addr,
            balance,
            nonce,
            unlock_height,
        };
        vault.validate()?;
        Ok(vault)
    }
}

/// Unsigned payload fields for constructing a dual-signed [`HybridVaultWithdrawal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedVaultWithdrawal {
    pub version: u8,
    pub chain_id: u64,
    pub vault_id: Hash384,
    pub recipient: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub memo: Vec<u8>,
}

impl UnsignedVaultWithdrawal {
    /// Convenience constructor for a v1 hybrid vault withdrawal request.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: u64,
        vault_id: Hash384,
        recipient: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        memo: Vec<u8>,
    ) -> Result<Self, CoreError> {
        if memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal.memo",
                actual: memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        Ok(Self {
            version: PROTOCOL_VERSION_V1,
            chain_id,
            vault_id,
            recipient,
            amount,
            fee,
            nonce,
            memo,
        })
    }

    /// Canonical ECBE signing bytes committed by both the primary (`ML-DSA-87`)
    /// and secondary (`SLH-DSA`) signatures.
    pub fn encode_signing_bytes(
        &self,
        primary_alg: SignatureAlgorithm,
        secondary_alg: SignatureAlgorithm,
    ) -> Result<Vec<u8>, CoreError> {
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal.memo",
                actual: self.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        let mut enc = Encoder::with_capacity(144 + self.memo.len());
        enc.write_u8(self.version);
        enc.write_u64(self.chain_id);
        enc.write_fixed(self.vault_id.as_bytes());
        enc.write_fixed(self.recipient.as_bytes());
        enc.write_u64(self.amount);
        enc.write_u64(self.fee);
        enc.write_u64(self.nonce);
        enc.write_bytes(&self.memo)?;
        enc.write_u8(primary_alg.to_u8());
        enc.write_u8(secondary_alg.to_u8());
        Ok(enc.into_bytes())
    }
}

/// Dual-signed withdrawal authorizing spend from a [`HybridVault`] via independent
/// NIST FIPS 204 (`ML-DSA-87`) and NIST FIPS 205 (`SLH-DSA`) signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridVaultWithdrawal {
    pub version: u8,
    pub chain_id: u64,
    pub vault_id: Hash384,
    pub recipient: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub memo: Vec<u8>,
    pub primary_alg: SignatureAlgorithm,
    pub primary_pubkey: Vec<u8>,
    pub primary_signature: Vec<u8>,
    pub secondary_alg: SignatureAlgorithm,
    pub secondary_pubkey: Vec<u8>,
    pub secondary_signature: Vec<u8>,
}

impl HybridVaultWithdrawal {
    /// Canonical signing bytes committed by BOTH the ML-DSA-87 and SLH-DSA signatures.
    pub fn encode_signing_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal.memo",
                actual: self.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        let mut enc = Encoder::with_capacity(144 + self.memo.len());
        enc.write_u8(self.version);
        enc.write_u64(self.chain_id);
        enc.write_fixed(self.vault_id.as_bytes());
        enc.write_fixed(self.recipient.as_bytes());
        enc.write_u64(self.amount);
        enc.write_u64(self.fee);
        enc.write_u64(self.nonce);
        enc.write_bytes(&self.memo)?;
        enc.write_u8(self.primary_alg.to_u8());
        enc.write_u8(self.secondary_alg.to_u8());
        Ok(enc.into_bytes())
    }

    /// Dual-signs `unsigned` with hedged FIPS 204 (`ML-DSA-87`) and hedged FIPS 205 (`SLH-DSA`)
    /// under strictly disjoint domain-separation contexts.
    pub fn sign_dual(
        unsigned: UnsignedVaultWithdrawal,
        primary_mldsa_kp: &KeyPair,
        secondary_slhdsa_kp: &KeyPair,
    ) -> Result<Self, CoreError> {
        Self::sign_dual_inner(unsigned, primary_mldsa_kp, secondary_slhdsa_kp, false)
    }

    /// Deterministic dual-signing variant for reproducible test vectors.
    pub fn sign_dual_deterministic(
        unsigned: UnsignedVaultWithdrawal,
        primary_mldsa_kp: &KeyPair,
        secondary_slhdsa_kp: &KeyPair,
    ) -> Result<Self, CoreError> {
        Self::sign_dual_inner(unsigned, primary_mldsa_kp, secondary_slhdsa_kp, true)
    }

    fn sign_dual_inner(
        unsigned: UnsignedVaultWithdrawal,
        primary_mldsa_kp: &KeyPair,
        secondary_slhdsa_kp: &KeyPair,
        deterministic: bool,
    ) -> Result<Self, CoreError> {
        if unsigned.version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: unsigned.version,
            });
        }
        let primary_alg = primary_mldsa_kp.algorithm();
        if primary_alg != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: primary_alg,
            });
        }
        let secondary_alg = secondary_slhdsa_kp.algorithm();
        if !is_slh_dsa(secondary_alg) {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: secondary_alg,
            });
        }

        let payload = unsigned.encode_signing_bytes(primary_alg, secondary_alg)?;

        let primary_ctx = vault_primary_context(unsigned.chain_id);
        let secondary_ctx = vault_secondary_context(unsigned.chain_id);

        let primary_sig = if deterministic {
            primary_mldsa_kp.sign_deterministic(&payload, &primary_ctx)?
        } else {
            primary_mldsa_kp.sign(&payload, &primary_ctx)?
        };
        let secondary_sig = if deterministic {
            secondary_slhdsa_kp.sign_deterministic(&payload, &secondary_ctx)?
        } else {
            secondary_slhdsa_kp.sign(&payload, &secondary_ctx)?
        };

        Ok(Self {
            version: unsigned.version,
            chain_id: unsigned.chain_id,
            vault_id: unsigned.vault_id,
            recipient: unsigned.recipient,
            amount: unsigned.amount,
            fee: unsigned.fee,
            nonce: unsigned.nonce,
            memo: unsigned.memo,
            primary_alg,
            primary_pubkey: primary_mldsa_kp.public_key().as_bytes().to_vec(),
            primary_signature: primary_sig.as_bytes().to_vec(),
            secondary_alg,
            secondary_pubkey: secondary_slhdsa_kp.public_key().as_bytes().to_vec(),
            secondary_signature: secondary_sig.as_bytes().to_vec(),
        })
    }

    /// Independently validates all structural bounds, vault address bindings, and **both**
    /// NIST FIPS 204 (`ML-DSA-87`) and NIST FIPS 205 (`SLH-DSA`) signatures.
    pub fn verify_dual_signatures(
        &self,
        vault: &HybridVault,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<(), CoreError> {
        if self.version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: self.version,
            });
        }
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            });
        }
        if self.vault_id != vault.vault_id {
            return Err(CoreError::VaultIdMismatch {
                expected: vault.vault_id,
                actual: self.vault_id,
            });
        }
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal.memo",
                actual: self.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        if self.recipient.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "zero recipient address not permitted in vault withdrawal".into(),
            )));
        }
        if self.amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        if self.fee < min_tx_fee {
            return Err(CoreError::FeeTooLow {
                actual: self.fee,
                min_required: min_tx_fee,
            });
        }
        self.amount
            .checked_add(self.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;

        if self.primary_alg != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: self.primary_alg,
            });
        }
        if !is_slh_dsa(self.secondary_alg) {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: self.secondary_alg,
            });
        }

        let encoded_len = self.encode_canonical()?.len();
        if encoded_len > MAX_VAULT_WITHDRAWAL_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal",
                actual: encoded_len,
                max: MAX_VAULT_WITHDRAWAL_BYTES,
            });
        }

        // Bind both public keys to the vault's committed post-quantum addresses BEFORE verifying.
        let primary_pk = PublicKey::from_bytes(self.primary_alg, self.primary_pubkey.clone())?;
        if Address::from_public_key(&primary_pk) != vault.primary_mldsa_addr {
            return Err(CoreError::VaultPrimaryAddressMismatch);
        }
        let secondary_pk =
            PublicKey::from_bytes(self.secondary_alg, self.secondary_pubkey.clone())?;
        if Address::from_public_key(&secondary_pk) != vault.secondary_slhdsa_addr {
            return Err(CoreError::VaultSecondaryAddressMismatch);
        }

        let primary_sig = Signature::from_bytes(self.primary_alg, self.primary_signature.clone())?;
        let secondary_sig =
            Signature::from_bytes(self.secondary_alg, self.secondary_signature.clone())?;

        let payload = self.encode_signing_bytes()?;
        let primary_ctx = vault_primary_context(self.chain_id);
        let secondary_ctx = vault_secondary_context(self.chain_id);

        // BOTH post-quantum schemes MUST independently verify over the canonical payload.
        primary_pk.verify(&payload, &primary_sig, &primary_ctx)?;
        secondary_pk.verify(&payload, &secondary_sig, &secondary_ctx)?;
        Ok(())
    }
}

impl CanonicalCodec for HybridVaultWithdrawal {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        let signing_bytes = self.encode_signing_bytes()?;
        enc.write_fixed(&signing_bytes);
        enc.write_bytes(&self.primary_pubkey)?;
        enc.write_bytes(&self.primary_signature)?;
        enc.write_bytes(&self.secondary_pubkey)?;
        enc.write_bytes(&self.secondary_signature)?;
        if enc.as_bytes().len() > MAX_VAULT_WITHDRAWAL_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal",
                actual: enc.as_bytes().len(),
                max: MAX_VAULT_WITHDRAWAL_BYTES,
            });
        }
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let start_rem = dec.remaining();
        let version = dec.read_u8("vault_withdrawal.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("vault_withdrawal.chain_id")?;
        let vault_id = Hash384(dec.read_fixed::<48>("vault_withdrawal.vault_id")?);
        let recipient_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("vault_withdrawal.recipient")?;
        let recipient = Address::from_raw_bytes(recipient_raw, false)?;
        let amount = dec.read_u64("vault_withdrawal.amount")?;
        let fee = dec.read_u64("vault_withdrawal.fee")?;
        let nonce = dec.read_u64("vault_withdrawal.nonce")?;
        let memo = dec.read_bytes("vault_withdrawal.memo", MAX_MEMO_BYTES)?;
        let primary_alg =
            SignatureAlgorithm::from_u8(dec.read_u8("vault_withdrawal.primary_alg")?)?;
        if primary_alg != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: primary_alg,
            });
        }
        let secondary_alg =
            SignatureAlgorithm::from_u8(dec.read_u8("vault_withdrawal.secondary_alg")?)?;
        if !is_slh_dsa(secondary_alg) {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: secondary_alg,
            });
        }

        // Strict algorithm-derived pre-allocation ceilings prevent DoS OOM.
        let max_primary_pk = primary_alg.expected_pubkey_len()?;
        let max_primary_sig = primary_alg.expected_signature_len()?;
        let max_secondary_pk = secondary_alg.expected_pubkey_len()?;
        let max_secondary_sig = secondary_alg.expected_signature_len()?;

        let primary_pubkey = dec.read_bytes("vault_withdrawal.primary_pubkey", max_primary_pk)?;
        let primary_signature =
            dec.read_bytes("vault_withdrawal.primary_signature", max_primary_sig)?;
        let secondary_pubkey =
            dec.read_bytes("vault_withdrawal.secondary_pubkey", max_secondary_pk)?;
        let secondary_signature =
            dec.read_bytes("vault_withdrawal.secondary_signature", max_secondary_sig)?;

        let consumed = start_rem.saturating_sub(dec.remaining());
        if consumed > MAX_VAULT_WITHDRAWAL_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "vault_withdrawal",
                actual: consumed,
                max: MAX_VAULT_WITHDRAWAL_BYTES,
            });
        }

        Ok(Self {
            version,
            chain_id,
            vault_id,
            recipient,
            amount,
            fee,
            nonce,
            memo,
            primary_alg,
            primary_pubkey,
            primary_signature,
            secondary_alg,
            secondary_pubkey,
            secondary_signature,
        })
    }
}
