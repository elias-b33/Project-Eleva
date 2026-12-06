use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{MAX_MEMO_BYTES, PROTOCOL_VERSION_V1, max_tx_bytes_for};
use crate::error::CoreError;
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, Hash384, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, PublicKey,
    Signature, SignatureAlgorithm, TAG_TXID, tagged_hash, tx_signing_context,
};
use serde::{Deserialize, Serialize};

/// Transaction type discriminant (extensible for future PoS staking in later milestones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TxType {
    /// Standard ELV balance transfer between accounts.
    Transfer = 0x01,
}

impl TxType {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Result<Self, CoreError> {
        match v {
            0x01 => Ok(Self::Transfer),
            other => Err(CoreError::UnsupportedTxType(other)),
        }
    }
}

/// Unsigned Eleva transaction fields (canonical ECBE signing payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedTransaction {
    pub version: u8,
    pub chain_id: u64,
    pub tx_type: TxType,
    pub sender: Address,
    pub recipient: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub memo: Vec<u8>,
    pub sig_alg: SignatureAlgorithm,
}

impl UnsignedTransaction {
    /// Convenience constructor for a v1 ELV transfer transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn new_transfer(
        chain_id: u64,
        sender: Address,
        recipient: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        memo: Vec<u8>,
        sig_alg: SignatureAlgorithm,
    ) -> Result<Self, CoreError> {
        if memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "tx.memo",
                actual: memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        Ok(Self {
            version: PROTOCOL_VERSION_V1,
            chain_id,
            tx_type: TxType::Transfer,
            sender,
            recipient,
            amount,
            fee,
            nonce,
            memo,
            sig_alg,
        })
    }

    /// Encodes the exact canonical bytes signed under FIPS 204 context `ELEVA-TX-v1:<chain_id>`.
    pub fn encode_signing_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut enc = Encoder::with_capacity(128 + self.memo.len());
        self.encode_to(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Signs this transaction with `keypair` (hedged ML-DSA-87) after confirming keypair matches `sender`.
    pub fn sign(&self, keypair: &KeyPair) -> Result<Transaction, CoreError> {
        let derived = Address::from_public_key(keypair.public_key());
        if derived != self.sender || keypair.algorithm() != self.sig_alg {
            return Err(CoreError::SenderAddressMismatch);
        }
        let payload = self.encode_signing_bytes()?;
        let ctx = tx_signing_context(self.chain_id);
        let sig = keypair.sign(&payload, &ctx)?;
        Ok(Transaction {
            unsigned: self.clone(),
            sender_pubkey: keypair.public_key().as_bytes().to_vec(),
            signature: sig.as_bytes().to_vec(),
        })
    }

    /// Signs deterministically (`rnd = 0`) — for reproducible test vectors only.
    pub fn sign_deterministic(&self, keypair: &KeyPair) -> Result<Transaction, CoreError> {
        let derived = Address::from_public_key(keypair.public_key());
        if derived != self.sender || keypair.algorithm() != self.sig_alg {
            return Err(CoreError::SenderAddressMismatch);
        }
        let payload = self.encode_signing_bytes()?;
        let ctx = tx_signing_context(self.chain_id);
        let sig = keypair.sign_deterministic(&payload, &ctx)?;
        Ok(Transaction {
            unsigned: self.clone(),
            sender_pubkey: keypair.public_key().as_bytes().to_vec(),
            signature: sig.as_bytes().to_vec(),
        })
    }
}

impl CanonicalCodec for UnsignedTransaction {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "tx.memo",
                actual: self.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        enc.write_u8(self.version);
        enc.write_u64(self.chain_id);
        enc.write_u8(self.tx_type.to_u8());
        enc.write_fixed(self.sender.as_bytes());
        enc.write_fixed(self.recipient.as_bytes());
        enc.write_u64(self.amount);
        enc.write_u64(self.fee);
        enc.write_u64(self.nonce);
        enc.write_bytes(&self.memo)?;
        enc.write_u8(self.sig_alg.to_u8());
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("tx.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("tx.chain_id")?;
        let tx_type = TxType::from_u8(dec.read_u8("tx.tx_type")?)?;
        let sender_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("tx.sender")?;
        let sender = Address::from_raw_bytes(sender_raw, false)?;
        let recipient_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("tx.recipient")?;
        let recipient = Address::from_raw_bytes(recipient_raw, false)?;
        let amount = dec.read_u64("tx.amount")?;
        let fee = dec.read_u64("tx.fee")?;
        let nonce = dec.read_u64("tx.nonce")?;
        let memo = dec.read_bytes("tx.memo", MAX_MEMO_BYTES)?;
        let sig_alg = SignatureAlgorithm::from_u8(dec.read_u8("tx.sig_alg")?)?;
        Ok(Self {
            version,
            chain_id,
            tx_type,
            sender,
            recipient,
            amount,
            fee,
            nonce,
            memo,
            sig_alg,
        })
    }
}

/// Fully signed Eleva transaction envelope (~7.35 KiB with ML-DSA-87).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub unsigned: UnsignedTransaction,
    pub sender_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Transaction {
    /// Deterministic SHA-384 transaction ID over full canonical signed ECBE bytes.
    pub fn tx_id(&self) -> Result<Hash384, CoreError> {
        let encoded = self.encode_canonical()?;
        Ok(tagged_hash(TAG_TXID, &encoded))
    }

    /// Exact canonical ECBE byte size of this signed transaction.
    pub fn encoded_size(&self) -> Result<usize, CoreError> {
        Ok(self.encode_canonical()?.len())
    }

    /// Performs all stateless validation checks in cheapest-first order (DoS mitigation):
    /// version -> chain_id -> size bounds -> amount/fee/overflow -> pubkey-to-address binding -> signature verify.
    ///
    /// The size bound depends on the signature algorithm (see [`max_tx_bytes_for`]).
    /// Equivalent to [`Self::precheck_stateless`] followed by [`Self::verify_signature`].
    pub fn verify_stateless(
        &self,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<(), CoreError> {
        self.precheck_stateless(expected_chain_id, min_tx_fee)?;
        self.verify_signature()
    }

    /// All stateless checks except the public-key binding and signature verification: version,
    /// chain id, memo/size bounds, zero addresses, amount, fee floor and amount+fee overflow.
    ///
    /// Cheap enough to run before any stateful check (nonce, balance), so that transactions that
    /// would be rejected anyway never cost a post-quantum signature verification.
    pub fn precheck_stateless(
        &self,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<(), CoreError> {
        let u = &self.unsigned;

        if u.version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: u.version,
            });
        }
        if u.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: u.chain_id,
            });
        }
        if u.memo.len() > MAX_MEMO_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "tx.memo",
                actual: u.memo.len(),
                max: MAX_MEMO_BYTES,
            });
        }
        if u.sender.is_zero() || u.recipient.is_zero() {
            return Err(CoreError::Crypto(eleva_crypto::CryptoError::InvalidAddress(
                "zero address not permitted in transaction".into(),
            )));
        }
        if u.amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        if u.fee < min_tx_fee {
            return Err(CoreError::FeeTooLow {
                actual: u.fee,
                min_required: min_tx_fee,
            });
        }
        u.amount
            .checked_add(u.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let encoded = self.encode_canonical()?;
        let max_tx_bytes = max_tx_bytes_for(u.sig_alg);
        if encoded.len() > max_tx_bytes {
            return Err(CoreError::SizeLimitExceeded {
                field: "tx",
                actual: encoded.len(),
                max: max_tx_bytes,
            });
        }
        Ok(())
    }

    /// Verifies that `sender_pubkey` derives the sender address and that `signature` is a valid
    /// signature over the canonical signing bytes (the expensive part of stateless validation).
    pub fn verify_signature(&self) -> Result<(), CoreError> {
        let u = &self.unsigned;
        // Validate public key & verify it derives the claimed sender address BEFORE signature verify.
        let pk = PublicKey::from_bytes(u.sig_alg, self.sender_pubkey.clone())?;
        if Address::from_public_key(&pk) != u.sender {
            return Err(CoreError::SenderAddressMismatch);
        }

        let sig = Signature::from_bytes(u.sig_alg, self.signature.clone())?;
        let signing_payload = u.encode_signing_bytes()?;
        let ctx = tx_signing_context(u.chain_id);
        pk.verify(&signing_payload, &sig, &ctx)?;
        Ok(())
    }
}

impl CanonicalCodec for Transaction {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        self.unsigned.encode_to(enc)?;
        enc.write_bytes(&self.sender_pubkey)?;
        enc.write_bytes(&self.signature)?;
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let start_rem = dec.remaining();
        let unsigned = UnsignedTransaction::decode_from(dec)?;
        let expected_pk = unsigned.sig_alg.expected_pubkey_len().unwrap_or(ML_DSA_87_PK_LEN);
        let expected_sig = unsigned.sig_alg.expected_signature_len().unwrap_or(ML_DSA_87_SIG_LEN);
        let sender_pubkey = dec.read_bytes("tx.sender_pubkey", expected_pk)?;
        let signature = dec.read_bytes("tx.signature", expected_sig)?;
        let consumed = start_rem.saturating_sub(dec.remaining());
        let max_tx_bytes = max_tx_bytes_for(unsigned.sig_alg);
        if consumed > max_tx_bytes {
            return Err(CoreError::SizeLimitExceeded {
                field: "tx",
                actual: consumed,
                max: max_tx_bytes,
            });
        }
        Ok(Self {
            unsigned,
            sender_pubkey,
            signature,
        })
    }
}
