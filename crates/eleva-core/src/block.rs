use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{MAX_BLOCK_BYTES, MAX_BLOCK_TXS, PROTOCOL_VERSION_V1};
use crate::error::CoreError;
use crate::transaction::Transaction;
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, Hash384, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, PublicKey,
    Signature, SignatureAlgorithm, TAG_BLOCK_HDR, block_signing_context, merkle_root, tagged_hash,
};
use serde::{Deserialize, Serialize};

/// Block header with post-quantum proposer signature and full SHA-384 commitments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u8,
    pub chain_id: u64,
    pub height: u64,
    pub timestamp_ms: u64,
    pub prev_hash: Hash384,
    pub tx_merkle_root: Hash384,
    pub state_root: Hash384,
    pub proposer: Address,
    pub tx_count: u32,
    pub total_fees: u64,
    pub proposer_alg: SignatureAlgorithm,
    /// Empty for genesis (`height == 0`); 2,592 bytes for ML-DSA-87 blocks (`height >= 1`).
    pub proposer_pubkey: Vec<u8>,
    /// Empty for genesis (`height == 0`); 4,627 bytes for ML-DSA-87 blocks (`height >= 1`).
    pub proposer_sig: Vec<u8>,
}

impl BlockHeader {
    /// Canonical ECBE bytes of the unsigned header fields committed by `proposer_sig`.
    pub fn encode_unsigned_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(224);
        enc.write_u8(self.version);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.height);
        enc.write_u64(self.timestamp_ms);
        enc.write_fixed(self.prev_hash.as_bytes());
        enc.write_fixed(self.tx_merkle_root.as_bytes());
        enc.write_fixed(self.state_root.as_bytes());
        enc.write_fixed(self.proposer.as_bytes());
        enc.write_u32(self.tx_count);
        enc.write_u64(self.total_fees);
        enc.write_u8(self.proposer_alg.to_u8());
        enc.into_bytes()
    }

    /// Signs this block header with `proposer_keypair` under `ELEVA-BLK-v1:<chain_id>`.
    pub fn sign(&mut self, proposer_keypair: &KeyPair) -> Result<(), CoreError> {
        let derived = Address::from_public_key(proposer_keypair.public_key());
        if derived != self.proposer || proposer_keypair.algorithm() != self.proposer_alg {
            return Err(CoreError::ProposerAddressMismatch);
        }
        let unsigned = self.encode_unsigned_bytes();
        let ctx = block_signing_context(self.chain_id);
        let sig = proposer_keypair.sign(&unsigned, &ctx)?;
        self.proposer_pubkey = proposer_keypair.public_key().as_bytes().to_vec();
        self.proposer_sig = sig.as_bytes().to_vec();
        Ok(())
    }

    /// Verifies the proposer ML-DSA-87 signature on a non-genesis block header.
    pub fn verify_proposer_signature(&self) -> Result<(), CoreError> {
        if self.height == 0 {
            if !self.proposer.is_zero()
                || !self.proposer_pubkey.is_empty()
                || !self.proposer_sig.is_empty()
            {
                return Err(CoreError::InvalidGenesis(
                    "genesis block must have zero proposer and empty signature".into(),
                ));
            }
            return Ok(());
        }
        let pk = PublicKey::from_bytes(self.proposer_alg, self.proposer_pubkey.clone())?;
        if Address::from_public_key(&pk) != self.proposer {
            return Err(CoreError::ProposerAddressMismatch);
        }
        let sig = Signature::from_bytes(self.proposer_alg, self.proposer_sig.clone())?;
        let unsigned = self.encode_unsigned_bytes();
        let ctx = block_signing_context(self.chain_id);
        pk.verify(&unsigned, &sig, &ctx)?;
        Ok(())
    }

    /// Deterministic SHA-384 block hash over the full canonical signed header.
    pub fn hash(&self) -> Result<Hash384, CoreError> {
        let bytes = self.encode_canonical()?;
        Ok(tagged_hash(TAG_BLOCK_HDR, &bytes))
    }
}

impl CanonicalCodec for BlockHeader {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        let unsigned = self.encode_unsigned_bytes();
        enc.write_fixed(&unsigned);
        enc.write_bytes(&self.proposer_pubkey)?;
        enc.write_bytes(&self.proposer_sig)?;
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("header.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("header.chain_id")?;
        let height = dec.read_u64("header.height")?;
        let timestamp_ms = dec.read_u64("header.timestamp_ms")?;
        let prev_hash = Hash384(dec.read_fixed::<48>("header.prev_hash")?);
        let tx_merkle_root = Hash384(dec.read_fixed::<48>("header.tx_merkle_root")?);
        let state_root = Hash384(dec.read_fixed::<48>("header.state_root")?);
        let proposer_raw = dec.read_fixed::<ADDRESS_RAW_LEN>("header.proposer")?;
        let proposer = Address::from_raw_bytes(proposer_raw, height == 0)?;
        let tx_count = dec.read_u32("header.tx_count")?;
        let total_fees = dec.read_u64("header.total_fees")?;
        let proposer_alg = SignatureAlgorithm::from_u8(dec.read_u8("header.proposer_alg")?)?;
        let max_pk = if height == 0 {
            0
        } else {
            proposer_alg.expected_pubkey_len().unwrap_or(ML_DSA_87_PK_LEN)
        };
        let max_sig = if height == 0 {
            0
        } else {
            proposer_alg
                .expected_signature_len()
                .unwrap_or(ML_DSA_87_SIG_LEN)
        };
        let proposer_pubkey = dec.read_bytes("header.proposer_pubkey", max_pk)?;
        let proposer_sig = dec.read_bytes("header.proposer_sig", max_sig)?;
        Ok(Self {
            version,
            chain_id,
            height,
            timestamp_ms,
            prev_hash,
            tx_merkle_root,
            state_root,
            proposer,
            tx_count,
            total_fees,
            proposer_alg,
            proposer_pubkey,
            proposer_sig,
        })
    }
}

/// Complete Eleva block containing header and canonically ordered transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Result<Hash384, CoreError> {
        self.header.hash()
    }

    pub fn encoded_size(&self) -> Result<usize, CoreError> {
        Ok(self.encode_canonical()?.len())
    }
}

impl CanonicalCodec for Block {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        if self.transactions.len() > MAX_BLOCK_TXS {
            return Err(CoreError::SizeLimitExceeded {
                field: "block.transactions",
                actual: self.transactions.len(),
                max: MAX_BLOCK_TXS,
            });
        }
        // The limit applies to this block's own encoding, not to whatever the encoder already
        // holds (a block is also encoded inside proposals, WAL records and multi-block messages).
        let start = enc.as_bytes().len();
        self.header.encode_to(enc)?;
        let count = u32::try_from(self.transactions.len())
            .map_err(|_| CoreError::Encoding("tx count exceeds u32".into()))?;
        enc.write_u32(count);
        for tx in &self.transactions {
            tx.encode_to(enc)?;
        }
        let len = enc.as_bytes().len() - start;
        if len > MAX_BLOCK_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "block",
                actual: len,
                max: MAX_BLOCK_BYTES,
            });
        }
        Ok(())
    }

    /// Bounded by the bytes this block consumes, checked after every transaction, so a block
    /// embedded in a larger message (followed by a QC or signature) is not rejected because of
    /// the bytes that follow it.
    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let start_rem = dec.remaining();
        let consumed = |dec: &Decoder<'_>| -> Result<(), CoreError> {
            let consumed = start_rem.saturating_sub(dec.remaining());
            if consumed > MAX_BLOCK_BYTES {
                return Err(CoreError::SizeLimitExceeded {
                    field: "block",
                    actual: consumed,
                    max: MAX_BLOCK_BYTES,
                });
            }
            Ok(())
        };
        let header = BlockHeader::decode_from(dec)?;
        let count = dec.read_u32("block.tx_count")? as usize;
        if count > MAX_BLOCK_TXS {
            return Err(CoreError::SizeLimitExceeded {
                field: "block.transactions",
                actual: count,
                max: MAX_BLOCK_TXS,
            });
        }
        let mut transactions = Vec::with_capacity(count);
        for _ in 0..count {
            transactions.push(Transaction::decode_from(dec)?);
            consumed(dec)?;
        }
        consumed(dec)?;
        Ok(Self {
            header,
            transactions,
        })
    }

    /// A standalone encoded block is the whole input, so oversized input is rejected up front.
    fn decode_canonical(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(CoreError::SizeLimitExceeded {
                field: "block",
                actual: bytes.len(),
                max: MAX_BLOCK_BYTES,
            });
        }
        let mut dec = Decoder::new(bytes);
        let block = Self::decode_from(&mut dec)?;
        dec.finish()?;
        Ok(block)
    }
}

/// Computes the deterministic SHA-384 binary Merkle root over all transaction IDs in a block.
pub fn compute_tx_merkle_root(transactions: &[Transaction]) -> Result<Hash384, CoreError> {
    let mut ids = Vec::with_capacity(transactions.len());
    for tx in transactions {
        ids.push(tx.tx_id()?);
    }
    Ok(merkle_root(&ids))
}
