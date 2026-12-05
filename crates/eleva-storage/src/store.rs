use crate::error::StorageError;
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, Decoder, Encoder, Transaction, WorldState,
};
use eleva_crypto::{Address, Hash384};
use std::sync::Arc;

/// Canonical schema version for persisted [`ChainMetadata`] records.
const CHAIN_META_VERSION_V1: u8 = 1;

/// Authoritative chain metadata persisted atomically alongside blocks and world state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMetadata {
    pub chain_id: u64,
    pub min_tx_fee: u64,
    pub genesis_hash: Hash384,
    pub genesis_supply: u64,
    pub total_burned: u64,
    pub tip_height: u64,
    pub tip_hash: Hash384,
}

impl CanonicalCodec for ChainMetadata {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(CHAIN_META_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.min_tx_fee);
        enc.write_fixed(self.genesis_hash.as_bytes());
        enc.write_u64(self.genesis_supply);
        enc.write_u64(self.total_burned);
        enc.write_u64(self.tip_height);
        enc.write_fixed(self.tip_hash.as_bytes());
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("chain_meta.version")?;
        if version != CHAIN_META_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: CHAIN_META_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("chain_meta.chain_id")?;
        let min_tx_fee = dec.read_u64("chain_meta.min_tx_fee")?;
        let genesis_hash = Hash384(dec.read_fixed::<48>("chain_meta.genesis_hash")?);
        let genesis_supply = dec.read_u64("chain_meta.genesis_supply")?;
        let total_burned = dec.read_u64("chain_meta.total_burned")?;
        let tip_height = dec.read_u64("chain_meta.tip_height")?;
        let tip_hash = Hash384(dec.read_fixed::<48>("chain_meta.tip_hash")?);
        Ok(Self {
            chain_id,
            min_tx_fee,
            genesis_hash,
            genesis_supply,
            total_burned,
            tip_height,
            tip_hash,
        })
    }
}

/// On-disk index entry locating a committed transaction inside a finalized block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxLocation {
    pub block_height: u64,
    pub tx_index: u32,
    pub block_hash: Hash384,
}

impl CanonicalCodec for TxLocation {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u64(self.block_height);
        enc.write_u32(self.tx_index);
        enc.write_fixed(self.block_hash.as_bytes());
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let block_height = dec.read_u64("tx_location.block_height")?;
        let tx_index = dec.read_u32("tx_location.tx_index")?;
        let block_hash = Hash384(dec.read_fixed::<48>("tx_location.block_hash")?);
        Ok(Self {
            block_height,
            tx_index,
            block_hash,
        })
    }
}

/// Pluggable ACID ledger persistence trait (implemented by `redb` today, extensible to RocksDB).
pub trait LedgerStore {
    fn is_initialized(&self) -> Result<bool, StorageError>;
    fn chain_meta(&self) -> Result<ChainMetadata, StorageError>;
    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError>;
    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError>;
    fn get_tip_block(&self) -> Result<Block, StorageError>;
    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError>;
    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError>;
    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError>;
    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError>;
    fn load_world_state(&self) -> Result<WorldState, StorageError>;
    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError>;
    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError>;
    /// Commits `block` and `new_state` exactly like [`LedgerStore::commit_block`] and stores the
    /// opaque `finality_proof` (e.g. a canonical BFT quorum certificate) for the block's height
    /// in the SAME atomic write transaction, so a committed block can never lack its proof.
    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError>;
    /// Returns the finality proof stored with the block at `height`, if any.
    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError>;
    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError>;
}

impl<S: LedgerStore + ?Sized> LedgerStore for &S {
    fn is_initialized(&self) -> Result<bool, StorageError> {
        (**self).is_initialized()
    }

    fn chain_meta(&self) -> Result<ChainMetadata, StorageError> {
        (**self).chain_meta()
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_height(height)
    }

    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_hash(hash)
    }

    fn get_tip_block(&self) -> Result<Block, StorageError> {
        (**self).get_tip_block()
    }

    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError> {
        (**self).get_tx_location(tx_id)
    }

    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        (**self).get_transaction(tx_id)
    }

    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        (**self).get_account(addr)
    }

    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError> {
        (**self).get_account_tx_ids(addr)
    }

    fn load_world_state(&self) -> Result<WorldState, StorageError> {
        (**self).load_world_state()
    }

    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError> {
        (**self).commit_genesis(genesis_block, genesis_state, min_tx_fee)
    }

    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError> {
        (**self).commit_block(block, new_state)
    }

    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError> {
        (**self).commit_finalized_block(block, new_state, finality_proof)
    }

    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError> {
        (**self).get_finality_proof(height)
    }

    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        (**self).verify_integrity(expected_genesis_hash)
    }
}

impl<S: LedgerStore + ?Sized> LedgerStore for Arc<S> {
    fn is_initialized(&self) -> Result<bool, StorageError> {
        (**self).is_initialized()
    }

    fn chain_meta(&self) -> Result<ChainMetadata, StorageError> {
        (**self).chain_meta()
    }

    fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_height(height)
    }

    fn get_block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, StorageError> {
        (**self).get_block_by_hash(hash)
    }

    fn get_tip_block(&self) -> Result<Block, StorageError> {
        (**self).get_tip_block()
    }

    fn get_tx_location(&self, tx_id: &Hash384) -> Result<Option<TxLocation>, StorageError> {
        (**self).get_tx_location(tx_id)
    }

    fn get_transaction(
        &self,
        tx_id: &Hash384,
    ) -> Result<Option<(Transaction, TxLocation)>, StorageError> {
        (**self).get_transaction(tx_id)
    }

    fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        (**self).get_account(addr)
    }

    fn get_account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, StorageError> {
        (**self).get_account_tx_ids(addr)
    }

    fn load_world_state(&self) -> Result<WorldState, StorageError> {
        (**self).load_world_state()
    }

    fn commit_genesis(
        &self,
        genesis_block: &Block,
        genesis_state: &WorldState,
        min_tx_fee: u64,
    ) -> Result<(), StorageError> {
        (**self).commit_genesis(genesis_block, genesis_state, min_tx_fee)
    }

    fn commit_block(&self, block: &Block, new_state: &WorldState) -> Result<(), StorageError> {
        (**self).commit_block(block, new_state)
    }

    fn commit_finalized_block(
        &self,
        block: &Block,
        new_state: &WorldState,
        finality_proof: &[u8],
    ) -> Result<(), StorageError> {
        (**self).commit_finalized_block(block, new_state, finality_proof)
    }

    fn get_finality_proof(&self, height: u64) -> Result<Option<Vec<u8>>, StorageError> {
        (**self).get_finality_proof(height)
    }

    fn verify_integrity(
        &self,
        expected_genesis_hash: Option<Hash384>,
    ) -> Result<ChainMetadata, StorageError> {
        (**self).verify_integrity(expected_genesis_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_metadata_canonical_roundtrip_and_strict_decode() {
        let meta = ChainMetadata {
            chain_id: 0x454C_5641_0000_0001,
            min_tx_fee: 10_000,
            genesis_hash: Hash384([0x11; 48]),
            genesis_supply: 100_000_000,
            total_burned: 250,
            tip_height: 42,
            tip_hash: Hash384([0x22; 48]),
        };
        let encoded = meta.encode_canonical().expect("encode meta");
        assert_eq!(encoded.len(), 1 + 8 + 8 + 48 + 8 + 8 + 8 + 48);
        let decoded = ChainMetadata::decode_canonical(&encoded).expect("decode meta");
        assert_eq!(decoded, meta);

        // Trailing bytes must be rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            ChainMetadata::decode_canonical(&with_trailing),
            Err(CoreError::TrailingBytes(1))
        ));

        // Unsupported version must be rejected.
        let mut wrong_ver = encoded;
        wrong_ver[0] = 99;
        assert!(matches!(
            ChainMetadata::decode_canonical(&wrong_ver),
            Err(CoreError::UnsupportedVersion {
                expected: 1,
                actual: 99
            })
        ));
    }

    #[test]
    fn tx_location_canonical_roundtrip_and_strict_decode() {
        let loc = TxLocation {
            block_height: 7,
            tx_index: 3,
            block_hash: Hash384([0xAA; 48]),
        };
        let encoded = loc.encode_canonical().expect("encode loc");
        assert_eq!(encoded.len(), 8 + 4 + 48);
        let decoded = TxLocation::decode_canonical(&encoded).expect("decode loc");
        assert_eq!(decoded, loc);

        assert!(matches!(
            TxLocation::decode_canonical(&encoded[..encoded.len() - 1]),
            Err(CoreError::UnexpectedEof(_))
        ));
    }
}

