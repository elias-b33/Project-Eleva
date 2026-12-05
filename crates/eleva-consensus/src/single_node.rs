use crate::error::ConsensusError;
use crate::types::{ConsensusMode, FinalityStatus, SealedBlock};
use eleva_core::{
    AccountState, Block, ChainConfig, CoreError, GenesisConfig, Transaction, WorldState,
    produce_block, validate_and_apply_block,
};
use eleva_crypto::{Address, Hash384, KeyPair};
use eleva_storage::{ChainMetadata, LedgerStore};

/// Single-node development consensus engine backed by any ACID [`LedgerStore`].
///
/// Every candidate block is produced with [`produce_block`], independently re-verified via
/// [`validate_and_apply_block`] (defense-in-depth with zero mocks), and committed atomically
/// to persistent storage.
#[derive(Debug)]
pub struct SingleNodeEngine<S: LedgerStore> {
    store: S,
    proposer: KeyPair,
    config: ChainConfig,
}

// `ConsensusError` wraps `StorageError` and `CoreError` (which embeds 48-byte SHA-384 digests),
// keeping pattern matching unboxed for callers while remaining on cold error paths.
#[allow(clippy::result_large_err)]
impl<S: LedgerStore> SingleNodeEngine<S> {
    /// Initializes an empty store from `genesis_config`, or cold-loads an existing store after
    /// verifying full cryptographic integrity against the expected deterministic genesis hash.
    pub fn initialize_or_load(
        store: S,
        genesis_config: &GenesisConfig,
        proposer: KeyPair,
    ) -> Result<Self, ConsensusError> {
        let (genesis_block, genesis_state) = genesis_config.build_genesis()?;
        let expected_genesis_hash = genesis_block.hash()?;

        let meta = if !store.is_initialized()? {
            store.commit_genesis(&genesis_block, &genesis_state, genesis_config.min_tx_fee)?;
            store.verify_integrity(Some(expected_genesis_hash))?
        } else {
            store.verify_integrity(Some(expected_genesis_hash))?
        };

        if meta.chain_id != genesis_config.chain_id {
            return Err(ConsensusError::ChainConfigMismatch {
                field: "chain_id",
                expected: genesis_config.chain_id,
                actual: meta.chain_id,
            });
        }
        if meta.min_tx_fee != genesis_config.min_tx_fee {
            return Err(ConsensusError::ChainConfigMismatch {
                field: "min_tx_fee",
                expected: genesis_config.min_tx_fee,
                actual: meta.min_tx_fee,
            });
        }

        let config = ChainConfig {
            chain_id: genesis_config.chain_id,
            min_tx_fee: genesis_config.min_tx_fee,
        };

        Ok(Self {
            store,
            proposer,
            config,
        })
    }

    /// Validates a signed transaction's ML-DSA-87 signature, protocol bounds, current sequential
    /// nonce, and sufficient sender balance WITHOUT mutating any ledger state.
    pub fn verify_transaction(&self, tx: &Transaction) -> Result<(), ConsensusError> {
        // 1. Stateless verification (version, chain_id, bounds, fee floor, pubkey binding, ML-DSA-87 verify).
        tx.verify_stateless(self.config.chain_id, self.config.min_tx_fee)?;

        // 2. Stateful read-only verification against committed account state.
        let u = &tx.unsigned;
        let sender_acct = self.store.get_account(&u.sender)?;

        if sender_acct.nonce != u.nonce {
            return Err(CoreError::InvalidNonce {
                address: u.sender,
                expected: sender_acct.nonce,
                actual: u.nonce,
            }
            .into());
        }

        let total_debit = u
            .amount
            .checked_add(u.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if sender_acct.balance < total_debit {
            return Err(CoreError::InsufficientBalance {
                address: u.sender,
                balance: sender_acct.balance,
                required: total_debit,
            }
            .into());
        }

        // 3. Reject transactions already recorded in the committed tx index.
        let tx_id = tx.tx_id()?;
        if self.store.get_tx_location(&tx_id)?.is_some() {
            return Err(CoreError::DuplicateTransaction(tx_id).into());
        }

        Ok(())
    }

    /// Produces, independently re-verifies, and atomically persists the next block containing
    /// `transactions` at `timestamp_ms`.
    pub fn seal_block(
        &self,
        transactions: Vec<Transaction>,
        timestamp_ms: u64,
    ) -> Result<SealedBlock, ConsensusError> {
        // 1. Load current tip block & world state from persistent storage.
        let tip_block = self.store.get_tip_block()?;
        let current_state = self.store.load_world_state()?;

        // 2. Execute transactions and sign the candidate block via eleva-core.
        let (block, produced_state) = produce_block(
            &tip_block.header,
            &current_state,
            transactions,
            &self.proposer,
            timestamp_ms,
            &self.config,
        )?;

        // 3. Independently re-verify the complete block from scratch (defense-in-depth).
        let verified_state =
            validate_and_apply_block(&tip_block.header, &current_state, &block, &self.config)?;
        if verified_state != produced_state {
            return Err(ConsensusError::VerificationDivergence(
                "independent block re-verification state differed from produced state".into(),
            ));
        }

        // 4. Atomically commit block, indexes, accounts, and chain metadata to disk.
        self.store.commit_block(&block, &verified_state)?;

        // 5. Return sealed block metadata & finality certificate.
        let block_hash = block.hash()?;
        let mut tx_ids: Vec<Hash384> = Vec::with_capacity(block.transactions.len());
        for tx in &block.transactions {
            tx_ids.push(tx.tx_id()?);
        }

        Ok(SealedBlock {
            finality: FinalityStatus::SingleNodeCommitted {
                height: block.header.height,
                block_hash,
            },
            block,
            tx_ids,
        })
    }

    /// Returns the currently committed chain tip block.
    pub fn tip_block(&self) -> Result<Block, ConsensusError> {
        Ok(self.store.get_tip_block()?)
    }

    /// Loads the complete committed [`WorldState`] from storage.
    pub fn world_state(&self) -> Result<WorldState, ConsensusError> {
        Ok(self.store.load_world_state()?)
    }

    /// Returns the committed [`AccountState`] for `addr` (or [`AccountState::ZERO`] if unseen).
    pub fn account(&self, addr: &Address) -> Result<AccountState, ConsensusError> {
        Ok(self.store.get_account(addr)?)
    }

    /// Returns the committed atomic `ELV` balance of `addr`.
    pub fn balance(&self, addr: &Address) -> Result<u64, ConsensusError> {
        Ok(self.store.get_account(addr)?.balance)
    }

    /// Returns the committed replay-protection nonce of `addr`.
    pub fn nonce(&self, addr: &Address) -> Result<u64, ConsensusError> {
        Ok(self.store.get_account(addr)?.nonce)
    }

    /// Returns the authoritative persisted [`ChainMetadata`].
    pub fn chain_meta(&self) -> Result<ChainMetadata, ConsensusError> {
        Ok(self.store.chain_meta()?)
    }

    /// Returns a shared reference to the underlying [`LedgerStore`].
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns the active [`ChainConfig`].
    pub const fn config(&self) -> ChainConfig {
        self.config
    }

    /// Returns the proposer [`Address`] derived from the engine's ML-DSA-87 signing keypair.
    pub fn proposer_address(&self) -> Address {
        Address::from_public_key(self.proposer.public_key())
    }

    /// Returns the consensus mode ([`ConsensusMode::SingleNodeDev`]).
    pub const fn mode(&self) -> ConsensusMode {
        ConsensusMode::SingleNodeDev
    }
}
