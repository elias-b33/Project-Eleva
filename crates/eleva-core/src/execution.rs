use crate::block::{Block, BlockHeader, compute_tx_merkle_root};
use crate::codec::CanonicalCodec;
use crate::constants::{MAX_BLOCK_BYTES, MAX_BLOCK_TXS, PROTOCOL_VERSION_V1};
use crate::error::CoreError;
use crate::state::WorldState;
use crate::transaction::Transaction;
use eleva_crypto::{Address, KeyPair};
use std::collections::HashSet;

/// Chain execution policy parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainConfig {
    pub chain_id: u64,
    pub min_tx_fee: u64,
}

/// Produces and signs a valid next block on top of `prev_header` and `current_state`.
///
/// Executes all transactions on a staged clone of `current_state` so errors never corrupt state.
pub fn produce_block(
    prev_header: &BlockHeader,
    current_state: &WorldState,
    transactions: Vec<Transaction>,
    proposer_keypair: &KeyPair,
    timestamp_ms: u64,
    config: &ChainConfig,
) -> Result<(Block, WorldState), CoreError> {
    if timestamp_ms < prev_header.timestamp_ms {
        return Err(CoreError::TimestampRegression {
            parent: prev_header.timestamp_ms,
            actual: timestamp_ms,
        });
    }
    if transactions.len() > MAX_BLOCK_TXS {
        return Err(CoreError::SizeLimitExceeded {
            field: "block.transactions",
            actual: transactions.len(),
            max: MAX_BLOCK_TXS,
        });
    }

    let next_height = prev_header
        .height
        .checked_add(1)
        .ok_or(CoreError::ArithmeticOverflow)?;
    let prev_hash = prev_header.hash()?;
    let proposer = Address::from_public_key(proposer_keypair.public_key());

    let mut staged = current_state.clone();
    let mut seen_txids = HashSet::with_capacity(transactions.len());
    let mut total_fees: u64 = 0;

    for tx in &transactions {
        let txid = tx.tx_id()?;
        if !seen_txids.insert(txid) {
            return Err(CoreError::DuplicateTransaction(txid));
        }
        let fee = staged.apply_transaction_at_height(
            tx,
            next_height,
            config.chain_id,
            config.min_tx_fee,
        )?;
        total_fees = total_fees
            .checked_add(fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
    }

    staged.credit_proposer_fees(proposer, total_fees)?;
    staged.verify_supply_invariant()?;

    let tx_merkle_root = compute_tx_merkle_root(&transactions)?;
    let state_root = staged.state_root();
    let tx_count = u32::try_from(transactions.len())
        .map_err(|_| CoreError::Encoding("tx count exceeds u32".into()))?;

    let mut header = BlockHeader {
        version: PROTOCOL_VERSION_V1,
        chain_id: config.chain_id,
        height: next_height,
        timestamp_ms,
        prev_hash,
        tx_merkle_root,
        state_root,
        proposer,
        tx_count,
        total_fees,
        proposer_alg: proposer_keypair.algorithm(),
        proposer_pubkey: Vec::new(),
        proposer_sig: Vec::new(),
    };
    header.sign(proposer_keypair)?;

    let block = Block {
        header,
        transactions,
    };

    // Enforce total canonical block byte limit before returning.
    let encoded_len = block.encode_canonical()?.len();
    if encoded_len > MAX_BLOCK_BYTES {
        return Err(CoreError::SizeLimitExceeded {
            field: "block",
            actual: encoded_len,
            max: MAX_BLOCK_BYTES,
        });
    }

    Ok((block, staged))
}

/// Independently validates a candidate `block` against `prev_header` and `current_state`,
/// returning the resulting `WorldState` only if every cryptographic, structural, and
/// monetary conservation check passes.
pub fn validate_and_apply_block(
    prev_header: &BlockHeader,
    current_state: &WorldState,
    block: &Block,
    config: &ChainConfig,
) -> Result<WorldState, CoreError> {
    let h = &block.header;

    if h.version != PROTOCOL_VERSION_V1 {
        return Err(CoreError::UnsupportedVersion {
            expected: PROTOCOL_VERSION_V1,
            actual: h.version,
        });
    }
    if h.chain_id != config.chain_id {
        return Err(CoreError::ChainIdMismatch {
            expected: config.chain_id,
            actual: h.chain_id,
        });
    }

    let expected_height = prev_header
        .height
        .checked_add(1)
        .ok_or(CoreError::ArithmeticOverflow)?;
    if h.height != expected_height {
        return Err(CoreError::InvalidBlockHeight {
            expected: expected_height,
            actual: h.height,
        });
    }

    let expected_prev_hash = prev_header.hash()?;
    if h.prev_hash != expected_prev_hash {
        return Err(CoreError::InvalidPrevHash {
            expected: expected_prev_hash,
            actual: h.prev_hash,
        });
    }

    if h.timestamp_ms < prev_header.timestamp_ms {
        return Err(CoreError::TimestampRegression {
            parent: prev_header.timestamp_ms,
            actual: h.timestamp_ms,
        });
    }

    if block.transactions.len() > MAX_BLOCK_TXS {
        return Err(CoreError::SizeLimitExceeded {
            field: "block.transactions",
            actual: block.transactions.len(),
            max: MAX_BLOCK_TXS,
        });
    }
    if h.tx_count as usize != block.transactions.len() {
        return Err(CoreError::TxCountMismatch {
            header: h.tx_count,
            actual: block.transactions.len(),
        });
    }

    let encoded_len = block.encode_canonical()?.len();
    if encoded_len > MAX_BLOCK_BYTES {
        return Err(CoreError::SizeLimitExceeded {
            field: "block",
            actual: encoded_len,
            max: MAX_BLOCK_BYTES,
        });
    }

    // Verify block proposer ML-DSA-87 signature before executing transactions.
    h.verify_proposer_signature()?;

    let computed_tx_root = compute_tx_merkle_root(&block.transactions)?;
    if computed_tx_root != h.tx_merkle_root {
        return Err(CoreError::TxMerkleRootMismatch {
            header: h.tx_merkle_root,
            computed: computed_tx_root,
        });
    }

    let mut staged = current_state.clone();
    let mut seen_txids = HashSet::with_capacity(block.transactions.len());
    let mut computed_fees: u64 = 0;

    for tx in &block.transactions {
        let txid = tx.tx_id()?;
        if !seen_txids.insert(txid) {
            return Err(CoreError::DuplicateTransaction(txid));
        }
        let fee = staged.apply_transaction_at_height(
            tx,
            h.height,
            config.chain_id,
            config.min_tx_fee,
        )?;
        computed_fees = computed_fees
            .checked_add(fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
    }

    if computed_fees != h.total_fees {
        return Err(CoreError::TotalFeesMismatch {
            header: h.total_fees,
            computed: computed_fees,
        });
    }

    staged.credit_proposer_fees(h.proposer, computed_fees)?;

    let computed_state_root = staged.state_root();
    if computed_state_root != h.state_root {
        return Err(CoreError::StateRootMismatch {
            header: h.state_root,
            computed: computed_state_root,
        });
    }

    staged.verify_supply_invariant()?;
    Ok(staged)
}
