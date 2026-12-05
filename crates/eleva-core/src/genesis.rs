use crate::block::{Block, BlockHeader};
use crate::constants::{MAX_SUPPLY_ATOMIC, PROTOCOL_VERSION_V1};
use crate::error::CoreError;
use crate::state::{AccountState, WorldState};
use eleva_crypto::{Address, Hash384, SignatureAlgorithm};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Single deterministic genesis allocation entry for testnet/devnet initialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisAllocation {
    pub address: Address,
    pub amount: u64,
    pub label: String,
}

/// Deterministic genesis block configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: u64,
    pub timestamp_ms: u64,
    pub min_tx_fee: u64,
    pub allocations: Vec<GenesisAllocation>,
}

impl GenesisConfig {
    /// Builds a deterministic Genesis Block (height 0) and matching `WorldState`,
    /// strictly enforcing non-zero unique addresses and the `100,000,000 ELV` hard cap.
    pub fn build_genesis(&self) -> Result<(Block, WorldState), CoreError> {
        if self.allocations.is_empty() {
            return Err(CoreError::InvalidGenesis(
                "genesis must contain at least one allocation".into(),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut total_supply: u128 = 0;

        for alloc in &self.allocations {
            if alloc.address.is_zero() {
                return Err(CoreError::InvalidGenesis(
                    "genesis allocation cannot target zero address".into(),
                ));
            }
            if alloc.amount == 0 {
                return Err(CoreError::InvalidGenesis(format!(
                    "genesis allocation '{}' must have amount > 0",
                    alloc.label
                )));
            }
            if !seen.insert(alloc.address) {
                return Err(CoreError::InvalidGenesis(format!(
                    "duplicate genesis allocation address {}",
                    alloc.address
                )));
            }
            total_supply = total_supply
                .checked_add(alloc.amount as u128)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }

        if total_supply > MAX_SUPPLY_ATOMIC as u128 {
            return Err(CoreError::SupplyCapExceeded {
                attempted: total_supply,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }

        let mut state = WorldState::new(total_supply as u64)?;
        for alloc in &self.allocations {
            state.accounts.insert(
                alloc.address,
                AccountState {
                    balance: alloc.amount,
                    nonce: 0,
                },
            );
        }
        state.verify_supply_invariant()?;

        let header = BlockHeader {
            version: PROTOCOL_VERSION_V1,
            chain_id: self.chain_id,
            height: 0,
            timestamp_ms: self.timestamp_ms,
            prev_hash: Hash384::ZERO,
            tx_merkle_root: Hash384::ZERO,
            state_root: state.state_root(),
            proposer: Address::ZERO,
            tx_count: 0,
            total_fees: 0,
            proposer_alg: SignatureAlgorithm::MlDsa87,
            proposer_pubkey: Vec::new(),
            proposer_sig: Vec::new(),
        };

        let block = Block {
            header,
            transactions: Vec::new(),
        };

        Ok((block, state))
    }
}
