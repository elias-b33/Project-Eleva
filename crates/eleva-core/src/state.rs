use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::MAX_SUPPLY_ATOMIC;
use crate::error::CoreError;
use crate::transaction::Transaction;
use eleva_crypto::{Address, Hash384, TAG_STATE_LEAF, merkle_root, tagged_hash_parts};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-account ledger state (strict integer balance + sequential replay-protection nonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
}

impl AccountState {
    pub const ZERO: Self = Self {
        balance: 0,
        nonce: 0,
    };

    pub const fn is_empty(&self) -> bool {
        self.balance == 0 && self.nonce == 0
    }
}

impl CanonicalCodec for AccountState {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u64(self.balance);
        enc.write_u64(self.nonce);
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let balance = dec.read_u64("account.balance")?;
        let nonce = dec.read_u64("account.nonce")?;
        Ok(Self { balance, nonce })
    }
}

/// Deterministic canonical world state backed by a lexicographically sorted `BTreeMap`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorldState {
    pub accounts: BTreeMap<Address, AccountState>,
    pub genesis_supply: u64,
    pub total_burned: u64,
}

impl WorldState {
    pub fn new(genesis_supply: u64) -> Result<Self, CoreError> {
        if genesis_supply > MAX_SUPPLY_ATOMIC {
            return Err(CoreError::SupplyCapExceeded {
                attempted: genesis_supply as u128,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        Ok(Self {
            accounts: BTreeMap::new(),
            genesis_supply,
            total_burned: 0,
        })
    }

    pub fn account(&self, addr: &Address) -> AccountState {
        self.accounts.get(addr).copied().unwrap_or(AccountState::ZERO)
    }

    pub fn balance(&self, addr: &Address) -> u64 {
        self.account(addr).balance
    }

    pub fn nonce(&self, addr: &Address) -> u64 {
        self.account(addr).nonce
    }

    /// Computes the deterministic SHA-384 Merkle root over all non-empty accounts
    /// sorted strictly ascending by raw 34-byte `Address`.
    pub fn state_root(&self) -> Hash384 {
        let leaves: Vec<Hash384> = self
            .accounts
            .iter()
            .filter(|(_, acct)| !acct.is_empty())
            .map(|(addr, acct)| {
                tagged_hash_parts(
                    TAG_STATE_LEAF,
                    &[
                        addr.as_bytes(),
                        &acct.balance.to_le_bytes(),
                        &acct.nonce.to_le_bytes(),
                    ],
                )
            })
            .collect();
        merkle_root(&leaves)
    }

    /// Computes exact sum of all account balances using checked `u128` arithmetic.
    pub fn total_circulating_supply(&self) -> Result<u64, CoreError> {
        let mut sum: u128 = 0;
        for acct in self.accounts.values() {
            sum = sum
                .checked_add(acct.balance as u128)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }
        if sum > MAX_SUPPLY_ATOMIC as u128 {
            return Err(CoreError::SupplyCapExceeded {
                attempted: sum,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        Ok(sum as u64)
    }

    /// Verifies the global monetary conservation invariant:
    /// `sum(all account balances) + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC`.
    pub fn verify_supply_invariant(&self) -> Result<(), CoreError> {
        if self.genesis_supply > MAX_SUPPLY_ATOMIC {
            return Err(CoreError::SupplyCapExceeded {
                attempted: self.genesis_supply as u128,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        let circulating = self.total_circulating_supply()? as u128;
        let accounted = circulating
            .checked_add(self.total_burned as u128)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if accounted != self.genesis_supply as u128 {
            return Err(CoreError::SupplyInvariantViolated {
                expected: self.genesis_supply as u128,
                actual: accounted,
            });
        }
        Ok(())
    }

    /// Validates and applies a single signed transaction to this state, returning its fee.
    ///
    /// Note: The fee is deducted from `sender` here and accumulated by the block executor
    /// to credit `block.header.proposer` once all transactions succeed.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<u64, CoreError> {
        // 1. Check stateful nonce & balance first? No: stateless check verifies chain_id,
        //    bounds, fee floor, address binding, and ML-DSA-87 signature.
        tx.verify_stateless(expected_chain_id, min_tx_fee)?;

        let u = &tx.unsigned;
        let sender_acct = self.account(&u.sender);

        // 2. Strict sequential nonce (replay & ordering protection).
        if sender_acct.nonce != u.nonce {
            return Err(CoreError::InvalidNonce {
                address: u.sender,
                expected: sender_acct.nonce,
                actual: u.nonce,
            });
        }

        // 3. Checked debit & balance check (double-spend & underflow protection).
        let total_debit = u
            .amount
            .checked_add(u.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if sender_acct.balance < total_debit {
            return Err(CoreError::InsufficientBalance {
                address: u.sender,
                balance: sender_acct.balance,
                required: total_debit,
            });
        }

        let new_sender_balance = sender_acct
            .balance
            .checked_sub(total_debit)
            .ok_or(CoreError::ArithmeticOverflow)?;
        let new_sender_nonce = sender_acct
            .nonce
            .checked_add(1)
            .ok_or(CoreError::ArithmeticOverflow)?;

        // 4. Update sender first, then credit recipient (handles self-transfers cleanly with zero inflation!).
        self.accounts.insert(
            u.sender,
            AccountState {
                balance: new_sender_balance,
                nonce: new_sender_nonce,
            },
        );

        let mut recipient_acct = self.account(&u.recipient);
        recipient_acct.balance = recipient_acct
            .balance
            .checked_add(u.amount)
            .ok_or(CoreError::ArithmeticOverflow)?;
        self.accounts.insert(u.recipient, recipient_acct);

        Ok(u.fee)
    }

    /// Credits accumulated block fees to `proposer`.
    pub fn credit_proposer_fees(
        &mut self,
        proposer: Address,
        total_fees: u64,
    ) -> Result<(), CoreError> {
        if total_fees == 0 {
            return Ok(());
        }
        let mut acct = self.account(&proposer);
        acct.balance = acct
            .balance
            .checked_add(total_fees)
            .ok_or(CoreError::ArithmeticOverflow)?;
        self.accounts.insert(proposer, acct);
        Ok(())
    }
}
