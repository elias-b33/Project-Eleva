use crate::codec::{CanonicalCodec, Decoder, Encoder};
use crate::constants::{BASE_UNITS_PER_ELV, MAX_SUPPLY_ATOMIC};
use crate::error::CoreError;
use crate::staking::{StakingState, UnbondingEntry, ValidatorStake};
use crate::transaction::Transaction;
use crate::vault::{HybridVault, HybridVaultWithdrawal, is_slh_dsa};
use crate::vesting::VestingSchedule;
use eleva_crypto::{
    Address, CryptoError, Hash384, PublicKey, SignatureAlgorithm, TAG_STATE_LEAF, merkle_root,
    tagged_hash_parts,
};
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

/// Deterministic canonical world state backed by lexicographically sorted `BTreeMap`s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorldState {
    pub accounts: BTreeMap<Address, AccountState>,
    pub genesis_supply: u64,
    pub total_burned: u64,
    pub vesting_schedules: BTreeMap<Address, VestingSchedule>,
    pub hybrid_vaults: BTreeMap<Hash384, HybridVault>,
    pub staking: StakingState,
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
            vesting_schedules: BTreeMap::new(),
            hybrid_vaults: BTreeMap::new(),
            staking: StakingState::default(),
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

    /// Returns locked (unvested) atomic units for `addr` at `current_height`.
    pub fn locked_balance(&self, addr: &Address, current_height: u64) -> u64 {
        self.vesting_schedules
            .get(addr)
            .map(|s| s.locked_amount(current_height))
            .unwrap_or(0)
    }

    /// Returns liquid spendable balance for `addr` at `current_height`, enforcing active
    /// on-chain vesting locks (`balance.saturating_sub(locked_amount(current_height))`).
    pub fn spendable_balance(&self, addr: &Address, current_height: u64) -> u64 {
        self.balance(addr)
            .saturating_sub(self.locked_balance(addr, current_height))
    }

    /// Registers a consensus-enforced vesting lock for `schedule.beneficiary`.
    ///
    /// Rejects invalid heights, duplicate schedules, or schedules whose `total_locked` exceeds
    /// the beneficiary's current liquid balance.
    pub fn register_vesting_schedule(&mut self, schedule: VestingSchedule) -> Result<(), CoreError> {
        schedule.validate()?;
        if self.vesting_schedules.contains_key(&schedule.beneficiary) {
            return Err(CoreError::DuplicateVestingSchedule(schedule.beneficiary));
        }
        let balance = self.balance(&schedule.beneficiary);
        if balance < schedule.total_locked {
            return Err(CoreError::InsufficientBalance {
                address: schedule.beneficiary,
                balance,
                required: schedule.total_locked,
            });
        }
        self.vesting_schedules
            .insert(schedule.beneficiary, schedule);
        Ok(())
    }

    /// Computes the deterministic SHA-384 Merkle root over all non-empty accounts, active
    /// vesting schedules, hybrid quantum vaults, and Proof-of-Stake staking records.
    ///
    /// When `vesting_schedules`, `hybrid_vaults`, and `staking` are empty, zero extra leaves
    /// are appended, preserving byte-for-byte identical state roots for legacy chains.
    pub fn state_root(&self) -> Hash384 {
        let mut leaves: Vec<Hash384> = self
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

        for schedule in self.vesting_schedules.values() {
            leaves.push(schedule.leaf_hash());
        }

        for vault in self.hybrid_vaults.values() {
            leaves.push(vault.leaf_hash());
        }

        self.staking.append_state_leaves(&mut leaves);

        merkle_root(&leaves)
    }

    /// Computes exact sum of all non-burned atomic units across liquid accounts,
    /// hybrid quantum vaults, bonded validator/delegator stakes, and pending unbondings
    /// using checked `u128` arithmetic.
    pub fn total_circulating_supply(&self) -> Result<u64, CoreError> {
        let mut sum: u128 = 0;
        for acct in self.accounts.values() {
            sum = sum
                .checked_add(acct.balance as u128)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }
        for vault in self.hybrid_vaults.values() {
            sum = sum
                .checked_add(vault.balance as u128)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }
        let staked_and_unbonding = self.staking.total_staked_and_unbonding()?;
        sum = sum
            .checked_add(staked_and_unbonding)
            .ok_or(CoreError::ArithmeticOverflow)?;

        if sum > MAX_SUPPLY_ATOMIC as u128 {
            return Err(CoreError::SupplyCapExceeded {
                attempted: sum,
                max_supply: MAX_SUPPLY_ATOMIC,
            });
        }
        Ok(sum as u64)
    }

    /// Verifies the global monetary conservation invariant:
    /// `sum(accounts + vaults + stakes + unbondings) + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC`.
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

    /// Validates and applies a single signed transaction to this state without height-based
    /// vesting restriction (delegates to [`Self::apply_transaction_at_height`] with `u64::MAX`).
    ///
    /// Block execution (`produce_block` and `validate_and_apply_block`) always calls
    /// [`Self::apply_transaction_at_height`] with the exact block height to enforce active
    /// vesting schedules.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<u64, CoreError> {
        self.apply_transaction_at_height(tx, u64::MAX, expected_chain_id, min_tx_fee)
    }

    /// Validates and applies a single signed transaction at `current_height`, strictly enforcing
    /// on-chain vesting schedules, sequential nonces, and checked arithmetic.
    ///
    /// Note: The fee is deducted from `sender` here and accumulated by the block executor
    /// to credit `block.header.proposer` once all transactions succeed.
    pub fn apply_transaction_at_height(
        &mut self,
        tx: &Transaction,
        current_height: u64,
        expected_chain_id: u64,
        min_tx_fee: u64,
    ) -> Result<u64, CoreError> {
        // 1. Cheap stateless checks: chain_id, bounds, fee floor (no signature verification yet).
        tx.precheck_stateless(expected_chain_id, min_tx_fee)?;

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

        // 3. Checked debit, balance check, and vesting lock enforcement.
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
        let locked = self.locked_balance(&u.sender, current_height);
        let available = sender_acct.balance.saturating_sub(locked);
        if available < total_debit {
            return Err(CoreError::VestingLocked {
                address: u.sender,
                available,
                locked,
                required: total_debit,
            });
        }

        // 4. Only now, with every cheap stateless and stateful check passed, verify the
        //    public-key binding and the post-quantum signature (the expensive step).
        tx.verify_signature()?;

        let new_sender_balance = sender_acct
            .balance
            .checked_sub(total_debit)
            .ok_or(CoreError::ArithmeticOverflow)?;
        let new_sender_nonce = sender_acct
            .nonce
            .checked_add(1)
            .ok_or(CoreError::ArithmeticOverflow)?;

        // 5. Update sender first, then credit recipient (handles self-transfers cleanly with zero inflation!).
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

    // =========================================================================
    // Native Hybrid Quantum Vaults (ML-DSA-87 + SLH-DSA)
    // =========================================================================

    /// Atomically creates a dual-assumption Hybrid Quantum Vault funded by `creator`.
    ///
    /// Enforces creator spendable balance (respecting active vesting locks), validates that
    /// `primary_mldsa_addr` binds `ML-DSA-87` and `secondary_slhdsa_addr` binds `SLH-DSA`,
    /// deducts `deposit` from `creator`, increments `creator`'s nonce for unique `vault_id`
    /// derivation, and preserves exact supply conservation.
    pub fn create_hybrid_vault(
        &mut self,
        creator: Address,
        primary_mldsa_addr: Address,
        secondary_slhdsa_addr: Address,
        deposit: u64,
        unlock_height: u64,
        current_height: u64,
    ) -> Result<Hash384, CoreError> {
        if deposit == 0 {
            return Err(CoreError::ZeroAmount);
        }
        if creator.is_zero() || primary_mldsa_addr.is_zero() || secondary_slhdsa_addr.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "zero address not permitted in hybrid vault creation".into(),
            )));
        }

        let primary_alg = primary_mldsa_addr.algorithm()?;
        if primary_alg != SignatureAlgorithm::MlDsa87 {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "primary",
                alg: primary_alg,
            });
        }
        let secondary_alg = secondary_slhdsa_addr.algorithm()?;
        if !is_slh_dsa(secondary_alg) {
            return Err(CoreError::InvalidVaultAlgorithm {
                role: "secondary",
                alg: secondary_alg,
            });
        }

        let creator_acct = self.account(&creator);
        if creator_acct.balance < deposit {
            return Err(CoreError::InsufficientBalance {
                address: creator,
                balance: creator_acct.balance,
                required: deposit,
            });
        }
        let locked = self.locked_balance(&creator, current_height);
        let available = creator_acct.balance.saturating_sub(locked);
        if available < deposit {
            return Err(CoreError::VestingLocked {
                address: creator,
                available,
                locked,
                required: deposit,
            });
        }

        let creation_nonce = creator_acct.nonce;
        let vault_id =
            HybridVault::derive_id(&primary_mldsa_addr, &secondary_slhdsa_addr, creation_nonce);
        if self.hybrid_vaults.contains_key(&vault_id) {
            return Err(CoreError::DuplicateVault(vault_id));
        }

        let new_creator_balance = creator_acct
            .balance
            .checked_sub(deposit)
            .ok_or(CoreError::ArithmeticOverflow)?;
        let new_creator_nonce = creator_acct
            .nonce
            .checked_add(1)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let vault = HybridVault {
            vault_id,
            primary_mldsa_addr,
            secondary_slhdsa_addr,
            balance: deposit,
            nonce: 0,
            unlock_height,
        };
        vault.validate()?;

        self.accounts.insert(
            creator,
            AccountState {
                balance: new_creator_balance,
                nonce: new_creator_nonce,
            },
        );
        self.hybrid_vaults.insert(vault_id, vault);
        Ok(vault_id)
    }

    /// Atomically validates and executes a dual-signed (`ML-DSA-87 + SLH-DSA`) withdrawal
    /// from an existing [`HybridVault`].
    ///
    /// Enforces timelock (`current_height >= vault.unlock_height`), independent verification
    /// of **both** post-quantum signatures, strict sequential vault nonce, sufficient vault
    /// balance, and exact supply conservation.
    pub fn execute_hybrid_vault_withdrawal(
        &mut self,
        withdrawal: &HybridVaultWithdrawal,
        current_height: u64,
        expected_chain_id: u64,
        min_tx_fee: u64,
        fee_recipient: Address,
    ) -> Result<(), CoreError> {
        if fee_recipient.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "fee_recipient cannot be zero address".into(),
            )));
        }

        let vault = self
            .hybrid_vaults
            .get(&withdrawal.vault_id)
            .cloned()
            .ok_or(CoreError::VaultNotFound(withdrawal.vault_id))?;

        if current_height < vault.unlock_height {
            return Err(CoreError::VaultTimelocked {
                vault_id: vault.vault_id,
                current_height,
                unlock_height: vault.unlock_height,
            });
        }

        withdrawal.verify_dual_signatures(&vault, expected_chain_id, min_tx_fee)?;

        if vault.nonce != withdrawal.nonce {
            return Err(CoreError::InvalidVaultNonce {
                vault_id: vault.vault_id,
                expected: vault.nonce,
                actual: withdrawal.nonce,
            });
        }

        let total_debit = withdrawal
            .amount
            .checked_add(withdrawal.fee)
            .ok_or(CoreError::ArithmeticOverflow)?;
        if vault.balance < total_debit {
            return Err(CoreError::InsufficientVaultBalance {
                vault_id: vault.vault_id,
                balance: vault.balance,
                required: total_debit,
            });
        }

        let new_vault_balance = vault
            .balance
            .checked_sub(total_debit)
            .ok_or(CoreError::ArithmeticOverflow)?;
        let new_vault_nonce = vault
            .nonce
            .checked_add(1)
            .ok_or(CoreError::ArithmeticOverflow)?;

        // Pre-compute account credits before mutating any state (atomic on overflow).
        if withdrawal.recipient == fee_recipient {
            let mut acct = self.account(&withdrawal.recipient);
            acct.balance = acct
                .balance
                .checked_add(total_debit)
                .ok_or(CoreError::ArithmeticOverflow)?;

            let mut updated_vault = vault;
            updated_vault.balance = new_vault_balance;
            updated_vault.nonce = new_vault_nonce;
            self.hybrid_vaults.insert(updated_vault.vault_id, updated_vault);
            self.accounts.insert(withdrawal.recipient, acct);
        } else {
            let mut recip_acct = self.account(&withdrawal.recipient);
            recip_acct.balance = recip_acct
                .balance
                .checked_add(withdrawal.amount)
                .ok_or(CoreError::ArithmeticOverflow)?;
            let mut fee_acct = self.account(&fee_recipient);
            fee_acct.balance = fee_acct
                .balance
                .checked_add(withdrawal.fee)
                .ok_or(CoreError::ArithmeticOverflow)?;

            let mut updated_vault = vault;
            updated_vault.balance = new_vault_balance;
            updated_vault.nonce = new_vault_nonce;
            self.hybrid_vaults.insert(updated_vault.vault_id, updated_vault);
            self.accounts.insert(withdrawal.recipient, recip_acct);
            self.accounts.insert(fee_recipient, fee_acct);
        }

        Ok(())
    }

    // =========================================================================
    // On-Chain Proof-of-Stake Staking, Delegation & Equivocation Slashing
    // =========================================================================

    /// Bonds `amount` from `validator_addr`'s spendable balance (respecting vesting locks)
    /// into validator self-stake.
    pub fn stake_as_validator(
        &mut self,
        validator_addr: Address,
        pubkey: &PublicKey,
        amount: u64,
        current_height: u64,
    ) -> Result<(), CoreError> {
        if amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        if validator_addr.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "validator address cannot be zero".into(),
            )));
        }
        if Address::from_public_key(pubkey) != validator_addr {
            return Err(CoreError::ValidatorAddressMismatch);
        }

        if let Some(existing) = self.staking.validators.get(&validator_addr) {
            if existing.jailed {
                return Err(CoreError::ValidatorJailed(validator_addr));
            }
            if existing.pubkey_bytes != pubkey.as_bytes() {
                return Err(CoreError::ValidatorAddressMismatch);
            }
        }

        let acct = self.account(&validator_addr);
        if acct.balance < amount {
            return Err(CoreError::InsufficientBalance {
                address: validator_addr,
                balance: acct.balance,
                required: amount,
            });
        }
        let locked = self.locked_balance(&validator_addr, current_height);
        let available = acct.balance.saturating_sub(locked);
        if available < amount {
            return Err(CoreError::VestingLocked {
                address: validator_addr,
                available,
                locked,
                required: amount,
            });
        }

        let new_balance = acct
            .balance
            .checked_sub(amount)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let new_validator = match self.staking.validators.get(&validator_addr) {
            Some(existing) => {
                let mut updated = existing.clone();
                updated.self_stake = updated
                    .self_stake
                    .checked_add(amount)
                    .ok_or(CoreError::ArithmeticOverflow)?;
                let _ = updated.total_stake()?;
                updated
            }
            None => ValidatorStake {
                address: validator_addr,
                pubkey_bytes: pubkey.as_bytes().to_vec(),
                self_stake: amount,
                delegated_stake: 0,
                delegators: BTreeMap::new(),
                jailed: false,
                slashed_total: 0,
            },
        };

        self.accounts.insert(
            validator_addr,
            AccountState {
                balance: new_balance,
                nonce: acct.nonce,
            },
        );
        self.staking.validators.insert(validator_addr, new_validator);
        Ok(())
    }

    /// Delegates `amount` from `delegator`'s spendable balance (respecting vesting locks)
    /// to an active, non-jailed validator.
    pub fn delegate_stake(
        &mut self,
        delegator: Address,
        validator_addr: Address,
        amount: u64,
        current_height: u64,
    ) -> Result<(), CoreError> {
        if amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        if delegator.is_zero() {
            return Err(CoreError::Crypto(CryptoError::InvalidAddress(
                "delegator address cannot be zero".into(),
            )));
        }

        let existing_val = self
            .staking
            .validators
            .get(&validator_addr)
            .ok_or(CoreError::ValidatorNotFound(validator_addr))?;
        if existing_val.jailed {
            return Err(CoreError::ValidatorJailed(validator_addr));
        }

        let acct = self.account(&delegator);
        if acct.balance < amount {
            return Err(CoreError::InsufficientBalance {
                address: delegator,
                balance: acct.balance,
                required: amount,
            });
        }
        let locked = self.locked_balance(&delegator, current_height);
        let available = acct.balance.saturating_sub(locked);
        if available < amount {
            return Err(CoreError::VestingLocked {
                address: delegator,
                available,
                locked,
                required: amount,
            });
        }

        let new_balance = acct
            .balance
            .checked_sub(amount)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let mut updated_val = existing_val.clone();
        updated_val.delegated_stake = updated_val
            .delegated_stake
            .checked_add(amount)
            .ok_or(CoreError::ArithmeticOverflow)?;
        let _ = updated_val.total_stake()?;
        let new_del_amt = updated_val
            .delegators
            .get(&delegator)
            .copied()
            .unwrap_or(0)
            .checked_add(amount)
            .ok_or(CoreError::ArithmeticOverflow)?;
        updated_val.delegators.insert(delegator, new_del_amt);

        self.accounts.insert(
            delegator,
            AccountState {
                balance: new_balance,
                nonce: acct.nonce,
            },
        );
        self.staking.validators.insert(validator_addr, updated_val);
        Ok(())
    }

    /// Initiates unbonding of `amount` staked by `staker` on `validator_addr`.
    ///
    /// Moves funds from bonded stake into a time-locked [`UnbondingEntry`] maturing at
    /// `release_height = current_height + config.unbonding_blocks`. Pending unbondings remain
    /// fully slashable if `validator_addr` commits Byzantine equivocation.
    pub fn begin_unstake(
        &mut self,
        staker: Address,
        validator_addr: Address,
        amount: u64,
        current_height: u64,
    ) -> Result<u64, CoreError> {
        if amount == 0 {
            return Err(CoreError::ZeroAmount);
        }
        let existing_val = self
            .staking
            .validators
            .get(&validator_addr)
            .ok_or(CoreError::ValidatorNotFound(validator_addr))?;

        let release_height = current_height
            .checked_add(self.staking.config.unbonding_blocks)
            .ok_or(CoreError::ArithmeticOverflow)?;

        let mut updated_val = existing_val.clone();
        if staker == validator_addr && updated_val.self_stake >= amount {
            updated_val.self_stake = updated_val
                .self_stake
                .checked_sub(amount)
                .ok_or(CoreError::ArithmeticOverflow)?;
        } else {
            let delegated = updated_val.delegators.get(&staker).copied().unwrap_or(0);
            if delegated < amount {
                let staked = if staker == validator_addr {
                    updated_val.self_stake.max(delegated)
                } else {
                    delegated
                };
                return Err(CoreError::InsufficientStake {
                    staker,
                    validator: validator_addr,
                    staked,
                    required: amount,
                });
            }
            let remaining = delegated
                .checked_sub(amount)
                .ok_or(CoreError::ArithmeticOverflow)?;
            if remaining == 0 {
                updated_val.delegators.remove(&staker);
            } else {
                updated_val.delegators.insert(staker, remaining);
            }
            updated_val.delegated_stake = updated_val
                .delegated_stake
                .checked_sub(amount)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }

        self.staking.validators.insert(validator_addr, updated_val);
        self.staking.unbondings.push(UnbondingEntry {
            delegator: staker,
            validator: validator_addr,
            amount,
            release_height,
        });
        Ok(release_height)
    }

    /// Releases all matured unbonding entries (`release_height <= current_height`) back to
    /// stakers' liquid account balances, returning the exact total atomic units released.
    pub fn claim_matured_unbondings(&mut self, current_height: u64) -> Result<u64, CoreError> {
        let mut staged = self.clone();
        let pending = std::mem::take(&mut staged.staking.unbondings);
        let mut remaining = Vec::with_capacity(pending.len());
        let mut total_released: u64 = 0;

        for entry in pending {
            if entry.release_height <= current_height {
                if entry.amount > 0 {
                    let mut acct = staged.account(&entry.delegator);
                    acct.balance = acct
                        .balance
                        .checked_add(entry.amount)
                        .ok_or(CoreError::ArithmeticOverflow)?;
                    staged.accounts.insert(entry.delegator, acct);
                    total_released = total_released
                        .checked_add(entry.amount)
                        .ok_or(CoreError::ArithmeticOverflow)?;
                }
            } else {
                remaining.push(entry);
            }
        }
        staged.staking.unbondings = remaining;
        *self = staged;
        Ok(total_released)
    }

    /// Executes deterministic automated slashing for a Byzantine validator's equivocation proof.
    ///
    /// - Rejects duplicate `evidence_hash` (`DuplicateEquivocationEvidence`) or unknown validator.
    /// - Permanently jails the validator (`jailed = true`).
    /// - Slashes `config.equivocation_slash_bps` across `self_stake`, every delegator's bonded
    ///   stake, **and** every pending `UnbondingEntry` from this validator (preventing unbonding
    ///   slash evasion).
    /// - Burns the exact slashed atomic units into `self.total_burned`, updates `slashed_total`,
    ///   verifies [`Self::verify_supply_invariant`], and commits atomically.
    pub fn slash_validator_equivocation(
        &mut self,
        validator_addr: Address,
        evidence_hash: Hash384,
    ) -> Result<u64, CoreError> {
        self.staking.config.validate()?;
        if self.staking.processed_evidence.contains(&evidence_hash) {
            return Err(CoreError::DuplicateEquivocationEvidence(evidence_hash));
        }
        if !self.staking.validators.contains_key(&validator_addr) {
            return Err(CoreError::ValidatorNotFound(validator_addr));
        }

        let mut staged = self.clone();
        let bps = staged.staking.config.equivocation_slash_bps;
        let mut total_slashed: u64 = 0;

        {
            let validator = staged
                .staking
                .validators
                .get_mut(&validator_addr)
                .ok_or(CoreError::ValidatorNotFound(validator_addr))?;

            // 1. Slash validator self-stake.
            let self_slash = StakingState::compute_slash_amount(validator.self_stake, bps);
            validator.self_stake = validator
                .self_stake
                .checked_sub(self_slash)
                .ok_or(CoreError::ArithmeticOverflow)?;
            total_slashed = total_slashed
                .checked_add(self_slash)
                .ok_or(CoreError::ArithmeticOverflow)?;

            // 2. Slash each delegator individually so sum(delegators) == delegated_stake stays exact.
            let mut delegated_slashed: u64 = 0;
            let mut updated_delegators = BTreeMap::new();
            for (&del_addr, &stake_amt) in &validator.delegators {
                let d_slash = StakingState::compute_slash_amount(stake_amt, bps);
                let rem = stake_amt
                    .checked_sub(d_slash)
                    .ok_or(CoreError::ArithmeticOverflow)?;
                delegated_slashed = delegated_slashed
                    .checked_add(d_slash)
                    .ok_or(CoreError::ArithmeticOverflow)?;
                if rem > 0 {
                    updated_delegators.insert(del_addr, rem);
                }
            }
            validator.delegators = updated_delegators;
            validator.delegated_stake = validator
                .delegated_stake
                .checked_sub(delegated_slashed)
                .ok_or(CoreError::ArithmeticOverflow)?;
            total_slashed = total_slashed
                .checked_add(delegated_slashed)
                .ok_or(CoreError::ArithmeticOverflow)?;

            // 3. Slash all pending unbondings from this validator (prevents slash evasion!).
            for entry in &mut staged.staking.unbondings {
                if entry.validator == validator_addr && entry.amount > 0 {
                    let u_slash = StakingState::compute_slash_amount(entry.amount, bps);
                    entry.amount = entry
                        .amount
                        .checked_sub(u_slash)
                        .ok_or(CoreError::ArithmeticOverflow)?;
                    total_slashed = total_slashed
                        .checked_add(u_slash)
                        .ok_or(CoreError::ArithmeticOverflow)?;
                }
            }
            staged.staking.unbondings.retain(|e| e.amount > 0);

            // 4. Permanently jail validator & record slashed total.
            validator.jailed = true;
            validator.slashed_total = validator
                .slashed_total
                .checked_add(total_slashed)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }

        // 5. Permanently burn exact slashed atomic units and record processed evidence.
        staged.total_burned = staged
            .total_burned
            .checked_add(total_slashed)
            .ok_or(CoreError::ArithmeticOverflow)?;
        staged.staking.processed_evidence.insert(evidence_hash);

        // 6. Enforce exact monetary conservation before committing.
        staged.verify_supply_invariant()?;
        *self = staged;
        Ok(total_slashed)
    }

    /// Returns the deterministic active Proof-of-Stake validator set:
    /// all non-jailed validators with `total_stake >= config.min_validator_stake`, ordered
    /// strictly ascending by `Address`, as `(address, pubkey_bytes, voting_power_elv)`.
    pub fn active_pos_validators(&self) -> Vec<(Address, Vec<u8>, u64)> {
        let min_stake = self.staking.config.min_validator_stake;
        self.staking
            .validators
            .values()
            .filter_map(|v| {
                if v.jailed {
                    return None;
                }
                let total = v.total_stake().ok()?;
                if total < min_stake {
                    return None;
                }
                let power = total / BASE_UNITS_PER_ELV;
                if power == 0 {
                    return None;
                }
                Some((v.address, v.pubkey_bytes.clone(), power))
            })
            .collect()
    }
}
