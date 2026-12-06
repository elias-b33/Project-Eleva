use crate::error::MempoolError;
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, DEFAULT_MIN_TX_FEE, MAX_BLOCK_BYTES,
    MAX_BLOCK_TXS, Transaction, WorldState,
};
use eleva_crypto::{Address, Hash384};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

/// Default maximum transactions held in mempool.
pub const DEFAULT_MAX_MEMPOOL_TXS: usize = 4_096;

/// Default maximum total canonical transaction bytes in mempool (32 MiB ≈ 4,300 ML-DSA-87 txs).
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum queued transactions per single sender address.
pub const DEFAULT_MAX_PER_SENDER: usize = 32;

/// Minimum fee bump percentage required for Replace-By-Fee (10%).
pub const RBF_MIN_BUMP_PERCENT: u64 = 10;

/// Mempool DoS-protection and admission policy configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolConfig {
    pub chain_id: u64,
    pub min_tx_fee: u64,
    pub max_txs: usize,
    pub max_bytes: usize,
    pub max_per_sender: usize,
}

impl MempoolConfig {
    pub const fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            min_tx_fee: DEFAULT_MIN_TX_FEE,
            max_txs: DEFAULT_MAX_MEMPOOL_TXS,
            max_bytes: DEFAULT_MAX_MEMPOOL_BYTES,
            max_per_sender: DEFAULT_MAX_PER_SENDER,
        }
    }
}

/// Real-time mempool telemetry snapshot (zero fabricated statistics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolStats {
    pub tx_count: usize,
    pub total_bytes: usize,
    pub unique_senders: usize,
    pub min_fee: Option<u64>,
    pub max_fee: Option<u64>,
    pub median_fee: Option<u64>,
    pub max_txs: usize,
    pub max_bytes: usize,
}

/// Verified entry held in the mempool.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx_id: Hash384,
    pub tx: Transaction,
    pub encoded_bytes: usize,
    pub received_seq: u64,
}

/// A transaction whose stateless checks and post-quantum signature have been verified for a
/// specific `(chain_id, min_tx_fee)` policy.
///
/// Create it with [`VerifiedTransaction::verify`] (e.g. on a blocking worker thread, away from
/// the consensus task) and admit it with [`Mempool::submit_verified`], which then only performs
/// the cheap stateful checks under the mempool lock.
#[derive(Debug, Clone)]
pub struct VerifiedTransaction {
    tx: Transaction,
    tx_id: Hash384,
    encoded_bytes: usize,
    chain_id: u64,
    min_tx_fee: u64,
}

impl VerifiedTransaction {
    /// Runs [`Transaction::verify_stateless`] for `(chain_id, min_tx_fee)`.
    pub fn verify(tx: Transaction, chain_id: u64, min_tx_fee: u64) -> Result<Self, MempoolError> {
        tx.verify_stateless(chain_id, min_tx_fee)?;
        let encoded_bytes = tx.encode_canonical()?.len();
        let tx_id = tx.tx_id()?;
        Ok(Self {
            tx,
            tx_id,
            encoded_bytes,
            chain_id,
            min_tx_fee,
        })
    }

    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    pub const fn tx_id(&self) -> Hash384 {
        self.tx_id
    }

    pub fn into_inner(self) -> Transaction {
        self.tx
    }
}

/// Signature-verified, DoS-bounded transaction pool with per-account contiguous nonce queues,
/// Replace-By-Fee (RBF), cumulative balance accounting, and fee-prioritized block selection.
#[derive(Debug)]
pub struct Mempool {
    config: MempoolConfig,
    by_id: HashMap<Hash384, MempoolEntry>,
    by_sender: HashMap<Address, BTreeMap<u64, Hash384>>,
    total_bytes: usize,
    next_seq: u64,
}

#[allow(clippy::result_large_err)]
impl Mempool {
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            by_id: HashMap::new(),
            by_sender: HashMap::new(),
            total_bytes: 0,
            next_seq: 0,
        }
    }

    pub const fn config(&self) -> MempoolConfig {
        self.config
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn contains(&self, tx_id: &Hash384) -> bool {
        self.by_id.contains_key(tx_id)
    }

    pub fn get(&self, tx_id: &Hash384) -> Option<&MempoolEntry> {
        self.by_id.get(tx_id)
    }

    /// Returns all pending transactions currently queued for `sender` in ascending nonce order.
    pub fn pending_for_sender(&self, sender: &Address) -> Vec<MempoolEntry> {
        let Some(nonce_map) = self.by_sender.get(sender) else {
            return Vec::new();
        };
        nonce_map
            .values()
            .filter_map(|id| self.by_id.get(id).cloned())
            .collect()
    }

    /// Returns all pending transactions ordered by highest fee first, then FIFO arrival sequence.
    pub fn list_pending(&self, limit: usize) -> Vec<MempoolEntry> {
        let mut all: Vec<MempoolEntry> = self.by_id.values().cloned().collect();
        all.sort_by(|a, b| {
            b.tx.unsigned
                .fee
                .cmp(&a.tx.unsigned.fee)
                .then_with(|| a.received_seq.cmp(&b.received_seq))
        });
        all.truncate(limit);
        all
    }

    /// Computes exact live mempool statistics.
    pub fn stats(&self) -> MempoolStats {
        let mut fees: Vec<u64> = self.by_id.values().map(|e| e.tx.unsigned.fee).collect();
        fees.sort_unstable();

        let min_fee = fees.first().copied();
        let max_fee = fees.last().copied();
        let median_fee = if fees.is_empty() {
            None
        } else {
            Some(fees[fees.len() / 2])
        };

        MempoolStats {
            tx_count: self.by_id.len(),
            total_bytes: self.total_bytes,
            unique_senders: self.by_sender.len(),
            min_fee,
            max_fee,
            median_fee,
            max_txs: self.config.max_txs,
            max_bytes: self.config.max_bytes,
        }
    }

    /// Validates and admits `tx` into the mempool against `sender_account` (committed on-chain state).
    ///
    /// Security checks performed before admission, cheapest first (DoS mitigation):
    /// 1. Duplicate rejection.
    /// 2. Cheap stateless checks (`chain_id`, size bounds, fee floor, amount).
    /// 3. Contiguous per-sender nonce check (with RBF >= +10% fee bump for exact existing nonce),
    ///    per-sender queue cap and cumulative balance check across all queued transactions.
    /// 4. Only then: public-key binding and **post-quantum signature verification**.
    /// 5. Global count cap and global byte cap (evicting lowest-fee tail only if incoming pays more).
    ///
    /// To keep the signature verification off a latency-sensitive task, verify with
    /// [`VerifiedTransaction::verify`] elsewhere and admit with [`Self::submit_verified`].
    pub fn submit(
        &mut self,
        tx: Transaction,
        sender_account: AccountState,
    ) -> Result<Hash384, MempoolError> {
        self.precheck(&tx, &sender_account)?;
        let verified =
            VerifiedTransaction::verify(tx, self.config.chain_id, self.config.min_tx_fee)?;
        self.admit(verified, sender_account)
    }

    /// Admits a transaction whose signature was already verified by [`VerifiedTransaction::verify`].
    ///
    /// All stateful checks are (re-)applied against `sender_account` and the current pool. If the
    /// transaction was verified under a different chain id or a lower fee floor than this pool's
    /// policy, it is fully re-verified.
    pub fn submit_verified(
        &mut self,
        verified: VerifiedTransaction,
        sender_account: AccountState,
    ) -> Result<Hash384, MempoolError> {
        if verified.chain_id != self.config.chain_id || verified.min_tx_fee < self.config.min_tx_fee
        {
            return self.submit(verified.into_inner(), sender_account);
        }
        if self.by_id.contains_key(&verified.tx_id) {
            return Err(MempoolError::DuplicateTransaction(verified.tx_id));
        }
        self.admit(verified, sender_account)
    }

    /// Runs every admission check that does not need signature verification: duplicate, cheap
    /// stateless checks, nonce/RBF/per-sender queue and cumulative balance. Returns the tx id.
    ///
    /// Callers can use this to drop transactions that would be rejected anyway before spending
    /// a post-quantum signature verification on them.
    pub fn precheck(
        &self,
        tx: &Transaction,
        sender_account: &AccountState,
    ) -> Result<Hash384, MempoolError> {
        let tx_id = tx.tx_id()?;
        if self.by_id.contains_key(&tx_id) {
            return Err(MempoolError::DuplicateTransaction(tx_id));
        }
        tx.precheck_stateless(self.config.chain_id, self.config.min_tx_fee)?;
        self.check_queue_admission(tx, sender_account)?;
        Ok(tx_id)
    }

    /// Nonce / replace-by-fee / per-sender queue / cumulative balance checks. Returns the id of
    /// the queued transaction with the same nonce, if this is a replacement.
    fn check_queue_admission(
        &self,
        tx: &Transaction,
        sender_account: &AccountState,
    ) -> Result<Option<Hash384>, MempoolError> {
        let sender = tx.unsigned.sender;
        let nonce = tx.unsigned.nonce;
        let incoming_fee = tx.unsigned.fee;

        if nonce < sender_account.nonce {
            return Err(MempoolError::NonceTooLow {
                address: sender,
                committed: sender_account.nonce,
                actual: nonce,
            });
        }

        // Determine whether this is an RBF replacement or the next contiguous nonce.
        let existing_same_nonce_id = self
            .by_sender
            .get(&sender)
            .and_then(|map| map.get(&nonce).copied());

        if let Some(old_id) = existing_same_nonce_id {
            let old_entry = &self.by_id[&old_id];
            let old_fee = old_entry.tx.unsigned.fee;
            let bump = (old_fee / RBF_MIN_BUMP_PERCENT).max(1);
            let min_replacement_fee = old_fee
                .checked_add(bump)
                .ok_or(CoreError::ArithmeticOverflow)?;
            if incoming_fee < min_replacement_fee {
                return Err(MempoolError::ReplacementFeeTooLow {
                    nonce,
                    new_fee: incoming_fee,
                    min_replacement_fee,
                });
            }
        } else {
            let queued_len = self.by_sender.get(&sender).map_or(0, BTreeMap::len);
            if queued_len >= self.config.max_per_sender {
                return Err(MempoolError::SenderQueueFull {
                    address: sender,
                    max_per_sender: self.config.max_per_sender,
                });
            }
            let expected_next_nonce = sender_account
                .nonce
                .checked_add(queued_len as u64)
                .ok_or(CoreError::ArithmeticOverflow)?;
            if nonce != expected_next_nonce {
                return Err(MempoolError::NonceGap {
                    address: sender,
                    expected: expected_next_nonce,
                    actual: nonce,
                });
            }
        }

        // Verify cumulative balance across all queued transactions for `sender` (replacing `nonce` if RBF).
        let mut total_required: u128 = 0;
        if let Some(nonce_map) = self.by_sender.get(&sender) {
            for (&q_nonce, &q_id) in nonce_map {
                if q_nonce == nonce {
                    continue;
                }
                let q_tx = &self.by_id[&q_id].tx.unsigned;
                let debit = q_tx
                    .amount
                    .checked_add(q_tx.fee)
                    .ok_or(CoreError::ArithmeticOverflow)? as u128;
                total_required = total_required
                    .checked_add(debit)
                    .ok_or(CoreError::ArithmeticOverflow)?;
            }
        }
        let new_debit = tx
            .unsigned
            .amount
            .checked_add(tx.unsigned.fee)
            .ok_or(CoreError::ArithmeticOverflow)? as u128;
        total_required = total_required
            .checked_add(new_debit)
            .ok_or(CoreError::ArithmeticOverflow)?;

        if (sender_account.balance as u128) < total_required {
            return Err(MempoolError::InsufficientBalanceForQueue {
                address: sender,
                balance: sender_account.balance,
                required: total_required,
            });
        }
        Ok(existing_same_nonce_id)
    }

    /// Final admission of a signature-verified transaction: stateful checks, global limits with
    /// fee-based eviction, and insertion.
    fn admit(
        &mut self,
        verified: VerifiedTransaction,
        sender_account: AccountState,
    ) -> Result<Hash384, MempoolError> {
        let existing_same_nonce_id = self.check_queue_admission(&verified.tx, &sender_account)?;
        let VerifiedTransaction {
            tx,
            tx_id,
            encoded_bytes,
            ..
        } = verified;
        let sender = tx.unsigned.sender;
        let nonce = tx.unsigned.nonce;
        let incoming_fee = tx.unsigned.fee;

        // Check global pool limits and evict lowest-fee tail entries if necessary (and permitted).
        let old_bytes = existing_same_nonce_id.map_or(0, |id| self.by_id[&id].encoded_bytes);
        if encoded_bytes > self.config.max_bytes {
            return Err(MempoolError::ByteLimitExceeded {
                max_bytes: self.config.max_bytes,
            });
        }

        let projected_count = if existing_same_nonce_id.is_some() {
            self.by_id.len()
        } else {
            self.by_id.len() + 1
        };
        let mut projected_bytes = self
            .total_bytes
            .saturating_sub(old_bytes)
            .saturating_add(encoded_bytes);

        let mut victims: Vec<(Address, u64, Hash384, usize)> = Vec::new();
        let mut current_count = projected_count;

        while current_count > self.config.max_txs || projected_bytes > self.config.max_bytes {
            // Find the lowest-fee tail transaction (highest nonce of another sender, or non-conflicting tail)
            // not already marked for eviction.
            let candidate = self
                .by_sender
                .iter()
                .filter(|&(&addr, _)| addr != sender)
                .filter_map(|(&addr, nonce_map)| {
                    // Pick highest nonce of this sender not yet in `victims`.
                    nonce_map
                        .iter()
                        .rev()
                        .find(|&(&n, _)| {
                            !victims.iter().any(|(va, vn, _, _)| *va == addr && *vn == n)
                        })
                        .map(|(&n, &id)| {
                            let entry = &self.by_id[&id];
                            (
                                addr,
                                n,
                                id,
                                entry.tx.unsigned.fee,
                                entry.encoded_bytes,
                                entry.received_seq,
                            )
                        })
                })
                .min_by(|a, b| a.3.cmp(&b.3).then_with(|| b.5.cmp(&a.5)));

            let Some((v_addr, v_nonce, v_id, v_fee, v_bytes, _)) = candidate else {
                if current_count > self.config.max_txs {
                    return Err(MempoolError::PoolFullFeeTooLow {
                        incoming_fee,
                        lowest_fee: u64::MAX,
                    });
                }
                return Err(MempoolError::ByteLimitExceeded {
                    max_bytes: self.config.max_bytes,
                });
            };

            if incoming_fee <= v_fee {
                return Err(MempoolError::PoolFullFeeTooLow {
                    incoming_fee,
                    lowest_fee: v_fee,
                });
            }

            victims.push((v_addr, v_nonce, v_id, v_bytes));
            current_count -= 1;
            projected_bytes = projected_bytes.saturating_sub(v_bytes);
        }

        // Apply evictions atomically now that admission is guaranteed to succeed.
        for (v_addr, v_nonce, v_id, _) in victims {
            self.remove_internal(&v_addr, v_nonce, &v_id);
        }
        if let Some(old_id) = existing_same_nonce_id {
            self.remove_internal(&sender, nonce, &old_id);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(encoded_bytes);
        self.by_id.insert(
            tx_id,
            MempoolEntry {
                tx_id,
                tx,
                encoded_bytes,
                received_seq: seq,
            },
        );
        self.by_sender
            .entry(sender)
            .or_default()
            .insert(nonce, tx_id);

        Ok(tx_id)
    }

    /// Selects up to `max_txs` (and `max_bytes`) executable transactions prioritized by highest fee
    /// while strictly respecting per-sender nonce ordering and current `world_state`.
    pub fn select_for_block(
        &self,
        max_txs: usize,
        max_bytes: usize,
        world_state: &WorldState,
    ) -> Vec<Transaction> {
        let tx_cap = max_txs.min(MAX_BLOCK_TXS);
        let byte_cap = max_bytes.min(MAX_BLOCK_BYTES);

        // Frontier heap: at most one next-executable tx per sender at a time.
        #[derive(Clone, Eq, PartialEq)]
        struct FrontierItem {
            fee: u64,
            seq: u64,
            sender: Address,
            nonce: u64,
            tx_id: Hash384,
        }

        impl Ord for FrontierItem {
            fn cmp(&self, other: &Self) -> Ordering {
                self.fee
                    .cmp(&other.fee)
                    .then_with(|| other.seq.cmp(&self.seq))
                    .then_with(|| other.sender.cmp(&self.sender))
            }
        }
        impl PartialOrd for FrontierItem {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut heap = BinaryHeap::new();
        let mut staged = world_state.clone();

        for (&sender, nonce_map) in &self.by_sender {
            let expected_nonce = staged.nonce(&sender);
            if let Some(&tx_id) = nonce_map.get(&expected_nonce)
                && let Some(entry) = self.by_id.get(&tx_id)
            {
                heap.push(FrontierItem {
                    fee: entry.tx.unsigned.fee,
                    seq: entry.received_seq,
                    sender,
                    nonce: expected_nonce,
                    tx_id,
                });
            }
        }

        let mut selected = Vec::new();
        // Reserve ~8 KiB for BlockHeader + ML-DSA-87 proposer signature.
        let mut used_bytes: usize = 8_192;

        while let Some(item) = heap.pop() {
            if selected.len() >= tx_cap {
                break;
            }
            let Some(entry) = self.by_id.get(&item.tx_id) else {
                continue;
            };
            if used_bytes.saturating_add(entry.encoded_bytes) > byte_cap {
                continue;
            }
            if staged
                .apply_transaction(&entry.tx, self.config.chain_id, self.config.min_tx_fee)
                .is_ok()
            {
                used_bytes = used_bytes.saturating_add(entry.encoded_bytes);
                selected.push(entry.tx.clone());

                // Advance this sender's frontier to nonce + 1 if queued.
                if let Some(next_nonce) = item.nonce.checked_add(1)
                    && let Some(nonce_map) = self.by_sender.get(&item.sender)
                    && let Some(&next_id) = nonce_map.get(&next_nonce)
                    && let Some(next_entry) = self.by_id.get(&next_id)
                {
                    heap.push(FrontierItem {
                        fee: next_entry.tx.unsigned.fee,
                        seq: next_entry.received_seq,
                        sender: item.sender,
                        nonce: next_nonce,
                        tx_id: next_id,
                    });
                }
            }
        }

        selected
    }

    /// Prunes transactions included in `committed_block` as well as any remaining entries
    /// whose nonces are now stale or whose cumulative cost exceeds the sender's updated balance.
    pub fn prune_committed(&mut self, committed_block: &Block, updated_state: &WorldState) {
        // 1. Remove explicitly committed tx IDs.
        for tx in &committed_block.transactions {
            if let Ok(id) = tx.tx_id() {
                self.remove_internal(&tx.unsigned.sender, tx.unsigned.nonce, &id);
            }
        }

        // 2. Re-validate every sender's remaining queue against updated on-chain state.
        let senders: Vec<Address> = self.by_sender.keys().copied().collect();
        for sender in senders {
            let acct = updated_state.account(&sender);
            let mut expected_nonce = acct.nonce;
            let mut remaining_balance = acct.balance as u128;

            let entries: Vec<(u64, Hash384)> = self
                .by_sender
                .get(&sender)
                .map(|m| m.iter().map(|(&n, &id)| (n, id)).collect())
                .unwrap_or_default();

            let mut keep_valid = true;
            for (nonce, tx_id) in entries {
                if nonce < expected_nonce {
                    // Stale/replaced nonce already superseded on-chain; remove without invalidating newer valid nonces.
                    self.remove_internal(&sender, nonce, &tx_id);
                    continue;
                }
                if !keep_valid || nonce != expected_nonce {
                    keep_valid = false;
                    self.remove_internal(&sender, nonce, &tx_id);
                    continue;
                }
                let debit = self.by_id.get(&tx_id).and_then(|e| {
                    e.tx.unsigned
                        .amount
                        .checked_add(e.tx.unsigned.fee)
                        .map(|d| d as u128)
                });
                match debit {
                    Some(d) if remaining_balance >= d => {
                        remaining_balance -= d;
                        expected_nonce = expected_nonce.saturating_add(1);
                    }
                    _ => {
                        keep_valid = false;
                        self.remove_internal(&sender, nonce, &tx_id);
                    }
                }
            }
        }
    }

    fn remove_internal(&mut self, sender: &Address, nonce: u64, tx_id: &Hash384) {
        if let Some(removed) = self.by_id.remove(tx_id) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.encoded_bytes);
        }
        if let Some(nonce_map) = self.by_sender.get_mut(sender) {
            if nonce_map.get(&nonce) == Some(tx_id) {
                nonce_map.remove(&nonce);
            }
            if nonce_map.is_empty() {
                self.by_sender.remove(sender);
            }
        }
    }
}
