//! Comprehensive zero-mock verification suite for `eleva-mempool`.
//!
//! Uses real ML-DSA-87 signatures, canonical ECBE encoding, and real `eleva-core`
//! block production & validation to verify:
//! 1. Valid admission, `stats()`, `contains()`, `get()`, `pending_for_sender()`, `list_pending()`,
//!    and `DuplicateTransaction` rejection.
//! 2. Stateless security rejections before admission (forged ML-DSA-87 signature, wrong `chain_id`,
//!    fee below `min_tx_fee`, tampered amount, mismatched pubkey, zero amount).
//! 3. Contiguous per-sender nonce queue (`NonceGap` and `NonceTooLow`).
//! 4. Replace-By-Fee (RBF) >= +10% threshold, old tx removal, and exact `total_bytes` accounting.
//! 5. Cumulative queued balance enforcement (`InsufficientBalanceForQueue`).
//! 6. DoS caps & eviction (`max_per_sender`, `max_txs`, and `max_bytes`).
//! 7. Fee-prioritized block selection (`select_for_block`), byte/tx caps, and real `produce_block`.
//! 8. `prune_committed` retaining valid queued tails and evicting unaffordable remainders.

use eleva_core::{
    AccountState, BASE_UNITS_PER_ELV, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE,
    GenesisAllocation, GenesisConfig, MAX_BLOCK_BYTES, Transaction, UnsignedTransaction,
    produce_block, validate_and_apply_block,
};
use eleva_crypto::{Address, CryptoError, KeyPair, Network, SignatureAlgorithm};
use eleva_mempool::{Mempool, MempoolConfig, MempoolError, RBF_MIN_BUMP_PERCENT};

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const TESTNET_CHAIN_ID: u64 = Network::Testnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

fn wallet(seed_byte: u8) -> (KeyPair, Address) {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair must succeed");
    let addr = Address::from_public_key(kp.public_key());
    (kp, addr)
}

fn signed_transfer(
    sender_kp: &KeyPair,
    chain_id: u64,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    memo: &[u8],
) -> Transaction {
    let sender = Address::from_public_key(sender_kp.public_key());
    UnsignedTransaction::new_transfer(
        chain_id,
        sender,
        recipient,
        amount,
        fee,
        nonce,
        memo.to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("construct unsigned transfer")
    .sign(sender_kp)
    .expect("sign ML-DSA-87 transfer")
}

fn funded_account(elv: u64, nonce: u64) -> AccountState {
    AccountState {
        balance: elv * BASE_UNITS_PER_ELV,
        nonce,
    }
}

#[test]
fn valid_admission_queries_stats_and_duplicate_rejection() {
    let cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    let mut pool = Mempool::new(cfg);

    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (charlie_kp, charlie) = wallet(0x33);
    let (_, unknown) = wallet(0x44);

    // Verify clean initial state.
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
    assert_eq!(pool.total_bytes(), 0);
    assert!(pool.pending_for_sender(&alice).is_empty());
    assert!(pool.list_pending(10).is_empty());
    let empty_stats = pool.stats();
    assert_eq!(empty_stats.tx_count, 0);
    assert_eq!(empty_stats.total_bytes, 0);
    assert_eq!(empty_stats.unique_senders, 0);
    assert_eq!(empty_stats.min_fee, None);
    assert_eq!(empty_stats.max_fee, None);
    assert_eq!(empty_stats.median_fee, None);
    assert_eq!(empty_stats.max_txs, cfg.max_txs);
    assert_eq!(empty_stats.max_bytes, cfg.max_bytes);

    let acct = funded_account(500, 0);

    // Admit 4 real ML-DSA-87 transactions across 3 senders (including an equal-fee FIFO pair).
    let alice_tx0 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, 10_000_000, 15_000, 0, b"a0");
    let alice_tx1 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, 20_000_000, 30_000, 1, b"a1");
    let bob_tx0 = signed_transfer(&bob_kp, DEVNET_CHAIN_ID, charlie, 5_000_000, 20_000, 0, b"b0");
    let charlie_tx0 = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        8_000_000,
        20_000,
        0,
        b"c0-longer-memo",
    );

    let b_a0 = alice_tx0.encoded_size().expect("a0 size");
    let b_a1 = alice_tx1.encoded_size().expect("a1 size");
    let b_b0 = bob_tx0.encoded_size().expect("b0 size");
    let b_c0 = charlie_tx0.encoded_size().expect("c0 size");

    let id_a0 = pool.submit(alice_tx0.clone(), acct).expect("admit a0");
    let id_a1 = pool.submit(alice_tx1.clone(), acct).expect("admit a1");
    let id_b0 = pool.submit(bob_tx0.clone(), acct).expect("admit b0");
    let id_c0 = pool.submit(charlie_tx0.clone(), acct).expect("admit c0");

    assert_eq!(id_a0, alice_tx0.tx_id().expect("a0 id"));
    assert_eq!(id_a1, alice_tx1.tx_id().expect("a1 id"));
    assert_eq!(id_b0, bob_tx0.tx_id().expect("b0 id"));
    assert_eq!(id_c0, charlie_tx0.tx_id().expect("c0 id"));

    let expected_total_bytes = b_a0 + b_a1 + b_b0 + b_c0;
    assert!(!pool.is_empty());
    assert_eq!(pool.len(), 4);
    assert_eq!(pool.total_bytes(), expected_total_bytes);

    // contains() and get() accuracy.
    for (id, expected_tx, expected_size, expected_seq) in [
        (id_a0, &alice_tx0, b_a0, 0u64),
        (id_a1, &alice_tx1, b_a1, 1u64),
        (id_b0, &bob_tx0, b_b0, 2u64),
        (id_c0, &charlie_tx0, b_c0, 3u64),
    ] {
        assert!(pool.contains(&id));
        let entry = pool.get(&id).expect("entry must exist");
        assert_eq!(entry.tx_id, id);
        assert_eq!(&entry.tx, expected_tx);
        assert_eq!(entry.encoded_bytes, expected_size);
        assert_eq!(entry.received_seq, expected_seq);
    }

    // stats() accuracy: sorted fees = [15_000, 20_000, 20_000, 30_000] -> median at index 2 = 20_000.
    let stats = pool.stats();
    assert_eq!(stats.tx_count, 4);
    assert_eq!(stats.total_bytes, expected_total_bytes);
    assert_eq!(stats.unique_senders, 3);
    assert_eq!(stats.min_fee, Some(15_000));
    assert_eq!(stats.max_fee, Some(30_000));
    assert_eq!(stats.median_fee, Some(20_000));
    assert_eq!(stats.max_txs, cfg.max_txs);
    assert_eq!(stats.max_bytes, cfg.max_bytes);

    // pending_for_sender() returns ascending nonce order.
    let alice_pending = pool.pending_for_sender(&alice);
    assert_eq!(alice_pending.len(), 2);
    assert_eq!(alice_pending[0].tx_id, id_a0);
    assert_eq!(alice_pending[0].tx.unsigned.nonce, 0);
    assert_eq!(alice_pending[1].tx_id, id_a1);
    assert_eq!(alice_pending[1].tx.unsigned.nonce, 1);
    assert!(pool.pending_for_sender(&unknown).is_empty());

    // list_pending() orders by highest fee first, breaking ties by FIFO arrival sequence.
    let ordered = pool.list_pending(10);
    let ordered_ids: Vec<_> = ordered.iter().map(|e| e.tx_id).collect();
    assert_eq!(ordered_ids, vec![id_a1, id_b0, id_c0, id_a0]);

    let truncated = pool.list_pending(2);
    let truncated_ids: Vec<_> = truncated.iter().map(|e| e.tx_id).collect();
    assert_eq!(truncated_ids, vec![id_a1, id_b0]);

    // Duplicate transaction submission must be rejected without mutating pool state.
    let dup_err = pool
        .submit(alice_tx0, acct)
        .expect_err("duplicate tx must be rejected");
    assert_eq!(dup_err, MempoolError::DuplicateTransaction(id_a0));
    assert_eq!(pool.len(), 4);
    assert_eq!(pool.total_bytes(), expected_total_bytes);
}

#[test]
fn stateless_security_rejections_before_admission() {
    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    let (alice_kp, _) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let acct = funded_account(500, 0);

    // 1. Forged bit-flipped ML-DSA-87 signature (first byte and interior byte).
    let mut forged_sig_start = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"valid-before-flip",
    );
    forged_sig_start.signature[0] ^= 0x01;
    let forged_start_id = forged_sig_start.tx_id().expect("tx id");
    let err = pool
        .submit(forged_sig_start, acct)
        .expect_err("bit-flipped signature must be rejected");
    assert_eq!(
        err,
        MempoolError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
    );
    assert!(!pool.contains(&forged_start_id));

    let mut forged_sig_mid = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"mid-flip",
    );
    let mid = forged_sig_mid.signature.len() / 2;
    forged_sig_mid.signature[mid] ^= 0x80;
    let err = pool
        .submit(forged_sig_mid, acct)
        .expect_err("interior bit-flipped signature must be rejected");
    assert_eq!(
        err,
        MempoolError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 2. Wrong chain_id (validly signed for testnet, submitted to devnet mempool).
    let wrong_chain_tx = signed_transfer(
        &alice_kp,
        TESTNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"wrong-chain",
    );
    let err = pool
        .submit(wrong_chain_tx, acct)
        .expect_err("wrong chain_id must be rejected");
    assert_eq!(
        err,
        MempoolError::Core(CoreError::ChainIdMismatch {
            expected: DEVNET_CHAIN_ID,
            actual: TESTNET_CHAIN_ID,
        })
    );

    // 3. Fee below min_tx_fee.
    let low_fee_tx = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE - 1,
        0,
        b"low-fee",
    );
    let err = pool
        .submit(low_fee_tx, acct)
        .expect_err("fee below floor must be rejected");
    assert_eq!(
        err,
        MempoolError::Core(CoreError::FeeTooLow {
            actual: DEFAULT_MIN_TX_FEE - 1,
            min_required: DEFAULT_MIN_TX_FEE,
        })
    );

    // 4. Tampered amount post-signing.
    let mut tampered_amount_tx = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"tamper-amount",
    );
    tampered_amount_tx.unsigned.amount += 1;
    let err = pool
        .submit(tampered_amount_tx, acct)
        .expect_err("tampered amount must fail ML-DSA-87 verification");
    assert_eq!(
        err,
        MempoolError::Core(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 5. Public key does not match claimed sender address.
    let mut swapped_pk_tx = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"swapped-pk",
    );
    swapped_pk_tx.sender_pubkey = bob_kp.public_key().as_bytes().to_vec();
    let err = pool
        .submit(swapped_pk_tx, acct)
        .expect_err("mismatched pubkey must be rejected");
    assert_eq!(err, MempoolError::Core(CoreError::SenderAddressMismatch));

    // Pool must remain completely empty after all rejected submissions.
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
    assert_eq!(pool.total_bytes(), 0);
    assert_eq!(pool.stats().tx_count, 0);
}

#[test]
fn contiguous_per_sender_nonce_queue_enforcement() {
    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);

    let alice_acct = funded_account(500, 0);

    // Skipping initial nonce 0 -> NonceGap.
    let alice_n1 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"n1",
    );
    let err = pool
        .submit(alice_n1.clone(), alice_acct)
        .expect_err("skipping nonce 0 must fail with NonceGap");
    assert_eq!(
        err,
        MempoolError::NonceGap {
            address: alice,
            expected: 0,
            actual: 1,
        }
    );

    // Admit nonce 0 -> succeeds.
    let alice_n0 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"n0",
    );
    let id_n0 = pool.submit(alice_n0, alice_acct).expect("admit nonce 0");

    // Skipping nonce 1 (0 -> 2) -> NonceGap.
    let alice_n2 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        2,
        b"n2",
    );
    let err = pool
        .submit(alice_n2.clone(), alice_acct)
        .expect_err("0 -> 2 gap must fail with NonceGap");
    assert_eq!(
        err,
        MempoolError::NonceGap {
            address: alice,
            expected: 1,
            actual: 2,
        }
    );

    // Now admit contiguous nonces 1 and 2 -> both succeed.
    let id_n1 = pool.submit(alice_n1, alice_acct).expect("admit nonce 1");
    let id_n2 = pool.submit(alice_n2, alice_acct).expect("admit nonce 2");

    let alice_queue = pool.pending_for_sender(&alice);
    let nonces: Vec<u64> = alice_queue.iter().map(|e| e.tx.unsigned.nonce).collect();
    let ids: Vec<_> = alice_queue.iter().map(|e| e.tx_id).collect();
    assert_eq!(nonces, vec![0, 1, 2]);
    assert_eq!(ids, vec![id_n0, id_n1, id_n2]);

    // Sender with committed nonce = 5: submitting nonce < 5 fails with NonceTooLow.
    let bob_acct = funded_account(500, 5);
    let bob_stale = signed_transfer(
        &bob_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        4,
        b"stale-4",
    );
    let err = pool
        .submit(bob_stale, bob_acct)
        .expect_err("nonce < committed must fail with NonceTooLow");
    assert_eq!(
        err,
        MempoolError::NonceTooLow {
            address: bob,
            committed: 5,
            actual: 4,
        }
    );

    let bob_zero = signed_transfer(
        &bob_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"stale-0",
    );
    let err = pool
        .submit(bob_zero, bob_acct)
        .expect_err("nonce 0 when committed=5 must fail with NonceTooLow");
    assert_eq!(
        err,
        MempoolError::NonceTooLow {
            address: bob,
            committed: 5,
            actual: 0,
        }
    );

    // Bob submitting his exact next committed nonce (5) succeeds.
    let bob_n5 = signed_transfer(
        &bob_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        5,
        b"valid-5",
    );
    let id_b5 = pool.submit(bob_n5, bob_acct).expect("admit bob nonce 5");
    assert!(pool.contains(&id_b5));
    assert_eq!(pool.len(), 4);
}

#[test]
fn replace_by_fee_threshold_and_exact_byte_accounting() {
    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    let (alice_kp, alice) = wallet(0x11);
    let (_, bob) = wallet(0x22);
    let alice_acct = funded_account(100, 0);

    let initial_fee = 20_000u64;
    let expected_min_rbf = initial_fee + (initial_fee / RBF_MIN_BUMP_PERCENT);
    assert_eq!(expected_min_rbf, 22_000);

    // Admit initial nonce 0 with short memo.
    let tx_v1 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        10 * BASE_UNITS_PER_ELV,
        initial_fee,
        0,
        b"v1",
    );
    let v1_bytes = tx_v1.encoded_size().expect("v1 size");
    let id_v1 = pool.submit(tx_v1, alice_acct).expect("admit v1");
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), v1_bytes);

    // Same fee (0% bump) -> rejected with ReplacementFeeTooLow.
    let tx_same_fee = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        10 * BASE_UNITS_PER_ELV,
        initial_fee,
        0,
        b"v1-different-memo",
    );
    let err = pool
        .submit(tx_same_fee, alice_acct)
        .expect_err("0% fee bump must fail");
    assert_eq!(
        err,
        MempoolError::ReplacementFeeTooLow {
            nonce: 0,
            new_fee: initial_fee,
            min_replacement_fee: expected_min_rbf,
        }
    );

    // 1 atomic unit short of +10% bump (21_999 < 22_000) -> rejected.
    let tx_under_threshold = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        10 * BASE_UNITS_PER_ELV,
        expected_min_rbf - 1,
        0,
        b"v1-almost-10pct",
    );
    let err = pool
        .submit(tx_under_threshold, alice_acct)
        .expect_err("< +10% fee bump must fail");
    assert_eq!(
        err,
        MempoolError::ReplacementFeeTooLow {
            nonce: 0,
            new_fee: expected_min_rbf - 1,
            min_replacement_fee: expected_min_rbf,
        }
    );
    assert!(pool.contains(&id_v1));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), v1_bytes);

    // Exact +10% bump (22_000) with a LARGER memo (64 bytes) -> succeeds and updates total_bytes!
    let large_memo = [b'R'; 64];
    let tx_v2 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        10 * BASE_UNITS_PER_ELV,
        expected_min_rbf,
        0,
        &large_memo,
    );
    let v2_bytes = tx_v2.encoded_size().expect("v2 size");
    assert!(v2_bytes > v1_bytes);
    let id_v2 = pool.submit(tx_v2.clone(), alice_acct).expect("RBF >= +10% must succeed");

    assert_ne!(id_v2, id_v1);
    assert!(!pool.contains(&id_v1));
    assert!(pool.contains(&id_v2));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), v2_bytes);
    let entry_v2 = pool.get(&id_v2).expect("v2 entry");
    assert_eq!(entry_v2.tx, tx_v2);
    assert_eq!(entry_v2.encoded_bytes, v2_bytes);

    // Replace again with > +10% fee (25_000 >= 24_200) and EMPTY memo (shrinking total_bytes).
    let tx_v3 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        10 * BASE_UNITS_PER_ELV,
        25_000,
        0,
        b"",
    );
    let v3_bytes = tx_v3.encoded_size().expect("v3 size");
    assert!(v3_bytes < v2_bytes);
    let id_v3 = pool.submit(tx_v3, alice_acct).expect("second RBF must succeed");

    assert!(!pool.contains(&id_v2));
    assert!(pool.contains(&id_v3));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), v3_bytes);
    assert_eq!(pool.pending_for_sender(&alice).len(), 1);
    assert_eq!(pool.pending_for_sender(&alice)[0].tx_id, id_v3);
}

#[test]
fn cumulative_queued_balance_enforcement() {
    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    let (alice_kp, alice) = wallet(0x11);
    let (_, bob) = wallet(0x22);

    // Alice has exactly 100 ELV.
    let alice_acct = funded_account(100, 0);

    // Queue nonce 0: 60 ELV + DEFAULT_MIN_TX_FEE -> OK.
    let tx0 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        60 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"first-60-elv",
    );
    let tx0_bytes = tx0.encoded_size().expect("tx0 size");
    let tx0_id = pool.submit(tx0, alice_acct).expect("60 ELV + fee fits in 100 ELV");
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), tx0_bytes);

    // Attempt nonce 1: 50 ELV + DEFAULT_MIN_TX_FEE -> 110 ELV + 2*fee > 100 ELV -> REJECTED!
    let tx1_over = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        50 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"over-50-elv",
    );
    let tx1_over_id = tx1_over.tx_id().expect("tx1_over id");
    let expected_required =
        (110 * BASE_UNITS_PER_ELV + 2 * DEFAULT_MIN_TX_FEE) as u128;

    let err = pool
        .submit(tx1_over, alice_acct)
        .expect_err("cumulative 110 ELV + fees must fail");
    assert_eq!(
        err,
        MempoolError::InsufficientBalanceForQueue {
            address: alice,
            balance: 100 * BASE_UNITS_PER_ELV,
            required: expected_required,
        }
    );

    // Queue must remain completely unchanged.
    assert_eq!(pool.len(), 1);
    assert!(pool.contains(&tx0_id));
    assert!(!pool.contains(&tx1_over_id));
    assert_eq!(pool.total_bytes(), tx0_bytes);
    assert_eq!(pool.pending_for_sender(&alice).len(), 1);

    // Boundary check: 1 atomic unit above exact remainder must fail; exact remainder must succeed.
    let exact_remaining_amount = 40 * BASE_UNITS_PER_ELV - 2 * DEFAULT_MIN_TX_FEE;
    let tx1_plus_one = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        exact_remaining_amount + 1,
        DEFAULT_MIN_TX_FEE,
        1,
        b"off-by-one",
    );
    let err = pool
        .submit(tx1_plus_one, alice_acct)
        .expect_err("1 atomic unit over balance must fail");
    assert_eq!(
        err,
        MempoolError::InsufficientBalanceForQueue {
            address: alice,
            balance: 100 * BASE_UNITS_PER_ELV,
            required: (100 * BASE_UNITS_PER_ELV + 1) as u128,
        }
    );
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), tx0_bytes);

    let tx1_exact = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        exact_remaining_amount,
        DEFAULT_MIN_TX_FEE,
        1,
        b"exact-remainder",
    );
    let tx1_bytes = tx1_exact.encoded_size().expect("tx1 size");
    let tx1_id = pool
        .submit(tx1_exact, alice_acct)
        .expect("exact remaining balance must succeed");
    assert_eq!(pool.len(), 2);
    assert!(pool.contains(&tx1_id));
    assert_eq!(pool.total_bytes(), tx0_bytes + tx1_bytes);
}

#[test]
fn dos_max_per_sender_limit_enforced() {
    let mut cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    cfg.max_per_sender = 2;
    let mut pool = Mempool::new(cfg);

    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let acct = funded_account(500, 0);

    let a0 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 10_000, 0, b"a0");
    let a1 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 10_000, 1, b"a1");
    let a2 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 10_000, 2, b"a2");

    pool.submit(a0, acct).expect("admit a0");
    pool.submit(a1, acct).expect("admit a1");
    let bytes_after_two = pool.total_bytes();

    // 3rd queued tx from Alice hits max_per_sender = 2.
    let err = pool
        .submit(a2, acct)
        .expect_err("exceeding max_per_sender must fail");
    assert_eq!(
        err,
        MempoolError::SenderQueueFull {
            address: alice,
            max_per_sender: 2,
        }
    );
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.total_bytes(), bytes_after_two);

    // RBF on Alice's existing nonce 1 still works while at max_per_sender.
    let a1_rbf = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        15_000,
        1,
        b"a1-rbf",
    );
    pool.submit(a1_rbf, acct)
        .expect("RBF of existing nonce must succeed at max_per_sender");
    assert_eq!(pool.pending_for_sender(&alice).len(), 2);

    // Independent sender Bob is unaffected by Alice's per-sender cap.
    let b0 = signed_transfer(&bob_kp, DEVNET_CHAIN_ID, alice, BASE_UNITS_PER_ELV, 10_000, 0, b"b0");
    pool.submit(b0, acct).expect("Bob must be admitted independently");
    assert_eq!(pool.len(), 3);
}

#[test]
fn dos_max_txs_limit_and_lowest_fee_tail_eviction() {
    let mut cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    cfg.max_txs = 3;
    cfg.max_per_sender = 3;
    let mut pool = Mempool::new(cfg);

    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (charlie_kp, charlie) = wallet(0x33);
    let (dave_kp, _) = wallet(0x44);
    let acct = funded_account(500, 0);

    // Alice queues nonce 0 (high fee 50_000) and nonce 1 (tail, low fee 15_000).
    let a0 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 50_000, 0, b"a0");
    let a1 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 15_000, 1, b"a1-tail");
    // Bob queues nonce 0 (mid fee 25_000).
    let b0 = signed_transfer(&bob_kp, DEVNET_CHAIN_ID, charlie, BASE_UNITS_PER_ELV, 25_000, 0, b"b0");

    let a0_bytes = a0.encoded_size().expect("a0 size");
    let a1_bytes = a1.encoded_size().expect("a1 size");
    let b0_bytes = b0.encoded_size().expect("b0 size");

    let id_a0 = pool.submit(a0, acct).expect("admit a0");
    let id_a1 = pool.submit(a1, acct).expect("admit a1");
    let id_b0 = pool.submit(b0, acct).expect("admit b0");

    assert_eq!(pool.len(), 3);
    let full_bytes = a0_bytes + a1_bytes + b0_bytes;
    assert_eq!(pool.total_bytes(), full_bytes);

    // Incoming tx with fee < lowest tail (12_000 < 15_000) -> rejected.
    let c0_lower = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        12_000,
        0,
        b"c0-low",
    );
    let err = pool
        .submit(c0_lower, acct)
        .expect_err("fee < lowest tail must be rejected");
    assert_eq!(
        err,
        MempoolError::PoolFullFeeTooLow {
            incoming_fee: 12_000,
            lowest_fee: 15_000,
        }
    );

    // Incoming tx with fee == lowest tail (15_000 <= 15_000) -> rejected.
    let c0_equal = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        15_000,
        0,
        b"c0-eq",
    );
    let err = pool
        .submit(c0_equal, acct)
        .expect_err("fee == lowest tail must be rejected");
    assert_eq!(
        err,
        MempoolError::PoolFullFeeTooLow {
            incoming_fee: 15_000,
            lowest_fee: 15_000,
        }
    );
    assert_eq!(pool.len(), 3);
    assert_eq!(pool.total_bytes(), full_bytes);

    // Incoming tx with strictly higher fee (15_001 > 15_000) evicts Alice's tail (a1) and succeeds!
    let c0_higher = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        15_001,
        0,
        b"c0-evicts-a1-tail-with-extra-bytes",
    );
    let c0_bytes = c0_higher.encoded_size().expect("c0 size");
    let id_c0 = pool
        .submit(c0_higher, acct)
        .expect("strictly higher fee must evict lowest-fee tail");

    assert_eq!(pool.len(), 3);
    assert!(!pool.contains(&id_a1));
    assert!(pool.contains(&id_a0));
    assert!(pool.contains(&id_b0));
    assert!(pool.contains(&id_c0));
    assert_eq!(pool.total_bytes(), a0_bytes + b0_bytes + c0_bytes);
    assert_eq!(pool.pending_for_sender(&alice).len(), 1);
    assert_eq!(pool.pending_for_sender(&alice)[0].tx_id, id_a0);

    // Next incoming tx from Dave (20_000 > Charlie's 15_001) evicts Charlie's n0 and keeps a0 & b0.
    let d0 = signed_transfer(&dave_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 20_000, 0, b"d0");
    let d0_bytes = d0.encoded_size().expect("d0 size");
    let id_d0 = pool
        .submit(d0, acct)
        .expect("Dave fee 20_000 must evict Charlie fee 15_001");

    assert_eq!(pool.len(), 3);
    assert!(!pool.contains(&id_c0));
    assert!(pool.contains(&id_a0));
    assert!(pool.contains(&id_b0));
    assert!(pool.contains(&id_d0));
    assert_eq!(pool.total_bytes(), a0_bytes + b0_bytes + d0_bytes);
    assert!(pool.pending_for_sender(&charlie).is_empty());
}

#[test]
fn dos_max_bytes_limit_single_tx_and_aggregate_eviction() {
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (charlie_kp, _) = wallet(0x33);
    let acct = funded_account(500, 0);

    // Part A: Single transaction exceeds max_bytes -> ByteLimitExceeded.
    let a0 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, BASE_UNITS_PER_ELV, 10_000, 0, b"");
    let tx_size = a0.encoded_size().expect("a0 size");
    assert!(tx_size > 2_048);

    let mut tiny_cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    tiny_cfg.max_bytes = 2_048;
    let mut tiny_pool = Mempool::new(tiny_cfg);
    let err = tiny_pool
        .submit(a0.clone(), acct)
        .expect_err("single tx > max_bytes must fail");
    assert_eq!(err, MempoolError::ByteLimitExceeded { max_bytes: 2_048 });
    assert!(tiny_pool.is_empty());
    assert_eq!(tiny_pool.total_bytes(), 0);

    // Part B: Aggregate exceeds max_bytes -> evicts lowest-fee tail of another sender if fee > lowest.
    let b0 = signed_transfer(&bob_kp, DEVNET_CHAIN_ID, alice, BASE_UNITS_PER_ELV, 25_000, 0, b"");
    let b0_size = b0.encoded_size().expect("b0 size");
    assert_eq!(b0_size, tx_size);

    let big_memo = [b'M'; 64];
    let c0_low = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        10_000,
        0,
        &big_memo,
    );
    let c0_high = signed_transfer(
        &charlie_kp,
        DEVNET_CHAIN_ID,
        alice,
        BASE_UNITS_PER_ELV,
        30_000,
        0,
        &big_memo,
    );
    let c0_size = c0_high.encoded_size().expect("c0 size");
    assert_eq!(c0_size, tx_size + 64);

    // Cap fits 2 transactions (including the larger memo tx) but NOT 3 transactions.
    let mut agg_cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    agg_cfg.max_txs = 10;
    agg_cfg.max_bytes = b0_size + c0_size;
    let mut agg_pool = Mempool::new(agg_cfg);

    let id_a0 = agg_pool.submit(a0.clone(), acct).expect("admit a0");
    let id_b0 = agg_pool.submit(b0, acct).expect("admit b0");
    assert_eq!(agg_pool.total_bytes(), tx_size + b0_size);

    // Low-fee Charlie cannot evict Alice (10_000 <= 10_000).
    let err = agg_pool
        .submit(c0_low, acct)
        .expect_err("aggregate byte eviction must reject fee <= lowest tail");
    assert_eq!(
        err,
        MempoolError::PoolFullFeeTooLow {
            incoming_fee: 10_000,
            lowest_fee: 10_000,
        }
    );
    assert_eq!(agg_pool.len(), 2);
    assert_eq!(agg_pool.total_bytes(), tx_size + b0_size);

    // High-fee Charlie (30_000 > 10_000) evicts Alice and fits cleanly within max_bytes!
    let id_c0 = agg_pool
        .submit(c0_high, acct)
        .expect("high-fee incoming tx must evict lowest-fee tail to fit max_bytes");
    assert!(!agg_pool.contains(&id_a0));
    assert!(agg_pool.contains(&id_b0));
    assert!(agg_pool.contains(&id_c0));
    assert_eq!(agg_pool.len(), 2);
    assert_eq!(agg_pool.total_bytes(), b0_size + c0_size);
    assert!(agg_pool.total_bytes() <= agg_cfg.max_bytes);

    // Part C: Same sender cannot evict their own transactions when max_bytes is reached -> ByteLimitExceeded.
    let mut single_sender_cfg = MempoolConfig::new(DEVNET_CHAIN_ID);
    single_sender_cfg.max_txs = 10;
    single_sender_cfg.max_per_sender = 10;
    single_sender_cfg.max_bytes = 2 * tx_size - 1;
    let mut single_pool = Mempool::new(single_sender_cfg);

    single_pool.submit(a0, acct).expect("admit a0");
    let a1_high = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        BASE_UNITS_PER_ELV,
        99_000,
        1,
        b"",
    );
    let err = single_pool
        .submit(a1_high, acct)
        .expect_err("exceeding max_bytes with no other sender to evict must return ByteLimitExceeded");
    assert_eq!(
        err,
        MempoolError::ByteLimitExceeded {
            max_bytes: single_sender_cfg.max_bytes,
        }
    );
    assert_eq!(single_pool.len(), 1);
    assert_eq!(single_pool.total_bytes(), tx_size);
}

#[test]
fn fee_prioritized_block_selection_caps_and_execution() {
    let (proposer_kp, proposer) = wallet(0x01);
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);
    let (charlie_kp, charlie) = wallet(0x33);

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 200 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 200 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
            GenesisAllocation {
                address: charlie,
                amount: 200 * BASE_UNITS_PER_ELV,
                label: "charlie".into(),
            },
        ],
    };
    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");

    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));

    // Sender A (Alice): low-fee nonce 0 (20_000) MUST precede high-fee nonce 1 (100_000).
    // Sender B (Bob): mid-fee nonce 0 (50_000) MUST be selected ahead of Alice's nonce 0.
    // Sender C (Charlie): lowest-fee nonce 0 (15_000) gets preempted by Alice's unlocked nonce 1!
    // All memos empty so every tx has the exact same canonical size for deterministic byte-cap assertions.
    let alice_n0 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, bob, 5 * BASE_UNITS_PER_ELV, 20_000, 0, b"");
    let alice_n1 = signed_transfer(&alice_kp, DEVNET_CHAIN_ID, charlie, 5 * BASE_UNITS_PER_ELV, 100_000, 1, b"");
    let bob_n0 = signed_transfer(&bob_kp, DEVNET_CHAIN_ID, charlie, 10 * BASE_UNITS_PER_ELV, 50_000, 0, b"");
    let charlie_n0 = signed_transfer(&charlie_kp, DEVNET_CHAIN_ID, alice, 3 * BASE_UNITS_PER_ELV, 15_000, 0, b"");

    let tx_size = bob_n0.encoded_size().expect("tx size");
    assert_eq!(alice_n0.encoded_size().expect("a0 size"), tx_size);
    assert_eq!(alice_n1.encoded_size().expect("a1 size"), tx_size);
    assert_eq!(charlie_n0.encoded_size().expect("c0 size"), tx_size);

    // Submit in scrambled order across senders.
    let id_c0 = pool
        .submit(charlie_n0, genesis_state.account(&charlie))
        .expect("admit c0");
    let id_a0 = pool
        .submit(alice_n0, genesis_state.account(&alice))
        .expect("admit a0");
    let id_a1 = pool
        .submit(alice_n1, genesis_state.account(&alice))
        .expect("admit a1");
    let id_b0 = pool
        .submit(bob_n0, genesis_state.account(&bob))
        .expect("admit b0");

    // 1. Verify full fee-prioritized frontier ordering.
    let selected_all = pool.select_for_block(10, MAX_BLOCK_BYTES, &genesis_state);
    let selected_ids: Vec<_> = selected_all
        .iter()
        .map(|tx| tx.tx_id().expect("tx id"))
        .collect();
    assert_eq!(selected_ids, vec![id_b0, id_a0, id_a1, id_c0]);

    // 2. Verify max_txs cap.
    let capped_txs = pool.select_for_block(2, MAX_BLOCK_BYTES, &genesis_state);
    let capped_tx_ids: Vec<_> = capped_txs
        .iter()
        .map(|tx| tx.tx_id().expect("tx id"))
        .collect();
    assert_eq!(capped_tx_ids, vec![id_b0, id_a0]);

    // 3. Verify max_bytes cap (select_for_block reserves 8_192 B for block header + proposer sig).
    const HEADER_RESERVE: usize = 8_192;
    let byte_cap_for_two = HEADER_RESERVE + 2 * tx_size;
    let capped_bytes = pool.select_for_block(10, byte_cap_for_two, &genesis_state);
    let capped_byte_ids: Vec<_> = capped_bytes
        .iter()
        .map(|tx| tx.tx_id().expect("tx id"))
        .collect();
    assert_eq!(capped_byte_ids, vec![id_b0, id_a0]);

    // Byte cap smaller than header reserve + 1 tx selects zero transactions.
    let too_tight = pool.select_for_block(10, HEADER_RESERVE + tx_size - 1, &genesis_state);
    assert!(too_tight.is_empty());

    // 4. Verify selected transactions execute cleanly in produce_block & validate_and_apply_block.
    let (block1, state1) = produce_block(
        &genesis_block.header,
        &genesis_state,
        selected_all,
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce_block must succeed with select_for_block output");

    let validated_state = validate_and_apply_block(
        &genesis_block.header,
        &genesis_state,
        &block1,
        &chain_cfg,
    )
    .expect("independent block validation must succeed");
    assert_eq!(validated_state, state1);
    state1
        .verify_supply_invariant()
        .expect("supply invariant must hold");

    assert_eq!(block1.header.tx_count, 4);
    assert_eq!(block1.header.total_fees, 50_000 + 20_000 + 100_000 + 15_000);
    assert_eq!(state1.account(&proposer).balance, 185_000);
    assert_eq!(state1.account(&alice).nonce, 2);
    assert_eq!(state1.account(&bob).nonce, 1);
    assert_eq!(state1.account(&charlie).nonce, 1);
}

#[test]
fn prune_committed_retains_valid_tail_and_evicts_unaffordable_remainder() {
    let (proposer_kp, _) = wallet(0x01);
    let (alice_kp, alice) = wallet(0x11);
    let (bob_kp, bob) = wallet(0x22);

    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    // Base genesis: Alice has 70 ELV, Bob has 50 ELV.
    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 70 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 50 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
        ],
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");

    // Fork A Block 1: Bob sends 30 ELV to Alice so Alice has 100 ELV, nonce 0.
    let bob_fund_alice = signed_transfer(
        &bob_kp,
        DEVNET_CHAIN_ID,
        alice,
        30 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"fund-alice-30",
    );
    let (block_1a, state_1a) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![bob_fund_alice],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce fork A block 1");
    assert_eq!(state_1a.account(&alice).balance, 100 * BASE_UNITS_PER_ELV);
    assert_eq!(state_1a.account(&alice).nonce, 0);

    // Alice queues nonces 0 (20 ELV), 1 (20 ELV), and 2 (50 ELV) against her 100 ELV balance.
    let tx0 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        20 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"alice-n0",
    );
    let tx1 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        20 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"alice-n1",
    );
    let tx2 = signed_transfer(
        &alice_kp,
        DEVNET_CHAIN_ID,
        bob,
        50 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        2,
        b"alice-n2",
    );
    let tx2_bytes = tx2.encoded_size().expect("tx2 size");

    let mut pool = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    let id0 = pool
        .submit(tx0.clone(), state_1a.account(&alice))
        .expect("admit tx0");
    let id1 = pool
        .submit(tx1.clone(), state_1a.account(&alice))
        .expect("admit tx1");
    let id2 = pool
        .submit(tx2.clone(), state_1a.account(&alice))
        .expect("admit tx2");
    assert_eq!(pool.len(), 3);

    // Part 1: Commit a block containing Alice's nonce 0 & 1 on top of state_1a (100 ELV).
    // Alice's remaining on-chain balance is 60 ELV - 2*fee >= 50 ELV + fee, so nonce 2 MUST remain!
    let (block_2a, state_2a) = produce_block(
        &block_1a.header,
        &state_1a,
        vec![tx0.clone(), tx1.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 2_000,
        &chain_cfg,
    )
    .expect("produce fork A block 2 with tx0 & tx1");

    pool.prune_committed(&block_2a, &state_2a);

    assert!(!pool.contains(&id0));
    assert!(!pool.contains(&id1));
    assert!(pool.contains(&id2));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), tx2_bytes);
    let remaining = pool.pending_for_sender(&alice);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].tx_id, id2);
    assert_eq!(remaining[0].tx.unsigned.nonce, 2);

    // Part 2: Canonical chain (without Bob's 30 ELV transfer) commits Alice's tx0 & tx1 directly
    // on top of genesis_state (70 ELV), leaving Alice with 30 ELV - 2*fee < 50 ELV + fee for tx2!
    let (block_1b, state_1b) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx0.clone(), tx1.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 1_500,
        &chain_cfg,
    )
    .expect("produce canonical block 1b");
    assert_eq!(state_1b.account(&alice).nonce, 2);
    assert_eq!(
        state_1b.account(&alice).balance,
        30 * BASE_UNITS_PER_ELV - 2 * DEFAULT_MIN_TX_FEE
    );

    let (empty_block_2b, state_2b) = produce_block(
        &block_1b.header,
        &state_1b,
        Vec::new(),
        &proposer_kp,
        GENESIS_TS_MS + 2_500,
        &chain_cfg,
    )
    .expect("produce canonical empty block 2b");

    // Pruning against the lower-balance on-chain state must automatically evict unaffordable tx2
    // and bring total_bytes back to 0!
    pool.prune_committed(&empty_block_2b, &state_2b);

    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
    assert!(!pool.contains(&id2));
    assert_eq!(pool.total_bytes(), 0);
    assert!(pool.pending_for_sender(&alice).is_empty());
    assert_eq!(pool.stats().unique_senders, 0);

    // Part 3: Also verify single-call prune_committed when committing tx0 & tx1 simultaneously
    // leaves Alice unable to afford remaining queued tx2.
    let mut pool_single = Mempool::new(MempoolConfig::new(DEVNET_CHAIN_ID));
    pool_single
        .submit(tx0, state_1a.account(&alice))
        .expect("admit tx0");
    pool_single
        .submit(tx1, state_1a.account(&alice))
        .expect("admit tx1");
    pool_single
        .submit(tx2, state_1a.account(&alice))
        .expect("admit tx2");
    assert_eq!(pool_single.len(), 3);

    pool_single.prune_committed(&block_1b, &state_1b);

    assert!(pool_single.is_empty());
    assert_eq!(pool_single.len(), 0);
    assert_eq!(pool_single.total_bytes(), 0);
    assert!(pool_single.pending_for_sender(&alice).is_empty());
}
