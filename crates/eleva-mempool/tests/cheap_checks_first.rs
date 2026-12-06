//! Audit finding #8: cheap stateful checks run before post-quantum signature verification, and
//! signature verification can be done outside the mempool lock.
//!
//! Before the fix `Mempool::submit` and `WorldState::apply_transaction` verified the ML-DSA-87 /
//! SLH-DSA signature first, so a flood of transactions with stale nonces or unfunded senders
//! (which would be rejected anyway) cost one signature verification each, under the mempool
//! write lock, on the task that also ran consensus.

use eleva_core::{
    AccountState, BASE_UNITS_PER_ELV, CoreError, DEFAULT_MIN_TX_FEE, Transaction,
    UnsignedTransaction, WorldState,
};
use eleva_crypto::{Address, CryptoError, KeyPair, Network, SignatureAlgorithm};
use eleva_mempool::{Mempool, MempoolConfig, MempoolError, VerifiedTransaction};

const CHAIN: u64 = Network::Devnet.chain_id();

fn key(b: u8) -> (KeyPair, Address) {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap();
    let addr = Address::from_public_key(kp.public_key());
    (kp, addr)
}

fn transfer(kp: &KeyPair, to: Address, amount: u64, nonce: u64, chain: u64) -> Transaction {
    UnsignedTransaction::new_transfer(
        chain,
        Address::from_public_key(kp.public_key()),
        to,
        amount,
        DEFAULT_MIN_TX_FEE,
        nonce,
        vec![],
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(kp)
    .unwrap()
}

fn forged(mut tx: Transaction) -> Transaction {
    tx.signature[7] ^= 0x55;
    tx
}

#[test]
fn mempool_rejects_on_nonce_and_balance_before_verifying_signatures() {
    let (alice_kp, _) = key(0x11);
    let (_, bob) = key(0x22);
    let acct = AccountState {
        balance: 10 * BASE_UNITS_PER_ELV,
        nonce: 3,
    };
    let mut pool = Mempool::new(MempoolConfig::new(CHAIN));

    // Forged signature + stale nonce: rejected by the nonce check (used to be a signature error,
    // i.e. the signature had been verified first).
    let stale = forged(transfer(&alice_kp, bob, 1, 0, CHAIN));
    assert!(matches!(
        pool.submit(stale, acct),
        Err(MempoolError::NonceTooLow { .. })
    ));
    // Forged signature + nonce gap.
    let gap = forged(transfer(&alice_kp, bob, 1, 9, CHAIN));
    assert!(matches!(
        pool.submit(gap, acct),
        Err(MempoolError::NonceGap { .. })
    ));
    // Forged signature + unaffordable amount.
    let broke = forged(transfer(&alice_kp, bob, 11 * BASE_UNITS_PER_ELV, 3, CHAIN));
    assert!(matches!(
        pool.submit(broke, acct),
        Err(MempoolError::InsufficientBalanceForQueue { .. })
    ));
    // Forged signature that passes every cheap check: the signature check rejects it.
    let forged_ok = forged(transfer(&alice_kp, bob, 1, 3, CHAIN));
    assert!(
        pool.precheck(&forged_ok, &acct).is_ok(),
        "precheck never verifies signatures"
    );
    assert!(matches!(
        pool.submit(forged_ok, acct),
        Err(MempoolError::Core(CoreError::Crypto(_))) | Err(MempoolError::Crypto(_))
    ));
    assert!(pool.is_empty());
}

#[test]
fn signature_can_be_verified_outside_the_pool_and_admitted_cheaply() {
    let (alice_kp, _) = key(0x31);
    let (_, bob) = key(0x32);
    let acct = AccountState {
        balance: 10 * BASE_UNITS_PER_ELV,
        nonce: 0,
    };
    let mut pool = Mempool::new(MempoolConfig::new(CHAIN));

    let tx = transfer(&alice_kp, bob, 1, 0, CHAIN);
    let verified = VerifiedTransaction::verify(tx.clone(), CHAIN, DEFAULT_MIN_TX_FEE).unwrap();
    assert_eq!(verified.tx_id(), tx.tx_id().unwrap());
    let id = pool.submit_verified(verified.clone(), acct).unwrap();
    assert!(pool.contains(&id));
    assert!(matches!(
        pool.submit_verified(verified, acct),
        Err(MempoolError::DuplicateTransaction(_))
    ));

    // Forged transactions cannot be turned into `VerifiedTransaction`s.
    assert!(VerifiedTransaction::verify(forged(tx), CHAIN, DEFAULT_MIN_TX_FEE).is_err());

    // A transaction verified for another chain is re-verified under the pool's policy.
    let other_chain = Network::Testnet.chain_id();
    let foreign = transfer(&alice_kp, bob, 1, 1, other_chain);
    let verified_elsewhere =
        VerifiedTransaction::verify(foreign, other_chain, DEFAULT_MIN_TX_FEE).unwrap();
    assert!(matches!(
        pool.submit_verified(verified_elsewhere, acct),
        Err(MempoolError::Core(CoreError::ChainIdMismatch { .. }))
    ));
}

#[test]
fn state_transition_checks_nonce_and_balance_before_the_signature() {
    let (alice_kp, alice) = key(0x41);
    let (_, bob) = key(0x42);
    let mut state = WorldState::default();
    state.accounts.insert(
        alice,
        AccountState {
            balance: 5 * BASE_UNITS_PER_ELV,
            nonce: 2,
        },
    );
    let wrong_nonce = forged(transfer(&alice_kp, bob, 1, 0, CHAIN));
    assert!(matches!(
        state.apply_transaction(&wrong_nonce, CHAIN, DEFAULT_MIN_TX_FEE),
        Err(CoreError::InvalidNonce { .. })
    ));
    let too_much = forged(transfer(&alice_kp, bob, 6 * BASE_UNITS_PER_ELV, 2, CHAIN));
    assert!(matches!(
        state.apply_transaction(&too_much, CHAIN, DEFAULT_MIN_TX_FEE),
        Err(CoreError::InsufficientBalance { .. })
    ));
    let bad_sig = forged(transfer(&alice_kp, bob, 1, 2, CHAIN));
    assert!(matches!(
        state.apply_transaction(&bad_sig, CHAIN, DEFAULT_MIN_TX_FEE),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    ));
    // Nothing was applied.
    assert_eq!(state.account(&alice).nonce, 2);
}
