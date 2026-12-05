//! Property-Based Invariant Verification Suite (`proptest`) for `eleva-core`.
//!
//! Proves across randomized inputs:
//! 1. Pure-integer `format_elv` / `parse_elv` exact roundtrip over `[0, MAX_SUPPLY_ATOMIC]`.
//! 2. `AccountState` ECBE canonical roundtrip and panic-free decoding on arbitrary byte slices.
//! 3. Panic-free decoding on arbitrary byte slices for `Transaction`, `Block`, `ConsensusMessage`,
//!    and BIP-350 Bech32m `Address` parsing.
//! 4. Monetary supply conservation (`sum(balances) + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC`),
//!    atomic rejection rollback (rejected txs leave `WorldState` 100% unchanged), and insertion-order-independent
//!    `state_root()` determinism across randomized multi-account ML-DSA-87 transfer sequences.

use eleva_consensus::ConsensusMessage;
use eleva_core::{
    AccountState, Block, CanonicalCodec, CoreError, DEFAULT_MIN_TX_FEE, MAX_SUPPLY_ATOMIC,
    Transaction, UnsignedTransaction, WorldState, format_elv, parse_elv,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use proptest::prelude::*;
use std::sync::LazyLock;

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const TESTNET_CHAIN_ID: u64 = Network::Testnet.chain_id();

/// Six deterministic ML-DSA-87 test accounts generated once per test binary for fast property runs.
static TEST_ACCOUNTS: LazyLock<Vec<(KeyPair, Address)>> = LazyLock::new(|| {
    (0u8..6)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = 0xD0u8.wrapping_add(i);
            seed[31] = i.wrapping_mul(17).wrapping_add(5);
            let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &seed)
                .expect("deterministic ML-DSA-87 keygen");
            let addr = Address::from_public_key(kp.public_key());
            (kp, addr)
        })
        .collect()
});

#[derive(Debug, Clone)]
enum TxOp {
    /// Attempts a valid transfer (or natural underfunded transfer if sender cannot cover fee).
    Transfer {
        sender: usize,
        recipient: usize,
        amount_permille: u16,
        extra_fee: u64,
    },
    /// Explicitly attempts a self-transfer (`sender == recipient`).
    SelfTransfer {
        account: usize,
        amount_permille: u16,
        extra_fee: u64,
    },
    /// Attempts an underfunded transfer (`amount + fee > sender.balance`).
    Underfunded {
        sender: usize,
        recipient: usize,
        excess: u64,
    },
    /// Attempts a replay or future nonce mismatch.
    BadNonce {
        sender: usize,
        recipient: usize,
        replay: bool,
        delta: u64,
    },
    /// Attempts a transaction with `fee < DEFAULT_MIN_TX_FEE`.
    LowFee {
        sender: usize,
        recipient: usize,
        low_fee: u64,
    },
    /// Attempts a zero-amount transfer.
    ZeroAmount { sender: usize, recipient: usize },
    /// Attempts cross-chain replay (`Testnet` signature submitted to `Devnet`).
    WrongChain { sender: usize, recipient: usize },
    /// Attempts a valid transaction with 1 bit flipped in its ML-DSA-87 signature.
    CorruptedSignature {
        sender: usize,
        recipient: usize,
        byte_idx: usize,
    },
}

fn tx_op_strategy() -> impl Strategy<Value = TxOp> {
    prop_oneof![
        4 => (0usize..6, 0usize..6, 0u16..1000, 0u64..100_000).prop_map(
            |(sender, recipient, amount_permille, extra_fee)| TxOp::Transfer {
                sender,
                recipient,
                amount_permille,
                extra_fee,
            }
        ),
        2 => (0usize..6, 0u16..1000, 0u64..100_000).prop_map(
            |(account, amount_permille, extra_fee)| TxOp::SelfTransfer {
                account,
                amount_permille,
                extra_fee,
            }
        ),
        2 => (0usize..6, 0usize..6, 1u64..1_000_000).prop_map(
            |(sender, recipient, excess)| TxOp::Underfunded {
                sender,
                recipient,
                excess,
            }
        ),
        2 => (0usize..6, 0usize..6, any::<bool>(), 1u64..16).prop_map(
            |(sender, recipient, replay, delta)| TxOp::BadNonce {
                sender,
                recipient,
                replay,
                delta,
            }
        ),
        1 => (0usize..6, 0usize..6, 0u64..DEFAULT_MIN_TX_FEE).prop_map(
            |(sender, recipient, low_fee)| TxOp::LowFee {
                sender,
                recipient,
                low_fee,
            }
        ),
        1 => (0usize..6, 0usize..6).prop_map(|(sender, recipient)| TxOp::ZeroAmount {
            sender,
            recipient,
        }),
        1 => (0usize..6, 0usize..6).prop_map(|(sender, recipient)| TxOp::WrongChain {
            sender,
            recipient,
        }),
        1 => (0usize..6, 0usize..6, 0usize..4627).prop_map(
            |(sender, recipient, byte_idx)| TxOp::CorruptedSignature {
                sender,
                recipient,
                byte_idx,
            }
        ),
    ]
}

fn sign_tx(
    chain_id: u64,
    sender_kp: &KeyPair,
    sender_addr: Address,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
) -> Transaction {
    let unsigned = UnsignedTransaction::new_transfer(
        chain_id,
        sender_addr,
        recipient,
        amount,
        fee,
        nonce,
        Vec::new(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("construct unsigned tx");
    unsigned
        .sign_deterministic(sender_kp)
        .expect("deterministic ML-DSA-87 sign")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_format_and_parse_elv_exact_roundtrip(atomic in 0u64..=MAX_SUPPLY_ATOMIC) {
        let formatted = format_elv(atomic);
        prop_assert!(formatted.ends_with(" ELV"));
        let numeric = formatted.trim_end_matches(" ELV");
        let parts: Vec<&str> = numeric.split('.').collect();
        prop_assert_eq!(parts.len(), 2);
        prop_assert_eq!(parts[1].len(), 8);
        prop_assert_eq!(parse_elv(numeric), Ok(atomic));
    }

    #[test]
    fn prop_account_state_ecbe_roundtrip_and_no_panic(
        balance in any::<u64>(),
        nonce in any::<u64>(),
        arbitrary in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let acct = AccountState { balance, nonce };
        let encoded = acct.encode_canonical().expect("encode AccountState");
        prop_assert_eq!(encoded.len(), 16);

        let decoded = AccountState::decode_canonical(&encoded).expect("decode AccountState");
        prop_assert_eq!(decoded, acct);
        prop_assert_eq!(decoded.encode_canonical().expect("re-encode"), encoded);

        // Arbitrary byte slices must never panic and must obey exact 16-byte canonical framing.
        let arb_res = AccountState::decode_canonical(&arbitrary);
        match arbitrary.len().cmp(&16) {
            std::cmp::Ordering::Less => {
                prop_assert!(matches!(arb_res, Err(CoreError::UnexpectedEof(_))));
            }
            std::cmp::Ordering::Equal => {
                let parsed = arb_res.expect("16-byte slice decodes to AccountState");
                prop_assert_eq!(parsed.encode_canonical().unwrap(), arbitrary);
            }
            std::cmp::Ordering::Greater => {
                prop_assert!(matches!(arb_res, Err(CoreError::TrailingBytes(_))));
            }
        }
    }

    #[test]
    fn prop_random_bytes_never_panic_decoders(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(tx) = Transaction::decode_canonical(&raw) {
            prop_assert_eq!(tx.encode_canonical().expect("re-encode tx"), raw.clone());
        }
        if let Ok(blk) = Block::decode_canonical(&raw) {
            prop_assert_eq!(blk.encode_canonical().expect("re-encode block"), raw.clone());
        }
        if let Ok(msg) = ConsensusMessage::decode_canonical(&raw) {
            prop_assert_eq!(msg.encode_canonical().expect("re-encode consensus msg"), raw.clone());
        }

        let lossy = String::from_utf8_lossy(&raw);
        if let Ok((net, addr)) = Address::from_bech32m(&lossy) {
            prop_assert!(!addr.is_zero());
            let reencoded = addr.to_bech32m(net).expect("re-encode valid address");
            prop_assert_eq!(Address::from_bech32m(&reencoded), Ok((net, addr)));
        }
        if let Ok(utf8) = std::str::from_utf8(&raw) {
            let _ = Address::from_bech32m(utf8);
            let _ = parse_elv(utf8);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn prop_supply_conservation_and_state_root_determinism(
        num_accounts in 3usize..=6,
        raw_balances in prop::collection::vec(0u64..=(MAX_SUPPLY_ATOMIC / 6), 6),
        ops in prop::collection::vec(tx_op_strategy(), 1..=15),
    ) {
        let accounts = &*TEST_ACCOUNTS;
        let active = &accounts[..num_accounts];
        let proposer = active[0].1;

        // Construct genesis WorldState with 3..=6 accounts summing <= MAX_SUPPLY_ATOMIC.
        let mut init_balances: Vec<u64> = raw_balances[..num_accounts].to_vec();
        let mut genesis_supply: u64 = init_balances.iter().copied().sum();
        if genesis_supply == 0 {
            init_balances[0] = DEFAULT_MIN_TX_FEE * 100;
            genesis_supply = init_balances[0];
        }
        prop_assert!(genesis_supply <= MAX_SUPPLY_ATOMIC);

        let mut state = WorldState::new(genesis_supply).expect("valid genesis supply");
        for (idx, &bal) in init_balances.iter().enumerate() {
            if bal > 0 {
                state.accounts.insert(
                    active[idx].1,
                    AccountState {
                        balance: bal,
                        nonce: 0,
                    },
                );
            }
        }
        prop_assert!(state.verify_supply_invariant().is_ok());

        for op in ops {
            let snapshot = state.clone();
            let snapshot_root = snapshot.state_root();

            let (tx, expect_reject) = match op {
                TxOp::Transfer {
                    sender,
                    recipient,
                    amount_permille,
                    extra_fee,
                } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    let fee = DEFAULT_MIN_TX_FEE.saturating_add(extra_fee);
                    if acct.balance > fee {
                        let avail = acct.balance - fee;
                        let scaled = ((avail as u128) * (amount_permille as u128 + 1)) / 1000;
                        let amount = (scaled as u64).clamp(1, avail);
                        (
                            sign_tx(DEVNET_CHAIN_ID, s_kp, *s_addr, r_addr, amount, fee, acct.nonce),
                            false,
                        )
                    } else {
                        (
                            sign_tx(DEVNET_CHAIN_ID, s_kp, *s_addr, r_addr, 1, fee, acct.nonce),
                            true,
                        )
                    }
                }
                TxOp::SelfTransfer {
                    account,
                    amount_permille,
                    extra_fee,
                } => {
                    let idx = account % num_accounts;
                    let (kp, addr) = &active[idx];
                    let acct = state.account(addr);
                    let fee = DEFAULT_MIN_TX_FEE.saturating_add(extra_fee);
                    if acct.balance > fee {
                        let avail = acct.balance - fee;
                        let scaled = ((avail as u128) * (amount_permille as u128 + 1)) / 1000;
                        let amount = (scaled as u64).clamp(1, avail);
                        (
                            sign_tx(DEVNET_CHAIN_ID, kp, *addr, *addr, amount, fee, acct.nonce),
                            false,
                        )
                    } else {
                        (
                            sign_tx(DEVNET_CHAIN_ID, kp, *addr, *addr, 1, fee, acct.nonce),
                            true,
                        )
                    }
                }
                TxOp::Underfunded {
                    sender,
                    recipient,
                    excess,
                } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    let fee = DEFAULT_MIN_TX_FEE;
                    let amount = acct.balance.saturating_add(excess);
                    (
                        sign_tx(DEVNET_CHAIN_ID, s_kp, *s_addr, r_addr, amount, fee, acct.nonce),
                        true,
                    )
                }
                TxOp::BadNonce {
                    sender,
                    recipient,
                    replay,
                    delta,
                } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    let bad_nonce = if replay && acct.nonce > 0 {
                        acct.nonce - 1
                    } else {
                        acct.nonce.wrapping_add(delta)
                    };
                    (
                        sign_tx(
                            DEVNET_CHAIN_ID,
                            s_kp,
                            *s_addr,
                            r_addr,
                            1,
                            DEFAULT_MIN_TX_FEE,
                            bad_nonce,
                        ),
                        true,
                    )
                }
                TxOp::LowFee {
                    sender,
                    recipient,
                    low_fee,
                } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    (
                        sign_tx(DEVNET_CHAIN_ID, s_kp, *s_addr, r_addr, 1, low_fee, acct.nonce),
                        true,
                    )
                }
                TxOp::ZeroAmount { sender, recipient } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    (
                        sign_tx(
                            DEVNET_CHAIN_ID,
                            s_kp,
                            *s_addr,
                            r_addr,
                            0,
                            DEFAULT_MIN_TX_FEE,
                            acct.nonce,
                        ),
                        true,
                    )
                }
                TxOp::WrongChain { sender, recipient } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    (
                        sign_tx(
                            TESTNET_CHAIN_ID,
                            s_kp,
                            *s_addr,
                            r_addr,
                            1,
                            DEFAULT_MIN_TX_FEE,
                            acct.nonce,
                        ),
                        true,
                    )
                }
                TxOp::CorruptedSignature {
                    sender,
                    recipient,
                    byte_idx,
                } => {
                    let s_idx = sender % num_accounts;
                    let r_idx = recipient % num_accounts;
                    let (s_kp, s_addr) = &active[s_idx];
                    let r_addr = active[r_idx].1;
                    let acct = state.account(s_addr);
                    let mut tx = sign_tx(
                        DEVNET_CHAIN_ID,
                        s_kp,
                        *s_addr,
                        r_addr,
                        1,
                        DEFAULT_MIN_TX_FEE,
                        acct.nonce,
                    );
                    let pos = byte_idx % tx.signature.len();
                    tx.signature[pos] ^= 0x01;
                    (tx, true)
                }
            };

            match state.apply_transaction(&tx, DEVNET_CHAIN_ID, DEFAULT_MIN_TX_FEE) {
                Ok(fee) => {
                    prop_assert!(!expect_reject, "invalid transaction must never be accepted");
                    state
                        .credit_proposer_fees(proposer, fee)
                        .expect("credit proposer fee");
                }
                Err(_) => {
                    prop_assert!(expect_reject, "expected valid transaction to succeed");
                    // Any rejected transaction MUST leave WorldState 100% unchanged.
                    prop_assert_eq!(&state, &snapshot);
                    prop_assert_eq!(state.state_root(), snapshot_root);
                }
            }

            // Global monetary conservation invariant at EVERY step:
            // sum(balances) + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC
            prop_assert!(state.verify_supply_invariant().is_ok());
            let circulating = state.total_circulating_supply().expect("circulating supply");
            prop_assert_eq!(circulating + state.total_burned, state.genesis_supply);
            prop_assert!(state.genesis_supply <= MAX_SUPPLY_ATOMIC);

            // Reverse-insertion-order WorldState MUST yield byte-for-byte identical state_root().
            let mut reverse_state =
                WorldState::new(state.genesis_supply).expect("fresh reverse WorldState");
            reverse_state.total_burned = state.total_burned;
            for (addr, acct) in state.accounts.iter().rev() {
                reverse_state.accounts.insert(*addr, *acct);
            }
            prop_assert_eq!(reverse_state.state_root(), state.state_root());
        }
    }
}
