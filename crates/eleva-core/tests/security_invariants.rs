//! Core Protocol, Canonical Encoding & Deterministic State Machine Security Suite for `eleva-core`.
//!
//! Zero-mock verification of:
//! 1. Pure-integer ELV monetary formatting & parsing (`format_elv`, `parse_elv`).
//! 2. Strict ECBE canonical decoding, trailing-byte rejection, and anti-DoS pre-allocation bounds.
//! 3. Forged, replayed, overflowed, underfunded, and double-spent transaction rejection matrix.
//! 4. Self-transfer accounting, supply conservation invariant, and genesis supply cap enforcement.
//! 5. Block header commitment tampering, proposer signature forgery, timestamp/height/prev_hash checks,
//!    and duplicate transaction rejection.

use eleva_core::{
    BASE_UNITS_PER_ELV, Block, BlockHeader, CanonicalCodec, ChainConfig, CoreError,
    DEFAULT_MIN_TX_FEE, Encoder, GenesisAllocation, GenesisConfig, MAX_BLOCK_BYTES, MAX_BLOCK_TXS,
    MAX_MEMO_BYTES, MAX_SUPPLY_ATOMIC, PROTOCOL_VERSION_V1, Transaction, TxType,
    UnsignedTransaction, WorldState, compute_tx_merkle_root, format_elv, parse_elv, produce_block,
    validate_and_apply_block,
};
use eleva_crypto::{
    Address, CryptoError, Hash384, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, Network,
    SignatureAlgorithm, tx_signing_context,
};

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const TESTNET_CHAIN_ID: u64 = Network::Testnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

struct TestFixture {
    alice_kp: KeyPair,
    alice_addr: Address,
    bob_addr: Address,
    mallory_kp: KeyPair,
    mallory_addr: Address,
    proposer_kp: KeyPair,
    proposer_addr: Address,
    config: ChainConfig,
    genesis_block: Block,
    genesis_state: WorldState,
}

impl TestFixture {
    fn new() -> Self {
        let alice_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x01u8; 32]).unwrap();
        let bob_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x02u8; 32]).unwrap();
        let mallory_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x03u8; 32]).unwrap();
        let proposer_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x04u8; 32]).unwrap();

        let alice_addr = Address::from_public_key(alice_kp.public_key());
        let bob_addr = Address::from_public_key(bob_kp.public_key());
        let mallory_addr = Address::from_public_key(mallory_kp.public_key());
        let proposer_addr = Address::from_public_key(proposer_kp.public_key());

        let genesis_cfg = GenesisConfig {
            chain_id: DEVNET_CHAIN_ID,
            timestamp_ms: GENESIS_TS_MS,
            min_tx_fee: DEFAULT_MIN_TX_FEE,
            allocations: vec![
                GenesisAllocation {
                    address: alice_addr,
                    amount: 10_000 * BASE_UNITS_PER_ELV,
                    label: "alice".into(),
                },
                GenesisAllocation {
                    address: bob_addr,
                    amount: 1_000 * BASE_UNITS_PER_ELV,
                    label: "bob".into(),
                },
                GenesisAllocation {
                    address: proposer_addr,
                    amount: 500 * BASE_UNITS_PER_ELV,
                    label: "proposer".into(),
                },
            ],
        };

        let (genesis_block, genesis_state) = genesis_cfg.build_genesis().unwrap();
        let config = ChainConfig {
            chain_id: DEVNET_CHAIN_ID,
            min_tx_fee: DEFAULT_MIN_TX_FEE,
        };

        Self {
            alice_kp,
            alice_addr,
            bob_addr,
            mallory_kp,
            mallory_addr,
            proposer_kp,
            proposer_addr,
            config,
            genesis_block,
            genesis_state,
        }
    }

    fn sign_transfer(
        &self,
        sender_kp: &KeyPair,
        recipient: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        memo: Vec<u8>,
    ) -> Transaction {
        let sender = Address::from_public_key(sender_kp.public_key());
        let unsigned = UnsignedTransaction::new_transfer(
            self.config.chain_id,
            sender,
            recipient,
            amount,
            fee,
            nonce,
            memo,
            SignatureAlgorithm::MlDsa87,
        )
        .unwrap();
        unsigned.sign_deterministic(sender_kp).unwrap()
    }
}

// ============================================================================
// 1. Monetary Integer Formatting & Parsing
// ============================================================================

#[test]
fn monetary_format_and_parse_elv_exact_and_rejections() {
    // Exact integer formatting
    assert_eq!(format_elv(0), "0.00000000 ELV");
    assert_eq!(format_elv(1), "0.00000001 ELV");
    assert_eq!(format_elv(125_000_000), "1.25000000 ELV");
    assert_eq!(format_elv(MAX_SUPPLY_ATOMIC), "100000000.00000000 ELV");

    // Exact pure-integer parsing
    assert_eq!(parse_elv("0"), Ok(0));
    assert_eq!(parse_elv("0.00000001"), Ok(1));
    assert_eq!(parse_elv("1.25"), Ok(125_000_000));
    assert_eq!(parse_elv("1.25000000"), Ok(125_000_000));
    assert_eq!(parse_elv("100000000"), Ok(MAX_SUPPLY_ATOMIC));
    assert_eq!(parse_elv("100000000.00000000"), Ok(MAX_SUPPLY_ATOMIC));
    assert_eq!(parse_elv("  42.5  "), Ok(4_250_000_000));

    // Reject negative numbers and explicit signs
    for bad in ["-1", "-0", "-0.00000001", "+1", "+0.5"] {
        assert!(
            matches!(parse_elv(bad), Err(CoreError::InvalidAmountFormat(_))),
            "expected InvalidAmountFormat for '{bad}'"
        );
    }

    // Reject >8 fractional digits
    for bad in ["0.000000001", "1.123456789", "0.000000000"] {
        assert!(
            matches!(parse_elv(bad), Err(CoreError::InvalidAmountFormat(_))),
            "expected InvalidAmountFormat for >8 decimals '{bad}'"
        );
    }

    // Reject values above MAX_SUPPLY_ATOMIC (100,000,000 ELV)
    assert_eq!(
        parse_elv("100000000.00000001"),
        Err(CoreError::SupplyCapExceeded {
            attempted: MAX_SUPPLY_ATOMIC as u128 + 1,
            max_supply: MAX_SUPPLY_ATOMIC,
        })
    );
    assert_eq!(
        parse_elv("100000001"),
        Err(CoreError::SupplyCapExceeded {
            attempted: (100_000_001u128) * (BASE_UNITS_PER_ELV as u128),
            max_supply: MAX_SUPPLY_ATOMIC,
        })
    );

    // Reject u64 arithmetic overflow
    assert_eq!(
        parse_elv("99999999999999999999"),
        Err(CoreError::ArithmeticOverflow)
    );
    assert_eq!(
        parse_elv("18446744073709551615"),
        Err(CoreError::ArithmeticOverflow)
    );

    // Reject malformed strings
    for bad in ["", "   ", ".", "1.", ".5", "1.2.3", "1_000", "1e5", "abc", "1.2a"] {
        assert!(
            matches!(parse_elv(bad), Err(CoreError::InvalidAmountFormat(_))),
            "expected InvalidAmountFormat for malformed string '{bad}'"
        );
    }
}

// ============================================================================
// 2. Strict ECBE Canonical Decoding & Anti-DoS Bounds
// ============================================================================

#[test]
fn ecbe_canonical_roundtrip_trailing_bytes_truncation_and_discriminants() {
    let fx = TestFixture::new();
    let tx = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        25 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"canonical-memo".to_vec(),
    );

    // Transaction canonical roundtrip
    let tx_bytes = tx.encode_canonical().unwrap();
    assert_eq!(tx_bytes, tx.encode_canonical().unwrap());
    let decoded_tx = Transaction::decode_canonical(&tx_bytes).unwrap();
    assert_eq!(decoded_tx, tx);

    // Block canonical roundtrip (both genesis and height 1)
    let gen_bytes = fx.genesis_block.encode_canonical().unwrap();
    assert_eq!(Block::decode_canonical(&gen_bytes).unwrap(), fx.genesis_block);

    let (block1, _) = produce_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        vec![tx.clone()],
        &fx.proposer_kp,
        GENESIS_TS_MS + 1_000,
        &fx.config,
    )
    .unwrap();
    let blk_bytes = block1.encode_canonical().unwrap();
    let decoded_blk = Block::decode_canonical(&blk_bytes).unwrap();
    assert_eq!(decoded_blk, block1);

    // Trailing garbage byte after valid encoded tx & block -> TrailingBytes(1)
    let mut tx_trailing = tx_bytes.clone();
    tx_trailing.push(0xAA);
    assert_eq!(
        Transaction::decode_canonical(&tx_trailing),
        Err(CoreError::TrailingBytes(1))
    );

    let mut blk_trailing = blk_bytes.clone();
    blk_trailing.push(0xFF);
    assert_eq!(
        Block::decode_canonical(&blk_trailing),
        Err(CoreError::TrailingBytes(1))
    );

    // Truncated bytes -> UnexpectedEof
    for cut in [0usize, 1, 10, 100, tx_bytes.len() / 2, tx_bytes.len() - 1] {
        assert!(
            matches!(
                Transaction::decode_canonical(&tx_bytes[..cut]),
                Err(CoreError::UnexpectedEof(_))
            ),
            "expected UnexpectedEof for tx truncated at {cut}"
        );
    }
    for cut in [0usize, 1, 50, blk_bytes.len() / 2, blk_bytes.len() - 1] {
        assert!(
            matches!(
                Block::decode_canonical(&blk_bytes[..cut]),
                Err(CoreError::UnexpectedEof(_))
            ),
            "expected UnexpectedEof for block truncated at {cut}"
        );
    }

    // Unsupported protocol version in tx and block -> UnsupportedVersion
    let mut bad_ver_tx = tx_bytes.clone();
    bad_ver_tx[0] = PROTOCOL_VERSION_V1 + 1;
    assert_eq!(
        Transaction::decode_canonical(&bad_ver_tx),
        Err(CoreError::UnsupportedVersion {
            expected: PROTOCOL_VERSION_V1,
            actual: PROTOCOL_VERSION_V1 + 1,
        })
    );

    let mut bad_ver_blk = blk_bytes.clone();
    bad_ver_blk[0] = 0x09;
    assert_eq!(
        Block::decode_canonical(&bad_ver_blk),
        Err(CoreError::UnsupportedVersion {
            expected: PROTOCOL_VERSION_V1,
            actual: 0x09,
        })
    );

    // Unsupported tx_type (byte offset 9 = 1 version + 8 chain_id) -> UnsupportedTxType
    let mut bad_type_tx = tx_bytes.clone();
    bad_type_tx[9] = 0x7F;
    assert_eq!(
        Transaction::decode_canonical(&bad_type_tx),
        Err(CoreError::UnsupportedTxType(0x7F))
    );
}

#[test]
fn ecbe_anti_dos_preallocation_length_bombs_rejected_immediately() {
    let fx = TestFixture::new();

    // 1. Transaction memo length bomb (0xFFFF_FFFF) with zero payload bytes following
    let mut enc = Encoder::new();
    enc.write_u8(PROTOCOL_VERSION_V1);
    enc.write_u64(DEVNET_CHAIN_ID);
    enc.write_u8(TxType::Transfer.to_u8());
    enc.write_fixed(fx.alice_addr.as_bytes());
    enc.write_fixed(fx.bob_addr.as_bytes());
    enc.write_u64(1_000); // amount
    enc.write_u64(DEFAULT_MIN_TX_FEE); // fee
    enc.write_u64(0); // nonce
    enc.write_u32(0xFFFF_FFFF); // malicious memo length bomb
    assert_eq!(
        Transaction::decode_canonical(enc.as_bytes()),
        Err(CoreError::SizeLimitExceeded {
            field: "tx.memo",
            actual: 0xFFFF_FFFF,
            max: MAX_MEMO_BYTES,
        })
    );

    // 2. Transaction sender_pubkey length bomb (0xFFFF_FFFF)
    let mut enc_pk = Encoder::new();
    enc_pk.write_u8(PROTOCOL_VERSION_V1);
    enc_pk.write_u64(DEVNET_CHAIN_ID);
    enc_pk.write_u8(TxType::Transfer.to_u8());
    enc_pk.write_fixed(fx.alice_addr.as_bytes());
    enc_pk.write_fixed(fx.bob_addr.as_bytes());
    enc_pk.write_u64(1_000);
    enc_pk.write_u64(DEFAULT_MIN_TX_FEE);
    enc_pk.write_u64(0);
    enc_pk.write_bytes(&[]).unwrap(); // empty memo
    enc_pk.write_u8(SignatureAlgorithm::MlDsa87.to_u8());
    enc_pk.write_u32(0xFFFF_FFFF); // malicious sender_pubkey length bomb
    assert_eq!(
        Transaction::decode_canonical(enc_pk.as_bytes()),
        Err(CoreError::SizeLimitExceeded {
            field: "tx.sender_pubkey",
            actual: 0xFFFF_FFFF,
            max: ML_DSA_87_PK_LEN,
        })
    );

    // 3. Transaction signature length bomb (0xFFFF_FFFF)
    let mut enc_sig = Encoder::new();
    enc_sig.write_u8(PROTOCOL_VERSION_V1);
    enc_sig.write_u64(DEVNET_CHAIN_ID);
    enc_sig.write_u8(TxType::Transfer.to_u8());
    enc_sig.write_fixed(fx.alice_addr.as_bytes());
    enc_sig.write_fixed(fx.bob_addr.as_bytes());
    enc_sig.write_u64(1_000);
    enc_sig.write_u64(DEFAULT_MIN_TX_FEE);
    enc_sig.write_u64(0);
    enc_sig.write_bytes(&[]).unwrap();
    enc_sig.write_u8(SignatureAlgorithm::MlDsa87.to_u8());
    enc_sig.write_bytes(fx.alice_kp.public_key().as_bytes()).unwrap();
    enc_sig.write_u32(0xFFFF_FFFF); // malicious signature length bomb
    assert_eq!(
        Transaction::decode_canonical(enc_sig.as_bytes()),
        Err(CoreError::SizeLimitExceeded {
            field: "tx.signature",
            actual: 0xFFFF_FFFF,
            max: ML_DSA_87_SIG_LEN,
        })
    );

    // 4. Block tx_count length bomb (0xFFFF_FFFF) after valid genesis header
    let mut blk_enc = Encoder::new();
    fx.genesis_block.header.encode_to(&mut blk_enc).unwrap();
    blk_enc.write_u32(0xFFFF_FFFF); // malicious tx_count length bomb
    assert_eq!(
        Block::decode_canonical(blk_enc.as_bytes()),
        Err(CoreError::SizeLimitExceeded {
            field: "block.transactions",
            actual: 0xFFFF_FFFF,
            max: MAX_BLOCK_TXS,
        })
    );

    // 5. Oversized block input (> MAX_BLOCK_BYTES) rejected before header decode
    let oversized = vec![0u8; MAX_BLOCK_BYTES + 1];
    assert_eq!(
        Block::decode_canonical(&oversized),
        Err(CoreError::SizeLimitExceeded {
            field: "block",
            actual: MAX_BLOCK_BYTES + 1,
            max: MAX_BLOCK_BYTES,
        })
    );
}

// ============================================================================
// 3. Forged & Invalid Transaction Rejection Matrix
// ============================================================================

#[test]
fn valid_transfer_updates_balances_nonce_state_root_and_supply() {
    let fx = TestFixture::new();
    let amount = 250 * BASE_UNITS_PER_ELV;
    let fee = DEFAULT_MIN_TX_FEE * 2;
    let tx = fx.sign_transfer(&fx.alice_kp, fx.bob_addr, amount, fee, 0, b"pay-bob".to_vec());

    let (block1, produced_state) = produce_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        vec![tx],
        &fx.proposer_kp,
        GENESIS_TS_MS + 5_000,
        &fx.config,
    )
    .expect("produce valid block 1");

    let validated_state = validate_and_apply_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        &block1,
        &fx.config,
    )
    .expect("independently validate block 1");

    assert_eq!(validated_state, produced_state);
    assert_eq!(
        validated_state.balance(&fx.alice_addr),
        10_000 * BASE_UNITS_PER_ELV - amount - fee
    );
    assert_eq!(
        validated_state.balance(&fx.bob_addr),
        1_000 * BASE_UNITS_PER_ELV + amount
    );
    assert_eq!(
        validated_state.balance(&fx.proposer_addr),
        500 * BASE_UNITS_PER_ELV + fee
    );
    assert_eq!(validated_state.nonce(&fx.alice_addr), 1);
    assert_eq!(validated_state.nonce(&fx.bob_addr), 0);
    assert_eq!(validated_state.nonce(&fx.proposer_addr), 0);

    assert_ne!(validated_state.state_root(), fx.genesis_state.state_root());
    assert_eq!(validated_state.state_root(), block1.header.state_root);
    assert_eq!(block1.header.total_fees, fee);
    assert_eq!(
        validated_state.total_circulating_supply().unwrap(),
        fx.genesis_state.genesis_supply
    );
    assert_eq!(validated_state.verify_supply_invariant(), Ok(()));
}

#[test]
fn forged_and_mutated_transactions_rejected() {
    let fx = TestFixture::new();
    let base_tx = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        100 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"original".to_vec(),
    );

    // Baseline passes stateless verification
    assert_eq!(
        base_tx.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Ok(())
    );

    // 1. Bit-flipped signature
    let mut bad_sig = base_tx.clone();
    bad_sig.signature[0] ^= 0x01;
    assert_eq!(
        bad_sig.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 2. Mutated amount post-signing
    let mut bad_amount = base_tx.clone();
    bad_amount.unsigned.amount += 1;
    assert_eq!(
        bad_amount.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 3. Mutated recipient post-signing
    let mut bad_recipient = base_tx.clone();
    bad_recipient.unsigned.recipient = fx.mallory_addr;
    assert_eq!(
        bad_recipient.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 4. Mutated fee post-signing
    let mut bad_fee = base_tx.clone();
    bad_fee.unsigned.fee += 1;
    assert_eq!(
        bad_fee.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 5. Mutated nonce post-signing
    let mut bad_nonce = base_tx.clone();
    bad_nonce.unsigned.nonce = 1;
    assert_eq!(
        bad_nonce.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 6. Mutated memo post-signing
    let mut bad_memo = base_tx.clone();
    bad_memo.unsigned.memo = b"tampered".to_vec();
    assert_eq!(
        bad_memo.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 7. Mismatched sender vs sender_pubkey: Mallory signs with her own key while claiming Alice's address
    let forged_unsigned = UnsignedTransaction::new_transfer(
        fx.config.chain_id,
        fx.alice_addr, // claiming Alice
        fx.mallory_addr,
        50 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap();
    // Helper sign() itself refuses mismatched keypair
    assert_eq!(
        forged_unsigned.sign(&fx.mallory_kp),
        Err(CoreError::SenderAddressMismatch)
    );
    // Even if attacker manually constructs the Transaction with Mallory's valid signature over the payload:
    let forged_payload = forged_unsigned.encode_signing_bytes().unwrap();
    let forged_sig = fx
        .mallory_kp
        .sign_deterministic(&forged_payload, &tx_signing_context(fx.config.chain_id))
        .unwrap();
    let spoofed_tx = Transaction {
        unsigned: forged_unsigned,
        sender_pubkey: fx.mallory_kp.public_key().as_bytes().to_vec(),
        signature: forged_sig.as_bytes().to_vec(),
    };
    assert_eq!(
        spoofed_tx.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::SenderAddressMismatch)
    );

    // 8. Wrong chain_id (Devnet tx replayed on Testnet) -> ChainIdMismatch
    assert_eq!(
        base_tx.verify_stateless(TESTNET_CHAIN_ID, fx.config.min_tx_fee),
        Err(CoreError::ChainIdMismatch {
            expected: TESTNET_CHAIN_ID,
            actual: DEVNET_CHAIN_ID,
        })
    );
}

#[test]
fn stateful_policy_overflow_and_double_spend_rejections() {
    let fx = TestFixture::new();

    // 1. Replayed nonce: execute nonce 0 in block 1, then replay nonce 0 in block 2 -> InvalidNonce
    let tx_nonce0 = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        10 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
    );
    let (block1, state1) = produce_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        vec![tx_nonce0.clone()],
        &fx.proposer_kp,
        GENESIS_TS_MS + 1_000,
        &fx.config,
    )
    .unwrap();
    assert_eq!(
        produce_block(
            &block1.header,
            &state1,
            vec![tx_nonce0],
            &fx.proposer_kp,
            GENESIS_TS_MS + 2_000,
            &fx.config,
        ),
        Err(CoreError::InvalidNonce {
            address: fx.alice_addr,
            expected: 1,
            actual: 0,
        })
    );

    // 2. Nonce gap (skipping nonce 0 -> submitting nonce 2) -> InvalidNonce
    let tx_gap = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        10 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        2,
        Vec::new(),
    );
    assert_eq!(
        produce_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            vec![tx_gap],
            &fx.proposer_kp,
            GENESIS_TS_MS + 1_000,
            &fx.config,
        ),
        Err(CoreError::InvalidNonce {
            address: fx.alice_addr,
            expected: 0,
            actual: 2,
        })
    );

    // 3. Zero amount -> ZeroAmount
    let tx_zero = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        0,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
    );
    assert_eq!(
        tx_zero.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::ZeroAmount)
    );

    // 4. Fee below min_tx_fee -> FeeTooLow
    let tx_low_fee = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        10 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE - 1,
        0,
        Vec::new(),
    );
    assert_eq!(
        tx_low_fee.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::FeeTooLow {
            actual: DEFAULT_MIN_TX_FEE - 1,
            min_required: DEFAULT_MIN_TX_FEE,
        })
    );

    // 5. amount + fee u64 overflow -> ArithmeticOverflow
    let tx_overflow = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        u64::MAX,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
    );
    assert_eq!(
        tx_overflow.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::ArithmeticOverflow)
    );

    // 6. Insufficient balance (amount == entire balance, plus fee exceeds balance) -> InsufficientBalance
    let alice_bal = fx.genesis_state.balance(&fx.alice_addr);
    let tx_overdraft = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        alice_bal,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
    );
    let mut state_copy = fx.genesis_state.clone();
    assert_eq!(
        state_copy.apply_transaction(&tx_overdraft, fx.config.chain_id, fx.config.min_tx_fee),
        Err(CoreError::InsufficientBalance {
            address: fx.alice_addr,
            balance: alice_bal,
            required: alice_bal + DEFAULT_MIN_TX_FEE,
        })
    );
    assert_eq!(state_copy, fx.genesis_state);

    // 7a. Double-spend within the same block (two distinct txs with same nonce 0) -> InvalidNonce, state unmutated
    let ds_same_nonce_a = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        1_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"spend-a".to_vec(),
    );
    let ds_same_nonce_b = fx.sign_transfer(
        &fx.alice_kp,
        fx.mallory_addr,
        1_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"spend-b".to_vec(),
    );
    let state_before = fx.genesis_state.clone();
    assert_eq!(
        produce_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            vec![ds_same_nonce_a, ds_same_nonce_b],
            &fx.proposer_kp,
            GENESIS_TS_MS + 1_000,
            &fx.config,
        ),
        Err(CoreError::InvalidNonce {
            address: fx.alice_addr,
            expected: 1,
            actual: 0,
        })
    );
    assert_eq!(fx.genesis_state, state_before);

    // 7b. Double-spend within the same block (sequential nonces 0 & 1 exceeding total balance) ->
    //     InsufficientBalance, leaving original state completely unmutated!
    let ds_bal_1 = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        6_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"first-60pct".to_vec(),
    );
    let ds_bal_2 = fx.sign_transfer(
        &fx.alice_kp,
        fx.mallory_addr,
        6_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"second-60pct".to_vec(),
    );
    let remaining_after_tx1 = alice_bal - 6_000 * BASE_UNITS_PER_ELV - DEFAULT_MIN_TX_FEE;
    assert_eq!(
        produce_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            vec![ds_bal_1.clone(), ds_bal_2.clone()],
            &fx.proposer_kp,
            GENESIS_TS_MS + 1_000,
            &fx.config,
        ),
        Err(CoreError::InsufficientBalance {
            address: fx.alice_addr,
            balance: remaining_after_tx1,
            required: 6_000 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE,
        })
    );
    // Also verify validate_and_apply_block rejects a maliciously signed block containing both txs
    let txs = vec![ds_bal_1, ds_bal_2];
    let mut bad_block_header = BlockHeader {
        version: PROTOCOL_VERSION_V1,
        chain_id: fx.config.chain_id,
        height: 1,
        timestamp_ms: GENESIS_TS_MS + 1_000,
        prev_hash: fx.genesis_block.header.hash().unwrap(),
        tx_merkle_root: compute_tx_merkle_root(&txs).unwrap(),
        state_root: fx.genesis_state.state_root(),
        proposer: fx.proposer_addr,
        tx_count: 2,
        total_fees: DEFAULT_MIN_TX_FEE * 2,
        proposer_alg: SignatureAlgorithm::MlDsa87,
        proposer_pubkey: Vec::new(),
        proposer_sig: Vec::new(),
    };
    bad_block_header.sign(&fx.proposer_kp).unwrap();
    let bad_block = Block {
        header: bad_block_header,
        transactions: txs,
    };
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_block,
            &fx.config,
        ),
        Err(CoreError::InsufficientBalance {
            address: fx.alice_addr,
            balance: remaining_after_tx1,
            required: 6_000 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE,
        })
    );
    assert_eq!(fx.genesis_state, state_before);
}

// ============================================================================
// 4. Self-Transfer & Supply Conservation
// ============================================================================

#[test]
fn self_transfer_charges_exact_fee_and_conserves_supply() {
    let fx = TestFixture::new();
    let alice_initial = fx.genesis_state.balance(&fx.alice_addr);
    let proposer_initial = fx.genesis_state.balance(&fx.proposer_addr);
    let self_amount = 750 * BASE_UNITS_PER_ELV;
    let fee = DEFAULT_MIN_TX_FEE * 3;

    // Case A: Alice sends ELV to herself in a block proposed by distinct proposer
    let self_tx = fx.sign_transfer(
        &fx.alice_kp,
        fx.alice_addr,
        self_amount,
        fee,
        0,
        b"self-transfer".to_vec(),
    );
    let (block1, state1) = produce_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        vec![self_tx],
        &fx.proposer_kp,
        GENESIS_TS_MS + 1_000,
        &fx.config,
    )
    .expect("self-transfer block 1");

    let validated1 = validate_and_apply_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        &block1,
        &fx.config,
    )
    .unwrap();
    assert_eq!(validated1, state1);

    // Alice loses ONLY exact fee (no inflation, no double debit); proposer gains exact fee
    assert_eq!(validated1.balance(&fx.alice_addr), alice_initial - fee);
    assert_eq!(validated1.balance(&fx.proposer_addr), proposer_initial + fee);
    assert_eq!(validated1.nonce(&fx.alice_addr), 1);
    assert_eq!(
        validated1.total_circulating_supply().unwrap(),
        fx.genesis_state.genesis_supply
    );
    assert_eq!(validated1.verify_supply_invariant(), Ok(()));

    // Case B: Alice sends ELV to herself AND proposes the block herself (net balance change = 0)
    let self_tx2 = fx.sign_transfer(
        &fx.alice_kp,
        fx.alice_addr,
        500 * BASE_UNITS_PER_ELV,
        fee,
        1,
        b"self-proposer-transfer".to_vec(),
    );
    let (block2, state2) = produce_block(
        &block1.header,
        &validated1,
        vec![self_tx2],
        &fx.alice_kp,
        GENESIS_TS_MS + 2_000,
        &fx.config,
    )
    .expect("self-proposer self-transfer block 2");

    let validated2 = validate_and_apply_block(&block1.header, &validated1, &block2, &fx.config)
        .unwrap();
    assert_eq!(validated2, state2);
    assert_eq!(validated2.balance(&fx.alice_addr), alice_initial - fee);
    assert_eq!(validated2.nonce(&fx.alice_addr), 2);
    assert_eq!(
        validated2.total_circulating_supply().unwrap(),
        fx.genesis_state.genesis_supply
    );
    assert_eq!(validated2.verify_supply_invariant(), Ok(()));
}

#[test]
fn genesis_supply_cap_and_allocation_invariants() {
    let fx = TestFixture::new();

    // Exact MAX_SUPPLY_ATOMIC (100,000,000 ELV) succeeds
    let exact_cap = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: fx.alice_addr,
                amount: MAX_SUPPLY_ATOMIC - 1,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: fx.bob_addr,
                amount: 1,
                label: "bob".into(),
            },
        ],
    };
    let (_blk, cap_state) = exact_cap.build_genesis().expect("exact 100M ELV cap allowed");
    assert_eq!(cap_state.total_circulating_supply().unwrap(), MAX_SUPPLY_ATOMIC);
    assert_eq!(cap_state.verify_supply_invariant(), Ok(()));

    // MAX_SUPPLY_ATOMIC + 1 atomic unit -> SupplyCapExceeded
    let over_cap = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: fx.alice_addr,
                amount: MAX_SUPPLY_ATOMIC,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: fx.bob_addr,
                amount: 1,
                label: "bob-over-cap".into(),
            },
        ],
    };
    assert_eq!(
        over_cap.build_genesis(),
        Err(CoreError::SupplyCapExceeded {
            attempted: MAX_SUPPLY_ATOMIC as u128 + 1,
            max_supply: MAX_SUPPLY_ATOMIC,
        })
    );

    // Duplicate genesis address -> InvalidGenesis
    let dup_addr = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: fx.alice_addr,
                amount: 100 * BASE_UNITS_PER_ELV,
                label: "alice-1".into(),
            },
            GenesisAllocation {
                address: fx.alice_addr,
                amount: 200 * BASE_UNITS_PER_ELV,
                label: "alice-2".into(),
            },
        ],
    };
    assert!(matches!(
        dup_addr.build_genesis(),
        Err(CoreError::InvalidGenesis(_))
    ));

    // Zero address in genesis allocation -> InvalidGenesis
    let zero_addr = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::ZERO,
            amount: 100 * BASE_UNITS_PER_ELV,
            label: "zero".into(),
        }],
    };
    assert!(matches!(
        zero_addr.build_genesis(),
        Err(CoreError::InvalidGenesis(_))
    ));

    // Zero amount allocation -> InvalidGenesis
    let zero_amount = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: fx.alice_addr,
            amount: 0,
            label: "empty".into(),
        }],
    };
    assert!(matches!(
        zero_amount.build_genesis(),
        Err(CoreError::InvalidGenesis(_))
    ));

    // Empty allocations list -> InvalidGenesis
    let empty_allocs = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: Vec::new(),
    };
    assert!(matches!(
        empty_allocs.build_genesis(),
        Err(CoreError::InvalidGenesis(_))
    ));
}

// ============================================================================
// 5. Block Validation Tampering Tests
// ============================================================================

#[test]
fn block_validation_tampering_matrix() {
    let fx = TestFixture::new();
    let tx = fx.sign_transfer(
        &fx.alice_kp,
        fx.bob_addr,
        50 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"block-tamper-base".to_vec(),
    );

    let (valid_block, expected_state) = produce_block(
        &fx.genesis_block.header,
        &fx.genesis_state,
        vec![tx.clone()],
        &fx.proposer_kp,
        GENESIS_TS_MS + 10_000,
        &fx.config,
    )
    .unwrap();

    // Baseline succeeds
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &valid_block,
            &fx.config,
        ),
        Ok(expected_state.clone())
    );

    // 1. Tampered state_root (re-signed by malicious proposer) -> StateRootMismatch
    let mut bad_state_root = valid_block.clone();
    let mut forged_sr = *bad_state_root.header.state_root.as_bytes();
    forged_sr[0] ^= 0xFF;
    bad_state_root.header.state_root = Hash384(forged_sr);
    bad_state_root.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_state_root,
            &fx.config,
        ),
        Err(CoreError::StateRootMismatch {
            header: Hash384(forged_sr),
            computed: expected_state.state_root(),
        })
    );

    // 2. Tampered tx_merkle_root (re-signed by malicious proposer) -> TxMerkleRootMismatch
    let mut bad_tx_root = valid_block.clone();
    let mut forged_tr = *bad_tx_root.header.tx_merkle_root.as_bytes();
    forged_tr[0] ^= 0xFF;
    bad_tx_root.header.tx_merkle_root = Hash384(forged_tr);
    bad_tx_root.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_tx_root,
            &fx.config,
        ),
        Err(CoreError::TxMerkleRootMismatch {
            header: Hash384(forged_tr),
            computed: valid_block.header.tx_merkle_root,
        })
    );

    // 3. Tampered total_fees (re-signed by malicious proposer) -> TotalFeesMismatch
    let mut bad_fees = valid_block.clone();
    bad_fees.header.total_fees = DEFAULT_MIN_TX_FEE + 1;
    bad_fees.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_fees,
            &fx.config,
        ),
        Err(CoreError::TotalFeesMismatch {
            header: DEFAULT_MIN_TX_FEE + 1,
            computed: DEFAULT_MIN_TX_FEE,
        })
    );

    // 4. Tampered proposer signature -> Crypto(VerificationFailed)
    let mut bad_sig = valid_block.clone();
    bad_sig.header.proposer_sig[0] ^= 0x01;
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_sig,
            &fx.config,
        ),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 4b. Unsigned header mutation (state_root changed without re-signing) -> Crypto(VerificationFailed)
    let mut unsigned_tamper = valid_block.clone();
    unsigned_tamper.header.state_root = Hash384::ZERO;
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &unsigned_tamper,
            &fx.config,
        ),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );

    // 4c. Proposer public key mismatch -> ProposerAddressMismatch
    let mut wrong_proposer_pk = valid_block.clone();
    wrong_proposer_pk.header.proposer_pubkey = fx.mallory_kp.public_key().as_bytes().to_vec();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &wrong_proposer_pk,
            &fx.config,
        ),
        Err(CoreError::ProposerAddressMismatch)
    );

    // 5. Timestamp regression -> TimestampRegression (both produce_block and validate_and_apply_block)
    assert_eq!(
        produce_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            vec![tx.clone()],
            &fx.proposer_kp,
            GENESIS_TS_MS - 1,
            &fx.config,
        ),
        Err(CoreError::TimestampRegression {
            parent: GENESIS_TS_MS,
            actual: GENESIS_TS_MS - 1,
        })
    );
    let mut regressed_ts = valid_block.clone();
    regressed_ts.header.timestamp_ms = GENESIS_TS_MS - 1;
    regressed_ts.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &regressed_ts,
            &fx.config,
        ),
        Err(CoreError::TimestampRegression {
            parent: GENESIS_TS_MS,
            actual: GENESIS_TS_MS - 1,
        })
    );

    // 6. Wrong height -> InvalidBlockHeight
    let mut bad_height = valid_block.clone();
    bad_height.header.height = 2;
    bad_height.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_height,
            &fx.config,
        ),
        Err(CoreError::InvalidBlockHeight {
            expected: 1,
            actual: 2,
        })
    );

    // 7. Wrong prev_hash -> InvalidPrevHash
    let mut bad_prev = valid_block.clone();
    let mut forged_prev = *bad_prev.header.prev_hash.as_bytes();
    forged_prev[47] ^= 0x01;
    bad_prev.header.prev_hash = Hash384(forged_prev);
    bad_prev.header.sign(&fx.proposer_kp).unwrap();
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_prev,
            &fx.config,
        ),
        Err(CoreError::InvalidPrevHash {
            expected: fx.genesis_block.header.hash().unwrap(),
            actual: Hash384(forged_prev),
        })
    );

    // 8. Duplicate identical transaction in one block -> DuplicateTransaction
    let dup_txid = tx.tx_id().unwrap();
    // 8a. Rejected during block production
    assert_eq!(
        produce_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            vec![tx.clone(), tx.clone()],
            &fx.proposer_kp,
            GENESIS_TS_MS + 10_000,
            &fx.config,
        ),
        Err(CoreError::DuplicateTransaction(dup_txid))
    );
    // 8b. Rejected during block validation even if maliciously signed with matching tx_count & merkle root
    let dup_txs = vec![tx.clone(), tx];
    let mut dup_header = valid_block.header.clone();
    dup_header.tx_count = 2;
    dup_header.total_fees = DEFAULT_MIN_TX_FEE * 2;
    dup_header.tx_merkle_root = compute_tx_merkle_root(&dup_txs).unwrap();
    dup_header.sign(&fx.proposer_kp).unwrap();
    let dup_block = Block {
        header: dup_header,
        transactions: dup_txs,
    };
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &dup_block,
            &fx.config,
        ),
        Err(CoreError::DuplicateTransaction(dup_txid))
    );

    // 9. tx_count header mismatch -> TxCountMismatch
    let mut bad_tx_count = valid_block.clone();
    bad_tx_count.header.tx_count = 2;
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_tx_count,
            &fx.config,
        ),
        Err(CoreError::TxCountMismatch {
            header: 2,
            actual: 1,
        })
    );

    // 10. Block chain_id mismatch -> ChainIdMismatch
    let mut bad_chain = valid_block.clone();
    bad_chain.header.chain_id = TESTNET_CHAIN_ID;
    assert_eq!(
        validate_and_apply_block(
            &fx.genesis_block.header,
            &fx.genesis_state,
            &bad_chain,
            &fx.config,
        ),
        Err(CoreError::ChainIdMismatch {
            expected: DEVNET_CHAIN_ID,
            actual: TESTNET_CHAIN_ID,
        })
    );
}
