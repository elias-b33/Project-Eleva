//! Zero-Mock Integration & Security Suite for:
//! - Deliverable 1: Consensus-Enforced On-Chain Vesting Locks (`vesting.rs`)
//! - Deliverable 2: Native Hybrid Quantum Vaults (`ML-DSA-87 + SLH-DSA-SHA2-256s`, `vault.rs`)
//! - Deliverable 3: Proof-of-Stake Staking, Delegation, Unbonding & Equivocation Slashing (`staking.rs`)

use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, ChainConfig, CoreError, DEFAULT_EQUIVOCATION_SLASH_BPS,
    DEFAULT_MIN_TX_FEE, DEFAULT_MIN_VALIDATOR_STAKE, DEFAULT_UNBONDING_BLOCKS, GenesisAllocation,
    GenesisConfig, HybridVault, HybridVaultWithdrawal, MAX_SUPPLY_ATOMIC, StakingConfig,
    Transaction, UnbondingEntry, UnsignedTransaction, UnsignedVaultWithdrawal, VestingSchedule,
    WorldState, produce_block, validate_and_apply_block, vault_primary_context,
    vault_secondary_context,
};
use eleva_crypto::{
    Address, CryptoError, Hash384, KeyPair, Network, SignatureAlgorithm, block_signing_context,
    tagged_hash, tx_signing_context, vote_signing_context,
};

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const TESTNET_CHAIN_ID: u64 = Network::Testnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

fn mldsa_kp(seed_byte: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32]).expect("ML-DSA-87 keygen")
}

fn slhdsa_kp(seed_byte: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::SlhDsaSha2_256s, &[seed_byte; 32])
        .expect("SLH-DSA-SHA2-256s keygen")
}

fn sign_transfer(
    chain_id: u64,
    sender_kp: &KeyPair,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
) -> Transaction {
    let sender = Address::from_public_key(sender_kp.public_key());
    let unsigned = UnsignedTransaction::new_transfer(
        chain_id,
        sender,
        recipient,
        amount,
        fee,
        nonce,
        Vec::new(),
        sender_kp.algorithm(),
    )
    .expect("valid unsigned transfer");
    unsigned
        .sign_deterministic(sender_kp)
        .expect("sign transfer")
}

// ============================================================================
// Deliverable 1: Consensus-Enforced On-Chain Vesting Locks
// ============================================================================

#[test]
fn vesting_schedule_validation_integer_math_and_canonical_codec() {
    let founder_kp = mldsa_kp(0x11);
    let founder = Address::from_public_key(founder_kp.public_key());

    // Invalid schedules rejected deterministically.
    assert!(matches!(
        VestingSchedule {
            beneficiary: Address::ZERO,
            total_locked: 1_000,
            start_height: 0,
            cliff_height: 10,
            end_height: 100,
        }
        .validate(),
        Err(CoreError::InvalidVestingSchedule(_))
    ));
    assert!(matches!(
        VestingSchedule {
            beneficiary: founder,
            total_locked: 0,
            start_height: 0,
            cliff_height: 10,
            end_height: 100,
        }
        .validate(),
        Err(CoreError::InvalidVestingSchedule(_))
    ));
    assert!(matches!(
        VestingSchedule {
            beneficiary: founder,
            total_locked: MAX_SUPPLY_ATOMIC + 1,
            start_height: 0,
            cliff_height: 10,
            end_height: 100,
        }
        .validate(),
        Err(CoreError::SupplyCapExceeded { .. })
    ));
    assert!(matches!(
        VestingSchedule {
            beneficiary: founder,
            total_locked: 1_000,
            start_height: 10,
            cliff_height: 10,
            end_height: 10,
        }
        .validate(),
        Err(CoreError::InvalidVestingSchedule(_))
    ));
    assert!(matches!(
        VestingSchedule {
            beneficiary: founder,
            total_locked: 1_000,
            start_height: 10,
            cliff_height: 9,
            end_height: 20,
        }
        .validate(),
        Err(CoreError::InvalidVestingSchedule(_))
    ));
    assert!(matches!(
        VestingSchedule {
            beneficiary: founder,
            total_locked: 1_000,
            start_height: 10,
            cliff_height: 21,
            end_height: 20,
        }
        .validate(),
        Err(CoreError::InvalidVestingSchedule(_))
    ));

    // Exact pure-integer floor math check (including non-divisible ratios & large u64 values).
    let schedule = VestingSchedule {
        beneficiary: founder,
        total_locked: 10_000 * BASE_UNITS_PER_ELV,
        start_height: 10,
        cliff_height: 20,
        end_height: 40, // duration = 30
    };
    schedule.validate().expect("valid schedule");

    assert_eq!(schedule.vested_amount(0), 0);
    assert_eq!(schedule.vested_amount(10), 0);
    assert_eq!(schedule.vested_amount(19), 0);
    assert_eq!(schedule.locked_amount(19), 10_000 * BASE_UNITS_PER_ELV);

    // At cliff height 20: elapsed = 10, duration = 30 -> floor(10^12 * 10 / 30) = 333_333_333_333
    let vested_20 = schedule.vested_amount(20);
    assert_eq!(vested_20, 333_333_333_333);
    assert_eq!(
        schedule.locked_amount(20),
        10_000 * BASE_UNITS_PER_ELV - 333_333_333_333
    );

    // At height 25: elapsed = 15, duration = 30 -> exact 50%
    assert_eq!(schedule.vested_amount(25), 5_000 * BASE_UNITS_PER_ELV);
    assert_eq!(schedule.locked_amount(25), 5_000 * BASE_UNITS_PER_ELV);

    // At and after end_height 40: 100% vested, 0 locked
    assert_eq!(schedule.vested_amount(40), 10_000 * BASE_UNITS_PER_ELV);
    assert_eq!(schedule.locked_amount(40), 0);
    assert_eq!(schedule.vested_amount(u64::MAX), 10_000 * BASE_UNITS_PER_ELV);
    assert_eq!(schedule.locked_amount(u64::MAX), 0);

    // CanonicalCodec roundtrip + strict trailing byte & truncation rejection.
    let encoded = schedule.encode_canonical().expect("encode schedule");
    let decoded = VestingSchedule::decode_canonical(&encoded).expect("decode schedule");
    assert_eq!(decoded, schedule);

    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    assert_eq!(
        VestingSchedule::decode_canonical(&with_trailing),
        Err(CoreError::TrailingBytes(1))
    );
    assert!(matches!(
        VestingSchedule::decode_canonical(&encoded[..encoded.len() - 1]),
        Err(CoreError::UnexpectedEof(_))
    ));
}

#[test]
fn vesting_anti_rugpull_enforced_across_real_blocks_and_heights() {
    let founder_kp = mldsa_kp(0x21);
    let recipient_kp = mldsa_kp(0x22);
    let proposer_kp = mldsa_kp(0x23);

    let founder = Address::from_public_key(founder_kp.public_key());
    let recipient = Address::from_public_key(recipient_kp.public_key());
    let proposer = Address::from_public_key(proposer_kp.public_key());

    let locked_total = 60_000 * BASE_UNITS_PER_ELV;
    let initial_unlocked = 100 * BASE_UNITS_PER_ELV;
    let founder_initial = locked_total + initial_unlocked;

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: founder,
                amount: founder_initial,
                label: "founder".into(),
            },
            GenesisAllocation {
                address: proposer,
                amount: 1_000 * BASE_UNITS_PER_ELV,
                label: "proposer".into(),
            },
        ],
    };
    let (mut tip_block, mut state) = genesis_cfg.build_genesis().expect("build genesis");
    let config = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let root_before_vesting = state.state_root();

    // Registering a schedule larger than balance fails.
    assert!(matches!(
        state.register_vesting_schedule(VestingSchedule {
            beneficiary: founder,
            total_locked: founder_initial + 1,
            start_height: 0,
            cliff_height: 3,
            end_height: 6,
        }),
        Err(CoreError::InsufficientBalance { .. })
    ));

    // Register real vesting lock: 60,000 ELV locked, start=0, cliff=3, end=6.
    let schedule = VestingSchedule {
        beneficiary: founder,
        total_locked: locked_total,
        start_height: 0,
        cliff_height: 3,
        end_height: 6,
    };
    state
        .register_vesting_schedule(schedule)
        .expect("register vesting schedule");
    assert_ne!(
        state.state_root(),
        root_before_vesting,
        "state_root must commit active vesting schedules"
    );

    // Duplicate registration rejected.
    assert_eq!(
        state.register_vesting_schedule(schedule),
        Err(CoreError::DuplicateVestingSchedule(founder))
    );

    // Update genesis header state_root to match post-vesting initial state (height 0).
    tip_block.header.state_root = state.state_root();

    // --- Height 1 (before cliff = 3): only 100 ELV spendable ---
    assert_eq!(state.spendable_balance(&founder, 1), initial_unlocked);
    // Attempt to spend even 1 atomic unit above unlocked amount -> REJECTED!
    let over_by_one_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        initial_unlocked - DEFAULT_MIN_TX_FEE + 1,
        DEFAULT_MIN_TX_FEE,
        0,
    );
    let err = produce_block(
        &tip_block.header,
        &state,
        vec![over_by_one_tx.clone()],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &config,
    )
    .expect_err("must reject 1 atomic unit over unlocked amount before cliff");
    assert_eq!(
        err,
        CoreError::VestingLocked {
            address: founder,
            available: initial_unlocked,
            locked: locked_total,
            required: initial_unlocked + 1,
        }
    );
    // Direct state check also rejects and leaves state unchanged.
    let snapshot = state.clone();
    assert_eq!(
        state.apply_transaction_at_height(&over_by_one_tx, 1, DEVNET_CHAIN_ID, DEFAULT_MIN_TX_FEE),
        Err(CoreError::VestingLocked {
            address: founder,
            available: initial_unlocked,
            locked: locked_total,
            required: initial_unlocked + 1,
        })
    );
    assert_eq!(state, snapshot);

    // Exact spend of unlocked 100 ELV succeeds in real Block #1!
    let exact_unlocked_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        initial_unlocked - DEFAULT_MIN_TX_FEE,
        DEFAULT_MIN_TX_FEE,
        0,
    );
    let (blk1, state1) = produce_block(
        &tip_block.header,
        &state,
        vec![exact_unlocked_tx],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &config,
    )
    .expect("exact unlocked spend must succeed at height 1");
    let validated1 = validate_and_apply_block(&tip_block.header, &state, &blk1, &config)
        .expect("block 1 validates");
    assert_eq!(validated1, state1);
    validated1.verify_supply_invariant().expect("supply conserved");
    tip_block = blk1;
    state = state1;

    // --- Height 2 (still before cliff = 3): balance == 60,000 ELV, spendable == 0 ---
    assert_eq!(state.balance(&founder), locked_total);
    assert_eq!(state.spendable_balance(&founder, 2), 0);
    let tiny_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        1,
        DEFAULT_MIN_TX_FEE,
        1,
    );
    assert_eq!(
        produce_block(
            &tip_block.header,
            &state,
            vec![tiny_tx],
            &proposer_kp,
            GENESIS_TS_MS + 2_000,
            &config,
        )
        .unwrap_err(),
        CoreError::VestingLocked {
            address: founder,
            available: 0,
            locked: locked_total,
            required: 1 + DEFAULT_MIN_TX_FEE,
        }
    );
    // Produce empty Block #2 to advance chain height to 2.
    let (blk2, state2) = produce_block(
        &tip_block.header,
        &state,
        vec![],
        &proposer_kp,
        GENESIS_TS_MS + 2_000,
        &config,
    )
    .expect("empty block 2");
    let validated2 = validate_and_apply_block(&tip_block.header, &state, &blk2, &config)
        .expect("block 2 validates");
    assert_eq!(validated2, state2);
    tip_block = blk2;
    state = state2;

    // --- Height 3 (exact cliff): 50% vested = 30,000 ELV spendable, 30,000 ELV locked ---
    let vested_h3 = 30_000 * BASE_UNITS_PER_ELV;
    assert_eq!(state.spendable_balance(&founder, 3), vested_h3);

    // 1 atomic unit over vested cliff amount -> REJECTED!
    let over_cliff_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        vested_h3 - DEFAULT_MIN_TX_FEE + 1,
        DEFAULT_MIN_TX_FEE,
        1,
    );
    assert_eq!(
        produce_block(
            &tip_block.header,
            &state,
            vec![over_cliff_tx],
            &proposer_kp,
            GENESIS_TS_MS + 3_000,
            &config,
        )
        .unwrap_err(),
        CoreError::VestingLocked {
            address: founder,
            available: vested_h3,
            locked: locked_total - vested_h3,
            required: vested_h3 + 1,
        }
    );

    // Exact vested cliff spend succeeds in Block #3!
    let exact_cliff_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        vested_h3 - DEFAULT_MIN_TX_FEE,
        DEFAULT_MIN_TX_FEE,
        1,
    );
    let (blk3, state3) = produce_block(
        &tip_block.header,
        &state,
        vec![exact_cliff_tx],
        &proposer_kp,
        GENESIS_TS_MS + 3_000,
        &config,
    )
    .expect("cliff spend succeeds at height 3");
    let validated3 = validate_and_apply_block(&tip_block.header, &state, &blk3, &config)
        .expect("block 3 validates");
    assert_eq!(validated3, state3);
    validated3.verify_supply_invariant().expect("supply conserved");
    tip_block = blk3;
    state = state3;

    // --- Height 4 (mid-vesting: 4/6 = 40,000 ELV vested total, 20,000 ELV locked) ---
    // Founder already spent 30,000 ELV at height 3 -> balance = 30,000 ELV -> 10,000 ELV newly spendable.
    let spendable_h4 = 10_000 * BASE_UNITS_PER_ELV;
    assert_eq!(state.spendable_balance(&founder, 4), spendable_h4);

    let over_mid_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        spendable_h4 - DEFAULT_MIN_TX_FEE + 1,
        DEFAULT_MIN_TX_FEE,
        2,
    );
    assert!(matches!(
        produce_block(
            &tip_block.header,
            &state,
            vec![over_mid_tx],
            &proposer_kp,
            GENESIS_TS_MS + 4_000,
            &config,
        ),
        Err(CoreError::VestingLocked { .. })
    ));

    let exact_mid_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        spendable_h4 - DEFAULT_MIN_TX_FEE,
        DEFAULT_MIN_TX_FEE,
        2,
    );
    let (blk4, state4) = produce_block(
        &tip_block.header,
        &state,
        vec![exact_mid_tx],
        &proposer_kp,
        GENESIS_TS_MS + 4_000,
        &config,
    )
    .expect("mid-vesting spend succeeds at height 4");
    let validated4 = validate_and_apply_block(&tip_block.header, &state, &blk4, &config)
        .expect("block 4 validates");
    assert_eq!(validated4, state4);
    tip_block = blk4;
    state = state4;

    // Advance height 5 (empty), then height 6 (end_height): 100% unlocked!
    let (blk5, state5) = produce_block(
        &tip_block.header,
        &state,
        vec![],
        &proposer_kp,
        GENESIS_TS_MS + 5_000,
        &config,
    )
    .expect("empty block 5");
    let validated5 = validate_and_apply_block(&tip_block.header, &state, &blk5, &config)
        .expect("block 5 validates");
    assert_eq!(validated5, state5);
    tip_block = blk5;
    state = state5;

    let remaining_h6 = state.balance(&founder);
    assert_eq!(remaining_h6, 20_000 * BASE_UNITS_PER_ELV);
    assert_eq!(state.locked_balance(&founder, 6), 0);
    assert_eq!(state.spendable_balance(&founder, 6), remaining_h6);

    let full_drain_tx = sign_transfer(
        DEVNET_CHAIN_ID,
        &founder_kp,
        recipient,
        remaining_h6 - DEFAULT_MIN_TX_FEE,
        DEFAULT_MIN_TX_FEE,
        3,
    );
    let (blk6, state6) = produce_block(
        &tip_block.header,
        &state,
        vec![full_drain_tx],
        &proposer_kp,
        GENESIS_TS_MS + 6_000,
        &config,
    )
    .expect("100% spendable at end_height = 6");
    let validated6 = validate_and_apply_block(&tip_block.header, &state, &blk6, &config)
        .expect("block 6 validates");
    assert_eq!(validated6, state6);
    assert_eq!(state6.balance(&founder), 0);
    state6.verify_supply_invariant().expect("supply conserved");
}

// ============================================================================
// Deliverable 2: Native Hybrid Quantum Vaults (ML-DSA-87 + SLH-DSA-SHA2-256s)
// ============================================================================

#[test]
fn hybrid_quantum_vault_dual_mldsa_slhdsa_timelock_forgery_replay_and_codec() {
    // Verify domain-separated FIPS 204/205 vault contexts are distinct & exact lengths.
    let p_ctx = vault_primary_context(DEVNET_CHAIN_ID);
    let s_ctx = vault_secondary_context(DEVNET_CHAIN_ID);
    assert_eq!(p_ctx.len(), 26);
    assert_eq!(s_ctx.len(), 27);
    assert_ne!(p_ctx.as_slice(), s_ctx.as_slice());
    assert_ne!(p_ctx.as_slice(), tx_signing_context(DEVNET_CHAIN_ID).as_slice());
    assert_ne!(
        p_ctx.as_slice(),
        block_signing_context(DEVNET_CHAIN_ID).as_slice()
    );
    assert_ne!(
        s_ctx.as_slice(),
        vote_signing_context(DEVNET_CHAIN_ID).as_slice()
    );

    // Real NIST FIPS 204 ML-DSA-87 primary + real NIST FIPS 205 SLH-DSA-SHA2-256s secondary!
    let creator_kp = mldsa_kp(0x31);
    let primary_mldsa_kp = mldsa_kp(0x32);
    let secondary_slhdsa_kp = slhdsa_kp(0x33);
    let attacker_mldsa_kp = mldsa_kp(0x34);
    let attacker_slhdsa_kp = slhdsa_kp(0x35);
    let recipient_kp = mldsa_kp(0x36);
    let fee_recip_kp = mldsa_kp(0x37);

    let creator = Address::from_public_key(creator_kp.public_key());
    let primary_addr = Address::from_public_key(primary_mldsa_kp.public_key());
    let secondary_addr = Address::from_public_key(secondary_slhdsa_kp.public_key());
    let recipient = Address::from_public_key(recipient_kp.public_key());
    let fee_recipient = Address::from_public_key(fee_recip_kp.public_key());

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: creator,
            amount: 100_000 * BASE_UNITS_PER_ELV,
            label: "vault-creator".into(),
        }],
    };
    let (_genesis_blk, mut state) = genesis_cfg.build_genesis().expect("build genesis");

    // Wrong algorithm pairings rejected on creation.
    assert!(matches!(
        state.create_hybrid_vault(
            creator,
            secondary_addr, // SLH-DSA in primary slot -> invalid!
            secondary_addr,
            1_000 * BASE_UNITS_PER_ELV,
            5,
            0,
        ),
        Err(CoreError::InvalidVaultAlgorithm {
            role: "primary",
            ..
        })
    ));
    assert!(matches!(
        state.create_hybrid_vault(
            creator,
            primary_addr,
            primary_addr, // ML-DSA-87 in secondary slot -> invalid!
            1_000 * BASE_UNITS_PER_ELV,
            5,
            0,
        ),
        Err(CoreError::InvalidVaultAlgorithm {
            role: "secondary",
            ..
        })
    ));

    // Vesting lock also protects against draining locked coins into a vault!
    state
        .register_vesting_schedule(VestingSchedule {
            beneficiary: creator,
            total_locked: 40_000 * BASE_UNITS_PER_ELV,
            start_height: 0,
            cliff_height: 10,
            end_height: 20,
        })
        .expect("register vesting lock");
    assert!(matches!(
        state.create_hybrid_vault(
            creator,
            primary_addr,
            secondary_addr,
            60_000 * BASE_UNITS_PER_ELV + 1,
            5,
            0,
        ),
        Err(CoreError::VestingLocked { .. })
    ));

    // Create Hybrid Quantum Vault with 50,000 ELV deposit & timelock unlock_height = 5.
    let deposit = 50_000 * BASE_UNITS_PER_ELV;
    let root_before_vault = state.state_root();
    let vault_id = state
        .create_hybrid_vault(creator, primary_addr, secondary_addr, deposit, 5, 0)
        .expect("create hybrid quantum vault");
    assert_eq!(
        vault_id,
        HybridVault::derive_id(&primary_addr, &secondary_addr, 0)
    );
    assert_ne!(state.state_root(), root_before_vault);
    assert_eq!(state.balance(&creator), 50_000 * BASE_UNITS_PER_ELV);
    state
        .verify_supply_invariant()
        .expect("supply conserved after vault deposit");

    // CanonicalCodec roundtrip for HybridVault.
    let vault = state.hybrid_vaults.get(&vault_id).expect("vault stored");
    let vault_bytes = vault.encode_canonical().expect("encode vault");
    assert_eq!(
        HybridVault::decode_canonical(&vault_bytes).expect("decode vault"),
        *vault
    );

    // Build and dual-sign valid withdrawal for 10,000 ELV + DEFAULT_MIN_TX_FEE (nonce 0).
    let withdraw_amount = 10_000 * BASE_UNITS_PER_ELV;
    let unsigned = UnsignedVaultWithdrawal::new(
        DEVNET_CHAIN_ID,
        vault_id,
        recipient,
        withdraw_amount,
        DEFAULT_MIN_TX_FEE,
        0,
        b"quantum-vault-payout".to_vec(),
    )
    .expect("valid unsigned withdrawal");
    let withdrawal =
        HybridVaultWithdrawal::sign_dual(unsigned, &primary_mldsa_kp, &secondary_slhdsa_kp)
            .expect("dual sign with ML-DSA-87 + SLH-DSA-SHA2-256s");

    // CanonicalCodec roundtrip + strict trailing byte rejection for HybridVaultWithdrawal.
    let wd_bytes = withdrawal.encode_canonical().expect("encode withdrawal");
    let wd_decoded =
        HybridVaultWithdrawal::decode_canonical(&wd_bytes).expect("decode withdrawal");
    assert_eq!(wd_decoded, withdrawal);
    let mut wd_trailing = wd_bytes.clone();
    wd_trailing.push(0xAA);
    assert_eq!(
        HybridVaultWithdrawal::decode_canonical(&wd_trailing),
        Err(CoreError::TrailingBytes(1))
    );

    // 1) Attempt withdrawal BEFORE timelock (height 4 < unlock_height 5) -> VaultTimelocked!
    let state_before_attempts = state.clone();
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &withdrawal,
            4,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::VaultTimelocked {
            vault_id,
            current_height: 4,
            unlock_height: 5,
        })
    );
    assert_eq!(state, state_before_attempts);

    // 2) Valid ML-DSA-87 sig + bit-flipped SLH-DSA sig -> REJECTED!
    let mut bad_slh_wd = withdrawal.clone();
    bad_slh_wd.secondary_signature[0] ^= 0x01;
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &bad_slh_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );
    assert_eq!(state, state_before_attempts);

    // 3) Valid SLH-DSA sig + bit-flipped ML-DSA-87 sig -> REJECTED!
    let mut bad_mldsa_wd = withdrawal.clone();
    bad_mldsa_wd.primary_signature[0] ^= 0x01;
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &bad_mldsa_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::Crypto(CryptoError::VerificationFailed))
    );
    assert_eq!(state, state_before_attempts);

    // 4) Wrong primary key or wrong secondary key -> address mismatch!
    let wrong_primary_wd = HybridVaultWithdrawal::sign_dual(
        UnsignedVaultWithdrawal::new(
            DEVNET_CHAIN_ID,
            vault_id,
            recipient,
            withdraw_amount,
            DEFAULT_MIN_TX_FEE,
            0,
            vec![],
        )
        .unwrap(),
        &attacker_mldsa_kp,
        &secondary_slhdsa_kp,
    )
    .unwrap();
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &wrong_primary_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::VaultPrimaryAddressMismatch)
    );

    let wrong_secondary_wd = HybridVaultWithdrawal::sign_dual(
        UnsignedVaultWithdrawal::new(
            DEVNET_CHAIN_ID,
            vault_id,
            recipient,
            withdraw_amount,
            DEFAULT_MIN_TX_FEE,
            0,
            vec![],
        )
        .unwrap(),
        &primary_mldsa_kp,
        &attacker_slhdsa_kp,
    )
    .unwrap();
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &wrong_secondary_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::VaultSecondaryAddressMismatch)
    );

    // 5) Wrong chain_id -> REJECTED!
    let wrong_chain_wd = HybridVaultWithdrawal::sign_dual(
        UnsignedVaultWithdrawal::new(
            TESTNET_CHAIN_ID,
            vault_id,
            recipient,
            withdraw_amount,
            DEFAULT_MIN_TX_FEE,
            0,
            vec![],
        )
        .unwrap(),
        &primary_mldsa_kp,
        &secondary_slhdsa_kp,
    )
    .unwrap();
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &wrong_chain_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::ChainIdMismatch {
            expected: DEVNET_CHAIN_ID,
            actual: TESTNET_CHAIN_ID,
        })
    );

    // 6) Wrong nonce (nonce=1 when vault expects 0) -> REJECTED!
    let wrong_nonce_wd = HybridVaultWithdrawal::sign_dual(
        UnsignedVaultWithdrawal::new(
            DEVNET_CHAIN_ID,
            vault_id,
            recipient,
            withdraw_amount,
            DEFAULT_MIN_TX_FEE,
            1,
            vec![],
        )
        .unwrap(),
        &primary_mldsa_kp,
        &secondary_slhdsa_kp,
    )
    .unwrap();
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &wrong_nonce_wd,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::InvalidVaultNonce {
            vault_id,
            expected: 0,
            actual: 1,
        })
    );

    // 7) Valid dual-signed (ML-DSA-87 + SLH-DSA-SHA2-256s) withdrawal at height 5 -> SUCCEEDS!
    let root_before_wd = state.state_root();
    state
        .execute_hybrid_vault_withdrawal(
            &withdrawal,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        )
        .expect("valid dual-signed withdrawal at unlock height must succeed");

    let updated_vault = state.hybrid_vaults.get(&vault_id).expect("vault exists");
    assert_eq!(
        updated_vault.balance,
        deposit - withdraw_amount - DEFAULT_MIN_TX_FEE
    );
    assert_eq!(updated_vault.nonce, 1);
    assert_eq!(state.balance(&recipient), withdraw_amount);
    assert_eq!(state.balance(&fee_recipient), DEFAULT_MIN_TX_FEE);
    assert_ne!(state.state_root(), root_before_wd);
    state
        .verify_supply_invariant()
        .expect("supply strictly conserved after vault withdrawal");

    // 8) Replaying the exact same withdrawal -> REJECTED (nonce mismatch)!
    assert_eq!(
        state.execute_hybrid_vault_withdrawal(
            &withdrawal,
            5,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        ),
        Err(CoreError::InvalidVaultNonce {
            vault_id,
            expected: 1,
            actual: 0,
        })
    );

    // 9) Withdrawal where recipient == fee_recipient credits both amount and fee atomically!
    let self_fee_wd = HybridVaultWithdrawal::sign_dual(
        UnsignedVaultWithdrawal::new(
            DEVNET_CHAIN_ID,
            vault_id,
            fee_recipient,
            500 * BASE_UNITS_PER_ELV,
            DEFAULT_MIN_TX_FEE,
            1,
            vec![],
        )
        .unwrap(),
        &primary_mldsa_kp,
        &secondary_slhdsa_kp,
    )
    .unwrap();
    let fee_recip_before = state.balance(&fee_recipient);
    state
        .execute_hybrid_vault_withdrawal(
            &self_fee_wd,
            6,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            fee_recipient,
        )
        .expect("withdrawal with recipient == fee_recipient succeeds");
    assert_eq!(
        state.balance(&fee_recipient),
        fee_recip_before + 500 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE
    );
    state
        .verify_supply_invariant()
        .expect("supply conserved when recipient == fee_recipient");
}

// ============================================================================
// Deliverable 3: Proof-of-Stake Staking, Delegation, Unbonding & Slashing
// ============================================================================

#[test]
fn pos_staking_delegation_unbonding_and_automated_equivocation_slashing() {
    // Verify default staking config & validation bounds.
    let default_cfg = StakingConfig::default();
    assert_eq!(default_cfg.min_validator_stake, DEFAULT_MIN_VALIDATOR_STAKE);
    assert_eq!(default_cfg.unbonding_blocks, DEFAULT_UNBONDING_BLOCKS);
    assert_eq!(
        default_cfg.equivocation_slash_bps,
        DEFAULT_EQUIVOCATION_SLASH_BPS
    );
    default_cfg.validate().expect("default config valid");
    assert!(matches!(
        StakingConfig {
            equivocation_slash_bps: 10_001,
            ..default_cfg
        }
        .validate(),
        Err(CoreError::InvalidStakingConfig(_))
    ));

    let val_kp = mldsa_kp(0x41);
    let del_kp = mldsa_kp(0x42);
    let other_kp = mldsa_kp(0x43);

    let val_addr = Address::from_public_key(val_kp.public_key());
    let del_addr = Address::from_public_key(del_kp.public_key());

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: val_addr,
                amount: 100_000 * BASE_UNITS_PER_ELV,
                label: "validator-1".into(),
            },
            GenesisAllocation {
                address: del_addr,
                amount: 50_000 * BASE_UNITS_PER_ELV,
                label: "delegator-1".into(),
            },
        ],
    };
    let (_genesis_blk, mut state) = genesis_cfg.build_genesis().expect("build genesis");

    // Mismatched validator pubkey rejected.
    assert_eq!(
        state.stake_as_validator(val_addr, other_kp.public_key(), 50_000 * BASE_UNITS_PER_ELV, 1),
        Err(CoreError::ValidatorAddressMismatch)
    );

    // 1) Validator stakes 50,000 ELV, Delegator delegates 25,000 ELV.
    let root_initial = state.state_root();
    state
        .stake_as_validator(val_addr, val_kp.public_key(), 50_000 * BASE_UNITS_PER_ELV, 1)
        .expect("validator self-stake");
    state
        .delegate_stake(del_addr, val_addr, 25_000 * BASE_UNITS_PER_ELV, 1)
        .expect("delegator stake");
    assert_ne!(state.state_root(), root_initial);
    state
        .verify_supply_invariant()
        .expect("supply conserved after staking + delegation");

    // Validator appears in active_pos_validators() with 75,000 voting power!
    let active = state.active_pos_validators();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].0, val_addr);
    assert_eq!(active[0].1, val_kp.public_key().as_bytes());
    assert_eq!(active[0].2, 75_000);

    // 2) Delegator unstakes 10,000 ELV at height 10 -> locked until height 110 (10 + 100).
    let release_height = state
        .begin_unstake(del_addr, val_addr, 10_000 * BASE_UNITS_PER_ELV, 10)
        .expect("begin unstake");
    assert_eq!(release_height, 10 + DEFAULT_UNBONDING_BLOCKS);
    assert_eq!(state.active_pos_validators()[0].2, 65_000);
    state
        .verify_supply_invariant()
        .expect("supply conserved during unbonding");

    // UnbondingEntry CanonicalCodec roundtrip check.
    let entry_bytes = state.staking.unbondings[0]
        .encode_canonical()
        .expect("encode unbonding");
    assert_eq!(
        UnbondingEntry::decode_canonical(&entry_bytes).expect("decode unbonding"),
        state.staking.unbondings[0]
    );

    // Claiming early at height 109 releases 0.
    let del_liquid_before_claim = state.balance(&del_addr);
    assert_eq!(state.claim_matured_unbondings(109).expect("early claim"), 0);
    assert_eq!(state.balance(&del_addr), del_liquid_before_claim);

    // Claiming at exact release height 110 restores exact 10,000 ELV!
    let released = state
        .claim_matured_unbondings(110)
        .expect("matured claim");
    assert_eq!(released, 10_000 * BASE_UNITS_PER_ELV);
    assert_eq!(
        state.balance(&del_addr),
        del_liquid_before_claim + 10_000 * BASE_UNITS_PER_ELV
    );
    assert!(state.staking.unbondings.is_empty());
    state
        .verify_supply_invariant()
        .expect("supply conserved after claiming unbonding");

    // 3) Delegator begins a second unbonding of 5,000 ELV at height 120 (release_height = 220),
    //    then validator commits Byzantine equivocation BEFORE release!
    //    Active bonded exposure: self=50,000 ELV, delegated=10,000 ELV, pending unbonding=5,000 ELV.
    let second_release = state
        .begin_unstake(del_addr, val_addr, 5_000 * BASE_UNITS_PER_ELV, 120)
        .expect("second unstake");
    assert_eq!(second_release, 220);

    let evidence_hash = tagged_hash("EQUIVOCATION_TEST", b"double-sign-height-125-round-0");
    let root_before_slash = state.state_root();
    let slashed = state
        .slash_validator_equivocation(val_addr, evidence_hash)
        .expect("automated equivocation slashing");

    // 20% (2,000 bps) across:
    // - self_stake (50,000 ELV) -> 10,000 ELV slashed (40,000 remaining)
    // - delegator bonded (10,000 ELV) -> 2,000 ELV slashed (8,000 remaining)
    // - pending unbonding (5,000 ELV) -> 1,000 ELV slashed (4,000 remaining)
    // Total exact slashed = 13,000 ELV!
    let expected_slashed = 13_000 * BASE_UNITS_PER_ELV;
    assert_eq!(slashed, expected_slashed);
    assert_ne!(state.state_root(), root_before_slash);

    let v = state
        .staking
        .validators
        .get(&val_addr)
        .expect("validator record kept");
    assert!(v.jailed, "Byzantine validator must be permanently jailed");
    assert_eq!(v.self_stake, 40_000 * BASE_UNITS_PER_ELV);
    assert_eq!(v.delegated_stake, 8_000 * BASE_UNITS_PER_ELV);
    assert_eq!(
        v.delegators.get(&del_addr).copied(),
        Some(8_000 * BASE_UNITS_PER_ELV)
    );
    assert_eq!(v.slashed_total, expected_slashed);
    assert_eq!(state.staking.unbondings.len(), 1);
    assert_eq!(state.staking.unbondings[0].amount, 4_000 * BASE_UNITS_PER_ELV);
    assert_eq!(state.total_burned, expected_slashed);

    // Permanently jailed validator removed from active PoS set immediately!
    assert!(state.active_pos_validators().is_empty());

    // Exact monetary conservation invariant holds to the single atomic unit!
    state
        .verify_supply_invariant()
        .expect("supply conserved to exact atomic unit after slashing");
    assert_eq!(
        state.total_circulating_supply().unwrap() + state.total_burned,
        state.genesis_supply
    );

    // Duplicate evidence hash strictly rejected (no double-slashing!).
    assert_eq!(
        state.slash_validator_equivocation(val_addr, evidence_hash),
        Err(CoreError::DuplicateEquivocationEvidence(evidence_hash))
    );
    assert_eq!(state.total_burned, expected_slashed);

    // Jailed validator cannot accept new delegations or self-stake.
    assert_eq!(
        state.delegate_stake(del_addr, val_addr, BASE_UNITS_PER_ELV, 130),
        Err(CoreError::ValidatorJailed(val_addr))
    );
    assert_eq!(
        state.stake_as_validator(val_addr, val_kp.public_key(), BASE_UNITS_PER_ELV, 130),
        Err(CoreError::ValidatorJailed(val_addr))
    );

    // When the unbonding matures at height 220, delegator only receives the post-slash 4,000 ELV!
    let del_bal_before = state.balance(&del_addr);
    let post_slash_released = state
        .claim_matured_unbondings(220)
        .expect("claim slashed unbonding");
    assert_eq!(post_slash_released, 4_000 * BASE_UNITS_PER_ELV);
    assert_eq!(
        state.balance(&del_addr),
        del_bal_before + 4_000 * BASE_UNITS_PER_ELV
    );
    state
        .verify_supply_invariant()
        .expect("supply conserved after claiming slashed unbonding");
}

#[test]
fn pos_slashing_preserves_exact_atomic_conservation_with_integer_floor_rounding_and_vesting() {
    let val_kp = mldsa_kp(0x51);
    let del_a_kp = mldsa_kp(0x52);
    let del_b_kp = mldsa_kp(0x53);

    let val_addr = Address::from_public_key(val_kp.public_key());
    let del_a = Address::from_public_key(del_a_kp.public_key());
    let del_b = Address::from_public_key(del_b_kp.public_key());

    let total_genesis = 30_000 * BASE_UNITS_PER_ELV;
    let mut state = WorldState::new(total_genesis).expect("world state");
    state.accounts.insert(
        val_addr,
        eleva_core::AccountState {
            balance: 20_000 * BASE_UNITS_PER_ELV,
            nonce: 0,
        },
    );
    state.accounts.insert(
        del_a,
        eleva_core::AccountState {
            balance: 5_000 * BASE_UNITS_PER_ELV,
            nonce: 0,
        },
    );
    state.accounts.insert(
        del_b,
        eleva_core::AccountState {
            balance: 5_000 * BASE_UNITS_PER_ELV,
            nonce: 0,
        },
    );

    // Vesting lock prevents validator from staking locked coins.
    state
        .register_vesting_schedule(VestingSchedule {
            beneficiary: val_addr,
            total_locked: 10_000 * BASE_UNITS_PER_ELV,
            start_height: 0,
            cliff_height: 50,
            end_height: 100,
        })
        .expect("vesting lock");
    assert!(matches!(
        state.stake_as_validator(val_addr, val_kp.public_key(), 10_000 * BASE_UNITS_PER_ELV + 1, 1),
        Err(CoreError::VestingLocked { .. })
    ));

    // Stake odd atomic amounts that do not divide evenly by 10,000 bps (1003 atomic units each).
    state
        .stake_as_validator(val_addr, val_kp.public_key(), 10_000 * BASE_UNITS_PER_ELV, 1)
        .expect("validator stake");
    state
        .delegate_stake(del_a, val_addr, 1_003, 1)
        .expect("del A odd stake");
    state
        .delegate_stake(del_b, val_addr, 1_003, 1)
        .expect("del B odd stake");

    // Validator also unstakes an odd amount (777 atomic units).
    state
        .begin_unstake(val_addr, val_addr, 777, 2)
        .expect("validator unstake odd amount");

    let evidence = Hash384([0xABu8; 48]);
    let slashed = state
        .slash_validator_equivocation(val_addr, evidence)
        .expect("slash with non-divisible integer floor rounding");

    // Verify exact individual floor slashes:
    // self_stake = 1_000_000_000_000 - 777 = 999_999_999_223 -> floor(* 2000 / 10000) = 199_999_999_844
    // del_a = 1_003 -> floor(200.6) = 200
    // del_b = 1_003 -> floor(200.6) = 200
    // unbonding = 777 -> floor(155.4) = 155
    let expected_self_slash = ((10_000 * BASE_UNITS_PER_ELV - 777) as u128 * 2_000 / 10_000) as u64;
    assert_eq!(slashed, expected_self_slash + 200 + 200 + 155);
    assert_eq!(state.total_burned, slashed);
    state
        .verify_supply_invariant()
        .expect("exact atomic supply invariant holds even with floor rounding");
}
