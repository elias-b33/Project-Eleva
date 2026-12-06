//! Zero-mock real-disk integration tests for extended ACID persistence (Vesting Schedules,
//! Hybrid Quantum Vaults, PoS Staking/Delegation/Unbonding/Slashing, BFT Quorum Certificates)
//! and cryptographically self-verifying fast-sync State Snapshots.

use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation,
    GenesisConfig, HybridVault, HybridVaultWithdrawal, StakingConfig, UnsignedTransaction,
    UnsignedVaultWithdrawal, VestingSchedule, WorldState, produce_block,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm, tagged_hash};
use eleva_storage::{
    HYBRID_VAULTS, LedgerStore, RedbLedgerStore, STAKING_EVIDENCE, STAKING_UNBONDINGS,
    STAKING_VALIDATORS, StateSnapshot, StorageError, VESTING_SCHEDULES,
    encode_unbonding_entry_canonical, encode_validator_stake_canonical,
};
use redb::Database;
use std::sync::Arc;
use tempfile::tempdir;

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

fn ml_dsa_wallet(seed_byte: u8) -> (KeyPair, Address) {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair must succeed");
    let addr = Address::from_public_key(kp.public_key());
    (kp, addr)
}

fn slh_dsa_wallet(alg: SignatureAlgorithm, seed_byte: u8) -> (KeyPair, Address) {
    let kp = KeyPair::from_seed(alg, &[seed_byte; 32])
        .expect("deterministic SLH-DSA keypair must succeed");
    let addr = Address::from_public_key(kp.public_key());
    (kp, addr)
}

fn signed_transfer(
    sender_kp: &KeyPair,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    memo: &[u8],
) -> eleva_core::Transaction {
    let sender = Address::from_public_key(sender_kp.public_key());
    UnsignedTransaction::new_transfer(
        DEVNET_CHAIN_ID,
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

/// Fixture holding a rich multi-feature chain exercising vesting schedules, dual-signed
/// ML-DSA-87 + SLH-DSA hybrid vaults, PoS staking/delegation/unbonding/slashing, and BFT QCs.
struct ExtendedChainFixture {
    proposer_kp: KeyPair,
    alice_kp: KeyPair,
    alice: Address,
    bob: Address,
    founder: Address,
    val1: Address,
    val2: Address,
    chain_cfg: ChainConfig,
    genesis_hash: Hash384,
    vesting_schedule: VestingSchedule,
    vault1_id: Hash384,
    vault2_id: Hash384,
    evidence_hash: Hash384,
    slashed_amount: u64,
    block2: eleva_core::Block,
    block2_hash: Hash384,
    state2: WorldState,
    qc1_bytes: Vec<u8>,
    qc2_bytes: Vec<u8>,
    tx2_id: Hash384,
}

fn build_and_commit_extended_chain(store: &RedbLedgerStore) -> ExtendedChainFixture {
    let (proposer_kp, proposer) = ml_dsa_wallet(0x01);
    let (alice_kp, alice) = ml_dsa_wallet(0x11);
    let (bob_kp, bob) = ml_dsa_wallet(0x22);
    let (_, founder) = ml_dsa_wallet(0x33);
    let (val1_kp, val1) = ml_dsa_wallet(0x44);
    let (val2_kp, val2) = ml_dsa_wallet(0x55);

    // Real NIST FIPS 205 SLH-DSA secondary custody keys for dual-assumption Hybrid Vaults.
    let (slh1_kp, slh1_addr) = slh_dsa_wallet(SignatureAlgorithm::SlhDsaSha2_256s, 0xA1);
    let (_, slh2_addr) = slh_dsa_wallet(SignatureAlgorithm::SlhDsaShake256s, 0xA2);

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 200_000 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: 150_000 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
            GenesisAllocation {
                address: founder,
                amount: 100_000 * BASE_UNITS_PER_ELV,
                label: "founder".into(),
            },
            GenesisAllocation {
                address: val1,
                amount: 100_000 * BASE_UNITS_PER_ELV,
                label: "validator-1".into(),
            },
            GenesisAllocation {
                address: val2,
                amount: 100_000 * BASE_UNITS_PER_ELV,
                label: "validator-2".into(),
            },
        ],
    };
    let chain_cfg = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let genesis_hash = genesis_block.hash().expect("genesis hash");
    store
        .commit_genesis(&genesis_block, &genesis_state, genesis_cfg.min_tx_fee)
        .expect("commit genesis");

    // -------------------------------------------------------------------------
    // Block 1: Vesting schedule, 2 Hybrid Quantum Vaults, non-default PoS config,
    //          validator self-staking, delegations, and a real ML-DSA-87 transfer.
    // -------------------------------------------------------------------------
    let mut pre_block1_state = genesis_state;

    // Non-default StakingConfig to prove config persistence across cold restarts & snapshots.
    pre_block1_state.staking.config = StakingConfig {
        min_validator_stake: 10_000 * BASE_UNITS_PER_ELV,
        unbonding_blocks: 10,
        equivocation_slash_bps: 2_500, // 25% equivocation slash penalty
    };

    let vesting_schedule = VestingSchedule {
        beneficiary: founder,
        total_locked: 80_000 * BASE_UNITS_PER_ELV,
        start_height: 1,
        cliff_height: 50,
        end_height: 200,
    };
    pre_block1_state
        .register_vesting_schedule(vesting_schedule)
        .expect("register vesting schedule");

    // Create Vault 1 (ML-DSA-87 + SLH-DSA-SHA2-256s, unlock_height = 1) funded by Alice.
    let vault1_id = pre_block1_state
        .create_hybrid_vault(
            alice,
            alice,
            slh1_addr,
            20_000 * BASE_UNITS_PER_ELV,
            1,
            1,
        )
        .expect("create hybrid vault 1");

    // Create Vault 2 (ML-DSA-87 + SLH-DSA-SHAKE-256s, timelocked to height 100) funded by Bob.
    let vault2_id = pre_block1_state
        .create_hybrid_vault(
            bob,
            bob,
            slh2_addr,
            5_000 * BASE_UNITS_PER_ELV,
            100,
            1,
        )
        .expect("create hybrid vault 2");

    // Stake two PoS validators and add delegations.
    pre_block1_state
        .stake_as_validator(val1, val1_kp.public_key(), 50_000 * BASE_UNITS_PER_ELV, 1)
        .expect("val1 stake");
    pre_block1_state
        .stake_as_validator(val2, val2_kp.public_key(), 40_000 * BASE_UNITS_PER_ELV, 1)
        .expect("val2 stake");
    pre_block1_state
        .delegate_stake(bob, val1, 15_000 * BASE_UNITS_PER_ELV, 1)
        .expect("bob delegate to val1");
    pre_block1_state
        .delegate_stake(alice, val2, 10_000 * BASE_UNITS_PER_ELV, 1)
        .expect("alice delegate to val2");

    // Alice's nonce was incremented to 1 by `create_hybrid_vault`.
    let tx1 = signed_transfer(
        &alice_kp,
        bob,
        2_500 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"block1-transfer",
    );
    let (block1, state1) = produce_block(
        &genesis_block.header,
        &pre_block1_state,
        vec![tx1],
        &proposer_kp,
        GENESIS_TS_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce block 1");
    let block1_hash = block1.hash().expect("block1 hash");

    // Deterministic canonical QC payload for height 1, committed atomically WITH block 1 (the
    // single finality-proof store; there is no separate after-the-fact QC write path).
    let mut qc1_bytes = Vec::with_capacity(64);
    qc1_bytes.push(1u8);
    qc1_bytes.extend_from_slice(&DEVNET_CHAIN_ID.to_le_bytes());
    qc1_bytes.extend_from_slice(&1u64.to_le_bytes());
    qc1_bytes.extend_from_slice(block1_hash.as_bytes());
    store
        .commit_finalized_block(&block1, &state1, &qc1_bytes)
        .expect("commit block 1 with its QC");

    // -------------------------------------------------------------------------
    // Block 2: Real dual-signed ML-DSA-87 + SLH-DSA-SHA2-256s vault withdrawal,
    //          PoS unbonding queue entries, Byzantine equivocation slashing
    //          (burning real supply so total_burned > 0), and a real transfer.
    // -------------------------------------------------------------------------
    let mut pre_block2_state = state1;

    let unsigned_wd = UnsignedVaultWithdrawal::new(
        DEVNET_CHAIN_ID,
        vault1_id,
        bob,
        5_000 * BASE_UNITS_PER_ELV,
        20_000,
        0,
        b"dual-pq-vault-withdraw".to_vec(),
    )
    .expect("unsigned vault withdrawal");
    let signed_wd = HybridVaultWithdrawal::sign_dual_deterministic(unsigned_wd, &alice_kp, &slh1_kp)
        .expect("dual-sign ML-DSA-87 + SLH-DSA-SHA2-256s withdrawal");
    pre_block2_state
        .execute_hybrid_vault_withdrawal(
            &signed_wd,
            2,
            DEVNET_CHAIN_ID,
            DEFAULT_MIN_TX_FEE,
            proposer,
        )
        .expect("execute real dual-signed hybrid vault withdrawal");

    // Initiate unbondings from val1 (both delegator and validator self-stake).
    let release_h1 = pre_block2_state
        .begin_unstake(bob, val1, 4_000 * BASE_UNITS_PER_ELV, 2)
        .expect("bob begin unstake");
    assert_eq!(release_h1, 12);
    let release_h2 = pre_block2_state
        .begin_unstake(val1, val1, 6_000 * BASE_UNITS_PER_ELV, 2)
        .expect("val1 begin unstake");
    assert_eq!(release_h2, 12);

    // Slash val1 for Byzantine equivocation (slashes bonded self/delegated stake AND unbondings).
    let evidence_hash = tagged_hash("EQUIVOCATION_EVIDENCE", b"val1-double-precommit-h2-r0");
    let slashed_amount = pre_block2_state
        .slash_validator_equivocation(val1, evidence_hash)
        .expect("slash equivocating validator");
    assert!(slashed_amount > 0);
    assert_eq!(pre_block2_state.total_burned, slashed_amount);

    // Bob's nonce was incremented to 1 by `create_hybrid_vault`.
    let tx2 = signed_transfer(
        &bob_kp,
        founder,
        1_000 * BASE_UNITS_PER_ELV,
        15_000,
        1,
        b"block2-transfer",
    );
    let tx2_id = tx2.tx_id().expect("tx2 id");

    let (block2, state2) = produce_block(
        &block1.header,
        &pre_block2_state,
        vec![tx2],
        &proposer_kp,
        GENESIS_TS_MS + 2_000,
        &chain_cfg,
    )
    .expect("produce block 2");
    let block2_hash = block2.hash().expect("block2 hash");

    let mut qc2_bytes = Vec::with_capacity(64);
    qc2_bytes.push(1u8);
    qc2_bytes.extend_from_slice(&DEVNET_CHAIN_ID.to_le_bytes());
    qc2_bytes.extend_from_slice(&2u64.to_le_bytes());
    qc2_bytes.extend_from_slice(block2_hash.as_bytes());
    store
        .commit_finalized_block(&block2, &state2, &qc2_bytes)
        .expect("commit block 2 with its QC");

    ExtendedChainFixture {
        proposer_kp,
        alice_kp,
        alice,
        bob,
        founder,
        val1,
        val2,
        chain_cfg,
        genesis_hash,
        vesting_schedule,
        vault1_id,
        vault2_id,
        evidence_hash,
        slashed_amount,
        block2,
        block2_hash,
        state2,
        qc1_bytes,
        qc2_bytes,
        tx2_id,
    }
}

#[test]
fn extended_world_state_vesting_vaults_staking_and_qcs_persist_across_cold_restart() {
    let dir = tempdir().expect("create temp dir");
    let db_path = dir.path().join("extended_ledger.redb");

    let fx = {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open store");
        let fixture = build_and_commit_extended_chain(&store);
        store.close().expect("clean close");
        fixture
    };

    // Cold-reopen strictly via open_existing (proves all data survived full process restart).
    let reopened = RedbLedgerStore::open_existing(&db_path).expect("cold reopen");
    let meta = reopened
        .verify_integrity(Some(fx.genesis_hash))
        .expect("cold verify_integrity must pass");

    assert_eq!(meta.tip_height, 2);
    assert_eq!(meta.tip_hash, fx.block2_hash);
    assert_eq!(meta.genesis_hash, fx.genesis_hash);
    assert_eq!(meta.total_burned, fx.slashed_amount);
    assert!(meta.total_burned > 0);

    // Full WorldState equality & state_root / supply conservation verification.
    let loaded_state = reopened.load_world_state().expect("load full world state");
    assert_eq!(loaded_state, fx.state2);
    assert_eq!(loaded_state.state_root(), fx.block2.header.state_root);
    loaded_state
        .verify_supply_invariant()
        .expect("supply conservation must hold after cold restart");

    // Verify VestingSchedule lookup & exact contents.
    assert_eq!(
        reopened
            .get_vesting_schedule(&fx.founder)
            .expect("get founder vesting"),
        Some(fx.vesting_schedule)
    );
    assert_eq!(
        reopened
            .get_vesting_schedule(&fx.alice)
            .expect("alice has no vesting"),
        None
    );

    // Verify HybridVault lookups (both withdrawn vault1 with nonce == 1 and untouched vault2).
    let loaded_v1 = reopened
        .get_hybrid_vault(&fx.vault1_id)
        .expect("get vault1")
        .expect("vault1 exists");
    assert_eq!(loaded_v1, fx.state2.hybrid_vaults[&fx.vault1_id]);
    assert_eq!(loaded_v1.nonce, 1);
    assert_eq!(
        loaded_v1.balance,
        15_000 * BASE_UNITS_PER_ELV - 20_000
    );

    let loaded_v2 = reopened
        .get_hybrid_vault(&fx.vault2_id)
        .expect("get vault2")
        .expect("vault2 exists");
    assert_eq!(loaded_v2, fx.state2.hybrid_vaults[&fx.vault2_id]);
    assert_eq!(loaded_v2.nonce, 0);
    assert_eq!(loaded_v2.unlock_height, 100);

    let expected_vaults: Vec<HybridVault> = fx.state2.hybrid_vaults.values().cloned().collect();
    assert_eq!(
        reopened.list_hybrid_vaults().expect("list hybrid vaults"),
        expected_vaults
    );

    // Verify complete PoS StakingState: custom config, validators, delegators, jailed/slashed
    // totals, slashed unbonding entries, and processed equivocation evidence.
    let loaded_staking = reopened.load_staking_state().expect("load staking state");
    assert_eq!(loaded_staking, fx.state2.staking);
    assert_eq!(loaded_staking.config.equivocation_slash_bps, 2_500);
    assert_eq!(loaded_staking.config.unbonding_blocks, 10);
    assert_eq!(loaded_staking.validators.len(), 2);
    assert!(loaded_staking.validators[&fx.val1].jailed);
    assert_eq!(
        loaded_staking.validators[&fx.val1].slashed_total,
        fx.slashed_amount
    );
    assert!(!loaded_staking.validators[&fx.val2].jailed);
    assert_eq!(loaded_staking.unbondings.len(), 2);
    assert!(loaded_staking.processed_evidence.contains(&fx.evidence_hash));

    // Verify persisted finality proofs (QC bytes) survive cold restart identically.
    assert_eq!(
        reopened.get_finality_proof(1).expect("get qc 1"),
        Some(fx.qc1_bytes.clone())
    );
    assert_eq!(
        reopened.get_finality_proof(2).expect("get qc 2"),
        Some(fx.qc2_bytes.clone())
    );
    assert_eq!(reopened.get_finality_proof(3).expect("get missing qc 3"), None);

    // Also verify blanket `Arc<RedbLedgerStore>` and `&RedbLedgerStore` impls + shrinking
    // `STAKING_UNBONDINGS` table cleanly removes stale rows on disk.
    let shared_store = Arc::new(reopened);
    let store_ref: &RedbLedgerStore = shared_store.as_ref();
    assert_eq!(
        store_ref.load_staking_state().expect("ref load staking"),
        fx.state2.staking
    );

    let mut pre_block3_state = loaded_state;
    let released = pre_block3_state
        .claim_matured_unbondings(12)
        .expect("claim matured unbondings");
    assert!(released > 0);
    assert!(pre_block3_state.staking.unbondings.is_empty());

    let (block3, state3) = produce_block(
        &fx.block2.header,
        &pre_block3_state,
        Vec::new(),
        &fx.proposer_kp,
        GENESIS_TS_MS + 3_000,
        &fx.chain_cfg,
    )
    .expect("produce block 3");
    shared_store
        .commit_block(&block3, &state3)
        .expect("commit block 3 via Arc<RedbLedgerStore>");
    drop(shared_store);

    let after_b3 = RedbLedgerStore::open_existing(&db_path).expect("cold reopen after block 3");
    after_b3
        .verify_integrity(Some(fx.genesis_hash))
        .expect("verify integrity after unbonding cleanup");
    let staking_after_b3 = after_b3
        .load_staking_state()
        .expect("staking after block 3");
    assert!(
        staking_after_b3.unbondings.is_empty(),
        "stale unbonding entries must be pruned from disk"
    );
    assert_eq!(
        after_b3.load_world_state().expect("state3"),
        state3
    );
}

#[test]
fn state_snapshot_export_verify_tamper_rejection_and_fast_restore() {
    let dir = tempdir().expect("create temp dir");
    let source_db_path = dir.path().join("source_node.redb");
    let snapshot_path = dir.path().join("snapshots").join("height_2.elvsnap");

    let source_store = RedbLedgerStore::open_or_create(&source_db_path).expect("open source store");
    let fx = build_and_commit_extended_chain(&source_store);

    // 1. Export verifiable StateSnapshot and persist to disk.
    let exported = StateSnapshot::export(&source_store).expect("export state snapshot");
    exported.verify().expect("exported snapshot must verify");
    assert_eq!(exported.version, 1);
    assert_eq!(exported.state_root, fx.block2.header.state_root);
    assert_eq!(exported.tip_block, fx.block2);
    assert_eq!(exported.tip_qc_bytes, Some(fx.qc2_bytes.clone()));
    assert_eq!(exported.world_state, fx.state2);

    exported
        .save_to_file(&snapshot_path)
        .expect("save snapshot to disk");

    // 2. Reload from disk and assert byte-for-byte identical structure + valid verification.
    let reloaded =
        StateSnapshot::load_from_file(&snapshot_path).expect("load snapshot from disk");
    assert_eq!(reloaded, exported);
    reloaded.verify().expect("reloaded snapshot must verify");

    // 3a. Tamper test: flip 1 byte of snapshot_digest on disk -> verify() & restore_into() fail!
    let raw_bytes = std::fs::read(&snapshot_path).expect("read raw snapshot bytes");
    let mut tampered_digest_bytes = raw_bytes.clone();
    let last_idx = tampered_digest_bytes.len() - 1;
    tampered_digest_bytes[last_idx] ^= 0x01;
    let tampered_digest_path = dir.path().join("tampered_digest.elvsnap");
    std::fs::write(&tampered_digest_path, &tampered_digest_bytes).expect("write tampered digest");

    let bad_digest_snap = StateSnapshot::load_from_file(&tampered_digest_path)
        .expect("structurally valid file decodes before verify()");
    assert!(matches!(
        bad_digest_snap.verify(),
        Err(StorageError::SnapshotDigestMismatch { .. })
    ));

    let rejected_db_path = dir.path().join("rejected_restore.redb");
    let rejected_store =
        RedbLedgerStore::open_or_create(&rejected_db_path).expect("open rejected target");
    assert!(matches!(
        bad_digest_snap.restore_into(&rejected_store),
        Err(StorageError::SnapshotDigestMismatch { .. })
    ));
    assert!(
        !rejected_store.is_initialized().expect("check uninit"),
        "failed snapshot restore must leave target store completely uninitialized"
    );

    // 3b. Tamper test: flip 1 byte of Alice's serialized balance directly on disk -> verify() fails!
    let alice_acct = fx.state2.account(&fx.alice);
    let mut alice_needle = Vec::with_capacity(34 + 16);
    alice_needle.extend_from_slice(fx.alice.as_bytes());
    alice_needle.extend_from_slice(&alice_acct.balance.to_le_bytes());
    alice_needle.extend_from_slice(&alice_acct.nonce.to_le_bytes());

    let needle_pos = raw_bytes
        .windows(alice_needle.len())
        .position(|w| w == alice_needle.as_slice())
        .expect("alice account record must appear in canonical snapshot bytes");
    let mut tampered_balance_bytes = raw_bytes;
    // Flip 1 bit in the least-significant byte of Alice's balance.
    tampered_balance_bytes[needle_pos + 34] ^= 0x01;

    let tampered_balance_path = dir.path().join("tampered_balance.elvsnap");
    std::fs::write(&tampered_balance_path, &tampered_balance_bytes)
        .expect("write tampered balance");
    let bad_balance_snap = StateSnapshot::load_from_file(&tampered_balance_path)
        .expect("flipped balance byte decodes as altered u64");
    assert_ne!(
        bad_balance_snap.world_state.balance(&fx.alice),
        alice_acct.balance
    );
    assert!(matches!(
        bad_balance_snap.verify(),
        Err(StorageError::SnapshotDigestMismatch { .. })
    ));

    // 3c. Even if an attacker recomputes snapshot_digest after tampering Alice's balance,
    //     verify() MUST still reject via CorruptedStateRoot!
    let mut forged_digest_snap = bad_balance_snap;
    forged_digest_snap.snapshot_digest = forged_digest_snap
        .compute_digest()
        .expect("recompute digest");
    assert!(matches!(
        forged_digest_snap.verify(),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));

    // 3d. Even if an attacker ALSO rewrites state_root + tip_block.header.state_root + digest,
    //     verify() MUST still reject (tip_hash / ML-DSA-87 proposer signature verification)!
    let forged_root = forged_digest_snap.world_state.state_root();
    forged_digest_snap.state_root = forged_root;
    forged_digest_snap.tip_block.header.state_root = forged_root;
    forged_digest_snap.snapshot_digest = forged_digest_snap
        .compute_digest()
        .expect("recompute forged digest");
    assert!(forged_digest_snap.verify().is_err());

    // 4. Clean fast-sync restore into a brand-new RedbLedgerStore.
    let restored_db_path = dir.path().join("fast_synced_node.redb");
    {
        let target_store =
            RedbLedgerStore::open_or_create(&restored_db_path).expect("open brand-new store");
        let restored_meta = reloaded
            .restore_into(&target_store)
            .expect("fast-sync restore must succeed");
        assert_eq!(restored_meta, reloaded.meta);

        // Restoring into an already initialized store must fail cleanly.
        assert!(matches!(
            reloaded.restore_into(&target_store),
            Err(StorageError::AlreadyInitialized)
        ));
        target_store.close().expect("close restored store");
    }

    // 5. Cold-reopen the fast-synced store and verify 100% fidelity across all state domains.
    let fast_synced =
        RedbLedgerStore::open_existing(&restored_db_path).expect("cold reopen fast-synced store");
    let verified_meta = fast_synced
        .verify_integrity(Some(fx.genesis_hash))
        .expect("verify_integrity must pass on snapshot-restored store");
    assert_eq!(verified_meta, reloaded.meta);

    // Wrong expected genesis hash must still be rejected.
    let wrong_genesis = Hash384([0xEE; 48]);
    assert!(matches!(
        fast_synced.verify_integrity(Some(wrong_genesis)),
        Err(StorageError::GenesisMismatch { expected, actual })
            if expected == wrong_genesis && actual == fx.genesis_hash
    ));

    let restored_state = fast_synced
        .load_world_state()
        .expect("load restored world state");
    assert_eq!(restored_state, fx.state2);
    assert_eq!(restored_state.state_root(), fx.block2.header.state_root);
    restored_state
        .verify_supply_invariant()
        .expect("restored supply invariant holds");

    assert_eq!(fast_synced.get_tip_block().expect("tip"), fx.block2);
    assert_eq!(
        fast_synced.get_finality_proof(2).expect("tip QC"),
        Some(fx.qc2_bytes.clone())
    );
    assert_eq!(
        fast_synced
            .get_vesting_schedule(&fx.founder)
            .expect("restored vesting"),
        Some(fx.vesting_schedule)
    );
    assert_eq!(
        fast_synced
            .get_hybrid_vault(&fx.vault1_id)
            .expect("restored vault1"),
        Some(fx.state2.hybrid_vaults[&fx.vault1_id].clone())
    );
    assert_eq!(
        fast_synced
            .get_hybrid_vault(&fx.vault2_id)
            .expect("restored vault2"),
        Some(fx.state2.hybrid_vaults[&fx.vault2_id].clone())
    );
    assert_eq!(
        fast_synced.load_staking_state().expect("restored staking"),
        fx.state2.staking
    );
    assert!(
        fast_synced
            .get_transaction(&fx.tx2_id)
            .expect("tip block tx indexed")
            .is_some()
    );

    // 6. Prove the fast-synced node can continue producing & committing new blocks seamlessly.
    let tx3 = signed_transfer(
        &fx.alice_kp,
        fx.bob,
        500 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        2,
        b"post-snapshot-tx",
    );
    let (block3, state3) = produce_block(
        &fx.block2.header,
        &restored_state,
        vec![tx3],
        &fx.proposer_kp,
        GENESIS_TS_MS + 3_000,
        &fx.chain_cfg,
    )
    .expect("produce block 3 on top of fast-synced state");
    fast_synced
        .commit_block(&block3, &state3)
        .expect("commit block 3 on fast-synced store");
    fast_synced.close().expect("close after block 3");

    let post_b3 =
        RedbLedgerStore::open_existing(&restored_db_path).expect("reopen after post-snapshot b3");
    let meta3 = post_b3
        .verify_integrity(Some(fx.genesis_hash))
        .expect("verify_integrity at height 3 after fast-sync");
    assert_eq!(meta3.tip_height, 3);
    assert_eq!(post_b3.load_world_state().expect("state 3"), state3);
}

#[test]
fn tampered_extended_state_tables_fail_verify_integrity() {
    let dir = tempdir().expect("create temp dir");
    let base_path = dir.path().join("clean_base.redb");

    let fx = {
        let store = RedbLedgerStore::open_or_create(&base_path).expect("open base store");
        let fixture = build_and_commit_extended_chain(&store);
        store.close().expect("close base store");
        fixture
    };

    // 1. Tamper VESTING_SCHEDULES.
    let vesting_tamper_path = dir.path().join("tamper_vesting.redb");
    std::fs::copy(&base_path, &vesting_tamper_path).expect("copy db");
    {
        let raw_db = Database::open(&vesting_tamper_path).expect("open raw db");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn.open_table(VESTING_SCHEDULES).expect("open table");
            let mut tampered = fx.vesting_schedule;
            tampered.end_height += 1;
            let bytes = tampered.encode_canonical().expect("encode");
            tbl.insert(fx.founder.as_bytes().as_slice(), bytes.as_slice())
                .expect("overwrite");
        }
        write_txn.commit().expect("commit");
        raw_db.close().expect("close");
    }
    let reopened = RedbLedgerStore::open_existing(&vesting_tamper_path).expect("reopen");
    assert!(matches!(
        reopened.verify_integrity(Some(fx.genesis_hash)),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));

    // 2. Tamper HYBRID_VAULTS.
    let vault_tamper_path = dir.path().join("tamper_vault.redb");
    std::fs::copy(&base_path, &vault_tamper_path).expect("copy db");
    {
        let raw_db = Database::open(&vault_tamper_path).expect("open raw db");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn.open_table(HYBRID_VAULTS).expect("open table");
            let mut tampered = fx.state2.hybrid_vaults[&fx.vault1_id].clone();
            tampered.balance += 1;
            let bytes = tampered.encode_canonical().expect("encode");
            tbl.insert(fx.vault1_id.as_bytes().as_slice(), bytes.as_slice())
                .expect("overwrite");
        }
        write_txn.commit().expect("commit");
        raw_db.close().expect("close");
    }
    let reopened = RedbLedgerStore::open_existing(&vault_tamper_path).expect("reopen");
    assert!(matches!(
        reopened.verify_integrity(Some(fx.genesis_hash)),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));

    // 3. Tamper STAKING_VALIDATORS.
    let val_tamper_path = dir.path().join("tamper_validator.redb");
    std::fs::copy(&base_path, &val_tamper_path).expect("copy db");
    {
        let raw_db = Database::open(&val_tamper_path).expect("open raw db");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn
                .open_table(STAKING_VALIDATORS)
                .expect("open table");
            let mut tampered = fx.state2.staking.validators[&fx.val1].clone();
            tampered.jailed = false;
            let bytes = encode_validator_stake_canonical(&tampered).expect("encode");
            tbl.insert(fx.val1.as_bytes().as_slice(), bytes.as_slice())
                .expect("overwrite");
        }
        write_txn.commit().expect("commit");
        raw_db.close().expect("close");
    }
    let reopened = RedbLedgerStore::open_existing(&val_tamper_path).expect("reopen");
    assert!(matches!(
        reopened.verify_integrity(Some(fx.genesis_hash)),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));

    // 4. Tamper STAKING_UNBONDINGS.
    let unbond_tamper_path = dir.path().join("tamper_unbonding.redb");
    std::fs::copy(&base_path, &unbond_tamper_path).expect("copy db");
    {
        let raw_db = Database::open(&unbond_tamper_path).expect("open raw db");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn
                .open_table(STAKING_UNBONDINGS)
                .expect("open table");
            let mut tampered = fx.state2.staking.unbondings[0];
            tampered.release_height += 1;
            let bytes = encode_unbonding_entry_canonical(&tampered).expect("encode");
            tbl.insert(0u64, bytes.as_slice()).expect("overwrite");
        }
        write_txn.commit().expect("commit");
        raw_db.close().expect("close");
    }
    let reopened = RedbLedgerStore::open_existing(&unbond_tamper_path).expect("reopen");
    assert!(matches!(
        reopened.verify_integrity(Some(fx.genesis_hash)),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));

    // 5. Tamper STAKING_EVIDENCE.
    let ev_tamper_path = dir.path().join("tamper_evidence.redb");
    std::fs::copy(&base_path, &ev_tamper_path).expect("copy db");
    {
        let raw_db = Database::open(&ev_tamper_path).expect("open raw db");
        let write_txn = raw_db.begin_write().expect("begin write");
        {
            let mut tbl = write_txn.open_table(STAKING_EVIDENCE).expect("open table");
            tbl.remove(fx.evidence_hash.as_bytes().as_slice())
                .expect("delete evidence");
        }
        write_txn.commit().expect("commit");
        raw_db.close().expect("close");
    }
    let reopened = RedbLedgerStore::open_existing(&ev_tamper_path).expect("reopen");
    assert!(matches!(
        reopened.verify_integrity(Some(fx.genesis_hash)),
        Err(StorageError::CorruptedStateRoot { height: 2, .. })
    ));
}
