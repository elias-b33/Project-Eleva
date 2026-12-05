//! Audit finding #10 (storage), revisited after the v0.2.0 storage schema: the ledger used to
//! persist only accounts, `genesis_supply` and `total_burned`, so a committed state carrying
//! vesting locks (or vaults / staking records) was silently dropped and the reloaded state no
//! longer matched the committed state root. The fix line refused such states at commit time; the
//! storage schema now persists them. This test pins the replacement guarantee: such state is
//! committed, survives a cold reload unchanged (same state root as the block header), and passes
//! the start-up integrity check.

use eleva_core::{
    BASE_UNITS_PER_ELV, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    StakingConfig, VestingSchedule, WorldState, produce_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use tempfile::tempdir;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

#[test]
fn vesting_and_staking_state_survive_commit_reload_and_integrity_check() {
    let proposer = kp(0x21);
    let alice = Address::from_public_key(kp(0x22).public_key());
    let val_kp = kp(0x23);
    let val = Address::from_public_key(val_kp.public_key());
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: 50_000_000,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: val,
                amount: 50_000 * BASE_UNITS_PER_ELV,
                label: "validator".into(),
            },
        ],
    };
    let cfg = ChainConfig {
        chain_id: g.chain_id,
        min_tx_fee: g.min_tx_fee,
    };
    let (gb, gs) = g.build_genesis().unwrap();
    let genesis_hash = gb.hash().unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("ledger.redb");
    let store = RedbLedgerStore::open_or_create(&path).unwrap();
    store.commit_genesis(&gb, &gs, DEFAULT_MIN_TX_FEE).unwrap();

    // Block 1: a vesting lock (the state root covers it), committed with its finality proof.
    let mut vested: WorldState = gs.clone();
    vested
        .register_vesting_schedule(VestingSchedule {
            beneficiary: alice,
            total_locked: 1_000_000,
            start_height: 1,
            cliff_height: 10,
            end_height: 100,
        })
        .unwrap();
    let (b1, s1) = produce_block(
        &gb.header,
        &vested,
        vec![],
        &proposer,
        1_700_000_001_000,
        &cfg,
    )
    .unwrap();
    assert!(!s1.vesting_schedules.is_empty());
    assert_eq!(b1.header.state_root, s1.state_root());
    store.commit_finalized_block(&b1, &s1, b"proof-1").unwrap();

    // Block 2: a validator stake and a non-default staking configuration, plain commit.
    let mut staked = s1.clone();
    staked.staking.config = StakingConfig {
        min_validator_stake: 5_000 * BASE_UNITS_PER_ELV,
        unbonding_blocks: 42,
        equivocation_slash_bps: 2_500,
    };
    staked
        .stake_as_validator(val, val_kp.public_key(), 20_000 * BASE_UNITS_PER_ELV, 2)
        .unwrap();
    let (b2, s2) = produce_block(
        &b1.header,
        &staked,
        vec![],
        &proposer,
        1_700_000_002_000,
        &cfg,
    )
    .unwrap();
    assert!(!s2.staking.validators.is_empty());
    assert_eq!(b2.header.state_root, s2.state_root());
    store.commit_block(&b2, &s2).unwrap();
    assert_eq!(store.load_world_state().unwrap(), s2);
    drop(store);

    // Cold reload: the full state, including vesting and staking, comes back unchanged and the
    // start-up integrity check (state root vs. tip header, supply, linkage) passes.
    let reopened = RedbLedgerStore::open_existing(&path).unwrap();
    let meta = reopened.verify_integrity(Some(genesis_hash)).unwrap();
    assert_eq!(meta.tip_height, 2);
    let reloaded = reopened.load_world_state().unwrap();
    assert_eq!(reloaded, s2);
    assert_eq!(reloaded.state_root(), b2.header.state_root);
    assert_eq!(
        reopened.get_vesting_schedule(&alice).unwrap(),
        s2.vesting_schedules.get(&alice).cloned()
    );
    assert_eq!(reopened.load_staking_state().unwrap(), s2.staking);
    assert_eq!(
        reopened.get_finality_proof(1).unwrap().as_deref(),
        Some(&b"proof-1"[..])
    );
}
