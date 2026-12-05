//! Audit finding #10 (storage): the ledger schema persists only accounts, `genesis_supply` and
//! `total_burned`. A committed state carrying vesting locks (or vaults / staking records) was
//! accepted, then silently dropped: after a restart the reloaded state no longer matched the
//! state root in the committed block header. Such states are now refused at commit time.

use eleva_core::{
    ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, VestingSchedule, WorldState,
    produce_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore, StorageError};
use tempfile::tempdir;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

#[test]
fn poc_vesting_state_not_persisted() {
    let proposer = kp(0x21);
    let alice = Address::from_public_key(kp(0x22).public_key());
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: alice,
            amount: 50_000_000,
            label: "alice".into(),
        }],
    };
    let cfg = ChainConfig {
        chain_id: g.chain_id,
        min_tx_fee: g.min_tx_fee,
    };
    let (gb, gs) = g.build_genesis().unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("ledger.redb");
    let store = RedbLedgerStore::open_or_create(&path).unwrap();
    store.commit_genesis(&gb, &gs, DEFAULT_MIN_TX_FEE).unwrap();

    // A state with a vesting lock (state root covers it) and a block committing to it.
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
    let (block, new_state) = produce_block(
        &gb.header,
        &vested,
        vec![],
        &proposer,
        1_700_000_001_000,
        &cfg,
    )
    .unwrap();
    assert!(!new_state.vesting_schedules.is_empty());
    assert_eq!(block.header.state_root, new_state.state_root());

    // Used to succeed and drop the vesting schedule on reload. Now refused, nothing written.
    let err = store.commit_block(&block, &new_state).unwrap_err();
    match &err {
        StorageError::UnpersistableState(what) => assert!(what.contains("vesting")),
        other => panic!("expected UnpersistableState, got {other:?}"),
    }
    assert!(matches!(
        store.commit_finalized_block(&block, &new_state, b"proof"),
        Err(StorageError::UnpersistableState(_))
    ));
    assert_eq!(store.chain_meta().unwrap().tip_height, 0);
    assert_eq!(store.load_world_state().unwrap(), gs);

    // Account-only states still commit.
    let (plain_block, plain_state) =
        produce_block(&gb.header, &gs, vec![], &proposer, 1_700_000_001_000, &cfg).unwrap();
    store.commit_block(&plain_block, &plain_state).unwrap();
    drop(store);
    let reopened = RedbLedgerStore::open_or_create(&path).unwrap();
    assert_eq!(
        reopened.load_world_state().unwrap().state_root(),
        plain_block.header.state_root
    );
}
