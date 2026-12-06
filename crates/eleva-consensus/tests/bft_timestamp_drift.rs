//! Regression test for audit finding #5: block timestamps had no upper bound, so a proposer could
//! propose a block stamped `u64::MAX` and honest validators prevoted it; every later block then
//! had to carry the same frozen timestamp. Proposals leading the local clock by more than the
//! configured drift are now prevoted nil.

use eleva_consensus::{
    ConsensusMessage, DEFAULT_MAX_BLOCK_TIME_DRIFT_MS, Proposal, TendermintEngine, ValidatorInfo,
    ValidatorSet,
};
use eleva_core::{
    ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC,
    produce_block, validate_and_apply_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::RedbLedgerStore;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[test]
fn far_future_proposals_are_prevoted_nil_and_near_future_ones_accepted() {
    let raw = [kp(0x61), kp(0x62), kp(0x63), kp(0x64)];
    let set = ValidatorSet::new(
        raw.iter()
            .map(|k| ValidatorInfo::new(k.public_key().clone(), 1).unwrap())
            .collect(),
    )
    .unwrap();
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp(0x99).public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    };
    let cfg = ChainConfig {
        chain_id: g.chain_id,
        min_tx_fee: g.min_tx_fee,
    };
    let p0 = set.proposer_for(1, 0).address;
    let proposer = raw
        .iter()
        .find(|k| Address::from_public_key(k.public_key()) == p0)
        .unwrap();
    let honest = raw
        .iter()
        .find(|k| Address::from_public_key(k.public_key()) != p0)
        .unwrap();
    let (gb, gs) = g.build_genesis().unwrap();

    let prevote_target = |ts: u64| {
        let tmp = tempdir().unwrap();
        let store = RedbLedgerStore::open_or_create(tmp.path().join("l.redb")).unwrap();
        let mut e =
            TendermintEngine::initialize_or_load(store, &g, set.clone(), honest.clone()).unwrap();
        assert_eq!(e.max_block_time_drift_ms(), DEFAULT_MAX_BLOCK_TIME_DRIFT_MS);
        let (blk, _) = produce_block(&gb.header, &gs, vec![], proposer, ts, &cfg).unwrap();
        // Stateless/stateful block validation alone does not bound the timestamp.
        validate_and_apply_block(&gb.header, &gs, &blk, &cfg).unwrap();
        let prop = Proposal::sign_new(g.chain_id, 0, None, blk.clone(), proposer).unwrap();
        let out = e
            .on_message(ConsensusMessage::Proposal(Box::new(prop)))
            .unwrap()
            .outbound;
        match &out[..] {
            [ConsensusMessage::Vote(v)] => (v.block_hash, blk.hash().unwrap()),
            other => panic!("expected one prevote, got {other:?}"),
        }
    };

    // The PoC: a u64::MAX timestamp used to be prevoted for. Now: Prevote(nil).
    let (target, _) = prevote_target(u64::MAX);
    assert_eq!(target, None, "far-future block must be prevoted nil");
    let (target, _) = prevote_target(now_ms() + DEFAULT_MAX_BLOCK_TIME_DRIFT_MS + 60_000);
    assert_eq!(target, None);

    // Normal clock skew within the drift bound is accepted.
    let (target, hash) = prevote_target(now_ms() + 2_000);
    assert_eq!(target, Some(hash));
}
