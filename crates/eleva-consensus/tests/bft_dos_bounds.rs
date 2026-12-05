//! Regression tests for audit finding #7: unbounded consensus memory/CPU.
//!
//! Before the fix the engine buffered (and signature-verified) proposals and votes for any round
//! up to `u32::MAX`, let a proposer replace its proposal for a round with any number of further
//! proposals (each fully executed and kept in memory), recorded unlimited equivocation evidence
//! for the same `(validator, height, round, vote_type)` (two signature verifications each), never
//! pruned old rounds, and verified every QC signature before checking the QC had quorum power.

use eleva_consensus::{
    ConsensusError, ConsensusMessage, MAX_FUTURE_ROUNDS, MAX_PAST_ROUNDS_RETAINED, Proposal,
    QuorumCertificate, TendermintEngine, ValidatorInfo, ValidatorSet, Vote, VoteType,
};
use eleva_core::{
    Block, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC,
    produce_block,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::RedbLedgerStore;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

struct Fixture {
    _tmp: TempDir,
    engine: TendermintEngine<RedbLedgerStore>,
    keys: Vec<KeyPair>,
    set: ValidatorSet,
    genesis_block: Block,
    genesis_state: eleva_core::WorldState,
    cfg: ChainConfig,
    chain_id: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn fixture() -> Fixture {
    let keys: Vec<KeyPair> = (0..4u8)
        .map(|i| KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x70 + i; 32]).unwrap())
        .collect();
    let set = ValidatorSet::new(
        keys.iter()
            .map(|k| ValidatorInfo::new(k.public_key().clone(), 1).unwrap())
            .collect(),
    )
    .unwrap();
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(
                KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x99; 32])
                    .unwrap()
                    .public_key(),
            ),
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    };
    let cfg = ChainConfig {
        chain_id: g.chain_id,
        min_tx_fee: g.min_tx_fee,
    };
    let (genesis_block, genesis_state) = g.build_genesis().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let store = RedbLedgerStore::open_or_create(tmp.path().join("l.redb")).unwrap();
    // The local (honest) engine is validator 0.
    let engine =
        TendermintEngine::initialize_or_load(store, &g, set.clone(), keys[0].clone()).unwrap();
    Fixture {
        _tmp: tmp,
        engine,
        keys,
        set,
        genesis_block,
        genesis_state,
        cfg,
        chain_id: g.chain_id,
    }
}

impl Fixture {
    fn key_of(&self, addr: Address) -> &KeyPair {
        self.keys
            .iter()
            .find(|k| Address::from_public_key(k.public_key()) == addr)
            .unwrap()
    }

    /// A remote (non-local) validator key.
    fn remote(&self, i: usize) -> &KeyPair {
        &self.keys[1 + i]
    }

    fn proposal(&self, round: u32, ts: u64) -> Proposal {
        let proposer = self.key_of(self.set.proposer_for(1, round).address);
        let (blk, _) = produce_block(
            &self.genesis_block.header,
            &self.genesis_state,
            vec![],
            proposer,
            ts,
            &self.cfg,
        )
        .unwrap();
        Proposal::sign_new(self.chain_id, round, None, blk, proposer).unwrap()
    }

    fn vote(&self, kp: &KeyPair, round: u32, vt: VoteType, hash: Option<Hash384>) -> Vote {
        Vote::sign_new(self.chain_id, 1, round, vt, hash, kp).unwrap()
    }

    fn send(&mut self, msg: ConsensusMessage) -> eleva_consensus::BftStepResult {
        self.engine.on_message(msg).unwrap()
    }
}

fn hash(b: u8) -> Hash384 {
    Hash384::from_bytes([b; 48])
}

#[test]
fn far_future_round_messages_are_ignored_but_in_window_skip_round_still_works() {
    let mut f = fixture();
    assert_eq!(f.engine.round(), 0);
    let far = MAX_FUTURE_ROUNDS + 1;

    // Two of four validators (> 1/3 power) vote in a far-future round. This used to be stored
    // and trigger the skip-round rule, jumping the engine to any round up to u32::MAX.
    for round in [far, 1_000, u32::MAX] {
        for i in 0..2 {
            let v = f.vote(f.remote(i), round, VoteType::Prevote, None);
            let res = f.send(ConsensusMessage::Vote(v));
            assert!(res.outbound.is_empty() && res.equivocation.is_none());
        }
        // A proposal for that round is ignored without being verified or executed.
        let p = f.proposal(round, now_ms());
        assert!(
            f.send(ConsensusMessage::Proposal(Box::new(p)))
                .outbound
                .is_empty()
        );
    }
    assert_eq!(
        f.engine.round(),
        0,
        "far-future votes must not move the round"
    );
    let counts = f.engine.buffered_message_counts();
    assert_eq!(
        (counts.prevotes, counts.proposals, counts.blocks),
        (0, 0, 0)
    );

    // Within the window the Tendermint f+1 skip-round rule still applies.
    for i in 0..2 {
        let v = f.vote(f.remote(i), MAX_FUTURE_ROUNDS, VoteType::Prevote, None);
        f.send(ConsensusMessage::Vote(v));
    }
    assert_eq!(f.engine.round(), MAX_FUTURE_ROUNDS);
}

#[test]
fn first_proposal_per_round_wins_and_rejected_rounds_are_not_reexecuted() {
    let mut f = fixture();
    // Use a round whose proposer is a remote validator, and enter it.
    let round = (0..4)
        .find(|r| f.set.proposer_for(1, *r).address != f.engine.local_address())
        .unwrap();
    if round > 0 {
        f.engine.start_round(round, vec![], now_ms()).unwrap();
    }

    let first = f.proposal(round, now_ms());
    let first_hash = first.block.hash().unwrap();
    let res = f.send(ConsensusMessage::Proposal(Box::new(first)));
    match &res.outbound[..] {
        [ConsensusMessage::Vote(v)] => assert_eq!(v.block_hash, Some(first_hash)),
        other => panic!("expected prevote for the first proposal, got {other:?}"),
    }

    // The same proposer floods further, different (valid) proposals for the same round: they
    // used to replace the buffered proposal and each executed block was kept in memory.
    for k in 1..=5u64 {
        let other = f.proposal(round, now_ms() + k);
        assert!(
            f.send(ConsensusMessage::Proposal(Box::new(other)))
                .outbound
                .is_empty()
        );
    }
    let counts = f.engine.buffered_message_counts();
    assert_eq!((counts.proposals, counts.blocks), (1, 1));

    // In the next round, an authenticated but invalid proposal (far-future timestamp) is
    // prevoted nil once; a subsequent valid proposal for that round is not executed.
    let next = round + 1;
    f.engine.start_round(next, vec![], now_ms()).unwrap();
    if f.set.proposer_for(1, next).address != f.engine.local_address() {
        let bad = f.proposal(next, u64::MAX);
        let res = f.send(ConsensusMessage::Proposal(Box::new(bad)));
        assert!(matches!(&res.outbound[..], [ConsensusMessage::Vote(v)] if v.block_hash.is_none()));
        let good = f.proposal(next, now_ms());
        assert!(
            f.send(ConsensusMessage::Proposal(Box::new(good)))
                .outbound
                .is_empty()
        );
        let counts = f.engine.buffered_message_counts();
        assert_eq!((counts.proposals, counts.blocks), (1, 1));
    }
}

#[test]
fn at_most_one_equivocation_evidence_per_validator_round_and_type() {
    let mut f = fixture();
    let byz = f.remote(0).clone();
    let first = f.vote(&byz, 0, VoteType::Prevote, Some(hash(1)));
    assert!(
        f.send(ConsensusMessage::Vote(first.clone()))
            .equivocation
            .is_none()
    );

    // Exact duplicate: no evidence, no state change.
    assert!(f.send(ConsensusMessage::Vote(first)).equivocation.is_none());

    // Many distinct conflicting votes: used to append one (re-verified) evidence each.
    let mut evidence = 0;
    for b in 2..12u8 {
        let v = f.vote(&byz, 0, VoteType::Prevote, Some(hash(b)));
        if f.send(ConsensusMessage::Vote(v)).equivocation.is_some() {
            evidence += 1;
        }
    }
    assert_eq!(evidence, 1);
    assert_eq!(f.engine.equivocations().len(), 1);
    f.engine.equivocations()[0]
        .verify(&f.set, f.chain_id)
        .expect("retained evidence verifies");

    // A different vote type in the same round is a separate offence.
    let a = f.vote(&byz, 0, VoteType::Precommit, Some(hash(1)));
    let b = f.vote(&byz, 0, VoteType::Precommit, Some(hash(2)));
    f.send(ConsensusMessage::Vote(a));
    assert!(f.send(ConsensusMessage::Vote(b)).equivocation.is_some());
    assert_eq!(f.engine.equivocations().len(), 2);
}

#[test]
fn old_rounds_are_pruned_and_no_longer_accepted() {
    let mut f = fixture();
    // Every validator's prevote for round 0 is buffered.
    for i in 0..3 {
        let v = f.vote(f.remote(i), 0, VoteType::Prevote, Some(hash(7)));
        f.send(ConsensusMessage::Vote(v));
    }
    // Advance far beyond the retention window through timeouts (no locks are taken).
    let target = MAX_PAST_ROUNDS_RETAINED + 5;
    while f.engine.round() < target {
        f.engine.on_timeout().unwrap();
    }
    let before = f.engine.buffered_message_counts();
    // Round 0 votes (outside the window) were pruned; only the engine's own recent nil votes
    // within the retained window remain.
    assert!(before.vote_rounds <= (MAX_PAST_ROUNDS_RETAINED + 1) as usize);
    let late = f.vote(f.remote(0), 0, VoteType::Precommit, Some(hash(7)));
    f.send(ConsensusMessage::Vote(late));
    assert_eq!(f.engine.buffered_message_counts(), before);
}

#[test]
fn qc_quorum_power_is_checked_before_signatures() {
    let f = fixture();
    // One precommit (1/4 power) with a garbage signature: rejected for lack of quorum without
    // any signature verification (previously it failed in ML-DSA verification first).
    let mut v = f.vote(f.remote(0), 0, VoteType::Precommit, Some(hash(3)));
    v.signature = vec![0u8; v.signature.len()];
    let qc = QuorumCertificate {
        chain_id: f.chain_id,
        height: 1,
        round: 0,
        block_hash: hash(3),
        precommits: vec![v],
    };
    assert!(matches!(
        qc.verify(&f.set, f.chain_id),
        Err(ConsensusError::InsufficientQuorum { .. })
    ));

    // With quorum power but one forged signature, the signature check still rejects it.
    let mut votes: Vec<Vote> = (0..3)
        .map(|i| f.vote(f.remote(i), 0, VoteType::Precommit, Some(hash(3))))
        .collect();
    votes[2].signature[10] ^= 0xFF;
    let qc = QuorumCertificate {
        chain_id: f.chain_id,
        height: 1,
        round: 0,
        block_hash: hash(3),
        precommits: votes,
    };
    assert!(qc.verify(&f.set, f.chain_id).is_err());
}
