//! Regression tests for Tendermint lock amnesia after a crash/restart (audit finding #1).
//!
//! Before the fix the WAL recorded only `(height, round, vote_type, hash)`: a validator that had
//! precommitted block A restarted unlocked, prevoted and precommitted a conflicting block B in a
//! later round, and two blocks obtained valid QCs at one height with zero Byzantine validators.

use eleva_consensus::{
    BftStep, ConsensusMessage, Proposal, TendermintEngine, ValidatorInfo, ValidatorSet, VoteType,
};
use eleva_core::{DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::path::Path;
use tempfile::tempdir;

const TS: u64 = 1_700_000_000_000;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

fn four() -> (Vec<KeyPair>, ValidatorSet) {
    let raw = [kp(0x21), kp(0x22), kp(0x23), kp(0x24)];
    let infos = raw
        .iter()
        .map(|k| ValidatorInfo::new(k.public_key().clone(), 1).unwrap())
        .collect();
    let set = ValidatorSet::new(infos).unwrap();
    let ordered = set
        .validators()
        .iter()
        .map(|i| {
            raw.iter()
                .find(|k| Address::from_public_key(k.public_key()) == i.address)
                .unwrap()
                .clone()
        })
        .collect();
    (ordered, set)
}

fn genesis(holder: Address) -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: TS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: holder,
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    }
}

fn open(
    dir: &Path,
    name: &str,
    g: &GenesisConfig,
    set: &ValidatorSet,
    k: &KeyPair,
) -> TendermintEngine<RedbLedgerStore> {
    let d = dir.join(name);
    let store = RedbLedgerStore::open_or_create(d.join("ledger.redb")).unwrap();
    TendermintEngine::initialize_or_load_with_wal(
        store,
        g,
        set.clone(),
        k.clone(),
        d.join("bft.wal"),
    )
    .unwrap()
}

fn votes(msgs: &[ConsensusMessage]) -> Vec<ConsensusMessage> {
    msgs.iter()
        .filter(|m| matches!(m, ConsensusMessage::Vote(_)))
        .cloned()
        .collect()
}

fn vote_hash(msg: &ConsensusMessage) -> (VoteType, Option<Hash384>) {
    match msg {
        ConsensusMessage::Vote(v) => (v.vote_type, v.block_hash),
        other => panic!("expected vote, got {other:?}"),
    }
}

/// Zero Byzantine validators. X proposes block A in round 0; X, N1, N2 precommit A and X
/// finalizes it. X's FinalizedBlock gossip is lost, N1 and N2 crash and restart from their WALs.
/// After the fix they come back locked on A, N1 (round-1 proposer) re-proposes A instead of a new
/// block, and the chain converges on A instead of forking.
#[test]
fn restarted_validators_stay_locked_and_chain_converges_on_locked_block() {
    let tmp = tempdir().unwrap();
    let (kps, set) = four();
    let g = genesis(Address::from_public_key(kp(0x99).public_key()));

    let p0 = set.proposer_for(1, 0).address;
    let p1 = set.proposer_for(1, 1).address;
    let idx = |a: Address| {
        kps.iter()
            .position(|k| Address::from_public_key(k.public_key()) == a)
            .unwrap()
    };
    let (i_x, i_n1) = (idx(p0), idx(p1));
    let others: Vec<usize> = (0..4).filter(|i| *i != i_x && *i != i_n1).collect();
    let (i_n2, i_n3) = (others[0], others[1]);

    let mut x = open(tmp.path(), "x", &g, &set, &kps[i_x]);
    let mut n1 = open(tmp.path(), "n1", &g, &set, &kps[i_n1]);
    let mut n2 = open(tmp.path(), "n2", &g, &set, &kps[i_n2]);
    let mut n3 = open(tmp.path(), "n3", &g, &set, &kps[i_n3]);

    // ---- Round 0: X proposes A; X, N1, N2 prevote + precommit A. N3 sees nothing.
    let out_x = x.start_round(0, vec![], TS + 1_000).unwrap();
    let proposal_a = out_x[0].clone();
    let pv_x = votes(&out_x);
    let pv_n1 = votes(&n1.on_message(proposal_a.clone()).unwrap().outbound);
    let pv_n2 = votes(&n2.on_message(proposal_a.clone()).unwrap().outbound);

    let mut pc_n1 = vec![];
    for m in pv_x.iter().chain(pv_n2.iter()) {
        pc_n1.extend(votes(&n1.on_message(m.clone()).unwrap().outbound));
    }
    let mut pc_n2 = vec![];
    for m in pv_x.iter().chain(pv_n1.iter()) {
        pc_n2.extend(votes(&n2.on_message(m.clone()).unwrap().outbound));
    }
    for m in pv_n1.iter().chain(pv_n2.iter()) {
        x.on_message(m.clone()).unwrap();
    }
    let mut hash_a = None;
    for m in pc_n1.iter().chain(pc_n2.iter()) {
        if let Some((sealed, _)) = x.on_message(m.clone()).unwrap().finalized {
            hash_a = Some(sealed.block.hash().unwrap());
        }
    }
    let hash_a = hash_a.expect("X finalized block A with a 3/4 QC");
    assert_eq!(n1.locked_value(), Some(hash_a));
    assert_eq!(n2.locked_value(), Some(hash_a));
    let n1_precommit_before = pc_n1[0].clone();

    // ---- N1 and N2 crash and cold-restart from redb + bft.wal.
    drop(n1);
    drop(n2);
    let mut n1 = open(tmp.path(), "n1", &g, &set, &kps[i_n1]);
    let mut n2 = open(tmp.path(), "n2", &g, &set, &kps[i_n2]);

    for e in [&n1, &n2] {
        assert_eq!(e.height(), 1);
        assert_eq!(e.round(), 0, "resumes at the highest recorded round");
        assert_eq!(e.step(), BftStep::Precommit, "resumes at the recorded step");
        assert_eq!(e.locked_value(), Some(hash_a), "lock survives the restart");
        assert_eq!(e.locked_round(), Some(0));
        assert_eq!(e.valid_value_hash(), Some(hash_a));
        assert_eq!(e.valid_round(), Some(0));
    }
    // The restarted node re-broadcasts its recorded precommit verbatim (no new signature).
    assert!(
        n1.rebroadcast_messages().contains(&n1_precommit_before),
        "restarted validator must re-broadcast its recorded precommit byte-for-byte"
    );

    // Everyone still at height 1 times out of round 0 into round 1.
    for e in [&mut n1, &mut n2, &mut n3] {
        while e.round() < 1 {
            let _ = e.on_timeout().unwrap();
        }
        assert_eq!(e.round(), 1);
        assert_eq!(e.step(), BftStep::Propose);
    }

    // ---- Round 1: restarted N1 is proposer and must re-propose its valid value A (vr = 0).
    let out_n1 = n1.start_round(1, vec![], TS + 9_000).unwrap();
    let proposal_b = out_n1[0].clone();
    match &proposal_b {
        ConsensusMessage::Proposal(p) => {
            assert_eq!(
                p.block.hash().unwrap(),
                hash_a,
                "locked proposer re-proposes A"
            );
            assert_eq!(p.valid_round, Some(0));
        }
        other => panic!("expected proposal, got {other:?}"),
    }
    let pv1 = votes(&out_n1);
    let pv2 = votes(&n2.on_message(proposal_b.clone()).unwrap().outbound);
    let pv3 = votes(&n3.on_message(proposal_b.clone()).unwrap().outbound);
    for pv in pv1.iter().chain(pv2.iter()).chain(pv3.iter()) {
        assert_eq!(vote_hash(pv), (VoteType::Prevote, Some(hash_a)));
    }

    let mut pc1 = vec![];
    for m in pv2.iter().chain(pv3.iter()) {
        pc1.extend(votes(&n1.on_message(m.clone()).unwrap().outbound));
    }
    let mut pc2 = vec![];
    for m in pv1.iter().chain(pv3.iter()) {
        pc2.extend(votes(&n2.on_message(m.clone()).unwrap().outbound));
    }
    let mut pc3 = vec![];
    for m in pv1.iter().chain(pv2.iter()) {
        pc3.extend(votes(&n3.on_message(m.clone()).unwrap().outbound));
    }
    for pc in pc1.iter().chain(pc2.iter()).chain(pc3.iter()) {
        assert_eq!(vote_hash(pc), (VoteType::Precommit, Some(hash_a)));
    }

    let mut finalized_by_n1 = None;
    for m in pc2.iter().chain(pc3.iter()) {
        if let Some((sealed, qc)) = n1.on_message(m.clone()).unwrap().finalized {
            qc.verify(&set, g.chain_id).unwrap();
            finalized_by_n1 = Some(sealed.block.hash().unwrap());
        }
    }
    assert_eq!(
        finalized_by_n1,
        Some(hash_a),
        "no fork: N1 finalizes the same block A"
    );
    for e in [&x, &n1] {
        assert_eq!(e.store().chain_meta().unwrap().tip_hash, hash_a);
    }
    // Records below the committed height are pruned: the WAL shrinks back to its header.
    for name in ["x", "n1"] {
        let len = std::fs::metadata(tmp.path().join(name).join("bft.wal"))
            .unwrap()
            .len();
        assert_eq!(
            len,
            eleva_consensus::WAL_HEADER_LEN as u64,
            "{name} WAL pruned on commit"
        );
    }
}

/// A restarted proposer must re-emit the exact proposal it signed before the crash for the same
/// `(height, round)` rather than signing a second, different proposal.
#[test]
fn restarted_proposer_reemits_identical_proposal_instead_of_signing_a_new_one() {
    let tmp = tempdir().unwrap();
    let (kps, set) = four();
    let g = genesis(Address::from_public_key(kp(0x98).public_key()));
    let p0 = set.proposer_for(1, 0).address;
    let i_p = kps
        .iter()
        .position(|k| Address::from_public_key(k.public_key()) == p0)
        .unwrap();

    let mut p = open(tmp.path(), "p", &g, &set, &kps[i_p]);
    let first = p.start_round(0, vec![], TS + 1_000).unwrap();
    assert_eq!(first.len(), 2, "proposal + own prevote");
    drop(p);

    let mut p = open(tmp.path(), "p", &g, &set, &kps[i_p]);
    assert_eq!(p.round(), 0);
    assert_eq!(p.step(), BftStep::Prevote);
    assert_eq!(
        p.rebroadcast_messages(),
        first,
        "re-broadcast is byte-identical"
    );

    // A later wall-clock timestamp would produce a different block if a new proposal were signed.
    let again = p.start_round(0, vec![], TS + 5_000).unwrap();
    assert_eq!(again, first, "same signed proposal and same signed prevote");
    match &again[0] {
        ConsensusMessage::Proposal(prop) => {
            let original: &Proposal = match &first[0] {
                ConsensusMessage::Proposal(o) => o,
                _ => unreachable!(),
            };
            assert_eq!(prop.signature, original.signature);
        }
        other => panic!("expected proposal, got {other:?}"),
    }
}
