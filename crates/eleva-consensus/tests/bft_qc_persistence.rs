//! Regression tests for audit finding #2: quorum certificates were kept only in an unbounded
//! in-memory map (`qcs_by_height`), so a restarted validator could no longer serve block sync and
//! the BFT engine booted on a tip it could not prove final.
//!
//! After the fix every QC is written in the same `redb` write transaction as its block, sync is
//! served from storage, and engine boot verifies the stored tip (proposer in the validator set and
//! stored QC certifying exactly the tip block).

use eleva_consensus::{
    ConsensusError, ConsensusMessage, FinalizedBlock, QuorumCertificate, TendermintEngine,
    ValidatorInfo, ValidatorSet, load_finalized_block,
};
use eleva_core::{
    CanonicalCodec, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, produce_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::collections::VecDeque;
use std::path::Path;
use tempfile::tempdir;

const TS: u64 = 1_700_000_000_000;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

fn four() -> (Vec<KeyPair>, ValidatorSet) {
    let raw = [kp(0x51), kp(0x52), kp(0x53), kp(0x54)];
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

fn genesis() -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: TS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp(0x9A).public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    }
}

fn chain_cfg(g: &GenesisConfig) -> ChainConfig {
    ChainConfig {
        chain_id: g.chain_id,
        min_tx_fee: g.min_tx_fee,
    }
}

fn open(
    dir: &Path,
    i: usize,
    g: &GenesisConfig,
    set: &ValidatorSet,
    k: &KeyPair,
) -> TendermintEngine<RedbLedgerStore> {
    let store = RedbLedgerStore::open_or_create(dir.join(format!("n{i}.redb"))).unwrap();
    TendermintEngine::initialize_or_load(store, g, set.clone(), k.clone()).unwrap()
}

/// Runs one height of fully connected in-process consensus until every engine finalizes it.
fn finalize_one_height(
    engines: &mut [TendermintEngine<RedbLedgerStore>],
    set: &ValidatorSet,
    ts: u64,
) {
    let height = engines[0].height();
    let proposer = set.proposer_for(height, 0).address;
    let p = engines
        .iter()
        .position(|e| e.local_address() == proposer)
        .unwrap();
    let mut queue: VecDeque<(usize, ConsensusMessage)> = engines[p]
        .start_round(0, vec![], ts)
        .unwrap()
        .into_iter()
        .map(|m| (p, m))
        .collect();
    while let Some((from, msg)) = queue.pop_front() {
        for (i, e) in engines.iter_mut().enumerate() {
            if i == from || e.height() > height {
                continue;
            }
            for out in e.on_message(msg.clone()).unwrap().outbound {
                queue.push_back((i, out));
            }
        }
    }
    for e in engines.iter() {
        assert_eq!(
            e.height(),
            height + 1,
            "every engine finalized height {height}"
        );
    }
}

#[test]
fn qcs_survive_restart_and_sync_is_served_from_storage() {
    let tmp = tempdir().unwrap();
    let (kps, set) = four();
    let g = genesis();
    let mut engines: Vec<_> = (0..4)
        .map(|i| open(tmp.path(), i, &g, &set, &kps[i]))
        .collect();
    finalize_one_height(&mut engines, &set, TS + 1_000);
    finalize_one_height(&mut engines, &set, TS + 2_000);
    let tip_hash = engines[0].store().chain_meta().unwrap().tip_hash;
    drop(engines);

    // Cold restart: before the fix the QC map was empty after restart and sync could not be
    // served; now the QCs come from storage and engine boot verifies the stored tip QC.
    let engine = open(tmp.path(), 0, &g, &set, &kps[0]);
    assert_eq!(engine.height(), 3);
    for h in 1..=2u64 {
        let qc = engine
            .qc_for_height(h)
            .unwrap()
            .expect("QC persisted with block");
        qc.verify(&set, g.chain_id).unwrap();
        assert_eq!(qc.height, h);
        let fb = load_finalized_block(engine.store(), h)
            .unwrap()
            .expect("servable");
        assert_eq!(fb.qc, qc);
        assert_eq!(fb.block.hash().unwrap(), qc.block_hash);
    }
    assert_eq!(
        engine.qc_for_height(2).unwrap().unwrap().block_hash,
        tip_hash
    );
    assert!(engine.qc_for_height(3).unwrap().is_none());

    // A fresh node can sync both blocks from storage alone and stores the QCs itself.
    let fresh_dir = tempdir().unwrap();
    let mut fresh = open(fresh_dir.path(), 0, &g, &set, &kps[1]);
    for h in 1..=2u64 {
        let fb = load_finalized_block(engine.store(), h).unwrap().unwrap();
        fresh.apply_finalized_block(fb).unwrap();
    }
    assert_eq!(fresh.store().chain_meta().unwrap().tip_hash, tip_hash);
    assert!(fresh.qc_for_height(2).unwrap().is_some());
    drop(fresh);
    let reopened = open(fresh_dir.path(), 0, &g, &set, &kps[1]);
    assert_eq!(
        reopened.height(),
        3,
        "synced node reboots with verified stored tip QC"
    );
}

#[test]
fn boot_refuses_tip_without_qc_with_bad_qc_or_with_foreign_proposer() {
    let (kps, set) = four();
    let g = genesis();
    let cc = chain_cfg(&g);

    // (a) Tip committed without a QC (ledger written by an older build): clear error.
    {
        let tmp = tempdir().unwrap();
        let e = open(tmp.path(), 0, &g, &set, &kps[0]);
        let proposer = set.proposer_for(1, 0).address;
        let pk = kps
            .iter()
            .find(|k| Address::from_public_key(k.public_key()) == proposer)
            .unwrap();
        let tip = e.store().get_tip_block().unwrap();
        let state = e.store().load_world_state().unwrap();
        let (b1, s1) = produce_block(&tip.header, &state, vec![], pk, TS + 1_000, &cc).unwrap();
        e.store().commit_block(&b1, &s1).unwrap();
        drop(e);
        let store = RedbLedgerStore::open_or_create(tmp.path().join("n0.redb")).unwrap();
        let err = TendermintEngine::initialize_or_load(store, &g, set.clone(), kps[0].clone())
            .err()
            .expect("boot must fail");
        assert!(
            matches!(err, ConsensusError::MissingFinalityProof { height: 1 }),
            "got {err:?}"
        );
        assert!(err.to_string().contains("resync"));
    }

    // (b) Tip stored with a QC lacking quorum: refused.
    {
        let tmp = tempdir().unwrap();
        let mut engines: Vec<_> = (0..4)
            .map(|i| open(tmp.path(), i, &g, &set, &kps[i]))
            .collect();
        finalize_one_height(&mut engines, &set, TS + 1_000);
        let good_qc = engines[0].qc_for_height(1).unwrap().unwrap();
        let tip = engines[0].store().get_tip_block().unwrap();
        let state = engines[0].store().load_world_state().unwrap();
        let proposer = set.proposer_for(2, 0).address;
        let pk = kps
            .iter()
            .find(|k| Address::from_public_key(k.public_key()) == proposer)
            .unwrap();
        let (b2, s2) = produce_block(&tip.header, &state, vec![], pk, TS + 2_000, &cc).unwrap();
        // Re-use height-1 precommits: wrong height/hash for block 2 -> must not certify it.
        let forged = QuorumCertificate {
            height: 2,
            block_hash: b2.hash().unwrap(),
            precommits: good_qc.precommits[..2].to_vec(),
            ..good_qc
        };
        engines[0]
            .store()
            .commit_finalized_block(&b2, &s2, &forged.encode_canonical().unwrap())
            .unwrap();
        drop(engines);
        let store = RedbLedgerStore::open_or_create(tmp.path().join("n0.redb")).unwrap();
        let err = TendermintEngine::initialize_or_load(store, &g, set.clone(), kps[0].clone())
            .err()
            .expect("boot must fail");
        assert!(
            matches!(err, ConsensusError::InvalidStoredTip(_)),
            "got {err:?}"
        );
    }

    // (c) Tip proposed by a key outside the validator set: refused before QC inspection.
    {
        let tmp = tempdir().unwrap();
        let e = open(tmp.path(), 0, &g, &set, &kps[0]);
        let outsider = kp(0x77);
        let tip = e.store().get_tip_block().unwrap();
        let state = e.store().load_world_state().unwrap();
        let (b1, s1) =
            produce_block(&tip.header, &state, vec![], &outsider, TS + 1_000, &cc).unwrap();
        e.store()
            .commit_finalized_block(&b1, &s1, b"not-a-qc")
            .unwrap();
        drop(e);
        let store = RedbLedgerStore::open_or_create(tmp.path().join("n0.redb")).unwrap();
        let err = TendermintEngine::initialize_or_load(store, &g, set.clone(), kps[0].clone())
            .err()
            .expect("boot must fail");
        assert!(
            matches!(&err, ConsensusError::InvalidStoredTip(msg) if msg.contains("not in the validator set")),
            "got {err:?}"
        );
    }
}

#[test]
fn apply_finalized_block_rejects_wrong_height_and_parent_before_qc_verification() {
    let tmp = tempdir().unwrap();
    let (kps, set) = four();
    let g = genesis();
    let cc = chain_cfg(&g);
    let mut e = open(tmp.path(), 0, &g, &set, &kps[0]);
    let tip = e.store().get_tip_block().unwrap();
    let state = e.store().load_world_state().unwrap();
    let proposer = set.proposer_for(1, 0).address;
    let pk = kps
        .iter()
        .find(|k| Address::from_public_key(k.public_key()) == proposer)
        .unwrap();
    let (b1, s1) = produce_block(&tip.header, &state, vec![], pk, TS + 1_000, &cc).unwrap();
    let (b2_far, _) = produce_block(&b1.header, &s1, vec![], pk, TS + 2_000, &cc).unwrap();

    // An empty QC would fail verification with InsufficientQuorum; the cheap height check must
    // reject the block first (no ML-DSA verification work for obviously useless blocks).
    let empty_qc = |b: &eleva_core::Block| QuorumCertificate {
        chain_id: g.chain_id,
        height: b.header.height,
        round: 0,
        block_hash: b.hash().unwrap(),
        precommits: vec![],
    };
    let err = e
        .apply_finalized_block(FinalizedBlock {
            qc: empty_qc(&b2_far),
            block: b2_far.clone(),
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            ConsensusError::Core(CoreError::InvalidBlockHeight {
                expected: 1,
                actual: 2
            })
        ),
        "got {err:?}"
    );

    // Right height, wrong parent: rejected by the prev_hash check before QC verification.
    let mut header_other_parent = tip.header.clone();
    header_other_parent.timestamp_ms += 1;
    let (b1_wrong_parent, _) =
        produce_block(&header_other_parent, &state, vec![], pk, TS + 1_000, &cc).unwrap();
    let err = e
        .apply_finalized_block(FinalizedBlock {
            qc: empty_qc(&b1_wrong_parent),
            block: b1_wrong_parent,
        })
        .unwrap_err();
    assert!(
        matches!(err, ConsensusError::Core(CoreError::InvalidPrevHash { .. })),
        "got {err:?}"
    );

    // Correct block with an empty QC still fails on the QC.
    let err = e
        .apply_finalized_block(FinalizedBlock {
            qc: empty_qc(&b1),
            block: b1,
        })
        .unwrap_err();
    assert!(
        matches!(err, ConsensusError::InsufficientQuorum { .. }),
        "got {err:?}"
    );
    assert_eq!(e.store().chain_meta().unwrap().tip_height, 0);
}
