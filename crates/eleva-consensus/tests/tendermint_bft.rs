use eleva_consensus::{
    BftStep, ConsensusError, ConsensusMessage, ConsensusMode, EquivocationEvidence, FinalityStatus,
    FinalizedBlock, Proposal, QuorumCertificate, TendermintEngine, ValidatorInfo, ValidatorSet,
    Vote, VoteType,
};
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE,
    GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC, Transaction, UnsignedTransaction,
    produce_block,
};
use eleva_crypto::{Address, CryptoError, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::collections::{BTreeSet, VecDeque};
use tempfile::{TempDir, tempdir};

const GENESIS_TIMESTAMP_MS: u64 = 1_700_000_000_000;
const ALICE_GENESIS_ELV: u64 = 60_000_000 * BASE_UNITS_PER_ELV;
const BOB_GENESIS_ELV: u64 = 40_000_000 * BASE_UNITS_PER_ELV;

fn deterministic_keypair(seed_byte: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair generation must succeed")
}

fn genesis_100m_elv(alice: Address, bob: Address) -> GenesisConfig {
    assert_eq!(ALICE_GENESIS_ELV + BOB_GENESIS_ELV, MAX_SUPPLY_ATOMIC);
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: GENESIS_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice,
                amount: ALICE_GENESIS_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob,
                amount: BOB_GENESIS_ELV,
                label: "bob".into(),
            },
        ],
    }
}

fn signed_transfer(
    chain_id: u64,
    sender_kp: &KeyPair,
    recipient: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    memo: &[u8],
) -> Transaction {
    let sender = Address::from_public_key(sender_kp.public_key());
    UnsignedTransaction::new_transfer(
        chain_id,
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

/// Real 4-node Tendermint BFT test cluster backed by independent per-node `RedbLedgerStore` DBs.
/// Nodes are indexed in canonical `ValidatorSet` order (`0..4`).
struct BftCluster {
    _tmp: TempDir,
    validators: ValidatorSet,
    keypairs: Vec<KeyPair>,
    engines: Vec<TendermintEngine<RedbLedgerStore>>,
    genesis_cfg: GenesisConfig,
    genesis_hash: Hash384,
}

impl BftCluster {
    fn new(alice: Address, bob: Address) -> Self {
        let tmp = tempdir().expect("create tempdir");
        let raw_kps = [
            deterministic_keypair(0x01),
            deterministic_keypair(0x02),
            deterministic_keypair(0x03),
            deterministic_keypair(0x04),
        ];
        let infos = raw_kps
            .iter()
            .map(|kp| ValidatorInfo::new(kp.public_key().clone(), 1).expect("validator info"))
            .collect();
        let validators = ValidatorSet::new(infos).expect("build 4-validator set");
        assert_eq!(validators.len(), 4);
        assert_eq!(validators.total_voting_power(), 4);
        assert_eq!(validators.quorum_threshold(), 3);

        // Order keypairs to match canonical `ValidatorSet` ascending address order.
        let keypairs: Vec<KeyPair> = validators
            .validators()
            .iter()
            .map(|info| {
                raw_kps
                    .iter()
                    .find(|kp| Address::from_public_key(kp.public_key()) == info.address)
                    .expect("matching keypair")
                    .clone()
            })
            .collect();

        let genesis_cfg = genesis_100m_elv(alice, bob);
        let (genesis_block, _) = genesis_cfg.build_genesis().expect("build genesis");
        let genesis_hash = genesis_block.hash().expect("genesis hash");

        let mut engines = Vec::with_capacity(4);
        for (idx, kp) in keypairs.iter().enumerate() {
            let db_path = tmp.path().join(format!("validator_{idx}")).join("ledger.redb");
            let store = RedbLedgerStore::open_or_create(&db_path).expect("open per-node redb");
            let engine = TendermintEngine::initialize_or_load(
                store,
                &genesis_cfg,
                validators.clone(),
                kp.clone(),
            )
            .expect("initialize TendermintEngine");
            assert_eq!(engine.mode(), ConsensusMode::TendermintBft);
            assert_eq!(engine.height(), 1);
            assert_eq!(engine.round(), 0);
            assert_eq!(engine.step(), BftStep::Propose);
            engines.push(engine);
        }

        Self {
            _tmp: tmp,
            validators,
            keypairs,
            engines,
            genesis_cfg,
            genesis_hash,
        }
    }

    fn index_of(&self, addr: &Address) -> usize {
        self.engines
            .iter()
            .position(|e| e.local_address() == *addr)
            .expect("validator address must exist in cluster")
    }

    /// Delivers queued messages among `participants`, roundtripping every message through the real
    /// canonical ECBE wire codec (`encode_canonical` -> `decode_canonical`) to test real P2P bytes.
    fn pump_gossip(
        &mut self,
        participants: &[usize],
        mut queue: VecDeque<(usize, ConsensusMessage)>,
    ) -> Vec<(usize, EquivocationEvidence)> {
        let mut observed_equivocations = Vec::new();
        while let Some((sender_idx, msg)) = queue.pop_front() {
            let wire_bytes = msg
                .encode_canonical()
                .expect("canonical ECBE encode ConsensusMessage");
            let decoded = ConsensusMessage::decode_canonical(&wire_bytes)
                .expect("canonical ECBE decode ConsensusMessage");
            assert_eq!(decoded, msg);

            for &peer_idx in participants {
                if peer_idx == sender_idx {
                    continue;
                }
                let step_res = self.engines[peer_idx]
                    .on_message(decoded.clone())
                    .expect("honest peer must process valid consensus message");
                if let Some(ev) = step_res.equivocation {
                    observed_equivocations.push((peer_idx, ev));
                }
                for out in step_res.outbound {
                    queue.push_back((peer_idx, out));
                }
            }
        }
        observed_equivocations
    }

    fn verify_all_nodes_invariants(&self, indices: &[usize], expected_height: u64) -> Hash384 {
        let mut reference_hash: Option<Hash384> = None;
        let mut reference_state_root: Option<Hash384> = None;

        for &idx in indices {
            let engine = &self.engines[idx];
            assert_eq!(engine.height(), expected_height + 1);
            let meta = engine
                .store()
                .verify_integrity(Some(self.genesis_hash))
                .expect("redb full integrity verification");
            assert_eq!(meta.tip_height, expected_height);
            assert_eq!(meta.genesis_supply, MAX_SUPPLY_ATOMIC);
            assert_eq!(meta.total_burned, 0);

            let tip = engine.store().get_tip_block().expect("tip block");
            let tip_hash = tip.hash().expect("tip hash");
            assert_eq!(meta.tip_hash, tip_hash);

            let state = engine.store().load_world_state().expect("world state");
            state
                .verify_supply_invariant()
                .expect("exact 100M ELV supply conservation");
            assert_eq!(
                state
                    .total_circulating_supply()
                    .expect("total circulating supply"),
                MAX_SUPPLY_ATOMIC
            );
            let state_root = state.state_root();
            assert_eq!(tip.header.state_root, state_root);

            if let Some(ref_h) = reference_hash {
                assert_eq!(tip_hash, ref_h, "node {idx} diverged on tip_hash");
            } else {
                reference_hash = Some(tip_hash);
            }
            if let Some(ref_sr) = reference_state_root {
                assert_eq!(state_root, ref_sr, "node {idx} diverged on state_root");
            } else {
                reference_state_root = Some(state_root);
            }

            if expected_height > 0 {
                let qc = engine
                    .qc_for_height(expected_height)
                    .expect("read stored QC")
                    .expect("QC persisted for finalized height");
                assert_eq!(qc.height, expected_height);
                assert_eq!(qc.block_hash, tip_hash);
                assert!(qc.precommits.len() >= 3);
                let power = qc
                    .verify(&self.validators, self.genesis_cfg.chain_id)
                    .expect("QC ML-DSA-87 verification");
                assert!(power >= 3);
                let distinct: BTreeSet<Address> =
                    qc.precommits.iter().map(|v| v.validator).collect();
                assert_eq!(distinct.len(), qc.precommits.len());
            }
        }

        reference_hash.expect("at least one validator checked")
    }
}

#[test]
fn four_node_bft_normal_finality_over_three_heights() {
    let alice_kp = deterministic_keypair(0xA1);
    let bob_kp = deterministic_keypair(0xB2);
    let carol_kp = deterministic_keypair(0xC3);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());
    let carol = Address::from_public_key(carol_kp.public_key());

    let mut cluster = BftCluster::new(alice, bob);
    let chain_id = cluster.genesis_cfg.chain_id;
    let all_nodes = [0usize, 1, 2, 3];

    // Real ML-DSA-87 transfers across 3 consecutive heights.
    let tx_h1 = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        1_000_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"height-1-alice-to-bob",
    );
    let tx_h2_a = signed_transfer(
        chain_id,
        &bob_kp,
        alice,
        250_000 * BASE_UNITS_PER_ELV,
        25_000,
        0,
        b"height-2-bob-to-alice",
    );
    let tx_h2_b = signed_transfer(
        chain_id,
        &alice_kp,
        carol,
        500_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"height-2-alice-to-carol",
    );
    let tx_h3 = signed_transfer(
        chain_id,
        &carol_kp,
        bob,
        100_000 * BASE_UNITS_PER_ELV,
        15_000,
        0,
        b"height-3-carol-to-bob",
    );

    let height_batches: Vec<(u64, Vec<Transaction>, u64)> = vec![
        (1, vec![tx_h1], GENESIS_TIMESTAMP_MS + 1_000),
        (2, vec![tx_h2_a, tx_h2_b], GENESIS_TIMESTAMP_MS + 2_000),
        (3, vec![tx_h3], GENESIS_TIMESTAMP_MS + 3_000),
    ];

    let mut proposers = Vec::new();
    for (expected_height, txs, ts) in height_batches {
        let proposer_addr = cluster.validators.proposer_for(expected_height, 0).address;
        proposers.push(proposer_addr);

        let mut queue = VecDeque::new();
        for &idx in &all_nodes {
            assert_eq!(cluster.engines[idx].height(), expected_height);
            let out = cluster.engines[idx]
                .start_round(0, txs.clone(), ts)
                .expect("start round 0");
            if cluster.engines[idx].local_address() == proposer_addr {
                assert_eq!(out.len(), 2, "proposer emits Proposal + own Prevote");
            } else {
                assert!(out.is_empty());
            }
            for m in out {
                queue.push_back((idx, m));
            }
        }

        let equivs = cluster.pump_gossip(&all_nodes, queue);
        assert!(equivs.is_empty(), "no equivocations in honest execution");

        cluster.verify_all_nodes_invariants(&all_nodes, expected_height);
    }

    // Verify exact final balances and nonces across all 4 independent redb databases.
    let expected_alice = ALICE_GENESIS_ELV
        - (1_000_000 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE)
        + (250_000 * BASE_UNITS_PER_ELV)
        - (500_000 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE);
    let expected_bob = BOB_GENESIS_ELV
        + (1_000_000 * BASE_UNITS_PER_ELV)
        - (250_000 * BASE_UNITS_PER_ELV + 25_000)
        + (100_000 * BASE_UNITS_PER_ELV);
    let expected_carol = (500_000 * BASE_UNITS_PER_ELV) - (100_000 * BASE_UNITS_PER_ELV + 15_000);

    for &idx in &all_nodes {
        let store = cluster.engines[idx].store();
        let alice_acct = store.get_account(&alice).expect("alice acct");
        let bob_acct = store.get_account(&bob).expect("bob acct");
        let carol_acct = store.get_account(&carol).expect("carol acct");

        assert_eq!(alice_acct.balance, expected_alice);
        assert_eq!(alice_acct.nonce, 2);
        assert_eq!(bob_acct.balance, expected_bob);
        assert_eq!(bob_acct.nonce, 1);
        assert_eq!(carol_acct.balance, expected_carol);
        assert_eq!(carol_acct.nonce, 1);

        // Verify fee credits went to each height's round-0 proposer.
        assert_eq!(store.get_account(&proposers[0]).expect("p1").balance, DEFAULT_MIN_TX_FEE);
        assert_eq!(
            store.get_account(&proposers[1]).expect("p2").balance,
            25_000 + DEFAULT_MIN_TX_FEE
        );
        assert_eq!(store.get_account(&proposers[2]).expect("p3").balance, 15_000);
    }
}

#[test]
fn offline_proposer_fault_tolerance_and_catchup_sync() {
    let alice_kp = deterministic_keypair(0xA2);
    let bob_kp = deterministic_keypair(0xB3);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let mut cluster = BftCluster::new(alice, bob);
    let chain_id = cluster.genesis_cfg.chain_id;

    // Identify designated round-0 proposer for Height 1 and take it OFFLINE.
    let offline_addr = cluster.validators.proposer_for(1, 0).address;
    let offline_idx = cluster.index_of(&offline_addr);
    let online: Vec<usize> = (0..4).filter(|&i| i != offline_idx).collect();
    assert_eq!(online.len(), 3);

    let tx1 = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        5_000_000 * BASE_UNITS_PER_ELV,
        20_000,
        0,
        b"round-1-after-offline-proposer",
    );

    // Round 0: only online nodes start round 0; none is the round-0 proposer.
    for &idx in &online {
        let out = cluster.engines[idx]
            .start_round(0, vec![tx1.clone()], GENESIS_TIMESTAMP_MS + 1_000)
            .expect("start round 0");
        assert!(out.is_empty());
        assert_eq!(cluster.engines[idx].step(), BftStep::Propose);
    }

    // Round 0 proposal timeout: all 3 online nodes emit Prevote(nil), form a 3/4 nil polka,
    // emit Precommit(nil), form a 3/4 nil precommit quorum, and advance cleanly to Round 1!
    let mut timeout_queue = VecDeque::new();
    for &idx in &online {
        let out = cluster.engines[idx].on_timeout().expect("propose timeout");
        assert_eq!(out.len(), 1, "each online node emits Prevote(nil)");
        for m in out {
            timeout_queue.push_back((idx, m));
        }
    }
    let equivs = cluster.pump_gossip(&online, timeout_queue);
    assert!(equivs.is_empty());

    // Confirm all 3 online nodes cleanly advanced to height=1, round=1, step=Propose without committing.
    for &idx in &online {
        assert_eq!(cluster.engines[idx].height(), 1);
        assert_eq!(cluster.engines[idx].round(), 1);
        assert_eq!(cluster.engines[idx].step(), BftStep::Propose);
        assert_eq!(cluster.engines[idx].store().chain_meta().expect("meta").tip_height, 0);
    }

    // Round 1: honest round-1 proposer is online and drives 3-of-4 BFT finality.
    let r1_proposer = cluster.validators.proposer_for(1, 1).address;
    assert_ne!(r1_proposer, offline_addr);
    let mut r1_queue = VecDeque::new();
    for &idx in &online {
        let out = cluster.engines[idx]
            .start_round(1, vec![tx1.clone()], GENESIS_TIMESTAMP_MS + 2_000)
            .expect("start round 1");
        if cluster.engines[idx].local_address() == r1_proposer {
            assert_eq!(out.len(), 2);
        } else {
            assert!(out.is_empty());
        }
        for m in out {
            r1_queue.push_back((idx, m));
        }
    }
    let equivs = cluster.pump_gossip(&online, r1_queue);
    assert!(equivs.is_empty());

    // All 3 online nodes finalized Block 1 at round 1 with a valid 3-of-4 ML-DSA-87 QC!
    let finalized_hash = cluster.verify_all_nodes_invariants(&online, 1);
    let finalized_block = cluster.engines[online[0]]
        .store()
        .get_block_by_height(1)
        .expect("load block 1")
        .expect("block 1 exists");
    let qc = cluster.engines[online[0]]
        .qc_for_height(1)
        .expect("read stored QC")
        .expect("QC for height 1");
    assert_eq!(qc.round, 1);
    assert_eq!(qc.precommits.len(), 3);
    assert!(
        qc.precommits.iter().all(|v| v.validator != offline_addr),
        "offline validator did not sign QC"
    );

    // Offline 4th validator is still at genesis (tip_height == 0).
    assert_eq!(cluster.engines[offline_idx].height(), 1);
    assert_eq!(
        cluster.engines[offline_idx]
            .store()
            .chain_meta()
            .expect("offline meta")
            .tip_height,
        0
    );
    assert_eq!(
        cluster.engines[offline_idx]
            .store()
            .get_account(&alice)
            .expect("alice")
            .balance,
        ALICE_GENESIS_ELV
    );

    // Bring 4th validator back online and feed FinalizedBlock over ECBE wire encoding.
    let fb_wire = FinalizedBlock {
        block: finalized_block,
        qc,
    }
    .encode_canonical()
    .expect("encode FinalizedBlock");
    let fb_decoded = FinalizedBlock::decode_canonical(&fb_wire).expect("decode FinalizedBlock");

    let sealed = cluster.engines[offline_idx]
        .apply_finalized_block(fb_decoded)
        .expect("offline validator must validate 3/4 ML-DSA-87 QC and commit Block 1");
    assert_eq!(
        sealed.finality,
        FinalityStatus::BftFinalized {
            height: 1,
            round: 1,
            block_hash: finalized_hash,
            quorum_signatures: 3,
        }
    );

    // All 4 nodes now match identically on height, hash, state_root, balances, nonces, and 100M supply!
    let all_hash = cluster.verify_all_nodes_invariants(&[0, 1, 2, 3], 1);
    assert_eq!(all_hash, finalized_hash);

    let expected_alice = ALICE_GENESIS_ELV - (5_000_000 * BASE_UNITS_PER_ELV + 20_000);
    let expected_bob = BOB_GENESIS_ELV + 5_000_000 * BASE_UNITS_PER_ELV;
    for engine in &cluster.engines {
        let store = engine.store();
        assert_eq!(store.get_account(&alice).expect("alice").balance, expected_alice);
        assert_eq!(store.get_account(&alice).expect("alice").nonce, 1);
        assert_eq!(store.get_account(&bob).expect("bob").balance, expected_bob);
        assert_eq!(store.get_account(&r1_proposer).expect("proposer").balance, 20_000);
    }
}

#[test]
fn byzantine_equivocation_detection_and_safety() {
    let alice_kp = deterministic_keypair(0xA3);
    let bob_kp = deterministic_keypair(0xB4);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let mut cluster = BftCluster::new(alice, bob);
    let chain_id = cluster.genesis_cfg.chain_id;

    // Select an honest round-0 proposer and a separate Byzantine validator.
    let proposer_addr = cluster.validators.proposer_for(1, 0).address;
    let proposer_idx = cluster.index_of(&proposer_addr);
    let byz_idx = (proposer_idx + 1) % 4;
    let byz_addr = cluster.engines[byz_idx].local_address();
    let byz_kp = cluster.keypairs[byz_idx].clone();
    let honest: Vec<usize> = (0..4).filter(|&i| i != byz_idx).collect();
    assert_eq!(honest.len(), 3);

    let tx = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        750_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"honest-tx-under-byzantine-attack",
    );

    // Honest proposer produces Block 1 (hash_a) at (height=1, round=0).
    let proposer_out = cluster.engines[proposer_idx]
        .start_round(0, vec![tx], GENESIS_TIMESTAMP_MS + 1_000)
        .expect("proposer start round");
    assert_eq!(proposer_out.len(), 2);

    let hash_a = match &proposer_out[0] {
        ConsensusMessage::Proposal(p) => p.block.hash().expect("hash_a"),
        other => panic!("expected Proposal first, got {other:?}"),
    };
    let hash_b = Hash384([0xEE; 48]);
    assert_ne!(hash_a, hash_b);

    // Byzantine validator double-signs TWO conflicting ML-DSA-87 Prevotes at (height=1, round=0).
    // Deliver fake `hash_b` FIRST so Byzantine's vote never helps `hash_a`, then deliver `hash_a`!
    let byz_prevote_b =
        Vote::sign_new(chain_id, 1, 0, VoteType::Prevote, Some(hash_b), &byz_kp)
            .expect("sign byz prevote B");
    let byz_prevote_a =
        Vote::sign_new(chain_id, 1, 0, VoteType::Prevote, Some(hash_a), &byz_kp)
            .expect("sign byz prevote A");

    // Also double-sign TWO conflicting ML-DSA-87 Precommits at (height=1, round=0).
    let byz_precommit_b =
        Vote::sign_new(chain_id, 1, 0, VoteType::Precommit, Some(hash_b), &byz_kp)
            .expect("sign byz precommit B");
    let byz_precommit_a =
        Vote::sign_new(chain_id, 1, 0, VoteType::Precommit, Some(hash_a), &byz_kp)
            .expect("sign byz precommit A");

    // Feed both conflicting Prevotes to every honest validator and assert immediate detection.
    for &idx in &honest {
        let r1 = cluster.engines[idx]
            .on_message(ConsensusMessage::Vote(byz_prevote_b.clone()))
            .expect("first byz prevote is syntactically valid");
        assert!(r1.equivocation.is_none());

        let r2 = cluster.engines[idx]
            .on_message(ConsensusMessage::Vote(byz_prevote_a.clone()))
            .expect("second conflicting byz prevote triggers equivocation evidence");
        let evidence = r2
            .equivocation
            .expect("honest node MUST emit EquivocationEvidence on double-vote");

        let accused = evidence
            .verify(&cluster.validators, chain_id)
            .expect("EquivocationEvidence ML-DSA-87 proof must verify");
        assert_eq!(accused, byz_addr);
        assert_eq!(evidence.vote_a.block_hash, Some(hash_b));
        assert_eq!(evidence.vote_b.block_hash, Some(hash_a));
        assert_eq!(cluster.engines[idx].equivocations().len(), 1);
    }

    // Feed conflicting Precommits as well -> also captured as cryptographic EquivocationEvidence.
    for &idx in &honest {
        let r1 = cluster.engines[idx]
            .on_message(ConsensusMessage::Vote(byz_precommit_b.clone()))
            .expect("first byz precommit");
        assert!(r1.equivocation.is_none());

        let r2 = cluster.engines[idx]
            .on_message(ConsensusMessage::Vote(byz_precommit_a.clone()))
            .expect("second conflicting byz precommit");
        let evidence = r2
            .equivocation
            .expect("honest node MUST emit EquivocationEvidence on Precommit equivocation");
        assert_eq!(
            evidence
                .verify(&cluster.validators, chain_id)
                .expect("verify precommit evidence"),
            byz_addr
        );
        assert_eq!(cluster.engines[idx].equivocations().len(), 2);
    }

    // Negative check on EquivocationEvidence::verify: identical votes must NOT be accepted as evidence.
    let fake_evidence = EquivocationEvidence {
        vote_a: byz_prevote_a.clone(),
        vote_b: byz_prevote_a,
    };
    assert!(matches!(
        fake_evidence.verify(&cluster.validators, chain_id),
        Err(ConsensusError::InvalidEquivocationEvidence(_))
    ));

    // Now deliver the honest proposer's Proposal & Prevote among the 3 honest validators:
    // BFT safety & liveness MUST hold — all 3 honest validators finalize `hash_a` with a 3/4 QC!
    let mut queue = VecDeque::new();
    for m in proposer_out {
        queue.push_back((proposer_idx, m));
    }
    let extra_equivs = cluster.pump_gossip(&honest, queue);
    assert!(extra_equivs.is_empty());

    let committed_hash = cluster.verify_all_nodes_invariants(&honest, 1);
    assert_eq!(committed_hash, hash_a);

    for &idx in &honest {
        let qc = cluster.engines[idx]
            .qc_for_height(1)
            .expect("read stored QC")
            .expect("QC");
        assert_eq!(qc.block_hash, hash_a);
        assert_eq!(qc.precommits.len(), 3);
        assert!(
            qc.precommits.iter().all(|v| v.validator != byz_addr),
            "honest 3/4 quorum finalized independently of Byzantine node"
        );
    }
}

#[test]
fn network_partition_2_vs_2_preserves_safety_and_recovers_on_heal() {
    let alice_kp = deterministic_keypair(0xA4);
    let bob_kp = deterministic_keypair(0xB5);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    let mut cluster = BftCluster::new(alice, bob);
    let chain_id = cluster.genesis_cfg.chain_id;

    // Partition A: [0, 1] (power = 2 < 3), Partition B: [2, 3] (power = 2 < 3).
    let part_a = [0usize, 1];
    let part_b = [2usize, 3];
    let all_nodes = [0usize, 1, 2, 3];

    let tx_a = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        2_000_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"partition-a-tx",
    );
    let tx_b = signed_transfer(
        chain_id,
        &bob_kp,
        alice,
        3_000_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"partition-b-tx",
    );

    // Run 2 full rounds (Round 0: proposer v1 in Partition A; Round 1: proposer v2 in Partition B)
    // under strict 2-vs-2 partition. Neither side can ever reach quorum (2 < 3).
    for round in 0..2u32 {
        let ts = GENESIS_TIMESTAMP_MS + (u64::from(round) + 1) * 1_000;

        let mut q_a = VecDeque::new();
        for &idx in &part_a {
            let out = cluster.engines[idx]
                .start_round(round, vec![tx_a.clone()], ts)
                .expect("start round in part A");
            for m in out {
                q_a.push_back((idx, m));
            }
        }
        cluster.pump_gossip(&part_a, q_a);

        let mut q_b = VecDeque::new();
        for &idx in &part_b {
            let out = cluster.engines[idx]
                .start_round(round, vec![tx_b.clone()], ts + 500)
                .expect("start round in part B");
            for m in out {
                q_b.push_back((idx, m));
            }
        }
        cluster.pump_gossip(&part_b, q_b);

        // Drive timeouts inside each isolated partition until every node advances to `round + 1`.
        for partition in [&part_a, &part_b] {
            while partition
                .iter()
                .any(|&idx| cluster.engines[idx].round() == round)
            {
                let mut q = VecDeque::new();
                for &idx in partition {
                    if cluster.engines[idx].round() == round {
                        let out = cluster.engines[idx].on_timeout().expect("partition timeout");
                        for m in out {
                            q.push_back((idx, m));
                        }
                    }
                }
                cluster.pump_gossip(partition, q);
            }
        }

        // Strict Safety over Liveness: NO node in EITHER partition committed ANY block!
        for &idx in &all_nodes {
            assert_eq!(
                cluster.engines[idx]
                    .store()
                    .chain_meta()
                    .expect("meta")
                    .tip_height,
                0,
                "partitioned node {idx} MUST NOT finalize at round {round}"
            );
            assert_eq!(cluster.engines[idx].height(), 1);
            assert_eq!(cluster.engines[idx].round(), round + 1);
            assert_eq!(cluster.engines[idx].step(), BftStep::Propose);
        }
    }

    // HEAL THE NETWORK PARTITION at Round 2!
    let heal_tx = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        4_250_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"post-partition-heal-tx",
    );
    let mut heal_queue = VecDeque::new();
    for &idx in &all_nodes {
        let out = cluster.engines[idx]
            .start_round(2, vec![heal_tx.clone()], GENESIS_TIMESTAMP_MS + 5_000)
            .expect("start round 2 after heal");
        for m in out {
            heal_queue.push_back((idx, m));
        }
    }
    let equivs = cluster.pump_gossip(&all_nodes, heal_queue);
    assert!(equivs.is_empty());

    // All 4 nodes converge on a single identical Block 1 with valid ML-DSA-87 QC!
    let healed_hash = cluster.verify_all_nodes_invariants(&all_nodes, 1);
    let r2_proposer = cluster.validators.proposer_for(1, 2).address;
    for &idx in &all_nodes {
        let qc = cluster.engines[idx]
            .qc_for_height(1)
            .expect("read stored QC")
            .expect("QC");
        assert_eq!(qc.round, 2);
        assert_eq!(qc.block_hash, healed_hash);
        assert!(qc.precommits.len() >= 3);
        let store = cluster.engines[idx].store();
        assert_eq!(
            store.get_account(&alice).expect("alice").balance,
            ALICE_GENESIS_ELV - (4_250_000 * BASE_UNITS_PER_ELV + DEFAULT_MIN_TX_FEE)
        );
        assert_eq!(
            store.get_account(&bob).expect("bob").balance,
            BOB_GENESIS_ELV + 4_250_000 * BASE_UNITS_PER_ELV
        );
        assert_eq!(
            store.get_account(&r2_proposer).expect("r2 proposer").balance,
            DEFAULT_MIN_TX_FEE
        );
    }
}

#[test]
fn quorum_certificate_and_wire_codec_security_checks() {
    let alice_kp = deterministic_keypair(0xA5);
    let bob_kp = deterministic_keypair(0xB6);
    let outsider_kp = deterministic_keypair(0xFF);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());
    let outsider_addr = Address::from_public_key(outsider_kp.public_key());

    let mut cluster = BftCluster::new(alice, bob);
    let chain_id = cluster.genesis_cfg.chain_id;
    let config = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    // Build a real candidate Block 1 signed by the designated round-0 proposer.
    let r0_proposer_addr = cluster.validators.proposer_for(1, 0).address;
    let r0_idx = cluster.index_of(&r0_proposer_addr);
    let wrong_idx = (r0_idx + 1) % 4;
    let wrong_addr = cluster.engines[wrong_idx].local_address();

    let tip = cluster.engines[0].store().get_tip_block().expect("genesis tip");
    let state = cluster.engines[0]
        .store()
        .load_world_state()
        .expect("genesis state");
    let tx = signed_transfer(
        chain_id,
        &alice_kp,
        bob,
        100_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"codec-security-tx",
    );
    let (block1, _) = produce_block(
        &tip.header,
        &state,
        vec![tx],
        &cluster.keypairs[r0_idx],
        GENESIS_TIMESTAMP_MS + 1_000,
        &config,
    )
    .expect("produce block 1");
    let block1_hash = block1.hash().expect("block1 hash");

    let proposal = Proposal::sign_new(chain_id, 0, None, block1.clone(), &cluster.keypairs[r0_idx])
        .expect("sign proposal");
    let proposal_vr = Proposal::sign_new(
        chain_id,
        1,
        Some(0),
        block1.clone(),
        &cluster.keypairs[cluster.index_of(&cluster.validators.proposer_for(1, 1).address)],
    )
    .expect("sign re-proposal with valid_round");

    let vote_prevote = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(block1_hash),
        &cluster.keypairs[0],
    )
    .expect("sign prevote");
    let vote_nil = Vote::sign_new(chain_id, 1, 0, VoteType::Prevote, None, &cluster.keypairs[0])
        .expect("sign nil prevote");

    let precommits: Vec<Vote> = (0..3)
        .map(|i| {
            Vote::sign_new(
                chain_id,
                1,
                0,
                VoteType::Precommit,
                Some(block1_hash),
                &cluster.keypairs[i],
            )
            .expect("sign precommit")
        })
        .collect();
    let valid_qc = QuorumCertificate {
        chain_id,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits: precommits.clone(),
    };
    assert_eq!(
        valid_qc
            .verify(&cluster.validators, chain_id)
            .expect("3/4 QC must verify"),
        3
    );
    let finalized_block = FinalizedBlock {
        block: block1.clone(),
        qc: valid_qc.clone(),
    };

    // 1. Canonical ECBE roundtrips + trailing-byte rejection for ALL 5 wire types.
    fn assert_canonical_roundtrip_and_strict<T: CanonicalCodec + PartialEq + std::fmt::Debug>(
        val: &T,
        label: &str,
    ) {
        let encoded = val.encode_canonical().expect(label);
        let decoded = T::decode_canonical(&encoded).expect(label);
        assert_eq!(&decoded, val, "roundtrip mismatch for {label}");

        let mut trailing = encoded.clone();
        trailing.push(0xAA);
        assert!(
            matches!(T::decode_canonical(&trailing), Err(CoreError::TrailingBytes(1))),
            "trailing byte must be rejected for {label}"
        );

        let truncated = &encoded[..encoded.len() - 1];
        assert!(
            matches!(T::decode_canonical(truncated), Err(CoreError::UnexpectedEof(_))),
            "truncated input must be rejected for {label}"
        );
    }

    assert_canonical_roundtrip_and_strict(&vote_prevote, "Vote(Some)");
    assert_canonical_roundtrip_and_strict(&vote_nil, "Vote(None)");
    assert_canonical_roundtrip_and_strict(&proposal, "Proposal(vr=None)");
    assert_canonical_roundtrip_and_strict(&proposal_vr, "Proposal(vr=Some)");
    assert_canonical_roundtrip_and_strict(&valid_qc, "QuorumCertificate");
    assert_canonical_roundtrip_and_strict(&finalized_block, "FinalizedBlock");
    assert_canonical_roundtrip_and_strict(
        &ConsensusMessage::Proposal(Box::new(proposal.clone())),
        "ConsensusMessage::Proposal",
    );
    assert_canonical_roundtrip_and_strict(
        &ConsensusMessage::Vote(vote_prevote.clone()),
        "ConsensusMessage::Vote",
    );
    assert_canonical_roundtrip_and_strict(
        &ConsensusMessage::FinalizedBlock(Box::new(finalized_block.clone())),
        "ConsensusMessage::FinalizedBlock",
    );

    // 2. Reject QC with only 2/4 signatures -> InsufficientQuorum.
    let under_quorum_qc = QuorumCertificate {
        chain_id,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits: precommits[..2].to_vec(),
    };
    assert!(matches!(
        under_quorum_qc.verify(&cluster.validators, chain_id),
        Err(ConsensusError::InsufficientQuorum {
            actual: 2,
            required: 3,
        })
    ));
    let apply_under_err = cluster.engines[0]
        .apply_finalized_block(FinalizedBlock {
            block: block1.clone(),
            qc: under_quorum_qc,
        })
        .expect_err("apply_finalized_block must reject 2/4 QC");
    assert!(matches!(
        apply_under_err,
        ConsensusError::InsufficientQuorum {
            actual: 2,
            required: 3,
        }
    ));

    // 3. Reject QC with duplicate validator signature -> InvalidBftMessage.
    let dup_qc = QuorumCertificate {
        chain_id,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits: vec![
            precommits[0].clone(),
            precommits[0].clone(),
            precommits[1].clone(),
        ],
    };
    assert!(matches!(
        dup_qc.verify(&cluster.validators, chain_id),
        Err(ConsensusError::InvalidBftMessage(_))
    ));

    // 4. Reject QC containing a Prevote instead of a Precommit -> InvalidBftMessage.
    let wrong_type_qc = QuorumCertificate {
        chain_id,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits: vec![
            vote_prevote.clone(),
            precommits[1].clone(),
            precommits[2].clone(),
        ],
    };
    assert!(matches!(
        wrong_type_qc.verify(&cluster.validators, chain_id),
        Err(ConsensusError::InvalidBftMessage(_))
    ));

    // 5. Reject QC with 1 bit-flipped ML-DSA-87 signature -> Crypto(VerificationFailed).
    let mut bitflipped_qc = valid_qc.clone();
    bitflipped_qc.precommits[1].signature[0] ^= 0x01;
    assert!(matches!(
        bitflipped_qc.verify(&cluster.validators, chain_id),
        Err(ConsensusError::Crypto(CryptoError::VerificationFailed))
    ));
    let apply_forged_err = cluster.engines[0]
        .apply_finalized_block(FinalizedBlock {
            block: block1.clone(),
            qc: bitflipped_qc,
        })
        .expect_err("apply_finalized_block must reject bit-flipped ML-DSA-87 signature");
    assert!(matches!(
        apply_forged_err,
        ConsensusError::Crypto(CryptoError::VerificationFailed)
    ));
    assert_eq!(
        cluster.engines[0].store().chain_meta().expect("meta").tip_height,
        0,
        "rejected QCs must never mutate redb state"
    );

    // 6. Reject vote signed by an unregistered non-validator key -> UnknownValidator.
    let outsider_vote = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(block1_hash),
        &outsider_kp,
    )
    .expect("sign outsider vote");
    assert!(matches!(
        outsider_vote.verify(&cluster.validators, chain_id),
        Err(ConsensusError::UnknownValidator(addr)) if addr == outsider_addr
    ));
    assert!(matches!(
        cluster.engines[0].on_message(ConsensusMessage::Vote(outsider_vote)),
        Err(ConsensusError::UnknownValidator(addr)) if addr == outsider_addr
    ));

    // 7. Reject vote signed for wrong chain_id -> Core(ChainIdMismatch).
    let wrong_chain_vote = Vote::sign_new(
        chain_id + 1,
        1,
        0,
        VoteType::Prevote,
        Some(block1_hash),
        &cluster.keypairs[0],
    )
    .expect("sign wrong-chain vote");
    assert!(matches!(
        wrong_chain_vote.verify(&cluster.validators, chain_id),
        Err(ConsensusError::Core(CoreError::ChainIdMismatch { .. }))
    ));

    // 8. Reject proposal sent by wrong round proposer -> UnexpectedProposer.
    let (wrong_block, _) = produce_block(
        &tip.header,
        &state,
        Vec::new(),
        &cluster.keypairs[wrong_idx],
        GENESIS_TIMESTAMP_MS + 1_000,
        &config,
    )
    .expect("produce wrong-proposer block");
    let wrong_prop =
        Proposal::sign_new(chain_id, 0, None, wrong_block, &cluster.keypairs[wrong_idx])
            .expect("sign wrong-proposer proposal");
    assert!(matches!(
        wrong_prop.verify(&cluster.validators, chain_id),
        Err(ConsensusError::UnexpectedProposer {
            height: 1,
            round: 0,
            expected,
            actual,
        }) if expected == r0_proposer_addr && actual == wrong_addr
    ));
    assert!(matches!(
        cluster.engines[0].on_message(ConsensusMessage::Proposal(Box::new(wrong_prop))),
        Err(ConsensusError::UnexpectedProposer {
            height: 1,
            round: 0,
            expected,
            actual,
        }) if expected == r0_proposer_addr && actual == wrong_addr
    ));

    // 9. Reject proposal with invalid valid_round >= round -> InvalidBftMessage.
    let bad_vr_prop =
        Proposal::sign_new(chain_id, 0, Some(0), block1.clone(), &cluster.keypairs[r0_idx])
            .expect("sign bad valid_round proposal");
    assert!(matches!(
        bad_vr_prop.verify(&cluster.validators, chain_id),
        Err(ConsensusError::InvalidBftMessage(_))
    ));

    // 10. Anti-self-equivocation guard: validator MUST NEVER double-sign at the same
    //     (height, round, vote_type), for BOTH Prevote and Precommit!
    let guard_idx = wrong_idx;
    // 10a. Prevote guard: engine signs Prevote(Some(block1_hash)) at (h=1, r=0).
    let res_first = cluster.engines[guard_idx]
        .on_message(ConsensusMessage::Proposal(Box::new(proposal)))
        .expect("accept valid proposal at (1, 0)");
    assert_eq!(res_first.outbound.len(), 1);
    assert!(matches!(
        &res_first.outbound[0],
        ConsensusMessage::Vote(v)
            if v.height == 1
                && v.round == 0
                && v.vote_type == VoteType::Prevote
                && v.block_hash == Some(block1_hash)
    ));

    // Force step back to Propose at the exact same (height=1, round=0) and try to trigger
    // BOTH a conflicting Prevote(nil) via timeout AND a conflicting Prevote(block1_alt).
    cluster.engines[guard_idx]
        .start_round(0, Vec::new(), GENESIS_TIMESTAMP_MS + 1_100)
        .expect("re-enter round 0");
    let timeout_out = cluster.engines[guard_idx]
        .on_timeout()
        .expect("timeout after prior prevote");
    // The guard may only re-broadcast the byte-identical, previously signed Prevote(block1);
    // it must never sign Prevote(nil). (Before the lock-recovery fix the guard emitted nothing;
    // re-broadcasting the recorded vote is the fixed behaviour.)
    assert_only_rebroadcasts(
        &timeout_out,
        &res_first.outbound,
        "anti-self-equivocation guard must block signing Prevote(nil) after Prevote(block1)",
    );

    let (block1_alt, _) = produce_block(
        &tip.header,
        &state,
        Vec::new(),
        &cluster.keypairs[r0_idx],
        GENESIS_TIMESTAMP_MS + 1_500,
        &config,
    )
    .expect("produce alternate block 1");
    assert_ne!(block1_alt.hash().expect("alt hash"), block1_hash);
    let alt_proposal =
        Proposal::sign_new(chain_id, 0, None, block1_alt, &cluster.keypairs[r0_idx])
            .expect("sign alt proposal");
    cluster.engines[guard_idx]
        .start_round(0, Vec::new(), GENESIS_TIMESTAMP_MS + 1_500)
        .expect("re-enter round 0 again");
    let res_alt = cluster.engines[guard_idx]
        .on_message(ConsensusMessage::Proposal(Box::new(alt_proposal)))
        .expect("handle alt proposal");
    assert_only_rebroadcasts(
        &res_alt.outbound,
        &res_first.outbound,
        "anti-self-equivocation guard must block signing Prevote(block1_alt) at same (1, 0, Prevote)",
    );

    // 10b. Precommit guard: at (h=1, r=1), timeout through Propose -> Prevote -> Precommit(nil).
    let r1_proposer_idx = cluster.index_of(&cluster.validators.proposer_for(1, 1).address);
    let pc_guard_idx = (r1_proposer_idx + 1) % 4;
    cluster.engines[pc_guard_idx]
        .start_round(1, Vec::new(), GENESIS_TIMESTAMP_MS + 2_000)
        .expect("enter round 1");
    let pv_nil = cluster.engines[pc_guard_idx]
        .on_timeout()
        .expect("r1 propose timeout");
    assert_eq!(pv_nil.len(), 1);
    let pc_nil = cluster.engines[pc_guard_idx]
        .on_timeout()
        .expect("r1 prevote timeout");
    assert_eq!(pc_nil.len(), 1);
    assert!(matches!(
        &pc_nil[0],
        ConsensusMessage::Vote(v)
            if v.height == 1
                && v.round == 1
                && v.vote_type == VoteType::Precommit
                && v.block_hash.is_none()
    ));

    // Now re-enter round 1 and deliver a valid proposal + 3 peer Prevotes (a full polka!)
    // so `check_quorums` tries to cast Precommit(Some(r1_hash)) at (1, 1, Precommit).
    let (r1_block, _) = produce_block(
        &tip.header,
        &state,
        Vec::new(),
        &cluster.keypairs[r1_proposer_idx],
        GENESIS_TIMESTAMP_MS + 2_500,
        &config,
    )
    .expect("produce r1 block");
    let r1_hash = r1_block.hash().expect("r1 hash");
    let r1_prop = Proposal::sign_new(
        chain_id,
        1,
        None,
        r1_block,
        &cluster.keypairs[r1_proposer_idx],
    )
    .expect("sign r1 proposal");

    cluster.engines[pc_guard_idx]
        .start_round(1, Vec::new(), GENESIS_TIMESTAMP_MS + 2_500)
        .expect("re-enter round 1");
    let prop_res = cluster.engines[pc_guard_idx]
        .on_message(ConsensusMessage::Proposal(Box::new(r1_prop)))
        .expect("deliver r1 proposal");
    let r1_signed: Vec<ConsensusMessage> = pv_nil.iter().chain(pc_nil.iter()).cloned().collect();
    assert_only_rebroadcasts(&prop_res.outbound, &r1_signed, "prevote guard also holds");

    for peer in (0..4).filter(|&i| i != pc_guard_idx) {
        let peer_pv = Vote::sign_new(
            chain_id,
            1,
            1,
            VoteType::Prevote,
            Some(r1_hash),
            &cluster.keypairs[peer],
        )
        .expect("peer prevote");
        let res = cluster.engines[pc_guard_idx]
            .on_message(ConsensusMessage::Vote(peer_pv))
            .expect("deliver peer prevote");
        assert_only_rebroadcasts(
            &res.outbound,
            &r1_signed,
            "anti-self-equivocation guard must block signing Precommit(r1_hash) after Precommit(nil)",
        );
    }
}

/// Asserts that `out` contains nothing but byte-identical copies of messages in `signed_before`
/// (re-broadcasts of votes the validator already signed), i.e. no newly signed vote.
fn assert_only_rebroadcasts(
    out: &[ConsensusMessage],
    signed_before: &[ConsensusMessage],
    context: &str,
) {
    for msg in out {
        assert!(
            matches!(msg, ConsensusMessage::Vote(_)) && signed_before.contains(msg),
            "{context}: emitted a message that is not a re-broadcast of a recorded vote: {msg:?}"
        );
    }
}

#[test]
fn out_of_order_gossip_finalization_and_skip_round_buffered_proposal() {
    let alice_kp = deterministic_keypair(0xA6);
    let bob_kp = deterministic_keypair(0xB7);
    let alice = Address::from_public_key(alice_kp.public_key());
    let bob = Address::from_public_key(bob_kp.public_key());

    // Part A: With 3 online validators, if 2 peer Precommits arrive at node C BEFORE the 3rd
    // Prevote arrives, node C must finalize immediately when the 3rd Prevote triggers its own
    // Precommit (regression test for post-polka precommit finalization).
    {
        let mut cluster = BftCluster::new(alice, bob);
        let chain_id = cluster.genesis_cfg.chain_id;

        let p_addr = cluster.validators.proposer_for(1, 0).address;
        let p_idx = cluster.index_of(&p_addr);
        let b_idx = (p_idx + 1) % 4;
        let c_idx = (p_idx + 2) % 4;

        let tx = signed_transfer(
            chain_id,
            &alice_kp,
            bob,
            123_456 * BASE_UNITS_PER_ELV,
            DEFAULT_MIN_TX_FEE,
            0,
            b"out-of-order-precommit-test",
        );

        let p_out = cluster.engines[p_idx]
            .start_round(0, vec![tx], GENESIS_TIMESTAMP_MS + 1_000)
            .expect("proposer start round");
        let prop_msg = p_out[0].clone();
        let pv_p = p_out[1].clone();

        // Deliver Proposal to B and C so both emit Prevote(hash).
        let pv_b = cluster.engines[b_idx]
            .on_message(prop_msg.clone())
            .expect("B proposal")
            .outbound
            .pop()
            .expect("B prevote");
        let pv_c = cluster.engines[c_idx]
            .on_message(prop_msg)
            .expect("C proposal")
            .outbound
            .pop()
            .expect("C prevote");

        // Give P and B all 3 Prevotes -> both reach polka and emit Precommit(hash).
        cluster.engines[p_idx].on_message(pv_b.clone()).expect("P<-pv_b");
        let pc_p = cluster.engines[p_idx]
            .on_message(pv_c.clone())
            .expect("P<-pv_c")
            .outbound
            .pop()
            .expect("P precommit");

        cluster.engines[b_idx].on_message(pv_p.clone()).expect("B<-pv_p");
        let pc_b = cluster.engines[b_idx]
            .on_message(pv_c)
            .expect("B<-pv_c")
            .outbound
            .pop()
            .expect("B precommit");

        // Now feed BOTH peer Precommits (pc_p, pc_b) AND only 1 peer Prevote (pv_p) to C.
        // C has 2 Prevotes (C, P) and 2 Precommits (P, B) -> not yet finalized.
        assert!(
            cluster.engines[c_idx]
                .on_message(pv_p)
                .expect("C<-pv_p")
                .finalized
                .is_none()
        );
        assert!(
            cluster.engines[c_idx]
                .on_message(pc_p)
                .expect("C<-pc_p")
                .finalized
                .is_none()
        );
        assert!(
            cluster.engines[c_idx]
                .on_message(pc_b)
                .expect("C<-pc_b")
                .finalized
                .is_none()
        );

        // Deliver the 3rd Prevote (pv_b) to C -> C hits polka, casts its 3rd Precommit, AND
        // immediately finalizes Block 1 without waiting for a nonexistent 4th validator!
        let final_step = cluster.engines[c_idx].on_message(pv_b).expect("C<-pv_b");
        let (sealed, qc) = final_step
            .finalized
            .expect("C must finalize immediately once its own Precommit completes the 3/4 QC");
        assert_eq!(sealed.finality.height(), 1);
        assert_eq!(qc.precommits.len(), 3);
        assert_eq!(cluster.engines[c_idx].height(), 2);

        // Idempotent duplicate gossip of FinalizedBlock for already-committed height 1 must succeed.
        let dup_fb = ConsensusMessage::FinalizedBlock(Box::new(FinalizedBlock {
            block: sealed.block,
            qc,
        }));
        let dup_res = cluster.engines[c_idx]
            .on_message(dup_fb)
            .expect("duplicate gossip FinalizedBlock for committed height is idempotent");
        assert!(dup_res.finalized.is_none());
    }

    // Part B: If a Proposal for round 1 arrives while a node is still at round 0, and then
    // >1/3 (f+1 = 2) votes for round 1 trigger Tendermint skip-round, the node must immediately
    // evaluate the buffered round-1 proposal and emit its Prevote for round 1!
    {
        let mut cluster = BftCluster::new(alice, bob);

        let r1_proposer_idx = cluster.index_of(&cluster.validators.proposer_for(1, 1).address);
        let helper_idx = (r1_proposer_idx + 1) % 4;
        let lagging_idx = (r1_proposer_idx + 2) % 4;

        let r1_out = cluster.engines[r1_proposer_idx]
            .start_round(1, Vec::new(), GENESIS_TIMESTAMP_MS + 2_000)
            .expect("r1 proposer starts round 1");
        let r1_prop = r1_out[0].clone();
        let r1_pv_0 = r1_out[1].clone();

        // Helper enters round 1 and prevotes r1_prop.
        cluster.engines[helper_idx]
            .start_round(1, Vec::new(), GENESIS_TIMESTAMP_MS + 2_000)
            .expect("helper starts round 1");
        let r1_pv_1 = cluster.engines[helper_idx]
            .on_message(r1_prop.clone())
            .expect("helper prevotes r1")
            .outbound
            .pop()
            .expect("helper r1 prevote");

        // Lagging node is still at round 0 and receives r1_prop BEFORE seeing >1/3 r1 votes.
        assert_eq!(cluster.engines[lagging_idx].round(), 0);
        let buf_res = cluster.engines[lagging_idx]
            .on_message(r1_prop)
            .expect("lagging node buffers future-round proposal");
        assert!(buf_res.outbound.is_empty());
        assert_eq!(cluster.engines[lagging_idx].round(), 0);

        // First r1 vote (power 1 <= 4/3): does not skip round yet.
        let v0_res = cluster.engines[lagging_idx]
            .on_message(r1_pv_0)
            .expect("first r1 vote");
        assert!(v0_res.outbound.is_empty());
        assert_eq!(cluster.engines[lagging_idx].round(), 0);

        // Second r1 vote (power 2 > 4/3 = f+1): triggers skip-round to round 1, immediately
        // evaluates the buffered r1 proposal, casts Prevote(r1_hash), hits 3/4 polka, and
        // immediately casts Precommit(r1_hash)!
        let v1_res = cluster.engines[lagging_idx]
            .on_message(r1_pv_1)
            .expect("second r1 vote triggers skip-round + buffered proposal vote");
        assert_eq!(cluster.engines[lagging_idx].round(), 1);
        assert_eq!(cluster.engines[lagging_idx].step(), BftStep::Precommit);
        assert_eq!(
            v1_res.outbound.len(),
            2,
            "lagging node must emit both Prevote(r1) and Precommit(r1) after skip-round"
        );
        assert!(matches!(
            &v1_res.outbound[0],
            ConsensusMessage::Vote(v) if v.round == 1 && v.vote_type == VoteType::Prevote && v.block_hash.is_some()
        ));
        assert!(matches!(
            &v1_res.outbound[1],
            ConsensusMessage::Vote(v) if v.round == 1 && v.vote_type == VoteType::Precommit && v.block_hash.is_some()
        ));
    }

    // Part C: Cold restart rejects mismatched persisted `min_tx_fee`.
    {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("bft_reload.redb");
        let kps: Vec<KeyPair> = (1..=4).map(deterministic_keypair).collect();
        let validators = ValidatorSet::new(
            kps.iter()
                .map(|kp| ValidatorInfo::new(kp.public_key().clone(), 1).expect("vinfo"))
                .collect(),
        )
        .expect("vset");
        let genesis_a = genesis_100m_elv(alice, bob);
        {
            let store = RedbLedgerStore::open_or_create(&db_path).expect("open");
            let _eng =
                TendermintEngine::initialize_or_load(store, &genesis_a, validators.clone(), kps[0].clone())
                    .expect("init");
        }
        let mut genesis_bad_fee = genesis_a;
        genesis_bad_fee.min_tx_fee += 1;
        let store = RedbLedgerStore::open_or_create(&db_path).expect("reopen");
        let err = TendermintEngine::initialize_or_load(store, &genesis_bad_fee, validators, kps[0].clone())
            .err()
            .expect("mismatched min_tx_fee must fail on cold reload");
        assert!(matches!(
            err,
            ConsensusError::ChainConfigMismatch {
                field: "min_tx_fee",
                ..
            }
        ));
    }
}
