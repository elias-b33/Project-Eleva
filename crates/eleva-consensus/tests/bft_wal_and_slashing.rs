use eleva_consensus::{
    BftStep, ConsensusError, ConsensusMessage, ConsensusWal, EquivocationEvidence, Proposal,
    TendermintEngine, ValidatorInfo, ValidatorSet, Vote, VoteType, WAL_MAGIC, WAL_RECORD_LEN,
    validator_set_from_pos_state, verify_and_slash_equivocation,
};
use eleva_core::{
    BASE_UNITS_PER_ELV, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE, GenesisAllocation,
    GenesisConfig, MAX_SUPPLY_ATOMIC, produce_block,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm, raw_sha384};
use eleva_storage::RedbLedgerStore;
use tempfile::tempdir;

const GENESIS_TIMESTAMP_MS: u64 = 1_700_000_000_000;

fn deterministic_keypair(seed_byte: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[seed_byte; 32])
        .expect("deterministic ML-DSA-87 keypair generation must succeed")
}

fn canonical_four_validators() -> (Vec<KeyPair>, ValidatorSet) {
    let raw_kps = [
        deterministic_keypair(0x21),
        deterministic_keypair(0x22),
        deterministic_keypair(0x23),
        deterministic_keypair(0x24),
    ];
    let infos = raw_kps
        .iter()
        .map(|kp| ValidatorInfo::new(kp.public_key().clone(), 1).expect("validator info"))
        .collect();
    let validators = ValidatorSet::new(infos).expect("build 4-validator set");
    let ordered_kps: Vec<KeyPair> = validators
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
    (ordered_kps, validators)
}

fn basic_genesis_config(holder: Address) -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: GENESIS_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: holder,
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    }
}

#[test]
fn wal_persists_signed_votes_and_blocks_double_signing_across_crash_restart() {
    let tmp = tempdir().expect("create tempdir");
    let db_path = tmp.path().join("honest_node").join("ledger.redb");
    let wal_path = tmp.path().join("honest_node").join("bft.wal");

    let (kps, validators) = canonical_four_validators();
    let treasury = Address::from_public_key(deterministic_keypair(0x99).public_key());
    let genesis_cfg = basic_genesis_config(treasury);
    let chain_id = genesis_cfg.chain_id;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: genesis_cfg.min_tx_fee,
    };

    // Identify round-0 proposer at height 1 and pick a distinct honest non-proposer validator.
    let proposer_addr = validators.proposer_for(1, 0).address;
    let proposer_kp = kps
        .iter()
        .find(|kp| Address::from_public_key(kp.public_key()) == proposer_addr)
        .expect("proposer keypair")
        .clone();
    let honest_kp = kps
        .iter()
        .find(|kp| Address::from_public_key(kp.public_key()) != proposer_addr)
        .expect("honest validator keypair")
        .clone();

    // Build two distinct valid blocks at (height=1, round=0) from the round-0 proposer.
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().expect("build genesis");
    let (block_a, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![],
        &proposer_kp,
        GENESIS_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce candidate block A");
    let (block_b, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![],
        &proposer_kp,
        GENESIS_TIMESTAMP_MS + 2_000,
        &chain_cfg,
    )
    .expect("produce candidate block B");
    let hash_a = block_a.hash().expect("hash block A");
    let hash_b = block_b.hash().expect("hash block B");
    assert_ne!(hash_a, hash_b, "conflicting proposals must have distinct hashes");

    let proposal_a =
        Proposal::sign_new(chain_id, 0, None, block_a, &proposer_kp).expect("sign proposal A");
    let proposal_b =
        Proposal::sign_new(chain_id, 0, None, block_b, &proposer_kp).expect("sign proposal B");

    // 1. Start honest validator with crash-safe WAL and emit a real ML-DSA-87 Prevote at (1, 0).
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("open redb");
        let mut engine = TendermintEngine::initialize_or_load_with_wal(
            store,
            &genesis_cfg,
            validators.clone(),
            honest_kp.clone(),
            &wal_path,
        )
        .expect("initialize engine with WAL");

        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal metadata").len(),
            WAL_MAGIC.len() as u64,
            "fresh WAL must contain exact 12-byte magic header"
        );

        let res = engine
            .on_message(ConsensusMessage::Proposal(Box::new(proposal_a)))
            .expect("process proposal A");
        assert_eq!(res.outbound.len(), 1, "must emit exactly one Prevote");
        match &res.outbound[0] {
            ConsensusMessage::Vote(v) => {
                assert_eq!(v.height, 1);
                assert_eq!(v.round, 0);
                assert_eq!(v.vote_type, VoteType::Prevote);
                assert_eq!(v.block_hash, Some(hash_a));
                v.verify(&validators, chain_id)
                    .expect("emitted ML-DSA-87 prevote must verify");
            }
            other => panic!("expected Prevote message, got {other:?}"),
        }

        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal metadata").len(),
            (WAL_MAGIC.len() + WAL_RECORD_LEN) as u64,
            "WAL must contain magic header + exactly one 110-byte fsynced record"
        );

        // Simulate abrupt crash / power loss before block commit!
        drop(engine);
    }

    // 2. Cold restart from same redb + bft.wal and feed conflicting Proposal B at (height=1, round=0).
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("reopen redb");
        let mut restarted = TendermintEngine::initialize_or_load_with_wal(
            store,
            &genesis_cfg,
            validators.clone(),
            honest_kp.clone(),
            &wal_path,
        )
        .expect("cold-restart engine with WAL");
        assert_eq!(restarted.height(), 1);
        assert_eq!(restarted.round(), 0);
        assert_eq!(restarted.step(), BftStep::Propose);

        let conflict_res = restarted
            .on_message(ConsensusMessage::Proposal(Box::new(proposal_b)))
            .expect("process conflicting proposal B after restart");
        assert!(
            conflict_res.outbound.is_empty(),
            "WAL must block emitting a conflicting Prevote(hash_b) at (height=1, round=0)"
        );
        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal metadata").len(),
            (WAL_MAGIC.len() + WAL_RECORD_LEN) as u64,
            "WAL size must remain unchanged when duplicate vote is blocked"
        );
        drop(restarted);
    }

    // 3. Cold restart again and trigger Propose timeout at (height=1, round=0) -> must NOT emit Prevote(nil),
    //    but subsequent Prevote timeout CAN still safely emit Precommit(nil) to preserve liveness.
    {
        let store = RedbLedgerStore::open_or_create(&db_path).expect("reopen redb #2");
        let mut restarted = TendermintEngine::initialize_or_load_with_wal(
            store,
            &genesis_cfg,
            validators.clone(),
            honest_kp.clone(),
            &wal_path,
        )
        .expect("cold-restart engine #2");
        assert_eq!(restarted.step(), BftStep::Propose);

        let propose_timeout_out = restarted.on_timeout().expect("propose timeout");
        assert!(
            propose_timeout_out.is_empty(),
            "WAL must block emitting conflicting Prevote(nil) on timeout at (height=1, round=0)"
        );
        assert_eq!(restarted.step(), BftStep::Prevote);
        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal metadata").len(),
            (WAL_MAGIC.len() + WAL_RECORD_LEN) as u64
        );

        // Precommit at (1, 0) was NOT previously signed, so liveness permits signing Precommit(nil).
        let prevote_timeout_out = restarted.on_timeout().expect("prevote timeout");
        assert_eq!(prevote_timeout_out.len(), 1);
        match &prevote_timeout_out[0] {
            ConsensusMessage::Vote(v) => {
                assert_eq!(v.height, 1);
                assert_eq!(v.round, 0);
                assert_eq!(v.vote_type, VoteType::Precommit);
                assert_eq!(v.block_hash, None);
                v.verify(&validators, chain_id)
                    .expect("Precommit(nil) signature must verify");
            }
            other => panic!("expected Precommit(nil), got {other:?}"),
        }
        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal metadata").len(),
            (WAL_MAGIC.len() + 2 * WAL_RECORD_LEN) as u64
        );
    }

    // 4. Directly verify WAL recovery returns both signed records accurately.
    let (_wal, recovered) = ConsensusWal::open_or_create(&wal_path).expect("reopen WAL");
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered.get(&(1, 0, VoteType::Prevote)), Some(&Some(hash_a)));
    assert_eq!(recovered.get(&(1, 0, VoteType::Precommit)), Some(&None));
}

#[test]
fn corrupted_or_truncated_wal_fails_closed_on_startup() {
    let tmp = tempdir().expect("create tempdir");
    let valid_wal_path = tmp.path().join("valid.wal");

    let sample_hash = raw_sha384(b"eleva-block-height-1-round-0");
    {
        let (mut wal, initial) =
            ConsensusWal::open_or_create(&valid_wal_path).expect("create WAL");
        assert!(initial.is_empty());
        wal.append_signed_vote(1, 0, VoteType::Prevote, Some(sample_hash))
            .expect("append prevote");
        wal.append_signed_vote(1, 0, VoteType::Precommit, None)
            .expect("append precommit");
    }

    let valid_bytes = std::fs::read(&valid_wal_path).expect("read valid WAL bytes");
    assert_eq!(valid_bytes.len(), WAL_MAGIC.len() + 2 * WAL_RECORD_LEN);

    // 1. Flip 1 bit in record payload -> CorruptedWal!
    let mut flipped_payload = valid_bytes.clone();
    flipped_payload[WAL_MAGIC.len() + 4] ^= 0x01;
    let payload_path = tmp.path().join("flipped_payload.wal");
    std::fs::write(&payload_path, &flipped_payload).expect("write flipped payload WAL");
    assert!(
        matches!(
            ConsensusWal::open_or_create(&payload_path),
            Err(ConsensusError::CorruptedWal(_))
        ),
        "1-bit payload flip must fail closed with CorruptedWal"
    );

    // Also verify TendermintEngine::initialize_or_load_with_wal fails closed on corrupted WAL!
    let (kps, validators) = canonical_four_validators();
    let genesis_cfg = basic_genesis_config(Address::from_public_key(kps[0].public_key()));
    let store = RedbLedgerStore::open_or_create(tmp.path().join("fail_closed.redb"))
        .expect("open redb");
    let engine_res = TendermintEngine::initialize_or_load_with_wal(
        store,
        &genesis_cfg,
        validators,
        kps[0].clone(),
        &payload_path,
    );
    assert!(
        matches!(engine_res, Err(ConsensusError::CorruptedWal(_))),
        "TendermintEngine startup must fail closed when WAL is corrupted"
    );

    // 2. Flip 1 bit in SHA-384 checksum -> CorruptedWal!
    let mut flipped_checksum = valid_bytes.clone();
    let last_idx = flipped_checksum.len() - 1;
    flipped_checksum[last_idx] ^= 0x80;
    let checksum_path = tmp.path().join("flipped_checksum.wal");
    std::fs::write(&checksum_path, &flipped_checksum).expect("write flipped checksum WAL");
    assert!(
        matches!(
            ConsensusWal::open_or_create(&checksum_path),
            Err(ConsensusError::CorruptedWal(_))
        ),
        "1-bit checksum flip must fail closed with CorruptedWal"
    );

    // 3. Truncate mid-record (partial trailing write) -> CorruptedWal!
    let truncated_path = tmp.path().join("truncated_record.wal");
    std::fs::write(&truncated_path, &valid_bytes[..valid_bytes.len() - 17])
        .expect("write truncated WAL");
    assert!(
        matches!(
            ConsensusWal::open_or_create(&truncated_path),
            Err(ConsensusError::CorruptedWal(_))
        ),
        "mid-record truncation must fail closed with CorruptedWal"
    );

    // 4. Corrupt magic header -> CorruptedWal!
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xFF;
    let magic_path = tmp.path().join("bad_magic.wal");
    std::fs::write(&magic_path, &bad_magic).expect("write bad magic WAL");
    assert!(
        matches!(
            ConsensusWal::open_or_create(&magic_path),
            Err(ConsensusError::CorruptedWal(_))
        ),
        "invalid magic header must fail closed with CorruptedWal"
    );

    // 5. Truncated header (< 12 bytes, non-empty) -> CorruptedWal!
    let short_header_path = tmp.path().join("short_header.wal");
    std::fs::write(&short_header_path, &valid_bytes[..7]).expect("write short header WAL");
    assert!(
        matches!(
            ConsensusWal::open_or_create(&short_header_path),
            Err(ConsensusError::CorruptedWal(_))
        ),
        "truncated header must fail closed with CorruptedWal"
    );
}

#[test]
fn end_to_end_pos_validator_set_bft_equivocation_and_automatic_slashing() {
    let tmp = tempdir().expect("create tempdir");

    // 4 validators (sorted canonically by Address) + 1 delegator + treasury remainder.
    let mut val_kps = [
        deterministic_keypair(0x41),
        deterministic_keypair(0x42),
        deterministic_keypair(0x43),
        deterministic_keypair(0x44),
    ];
    val_kps.sort_by_key(|kp| Address::from_public_key(kp.public_key()));
    let val_addrs: Vec<Address> = val_kps
        .iter()
        .map(|kp| Address::from_public_key(kp.public_key()))
        .collect();

    let delegator_kp = deterministic_keypair(0x55);
    let delegator_addr = Address::from_public_key(delegator_kp.public_key());
    let treasury_addr = Address::from_public_key(deterministic_keypair(0x66).public_key());

    let val_initial_balance = 1_000_000 * BASE_UNITS_PER_ELV;
    let delegator_initial_balance = 500_000 * BASE_UNITS_PER_ELV;
    let allocated = 4 * val_initial_balance + delegator_initial_balance;
    let treasury_balance = MAX_SUPPLY_ATOMIC - allocated;

    let genesis_cfg = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: GENESIS_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: val_addrs[0],
                amount: val_initial_balance,
                label: "val0".into(),
            },
            GenesisAllocation {
                address: val_addrs[1],
                amount: val_initial_balance,
                label: "val1".into(),
            },
            GenesisAllocation {
                address: val_addrs[2],
                amount: val_initial_balance,
                label: "val2".into(),
            },
            GenesisAllocation {
                address: val_addrs[3],
                amount: val_initial_balance,
                label: "val3".into(),
            },
            GenesisAllocation {
                address: delegator_addr,
                amount: delegator_initial_balance,
                label: "delegator".into(),
            },
            GenesisAllocation {
                address: treasury_addr,
                amount: treasury_balance,
                label: "treasury".into(),
            },
        ],
    };
    let chain_id = genesis_cfg.chain_id;

    let (_genesis_block, mut state) = genesis_cfg.build_genesis().expect("build genesis state");
    state
        .verify_supply_invariant()
        .expect("genesis supply invariant must hold");

    // 1. All 4 validators stake via WorldState::stake_as_validator + delegator delegates to Validator #3.
    let honest_self_stake = 100_000 * BASE_UNITS_PER_ELV;
    let byz_self_stake = 50_000 * BASE_UNITS_PER_ELV;
    let byz_delegated_stake = 30_000 * BASE_UNITS_PER_ELV;

    for idx in 0..3 {
        state
            .stake_as_validator(val_addrs[idx], val_kps[idx].public_key(), honest_self_stake, 0)
            .expect("honest validator stake");
    }
    state
        .stake_as_validator(val_addrs[3], val_kps[3].public_key(), byz_self_stake, 0)
        .expect("validator #3 self-stake");
    state
        .delegate_stake(delegator_addr, val_addrs[3], byz_delegated_stake, 0)
        .expect("delegator delegate to validator #3");
    state
        .verify_supply_invariant()
        .expect("supply invariant after staking & delegation");

    // 2. Derive live Tendermint BFT ValidatorSet directly from on-chain PoS WorldState.
    let validators =
        validator_set_from_pos_state(&state).expect("derive ValidatorSet from PoS state");
    assert_eq!(validators.len(), 4, "all 4 staked validators must be active");
    assert_eq!(validators.total_voting_power(), 380_000);
    assert_eq!(
        validators.get(&val_addrs[3]).expect("val3 active").voting_power,
        80_000
    );

    // 3. Honest Validator #0 runs TendermintEngine with the live PoS ValidatorSet;
    //    Byzantine Validator #3 double-signs conflicting ML-DSA-87 Prevotes at (height=1, round=0).
    let store = RedbLedgerStore::open_or_create(tmp.path().join("val0.redb")).expect("open redb");
    let mut honest_engine = TendermintEngine::initialize_or_load(
        store,
        &genesis_cfg,
        validators.clone(),
        val_kps[0].clone(),
    )
    .expect("init honest validator engine");

    let hash_a: Hash384 = raw_sha384(b"fork-block-A");
    let hash_b: Hash384 = raw_sha384(b"fork-block-B");
    assert_ne!(hash_a, hash_b);

    let vote_a = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(hash_a),
        &val_kps[3],
    )
    .expect("sign conflicting vote A");
    let vote_b = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(hash_b),
        &val_kps[3],
    )
    .expect("sign conflicting vote B");

    let r1 = honest_engine
        .on_message(ConsensusMessage::Vote(vote_a))
        .expect("deliver vote A");
    assert!(r1.equivocation.is_none());

    let r2 = honest_engine
        .on_message(ConsensusMessage::Vote(vote_b))
        .expect("deliver conflicting vote B");
    let evidence = r2
        .equivocation
        .expect("honest validator must capture cryptographic EquivocationEvidence");
    assert_eq!(honest_engine.equivocations().len(), 1);

    // Sanity check: wrong chain_id fails verification BEFORE mutating PoS state.
    assert!(
        verify_and_slash_equivocation(&mut state, &evidence, &validators, chain_id + 1).is_err()
    );
    assert_eq!(state.total_burned, 0);
    assert!(!state.staking.validators[&val_addrs[3]].jailed);

    // 4. Execute verified automatic PoS slashing on WorldState.
    let (culprit, slashed_amount) =
        verify_and_slash_equivocation(&mut state, &evidence, &validators, chain_id)
            .expect("verify_and_slash_equivocation must succeed");

    // Default equivocation slash is 2,000 bps = 20%.
    let expected_self_slash = byz_self_stake / 5; // 10,000 ELV
    let expected_del_slash = byz_delegated_stake / 5; // 6,000 ELV
    let expected_total_slash = expected_self_slash + expected_del_slash; // 16,000 ELV

    assert_eq!(culprit, val_addrs[3]);
    assert_eq!(slashed_amount, expected_total_slash);
    assert_eq!(state.total_burned, expected_total_slash);

    let val3_stake = &state.staking.validators[&val_addrs[3]];
    assert!(val3_stake.jailed, "Byzantine validator #3 must be permanently jailed");
    assert_eq!(val3_stake.self_stake, byz_self_stake - expected_self_slash);
    assert_eq!(
        val3_stake.delegated_stake,
        byz_delegated_stake - expected_del_slash
    );
    assert_eq!(
        val3_stake.delegators.get(&delegator_addr).copied(),
        Some(byz_delegated_stake - expected_del_slash)
    );
    assert_eq!(val3_stake.slashed_total, expected_total_slash);

    // Exact atomic supply conservation invariant must hold!
    state
        .verify_supply_invariant()
        .expect("global monetary supply invariant must hold to exact atomic unit after slash");

    // 5. Re-submitting the SAME evidence (original OR with vote_a and vote_b swapped!)
    //    must be rejected with CoreError::DuplicateEquivocationEvidence.
    let dup_orig = verify_and_slash_equivocation(&mut state, &evidence, &validators, chain_id);
    let expected_digest = evidence.canonical_hash().expect("canonical evidence hash");
    assert!(
        matches!(
            dup_orig,
            Err(ConsensusError::Core(CoreError::DuplicateEquivocationEvidence(h))) if h == expected_digest
        ),
        "re-submitting identical evidence must return DuplicateEquivocationEvidence, got {dup_orig:?}"
    );

    let swapped_evidence = EquivocationEvidence {
        vote_a: evidence.vote_b.clone(),
        vote_b: evidence.vote_a.clone(),
    };
    assert_eq!(
        swapped_evidence
            .canonical_hash()
            .expect("swapped canonical hash"),
        expected_digest,
        "swapping (vote_a, vote_b) -> (vote_b, vote_a) must produce exact same canonical evidence_hash"
    );
    let dup_swapped =
        verify_and_slash_equivocation(&mut state, &swapped_evidence, &validators, chain_id);
    assert!(
        matches!(
            dup_swapped,
            Err(ConsensusError::Core(CoreError::DuplicateEquivocationEvidence(h))) if h == expected_digest
        ),
        "re-submitting swapped evidence must return DuplicateEquivocationEvidence, got {dup_swapped:?}"
    );
    assert_eq!(
        state.total_burned, expected_total_slash,
        "duplicate evidence rejection must not burn any additional tokens"
    );

    // 6. Re-derive active PoS validator set: ONLY the 3 remaining honest validators remain!
    let post_slash_validators =
        validator_set_from_pos_state(&state).expect("re-derive post-slash ValidatorSet");
    assert_eq!(
        post_slash_validators.len(),
        3,
        "jailed Byzantine validator must be evicted from active ValidatorSet"
    );
    assert!(!post_slash_validators.contains(&val_addrs[3]));
    assert!(post_slash_validators.contains(&val_addrs[0]));
    assert!(post_slash_validators.contains(&val_addrs[1]));
    assert!(post_slash_validators.contains(&val_addrs[2]));
    assert_eq!(post_slash_validators.total_voting_power(), 300_000);
}

/// Helper: drives 4 live `TendermintEngine` instances through one full BFT height until every
/// validator commits `target_height` and returns each validator's finalized QuorumCertificate.
fn drive_four_node_bft_height(
    engines: &mut [TendermintEngine<RedbLedgerStore>],
    target_height: u64,
    timestamp_ms: u64,
) -> Vec<eleva_consensus::QuorumCertificate> {
    let mut queue: std::collections::VecDeque<ConsensusMessage> = std::collections::VecDeque::new();
    for eng in engines.iter_mut() {
        let msgs = eng
            .start_round(0, vec![], timestamp_ms)
            .expect("start_round(0) must succeed");
        queue.extend(msgs);
    }

    let mut qcs: Vec<Option<eleva_consensus::QuorumCertificate>> = vec![None; engines.len()];
    let mut steps = 0usize;
    while let Some(msg) = queue.pop_front() {
        steps += 1;
        assert!(steps < 500, "BFT height {target_height} exceeded message budget");
        for (idx, eng) in engines.iter_mut().enumerate() {
            let res = eng
                .on_message(msg.clone())
                .expect("honest validator on_message must succeed");
            if let Some((sealed, qc)) = res.finalized {
                assert_eq!(sealed.block.header.height, target_height);
                qcs[idx] = Some(qc);
            }
            queue.extend(res.outbound);
        }
    }

    qcs.into_iter()
        .map(|opt| opt.expect("every honest validator must finalize target height"))
        .collect()
}

#[test]
fn persisted_block_qc_survives_cold_restart() {
    let tmp = tempdir().expect("create tempdir");
    let (kps, validators) = canonical_four_validators();
    let treasury = Address::from_public_key(deterministic_keypair(0xA5).public_key());
    let genesis_cfg = basic_genesis_config(treasury);
    let chain_id = genesis_cfg.chain_id;

    let db_paths: Vec<_> = (0..4)
        .map(|i| tmp.path().join(format!("qc_val_{i}")).join("ledger.redb"))
        .collect();
    let wal_paths: Vec<_> = (0..4)
        .map(|i| tmp.path().join(format!("qc_val_{i}")).join("bft.wal"))
        .collect();

    let mut engines: Vec<TendermintEngine<RedbLedgerStore>> = (0..4)
        .map(|i| {
            let store = RedbLedgerStore::open_or_create(&db_paths[i]).expect("open redb");
            TendermintEngine::initialize_or_load_with_wal(
                store,
                &genesis_cfg,
                validators.clone(),
                kps[i].clone(),
                &wal_paths[i],
            )
            .expect("init BFT engine with WAL")
        })
        .collect();

    // Finalize height 1 with a real ML-DSA-87 QuorumCertificate across all 4 validators.
    let qcs = drive_four_node_bft_height(&mut engines, 1, GENESIS_TIMESTAMP_MS + 1_000);
    let expected_qc = qcs[0].clone();
    expected_qc
        .verify(&validators, chain_id)
        .expect("finalized QC must verify");

    // Drop every engine and redb handle completely to simulate full node cold restart.
    drop(engines);

    // Cold-reopen validator 0 from disk: RAM cache is empty, durable BLOCK_QCS must serve height 1!
    let reopened_store = RedbLedgerStore::open_or_create(&db_paths[0]).expect("reopen redb");
    let restarted = TendermintEngine::initialize_or_load_with_wal(
        reopened_store,
        &genesis_cfg,
        validators.clone(),
        kps[0].clone(),
        &wal_paths[0],
    )
    .expect("cold-restart BFT engine");

    assert_eq!(restarted.height(), 2);
    assert!(
        restarted.qc_for_height(1).is_none(),
        "in-memory QC cache must start empty after cold restart"
    );

    let durable_qc = restarted
        .load_qc_for_height(1)
        .expect("load durable QC from redb BLOCK_QCS")
        .expect("height 1 QC must survive restart on disk");
    assert_eq!(durable_qc, expected_qc);
    durable_qc
        .verify(&validators, chain_id)
        .expect("cold-reloaded QC must pass full ML-DSA-87 verification");

    assert!(
        restarted
            .load_qc_for_height(99)
            .expect("missing height lookup")
            .is_none()
    );
}

#[test]
fn epoch_boundary_rotates_pos_validator_set() {
    use eleva_storage::LedgerStore;

    let tmp = tempdir().expect("create tempdir");
    let mut val_kps = [
        deterministic_keypair(0x71),
        deterministic_keypair(0x72),
        deterministic_keypair(0x73),
        deterministic_keypair(0x74),
    ];
    val_kps.sort_by_key(|kp| Address::from_public_key(kp.public_key()));
    let val_addrs: Vec<Address> = val_kps
        .iter()
        .map(|kp| Address::from_public_key(kp.public_key()))
        .collect();
    let treasury_addr = Address::from_public_key(deterministic_keypair(0x79).public_key());

    let val_balance = 1_000_000 * BASE_UNITS_PER_ELV;
    let treasury_balance = MAX_SUPPLY_ATOMIC - 4 * val_balance;

    let genesis_cfg = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: GENESIS_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: val_addrs[0],
                amount: val_balance,
                label: "val0".into(),
            },
            GenesisAllocation {
                address: val_addrs[1],
                amount: val_balance,
                label: "val1".into(),
            },
            GenesisAllocation {
                address: val_addrs[2],
                amount: val_balance,
                label: "val2".into(),
            },
            GenesisAllocation {
                address: val_addrs[3],
                amount: val_balance,
                label: "val3".into(),
            },
            GenesisAllocation {
                address: treasury_addr,
                amount: treasury_balance,
                label: "treasury".into(),
            },
        ],
    };
    let chain_id = genesis_cfg.chain_id;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: genesis_cfg.min_tx_fee,
    };

    // Build genesis and a height-1 state where all 4 validators staked via PoS and val3 got jailed.
    let (genesis_block, mut state1) = genesis_cfg.build_genesis().expect("build genesis");
    let stake_amt = 100_000 * BASE_UNITS_PER_ELV;
    for i in 0..4 {
        state1
            .stake_as_validator(val_addrs[i], val_kps[i].public_key(), stake_amt, 0)
            .expect("validator stake");
    }
    let initial_validators =
        validator_set_from_pos_state(&state1).expect("initial 4-validator PoS set");
    assert_eq!(initial_validators.len(), 4);

    // Slash & jail validator #3 via verified ML-DSA-87 equivocation evidence in state1.
    let vote_a = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(raw_sha384(b"epoch-fork-A")),
        &val_kps[3],
    )
    .expect("vote A");
    let vote_b = Vote::sign_new(
        chain_id,
        1,
        0,
        VoteType::Prevote,
        Some(raw_sha384(b"epoch-fork-B")),
        &val_kps[3],
    )
    .expect("vote B");
    let evidence = EquivocationEvidence { vote_a, vote_b };
    verify_and_slash_equivocation(&mut state1, &evidence, &initial_validators, chain_id)
        .expect("slash & jail val3");

    let (block1, post_block1_state) = produce_block(
        &genesis_block.header,
        &state1,
        vec![],
        &val_kps[0],
        GENESIS_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )
    .expect("produce height-1 block with updated PoS state");

    // Seed all 4 node stores with genesis + height-1 block, then boot with initial 4-validator set
    // and epoch_length = Some(2) so finalizing height 2 triggers automatic PoS epoch rotation.
    let mut engines: Vec<TendermintEngine<RedbLedgerStore>> = (0..4)
        .map(|i| {
            let db_path = tmp.path().join(format!("epoch_val_{i}")).join("ledger.redb");
            let store = RedbLedgerStore::open_or_create(&db_path).expect("open redb");
            store
                .commit_genesis(&genesis_block, &genesis_cfg.build_genesis().unwrap().1, genesis_cfg.min_tx_fee)
                .expect("commit genesis");
            store
                .commit_block(&block1, &post_block1_state)
                .expect("commit block 1");
            let mut engine = TendermintEngine::initialize_or_load(
                store,
                &genesis_cfg,
                initial_validators.clone(),
                val_kps[i].clone(),
            )
            .expect("init engine at height 2");
            engine.set_epoch_length(Some(2));
            assert_eq!(engine.height(), 2);
            assert_eq!(engine.validators().len(), 4);
            assert!(engine.validators().contains(&val_addrs[3]));
            engine
        })
        .collect();

    // Finalize height 2 (epoch boundary: 2 % 2 == 0) via live 4-node BFT!
    let _qcs = drive_four_node_bft_height(&mut engines, 2, GENESIS_TIMESTAMP_MS + 2_000);

    // Every validator MUST have automatically rotated its active ValidatorSet to the 3 unjailed PoS validators.
    for (idx, eng) in engines.iter().enumerate() {
        assert_eq!(eng.height(), 3, "validator {idx} must advance to height 3");
        assert_eq!(
            eng.validators().len(),
            3,
            "validator {idx} must rotate from 4 down to 3 active PoS validators at epoch boundary"
        );
        assert!(
            !eng.validators().contains(&val_addrs[3]),
            "jailed validator #3 must be evicted at epoch boundary"
        );
        assert!(eng.validators().contains(&val_addrs[0]));
        assert!(eng.validators().contains(&val_addrs[1]));
        assert!(eng.validators().contains(&val_addrs[2]));
        assert_eq!(eng.validators().total_voting_power(), 300_000);
    }
}
