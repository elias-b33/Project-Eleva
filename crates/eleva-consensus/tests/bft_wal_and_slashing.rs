use eleva_consensus::{
    BftStep, ConsensusError, ConsensusMessage, ConsensusWal, EquivocationEvidence, Proposal,
    TendermintEngine, ValidatorInfo, ValidatorSet, Vote, VoteType, WAL_HEADER_LEN, WAL_MAGIC_V1,
    WalRecord, validator_set_from_pos_state, verify_and_slash_equivocation,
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

fn wal_len(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).expect("wal metadata").len()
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
    let honest_addr = Address::from_public_key(honest_kp.public_key());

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
    let prevote_a = {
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
            wal_len(&wal_path),
            WAL_HEADER_LEN as u64,
            "fresh WAL must contain exactly the v2 header"
        );

        let res = engine
            .on_message(ConsensusMessage::Proposal(Box::new(proposal_a)))
            .expect("process proposal A");
        assert_eq!(res.outbound.len(), 1, "must emit exactly one Prevote");
        let vote = match &res.outbound[0] {
            ConsensusMessage::Vote(v) => {
                assert_eq!(v.height, 1);
                assert_eq!(v.round, 0);
                assert_eq!(v.vote_type, VoteType::Prevote);
                assert_eq!(v.block_hash, Some(hash_a));
                v.verify(&validators, chain_id)
                    .expect("emitted ML-DSA-87 prevote must verify");
                v.clone()
            }
            other => panic!("expected Prevote message, got {other:?}"),
        };
        assert!(
            wal_len(&wal_path) > WAL_HEADER_LEN as u64,
            "the signed prevote must be fsynced into the WAL before it is returned"
        );

        // Simulate abrupt crash / power loss before block commit!
        drop(engine);
        vote
    };
    let len_after_prevote = wal_len(&wal_path);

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
        assert_eq!(
            restarted.step(),
            BftStep::Prevote,
            "restart resumes at the step of the recorded prevote"
        );
        assert_eq!(
            restarted.rebroadcast_messages(),
            vec![ConsensusMessage::Vote(prevote_a.clone())],
            "the recorded prevote is available for verbatim re-broadcast"
        );

        let conflict_res = restarted
            .on_message(ConsensusMessage::Proposal(Box::new(proposal_b)))
            .expect("process conflicting proposal B after restart");
        assert!(
            conflict_res.outbound.is_empty(),
            "WAL must block emitting a conflicting Prevote(hash_b) at (height=1, round=0)"
        );
        assert_eq!(
            wal_len(&wal_path),
            len_after_prevote,
            "WAL size must remain unchanged when a conflicting vote is blocked"
        );
        drop(restarted);
    }

    // 3. Cold restart again, force the Propose step at (1, 0) and time out: the engine must
    //    re-broadcast the recorded Prevote(hash_a) verbatim and never sign Prevote(nil); the
    //    next timeout may still sign Precommit(nil) to preserve liveness.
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
        restarted
            .start_round(0, Vec::new(), GENESIS_TIMESTAMP_MS + 3_000)
            .expect("re-enter round 0");
        assert_eq!(restarted.step(), BftStep::Propose);

        let propose_timeout_out = restarted.on_timeout().expect("propose timeout");
        assert_eq!(
            propose_timeout_out,
            vec![ConsensusMessage::Vote(prevote_a.clone())],
            "timeout must re-broadcast the recorded Prevote(hash_a), never sign Prevote(nil)"
        );
        assert_eq!(restarted.step(), BftStep::Prevote);
        assert_eq!(wal_len(&wal_path), len_after_prevote);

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
        assert!(wal_len(&wal_path) > len_after_prevote);
    }

    // 4. Directly verify WAL recovery returns both signed records accurately.
    let (_wal, recovered) =
        ConsensusWal::open_or_create(&wal_path, chain_id, honest_addr).expect("reopen WAL");
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0], WalRecord::SignedVote(prevote_a));
    match &recovered[1] {
        WalRecord::SignedVote(v) => {
            assert_eq!((v.height, v.round, v.vote_type, v.block_hash), (1, 0, VoteType::Precommit, None));
        }
        other => panic!("expected recorded precommit, got {other:?}"),
    }
}

/// Writes a WAL with two real signed votes and returns `(bytes, chain_id, validator, kp)`.
fn two_vote_wal(dir: &std::path::Path) -> (Vec<u8>, u64, Address, KeyPair) {
    let kp = deterministic_keypair(0x31);
    let validator = Address::from_public_key(kp.public_key());
    let chain_id = Network::Devnet.chain_id();
    let path = dir.join("valid.wal");
    let sample_hash = raw_sha384(b"eleva-block-height-1-round-0");
    {
        let (mut wal, initial) =
            ConsensusWal::open_or_create(&path, chain_id, validator).expect("create WAL");
        assert!(initial.is_empty());
        let pv = Vote::sign_new(chain_id, 1, 0, VoteType::Prevote, Some(sample_hash), &kp)
            .expect("sign prevote");
        let pc = Vote::sign_new(chain_id, 1, 0, VoteType::Precommit, None, &kp)
            .expect("sign precommit");
        wal.append_signed_vote(&pv).expect("append prevote");
        wal.append_signed_vote(&pc).expect("append precommit");
    }
    (std::fs::read(&path).expect("read WAL"), chain_id, validator, kp)
}

#[test]
fn corrupted_wal_fails_closed_but_torn_tail_is_truncated() {
    let tmp = tempdir().expect("create tempdir");
    let (valid_bytes, chain_id, validator, _kp) = two_vote_wal(tmp.path());
    let first_frame_len = {
        let len = u32::from_le_bytes(valid_bytes[WAL_HEADER_LEN..WAL_HEADER_LEN + 4].try_into().unwrap());
        8 + len as usize + 48
    };
    let open = |name: &str, bytes: &[u8]| {
        let p = tmp.path().join(name);
        std::fs::write(&p, bytes).expect("write WAL variant");
        (ConsensusWal::open_or_create(&p, chain_id, validator), p)
    };

    // 1. Flip 1 bit in the first record's payload (mid-file) -> CorruptedWal.
    let mut flipped_payload = valid_bytes.clone();
    flipped_payload[WAL_HEADER_LEN + 20] ^= 0x01;
    let (res, payload_path) = open("flipped_payload.wal", &flipped_payload);
    assert!(
        matches!(res, Err(ConsensusError::CorruptedWal(_))),
        "1-bit payload flip must fail closed with CorruptedWal"
    );

    // TendermintEngine startup must also fail closed on mid-file corruption.
    let (kps, validators) = canonical_four_validators();
    let genesis_cfg = basic_genesis_config(Address::from_public_key(kps[0].public_key()));
    let engine_kp = deterministic_keypair(0x31);
    let mut infos: Vec<ValidatorInfo> = validators.validators().to_vec();
    infos.push(ValidatorInfo::new(engine_kp.public_key().clone(), 1).expect("vinfo"));
    let validators5 = ValidatorSet::new(infos).expect("vset");
    let store = RedbLedgerStore::open_or_create(tmp.path().join("fail_closed.redb"))
        .expect("open redb");
    let engine_res = TendermintEngine::initialize_or_load_with_wal(
        store,
        &genesis_cfg,
        validators5.clone(),
        engine_kp.clone(),
        &payload_path,
    );
    assert!(
        matches!(engine_res, Err(ConsensusError::CorruptedWal(_))),
        "TendermintEngine startup must fail closed when WAL is corrupted mid-file"
    );

    // 2. Flip 1 bit in the checksum of the complete final record -> still CorruptedWal
    //    (a complete record with a bad checksum is corruption, not a torn write).
    let mut flipped_checksum = valid_bytes.clone();
    let last_idx = flipped_checksum.len() - 1;
    flipped_checksum[last_idx] ^= 0x80;
    let (res, _) = open("flipped_checksum.wal", &flipped_checksum);
    assert!(
        matches!(res, Err(ConsensusError::CorruptedWal(_))),
        "1-bit checksum flip must fail closed with CorruptedWal"
    );

    // 3. Truncate mid-record (partial trailing write from a crash during append): the partial
    //    record was never fsynced and therefore never broadcast -> truncated with a report and
    //    the complete first record is recovered. (Previously this failed startup.)
    let torn = &valid_bytes[..valid_bytes.len() - 17];
    let (res, torn_path) = open("truncated_record.wal", torn);
    let (wal, records) = res.expect("torn tail must be truncated, not fail startup");
    assert_eq!(records.len(), 1, "only the complete record survives");
    assert!(matches!(&records[0], WalRecord::SignedVote(v) if v.vote_type == VoteType::Prevote));
    assert_eq!(
        wal.truncated_tail_bytes(),
        (torn.len() - WAL_HEADER_LEN - first_frame_len) as u64
    );
    drop(wal);
    assert_eq!(
        wal_len(&torn_path),
        (WAL_HEADER_LEN + first_frame_len) as u64,
        "torn tail is removed from disk"
    );
    let (wal, records) = ConsensusWal::open_or_create(&torn_path, chain_id, validator)
        .expect("reopen after truncation");
    assert_eq!((records.len(), wal.truncated_tail_bytes()), (1, 0));
    drop(wal);

    // The engine starts on a torn WAL and reports the truncation.
    let store = RedbLedgerStore::open_or_create(tmp.path().join("torn_engine.redb"))
        .expect("open redb");
    let torn_engine_path = tmp.path().join("torn_engine.wal");
    std::fs::write(&torn_engine_path, torn).expect("write torn WAL");
    let engine = TendermintEngine::initialize_or_load_with_wal(
        store,
        &genesis_cfg,
        validators5,
        engine_kp,
        &torn_engine_path,
    )
    .expect("engine starts after truncating a torn tail");
    assert!(engine.wal_truncated_tail_bytes() > 0);
    drop(engine);

    // 3b. A partial frame header and a zero-filled tail are torn writes too.
    let mut short_header_tail = valid_bytes[..WAL_HEADER_LEN + first_frame_len].to_vec();
    short_header_tail.extend_from_slice(&[0x10, 0x20, 0x30]);
    let (res, _) = open("short_frame_header.wal", &short_header_tail);
    assert_eq!(res.expect("partial frame header").1.len(), 1);
    let mut zero_tail = valid_bytes[..WAL_HEADER_LEN + first_frame_len].to_vec();
    zero_tail.extend_from_slice(&[0u8; 300]);
    let (res, _) = open("zero_tail.wal", &zero_tail);
    assert_eq!(res.expect("zero-filled tail").1.len(), 1);

    // 3c. An inconsistent length field followed by data is corruption, not a torn write.
    let mut bad_len = valid_bytes.clone();
    bad_len[WAL_HEADER_LEN] ^= 0x01;
    let (res, _) = open("bad_len.wal", &bad_len);
    assert!(matches!(res, Err(ConsensusError::CorruptedWal(_))));

    // 4. Corrupt magic header -> CorruptedWal.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xFF;
    let (res, _) = open("bad_magic.wal", &bad_magic);
    assert!(
        matches!(res, Err(ConsensusError::CorruptedWal(_))),
        "invalid magic header must fail closed with CorruptedWal"
    );

    // 5. Truncated header (< header length, non-empty) -> CorruptedWal.
    let (res, _) = open("short_header.wal", &valid_bytes[..7]);
    assert!(
        matches!(res, Err(ConsensusError::CorruptedWal(_))),
        "truncated header must fail closed with CorruptedWal"
    );
    let (res, _) = open("short_header2.wal", &valid_bytes[..WAL_HEADER_LEN - 1]);
    assert!(matches!(res, Err(ConsensusError::CorruptedWal(_))));

    // 6. Header checksum flip -> CorruptedWal.
    let mut bad_header = valid_bytes.clone();
    bad_header[15] ^= 0x01;
    let (res, _) = open("bad_header.wal", &bad_header);
    assert!(matches!(res, Err(ConsensusError::CorruptedWal(_))));

    // 7. A legacy v1 WAL is rejected with a clear format error instead of being misread.
    let mut v1 = WAL_MAGIC_V1.to_vec();
    v1.extend_from_slice(&[0u8; 110]);
    let (res, _) = open("legacy_v1.wal", &v1);
    assert!(
        matches!(res, Err(ConsensusError::UnsupportedWalFormat(ref msg)) if msg.contains("v1")),
        "v1 WAL must fail with UnsupportedWalFormat"
    );
}

#[test]
fn wal_is_exclusively_locked_and_bound_to_chain_and_validator() {
    let tmp = tempdir().expect("tempdir");
    let path = tmp.path().join("node").join("bft.wal");
    let kp = deterministic_keypair(0x41);
    let other = Address::from_public_key(deterministic_keypair(0x42).public_key());
    let validator = Address::from_public_key(kp.public_key());
    let chain_id = Network::Devnet.chain_id();

    let (wal, _) = ConsensusWal::open_or_create(&path, chain_id, validator).expect("create");
    // A second process (here: a second handle) cannot open the same WAL concurrently.
    assert!(matches!(
        ConsensusWal::open_or_create(&path, chain_id, validator),
        Err(ConsensusError::WalLocked(_))
    ));
    drop(wal);

    // The header binds the WAL to one chain and one validator key.
    assert!(matches!(
        ConsensusWal::open_or_create(&path, chain_id + 1, validator),
        Err(ConsensusError::WalBindingMismatch(_))
    ));
    assert!(matches!(
        ConsensusWal::open_or_create(&path, chain_id, other),
        Err(ConsensusError::WalBindingMismatch(_))
    ));
    let (_wal, records) =
        ConsensusWal::open_or_create(&path, chain_id, validator).expect("reopen after unlock");
    assert!(records.is_empty());

    // Two engines cannot share one WAL (one data directory) at the same time.
    let (kps, validators) = canonical_four_validators();
    let genesis_cfg = basic_genesis_config(Address::from_public_key(kps[0].public_key()));
    let wal_path = tmp.path().join("shared").join("bft.wal");
    let first = TendermintEngine::initialize_or_load_with_wal(
        RedbLedgerStore::open_or_create(tmp.path().join("a.redb")).expect("redb a"),
        &genesis_cfg,
        validators.clone(),
        kps[0].clone(),
        &wal_path,
    )
    .expect("first engine");
    let second = TendermintEngine::initialize_or_load_with_wal(
        RedbLedgerStore::open_or_create(tmp.path().join("b.redb")).expect("redb b"),
        &genesis_cfg,
        validators,
        kps[0].clone(),
        &wal_path,
    );
    assert!(matches!(second, Err(ConsensusError::WalLocked(_))));
    drop(first);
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

    // Cold-reopen validator 0 from disk: the QC committed atomically with block 1 must serve
    // height 1 (QCs are not cached in RAM; the finality-proof store is their only home).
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
    let stored_qc = restarted
        .qc_for_height(1)
        .expect("read stored QC")
        .expect("qc_for_height must serve the stored QC after a cold restart");

    let durable_qc = restarted
        .load_qc_for_height(1)
        .expect("load durable QC from the finality-proof store")
        .expect("height 1 QC must survive restart on disk");
    assert_eq!(durable_qc, expected_qc);
    assert_eq!(stored_qc, durable_qc);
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

    // Block 1 is committed with a real QC from the initial 4-validator set: engine boot verifies
    // the stored tip's QC against the validator set and refuses a tip without one.
    let block1_hash = block1.hash().expect("block 1 hash");
    let block1_qc = eleva_consensus::QuorumCertificate {
        chain_id,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits: val_kps
            .iter()
            .map(|kp| {
                Vote::sign_new(chain_id, 1, 0, VoteType::Precommit, Some(block1_hash), kp)
                    .expect("precommit for block 1")
            })
            .collect(),
    };
    block1_qc
        .verify(&initial_validators, chain_id)
        .expect("block 1 QC verifies");
    let block1_qc_bytes =
        eleva_core::CanonicalCodec::encode_canonical(&block1_qc).expect("encode block 1 QC");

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
                .commit_finalized_block(&block1, &post_block1_state, &block1_qc_bytes)
                .expect("commit block 1 with its QC");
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
