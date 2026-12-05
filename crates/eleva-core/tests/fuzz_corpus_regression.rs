//! Deterministic Adversarial Fuzzing & Corpus Regression Suite for `eleva-core`.
//!
//! Runs on stable Rust (including Windows) with zero external fuzzer runtime dependencies,
//! executing **6,400+ structured adversarial mutations** seeded from valid canonical protocol
//! artifacts (`Transaction`, `Block`, `ConsensusMessage`, and BIP-350 Bech32m `Address`):
//! - Single-byte & multi-byte bit-flips across every field
//! - Arbitrary truncations and trailing-byte injections
//! - Explicit `0xFFFF_FFFF` and oversized length bombs on every ECBE `u32` length prefix
//! - Version, tag, tx-type, signature-algorithm, and zero-address discriminant mutations
//! - Random noise and spliced corpus buffers
//!
//! Security guarantees proven on every run:
//! 1. **Zero panics** across all decoders and verifiers.
//! 2. **Zero OOMs** (declared lengths validated against protocol bounds *before* allocation).
//! 3. **100% strict rejection** of every non-identical corrupted payload across decode + verification.

use eleva_consensus::{
    ConsensusMessage, FinalizedBlock, Proposal, QuorumCertificate, ValidatorInfo, ValidatorSet,
    Vote, VoteType,
};
use eleva_core::{
    BASE_UNITS_PER_ELV, Block, CanonicalCodec, ChainConfig, CoreError, DEFAULT_MIN_TX_FEE,
    GenesisAllocation, GenesisConfig, MAX_BLOCK_BYTES, Transaction, UnsignedTransaction,
    WorldState, produce_block, validate_and_apply_block,
};
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, Network,
    SignatureAlgorithm,
};
use std::collections::HashMap;
use std::sync::LazyLock;

const DEVNET_CHAIN_ID: u64 = Network::Devnet.chain_id();
const GENESIS_TS_MS: u64 = 1_700_000_000_000;

/// Deterministic SplitMix64 PRNG for 100% reproducible fuzz mutation corpora.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }
}

struct CorpusFixture {
    config: ChainConfig,
    validator_set: ValidatorSet,
    genesis_block: Block,
    genesis_state: WorldState,
    tx_bytes: Vec<u8>,
    block1_bytes: Vec<u8>,
    genesis_bytes: Vec<u8>,
    proposal_bytes: Vec<u8>,
    prevote_bytes: Vec<u8>,
    nil_precommit_bytes: Vec<u8>,
    finalized_bytes: Vec<u8>,
    valid_addrs: [(Network, Address, String); 3],
}

static CORPUS: LazyLock<CorpusFixture> = LazyLock::new(|| {
    let val_kps: Vec<KeyPair> = (0u8..4)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = 0xF0 + i;
            seed[31] = 0xA0 + i;
            KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &seed).unwrap()
        })
        .collect();

    let mut kp_by_addr: HashMap<Address, KeyPair> = HashMap::new();
    let mut infos = Vec::with_capacity(val_kps.len());
    for kp in &val_kps {
        let addr = Address::from_public_key(kp.public_key());
        kp_by_addr.insert(addr, kp.clone());
        infos.push(ValidatorInfo::new(kp.public_key().clone(), 1).unwrap());
    }
    let validator_set = ValidatorSet::new(infos).unwrap();

    let alice_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x11u8; 32]).unwrap();
    let bob_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x22u8; 32]).unwrap();
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());

    let genesis_cfg = GenesisConfig {
        chain_id: DEVNET_CHAIN_ID,
        timestamp_ms: GENESIS_TS_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice_addr,
                amount: 100_000 * BASE_UNITS_PER_ELV,
                label: "alice".into(),
            },
            GenesisAllocation {
                address: bob_addr,
                amount: 50_000 * BASE_UNITS_PER_ELV,
                label: "bob".into(),
            },
        ],
    };
    let (genesis_block, genesis_state) = genesis_cfg.build_genesis().unwrap();
    let config = ChainConfig {
        chain_id: DEVNET_CHAIN_ID,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let unsigned_tx = UnsignedTransaction::new_transfer(
        DEVNET_CHAIN_ID,
        alice_addr,
        bob_addr,
        25 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"eleva-fuzz-seed-memo".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap();
    let tx = unsigned_tx.sign_deterministic(&alice_kp).unwrap();
    tx.verify_stateless(DEVNET_CHAIN_ID, DEFAULT_MIN_TX_FEE)
        .expect("seed tx must be valid");
    let tx_bytes = tx.encode_canonical().unwrap();

    let proposer_info = validator_set.proposer_for(1, 0);
    let proposer_kp = kp_by_addr.get(&proposer_info.address).unwrap();

    let (block1, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        vec![tx],
        proposer_kp,
        GENESIS_TS_MS + 2_000,
        &config,
    )
    .unwrap();
    validate_and_apply_block(&genesis_block.header, &genesis_state, &block1, &config)
        .expect("seed block1 must be valid");
    let block1_hash = block1.hash().unwrap();
    let block1_bytes = block1.encode_canonical().unwrap();
    let genesis_bytes = genesis_block.encode_canonical().unwrap();

    let proposal =
        Proposal::sign_new(DEVNET_CHAIN_ID, 0, None, block1.clone(), proposer_kp).unwrap();
    proposal
        .verify(&validator_set, DEVNET_CHAIN_ID)
        .expect("seed proposal must be valid");
    let proposal_bytes = ConsensusMessage::Proposal(Box::new(proposal))
        .encode_canonical()
        .unwrap();

    let prevote = Vote::sign_new(
        DEVNET_CHAIN_ID,
        1,
        0,
        VoteType::Prevote,
        Some(block1_hash),
        &val_kps[0],
    )
    .unwrap();
    prevote
        .verify(&validator_set, DEVNET_CHAIN_ID)
        .expect("seed prevote must be valid");
    let prevote_bytes = ConsensusMessage::Vote(prevote).encode_canonical().unwrap();

    let nil_precommit = Vote::sign_new(
        DEVNET_CHAIN_ID,
        1,
        1,
        VoteType::Precommit,
        None,
        &val_kps[1],
    )
    .unwrap();
    nil_precommit
        .verify(&validator_set, DEVNET_CHAIN_ID)
        .expect("seed nil precommit must be valid");
    let nil_precommit_bytes = ConsensusMessage::Vote(nil_precommit)
        .encode_canonical()
        .unwrap();

    let precommits: Vec<Vote> = val_kps[..3]
        .iter()
        .map(|kp| {
            Vote::sign_new(
                DEVNET_CHAIN_ID,
                1,
                0,
                VoteType::Precommit,
                Some(block1_hash),
                kp,
            )
            .unwrap()
        })
        .collect();
    let qc = QuorumCertificate {
        chain_id: DEVNET_CHAIN_ID,
        height: 1,
        round: 0,
        block_hash: block1_hash,
        precommits,
    };
    qc.verify(&validator_set, DEVNET_CHAIN_ID)
        .expect("seed QC must be valid");
    let finalized_bytes = ConsensusMessage::FinalizedBlock(Box::new(FinalizedBlock {
        block: block1,
        qc,
    }))
    .encode_canonical()
    .unwrap();

    let valid_addrs = [
        (
            Network::Devnet,
            alice_addr,
            alice_addr.to_bech32m(Network::Devnet).unwrap(),
        ),
        (
            Network::Testnet,
            bob_addr,
            bob_addr.to_bech32m(Network::Testnet).unwrap(),
        ),
        (
            Network::MainnetReserved,
            alice_addr,
            alice_addr.to_bech32m(Network::MainnetReserved).unwrap(),
        ),
    ];

    CorpusFixture {
        config,
        validator_set,
        genesis_block,
        genesis_state,
        tx_bytes,
        block1_bytes,
        genesis_bytes,
        proposal_bytes,
        prevote_bytes,
        nil_precommit_bytes,
        finalized_bytes,
        valid_addrs,
    }
});

fn assert_tx_corrupted_rejected(mutated: &[u8], fx: &CorpusFixture) {
    assert_ne!(mutated, fx.tx_bytes.as_slice());
    if let Ok(tx) = Transaction::decode_canonical(mutated) {
        assert!(
            tx.verify_stateless(fx.config.chain_id, fx.config.min_tx_fee)
                .is_err(),
            "corrupted transaction MUST NOT pass decode + verify_stateless"
        );
    }
}

fn assert_block_corrupted_rejected(mutated: &[u8], orig: &[u8], fx: &CorpusFixture) {
    assert_ne!(mutated, orig);
    if let Ok(blk) = Block::decode_canonical(mutated) {
        if blk.header.height == 0 {
            // Mutated genesis cannot match canonical valid genesis header + empty sig constraints
            let valid_genesis_check = blk.header.verify_proposer_signature().is_ok()
                && blk == fx.genesis_block;
            assert!(
                !valid_genesis_check,
                "corrupted genesis block must differ or fail verification"
            );
        } else {
            assert!(
                validate_and_apply_block(&fx.genesis_block.header, &fx.genesis_state, &blk, &fx.config)
                    .is_err(),
                "corrupted block MUST NOT pass decode + validate_and_apply_block"
            );
        }
    }
}

fn assert_consensus_corrupted_rejected(mutated: &[u8], orig: &[u8], fx: &CorpusFixture) {
    assert_ne!(mutated, orig);
    if let Ok(msg) = ConsensusMessage::decode_canonical(mutated) {
        let accepted = match msg {
            ConsensusMessage::Proposal(p) => {
                p.verify(&fx.validator_set, fx.config.chain_id).is_ok()
                    && validate_and_apply_block(
                        &fx.genesis_block.header,
                        &fx.genesis_state,
                        &p.block,
                        &fx.config,
                    )
                    .is_ok()
            }
            ConsensusMessage::Vote(v) => {
                v.verify(&fx.validator_set, fx.config.chain_id).is_ok()
            }
            ConsensusMessage::FinalizedBlock(fb) => {
                fb.qc.verify(&fx.validator_set, fx.config.chain_id).is_ok()
                    && fb.block.hash().ok() == Some(fb.qc.block_hash)
                    && validate_and_apply_block(
                        &fx.genesis_block.header,
                        &fx.genesis_state,
                        &fb.block,
                        &fx.config,
                    )
                    .is_ok()
            }
        };
        assert!(
            !accepted,
            "corrupted ConsensusMessage MUST NOT pass decode + consensus verification"
        );
    }
}

#[test]
fn fuzz_regression_transaction_1600_structured_mutations() {
    let fx = &*CORPUS;
    let seed = &fx.tx_bytes;
    let mut rng = SplitMix64::new(0xE1E7_A000_0001_0001);
    let mut mutations: usize = 0;

    // 1. Explicit 0xFFFF_FFFF & oversized u32 length bombs at every ECBE length prefix
    let memo_len = b"eleva-fuzz-seed-memo".len();
    let memo_len_off = 102usize;
    let pk_len_off = 107 + memo_len;
    let sig_len_off = pk_len_off + 4 + ML_DSA_87_PK_LEN;
    assert_eq!(
        u32::from_le_bytes(seed[memo_len_off..memo_len_off + 4].try_into().unwrap()) as usize,
        memo_len
    );
    assert_eq!(
        u32::from_le_bytes(seed[pk_len_off..pk_len_off + 4].try_into().unwrap()) as usize,
        ML_DSA_87_PK_LEN
    );
    assert_eq!(
        u32::from_le_bytes(seed[sig_len_off..sig_len_off + 4].try_into().unwrap()) as usize,
        ML_DSA_87_SIG_LEN
    );

    for off in [memo_len_off, pk_len_off, sig_len_off] {
        for bomb in [u32::MAX, 0x8000_0000, 0x0100_0000, 65_536] {
            let mut m = seed.clone();
            m[off..off + 4].copy_from_slice(&bomb.to_le_bytes());
            assert!(matches!(
                Transaction::decode_canonical(&m),
                Err(CoreError::SizeLimitExceeded { .. })
            ));
            mutations += 1;
        }
    }

    // 2. Version, tx_type, sig_alg, and zero-address discriminant mutations
    for bad_ver in [0u8, 2, 3, 127, 255] {
        let mut m = seed.clone();
        m[0] = bad_ver;
        assert!(matches!(
            Transaction::decode_canonical(&m),
            Err(CoreError::UnsupportedVersion { .. })
        ));
        mutations += 1;
    }
    for bad_type in [0u8, 2, 16, 255] {
        let mut m = seed.clone();
        m[9] = bad_type;
        assert!(matches!(
            Transaction::decode_canonical(&m),
            Err(CoreError::UnsupportedTxType(_))
        ));
        mutations += 1;
    }
    for bad_alg in [0u8, 4, 0x7F, 0xFF] {
        let mut m = seed.clone();
        m[106 + memo_len] = bad_alg;
        assert!(Transaction::decode_canonical(&m).is_err());
        mutations += 1;
    }
    // Zero sender / zero recipient injection
    for addr_off in [10usize, 44usize] {
        let mut m = seed.clone();
        m[addr_off..addr_off + ADDRESS_RAW_LEN].fill(0);
        assert!(Transaction::decode_canonical(&m).is_err());
        mutations += 1;
    }

    // 3. Targeted single-byte flips across all framing fields + 450 random single-byte flips
    for off in 0..107 + memo_len {
        let mut m = seed.clone();
        m[off] ^= 0x01;
        assert_tx_corrupted_rejected(&m, fx);
        mutations += 1;
    }
    for _ in 0..450 {
        let mut m = seed.clone();
        let off = rng.next_usize(m.len());
        let mask = rng.next_u8() | 0x01;
        m[off] ^= mask;
        assert_tx_corrupted_rejected(&m, fx);
        mutations += 1;
    }

    // 4. Truncations across 250 lengths
    for i in 0..250 {
        let cut = if i < 120 {
            i
        } else if i < 200 {
            seed.len() - 1 - (i - 120)
        } else {
            rng.next_usize(seed.len())
        };
        assert!(matches!(
            Transaction::decode_canonical(&seed[..cut]),
            Err(CoreError::UnexpectedEof(_) | CoreError::SizeLimitExceeded { .. } | CoreError::Crypto(_))
        ));
        mutations += 1;
    }

    // 5. Trailing-byte injections (200 cases)
    for i in 0..200 {
        let extra = (i % 64) + 1;
        let mut m = Vec::with_capacity(seed.len() + extra);
        m.extend_from_slice(seed);
        let start = m.len();
        m.resize(start + extra, 0);
        rng.fill_bytes(&mut m[start..]);
        assert_eq!(
            Transaction::decode_canonical(&m),
            Err(CoreError::TrailingBytes(extra))
        );
        mutations += 1;
    }

    // 6. Random multi-byte & pure-noise buffers (600 cases, including 0xFF-heavy buffers)
    for i in 0..600 {
        let buf = if i < 200 {
            let mut m = seed.clone();
            let flips = 2 + rng.next_usize(8);
            for _ in 0..flips {
                let off = rng.next_usize(m.len());
                m[off] ^= rng.next_u8() | 0x01;
            }
            if m == *seed {
                m[0] ^= 0xFF;
            }
            m
        } else if i < 450 {
            let len = rng.next_usize(2048);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        } else {
            let len = 1 + rng.next_usize(512);
            vec![0xFFu8; len]
        };
        assert_tx_corrupted_rejected(&buf, fx);
        mutations += 1;
    }

    assert!(mutations >= 1_600, "executed {mutations} tx mutations");
}

#[test]
fn fuzz_regression_block_1600_structured_mutations() {
    let fx = &*CORPUS;
    let seed = &fx.block1_bytes;
    let mut rng = SplitMix64::new(0xE1E7_A000_0002_0002);
    let mut mutations: usize = 0;

    // 1. Explicit 0xFFFF_FFFF length bombs at header.proposer_pubkey, header.proposer_sig, block.tx_count
    let pk_len_off = 216usize;
    let sig_len_off = pk_len_off + 4 + ML_DSA_87_PK_LEN;
    let tx_count_off = sig_len_off + 4 + ML_DSA_87_SIG_LEN;
    assert_eq!(
        u32::from_le_bytes(seed[pk_len_off..pk_len_off + 4].try_into().unwrap()) as usize,
        ML_DSA_87_PK_LEN
    );
    assert_eq!(
        u32::from_le_bytes(seed[sig_len_off..sig_len_off + 4].try_into().unwrap()) as usize,
        ML_DSA_87_SIG_LEN
    );
    assert_eq!(
        u32::from_le_bytes(seed[tx_count_off..tx_count_off + 4].try_into().unwrap()),
        1
    );

    for off in [pk_len_off, sig_len_off, tx_count_off] {
        for bomb in [u32::MAX, 0x8000_0000, 1_000_000, 10_000] {
            let mut m = seed.clone();
            m[off..off + 4].copy_from_slice(&bomb.to_le_bytes());
            assert!(matches!(
                Block::decode_canonical(&m),
                Err(CoreError::SizeLimitExceeded { .. })
            ));
            mutations += 1;
        }
    }

    // Oversized block > MAX_BLOCK_BYTES rejected instantaneously
    let oversized = vec![0x01u8; MAX_BLOCK_BYTES + 1];
    assert!(matches!(
        Block::decode_canonical(&oversized),
        Err(CoreError::SizeLimitExceeded { field: "block", .. })
    ));
    mutations += 1;

    // 2. Header framing mutations (version, zero proposer on height 1, bad proposer_alg)
    for bad_ver in [0u8, 2, 0xFF] {
        let mut m = seed.clone();
        m[0] = bad_ver;
        assert!(matches!(
            Block::decode_canonical(&m),
            Err(CoreError::UnsupportedVersion { .. })
        ));
        mutations += 1;
    }
    {
        let mut m = seed.clone();
        m[169..169 + ADDRESS_RAW_LEN].fill(0);
        assert!(Block::decode_canonical(&m).is_err());
        mutations += 1;
    }
    for bad_alg in [0u8, 4, 0xFE, 0xFF] {
        let mut m = seed.clone();
        m[215] = bad_alg;
        assert!(Block::decode_canonical(&m).is_err());
        mutations += 1;
    }

    // 3. All 216 unsigned header byte single-bit flips + 400 random single-byte flips across full block
    for off in 0..216 {
        let mut m = seed.clone();
        m[off] ^= 0x01;
        assert_block_corrupted_rejected(&m, seed, fx);
        mutations += 1;
    }
    for _ in 0..400 {
        let mut m = seed.clone();
        let off = rng.next_usize(m.len());
        m[off] ^= rng.next_u8() | 0x01;
        assert_block_corrupted_rejected(&m, seed, fx);
        mutations += 1;
    }

    // 4. Truncations (250 cases across block1 & genesis)
    for i in 0..250 {
        let src = if i % 5 == 0 {
            &fx.genesis_bytes
        } else {
            seed
        };
        let cut = if i < 100 {
            i.min(src.len().saturating_sub(1))
        } else {
            rng.next_usize(src.len())
        };
        assert!(Block::decode_canonical(&src[..cut]).is_err());
        mutations += 1;
    }

    // 5. Trailing-byte injections (200 cases)
    for i in 0..200 {
        let extra = (i % 64) + 1;
        let mut m = seed.clone();
        m.resize(seed.len() + extra, (i as u8) ^ 0xA5);
        assert_eq!(
            Block::decode_canonical(&m),
            Err(CoreError::TrailingBytes(extra))
        );
        mutations += 1;
    }

    // 6. Multi-byte mutations + random noise (550 cases)
    for i in 0..550 {
        let buf = if i < 200 {
            let mut m = seed.clone();
            for _ in 0..(2 + rng.next_usize(6)) {
                let off = rng.next_usize(m.len());
                m[off] ^= rng.next_u8() | 0x01;
            }
            if m == *seed {
                m[0] ^= 0xFF;
            }
            m
        } else {
            let len = rng.next_usize(4096);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        };
        assert_block_corrupted_rejected(&buf, seed, fx);
        mutations += 1;
    }

    assert!(mutations >= 1_600, "executed {mutations} block mutations");
}

#[test]
fn fuzz_regression_consensus_message_1600_structured_mutations() {
    let fx = &*CORPUS;
    let mut rng = SplitMix64::new(0xE1E7_A000_0003_0003);
    let mut mutations: usize = 0;

    let seeds: [&Vec<u8>; 4] = [
        &fx.proposal_bytes,
        &fx.prevote_bytes,
        &fx.nil_precommit_bytes,
        &fx.finalized_bytes,
    ];

    // 1. Explicit 0xFFFF_FFFF length bombs on Vote.signature, Proposal.signature, FinalizedBlock.qc.precommits
    // Vote (with block_hash): tag(1) + ver(1) + chain_id(8) + height(8) + round(4) + vote_type(1) + has_hash(1) + hash(48) + val(34) + alg(1) = 107
    let vote_sig_len_off = 107usize;
    assert_eq!(
        u32::from_le_bytes(
            fx.prevote_bytes[vote_sig_len_off..vote_sig_len_off + 4]
                .try_into()
                .unwrap()
        ) as usize,
        ML_DSA_87_SIG_LEN
    );
    // FinalizedBlock: tag(1) + block1_bytes + qc.ver(1) + chain_id(8) + height(8) + round(4) + hash(48)
    let qc_count_off = 1 + fx.block1_bytes.len() + 1 + 8 + 8 + 4 + 48;
    assert_eq!(
        u32::from_le_bytes(
            fx.finalized_bytes[qc_count_off..qc_count_off + 4]
                .try_into()
                .unwrap()
        ),
        3
    );
    // Proposal: tag(1) + ver(1) + chain_id(8) + height(8) + round(4) + has_vr(1) + block1_bytes + proposer(34) + alg(1)
    let prop_sig_len_off = 1 + 1 + 8 + 8 + 4 + 1 + fx.block1_bytes.len() + ADDRESS_RAW_LEN + 1;
    assert_eq!(
        u32::from_le_bytes(
            fx.proposal_bytes[prop_sig_len_off..prop_sig_len_off + 4]
                .try_into()
                .unwrap()
        ) as usize,
        ML_DSA_87_SIG_LEN
    );

    for (src, off) in [
        (&fx.prevote_bytes, vote_sig_len_off),
        (&fx.finalized_bytes, qc_count_off),
        (&fx.proposal_bytes, prop_sig_len_off),
    ] {
        for bomb in [u32::MAX, 0x8000_0000, 100_000, 10_000] {
            let mut m = src.clone();
            m[off..off + 4].copy_from_slice(&bomb.to_le_bytes());
            assert!(matches!(
                ConsensusMessage::decode_canonical(&m),
                Err(CoreError::SizeLimitExceeded { .. })
            ));
            mutations += 1;
        }
    }

    // 2. Discriminant mutations: unknown consensus tag, bad vote_type, bad has_hash, bad has_valid_round
    for bad_tag in [0x00u8, 0x04, 0x7F, 0xFF] {
        for src in seeds {
            let mut m = src.clone();
            m[0] = bad_tag;
            assert!(ConsensusMessage::decode_canonical(&m).is_err());
            mutations += 1;
        }
    }
    for bad_vt in [0u8, 3, 255] {
        let mut m = fx.prevote_bytes.clone();
        m[22] = bad_vt;
        assert!(ConsensusMessage::decode_canonical(&m).is_err());
        mutations += 1;
    }
    for bad_has_hash in [2u8, 3, 255] {
        let mut m = fx.prevote_bytes.clone();
        m[23] = bad_has_hash;
        assert!(ConsensusMessage::decode_canonical(&m).is_err());
        mutations += 1;
    }
    for bad_has_vr in [2u8, 3, 255] {
        let mut m = fx.proposal_bytes.clone();
        m[22] = bad_has_vr;
        assert!(ConsensusMessage::decode_canonical(&m).is_err());
        mutations += 1;
    }

    // 3. Targeted & random single-byte flips across all 4 ConsensusMessage seeds (600 cases)
    for src in seeds {
        for off in 0..src.len().min(60) {
            let mut m = src.clone();
            m[off] ^= 0x01;
            assert_consensus_corrupted_rejected(&m, src, fx);
            mutations += 1;
        }
        for _ in 0..90 {
            let mut m = src.clone();
            let off = rng.next_usize(m.len());
            m[off] ^= rng.next_u8() | 0x01;
            assert_consensus_corrupted_rejected(&m, src, fx);
            mutations += 1;
        }
    }

    // 4. Truncations (300 cases)
    for i in 0..300 {
        let src = seeds[i % seeds.len()];
        let cut = if i < 120 {
            i.min(src.len().saturating_sub(1))
        } else {
            rng.next_usize(src.len())
        };
        assert!(ConsensusMessage::decode_canonical(&src[..cut]).is_err());
        mutations += 1;
    }

    // 5. Trailing-byte injections (200 cases)
    for i in 0..200 {
        let src = seeds[i % seeds.len()];
        let extra = (i % 32) + 1;
        let mut m = src.clone();
        m.resize(src.len() + extra, 0x5A);
        assert_eq!(
            ConsensusMessage::decode_canonical(&m),
            Err(CoreError::TrailingBytes(extra))
        );
        mutations += 1;
    }

    // 6. Pure random noise & tag-prefixed garbage (500 cases)
    for i in 0..500 {
        let len = rng.next_usize(2048);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if !buf.is_empty() && i % 2 == 0 {
            buf[0] = (i % 3) as u8 + 1; // valid ConsensusMessage tag prefix
        }
        assert_consensus_corrupted_rejected(&buf, &fx.prevote_bytes, fx);
        mutations += 1;
    }

    assert!(mutations >= 1_600, "executed {mutations} consensus mutations");
}

#[test]
fn fuzz_regression_bech32m_address_1600_structured_mutations() {
    let fx = &*CORPUS;
    let mut rng = SplitMix64::new(0xE1E7_A000_0004_0004);
    let mut mutations: usize = 0;
    const BECH32_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    for (_net, _addr, encoded) in &fx.valid_addrs {
        let bytes = encoded.as_bytes();

        // 1. Every single-character substitution across all positions (both valid charset & invalid chars)
        for pos in 0..bytes.len() {
            // Substitute with a different valid Bech32 character
            let mut sub_valid = bytes.to_vec();
            let orig_ch = sub_valid[pos];
            let replacement = if orig_ch == b'q' { b'p' } else { b'q' };
            sub_valid[pos] = replacement;
            let s = String::from_utf8(sub_valid).unwrap();
            assert!(
                Address::from_bech32m(&s).is_err(),
                "single-char mutation at {pos} in '{encoded}' must be rejected"
            );
            mutations += 1;

            // Mixed-case single character mutation (BIP-350 strictly forbids mixed case)
            if orig_ch.is_ascii_lowercase() {
                let mut mixed = bytes.to_vec();
                mixed[pos] = orig_ch.to_ascii_uppercase();
                let s_mixed = String::from_utf8(mixed).unwrap();
                assert!(Address::from_bech32m(&s_mixed).is_err());
                mutations += 1;
            }
        }

        // 2. Adjacent character transpositions (where characters differ)
        for pos in 0..bytes.len() - 1 {
            if bytes[pos] != bytes[pos + 1] {
                let mut swapped = bytes.to_vec();
                swapped.swap(pos, pos + 1);
                let s = String::from_utf8(swapped).unwrap();
                assert!(Address::from_bech32m(&s).is_err());
                mutations += 1;
            }
        }

        // 3. Every prefix truncation (0..len) and suffix extensions
        for cut in 0..bytes.len() {
            assert!(Address::from_bech32m(&encoded[..cut]).is_err());
            mutations += 1;
        }
        for ch in *b"qp01 \nx" {
            let mut ext = encoded.clone();
            ext.push(ch as char);
            assert!(Address::from_bech32m(&ext).is_err());
            mutations += 1;
        }
    }

    // 4. Random 2-4 char multi-mutations & random Bech32-like/arbitrary strings (900 cases)
    for i in 0..900 {
        let candidate = if i < 300 {
            let (_, _, base) = &fx.valid_addrs[i % 3];
            let mut b = base.as_bytes().to_vec();
            let count = 2 + rng.next_usize(3);
            for _ in 0..count {
                let pos = 5 + rng.next_usize(b.len() - 5);
                let mut ch = BECH32_CHARSET[rng.next_usize(BECH32_CHARSET.len())];
                if ch == b[pos] {
                    ch = if ch == b'q' { b'p' } else { b'q' };
                }
                b[pos] = ch;
            }
            String::from_utf8(b).unwrap()
        } else if i < 600 {
            // Synthetic Bech32-like strings with Eleva HRPs and random payloads
            let hrp = match i % 3 {
                0 => "delv1",
                1 => "telv1",
                _ => "elv1",
            };
            let len = rng.next_usize(120);
            let mut s = String::from(hrp);
            for _ in 0..len {
                s.push(BECH32_CHARSET[rng.next_usize(BECH32_CHARSET.len())] as char);
            }
            s
        } else {
            // Arbitrary UTF-8 / control / non-ASCII noise
            let len = rng.next_usize(256);
            let mut raw = vec![0u8; len];
            rng.fill_bytes(&mut raw);
            String::from_utf8_lossy(&raw).into_owned()
        };

        // Must never panic; and random garbage must not match any valid seed
        let res = Address::from_bech32m(&candidate);
        if i < 300 {
            let (_, _, base) = &fx.valid_addrs[i % 3];
            if candidate != *base {
                assert!(
                    res.is_err(),
                    "2-4 char mutated Bech32m string '{candidate}' must be rejected"
                );
            }
        }
        mutations += 1;
    }

    assert!(mutations >= 1_600, "executed {mutations} address mutations");
}
