//! Audit finding #10 (domain separation): proposals and votes were signed under the same
//! `ELEVA-VOTE-v1` context over untagged field encodings, so nothing but the current field
//! layouts kept a signature over one message type from verifying as another. Signatures now
//! cover an explicit message-type tag followed by the fields.

use eleva_consensus::{
    Proposal, SIGNED_MSG_TAG_PROPOSAL, SIGNED_MSG_TAG_VOTE, ValidatorInfo, ValidatorSet, Vote,
    VoteType,
};
use eleva_core::{
    ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC,
    produce_block,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm, vote_signing_context};

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

#[test]
fn signatures_cover_an_explicit_message_type_tag() {
    let chain = Network::Devnet.chain_id();
    let ctx = vote_signing_context(chain);
    let keys = [kp(0x41), kp(0x42), kp(0x43), kp(0x44)];
    let set = ValidatorSet::new(
        keys.iter()
            .map(|k| ValidatorInfo::new(k.public_key().clone(), 1).unwrap())
            .collect(),
    )
    .unwrap();
    let proposer_addr = set.proposer_for(1, 0).address;
    let proposer = keys
        .iter()
        .find(|k| Address::from_public_key(k.public_key()) == proposer_addr)
        .unwrap();

    // Distinct, prefix-free tags.
    assert_ne!(SIGNED_MSG_TAG_PROPOSAL, SIGNED_MSG_TAG_VOTE);
    assert_eq!(SIGNED_MSG_TAG_PROPOSAL.len(), SIGNED_MSG_TAG_VOTE.len());

    // Votes: honest round trip; the signed message is tag || fields.
    let vote = Vote::sign_new(chain, 1, 0, VoteType::Prevote, None, proposer).unwrap();
    vote.verify(&set, chain).unwrap();
    let payload = vote.signature_payload();
    assert!(payload.starts_with(SIGNED_MSG_TAG_VOTE));
    assert_eq!(&payload[SIGNED_MSG_TAG_VOTE.len()..], vote.signing_bytes());

    // A signature over the untagged fields (the old scheme) no longer verifies.
    let mut untagged = vote.clone();
    untagged.signature = proposer
        .sign(&vote.signing_bytes(), &ctx)
        .unwrap()
        .as_bytes()
        .to_vec();
    assert!(untagged.verify(&set, chain).is_err());

    // Proposals.
    let g = GenesisConfig {
        chain_id: chain,
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp(0x99).public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "t".into(),
        }],
    };
    let (gb, gs) = g.build_genesis().unwrap();
    let cfg = ChainConfig {
        chain_id: chain,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };
    let (blk, _) =
        produce_block(&gb.header, &gs, vec![], proposer, 1_700_000_001_000, &cfg).unwrap();
    let prop = Proposal::sign_new(chain, 0, None, blk, proposer).unwrap();
    prop.verify(&set, chain).unwrap();
    let payload = prop.signature_payload().unwrap();
    assert!(payload.starts_with(SIGNED_MSG_TAG_PROPOSAL));
    assert_eq!(
        &payload[SIGNED_MSG_TAG_PROPOSAL.len()..],
        prop.signing_bytes().unwrap()
    );

    let resign = |msg: &[u8]| -> Proposal {
        let mut p = prop.clone();
        p.signature = proposer.sign(msg, &ctx).unwrap().as_bytes().to_vec();
        p
    };
    // Old untagged scheme: rejected.
    assert!(
        resign(&prop.signing_bytes().unwrap())
            .verify(&set, chain)
            .is_err()
    );
    // Proposal fields signed as a vote-typed message: rejected (cross-type separation).
    let mut as_vote = SIGNED_MSG_TAG_VOTE.to_vec();
    as_vote.extend_from_slice(&prop.signing_bytes().unwrap());
    assert!(resign(&as_vote).verify(&set, chain).is_err());
    // And the correctly tagged message verifies.
    assert!(resign(&payload).verify(&set, chain).is_ok());
}
