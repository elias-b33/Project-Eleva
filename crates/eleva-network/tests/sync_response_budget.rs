//! Regression test for audit finding #3 (responder side): a `GetBlocks` response with 16 large
//! blocks exceeded `MAX_SYNC_RESPONSE_BYTES` (8 MiB < 16 x 2 MiB), so the response frame was
//! refused by the codec and the requester never received anything. Responders now fill a byte
//! budget and always return at least one block.

use eleva_consensus::{FinalizedBlock, QuorumCertificate};
use eleva_core::{
    Block, BlockHeader, CanonicalCodec, DEFAULT_MIN_TX_FEE, MAX_BLOCK_BYTES, MAX_BLOCK_TXS,
    UnsignedTransaction,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_network::{
    MAX_SYNC_BLOCKS_PER_REQUEST, MAX_SYNC_RESPONSE_BYTES, SYNC_RESPONSE_BYTE_BUDGET, SyncResponse,
    build_blocks_response,
};

/// A ~1.9 MB block (MAX_BLOCK_TXS signed ML-DSA-87 transfers). Content validity is irrelevant
/// for the wire-size test; the codec only enforces structural limits.
fn large_finalized_block(template_header: &BlockHeader) -> FinalizedBlock {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x42; 32]).unwrap();
    let sender = Address::from_public_key(kp.public_key());
    let chain_id = Network::Devnet.chain_id();
    let tx = UnsignedTransaction::new_transfer(
        chain_id,
        sender,
        sender,
        1,
        DEFAULT_MIN_TX_FEE,
        0,
        vec![0u8; 64],
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&kp)
    .unwrap();
    let mut header = template_header.clone();
    header.tx_count = MAX_BLOCK_TXS as u32;
    let block = Block {
        header,
        transactions: vec![tx; MAX_BLOCK_TXS],
    };
    let qc = QuorumCertificate {
        chain_id,
        height: block.header.height,
        round: 0,
        block_hash: Hash384([0x33; 48]),
        precommits: vec![],
    };
    FinalizedBlock { block, qc }
}

#[test]
fn blocks_response_respects_frame_budget_and_always_makes_progress() {
    let genesis = eleva_core::GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![eleva_core::GenesisAllocation {
            address: Address::from_public_key(
                KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x43; 32])
                    .unwrap()
                    .public_key(),
            ),
            amount: 1_000,
            label: "holder".into(),
        }],
    };
    let (g_block, _) = genesis.build_genesis().unwrap();
    let fb = large_finalized_block(&g_block.header);
    let block_len = fb.block.encode_canonical().unwrap().len();
    assert!(
        block_len > 1_500_000 && block_len <= MAX_BLOCK_BYTES,
        "block is {block_len} bytes"
    );

    // The pre-fix responder put all 16 requested blocks into one response: far above the cap.
    let naive = SyncResponse::Blocks(vec![fb.clone(); MAX_SYNC_BLOCKS_PER_REQUEST]);
    assert!(naive.encode_canonical().unwrap().len() > MAX_SYNC_RESPONSE_BYTES);

    let resp = build_blocks_response(1, MAX_SYNC_BLOCKS_PER_REQUEST as u32, |_| Some(fb.clone()));
    let SyncResponse::Blocks(ref blocks) = resp else {
        panic!("expected blocks");
    };
    let encoded_len = resp.encode_canonical().unwrap().len();
    assert!(!blocks.is_empty() && blocks.len() < MAX_SYNC_BLOCKS_PER_REQUEST);
    assert!(
        encoded_len <= SYNC_RESPONSE_BYTE_BUDGET,
        "{encoded_len} bytes"
    );
    // Round-trips through the strict decoder.
    assert_eq!(
        SyncResponse::decode_canonical(&resp.encode_canonical().unwrap()).unwrap(),
        resp
    );

    // A single block is always served, and nothing past the local tip.
    let one = build_blocks_response(5, 1, |_| Some(fb.clone()));
    assert!(matches!(one, SyncResponse::Blocks(ref b) if b.len() == 1));
    let none = build_blocks_response(5, 16, |_| None);
    assert!(matches!(none, SyncResponse::Blocks(ref b) if b.is_empty()));
    let mut served = Vec::new();
    let partial = build_blocks_response(5, 16, |h| {
        served.push(h);
        (h < 7).then(|| fb.clone())
    });
    assert!(matches!(partial, SyncResponse::Blocks(ref b) if b.len() == 2));
    assert_eq!(served, vec![5, 6, 7]);
}
