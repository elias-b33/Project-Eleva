//! Audit finding #10 (codec): `Block::encode_to` compared the whole encoder buffer with
//! `MAX_BLOCK_BYTES`, and `Block::decode_from` compared the decoder's remaining input. A valid
//! block close to the limit therefore failed to encode inside a proposal, WAL record or
//! multi-block message, and failed to decode when followed by its QC or signature. The bound now
//! applies to the block's own bytes only, and oversized blocks are still rejected.

use eleva_core::{
    Block, CanonicalCodec, CoreError, DEFAULT_MIN_TX_FEE, Decoder, Encoder, GenesisAllocation,
    GenesisConfig, MAX_BLOCK_BYTES, MAX_SUPPLY_ATOMIC, Transaction, UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};

/// A block whose own encoding is within one transaction of `MAX_BLOCK_BYTES`, plus one more
/// transaction that would push it over.
fn near_limit_block() -> (Block, Transaction) {
    let kp = KeyPair::from_seed(SignatureAlgorithm::SlhDsaSha2_256s, &[0x5a; 32]).unwrap();
    let to = Address::from_public_key(
        KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x5b; 32])
            .unwrap()
            .public_key(),
    );
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp.public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "t".into(),
        }],
    };
    let (mut block, _) = g.build_genesis().unwrap();
    // Codec-level test: one ~29 KiB SLH-DSA transaction repeated (no validation involved).
    let tx = UnsignedTransaction::new_transfer(
        g.chain_id,
        Address::from_public_key(kp.public_key()),
        to,
        1,
        DEFAULT_MIN_TX_FEE,
        0,
        vec![],
        SignatureAlgorithm::SlhDsaSha2_256s,
    )
    .unwrap()
    .sign(&kp)
    .unwrap();
    let tx_len = tx.encode_canonical().unwrap().len();
    while block.encode_canonical().unwrap().len() + tx_len <= MAX_BLOCK_BYTES {
        block.transactions.push(tx.clone());
    }
    let len = block.encode_canonical().unwrap().len();
    assert!(len <= MAX_BLOCK_BYTES && len + tx_len > MAX_BLOCK_BYTES);
    (block, tx)
}

#[test]
fn near_limit_block_encodes_and_decodes_inside_larger_messages() {
    let (block, _) = near_limit_block();
    let own = block.encode_canonical().unwrap();

    // Encoded after other data (e.g. inside a proposal or WAL record): used to fail.
    let mut enc = Encoder::new();
    enc.write_fixed(&[0xAB; 64 * 1024]);
    block.encode_to(&mut enc).unwrap();
    // Two near-limit blocks in one message (e.g. a sync response).
    block.encode_to(&mut enc).unwrap();
    assert_eq!(enc.as_bytes().len(), 64 * 1024 + 2 * own.len());

    // Decoded with more data after it (e.g. its QC or the proposal signature): used to fail.
    let mut followed = own.clone();
    followed.extend_from_slice(&[0xCD; 64 * 1024]);
    let mut dec = Decoder::new(&followed);
    assert_eq!(Block::decode_from(&mut dec).unwrap(), block);
    assert_eq!(dec.remaining(), 64 * 1024);

    let bytes = enc.into_bytes();
    let mut dec = Decoder::new(&bytes[64 * 1024..]);
    assert_eq!(Block::decode_from(&mut dec).unwrap(), block);
    assert_eq!(Block::decode_from(&mut dec).unwrap(), block);
    dec.finish().unwrap();
    assert_eq!(Block::decode_canonical(&own).unwrap(), block);
}

#[test]
fn oversized_blocks_are_still_rejected_both_ways() {
    let (mut block, tx) = near_limit_block();
    block.transactions.push(tx);
    assert!(matches!(
        block.encode_canonical(),
        Err(CoreError::SizeLimitExceeded { field: "block", .. })
    ));

    // Hand-encoded oversized block: rejected by `decode_from` on the bytes it consumes.
    let mut enc = Encoder::new();
    block.header.encode_to(&mut enc).unwrap();
    enc.write_u32(block.transactions.len() as u32);
    for t in &block.transactions {
        t.encode_to(&mut enc).unwrap();
    }
    let raw = enc.into_bytes();
    assert!(raw.len() > MAX_BLOCK_BYTES);
    let mut dec = Decoder::new(&raw);
    assert!(matches!(
        Block::decode_from(&mut dec),
        Err(CoreError::SizeLimitExceeded { field: "block", .. })
    ));
    assert!(matches!(
        Block::decode_canonical(&raw),
        Err(CoreError::SizeLimitExceeded { field: "block", .. })
    ));
}
