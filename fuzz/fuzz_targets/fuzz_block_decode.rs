#![no_main]

use eleva_core::{Block, CanonicalCodec, compute_tx_merkle_root};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(block) = Block::decode_canonical(data) {
        // Strict ECBE bijectivity: every decoded block must re-encode identically.
        let reencoded = block
            .encode_canonical()
            .expect("decoded Block must re-encode canonically");
        assert_eq!(reencoded.as_slice(), data);

        // Block hashing, Merkle root computation, and proposer signature checks must never panic.
        let _ = block.hash();
        let _ = compute_tx_merkle_root(&block.transactions);
        let _ = block.header.verify_proposer_signature();
    }
});
