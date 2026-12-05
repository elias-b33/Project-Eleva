#![no_main]

use eleva_core::{CanonicalCodec, DEFAULT_MIN_TX_FEE, Transaction};
use eleva_crypto::Network;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = Transaction::decode_canonical(data) {
        // Strict ECBE bijectivity: every accepted wire payload must re-encode byte-for-byte.
        let reencoded = tx
            .encode_canonical()
            .expect("decoded Transaction must re-encode canonically");
        assert_eq!(reencoded.as_slice(), data);

        // Stateless validation and tx_id hashing must never panic on any decoded transaction.
        let _ = tx.tx_id();
        let _ = tx.verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE);
    }
});
