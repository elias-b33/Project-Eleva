#![no_main]

use eleva_consensus::ConsensusMessage;
use eleva_core::CanonicalCodec;
use eleva_network::{SyncRequest, SyncResponse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Tendermint BFT gossip messages (Proposal, Vote, FinalizedBlock + QC)
    if let Ok(msg) = ConsensusMessage::decode_canonical(data) {
        let reencoded = msg
            .encode_canonical()
            .expect("decoded ConsensusMessage must re-encode canonically");
        assert_eq!(reencoded.as_slice(), data);
    }

    // 2. P2P length-prefixed catch-up sync wire messages
    if let Ok(req) = SyncRequest::decode_canonical(data) {
        let reencoded = req
            .encode_canonical()
            .expect("decoded SyncRequest must re-encode canonically");
        assert_eq!(reencoded.as_slice(), data);
    }

    if let Ok(resp) = SyncResponse::decode_canonical(data) {
        let reencoded = resp
            .encode_canonical()
            .expect("decoded SyncResponse must re-encode canonically");
        assert_eq!(reencoded.as_slice(), data);
    }
});
