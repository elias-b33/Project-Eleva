//! Audit finding #6: the transaction size limit is per signature algorithm. SLH-DSA transfers
//! (~29.3 KiB) fit `MAX_SLH_DSA_TX_BYTES`; ML-DSA-87 transactions keep the tight 16 KiB bound.

use eleva_core::{
    CanonicalCodec, CoreError, DEFAULT_MIN_TX_FEE, MAX_ANY_TX_BYTES, MAX_SLH_DSA_TX_BYTES,
    MAX_TX_BYTES, Transaction, UnsignedTransaction, max_tx_bytes_for,
};
use eleva_crypto::{
    Address, KeyPair, ML_DSA_87_SIG_LEN, Network, SLH_DSA_SHA2_256S_SIG_LEN, SignatureAlgorithm,
};

fn transfer(kp: &KeyPair) -> Transaction {
    let sender = Address::from_public_key(kp.public_key());
    let recipient = Address::from_public_key(
        KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x77; 32])
            .unwrap()
            .public_key(),
    );
    UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        sender,
        recipient,
        5,
        DEFAULT_MIN_TX_FEE,
        0,
        vec![],
        kp.algorithm(),
    )
    .unwrap()
    .sign(kp)
    .unwrap()
}

fn assert_size_limit(err: CoreError, expected_max: usize) {
    match err {
        CoreError::SizeLimitExceeded { field, max, .. } => {
            assert_eq!(field, "tx");
            assert_eq!(max, expected_max);
        }
        other => panic!("expected tx SizeLimitExceeded, got {other:?}"),
    }
}

#[test]
fn per_algorithm_limits() {
    assert_eq!(max_tx_bytes_for(SignatureAlgorithm::MlDsa87), MAX_TX_BYTES);
    assert_eq!(
        max_tx_bytes_for(SignatureAlgorithm::SlhDsaSha2_256s),
        MAX_SLH_DSA_TX_BYTES
    );
    assert_eq!(
        max_tx_bytes_for(SignatureAlgorithm::SlhDsaShake256s),
        MAX_SLH_DSA_TX_BYTES
    );
    assert_eq!(MAX_ANY_TX_BYTES, MAX_SLH_DSA_TX_BYTES);
    // The SLH-DSA signature alone does not fit the ML-DSA bound, but a full tx fits its own.
    const { assert!(SLH_DSA_SHA2_256S_SIG_LEN > MAX_TX_BYTES) };
    const { assert!(SLH_DSA_SHA2_256S_SIG_LEN + 512 < MAX_SLH_DSA_TX_BYTES) };
}

#[test]
fn slh_dsa_tx_decodes_and_verifies_but_oversized_txs_are_rejected_per_algorithm() {
    let slh = KeyPair::from_seed(SignatureAlgorithm::SlhDsaSha2_256s, &[0x41; 32]).unwrap();
    let tx = transfer(&slh);
    let raw = tx.encode_canonical().unwrap();
    assert!(raw.len() > MAX_TX_BYTES);
    // Used to fail with SizeLimitExceeded { max: 16384 } in both places.
    assert_eq!(Transaction::decode_canonical(&raw).unwrap(), tx);
    tx.verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
        .unwrap();

    // SLH-DSA tx padded beyond 32 KiB (oversized signature) is rejected before signature
    // verification with the SLH-DSA bound.
    let mut oversized = tx.clone();
    oversized.signature = vec![0u8; MAX_SLH_DSA_TX_BYTES];
    assert_size_limit(
        oversized
            .verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
            .unwrap_err(),
        MAX_SLH_DSA_TX_BYTES,
    );

    // ML-DSA-87 transactions keep the 16 KiB bound: one claiming ML-DSA but carrying an
    // SLH-DSA-sized signature is rejected by size, not admitted under the larger limit.
    let ml = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x42; 32]).unwrap();
    let ml_tx = transfer(&ml);
    assert_eq!(ml_tx.signature.len(), ML_DSA_87_SIG_LEN);
    ml_tx
        .verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
        .unwrap();
    let mut ml_oversized = ml_tx;
    ml_oversized.signature = vec![0u8; SLH_DSA_SHA2_256S_SIG_LEN];
    assert_size_limit(
        ml_oversized
            .verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
            .unwrap_err(),
        MAX_TX_BYTES,
    );
    // ... and cannot be decoded either (signature field bounded by the ML-DSA length).
    assert!(Transaction::decode_canonical(&ml_oversized.encode_canonical().unwrap()).is_err());
}
