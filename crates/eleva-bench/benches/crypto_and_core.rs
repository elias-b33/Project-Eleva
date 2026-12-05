//! Criterion statistical micro-benchmarks for Project Eleva (`ELV`) cryptographic
//! primitives and core canonical transaction encoding/verification.
//!
//! Zero mocks: every benchmark exercises real NIST FIPS 204 ML-DSA-87, NIST FIPS 180-4
//! SHA-384, and ECBE canonical transaction codecs.

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, Transaction, UnsignedTransaction,
};
use eleva_crypto::{
    Address, KeyPair, Network, SignatureAlgorithm, TAG_TXID, tagged_hash, tx_signing_context,
};
use std::hint::black_box;

fn sample_signed_tx(chain_id: u64) -> Transaction {
    let sender_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("sender keygen");
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("recipient keygen");
    let sender = Address::from_public_key(sender_kp.public_key());
    let recipient = Address::from_public_key(recipient_kp.public_key());
    let unsigned = UnsignedTransaction::new_transfer(
        chain_id,
        sender,
        recipient,
        25 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"Eleva Criterion Benchmark Memo!!".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("construct unsigned tx");
    unsigned.sign(&sender_kp).expect("sign ML-DSA-87 tx")
}

fn bench_mldsa87_keygen(c: &mut Criterion) {
    let mut group = c.benchmark_group("mldsa87_keygen");
    group.bench_function("KeyPair::generate(MlDsa87)", |b| {
        b.iter(|| {
            KeyPair::generate(black_box(SignatureAlgorithm::MlDsa87))
                .expect("ML-DSA-87 keygen must succeed")
        });
    });
    group.finish();
}

fn bench_mldsa87_sign_hedged(c: &mut Criterion) {
    let chain_id = Network::Testnet.chain_id();
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("keygen");
    let payload = [0x42u8; 128];
    let ctx = tx_signing_context(chain_id);

    let mut group = c.benchmark_group("mldsa87_sign_hedged");
    group.bench_function("KeyPair::sign", |b| {
        b.iter(|| {
            kp.sign(black_box(&payload), black_box(&ctx))
                .expect("hedged ML-DSA-87 sign must succeed")
        });
    });
    group.finish();
}

fn bench_mldsa87_sign_deterministic(c: &mut Criterion) {
    let chain_id = Network::Testnet.chain_id();
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("keygen");
    let payload = [0x42u8; 128];
    let ctx = tx_signing_context(chain_id);

    let mut group = c.benchmark_group("mldsa87_sign_deterministic");
    group.bench_function("KeyPair::sign_deterministic", |b| {
        b.iter(|| {
            kp.sign_deterministic(black_box(&payload), black_box(&ctx))
                .expect("deterministic ML-DSA-87 sign must succeed")
        });
    });
    group.finish();
}

fn bench_mldsa87_verify(c: &mut Criterion) {
    let chain_id = Network::Testnet.chain_id();
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("keygen");
    let payload = [0x42u8; 128];
    let ctx = tx_signing_context(chain_id);
    let sig = kp.sign(&payload, &ctx).expect("sign");
    let pk = kp.public_key();

    let mut group = c.benchmark_group("mldsa87_verify");
    group.bench_function("PublicKey::verify", |b| {
        b.iter(|| {
            pk.verify(black_box(&payload), black_box(&sig), black_box(&ctx))
                .expect("ML-DSA-87 verify must succeed");
        });
    });
    group.finish();
}

fn bench_sha384_tagged_hash_1kb(c: &mut Criterion) {
    let data = vec![0xA5u8; 1024];

    let mut group = c.benchmark_group("sha384_tagged_hash_1kb");
    group.throughput(Throughput::Bytes(data.len() as u64));
    group.bench_function("tagged_hash(TAG_TXID, 1024B)", |b| {
        b.iter(|| tagged_hash(black_box(TAG_TXID), black_box(&data)));
    });
    group.finish();
}

fn bench_tx_ecbe_encode_decode(c: &mut Criterion) {
    let chain_id = Network::Testnet.chain_id();
    let tx = sample_signed_tx(chain_id);
    let encoded = tx.encode_canonical().expect("encode canonical tx");

    let mut group = c.benchmark_group("tx_ecbe_encode_decode");
    group.throughput(Throughput::Bytes(encoded.len() as u64));
    group.bench_function("Transaction::encode_canonical", |b| {
        b.iter(|| {
            black_box(&tx)
                .encode_canonical()
                .expect("ECBE encode must succeed")
        });
    });
    group.bench_function("Transaction::decode_canonical", |b| {
        b.iter(|| {
            Transaction::decode_canonical(black_box(&encoded)).expect("ECBE decode must succeed")
        });
    });
    group.finish();
}

fn bench_tx_verify_stateless(c: &mut Criterion) {
    let chain_id = Network::Testnet.chain_id();
    let tx = sample_signed_tx(chain_id);

    let mut group = c.benchmark_group("tx_verify_stateless");
    group.bench_function("Transaction::verify_stateless", |b| {
        b.iter(|| {
            black_box(&tx)
                .verify_stateless(black_box(chain_id), black_box(DEFAULT_MIN_TX_FEE))
                .expect("stateless ML-DSA-87 tx verification must succeed");
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_mldsa87_keygen,
    bench_mldsa87_sign_hedged,
    bench_mldsa87_sign_deterministic,
    bench_mldsa87_verify,
    bench_sha384_tagged_hash_1kb,
    bench_tx_ecbe_encode_decode,
    bench_tx_verify_stateless
);
criterion_main!(benches);
