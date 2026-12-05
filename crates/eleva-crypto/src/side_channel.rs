//! Constant-time cryptographic helpers (`subtle`) and Dudect-style Welch's t-test
//! statistical timing side-channel verification harness.
//!
//! # Honest Assurance Scope
//! - Constant-time primitives (`ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64`) wrap `subtle 2.6.1`
//!   so secret-dependent comparisons and selections avoid secret-dependent branches.
//! - The Dudect-style harness (Reparaz, Balasch, Verbauwhede 2017) applies Welch's two-sample
//!   t-test with online Welford variance tracking and pseudorandom class interleaving to flag
//!   statistically significant timing divergences (`|t| >= 4.5`, $p < 10^{-5}$) in software.
//! - Software timing measurements on general-purpose OS hosts are **not** a substitute for
//!   an external third-party cryptography audit, FIPS 140-3 CMVP validation, or bare-metal
//!   oscilloscope electromagnetic (EM) and differential power analysis (DPA) lab evaluation.

use crate::address::Network;
use crate::hash::{Hash384, TAG_TXID, raw_sha384, tagged_hash};
use crate::signature::{
    KeyPair, ML_DSA_87_SIG_LEN, Signature, SignatureAlgorithm, tx_signing_context,
};
use aes_gcm::aead::{Aead, Key, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen as Fips203KeyGen, SerDes as Fips203SerDes};
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::time::Instant;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Standard Dudect statistical significance threshold (`|t| >= 4.5` corresponds to
/// a two-sided false-positive probability $p < 10^{-5}$ under the null hypothesis of equal means).
pub const DUDECT_THRESHOLD: f64 = 4.5;

/// Compares two byte slices in constant time when their lengths are equal.
///
/// Returns `false` immediately if `a.len() != b.len()` (slice lengths are public metadata);
/// otherwise compares every byte without early exit via [`subtle::ConstantTimeEq`].
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Compares two fixed-size 48-byte [`Hash384`] digests in constant time without early exit.
#[inline]
pub fn ct_eq_hash384(a: &Hash384, b: &Hash384) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Branchless constant-time `u64` selection backed by [`subtle::ConditionallySelectable`].
///
/// Returns `a` when `choice` is `true`, and `b` when `choice` is `false`.
#[inline]
pub fn ct_select_u64(choice: bool, a: u64, b: u64) -> u64 {
    // `subtle::ConditionallySelectable::conditional_select(x, y, c)` returns `x` when `c == 0`
    // and `y` when `c == 1`, so pass `(&b, &a, choice)` to yield `if choice { a } else { b }`.
    u64::conditional_select(&b, &a, Choice::from(u8::from(choice)))
}

/// Online Welford mean & variance accumulator for Welch's two-sample t-test
/// (`Class A` vs `Class B`, following Reparaz, Balasch, and Verbauwhede, 2017).
#[derive(Debug, Clone, Default)]
pub struct WelchAccumulator {
    n_a: usize,
    n_b: usize,
    mean_a: f64,
    mean_b: f64,
    m2_a: f64,
    m2_b: f64,
}

impl WelchAccumulator {
    /// Creates an empty Welch two-sample accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a single timing observation (in nanoseconds) for Class A.
    pub fn push_a(&mut self, value_ns: f64) {
        self.n_a += 1;
        let delta = value_ns - self.mean_a;
        self.mean_a += delta / (self.n_a as f64);
        let delta2 = value_ns - self.mean_a;
        self.m2_a += delta * delta2;
    }

    /// Records a single timing observation (in nanoseconds) for Class B.
    pub fn push_b(&mut self, value_ns: f64) {
        self.n_b += 1;
        let delta = value_ns - self.mean_b;
        self.mean_b += delta / (self.n_b as f64);
        let delta2 = value_ns - self.mean_b;
        self.m2_b += delta * delta2;
    }

    /// Number of samples recorded in Class A.
    pub const fn count_a(&self) -> usize {
        self.n_a
    }

    /// Number of samples recorded in Class B.
    pub const fn count_b(&self) -> usize {
        self.n_b
    }

    /// Sample mean of Class A in nanoseconds.
    pub const fn mean_a(&self) -> f64 {
        self.mean_a
    }

    /// Sample mean of Class B in nanoseconds.
    pub const fn mean_b(&self) -> f64 {
        self.mean_b
    }

    /// Unbiased sample variance of Class A (`0.0` if fewer than 2 samples).
    pub fn variance_a(&self) -> f64 {
        if self.n_a < 2 {
            0.0
        } else {
            self.m2_a / ((self.n_a - 1) as f64)
        }
    }

    /// Unbiased sample variance of Class B (`0.0` if fewer than 2 samples).
    pub fn variance_b(&self) -> f64 {
        if self.n_b < 2 {
            0.0
        } else {
            self.m2_b / ((self.n_b - 1) as f64)
        }
    }

    /// Computes Welch's two-sample t-statistic:
    /// `t = (mean_a - mean_b) / sqrt(var_a / n_a + var_b / n_b)`.
    ///
    /// Returns `0.0` safely when either class has fewer than 2 samples or when the
    /// standard error denominator is zero or non-finite.
    pub fn t_statistic(&self) -> f64 {
        if self.n_a < 2 || self.n_b < 2 {
            return 0.0;
        }
        let var_a = self.variance_a();
        let var_b = self.variance_b();
        let se_sq = (var_a / (self.n_a as f64)) + (var_b / (self.n_b as f64));
        if !se_sq.is_finite() || se_sq <= 0.0 {
            return 0.0;
        }
        let se = se_sq.sqrt();
        if !se.is_finite() || se <= 0.0 {
            return 0.0;
        }
        let t = (self.mean_a - self.mean_b) / se;
        if t.is_finite() { t } else { 0.0 }
    }

    /// Finalizes a [`TimingAuditCase`] summary against `threshold` (e.g. [`DUDECT_THRESHOLD`]).
    pub fn summary(&self, name: &str, threshold: f64) -> TimingAuditCase {
        let t_statistic = self.t_statistic();
        let abs_t = t_statistic.abs();
        TimingAuditCase {
            name: name.to_string(),
            samples_per_class: self.n_a.min(self.n_b),
            mean_a_ns: self.mean_a,
            mean_b_ns: self.mean_b,
            t_statistic,
            abs_t,
            threshold,
            within_threshold: abs_t.is_finite() && abs_t < threshold,
        }
    }
}

/// Measured Welch's t-test result for a single cryptographic operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingAuditCase {
    pub name: String,
    pub samples_per_class: usize,
    pub mean_a_ns: f64,
    pub mean_b_ns: f64,
    pub t_statistic: f64,
    pub abs_t: f64,
    pub threshold: f64,
    pub within_threshold: bool,
}

/// Complete report emitted by [`run_dudect_timing_suite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingAuditReport {
    pub methodology: String,
    pub honest_caveat: String,
    pub cases: Vec<TimingAuditCase>,
}

/// Deterministic `SplitMix64` PRNG used solely to build reproducible interleaved class
/// schedules and high-entropy test fixtures (never used for cryptographic key material).
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// Builds a balanced pseudorandom class schedule containing exactly `samples_per_class`
/// Class A (`false`) and `samples_per_class` Class B (`true`) slots, shuffled via Fisher-Yates.
fn build_interleaved_schedule(samples_per_class: usize, seed: u64) -> Vec<bool> {
    let total = samples_per_class.saturating_mul(2);
    let mut schedule = Vec::with_capacity(total);
    schedule.resize(samples_per_class, false);
    schedule.resize(total, true);

    let mut rng = SplitMix64::new(seed);
    for i in (1..schedule.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        schedule.swap(i, j);
    }
    schedule
}

/// Configuration for an interleaved two-class Dudect measurement run.
struct MeasureConfig<'a> {
    name: &'a str,
    samples_per_class: usize,
    batch_size: usize,
    warmup_pairs: usize,
    seed: u64,
}

/// Executes warm-up iterations followed by balanced pseudorandom class-interleaved timing
/// measurements for `input_a` (Class A) vs `input_b` (Class B).
///
/// The input reference is selected strictly *before* starting [`Instant::now`] so the timed
/// region executes identical surrounding code for both classes. Fast sub-microsecond operations
/// use a fixed `batch_size` per timed sample so elapsed durations stay well above coarse OS
/// monotonic clock quantization (e.g., Windows 100 ns QPC ticks); Welch's t-statistic is
/// scale-invariant under constant batching.
fn measure_interleaved<T: ?Sized, F>(
    cfg: MeasureConfig<'_>,
    input_a: &T,
    input_b: &T,
    mut op: F,
) -> TimingAuditCase
where
    F: FnMut(&T),
{
    let batch = cfg.batch_size.max(1);
    let mut acc = WelchAccumulator::new();
    if cfg.samples_per_class == 0 {
        return acc.summary(cfg.name, DUDECT_THRESHOLD);
    }

    // Warm-up caches, instruction decoding, and CPU turbo state outside timing accumulation.
    for _ in 0..cfg.warmup_pairs {
        op(input_a);
        op(input_b);
    }

    let schedule = build_interleaved_schedule(cfg.samples_per_class, cfg.seed);
    let batch_f64 = batch as f64;

    for is_class_b in schedule {
        let input = if is_class_b { input_b } else { input_a };
        let start = Instant::now();
        for _ in 0..batch {
            op(input);
        }
        let elapsed_ns = (start.elapsed().as_nanos() as f64) / batch_f64;
        if is_class_b {
            acc.push_b(elapsed_ns);
        } else {
            acc.push_a(elapsed_ns);
        }
    }

    acc.summary(cfg.name, DUDECT_THRESHOLD)
}

/// Runs Project Eleva's 5-case Dudect-style Welch's t-test statistical timing harness on real
/// cryptographic operations (zero mocks).
///
/// Operations measured:
/// 1. `ct_eq_bytes_48B`: equal 48-byte digest vs byte-0 mismatching 48-byte digest.
/// 2. `sha384_tagged_hash_256B`: all-zero 256-byte input vs high-entropy 256-byte input.
/// 3. `aes256gcm_tag_reject`: byte-0 tampered GCM tag vs byte-15 tampered GCM tag on a real
///    encrypted 128-byte message.
/// 4. `ml_kem_1024_decaps_implicit_reject`: valid NIST FIPS 203 ML-KEM-1024 ciphertext vs
///    bit-flipped ciphertext exercising constant-time implicit rejection.
/// 5. `ml_dsa_87_verify_mismatch`: NIST FIPS 204 ML-DSA-87 public signature verification with
///    signature byte-0 flipped (commitment hash `c_tilde`) vs signature last-byte flipped (hint
///    vector `h`). Note that FIPS 204 Algorithm 8 `Verify_internal` operates solely on public
///    inputs and specifies early rejection when `HintBitUnpack` fails (`h = ⊥`).
pub fn run_dudect_timing_suite(samples_per_class: usize) -> TimingAuditReport {
    let fast_warmup = (samples_per_class / 10).clamp(16, 128);
    let pq_warmup = (samples_per_class / 20).clamp(8, 32);

    // 1. ct_eq_bytes_48B: equal 48B digest vs byte-0 mismatching 48B digest
    let reference_digest = raw_sha384(b"eleva-dudect-ct-eq-reference-v1");
    let candidate_equal = *reference_digest.as_bytes();
    let mut candidate_byte0_diff = candidate_equal;
    candidate_byte0_diff[0] ^= 0x01;
    debug_assert!(ct_eq_bytes(reference_digest.as_bytes(), &candidate_equal));
    debug_assert!(!ct_eq_bytes(
        reference_digest.as_bytes(),
        &candidate_byte0_diff
    ));

    let case_ct_eq = measure_interleaved(
        MeasureConfig {
            name: "ct_eq_bytes_48B",
            samples_per_class,
            batch_size: 64,
            warmup_pairs: fast_warmup,
            seed: 0xE1E7_A001,
        },
        candidate_equal.as_slice(),
        candidate_byte0_diff.as_slice(),
        |candidate| {
            let _ = black_box(ct_eq_bytes(
                black_box(reference_digest.as_bytes()),
                black_box(candidate),
            ));
        },
    );

    // 2. sha384_tagged_hash_256B: all-zero 256B secret vs high-entropy 256B secret
    let zero_secret = [0x00u8; 256];
    let mut high_entropy_secret = [0u8; 256];
    SplitMix64::new(0x5EED_CAFE_F00D_2026).fill_bytes(&mut high_entropy_secret);

    let case_sha384 = measure_interleaved(
        MeasureConfig {
            name: "sha384_tagged_hash_256B",
            samples_per_class,
            batch_size: 16,
            warmup_pairs: fast_warmup,
            seed: 0xE1E7_A002,
        },
        zero_secret.as_slice(),
        high_entropy_secret.as_slice(),
        |secret| {
            let _ = black_box(tagged_hash(TAG_TXID, black_box(secret)));
        },
    );

    // 3. aes256gcm_tag_reject: byte-0 tampered tag vs byte-15 tampered tag on real 128B ciphertext
    let aes_key_bytes = [0xA5u8; 32];
    let aes_nonce_bytes = [0x3Cu8; 12];
    let aes_aad = b"ELEVA-DUDECT-AEAD-v1";
    let aes_plaintext = [0x5Au8; 128];
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(aes_key_bytes));
    let nonce = Nonce::<U12>::from(aes_nonce_bytes);
    let valid_ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &aes_plaintext,
                aad: aes_aad,
            },
        )
        .expect("AES-256-GCM encryption of 128B fixture must succeed");
    debug_assert_eq!(valid_ct.len(), 128 + 16);

    let mut ct_tag_byte0_tampered = valid_ct.clone();
    ct_tag_byte0_tampered[128] ^= 0x01;
    let mut ct_tag_byte15_tampered = valid_ct;
    ct_tag_byte15_tampered[143] ^= 0x01;

    debug_assert!(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct_tag_byte0_tampered,
                    aad: aes_aad,
                },
            )
            .is_err()
    );
    debug_assert!(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct_tag_byte15_tampered,
                    aad: aes_aad,
                },
            )
            .is_err()
    );

    let case_aes_gcm = measure_interleaved(
        MeasureConfig {
            name: "aes256gcm_tag_reject",
            samples_per_class,
            batch_size: 16,
            warmup_pairs: fast_warmup,
            seed: 0xE1E7_A003,
        },
        ct_tag_byte0_tampered.as_slice(),
        ct_tag_byte15_tampered.as_slice(),
        |ct| {
            let _ = black_box(cipher.decrypt(
                &nonce,
                Payload {
                    msg: black_box(ct),
                    aad: aes_aad,
                },
            ));
        },
    );

    // 4. ml_kem_1024_decaps_implicit_reject: valid ciphertext vs bit-flipped ciphertext
    let (kem_ek, kem_dk) = ml_kem_1024::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
    let (ssk_valid, ct_valid) = kem_ek.encaps_from_seed(&[0x33u8; 32]);
    let mut ct_tampered_bytes = ct_valid.clone().into_bytes();
    ct_tampered_bytes[0] ^= 0x01;
    let ct_tampered =
        ml_kem_1024::CipherText::try_from_bytes(ct_tampered_bytes).expect("valid ML-KEM-1024 ct");

    let decap_ok = kem_dk
        .try_decaps(&ct_valid)
        .expect("valid ML-KEM-1024 decaps");
    let decap_rej = kem_dk
        .try_decaps(&ct_tampered)
        .expect("implicit-reject ML-KEM-1024 decaps");
    debug_assert_eq!(decap_ok, ssk_valid);
    debug_assert_ne!(decap_rej, ssk_valid);

    let case_ml_kem = measure_interleaved(
        MeasureConfig {
            name: "ml_kem_1024_decaps_implicit_reject",
            samples_per_class,
            batch_size: 1,
            warmup_pairs: pq_warmup,
            seed: 0xE1E7_A004,
        },
        &ct_valid,
        &ct_tampered,
        |ct| {
            let _ = black_box(kem_dk.try_decaps(black_box(ct)));
        },
    );

    // 5. ml_dsa_87_verify_mismatch: signature byte-0 flipped vs signature last-byte flipped
    let dsa_kp =
        KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x42u8; 32]).expect("ML-DSA-87 keygen");
    let dsa_pk = dsa_kp.public_key();
    let dsa_msg = b"eleva-dudect-ml-dsa-87-verify-payload-v1";
    let dsa_ctx = tx_signing_context(Network::Testnet.chain_id());
    let valid_sig = dsa_kp
        .sign_deterministic(dsa_msg, &dsa_ctx)
        .expect("ML-DSA-87 sign");

    let mut sig_byte0_bytes = valid_sig.as_bytes().to_vec();
    sig_byte0_bytes[0] ^= 0x01;
    let sig_byte0_flipped =
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, sig_byte0_bytes).expect("sig len");

    let mut sig_last_bytes = valid_sig.as_bytes().to_vec();
    sig_last_bytes[ML_DSA_87_SIG_LEN - 1] ^= 0x01;
    let sig_last_flipped =
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, sig_last_bytes).expect("sig len");

    debug_assert!(dsa_pk.verify(dsa_msg, &sig_byte0_flipped, &dsa_ctx).is_err());
    debug_assert!(dsa_pk.verify(dsa_msg, &sig_last_flipped, &dsa_ctx).is_err());

    let case_ml_dsa_verify = measure_interleaved(
        MeasureConfig {
            name: "ml_dsa_87_verify_mismatch",
            samples_per_class,
            batch_size: 1,
            warmup_pairs: pq_warmup,
            seed: 0xE1E7_A005,
        },
        &sig_byte0_flipped,
        &sig_last_flipped,
        |sig| {
            let _ = black_box(dsa_pk.verify(
                black_box(dsa_msg),
                black_box(sig),
                black_box(&dsa_ctx),
            ));
        },
    );

    TimingAuditReport {
        methodology: format!(
            "Dudect-style Welch two-sample t-test (Reparaz, Balasch, Verbauwhede 2017) with \
             online Welford mean/variance tracking, warm-up iterations, deterministic Fisher-Yates \
             balanced class interleaving ({samples_per_class} samples/class), std::hint::black_box \
             optimization barriers, fixed sub-microsecond batching (64x for ct_eq_bytes_48B; 16x \
             for sha384_tagged_hash_256B and aes256gcm_tag_reject; 1x for ML-KEM-1024 and \
             ML-DSA-87), and significance threshold |t| < {DUDECT_THRESHOLD:.1} (p < 1e-5)."
        ),
        honest_caveat: "HONEST CAVEAT: Software Welch t-tests executed on a general-purpose OS \
             cannot prove absence of side-channel leakage. OS scheduler preemptions, CPU turbo/DVFS \
             scaling, shared L1/L2/L3 cache contention, and timer quantization on shared hardware \
             can both trigger false-positive |t| spikes and mask subtle microarchitectural leaks. \
             Furthermore, `ml_dsa_87_verify_mismatch` tests public-key signature verification (no \
             secret key material is processed): per NIST FIPS 204 Algorithm 8 (Verify_internal), \
             malformed hint-vector bytes at the tail of an ML-DSA-87 signature fail `HintBitUnpack` \
             early before NTT/SHAKE256, so a large |t| on that public-input case reflects expected \
             FIPS 204 early-rejection behavior rather than a secret-key leak. Formal side-channel \
             assurance before any real-money mainnet still requires an independent external \
             cryptography audit and bare-metal oscilloscope EM/power (DPA/TVLA) hardware lab testing."
            .to_string(),
        cases: vec![
            case_ct_eq,
            case_sha384,
            case_aes_gcm,
            case_ml_kem,
            case_ml_dsa_verify,
        ],
    }
}
