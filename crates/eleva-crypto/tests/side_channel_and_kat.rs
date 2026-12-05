//! Zero-Mock Cryptographic Assurance, Differential Cross-Verification & Timing Side-Channel Suite.
//!
//! Verifies:
//! 1. **3-Way NIST FIPS 204 ML-DSA-87 Differential Cross-Verification**:
//!    `eleva-crypto` (`fips204 0.5.0`) <-> RustCrypto `ml-dsa 0.1.2` <-> Cryspen's formally-verified
//!    (Hax/F*) `libcrux-ml-dsa 0.0.12`, in both directions, with forgery & context-tamper rejection
//!    across all three independent implementations.
//! 2. **2-Way NIST FIPS 203 ML-KEM-1024 Differential Cross-Verification**:
//!    `fips203 0.5.0` <-> RustCrypto `ml-kem 0.3.4`, in both directions, plus deterministic seed
//!    equivalence and constant-time FIPS 203 implicit rejection byte-for-byte agreement.
//! 3. **Constant-Time Primitives (`subtle`) & Dudect Welch's t-test Harness**:
//!    Correctness of `ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64`, proof that `WelchAccumulator`
//!    flags synthetic timing leaks (`|t| > 10.0`) while accepting identical distributions (`|t| < 4.5`),
//!    and end-to-end execution of `run_dudect_timing_suite`.

use eleva_crypto::side_channel::{
    DUDECT_THRESHOLD, TimingAuditReport, WelchAccumulator, ct_eq_bytes, ct_eq_hash384,
    ct_select_u64, run_dudect_timing_suite,
};
use eleva_crypto::{
    CryptoError, Hash384, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, Network, PublicKey,
    Signature, SignatureAlgorithm, raw_sha384, tx_signing_context,
};
use fips203::ml_kem_1024;
use fips203::traits::{
    Decaps as Fips203Decaps, Encaps as Fips203Encaps, KeyGen as Fips203KeyGen,
    SerDes as Fips203SerDes,
};
use libcrux_ml_dsa::ml_dsa_87::{
    self as libcrux_mldsa87, MLDSA87Signature, MLDSA87VerificationKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa87 as RcMlDsa87, Seed as RcSeed,
    Signature as RcSignature, SigningKey as RcSigningKey, VerifyingKey as RcVerifyingKey,
};
use ml_kem::{
    Ciphertext as RcKemCiphertext, Decapsulate as _, DecapsulationKey1024, EncapsulationKey1024,
    KeyExport as _, MlKem1024, Seed as RcKemSeed,
};

fn verify_with_rustcrypto_mldsa87(
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let Ok(enc_pk) = EncodedVerifyingKey::<RcMlDsa87>::try_from(pk_bytes) else {
        return false;
    };
    let vk = RcVerifyingKey::<RcMlDsa87>::decode(&enc_pk);
    let Ok(sig) = RcSignature::<RcMlDsa87>::try_from(sig_bytes) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &sig)
}

fn verify_with_libcrux_mldsa87(pk_bytes: &[u8], msg: &[u8], ctx: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ML_DSA_87_PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ML_DSA_87_SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let lc_vk = MLDSA87VerificationKey::new(pk_arr);
    let lc_sig = MLDSA87Signature::new(sig_arr);
    libcrux_mldsa87::verify(&lc_vk, msg, ctx, &lc_sig).is_ok()
}

// ============================================================================
// 1. 3-Way NIST FIPS 204 ML-DSA-87 Differential Cross-Verification
// ============================================================================

#[test]
fn three_way_ml_dsa_87_differential_fips204_ml_dsa_and_libcrux() {
    let msg = b"ELEVA-TX-PAYLOAD|chain=testnet|nonce=42|amount=100000000|fee=100000";
    let ctx = tx_signing_context(Network::Testnet.chain_id());

    // ------------------------------------------------------------------------
    // Direction A: Generate & hedged-sign in `eleva-crypto` (`fips204 0.5.0`),
    // then independently verify across fips204, RustCrypto ml-dsa, and Cryspen libcrux-ml-dsa.
    // ------------------------------------------------------------------------
    let eleva_kp =
        KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("eleva-crypto ML-DSA-87 keygen");
    let eleva_sig = eleva_kp
        .sign(msg, &ctx)
        .expect("eleva-crypto hedged ML-DSA-87 sign");

    let pk_bytes = eleva_kp.public_key().as_bytes();
    let sig_bytes = eleva_sig.as_bytes();
    assert_eq!(pk_bytes.len(), ML_DSA_87_PK_LEN);
    assert_eq!(sig_bytes.len(), ML_DSA_87_SIG_LEN);

    // (a) eleva-crypto (fips204 0.5.0)
    assert_eq!(eleva_kp.public_key().verify(msg, &eleva_sig, &ctx), Ok(()));
    // (b) RustCrypto ml-dsa 0.1.2
    assert!(
        verify_with_rustcrypto_mldsa87(pk_bytes, msg, &ctx, sig_bytes),
        "RustCrypto ml-dsa must accept eleva-crypto ML-DSA-87 signature"
    );
    // (c) Cryspen formally-verified (Hax/F*) libcrux-ml-dsa 0.0.12
    assert!(
        verify_with_libcrux_mldsa87(pk_bytes, msg, &ctx, sig_bytes),
        "Cryspen libcrux-ml-dsa must accept eleva-crypto ML-DSA-87 signature"
    );

    // Negative checks on Direction A: 1-bit signature flips (start, middle, end) -> ALL 3 reject!
    for bit_pos in [0usize, ML_DSA_87_SIG_LEN / 2, ML_DSA_87_SIG_LEN - 1] {
        let mut forged = sig_bytes.to_vec();
        forged[bit_pos] ^= 0x01;
        let forged_sig = Signature::from_bytes(SignatureAlgorithm::MlDsa87, forged.clone())
            .expect("valid sig len");

        assert_eq!(
            eleva_kp.public_key().verify(msg, &forged_sig, &ctx),
            Err(CryptoError::VerificationFailed),
            "fips204 must reject signature bit-flip at byte {bit_pos}"
        );
        assert!(
            !verify_with_rustcrypto_mldsa87(pk_bytes, msg, &ctx, &forged),
            "RustCrypto ml-dsa must reject signature bit-flip at byte {bit_pos}"
        );
        assert!(
            !verify_with_libcrux_mldsa87(pk_bytes, msg, &ctx, &forged),
            "Cryspen libcrux-ml-dsa must reject signature bit-flip at byte {bit_pos}"
        );
    }

    // Negative check on Direction A: 1-bit flip in domain-separation context -> ALL 3 reject!
    let mut bad_ctx = ctx;
    bad_ctx[12] ^= 0x01; // mutates chain_id inside ELEVA-TX-v1:<chain_id>
    assert_eq!(
        eleva_kp.public_key().verify(msg, &eleva_sig, &bad_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert!(!verify_with_rustcrypto_mldsa87(
        pk_bytes, msg, &bad_ctx, sig_bytes
    ));
    assert!(!verify_with_libcrux_mldsa87(
        pk_bytes, msg, &bad_ctx, sig_bytes
    ));

    // Negative check on Direction A: 1-bit flip in message -> ALL 3 reject!
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert_eq!(
        eleva_kp.public_key().verify(&bad_msg, &eleva_sig, &ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert!(!verify_with_rustcrypto_mldsa87(
        pk_bytes, &bad_msg, &ctx, sig_bytes
    ));
    assert!(!verify_with_libcrux_mldsa87(
        pk_bytes, &bad_msg, &ctx, sig_bytes
    ));

    // ------------------------------------------------------------------------
    // Direction B (Reverse): Generate & sign in Cryspen `libcrux-ml-dsa 0.0.12`,
    // then verify in libcrux, `eleva-crypto` (`fips204 0.5.0`), AND RustCrypto `ml-dsa 0.1.2`.
    // ------------------------------------------------------------------------
    let mut lc_keygen_rnd = [0u8; 32];
    let mut lc_sign_rnd = [0u8; 32];
    getrandom::fill(&mut lc_keygen_rnd).expect("OS CSPRNG for libcrux keygen");
    getrandom::fill(&mut lc_sign_rnd).expect("OS CSPRNG for libcrux sign");

    let lc_kp = libcrux_mldsa87::generate_key_pair(lc_keygen_rnd);
    let lc_sig = libcrux_mldsa87::sign(&lc_kp.signing_key, msg, &ctx, lc_sign_rnd)
        .expect("libcrux ML-DSA-87 sign");

    let lc_pk_bytes = lc_kp.verification_key.as_slice();
    let lc_sig_bytes = lc_sig.as_slice();
    assert_eq!(lc_pk_bytes.len(), ML_DSA_87_PK_LEN);
    assert_eq!(lc_sig_bytes.len(), ML_DSA_87_SIG_LEN);

    // Verify in libcrux itself
    assert!(libcrux_mldsa87::verify(&lc_kp.verification_key, msg, &ctx, &lc_sig).is_ok());

    // Verify in eleva-crypto (fips204 0.5.0)
    let eleva_pk_from_lc =
        PublicKey::from_bytes(SignatureAlgorithm::MlDsa87, lc_pk_bytes.to_vec())
            .expect("eleva-crypto decodes libcrux public key");
    let eleva_sig_from_lc =
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, lc_sig_bytes.to_vec())
            .expect("eleva-crypto wraps libcrux signature");
    assert_eq!(
        eleva_pk_from_lc.verify(msg, &eleva_sig_from_lc, &ctx),
        Ok(()),
        "eleva-crypto (fips204) must accept libcrux-ml-dsa signature"
    );

    // Verify in RustCrypto ml-dsa 0.1.2
    assert!(
        verify_with_rustcrypto_mldsa87(lc_pk_bytes, msg, &ctx, lc_sig_bytes),
        "RustCrypto ml-dsa must accept libcrux-ml-dsa signature"
    );

    // Flip 1 bit in libcrux signature & context -> ALL 3 reject!
    let mut forged_lc_sig_bytes = lc_sig_bytes.to_vec();
    forged_lc_sig_bytes[17] ^= 0x01;
    let forged_lc_sig_eleva = Signature::from_bytes(
        SignatureAlgorithm::MlDsa87,
        forged_lc_sig_bytes.clone(),
    )
    .expect("sig len");
    assert_eq!(
        eleva_pk_from_lc.verify(msg, &forged_lc_sig_eleva, &ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert!(!verify_with_rustcrypto_mldsa87(
        lc_pk_bytes,
        msg,
        &ctx,
        &forged_lc_sig_bytes
    ));
    assert!(!verify_with_libcrux_mldsa87(
        lc_pk_bytes,
        msg,
        &ctx,
        &forged_lc_sig_bytes
    ));

    assert_eq!(
        eleva_pk_from_lc.verify(msg, &eleva_sig_from_lc, &bad_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert!(!verify_with_rustcrypto_mldsa87(
        lc_pk_bytes,
        msg,
        &bad_ctx,
        lc_sig_bytes
    ));
    assert!(!verify_with_libcrux_mldsa87(
        lc_pk_bytes,
        msg,
        &bad_ctx,
        lc_sig_bytes
    ));

    // ------------------------------------------------------------------------
    // Deterministic 3-Way Byte-for-Byte Equivalence Check (KeyGen_internal + Deterministic Sign)
    // ------------------------------------------------------------------------
    let det_seed: [u8; 32] = [
        0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b, 0x1a,
        0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99, 0x36, 0x73,
        0x7f, 0x2d,
    ];
    let det_eleva_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &det_seed)
        .expect("eleva-crypto deterministic keygen");
    let det_rc_sk = RcSigningKey::<RcMlDsa87>::from_seed(&RcSeed::from(det_seed));
    let det_lc_kp = libcrux_mldsa87::generate_key_pair(det_seed);

    // Byte-for-byte identical 2,592-byte public keys across all 3 independent FIPS 204 crates
    assert_eq!(
        det_eleva_kp.public_key().as_bytes(),
        det_rc_sk.verifying_key().encode().as_slice()
    );
    assert_eq!(
        det_eleva_kp.public_key().as_bytes(),
        det_lc_kp.verification_key.as_slice()
    );

    // Byte-for-byte identical 4,627-byte deterministic signatures (rnd = [0u8; 32]) across all 3 crates
    let det_eleva_sig = det_eleva_kp
        .sign_deterministic(msg, &ctx)
        .expect("eleva deterministic sign");
    let det_rc_sig = det_rc_sk
        .expanded_key()
        .sign_deterministic(msg, &ctx)
        .expect("RustCrypto deterministic sign");
    let det_lc_sig = libcrux_mldsa87::sign(&det_lc_kp.signing_key, msg, &ctx, [0u8; 32])
        .expect("libcrux deterministic sign");

    assert_eq!(det_eleva_sig.as_bytes(), det_rc_sig.encode().as_slice());
    assert_eq!(det_eleva_sig.as_bytes(), det_lc_sig.as_slice());
}

// ============================================================================
// 2. 2-Way NIST FIPS 203 ML-KEM-1024 Differential Cross-Verification
// ============================================================================

#[test]
fn two_way_ml_kem_1024_differential_fips203_and_rustcrypto_ml_kem() {
    // Exact NIST FIPS 203 ML-KEM-1024 parameter sizes (Security Category 5)
    assert_eq!(ml_kem_1024::EK_LEN, 1568);
    assert_eq!(ml_kem_1024::DK_LEN, 3168);
    assert_eq!(ml_kem_1024::CT_LEN, 1568);
    assert_eq!(fips203::SSK_LEN, 32);

    // ------------------------------------------------------------------------
    // Direction (a): KeyGen with `fips203::ml_kem_1024`,
    //                Encapsulate with RustCrypto `ml_kem::MlKem1024`,
    //                Decapsulate with `fips203`.
    // ------------------------------------------------------------------------
    let (ek_fips, dk_fips) = ml_kem_1024::KG::try_keygen().expect("fips203 ML-KEM-1024 keygen");
    let ek_fips_bytes: [u8; ml_kem_1024::EK_LEN] = ek_fips.into_bytes();

    let ek_rc_encoded: ml_kem::Key<EncapsulationKey1024> = ek_fips_bytes.into();
    let ek_rc = EncapsulationKey1024::new(&ek_rc_encoded)
        .expect("RustCrypto ml-kem decodes fips203 encapsulation key");

    let mut encaps_rand = [0u8; 32];
    getrandom::fill(&mut encaps_rand).expect("OS CSPRNG for ML-KEM encapsulation");
    let (ct_rc, ss_rc) = ek_rc.encapsulate_deterministic(&encaps_rand.into());

    let ct_rc_arr: [u8; ml_kem_1024::CT_LEN] = ct_rc
        .as_slice()
        .try_into()
        .expect("ML-KEM-1024 ciphertext is 1568 bytes");
    let ct_fips = ml_kem_1024::CipherText::try_from_bytes(ct_rc_arr)
        .expect("fips203 decodes RustCrypto ciphertext");
    let ss_fips = dk_fips
        .try_decaps(&ct_fips)
        .expect("fips203 decapsulates RustCrypto ciphertext");

    assert_eq!(
        ss_fips.into_bytes().as_slice(),
        ss_rc.as_slice(),
        "Direction (a): fips203 and RustCrypto ml-kem must agree on 32-byte shared secret"
    );

    // ------------------------------------------------------------------------
    // Direction (b): KeyGen with RustCrypto `ml_kem::MlKem1024`,
    //                Encapsulate with `fips203::ml_kem_1024`,
    //                Decapsulate with RustCrypto `ml_kem`.
    // ------------------------------------------------------------------------
    let mut rc_seed_bytes = [0u8; 64];
    getrandom::fill(&mut rc_seed_bytes).expect("OS CSPRNG for ml-kem 64-byte (d || z) seed");
    let dk_rc = DecapsulationKey1024::from_seed(RcKemSeed::from(rc_seed_bytes));
    let ek_rc_bytes: [u8; ml_kem_1024::EK_LEN] = dk_rc
        .encapsulation_key()
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("ML-KEM-1024 encapsulation key is 1568 bytes");

    let ek_fips_from_rc = ml_kem_1024::EncapsKey::try_from_bytes(ek_rc_bytes)
        .expect("fips203 decodes RustCrypto encapsulation key");
    let (ss_fips_b, ct_fips_b) = ek_fips_from_rc
        .try_encaps()
        .expect("fips203 encapsulates to RustCrypto public key");

    let ct_fips_b_bytes = ct_fips_b.into_bytes();
    let ct_rc_from_fips = RcKemCiphertext::<MlKem1024>::try_from(ct_fips_b_bytes.as_slice())
        .expect("RustCrypto wraps fips203 ciphertext");
    let ss_rc_b = dk_rc.decapsulate(&ct_rc_from_fips);

    assert_eq!(
        ss_rc_b.as_slice(),
        ss_fips_b.into_bytes().as_slice(),
        "Direction (b): RustCrypto ml-kem and fips203 must agree on 32-byte shared secret"
    );

    // ------------------------------------------------------------------------
    // Shared-seed equivalence & NIST FIPS 203 Constant-Time Implicit Rejection
    // ------------------------------------------------------------------------
    let d_seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5));
    let z_seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(11));
    let m_seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(41).wrapping_add(7));

    let mut dz_seed = [0u8; 64];
    dz_seed[..32].copy_from_slice(&d_seed);
    dz_seed[32..].copy_from_slice(&z_seed);

    let (det_ek_fips, det_dk_fips) = ml_kem_1024::KG::keygen_from_seed(d_seed, z_seed);
    let det_dk_rc = DecapsulationKey1024::from_seed(RcKemSeed::from(dz_seed));

    assert_eq!(
        det_ek_fips.clone().into_bytes().as_slice(),
        det_dk_rc.encapsulation_key().to_bytes().as_slice(),
        "deterministic ML-KEM-1024 encapsulation keys must match byte-for-byte"
    );

    let (det_ss_fips, det_ct_fips) = det_ek_fips.encaps_from_seed(&m_seed);
    let (det_ct_rc, det_ss_rc) = det_dk_rc
        .encapsulation_key()
        .encapsulate_deterministic(&m_seed.into());
    let valid_ss_bytes = det_ss_fips.into_bytes();
    let valid_ct_bytes = det_ct_fips.into_bytes();

    assert_eq!(valid_ct_bytes.as_slice(), det_ct_rc.as_slice());
    assert_eq!(valid_ss_bytes.as_slice(), det_ss_rc.as_slice());

    // Flip 1 bit in ciphertext at start, middle, and end -> FIPS 203 implicit rejection
    for flip_idx in [0usize, ml_kem_1024::CT_LEN / 2, ml_kem_1024::CT_LEN - 1] {
        let mut tampered_bytes = valid_ct_bytes;
        tampered_bytes[flip_idx] ^= 0x01;

        let tampered_ct_fips = ml_kem_1024::CipherText::try_from_bytes(tampered_bytes)
            .expect("tampered ciphertext preserves fixed 1568B length");
        let tampered_ct_rc = RcKemCiphertext::<MlKem1024>::try_from(tampered_bytes.as_slice())
            .expect("RustCrypto wraps tampered ciphertext");

        let rej_fips_1 = det_dk_fips
            .try_decaps(&tampered_ct_fips)
            .expect("FIPS 203 implicit rejection must not error")
            .into_bytes();
        let rej_fips_2 = det_dk_fips
            .try_decaps(&tampered_ct_fips)
            .expect("FIPS 203 implicit rejection must be deterministic")
            .into_bytes();
        let rej_rc_1 = det_dk_rc.decapsulate(&tampered_ct_rc);
        let rej_rc_2 = det_dk_rc.decapsulate(&tampered_ct_rc);

        assert_eq!(rej_fips_1.len(), 32);
        assert_eq!(rej_rc_1.len(), 32);
        assert_eq!(rej_fips_1, rej_fips_2, "fips203 implicit rejection deterministic");
        assert_eq!(rej_rc_1, rej_rc_2, "ml-kem implicit rejection deterministic");
        assert_ne!(
            rej_fips_1, valid_ss_bytes,
            "implicit rejection key at byte {flip_idx} must differ from original shared secret"
        );
        assert_ne!(rej_fips_1, [0u8; 32], "implicit rejection key must be pseudorandom");
        assert_eq!(
            rej_fips_1.as_slice(),
            rej_rc_1.as_slice(),
            "fips203 and RustCrypto ml-kem must compute byte-for-byte identical FIPS 203 implicit rejection key J(z || c)"
        );
    }
}

// ============================================================================
// 3. Constant-Time Primitives & Dudect Welch's t-test Statistical Harness
// ============================================================================

#[test]
fn constant_time_primitives_correctness_and_welch_detector_catches_synthetic_leak() {
    // --- ct_eq_bytes ---
    assert!(ct_eq_bytes(b"", b""));
    assert!(ct_eq_bytes(b"eleva-post-quantum", b"eleva-post-quantum"));
    assert!(!ct_eq_bytes(b"eleva", b"eleva!"));
    assert!(!ct_eq_bytes(b"eleva!", b"eleva"));
    assert!(!ct_eq_bytes(b"", b"\x00"));

    let base = [0xABu8; 48];
    assert!(ct_eq_bytes(&base, &base));
    for diff_idx in [0usize, 1, 23, 47] {
        let mut altered = base;
        altered[diff_idx] ^= 0x01;
        assert!(
            !ct_eq_bytes(&base, &altered),
            "ct_eq_bytes must reject difference at byte {diff_idx}"
        );
    }

    // --- ct_eq_hash384 ---
    let h1 = raw_sha384(b"eleva-hash-constant-time-check");
    let h1_clone = Hash384::from_bytes(*h1.as_bytes());
    assert!(ct_eq_hash384(&h1, &h1_clone));
    assert!(ct_eq_hash384(&Hash384::ZERO, &Hash384::ZERO));
    assert!(!ct_eq_hash384(&h1, &Hash384::ZERO));

    for diff_idx in [0usize, 24, 47] {
        let mut h_bytes = *h1.as_bytes();
        h_bytes[diff_idx] ^= 0x80;
        let h_diff = Hash384::from_bytes(h_bytes);
        assert!(
            !ct_eq_hash384(&h1, &h_diff),
            "ct_eq_hash384 must reject bit-flip at byte {diff_idx}"
        );
    }

    // --- ct_select_u64 ---
    assert_eq!(ct_select_u64(true, 0, 1), 0);
    assert_eq!(ct_select_u64(false, 0, 1), 1);
    assert_eq!(ct_select_u64(true, u64::MAX, 0), u64::MAX);
    assert_eq!(ct_select_u64(false, u64::MAX, 0), 0);
    assert_eq!(
        ct_select_u64(true, 0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF),
        0xDEAD_BEEF_CAFE_BABE
    );
    assert_eq!(
        ct_select_u64(false, 0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF),
        0x0123_4567_89AB_CDEF
    );
    assert_eq!(ct_select_u64(true, 42, 42), 42);
    assert_eq!(ct_select_u64(false, 42, 42), 42);

    // --- WelchAccumulator safe edge cases ---
    let empty_acc = WelchAccumulator::new();
    assert_eq!(empty_acc.t_statistic(), 0.0);

    let mut single_acc = WelchAccumulator::new();
    single_acc.push_a(100.0);
    single_acc.push_b(500.0);
    assert_eq!(single_acc.t_statistic(), 0.0);

    let mut zero_var_acc = WelchAccumulator::new();
    for _ in 0..10 {
        zero_var_acc.push_a(100.0);
        zero_var_acc.push_b(100.0);
    }
    assert_eq!(zero_var_acc.t_statistic(), 0.0);

    // --- Synthetic non-constant-time leak detection: Class A ~ 100 ns vs Class B ~ 500 ns ---
    let mut leak_acc = WelchAccumulator::new();
    for i in 0..500usize {
        let jitter_a = ((i.wrapping_mul(17) % 19) as f64) - 9.0; // [-9, +9] ns
        let jitter_b = ((i.wrapping_mul(23) % 19) as f64) - 9.0; // [-9, +9] ns
        leak_acc.push_a(100.0 + jitter_a);
        leak_acc.push_b(500.0 + jitter_b);
    }
    let leak_t = leak_acc.t_statistic();
    let leak_summary = leak_acc.summary("synthetic_timing_leak", DUDECT_THRESHOLD);
    assert!(
        leak_t.abs() > 10.0,
        "WelchAccumulator must strongly flag a 100ns vs 500ns leak (got |t| = {:.2})",
        leak_t.abs()
    );
    assert!(!leak_summary.within_threshold);
    assert_eq!(leak_summary.samples_per_class, 500);

    // --- Identical noise distributions: must stay well within Dudect threshold (< 4.5) ---
    let mut clean_acc = WelchAccumulator::new();
    for i in 0..500usize {
        // Same mean & variance noise profile for both classes
        let noise_a = ((i.wrapping_mul(31).wrapping_add(7) % 41) as f64) - 20.0;
        let noise_b = ((i.wrapping_mul(37).wrapping_add(13) % 41) as f64) - 20.0;
        clean_acc.push_a(250.0 + noise_a);
        clean_acc.push_b(250.0 + noise_b);
    }
    let clean_t = clean_acc.t_statistic();
    let clean_summary = clean_acc.summary("synthetic_constant_time", DUDECT_THRESHOLD);
    assert!(
        clean_t.abs() < DUDECT_THRESHOLD,
        "Identical noise distributions must stay below Dudect threshold 4.5 (got |t| = {:.2})",
        clean_t.abs()
    );
    assert!(clean_summary.within_threshold);

    // --- End-to-end smoke test of `run_dudect_timing_suite(120)` on all 5 real crypto ops ---
    let report = run_dudect_timing_suite(120);
    assert_eq!(report.cases.len(), 5);
    assert!(!report.methodology.is_empty());
    assert!(!report.honest_caveat.is_empty());

    let expected_names = [
        "ct_eq_bytes_48B",
        "sha384_tagged_hash_256B",
        "aes256gcm_tag_reject",
        "ml_kem_1024_decaps_implicit_reject",
        "ml_dsa_87_verify_mismatch",
    ];
    for (case, expected_name) in report.cases.iter().zip(expected_names.iter()) {
        assert_eq!(case.name, *expected_name);
        assert_eq!(case.samples_per_class, 120);
        assert!(
            case.mean_a_ns > 0.0 && case.mean_a_ns.is_finite(),
            "{}: mean_a_ns must be positive and finite (got {})",
            case.name,
            case.mean_a_ns
        );
        assert!(
            case.mean_b_ns > 0.0 && case.mean_b_ns.is_finite(),
            "{}: mean_b_ns must be positive and finite (got {})",
            case.name,
            case.mean_b_ns
        );
        assert!(
            case.t_statistic.is_finite() && case.abs_t.is_finite(),
            "{}: Welch t-statistic must be finite",
            case.name
        );
        assert_eq!(case.threshold, DUDECT_THRESHOLD);
    }

    // Verify TimingAuditReport serializes and deserializes cleanly for machine-readable audit export
    let json = serde_json::to_string(&report).expect("serialize TimingAuditReport");
    let decoded: TimingAuditReport =
        serde_json::from_str(&json).expect("deserialize TimingAuditReport");
    assert_eq!(decoded.cases.len(), 5);
}
