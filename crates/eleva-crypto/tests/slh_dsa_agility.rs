//! NIST FIPS 205 SLH-DSA Cryptographic Agility Integration Suite (`--features slh-dsa`).
//!
//! Verifies Project Eleva's opt-in stateless hash-based secondary signature schemes
//! (`SLH-DSA-SHA2-256s` = `0x02`, `SLH-DSA-SHAKE-256s` = `0x03`):
//! 1. Exact FIPS 205 Category-5 sizes (64 B PK, 128 B SK, 29,792 B Sig) and deterministic `from_seed`.
//! 2. Cryptographically agile Bech32m addresses binding `alg_id = 0x02` / `0x03`.
//! 3. Hedged & deterministic signing with FIPS 205 `ctx` domain separation, forgery rejection,
//!    wrong-context rejection, and cross-algorithm (`ML-DSA-87` vs `SLH-DSA`) isolation.
//! 4. BIP-39 + HKDF-SHA384 HD wallet derivation/recovery and Argon2id + AES-256-GCM keystore roundtrip.
//! 5. Single-operation latency measurements comparing `SLH-DSA-SHA2-256s` against `ML-DSA-87`.

#![cfg(feature = "slh-dsa")]

use eleva_crypto::{
    ADDRESS_RAW_LEN, ADDRESS_VERSION_V1, Address, CryptoError, EncryptedKeystore, HdWallet,
    KdfParams, KeyPair, MAX_FIPS204_CONTEXT_LEN, Network, PublicKey, SLH_DSA_SHA2_256S_PK_LEN,
    SLH_DSA_SHA2_256S_SIG_LEN, SLH_DSA_SHA2_256S_SK_LEN, SLH_DSA_SHAKE_256S_PK_LEN,
    SLH_DSA_SHAKE_256S_SIG_LEN, SLH_DSA_SHAKE_256S_SK_LEN, SecretKey, Signature,
    SignatureAlgorithm, block_signing_context, tx_signing_context, vote_signing_context,
};
use std::time::Instant;

#[test]
fn slh_dsa_sha2_256s_agility_forgery_context_cross_alg_and_timings() {
    let alg = SignatureAlgorithm::SlhDsaSha2_256s;
    assert_eq!(alg.to_u8(), 0x02);
    assert_eq!(SignatureAlgorithm::from_u8(0x02), Ok(alg));
    assert!(alg.is_active());
    assert_eq!(SLH_DSA_SHA2_256S_PK_LEN, 64);
    assert_eq!(SLH_DSA_SHA2_256S_SK_LEN, 128);
    assert_eq!(SLH_DSA_SHA2_256S_SIG_LEN, 29_792);
    assert_eq!(alg.expected_pubkey_len(), Ok(64));
    assert_eq!(alg.expected_secret_len(), Ok(128));
    assert_eq!(alg.expected_signature_len(), Ok(29_792));

    // Deterministic keygen from 32-byte seed via HKDF-SHA384("ELEVA-FIPS205-SEED-v1")
    let seed_a = [0x2Au8; 32];
    let t_kg = Instant::now();
    let kp_a = KeyPair::from_seed(alg, &seed_a).expect("SLH-DSA-SHA2-256s keygen from seed");
    let kg_elapsed = t_kg.elapsed();

    let kp_a_repeat = KeyPair::from_seed(alg, &seed_a).expect("deterministic repeat keygen");
    assert_eq!(kp_a.public_key(), kp_a_repeat.public_key());
    assert_eq!(kp_a.public_key().as_bytes().len(), 64);

    let kp_b = KeyPair::from_seed(alg, &[0x2Bu8; 32]).expect("distinct seed keygen");
    assert_ne!(kp_a.public_key(), kp_b.public_key());

    // PublicKey::from_bytes roundtrip & length enforcement
    let pk_roundtrip = PublicKey::from_bytes(alg, kp_a.public_key().as_bytes().to_vec())
        .expect("SLH-DSA public key roundtrip");
    assert_eq!(&pk_roundtrip, kp_a.public_key());
    assert_eq!(
        PublicKey::from_bytes(alg, vec![0u8; 63]),
        Err(CryptoError::InvalidPublicKeyLength {
            expected: 64,
            actual: 63,
        })
    );
    assert_eq!(
        SecretKey::from_bytes(alg, vec![0u8; 127]).unwrap_err(),
        CryptoError::InvalidSecretKeyLength {
            expected: 128,
            actual: 127,
        }
    );
    assert_eq!(
        Signature::from_bytes(alg, vec![0u8; 29_791]),
        Err(CryptoError::InvalidSignatureLength {
            expected: 29_792,
            actual: 29_791,
        })
    );

    // Corrupted secret key (mismatched PK.root) rejected by FIPS 205 integrity check
    let mut bad_sk = vec![0x55u8; 128];
    bad_sk[127] ^= 0xFF;
    assert_eq!(
        SecretKey::from_bytes(alg, bad_sk.clone()).unwrap_err(),
        CryptoError::InvalidSecretKeyEncoding
    );
    assert_eq!(
        KeyPair::from_secret_bytes(alg, bad_sk).unwrap_err(),
        CryptoError::InvalidSecretKeyEncoding
    );

    // Cryptographically agile address binding alg_id = 0x02 + Bech32m roundtrip
    let addr = Address::from_public_key(kp_a.public_key());
    assert_eq!(addr.as_bytes().len(), ADDRESS_RAW_LEN);
    assert_eq!(addr.version(), ADDRESS_VERSION_V1);
    assert_eq!(addr.as_bytes()[1], 0x02);
    assert_eq!(addr.algorithm(), Ok(SignatureAlgorithm::SlhDsaSha2_256s));
    for (network, prefix) in [
        (Network::Devnet, "delv1"),
        (Network::Testnet, "telv1"),
        (Network::MainnetReserved, "elv1"),
    ] {
        let encoded = addr.to_bech32m(network).expect("Bech32m encode SLH-DSA addr");
        assert!(encoded.starts_with(prefix));
        assert!(encoded.len() <= 90);
        let (decoded_net, decoded_addr) =
            Address::from_bech32m(&encoded).expect("Bech32m decode SLH-DSA addr");
        assert_eq!(decoded_net, network);
        assert_eq!(decoded_addr, addr);
        assert_eq!(decoded_addr.algorithm(), Ok(SignatureAlgorithm::SlhDsaSha2_256s));
    }

    // Hedged signing + verification with tx_signing_context
    let msg = b"eleva:slh-dsa-sha2-256s:tx-agility-vector";
    let devnet_tx_ctx = tx_signing_context(Network::Devnet.chain_id());

    let t_sign = Instant::now();
    let hedged_sig = kp_a
        .sign(msg, &devnet_tx_ctx)
        .expect("SLH-DSA-SHA2-256s hedged sign");
    let sign_elapsed = t_sign.elapsed();
    assert_eq!(hedged_sig.algorithm(), alg);
    assert_eq!(hedged_sig.as_bytes().len(), 29_792);

    let t_verify = Instant::now();
    kp_a.public_key()
        .verify(msg, &hedged_sig, &devnet_tx_ctx)
        .expect("SLH-DSA-SHA2-256s hedged verify");
    let verify_elapsed = t_verify.elapsed();

    // Deterministic FIPS 205 variant (`hedged = false`) produces valid signature
    let det_sig = kp_a
        .sign_deterministic(msg, &devnet_tx_ctx)
        .expect("SLH-DSA-SHA2-256s deterministic sign");
    assert_eq!(det_sig.as_bytes().len(), 29_792);
    assert_eq!(
        kp_a.public_key().verify(msg, &det_sig, &devnet_tx_ctx),
        Ok(())
    );

    // Bit-flipped signature rejected at start, middle, and end
    for byte_idx in [0usize, SLH_DSA_SHA2_256S_SIG_LEN / 2, SLH_DSA_SHA2_256S_SIG_LEN - 1] {
        let mut forged = hedged_sig.as_bytes().to_vec();
        forged[byte_idx] ^= 0x01;
        let forged_sig = Signature::from_bytes(alg, forged).unwrap();
        assert_eq!(
            kp_a.public_key().verify(msg, &forged_sig, &devnet_tx_ctx),
            Err(CryptoError::VerificationFailed),
            "bit flip at byte {byte_idx} must fail SLH-DSA verification"
        );
    }

    // Altered message rejected
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x80;
    assert_eq!(
        kp_a.public_key().verify(&bad_msg, &hedged_sig, &devnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Wrong domain-separation context (different chain_id, block context, vote context) rejected
    let testnet_tx_ctx = tx_signing_context(Network::Testnet.chain_id());
    let devnet_blk_ctx = block_signing_context(Network::Devnet.chain_id());
    let devnet_vote_ctx = vote_signing_context(Network::Devnet.chain_id());
    assert_eq!(
        kp_a.public_key().verify(msg, &hedged_sig, &testnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert_eq!(
        kp_a.public_key().verify(msg, &hedged_sig, &devnet_blk_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert_eq!(
        kp_a.public_key().verify(msg, &hedged_sig, &devnet_vote_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Oversized context (> 255 bytes) rejected before signing/verifying
    let oversized_ctx = [0xAAu8; MAX_FIPS204_CONTEXT_LEN + 1];
    assert_eq!(
        kp_a.sign(msg, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );
    assert_eq!(
        kp_a.sign_deterministic(msg, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );
    assert_eq!(
        kp_a.public_key().verify(msg, &hedged_sig, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );

    // Wrong public key (same algorithm) rejected
    assert_eq!(
        kp_b.public_key().verify(msg, &hedged_sig, &devnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Cross-algorithm rejection: ML-DSA-87 PK vs SLH-DSA-SHA2-256s sig (and vice versa)
    let t_ml_kg = Instant::now();
    let ml_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &seed_a).unwrap();
    let ml_kg_elapsed = t_ml_kg.elapsed();

    let t_ml_sign = Instant::now();
    let ml_sig = ml_kp.sign(msg, &devnet_tx_ctx).unwrap();
    let ml_sign_elapsed = t_ml_sign.elapsed();

    let t_ml_verify = Instant::now();
    ml_kp.public_key().verify(msg, &ml_sig, &devnet_tx_ctx).unwrap();
    let ml_verify_elapsed = t_ml_verify.elapsed();

    assert_eq!(
        ml_kp.public_key().verify(msg, &hedged_sig, &devnet_tx_ctx),
        Err(CryptoError::AlgorithmMismatch {
            expected: SignatureAlgorithm::MlDsa87.to_u8(),
            actual: SignatureAlgorithm::SlhDsaSha2_256s.to_u8(),
        })
    );
    assert_eq!(
        kp_a.public_key().verify(msg, &ml_sig, &devnet_tx_ctx),
        Err(CryptoError::AlgorithmMismatch {
            expected: SignatureAlgorithm::SlhDsaSha2_256s.to_u8(),
            actual: SignatureAlgorithm::MlDsa87.to_u8(),
        })
    );

    // Print honest single-operation timings for SLH-DSA-SHA2-256s vs ML-DSA-87
    println!(
        "[SLH-DSA-SHA2-256s] keygen={:.2}ms sign={:.2}ms verify={:.2}ms (PK=64B SK=128B Sig=29792B)",
        kg_elapsed.as_secs_f64() * 1_000.0,
        sign_elapsed.as_secs_f64() * 1_000.0,
        verify_elapsed.as_secs_f64() * 1_000.0,
    );
    println!(
        "[ML-DSA-87]         keygen={:.2}ms sign={:.2}ms verify={:.2}ms (PK=2592B SK=4896B Sig=4627B)",
        ml_kg_elapsed.as_secs_f64() * 1_000.0,
        ml_sign_elapsed.as_secs_f64() * 1_000.0,
        ml_verify_elapsed.as_secs_f64() * 1_000.0,
    );
}

#[test]
fn slh_dsa_shake_256s_agility_address_and_cross_alg_isolation() {
    let alg = SignatureAlgorithm::SlhDsaShake256s;
    assert_eq!(alg.to_u8(), 0x03);
    assert_eq!(SignatureAlgorithm::from_u8(0x03), Ok(alg));
    assert!(alg.is_active());
    assert_eq!(SLH_DSA_SHAKE_256S_PK_LEN, 64);
    assert_eq!(SLH_DSA_SHAKE_256S_SK_LEN, 128);
    assert_eq!(SLH_DSA_SHAKE_256S_SIG_LEN, 29_792);
    assert_eq!(alg.expected_pubkey_len(), Ok(64));
    assert_eq!(alg.expected_secret_len(), Ok(128));
    assert_eq!(alg.expected_signature_len(), Ok(29_792));

    let seed = [0x3Cu8; 32];
    let t_kg = Instant::now();
    let kp_shake = KeyPair::from_seed(alg, &seed).expect("SLH-DSA-SHAKE-256s keygen");
    let kg_elapsed = t_kg.elapsed();

    // Deterministic repeat matches exactly, and same seed under SHA2-256s produces distinct key
    let kp_shake_repeat = KeyPair::from_seed(alg, &seed).expect("deterministic SHAKE repeat");
    assert_eq!(kp_shake.public_key(), kp_shake_repeat.public_key());

    let kp_sha2 = KeyPair::from_seed(SignatureAlgorithm::SlhDsaSha2_256s, &seed).unwrap();
    assert_ne!(kp_shake.public_key().as_bytes(), kp_sha2.public_key().as_bytes());

    // Address binds alg_id = 0x03 and roundtrips through Bech32m
    let addr = Address::from_public_key(kp_shake.public_key());
    assert_eq!(addr.as_bytes()[1], 0x03);
    assert_eq!(addr.algorithm(), Ok(SignatureAlgorithm::SlhDsaShake256s));
    let encoded = addr.to_bech32m(Network::Testnet).unwrap();
    assert!(encoded.starts_with("telv1"));
    let (decoded_net, decoded_addr) = Address::from_bech32m(&encoded).unwrap();
    assert_eq!(decoded_net, Network::Testnet);
    assert_eq!(decoded_addr, addr);
    assert_eq!(decoded_addr.algorithm(), Ok(SignatureAlgorithm::SlhDsaShake256s));

    // Hedged sign & verify with tx_signing_context
    let msg = b"eleva:slh-dsa-shake-256s:tx-agility-vector";
    let ctx = tx_signing_context(Network::Testnet.chain_id());

    let t_sign = Instant::now();
    let sig = kp_shake.sign(msg, &ctx).expect("SLH-DSA-SHAKE-256s hedged sign");
    let sign_elapsed = t_sign.elapsed();
    assert_eq!(sig.as_bytes().len(), 29_792);

    let t_verify = Instant::now();
    kp_shake
        .public_key()
        .verify(msg, &sig, &ctx)
        .expect("SLH-DSA-SHAKE-256s verify");
    let verify_elapsed = t_verify.elapsed();

    // Bit flip rejected
    let mut flipped = sig.as_bytes().to_vec();
    flipped[1024] ^= 0x04;
    let forged = Signature::from_bytes(alg, flipped).unwrap();
    assert_eq!(
        kp_shake.public_key().verify(msg, &forged, &ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Wrong context rejected
    let wrong_ctx = tx_signing_context(Network::Devnet.chain_id());
    assert_eq!(
        kp_shake.public_key().verify(msg, &sig, &wrong_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Cross-algorithm rejection against SHA2-256s and ML-DSA-87
    assert_eq!(
        kp_sha2.public_key().verify(msg, &sig, &ctx),
        Err(CryptoError::AlgorithmMismatch {
            expected: SignatureAlgorithm::SlhDsaSha2_256s.to_u8(),
            actual: SignatureAlgorithm::SlhDsaShake256s.to_u8(),
        })
    );
    let ml_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &seed).unwrap();
    assert_eq!(
        ml_kp.public_key().verify(msg, &sig, &ctx),
        Err(CryptoError::AlgorithmMismatch {
            expected: SignatureAlgorithm::MlDsa87.to_u8(),
            actual: SignatureAlgorithm::SlhDsaShake256s.to_u8(),
        })
    );

    println!(
        "[SLH-DSA-SHAKE-256s] keygen={:.2}ms sign={:.2}ms verify={:.2}ms (PK=64B SK=128B Sig=29792B)",
        kg_elapsed.as_secs_f64() * 1_000.0,
        sign_elapsed.as_secs_f64() * 1_000.0,
        verify_elapsed.as_secs_f64() * 1_000.0,
    );
}

#[test]
fn slh_dsa_hd_wallet_recovery_and_encrypted_keystore_roundtrip() {
    let alg = SignatureAlgorithm::SlhDsaSha2_256s;
    let (wallet, mnemonic) = HdWallet::generate("slh-passphrase").expect("generate HD wallet");

    // Derive accounts 0 & 1 for SLH-DSA-SHA2-256s and account 0 for ML-DSA-87
    let slh_k0 = wallet
        .derive_account(0, alg)
        .expect("derive SLH-DSA account 0");
    let slh_k1 = wallet
        .derive_account(1, alg)
        .expect("derive SLH-DSA account 1");
    let ml_k0 = wallet
        .derive_account(0, SignatureAlgorithm::MlDsa87)
        .expect("derive ML-DSA-87 account 0");

    let slh_a0 = Address::from_public_key(slh_k0.public_key());
    let slh_a1 = Address::from_public_key(slh_k1.public_key());
    let ml_a0 = Address::from_public_key(ml_k0.public_key());
    assert_ne!(slh_k0.public_key(), slh_k1.public_key());
    assert_ne!(slh_a0, slh_a1);
    assert_ne!(slh_a0, ml_a0);
    assert_eq!(slh_a0.algorithm(), Ok(alg));

    // Restore from 24-word BIP-39 mnemonic -> byte-for-byte identical SLH-DSA-SHA2-256s key & address
    let restored = HdWallet::from_mnemonic(mnemonic.as_str(), "slh-passphrase")
        .expect("restore HD wallet from mnemonic");
    let restored_k0 = restored
        .derive_account(0, alg)
        .expect("re-derive SLH-DSA account 0");
    assert_eq!(restored_k0.public_key(), slh_k0.public_key());
    assert_eq!(Address::from_public_key(restored_k0.public_key()), slh_a0);

    // Debug output redacts secret key material
    let kp_dbg = format!("{:?}", slh_k0);
    assert!(kp_dbg.contains("<REDACTED>"));

    // EncryptedKeystore Argon2id + AES-256-GCM save / load / decrypt roundtrip
    let password = "eleva-slh-dsa-keystore-password-!2026";
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "slh-vault-0",
        Network::Devnet,
        &slh_k0,
        password,
        KdfParams::fast_test_params(),
    )
    .expect("encrypt SLH-DSA keystore");
    assert_eq!(ks.sig_alg, 0x02);
    assert_eq!(ks.address_hex, slh_a0.to_hex());
    assert_eq!(ks.address_bech32m, slh_a0.to_bech32m(Network::Devnet).unwrap());

    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("slh_vault.keystore.json");
    ks.save_to_file(&path).expect("save SLH-DSA keystore");

    let reloaded = EncryptedKeystore::load_from_file(&path).expect("reload SLH-DSA keystore");
    assert_eq!(reloaded.sig_alg, 0x02);

    // Wrong password rejected
    assert_eq!(
        reloaded.decrypt_keypair("wrong-password").unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Tampered sig_alg AAD rejected
    let mut tampered = reloaded.clone();
    tampered.sig_alg = SignatureAlgorithm::SlhDsaShake256s.to_u8();
    assert_eq!(
        tampered.decrypt_keypair(password).unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Decrypted SLH-DSA keypair recovers identical PK/address and signs/verifies cleanly
    let decrypted = reloaded
        .decrypt_keypair(password)
        .expect("decrypt SLH-DSA keystore");
    assert_eq!(decrypted.algorithm(), alg);
    assert_eq!(decrypted.public_key(), slh_k0.public_key());
    assert_eq!(Address::from_public_key(decrypted.public_key()), slh_a0);

    let ctx = tx_signing_context(Network::Devnet.chain_id());
    let msg = b"post-decrypt-slh-dsa-tx";
    let sig = decrypted.sign(msg, &ctx).expect("sign with decrypted SLH-DSA key");
    assert_eq!(slh_k0.public_key().verify(msg, &sig, &ctx), Ok(()));
}
