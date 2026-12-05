//! Cryptographic Security Vectors & Differential Verification Suite for `eleva-crypto`.
//!
//! Zero-mock verification against:
//! 1. NIST FIPS 180-4 SHA-384 CAVP Known-Answer Test Vectors & Merkle tree invariants.
//! 2. NIST FIPS 204 ML-DSA-87 cross-verification (`fips204` vs independent RustCrypto `ml-dsa`).
//! 3. ML-DSA-87 forgery, domain-separation, boundary, and algorithm-agility rejection.
//! 4. BIP-350 Bech32m address encoding and strict legacy Bech32 (BIP-173) rejection.
//! 5. BIP-39 + HKDF-SHA384 HD derivation, Argon2id + AES-256-GCM keystore tamper resistance,
//!    and zero-secret-leakage `Debug` hygiene.

use bech32::{Bech32, Bech32m, Hrp};
use eleva_crypto::{
    ADDRESS_RAW_LEN, ADDRESS_VERSION_V1, Address, CryptoError, DEFAULT_ARGON2_M_COST_KIB,
    DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, EncryptedKeystore, HASH_DOMAIN_PREFIX, Hash384,
    HdWallet, KdfParams, KeyPair, MAX_FIPS204_CONTEXT_LEN, MIN_ARGON2_M_COST_KIB,
    ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN, Network, PublicKey, SecretKey,
    Signature, SignatureAlgorithm, TAG_ADDR, TAG_BLOCK_HDR, TAG_GENESIS, TAG_MERKLE_LEAF,
    TAG_MERKLE_NODE, TAG_STATE_LEAF, TAG_TXID, TAG_VOTE, block_signing_context, merkle_root,
    raw_sha384, tagged_hash, tagged_hash_parts, tx_signing_context, vote_signing_context,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa87 as RcMlDsa87, Seed as RcSeed,
    Signature as RcSignature, SigningKey as RcSigningKey, VerifyingKey as RcVerifyingKey,
};
use std::collections::HashSet;
use std::str::FromStr;

// ============================================================================
// 1. NIST FIPS 180-4 SHA-384 CAVP Known-Answer Vectors & Merkle Tree Invariants
// ============================================================================

#[test]
fn sha384_nist_fips_180_4_cavp_vectors() {
    // NIST FIPS 180-4 / CAVP SHA-384 ShortMsg & LongMsg Known-Answer Vectors
    assert_eq!(
        raw_sha384(b"").to_hex(),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        raw_sha384(b"abc").to_hex(),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        raw_sha384(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )
        .to_hex(),
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
    );

    // Hash384 hex roundtrip & strict length validation
    let digest = raw_sha384(b"abc");
    assert_eq!(Hash384::LEN, 48);
    assert_eq!(Hash384::from_str(&digest.to_hex()).unwrap(), digest);
    assert_eq!(
        Hash384::try_from_slice(&[0u8; 47]),
        Err(CryptoError::InvalidHashLength(47))
    );
    assert_eq!(
        Hash384::try_from_slice(&[0u8; 49]),
        Err(CryptoError::InvalidHashLength(49))
    );
    assert_eq!(Hash384::from_str("not-valid-hex"), Err(CryptoError::InvalidHashHex));
}

#[test]
fn tagged_hash_domain_separation() {
    let h_addr = tagged_hash(TAG_ADDR, b"x");
    let h_txid = tagged_hash(TAG_TXID, b"x");
    let h_raw = raw_sha384(b"x");

    assert_ne!(h_addr, h_txid);
    assert_ne!(h_addr, h_raw);
    assert_ne!(h_txid, h_raw);

    // Exact domain-separation preimage layout: "ELEVA-v1:" || tag || 0x00 || data
    let mut expected_preimage = Vec::new();
    expected_preimage.extend_from_slice(HASH_DOMAIN_PREFIX);
    expected_preimage.extend_from_slice(TAG_ADDR.as_bytes());
    expected_preimage.push(0x00);
    expected_preimage.extend_from_slice(b"x");
    assert_eq!(h_addr, raw_sha384(&expected_preimage));

    // All protocol tags must produce pairwise distinct hashes for identical payload
    let all_tags = [
        TAG_ADDR,
        TAG_TXID,
        TAG_MERKLE_LEAF,
        TAG_MERKLE_NODE,
        TAG_STATE_LEAF,
        TAG_BLOCK_HDR,
        TAG_GENESIS,
        TAG_VOTE,
    ];
    let digests: HashSet<Hash384> = all_tags.iter().map(|t| tagged_hash(t, b"x")).collect();
    assert_eq!(digests.len(), all_tags.len());
    assert!(!digests.contains(&h_raw));

    // Null delimiter prevents tag/data boundary ambiguity
    assert_ne!(tagged_hash("AB", b"CD"), tagged_hash("ABC", b"D"));

    // Multi-part hashing matches single contiguous slice
    assert_eq!(
        tagged_hash_parts(TAG_STATE_LEAF, &[b"hello", b"-", b"eleva"]),
        tagged_hash(TAG_STATE_LEAF, b"hello-eleva")
    );
}

#[test]
fn merkle_tree_determinism_order_and_second_preimage_resistance() {
    // Empty tree -> ZERO
    assert_eq!(merkle_root(&[]), Hash384::ZERO);

    let leaves: Vec<Hash384> = (0u8..5).map(|i| raw_sha384(&[i])).collect();

    // 1 leaf: domain-separated leaf hash, never raw leaf pass-through
    let r1 = merkle_root(&leaves[..1]);
    let l0 = tagged_hash(TAG_MERKLE_LEAF, leaves[0].as_bytes());
    assert_eq!(r1, l0);
    assert_ne!(r1, leaves[0]);

    // 2 leaves: exact internal node hash over leaf hashes
    let r2 = merkle_root(&leaves[..2]);
    let l1 = tagged_hash(TAG_MERKLE_LEAF, leaves[1].as_bytes());
    let expected_r2 = tagged_hash_parts(TAG_MERKLE_NODE, &[l0.as_bytes(), l1.as_bytes()]);
    assert_eq!(r2, expected_r2);

    // 3 leaves: odd node duplicates last leaf hash at level 1
    let r3 = merkle_root(&leaves[..3]);
    let l2 = tagged_hash(TAG_MERKLE_LEAF, leaves[2].as_bytes());
    let n22 = tagged_hash_parts(TAG_MERKLE_NODE, &[l2.as_bytes(), l2.as_bytes()]);
    let expected_r3 = tagged_hash_parts(TAG_MERKLE_NODE, &[expected_r2.as_bytes(), n22.as_bytes()]);
    assert_eq!(r3, expected_r3);

    // 4 and 5 leaves: strict determinism and distinct roots per size
    let r4 = merkle_root(&leaves[..4]);
    let r5 = merkle_root(&leaves[..5]);
    assert_eq!(r4, merkle_root(&leaves[..4]));
    assert_eq!(r5, merkle_root(&leaves[..5]));

    let roots: HashSet<Hash384> = [Hash384::ZERO, r1, r2, r3, r4, r5].into_iter().collect();
    assert_eq!(roots.len(), 6);

    // Strict order sensitivity
    assert_ne!(
        merkle_root(&[leaves[0], leaves[1]]),
        merkle_root(&[leaves[1], leaves[0]])
    );
    assert_ne!(
        merkle_root(&[leaves[0], leaves[1], leaves[2]]),
        merkle_root(&[leaves[0], leaves[2], leaves[1]])
    );

    // Leaf vs internal node second-preimage resistance:
    // A leaf whose payload equals the 96-byte concatenation (l0 || l1) cannot collide with
    // the internal node hash of [l0, l1] because TAG_MERKLE_LEAF != TAG_MERKLE_NODE.
    let forged_leaf_hash = tagged_hash_parts(TAG_MERKLE_LEAF, &[l0.as_bytes(), l1.as_bytes()]);
    assert_ne!(forged_leaf_hash, r2);
    // Treating intermediate hashes as raw leaves must not yield the same root
    assert_ne!(merkle_root(&[r2]), r2);
    assert_ne!(merkle_root(&[l0, l1]), r2);
}

// ============================================================================
// 2. NIST FIPS 204 ML-DSA-87 Differential Cross-Verification (fips204 vs ml-dsa)
// ============================================================================

#[test]
fn ml_dsa_87_exact_fips204_parameter_sizes() {
    assert_eq!(ML_DSA_87_PK_LEN, 2592);
    assert_eq!(ML_DSA_87_SK_LEN, 4896);
    assert_eq!(ML_DSA_87_SIG_LEN, 4627);

    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x11u8; 32]).unwrap();
    assert_eq!(kp.public_key().as_bytes().len(), 2592);

    let ctx = tx_signing_context(Network::Devnet.chain_id());
    let sig = kp.sign_deterministic(b"size-check", &ctx).unwrap();
    assert_eq!(sig.as_bytes().len(), 4627);
}

#[test]
fn ml_dsa_87_differential_cross_verification_with_rustcrypto() {
    let seeds: [[u8; 32]; 4] = [
        [0x00u8; 32],
        [0x42u8; 32],
        // NIST ACVP / Dilithium KAT-style 32-byte seed
        [
            0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4, 0xdb, 0x6b,
            0x1a, 0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03, 0x2d, 0xcd, 0x73, 0x99,
            0x36, 0x73, 0x7f, 0x2d,
        ],
        core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3)),
    ];

    let msg = b"Project Eleva NIST FIPS 204 ML-DSA-87 cross-implementation differential vector";
    let tx_ctx = tx_signing_context(Network::Devnet.chain_id());
    let blk_ctx = block_signing_context(Network::Testnet.chain_id());

    for (idx, xi) in seeds.iter().enumerate() {
        // 1. KeyGen_internal differential check: eleva-crypto (fips204) vs RustCrypto ml-dsa 0.1.2
        let eleva_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, xi)
            .expect("eleva-crypto keygen from seed");
        let rc_seed = RcSeed::from(*xi);
        let rc_sk = RcSigningKey::<RcMlDsa87>::from_seed(&rc_seed);
        let rc_vk = rc_sk.verifying_key();
        let rc_vk_encoded = rc_vk.encode();

        assert_eq!(
            eleva_kp.public_key().as_bytes().len(),
            ML_DSA_87_PK_LEN,
            "seed #{idx} pubkey len"
        );
        assert_eq!(
            eleva_kp.public_key().as_bytes(),
            rc_vk_encoded.as_slice(),
            "seed #{idx}: fips204 and RustCrypto ml-dsa must derive byte-for-byte identical PK"
        );

        // 2. Deterministic Sign & bidirectional Verify under tx and block contexts
        for ctx in [tx_ctx.as_slice(), blk_ctx.as_slice(), b"".as_slice()] {
            let eleva_sig = eleva_kp
                .sign_deterministic(msg, ctx)
                .expect("eleva deterministic sign");
            let rc_sig = rc_sk
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .expect("ml-dsa deterministic sign");
            let rc_sig_encoded = rc_sig.encode();

            // Byte-for-byte identical deterministic signatures across independent implementations
            assert_eq!(
                eleva_sig.as_bytes(),
                rc_sig_encoded.as_slice(),
                "seed #{idx}: deterministic ML-DSA-87 signature mismatch between fips204 and ml-dsa"
            );

            // RustCrypto verifies eleva-crypto signature (both from rc_vk and decoded eleva pk bytes)
            let parsed_eleva_sig = RcSignature::<RcMlDsa87>::try_from(eleva_sig.as_bytes())
                .expect("ml-dsa decodes eleva signature");
            assert!(
                rc_vk.verify_with_context(msg, ctx, &parsed_eleva_sig),
                "seed #{idx}: RustCrypto failed to verify eleva-crypto signature"
            );

            let enc_pk = EncodedVerifyingKey::<RcMlDsa87>::try_from(eleva_kp.public_key().as_bytes())
                .expect("ml-dsa decodes eleva pubkey bytes");
            let decoded_rc_vk = RcVerifyingKey::<RcMlDsa87>::decode(&enc_pk);
            assert!(decoded_rc_vk.verify_with_context(msg, ctx, &parsed_eleva_sig));

            // eleva-crypto verifies RustCrypto signature
            let wrapped_rc_sig =
                Signature::from_bytes(SignatureAlgorithm::MlDsa87, rc_sig_encoded.as_slice().to_vec())
                    .expect("eleva wraps RustCrypto signature");
            eleva_kp
                .public_key()
                .verify(msg, &wrapped_rc_sig, ctx)
                .expect("eleva-crypto failed to verify RustCrypto signature");
        }

        // 3. Hedged (randomized) eleva-crypto signature verifies cleanly in RustCrypto ml-dsa
        let hedged_sig = eleva_kp
            .sign(msg, &tx_ctx)
            .expect("eleva hedged sign");
        let parsed_hedged = RcSignature::<RcMlDsa87>::try_from(hedged_sig.as_bytes())
            .expect("ml-dsa decodes hedged signature");
        assert!(rc_vk.verify_with_context(msg, &tx_ctx, &parsed_hedged));
    }
}

// ============================================================================
// 3. ML-DSA-87 Forgery & Domain-Separation Rejection
// ============================================================================

#[test]
fn ml_dsa_87_forgery_and_domain_separation_rejection() {
    let kp1 = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0xA1u8; 32]).unwrap();
    let kp2 = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0xB2u8; 32]).unwrap();

    let msg = b"transfer:100_000_000:alice->bob";
    let devnet_tx_ctx = tx_signing_context(Network::Devnet.chain_id());
    let sig = kp1.sign_deterministic(msg, &devnet_tx_ctx).unwrap();

    // Baseline valid signature passes
    assert_eq!(kp1.public_key().verify(msg, &sig, &devnet_tx_ctx), Ok(()));

    // Flip 1 bit in signature at start, middle, and end -> VerificationFailed
    for byte_idx in [0usize, ML_DSA_87_SIG_LEN / 2, ML_DSA_87_SIG_LEN - 1] {
        let mut forged = sig.as_bytes().to_vec();
        forged[byte_idx] ^= 0x01;
        let forged_sig = Signature::from_bytes(SignatureAlgorithm::MlDsa87, forged).unwrap();
        assert_eq!(
            kp1.public_key().verify(msg, &forged_sig, &devnet_tx_ctx),
            Err(CryptoError::VerificationFailed),
            "bit flip at signature byte {byte_idx} must be rejected"
        );
    }

    // Flip 1 bit in message -> VerificationFailed
    let mut altered_msg = msg.to_vec();
    altered_msg[0] ^= 0x01;
    assert_eq!(
        kp1.public_key().verify(&altered_msg, &sig, &devnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Wrong chain_id context -> VerificationFailed
    let testnet_tx_ctx = tx_signing_context(Network::Testnet.chain_id());
    let mainnet_tx_ctx = tx_signing_context(Network::MainnetReserved.chain_id());
    assert_eq!(
        kp1.public_key().verify(msg, &sig, &testnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert_eq!(
        kp1.public_key().verify(msg, &sig, &mainnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Transaction signature replayed under block or vote context -> VerificationFailed
    let devnet_blk_ctx = block_signing_context(Network::Devnet.chain_id());
    let devnet_vote_ctx = vote_signing_context(Network::Devnet.chain_id());
    assert_eq!(
        kp1.public_key().verify(msg, &sig, &devnet_blk_ctx),
        Err(CryptoError::VerificationFailed)
    );
    assert_eq!(
        kp1.public_key().verify(msg, &sig, &devnet_vote_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // Verify with another keypair's public key -> VerificationFailed
    assert_eq!(
        kp2.public_key().verify(msg, &sig, &devnet_tx_ctx),
        Err(CryptoError::VerificationFailed)
    );

    // FIPS 204 context boundary: 255 bytes allowed, 256 bytes rejected with ContextTooLong
    let max_ctx = [0x5Au8; MAX_FIPS204_CONTEXT_LEN];
    let max_sig = kp1.sign_deterministic(msg, &max_ctx).unwrap();
    assert_eq!(kp1.public_key().verify(msg, &max_sig, &max_ctx), Ok(()));

    let oversized_ctx = [0x5Au8; MAX_FIPS204_CONTEXT_LEN + 1];
    assert_eq!(
        kp1.sign(msg, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );
    assert_eq!(
        kp1.sign_deterministic(msg, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );
    assert_eq!(
        kp1.public_key().verify(msg, &sig, &oversized_ctx),
        Err(CryptoError::ContextTooLong(256))
    );
}

#[test]
fn reserved_and_unknown_algorithms_and_malformed_lengths_rejected() {
    // Unknown algorithm IDs rejected immediately
    assert_eq!(
        SignatureAlgorithm::from_u8(0xff),
        Err(CryptoError::UnsupportedAlgorithm(0xff))
    );
    assert_eq!(
        SignatureAlgorithm::from_u8(0x00),
        Err(CryptoError::UnsupportedAlgorithm(0x00))
    );

    // Reserved NIST FIPS 205 algorithm slots (0x02, 0x03) parsed as inactive and rejected when
    // the opt-in `slh-dsa` feature is disabled.
    #[cfg(not(feature = "slh-dsa"))]
    for (id, expected_alg) in [
        (0x02u8, SignatureAlgorithm::SlhDsaSha2_256s),
        (0x03u8, SignatureAlgorithm::SlhDsaShake256s),
    ] {
        let alg = SignatureAlgorithm::from_u8(id).unwrap();
        assert_eq!(alg, expected_alg);
        assert!(!alg.is_active());
        assert_eq!(
            alg.expected_pubkey_len(),
            Err(CryptoError::UnsupportedAlgorithm(id))
        );
        assert_eq!(
            alg.expected_secret_len(),
            Err(CryptoError::UnsupportedAlgorithm(id))
        );
        assert_eq!(
            alg.expected_signature_len(),
            Err(CryptoError::UnsupportedAlgorithm(id))
        );
        assert_eq!(
            KeyPair::generate(alg).unwrap_err(),
            CryptoError::UnsupportedAlgorithm(id)
        );
        assert_eq!(
            KeyPair::from_seed(alg, &[0u8; 32]).unwrap_err(),
            CryptoError::UnsupportedAlgorithm(id)
        );
        assert_eq!(
            PublicKey::from_bytes(alg, vec![0u8; 64]),
            Err(CryptoError::UnsupportedAlgorithm(id))
        );
        assert_eq!(
            SecretKey::from_bytes(alg, vec![0u8; 64]).unwrap_err(),
            CryptoError::UnsupportedAlgorithm(id)
        );
        assert_eq!(
            Signature::from_bytes(alg, vec![0u8; 64]),
            Err(CryptoError::UnsupportedAlgorithm(id))
        );
    }

    // Truncated & oversized pubkey, secret key, and signature rejected
    assert_eq!(
        PublicKey::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_PK_LEN - 1]),
        Err(CryptoError::InvalidPublicKeyLength {
            expected: ML_DSA_87_PK_LEN,
            actual: ML_DSA_87_PK_LEN - 1,
        })
    );
    assert_eq!(
        PublicKey::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_PK_LEN + 1]),
        Err(CryptoError::InvalidPublicKeyLength {
            expected: ML_DSA_87_PK_LEN,
            actual: ML_DSA_87_PK_LEN + 1,
        })
    );
    assert_eq!(
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_SIG_LEN - 1]),
        Err(CryptoError::InvalidSignatureLength {
            expected: ML_DSA_87_SIG_LEN,
            actual: ML_DSA_87_SIG_LEN - 1,
        })
    );
    assert_eq!(
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_SIG_LEN + 1]),
        Err(CryptoError::InvalidSignatureLength {
            expected: ML_DSA_87_SIG_LEN,
            actual: ML_DSA_87_SIG_LEN + 1,
        })
    );
    assert_eq!(
        SecretKey::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_SK_LEN - 1])
            .unwrap_err(),
        CryptoError::InvalidSecretKeyLength {
            expected: ML_DSA_87_SK_LEN,
            actual: ML_DSA_87_SK_LEN - 1,
        }
    );
    assert_eq!(
        SecretKey::from_bytes(SignatureAlgorithm::MlDsa87, vec![0u8; ML_DSA_87_SK_LEN + 1])
            .unwrap_err(),
        CryptoError::InvalidSecretKeyLength {
            expected: ML_DSA_87_SK_LEN,
            actual: ML_DSA_87_SK_LEN + 1,
        }
    );
}

// ============================================================================
// 4. Bech32m Address Security Tests
// ============================================================================

#[test]
fn bech32m_address_roundtrip_and_strict_security_checks() {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x77u8; 32]).unwrap();
    let addr = Address::from_public_key(kp.public_key());

    assert_eq!(addr.as_bytes().len(), ADDRESS_RAW_LEN);
    assert_eq!(addr.version(), ADDRESS_VERSION_V1);
    assert_eq!(addr.algorithm(), Ok(SignatureAlgorithm::MlDsa87));
    assert!(!addr.is_zero());

    // Roundtrip across Devnet (delv1..., 66 chars), Testnet (telv1..., 66 chars),
    // and MainnetReserved (elv1..., 65 chars) — all strictly within BIP-350 90-char bound.
    // Note: 34 raw bytes = 272 bits -> 55 base32 chars + 6 checksum + 1 separator = 62 + hrp.len().
    let cases = [
        (Network::Devnet, "delv1", 66usize),
        (Network::Testnet, "telv1", 66usize),
        (Network::MainnetReserved, "elv1", 65usize),
    ];

    for (network, expected_prefix, expected_len) in cases {
        let encoded = addr.to_bech32m(network).unwrap();
        assert!(
            encoded.starts_with(expected_prefix),
            "expected prefix {expected_prefix}, got {encoded}"
        );
        assert_eq!(encoded.len(), expected_len);
        assert!(encoded.len() <= 90, "exceeded BIP-350 90-char bound");

        let (decoded_net, decoded_addr) = Address::from_bech32m(&encoded).unwrap();
        assert_eq!(decoded_net, network);
        assert_eq!(decoded_addr, addr);

        // Legacy Bech32 (BIP-173) encoding of the EXACT SAME 34 bytes MUST BE REJECTED!
        let hrp = Hrp::parse(network.hrp_str()).unwrap();
        let legacy_bech32 = bech32::encode::<Bech32>(hrp, addr.as_bytes()).unwrap();
        assert_ne!(legacy_bech32, encoded);
        assert!(
            matches!(
                Address::from_bech32m(&legacy_bech32),
                Err(CryptoError::InvalidAddress(_))
            ),
            "legacy BIP-173 Bech32 string MUST be rejected for {network:?}"
        );
    }

    // Single-character typo in data section and checksum section rejected
    let dev_encoded = addr.to_bech32m(Network::Devnet).unwrap();
    for pos in [10usize, dev_encoded.len() - 1] {
        let mut chars: Vec<char> = dev_encoded.chars().collect();
        chars[pos] = if chars[pos] == 'q' { 'p' } else { 'q' };
        let typo: String = chars.into_iter().collect();
        assert!(
            matches!(
                Address::from_bech32m(&typo),
                Err(CryptoError::InvalidAddress(_))
            ),
            "single-char typo at index {pos} must be rejected"
        );
    }

    // Unknown HRP with valid Bech32m checksum rejected
    let unknown_hrp = Hrp::parse("btc").unwrap();
    let unknown_encoded = bech32::encode::<Bech32m>(unknown_hrp, addr.as_bytes()).unwrap();
    assert!(matches!(
        Address::from_bech32m(&unknown_encoded),
        Err(CryptoError::InvalidAddress(_))
    ));

    // Zero address rejected on encode, raw non-genesis parse, and direct Bech32m decode
    assert!(matches!(
        Address::ZERO.to_bech32m(Network::Devnet),
        Err(CryptoError::InvalidAddress(_))
    ));
    assert!(matches!(
        Address::from_raw_bytes([0u8; ADDRESS_RAW_LEN], false),
        Err(CryptoError::InvalidAddress(_))
    ));
    let dev_hrp = Hrp::parse("delv").unwrap();
    let encoded_zero = bech32::encode::<Bech32m>(dev_hrp, &[0u8; ADDRESS_RAW_LEN]).unwrap();
    assert!(matches!(
        Address::from_bech32m(&encoded_zero),
        Err(CryptoError::InvalidAddress(_))
    ));

    // Unsupported version byte encoded with valid Bech32m checksum rejected
    let mut bad_ver = *addr.as_bytes();
    bad_ver[0] = 0x02;
    let encoded_bad_ver = bech32::encode::<Bech32m>(dev_hrp, &bad_ver).unwrap();
    assert!(matches!(
        Address::from_bech32m(&encoded_bad_ver),
        Err(CryptoError::InvalidAddress(_))
    ));
}

// ============================================================================
// 5. HD Wallet, Encrypted Keystore & Key Hygiene Tests
// ============================================================================

#[test]
fn hd_wallet_bip39_derivation_restore_and_passphrase_isolation() {
    let (wallet, mnemonic) = HdWallet::generate("").expect("generate 24-word BIP-39 wallet");
    let words: Vec<&str> = mnemonic.as_str().split_whitespace().collect();
    assert_eq!(words.len(), 24, "must generate 24-word BIP-39 mnemonic");

    // Derive accounts 0, 1, 2 -> distinct keys & addresses
    let k0 = wallet.derive_account(0, SignatureAlgorithm::MlDsa87).unwrap();
    let k1 = wallet.derive_account(1, SignatureAlgorithm::MlDsa87).unwrap();
    let k2 = wallet.derive_account(2, SignatureAlgorithm::MlDsa87).unwrap();

    let a0 = Address::from_public_key(k0.public_key());
    let a1 = Address::from_public_key(k1.public_key());
    let a2 = Address::from_public_key(k2.public_key());
    assert_ne!(k0.public_key(), k1.public_key());
    assert_ne!(k1.public_key(), k2.public_key());
    assert_ne!(k0.public_key(), k2.public_key());
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
    assert_ne!(a0, a2);

    // Restore from mnemonic string -> exact identical public keys & addresses
    let restored = HdWallet::from_mnemonic(mnemonic.as_str(), "").unwrap();
    for (idx, expected_kp) in [(0u32, &k0), (1, &k1), (2, &k2)] {
        let rk = restored
            .derive_account(idx, SignatureAlgorithm::MlDsa87)
            .unwrap();
        assert_eq!(rk.public_key(), expected_kp.public_key());
        assert_eq!(
            Address::from_public_key(rk.public_key()),
            Address::from_public_key(expected_kp.public_key())
        );
    }

    // Different BIP-39 passphrase produces completely different keys
    let diff_pass_wallet =
        HdWallet::from_mnemonic(mnemonic.as_str(), "distinct-bip39-passphrase").unwrap();
    let diff_k0 = diff_pass_wallet
        .derive_account(0, SignatureAlgorithm::MlDsa87)
        .unwrap();
    assert_ne!(diff_k0.public_key(), k0.public_key());
    assert_ne!(Address::from_public_key(diff_k0.public_key()), a0);

    // Derived key signs & verifies cleanly
    let ctx = tx_signing_context(Network::Devnet.chain_id());
    let sig = k0.sign(b"hd-account-0-tx", &ctx).unwrap();
    assert_eq!(k0.public_key().verify(b"hd-account-0-tx", &sig, &ctx), Ok(()));

    // Reserved algorithm rejected in HD derivation when `slh-dsa` is disabled; invalid mnemonic always rejected
    #[cfg(not(feature = "slh-dsa"))]
    assert_eq!(
        wallet
            .derive_account(0, SignatureAlgorithm::SlhDsaSha2_256s)
            .unwrap_err(),
        CryptoError::UnsupportedAlgorithm(0x02)
    );
    assert!(matches!(
        HdWallet::from_mnemonic("not a valid bip39 mnemonic phrase at all", ""),
        Err(CryptoError::InvalidMnemonic)
    ));
}

#[test]
fn encrypted_keystore_roundtrip_tamper_and_downgrade_protection() {
    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x55u8; 32]).unwrap();
    let expected_addr = Address::from_public_key(kp.public_key());
    let password = "eleva-pq-test-passphrase-!@#";

    // Empty password rejected
    assert!(matches!(
        EncryptedKeystore::encrypt_keypair_with_params(
            "empty-pw",
            Network::Devnet,
            &kp,
            "",
            KdfParams::fast_test_params(),
        ),
        Err(CryptoError::InvalidKeystore(_))
    ));

    // Argon2id downgrade below MIN_ARGON2_M_COST_KIB rejected at encrypt time
    let weak_params = KdfParams {
        m_cost_kib: MIN_ARGON2_M_COST_KIB - 1,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        EncryptedKeystore::encrypt_keypair_with_params(
            "weak-kdf",
            Network::Devnet,
            &kp,
            password,
            weak_params,
        ),
        Err(CryptoError::InvalidKeystore(_))
    ));

    // Encrypt with fast test params, persist to tempfile, reload, decrypt
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "alice-devnet",
        Network::Devnet,
        &kp,
        password,
        KdfParams::fast_test_params(),
    )
    .expect("encrypt keystore");

    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("nested").join("alice.keystore.json");
    ks.save_to_file(&path).expect("save keystore to disk");

    let reloaded = EncryptedKeystore::load_from_file(&path).expect("reload keystore from disk");
    assert_eq!(reloaded.version, EncryptedKeystore::VERSION);
    assert_eq!(reloaded.address_hex, expected_addr.to_hex());
    assert_eq!(
        reloaded.address_bech32m,
        expected_addr.to_bech32m(Network::Devnet).unwrap()
    );

    let decrypted = reloaded.decrypt_keypair(password).expect("decrypt keystore");
    assert_eq!(decrypted.public_key(), kp.public_key());
    assert_eq!(Address::from_public_key(decrypted.public_key()), expected_addr);

    // Decrypted keypair produces valid ML-DSA-87 signatures
    let ctx = tx_signing_context(Network::Devnet.chain_id());
    let sig = decrypted.sign(b"post-decrypt-tx", &ctx).unwrap();
    assert_eq!(
        kp.public_key().verify(b"post-decrypt-tx", &sig, &ctx),
        Ok(())
    );

    // Wrong password -> KeystoreDecryptionFailed
    assert_eq!(
        reloaded.decrypt_keypair("wrong-password").unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Bit-flip in ciphertext_hex -> KeystoreDecryptionFailed
    let mut tampered_ct = reloaded.clone();
    let mut ct_bytes = hex::decode(&tampered_ct.ciphertext_hex).unwrap();
    ct_bytes[0] ^= 0x01;
    tampered_ct.ciphertext_hex = hex::encode(ct_bytes);
    assert_eq!(
        tampered_ct.decrypt_keypair(password).unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Metadata / AAD tampering: address_hex modified -> KeystoreDecryptionFailed
    let mut tampered_addr = reloaded.clone();
    let mut addr_bytes = hex::decode(&tampered_addr.address_hex).unwrap();
    addr_bytes[ADDRESS_RAW_LEN - 1] ^= 0xFF;
    tampered_addr.address_hex = hex::encode(addr_bytes);
    assert_eq!(
        tampered_addr.decrypt_keypair(password).unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Metadata / AAD tampering: kdf_params modified (still above floor) -> KeystoreDecryptionFailed
    let mut tampered_kdf = reloaded.clone();
    tampered_kdf.kdf_params.t_cost += 1;
    assert_eq!(
        tampered_kdf.decrypt_keypair(password).unwrap_err(),
        CryptoError::KeystoreDecryptionFailed
    );

    // Argon2id downgrade in stored keystore below MIN_ARGON2_M_COST_KIB -> InvalidKeystore
    let mut downgraded_kdf = reloaded.clone();
    downgraded_kdf.kdf_params.m_cost_kib = MIN_ARGON2_M_COST_KIB - 1;
    assert!(matches!(
        downgraded_kdf.decrypt_keypair(password),
        Err(CryptoError::InvalidKeystore(_))
    ));
}

#[test]
fn encrypted_keystore_production_argon2id_params_roundtrip() {
    let default_params = KdfParams::default();
    assert_eq!(default_params.m_cost_kib, DEFAULT_ARGON2_M_COST_KIB);
    assert_eq!(default_params.m_cost_kib, 65_536); // 64 MiB
    assert_eq!(default_params.t_cost, DEFAULT_ARGON2_T_COST);
    assert_eq!(default_params.t_cost, 3);
    assert_eq!(default_params.p_cost, DEFAULT_ARGON2_P_COST);
    assert_eq!(default_params.p_cost, 1);

    let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x99u8; 32]).unwrap();
    let password = "production-argon2id-password";

    let ks = EncryptedKeystore::encrypt_keypair("prod-key", Network::Testnet, &kp, password)
        .expect("encrypt with production Argon2id params");
    assert_eq!(ks.kdf_params, default_params);

    let decrypted = ks
        .decrypt_keypair(password)
        .expect("decrypt with production Argon2id params");
    assert_eq!(decrypted.public_key(), kp.public_key());

    let ctx = tx_signing_context(Network::Testnet.chain_id());
    let sig = decrypted.sign(b"prod-keystore-tx", &ctx).unwrap();
    assert_eq!(
        kp.public_key().verify(b"prod-keystore-tx", &sig, &ctx),
        Ok(())
    );
}

#[test]
fn zero_secret_leakage_in_debug_representations() {
    // 1. Freshly generated BIP-39 mnemonic & HD wallet
    let (gen_wallet, gen_mnemonic) = HdWallet::generate("").unwrap();
    let gen_mn_dbg = format!("{:?}", gen_mnemonic);
    let gen_hd_dbg = format!("{:?}", gen_wallet);

    assert_eq!(gen_mn_dbg, "MnemonicPhrase(<REDACTED>)");
    assert_eq!(gen_hd_dbg, "HdWallet { master_seed: <REDACTED> }");
    assert!(gen_mn_dbg.contains("<REDACTED>"));
    assert!(gen_hd_dbg.contains("<REDACTED>"));
    assert!(!gen_mn_dbg.contains(gen_mnemonic.as_str()));
    assert!(!gen_hd_dbg.contains(gen_mnemonic.as_str()));

    // Check individual words from a fixed valid 24-word BIP-39 vector whose words
    // cannot collide with Debug struct labels ("HdWallet", "master_seed", "MnemonicPhrase")
    let fixed_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let fixed_wallet = HdWallet::from_mnemonic(fixed_phrase, "").unwrap();
    let fixed_hd_dbg = format!("{:?}", fixed_wallet);
    assert!(fixed_hd_dbg.contains("<REDACTED>"));
    for word in fixed_phrase.split_whitespace() {
        assert!(
            !fixed_hd_dbg.contains(word),
            "HdWallet Debug leaked mnemonic word '{word}'"
        );
    }

    // 2. KeyPair and SecretKey Debug redaction (independently obtain exact FIPS 204 SK bytes)
    let xi = [0xC3u8; 32];
    let keypair = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &xi).unwrap();

    #[allow(deprecated)]
    let rc_sk_bytes = RcSigningKey::<RcMlDsa87>::from_seed(&RcSeed::from(xi))
        .expanded_key()
        .to_expanded();
    let sk_slice = rc_sk_bytes.as_slice();
    assert_eq!(sk_slice.len(), ML_DSA_87_SK_LEN);

    // In FIPS 204 skEncode: bytes[0..32] = rho (public seed shared with pk),
    // bytes[32..64] = secret PRF key K, bytes[128..] = secret vectors s1, s2, t0.
    let rho_prefix_hex = hex::encode(&sk_slice[0..16]);
    let secret_k_hex = hex::encode(&sk_slice[32..48]);
    let secret_s1_hex = hex::encode(&sk_slice[128..144]);

    let kp_dbg = format!("{:?}", keypair);
    assert!(kp_dbg.contains("<REDACTED>"));
    assert!(
        !kp_dbg.contains(&secret_k_hex),
        "KeyPair Debug leaked secret key K prefix"
    );
    assert!(
        !kp_dbg.contains(&secret_s1_hex),
        "KeyPair Debug leaked secret vector s1 prefix"
    );

    let secret_key = SecretKey::from_bytes(SignatureAlgorithm::MlDsa87, sk_slice.to_vec()).unwrap();
    let sk_dbg = format!("{:?}", secret_key);
    assert!(sk_dbg.contains("<REDACTED>"));
    assert!(!sk_dbg.contains(&rho_prefix_hex));
    assert!(!sk_dbg.contains(&secret_k_hex));
    assert!(!sk_dbg.contains(&secret_s1_hex));

    // Also verify encrypted keystore serialized JSON never leaks plaintext secret key material
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "hygiene-check",
        Network::Devnet,
        &keypair,
        "hygiene-pass",
        KdfParams::fast_test_params(),
    )
    .unwrap();
    let ks_json = serde_json::to_string(&ks).unwrap();
    assert!(!ks_json.contains(&secret_k_hex));
    assert!(!ks_json.contains(&secret_s1_hex));
}
