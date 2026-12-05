//! Regression tests for keystore/address hardening: KDF ceiling, atomic owner-only keystore
//! writes, network-checked address parsing, and cached-key signing.

use eleva_crypto::{
    Address, CryptoError, EncryptedKeystore, KdfParams, KeyPair, MAX_ARGON2_M_COST_KIB,
    MAX_ARGON2_P_COST, MAX_ARGON2_T_COST, Network, SignatureAlgorithm, write_private_file_atomic,
};
use std::time::Instant;

#[test]
fn kdf_params_above_ceiling_are_rejected() {
    let ok = KdfParams {
        m_cost_kib: MAX_ARGON2_M_COST_KIB,
        t_cost: MAX_ARGON2_T_COST,
        p_cost: MAX_ARGON2_P_COST,
    };
    assert!(ok.validate().is_ok());
    for bad in [
        KdfParams {
            m_cost_kib: MAX_ARGON2_M_COST_KIB + 1,
            ..KdfParams::default()
        },
        KdfParams {
            t_cost: MAX_ARGON2_T_COST + 1,
            ..KdfParams::default()
        },
        KdfParams {
            p_cost: MAX_ARGON2_P_COST + 1,
            ..KdfParams::default()
        },
        KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: u32::MAX,
            p_cost: 1,
        },
    ] {
        assert!(matches!(
            bad.validate(),
            Err(CryptoError::InvalidKeystore(_))
        ));
    }
}

#[test]
fn crafted_keystore_with_huge_kdf_cost_fails_fast_without_allocating() {
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let mut ks = EncryptedKeystore::encrypt_keypair_with_params(
        "t",
        Network::Devnet,
        &kp,
        "pw",
        KdfParams::fast_test_params(),
    )
    .unwrap();
    // 4 TiB of memory and 4 billion passes, as an attacker-supplied file could request.
    ks.kdf_params = KdfParams {
        m_cost_kib: u32::MAX,
        t_cost: u32::MAX,
        p_cost: 1,
    };
    let started = Instant::now();
    let err = ks.decrypt_keypair("pw").unwrap_err();
    assert!(matches!(err, CryptoError::InvalidKeystore(_)), "{err:?}");
    assert!(started.elapsed().as_secs() < 2);
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn keystore_is_written_atomically_with_owner_only_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("wallet.json");
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "t",
        Network::Devnet,
        &kp,
        "pw",
        KdfParams::fast_test_params(),
    )
    .unwrap();
    ks.save_to_file(&path).unwrap();
    #[cfg(unix)]
    assert_eq!(mode_of(&path), 0o600);

    // Overwriting replaces the file in one rename and keeps 0600, even if the old file was
    // world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    ks.save_to_file(&path).unwrap();
    #[cfg(unix)]
    assert_eq!(mode_of(&path), 0o600);

    let loaded = EncryptedKeystore::load_from_file(&path).unwrap();
    let back = loaded.decrypt_keypair("pw").unwrap();
    assert_eq!(back.public_key(), kp.public_key());

    // No temp files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers.len(), 1, "{leftovers:?}");
}

#[test]
fn failed_atomic_write_leaves_existing_file_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    write_private_file_atomic(&path, b"original").unwrap();
    // Renaming a file onto an existing non-empty directory fails: the original must survive.
    let target_dir = dir.path().join("occupied");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::write(target_dir.join("x"), b"x").unwrap();
    assert!(write_private_file_atomic(&target_dir, b"new").is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");
}

#[test]
fn network_checked_address_parsing() {
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let addr = Address::from_public_key(kp.public_key());
    let devnet = addr.to_bech32m(Network::Devnet).unwrap();
    let testnet = addr.to_bech32m(Network::Testnet).unwrap();

    assert_eq!(
        Address::from_bech32m_for(&devnet, Network::Devnet).unwrap(),
        addr
    );
    assert_eq!(
        Address::from_bech32m_for(&format!("  {testnet}\n"), Network::Testnet).unwrap(),
        addr
    );
    assert!(matches!(
        Address::from_bech32m_for(&testnet, Network::Devnet),
        Err(CryptoError::InvalidAddress(_))
    ));
    // Hex (including the zero sentinel) is never accepted by the user-facing parser.
    assert!(Address::from_bech32m_for(&addr.to_hex(), Network::Devnet).is_err());
    assert!(Address::from_bech32m_for(&"00".repeat(34), Network::Devnet).is_err());
}

#[test]
fn cached_key_signing_matches_reloaded_key() {
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "t",
        Network::Devnet,
        &kp,
        "pw",
        KdfParams::fast_test_params(),
    )
    .unwrap();
    let reloaded = ks.decrypt_keypair("pw").unwrap();
    let a = kp.sign_deterministic(b"msg", b"ctx").unwrap();
    let b = reloaded.sign_deterministic(b"msg", b"ctx").unwrap();
    assert_eq!(a, b);
    assert!(kp.public_key().verify(b"msg", &a, b"ctx").is_ok());
    let hedged = reloaded.sign(b"msg", b"ctx").unwrap();
    assert!(kp.public_key().verify(b"msg", &hedged, b"ctx").is_ok());
}
