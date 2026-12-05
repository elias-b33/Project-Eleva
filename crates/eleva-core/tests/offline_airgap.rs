use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, CoreError, DEFAULT_MIN_TX_FEE, Encoder, GenesisAllocation,
    GenesisConfig, MAX_SUPPLY_ATOMIC, SIGNED_TX_FORMAT, SignedBroadcastPackage, UNSIGNED_TX_FORMAT,
    UNSIGNED_VAULT_FORMAT, UnsignedSigningPackage, UnsignedTransaction, UnsignedVaultAirGapPackage,
    UnsignedVaultWithdrawal, VAULT_PARTIAL_SIG_FORMAT, VaultPartialSignature, VaultSignerRole,
    WATCH_ONLY_FORMAT, WatchOnlyAccount, combine_vault_offline_signatures, format_elv, parse_elv,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm, tagged_hash};

fn forge_unsigned_tx_checksum(pkg: &UnsignedSigningPackage) -> String {
    let net_label = match pkg.network {
        Network::Devnet => "Devnet",
        Network::Testnet => "Testnet",
        Network::MainnetReserved => "MainnetReserved",
    };
    let fields: &[&[u8]] = &[
        pkg.format.as_bytes(),
        net_label.as_bytes(),
        &pkg.chain_id.to_le_bytes(),
        pkg.sender_bech32m.as_bytes(),
        pkg.recipient_bech32m.as_bytes(),
        &pkg.amount_atomic.to_le_bytes(),
        pkg.amount_elv.as_bytes(),
        &pkg.fee_atomic.to_le_bytes(),
        pkg.fee_elv.as_bytes(),
        &pkg.nonce.to_le_bytes(),
        pkg.memo_utf8_lossy.as_bytes(),
        &[pkg.algorithm.to_u8()],
        pkg.unsigned_ecbe_hex.as_bytes(),
        pkg.signing_digest_sha384.as_bytes(),
        pkg.sas_fingerprint.as_bytes(),
    ];
    let mut enc = Encoder::with_capacity(512);
    for f in fields {
        enc.write_bytes(f).expect("encode field");
    }
    tagged_hash("OFFLINE_TX_ENVELOPE", enc.as_bytes()).to_hex()
}

fn forge_watch_only_checksum(acct: &WatchOnlyAccount) -> String {
    let net_label = match acct.network {
        Network::Devnet => "Devnet",
        Network::Testnet => "Testnet",
        Network::MainnetReserved => "MainnetReserved",
    };
    let fields: &[&[u8]] = &[
        acct.format.as_bytes(),
        net_label.as_bytes(),
        &acct.network.chain_id().to_le_bytes(),
        acct.address_bech32m.as_bytes(),
        &[acct.algorithm.to_u8()],
        acct.public_key_hex.as_bytes(),
        acct.label.as_bytes(),
    ];
    let mut enc = Encoder::with_capacity(512);
    for f in fields {
        enc.write_bytes(f).expect("encode field");
    }
    tagged_hash("OFFLINE_WATCH_ONLY", enc.as_bytes()).to_hex()
}

#[test]
fn watch_only_account_export_verify_and_tamper_rejection() {
    let mldsa_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("ml-dsa-87 keygen");
    let slh_kp = KeyPair::generate(SignatureAlgorithm::SlhDsaSha2_256s).expect("slh-dsa keygen");
    let other_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("other keygen");

    let watch_ml =
        WatchOnlyAccount::from_public_key(mldsa_kp.public_key(), Network::Devnet, "Cold Vault #1")
            .expect("export ml-dsa watch-only");
    assert_eq!(watch_ml.format, WATCH_ONLY_FORMAT);
    assert_eq!(watch_ml.algorithm, SignatureAlgorithm::MlDsa87);
    assert!(watch_ml.address_bech32m.starts_with("delv1"));

    // JSON roundtrip must strictly contain only the 7 public watch-only fields (zero secret material).
    let json = watch_ml.to_json_pretty().expect("json");
    let raw_val: serde_json::Value = serde_json::from_str(&json).expect("json value");
    let obj = raw_val.as_object().expect("json object");
    assert_eq!(obj.len(), 7);
    assert!(!json.contains("secret"));
    assert!(!json.contains("private"));
    assert!(!json.contains("mnemonic"));
    assert_eq!(watch_ml.public_key_hex.len(), eleva_crypto::ML_DSA_87_PK_LEN * 2);

    let parsed: WatchOnlyAccount = serde_json::from_str(&json).expect("deserialize");
    let (addr, pk) = parsed.verify().expect("verify watch-only");
    assert_eq!(addr, Address::from_public_key(mldsa_kp.public_key()));
    assert_eq!(pk.as_bytes(), mldsa_kp.public_key().as_bytes());

    // SLH-DSA watch-only export also roundtrips cleanly on Testnet.
    let watch_slh = WatchOnlyAccount::from_public_key(
        slh_kp.public_key(),
        Network::Testnet,
        "SLH-DSA Cold Device",
    )
    .expect("export slh watch-only");
    assert!(watch_slh.address_bech32m.starts_with("telv1"));
    let (slh_addr, slh_pk) = watch_slh.verify().expect("verify slh watch-only");
    assert_eq!(slh_addr, Address::from_public_key(slh_kp.public_key()));
    assert_eq!(slh_pk.algorithm(), SignatureAlgorithm::SlhDsaSha2_256s);

    // Tamper 1: mutate label without recomputing checksum.
    let mut bad_label = watch_ml.clone();
    bad_label.label = "Evil Label".into();
    assert!(bad_label.verify().is_err());

    // Tamper 2: mutate format tag.
    let mut bad_fmt = watch_ml.clone();
    bad_fmt.format = "ELEVA-WATCH-ONLY-v99".into();
    assert!(bad_fmt.verify().is_err());

    // Tamper 3: swap address to another keypair AND forge a valid SHA-384 envelope checksum.
    // Must STILL be rejected because re-derived address from public_key_hex disagrees.
    let mut swapped_addr = watch_ml.clone();
    swapped_addr.address_bech32m = Address::from_public_key(other_kp.public_key())
        .to_bech32m(Network::Devnet)
        .expect("other bech32m");
    swapped_addr.checksum_sha384 = forge_watch_only_checksum(&swapped_addr);
    assert!(swapped_addr.verify().is_err());

    // Tamper 4: flip network with forged checksum -> Bech32m HRP mismatch must fail.
    let mut swapped_net = watch_ml.clone();
    swapped_net.network = Network::Testnet;
    swapped_net.checksum_sha384 = forge_watch_only_checksum(&swapped_net);
    assert!(swapped_net.verify().is_err());
}

#[test]
fn airgap_prepare_offline_sign_verify_and_apply_to_world_state() {
    let net = Network::Devnet;
    let chain_id = net.chain_id();

    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice keygen");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob keygen");
    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("proposer keygen");
    let impostor_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("impostor keygen");

    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let proposer_addr = Address::from_public_key(proposer_kp.public_key());

    // Step 1: Export watch-only account from cold device to online hot coordinator.
    let alice_watch =
        WatchOnlyAccount::from_public_key(alice_kp.public_key(), net, "Alice Cold").expect("watch");
    let (verified_alice_addr, verified_alice_pk) = alice_watch.verify().expect("verify watch");

    // Initialize real genesis WorldState with 100,000,000 ELV hard cap.
    let alice_initial = 500_000 * BASE_UNITS_PER_ELV;
    let treasury_initial = MAX_SUPPLY_ATOMIC - alice_initial;
    let genesis = GenesisConfig {
        chain_id,
        timestamp_ms: 1_760_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: verified_alice_addr,
                amount: alice_initial,
                label: "Alice Cold Storage".into(),
            },
            GenesisAllocation {
                address: proposer_addr,
                amount: treasury_initial,
                label: "Treasury".into(),
            },
        ],
    };
    let (_gen_block, mut state) = genesis.build_genesis().expect("build genesis");

    // Step 2: Online watch-only host prepares UnsignedSigningPackage (zero private keys!).
    let amount = parse_elv("1234.5678").expect("parse amount");
    let fee = DEFAULT_MIN_TX_FEE;
    let unsigned_tx = UnsignedTransaction::new_transfer(
        chain_id,
        verified_alice_addr,
        bob_addr,
        amount,
        fee,
        state.nonce(&verified_alice_addr),
        b"Air-gapped treasury disbursement #1".to_vec(),
        verified_alice_pk.algorithm(),
    )
    .expect("unsigned tx");

    // Wrong network chain_id must be rejected at package construction.
    assert!(matches!(
        UnsignedSigningPackage::from_unsigned_tx(&unsigned_tx, Network::Testnet),
        Err(CoreError::ChainIdMismatch { .. })
    ));

    let unsigned_pkg =
        UnsignedSigningPackage::from_unsigned_tx(&unsigned_tx, net).expect("unsigned pkg");
    assert_eq!(unsigned_pkg.format, UNSIGNED_TX_FORMAT);
    assert_eq!(unsigned_pkg.amount_elv, format_elv(amount));
    assert_eq!(unsigned_pkg.fee_elv, format_elv(fee));
    assert_eq!(unsigned_pkg.sas_fingerprint.len(), 9);
    assert_eq!(unsigned_pkg.sas_fingerprint.as_bytes()[4], b'-');
    assert_eq!(
        unsigned_pkg.sas_fingerprint,
        format!(
            "{}-{}",
            unsigned_pkg.signing_digest_sha384[..4].to_ascii_uppercase(),
            unsigned_pkg.signing_digest_sha384[4..8].to_ascii_uppercase()
        )
    );

    // Serialize over USB/QR air-gap boundary.
    let unsigned_json = unsigned_pkg.to_json_pretty().expect("unsigned json");
    let cold_received_pkg: UnsignedSigningPackage =
        serde_json::from_str(&unsigned_json).expect("cold parse");

    // Step 3: Offline cold signer rejects wrong keypair and signs with real ML-DSA-87 keypair.
    assert!(matches!(
        SignedBroadcastPackage::sign_offline(&cold_received_pkg, &impostor_kp),
        Err(CoreError::SenderAddressMismatch)
    ));

    let signed_pkg =
        SignedBroadcastPackage::sign_offline(&cold_received_pkg, &alice_kp).expect("sign offline");
    assert_eq!(signed_pkg.format, SIGNED_TX_FORMAT);
    assert_eq!(signed_pkg.sas_fingerprint, unsigned_pkg.sas_fingerprint);
    assert_eq!(
        signed_pkg.source_signing_digest_sha384,
        unsigned_pkg.signing_digest_sha384
    );

    // Step 4: Online hot host verifies signed package against original unsigned package & executes on WorldState.
    let signed_json = signed_pkg.to_json_pretty().expect("signed json");
    let hot_received_signed: SignedBroadcastPackage =
        serde_json::from_str(&signed_json).expect("hot parse");
    let tx = hot_received_signed
        .verify_and_extract(Some(&unsigned_pkg))
        .expect("verify signed pkg");
    assert_eq!(tx.tx_id().expect("tx_id").to_hex(), signed_pkg.tx_id);

    let paid_fee = state
        .apply_transaction(&tx, chain_id, DEFAULT_MIN_TX_FEE)
        .expect("apply signed air-gap tx to WorldState");
    state
        .credit_proposer_fees(proposer_addr, paid_fee)
        .expect("credit proposer fee");

    assert_eq!(state.balance(&alice_addr), alice_initial - amount - fee);
    assert_eq!(state.balance(&bob_addr), amount);
    assert_eq!(state.balance(&proposer_addr), treasury_initial + fee);
    assert_eq!(state.nonce(&alice_addr), 1);
    state
        .verify_supply_invariant()
        .expect("exact 100M ELV supply invariant must hold");
}

#[test]
fn airgap_rejects_compromised_hot_host_display_deception_and_package_swap() {
    let net = Network::Devnet;
    let chain_id = net.chain_id();

    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob");
    let attacker_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("attacker");

    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let attacker_addr = Address::from_public_key(attacker_kp.public_key());

    // Legitimate unsigned tx: 1 ELV to Bob.
    let honest_tx = UnsignedTransaction::new_transfer(
        chain_id,
        alice_addr,
        bob_addr,
        parse_elv("1").expect("1 elv"),
        DEFAULT_MIN_TX_FEE,
        0,
        b"Pay Bob 1 ELV".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("honest tx");
    let honest_pkg = UnsignedSigningPackage::from_unsigned_tx(&honest_tx, net).expect("honest pkg");

    // Malicious unsigned tx: 50,000 ELV to Attacker.
    let evil_tx = UnsignedTransaction::new_transfer(
        chain_id,
        alice_addr,
        attacker_addr,
        parse_elv("50000").expect("50000 elv"),
        DEFAULT_MIN_TX_FEE,
        0,
        b"Drain wallet".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .expect("evil tx");
    let evil_pkg = UnsignedSigningPackage::from_unsigned_tx(&evil_tx, net).expect("evil pkg");

    // Attack 1: Naive display field tampering (without recomputing envelope checksum).
    let mut naive_tamper = honest_pkg.clone();
    naive_tamper.amount_elv = "0.01000000 ELV".into();
    assert!(naive_tamper.verify_and_extract().is_err());
    assert!(SignedBroadcastPackage::sign_offline(&naive_tamper, &alice_kp).is_err());

    // Attack 2: Compromised online host embeds evil_tx ECBE bytes (50,000 ELV -> Attacker)
    // while keeping honest display fields (1 ELV -> Bob) AND forging a valid SHA-384 envelope checksum!
    let mut forged_deception = honest_pkg.clone();
    forged_deception.unsigned_ecbe_hex = evil_pkg.unsigned_ecbe_hex.clone();
    forged_deception.signing_digest_sha384 = evil_pkg.signing_digest_sha384.clone();
    forged_deception.sas_fingerprint = evil_pkg.sas_fingerprint.clone();
    forged_deception.envelope_checksum_sha384 = forge_unsigned_tx_checksum(&forged_deception);

    let err = forged_deception
        .verify_and_extract()
        .expect_err("forged display deception MUST be rejected");
    assert!(
        err.to_string().contains("display deception"),
        "expected anti-deception error, got: {err}"
    );
    assert!(SignedBroadcastPackage::sign_offline(&forged_deception, &alice_kp).is_err());

    // Attack 3: Mutated amount_elv only (matching amount_atomic & ECBE, forged checksum).
    let mut forged_amount_str = honest_pkg.clone();
    forged_amount_str.amount_elv = "0.00000001 ELV".into();
    forged_amount_str.envelope_checksum_sha384 = forge_unsigned_tx_checksum(&forged_amount_str);
    assert!(forged_amount_str.verify_and_extract().is_err());

    // Attack 4: Mutated recipient_bech32m only with forged checksum.
    let mut forged_recipient = honest_pkg.clone();
    forged_recipient.recipient_bech32m = attacker_addr.to_bech32m(net).expect("bech32m");
    forged_recipient.envelope_checksum_sha384 = forge_unsigned_tx_checksum(&forged_recipient);
    assert!(forged_recipient.verify_and_extract().is_err());

    // Attack 5: Package swap — attacker returns a valid signed package for evil_tx
    // when the online coordinator expected the signature for honest_pkg.
    let signed_evil = SignedBroadcastPackage::sign_offline(&evil_pkg, &alice_kp).expect("sign evil");
    // Standalone verification passes (it is a cryptographically valid signed tx),
    assert!(signed_evil.verify_and_extract(None).is_ok());
    // Cross-checked verification against honest_pkg MUST fail with package swap error!
    let swap_err = signed_evil
        .verify_and_extract(Some(&honest_pkg))
        .expect_err("swapped signed package MUST be rejected against expected unsigned pkg");
    assert!(
        swap_err.to_string().contains("package swap"),
        "expected package swap error, got: {swap_err}"
    );

    // Attack 6: Bit-flipped ML-DSA-87 signature byte inside signed_ecbe_hex.
    let signed_honest =
        SignedBroadcastPackage::sign_offline(&honest_pkg, &alice_kp).expect("sign honest");
    let mut corrupted = signed_honest.clone();
    let mut raw = hex::decode(&corrupted.signed_ecbe_hex).expect("decode signed hex");
    let last = raw.len() - 17;
    raw[last] ^= 0x01;
    corrupted.signed_ecbe_hex = hex::encode(raw);
    assert!(corrupted.verify_and_extract(Some(&honest_pkg)).is_err());
}

#[test]
fn dual_device_airgap_hybrid_quantum_vault_mldsa_plus_slhdsa_cosigning() {
    let net = Network::Devnet;
    let chain_id = net.chain_id();

    // Independent air-gapped devices:
    // Cold Device #1 holds ONLY ML-DSA-87 (FIPS 204, lattice).
    // Cold Device #2 holds ONLY SLH-DSA-SHA2-256s (FIPS 205, stateless hash-based).
    let cold_device_mldsa = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("mldsa");
    let cold_device_slhdsa = KeyPair::generate(SignatureAlgorithm::SlhDsaSha2_256s).expect("slhdsa");
    let stranger_mldsa = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("stranger mldsa");
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("recipient");
    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("proposer");

    let primary_addr = Address::from_public_key(cold_device_mldsa.public_key());
    let secondary_addr = Address::from_public_key(cold_device_slhdsa.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());
    let proposer_addr = Address::from_public_key(proposer_kp.public_key());

    let funder_initial = 2_000_000 * BASE_UNITS_PER_ELV;
    let treasury_initial = MAX_SUPPLY_ATOMIC - funder_initial;
    let genesis = GenesisConfig {
        chain_id,
        timestamp_ms: 1_760_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: primary_addr,
                amount: funder_initial,
                label: "Vault Funder".into(),
            },
            GenesisAllocation {
                address: proposer_addr,
                amount: treasury_initial,
                label: "Treasury".into(),
            },
        ],
    };
    let (_gen, mut state) = genesis.build_genesis().expect("genesis");

    let vault_deposit = 1_000_000 * BASE_UNITS_PER_ELV;
    let unlock_height = 5;
    let vault_id = state
        .create_hybrid_vault(
            primary_addr,
            primary_addr,
            secondary_addr,
            vault_deposit,
            unlock_height,
            1,
        )
        .expect("create hybrid vault");
    let vault = state.hybrid_vaults[&vault_id].clone();

    // Online watch-only coordinator builds the unsigned vault air-gap withdrawal package.
    let withdraw_amount = 250_000 * BASE_UNITS_PER_ELV;
    let withdraw_fee = DEFAULT_MIN_TX_FEE;
    let unsigned_w = UnsignedVaultWithdrawal::new(
        chain_id,
        vault_id,
        recipient_addr,
        withdraw_amount,
        withdraw_fee,
        0,
        b"Dual-device PQ vault release".to_vec(),
    )
    .expect("unsigned withdrawal");

    let vault_pkg =
        UnsignedVaultAirGapPackage::from_unsigned_withdrawal(&unsigned_w, &vault, net)
            .expect("vault air-gap pkg");
    assert_eq!(vault_pkg.format, UNSIGNED_VAULT_FORMAT);
    assert_eq!(vault_pkg.primary_alg, SignatureAlgorithm::MlDsa87);
    assert_eq!(vault_pkg.secondary_alg, SignatureAlgorithm::SlhDsaSha2_256s);
    assert_eq!(vault_pkg.sas_fingerprint.len(), 9);

    let vault_pkg_json = vault_pkg.to_json_pretty().expect("vault pkg json");
    let device1_pkg: UnsignedVaultAirGapPackage =
        serde_json::from_str(&vault_pkg_json).expect("device1 parse");
    let device2_pkg: UnsignedVaultAirGapPackage =
        serde_json::from_str(&vault_pkg_json).expect("device2 parse");

    // Negative checks: wrong key / wrong algorithm / wrong role must fail closed.
    assert!(matches!(
        VaultPartialSignature::sign_primary_offline(&device1_pkg, &cold_device_slhdsa),
        Err(CoreError::InvalidVaultAlgorithm { role: "primary", .. })
    ));
    assert!(matches!(
        VaultPartialSignature::sign_secondary_offline(&device2_pkg, &cold_device_mldsa),
        Err(CoreError::InvalidVaultAlgorithm { role: "secondary", .. })
    ));
    assert!(matches!(
        VaultPartialSignature::sign_primary_offline(&device1_pkg, &stranger_mldsa),
        Err(CoreError::VaultPrimaryAddressMismatch)
    ));

    // Cold Device #1 signs offline with ML-DSA-87.
    let primary_partial =
        VaultPartialSignature::sign_primary_offline(&device1_pkg, &cold_device_mldsa)
            .expect("primary partial sig");
    assert_eq!(primary_partial.format, VAULT_PARTIAL_SIG_FORMAT);
    assert_eq!(primary_partial.role, VaultSignerRole::PrimaryMlDsa87);
    assert_eq!(primary_partial.sas_fingerprint, vault_pkg.sas_fingerprint);

    // Cold Device #2 signs offline with SLH-DSA-SHA2-256s.
    let secondary_partial =
        VaultPartialSignature::sign_secondary_offline(&device2_pkg, &cold_device_slhdsa)
            .expect("secondary partial sig");
    assert_eq!(secondary_partial.format, VAULT_PARTIAL_SIG_FORMAT);
    assert_eq!(secondary_partial.role, VaultSignerRole::SecondarySlhDsa);
    assert_eq!(secondary_partial.sas_fingerprint, vault_pkg.sas_fingerprint);

    // Roundtrip both partial signatures through JSON as transferred from two independent air-gapped devices.
    let primary_parsed: VaultPartialSignature =
        serde_json::from_str(&primary_partial.to_json_pretty().expect("p json"))
            .expect("parse primary");
    let secondary_parsed: VaultPartialSignature =
        serde_json::from_str(&secondary_partial.to_json_pretty().expect("s json"))
            .expect("parse secondary");

    // Reversed role order must fail.
    assert!(combine_vault_offline_signatures(&vault_pkg, &secondary_parsed, &primary_parsed).is_err());

    // Tampered secondary partial signature must fail.
    let mut bad_secondary = secondary_parsed.clone();
    let mut bad_sig_bytes = hex::decode(&bad_secondary.signature_hex).expect("sig hex");
    bad_sig_bytes[42] ^= 0xFF;
    bad_secondary.signature_hex = hex::encode(bad_sig_bytes);
    assert!(combine_vault_offline_signatures(&vault_pkg, &primary_parsed, &bad_secondary).is_err());

    // Combine valid independent ML-DSA-87 + SLH-DSA-SHA2-256s partial signatures.
    let withdrawal =
        combine_vault_offline_signatures(&vault_pkg, &primary_parsed, &secondary_parsed)
            .expect("combine dual PQ offline signatures");

    // Canonical ECBE wire encoding roundtrip.
    let wire_bytes = withdrawal.encode_canonical().expect("encode withdrawal");
    let decoded_withdrawal =
        eleva_core::HybridVaultWithdrawal::decode_canonical(&wire_bytes).expect("decode withdrawal");
    assert_eq!(decoded_withdrawal, withdrawal);

    // Execute real withdrawal on WorldState once timelock is reached (height 5).
    assert!(matches!(
        state.execute_hybrid_vault_withdrawal(
            &decoded_withdrawal,
            4,
            chain_id,
            DEFAULT_MIN_TX_FEE,
            proposer_addr
        ),
        Err(CoreError::VaultTimelocked { .. })
    ));

    state
        .execute_hybrid_vault_withdrawal(
            &decoded_withdrawal,
            unlock_height,
            chain_id,
            DEFAULT_MIN_TX_FEE,
            proposer_addr,
        )
        .expect("execute dual-signed offline withdrawal on WorldState");

    let updated_vault = &state.hybrid_vaults[&vault_id];
    assert_eq!(
        updated_vault.balance,
        vault_deposit - withdraw_amount - withdraw_fee
    );
    assert_eq!(updated_vault.nonce, 1);
    assert_eq!(state.balance(&recipient_addr), withdraw_amount);
    assert_eq!(state.balance(&proposer_addr), treasury_initial + withdraw_fee);
    state
        .verify_supply_invariant()
        .expect("exact 100M ELV supply conservation after dual-device vault withdrawal");
}
