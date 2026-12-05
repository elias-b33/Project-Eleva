use clap::{Parser, Subcommand, ValueEnum};
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, UnsignedTransaction, format_elv, parse_elv,
};
use eleva_crypto::{
    Address, EncryptedKeystore, HdWallet, KdfParams, KeyPair, Network, SignatureAlgorithm,
};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "eleva-cli",
    about = "Project Eleva (ELV) — Post-Quantum Wallet, Transaction & M2 Demo CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliNetwork {
    Devnet,
    Testnet,
}

impl From<CliNetwork> for Network {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Devnet => Network::Devnet,
            CliNetwork::Testnet => Network::Testnet,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new post-quantum ML-DSA-87 HD wallet and save an Argon2id+AES-256-GCM keystore.
    WalletNew {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        password: String,
        #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
        network: CliNetwork,
    },
    /// Display public metadata for an encrypted Eleva keystore (never decrypts or prints secrets).
    WalletInfo {
        #[arg(long)]
        keystore: PathBuf,
    },
    /// Sign and submit an ELV transfer to a persistent local node data directory.
    Transfer {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        validator_keystore: PathBuf,
        #[arg(long)]
        validator_password: String,
        #[arg(long)]
        sender_keystore: PathBuf,
        #[arg(long)]
        sender_password: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long, default_value = "")]
        memo: String,
    },
    /// Run the complete M0-M2 zero-mock demonstration:
    /// 2 PQ wallets -> transfer ELV -> verify ML-DSA-87 sig -> reject forged txs -> restart node -> verify persistence.
    DemoM2 {
        /// Optional persistent directory (uses a clean temporary directory if omitted).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::WalletNew {
            out,
            label,
            password,
            network,
        } => {
            let net: Network = network.into();
            let (hd, mnemonic) = HdWallet::generate("")?;
            let kp = hd.derive_account(0, SignatureAlgorithm::MlDsa87)?;
            let ks = EncryptedKeystore::encrypt_keypair(&label, net, &kp, &password)?;
            ks.save_to_file(&out)?;
            println!("Created Post-Quantum Wallet '{}'", ks.label);
            println!("  algorithm : {}", SignatureAlgorithm::MlDsa87.name());
            println!("  network   : {:?}", ks.network);
            println!("  address   : {}", ks.address_bech32m);
            println!("  keystore  : {}", out.display());
            println!("  kdf       : {} (m={} KiB, t={}, p={})", ks.kdf, ks.kdf_params.m_cost_kib, ks.kdf_params.t_cost, ks.kdf_params.p_cost);
            println!("  cipher    : {}", ks.cipher);
            println!("  IMPORTANT : Write down your 24-word recovery phrase offline (not saved to keystore):");
            println!("              {}", mnemonic.as_str());
            Ok(())
        }
        Command::WalletInfo { keystore } => {
            let ks = EncryptedKeystore::load_from_file(&keystore)?;
            let alg = SignatureAlgorithm::from_u8(ks.sig_alg)?;
            println!("Eleva Encrypted Keystore (v{})", ks.version);
            println!("  label     : {}", ks.label);
            println!("  network   : {:?}", ks.network);
            println!("  address   : {}", ks.address_bech32m);
            println!("  algorithm : {}", alg.name());
            println!("  kdf       : {} (m={} KiB, t={}, p={})", ks.kdf, ks.kdf_params.m_cost_kib, ks.kdf_params.t_cost, ks.kdf_params.p_cost);
            println!("  cipher    : {}", ks.cipher);
            Ok(())
        }
        Command::Transfer {
            data_dir,
            validator_keystore,
            validator_password,
            sender_keystore,
            sender_password,
            to,
            amount,
            fee,
            memo,
        } => {
            let val_ks = EncryptedKeystore::load_from_file(&validator_keystore)?;
            let val_kp = val_ks.decrypt_keypair(&validator_password)?;
            let sender_ks = EncryptedKeystore::load_from_file(&sender_keystore)?;
            let sender_kp = sender_ks.decrypt_keypair(&sender_password)?;

            let node = ElevaNode::restart(&data_dir, val_kp)?;
            let sender_addr = Address::from_public_key(sender_kp.public_key());
            let (dest_net, recipient_addr) = Address::from_bech32m(&to)?;
            if dest_net != node.network() {
                return Err(format!(
                    "recipient network {:?} does not match node network {:?}",
                    dest_net,
                    node.network()
                )
                .into());
            }

            let amount_atomic = parse_elv(&amount)?;
            let fee_atomic = parse_elv(&fee)?;
            let nonce = node.nonce(&sender_addr)?;

            let unsigned = UnsignedTransaction::new_transfer(
                node.network().chain_id(),
                sender_addr,
                recipient_addr,
                amount_atomic,
                fee_atomic,
                nonce,
                memo.into_bytes(),
                sender_kp.algorithm(),
            )?;
            let signed = unsigned.sign(&sender_kp)?;
            let tx_id = signed.tx_id()?;
            let tx_bytes = signed.encoded_size()?;
            let sealed = node.submit_transaction(signed)?;
            println!("Committed ML-DSA-87 Transfer!");
            println!("  tx_id       : {tx_id}");
            println!("  tx_size     : {tx_bytes} bytes");
            println!("  block       : #{} ({})", sealed.block.header.height, sealed.block.hash()?);
            println!("  state_root  : {}", sealed.block.header.state_root);
            println!("  sender_bal  : {}", format_elv(node.balance(&sender_addr)?));
            println!("  dest_bal    : {}", format_elv(node.balance(&recipient_addr)?));
            node.shutdown();
            Ok(())
        }
        Command::DemoM2 { data_dir } => run_demo_m2(data_dir),
    }
}

fn run_demo_m2(custom_dir: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    println!("========================================================================");
    println!("  PROJECT ELEVA (ELV) — M0-M2 POST-QUANTUM BLOCKCHAIN DEMONSTRATION");
    println!("  Signature Scheme : ML-DSA-87 (NIST FIPS 204, Security Category 5)");
    println!("  Hash Function    : SHA-384 (NIST FIPS 180-4)");
    println!("  Storage Engine   : redb (Pure-Rust Crash-Safe ACID MVCC B-Tree)");
    println!("  Experimental Devnet Notice: Testnet coins only — zero real-money value");
    println!("========================================================================\n");

    let temp_guard = if custom_dir.is_none() {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
    let root_dir = match (&custom_dir, &temp_guard) {
        (Some(p), _) => p.clone(),
        (None, Some(td)) => td.path().to_path_buf(),
        _ => unreachable!(),
    };
    let node_dir = root_dir.join("node-data");
    let wallets_dir = root_dir.join("wallets");

    let network = Network::Devnet;

    // ------------------------------------------------------------------------
    // STEP 1: Generate two independent ML-DSA-87 post-quantum wallets (+ validator & treasury)
    // ------------------------------------------------------------------------
    println!("[1/5] Generating independent post-quantum ML-DSA-87 wallets...");
    let t0 = Instant::now();
    let (alice_hd, _alice_mnemonic) = HdWallet::generate("")?;
    let alice_kp = alice_hd.derive_account(0, SignatureAlgorithm::MlDsa87)?;
    let alice_keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let (bob_hd, _bob_mnemonic) = HdWallet::generate("")?;
    let bob_kp = bob_hd.derive_account(0, SignatureAlgorithm::MlDsa87)?;
    let bob_keygen_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let treasury_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;

    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let validator_addr = Address::from_public_key(validator_kp.public_key());
    let treasury_addr = Address::from_public_key(treasury_kp.public_key());

    assert_ne!(alice_addr, bob_addr, "independent wallets must have distinct addresses");

    // Persist encrypted keystores (Argon2id + AES-256-GCM; production 64 MiB default params).
    let alice_ks_path = wallets_dir.join("alice.keystore.json");
    let bob_ks_path = wallets_dir.join("bob.keystore.json");
    let validator_ks_path = wallets_dir.join("validator.keystore.json");

    let alice_pass = "eleva-demo-alice-pass-2026!";
    let bob_pass = "eleva-demo-bob-pass-2026!";
    let val_pass = "eleva-demo-validator-pass-2026!";

    let alice_ks = EncryptedKeystore::encrypt_keypair_with_params(
        "Alice",
        network,
        &alice_kp,
        alice_pass,
        KdfParams::default(),
    )?;
    let bob_ks = EncryptedKeystore::encrypt_keypair_with_params(
        "Bob",
        network,
        &bob_kp,
        bob_pass,
        KdfParams::default(),
    )?;
    let val_ks = EncryptedKeystore::encrypt_keypair_with_params(
        "Devnet Validator",
        network,
        &validator_kp,
        val_pass,
        KdfParams::default(),
    )?;

    alice_ks.save_to_file(&alice_ks_path)?;
    bob_ks.save_to_file(&bob_ks_path)?;
    val_ks.save_to_file(&validator_ks_path)?;

    println!("  Alice address     : {}", alice_addr.to_bech32m(network)?);
    println!("  Bob address       : {}", bob_addr.to_bech32m(network)?);
    println!("  Validator address : {}", validator_addr.to_bech32m(network)?);
    println!(
        "  ML-DSA-87 sizes   : PK={} B, SK=4896 B (encrypted via Argon2id 64MiB + AES-256-GCM), Sig=4627 B",
        alice_kp.public_key().as_bytes().len()
    );
    println!(
        "  Keygen latency    : Alice={:.2} ms, Bob={:.2} ms\n",
        alice_keygen_ms, bob_keygen_ms
    );

    // ------------------------------------------------------------------------
    // STEP 2: Start single-node blockchain from deterministic genesis (100,000,000 ELV cap)
    // ------------------------------------------------------------------------
    println!("[2/5] Initializing Project Eleva Devnet node from deterministic genesis...");
    let alice_initial = 1_000_000 * BASE_UNITS_PER_ELV; // 1,000,000.00000000 ELV
    let treasury_initial = MAX_SUPPLY_ATOMIC - alice_initial; // 99,000,000.00000000 ELV

    let genesis = GenesisConfig {
        chain_id: network.chain_id(),
        timestamp_ms: current_unix_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: alice_addr,
                amount: alice_initial,
                label: "Alice Devnet Genesis Allocation".into(),
            },
            GenesisAllocation {
                address: treasury_addr,
                amount: treasury_initial,
                label: "Devnet Faucet Treasury".into(),
            },
        ],
    };

    let node = ElevaNode::start(
        NodeConfig {
            data_dir: node_dir.clone(),
            network,
            genesis,
        },
        validator_kp,
    )?;

    let st0 = node.status()?;
    println!("  Data directory    : {}", node_dir.display());
    println!("  Chain ID          : 0x{:016x} ({:?})", st0.chain_id, st0.network);
    println!("  Genesis hash      : {}", st0.genesis_hash);
    println!("  Genesis stateRoot : {}", st0.state_root);
    println!("  Genesis supply    : {} (hard cap: {})", format_elv(st0.circulating_supply), format_elv(MAX_SUPPLY_ATOMIC));
    println!("  Alice initial bal : {}", format_elv(node.balance(&alice_addr)?));
    println!("  Bob initial bal   : {}\n", format_elv(node.balance(&bob_addr)?));

    // ------------------------------------------------------------------------
    // STEP 3: Transfer ELV from Alice -> Bob, verify ML-DSA-87 signature, seal Block #1
    // ------------------------------------------------------------------------
    println!("[3/5] Signing & executing ELV transfer (Alice -> Bob)...");
    let transfer_amount = parse_elv("250.5")?; // 250.50000000 ELV
    let transfer_fee = DEFAULT_MIN_TX_FEE; // 0.00010000 ELV

    let unsigned_tx = UnsignedTransaction::new_transfer(
        network.chain_id(),
        alice_addr,
        bob_addr,
        transfer_amount,
        transfer_fee,
        0,
        b"Project Eleva M2 post-quantum transfer".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?;

    let t_sign = Instant::now();
    let signed_tx = unsigned_tx.sign(&alice_kp)?;
    let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

    let t_verify = Instant::now();
    signed_tx.verify_stateless(network.chain_id(), DEFAULT_MIN_TX_FEE)?;
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let tx_id = signed_tx.tx_id()?;
    let tx_size = signed_tx.encoded_size()?;

    let sealed_b1 = node.submit_transaction(signed_tx.clone())?;
    let block1_hash = sealed_b1.block.hash()?;
    let block1_size = sealed_b1.block.encoded_size()?;

    let expected_alice_after = alice_initial - transfer_amount - transfer_fee;
    let expected_bob_after = transfer_amount;
    let expected_val_after = transfer_fee;

    assert_eq!(node.balance(&alice_addr)?, expected_alice_after);
    assert_eq!(node.balance(&bob_addr)?, expected_bob_after);
    assert_eq!(node.balance(&validator_addr)?, expected_val_after);
    assert_eq!(node.nonce(&alice_addr)?, 1);

    println!("  ML-DSA-87 Sign    : {:.2} ms | Verify: {:.2} ms", sign_ms, verify_ms);
    println!("  Canonical Tx size : {} bytes (Block #1 size: {} bytes)", tx_size, block1_size);
    println!("  Tx ID (SHA-384)   : {tx_id}");
    println!("  Block #1 hash     : {block1_hash}");
    println!("  Block #1 stateRoot: {}", sealed_b1.block.header.state_root);
    println!("  Alice balance     : {} (nonce: {})", format_elv(node.balance(&alice_addr)?), node.nonce(&alice_addr)?);
    println!("  Bob balance       : {} (nonce: {})", format_elv(node.balance(&bob_addr)?), node.nonce(&bob_addr)?);
    println!("  Validator fees    : {}\n", format_elv(node.balance(&validator_addr)?));

    // ------------------------------------------------------------------------
    // STEP 4: Reject forged, tampered, spoofed, replayed, and cross-chain transactions
    // ------------------------------------------------------------------------
    println!("[4/5] Testing cryptographic & protocol rejection of forged transactions...");

    // 4a. Bit-flipped ML-DSA-87 signature
    let mut forged_sig_tx = UnsignedTransaction::new_transfer(
        network.chain_id(),
        alice_addr,
        bob_addr,
        parse_elv("10")?,
        DEFAULT_MIN_TX_FEE,
        1,
        b"forged sig".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&alice_kp)?;
    forged_sig_tx.signature[128] ^= 0x01;
    let err_a = node
        .submit_transaction(forged_sig_tx)
        .expect_err("bit-flipped ML-DSA-87 signature MUST be rejected");
    println!("  [REJECTED] Bit-flipped ML-DSA-87 signature  -> {err_a}");

    // 4b. Tampered amount post-signing
    let mut tampered_amt_tx = UnsignedTransaction::new_transfer(
        network.chain_id(),
        alice_addr,
        bob_addr,
        parse_elv("1")?,
        DEFAULT_MIN_TX_FEE,
        1,
        b"tampered amount".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&alice_kp)?;
    tampered_amt_tx.unsigned.amount = parse_elv("999999")?;
    let err_b = node
        .submit_transaction(tampered_amt_tx)
        .expect_err("tampered amount post-signing MUST be rejected");
    println!("  [REJECTED] Tampered amount after signing    -> {err_b}");

    // 4c. Spoofed sender (Bob signs with his own key claiming Alice as sender)
    let mut spoofed_tx = UnsignedTransaction::new_transfer(
        network.chain_id(),
        bob_addr,
        bob_addr,
        parse_elv("500")?,
        DEFAULT_MIN_TX_FEE,
        1,
        b"spoof".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&bob_kp)?;
    spoofed_tx.unsigned.sender = alice_addr;
    let err_c = node
        .submit_transaction(spoofed_tx)
        .expect_err("spoofed sender MUST be rejected");
    println!("  [REJECTED] Spoofed sender address/pubkey    -> {err_c}");

    // 4d. Same-chain replay (re-submitting already committed nonce-0 tx)
    let err_d = node
        .submit_transaction(signed_tx)
        .expect_err("replayed nonce-0 transaction MUST be rejected");
    println!("  [REJECTED] Replayed committed transaction   -> {err_d}");

    // 4e. Cross-chain replay (valid ML-DSA-87 signature built for Testnet submitted to Devnet)
    let cross_chain_tx = UnsignedTransaction::new_transfer(
        Network::Testnet.chain_id(),
        alice_addr,
        bob_addr,
        parse_elv("5")?,
        DEFAULT_MIN_TX_FEE,
        1,
        b"cross-chain replay".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&alice_kp)?;
    let err_e = node
        .submit_transaction(cross_chain_tx)
        .expect_err("cross-chain replay MUST be rejected");
    println!("  [REJECTED] Cross-chain Testnet->Devnet tx   -> {err_e}");

    // Verify zero state mutation after all 5 attacks
    let st_before_restart = node.status()?;
    assert_eq!(st_before_restart.tip_height, 1);
    assert_eq!(st_before_restart.tip_hash, block1_hash);
    assert_eq!(node.balance(&alice_addr)?, expected_alice_after);
    assert_eq!(node.balance(&bob_addr)?, expected_bob_after);
    println!("  State untouched after all 5 attacks: height={}, tip={}\n", st_before_restart.tip_height, st_before_restart.tip_hash);

    // ------------------------------------------------------------------------
    // STEP 5: Shutdown node completely & cold-restart from disk; prove balances persist
    // ------------------------------------------------------------------------
    println!("[5/5] Shutting down node and cold-restarting from persistent redb storage...");
    node.shutdown();

    // Reload encrypted validator keystore from disk and cold-restart node purely from `node_dir`
    let t_restart = Instant::now();
    let reloaded_val_ks = EncryptedKeystore::load_from_file(&validator_ks_path)?;
    let reloaded_val_kp = reloaded_val_ks.decrypt_keypair(val_pass)?;
    let restarted_node = ElevaNode::restart(&node_dir, reloaded_val_kp)?;
    let verified_meta = restarted_node.verify_integrity()?;
    let restart_ms = t_restart.elapsed().as_secs_f64() * 1000.0;

    // Also reload Alice & Bob encrypted keystores from disk to confirm key recovery
    let reloaded_alice = EncryptedKeystore::load_from_file(&alice_ks_path)?.decrypt_keypair(alice_pass)?;
    let reloaded_bob = EncryptedKeystore::load_from_file(&bob_ks_path)?.decrypt_keypair(bob_pass)?;
    assert_eq!(Address::from_public_key(reloaded_alice.public_key()), alice_addr);
    assert_eq!(Address::from_public_key(reloaded_bob.public_key()), bob_addr);

    let st_after = restarted_node.status()?;
    assert_eq!(st_after.tip_height, 1);
    assert_eq!(st_after.tip_hash, block1_hash);
    assert_eq!(st_after.state_root, sealed_b1.block.header.state_root);
    assert_eq!(st_after.circulating_supply, MAX_SUPPLY_ATOMIC);
    assert_eq!(restarted_node.balance(&alice_addr)?, expected_alice_after);
    assert_eq!(restarted_node.balance(&bob_addr)?, expected_bob_after);
    assert_eq!(restarted_node.balance(&validator_addr)?, expected_val_after);
    assert_eq!(restarted_node.balance(&treasury_addr)?, treasury_initial);
    assert_eq!(restarted_node.nonce(&alice_addr)?, 1);
    assert_eq!(restarted_node.nonce(&bob_addr)?, 0);

    let (persisted_tx, tx_loc) = restarted_node
        .transaction(&tx_id)?
        .expect("committed tx must persist in tx index");
    assert_eq!(persisted_tx.encode_canonical()?.len(), tx_size);
    assert_eq!(tx_loc.block_height, 1);
    assert_eq!(restarted_node.account_tx_ids(&alice_addr)?, vec![tx_id]);
    assert_eq!(restarted_node.account_tx_ids(&bob_addr)?, vec![tx_id]);

    println!("  Cold restart + full integrity audit : PASSED ({:.2} ms incl. Argon2id unlock)", restart_ms);
    println!("  Verified tip height                 : {}", verified_meta.tip_height);
    println!("  Verified tip hash                   : {}", verified_meta.tip_hash);
    println!("  Verified state_root                 : {}", st_after.state_root);
    println!("  Persisted Alice balance             : {} (nonce: {})", format_elv(restarted_node.balance(&alice_addr)?), restarted_node.nonce(&alice_addr)?);
    println!("  Persisted Bob balance               : {} (nonce: {})", format_elv(restarted_node.balance(&bob_addr)?), restarted_node.nonce(&bob_addr)?);
    println!("  Persisted Validator balance         : {}", format_elv(restarted_node.balance(&validator_addr)?));
    println!("  Persisted Supply Conservation       : {} == {} (EXACT)", format_elv(st_after.circulating_supply), format_elv(MAX_SUPPLY_ATOMIC));
    println!("\n========================================================================");
    println!("  M0-M2 DEMONSTRATION SUCCEEDED — ALL CRYPTOGRAPHIC & PERSISTENCE CHECKS PASSED");
    println!("========================================================================");

    restarted_node.shutdown();
    Ok(())
}
