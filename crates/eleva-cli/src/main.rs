use clap::{Parser, Subcommand, ValueEnum};
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    HybridVaultWithdrawal, MAX_SUPPLY_ATOMIC, UnsignedTransaction, UnsignedVaultWithdrawal,
    VestingSchedule, format_elv, parse_elv,
};
use eleva_crypto::{
    Address, EncryptedKeystore, HdWallet, KdfParams, KeyPair, Network, SignatureAlgorithm,
};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};
use secrets::PasswordSource;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

mod secrets;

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
    ///
    /// The keystore password is read from --password-file, --password-env or an interactive
    /// prompt (--password still works but exposes the password in the process list). The
    /// 24-word recovery phrase is only printed with --show-mnemonic.
    WalletNew {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        label: String,
        /// Read the keystore password from this file (first line; keep it chmod 600).
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Read the keystore password from this environment variable.
        #[arg(long)]
        password_env: Option<String>,
        /// INSECURE: password as a literal argument (visible to other local users).
        #[arg(long)]
        password: Option<String>,
        #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
        network: CliNetwork,
        /// Print the 24-word recovery phrase once on stdout. Without it the phrase is never
        /// shown and the encrypted keystore is the only copy of the key.
        #[arg(long)]
        show_mnemonic: bool,
        /// Overwrite an existing file at --out.
        #[arg(long)]
        force: bool,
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
        /// Read the validator keystore password from this file.
        #[arg(long)]
        validator_password_file: Option<PathBuf>,
        /// Read the validator keystore password from this environment variable.
        #[arg(long)]
        validator_password_env: Option<String>,
        /// INSECURE: validator password as a literal argument.
        #[arg(long)]
        validator_password: Option<String>,
        #[arg(long)]
        sender_keystore: PathBuf,
        /// Read the sender keystore password from this file.
        #[arg(long)]
        sender_password_file: Option<PathBuf>,
        /// Read the sender keystore password from this environment variable.
        #[arg(long)]
        sender_password_env: Option<String>,
        /// INSECURE: sender password as a literal argument.
        #[arg(long)]
        sender_password: Option<String>,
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
    /// Run a live post-quantum security showcase of Protocol-Enforced Anti-Rugpull Vesting Locks
    /// and Native Hybrid Quantum Vaults (dual ML-DSA-87 + SLH-DSA-SHA2-256s signatures).
    DemoVault,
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
            password_file,
            password_env,
            password,
            network,
            show_mnemonic,
            force,
        } => {
            if out.exists() && !force {
                return Err(format!(
                    "'{}' already exists; refusing to overwrite a keystore (use --force)",
                    out.display()
                )
                .into());
            }
            let password = PasswordSource {
                flag: "--password",
                literal: password,
                file: password_file,
                env: password_env,
            }
            .resolve("New keystore password: ", true)?;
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
            if show_mnemonic {
                eprintln!(
                    "WARNING: the recovery phrase below controls this wallet. Anyone who sees it \
                     (screen, terminal scrollback, logs, screen sharing) can take the funds. \
                     Write it down offline, then clear your terminal."
                );
                println!("  recovery  : {}", mnemonic.as_str());
            } else {
                println!(
                    "  recovery  : not displayed (re-create with --show-mnemonic to print it once); \
                     the encrypted keystore file is the only copy of this key"
                );
            }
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
            validator_password_file,
            validator_password_env,
            validator_password,
            sender_keystore,
            sender_password_file,
            sender_password_env,
            sender_password,
            to,
            amount,
            fee,
            memo,
        } => {
            let validator_password = PasswordSource {
                flag: "--validator-password",
                literal: validator_password,
                file: validator_password_file,
                env: validator_password_env,
            }
            .resolve("Validator keystore password: ", false)?;
            let sender_password = PasswordSource {
                flag: "--sender-password",
                literal: sender_password,
                file: sender_password_file,
                env: sender_password_env,
            }
            .resolve("Sender keystore password: ", false)?;
            let val_ks = EncryptedKeystore::load_from_file(&validator_keystore)?;
            let val_kp = val_ks.decrypt_keypair(&validator_password)?;
            let sender_ks = EncryptedKeystore::load_from_file(&sender_keystore)?;
            let sender_kp = sender_ks.decrypt_keypair(&sender_password)?;

            let node = ElevaNode::restart(&data_dir, val_kp)?;
            let sender_addr = Address::from_public_key(sender_kp.public_key());
            let recipient_addr = Address::from_bech32m_for(&to, node.network())?;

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
        Command::DemoVault => run_demo_vault(),
    }
}

fn run_demo_vault() -> Result<(), Box<dyn std::error::Error>> {
    println!("========================================================================");
    println!("  PROJECT ELEVA (ELV) — ANTI-RUGPULL VESTING & HYBRID QUANTUM VAULT DEMO");
    println!("  Primary Vault Key   : ML-DSA-87 (NIST FIPS 204, Lattice / 4,627 B sig)");
    println!("  Secondary Vault Key : SLH-DSA-SHA2-256s (NIST FIPS 205, Hash / 29,792 B sig)");
    println!("========================================================================\n");

    let net = Network::Devnet;
    let chain_id = net.chain_id();

    let founder_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let vault_mldsa = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let vault_slhdsa = KeyPair::generate(SignatureAlgorithm::SlhDsaSha2_256s)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;

    let founder_addr = Address::from_public_key(founder_kp.public_key());
    let primary_addr = Address::from_public_key(vault_mldsa.public_key());
    let secondary_addr = Address::from_public_key(vault_slhdsa.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());
    let proposer_addr = Address::from_public_key(proposer_kp.public_key());

    let founder_alloc = 20_000_000 * BASE_UNITS_PER_ELV;
    let vault_owner_alloc = 5_000_000 * BASE_UNITS_PER_ELV;
    let community_alloc = MAX_SUPPLY_ATOMIC - founder_alloc - vault_owner_alloc;

    let genesis = GenesisConfig {
        chain_id,
        timestamp_ms: current_unix_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: founder_addr,
                amount: founder_alloc,
                label: "Founder Allocation (100% Protocol-Vested)".into(),
            },
            GenesisAllocation {
                address: primary_addr,
                amount: vault_owner_alloc,
                label: "Vault Owner".into(),
            },
            GenesisAllocation {
                address: recipient_addr,
                amount: community_alloc,
                label: "Community Treasury".into(),
            },
        ],
    };
    let (_gen_blk, mut state) = genesis.build_genesis()?;

    // ------------------------------------------------------------------------
    // PART 1: Protocol-Enforced Anti-Rugpull Vesting Lock (Cliff + Linear Unlock)
    // ------------------------------------------------------------------------
    println!("[1/2] Protocol-Enforced Anti-Rugpull Vesting Lock");
    state.register_vesting_schedule(VestingSchedule {
        beneficiary: founder_addr,
        total_locked: founder_alloc,
        start_height: 0,
        cliff_height: 100,
        end_height: 400,
    })?;

    println!("  Founder balance   : {}", format_elv(state.balance(&founder_addr)));
    println!("  Vesting schedule  : start=#0, cliff=#100, full_unlock=#400");
    println!(
        "  Spendable at #50  : {} (locked: {})",
        format_elv(state.spendable_balance(&founder_addr, 50)),
        format_elv(state.locked_balance(&founder_addr, 50))
    );

    let early_spend = UnsignedTransaction::new_transfer(
        chain_id,
        founder_addr,
        recipient_addr,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"early spend attempt".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&founder_kp)?;

    let early_err = state
        .apply_transaction_at_height(&early_spend, 50, chain_id, DEFAULT_MIN_TX_FEE)
        .expect_err("spending locked founder tokens before cliff MUST fail");
    println!("  [BLOCKED @ #50]   : {early_err}");
    println!(
        "  Spendable at #100 : {} (25% vested at cliff)",
        format_elv(state.spendable_balance(&founder_addr, 100))
    );
    println!(
        "  Spendable at #400 : {} (100% unlocked)\n",
        format_elv(state.spendable_balance(&founder_addr, 400))
    );

    // ------------------------------------------------------------------------
    // PART 2: Native Hybrid Quantum Vault (Dual ML-DSA-87 + SLH-DSA-SHA2-256s)
    // ------------------------------------------------------------------------
    println!("[2/2] Native Hybrid Quantum Vault (ML-DSA-87 + SLH-DSA-SHA2-256s)");
    let deposit = 1_000_000 * BASE_UNITS_PER_ELV;
    let vault_id = state.create_hybrid_vault(
        primary_addr,
        primary_addr,
        secondary_addr,
        deposit,
        10, // timelock until height 10
        1,
    )?;
    println!("  Vault ID          : {vault_id}");
    println!("  Primary (ML-DSA)  : {}", primary_addr.to_bech32m(net)?);
    println!("  Secondary (SLH)   : {}", secondary_addr.to_bech32m(net)?);
    println!("  Vault balance     : {} (timelock until block #10)", format_elv(deposit));

    let unsigned_w = UnsignedVaultWithdrawal::new(
        chain_id,
        vault_id,
        recipient_addr,
        250_000 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"Hybrid Quantum Vault release".to_vec(),
    )?;

    let t_sign = Instant::now();
    let dual_signed = HybridVaultWithdrawal::sign_dual(unsigned_w, &vault_mldsa, &vault_slhdsa)?;
    let dual_sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;
    let dual_bytes = dual_signed.encode_canonical()?.len();

    // Attack A: Attempt withdrawal before timelock expires (#9 < #10)
    let err_tl = state
        .execute_hybrid_vault_withdrawal(&dual_signed, 9, chain_id, DEFAULT_MIN_TX_FEE, proposer_addr)
        .expect_err("timelocked vault MUST reject early withdrawal");
    println!("  [BLOCKED @ #9]    : {err_tl}");

    // Attack B: Valid ML-DSA-87 sig, corrupted SLH-DSA sig (simulates broken lattice + stolen ML-DSA key!)
    let mut broken_slh = dual_signed.clone();
    broken_slh.secondary_signature[100] ^= 0x01;
    let err_slh = state
        .execute_hybrid_vault_withdrawal(&broken_slh, 10, chain_id, DEFAULT_MIN_TX_FEE, proposer_addr)
        .expect_err("valid ML-DSA-87 alone MUST NOT unlock hybrid vault");
    println!("  [BLOCKED FORGERY] : Valid ML-DSA-87 + corrupted SLH-DSA -> {err_slh}");

    // Attack C: Valid SLH-DSA sig, corrupted ML-DSA-87 sig
    let mut broken_ml = dual_signed.clone();
    broken_ml.primary_signature[100] ^= 0x01;
    let err_ml = state
        .execute_hybrid_vault_withdrawal(&broken_ml, 10, chain_id, DEFAULT_MIN_TX_FEE, proposer_addr)
        .expect_err("valid SLH-DSA alone MUST NOT unlock hybrid vault");
    println!("  [BLOCKED FORGERY] : Corrupted ML-DSA-87 + valid SLH-DSA -> {err_ml}");

    // Valid Dual-Signed Withdrawal at height #10
    let t_exec = Instant::now();
    state.execute_hybrid_vault_withdrawal(
        &dual_signed,
        10,
        chain_id,
        DEFAULT_MIN_TX_FEE,
        proposer_addr,
    )?;
    let dual_verify_ms = t_exec.elapsed().as_secs_f64() * 1000.0;
    state.verify_supply_invariant()?;

    let remaining_vault = state.hybrid_vaults[&vault_id].balance;
    println!("  [APPROVED @ #10]  : Dual ML-DSA-87 + SLH-DSA withdrawal executed!");
    println!("  Dual-sign latency : {:.2} ms | Dual-verify+exec: {:.2} ms | Wire size: {} B", dual_sign_ms, dual_verify_ms, dual_bytes);
    println!("  Remaining vault   : {}", format_elv(remaining_vault));
    println!("  Supply invariant  : {} == {} (EXACT)", format_elv(state.total_circulating_supply()?), format_elv(MAX_SUPPLY_ATOMIC));
    println!("\n========================================================================");
    println!("  ANTI-RUGPULL VESTING & HYBRID QUANTUM VAULT DEMO PASSED");
    println!("========================================================================");
    Ok(())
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
