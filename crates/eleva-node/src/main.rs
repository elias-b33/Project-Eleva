use clap::{Parser, Subcommand};
use eleva_core::{
    DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC, format_elv, parse_elv,
};
use eleva_crypto::{Address, EncryptedKeystore, KeyPair, Network, SignatureAlgorithm};
use eleva_node::{
    ElevaNode, GENESIS_FILENAME, LEDGER_DB_FILENAME, NodeConfig, current_unix_ms,
};
use eleva_rpc::{FaucetConfig, RpcConfig, RpcService, serve_with_shutdown};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, info};

/// Local-only keystore passphrase used exclusively by `elevad devnet` (never for production).
const DEVNET_ONLY_KEYSTORE_PASSWORD: &str = "eleva-local-devnet-only-not-for-production";

const DEVNET_VALIDATOR_KEYSTORE: &str = "validator.keystore.json";
const DEVNET_FAUCET_KEYSTORE: &str = "faucet.keystore.json";

#[derive(Parser)]
#[command(
    name = "elevad",
    about = "Project Eleva (ELV) — Post-Quantum Layer 1 Blockchain Node & Live RPC Daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a persistent single-node Eleva chain directory from a genesis treasury address.
    Init {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        validator_keystore: PathBuf,
        #[arg(long)]
        validator_password: String,
        /// Bech32m address receiving the deterministic testnet genesis supply (100,000,000 ELV).
        #[arg(long)]
        treasury_address: String,
    },
    /// Inspect persisted chain status and run cold integrity verification on disk.
    Status {
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Query persisted balance and nonce for a Bech32m address.
    Balance {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        address: String,
    },
    /// Boot an initialized persistent node with periodic block sealing and live REST/JSON-RPC/WS server.
    Run {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        validator_keystore: PathBuf,
        #[arg(long)]
        validator_password: String,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc_addr: SocketAddr,
        #[arg(long, default_value_t = 3000)]
        block_time_ms: u64,
        #[arg(long)]
        faucet_keystore: Option<PathBuf>,
        #[arg(long)]
        faucet_password: Option<String>,
        #[arg(long, default_value = "100")]
        faucet_drip_elv: String,
        #[arg(long, default_value_t = 60)]
        faucet_cooldown_secs: u64,
    },
    /// One-command persistent local Devnet: auto-initializes validator/faucet keystores & 100M ELV
    /// genesis on first run, reloads seamlessly on restarts, and starts the live RPC/WS daemon.
    Devnet {
        #[arg(long, default_value = "./data/devnet")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc_addr: SocketAddr,
        #[arg(long, default_value_t = 2000)]
        block_time_ms: u64,
        #[arg(long, default_value = "100")]
        faucet_drip_elv: String,
        #[arg(long, default_value_t = 60)]
        faucet_cooldown_secs: u64,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Init {
            data_dir,
            validator_keystore,
            validator_password,
            treasury_address,
        } => {
            let ks = EncryptedKeystore::load_from_file(&validator_keystore)?;
            let proposer = ks.decrypt_keypair(&validator_password)?;
            let (network, treasury_addr) = Address::from_bech32m(&treasury_address)?;
            let genesis = GenesisConfig {
                chain_id: network.chain_id(),
                timestamp_ms: current_unix_ms(),
                min_tx_fee: DEFAULT_MIN_TX_FEE,
                allocations: vec![GenesisAllocation {
                    address: treasury_addr,
                    amount: MAX_SUPPLY_ATOMIC,
                    label: "Testnet Genesis Treasury".into(),
                }],
            };
            let node = ElevaNode::start(
                NodeConfig {
                    data_dir,
                    network,
                    genesis,
                },
                proposer,
            )?;
            let status = node.status()?;
            println!("Initialized Project Eleva node ({:?})", status.network);
            println!("  chain_id     : 0x{:016x}", status.chain_id);
            println!("  genesis_hash : {}", status.genesis_hash);
            println!("  state_root   : {}", status.state_root);
            println!("  supply       : {}", format_elv(status.circulating_supply));
            node.shutdown();
            Ok(())
        }
        Command::Status { data_dir } => {
            let db_path = data_dir.join(LEDGER_DB_FILENAME);
            let store = RedbLedgerStore::open_existing(&db_path)?;
            let meta = store.verify_integrity(None)?;
            let tip = store.get_tip_block()?;
            let state = store.load_world_state()?;
            let net = Network::from_chain_id(meta.chain_id);
            println!("Project Eleva Node Status (Integrity Audit: PASSED)");
            println!("  network      : {:?}", net);
            println!("  chain_id     : 0x{:016x}", meta.chain_id);
            println!("  tip_height   : {}", meta.tip_height);
            println!("  tip_hash     : {}", meta.tip_hash);
            println!("  genesis_hash : {}", meta.genesis_hash);
            println!("  state_root   : {}", tip.header.state_root);
            println!(
                "  circulating  : {}",
                format_elv(state.total_circulating_supply()?)
            );
            println!("  min_tx_fee   : {}", format_elv(meta.min_tx_fee));
            Ok(())
        }
        Command::Balance { data_dir, address } => {
            let db_path = data_dir.join(LEDGER_DB_FILENAME);
            let store = RedbLedgerStore::open_existing(&db_path)?;
            let _meta = store.verify_integrity(None)?;
            let (network, addr) = Address::from_bech32m(&address)?;
            let acct = store.get_account(&addr)?;
            let history = store.get_account_tx_ids(&addr)?;
            println!("Account {} ({:?})", addr.to_bech32m(network)?, network);
            println!(
                "  balance  : {} ({} atomic units)",
                format_elv(acct.balance),
                acct.balance
            );
            println!("  nonce    : {}", acct.nonce);
            println!("  tx_count : {}", history.len());
            Ok(())
        }
        Command::Run {
            data_dir,
            validator_keystore,
            validator_password,
            rpc_addr,
            block_time_ms,
            faucet_keystore,
            faucet_password,
            faucet_drip_elv,
            faucet_cooldown_secs,
        } => {
            init_tracing();
            let val_ks = EncryptedKeystore::load_from_file(&validator_keystore)?;
            let validator_kp = val_ks.decrypt_keypair(&validator_password)?;
            let node = ElevaNode::restart(&data_dir, validator_kp)?;
            let _meta = node.verify_integrity()?;

            let faucet_config = match faucet_keystore {
                Some(ks_path) => {
                    let pass = faucet_password.ok_or(
                        "--faucet-password is required whenever --faucet-keystore is provided",
                    )?;
                    let fks = EncryptedKeystore::load_from_file(&ks_path)?;
                    let fkp = fks.decrypt_keypair(&pass)?;
                    let drip_amount = parse_elv(&faucet_drip_elv)?;
                    Some(FaucetConfig {
                        keypair: fkp,
                        drip_amount,
                        cooldown_secs: faucet_cooldown_secs,
                    })
                }
                None => None,
            };

            let (network, engine) = node.into_engine();
            let service = RpcService::new(engine, RpcConfig::new(network), faucet_config)?;
            serve_live_daemon(service, rpc_addr, block_time_ms).await
        }
        Command::Devnet {
            data_dir,
            rpc_addr,
            block_time_ms,
            faucet_drip_elv,
            faucet_cooldown_secs,
        } => {
            init_tracing();
            let drip_amount = parse_elv(&faucet_drip_elv)?;
            let genesis_path = data_dir.join(GENESIS_FILENAME);
            let db_path = data_dir.join(LEDGER_DB_FILENAME);
            let val_ks_path = data_dir.join(DEVNET_VALIDATOR_KEYSTORE);
            let faucet_ks_path = data_dir.join(DEVNET_FAUCET_KEYSTORE);

            println!("========================================================================");
            println!("  PROJECT ELEVA (ELV) — LOCAL PERSISTENT DEVNET DAEMON (elevad devnet)");
            println!("  NOTICE: Devnet-only ephemeral test keys & test coins — ZERO real value");
            println!("  Signature Scheme : ML-DSA-87 (NIST FIPS 204) | Hash: SHA-384");
            println!("========================================================================");

            let (node, faucet_kp) = if !genesis_path.exists() && !db_path.exists() {
                std::fs::create_dir_all(&data_dir)?;
                let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
                let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
                let faucet_addr = Address::from_public_key(faucet_kp.public_key());
                let validator_addr = Address::from_public_key(validator_kp.public_key());

                EncryptedKeystore::encrypt_keypair(
                    "Devnet Validator (Local Devnet Only)",
                    Network::Devnet,
                    &validator_kp,
                    DEVNET_ONLY_KEYSTORE_PASSWORD,
                )?
                .save_to_file(&val_ks_path)?;

                EncryptedKeystore::encrypt_keypair(
                    "Devnet Faucet Treasury (Local Devnet Only)",
                    Network::Devnet,
                    &faucet_kp,
                    DEVNET_ONLY_KEYSTORE_PASSWORD,
                )?
                .save_to_file(&faucet_ks_path)?;

                let genesis = GenesisConfig {
                    chain_id: Network::Devnet.chain_id(),
                    timestamp_ms: current_unix_ms(),
                    min_tx_fee: DEFAULT_MIN_TX_FEE,
                    allocations: vec![GenesisAllocation {
                        address: faucet_addr,
                        amount: MAX_SUPPLY_ATOMIC,
                        label: "Devnet Faucet Treasury (100M ELV Testnet Supply)".into(),
                    }],
                };

                let node = ElevaNode::start(
                    NodeConfig {
                        data_dir: data_dir.clone(),
                        network: Network::Devnet,
                        genesis,
                    },
                    validator_kp,
                )?;
                println!("  Initialized fresh persistent Devnet at {}", data_dir.display());
                println!(
                    "  Validator addr   : {}",
                    validator_addr.to_bech32m(Network::Devnet)?
                );
                println!(
                    "  Faucet treasury  : {} ({})",
                    faucet_addr.to_bech32m(Network::Devnet)?,
                    format_elv(MAX_SUPPLY_ATOMIC)
                );
                println!("  Validator ks     : {}", val_ks_path.display());
                println!("  Faucet ks        : {}", faucet_ks_path.display());
                (node, faucet_kp)
            } else if genesis_path.exists() && db_path.exists() {
                let validator_kp = EncryptedKeystore::load_from_file(&val_ks_path)?
                    .decrypt_keypair(DEVNET_ONLY_KEYSTORE_PASSWORD)?;
                let faucet_kp = EncryptedKeystore::load_from_file(&faucet_ks_path)?
                    .decrypt_keypair(DEVNET_ONLY_KEYSTORE_PASSWORD)?;
                let node = ElevaNode::restart(&data_dir, validator_kp)?;
                let _meta = node.verify_integrity()?;
                println!(
                    "  Reloaded existing persistent Devnet from {} (Integrity Audit: PASSED)",
                    data_dir.display()
                );
                (node, faucet_kp)
            } else {
                return Err(format!(
                    "incomplete devnet directory at {}: expected both {} and {} or neither",
                    data_dir.display(),
                    GENESIS_FILENAME,
                    LEDGER_DB_FILENAME
                )
                .into());
            };

            let (network, engine) = node.into_engine();
            let faucet_cfg = FaucetConfig {
                keypair: faucet_kp,
                drip_amount,
                cooldown_secs: faucet_cooldown_secs,
            };
            let service = RpcService::new(engine, RpcConfig::new(network), Some(faucet_cfg))?;
            serve_live_daemon(service, rpc_addr, block_time_ms).await
        }
    }
}

async fn serve_live_daemon(
    service: RpcService,
    rpc_addr: SocketAddr,
    block_time_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let status = service.status()?;
    println!("  Network          : {:?} ({})", status.network, status.chain_id_hex);
    println!("  Tip height       : {} ({})", status.tip_height, status.tip_hash);
    println!("  State root       : {}", status.state_root);
    println!("  Circulating      : {}", status.circulating_supply_elv);
    println!("  Block cadence    : {} ms (seals when mempool non-empty)", block_time_ms.max(100));
    println!("  REST API         : http://{rpc_addr}/api/v1/status");
    println!("  JSON-RPC 2.0     : http://{rpc_addr}/rpc");
    println!("  WebSocket stream : ws://{rpc_addr}/ws");
    if let Some(faucet_addr) = service.faucet_address() {
        println!(
            "  Faucet endpoint  : http://{rpc_addr}/api/v1/faucet (treasury: {})",
            faucet_addr.to_bech32m(status.network)?
        );
    } else {
        println!("  Faucet endpoint  : disabled");
    }
    println!("  Press Ctrl-C to stop cleanly.\n");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Periodic block sealer: seals queued mempool transactions every `block_time_ms`.
    let sealer_service = service.clone();
    let cadence = Duration::from_millis(block_time_ms.max(100));
    let sealer_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cadence);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let svc = sealer_service.clone();
                    match tokio::task::spawn_blocking(move || svc.seal_pending_block()).await {
                        Ok(Ok(Some(block))) => {
                            info!(
                                height = block.height,
                                tx_count = block.tx_count,
                                hash = %block.hash,
                                "sealed new Eleva block"
                            );
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(err)) => {
                            error!("periodic block seal failed: {err}");
                        }
                        Err(join_err) => {
                            error!("block sealer task panicked: {join_err}");
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let shutdown_signal = async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C shutdown signal; draining HTTP/WS server...");
        let _ = shutdown_tx.send(true);
    };

    serve_with_shutdown(rpc_addr, service, shutdown_signal).await?;
    let _ = sealer_handle.await;
    info!("elevad stopped cleanly");
    Ok(())
}
