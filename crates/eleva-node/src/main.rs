use clap::{Parser, Subcommand};
use eleva_consensus::{
    ConsensusMessage, TendermintEngine, ValidatorInfo, ValidatorSet, load_finalized_block,
};
use eleva_core::{
    DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_BLOCK_BYTES, MAX_BLOCK_TXS,
    MAX_SUPPLY_ATOMIC, Transaction, format_elv, parse_elv,
};
use eleva_crypto::{
    Address, EncryptedKeystore, KdfParams, KeyPair, Network, SignatureAlgorithm, raw_sha384,
};
use eleva_mempool::{Mempool, MempoolConfig};
use eleva_network::{
    MessageAcceptance, Multiaddr, P2P_IDENTITY_FILENAME, P2pConfig, P2pEvent, PeerId, SyncRequest,
    SyncResponse, build_blocks_response, load_or_create_identity, spawn_p2p_prioritized,
};
use eleva_node::gossip::{consensus_gossip_acceptance, ingest_gossip_transaction};
use eleva_node::round_timer::{DriverAction, RoundDriver, TimeoutConfig};
use eleva_node::sync::{BlockSync, SYNC_STATUS_POLL_INTERVAL};
use eleva_node::testnet::{
    DEFAULT_FAUCET_ALLOCATION_ELV, FAUCET_PASSWORD_ENV, TestnetGenesisFile, TestnetInitParams,
    VALIDATOR_PASSWORD_ENV, generate_testnet, multiaddr_is_loopback, resolve_password,
    socket_is_loopback,
};
use eleva_node::{
    ElevaNode, GENESIS_FILENAME, LEDGER_DB_FILENAME, NodeConfig, current_unix_ms,
};
use eleva_rpc::{FaucetConfig, RpcConfig, RpcService, serve_with_shutdown};
use eleva_storage::{LedgerStore, RedbLedgerStore, StateSnapshot};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};

/// Local-only keystore passphrase used exclusively by `elevad devnet` (never for production).
const DEVNET_ONLY_KEYSTORE_PASSWORD: &str = "eleva-local-devnet-only-not-for-production";

/// How often the validator loop re-checks the peer count while too few peers for a quorum are
/// connected (rounds are held meanwhile).
const PEER_GATE_RECHECK: Duration = Duration::from_millis(500);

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
        /// Validator keystore password (visible in the process list; prefer
        /// --validator-password-file or ELEVA_VALIDATOR_PASSWORD).
        #[arg(long)]
        validator_password: Option<String>,
        /// File whose first line is the validator keystore password.
        #[arg(long)]
        validator_password_file: Option<PathBuf>,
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
        /// Validator keystore password (visible in the process list; prefer
        /// --validator-password-file or ELEVA_VALIDATOR_PASSWORD).
        #[arg(long)]
        validator_password: Option<String>,
        /// File whose first line is the validator keystore password.
        #[arg(long)]
        validator_password_file: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc_addr: SocketAddr,
        #[arg(long, default_value_t = 3000)]
        block_time_ms: u64,
        #[arg(long)]
        faucet_keystore: Option<PathBuf>,
        /// Faucet keystore password (visible in the process list; prefer
        /// --faucet-password-file or ELEVA_FAUCET_PASSWORD).
        #[arg(long)]
        faucet_password: Option<String>,
        /// File whose first line is the faucet keystore password.
        #[arg(long)]
        faucet_password_file: Option<PathBuf>,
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
        /// Allow binding the devnet RPC (with its hardcoded, publicly known keystore password and
        /// funded faucet) to a non-loopback address. INSECURE: anyone who can reach the port can
        /// drain the faucet.
        #[arg(long, default_value_t = false)]
        insecure_allow_public_devnet: bool,
    },
    /// Generate public-testnet key material: one random ML-DSA-87 validator keystore per
    /// validator, a random faucet keystore with a bounded allocation, and a genesis /
    /// validator-set file containing public keys only.
    TestnetInit {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 4)]
        validator_count: u32,
        /// File whose first line is the password for every validator keystore
        /// (or set ELEVA_VALIDATOR_PASSWORD).
        #[arg(long)]
        validator_password_file: Option<PathBuf>,
        /// File whose first line is the faucet keystore password (or set ELEVA_FAUCET_PASSWORD).
        #[arg(long)]
        faucet_password_file: Option<PathBuf>,
        /// Faucet genesis allocation in whole ELV (bounded; the rest of the supply is unallocated).
        #[arg(long, default_value_t = DEFAULT_FAUCET_ALLOCATION_ELV)]
        faucet_allocation_elv: u64,
        /// Genesis timestamp (Unix ms); defaults to now.
        #[arg(long)]
        genesis_timestamp_ms: Option<u64>,
        /// Exit successfully without changes if the genesis file already exists (for
        /// idempotent container init steps).
        #[arg(long, default_value_t = false)]
        skip_if_exists: bool,
    },
    /// Multi-node experimental Tendermint BFT testnet validator over libp2p (ML-DSA-87 QCs).
    ///
    /// Run from files written by `testnet-init` with --genesis-file / --validator-keystore.
    /// The legacy --validator-index mode uses publicly derivable keys and is only allowed with a
    /// loopback P2P listener unless --insecure-deterministic-keys-on-public-network is passed.
    Testnet {
        /// Genesis / validator-set file written by `testnet-init`.
        #[arg(long)]
        genesis_file: Option<PathBuf>,
        /// This validator's keystore written by `testnet-init`.
        #[arg(long)]
        validator_keystore: Option<PathBuf>,
        /// File whose first line is the validator keystore password
        /// (or set ELEVA_VALIDATOR_PASSWORD).
        #[arg(long)]
        validator_password_file: Option<PathBuf>,
        /// Faucet keystore (enables the RPC faucet on this node).
        #[arg(long)]
        faucet_keystore: Option<PathBuf>,
        /// File whose first line is the faucet keystore password (or set ELEVA_FAUCET_PASSWORD).
        #[arg(long)]
        faucet_password_file: Option<PathBuf>,
        /// LEGACY: index into the publicly derivable deterministic validator keys.
        #[arg(long)]
        validator_index: Option<u32>,
        #[arg(long, default_value_t = 4)]
        validator_count: u32,
        /// Allow the legacy deterministic keys with a non-loopback P2P listener. INSECURE:
        /// anyone can derive every validator key and the faucet key from public source code.
        #[arg(long, default_value_t = false)]
        insecure_deterministic_keys_on_public_network: bool,
        #[arg(long, default_value = "./data/testnet")]
        data_dir: PathBuf,
        #[arg(long, default_value = "/ip4/0.0.0.0/tcp/9000")]
        p2p_listen: String,
        /// Repeatable libp2p bootnode multiaddr(s) to dial on startup (bootnodes always get a
        /// reserved connection slot).
        #[arg(long = "bootnode")]
        bootnodes: Vec<String>,
        /// Repeatable libp2p PeerId that always gets a reserved connection slot (e.g. the other
        /// validators; each node prints its persistent PeerId on start).
        #[arg(long = "reserved-peer")]
        reserved_peers: Vec<String>,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc_addr: SocketAddr,
        /// Pause between committing a block and proposing the next one (min 500 ms). Round step
        /// timeouts are separate: propose 3 s, prevote/precommit 1 s, each +0.5 s per round.
        #[arg(long, default_value_t = 3000)]
        block_time_ms: u64,
        #[arg(long, default_value = "100")]
        faucet_drip_elv: String,
        #[arg(long, default_value_t = 60)]
        faucet_cooldown_secs: u64,
        /// Optional epoch length (in blocks) for dynamic on-chain PoS validator set rotation.
        #[arg(long)]
        epoch_length: Option<u64>,
    },
    /// Export a verifiable SHA-384 fast-sync state snapshot from a persistent node directory.
    SnapshotExport {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify and restore a fast-sync state snapshot into a fresh persistent node directory.
    SnapshotRestore {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        snapshot: PathBuf,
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
            validator_password_file,
            treasury_address,
        } => {
            let validator_password = resolve_password(
                validator_password,
                validator_password_file.as_deref(),
                VALIDATOR_PASSWORD_ENV,
                "validator",
            )?;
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
            validator_password_file,
            rpc_addr,
            block_time_ms,
            faucet_keystore,
            faucet_password,
            faucet_password_file,
            faucet_drip_elv,
            faucet_cooldown_secs,
        } => {
            init_tracing();
            let validator_password = resolve_password(
                validator_password,
                validator_password_file.as_deref(),
                VALIDATOR_PASSWORD_ENV,
                "validator",
            )?;
            let val_ks = EncryptedKeystore::load_from_file(&validator_keystore)?;
            let validator_kp = val_ks.decrypt_keypair(&validator_password)?;
            let node = ElevaNode::restart(&data_dir, validator_kp)?;
            let _meta = node.verify_integrity()?;

            let faucet_config = match faucet_keystore {
                Some(ks_path) => {
                    let pass = resolve_password(
                        faucet_password,
                        faucet_password_file.as_deref(),
                        FAUCET_PASSWORD_ENV,
                        "faucet",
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
            insecure_allow_public_devnet,
        } => {
            init_tracing();
            if !socket_is_loopback(&rpc_addr) {
                if !insecure_allow_public_devnet {
                    return Err(format!(
                        "refusing to bind the devnet RPC to non-loopback address {rpc_addr}: devnet \
                         keystores use a hardcoded public password and the faucet is funded. Bind \
                         to 127.0.0.1, or pass --insecure-allow-public-devnet if you really mean it."
                    )
                    .into());
                }
                warn!(%rpc_addr, "INSECURE: devnet RPC with publicly known keystore password exposed on a non-loopback address");
            }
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
        Command::TestnetInit {
            out_dir,
            validator_count,
            validator_password_file,
            faucet_password_file,
            faucet_allocation_elv,
            genesis_timestamp_ms,
            skip_if_exists,
        } => {
            let genesis_path = out_dir.join(eleva_node::testnet::TESTNET_GENESIS_FILENAME);
            if skip_if_exists && genesis_path.exists() {
                TestnetGenesisFile::load(&genesis_path)?;
                println!("{} already exists; leaving testnet key material unchanged", genesis_path.display());
                return Ok(());
            }
            let validator_password = resolve_password(
                None,
                validator_password_file.as_deref(),
                VALIDATOR_PASSWORD_ENV,
                "validator",
            )?;
            let faucet_password = resolve_password(
                None,
                faucet_password_file.as_deref(),
                FAUCET_PASSWORD_ENV,
                "faucet",
            )?;
            let out = generate_testnet(&TestnetInitParams {
                out_dir: &out_dir,
                validator_count,
                validator_password: &validator_password,
                faucet_password: &faucet_password,
                faucet_allocation_elv,
                genesis_timestamp_ms: genesis_timestamp_ms.unwrap_or_else(current_unix_ms),
                kdf: KdfParams::default(),
            })?;
            println!("Generated Eleva testnet key material in {}", out_dir.display());
            println!("  genesis / validator set (public) : {}", out.genesis_path.display());
            for (i, (ks, v)) in out
                .validator_keystores
                .iter()
                .zip(&out.genesis.validators)
                .enumerate()
            {
                println!("  validator {i} keystore (SECRET)    : {} ({})", ks.display(), v.address);
            }
            println!(
                "  faucet keystore (SECRET)         : {} ({} ELV)",
                out.faucet_keystore.display(),
                faucet_allocation_elv
            );
            println!("Distribute each validator keystore ONLY to its operator; share the genesis file with everyone.");
            Ok(())
        }
        Command::Testnet {
            genesis_file,
            validator_keystore,
            validator_password_file,
            faucet_keystore,
            faucet_password_file,
            validator_index,
            validator_count,
            insecure_deterministic_keys_on_public_network,
            data_dir,
            p2p_listen,
            bootnodes,
            reserved_peers,
            rpc_addr,
            block_time_ms,
            faucet_drip_elv,
            faucet_cooldown_secs,
            epoch_length,
        } => {
            init_tracing();
            let listen_addr: Multiaddr = p2p_listen.parse()?;
            let keys = match (genesis_file, validator_keystore, validator_index) {
                (Some(genesis_file), Some(validator_keystore), None) => {
                    let file = TestnetGenesisFile::load(&genesis_file)?;
                    let validator_password = resolve_password(
                        None,
                        validator_password_file.as_deref(),
                        VALIDATOR_PASSWORD_ENV,
                        "validator",
                    )?;
                    let local_kp = EncryptedKeystore::load_from_file(&validator_keystore)?
                        .decrypt_keypair(&validator_password)?;
                    let faucet_kp = match faucet_keystore {
                        Some(path) => {
                            let pass = resolve_password(
                                None,
                                faucet_password_file.as_deref(),
                                FAUCET_PASSWORD_ENV,
                                "faucet",
                            )?;
                            Some(EncryptedKeystore::load_from_file(&path)?.decrypt_keypair(&pass)?)
                        }
                        None => None,
                    };
                    TestnetKeys {
                        genesis: file.genesis_config()?,
                        validators: file.validator_set()?,
                        local_kp,
                        faucet_kp,
                        deterministic: false,
                    }
                }
                (None, None, Some(validator_index)) => {
                    if !multiaddr_is_loopback(&listen_addr) {
                        if !insecure_deterministic_keys_on_public_network {
                            return Err(format!(
                                "refusing to run the legacy deterministic-key testnet with a \
                                 non-loopback P2P listener ({listen_addr}): every validator and \
                                 faucet key is derivable from public source code. Generate real \
                                 keys with `elevad testnet-init` and pass --genesis-file / \
                                 --validator-keystore, listen on 127.0.0.1, or pass \
                                 --insecure-deterministic-keys-on-public-network."
                            )
                            .into());
                        }
                        warn!(%listen_addr, "INSECURE: publicly derivable deterministic validator keys on a non-loopback P2P listener");
                    }
                    deterministic_testnet_keys(validator_index, validator_count)?
                }
                _ => {
                    return Err("pass either --genesis-file and --validator-keystore (recommended) \
                                or the legacy --validator-index, not a mix"
                        .into());
                }
            };
            let reserved_peers = reserved_peers
                .iter()
                .map(|p| {
                    p.parse::<PeerId>()
                        .map_err(|e| format!("invalid --reserved-peer '{p}': {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            run_testnet_validator(
                keys,
                data_dir,
                listen_addr,
                bootnodes,
                reserved_peers,
                rpc_addr,
                block_time_ms,
                faucet_drip_elv,
                faucet_cooldown_secs,
                epoch_length,
            )
            .await
        }
        Command::SnapshotExport { data_dir, out } => {
            let db_path = data_dir.join(LEDGER_DB_FILENAME);
            let store = RedbLedgerStore::open_existing(&db_path)?;
            let _meta = store.verify_integrity(None)?;
            let snapshot = StateSnapshot::export(&store)?;
            snapshot.save_to_file(&out)?;
            println!("Exported verified Project Eleva state snapshot to {}", out.display());
            println!("  height          : {}", snapshot.meta.tip_height);
            println!("  state_root      : {}", snapshot.state_root);
            println!("  snapshot_digest : {}", snapshot.snapshot_digest);
            Ok(())
        }
        Command::SnapshotRestore { data_dir, snapshot } => {
            std::fs::create_dir_all(&data_dir)?;
            let db_path = data_dir.join(LEDGER_DB_FILENAME);
            let loaded = StateSnapshot::load_from_file(&snapshot)?;
            loaded.verify()?;
            let store = RedbLedgerStore::open_or_create(&db_path)?;
            let meta = loaded.restore_into(&store)?;
            println!("Restored verified state snapshot into {}", db_path.display());
            println!("  height          : {}", meta.tip_height);
            println!("  tip_hash        : {}", meta.tip_hash);
            println!("  state_root      : {}", loaded.state_root);
            Ok(())
        }
    }
}

/// Deterministic experimental testnet genesis timestamp (2025-12-06T00:00:00Z, fixed across all peers).
const TESTNET_GENESIS_TIMESTAMP_MS: u64 = 1_765_000_000_000;

fn derive_testnet_seed(label: &str) -> [u8; 32] {
    let digest = raw_sha384(label.as_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest.as_bytes()[..32]);
    seed
}

/// Key material and genesis for one testnet validator process.
struct TestnetKeys {
    genesis: GenesisConfig,
    validators: ValidatorSet,
    local_kp: KeyPair,
    faucet_kp: Option<KeyPair>,
    deterministic: bool,
}

/// LEGACY deterministic testnet keys (publicly derivable; local experiments only).
fn deterministic_testnet_keys(
    validator_index: u32,
    validator_count: u32,
) -> Result<TestnetKeys, Box<dyn std::error::Error>> {
    if validator_count < 4 {
        return Err("Tendermint BFT testnet requires --validator-count >= 4 (n = 3f + 1)".into());
    }
    if validator_index >= validator_count {
        return Err(format!(
            "--validator-index {validator_index} must be < --validator-count {validator_count}"
        )
        .into());
    }

    // Derive deterministic TESTNET-ONLY ML-DSA-87 validator & faucet keypairs.
    let mut val_infos = Vec::with_capacity(validator_count as usize);
    let mut local_kp: Option<KeyPair> = None;
    for idx in 0..validator_count {
        let seed = derive_testnet_seed(&format!(
            "ELEVA-EXPERIMENTAL-TESTNET-VALIDATOR-SEED-v1:{idx}"
        ));
        let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &seed)?;
        val_infos.push(ValidatorInfo::new(kp.public_key().clone(), 1)?);
        if idx == validator_index {
            local_kp = Some(kp);
        }
    }
    let local_kp = local_kp.expect("validator_index < validator_count checked above");
    let validators = ValidatorSet::new(val_infos)?;

    let faucet_seed = derive_testnet_seed("ELEVA-EXPERIMENTAL-TESTNET-FAUCET-SEED-v1");
    let faucet_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &faucet_seed)?;
    let faucet_addr = Address::from_public_key(faucet_kp.public_key());

    let genesis = GenesisConfig {
        chain_id: Network::Testnet.chain_id(),
        timestamp_ms: TESTNET_GENESIS_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: faucet_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Experimental Testnet Faucet Treasury (100M ELV)".into(),
        }],
    };
    Ok(TestnetKeys {
        genesis,
        validators,
        local_kp,
        faucet_kp: (validator_index == 0).then_some(faucet_kp),
        deterministic: true,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_testnet_validator(
    keys: TestnetKeys,
    data_dir: PathBuf,
    listen_addr: Multiaddr,
    bootnodes: Vec<String>,
    reserved_peers: Vec<PeerId>,
    rpc_addr: SocketAddr,
    block_time_ms: u64,
    faucet_drip_elv: String,
    faucet_cooldown_secs: u64,
    epoch_length: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let TestnetKeys {
        genesis,
        validators,
        local_kp,
        faucet_kp,
        deterministic,
    } = keys;
    let mut boot_addrs = Vec::with_capacity(bootnodes.len());
    for b in bootnodes {
        boot_addrs.push(b.parse::<Multiaddr>()?);
    }
    let drip_amount = parse_elv(&faucet_drip_elv)?;
    let validator_count = validators.len();
    let validator_index = validators
        .validators()
        .iter()
        .position(|v| v.address == Address::from_public_key(local_kp.public_key()))
        .ok_or("validator keystore does not belong to the genesis validator set")?;

    std::fs::create_dir_all(&data_dir)?;
    let db_path = data_dir.join(LEDGER_DB_FILENAME);
    let wal_path = data_dir.join("bft.wal");
    let store = Arc::new(RedbLedgerStore::open_or_create(&db_path)?);
    let mut engine = TendermintEngine::initialize_or_load_with_wal(
        Arc::clone(&store),
        &genesis,
        validators,
        local_kp.clone(),
        &wal_path,
    )?;
    if engine.wal_truncated_tail_bytes() > 0 {
        warn!(
            bytes = engine.wal_truncated_tail_bytes(),
            wal = %wal_path.display(),
            "truncated a torn (partially written) tail record from the BFT WAL after a crash; \
             the record was never fsynced and therefore never broadcast"
        );
    }
    if engine.locked_value().is_some() || !engine.rebroadcast_messages().is_empty() {
        info!(
            height = engine.height(),
            round = engine.round(),
            step = ?engine.step(),
            locked_round = ?engine.locked_round(),
            "restored Tendermint lock/vote state from the BFT WAL"
        );
    }
    // EXPERIMENTAL: epoch rotation reads the persisted staking state, which no transaction type
    // can populate yet (the only transaction type is `Transfer`).
    engine.set_epoch_length(epoch_length);

    let mut mp_cfg = MempoolConfig::new(Network::Testnet.chain_id());
    mp_cfg.min_tx_fee = DEFAULT_MIN_TX_FEE;
    let mempool = Arc::new(RwLock::new(Mempool::new(mp_cfg)));

    let (tx_gossip_tx, mut tx_gossip_rx) = mpsc::unbounded_channel::<Transaction>();

    let faucet_cfg = faucet_kp.map(|keypair| FaucetConfig {
        keypair,
        drip_amount,
        cooldown_secs: faucet_cooldown_secs,
    });

    let service = RpcService::new_bft(
        Arc::clone(&store),
        Arc::clone(&mempool),
        RpcConfig::new(Network::Testnet),
        faucet_cfg,
        Some(tx_gossip_tx),
    )?;

    // Persistent transport identity (stable PeerId across restarts), application-level gossip
    // validation (only verified messages are forwarded), reserved slots for bootnodes and
    // configured peers, per-IP inbound limits, and separate consensus / transaction queues.
    let mut p2p_cfg = P2pConfig::new(
        Network::Testnet.chain_id(),
        vec![listen_addr],
        boot_addrs,
    )
    // The PQ tunnel handshake authenticates with the validator's ML-DSA-87 key.
    .with_pq_identity_keypair(local_kp);
    p2p_cfg.identity = Some(load_or_create_identity(&data_dir.join(P2P_IDENTITY_FILENAME))?);
    p2p_cfg.application_validation = true;
    p2p_cfg.reserved_peers = reserved_peers;
    let (p2p, p2p_streams) = spawn_p2p_prioritized(p2p_cfg, service.active_peers_handle())?;
    let mut p2p_events = p2p_streams.priority;
    let mut tx_events = p2p_streams.transactions;

    let st = service.status()?;
    println!("========================================================================");
    println!("  PROJECT ELEVA (ELV) — TENDERMINT BFT TESTNET VALIDATOR #{validator_index}/{validator_count}");
    if deterministic {
        println!("  NOTICE: EXPERIMENTAL TESTNET ONLY — PUBLICLY DERIVABLE deterministic keys, ZERO real value");
    } else {
        println!("  NOTICE: EXPERIMENTAL TESTNET ONLY — ZERO real value");
    }
    println!("  Consensus        : Tendermint BFT (quorum >= {}/{validator_count} ML-DSA-87 QCs)", engine.validators().quorum_threshold());
    println!("  PQ Transport     : Hybrid ML-KEM-1024 + X25519 + ML-DSA-87 (/eleva/v1/pq/1.0.0)");
    println!("  Validator addr   : {}", engine.local_address().to_bech32m(Network::Testnet)?);
    println!("  Local PeerId     : {}", p2p.local_peer_id());
    println!("  Tip height       : {} ({})", st.tip_height, st.tip_hash);
    println!("  RPC / WS         : http://{rpc_addr}  |  ws://{rpc_addr}/ws");
    println!("========================================================================\n");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Transaction task: relays locally submitted (RPC) transactions and validates gossiped ones
    // (cheap checks first, signature verification on the blocking pool) entirely off the
    // consensus task, so transaction load cannot delay consensus message processing.
    let tx_store = Arc::clone(&store);
    let tx_mempool = Arc::clone(&mempool);
    let tx_p2p = p2p.clone();
    let mut tx_shutdown_rx = shutdown_rx.clone();
    let tx_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(tx) = tx_gossip_rx.recv() => {
                    if let Err(err) = tx_p2p.broadcast_tx(tx).await {
                        warn!("failed to broadcast local RPC tx over libp2p: {err}");
                    }
                }
                Some(ev) = tx_events.recv() => {
                    if let P2pEvent::GossipTransaction { from, tx, message_id } = ev {
                        let acceptance = ingest_gossip_transaction(&tx_store, &tx_mempool, tx).await;
                        let provably_invalid = matches!(acceptance, MessageAcceptance::Reject);
                        let _ = tx_p2p.report_tx_validation(message_id, from, acceptance);
                        if provably_invalid {
                            // Invalid signatures / malformed transactions also count as a
                            // misbehavior strike (banned at the connection layer after
                            // `DEFAULT_MAX_PEER_STRIKES`); nonce, balance and capacity failures
                            // are `Ignore`d and never strike.
                            let _ = tx_p2p
                                .report_peer_misbehavior(from, "invalid gossip tx".to_string())
                                .await;
                        }
                    }
                }
                _ = tx_shutdown_rx.changed() => {
                    if *tx_shutdown_rx.borrow() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    let bft_store = Arc::clone(&store);
    let bft_mempool = Arc::clone(&mempool);
    let bft_rpc = service.clone();
    let bft_p2p = p2p.clone();
    // Round driver: per-step Tendermint timeouts armed on step entry, growing with the round;
    // `block_time_ms` is the pause between a commit and the next height's proposal.
    let timeouts = TimeoutConfig::with_commit_wait(Duration::from_millis(block_time_ms.max(500)));
    let mut block_sync = BlockSync::new(genesis.chain_id, store.chain_meta()?.genesis_hash);

    let bft_handle = tokio::spawn(async move {
        let mut driver = RoundDriver::new(timeouts, Instant::now());
        let mut sync_ticker = tokio::time::interval(Duration::from_secs(1));
        sync_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut status_ticker = tokio::time::interval(SYNC_STATUS_POLL_INTERVAL);
        status_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut connected: HashSet<PeerId> = HashSet::new();
        // After a restart, re-broadcast the proposal/votes recorded in the WAL verbatim (never
        // re-signed) once enough peers are connected to hear them.
        let mut rebroadcast_pending = true;

        loop {
            // (Re-)arm the step timer whenever the engine entered a new height, round or step.
            driver.observe(engine.height(), engine.round(), engine.step(), Instant::now());
            let is_proposer = engine
                .validators()
                .proposer_for(engine.height(), engine.round())
                .address
                == engine.local_address();
            let wakeup = tokio::time::Instant::from_std(driver.next_wakeup(is_proposer));
            tokio::select! {
                Some(ev) = p2p_events.recv() => {
                    match ev {
                        P2pEvent::ListeningOn(addr) => {
                            info!("libp2p listening on {addr}");
                        }
                        P2pEvent::PeerConnected(peer) => {
                            info!(
                                %peer,
                                active_peers = bft_p2p.connected_peers_count(),
                                pq_sessions = bft_p2p.pq_session_count(),
                                "peer connected"
                            );
                            connected.insert(peer);
                            // One side (lower PeerId) initiates the PQ tunnel handshake. The
                            // session is established but gossip, consensus and sync do not use it.
                            if bft_p2p.local_peer_id() < peer {
                                let _ = bft_p2p.establish_pq_session(peer).await;
                            }
                            let _ = bft_p2p.request_sync(peer, SyncRequest::GetStatus).await;
                        }
                        P2pEvent::PeerDisconnected(peer) => {
                            info!(%peer, active_peers = bft_p2p.connected_peers_count(), "peer disconnected");
                            connected.remove(&peer);
                            let local_tip = engine.height().saturating_sub(1);
                            if let Some((p, req)) = block_sync.on_peer_disconnected(&peer, local_tip, Instant::now()) {
                                let _ = bft_p2p.request_sync(p, req).await;
                            }
                        }
                        P2pEvent::PeerBanned { peer, reason } => {
                            warn!(
                                %peer,
                                %reason,
                                banned_peers = bft_p2p.banned_peers_count(),
                                "peer banned for misbehavior"
                            );
                        }
                        P2pEvent::GossipTransaction { .. } => {
                            // Transaction gossip is delivered on the separate transaction queue.
                        }
                        P2pEvent::GossipConsensus { from, message, message_id } => {
                            // Consensus traffic from a height above ours proves we fell behind:
                            // probe the sender's status (rate-limited) to start catch-up sync.
                            let msg_height = match &message {
                                ConsensusMessage::Proposal(p) => p.height,
                                ConsensusMessage::Vote(v) => v.height,
                                ConsensusMessage::FinalizedBlock(fb) => fb.block.header.height,
                            };
                            let local_height = engine.height();
                            let local_tip = local_height.saturating_sub(1);
                            if block_sync.should_probe_status(from, msg_height, local_tip, Instant::now()) {
                                let _ = bft_p2p.request_sync(from, SyncRequest::GetStatus).await;
                            }
                            let step = engine.on_message(message);
                            let acceptance = consensus_gossip_acceptance(
                                msg_height,
                                local_height,
                                step.as_ref().map(|_| ()),
                            );
                            let provably_invalid = matches!(acceptance, MessageAcceptance::Reject);
                            let _ = bft_p2p.report_validation(message_id, from, acceptance).await;
                            match step {
                                Ok(step_res) => {
                                    if let Some(ev) = step_res.equivocation {
                                        warn!(
                                            validator = %ev.vote_a.validator,
                                            height = ev.vote_a.height,
                                            round = ev.vote_a.round,
                                            "BYZANTINE EQUIVOCATION DETECTED AND VERIFIED"
                                        );
                                    }
                                    for out_msg in step_res.outbound {
                                        let _ = bft_p2p.broadcast_consensus(out_msg).await;
                                    }
                                    if let Some((sealed, _qc)) = step_res.finalized {
                                        if let Ok(ws) = bft_store.load_world_state()
                                            && let Ok(mut mp) = bft_mempool.write()
                                        {
                                            mp.prune_committed(&sealed.block, &ws);
                                        }
                                        let _ = bft_rpc.notify_new_block(&sealed.block);
                                        info!(
                                            height = sealed.block.header.height,
                                            tx_count = sealed.block.header.tx_count,
                                            "BFT FINALIZED block with ML-DSA-87 QC"
                                        );
                                    }
                                }
                                Err(err) => {
                                    warn!(%from, "rejected inbound consensus message: {err}");
                                    // Strike only provably invalid content (the gossip `Reject`
                                    // verdict). Stale, future-height and state-dependent failures
                                    // are `Ignore`d so honest peers are never banned for them.
                                    if provably_invalid {
                                        let _ = bft_p2p
                                            .report_peer_misbehavior(from, format!("invalid consensus msg: {err}"))
                                            .await;
                                    }
                                }
                            }
                        }
                        P2pEvent::SyncRequestReceived { request, channel, .. } => {
                            let response = match request {
                                SyncRequest::GetStatus => match bft_store.chain_meta() {
                                    Ok(meta) => SyncResponse::Status {
                                        chain_id: meta.chain_id,
                                        genesis_hash: meta.genesis_hash,
                                        tip_height: meta.tip_height,
                                        tip_hash: meta.tip_hash,
                                    },
                                    Err(e) => SyncResponse::Error(e.to_string()),
                                },
                                SyncRequest::GetBlocks { from_height, max_blocks } => {
                                    // Served from storage (each QC is persisted atomically with
                                    // its block) and bounded by the response byte budget.
                                    build_blocks_response(from_height, max_blocks, |h| {
                                        load_finalized_block(&bft_store, h).ok().flatten()
                                    })
                                }
                            };
                            let _ = bft_p2p.respond_sync(channel, response).await;
                        }
                        P2pEvent::SyncResponseReceived { peer, response } => {
                            match response {
                                SyncResponse::Status { chain_id, genesis_hash, tip_height, .. } => {
                                    let local_tip = engine.height().saturating_sub(1);
                                    match block_sync.on_status(peer, chain_id, genesis_hash, tip_height, local_tip, Instant::now()) {
                                        Ok(Some((p, req))) => {
                                            let _ = bft_p2p.request_sync(p, req).await;
                                        }
                                        Ok(None) => {}
                                        Err(rejection) => {
                                            warn!(%peer, ?rejection, "peer serves a different chain; disconnecting");
                                            let _ = bft_p2p.disconnect(peer).await;
                                        }
                                    }
                                }
                                SyncResponse::Blocks(finalized_blocks) => {
                                    let mut applied = 0usize;
                                    let mut rejected = false;
                                    for fb in finalized_blocks {
                                        match engine.apply_finalized_block(fb) {
                                            Ok(sealed) => {
                                                applied += 1;
                                                if let Ok(ws) = bft_store.load_world_state()
                                                    && let Ok(mut mp) = bft_mempool.write()
                                                {
                                                    mp.prune_committed(&sealed.block, &ws);
                                                }
                                                let _ = bft_rpc.notify_new_block(&sealed.block);
                                                info!(
                                                    height = sealed.block.header.height,
                                                    "synced BFT finalized block via ML-DSA-87 QC"
                                                );
                                            }
                                            Err(err) => {
                                                warn!("rejected synced block: {err}");
                                                rejected = true;
                                                break;
                                            }
                                        }
                                    }
                                    let local_tip = engine.height().saturating_sub(1);
                                    if let Some((p, req)) = block_sync.on_blocks(peer, applied, rejected, local_tip, Instant::now()) {
                                        let _ = bft_p2p.request_sync(p, req).await;
                                    }
                                }
                                SyncResponse::Error(msg) => {
                                    warn!(%peer, "sync peer returned error: {msg}");
                                    let local_tip = engine.height().saturating_sub(1);
                                    if let Some((p, req)) = block_sync.on_blocks(peer, 0, true, local_tip, Instant::now()) {
                                        let _ = bft_p2p.request_sync(p, req).await;
                                    }
                                }
                            }
                        }
                        P2pEvent::SyncRequestFailed { peer, request, error } => {
                            warn!(%peer, ?request, "sync request failed: {error}");
                            let local_tip = engine.height().saturating_sub(1);
                            if let Some((p, req)) = block_sync.on_request_failed(peer, &request, local_tip, Instant::now()) {
                                let _ = bft_p2p.request_sync(p, req).await;
                            }
                        }
                    }
                }
                _ = sync_ticker.tick() => {
                    let local_tip = engine.height().saturating_sub(1);
                    if let Some((p, req)) = block_sync.poll(local_tip, Instant::now()) {
                        let _ = bft_p2p.request_sync(p, req).await;
                    }
                }
                _ = status_ticker.tick() => {
                    for peer in connected.iter().filter(|p| !block_sync.is_incompatible(p)) {
                        let _ = bft_p2p.request_sync(*peer, SyncRequest::GetStatus).await;
                    }
                }
                _ = tokio::time::sleep_until(wakeup) => {
                    // Drive Tendermint BFT rounds once quorum-capable peers are connected.
                    let now = Instant::now();
                    let min_peers = (engine.validators().quorum_threshold() as usize).saturating_sub(1);
                    if bft_p2p.connected_peers_count() < min_peers {
                        driver.hold_until(now + PEER_GATE_RECHECK);
                        continue;
                    }
                    if rebroadcast_pending {
                        rebroadcast_pending = false;
                        for msg in engine.rebroadcast_messages() {
                            let _ = bft_p2p.broadcast_consensus(msg).await;
                        }
                    }
                    let action = driver.poll(
                        engine.height(),
                        engine.round(),
                        engine.step(),
                        is_proposer,
                        now,
                    );
                    if let DriverAction::Propose { round } = action {
                        let candidate_txs = bft_store
                            .load_world_state()
                            .ok()
                            .and_then(|ws| {
                                bft_mempool
                                    .read()
                                    .ok()
                                    .map(|mp| mp.select_for_block(MAX_BLOCK_TXS, MAX_BLOCK_BYTES, &ws))
                            })
                            .unwrap_or_default();
                        match engine.start_round(round, candidate_txs, current_unix_ms()) {
                            Ok(outbound) => {
                                for msg in outbound {
                                    let _ = bft_p2p.broadcast_consensus(msg).await;
                                }
                            }
                            Err(err) => warn!("BFT start_round failed: {err}"),
                        }
                    } else if action == DriverAction::Timeout {
                        match engine.on_timeout() {
                            Ok(outbound) => {
                                for msg in outbound {
                                    let _ = bft_p2p.broadcast_consensus(msg).await;
                                }
                            }
                            Err(err) => warn!("BFT timeout handling failed: {err}"),
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = bft_p2p.shutdown().await;
                        break;
                    }
                }
            }
        }
    });

    let shutdown_signal = async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C; shutting down Tendermint BFT testnet node...");
        let _ = shutdown_tx.send(true);
    };

    serve_with_shutdown(rpc_addr, service, shutdown_signal).await?;
    let _ = bft_handle.await;
    let _ = tx_handle.await;
    info!("elevad testnet stopped cleanly");
    Ok(())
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
