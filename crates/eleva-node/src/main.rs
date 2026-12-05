use clap::{Parser, Subcommand};
use eleva_consensus::{
    BftStep, ConsensusMessage, TendermintEngine, ValidatorInfo, ValidatorSet,
    load_finalized_block,
};
use eleva_core::{
    DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_BLOCK_BYTES, MAX_BLOCK_TXS,
    MAX_SUPPLY_ATOMIC, Transaction, format_elv, parse_elv,
};
use eleva_crypto::{Address, EncryptedKeystore, KeyPair, Network, SignatureAlgorithm, raw_sha384};
use eleva_mempool::{Mempool, MempoolConfig};
use eleva_network::{
    Multiaddr, P2pConfig, P2pEvent, PeerId, SyncRequest, SyncResponse, build_blocks_response,
    spawn_p2p_with_peers_counter,
};
use eleva_node::sync::{BlockSync, SYNC_STATUS_POLL_INTERVAL};
use eleva_node::{
    ElevaNode, GENESIS_FILENAME, LEDGER_DB_FILENAME, NodeConfig, current_unix_ms,
};
use eleva_rpc::{FaucetConfig, RpcConfig, RpcService, serve_with_shutdown};
use eleva_storage::{LedgerStore, RedbLedgerStore};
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
    /// Multi-node experimental Tendermint BFT testnet validator over libp2p (ML-DSA-87 QCs).
    Testnet {
        #[arg(long)]
        validator_index: u32,
        #[arg(long, default_value_t = 4)]
        validator_count: u32,
        #[arg(long, default_value = "./data/testnet")]
        data_dir: PathBuf,
        #[arg(long, default_value = "/ip4/0.0.0.0/tcp/9000")]
        p2p_listen: String,
        /// Repeatable libp2p bootnode multiaddr(s) to dial on startup.
        #[arg(long = "bootnode")]
        bootnodes: Vec<String>,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc_addr: SocketAddr,
        #[arg(long, default_value_t = 3000)]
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
        Command::Testnet {
            validator_index,
            validator_count,
            data_dir,
            p2p_listen,
            bootnodes,
            rpc_addr,
            block_time_ms,
            faucet_drip_elv,
            faucet_cooldown_secs,
        } => {
            init_tracing();
            run_testnet_validator(
                validator_index,
                validator_count,
                data_dir,
                p2p_listen,
                bootnodes,
                rpc_addr,
                block_time_ms,
                faucet_drip_elv,
                faucet_cooldown_secs,
            )
            .await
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

#[allow(clippy::too_many_arguments)]
async fn run_testnet_validator(
    validator_index: u32,
    validator_count: u32,
    data_dir: PathBuf,
    p2p_listen: String,
    bootnodes: Vec<String>,
    rpc_addr: SocketAddr,
    block_time_ms: u64,
    faucet_drip_elv: String,
    faucet_cooldown_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if validator_count < 4 {
        return Err("Tendermint BFT testnet requires --validator-count >= 4 (n = 3f + 1)".into());
    }
    if validator_index >= validator_count {
        return Err(format!(
            "--validator-index {validator_index} must be < --validator-count {validator_count}"
        )
        .into());
    }

    let listen_addr: Multiaddr = p2p_listen.parse()?;
    let mut boot_addrs = Vec::with_capacity(bootnodes.len());
    for b in bootnodes {
        boot_addrs.push(b.parse::<Multiaddr>()?);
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
    let drip_amount = parse_elv(&faucet_drip_elv)?;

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

    std::fs::create_dir_all(&data_dir)?;
    let db_path = data_dir.join(LEDGER_DB_FILENAME);
    let wal_path = data_dir.join("bft.wal");
    let store = Arc::new(RedbLedgerStore::open_or_create(&db_path)?);
    let mut engine = TendermintEngine::initialize_or_load_with_wal(
        Arc::clone(&store),
        &genesis,
        validators,
        local_kp,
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

    let mut mp_cfg = MempoolConfig::new(Network::Testnet.chain_id());
    mp_cfg.min_tx_fee = DEFAULT_MIN_TX_FEE;
    let mempool = Arc::new(RwLock::new(Mempool::new(mp_cfg)));

    let (tx_gossip_tx, mut tx_gossip_rx) = mpsc::unbounded_channel::<Transaction>();

    let faucet_cfg = if validator_index == 0 {
        Some(FaucetConfig {
            keypair: faucet_kp,
            drip_amount,
            cooldown_secs: faucet_cooldown_secs,
        })
    } else {
        None
    };

    let service = RpcService::new_bft(
        Arc::clone(&store),
        Arc::clone(&mempool),
        RpcConfig::new(Network::Testnet),
        faucet_cfg,
        Some(tx_gossip_tx),
    )?;

    let p2p_cfg = P2pConfig::new(
        Network::Testnet.chain_id(),
        vec![listen_addr],
        boot_addrs,
    );
    let (p2p, mut p2p_events) =
        spawn_p2p_with_peers_counter(p2p_cfg, service.active_peers_handle())?;

    let st = service.status()?;
    println!("========================================================================");
    println!("  PROJECT ELEVA (ELV) — TENDERMINT BFT TESTNET VALIDATOR #{validator_index}/{validator_count}");
    println!("  NOTICE: EXPERIMENTAL TESTNET ONLY — deterministic keys, ZERO real value");
    println!("  Consensus        : Tendermint BFT (quorum >= {}/{validator_count} ML-DSA-87 QCs)", engine.validators().quorum_threshold());
    println!("  Validator addr   : {}", engine.local_address().to_bech32m(Network::Testnet)?);
    println!("  Local PeerId     : {}", p2p.local_peer_id());
    println!("  Tip height       : {} ({})", st.tip_height, st.tip_hash);
    println!("  RPC / WS         : http://{rpc_addr}  |  ws://{rpc_addr}/ws");
    println!("========================================================================\n");

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let bft_store = Arc::clone(&store);
    let bft_mempool = Arc::clone(&mempool);
    let bft_rpc = service.clone();
    let bft_p2p = p2p.clone();
    let cadence = Duration::from_millis(block_time_ms.max(500));
    let mut block_sync = BlockSync::new(Network::Testnet.chain_id(), store.chain_meta()?.genesis_hash);

    let bft_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cadence);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sync_ticker = tokio::time::interval(Duration::from_secs(1));
        sync_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut status_ticker = tokio::time::interval(SYNC_STATUS_POLL_INTERVAL);
        status_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut connected: HashSet<PeerId> = HashSet::new();
        // After a restart, re-broadcast the proposal/votes recorded in the WAL verbatim (never
        // re-signed) once enough peers are connected to hear them.
        let mut rebroadcast_pending = true;

        loop {
            tokio::select! {
                Some(tx) = tx_gossip_rx.recv() => {
                    if let Err(err) = bft_p2p.broadcast_tx(tx).await {
                        warn!("failed to broadcast local RPC tx over libp2p: {err}");
                    }
                }
                Some(ev) = p2p_events.recv() => {
                    match ev {
                        P2pEvent::ListeningOn(addr) => {
                            info!("libp2p listening on {addr}");
                        }
                        P2pEvent::PeerConnected(peer) => {
                            info!(%peer, active_peers = bft_p2p.connected_peers_count(), "peer connected");
                            connected.insert(peer);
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
                        P2pEvent::GossipTransaction { tx, .. } => {
                            if let Ok(sender_acct) = bft_store.get_account(&tx.unsigned.sender)
                                && let Ok(mut mp) = bft_mempool.write()
                            {
                                let _ = mp.submit(tx, sender_acct);
                            }
                        }
                        P2pEvent::GossipConsensus { from, message } => {
                            // Consensus traffic from a height above ours proves we fell behind:
                            // probe the sender's status (rate-limited) to start catch-up sync.
                            let msg_height = match &message {
                                ConsensusMessage::Proposal(p) => p.height,
                                ConsensusMessage::Vote(v) => v.height,
                                ConsensusMessage::FinalizedBlock(fb) => fb.block.header.height,
                            };
                            let local_tip = engine.height().saturating_sub(1);
                            if block_sync.should_probe_status(from, msg_height, local_tip, Instant::now()) {
                                let _ = bft_p2p.request_sync(from, SyncRequest::GetStatus).await;
                            }
                            match engine.on_message(message) {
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
                                    warn!("rejected inbound consensus message: {err}");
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
                _ = ticker.tick() => {
                    // Drive Tendermint BFT rounds once quorum-capable peers are connected.
                    let min_peers = (engine.validators().quorum_threshold() as usize).saturating_sub(1);
                    if bft_p2p.connected_peers_count() < min_peers {
                        continue;
                    }
                    if rebroadcast_pending {
                        rebroadcast_pending = false;
                        for msg in engine.rebroadcast_messages() {
                            let _ = bft_p2p.broadcast_consensus(msg).await;
                        }
                    }
                    let round = engine.round();
                    if engine.step() == BftStep::Propose
                        && engine.validators().proposer_for(engine.height(), round).address == engine.local_address()
                    {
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
                    } else if let Ok(outbound) = engine.on_timeout() {
                        for msg in outbound {
                            let _ = bft_p2p.broadcast_consensus(msg).await;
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
