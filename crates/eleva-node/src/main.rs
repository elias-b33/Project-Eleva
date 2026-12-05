use clap::{Parser, Subcommand};
use eleva_core::{DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC, format_elv};
use eleva_crypto::{Address, EncryptedKeystore, Network};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "elevad",
    about = "Project Eleva (ELV) — Post-Quantum Layer 1 Blockchain Node (M2 Single-Node Devnet)"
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
            let db_path = data_dir.join(eleva_node::LEDGER_DB_FILENAME);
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
            println!("  circulating  : {}", format_elv(state.total_circulating_supply()?));
            println!("  min_tx_fee   : {}", format_elv(meta.min_tx_fee));
            Ok(())
        }
        Command::Balance { data_dir, address } => {
            let db_path = data_dir.join(eleva_node::LEDGER_DB_FILENAME);
            let store = RedbLedgerStore::open_existing(&db_path)?;
            let _meta = store.verify_integrity(None)?;
            let (network, addr) = Address::from_bech32m(&address)?;
            let acct = store.get_account(&addr)?;
            let history = store.get_account_tx_ids(&addr)?;
            println!("Account {} ({:?})", addr.to_bech32m(network)?, network);
            println!("  balance  : {} ({} atomic units)", format_elv(acct.balance), acct.balance);
            println!("  nonce    : {}", acct.nonce);
            println!("  tx_count : {}", history.len());
            Ok(())
        }
    }
}
