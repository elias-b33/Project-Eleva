use crate::error::NodeError;
use eleva_consensus::{ConsensusMode, SealedBlock, SingleNodeEngine};
use eleva_core::{AccountState, Block, GenesisConfig, Transaction, WorldState};
use eleva_crypto::{Address, Hash384, KeyPair, Network};
use eleva_storage::{ChainMetadata, LedgerStore, RedbLedgerStore, TxLocation};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LEDGER_DB_FILENAME: &str = "ledger.redb";
pub const GENESIS_FILENAME: &str = "genesis.json";

/// Persistent single-node configuration.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub network: Network,
    pub genesis: GenesisConfig,
}

/// Snapshot of live node chain status (real persisted telemetry only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub network: Network,
    pub chain_id: u64,
    pub consensus_mode: String,
    pub tip_height: u64,
    pub tip_hash: Hash384,
    pub genesis_hash: Hash384,
    pub state_root: Hash384,
    pub genesis_supply: u64,
    pub circulating_supply: u64,
    pub total_burned: u64,
    pub min_tx_fee: u64,
    pub proposer: Address,
}

/// Full persistent Project Eleva single-node instance backed by crash-safe ACID `redb`.
pub struct ElevaNode {
    data_dir: PathBuf,
    network: Network,
    engine: SingleNodeEngine<RedbLedgerStore>,
}

#[allow(clippy::result_large_err)]
impl ElevaNode {
    /// Initializes a new node data directory from `config`, or cold-loads an existing directory
    /// after verifying exact genesis match, tip signatures, `state_root`, and supply conservation.
    pub fn start(config: NodeConfig, proposer: KeyPair) -> Result<Self, NodeError> {
        if config.genesis.chain_id != config.network.chain_id() {
            return Err(NodeError::Config(format!(
                "genesis chain_id 0x{:016x} does not match network {:?} (0x{:016x})",
                config.genesis.chain_id,
                config.network,
                config.network.chain_id()
            )));
        }

        fs::create_dir_all(&config.data_dir)?;
        let genesis_path = config.data_dir.join(GENESIS_FILENAME);
        let db_path = config.data_dir.join(LEDGER_DB_FILENAME);

        if genesis_path.exists() {
            let existing_raw = fs::read_to_string(&genesis_path)?;
            let existing: GenesisConfig = serde_json::from_str(&existing_raw)?;
            if existing != config.genesis {
                return Err(NodeError::Config(
                    "on-disk genesis.json does not match supplied GenesisConfig".into(),
                ));
            }
        } else {
            let json = serde_json::to_string_pretty(&config.genesis)?;
            fs::write(&genesis_path, json)?;
        }

        let store = RedbLedgerStore::open_or_create(&db_path)?;
        let engine = SingleNodeEngine::initialize_or_load(store, &config.genesis, proposer)?;

        Ok(Self {
            data_dir: config.data_dir,
            network: config.network,
            engine,
        })
    }

    /// Cold-restarts a node strictly from persisted files (`genesis.json` + `ledger.redb`) on disk.
    pub fn restart(data_dir: impl AsRef<Path>, proposer: KeyPair) -> Result<Self, NodeError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let genesis_path = data_dir.join(GENESIS_FILENAME);
        let db_path = data_dir.join(LEDGER_DB_FILENAME);

        if !genesis_path.exists() {
            return Err(NodeError::Config(format!(
                "missing genesis file at {}",
                genesis_path.display()
            )));
        }
        if !db_path.exists() {
            return Err(NodeError::Config(format!(
                "missing ledger database at {}",
                db_path.display()
            )));
        }

        let genesis_raw = fs::read_to_string(&genesis_path)?;
        let genesis: GenesisConfig = serde_json::from_str(&genesis_raw)?;
        let network = Network::from_chain_id(genesis.chain_id).ok_or_else(|| {
            NodeError::Config(format!("unknown chain_id 0x{:016x}", genesis.chain_id))
        })?;

        let store = RedbLedgerStore::open_existing(&db_path)?;
        let engine = SingleNodeEngine::initialize_or_load(store, &genesis, proposer)?;

        Ok(Self {
            data_dir,
            network,
            engine,
        })
    }

    /// Verifies a signed transaction without mutating state.
    pub fn verify_transaction(&self, tx: &Transaction) -> Result<(), NodeError> {
        self.engine.verify_transaction(tx)?;
        Ok(())
    }

    /// Verifies and seals a single transaction into the next block, persisting atomically to `redb`.
    pub fn submit_transaction(&self, tx: Transaction) -> Result<SealedBlock, NodeError> {
        self.engine.verify_transaction(&tx)?;
        self.submit_batch(vec![tx])
    }

    /// Verifies and seals a batch of transactions into the next block, persisting atomically to `redb`.
    pub fn submit_batch(&self, txs: Vec<Transaction>) -> Result<SealedBlock, NodeError> {
        let tip = self.engine.tip_block()?;
        let ts = current_unix_ms().max(tip.header.timestamp_ms);
        let sealed = self.engine.seal_block(txs, ts)?;
        Ok(sealed)
    }

    /// Runs a full cold integrity audit against on-disk storage (`genesis_hash`, tip signature,
    /// recomputed SHA-384 `state_root`, and global supply conservation invariant).
    pub fn verify_integrity(&self) -> Result<ChainMetadata, NodeError> {
        let meta = self.engine.chain_meta()?;
        let verified = self
            .engine
            .store()
            .verify_integrity(Some(meta.genesis_hash))?;
        Ok(verified)
    }

    pub fn status(&self) -> Result<NodeStatus, NodeError> {
        let meta = self.engine.chain_meta()?;
        let tip = self.engine.tip_block()?;
        let state = self.engine.world_state()?;
        let circulating_supply = state.total_circulating_supply()?;
        let consensus_mode = match self.engine.mode() {
            ConsensusMode::SingleNodeDev => "SingleNodeDev (ML-DSA-87 Proposer)".to_string(),
            ConsensusMode::TendermintBft => "TendermintBFT (ML-DSA-87 QC)".to_string(),
        };

        Ok(NodeStatus {
            network: self.network,
            chain_id: meta.chain_id,
            consensus_mode,
            tip_height: meta.tip_height,
            tip_hash: meta.tip_hash,
            genesis_hash: meta.genesis_hash,
            state_root: tip.header.state_root,
            genesis_supply: meta.genesis_supply,
            circulating_supply,
            total_burned: meta.total_burned,
            min_tx_fee: meta.min_tx_fee,
            proposer: self.engine.proposer_address(),
        })
    }

    pub fn account(&self, addr: &Address) -> Result<AccountState, NodeError> {
        Ok(self.engine.account(addr)?)
    }

    pub fn balance(&self, addr: &Address) -> Result<u64, NodeError> {
        Ok(self.engine.balance(addr)?)
    }

    pub fn nonce(&self, addr: &Address) -> Result<u64, NodeError> {
        Ok(self.engine.nonce(addr)?)
    }

    pub fn world_state(&self) -> Result<WorldState, NodeError> {
        Ok(self.engine.world_state()?)
    }

    pub fn block_by_height(&self, height: u64) -> Result<Option<Block>, NodeError> {
        Ok(self.engine.store().get_block_by_height(height)?)
    }

    pub fn block_by_hash(&self, hash: &Hash384) -> Result<Option<Block>, NodeError> {
        Ok(self.engine.store().get_block_by_hash(hash)?)
    }

    pub fn transaction(&self, tx_id: &Hash384) -> Result<Option<(Transaction, TxLocation)>, NodeError> {
        Ok(self.engine.store().get_transaction(tx_id)?)
    }

    pub fn account_tx_ids(&self, addr: &Address) -> Result<Vec<Hash384>, NodeError> {
        Ok(self.engine.store().get_account_tx_ids(addr)?)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    /// Consumes this node handle and yields its configured [`Network`] and initialized
    /// [`SingleNodeEngine`] for live RPC / networking daemons.
    pub fn into_engine(self) -> (Network, SingleNodeEngine<RedbLedgerStore>) {
        (self.network, self.engine)
    }

    /// Cleanly shuts down the node and closes the underlying `redb` database file handle.
    pub fn shutdown(self) {
        drop(self);
    }
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
