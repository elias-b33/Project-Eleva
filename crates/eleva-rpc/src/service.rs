use crate::dto::{
    AccountDto, BlockDetailDto, BlockSummaryDto, ChainEvent, FaucetResponse, HealthDto,
    HybridVaultDto, MempoolDto, NetworkStatusDto, StakingOverviewDto, SubmitTxResponse,
    TransactionDto, ValidatorStakeDto, VestingDto,
};
use crate::error::RpcError;
use eleva_consensus::{ConsensusMode, SingleNodeEngine};
use eleva_core::{
    Block, CanonicalCodec, CoreError, MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_SUPPLY_ATOMIC,
    Transaction, UnsignedTransaction, format_elv,
};
use eleva_crypto::{Address, Hash384, KeyPair, Network, SignatureAlgorithm};
use eleva_mempool::{Mempool, MempoolConfig};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::collections::{HashMap, VecDeque};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};

/// Default maximum write RPC requests permitted per 60-second sliding window.
pub const DEFAULT_MAX_WRITE_REQUESTS_PER_MIN: u32 = 120;

/// Maximum items returned by paginated block/transaction queries.
pub const MAX_PAGE_LIMIT: usize = 100;

/// Maximum pending transactions returned by a single mempool query.
pub const MAX_MEMPOOL_VIEW_LIMIT: usize = 200;

/// Maximum recent blocks scanned when collecting recent transactions.
const MAX_RECENT_TX_BLOCK_SCAN: u64 = 2_000;

/// Number of recent committed blocks used to compute real block-time and TPS metrics.
const THROUGHPUT_WINDOW_BLOCKS: u64 = 20;

/// Broadcast channel capacity for live WebSocket chain events.
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Testnet/devnet faucet configuration.
///
/// The faucet signs genuine ML-DSA-87 transactions from a funded treasury keypair and is
/// strictly forbidden on [`Network::MainnetReserved`].
#[derive(Debug, Clone)]
pub struct FaucetConfig {
    pub keypair: KeyPair,
    pub drip_amount: u64,
    pub cooldown_secs: u64,
}

/// Configuration for [`RpcService`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcConfig {
    pub network: Network,
    pub auto_seal_on_submit: bool,
    pub max_write_requests_per_min: u32,
}

impl RpcConfig {
    pub const fn new(network: Network) -> Self {
        Self {
            network,
            auto_seal_on_submit: false,
            max_write_requests_per_min: DEFAULT_MAX_WRITE_REQUESTS_PER_MIN,
        }
    }
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self::new(Network::Devnet)
    }
}

struct FaucetRuntime {
    config: FaucetConfig,
    address: Address,
    last_drip_by_addr: HashMap<Address, Instant>,
}

enum RpcBackend {
    SingleNode(Mutex<SingleNodeEngine<RedbLedgerStore>>),
    BftShared { store: Arc<RedbLedgerStore> },
}

struct RpcServiceInner {
    config: RpcConfig,
    backend: RpcBackend,
    mempool: Arc<RwLock<Mempool>>,
    faucet: Option<Mutex<FaucetRuntime>>,
    faucet_address: Option<Address>,
    events: broadcast::Sender<ChainEvent>,
    tx_broadcast: Option<mpsc::UnboundedSender<Transaction>>,
    active_peers: Arc<AtomicUsize>,
    started_at: Instant,
    rate_limiter: Mutex<VecDeque<Instant>>,
}

/// Thread-safe Project Eleva RPC service bridging persistent `redb` consensus storage,
/// signature-verified [`Mempool`], live WebSocket event broadcasting, and optional devnet/testnet faucet.
///
/// Lock hierarchy (strictly enforced to prevent deadlocks):
/// 1. `rate_limiter` is always locked alone and immediately released.
/// 2. `faucet` -> `engine` -> `mempool`.
#[derive(Clone)]
pub struct RpcService {
    inner: Arc<RpcServiceInner>,
}

impl RpcService {
    /// Constructs a new [`RpcService`] around an initialized [`SingleNodeEngine`].
    ///
    /// Returns [`RpcError::FaucetDisabled`] if a [`FaucetConfig`] is supplied for
    /// [`Network::MainnetReserved`].
    pub fn new(
        engine: SingleNodeEngine<RedbLedgerStore>,
        config: RpcConfig,
        faucet: Option<FaucetConfig>,
    ) -> Result<Self, RpcError> {
        let chain_cfg = engine.config();
        if chain_cfg.chain_id != config.network.chain_id() {
            return Err(RpcError::BadRequest(format!(
                "engine chain_id 0x{:016x} does not match configured network {:?} (0x{:016x})",
                chain_cfg.chain_id,
                config.network,
                config.network.chain_id()
            )));
        }

        let (faucet_runtime, faucet_address) = match faucet {
            Some(faucet_cfg) => {
                if config.network == Network::MainnetReserved {
                    return Err(RpcError::FaucetDisabled(
                        "faucet cannot be enabled on MainnetReserved".into(),
                    ));
                }
                if faucet_cfg.drip_amount == 0 {
                    return Err(RpcError::BadRequest(
                        "faucet drip_amount must be greater than zero".into(),
                    ));
                }
                let addr = Address::from_public_key(faucet_cfg.keypair.public_key());
                (
                    Some(Mutex::new(FaucetRuntime {
                        config: faucet_cfg,
                        address: addr,
                        last_drip_by_addr: HashMap::new(),
                    })),
                    Some(addr),
                )
            }
            None => (None, None),
        };

        let mut mempool_cfg = MempoolConfig::new(chain_cfg.chain_id);
        mempool_cfg.min_tx_fee = chain_cfg.min_tx_fee;
        let mempool = Mempool::new(mempool_cfg);

        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        Ok(Self {
            inner: Arc::new(RpcServiceInner {
                config,
                backend: RpcBackend::SingleNode(Mutex::new(engine)),
                mempool: Arc::new(RwLock::new(mempool)),
                faucet: faucet_runtime,
                faucet_address,
                events,
                tx_broadcast: None,
                active_peers: Arc::new(AtomicUsize::new(0)),
                started_at: Instant::now(),
                rate_limiter: Mutex::new(VecDeque::new()),
            }),
        })
    }

    /// Constructs a new [`RpcService`] backed by a shared ACID [`RedbLedgerStore`] and
    /// [`Mempool`] driven by an external multi-node Tendermint BFT + `libp2p` loop.
    pub fn new_bft(
        store: Arc<RedbLedgerStore>,
        mempool: Arc<RwLock<Mempool>>,
        config: RpcConfig,
        faucet: Option<FaucetConfig>,
        tx_broadcast: Option<mpsc::UnboundedSender<Transaction>>,
    ) -> Result<Self, RpcError> {
        let meta = store.chain_meta()?;
        if meta.chain_id != config.network.chain_id() {
            return Err(RpcError::BadRequest(format!(
                "store chain_id 0x{:016x} does not match configured network {:?} (0x{:016x})",
                meta.chain_id,
                config.network,
                config.network.chain_id()
            )));
        }

        let (faucet_runtime, faucet_address) = match faucet {
            Some(faucet_cfg) => {
                if config.network == Network::MainnetReserved {
                    return Err(RpcError::FaucetDisabled(
                        "faucet cannot be enabled on MainnetReserved".into(),
                    ));
                }
                if faucet_cfg.drip_amount == 0 {
                    return Err(RpcError::BadRequest(
                        "faucet drip_amount must be greater than zero".into(),
                    ));
                }
                let addr = Address::from_public_key(faucet_cfg.keypair.public_key());
                (
                    Some(Mutex::new(FaucetRuntime {
                        config: faucet_cfg,
                        address: addr,
                        last_drip_by_addr: HashMap::new(),
                    })),
                    Some(addr),
                )
            }
            None => (None, None),
        };

        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        Ok(Self {
            inner: Arc::new(RpcServiceInner {
                config,
                backend: RpcBackend::BftShared { store },
                mempool,
                faucet: faucet_runtime,
                faucet_address,
                events,
                tx_broadcast,
                active_peers: Arc::new(AtomicUsize::new(0)),
                started_at: Instant::now(),
                rate_limiter: Mutex::new(VecDeque::new()),
            }),
        })
    }

    /// Broadcasts a [`ChainEvent::NewBlock`] notification to WebSocket subscribers when an
    /// external BFT consensus engine finalizes a block.
    pub fn notify_new_block(&self, block: &Block) -> Result<(), RpcError> {
        let mode = match self.inner.backend {
            RpcBackend::SingleNode(_) => ConsensusMode::SingleNodeDev,
            RpcBackend::BftShared { .. } => ConsensusMode::TendermintBft,
        };
        let summary = block_to_summary(block, self.inner.config.network, mode)?;
        let _ = self.inner.events.send(ChainEvent::NewBlock {
            height: summary.height,
            hash: summary.hash,
            tx_count: summary.tx_count,
            timestamp_ms: summary.timestamp_ms,
            finality_status: summary.finality_status,
        });
        Ok(())
    }

    pub fn network(&self) -> Network {
        self.inner.config.network
    }

    pub fn config(&self) -> RpcConfig {
        self.inner.config
    }

    pub fn faucet_enabled(&self) -> bool {
        self.inner.faucet.is_some() && self.inner.config.network != Network::MainnetReserved
    }

    pub fn faucet_address(&self) -> Option<Address> {
        self.inner.faucet_address
    }

    /// Subscribes to live [`ChainEvent`] broadcasts (new pending txs and newly committed blocks).
    pub fn subscribe_events(&self) -> broadcast::Receiver<ChainEvent> {
        self.inner.events.subscribe()
    }

    /// Updates the live connected peer count (0 in M3 single-node mode; wired to libp2p in M4).
    pub fn set_active_peers(&self, count: usize) {
        self.inner.active_peers.store(count, Ordering::Relaxed);
    }

    /// Returns a shared handle to the live connected peer counter for P2P networking integration.
    pub fn active_peers_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.inner.active_peers)
    }

    /// Liveness and tip height snapshot for `GET /health`.
    pub fn health(&self) -> Result<HealthDto, RpcError> {
        self.with_store(|store, _| {
            let meta = store.chain_meta()?;
            Ok(HealthDto {
                status: "ok".to_string(),
                network: self.inner.config.network,
                chain_id_hex: format!("0x{:016x}", meta.chain_id),
                tip_height: meta.tip_height,
                uptime_secs: self.inner.started_at.elapsed().as_secs(),
            })
        })
    }

    /// Full chain, supply, mempool, and real throughput snapshot for `GET /api/v1/status`.
    pub fn status(&self) -> Result<NetworkStatusDto, RpcError> {
        let (meta, tip, circulating_supply_atomic, mode, avg_block_time_ms, recent_tps, mempool_tx_count, mempool_bytes) =
            self.with_store(|store, mode| {
                let meta = store.chain_meta()?;
                let tip = store.get_tip_block()?;
                let state = store.load_world_state()?;
                let circulating_supply_atomic = state.total_circulating_supply()?;

                // Compute real avg_block_time_ms & recent_tps ONLY from actual committed block headers.
                let (avg_block_time_ms, recent_tps) = if meta.tip_height < 2 {
                    (None, 0.0)
                } else {
                    let first_height = meta
                        .tip_height
                        .saturating_sub(THROUGHPUT_WINDOW_BLOCKS - 1)
                        .max(1);
                    let first_block = store
                        .get_block_by_height(first_height)?
                        .ok_or_else(|| {
                            RpcError::Internal(format!(
                                "missing committed block at height {first_height}"
                            ))
                        })?;

                    let intervals = meta.tip_height - first_height;
                    let elapsed_ms = tip
                        .header
                        .timestamp_ms
                        .saturating_sub(first_block.header.timestamp_ms);

                    let mut window_txs: u64 = 0;
                    for h in (first_height + 1)..=meta.tip_height {
                        if h == meta.tip_height {
                            window_txs = window_txs.saturating_add(u64::from(tip.header.tx_count));
                        } else if let Some(b) = store.get_block_by_height(h)? {
                            window_txs = window_txs.saturating_add(u64::from(b.header.tx_count));
                        }
                    }

                    let avg_ms = elapsed_ms as f64 / intervals as f64;
                    let tps = if elapsed_ms > 0 {
                        (window_txs as f64) / (elapsed_ms as f64 / 1000.0)
                    } else {
                        0.0
                    };
                    (Some(avg_ms), tps)
                };

                let (mempool_tx_count, mempool_bytes) = {
                    let mp = self.lock_mempool_read()?;
                    (mp.len(), mp.total_bytes())
                };

                Ok((
                    meta,
                    tip,
                    circulating_supply_atomic,
                    mode,
                    avg_block_time_ms,
                    recent_tps,
                    mempool_tx_count,
                    mempool_bytes,
                ))
            })?;

        Ok(NetworkStatusDto {
            network: self.inner.config.network,
            chain_id: meta.chain_id,
            chain_id_hex: format!("0x{:016x}", meta.chain_id),
            consensus_mode: consensus_mode_str(mode),
            signature_algorithm: SignatureAlgorithm::MlDsa87.name().to_string(),
            hash_algorithm: "SHA-384 (NIST FIPS 180-4)".to_string(),
            tip_height: meta.tip_height,
            tip_hash: meta.tip_hash.to_hex(),
            genesis_hash: meta.genesis_hash.to_hex(),
            state_root: tip.header.state_root.to_hex(),
            circulating_supply_atomic,
            circulating_supply_elv: format_elv(circulating_supply_atomic),
            max_supply_atomic: MAX_SUPPLY_ATOMIC,
            max_supply_elv: format_elv(MAX_SUPPLY_ATOMIC),
            total_burned_atomic: meta.total_burned,
            min_tx_fee_atomic: meta.min_tx_fee,
            min_tx_fee_elv: format_elv(meta.min_tx_fee),
            mempool_tx_count,
            mempool_bytes,
            active_peers: self.inner.active_peers.load(Ordering::Relaxed),
            finality_status: finality_status_str(mode),
            avg_block_time_ms,
            recent_tps,
            uptime_secs: self.inner.started_at.elapsed().as_secs(),
            faucet_enabled: self.faucet_enabled(),
        })
    }

    /// Returns up to `limit` committed blocks in descending height order starting from `from_height`
    /// (defaults to current chain tip).
    pub fn latest_blocks(
        &self,
        limit: usize,
        from_height: Option<u64>,
    ) -> Result<Vec<BlockSummaryDto>, RpcError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(MAX_PAGE_LIMIT);
        let network = self.inner.config.network;
        self.with_store(|store, mode| {
            let meta = store.chain_meta()?;
            let start = from_height
                .map(|h| h.min(meta.tip_height))
                .unwrap_or(meta.tip_height);

            let mut out = Vec::with_capacity(capped);
            let mut h = start;
            loop {
                if let Some(block) = store.get_block_by_height(h)? {
                    out.push(block_to_summary(&block, network, mode)?);
                }
                if out.len() >= capped || h == 0 {
                    break;
                }
                h -= 1;
            }
            Ok(out)
        })
    }

    /// Looks up a committed block by decimal height (e.g. `"0"`, `"42"`) or 96-char SHA-384 hex hash.
    pub fn block_by_id(&self, id: &str) -> Result<BlockDetailDto, RpcError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RpcError::BadRequest(
                "block identifier must not be empty".into(),
            ));
        }

        if let Ok(height) = trimmed.parse::<u64>() {
            self.block_by_height(height)
        } else {
            self.block_by_hash(trimmed)
        }
    }

    /// Looks up a committed block strictly by block height.
    pub fn block_by_height(&self, height: u64) -> Result<BlockDetailDto, RpcError> {
        let network = self.inner.config.network;
        self.with_store(|store, mode| {
            let block = store
                .get_block_by_height(height)?
                .ok_or_else(|| RpcError::NotFound(format!("block at height {height} not found")))?;
            block_to_detail(&block, network, mode)
        })
    }

    /// Looks up a committed block strictly by 96-char SHA-384 hex hash.
    pub fn block_by_hash(&self, hash_hex: &str) -> Result<BlockDetailDto, RpcError> {
        let hash = parse_hex_hash(hash_hex, "block hash")?;
        let network = self.inner.config.network;
        self.with_store(|store, mode| {
            let block = store
                .get_block_by_hash(&hash)?
                .ok_or_else(|| RpcError::NotFound(format!("block '{hash}' not found")))?;
            block_to_detail(&block, network, mode)
        })
    }

    /// Returns up to `limit` most recently committed transactions across descending blocks.
    pub fn recent_transactions(&self, limit: usize) -> Result<Vec<TransactionDto>, RpcError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(MAX_PAGE_LIMIT);
        let network = self.inner.config.network;
        self.with_store(|store, mode| {
            let meta = store.chain_meta()?;
            let mut out = Vec::with_capacity(capped);
            let mut h = meta.tip_height;
            let mut scanned: u64 = 0;

            while h > 0 && out.len() < capped && scanned < MAX_RECENT_TX_BLOCK_SCAN {
                if let Some(block) = store.get_block_by_height(h)?
                    && !block.transactions.is_empty()
                {
                    let block_hash = block.hash()?;
                    for tx in block.transactions.iter().rev() {
                        out.push(tx_to_dto(
                            tx,
                            network,
                            Some((block.header.height, &block_hash, mode)),
                            None,
                        )?);
                        if out.len() >= capped {
                            break;
                        }
                    }
                }
                h -= 1;
                scanned += 1;
            }
            Ok(out)
        })
    }

    /// Looks up a transaction by 96-char SHA-384 hex ID, checking committed `redb` storage first
    /// and falling back to the live pending [`Mempool`].
    pub fn transaction_by_id(&self, txid_hex: &str) -> Result<TransactionDto, RpcError> {
        let tx_id = parse_hex_hash(txid_hex, "transaction id")?;
        let network = self.inner.config.network;

        if let Some(dto) = self.with_store(|store, mode| {
            if let Some((tx, loc)) = store.get_transaction(&tx_id)? {
                return Ok(Some(tx_to_dto(
                    &tx,
                    network,
                    Some((loc.block_height, &loc.block_hash, mode)),
                    None,
                )?));
            }
            Ok(None)
        })? {
            return Ok(dto);
        }

        {
            let mp = self.lock_mempool_read()?;
            if let Some(entry) = mp.get(&tx_id) {
                return tx_to_dto(
                    &entry.tx,
                    network,
                    None,
                    Some((entry.tx_id, entry.encoded_bytes)),
                );
            }
        }

        Err(RpcError::NotFound(format!(
            "transaction '{tx_id}' not found"
        )))
    }

    /// Queries balance, replay nonce, confirmed history, and pending transactions for a Bech32m address.
    pub fn account_by_address(&self, address_str: &str) -> Result<AccountDto, RpcError> {
        let addr = self.parse_network_address(address_str)?;
        let network = self.inner.config.network;
        let address_bech32m = addr.to_bech32m(network)?;

        let (acct, confirmed_tx_count, confirmed_txs) = self.with_store(|store, mode| {
            let acct = store.get_account(&addr)?;
            let tx_ids = store.get_account_tx_ids(&addr)?;
            let total_count = tx_ids.len();

            let mut txs = Vec::with_capacity(total_count.min(MAX_PAGE_LIMIT));
            for tx_id in tx_ids.iter().rev().take(MAX_PAGE_LIMIT) {
                if let Some((tx, loc)) = store.get_transaction(tx_id)? {
                    txs.push(tx_to_dto(
                        &tx,
                        network,
                        Some((loc.block_height, &loc.block_hash, mode)),
                        None,
                    )?);
                }
            }
            Ok((acct, total_count, txs))
        })?;

        let pending_txs = {
            let mp = self.lock_mempool_read()?;
            let mut pending = Vec::new();
            for entry in mp.list_pending(mp.len()) {
                if entry.tx.unsigned.sender == addr || entry.tx.unsigned.recipient == addr {
                    pending.push(tx_to_dto(
                        &entry.tx,
                        network,
                        None,
                        Some((entry.tx_id, entry.encoded_bytes)),
                    )?);
                }
            }
            pending
        };

        Ok(AccountDto {
            address_bech32m,
            address_hex: addr.to_hex(),
            balance_atomic: acct.balance,
            balance_elv: format_elv(acct.balance),
            nonce: acct.nonce,
            confirmed_tx_count,
            confirmed_txs,
            pending_txs,
        })
    }

    /// Returns live mempool telemetry and up to `limit` fee-prioritized pending transactions.
    pub fn mempool_view(&self, limit: usize) -> Result<MempoolDto, RpcError> {
        let network = self.inner.config.network;
        let mp = self.lock_mempool_read()?;
        let stats = mp.stats();
        let capped = limit.min(MAX_MEMPOOL_VIEW_LIMIT);
        let mut pending = Vec::with_capacity(capped.min(stats.tx_count));
        for entry in mp.list_pending(capped) {
            pending.push(tx_to_dto(
                &entry.tx,
                network,
                None,
                Some((entry.tx_id, entry.encoded_bytes)),
            )?);
        }
        Ok(MempoolDto { stats, pending })
    }

    /// Queries the protocol-enforced on-chain vesting schedule (if any) for `address_str`.
    pub fn vesting_by_address(&self, address_str: &str) -> Result<VestingDto, RpcError> {
        let addr = self.parse_network_address(address_str)?;
        let network = self.inner.config.network;
        self.with_store(|store, _| {
            let meta = store.chain_meta()?;
            let schedule = store
                .get_vesting_schedule(&addr)?
                .ok_or_else(|| RpcError::NotFound(format!("no vesting schedule for '{address_str}'")))?;
            let acct = store.get_account(&addr)?;
            let vested = schedule.vested_amount(meta.tip_height);
            let remaining_locked = schedule.locked_amount(meta.tip_height);
            let spendable = acct.balance.saturating_sub(remaining_locked);
            Ok(VestingDto {
                beneficiary_bech32m: schedule.beneficiary.to_bech32m(network)?,
                total_locked_atomic: schedule.total_locked,
                total_locked_elv: format_elv(schedule.total_locked),
                vested_atomic: vested,
                vested_elv: format_elv(vested),
                remaining_locked_atomic: remaining_locked,
                remaining_locked_elv: format_elv(remaining_locked),
                spendable_atomic: spendable,
                spendable_elv: format_elv(spendable),
                start_height: schedule.start_height,
                cliff_height: schedule.cliff_height,
                end_height: schedule.end_height,
                current_height: meta.tip_height,
            })
        })
    }

    /// Lists all active native Hybrid Quantum Vaults (`ML-DSA-87 + SLH-DSA`) on chain.
    pub fn list_vaults(&self) -> Result<Vec<HybridVaultDto>, RpcError> {
        let network = self.inner.config.network;
        self.with_store(|store, _| {
            let meta = store.chain_meta()?;
            let vaults = store.list_hybrid_vaults()?;
            let mut out = Vec::with_capacity(vaults.len());
            for v in vaults {
                let sec_alg = v
                    .secondary_slhdsa_addr
                    .algorithm()
                    .map(|a| a.name().to_string())
                    .unwrap_or_else(|_| "SLH-DSA".to_string());
                out.push(HybridVaultDto {
                    vault_id: v.vault_id.to_hex(),
                    primary_mldsa_bech32m: v.primary_mldsa_addr.to_bech32m(network)?,
                    secondary_slhdsa_bech32m: v.secondary_slhdsa_addr.to_bech32m(network)?,
                    secondary_algorithm: sec_alg,
                    balance_atomic: v.balance,
                    balance_elv: format_elv(v.balance),
                    nonce: v.nonce,
                    unlock_height: v.unlock_height,
                    is_unlocked: meta.tip_height >= v.unlock_height,
                    current_height: meta.tip_height,
                });
            }
            Ok(out)
        })
    }

    /// Looks up a native Hybrid Quantum Vault by its 96-hex SHA-384 `vault_id`.
    pub fn vault_by_id(&self, vault_id_hex: &str) -> Result<HybridVaultDto, RpcError> {
        let vault_id = parse_hex_hash(vault_id_hex, "vault id")?;
        let network = self.inner.config.network;
        self.with_store(|store, _| {
            let meta = store.chain_meta()?;
            let v = store
                .get_hybrid_vault(&vault_id)?
                .ok_or_else(|| RpcError::NotFound(format!("hybrid vault '{vault_id}' not found")))?;
            let sec_alg = v
                .secondary_slhdsa_addr
                .algorithm()
                .map(|a| a.name().to_string())
                .unwrap_or_else(|_| "SLH-DSA".to_string());
            Ok(HybridVaultDto {
                vault_id: v.vault_id.to_hex(),
                primary_mldsa_bech32m: v.primary_mldsa_addr.to_bech32m(network)?,
                secondary_slhdsa_bech32m: v.secondary_slhdsa_addr.to_bech32m(network)?,
                secondary_algorithm: sec_alg,
                balance_atomic: v.balance,
                balance_elv: format_elv(v.balance),
                nonce: v.nonce,
                unlock_height: v.unlock_height,
                is_unlocked: meta.tip_height >= v.unlock_height,
                current_height: meta.tip_height,
            })
        })
    }

    /// Returns live on-chain Proof-of-Stake staking, delegation, unbonding, and slashing overview.
    pub fn staking_overview(&self) -> Result<StakingOverviewDto, RpcError> {
        let network = self.inner.config.network;
        self.with_store(|store, _| {
            let meta = store.chain_meta()?;
            let staking = store.load_staking_state()?;
            let mut total_staked: u64 = 0;
            let mut active_count: usize = 0;
            let mut validators = Vec::with_capacity(staking.validators.len());
            for v in staking.validators.values() {
                let total = v.total_stake()?;
                total_staked = total_staked
                    .checked_add(total)
                    .ok_or(CoreError::ArithmeticOverflow)?;
                if !v.jailed && total >= staking.config.min_validator_stake {
                    active_count += 1;
                }
                validators.push(ValidatorStakeDto {
                    address_bech32m: v.address.to_bech32m(network)?,
                    self_stake_atomic: v.self_stake,
                    self_stake_elv: format_elv(v.self_stake),
                    delegated_stake_atomic: v.delegated_stake,
                    delegated_stake_elv: format_elv(v.delegated_stake),
                    total_stake_atomic: total,
                    total_stake_elv: format_elv(total),
                    delegator_count: v.delegators.len(),
                    jailed: v.jailed,
                    slashed_total_atomic: v.slashed_total,
                    slashed_total_elv: format_elv(v.slashed_total),
                });
            }
            let mut total_unbonding: u64 = 0;
            for u in &staking.unbondings {
                total_unbonding = total_unbonding
                    .checked_add(u.amount)
                    .ok_or(CoreError::ArithmeticOverflow)?;
            }
            Ok(StakingOverviewDto {
                min_validator_stake_atomic: staking.config.min_validator_stake,
                min_validator_stake_elv: format_elv(staking.config.min_validator_stake),
                unbonding_blocks: staking.config.unbonding_blocks,
                equivocation_slash_bps: staking.config.equivocation_slash_bps,
                active_validator_count: active_count,
                total_staked_atomic: total_staked,
                total_staked_elv: format_elv(total_staked),
                total_unbonding_atomic: total_unbonding,
                total_unbonding_elv: format_elv(total_unbonding),
                total_burned_atomic: meta.total_burned,
                total_burned_elv: format_elv(meta.total_burned),
                unbonding_entries: staking.unbondings.len(),
                processed_equivocations: staking.processed_evidence.len(),
                validators,
            })
        })
    }

    /// Decodes a canonical ECBE hex-encoded signed transaction, validates its ML-DSA-87 signature
    /// and account state, admits it to the [`Mempool`], broadcasts [`ChainEvent::PendingTx`],
    /// and auto-seals if configured.
    pub fn submit_raw_tx_hex(&self, raw_tx_hex: &str) -> Result<SubmitTxResponse, RpcError> {
        self.check_write_rate_limit()?;

        let clean = strip_hex_prefix(raw_tx_hex.trim());
        if clean.is_empty() {
            return Err(RpcError::BadRequest(
                "raw_tx_hex must not be empty".into(),
            ));
        }
        let raw_bytes = hex::decode(clean)
            .map_err(|e| RpcError::BadRequest(format!("invalid hex encoding in raw_tx_hex: {e}")))?;
        let tx = Transaction::decode_canonical(&raw_bytes)?;
        let encoded_bytes = raw_bytes.len();
        let tx_id = tx.tx_id()?;
        let network = self.inner.config.network;

        let sender_bech32m = tx.unsigned.sender.to_bech32m(network)?;
        let recipient_bech32m = tx.unsigned.recipient.to_bech32m(network)?;
        let amount_elv = format_elv(tx.unsigned.amount);
        let fee_elv = format_elv(tx.unsigned.fee);

        let tx_for_gossip = tx.clone();
        self.with_store(|store, _| {
            if store.get_tx_location(&tx_id)?.is_some() {
                return Err(CoreError::DuplicateTransaction(tx_id).into());
            }
            let sender_acct = store.get_account(&tx.unsigned.sender)?;
            let mut mp = self.lock_mempool_write()?;
            mp.submit(tx, sender_acct)?;
            Ok(())
        })?;

        if let Some(ref gossip_tx) = self.inner.tx_broadcast {
            let _ = gossip_tx.send(tx_for_gossip);
        }

        let _ = self.inner.events.send(ChainEvent::PendingTx {
            tx_id: tx_id.to_hex(),
            sender: sender_bech32m,
            recipient: recipient_bech32m,
            amount_elv,
            fee_elv,
        });

        if self.inner.config.auto_seal_on_submit {
            let _ = self.seal_pending_block()?;
            if let Some(loc) = self.with_store(|store, _| Ok(store.get_tx_location(&tx_id)?))? {
                return Ok(SubmitTxResponse {
                    tx_id: tx_id.to_hex(),
                    status: "confirmed".to_string(),
                    block_height: Some(loc.block_height),
                    encoded_bytes,
                });
            }
        }

        Ok(SubmitTxResponse {
            tx_id: tx_id.to_hex(),
            status: "pending".to_string(),
            block_height: None,
            encoded_bytes,
        })
    }

    /// Selects fee-prioritized executable transactions from the [`Mempool`], seals them via
    /// [`SingleNodeEngine::seal_block`], prunes committed/stale mempool entries, and broadcasts
    /// [`ChainEvent::NewBlock`]. Returns `Ok(None)` if no executable transactions are pending.
    pub fn seal_pending_block(&self) -> Result<Option<BlockSummaryDto>, RpcError> {
        let RpcBackend::SingleNode(ref engine_mutex) = self.inner.backend else {
            // In multi-node Tendermint BFT mode, blocks are finalized via >2/3 ML-DSA-87 QCs,
            // never sealed unilaterally by a single node.
            return Ok(None);
        };
        let network = self.inner.config.network;

        let (summary, event) = {
            let engine = engine_mutex
                .lock()
                .map_err(|_| RpcError::Internal("consensus engine lock poisoned".into()))?;
            let world_state = engine.world_state()?;
            let tip = engine.tip_block()?;
            let mode = engine.mode();

            let mut mp = self.lock_mempool_write()?;
            let selected = mp.select_for_block(MAX_BLOCK_TXS, MAX_BLOCK_BYTES, &world_state);
            if selected.is_empty() {
                return Ok(None);
            }

            let ts = current_unix_ms().max(tip.header.timestamp_ms);
            let sealed = engine.seal_block(selected, ts)?;
            let updated_state = engine.world_state()?;
            mp.prune_committed(&sealed.block, &updated_state);

            let summary = block_to_summary(&sealed.block, network, mode)?;
            let event = ChainEvent::NewBlock {
                height: summary.height,
                hash: summary.hash.clone(),
                tx_count: summary.tx_count,
                timestamp_ms: summary.timestamp_ms,
                finality_status: summary.finality_status.clone(),
            };
            (summary, event)
        };

        let _ = self.inner.events.send(event);
        Ok(Some(summary))
    }

    /// Signs and submits a real ML-DSA-87 testnet/devnet faucet drip to `address_str`, enforces
    /// per-address cooldown and write rate limits, admits the tx to the mempool, and seals
    /// immediately so wallet balances update promptly.
    pub fn request_faucet(&self, address_str: &str) -> Result<FaucetResponse, RpcError> {
        if self.inner.config.network == Network::MainnetReserved {
            return Err(RpcError::FaucetDisabled(
                "faucet is permanently disabled on MainnetReserved".into(),
            ));
        }
        let Some(faucet_mutex) = &self.inner.faucet else {
            return Err(RpcError::FaucetDisabled(
                "faucet is not enabled on this node".into(),
            ));
        };

        self.check_write_rate_limit()?;

        let recipient = self.parse_network_address(address_str)?;
        let network = self.inner.config.network;
        let recipient_bech32m = recipient.to_bech32m(network)?;

        let (tx_id, drip_amount, pending_event) = {
            let mut faucet = faucet_mutex
                .lock()
                .map_err(|_| RpcError::Internal("faucet lock poisoned".into()))?;

            let now = Instant::now();
            let cooldown = Duration::from_secs(faucet.config.cooldown_secs);
            if let Some(&last_drip) = faucet.last_drip_by_addr.get(&recipient) {
                let elapsed = now.saturating_duration_since(last_drip);
                if elapsed < cooldown {
                    let retry_after_secs = cooldown
                        .saturating_sub(elapsed)
                        .as_secs()
                        .max(1);
                    return Err(RpcError::FaucetCooldown { retry_after_secs });
                }
            }

            let faucet_addr = faucet.address;
            let drip_amount = faucet.config.drip_amount;

            let (tx_id, fee_atomic, signed_for_gossip) = self.with_store(|store, _| {
                let meta = store.chain_meta()?;
                let faucet_acct = store.get_account(&faucet_addr)?;
                let mut mp = self.lock_mempool_write()?;

                let pending_count = mp.pending_for_sender(&faucet_addr).len() as u64;
                let next_nonce = faucet_acct
                    .nonce
                    .checked_add(pending_count)
                    .ok_or(CoreError::ArithmeticOverflow)?;

                let unsigned = UnsignedTransaction::new_transfer(
                    meta.chain_id,
                    faucet_addr,
                    recipient,
                    drip_amount,
                    meta.min_tx_fee,
                    next_nonce,
                    b"Eleva Testnet Faucet Drip".to_vec(),
                    faucet.config.keypair.algorithm(),
                )?;
                let signed = unsigned.sign(&faucet.config.keypair)?;
                let tx_for_gossip = signed.clone();
                let tx_id = mp.submit(signed, faucet_acct)?;
                Ok((tx_id, meta.min_tx_fee, tx_for_gossip))
            })?;

            if let Some(ref gossip_tx) = self.inner.tx_broadcast {
                let _ = gossip_tx.send(signed_for_gossip);
            }

            faucet.last_drip_by_addr.insert(recipient, Instant::now());

            let event = ChainEvent::PendingTx {
                tx_id: tx_id.to_hex(),
                sender: faucet_addr.to_bech32m(network)?,
                recipient: recipient_bech32m.clone(),
                amount_elv: format_elv(drip_amount),
                fee_elv: format_elv(fee_atomic),
            };
            (tx_id, drip_amount, event)
        };

        let _ = self.inner.events.send(pending_event);

        // Seal immediately so wallet users see their faucet funds confirmed promptly.
        let _ = self.seal_pending_block()?;

        let block_height =
            self.with_store(|store, _| Ok(store.get_tx_location(&tx_id)?.map(|loc| loc.block_height)))?;

        Ok(FaucetResponse {
            tx_id: tx_id.to_hex(),
            recipient: recipient_bech32m,
            amount_atomic: drip_amount,
            amount_elv: format_elv(drip_amount),
            block_height,
        })
    }

    fn check_write_rate_limit(&self) -> Result<(), RpcError> {
        let mut queue = self
            .inner
            .rate_limiter
            .lock()
            .map_err(|_| RpcError::Internal("rate limiter lock poisoned".into()))?;
        let now = Instant::now();
        let window = Duration::from_secs(60);
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.inner.config.max_write_requests_per_min as usize {
            return Err(RpcError::RateLimited);
        }
        queue.push_back(now);
        Ok(())
    }

    fn parse_network_address(&self, input: &str) -> Result<Address, RpcError> {
        let trimmed = input.trim();
        let (addr_net, addr) = Address::from_bech32m(trimmed)
            .map_err(|e| RpcError::BadRequest(format!("invalid Bech32m address: {e}")))?;
        if addr_net != self.inner.config.network {
            return Err(RpcError::BadRequest(format!(
                "address network {:?} does not match node network {:?}",
                addr_net, self.inner.config.network
            )));
        }
        Ok(addr)
    }

    fn with_store<R>(
        &self,
        f: impl FnOnce(&RedbLedgerStore, ConsensusMode) -> Result<R, RpcError>,
    ) -> Result<R, RpcError> {
        match &self.inner.backend {
            RpcBackend::SingleNode(mutex) => {
                let engine = mutex
                    .lock()
                    .map_err(|_| RpcError::Internal("consensus engine lock poisoned".into()))?;
                f(engine.store(), engine.mode())
            }
            RpcBackend::BftShared { store } => f(store.as_ref(), ConsensusMode::TendermintBft),
        }
    }

    fn lock_mempool_read(&self) -> Result<std::sync::RwLockReadGuard<'_, Mempool>, RpcError> {
        self.inner
            .mempool
            .read()
            .map_err(|_| RpcError::Internal("mempool read lock poisoned".into()))
    }

    fn lock_mempool_write(&self) -> Result<std::sync::RwLockWriteGuard<'_, Mempool>, RpcError> {
        self.inner
            .mempool
            .write()
            .map_err(|_| RpcError::Internal("mempool write lock poisoned".into()))
    }
}

fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn parse_hex_hash(input: &str, label: &str) -> Result<Hash384, RpcError> {
    let clean = strip_hex_prefix(input.trim());
    if clean.len() != Hash384::LEN * 2 {
        return Err(RpcError::BadRequest(format!(
            "invalid {label}: expected {} hex chars, got {}",
            Hash384::LEN * 2,
            clean.len()
        )));
    }
    Hash384::from_str(clean).map_err(|e| RpcError::BadRequest(format!("invalid {label}: {e}")))
}

fn consensus_mode_str(mode: ConsensusMode) -> String {
    match mode {
        ConsensusMode::SingleNodeDev => "SingleNodeDev (ML-DSA-87 Proposer)".to_string(),
        ConsensusMode::TendermintBft => "TendermintBFT (ML-DSA-87 QC)".to_string(),
    }
}

fn finality_status_str(mode: ConsensusMode) -> String {
    match mode {
        ConsensusMode::SingleNodeDev => "SingleNodeCommitted".to_string(),
        ConsensusMode::TendermintBft => "BftFinalized".to_string(),
    }
}

fn format_proposer(proposer: &Address, network: Network) -> Result<String, RpcError> {
    if proposer.is_zero() {
        Ok("genesis".to_string())
    } else {
        Ok(proposer.to_bech32m(network)?)
    }
}

fn tx_to_dto(
    tx: &Transaction,
    network: Network,
    confirmed: Option<(u64, &Hash384, ConsensusMode)>,
    precomputed: Option<(Hash384, usize)>,
) -> Result<TransactionDto, RpcError> {
    let (tx_id, encoded_bytes) = match precomputed {
        Some(pair) => pair,
        None => {
            let encoded = tx.encode_canonical()?;
            let id = tx.tx_id()?;
            (id, encoded.len())
        }
    };
    let u = &tx.unsigned;
    let (status, block_height, block_hash, finality_status) = match confirmed {
        Some((height, hash, mode)) => (
            "confirmed".to_string(),
            Some(height),
            Some(hash.to_hex()),
            finality_status_str(mode),
        ),
        None => (
            "pending".to_string(),
            None,
            None,
            "PendingMempool".to_string(),
        ),
    };

    Ok(TransactionDto {
        tx_id: tx_id.to_hex(),
        status,
        block_height,
        block_hash,
        chain_id: u.chain_id,
        sender_bech32m: u.sender.to_bech32m(network)?,
        recipient_bech32m: u.recipient.to_bech32m(network)?,
        amount_atomic: u.amount,
        amount_elv: format_elv(u.amount),
        fee_atomic: u.fee,
        fee_elv: format_elv(u.fee),
        nonce: u.nonce,
        memo_utf8_lossy: String::from_utf8_lossy(&u.memo).into_owned(),
        memo_hex: hex::encode(&u.memo),
        signature_algorithm: u.sig_alg.name().to_string(),
        encoded_bytes,
        finality_status,
    })
}

fn block_to_summary(
    block: &Block,
    network: Network,
    mode: ConsensusMode,
) -> Result<BlockSummaryDto, RpcError> {
    let h = &block.header;
    let hash = block.hash()?;
    let encoded_bytes = block.encoded_size()?;
    Ok(BlockSummaryDto {
        height: h.height,
        hash: hash.to_hex(),
        prev_hash: h.prev_hash.to_hex(),
        timestamp_ms: h.timestamp_ms,
        tx_merkle_root: h.tx_merkle_root.to_hex(),
        state_root: h.state_root.to_hex(),
        proposer_bech32m: format_proposer(&h.proposer, network)?,
        tx_count: h.tx_count,
        total_fees_atomic: h.total_fees,
        total_fees_elv: format_elv(h.total_fees),
        encoded_bytes,
        finality_status: finality_status_str(mode),
        signature_algorithm: h.proposer_alg.name().to_string(),
    })
}

fn block_to_detail(
    block: &Block,
    network: Network,
    mode: ConsensusMode,
) -> Result<BlockDetailDto, RpcError> {
    let summary = block_to_summary(block, network, mode)?;
    let block_hash = block.hash()?;
    let mut transactions = Vec::with_capacity(block.transactions.len());
    for tx in &block.transactions {
        transactions.push(tx_to_dto(
            tx,
            network,
            Some((block.header.height, &block_hash, mode)),
            None,
        )?);
    }

    Ok(BlockDetailDto {
        height: summary.height,
        hash: summary.hash,
        prev_hash: summary.prev_hash,
        timestamp_ms: summary.timestamp_ms,
        tx_merkle_root: summary.tx_merkle_root,
        state_root: summary.state_root,
        proposer_bech32m: summary.proposer_bech32m,
        tx_count: summary.tx_count,
        total_fees_atomic: summary.total_fees_atomic,
        total_fees_elv: summary.total_fees_elv,
        encoded_bytes: summary.encoded_bytes,
        finality_status: summary.finality_status,
        signature_algorithm: summary.signature_algorithm,
        transactions,
    })
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
