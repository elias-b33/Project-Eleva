//! Project Eleva (`ELV`) — Full 8-Metric System Benchmark & Telemetry Runner.
//!
//! Zero mocks, zero estimates: executes real NIST FIPS 204 ML-DSA-87 signing & verification,
//! exact ECBE serialization, a real 4-node localhost `libp2p 0.57.1` TCP+Noise+Yamux mesh,
//! real end-to-end block production/validation/ACID `redb` commitment, real `sysinfo 0.40.5`
//! process CPU & RSS telemetry, and real 100-block on-disk `ledger.redb` storage growth.

use eleva_consensus::{ConsensusMessage, Proposal};
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, ChainConfig, DEFAULT_MIN_TX_FEE, GenesisAllocation,
    GenesisConfig, MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_MEMO_BYTES, Transaction,
    UnsignedTransaction, produce_block, validate_and_apply_block,
};
use eleva_crypto::{
    Address, KeyPair, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN, Network,
    SignatureAlgorithm, tx_signing_context,
};
use eleva_network::{Multiaddr, P2pConfig, P2pEvent, P2pHandle, spawn_p2p};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::hint::black_box;
use std::time::{Duration, Instant};
use sysinfo::{
    CpuRefreshKind, MINIMUM_CPU_UPDATE_INTERVAL, MemoryRefreshKind, Pid, ProcessRefreshKind,
    ProcessesToUpdate, RefreshKind, System, get_current_pid,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

type BenchResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;
const BYTES_PER_KIB: f64 = 1024.0;
const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const BASE_TIMESTAMP_MS: u64 = 1_750_000_000_000;
const P2P_TIMEOUT: Duration = Duration::from_secs(30);

/// Summary latency statistics computed from raw measured `Duration` samples.
#[derive(Debug, Clone)]
struct LatencyStats {
    samples: usize,
    min_ms: f64,
    mean_ms: f64,
    median_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    ops_per_sec: f64,
}

impl LatencyStats {
    fn from_durations(durations: &[Duration]) -> Self {
        assert!(!durations.is_empty(), "LatencyStats requires >= 1 sample");
        let mut ms: Vec<f64> = durations.iter().map(|d| d.as_secs_f64() * 1_000.0).collect();
        ms.sort_by(f64::total_cmp);

        let samples = ms.len();
        let total_ms: f64 = ms.iter().sum();
        let mean_ms = total_ms / (samples as f64);
        let min_ms = ms[0];
        let max_ms = ms[samples - 1];
        let median_ms = percentile(&ms, 50.0);
        let p95_ms = percentile(&ms, 95.0);
        let p99_ms = percentile(&ms, 99.0);
        let ops_per_sec = if total_ms > 0.0 {
            (samples as f64) / (total_ms / 1_000.0)
        } else {
            0.0
        };

        Self {
            samples,
            min_ms,
            mean_ms,
            median_ms,
            p95_ms,
            p99_ms,
            max_ms,
            ops_per_sec,
        }
    }
}

/// Linear-interpolated percentile over a sorted non-empty slice (`p` in `0.0..=100.0`).
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = (p / 100.0) * ((sorted.len() - 1) as f64);
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    let frac = rank - (lower as f64);
    sorted[lower] + frac * (sorted[upper] - sorted[lower])
}

/// Captures host environment details and tracks real process CPU% and RSS via `sysinfo 0.40.5`.
struct ProcessTelemetry {
    sys: System,
    pid: Pid,
    cpu_model: String,
    logical_cores: usize,
    physical_cores: Option<usize>,
    arch: String,
    os_description: String,
    total_ram_gib: f64,
    last_cpu_refresh: Instant,
    baseline_cpu_pct: f32,
    baseline_rss_bytes: u64,
    peak_rss_bytes: u64,
}

impl ProcessTelemetry {
    fn initialize() -> BenchResult<Self> {
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        )?;
        let pid = get_current_pid()?;

        let logical_cores = sys.cpus().len();
        let cpu_model = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown CPU".to_string());
        let physical_cores = System::physical_core_count().ok();
        let arch = System::cpu_arch();
        let os_description = System::long_os_version().unwrap_or_else(|_| {
            let name = System::name().unwrap_or_else(|_| std::env::consts::OS.to_string());
            let ver = System::os_version().unwrap_or_default();
            format!("{name} {ver}").trim().to_string()
        });
        let total_ram_gib = (sys.total_memory() as f64) / BYTES_PER_GIB;

        // Prime `sysinfo 0.40.5` process CPU counters accurately:
        // 1st refresh registers the process; after >= MINIMUM_CPU_UPDATE_INTERVAL,
        // 2nd refresh snapshots initial kernel/user times; after another interval,
        // 3rd refresh yields a true idle baseline delta.
        let sample_wait = MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(50);
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        std::thread::sleep(sample_wait);
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        std::thread::sleep(sample_wait);
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        let last_cpu_refresh = Instant::now();

        let (baseline_cpu_pct, baseline_rss_bytes) = sys
            .process(pid)
            .map(|p| (p.cpu_usage(), p.memory()))
            .unwrap_or((0.0, 0));

        Ok(Self {
            sys,
            pid,
            cpu_model,
            logical_cores,
            physical_cores,
            arch,
            os_description,
            total_ram_gib,
            last_cpu_refresh,
            baseline_cpu_pct,
            baseline_rss_bytes,
            peak_rss_bytes: baseline_rss_bytes,
        })
    }

    /// Samples current process RSS without disturbing the CPU update interval timer.
    fn sample_rss_mib(&mut self) -> f64 {
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[self.pid]),
            true,
            ProcessRefreshKind::nothing().with_memory(),
        );
        let rss = self
            .sys
            .process(self.pid)
            .map(|p| p.memory())
            .unwrap_or(0);
        if rss > self.peak_rss_bytes {
            self.peak_rss_bytes = rss;
        }
        (rss as f64) / BYTES_PER_MIB
    }

    /// Flushes prior workload CPU deltas, observes a clean quiet interval
    /// (`>= MINIMUM_CPU_UPDATE_INTERVAL`), and returns the fresh pre-burst CPU% reading
    /// right before starting a measured workload burst.
    fn reset_cpu_window(&mut self) -> f32 {
        let min_window = MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(50);
        if let Some(remaining) = min_window.checked_sub(self.last_cpu_refresh.elapsed()) {
            std::thread::sleep(remaining);
        }
        // Flush accumulated CPU time from earlier benchmark phases.
        self.sys
            .refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        // Observe one clean idle window so `pre_burst_cpu_pct` reflects pre-burst idle state
        // and the next sample's delta starts cleanly at the beginning of the burst.
        std::thread::sleep(min_window);
        self.sys
            .refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        self.last_cpu_refresh = Instant::now();
        if let Some(proc_info) = self.sys.process(self.pid) {
            let rss = proc_info.memory();
            if rss > self.peak_rss_bytes {
                self.peak_rss_bytes = rss;
            }
            proc_info.cpu_usage()
        } else {
            0.0
        }
    }

    /// Samples process CPU% and RSS via `System::refresh_processes` if at least
    /// `MINIMUM_CPU_UPDATE_INTERVAL + 25ms` has elapsed since the previous CPU refresh.
    fn try_sample_cpu_and_rss(&mut self) -> Option<(f32, f64)> {
        let min_window = MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(25);
        if self.last_cpu_refresh.elapsed() < min_window {
            return None;
        }
        self.sys
            .refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        self.last_cpu_refresh = Instant::now();
        self.sys.process(self.pid).map(|p| {
            let rss = p.memory();
            if rss > self.peak_rss_bytes {
                self.peak_rss_bytes = rss;
            }
            (p.cpu_usage(), (rss as f64) / BYTES_PER_MIB)
        })
    }

    fn baseline_rss_mib(&self) -> f64 {
        (self.baseline_rss_bytes as f64) / BYTES_PER_MIB
    }

    fn peak_rss_mib(&self) -> f64 {
        (self.peak_rss_bytes as f64) / BYTES_PER_MIB
    }
}

struct Metric1Results {
    keygen: LatencyStats,
    sign_hedged: LatencyStats,
}

struct Metric2Results {
    raw_verify: LatencyStats,
    tx_verify_stateless: LatencyStats,
}

struct Metric3Results {
    pk_bytes: usize,
    sk_bytes: usize,
    sig_bytes: usize,
    tx_memo_0_bytes: usize,
    tx_memo_32_bytes: usize,
    tx_memo_128_bytes: usize,
    header_signed_bytes: usize,
    block_0_txs_bytes: usize,
    block_1_tx_bytes: usize,
    block_10_txs_bytes: usize,
    block_50_txs_bytes: usize,
}

struct Metric4Results {
    latency: LatencyStats,
    block_bytes: usize,
    proposal_wire_bytes: usize,
    txs_per_block: usize,
    blocks_broadcast: usize,
    mesh_rss_mib: f64,
}

struct Metric5And6Results {
    total_txs: usize,
    blocks_executed: usize,
    txs_per_block: usize,
    produce_total_ms: f64,
    validate_total_ms: f64,
    commit_total_ms: f64,
    full_pipeline_total_ms: f64,
    verify_and_commit_total_ms: f64,
    full_pipeline_tps: f64,
    verify_and_commit_tps: f64,
    pre_burst_cpu_pct: f32,
    burst_cpu_samples: Vec<f32>,
    burst_cpu_mean_pct: f32,
    burst_cpu_peak_pct: f32,
    burst_rss_mib: f64,
}

struct StorageCheckpoint {
    height: u64,
    committed_txs: usize,
    file_bytes: u64,
    cumulative_raw_ecbe_bytes: usize,
}

struct Metric8Results {
    checkpoints: Vec<StorageCheckpoint>,
    net_bytes_per_tx: f64,
    gross_bytes_per_tx: f64,
    net_bytes_per_block: f64,
    gross_bytes_per_block: f64,
    storage_amplification_ratio: f64,
    storage_bench_rss_mib: f64,
}

/// Metric 1: 50 real ML-DSA-87 key generations + 100 real hedged ML-DSA-87 signatures.
fn run_metric_1(chain_id: u64) -> BenchResult<Metric1Results> {
    const KEYGEN_ITERS: usize = 50;
    const SIGN_ITERS: usize = 100;

    let mut keygen_durations = Vec::with_capacity(KEYGEN_ITERS);
    let mut last_kp = None;
    for _ in 0..KEYGEN_ITERS {
        let start = Instant::now();
        let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
        keygen_durations.push(start.elapsed());
        last_kp = Some(black_box(kp));
    }
    let signer_kp = last_kp.expect("KEYGEN_ITERS > 0");

    let ctx = tx_signing_context(chain_id);
    let mut sign_durations = Vec::with_capacity(SIGN_ITERS);
    for i in 0..SIGN_ITERS {
        let mut payload = [0u8; 128];
        payload[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let start = Instant::now();
        let sig = signer_kp.sign(black_box(&payload), black_box(&ctx))?;
        sign_durations.push(start.elapsed());
        black_box(sig);
    }

    Ok(Metric1Results {
        keygen: LatencyStats::from_durations(&keygen_durations),
        sign_hedged: LatencyStats::from_durations(&sign_durations),
    })
}

/// Metric 2: 200 real `PublicKey::verify` + 200 real `Transaction::verify_stateless`.
fn run_metric_2(chain_id: u64) -> BenchResult<Metric2Results> {
    const VERIFY_ITERS: usize = 200;

    let sender_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let sender_addr = Address::from_public_key(sender_kp.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());
    let pk = sender_kp.public_key().clone();
    let ctx = tx_signing_context(chain_id);

    // Pre-generate 200 distinct real hedged ML-DSA-87 signatures.
    let mut raw_samples = Vec::with_capacity(VERIFY_ITERS);
    for i in 0..VERIFY_ITERS {
        let mut payload = [0u8; 128];
        payload[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let sig = sender_kp.sign(&payload, &ctx)?;
        raw_samples.push((payload, sig));
    }

    let mut raw_verify_durations = Vec::with_capacity(VERIFY_ITERS);
    for (payload, sig) in &raw_samples {
        let start = Instant::now();
        pk.verify(black_box(payload), black_box(sig), black_box(&ctx))?;
        raw_verify_durations.push(start.elapsed());
    }

    // Pre-sign 200 distinct real ML-DSA-87 transactions for full stateless verification.
    let mut signed_txs = Vec::with_capacity(VERIFY_ITERS);
    for nonce in 0..VERIFY_ITERS as u64 {
        let unsigned = UnsignedTransaction::new_transfer(
            chain_id,
            sender_addr,
            recipient_addr,
            BASE_UNITS_PER_ELV,
            DEFAULT_MIN_TX_FEE,
            nonce,
            b"verify_stateless_bench".to_vec(),
            SignatureAlgorithm::MlDsa87,
        )?;
        signed_txs.push(unsigned.sign(&sender_kp)?);
    }

    let mut tx_verify_durations = Vec::with_capacity(VERIFY_ITERS);
    for tx in &signed_txs {
        let start = Instant::now();
        black_box(tx).verify_stateless(black_box(chain_id), black_box(DEFAULT_MIN_TX_FEE))?;
        tx_verify_durations.push(start.elapsed());
    }

    Ok(Metric2Results {
        raw_verify: LatencyStats::from_durations(&raw_verify_durations),
        tx_verify_stateless: LatencyStats::from_durations(&tx_verify_durations),
    })
}

/// Metric 3: Exact ECBE byte sizes for keys, signatures, transactions, and signed blocks.
fn run_metric_3(chain_id: u64) -> BenchResult<Metric3Results> {
    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let sender_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let sender_addr = Address::from_public_key(sender_kp.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let pk_bytes = sender_kp.public_key().as_bytes().len();
    let sk_bytes = ML_DSA_87_SK_LEN;
    let ctx = tx_signing_context(chain_id);
    let sample_sig = sender_kp.sign(b"eleva-size-check", &ctx)?;
    let sig_bytes = sample_sig.as_bytes().len();

    assert_eq!(pk_bytes, ML_DSA_87_PK_LEN);
    assert_eq!(sig_bytes, ML_DSA_87_SIG_LEN);

    let tx_0 = UnsignedTransaction::new_transfer(
        chain_id,
        sender_addr,
        recipient_addr,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&sender_kp)?;

    let tx_32 = UnsignedTransaction::new_transfer(
        chain_id,
        sender_addr,
        recipient_addr,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        vec![0x45u8; 32],
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&sender_kp)?;

    let tx_128 = UnsignedTransaction::new_transfer(
        chain_id,
        sender_addr,
        recipient_addr,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        2,
        vec![0x45u8; MAX_MEMO_BYTES],
        SignatureAlgorithm::MlDsa87,
    )?
    .sign(&sender_kp)?;

    let tx_memo_0_bytes = tx_0.encoded_size()?;
    let tx_memo_32_bytes = tx_32.encoded_size()?;
    let tx_memo_128_bytes = tx_128.encoded_size()?;

    // Build consensus-valid signed blocks with 0, 1, 10, and 50 real ML-DSA-87 transfers.
    let genesis_config = GenesisConfig {
        chain_id,
        timestamp_ms: BASE_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: sender_addr,
            amount: 10_000 * BASE_UNITS_PER_ELV,
            label: "SizeBenchSender".to_string(),
        }],
    };
    let (genesis_block, genesis_state) = genesis_config.build_genesis()?;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let mut txs_50 = Vec::with_capacity(50);
    for nonce in 0..50u64 {
        let tx = UnsignedTransaction::new_transfer(
            chain_id,
            sender_addr,
            recipient_addr,
            BASE_UNITS_PER_ELV,
            DEFAULT_MIN_TX_FEE,
            nonce,
            Vec::new(),
            SignatureAlgorithm::MlDsa87,
        )?
        .sign(&sender_kp)?;
        txs_50.push(tx);
    }

    let (blk_0, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        Vec::new(),
        &proposer_kp,
        BASE_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )?;
    let (blk_1, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        txs_50[..1].to_vec(),
        &proposer_kp,
        BASE_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )?;
    let (blk_10, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        txs_50[..10].to_vec(),
        &proposer_kp,
        BASE_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )?;
    let (blk_50, _) = produce_block(
        &genesis_block.header,
        &genesis_state,
        txs_50,
        &proposer_kp,
        BASE_TIMESTAMP_MS + 1_000,
        &chain_cfg,
    )?;

    Ok(Metric3Results {
        pk_bytes,
        sk_bytes,
        sig_bytes,
        tx_memo_0_bytes,
        tx_memo_32_bytes,
        tx_memo_128_bytes,
        header_signed_bytes: blk_0.header.encode_canonical()?.len(),
        block_0_txs_bytes: blk_0.encoded_size()?,
        block_1_tx_bytes: blk_1.encoded_size()?,
        block_10_txs_bytes: blk_10.encoded_size()?,
        block_50_txs_bytes: blk_50.encoded_size()?,
    })
}

async fn wait_for_listen_addr(rx: &mut mpsc::Receiver<P2pEvent>) -> BenchResult<Multiaddr> {
    let addr = timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::ListeningOn(addr)) => return Ok::<Multiaddr, String>(addr),
                Some(_) => continue,
                None => return Err("P2P event channel closed before ListeningOn".to_string()),
            }
        }
    })
    .await??;
    Ok(addr)
}

async fn wait_for_gossip_mesh(
    handles: &[P2pHandle],
    rxs: &mut [mpsc::Receiver<P2pEvent>],
    expected_peers: usize,
) -> BenchResult<()> {
    let deadline = Instant::now() + P2P_TIMEOUT;
    loop {
        let ready = handles.iter().all(|h| {
            h.connected_peers_count() >= expected_peers
                && h.gossip_ready_peers_count() >= expected_peers
        });
        if ready {
            // Allow one Gossipsub heartbeat cycle (250ms) so mesh GRAFT control frames settle.
            let settle_until = Instant::now() + Duration::from_millis(350);
            while Instant::now() < settle_until {
                for rx in rxs.iter_mut() {
                    while rx.try_recv().is_ok() {}
                }
                sleep(Duration::from_millis(25)).await;
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for {expected_peers} gossip-ready peers (connected={:?}, gossip_ready={:?})",
                handles
                    .iter()
                    .map(P2pHandle::connected_peers_count)
                    .collect::<Vec<_>>(),
                handles
                    .iter()
                    .map(P2pHandle::gossip_ready_peers_count)
                    .collect::<Vec<_>>()
            )
            .into());
        }
        for rx in rxs.iter_mut() {
            while rx.try_recv().is_ok() {}
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_proposal_block(
    rx: &mut mpsc::Receiver<P2pEvent>,
    expected_height: u64,
    expected_hash: eleva_crypto::Hash384,
) -> BenchResult<()> {
    timeout(P2P_TIMEOUT, async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::GossipConsensus {
                    message: ConsensusMessage::Proposal(proposal),
                    ..
                }) => {
                    if proposal.height == expected_height {
                        let actual_hash = proposal.block.hash()?;
                        if actual_hash != expected_hash {
                            return Err::<(), Box<dyn std::error::Error + Send + Sync>>(
                                format!(
                                    "received block hash mismatch at height {expected_height}: expected {expected_hash}, got {actual_hash}"
                                )
                                .into(),
                            );
                        }
                        return Ok(());
                    }
                }
                Some(_) => continue,
                None => {
                    return Err("peer P2P event channel closed during propagation benchmark".into());
                }
            }
        }
    })
    .await?
}

/// Metric 4: Real localhost 4-node `libp2p 0.57.1` mesh block propagation latency.
async fn run_metric_4(
    chain_id: u64,
    telemetry: &mut ProcessTelemetry,
) -> BenchResult<Metric4Results> {
    const NODE_COUNT: usize = 4;
    const BLOCKS_TO_BROADCAST: usize = 5;
    const TXS_PER_BLOCK: usize = 5;

    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let sender_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let sender_addr = Address::from_public_key(sender_kp.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let genesis_config = GenesisConfig {
        chain_id,
        timestamp_ms: BASE_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: sender_addr,
            amount: 10_000 * BASE_UNITS_PER_ELV,
            label: "P2pBenchSender".to_string(),
        }],
    };
    let (genesis_block, mut state) = genesis_config.build_genesis()?;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    // Pre-produce 5 real signed ML-DSA-87 blocks (each with 5 signed ML-DSA-87 txs, ~44 KB).
    let mut prev_header = genesis_block.header.clone();
    let mut proposals: Vec<(u64, eleva_crypto::Hash384, ConsensusMessage, usize, usize)> =
        Vec::with_capacity(BLOCKS_TO_BROADCAST);

    for blk_idx in 0..BLOCKS_TO_BROADCAST {
        let mut txs = Vec::with_capacity(TXS_PER_BLOCK);
        for tx_idx in 0..TXS_PER_BLOCK {
            let nonce = (blk_idx * TXS_PER_BLOCK + tx_idx) as u64;
            let tx = UnsignedTransaction::new_transfer(
                chain_id,
                sender_addr,
                recipient_addr,
                BASE_UNITS_PER_ELV,
                DEFAULT_MIN_TX_FEE,
                nonce,
                Vec::new(),
                SignatureAlgorithm::MlDsa87,
            )?
            .sign(&sender_kp)?;
            txs.push(tx);
        }

        let ts = BASE_TIMESTAMP_MS + ((blk_idx as u64 + 1) * 1_000);
        let (block, next_state) =
            produce_block(&prev_header, &state, txs, &proposer_kp, ts, &chain_cfg)?;
        let block_hash = block.hash()?;
        let block_size = block.encoded_size()?;
        let height = block.header.height;
        prev_header = block.header.clone();
        state = next_state;

        let proposal = Proposal::sign_new(chain_id, 0, None, block, &proposer_kp)?;
        let msg = ConsensusMessage::Proposal(Box::new(proposal));
        let wire_size = msg.encode_canonical()?.len();
        proposals.push((height, block_hash, msg, block_size, wire_size));
    }

    // Spawn 4 real localhost TCP+Noise+Yamux libp2p nodes.
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse()?;
    let mut handles = Vec::with_capacity(NODE_COUNT);
    let mut rxs = Vec::with_capacity(NODE_COUNT);
    let mut listen_addrs = Vec::with_capacity(NODE_COUNT);

    for _ in 0..NODE_COUNT {
        let (handle, mut rx) =
            spawn_p2p(P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![]))?;
        let addr = wait_for_listen_addr(&mut rx).await?;
        handles.push(handle);
        rxs.push(rx);
        listen_addrs.push(addr);
    }

    // Connect all 4 nodes into a full mesh.
    for (i, handle) in handles.iter().enumerate().skip(1) {
        for addr in listen_addrs.iter().take(i) {
            handle.dial(addr.clone()).await?;
        }
    }
    wait_for_gossip_mesh(&handles, &mut rxs, NODE_COUNT - 1).await?;

    let mesh_rss_mib = telemetry.sample_rss_mib();

    let mut rx_iter = rxs.into_iter();
    let mut rx0 = rx_iter.next().expect("node 0 rx");
    let mut rx1 = rx_iter.next().expect("node 1 rx");
    let mut rx2 = rx_iter.next().expect("node 2 rx");
    let mut rx3 = rx_iter.next().expect("node 3 rx");

    let mut prop_durations = Vec::with_capacity(BLOCKS_TO_BROADCAST);
    let block_bytes = proposals[0].3;
    let proposal_wire_bytes = proposals[0].4;

    for (height, block_hash, msg, _, _) in proposals {
        while rx0.try_recv().is_ok() {}
        let start = Instant::now();
        handles[0].broadcast_consensus(msg).await?;
        tokio::try_join!(
            wait_for_proposal_block(&mut rx1, height, block_hash),
            wait_for_proposal_block(&mut rx2, height, block_hash),
            wait_for_proposal_block(&mut rx3, height, block_hash),
        )?;
        prop_durations.push(start.elapsed());
    }

    for handle in handles {
        let _ = handle.shutdown().await;
    }

    Ok(Metric4Results {
        latency: LatencyStats::from_durations(&prop_durations),
        block_bytes,
        proposal_wire_bytes,
        txs_per_block: TXS_PER_BLOCK,
        blocks_broadcast: BLOCKS_TO_BROADCAST,
        mesh_rss_mib,
    })
}

/// Metrics 5 & 6: Real End-to-End 200-Tx (4 x 50-tx blocks) TPS + `sysinfo 0.40.5` CPU burst telemetry.
fn run_metric_5_and_6(
    chain_id: u64,
    telemetry: &mut ProcessTelemetry,
) -> BenchResult<Metric5And6Results> {
    const NUM_SENDERS: usize = 10;
    const NONCES_PER_SENDER: usize = 20;
    const NUM_BLOCKS: usize = 4;
    const TXS_PER_BLOCK: usize = 50;
    const TOTAL_TXS: usize = NUM_SENDERS * NONCES_PER_SENDER;
    assert_eq!(TOTAL_TXS, NUM_BLOCKS * TXS_PER_BLOCK);

    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let mut sender_kps = Vec::with_capacity(NUM_SENDERS);
    let mut allocations = Vec::with_capacity(NUM_SENDERS);
    for i in 0..NUM_SENDERS {
        let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
        let addr = Address::from_public_key(kp.public_key());
        allocations.push(GenesisAllocation {
            address: addr,
            amount: 10_000 * BASE_UNITS_PER_ELV,
            label: format!("TpsBenchSender-{i}"),
        });
        sender_kps.push((kp, addr));
    }

    let genesis_config = GenesisConfig {
        chain_id,
        timestamp_ms: BASE_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations,
    };
    let (genesis_block, mut state) = genesis_config.build_genesis()?;
    let genesis_hash = genesis_block.hash()?;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let tmp_dir = TempDir::new()?;
    let db_path = tmp_dir.path().join("tps_ledger.redb");
    let store = RedbLedgerStore::open_or_create(&db_path)?;
    store.commit_genesis(&genesis_block, &state, DEFAULT_MIN_TX_FEE)?;

    // Reset CPU sampling baseline right before the sustained 200-tx signing + execution burst.
    let pre_burst_cpu_pct = telemetry.reset_cpu_window();
    let mut burst_cpu_samples: Vec<f32> = Vec::new();
    let mut burst_rss_mib = telemetry.sample_rss_mib();

    // Step 1: Pre-sign 200 real ML-DSA-87 transfers across 10 funded accounts (20 sequential nonces each).
    let mut per_sender_txs: Vec<Vec<Transaction>> = Vec::with_capacity(NUM_SENDERS);
    let mut signed_count = 0usize;
    for (kp, addr) in &sender_kps {
        let mut txs = Vec::with_capacity(NONCES_PER_SENDER);
        for nonce in 0..NONCES_PER_SENDER as u64 {
            let tx = UnsignedTransaction::new_transfer(
                chain_id,
                *addr,
                recipient_addr,
                BASE_UNITS_PER_ELV,
                DEFAULT_MIN_TX_FEE,
                nonce,
                Vec::new(),
                SignatureAlgorithm::MlDsa87,
            )?
            .sign(kp)?;
            txs.push(tx);
            signed_count += 1;
            if signed_count.is_multiple_of(25)
                && let Some((cpu, rss)) = telemetry.try_sample_cpu_and_rss()
            {
                burst_cpu_samples.push(cpu);
                burst_rss_mib = burst_rss_mib.max(rss);
            }
        }
        per_sender_txs.push(txs);
    }

    // Partition into 4 consecutive blocks of 50 transactions (5 consecutive nonces per sender per block).
    let nonces_per_block = NONCES_PER_SENDER / NUM_BLOCKS;
    let mut blocks_tx_batches: Vec<Vec<Transaction>> = Vec::with_capacity(NUM_BLOCKS);
    for blk_idx in 0..NUM_BLOCKS {
        let mut batch = Vec::with_capacity(TXS_PER_BLOCK);
        let nonce_start = blk_idx * nonces_per_block;
        let nonce_end = nonce_start + nonces_per_block;
        for sender_txs in &per_sender_txs {
            batch.extend_from_slice(&sender_txs[nonce_start..nonce_end]);
        }
        assert_eq!(batch.len(), TXS_PER_BLOCK);
        blocks_tx_batches.push(batch);
    }

    // Step 2: Measure end-to-end execution of 4 consecutive 50-tx blocks through the FULL pipeline:
    //   produce_block -> independent validate_and_apply_block -> atomic RedbLedgerStore::commit_block
    let mut prev_header = genesis_block.header.clone();
    let mut produce_total = Duration::ZERO;
    let mut validate_total = Duration::ZERO;
    let mut commit_total = Duration::ZERO;

    for (blk_idx, batch) in blocks_tx_batches.iter().cloned().enumerate() {
        let ts = BASE_TIMESTAMP_MS + ((blk_idx as u64 + 1) * 1_000);

        let t0 = Instant::now();
        let (block, _produced_state) =
            produce_block(&prev_header, &state, batch, &proposer_kp, ts, &chain_cfg)?;
        produce_total += t0.elapsed();

        let t1 = Instant::now();
        let validated_state = validate_and_apply_block(&prev_header, &state, &block, &chain_cfg)?;
        validate_total += t1.elapsed();

        let t2 = Instant::now();
        store.commit_block(&block, &validated_state)?;
        commit_total += t2.elapsed();

        prev_header = block.header;
        state = validated_state;

        // Sample CPU & RSS between blocks (outside TPS timers) when >= MINIMUM_CPU_UPDATE_INTERVAL elapsed.
        if let Some((cpu, rss)) = telemetry.try_sample_cpu_and_rss() {
            burst_cpu_samples.push(cpu);
            burst_rss_mib = burst_rss_mib.max(rss);
        } else {
            burst_rss_mib = burst_rss_mib.max(telemetry.sample_rss_mib());
        }
    }

    // Ensure at least 2 active-load CPU samples were captured (without diluting CPU% via sleep):
    // if an ultra-fast CPU completed the entire 200-tx burst faster than MINIMUM_CPU_UPDATE_INTERVAL,
    // continue genuine ML-DSA-87 stateless transaction verifications (outside TPS timing) until the
    // OS CPU sampling interval elapses.
    let all_txs: Vec<&Transaction> = blocks_tx_batches.iter().flatten().collect();
    let mut verify_cursor = 0usize;
    while burst_cpu_samples.len() < 2 {
        all_txs[verify_cursor % all_txs.len()]
            .verify_stateless(chain_id, DEFAULT_MIN_TX_FEE)?;
        verify_cursor += 1;
        if verify_cursor.is_multiple_of(16)
            && let Some((cpu, rss)) = telemetry.try_sample_cpu_and_rss()
        {
            burst_cpu_samples.push(cpu);
            burst_rss_mib = burst_rss_mib.max(rss);
        }
    }

    // Confirm full ACID persistence & cryptographic integrity of all 4 committed blocks.
    let verified_meta = store.verify_integrity(Some(genesis_hash))?;
    assert_eq!(verified_meta.tip_height, NUM_BLOCKS as u64);
    store.close()?;

    let produce_total_ms = produce_total.as_secs_f64() * 1_000.0;
    let validate_total_ms = validate_total.as_secs_f64() * 1_000.0;
    let commit_total_ms = commit_total.as_secs_f64() * 1_000.0;
    let verify_and_commit_total = validate_total + commit_total;
    let full_pipeline_total = produce_total + verify_and_commit_total;

    let full_pipeline_total_ms = full_pipeline_total.as_secs_f64() * 1_000.0;
    let verify_and_commit_total_ms = verify_and_commit_total.as_secs_f64() * 1_000.0;
    let full_pipeline_tps = (TOTAL_TXS as f64) / full_pipeline_total.as_secs_f64();
    let verify_and_commit_tps = (TOTAL_TXS as f64) / verify_and_commit_total.as_secs_f64();

    let burst_cpu_mean_pct =
        burst_cpu_samples.iter().sum::<f32>() / (burst_cpu_samples.len() as f32);
    let burst_cpu_peak_pct = burst_cpu_samples
        .iter()
        .copied()
        .fold(0.0_f32, f32::max);

    Ok(Metric5And6Results {
        total_txs: TOTAL_TXS,
        blocks_executed: NUM_BLOCKS,
        txs_per_block: TXS_PER_BLOCK,
        produce_total_ms,
        validate_total_ms,
        commit_total_ms,
        full_pipeline_total_ms,
        verify_and_commit_total_ms,
        full_pipeline_tps,
        verify_and_commit_tps,
        pre_burst_cpu_pct,
        burst_cpu_samples,
        burst_cpu_mean_pct,
        burst_cpu_peak_pct,
        burst_rss_mib,
    })
}

/// Metric 8: Real 100-block (500 ML-DSA-87 txs) on-disk `ledger.redb` storage growth benchmark.
fn run_metric_8(
    chain_id: u64,
    telemetry: &mut ProcessTelemetry,
) -> BenchResult<Metric8Results> {
    const TOTAL_BLOCKS: u64 = 100;
    const TXS_PER_BLOCK: usize = 5;
    const CHECKPOINT_HEIGHTS: [u64; 4] = [0, 10, 50, 100];

    let proposer_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let mut senders = Vec::with_capacity(TXS_PER_BLOCK);
    let mut allocations = Vec::with_capacity(TXS_PER_BLOCK);
    for i in 0..TXS_PER_BLOCK {
        let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
        let addr = Address::from_public_key(kp.public_key());
        allocations.push(GenesisAllocation {
            address: addr,
            amount: 10_000 * BASE_UNITS_PER_ELV,
            label: format!("StorageSender-{i}"),
        });
        senders.push((kp, addr));
    }

    let genesis_config = GenesisConfig {
        chain_id,
        timestamp_ms: BASE_TIMESTAMP_MS,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations,
    };
    let (genesis_block, mut state) = genesis_config.build_genesis()?;
    let genesis_hash = genesis_block.hash()?;
    let chain_cfg = ChainConfig {
        chain_id,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
    };

    let tmp_dir = TempDir::new()?;
    let db_path = tmp_dir.path().join("ledger.redb");
    let store = RedbLedgerStore::open_or_create(&db_path)?;
    store.commit_genesis(&genesis_block, &state, DEFAULT_MIN_TX_FEE)?;

    let mut cumulative_raw_ecbe_bytes = genesis_block.encoded_size()?;
    let mut checkpoints = Vec::with_capacity(CHECKPOINT_HEIGHTS.len());
    let genesis_file_bytes = std::fs::metadata(&db_path)?.len();
    checkpoints.push(StorageCheckpoint {
        height: 0,
        committed_txs: 0,
        file_bytes: genesis_file_bytes,
        cumulative_raw_ecbe_bytes,
    });

    let mut prev_header = genesis_block.header.clone();
    let mut storage_bench_rss_mib = telemetry.sample_rss_mib();

    for height in 1..=TOTAL_BLOCKS {
        let nonce = height - 1;
        let mut txs = Vec::with_capacity(TXS_PER_BLOCK);
        for (kp, addr) in &senders {
            let tx = UnsignedTransaction::new_transfer(
                chain_id,
                *addr,
                recipient_addr,
                BASE_UNITS_PER_ELV,
                DEFAULT_MIN_TX_FEE,
                nonce,
                Vec::new(),
                SignatureAlgorithm::MlDsa87,
            )?
            .sign(kp)?;
            txs.push(tx);
        }

        let ts = BASE_TIMESTAMP_MS + (height * 1_000);
        let (block, _staged) =
            produce_block(&prev_header, &state, txs, &proposer_kp, ts, &chain_cfg)?;
        let validated_state = validate_and_apply_block(&prev_header, &state, &block, &chain_cfg)?;
        cumulative_raw_ecbe_bytes += block.encoded_size()?;
        store.commit_block(&block, &validated_state)?;

        prev_header = block.header;
        state = validated_state;

        if CHECKPOINT_HEIGHTS.contains(&height) {
            let file_bytes = std::fs::metadata(&db_path)?.len();
            checkpoints.push(StorageCheckpoint {
                height,
                committed_txs: (height as usize) * TXS_PER_BLOCK,
                file_bytes,
                cumulative_raw_ecbe_bytes,
            });
            storage_bench_rss_mib = storage_bench_rss_mib.max(telemetry.sample_rss_mib());
        }
    }

    let final_meta = store.verify_integrity(Some(genesis_hash))?;
    assert_eq!(final_meta.tip_height, TOTAL_BLOCKS);
    store.close()?;

    let final_cp = checkpoints.last().expect("final checkpoint");
    let net_growth_bytes = final_cp.file_bytes.saturating_sub(genesis_file_bytes) as f64;
    let gross_bytes = final_cp.file_bytes as f64;
    let total_txs = final_cp.committed_txs as f64;
    let total_blocks = TOTAL_BLOCKS as f64;

    let net_bytes_per_tx = net_growth_bytes / total_txs;
    let gross_bytes_per_tx = gross_bytes / total_txs;
    let net_bytes_per_block = net_growth_bytes / total_blocks;
    let gross_bytes_per_block = gross_bytes / total_blocks;
    let storage_amplification_ratio = gross_bytes / (final_cp.cumulative_raw_ecbe_bytes as f64);

    Ok(Metric8Results {
        checkpoints,
        net_bytes_per_tx,
        gross_bytes_per_tx,
        net_bytes_per_block,
        gross_bytes_per_block,
        storage_amplification_ratio,
        storage_bench_rss_mib,
    })
}

fn format_build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug (unoptimized)"
    } else {
        "release (lto=thin, codegen-units=1, overflow-checks=true)"
    }
}

#[allow(clippy::too_many_arguments)]
fn print_markdown_report(
    telemetry: &ProcessTelemetry,
    post_crypto_rss_mib: f64,
    m1: &Metric1Results,
    m2: &Metric2Results,
    m3: &Metric3Results,
    m4: &Metric4Results,
    m56: &Metric5And6Results,
    m8: &Metric8Results,
) {
    let rustc_version = env!("ELEVA_RUSTC_VERSION");
    let physical_cores_str = telemetry
        .physical_cores
        .map(|n| n.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let norm_peak_cpu = if telemetry.logical_cores > 0 {
        m56.burst_cpu_peak_pct / (telemetry.logical_cores as f32)
    } else {
        m56.burst_cpu_peak_pct
    };
    let norm_mean_cpu = if telemetry.logical_cores > 0 {
        m56.burst_cpu_mean_pct / (telemetry.logical_cores as f32)
    } else {
        m56.burst_cpu_mean_pct
    };

    println!("# Project Eleva (`ELV`) — Measured 8-Metric System Benchmark Report");
    println!();
    println!("## Host & Build Environment");
    println!("| Parameter | Measured Value |");
    println!("| :--- | :--- |");
    println!("| **CPU Model** | {} |", telemetry.cpu_model);
    println!(
        "| **CPU Cores / Arch** | {} logical ({} physical), `{}` |",
        telemetry.logical_cores, physical_cores_str, telemetry.arch
    );
    println!("| **System RAM** | {:.2} GiB |", telemetry.total_ram_gib);
    println!("| **Operating System** | {} |", telemetry.os_description);
    println!("| **Rust Compiler** | `{}` |", rustc_version);
    println!("| **Build Profile** | `{}` |", format_build_profile());
    println!(
        "| **Protocol Bounds** | `MAX_BLOCK_BYTES = {} B`, `MAX_BLOCK_TXS = {}`, `MAX_MEMO_BYTES = {} B` |",
        MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_MEMO_BYTES
    );
    println!();

    println!("## Metric 1 & 2 — ML-DSA-87 (NIST FIPS 204) Keygen, Signing & Verification");
    println!(
        "| Operation | Samples | Min (ms) | Mean (ms) | Median p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for (label, s) in [
        ("ML-DSA-87 KeyGen (`KeyPair::generate`)", &m1.keygen),
        ("ML-DSA-87 Hedged Sign (`KeyPair::sign`)", &m1.sign_hedged),
        ("ML-DSA-87 Raw Verify (`PublicKey::verify`)", &m2.raw_verify),
        (
            "Full Stateless Tx Verify (`Transaction::verify_stateless`)",
            &m2.tx_verify_stateless,
        ),
    ] {
        println!(
            "| {label} | {} | {:.4} | {:.4} | {:.4} | {:.4} | {:.4} | {:.1} |",
            s.samples, s.min_ms, s.mean_ms, s.median_ms, s.p95_ms, s.p99_ms, s.ops_per_sec
        );
    }
    println!();

    println!("## Metric 3 — Exact Canonical ECBE Sizes (Bytes)");
    println!("| Artifact | Exact Bytes | KiB |");
    println!("| :--- | ---: | ---: |");
    for (label, bytes) in [
        ("ML-DSA-87 Public Key (`ML_DSA_87_PK_LEN`)", m3.pk_bytes),
        ("ML-DSA-87 Secret Key (`ML_DSA_87_SK_LEN`)", m3.sk_bytes),
        ("ML-DSA-87 Signature (`ML_DSA_87_SIG_LEN`)", m3.sig_bytes),
        ("Signed `Transaction` (0-byte memo)", m3.tx_memo_0_bytes),
        ("Signed `Transaction` (32-byte memo)", m3.tx_memo_32_bytes),
        (
            "Signed `Transaction` (128-byte max memo)",
            m3.tx_memo_128_bytes,
        ),
        ("Signed `BlockHeader` (height >= 1)", m3.header_signed_bytes),
        ("Signed `Block` (0 txs, empty)", m3.block_0_txs_bytes),
        ("Signed `Block` (1 tx, 0-byte memo)", m3.block_1_tx_bytes),
        ("Signed `Block` (10 txs, 0-byte memo)", m3.block_10_txs_bytes),
        ("Signed `Block` (50 txs, 0-byte memo)", m3.block_50_txs_bytes),
    ] {
        println!(
            "| {label} | {} B | {:.2} KiB |",
            bytes,
            (bytes as f64) / BYTES_PER_KIB
        );
    }
    println!();

    println!(
        "## Metric 4 — Block Propagation Latency (4-Node Localhost `libp2p 0.57.1` TCP+Noise+Yamux Mesh)"
    );
    println!("| Metric | Measured Value |");
    println!("| :--- | :--- |");
    println!("| **Topology** | 4-node full mesh (Node 0 -> 3 peers over `/eleva/v1/consensus`) |");
    println!(
        "| **Workload** | {} real ML-DSA-87 blocks x {} real ML-DSA-87 txs/block |",
        m4.blocks_broadcast, m4.txs_per_block
    );
    println!(
        "| **Block ECBE Size / Proposal Wire Size** | {} B ({:.2} KiB) / {} B ({:.2} KiB) |",
        m4.block_bytes,
        (m4.block_bytes as f64) / BYTES_PER_KIB,
        m4.proposal_wire_bytes,
        (m4.proposal_wire_bytes as f64) / BYTES_PER_KIB
    );
    println!(
        "| **All-3-Peers Propagation Latency (min / median / mean / max)** | {:.3} ms / {:.3} ms / {:.3} ms / {:.3} ms |",
        m4.latency.min_ms, m4.latency.median_ms, m4.latency.mean_ms, m4.latency.max_ms
    );
    println!();

    println!("## Metric 5 — Transactions Per Second (Measured End-to-End 200-Tx Pipeline)");
    println!("| Pipeline Scope | Blocks x Txs | Total Wall Time (ms) | Measured TPS |");
    println!("| :--- | :--- | ---: | ---: |");
    println!(
        "| **Full Pipeline** (`produce_block` + `validate_and_apply_block` + ACID `redb` commit) | {} x {} ({} txs) | {:.2} | **{:.2} tx/s** |",
        m56.blocks_executed,
        m56.txs_per_block,
        m56.total_txs,
        m56.full_pipeline_total_ms,
        m56.full_pipeline_tps
    );
    println!(
        "| **Verification + Commit Only** (`validate_and_apply_block` + ACID `redb` commit) | {} x {} ({} txs) | {:.2} | **{:.2} tx/s** |",
        m56.blocks_executed,
        m56.txs_per_block,
        m56.total_txs,
        m56.verify_and_commit_total_ms,
        m56.verify_and_commit_tps
    );
    println!(
        "| *Stage Breakdown*: `produce_block` / `validate_and_apply_block` / `redb::commit_block` | 4 blocks | {:.2} / {:.2} / {:.2} ms | — |",
        m56.produce_total_ms, m56.validate_total_ms, m56.commit_total_ms
    );
    println!();

    println!("## Metric 6 & 7 — Process CPU Consumption & Memory Usage (`sysinfo 0.40.5`)");
    println!("| Telemetry Metric | Measured Value |");
    println!("| :--- | :--- |");
    println!(
        "| **Baseline Idle Process CPU%** | {:.2}% (single-core scale; {} logical cores) |",
        telemetry.baseline_cpu_pct, telemetry.logical_cores
    );
    println!(
        "| **Pre-Burst Process CPU%** | {:.2}% |",
        m56.pre_burst_cpu_pct
    );
    println!(
        "| **Sustained 200-Tx Burst Mean CPU%** | {:.2}% ({:.2}% of total {}-core capacity; {} samples) |",
        m56.burst_cpu_mean_pct,
        norm_mean_cpu,
        telemetry.logical_cores,
        m56.burst_cpu_samples.len()
    );
    println!(
        "| **Sustained 200-Tx Burst Peak CPU%** | {:.2}% ({:.2}% of total {}-core capacity) |",
        m56.burst_cpu_peak_pct, norm_peak_cpu, telemetry.logical_cores
    );
    println!(
        "| **Baseline Process RSS** | {:.2} MiB |",
        telemetry.baseline_rss_mib()
    );
    println!(
        "| **Post-Crypto Microbench RSS** | {:.2} MiB |",
        post_crypto_rss_mib
    );
    println!(
        "| **Active 4-Node `libp2p` Mesh RSS** | {:.2} MiB |",
        m4.mesh_rss_mib
    );
    println!("| **200-Tx Burst RSS** | {:.2} MiB |", m56.burst_rss_mib);
    println!(
        "| **100-Block Storage Bench RSS** | {:.2} MiB |",
        m8.storage_bench_rss_mib
    );
    println!(
        "| **Peak Process RSS (Overall)** | **{:.2} MiB** |",
        telemetry.peak_rss_mib()
    );
    println!();

    println!("## Metric 8 — Persistent Storage Growth (Real On-Disk `ledger.redb`, 100 Blocks / 500 Txs)");
    println!(
        "| Checkpoint | Committed Txs | On-Disk `ledger.redb` (Bytes) | On-Disk (MiB) | Cumulative Raw ECBE Blocks (Bytes) |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: |");
    for cp in &m8.checkpoints {
        let label = if cp.height == 0 {
            "Block 0 (Genesis)".to_string()
        } else {
            format!("Block {}", cp.height)
        };
        println!(
            "| {label} | {} | {} B | {:.3} MiB | {} B |",
            cp.committed_txs,
            cp.file_bytes,
            (cp.file_bytes as f64) / BYTES_PER_MIB,
            cp.cumulative_raw_ecbe_bytes
        );
    }
    println!();
    println!("| Derived Storage Efficiency Metric | Measured Value |");
    println!("| :--- | :--- |");
    println!(
        "| **Net Disk Growth per ML-DSA-87 Tx** `(Block100 - Block0) / 500` | {:.1} B/tx ({:.2} KiB/tx) |",
        m8.net_bytes_per_tx,
        m8.net_bytes_per_tx / BYTES_PER_KIB
    );
    println!(
        "| **Gross On-Disk Size per ML-DSA-87 Tx** `Block100 / 500` | {:.1} B/tx ({:.2} KiB/tx) |",
        m8.gross_bytes_per_tx,
        m8.gross_bytes_per_tx / BYTES_PER_KIB
    );
    println!(
        "| **Net Disk Growth per Block (5 txs)** `(Block100 - Block0) / 100` | {:.1} B/block ({:.2} KiB/block) |",
        m8.net_bytes_per_block,
        m8.net_bytes_per_block / BYTES_PER_KIB
    );
    println!(
        "| **Gross On-Disk Size per Block (5 txs)** `Block100 / 100` | {:.1} B/block ({:.2} KiB/block) |",
        m8.gross_bytes_per_block,
        m8.gross_bytes_per_block / BYTES_PER_KIB
    );
    println!(
        "| **On-Disk / Raw ECBE Amplification Ratio** | {:.2}x (includes `redb` B-tree pages, `tx_index`, `account_tx_history`, `accounts`) |",
        m8.storage_amplification_ratio
    );
}

fn run_timing_audit_cli() {
    const SAMPLES_PER_CLASS: usize = 2_000;
    let rustc_version = env!("ELEVA_RUSTC_VERSION");
    let report = eleva_crypto::side_channel::run_dudect_timing_suite(SAMPLES_PER_CLASS);

    println!("# Project Eleva (`ELV`) — Dudect-Style Welch's t-test Timing Side-Channel Audit");
    println!();
    println!("| Parameter | Value |");
    println!("| :--- | :--- |");
    println!(
        "| **Host Target** | `{}` / `{}` |",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("| **Rust Compiler** | `{rustc_version}` |");
    println!("| **Build Profile** | `{}` |", format_build_profile());
    println!("| **Samples per Class** | `{SAMPLES_PER_CLASS}` (balanced pseudorandom interleaving) |");
    println!(
        "| **Significance Cutoff** | `|t| < {:.1}` (Dudect two-sided $p < 10^{{-5}}$) |",
        eleva_crypto::side_channel::DUDECT_THRESHOLD
    );
    println!();
    println!(
        "| Operation | Samples/Class | Mean Class A (ns) | Mean Class B (ns) | Welch `t` | `|t|` | Threshold | Status |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |");
    for case in &report.cases {
        let status = if case.within_threshold {
            "PASS (|t| < 4.5)"
        } else if case.name == "ml_dsa_87_verify_mismatch" {
            "EXPECTED PUBLIC EARLY-REJECT*"
        } else {
            "REVIEW (|t| >= 4.5)"
        };
        println!(
            "| `{}` | {} | {:.2} | {:.2} | {:+.3} | {:.3} | {:.1} | {} |",
            case.name,
            case.samples_per_class,
            case.mean_a_ns,
            case.mean_b_ns,
            case.t_statistic,
            case.abs_t,
            case.threshold,
            status
        );
    }
    println!();
    println!(
        "*Note on `ml_dsa_87_verify_mismatch`: ML-DSA-87 verification processes strictly public \
         inputs (`pk`, `msg`, `ctx`, `sig`). Per NIST FIPS 204 Algorithm 8 (`Verify_internal`), \
         corrupting the trailing hint-vector byte (`sig[4626]`) fails `HintBitUnpack` (`h = ⊥`) \
         before NTT/SHAKE256, confirming this Welch detector identifies real execution-time \
         divergence without indicating any secret-key leakage."
    );
    println!();
    println!("## Methodology");
    println!("{}", report.methodology);
    println!();
    println!("## Honest Assurance Caveat");
    println!("{}", report.honest_caveat);
}

#[tokio::main]
async fn main() -> BenchResult<()> {
    if std::env::args().any(|a| a == "--timing-audit") {
        run_timing_audit_cli();
        return Ok(());
    }

    let chain_id = Network::Testnet.chain_id();

    let mut telemetry = ProcessTelemetry::initialize()?;

    // Metrics 1 & 2: ML-DSA-87 keygen, hedged signing, raw verification, and full stateless tx verification.
    let m1 = run_metric_1(chain_id)?;
    let m2 = run_metric_2(chain_id)?;
    let post_crypto_rss_mib = telemetry.sample_rss_mib();

    // Metric 3: Exact canonical ECBE byte sizes.
    let m3 = run_metric_3(chain_id)?;

    // Metric 4: Real 4-node localhost libp2p mesh propagation latency.
    let m4 = run_metric_4(chain_id, &mut telemetry).await?;

    // Metrics 5 & 6: Real 200-tx (4 x 50-tx blocks) end-to-end TPS + CPU consumption during burst.
    let m56 = run_metric_5_and_6(chain_id, &mut telemetry)?;

    // Metric 8 (+ Metric 7 RSS tracking): 100-block / 500-tx real ledger.redb storage growth.
    let m8 = run_metric_8(chain_id, &mut telemetry)?;
    let _final_rss_mib = telemetry.sample_rss_mib();

    // Emit complete human-readable Markdown report.
    print_markdown_report(
        &telemetry,
        post_crypto_rss_mib,
        &m1,
        &m2,
        &m3,
        &m4,
        &m56,
        &m8,
    );

    Ok(())
}
