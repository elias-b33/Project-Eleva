"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowUpRight,
  Blocks,
  Coins,
  Cpu,
  Flame,
  Gauge,
  Layers,
  Lock,
  Network as NetworkIcon,
  Radio,
  RefreshCw,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { FinalityBadge, NetworkBadge } from "@/components/Badges";
import { CopyButton } from "@/components/CopyButton";
import { OfflineBanner } from "@/components/OfflineBanner";
import { TransactionTable } from "@/components/TransactionTable";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  formatAtomicInt,
  formatAtomicToElv,
  formatBytes,
  formatElvDisplay,
  formatExactAtomicFromElv,
  formatRelativeTime,
  formatThroughput,
  formatTimestampUtc,
  formatUptime,
  isGenesisProposer,
  truncateMiddle,
} from "@/lib/format";
import { fetchBlocks, fetchRecentTxs } from "@/lib/rpc";
import type { BlockSummaryDto, TransactionDto } from "@/lib/types";

type TxFilter = "all" | "pending" | "confirmed";

export default function DashboardPage() {
  const {
    rpcUrl,
    status,
    mempool,
    connectionState,
    wsState,
    liveEvents,
    refreshNonce,
    refreshNow,
  } = useElevaNetwork();

  const [blocks, setBlocks] = useState<BlockSummaryDto[]>([]);
  const [recentTxs, setRecentTxs] = useState<TransactionDto[]>([]);
  const [listsLoading, setListsLoading] = useState(true);
  const [listsError, setListsError] = useState<string | null>(null);
  const [txFilter, setTxFilter] = useState<TxFilter>("all");
  const [manualRefreshing, setManualRefreshing] = useState(false);

  const loadDashboardLists = useCallback(async () => {
    try {
      const [nextBlocks, nextTxs] = await Promise.all([
        fetchBlocks(rpcUrl, 15),
        fetchRecentTxs(rpcUrl, 15),
      ]);
      setBlocks(nextBlocks);
      setRecentTxs(nextTxs);
      setListsError(null);
    } catch (err) {
      setBlocks([]);
      setRecentTxs([]);
      setListsError(
        err instanceof Error ? err.message : "Failed to load chain lists."
      );
    } finally {
      setListsLoading(false);
    }
  }, [rpcUrl]);

  useEffect(() => {
    if (connectionState === "disconnected") {
      setBlocks([]);
      setRecentTxs([]);
      setListsLoading(false);
      return;
    }
    if (connectionState === "connected") {
      void loadDashboardLists();
    }
  }, [connectionState, refreshNonce, loadDashboardLists]);

  const handleManualRefresh = async () => {
    setManualRefreshing(true);
    try {
      await refreshNow();
      await loadDashboardLists();
    } finally {
      setManualRefreshing(false);
    }
  };

  const pendingTxs = useMemo(() => mempool?.pending ?? [], [mempool]);

  const combinedTxs = useMemo(() => {
    if (txFilter === "pending") return pendingTxs;
    if (txFilter === "confirmed") return recentTxs;
    const seen = new Set<string>();
    const merged: TransactionDto[] = [];
    for (const tx of pendingTxs) {
      seen.add(tx.tx_id);
      merged.push(tx);
    }
    for (const tx of recentTxs) {
      if (!seen.has(tx.tx_id)) {
        merged.push(tx);
      }
    }
    return merged.slice(0, 20);
  }, [pendingTxs, recentTxs, txFilter]);

  const throughput = useMemo(() => {
    if (!status) return null;
    return formatThroughput(
      status.recent_tps,
      status.avg_block_time_ms,
      status.tip_height
    );
  }, [status]);

  const supplyPercent = useMemo(() => {
    if (!status || status.max_supply_atomic <= 0) return 0;
    return Math.min(
      100,
      Math.max(
        0,
        (status.circulating_supply_atomic / status.max_supply_atomic) * 100
      )
    );
  }, [status]);

  const latestEvent = liveEvents[0] ?? null;

  return (
    <div className="space-y-6">
      {/* Offline Banner (zero mock fallback) */}
      {connectionState === "disconnected" ? <OfflineBanner /> : null}

      {/* Network Health Strip */}
      <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c]/95 px-4 py-3.5 shadow-lg shadow-black/20">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
            <div className="flex items-center gap-2">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  connectionState === "connected"
                    ? "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]"
                    : connectionState === "connecting"
                      ? "bg-amber-400 animate-pulse"
                      : "bg-rose-500"
                }`}
              />
              <span className="font-semibold text-white">
                {connectionState === "connected"
                  ? "Healthy"
                  : connectionState === "connecting"
                    ? "Connecting…"
                    : "Disconnected"}
              </span>
            </div>

            {status ? <NetworkBadge network={status.network} /> : null}

            <div className="flex items-center gap-1.5 text-slate-400">
              <span>Chain ID:</span>
              <span className="font-mono text-slate-200">
                {status ? status.chain_id_hex : "—"}
              </span>
            </div>

            <div className="flex items-center gap-1.5 text-slate-400">
              <span>Consensus:</span>
              <span className="font-mono text-slate-200">
                {status ? status.consensus_mode : "—"}
              </span>
            </div>

            <div className="flex items-center gap-1.5 text-slate-400">
              <span>Finality:</span>
              {status ? (
                <FinalityBadge status={status.finality_status} />
              ) : (
                <span className="font-mono text-slate-400">—</span>
              )}
            </div>

            <div className="flex items-center gap-1.5 text-slate-400">
              <span>Uptime:</span>
              <span className="font-mono text-slate-200 tabular-nums">
                {status ? formatUptime(status.uptime_secs) : "—"}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] ${
                wsState === "connected"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700/80 bg-slate-900/70 text-slate-400"
              }`}
              title="WebSocket event subscription (/ws)"
            >
              <Radio className="h-3 w-3" />
              {wsState === "connected" ? "WS Live" : "Polling"}
            </span>
            <button
              type="button"
              onClick={() => void handleManualRefresh()}
              disabled={manualRefreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-cyan-500/50 hover:text-white disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${manualRefreshing ? "animate-spin" : ""}`}
              />
              Refresh
            </button>
          </div>
        </div>

        {/* Real-time WS Event Ticker (only displayed when real WS events have arrived) */}
        {latestEvent ? (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-2.5 text-xs">
            <span className="inline-flex items-center gap-1 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
              <Zap className="h-3 w-3" />
              Live Event
            </span>
            {latestEvent.event.type === "NewBlock" ? (
              <span className="text-slate-300">
                Committed block{" "}
                <Link
                  href={`/block/${latestEvent.event.height}`}
                  className="font-mono font-semibold text-cyan-300 hover:underline"
                >
                  #{latestEvent.event.height.toLocaleString()}
                </Link>{" "}
                ({latestEvent.event.tx_count}{" "}
                {latestEvent.event.tx_count === 1 ? "tx" : "txs"} ·{" "}
                <span className="font-mono text-slate-400">
                  {truncateMiddle(latestEvent.event.hash, 10, 8)}
                </span>
                )
              </span>
            ) : (
              <span className="text-slate-300">
                Pending tx{" "}
                <Link
                  href={`/tx/${latestEvent.event.tx_id}`}
                  className="font-mono font-semibold text-amber-300 hover:underline"
                >
                  {truncateMiddle(latestEvent.event.tx_id, 10, 8)}
                </Link>{" "}
                ({formatElvDisplay(latestEvent.event.amount_elv)})
              </span>
            )}
            <span className="ml-auto font-mono text-[11px] text-slate-500">
              {formatRelativeTime(latestEvent.receivedAtMs)}
            </span>
          </div>
        ) : null}
      </section>

      {/* Core Metrics Grid */}
      <section aria-label="Network Metrics" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {/* 1. Block Height & Finality */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Block Height & Finality
            </span>
            <Blocks className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-3">
            {status ? (
              <Link
                href={`/block/${status.tip_height}`}
                className="font-mono text-3xl font-bold tracking-tight text-white hover:text-cyan-300 transition tabular-nums"
              >
                #{status.tip_height.toLocaleString()}
              </Link>
            ) : (
              <span className="font-mono text-3xl font-bold text-slate-600">
                —
              </span>
            )}
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            {status ? (
              <>
                <FinalityBadge status={status.finality_status} />
                <Link
                  href={`/block/${status.tip_hash}`}
                  className="font-mono text-[11px] text-slate-400 hover:text-cyan-300 hover:underline"
                  title={status.tip_hash}
                >
                  {truncateMiddle(status.tip_hash, 8, 6)}
                </Link>
              </>
            ) : (
              <span className="text-xs text-slate-500">
                Awaiting live node connection
              </span>
            )}
          </div>
        </div>

        {/* 2. Circulating / Max Supply */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Circulating / Max Supply
            </span>
            <Coins className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <div className="font-mono text-lg font-bold text-white tabular-nums">
              {status ? formatElvDisplay(status.circulating_supply_elv) : "—"}
            </div>
            <div className="mt-0.5 font-mono text-xs text-slate-400 tabular-nums">
              {status
                ? `/ ${formatElvDisplay(status.max_supply_elv)}`
                : "Max cap unavailable offline"}
            </div>
          </div>
          {status ? (
            <div className="mt-3 space-y-2">
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all duration-500"
                  style={{ width: `${supplyPercent.toFixed(2)}%` }}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-400 tabular-nums">
                <span title="Exact circulating atomic units">
                  {formatExactAtomicFromElv(
                    status.circulating_supply_elv,
                    status.circulating_supply_atomic
                  )}{" "}
                  atomic
                </span>
                <span
                  className="inline-flex items-center gap-1 text-amber-300/90"
                  title={`Burned: ${formatAtomicToElv(status.total_burned_atomic)}`}
                >
                  <Flame className="h-3 w-3" />
                  Burned: {formatAtomicInt(status.total_burned_atomic)} atomic
                </span>
              </div>
            </div>
          ) : (
            <p className="mt-3 text-xs text-slate-500">
              Exact integer conservation verified by consensus state
            </p>
          )}
        </div>

        {/* 3. Active Peers / Nodes */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active Peers / Nodes
            </span>
            <NetworkIcon className="h-4 w-4 text-violet-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2.5">
            <span className="font-mono text-3xl font-bold text-white tabular-nums">
              {status ? status.active_peers.toLocaleString() : "—"}
            </span>
            <span className="text-xs text-slate-400">
              {status
                ? status.active_peers === 1
                  ? "connected peer"
                  : "connected peers"
                : ""}
            </span>
          </div>
          <p className="mt-3 text-xs text-slate-400">
            {status
              ? status.consensus_mode.includes("SingleNode")
                ? "Single-node local devnet (0 remote libp2p peers expected)."
                : `Live libp2p peers reported by ${status.network} validator.`
              : "Connect to a node to inspect live peer count."}
          </p>
        </div>

        {/* 4. Transaction Fees */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Transaction Fees
            </span>
            <Activity className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">
              Protocol Minimum Fee
            </div>
            <div className="mt-0.5 font-mono text-lg font-bold text-white tabular-nums">
              {status ? formatElvDisplay(status.min_tx_fee_elv) : "—"}
            </div>
            {status ? (
              <div className="font-mono text-[11px] text-slate-400 tabular-nums">
                {formatAtomicInt(status.min_tx_fee_atomic)} atomic units
              </div>
            ) : null}
          </div>
          <div className="mt-3 grid grid-cols-3 gap-2 border-t border-slate-800/80 pt-3 font-mono text-[11px]">
            <div>
              <div className="text-slate-500">MP Min</div>
              <div className="text-slate-200 tabular-nums">
                {mempool?.stats.min_fee != null
                  ? formatAtomicToElv(mempool.stats.min_fee).replace(" ELV", "")
                  : "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500">MP Med</div>
              <div className="text-slate-200 tabular-nums">
                {mempool?.stats.median_fee != null
                  ? formatAtomicToElv(mempool.stats.median_fee).replace(
                      " ELV",
                      ""
                    )
                  : "—"}
              </div>
            </div>
            <div>
              <div className="text-slate-500">MP Max</div>
              <div className="text-slate-200 tabular-nums">
                {mempool?.stats.max_fee != null
                  ? formatAtomicToElv(mempool.stats.max_fee).replace(" ELV", "")
                  : "—"}
              </div>
            </div>
          </div>
        </div>

        {/* 5. Throughput & Latency */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Throughput & Block Time
            </span>
            <Gauge className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-3 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-bold text-white tabular-nums">
              {throughput ? throughput.tpsLabel : "—"}
            </span>
            <span
              className={`font-mono text-sm font-semibold tabular-nums ${
                throughput?.awaitingBlocks ? "text-amber-300" : "text-cyan-300"
              }`}
            >
              {throughput ? throughput.blockTimeLabel : "—"}
            </span>
          </div>
          <p className="mt-3 text-xs text-slate-400">
            {throughput
              ? throughput.blockTimeSublabel
              : "Measured strictly from committed block headers (never simulated)."}
          </p>
        </div>

        {/* 6. Live Mempool Queue */}
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Live Mempool
            </span>
            <Link
              href="/mempool"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Inspect
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-bold text-white tabular-nums">
              {mempool
                ? mempool.stats.tx_count.toLocaleString()
                : status
                  ? status.mempool_tx_count.toLocaleString()
                  : "—"}
            </span>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {mempool ? `/ ${mempool.stats.max_txs.toLocaleString()} txs` : "pending"}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between font-mono text-[11px] text-slate-400 tabular-nums">
            <span>
              Size:{" "}
              {mempool
                ? `${formatBytes(mempool.stats.total_bytes)} / ${formatBytes(mempool.stats.max_bytes)}`
                : status
                  ? formatBytes(status.mempool_bytes)
                  : "—"}
            </span>
            <span>
              Senders: {mempool ? mempool.stats.unique_senders : "—"}
            </span>
          </div>
        </div>
      </section>

      {/* Post-Quantum Cryptography Panel */}
      <section className="rounded-2xl border border-cyan-500/25 bg-gradient-to-br from-[#0b1626] via-[#0b111c] to-[#0b111c] p-5 shadow-lg shadow-black/25">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/15 text-cyan-300">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-white">
                Post-Quantum Cryptographic Suite
              </h2>
              <p className="text-xs text-slate-400">
                NIST-standardized quantum-resistant authentication & state commitments
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-medium text-cyan-200">
            <Lock className="h-3 w-3" />
            NIST Security Level 5 · Crypto-Agile
          </span>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <div className="rounded-xl border border-slate-800/80 bg-[#070c14]/80 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
              <Cpu className="h-3.5 w-3.5" />
              Active Signature Scheme
            </div>
            <div className="mt-1.5 font-mono text-sm font-semibold text-white">
              {status?.signature_algorithm ?? "ML-DSA-87 (NIST FIPS 204)"}
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-300">
              <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5">
                PK: 2,592 B
              </span>
              <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5">
                Sig: 4,627 B
              </span>
              <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5">
                Domain-Separated
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#070c14]/80 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-violet-300">
              Hash & Merkle Commitment
            </div>
            <div className="mt-1.5 font-mono text-sm font-semibold text-white">
              {status?.hash_algorithm ?? "SHA-384 (NIST FIPS 180-4)"}
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-300">
              <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5">
                Digest: 48 B (96 hex)
              </span>
              <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5">
                192-bit Grover PQ
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#070c14]/80 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
              Algorithm Agility & Roots
            </div>
            <div className="mt-1.5 text-xs text-slate-300">
              <span className="font-mono text-slate-100">FIPS 205 SLH-DSA</span>{" "}
              (SHA2-256s / SHAKE-256s) agility slots reserved in protocol codec.
            </div>
            {status ? (
              <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-400">
                <div className="flex items-center justify-between gap-2">
                  <span>State Root:</span>
                  <span className="flex items-center gap-1.5 text-slate-200">
                    <span title={status.state_root}>
                      {truncateMiddle(status.state_root, 8, 6)}
                    </span>
                    <CopyButton value={status.state_root} />
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span>Genesis:</span>
                  <span className="flex items-center gap-1.5">
                    <Link
                      href="/block/0"
                      className="text-cyan-300 hover:underline"
                      title={status.genesis_hash}
                    >
                      {truncateMiddle(status.genesis_hash, 8, 6)}
                    </Link>
                    <CopyButton value={status.genesis_hash} />
                  </span>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </section>

      {/* Latest Blocks Table */}
      <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Blocks className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Latest Blocks</h2>
            {blocks.length > 0 ? (
              <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400 tabular-nums">
                Showing {blocks.length}
              </span>
            ) : null}
          </div>
          <Link
            href="/blocks"
            className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            View all blocks
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        {connectionState === "disconnected" ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            Connect to an Eleva node to stream committed blocks.
          </div>
        ) : listsLoading && blocks.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            Loading latest blocks from {rpcUrl}…
          </div>
        ) : listsError ? (
          <div className="px-6 py-8 text-center text-sm text-rose-300">
            {listsError}
          </div>
        ) : blocks.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            No blocks returned by node.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800/80 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-3 pl-5 pr-3">Height</th>
                  <th className="px-3 py-3">Block Hash (SHA-384)</th>
                  <th className="px-3 py-3">Proposer</th>
                  <th className="px-3 py-3 text-right">Txs</th>
                  <th className="px-3 py-3 text-right">Total Fees</th>
                  <th className="px-3 py-3 text-right">Size</th>
                  <th className="px-3 py-3">Finality</th>
                  <th className="py-3 pl-3 pr-5 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {blocks.map((block) => (
                  <tr
                    key={block.hash}
                    className="transition-colors hover:bg-slate-800/35"
                  >
                    <td className="whitespace-nowrap py-3 pl-5 pr-3 font-mono text-xs font-semibold tabular-nums">
                      <Link
                        href={`/block/${block.height}`}
                        className="text-cyan-300 hover:text-cyan-200 hover:underline"
                      >
                        #{block.height.toLocaleString()}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-xs">
                      <div className="flex items-center gap-1.5">
                        <Link
                          href={`/block/${block.hash}`}
                          className="text-slate-200 hover:text-cyan-300 hover:underline"
                          title={block.hash}
                        >
                          {truncateMiddle(block.hash, 12, 8)}
                        </Link>
                        <CopyButton value={block.hash} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-xs">
                      {isGenesisProposer(block.proposer_bech32m) ? (
                        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300">
                          Genesis
                        </span>
                      ) : (
                        <Link
                          href={`/address/${block.proposer_bech32m}`}
                          className="text-slate-300 hover:text-cyan-300 hover:underline"
                          title={block.proposer_bech32m}
                        >
                          {truncateMiddle(block.proposer_bech32m, 10, 6)}
                        </Link>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-xs text-slate-100 tabular-nums">
                      {block.tx_count.toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-xs text-slate-300 tabular-nums">
                      {formatElvDisplay(block.total_fees_elv)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-xs text-slate-400 tabular-nums">
                      {formatBytes(block.encoded_bytes)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <FinalityBadge status={block.finality_status} />
                    </td>
                    <td
                      className="whitespace-nowrap py-3 pl-3 pr-5 text-right font-mono text-xs text-slate-400 tabular-nums"
                      title={formatTimestampUtc(block.timestamp_ms)}
                    >
                      {formatRelativeTime(block.timestamp_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Latest Transactions & Live Mempool */}
      <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Layers className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">
              Latest Transactions & Live Mempool
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-slate-800 bg-[#070b12] p-0.5 text-xs">
              {(
                [
                  {
                    key: "all",
                    label: "All",
                    count: pendingTxs.length + recentTxs.length,
                  },
                  {
                    key: "pending",
                    label: "Pending",
                    count: pendingTxs.length,
                  },
                  {
                    key: "confirmed",
                    label: "Confirmed",
                    count: recentTxs.length,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => setTxFilter(tab.key)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition ${
                    txFilter === tab.key
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                    {tab.count}
                  </span>
                </button>
              ))}
            </div>

            <Link
              href="/mempool"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Mempool
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>

        <div className="p-2">
          {connectionState === "disconnected" ? (
            <div className="px-6 py-10 text-center text-sm text-slate-400">
              Connect to an Eleva node to view live mempool and confirmed transactions.
            </div>
          ) : listsLoading && combinedTxs.length === 0 ? (
            <div className="px-6 py-10 text-center text-sm text-slate-400">
              Loading recent transactions…
            </div>
          ) : (
            <TransactionTable
              transactions={combinedTxs}
              emptyMessage={
                txFilter === "pending"
                  ? "Mempool is currently empty (0 pending transactions)."
                  : "No transactions committed yet on this chain."
              }
            />
          )}
        </div>
      </section>
    </div>
  );
}
