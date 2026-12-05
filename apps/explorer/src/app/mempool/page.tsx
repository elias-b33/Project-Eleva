"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Database,
  Layers,
  Radio,
  RefreshCw,
  Users,
} from "lucide-react";
import { OfflineBanner } from "@/components/OfflineBanner";
import { TransactionTable } from "@/components/TransactionTable";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  formatAtomicInt,
  formatAtomicToElv,
  formatBytes,
} from "@/lib/format";
import { fetchMempool } from "@/lib/rpc";
import type { MempoolDto } from "@/lib/types";

function CapacityBar({
  label,
  currentLabel,
  maxLabel,
  ratio,
  accentClass,
}: {
  label: string;
  currentLabel: string;
  maxLabel: string;
  ratio: number;
  accentClass: string;
}) {
  const clampedPct = Math.min(100, Math.max(0, ratio * 100));
  return (
    <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          {label}
        </span>
        <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums">
          {clampedPct.toFixed(1)}%
        </span>
      </div>
      <div className="mt-2.5 flex items-baseline justify-between gap-2 font-mono tabular-nums">
        <span className="text-xl font-bold text-white">{currentLabel}</span>
        <span className="text-xs text-slate-400">/ {maxLabel}</span>
      </div>
      <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
        <div
          className={`h-full rounded-full transition-all duration-500 ${accentClass}`}
          style={{ width: `${clampedPct.toFixed(2)}%` }}
        />
      </div>
    </div>
  );
}

export default function MempoolPage() {
  const { rpcUrl, connectionState, wsState, refreshNonce } = useElevaNetwork();

  const [mempool, setMempool] = useState<MempoolDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMempool = useCallback(async () => {
    if (connectionState === "disconnected") {
      setMempool(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await fetchMempool(rpcUrl, 100);
      setMempool(data);
      setError(null);
    } catch (err) {
      setMempool(null);
      setError(err instanceof Error ? err.message : "Failed to fetch mempool.");
    } finally {
      setLoading(false);
    }
  }, [rpcUrl, connectionState]);

  useEffect(() => {
    if (connectionState === "connected") {
      void loadMempool();
    } else if (connectionState === "disconnected") {
      setMempool(null);
      setLoading(false);
    }
  }, [rpcUrl, connectionState, refreshNonce, loadMempool]);

  const stats = mempool?.stats ?? null;
  const txRatio =
    stats && stats.max_txs > 0 ? stats.tx_count / stats.max_txs : 0;
  const byteRatio =
    stats && stats.max_bytes > 0 ? stats.total_bytes / stats.max_bytes : 0;

  return (
    <div className="space-y-6">
      {connectionState === "disconnected" ? <OfflineBanner /> : null}

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Link href="/" className="hover:text-cyan-300">
              Overview
            </Link>
            <span>/</span>
            <span className="text-slate-200">Mempool</span>
          </div>
          <h1 className="mt-1.5 flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Layers className="h-6 w-6 text-amber-400" />
            Live Mempool & Fee Queue
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Signature-verified ML-DSA-87 pending transactions prioritized by fee.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs ${
              wsState === "connected"
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-slate-700 bg-slate-900 text-slate-400"
            }`}
          >
            <Radio className="h-3.5 w-3.5" />
            {wsState === "connected" ? "WS Live Updates" : "Polling"}
          </span>
          <button
            type="button"
            onClick={() => void loadMempool()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Capacity Bars */}
      <section className="grid gap-4 md:grid-cols-2">
        <CapacityBar
          label="Transaction Slot Capacity"
          currentLabel={stats ? `${stats.tx_count.toLocaleString()} txs` : "—"}
          maxLabel={stats ? `${stats.max_txs.toLocaleString()} max txs` : "—"}
          ratio={txRatio}
          accentClass="bg-gradient-to-r from-cyan-400 to-sky-400"
        />
        <CapacityBar
          label="Canonical Byte Capacity"
          currentLabel={stats ? formatBytes(stats.total_bytes) : "—"}
          maxLabel={stats ? formatBytes(stats.max_bytes) : "—"}
          ratio={byteRatio}
          accentClass="bg-gradient-to-r from-violet-400 to-cyan-400"
        />
      </section>

      {/* Telemetry Cards */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400">
            <span>Unique Senders</span>
            <Users className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2.5 font-mono text-2xl font-bold text-white tabular-nums">
            {stats ? stats.unique_senders.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Distinct active accounts queued
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400">
            <span>Min Pending Fee</span>
            <Activity className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2.5 font-mono text-lg font-bold text-white tabular-nums">
            {stats?.min_fee != null ? formatAtomicToElv(stats.min_fee) : "—"}
          </div>
          <div className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
            {stats?.min_fee != null
              ? `${formatAtomicInt(stats.min_fee)} atomic`
              : "Mempool empty"}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400">
            <span>Median Pending Fee</span>
            <Activity className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2.5 font-mono text-lg font-bold text-white tabular-nums">
            {stats?.median_fee != null
              ? formatAtomicToElv(stats.median_fee)
              : "—"}
          </div>
          <div className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
            {stats?.median_fee != null
              ? `${formatAtomicInt(stats.median_fee)} atomic`
              : "Mempool empty"}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-slate-400">
            <span>Max Pending Fee</span>
            <Database className="h-4 w-4 text-violet-400" />
          </div>
          <div className="mt-2.5 font-mono text-lg font-bold text-white tabular-nums">
            {stats?.max_fee != null ? formatAtomicToElv(stats.max_fee) : "—"}
          </div>
          <div className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
            {stats?.max_fee != null
              ? `${formatAtomicInt(stats.max_fee)} atomic`
              : "Mempool empty"}
          </div>
        </div>
      </section>

      {/* Live Pending Queue */}
      <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Layers className="h-4 w-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-white">
              Pending Transaction Queue
            </h2>
            {mempool ? (
              <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-300 tabular-nums">
                {mempool.pending.length}
                {stats && stats.tx_count > mempool.pending.length
                  ? ` of ${stats.tx_count}`
                  : ""}
              </span>
            ) : null}
          </div>
          <span className="font-mono text-xs text-slate-500">
            Ordered by fee priority
          </span>
        </div>

        <div className="p-2">
          {connectionState === "disconnected" ? (
            <div className="px-6 py-12 text-center text-sm text-slate-400">
              Connect to an Eleva node to inspect live mempool entries.
            </div>
          ) : error ? (
            <div className="px-6 py-10 text-center text-sm text-rose-300">
              {error}
            </div>
          ) : loading && !mempool ? (
            <div className="px-6 py-12 text-center text-sm text-slate-400">
              Loading mempool telemetry…
            </div>
          ) : (
            <TransactionTable
              transactions={mempool?.pending ?? []}
              showBlockColumn={false}
              emptyMessage="Mempool is currently empty (0 pending transactions)."
            />
          )}
        </div>
      </section>
    </div>
  );
}
