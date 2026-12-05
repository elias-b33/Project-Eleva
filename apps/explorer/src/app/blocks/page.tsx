"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Blocks, ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";
import { FinalityBadge } from "@/components/Badges";
import { CopyButton } from "@/components/CopyButton";
import { OfflineBanner } from "@/components/OfflineBanner";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  formatBytes,
  formatElvDisplay,
  formatRelativeTime,
  formatTimestampUtc,
  isGenesisProposer,
  truncateMiddle,
} from "@/lib/format";
import { fetchBlocks } from "@/lib/rpc";
import type { BlockSummaryDto } from "@/lib/types";

const PAGE_SIZE = 25;

export default function BlocksPage() {
  const { rpcUrl, status, connectionState, refreshNonce } = useElevaNetwork();

  const [fromHeight, setFromHeight] = useState<number | undefined>(undefined);
  const [blocks, setBlocks] = useState<BlockSummaryDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Reset pagination when RPC endpoint changes
  useEffect(() => {
    setFromHeight(undefined);
  }, [rpcUrl]);

  const loadPage = useCallback(async () => {
    if (connectionState === "disconnected") {
      setBlocks([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await fetchBlocks(rpcUrl, PAGE_SIZE, fromHeight);
      setBlocks(data);
      setError(null);
    } catch (err) {
      setBlocks([]);
      setError(err instanceof Error ? err.message : "Failed to fetch blocks.");
    } finally {
      setLoading(false);
    }
  }, [rpcUrl, fromHeight, connectionState]);

  useEffect(() => {
    if (connectionState === "connected") {
      void loadPage();
    } else if (connectionState === "disconnected") {
      setBlocks([]);
      setLoading(false);
    }
  }, [connectionState, fromHeight, refreshNonce, loadPage]);

  const newestOnPage = blocks[0]?.height ?? null;
  const oldestOnPage = blocks[blocks.length - 1]?.height ?? null;
  const canGoNewer = fromHeight !== undefined;
  const canGoOlder = oldestOnPage !== null && oldestOnPage > 0;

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
            <span className="text-slate-200">Blocks</span>
          </div>
          <h1 className="mt-1 flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Blocks className="h-6 w-6 text-cyan-400" />
            Committed Blocks
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {status
              ? `Tip height #${status.tip_height.toLocaleString()} · ${status.finality_status}`
              : "Browse committed blocks in descending height order."}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setFromHeight(undefined)}
            disabled={!canGoNewer}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 disabled:opacity-40"
          >
            Latest
          </button>
          <button
            type="button"
            onClick={() => {
              if (newestOnPage !== null && status) {
                const next = newestOnPage + PAGE_SIZE;
                setFromHeight(next >= status.tip_height ? undefined : next);
              } else {
                setFromHeight(undefined);
              }
            }}
            disabled={!canGoNewer}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            Newer
          </button>
          <button
            type="button"
            onClick={() => {
              if (oldestOnPage !== null && oldestOnPage > 0) {
                setFromHeight(oldestOnPage - 1);
              }
            }}
            disabled={!canGoOlder}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 disabled:opacity-40"
          >
            Older
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => void loadPage()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-cyan-500/50 hover:text-white"
            aria-label="Refresh blocks"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
        {connectionState === "disconnected" ? (
          <div className="px-6 py-12 text-center text-sm text-slate-400">
            Node is disconnected. Start an Eleva node to browse blocks.
          </div>
        ) : error ? (
          <div className="px-6 py-10 text-center text-sm text-rose-300">
            {error}
          </div>
        ) : loading && blocks.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-slate-400">
            Loading blocks…
          </div>
        ) : blocks.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-slate-400">
            No blocks found in this height range.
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
                  <th className="py-3 pl-3 pr-5 text-right">Timestamp (UTC)</th>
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
                    <td className="whitespace-nowrap py-3 pl-3 pr-5 text-right font-mono text-xs text-slate-400 tabular-nums">
                      <div>{formatTimestampUtc(block.timestamp_ms)}</div>
                      <div className="text-[11px] text-slate-500">
                        {formatRelativeTime(block.timestamp_ms)}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
