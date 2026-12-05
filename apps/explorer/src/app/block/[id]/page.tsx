"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertCircle,
  Blocks,
  ChevronLeft,
  ChevronRight,
  Clock,
  Layers,
  ShieldCheck,
} from "lucide-react";
import { FinalityBadge } from "@/components/Badges";
import { CopyButton } from "@/components/CopyButton";
import { OfflineBanner } from "@/components/OfflineBanner";
import { TransactionTable } from "@/components/TransactionTable";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  formatAtomicInt,
  formatBytes,
  formatElvDisplay,
  formatRelativeTime,
  formatTimestampUtc,
  isGenesisProposer,
  isZeroHash,
} from "@/lib/format";
import { ElevaRpcError, fetchBlockById } from "@/lib/rpc";
import type { BlockDetailDto } from "@/lib/types";

function MetadataRow({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-1 gap-1.5 border-b border-slate-800/70 px-5 py-3.5 last:border-b-0 sm:grid-cols-[200px_1fr] sm:items-start sm:gap-4">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className="min-w-0 text-sm text-slate-100">{children}</div>
    </div>
  );
}

export default function BlockDetailPage() {
  const params = useParams<{ id: string }>();
  const rawId = typeof params.id === "string" ? decodeURIComponent(params.id) : "";

  const { rpcUrl, status, connectionState, refreshNonce } = useElevaNetwork();

  const [block, setBlock] = useState<BlockDetailDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ status: number; message: string } | null>(
    null
  );

  const loadBlock = useCallback(async () => {
    if (!rawId) return;
    if (connectionState === "disconnected") {
      setBlock(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const detail = await fetchBlockById(rpcUrl, rawId);
      setBlock(detail);
      setError(null);
    } catch (err) {
      setBlock(null);
      if (err instanceof ElevaRpcError) {
        setError({ status: err.status, message: err.message });
      } else {
        setError({
          status: 0,
          message: err instanceof Error ? err.message : "Failed to load block.",
        });
      }
    } finally {
      setLoading(false);
    }
  }, [rawId, rpcUrl, connectionState]);

  useEffect(() => {
    if (connectionState === "disconnected") {
      setBlock(null);
      setLoading(false);
      return;
    }
    void loadBlock();
  }, [rawId, rpcUrl, connectionState, loadBlock]);

  // If block was not found yet (e.g. awaiting future height), re-check on new blocks
  useEffect(() => {
    if (connectionState === "connected" && error?.status === 404) {
      void loadBlock();
    }
  }, [refreshNonce, connectionState, error?.status, loadBlock]);

  const hasPrev = block !== null && block.height > 0;
  const hasNext =
    block !== null && status !== null && block.height < status.tip_height;

  return (
    <div className="space-y-6">
      {connectionState === "disconnected" ? <OfflineBanner /> : null}

      {/* Breadcrumb & Height Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Link href="/" className="hover:text-cyan-300">
              Overview
            </Link>
            <span>/</span>
            <Link href="/blocks" className="hover:text-cyan-300">
              Blocks
            </Link>
            <span>/</span>
            <span className="font-mono text-slate-200">
              {block ? `#${block.height.toLocaleString()}` : rawId}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-3">
            <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
              <Blocks className="h-6 w-6 text-cyan-400" />
              {block
                ? `Block #${block.height.toLocaleString()}`
                : "Block Inspector"}
            </h1>
            {block ? <FinalityBadge status={block.finality_status} /> : null}
          </div>
        </div>

        {block ? (
          <div className="flex items-center gap-2">
            {hasPrev ? (
              <Link
                href={`/block/${block.height - 1}`}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 font-mono text-xs text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                <ChevronLeft className="h-3.5 w-3.5" />#
                {(block.height - 1).toLocaleString()}
              </Link>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-xs text-slate-600">
                <ChevronLeft className="h-3.5 w-3.5" />
                Genesis
              </span>
            )}
            {hasNext ? (
              <Link
                href={`/block/${block.height + 1}`}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 font-mono text-xs text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                #{(block.height + 1).toLocaleString()}
                <ChevronRight className="h-3.5 w-3.5" />
              </Link>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-xs text-slate-500">
                Tip
                <ChevronRight className="h-3.5 w-3.5" />
              </span>
            )}
          </div>
        ) : null}
      </div>

      {/* States */}
      {connectionState === "disconnected" ? null : loading ? (
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] px-6 py-14 text-center text-sm text-slate-400">
          Fetching block <span className="font-mono text-slate-200">{rawId}</span>{" "}
          from {rpcUrl}…
        </div>
      ) : error ? (
        <div className="rounded-2xl border border-rose-500/35 bg-rose-950/20 p-6">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-rose-100">
                {error.status === 404
                  ? "Block Not Found"
                  : "Unable to Load Block"}
              </h2>
              <p className="text-sm text-slate-300">{error.message}</p>
              <div className="pt-2">
                <Link
                  href="/blocks"
                  className="text-xs font-medium text-cyan-400 hover:text-cyan-300 hover:underline"
                >
                  ← Return to committed blocks
                </Link>
              </div>
            </div>
          </div>
        </div>
      ) : block ? (
        <>
          {/* Block Metadata Card */}
          <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-3.5">
              <h2 className="text-sm font-semibold text-white">
                Header & Cryptographic Commitments
              </h2>
              <span className="inline-flex items-center gap-1.5 font-mono text-xs text-cyan-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                {block.signature_algorithm}
              </span>
            </div>

            <div>
              <MetadataRow label="Block Height">
                <span className="font-mono font-semibold text-white tabular-nums">
                  #{block.height.toLocaleString()}
                </span>
                {block.height === 0 ? (
                  <span className="ml-2 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200">
                    Genesis Block
                  </span>
                ) : null}
              </MetadataRow>

              <MetadataRow label="Timestamp">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs">
                  <span className="inline-flex items-center gap-1.5 text-slate-100">
                    <Clock className="h-3.5 w-3.5 text-slate-400" />
                    {formatTimestampUtc(block.timestamp_ms)}
                  </span>
                  <span className="text-slate-400">
                    ({formatRelativeTime(block.timestamp_ms)})
                  </span>
                  <span className="text-slate-500 tabular-nums">
                    {block.timestamp_ms} ms
                  </span>
                </div>
              </MetadataRow>

              <MetadataRow label="Finality Status">
                <FinalityBadge status={block.finality_status} />
              </MetadataRow>

              <MetadataRow label="Block Hash (SHA-384)">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="break-all font-mono text-xs text-cyan-200">
                    {block.hash}
                  </code>
                  <CopyButton value={block.hash} label="Copy" />
                </div>
              </MetadataRow>

              <MetadataRow label="Previous Block Hash">
                {block.height === 0 || isZeroHash(block.prev_hash) ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="break-all font-mono text-xs text-slate-500">
                      {block.prev_hash}
                    </code>
                    <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                      Genesis Parent (Zero)
                    </span>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/block/${block.prev_hash}`}
                      className="break-all font-mono text-xs text-cyan-300 hover:text-cyan-200 hover:underline"
                    >
                      {block.prev_hash}
                    </Link>
                    <CopyButton value={block.prev_hash} label="Copy" />
                  </div>
                )}
              </MetadataRow>

              <MetadataRow label="State Root (SHA-384)">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="break-all font-mono text-xs text-slate-200">
                    {block.state_root}
                  </code>
                  <CopyButton value={block.state_root} label="Copy" />
                </div>
              </MetadataRow>

              <MetadataRow label="Tx Merkle Root (SHA-384)">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="break-all font-mono text-xs text-slate-200">
                    {block.tx_merkle_root}
                  </code>
                  <CopyButton value={block.tx_merkle_root} label="Copy" />
                </div>
              </MetadataRow>

              <MetadataRow label="Proposer">
                {isGenesisProposer(block.proposer_bech32m) ? (
                  <span className="inline-flex rounded border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-xs text-slate-300">
                    genesis (Protocol Initialization)
                  </span>
                ) : (
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/address/${block.proposer_bech32m}`}
                      className="break-all font-mono text-xs text-cyan-300 hover:text-cyan-200 hover:underline"
                    >
                      {block.proposer_bech32m}
                    </Link>
                    <CopyButton value={block.proposer_bech32m} label="Copy" />
                  </div>
                )}
              </MetadataRow>

              <MetadataRow label="Signature Algorithm">
                <span className="font-mono text-xs text-cyan-200">
                  {block.signature_algorithm}
                </span>
              </MetadataRow>

              <MetadataRow label="Total Fees Burned / Collected">
                <div className="flex flex-wrap items-baseline gap-2 font-mono tabular-nums">
                  <span className="text-sm font-semibold text-white">
                    {formatElvDisplay(block.total_fees_elv)}
                  </span>
                  <span className="text-xs text-slate-400">
                    ({formatAtomicInt(block.total_fees_atomic)} atomic)
                  </span>
                </div>
              </MetadataRow>

              <MetadataRow label="Canonical Encoded Size">
                <div className="flex flex-wrap items-baseline gap-2 font-mono text-xs tabular-nums">
                  <span className="text-slate-100">
                    {formatBytes(block.encoded_bytes)}
                  </span>
                  <span className="text-slate-400">
                    ({block.encoded_bytes.toLocaleString()} bytes)
                  </span>
                </div>
              </MetadataRow>
            </div>
          </section>

          {/* Block Transactions */}
          <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
              <div className="flex items-center gap-2.5">
                <Layers className="h-4 w-4 text-emerald-400" />
                <h2 className="text-sm font-semibold text-white">
                  Block Transactions
                </h2>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300 tabular-nums">
                  {block.tx_count.toLocaleString()}
                </span>
              </div>
            </div>
            <div className="p-2">
              <TransactionTable
                transactions={block.transactions}
                showBlockColumn={false}
                emptyMessage={
                  block.height === 0
                    ? "Genesis block contains initial state allocations (0 user transfer transactions)."
                    : "No transactions included in this block."
                }
              />
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
