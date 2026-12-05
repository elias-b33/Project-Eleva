"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertCircle,
  ArrowRightLeft,
  Blocks,
  FileCode2,
  ShieldCheck,
} from "lucide-react";
import { FinalityBadge, TxStatusBadge } from "@/components/Badges";
import { CopyButton } from "@/components/CopyButton";
import { OfflineBanner } from "@/components/OfflineBanner";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  formatBytes,
  formatChainIdHex,
  formatElvDisplay,
  formatExactAtomicFromElv,
} from "@/lib/format";
import { ElevaRpcError, fetchTxById } from "@/lib/rpc";
import type { TransactionDto } from "@/lib/types";

function DetailRow({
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

export default function TransactionDetailPage() {
  const params = useParams<{ txid: string }>();
  const rawTxid =
    typeof params.txid === "string" ? decodeURIComponent(params.txid) : "";

  const { rpcUrl, status, connectionState, refreshNonce } = useElevaNetwork();

  const [tx, setTx] = useState<TransactionDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ status: number; message: string } | null>(
    null
  );

  const loadTx = useCallback(async () => {
    if (!rawTxid) return;
    if (connectionState === "disconnected") {
      setTx(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await fetchTxById(rpcUrl, rawTxid);
      setTx(data);
      setError(null);
    } catch (err) {
      setTx(null);
      if (err instanceof ElevaRpcError) {
        setError({ status: err.status, message: err.message });
      } else {
        setError({
          status: 0,
          message:
            err instanceof Error ? err.message : "Failed to load transaction.",
        });
      }
    } finally {
      setLoading(false);
    }
  }, [rawTxid, rpcUrl, connectionState]);

  useEffect(() => {
    if (connectionState === "disconnected") {
      setTx(null);
      setLoading(false);
      return;
    }
    void loadTx();
  }, [rawTxid, rpcUrl, connectionState, loadTx]);

  // Live watch: if tx is currently pending or 404 (not yet propagated), re-check on live events
  useEffect(() => {
    if (
      connectionState === "connected" &&
      (tx?.status === "pending" || error?.status === 404)
    ) {
      void loadTx();
    }
  }, [refreshNonce, connectionState, tx?.status, error?.status, loadTx]);

  const hasMemo = tx !== null && tx.memo_hex.length > 0;
  const displayChainIdHex =
    status && tx && status.chain_id === tx.chain_id
      ? status.chain_id_hex
      : tx
        ? formatChainIdHex(tx.chain_id)
        : "—";

  return (
    <div className="space-y-6">
      {connectionState === "disconnected" ? <OfflineBanner /> : null}

      {/* Breadcrumb & Header */}
      <div>
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <Link href="/" className="hover:text-cyan-300">
            Overview
          </Link>
          <span>/</span>
          <span className="text-slate-200">Transaction</span>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-3">
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <ArrowRightLeft className="h-6 w-6 text-cyan-400" />
            Transaction Details
          </h1>
          {tx ? <TxStatusBadge status={tx.status} /> : null}
          {tx ? <FinalityBadge status={tx.finality_status} /> : null}
        </div>
      </div>

      {connectionState === "disconnected" ? null : loading && !tx ? (
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] px-6 py-14 text-center text-sm text-slate-400">
          Looking up transaction{" "}
          <span className="font-mono text-slate-200">{rawTxid}</span>…
        </div>
      ) : error ? (
        <div className="rounded-2xl border border-rose-500/35 bg-rose-950/20 p-6">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-rose-100">
                {error.status === 404
                  ? "Transaction Not Found"
                  : "Unable to Load Transaction"}
              </h2>
              <p className="text-sm text-slate-300">{error.message}</p>
              <div className="pt-2">
                <Link
                  href="/"
                  className="text-xs font-medium text-cyan-400 hover:text-cyan-300 hover:underline"
                >
                  ← Return to dashboard
                </Link>
              </div>
            </div>
          </div>
        </div>
      ) : tx ? (
        <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-white">
              Verified Canonical Payload
            </h2>
            <span className="inline-flex items-center gap-1.5 font-mono text-xs text-cyan-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              {tx.signature_algorithm}
            </span>
          </div>

          <div>
            <DetailRow label="Transaction ID (SHA-384)">
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all font-mono text-xs text-cyan-200">
                  {tx.tx_id}
                </code>
                <CopyButton value={tx.tx_id} label="Copy" />
              </div>
            </DetailRow>

            <DetailRow label="Status & Finality">
              <div className="flex flex-wrap items-center gap-2">
                <TxStatusBadge status={tx.status} />
                <FinalityBadge status={tx.finality_status} />
                {tx.status === "pending" ? (
                  <span className="text-xs text-amber-300/90">
                    Watching live WebSocket feed for block confirmation…
                  </span>
                ) : null}
              </div>
            </DetailRow>

            <DetailRow label="Block Inclusion">
              {tx.block_height !== null ? (
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      href={`/block/${tx.block_height}`}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                    >
                      <Blocks className="h-3.5 w-3.5" />
                      Block #{tx.block_height.toLocaleString()}
                    </Link>
                  </div>
                  {tx.block_hash ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        href={`/block/${tx.block_hash}`}
                        className="break-all font-mono text-xs text-slate-400 hover:text-cyan-300 hover:underline"
                      >
                        {tx.block_hash}
                      </Link>
                      <CopyButton value={tx.block_hash} />
                    </div>
                  ) : null}
                </div>
              ) : (
                <Link
                  href="/mempool"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 font-mono text-xs text-amber-200 hover:bg-amber-500/20"
                >
                  Pending in Mempool (unconfirmed)
                </Link>
              )}
            </DetailRow>

            <DetailRow label="Sender (From)">
              <div className="flex flex-wrap items-center gap-2">
                <Link
                  href={`/address/${tx.sender_bech32m}`}
                  className="break-all font-mono text-xs text-cyan-300 hover:text-cyan-200 hover:underline"
                >
                  {tx.sender_bech32m}
                </Link>
                <CopyButton value={tx.sender_bech32m} label="Copy" />
              </div>
            </DetailRow>

            <DetailRow label="Recipient (To)">
              <div className="flex flex-wrap items-center gap-2">
                <Link
                  href={`/address/${tx.recipient_bech32m}`}
                  className="break-all font-mono text-xs text-cyan-300 hover:text-cyan-200 hover:underline"
                >
                  {tx.recipient_bech32m}
                </Link>
                <CopyButton value={tx.recipient_bech32m} label="Copy" />
              </div>
            </DetailRow>

            <DetailRow label="Transfer Amount">
              <div className="flex flex-wrap items-baseline gap-2.5 font-mono tabular-nums">
                <span className="text-base font-bold text-white">
                  {formatElvDisplay(tx.amount_elv)}
                </span>
                <span className="text-xs text-slate-400">
                  ({formatExactAtomicFromElv(tx.amount_elv, tx.amount_atomic)}{" "}
                  atomic units)
                </span>
              </div>
            </DetailRow>

            <DetailRow label="Transaction Fee">
              <div className="flex flex-wrap items-baseline gap-2.5 font-mono tabular-nums">
                <span className="text-sm font-semibold text-slate-100">
                  {formatElvDisplay(tx.fee_elv)}
                </span>
                <span className="text-xs text-slate-400">
                  ({formatExactAtomicFromElv(tx.fee_elv, tx.fee_atomic)} atomic
                  units)
                </span>
              </div>
            </DetailRow>

            <DetailRow label="Account Nonce">
              <span className="font-mono text-sm text-white tabular-nums">
                {tx.nonce.toLocaleString()}
              </span>
            </DetailRow>

            <DetailRow label="Chain ID">
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                <span className="text-slate-100">{displayChainIdHex}</span>
                {displayChainIdHex.startsWith("0x") ? (
                  <span className="text-slate-500">
                    ({BigInt(displayChainIdHex).toString()})
                  </span>
                ) : null}
              </div>
            </DetailRow>

            <DetailRow label="Memo (UTF-8 & Raw Hex)">
              {hasMemo ? (
                <div className="space-y-2">
                  <div className="rounded-xl border border-slate-800 bg-[#070b12] px-3.5 py-2.5 font-mono text-xs text-slate-100 break-words">
                    {tx.memo_utf8_lossy}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <FileCode2 className="h-3.5 w-3.5 text-slate-500" />
                    <span>Hex:</span>
                    <code className="break-all font-mono text-[11px] text-slate-300">
                      0x{tx.memo_hex}
                    </code>
                    <CopyButton value={tx.memo_hex} />
                  </div>
                </div>
              ) : (
                <span className="font-mono text-xs text-slate-500">
                  Empty memo (0 bytes)
                </span>
              )}
            </DetailRow>

            <DetailRow label="Signature Algorithm">
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs text-cyan-200">
                <ShieldCheck className="h-3.5 w-3.5" />
                {tx.signature_algorithm}
              </span>
            </DetailRow>

            <DetailRow label="Canonical Encoded Size">
              <div className="flex flex-wrap items-baseline gap-2 font-mono text-xs tabular-nums">
                <span className="text-slate-100">
                  {formatBytes(tx.encoded_bytes)}
                </span>
                <span className="text-slate-400">
                  ({tx.encoded_bytes.toLocaleString()} bytes ECBE including PQ
                  public key & signature)
                </span>
              </div>
            </DetailRow>
          </div>
        </section>
      ) : null}
    </div>
  );
}
