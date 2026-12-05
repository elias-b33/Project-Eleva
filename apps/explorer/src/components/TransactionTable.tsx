import React from "react";
import Link from "next/link";
import { ArrowRight } from "lucide-react";
import {
  formatBytes,
  formatElvDisplay,
  truncateMiddle,
} from "@/lib/format";
import type { TransactionDto } from "@/lib/types";
import { DirectionBadge, TxStatusBadge } from "./Badges";

interface TransactionTableProps {
  transactions: TransactionDto[];
  showBlockColumn?: boolean;
  perspectiveAddress?: string;
  emptyMessage?: string;
  compact?: boolean;
}

function shortAlgName(alg: string): string {
  if (alg.toLowerCase().includes("ml-dsa-87")) return "ML-DSA-87";
  if (alg.toLowerCase().includes("slh-dsa")) return "SLH-DSA";
  return alg;
}

export function TransactionTable({
  transactions,
  showBlockColumn = true,
  perspectiveAddress,
  emptyMessage = "No transactions found.",
  compact = false,
}: TransactionTableProps) {
  if (transactions.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800/90 bg-slate-950/30 px-6 py-10 text-center">
        <p className="text-sm text-slate-400">{emptyMessage}</p>
      </div>
    );
  }

  const normalizedPerspective = perspectiveAddress?.trim().toLowerCase();

  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-slate-800/80 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <th className="py-3 pl-4 pr-3">TxID (SHA-384)</th>
            <th className="px-3 py-3">Status</th>
            {showBlockColumn ? <th className="px-3 py-3">Block</th> : null}
            <th className="px-3 py-3">From → To</th>
            <th className="px-3 py-3 text-right">Amount</th>
            <th className="px-3 py-3 text-right">Fee</th>
            {!compact ? <th className="px-3 py-3">Signature</th> : null}
            <th className="py-3 pl-3 pr-4 text-right">Size</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/60">
          {transactions.map((tx) => {
            let direction: "IN" | "OUT" | "SELF" | null = null;
            if (normalizedPerspective) {
              const isSender =
                tx.sender_bech32m.toLowerCase() === normalizedPerspective;
              const isRecipient =
                tx.recipient_bech32m.toLowerCase() === normalizedPerspective;
              if (isSender && isRecipient) direction = "SELF";
              else if (isSender) direction = "OUT";
              else if (isRecipient) direction = "IN";
            }

            return (
              <tr
                key={`${tx.status}-${tx.tx_id}`}
                className="transition-colors hover:bg-slate-800/35"
              >
                <td className="whitespace-nowrap py-3 pl-4 pr-3 font-mono text-xs">
                  <Link
                    href={`/tx/${tx.tx_id}`}
                    className="text-cyan-300 hover:text-cyan-200 hover:underline"
                    title={tx.tx_id}
                  >
                    {truncateMiddle(tx.tx_id, 10, 8)}
                  </Link>
                </td>
                <td className="whitespace-nowrap px-3 py-3">
                  <TxStatusBadge status={tx.status} />
                </td>
                {showBlockColumn ? (
                  <td className="whitespace-nowrap px-3 py-3 font-mono text-xs tabular-nums">
                    {tx.block_height !== null ? (
                      <Link
                        href={`/block/${tx.block_height}`}
                        className="text-slate-200 hover:text-cyan-300 hover:underline"
                      >
                        #{tx.block_height.toLocaleString()}
                      </Link>
                    ) : (
                      <span className="text-amber-300/80">Mempool</span>
                    )}
                  </td>
                ) : null}
                <td className="whitespace-nowrap px-3 py-3 font-mono text-xs">
                  <div className="flex items-center gap-1.5">
                    {direction ? <DirectionBadge direction={direction} /> : null}
                    <Link
                      href={`/address/${tx.sender_bech32m}`}
                      className="text-slate-300 hover:text-cyan-300 hover:underline"
                      title={tx.sender_bech32m}
                    >
                      {truncateMiddle(tx.sender_bech32m, 10, 6)}
                    </Link>
                    <ArrowRight className="h-3 w-3 shrink-0 text-slate-600" />
                    <Link
                      href={`/address/${tx.recipient_bech32m}`}
                      className="text-slate-300 hover:text-cyan-300 hover:underline"
                      title={tx.recipient_bech32m}
                    >
                      {truncateMiddle(tx.recipient_bech32m, 10, 6)}
                    </Link>
                  </div>
                </td>
                <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-xs font-medium text-slate-100 tabular-nums">
                  {formatElvDisplay(tx.amount_elv)}
                </td>
                <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-xs text-slate-400 tabular-nums">
                  {formatElvDisplay(tx.fee_elv)}
                </td>
                {!compact ? (
                  <td className="whitespace-nowrap px-3 py-3">
                    <span
                      className="inline-flex rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[11px] text-cyan-200"
                      title={tx.signature_algorithm}
                    >
                      {shortAlgName(tx.signature_algorithm)}
                    </span>
                  </td>
                ) : null}
                <td className="whitespace-nowrap py-3 pl-3 pr-4 text-right font-mono text-xs text-slate-400 tabular-nums">
                  {formatBytes(tx.encoded_bytes)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
