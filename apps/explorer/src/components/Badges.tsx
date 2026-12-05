import React from "react";
import { CheckCircle2, Clock, ShieldCheck, AlertTriangle } from "lucide-react";
import { networkLabel } from "@/lib/format";
import type { Network } from "@/lib/types";

export function NetworkBadge({ network }: { network: Network }) {
  const styles: Record<Network, string> = {
    Devnet:
      "border-cyan-500/35 bg-cyan-500/10 text-cyan-300",
    Testnet:
      "border-violet-500/35 bg-violet-500/10 text-violet-300",
    MainnetReserved:
      "border-rose-500/35 bg-rose-500/10 text-rose-300",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${styles[network]}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {networkLabel(network)}
    </span>
  );
}

export function FinalityBadge({ status }: { status: string }) {
  const normalized = status.toLowerCase();
  if (normalized.includes("bft")) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
        <ShieldCheck className="h-3 w-3 shrink-0" />
        {status}
      </span>
    );
  }
  if (normalized.includes("pending")) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300">
        <Clock className="h-3 w-3 shrink-0" />
        {status}
      </span>
    );
  }
  if (normalized.includes("single") || normalized.includes("commit")) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-sky-300">
        <CheckCircle2 className="h-3 w-3 shrink-0" />
        {status}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-300">
      <AlertTriangle className="h-3 w-3 shrink-0" />
      {status}
    </span>
  );
}

export function TxStatusBadge({ status }: { status: string }) {
  const lower = status.toLowerCase();
  if (lower === "confirmed") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
        <CheckCircle2 className="h-3 w-3" />
        confirmed
      </span>
    );
  }
  if (lower === "pending") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
        <Clock className="h-3 w-3" />
        pending
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
      {status}
    </span>
  );
}

export function DirectionBadge({
  direction,
}: {
  direction: "IN" | "OUT" | "SELF";
}) {
  const styles = {
    IN: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    OUT: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    SELF: "border-cyan-500/35 bg-cyan-500/10 text-cyan-300",
  };

  return (
    <span
      className={`inline-flex items-center justify-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${styles[direction]}`}
    >
      {direction}
    </span>
  );
}
