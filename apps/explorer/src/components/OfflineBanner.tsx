"use client";

import React, { useState } from "react";
import { RefreshCw, ServerOff, Terminal } from "lucide-react";
import { useElevaNetwork } from "@/context/NetworkContext";
import { RPC_PRESETS } from "@/lib/rpc";
import { CopyButton } from "./CopyButton";

const DEVNET_CMD = "cargo run --release --bin elevad -- devnet";
const DOCKER_CMD = "docker compose -f docker/docker-compose.yml up --build";

export function OfflineBanner() {
  const { rpcUrl, lastError, refreshNow, setRpcUrl } = useElevaNetwork();
  const [retrying, setRetrying] = useState(false);

  const handleRetry = async () => {
    setRetrying(true);
    try {
      await refreshNow();
    } finally {
      setRetrying(false);
    }
  };

  return (
    <section
      role="alert"
      className="rounded-2xl border border-rose-500/35 bg-gradient-to-br from-rose-950/35 via-[#0e1420] to-[#0b111c] p-6 shadow-xl shadow-black/30"
    >
      <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex items-start gap-4">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-rose-500/40 bg-rose-500/15 text-rose-300">
            <ServerOff className="h-5 w-5" />
          </div>
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-base font-semibold text-rose-100">
                Eleva Node Offline / Disconnected
              </h2>
              <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-medium text-rose-200">
                {rpcUrl}
              </span>
            </div>
            <p className="max-w-2xl text-sm text-slate-300">
              {lastError ??
                "Unable to reach the configured Project Eleva RPC endpoint."}{" "}
              This explorer strictly renders live node telemetry and will never
              display fabricated blocks, mock transactions, or placeholder TPS.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void handleRetry()}
          disabled={retrying}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-rose-400/40 bg-rose-500/20 px-4 py-2 text-sm font-medium text-rose-100 transition hover:bg-rose-500/30 disabled:opacity-60"
        >
          <RefreshCw
            className={`h-4 w-4 ${retrying ? "animate-spin" : ""}`}
          />
          {retrying ? "Checking node…" : "Retry Connection"}
        </button>
      </div>

      <div className="mt-5 grid gap-3 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800/90 bg-[#070b12]/90 p-3.5">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300">
              <Terminal className="h-3.5 w-3.5" />
              Option 1 · Single-Node Local Devnet (port 8545)
            </span>
            <CopyButton value={DEVNET_CMD} label="Copy" />
          </div>
          <code className="block overflow-x-auto font-mono text-xs text-slate-200">
            {DEVNET_CMD}
          </code>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-[#070b12]/90 p-3.5">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-300">
              <Terminal className="h-3.5 w-3.5" />
              Option 2 · 4-Node Tendermint BFT Docker Testnet (8545–8548)
            </span>
            <CopyButton value={DOCKER_CMD} label="Copy" />
          </div>
          <code className="block overflow-x-auto font-mono text-xs text-slate-200">
            {DOCKER_CMD}
          </code>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-800/70 pt-4">
        <span className="text-xs font-medium text-slate-400">
          Or switch RPC endpoint:
        </span>
        {RPC_PRESETS.map((preset) => {
          const active = preset.url === rpcUrl;
          return (
            <button
              key={preset.url}
              type="button"
              onClick={() => setRpcUrl(preset.url)}
              className={`rounded-lg border px-2.5 py-1 font-mono text-xs transition ${
                active
                  ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-200"
                  : "border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-slate-600 hover:text-white"
              }`}
            >
              {preset.url.replace("http://", "")}
            </button>
          );
        })}
      </div>
    </section>
  );
}
