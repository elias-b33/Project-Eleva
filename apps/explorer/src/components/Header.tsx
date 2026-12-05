"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Blocks,
  Check,
  ChevronDown,
  Layers,
  Loader2,
  Radio,
  RotateCcw,
  Search,
  Server,
  X,
} from "lucide-react";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  classifySearchQuery,
  deriveWsUrl,
  normalizeRpcUrl,
} from "@/lib/format";
import { DEFAULT_RPC_URL, RPC_PRESETS, smartLookupHash } from "@/lib/rpc";
import { NetworkBadge } from "./Badges";

function ElevaLogoMark() {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      aria-hidden="true"
      className="h-8 w-8 shrink-0"
    >
      <rect
        x="1"
        y="1"
        width="34"
        height="34"
        rx="9"
        fill="#0B1628"
        stroke="url(#elevaStroke)"
        strokeWidth="1.5"
      />
      <path
        d="M18 7L27 12.2V23.8L18 29L9 23.8V12.2L18 7Z"
        stroke="#22D3EE"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M13.5 14.5H22.5M13.5 18H20.5M13.5 21.5H22.5"
        stroke="#E2F8FF"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <defs>
        <linearGradient
          id="elevaStroke"
          x1="0"
          y1="0"
          x2="36"
          y2="36"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#22D3EE" stopOpacity="0.8" />
          <stop offset="1" stopColor="#818CF8" stopOpacity="0.45" />
        </linearGradient>
      </defs>
    </svg>
  );
}

export function Header() {
  const pathname = usePathname();
  const router = useRouter();
  const {
    rpcUrl,
    setRpcUrl,
    resetRpcUrl,
    status,
    mempool,
    connectionState,
    wsState,
  } = useElevaNetwork();

  // Search state
  const [query, setQuery] = useState("");
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  // RPC switcher popover state
  const [rpcMenuOpen, setRpcMenuOpen] = useState(false);
  const [customRpcInput, setCustomRpcInput] = useState(rpcUrl);
  const [rpcInputError, setRpcInputError] = useState<string | null>(null);
  const rpcMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setCustomRpcInput(rpcUrl);
    setRpcInputError(null);
  }, [rpcUrl]);

  // Global "/" keyboard shortcut to focus search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        e.key === "/" &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA"
      ) {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === "Escape") {
        setRpcMenuOpen(false);
        setSearchError(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Close RPC menu on outside click
  useEffect(() => {
    if (!rpcMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        rpcMenuRef.current &&
        !rpcMenuRef.current.contains(e.target as Node)
      ) {
        setRpcMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, [rpcMenuOpen]);

  const handleSearchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSearchError(null);
    const classified = classifySearchQuery(query);
    if (classified.kind === "invalid") {
      setSearchError(classified.reason);
      return;
    }

    if (classified.kind === "address") {
      setQuery("");
      router.push(`/address/${encodeURIComponent(classified.normalized)}`);
      return;
    }

    if (classified.kind === "height") {
      setQuery("");
      router.push(`/block/${encodeURIComponent(classified.normalized)}`);
      return;
    }

    // 96-char SHA-384 hash: probe tx & block in parallel
    setSearching(true);
    try {
      const lookup = await smartLookupHash(rpcUrl, classified.normalized);
      if (lookup.kind === "tx") {
        setQuery("");
        router.push(`/tx/${encodeURIComponent(lookup.id)}`);
      } else if (lookup.kind === "block") {
        setQuery("");
        router.push(`/block/${encodeURIComponent(lookup.id)}`);
      } else if (lookup.kind === "offline") {
        setSearchError(lookup.message);
      } else {
        setSearchError(
          "SHA-384 hash not found as a transaction or block on the connected node."
        );
      }
    } finally {
      setSearching(false);
    }
  };

  const handleApplyCustomRpc = (e: React.FormEvent) => {
    e.preventDefault();
    setRpcInputError(null);
    try {
      const normalized = normalizeRpcUrl(customRpcInput);
      setRpcUrl(normalized);
      setRpcMenuOpen(false);
    } catch (err) {
      setRpcInputError(
        err instanceof Error ? err.message : "Invalid RPC endpoint URL."
      );
    }
  };

  const dotClass =
    connectionState === "connected"
      ? "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.75)]"
      : connectionState === "connecting"
        ? "bg-amber-400 animate-pulse"
        : "bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.75)]";

  const statusLabel =
    connectionState === "connected"
      ? "Healthy"
      : connectionState === "connecting"
        ? "Connecting"
        : "Offline";

  const pendingCount = mempool?.stats.tx_count ?? status?.mempool_tx_count ?? 0;

  let displayWsUrl = "";
  try {
    displayWsUrl = deriveWsUrl(rpcUrl);
  } catch {
    displayWsUrl = "Invalid WS URL";
  }

  const navItems = [
    { href: "/", label: "Overview", icon: Activity, active: pathname === "/" },
    {
      href: "/blocks",
      label: "Blocks",
      icon: Blocks,
      active: pathname.startsWith("/block"),
    },
    {
      href: "/mempool",
      label: "Mempool",
      icon: Layers,
      active: pathname.startsWith("/mempool"),
      badge: pendingCount > 0 ? pendingCount : null,
    },
  ];

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#06090f]/90 backdrop-blur-md">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex h-16 items-center justify-between gap-3">
          {/* Brand + Nav */}
          <div className="flex items-center gap-6">
            <Link
              href="/"
              className="group flex items-center gap-2.5 focus:outline-none"
            >
              <ElevaLogoMark />
              <div className="flex flex-col">
                <div className="flex items-center gap-1.5">
                  <span className="text-sm font-bold tracking-wider text-white group-hover:text-cyan-200 transition">
                    ELEVA
                  </span>
                  <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                    ELV
                  </span>
                </div>
                <span className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
                  PQ Block Explorer
                </span>
              </div>
            </Link>

            <nav className="hidden items-center gap-1 md:flex">
              {navItems.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                      item.active
                        ? "bg-slate-800/90 text-white shadow-inner shadow-black/20"
                        : "text-slate-400 hover:bg-slate-800/45 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    <span>{item.label}</span>
                    {item.badge !== undefined && item.badge !== null ? (
                      <span className="ml-0.5 rounded-full bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300 tabular-nums">
                        {item.badge}
                      </span>
                    ) : null}
                  </Link>
                );
              })}
            </nav>
          </div>

          {/* Unified Smart Search (Desktop) */}
          <div className="hidden flex-1 max-w-md lg:block">
            <form onSubmit={(e) => void handleSearchSubmit(e)} className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                ref={searchInputRef}
                type="text"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  if (searchError) setSearchError(null);
                }}
                placeholder="Search block height, 96-hex hash, or delv1/telv1/elv1 address…"
                aria-label="Search blocks, transactions, or addresses"
                className="w-full rounded-xl border border-slate-700/80 bg-[#0b111c] py-2 pl-9 pr-14 font-mono text-xs text-slate-100 placeholder:font-sans placeholder:text-slate-500 transition focus:border-cyan-500/60 focus:bg-[#0e1624] focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
              />
              {searching ? (
                <Loader2 className="absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 animate-spin text-cyan-400" />
              ) : query ? (
                <button
                  type="button"
                  onClick={() => {
                    setQuery("");
                    setSearchError(null);
                  }}
                  aria-label="Clear search"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              ) : (
                <kbd className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                  /
                </kbd>
              )}
            </form>
          </div>

          {/* Connection Status & Live RPC Switcher */}
          <div className="relative flex items-center gap-2" ref={rpcMenuRef}>
            {status ? (
              <div className="hidden xl:block">
                <NetworkBadge network={status.network} />
              </div>
            ) : null}

            <button
              type="button"
              onClick={() => setRpcMenuOpen((open) => !open)}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700/80 bg-[#0b111c] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:bg-[#101929] focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
              aria-expanded={rpcMenuOpen}
              aria-haspopup="dialog"
            >
              <span className={`h-2 w-2 rounded-full ${dotClass}`} />
              <span className="hidden sm:inline font-mono text-[11px] text-slate-200">
                {rpcUrl.replace(/^https?:\/\//, "")}
              </span>
              <span className="sm:hidden">{statusLabel}</span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-slate-400 transition-transform ${
                  rpcMenuOpen ? "rotate-180" : ""
                }`}
              />
            </button>

            {rpcMenuOpen ? (
              <div
                role="dialog"
                aria-label="RPC Endpoint Settings"
                className="absolute right-0 top-full mt-2 w-80 sm:w-96 rounded-2xl border border-slate-700/80 bg-[#0b111c] p-4 shadow-2xl shadow-black/70"
              >
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div className="flex items-center gap-2">
                    <Server className="h-4 w-4 text-cyan-400" />
                    <span className="text-sm font-semibold text-white">
                      Eleva RPC Endpoint
                    </span>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                      connectionState === "connected"
                        ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                        : connectionState === "connecting"
                          ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
                          : "border-rose-500/35 bg-rose-500/10 text-rose-300"
                    }`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
                    {statusLabel}
                  </span>
                </div>

                {/* Live WS indicator */}
                <div className="mt-3 flex items-center justify-between rounded-lg border border-slate-800 bg-[#070b12] px-3 py-2 text-[11px]">
                  <div className="flex items-center gap-1.5 text-slate-400 min-w-0">
                    <Radio
                      className={`h-3.5 w-3.5 shrink-0 ${
                        wsState === "connected"
                          ? "text-emerald-400"
                          : "text-amber-400"
                      }`}
                    />
                    <span className="truncate font-mono text-slate-300">
                      {displayWsUrl}
                    </span>
                  </div>
                  <span
                    className={`ml-2 shrink-0 font-mono text-[10px] font-semibold uppercase ${
                      wsState === "connected"
                        ? "text-emerald-300"
                        : "text-amber-300"
                    }`}
                  >
                    {wsState === "connected" ? "WS Live" : "Polling"}
                  </span>
                </div>

                {/* Node Presets */}
                <div className="mt-3 space-y-1.5">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Local Node Presets
                  </div>
                  {RPC_PRESETS.map((preset) => {
                    const isActive = preset.url === rpcUrl;
                    return (
                      <button
                        key={preset.url}
                        type="button"
                        onClick={() => {
                          setRpcUrl(preset.url);
                          setRpcMenuOpen(false);
                        }}
                        className={`flex w-full items-center justify-between rounded-xl border px-3 py-2 text-left transition ${
                          isActive
                            ? "border-cyan-500/50 bg-cyan-500/10"
                            : "border-slate-800/90 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-800/50"
                        }`}
                      >
                        <div>
                          <div className="text-xs font-medium text-slate-100">
                            {preset.label}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400">
                            {preset.url}
                          </div>
                        </div>
                        {isActive ? (
                          <Check className="h-4 w-4 text-cyan-400" />
                        ) : null}
                      </button>
                    );
                  })}
                </div>

                {/* Custom URL Form */}
                <form
                  onSubmit={handleApplyCustomRpc}
                  className="mt-4 space-y-2 border-t border-slate-800 pt-3"
                >
                  <label
                    htmlFor="custom-rpc-input"
                    className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400"
                  >
                    Custom RPC URL
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="custom-rpc-input"
                      type="text"
                      value={customRpcInput}
                      onChange={(e) => {
                        setCustomRpcInput(e.target.value);
                        if (rpcInputError) setRpcInputError(null);
                      }}
                      placeholder="http://127.0.0.1:8545"
                      className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-[#070b12] px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="rounded-lg bg-cyan-500/20 border border-cyan-500/45 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/30"
                    >
                      Apply
                    </button>
                  </div>
                  {rpcInputError ? (
                    <p className="text-xs text-rose-400">{rpcInputError}</p>
                  ) : null}
                  {rpcUrl !== DEFAULT_RPC_URL ? (
                    <button
                      type="button"
                      onClick={() => {
                        resetRpcUrl();
                        setRpcMenuOpen(false);
                      }}
                      className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300"
                    >
                      <RotateCcw className="h-3 w-3" />
                      Reset to default ({DEFAULT_RPC_URL})
                    </button>
                  ) : null}
                </form>
              </div>
            ) : null}
          </div>
        </div>

        {/* Mobile Nav + Search Bar */}
        <div className="flex flex-col gap-2 pb-3 lg:hidden">
          <div className="flex items-center gap-1 md:hidden">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                    item.active
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{item.label}</span>
                  {item.badge !== undefined && item.badge !== null ? (
                    <span className="rounded-full bg-amber-500/20 px-1.5 font-mono text-[10px] text-amber-300">
                      {item.badge}
                    </span>
                  ) : null}
                </Link>
              );
            })}
          </div>
          <form onSubmit={(e) => void handleSearchSubmit(e)} className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (searchError) setSearchError(null);
              }}
              placeholder="Search height, 96-hex tx/block hash, or delv1/telv1/elv1 address…"
              aria-label="Search blocks, transactions, or addresses"
              className="w-full rounded-xl border border-slate-700/80 bg-[#0b111c] py-2 pl-9 pr-10 font-mono text-xs text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
            />
            {searching ? (
              <Loader2 className="absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 animate-spin text-cyan-400" />
            ) : null}
          </form>
        </div>

        {/* Inline search error feedback */}
        {searchError ? (
          <div className="mb-3 flex items-center justify-between gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200">
            <span>{searchError}</span>
            <button
              type="button"
              onClick={() => setSearchError(null)}
              aria-label="Dismiss search error"
              className="rounded p-0.5 text-amber-300 hover:bg-amber-500/20"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        ) : null}
      </div>
    </header>
  );
}
