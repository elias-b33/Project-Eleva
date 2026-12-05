import type { Network } from "./types";

export const BASE_UNITS_PER_ELV = 100_000_000n;
export const SHA384_HEX_LEN = 96;

/**
 * Formats atomic units (1 ELV = 10^8 atomic units) as an exact fixed-8-decimal string
 * using pure BigInt integer arithmetic (matching `eleva_core::format_elv`).
 */
export function formatAtomicToElv(atomic: number | bigint): string {
  const n = typeof atomic === "bigint" ? atomic : BigInt(Math.trunc(atomic));
  const sign = n < 0n ? "-" : "";
  const abs = n < 0n ? -n : n;
  const whole = abs / BASE_UNITS_PER_ELV;
  const frac = abs % BASE_UNITS_PER_ELV;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${sign}${wholeStr}.${frac.toString().padStart(8, "0")} ELV`;
}

/**
 * Adds comma thousands separators to the integer part of a Rust-formatted ELV string
 * such as `"100000000.00000000 ELV"` -> `"100,000,000.00000000 ELV"`.
 */
export function formatElvDisplay(rawElv: string): string {
  const match = rawElv.trim().match(/^(\d+)(\.\d+)?(\s+ELV)?$/i);
  if (!match) return rawElv;
  const whole = (match[1] ?? "0").replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const frac = match[2] ?? "";
  const unit = match[3] ? " ELV" : "";
  return `${whole}${frac}${unit}`;
}

export function formatAtomicInt(atomic: number | bigint): string {
  const s =
    typeof atomic === "bigint"
      ? atomic.toString()
      : Math.trunc(atomic).toString();
  return s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * Recovers the exact 64-bit integer atomic value from a Rust-formatted ELV string
 * (e.g. `"99999999.99999999 ELV"` -> `"9,999,999,999,999,999"`) via pure BigInt math,
 * avoiding IEEE-754 rounding for values above `Number.MAX_SAFE_INTEGER` (2^53 - 1).
 */
export function formatExactAtomicFromElv(
  rawElv: string,
  fallbackAtomic: number
): string {
  const match = rawElv.trim().match(/^(\d+)(?:\.(\d{1,8}))?(?:\s+ELV)?$/i);
  if (!match || !match[1]) {
    return formatAtomicInt(fallbackAtomic);
  }
  const whole = BigInt(match[1]);
  const fracStr = (match[2] ?? "").padEnd(8, "0");
  const frac = BigInt(fracStr);
  return formatAtomicInt(whole * BASE_UNITS_PER_ELV + frac);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes.toLocaleString()} B`;
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function truncateMiddle(
  value: string,
  head = 12,
  tail = 8
): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function formatUptime(secs: number): string {
  if (!Number.isFinite(secs) || secs < 0) return "0s";
  const total = Math.floor(secs);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || days > 0) parts.push(`${hours}h`);
  if (minutes > 0 || hours > 0 || days > 0) parts.push(`${minutes}m`);
  parts.push(`${seconds}s`);
  return parts.join(" ");
}

export function formatTimestampUtc(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return "Genesis (timestamp 0)";
  }
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return String(ms);
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

export function formatRelativeTime(ms: number, nowMs = Date.now()): string {
  if (!Number.isFinite(ms) || ms <= 0) return "Genesis";
  const diffSec = Math.floor((nowMs - ms) / 1000);
  if (diffSec < 0) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export interface ThroughputDisplay {
  tpsLabel: string;
  blockTimeLabel: string;
  blockTimeSublabel: string;
  awaitingBlocks: boolean;
}

export function formatThroughput(
  recentTps: number,
  avgBlockTimeMs: number | null,
  tipHeight: number
): ThroughputDisplay {
  if (avgBlockTimeMs === null || tipHeight < 2) {
    return {
      tpsLabel: "0.00 TPS",
      blockTimeLabel: "Awaiting blocks",
      blockTimeSublabel: "Requires height ≥ 2 for real interval measurement",
      awaitingBlocks: true,
    };
  }

  const blockTimeLabel =
    avgBlockTimeMs < 1000
      ? `${Math.round(avgBlockTimeMs).toLocaleString()} ms`
      : `${(avgBlockTimeMs / 1000).toFixed(2)} s`;

  return {
    tpsLabel: `${recentTps.toFixed(2)} TPS`,
    blockTimeLabel,
    blockTimeSublabel: `${Math.round(avgBlockTimeMs).toLocaleString()} ms avg over recent window`,
    awaitingBlocks: false,
  };
}

export function isZeroHash(hash: string): boolean {
  return /^0{96}$/.test(hash);
}

export function isGenesisProposer(proposer: string): boolean {
  return proposer.trim().toLowerCase() === "genesis";
}

export function detectAddressNetwork(address: string): Network | null {
  const lower = address.trim().toLowerCase();
  if (lower.startsWith("delv1")) return "Devnet";
  if (lower.startsWith("telv1")) return "Testnet";
  if (lower.startsWith("elv1")) return "MainnetReserved";
  return null;
}

export function networkLabel(network: Network): string {
  switch (network) {
    case "Devnet":
      return "Devnet";
    case "Testnet":
      return "Testnet";
    case "MainnetReserved":
      return "Mainnet (Reserved)";
  }
}

export type SearchClassification =
  | { kind: "address"; normalized: string }
  | { kind: "height"; normalized: string }
  | { kind: "hash96"; normalized: string }
  | { kind: "invalid"; reason: string };

export function classifySearchQuery(raw: string): SearchClassification {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { kind: "invalid", reason: "Enter a block height, 96-char SHA-384 hash, or Bech32m address." };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("delv1") ||
    lower.startsWith("telv1") ||
    lower.startsWith("elv1")
  ) {
    if (lower.length < 20) {
      return {
        kind: "invalid",
        reason: "Bech32m address appears too short.",
      };
    }
    return { kind: "address", normalized: lower };
  }

  if (/^\d+$/.test(trimmed)) {
    return { kind: "height", normalized: trimmed };
  }

  const cleanHex = lower.startsWith("0x") ? lower.slice(2) : lower;
  if (/^[0-9a-f]{96}$/.test(cleanHex)) {
    return { kind: "hash96", normalized: cleanHex };
  }

  return {
    kind: "invalid",
    reason:
      "Unrecognized input. Enter a block height (e.g. 0), a 96-char SHA-384 tx/block hash, or a delv1…/telv1…/elv1… address.",
  };
}

export function normalizeRpcUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("RPC URL cannot be empty.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid URL format. Expected http://host:port or https://host.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("RPC URL must start with http:// or https://.");
  }
  // Remove trailing slashes from pathname while preserving any base path
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

export function deriveWsUrl(httpRpcUrl: string): string {
  const normalized = normalizeRpcUrl(httpRpcUrl);
  const url = new URL(normalized);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const basePath = url.pathname.replace(/\/+$/, "");
  url.pathname = `${basePath}/ws`;
  return url.toString();
}

export function formatChainIdHex(chainId: number): string {
  // Known Project Eleva chain IDs exceed Number.MAX_SAFE_INTEGER slightly;
  // map canonical network IDs cleanly when status isn't available.
  if (chainId === 0x454c564100000001) return "0x454c564100000001";
  if (chainId === 0x454c564100000002) return "0x454c564100000002";
  if (chainId === 0x454c564100000000) return "0x454c564100000000";
  return `0x${BigInt(Math.trunc(chainId)).toString(16).padStart(16, "0")}`;
}
