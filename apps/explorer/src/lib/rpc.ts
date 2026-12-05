import { normalizeRpcUrl } from "./format";
import type {
  AccountDto,
  BlockDetailDto,
  BlockSummaryDto,
  ErrorEnvelope,
  FaucetRequest,
  FaucetResponse,
  HealthDto,
  MempoolDto,
  NetworkStatusDto,
  RpcPreset,
  TransactionDto,
} from "./types";

const ENV_DEFAULT_RPC =
  typeof process !== "undefined" && process.env.NEXT_PUBLIC_ELEVA_RPC_URL
    ? process.env.NEXT_PUBLIC_ELEVA_RPC_URL
    : "http://127.0.0.1:8545";

export const DEFAULT_RPC_URL: string = (() => {
  try {
    return normalizeRpcUrl(ENV_DEFAULT_RPC);
  } catch {
    return "http://127.0.0.1:8545";
  }
})();

export const RPC_STORAGE_KEY = "eleva_explorer_rpc_url";

export const RPC_PRESETS: RpcPreset[] = [
  {
    label: "Local Devnet / Node 0",
    subtitle: "elevad devnet · Docker node-0",
    url: "http://127.0.0.1:8545",
  },
  {
    label: "Testnet Node 1",
    subtitle: "Docker Tendermint BFT node-1",
    url: "http://127.0.0.1:8546",
  },
  {
    label: "Testnet Node 2",
    subtitle: "Docker Tendermint BFT node-2",
    url: "http://127.0.0.1:8547",
  },
  {
    label: "Testnet Node 3",
    subtitle: "Docker Tendermint BFT node-3",
    url: "http://127.0.0.1:8548",
  },
];

export class ElevaRpcError extends Error {
  readonly status: number;
  readonly code: number | null;
  readonly retryAfterSecs: number | null;
  readonly isNetworkError: boolean;

  constructor(params: {
    message: string;
    status: number;
    code?: number | null;
    retryAfterSecs?: number | null;
    isNetworkError?: boolean;
  }) {
    super(params.message);
    this.name = "ElevaRpcError";
    this.status = params.status;
    this.code = params.code ?? null;
    this.retryAfterSecs = params.retryAfterSecs ?? null;
    this.isNetworkError = params.isNetworkError ?? false;
  }
}

const REQUEST_TIMEOUT_MS = 8000;

async function fetchJson<T>(
  rpcUrl: string,
  path: string,
  init?: RequestInit
): Promise<T> {
  const base = normalizeRpcUrl(rpcUrl);
  const url = `${base}${path}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      cache: "no-store",
      signal: init?.signal ?? controller.signal,
      headers: {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch (err) {
    clearTimeout(timeout);
    const isAbort = err instanceof DOMException && err.name === "AbortError";
    throw new ElevaRpcError({
      status: 0,
      isNetworkError: true,
      message: isAbort
        ? `Request to ${base} timed out after ${REQUEST_TIMEOUT_MS / 1000}s.`
        : `Unable to reach Eleva RPC node at ${base}.`,
    });
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    let message = `RPC HTTP ${response.status} ${response.statusText}`;
    let code: number | null = null;
    try {
      const parsed = (await response.json()) as Partial<ErrorEnvelope>;
      if (parsed.error && typeof parsed.error.message === "string") {
        message = parsed.error.message;
        code = typeof parsed.error.code === "number" ? parsed.error.code : null;
      }
    } catch {
      // Non-JSON error response; retain HTTP status message.
    }

    const retryHeader = response.headers.get("retry-after");
    const parsedRetry =
      retryHeader !== null && /^\d+$/.test(retryHeader.trim())
        ? Number.parseInt(retryHeader.trim(), 10)
        : null;

    throw new ElevaRpcError({
      status: response.status,
      code,
      message,
      retryAfterSecs: parsedRetry,
      isNetworkError: false,
    });
  }

  return (await response.json()) as T;
}

export function fetchHealth(rpcUrl: string): Promise<HealthDto> {
  return fetchJson<HealthDto>(rpcUrl, "/health");
}

export function fetchStatus(rpcUrl: string): Promise<NetworkStatusDto> {
  return fetchJson<NetworkStatusDto>(rpcUrl, "/api/v1/status");
}

export function fetchBlocks(
  rpcUrl: string,
  limit = 15,
  fromHeight?: number
): Promise<BlockSummaryDto[]> {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (fromHeight !== undefined) {
    params.set("from_height", String(fromHeight));
  }
  return fetchJson<BlockSummaryDto[]>(rpcUrl, `/api/v1/blocks?${params.toString()}`);
}

export function fetchBlockById(
  rpcUrl: string,
  id: string
): Promise<BlockDetailDto> {
  return fetchJson<BlockDetailDto>(
    rpcUrl,
    `/api/v1/blocks/${encodeURIComponent(id.trim())}`
  );
}

export function fetchRecentTxs(
  rpcUrl: string,
  limit = 15
): Promise<TransactionDto[]> {
  const params = new URLSearchParams({ limit: String(limit) });
  return fetchJson<TransactionDto[]>(
    rpcUrl,
    `/api/v1/txs/recent?${params.toString()}`
  );
}

export function fetchTxById(
  rpcUrl: string,
  txid: string
): Promise<TransactionDto> {
  return fetchJson<TransactionDto>(
    rpcUrl,
    `/api/v1/txs/${encodeURIComponent(txid.trim())}`
  );
}

export function fetchAccount(
  rpcUrl: string,
  address: string
): Promise<AccountDto> {
  return fetchJson<AccountDto>(
    rpcUrl,
    `/api/v1/address/${encodeURIComponent(address.trim())}`
  );
}

export function fetchMempool(
  rpcUrl: string,
  limit = 50
): Promise<MempoolDto> {
  const params = new URLSearchParams({ limit: String(limit) });
  return fetchJson<MempoolDto>(rpcUrl, `/api/v1/mempool?${params.toString()}`);
}

export function requestFaucetDrip(
  rpcUrl: string,
  address: string
): Promise<FaucetResponse> {
  const payload: FaucetRequest = { address: address.trim() };
  return fetchJson<FaucetResponse>(rpcUrl, "/api/v1/faucet", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export type SmartHashLookupResult =
  | { kind: "tx"; id: string }
  | { kind: "block"; id: string }
  | { kind: "not_found" }
  | { kind: "offline"; message: string };

/**
 * Probes both `/api/v1/txs/{hash}` and `/api/v1/blocks/{hash}` in parallel so
 * pasting any 96-char SHA-384 digest navigates straight to the matching entity.
 */
export async function smartLookupHash(
  rpcUrl: string,
  hash96: string
): Promise<SmartHashLookupResult> {
  const [txRes, blockRes] = await Promise.allSettled([
    fetchTxById(rpcUrl, hash96),
    fetchBlockById(rpcUrl, hash96),
  ]);

  if (txRes.status === "fulfilled") {
    return { kind: "tx", id: txRes.value.tx_id };
  }
  if (blockRes.status === "fulfilled") {
    return { kind: "block", id: blockRes.value.hash };
  }

  const txErr = txRes.reason;
  const blockErr = blockRes.reason;
  if (
    (txErr instanceof ElevaRpcError && txErr.isNetworkError) ||
    (blockErr instanceof ElevaRpcError && blockErr.isNetworkError)
  ) {
    return {
      kind: "offline",
      message:
        txErr instanceof ElevaRpcError
          ? txErr.message
          : "Connected RPC node is unreachable.",
    };
  }

  return { kind: "not_found" };
}
