"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { deriveWsUrl, normalizeRpcUrl } from "@/lib/format";
import {
  DEFAULT_RPC_URL,
  ElevaRpcError,
  fetchMempool,
  fetchStatus,
  RPC_STORAGE_KEY,
} from "@/lib/rpc";
import type {
  ChainEvent,
  LiveEventItem,
  MempoolDto,
  NetworkStatusDto,
} from "@/lib/types";

export type ConnectionState = "connecting" | "connected" | "disconnected";
export type WsState = "connecting" | "connected" | "polling";

interface NetworkContextValue {
  rpcUrl: string;
  setRpcUrl: (nextUrl: string) => void;
  resetRpcUrl: () => void;
  status: NetworkStatusDto | null;
  mempool: MempoolDto | null;
  connectionState: ConnectionState;
  wsState: WsState;
  lastUpdatedAt: number | null;
  lastError: string | null;
  liveEvents: LiveEventItem[];
  refreshNonce: number;
  refreshNow: () => Promise<void>;
}

const NetworkContext = createContext<NetworkContextValue | null>(null);

const MAX_LIVE_EVENTS = 24;

function isChainEvent(value: unknown): value is ChainEvent {
  if (typeof value !== "object" || value === null) return false;
  const obj = value as Record<string, unknown>;
  if (obj.type === "NewBlock") {
    return (
      typeof obj.height === "number" &&
      typeof obj.hash === "string" &&
      typeof obj.tx_count === "number" &&
      typeof obj.timestamp_ms === "number" &&
      typeof obj.finality_status === "string"
    );
  }
  if (obj.type === "PendingTx") {
    return (
      typeof obj.tx_id === "string" &&
      typeof obj.sender === "string" &&
      typeof obj.recipient === "string" &&
      typeof obj.amount_elv === "string" &&
      typeof obj.fee_elv === "string"
    );
  }
  return false;
}

export function ElevaNetworkProvider({
  children,
}: {
  children: React.ReactNode;
}) {
  const [rpcUrl, setRpcUrlState] = useState<string>(DEFAULT_RPC_URL);
  const [storageLoaded, setStorageLoaded] = useState(false);

  const [status, setStatus] = useState<NetworkStatusDto | null>(null);
  const [mempool, setMempool] = useState<MempoolDto | null>(null);
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("connecting");
  const [wsState, setWsState] = useState<WsState>("connecting");
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);
  const [lastError, setLastError] = useState<string | null>(null);
  const [liveEvents, setLiveEvents] = useState<LiveEventItem[]>([]);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const activeRpcRef = useRef<string>(rpcUrl);
  const wsConnectedRef = useRef<boolean>(false);
  const eventSeqRef = useRef<number>(0);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(RPC_STORAGE_KEY);
      if (saved) {
        const normalized = normalizeRpcUrl(saved);
        setRpcUrlState(normalized);
        activeRpcRef.current = normalized;
      }
    } catch {
      // Ignore storage access errors or malformed stored values.
    } finally {
      setStorageLoaded(true);
    }
  }, []);

  const setRpcUrl = useCallback((nextRaw: string) => {
    const normalized = normalizeRpcUrl(nextRaw);
    activeRpcRef.current = normalized;
    setRpcUrlState(normalized);
    setStatus(null);
    setMempool(null);
    setLiveEvents([]);
    setLastError(null);
    setLastUpdatedAt(null);
    setConnectionState("connecting");
    setWsState("connecting");
    try {
      window.localStorage.setItem(RPC_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage quota / private mode failures.
    }
  }, []);

  const resetRpcUrl = useCallback(() => {
    setRpcUrl(DEFAULT_RPC_URL);
  }, [setRpcUrl]);

  const pollSnapshot = useCallback(
    async (targetUrl: string, bumpNonce: boolean) => {
      try {
        const [nextStatus, nextMempool] = await Promise.all([
          fetchStatus(targetUrl),
          fetchMempool(targetUrl, 50),
        ]);
        if (activeRpcRef.current !== targetUrl) return;
        setStatus(nextStatus);
        setMempool(nextMempool);
        setConnectionState("connected");
        setLastError(null);
        setLastUpdatedAt(Date.now());
        if (bumpNonce) {
          setRefreshNonce((n) => n + 1);
        }
      } catch (err) {
        if (activeRpcRef.current !== targetUrl) return;
        const message =
          err instanceof ElevaRpcError
            ? err.message
            : err instanceof Error
              ? err.message
              : `Unable to connect to ${targetUrl}`;
        setStatus(null);
        setMempool(null);
        setConnectionState("disconnected");
        setLastError(message);
      }
    },
    []
  );

  const refreshNow = useCallback(async () => {
    await pollSnapshot(activeRpcRef.current, true);
  }, [pollSnapshot]);

  // Initial fetch + adaptive polling fallback when WS is disconnected (4s) or heartbeat (10s)
  useEffect(() => {
    if (!storageLoaded) return;
    const targetUrl = rpcUrl;
    activeRpcRef.current = targetUrl;

    let cancelled = false;
    let pollTimer: ReturnType<typeof setTimeout> | null = null;

    const runLoop = async (first: boolean) => {
      if (cancelled) return;
      await pollSnapshot(targetUrl, first || !wsConnectedRef.current);
      if (cancelled) return;
      const delayMs = wsConnectedRef.current ? 10_000 : 4_000;
      pollTimer = setTimeout(() => {
        void runLoop(false);
      }, delayMs);
    };

    void runLoop(true);

    return () => {
      cancelled = true;
      if (pollTimer !== null) clearTimeout(pollTimer);
    };
  }, [rpcUrl, storageLoaded, pollSnapshot]);

  // Live WebSocket subscription (`/ws`) with exponential backoff reconnect
  useEffect(() => {
    if (!storageLoaded) return;
    const targetUrl = rpcUrl;
    let cancelled = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let coalesceTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const triggerCoalescedRefresh = () => {
      if (coalesceTimer !== null) return;
      coalesceTimer = setTimeout(() => {
        coalesceTimer = null;
        if (!cancelled && activeRpcRef.current === targetUrl) {
          void pollSnapshot(targetUrl, true);
        }
      }, 150);
    };

    const connect = () => {
      if (cancelled || activeRpcRef.current !== targetUrl) return;
      let wsUrl: string;
      try {
        wsUrl = deriveWsUrl(targetUrl);
      } catch {
        setWsState("polling");
        return;
      }

      setWsState(attempt === 0 ? "connecting" : "polling");
      try {
        socket = new WebSocket(wsUrl);
      } catch {
        setWsState("polling");
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        if (cancelled) return;
        attempt = 0;
        wsConnectedRef.current = true;
        setWsState("connected");
        // Sync full snapshot upon fresh WS connection
        void pollSnapshot(targetUrl, true);
      };

      socket.onmessage = (msg) => {
        if (cancelled || typeof msg.data !== "string") return;
        try {
          const parsed: unknown = JSON.parse(msg.data);
          if (isChainEvent(parsed)) {
            eventSeqRef.current += 1;
            const item: LiveEventItem = {
              id: `${Date.now()}-${eventSeqRef.current}`,
              receivedAtMs: Date.now(),
              event: parsed,
            };
            setLiveEvents((prev) => [item, ...prev].slice(0, MAX_LIVE_EVENTS));
            triggerCoalescedRefresh();
          }
        } catch {
          // Ignore malformed WS frames cleanly.
        }
      };

      socket.onerror = () => {
        // Error is followed by onclose which schedules reconnect cleanly.
      };

      socket.onclose = () => {
        wsConnectedRef.current = false;
        if (cancelled) return;
        setWsState("polling");
        scheduleReconnect();
      };
    };

    const scheduleReconnect = () => {
      if (cancelled) return;
      attempt += 1;
      const delay = Math.min(15_000, 1500 * Math.pow(2, Math.min(attempt - 1, 4)));
      reconnectTimer = setTimeout(connect, delay);
    };

    connect();

    return () => {
      cancelled = true;
      wsConnectedRef.current = false;
      if (reconnectTimer !== null) clearTimeout(reconnectTimer);
      if (coalesceTimer !== null) clearTimeout(coalesceTimer);
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        try {
          socket.close();
        } catch {
          // Ignore close errors.
        }
      }
    };
  }, [rpcUrl, storageLoaded, pollSnapshot]);

  const value = useMemo<NetworkContextValue>(
    () => ({
      rpcUrl,
      setRpcUrl,
      resetRpcUrl,
      status,
      mempool,
      connectionState,
      wsState,
      lastUpdatedAt,
      lastError,
      liveEvents,
      refreshNonce,
      refreshNow,
    }),
    [
      rpcUrl,
      setRpcUrl,
      resetRpcUrl,
      status,
      mempool,
      connectionState,
      wsState,
      lastUpdatedAt,
      lastError,
      liveEvents,
      refreshNonce,
      refreshNow,
    ]
  );

  return (
    <NetworkContext.Provider value={value}>{children}</NetworkContext.Provider>
  );
}

export function useElevaNetwork(): NetworkContextValue {
  const ctx = useContext(NetworkContext);
  if (!ctx) {
    throw new Error("useElevaNetwork must be used inside ElevaNetworkProvider");
  }
  return ctx;
}
