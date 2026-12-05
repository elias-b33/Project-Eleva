import React, { useState } from "react";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Clock,
  Copy,
  Droplets,
  RefreshCw,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { truncateMiddle, walletApi } from "../api";
import type {
  AccountStateResponse,
  PublicAccountInfo,
  RpcFaucetResponse,
  RpcTransactionDto,
  WalletStatus,
} from "../types";

interface OverviewPanelProps {
  status: WalletStatus;
  account: PublicAccountInfo;
  accountState: AccountStateResponse | null;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onNavigateSend: () => void;
  onNavigateReceive: () => void;
}

export const OverviewPanel: React.FC<OverviewPanelProps> = ({
  status,
  account,
  accountState,
  loading,
  onRefresh,
  onNavigateSend,
  onNavigateReceive,
}) => {
  const [faucetBusy, setFaucetBusy] = useState(false);
  const [faucetResult, setFaucetResult] = useState<RpcFaucetResponse | null>(null);
  const [faucetError, setFaucetError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const liveAccount = accountState?.account ?? null;
  const liveStatus = accountState?.status ?? null;
  const nodeOnline = accountState?.node_online ?? false;
  const mismatch = accountState?.network_mismatch ?? null;
  const rpcError = accountState?.error ?? null;

  const combinedTxs: RpcTransactionDto[] = liveAccount
    ? [...liveAccount.pending_txs, ...liveAccount.confirmed_txs]
    : [];

  const handleFaucet = async () => {
    setFaucetBusy(true);
    setFaucetError(null);
    setFaucetResult(null);
    try {
      const res = await walletApi.requestFaucet(account.index);
      setFaucetResult(res);
      await onRefresh();
    } catch (err) {
      setFaucetError(err instanceof Error ? err.message : String(err));
    } finally {
      setFaucetBusy(false);
    }
  };

  const handleCopy = async (id: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="panel-stack">
      <div className="panel-header">
        <div>
          <div className="title-badge-row">
            <h2>{account.label}</h2>
            <span className="pill pill-emerald">
              <ShieldCheck size={12} /> {account.sig_alg}
            </span>
          </div>
          <div className="address-inline-row">
            <span className="mono text-sm muted">{account.address_bech32m}</span>
            <button
              type="button"
              className="icon-btn-xs"
              onClick={() => void handleCopy("addr", account.address_bech32m)}
              title="Copy Bech32m address"
            >
              {copiedId === "addr" ? <Check size={13} /> : <Copy size={13} />}
            </button>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void onRefresh()}
          disabled={loading}
        >
          <RefreshCw size={15} className={loading ? "spin" : ""} />
          Refresh
        </button>
      </div>

      {/* Offline or Network Mismatch Alert (Zero fabricated balances!) */}
      {!nodeOnline && (
        <div className="alert alert-danger">
          <WifiOff size={18} />
          <div>
            <strong>Eleva RPC Node Unreachable ({status.rpc_url}):</strong>{" "}
            {rpcError ?? "Start a local node with `elevad devnet` or update the RPC URL in the sidebar."}{" "}
            Live balance cannot be verified while offline.
          </div>
        </div>
      )}

      {mismatch && (
        <div className="alert alert-amber">
          <AlertTriangle size={18} />
          <div>
            <strong>Network Mismatch:</strong> {mismatch}. Switch the wallet network in the
            sidebar to match the connected node before sending transactions.
          </div>
        </div>
      )}

      {/* Balance Hero Card */}
      <div className="hero-card">
        <div className="hero-balance-col">
          <span className="label-caps">Verified Live On-Chain Balance</span>
          <div className="balance-figure mono">
            {liveAccount ? liveAccount.balance_elv : "— ELV"}
          </div>
          <div className="hero-submetrics mono text-xs muted">
            <span>
              Atomic Units:{" "}
              {liveAccount ? liveAccount.balance_atomic.toLocaleString() : "Unavailable"}
            </span>
            <span>&middot;</span>
            <span>Nonce: {liveAccount ? liveAccount.nonce : "—"}</span>
            <span>&middot;</span>
            <span>Path: {account.derivation_path}</span>
          </div>
        </div>

        <div className="hero-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={onNavigateSend}
            disabled={!liveAccount}
          >
            <ArrowUpRight size={16} />
            Send ELV
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onNavigateReceive}
          >
            <ArrowDownLeft size={16} />
            Receive
          </button>
          {liveStatus?.faucet_enabled && !mismatch && (
            <button
              type="button"
              className="btn btn-emerald"
              onClick={() => void handleFaucet()}
              disabled={faucetBusy}
            >
              {faucetBusy ? (
                <RefreshCw size={15} className="spin" />
              ) : (
                <Droplets size={15} />
              )}
              {faucetBusy ? "Requesting…" : `Request ${status.network} Faucet`}
            </button>
          )}
        </div>
      </div>

      {faucetResult && (
        <div className="alert alert-success">
          <Check size={17} />
          <div className="stack-xs">
            <strong>Faucet Drip Dispatched: {faucetResult.amount_elv}</strong>
            <span className="mono text-xs">
              TX ID: {truncateMiddle(faucetResult.tx_id, 18, 14)}
              {faucetResult.block_height !== null
                ? ` · Block #${faucetResult.block_height}`
                : " · Pending inclusion"}
            </span>
          </div>
        </div>
      )}

      {faucetError && (
        <div className="alert alert-danger">
          <AlertTriangle size={17} />
          <span>{faucetError}</span>
        </div>
      )}

      {/* Telemetry Strip */}
      <div className="metric-grid">
        <div className="metric-card">
          <span className="label-caps">Chain Tip Height</span>
          <span className="metric-value mono">
            {liveStatus ? `#${liveStatus.tip_height.toLocaleString()}` : "—"}
          </span>
          <span className="text-xs muted">
            {liveStatus?.finality_status ?? "Waiting for RPC"}
          </span>
        </div>
        <div className="metric-card">
          <span className="label-caps">Minimum TX Fee</span>
          <span className="metric-value mono">
            {liveStatus ? liveStatus.min_tx_fee_elv : "—"}
          </span>
          <span className="text-xs muted">
            {liveStatus
              ? `${liveStatus.min_tx_fee_atomic.toLocaleString()} atomic`
              : "Per ML-DSA-87 tx"}
          </span>
        </div>
        <div className="metric-card">
          <span className="label-caps">Chain ID</span>
          <span className="metric-value mono text-sm">{status.chain_id_hex}</span>
          <span className="text-xs muted">
            {status.network} &middot; {liveStatus?.mempool_tx_count ?? 0} mempool txs
          </span>
        </div>
        <div className="metric-card">
          <span className="label-caps">Confirmed TX Count</span>
          <span className="metric-value mono">
            {liveAccount ? liveAccount.confirmed_tx_count : "—"}
          </span>
          <span className="text-xs muted">
            {liveAccount ? `${liveAccount.pending_txs.length} pending` : "Offline"}
          </span>
        </div>
      </div>

      {/* Live Transaction History Table */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3>Transaction History</h3>
            <p className="text-xs muted">
              Live confirmed ledger entries &amp; mempool pending queue from {status.rpc_url}
            </p>
          </div>
          {liveAccount && (
            <span className="pill pill-slate">
              {combinedTxs.length} shown
            </span>
          )}
        </div>

        {!liveAccount ? (
          <div className="empty-state">
            <p className="muted">
              Connect to a live Project Eleva RPC node to load verified transaction history.
            </p>
          </div>
        ) : combinedTxs.length === 0 ? (
          <div className="empty-state">
            <p className="muted">
              No transactions recorded yet for this account.
              {liveStatus?.faucet_enabled
                ? " Use the faucet button above to request experimental test ELV."
                : ""}
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="tx-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Direction</th>
                  <th>Counterparty</th>
                  <th>Amount</th>
                  <th>Fee</th>
                  <th>Nonce</th>
                  <th>Size</th>
                  <th>TX ID</th>
                </tr>
              </thead>
              <tbody>
                {combinedTxs.map((tx) => {
                  const isSelf =
                    tx.sender_bech32m === account.address_bech32m &&
                    tx.recipient_bech32m === account.address_bech32m;
                  const isOut = tx.sender_bech32m === account.address_bech32m;
                  const counterparty = isOut
                    ? tx.recipient_bech32m
                    : tx.sender_bech32m;
                  const pending = tx.status === "pending";

                  return (
                    <tr key={tx.tx_id}>
                      <td>
                        {pending ? (
                          <span className="pill pill-amber">
                            <Clock size={11} /> Pending
                          </span>
                        ) : (
                          <span className="pill pill-emerald">
                            <Check size={11} /> #{tx.block_height ?? "?"}
                          </span>
                        )}
                      </td>
                      <td>
                        <span
                          className={`dir-badge ${
                            isSelf ? "self" : isOut ? "out" : "in"
                          }`}
                        >
                          {isSelf ? "SELF" : isOut ? "OUT" : "IN"}
                        </span>
                      </td>
                      <td className="mono text-xs" title={counterparty}>
                        {truncateMiddle(counterparty, 11, 8)}
                        {tx.memo_utf8_lossy && (
                          <div className="tx-memo-sub">{tx.memo_utf8_lossy}</div>
                        )}
                      </td>
                      <td className="mono font-medium">
                        {isOut && !isSelf ? "-" : "+"}
                        {tx.amount_elv}
                      </td>
                      <td className="mono text-xs muted">{tx.fee_elv}</td>
                      <td className="mono text-xs">{tx.nonce}</td>
                      <td className="mono text-xs muted">
                        {(tx.encoded_bytes / 1024).toFixed(2)} KB
                      </td>
                      <td>
                        <button
                          type="button"
                          className="txid-copy-btn mono text-xs"
                          onClick={() => void handleCopy(tx.tx_id, tx.tx_id)}
                          title={tx.tx_id}
                        >
                          {truncateMiddle(tx.tx_id, 8, 6)}
                          {copiedId === tx.tx_id ? (
                            <Check size={12} />
                          ) : (
                            <Copy size={12} />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
