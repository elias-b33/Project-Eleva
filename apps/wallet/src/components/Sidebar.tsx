import React, { useEffect, useState } from "react";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Clock,
  LayoutDashboard,
  Lock,
  Plus,
  Server,
  Shield,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import {
  formatAutoLockShort,
  formatIdleRemaining,
  truncateMiddle,
} from "../api";
import type {
  AccountStateResponse,
  ActiveTab,
  PublicAccountInfo,
  WalletNetwork,
  WalletStatus,
} from "../types";

interface SidebarProps {
  status: WalletStatus;
  accounts: PublicAccountInfo[];
  selectedIndex: number;
  activeTab: ActiveTab;
  accountState: AccountStateResponse | null;
  onSelectAccount: (index: number) => void;
  onSelectTab: (tab: ActiveTab) => void;
  onAddAccount: (label: string) => Promise<void>;
  onChangeNetwork: (network: WalletNetwork, rpcUrl: string) => Promise<void>;
  onLock: () => Promise<void>;
}

export const Sidebar: React.FC<SidebarProps> = ({
  status,
  accounts,
  selectedIndex,
  activeTab,
  accountState,
  onSelectAccount,
  onSelectTab,
  onAddAccount,
  onChangeNetwork,
  onLock,
}) => {
  const [addingAccount, setAddingAccount] = useState(false);
  const [newAcctLabel, setNewAcctLabel] = useState("");
  const [addBusy, setAddBusy] = useState(false);

  const [rpcDraft, setRpcDraft] = useState(status.rpc_url);
  const [netBusy, setNetBusy] = useState(false);

  useEffect(() => {
    setRpcDraft(status.rpc_url);
  }, [status.rpc_url]);

  const handleCreateAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setAddBusy(true);
    try {
      await onAddAccount(newAcctLabel);
      setNewAcctLabel("");
      setAddingAccount(false);
    } finally {
      setAddBusy(false);
    }
  };

  const handleApplyNetwork = async (targetNet: WalletNetwork, targetUrl: string) => {
    setNetBusy(true);
    try {
      await onChangeNetwork(targetNet, targetUrl);
    } finally {
      setNetBusy(false);
    }
  };

  const nodeOnline = accountState?.node_online ?? false;
  const hasMismatch = Boolean(accountState?.network_mismatch);
  const tipHeight = accountState?.status?.tip_height;

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-mark brand-mark-sm">
          <ShieldCheck size={19} />
        </div>
        <div>
          <div className="sidebar-title">Eleva Wallet</div>
          <div className="sidebar-subtitle">ML-DSA-87 &middot; Testnet</div>
        </div>
      </div>

      {/* Live Node Health Badge */}
      <div
        className={`node-pill ${
          hasMismatch ? "mismatch" : nodeOnline ? "online" : "offline"
        }`}
      >
        <span className="status-dot" />
        <div className="node-pill-text">
          <span className="node-pill-title">
            {hasMismatch
              ? "Chain Mismatch"
              : nodeOnline
              ? `Node Online · #${tipHeight ?? 0}`
              : "Node Offline"}
          </span>
          <span className="mono text-xs muted truncate">
            {accountState?.status?.consensus_mode ?? status.rpc_url}
          </span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="sidebar-nav" aria-label="Wallet sections">
        <button
          type="button"
          className={`nav-item ${activeTab === "overview" ? "active" : ""}`}
          onClick={() => onSelectTab("overview")}
        >
          <LayoutDashboard size={16} />
          Overview
        </button>
        <button
          type="button"
          className={`nav-item ${activeTab === "send" ? "active" : ""}`}
          onClick={() => onSelectTab("send")}
        >
          <ArrowUpRight size={16} />
          Send ELV
        </button>
        <button
          type="button"
          className={`nav-item ${activeTab === "receive" ? "active" : ""}`}
          onClick={() => onSelectTab("receive")}
        >
          <ArrowDownLeft size={16} />
          Receive
        </button>
        <button
          type="button"
          className={`nav-item ${activeTab === "airgap" ? "active" : ""}`}
          onClick={() => onSelectTab("airgap")}
        >
          <WifiOff size={16} />
          Air-Gap Signer
        </button>
        <button
          type="button"
          className={`nav-item ${activeTab === "security" ? "active" : ""}`}
          onClick={() => onSelectTab("security")}
        >
          <Shield size={16} />
          Backup &amp; Security
        </button>
      </nav>

      {/* Multi-Account Switcher */}
      <div className="sidebar-section">
        <div className="sidebar-section-head">
          <span>Accounts ({accounts.length})</span>
          <button
            type="button"
            className="text-btn"
            onClick={() => setAddingAccount((v) => !v)}
          >
            <Plus size={13} />
            Add Account
          </button>
        </div>

        {addingAccount && (
          <form onSubmit={handleCreateAccount} className="add-acct-form">
            <input
              type="text"
              className="input input-sm"
              placeholder={`Account #${accounts.length + 1}`}
              value={newAcctLabel}
              onChange={(e) => setNewAcctLabel(e.target.value)}
              maxLength={48}
              autoFocus
            />
            <div className="row-end gap-xs">
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setAddingAccount(false)}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary btn-xs"
                disabled={addBusy}
              >
                {addBusy ? "Deriving…" : "Derive"}
              </button>
            </div>
          </form>
        )}

        <div className="account-list">
          {accounts.map((acct) => {
            const active = acct.index === selectedIndex;
            return (
              <button
                key={acct.index}
                type="button"
                className={`account-row ${active ? "active" : ""}`}
                onClick={() => onSelectAccount(acct.index)}
              >
                <div className="row-between w-full">
                  <span className="account-row-label">{acct.label}</span>
                  <span className="mono text-xxs muted">#{acct.index}</span>
                </div>
                <span className="mono text-xs muted truncate">
                  {truncateMiddle(acct.address_bech32m, 11, 8)}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Network & RPC Endpoint Selector */}
      <div className="sidebar-section">
        <div className="sidebar-section-head">
          <span>
            <Server size={12} className="inline-icon" /> Network &amp; RPC
          </span>
        </div>
        <div className="net-toggle">
          <button
            type="button"
            disabled={netBusy}
            className={`net-toggle-btn ${status.network === "Devnet" ? "active" : ""}`}
            onClick={() => handleApplyNetwork("Devnet", rpcDraft)}
          >
            Devnet
          </button>
          <button
            type="button"
            disabled={netBusy}
            className={`net-toggle-btn ${status.network === "Testnet" ? "active" : ""}`}
            onClick={() => handleApplyNetwork("Testnet", rpcDraft)}
          >
            Testnet
          </button>
        </div>
        <form
          className="rpc-form"
          onSubmit={(e) => {
            e.preventDefault();
            void handleApplyNetwork(status.network, rpcDraft);
          }}
        >
          <input
            type="url"
            className="input input-sm mono"
            value={rpcDraft}
            onChange={(e) => setRpcDraft(e.target.value)}
            placeholder="http://127.0.0.1:8545"
            title="Remote nodes must use https://; plain http:// is accepted only for localhost"
            aria-label="RPC Endpoint URL"
          />
          <button
            type="submit"
            className="btn btn-secondary btn-xs"
            disabled={netBusy || rpcDraft.trim() === status.rpc_url}
            title="Apply RPC URL"
          >
            <Check size={13} />
          </button>
        </form>
      </div>

      {/* Lock Wallet */}
      <div className="sidebar-footer">
        <button
          type="button"
          className="auto-lock-badge"
          onClick={() => onSelectTab("security")}
          title="Configure Rust-enforced idle auto-lock timeout in Backup & Security"
        >
          <span className="row-start gap-xs">
            <Clock size={12} className="text-cyan" />
            <span>Auto-lock: {formatAutoLockShort(status.auto_lock_secs)}</span>
          </span>
          {status.idle_remaining_secs !== null && (
            <span className="mono text-xxs muted">
              {formatIdleRemaining(status.idle_remaining_secs)}
            </span>
          )}
        </button>
        <button
          type="button"
          className="btn btn-danger-subtle w-full"
          onClick={() => void onLock()}
        >
          <Lock size={15} />
          Lock Wallet &amp; Wipe Keys
        </button>
      </div>
    </aside>
  );
};
