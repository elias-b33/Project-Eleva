import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { isTauriRuntime, walletApi } from "./api";
import { BackupSecurityPanel } from "./components/BackupSecurityPanel";
import { OnboardingView } from "./components/OnboardingView";
import { OverviewPanel } from "./components/OverviewPanel";
import { ReceivePanel } from "./components/ReceivePanel";
import { SendPanel } from "./components/SendPanel";
import { Sidebar } from "./components/Sidebar";
import type {
  AccountStateResponse,
  ActiveTab,
  PublicAccountInfo,
  WalletNetwork,
  WalletStatus,
} from "./types";

const POLL_INTERVAL_MS = 5000;
/** Lock the vault (wiping keys from Rust memory) after this long without user input. */
const IDLE_AUTO_LOCK_MS = 10 * 60 * 1000;
const ACTIVITY_EVENTS = ["pointerdown", "keydown", "wheel", "touchstart"] as const;

export const App: React.FC = () => {
  const tauriAvailable = isTauriRuntime();

  const [status, setStatus] = useState<WalletStatus | null>(null);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [accountState, setAccountState] = useState<AccountStateResponse | null>(null);
  const [initializing, setInitializing] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [globalError, setGlobalError] = useState<string | null>(null);

  const loadWalletStatus = useCallback(async () => {
    if (!tauriAvailable) {
      setInitializing(false);
      return;
    }
    try {
      const next = await walletApi.walletStatus();
      setStatus(next);
      setGlobalError(null);
      if (next.accounts.length > 0 && selectedIndex >= next.accounts.length) {
        setSelectedIndex(0);
      }
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    } finally {
      setInitializing(false);
    }
  }, [tauriAvailable, selectedIndex]);

  const refreshActiveAccount = useCallback(async () => {
    if (!tauriAvailable || !status?.unlocked || status.accounts.length === 0) {
      return;
    }
    setRefreshing(true);
    try {
      const resp = await walletApi.fetchAccountState(selectedIndex);
      setAccountState(resp);
    } catch (err) {
      setAccountState({
        node_online: false,
        network_mismatch: null,
        error: err instanceof Error ? err.message : String(err),
        account: null,
        status: null,
      });
    } finally {
      setRefreshing(false);
    }
  }, [tauriAvailable, status?.unlocked, status?.accounts.length, selectedIndex]);

  useEffect(() => {
    void loadWalletStatus();
  }, [loadWalletStatus]);

  useEffect(() => {
    if (!tauriAvailable || !status?.unlocked) {
      setAccountState(null);
      return;
    }
    void refreshActiveAccount();
    const timer = window.setInterval(() => {
      void refreshActiveAccount();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [
    tauriAvailable,
    status?.unlocked,
    status?.network,
    status?.rpc_url,
    selectedIndex,
    refreshActiveAccount,
  ]);

  const handleUnlocked = (accounts: PublicAccountInfo[]) => {
    if (accounts.length > 0) {
      setSelectedIndex(0);
    }
    setActiveTab("overview");
  };

  const handleAddAccount = async (label: string) => {
    try {
      setGlobalError(null);
      const updated = await walletApi.addAccount(label);
      await loadWalletStatus();
      if (updated.length > 0) {
        setSelectedIndex(updated.length - 1);
      }
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleChangeNetwork = async (network: WalletNetwork, rpcUrl: string) => {
    try {
      setGlobalError(null);
      const updated = await walletApi.setNetwork(network, rpcUrl);
      setStatus(updated);
      setAccountState(null);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLock = useCallback(async () => {
    try {
      const locked = await walletApi.lockWallet();
      setStatus(locked);
      setAccountState(null);
      setSelectedIndex(0);
      setActiveTab("overview");
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  // Idle auto-lock: any pointer/keyboard activity restarts the timer while unlocked.
  useEffect(() => {
    if (!tauriAvailable || !status?.unlocked) {
      return;
    }
    let timer = window.setTimeout(() => void handleLock(), IDLE_AUTO_LOCK_MS);
    const onActivity = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => void handleLock(), IDLE_AUTO_LOCK_MS);
    };
    for (const evt of ACTIVITY_EVENTS) {
      window.addEventListener(evt, onActivity, { passive: true });
    }
    return () => {
      window.clearTimeout(timer);
      for (const evt of ACTIVITY_EVENTS) {
        window.removeEventListener(evt, onActivity);
      }
    };
  }, [tauriAvailable, status?.unlocked, handleLock]);

  if (initializing) {
    return (
      <div className="onboarding-shell">
        <div className="loading-badge">
          <RefreshCw size={18} className="spin" />
          <span>Initializing Rust PQ Wallet Vault…</span>
        </div>
      </div>
    );
  }

  if (!tauriAvailable || !status || !status.unlocked || status.accounts.length === 0) {
    return (
      <OnboardingView
        status={status}
        tauriAvailable={tauriAvailable}
        onUnlocked={handleUnlocked}
        onStatusRefresh={loadWalletStatus}
      />
    );
  }

  const activeAccount = status.accounts[selectedIndex] ?? status.accounts[0];

  return (
    <div className="wallet-layout">
      <Sidebar
        status={status}
        accounts={status.accounts}
        selectedIndex={activeAccount.index}
        activeTab={activeTab}
        accountState={accountState}
        onSelectAccount={(idx) => {
          setSelectedIndex(idx);
          setAccountState(null);
        }}
        onSelectTab={setActiveTab}
        onAddAccount={handleAddAccount}
        onChangeNetwork={handleChangeNetwork}
        onLock={handleLock}
      />

      <main className="wallet-main">
        {globalError && (
          <div className="alert alert-danger mb-md">
            <AlertTriangle size={17} />
            <span>{globalError}</span>
          </div>
        )}

        {activeTab === "overview" && (
          <OverviewPanel
            status={status}
            account={activeAccount}
            accountState={accountState}
            loading={refreshing}
            onRefresh={refreshActiveAccount}
            onNavigateSend={() => setActiveTab("send")}
            onNavigateReceive={() => setActiveTab("receive")}
          />
        )}

        {activeTab === "send" && (
          <SendPanel
            status={status}
            account={activeAccount}
            allAccounts={status.accounts}
            accountState={accountState}
            onTransferComplete={refreshActiveAccount}
          />
        )}

        {activeTab === "receive" && (
          <ReceivePanel status={status} account={activeAccount} />
        )}

        {activeTab === "security" && (
          <BackupSecurityPanel status={status} account={activeAccount} />
        )}
      </main>
    </div>
  );
};

export default App;
