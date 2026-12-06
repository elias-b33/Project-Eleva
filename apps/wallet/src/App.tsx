import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { isTauriRuntime, walletApi } from "./api";
import { AirGapPanel } from "./components/AirGapPanel";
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
// The idle auto-lock itself is enforced in Rust (`auto_lock_secs`, 30..=3600 s, checked on
// every vault operation); the UI only reports activity and polls the lock state.
const ACTIVITY_THROTTLE_MS = 15000;
const IDLE_CHECK_INTERVAL_MS = 10000;

export const App: React.FC = () => {
  const tauriAvailable = isTauriRuntime();

  const [status, setStatus] = useState<WalletStatus | null>(null);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [accountState, setAccountState] = useState<AccountStateResponse | null>(null);
  const [initializing, setInitializing] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [globalError, setGlobalError] = useState<string | null>(null);
  const [autoLockedNotice, setAutoLockedNotice] = useState<string | null>(null);

  const applyLockedTransition = useCallback((next: WalletStatus, dueToIdle: boolean) => {
    setStatus(next);
    setAccountState(null);
    setSelectedIndex(0);
    setActiveTab("overview");
    setGlobalError(null);
    setAutoLockedNotice(
      dueToIdle
        ? "Vault automatically locked after idle timeout — all in-memory ML-DSA-87 secret keys were wiped."
        : null
    );
  }, []);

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
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.toLowerCase().includes("wallet is locked")) {
        try {
          const latest = await walletApi.walletStatus();
          if (!latest.unlocked) {
            applyLockedTransition(latest, true);
            return;
          }
        } catch {
          // Fall through to surface error if status lookup also fails.
        }
      }
      setAccountState({
        node_online: false,
        network_mismatch: null,
        error: msg,
        account: null,
        status: null,
      });
    } finally {
      setRefreshing(false);
    }
  }, [
    tauriAvailable,
    status?.unlocked,
    status?.accounts.length,
    selectedIndex,
    applyLockedTransition,
  ]);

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

  useEffect(() => {
    if (!tauriAvailable || !status?.unlocked) {
      return;
    }

    let cancelled = false;
    let lastTouchAt = Date.now();
    let touchInFlight = false;

    const handleUserActivity = () => {
      const now = Date.now();
      if (touchInFlight || now - lastTouchAt < ACTIVITY_THROTTLE_MS) {
        return;
      }
      lastTouchAt = now;
      touchInFlight = true;
      void walletApi
        .touchWalletActivity()
        .then((next) => {
          if (cancelled) return;
          if (!next.unlocked) {
            applyLockedTransition(next, true);
          } else {
            setStatus(next);
          }
        })
        .catch(() => {
          // Periodic idle status check will reconcile any transient IPC error.
        })
        .finally(() => {
          touchInFlight = false;
        });
    };

    const activityEvents: ReadonlyArray<keyof WindowEventMap> = [
      "pointerdown",
      "pointermove",
      "keydown",
      "wheel",
    ];
    for (const evt of activityEvents) {
      window.addEventListener(evt, handleUserActivity, { passive: true });
    }

    const idleCheckTimer = window.setInterval(() => {
      void walletApi
        .walletStatus()
        .then((next) => {
          if (cancelled) return;
          if (!next.unlocked) {
            applyLockedTransition(next, true);
          } else {
            setStatus(next);
          }
        })
        .catch(() => {
          // Ignore transient status polling error; next tick retries.
        });
    }, IDLE_CHECK_INTERVAL_MS);

    return () => {
      cancelled = true;
      for (const evt of activityEvents) {
        window.removeEventListener(evt, handleUserActivity);
      }
      window.clearInterval(idleCheckTimer);
    };
  }, [tauriAvailable, status?.unlocked, applyLockedTransition]);

  const handleUnlocked = (accounts: PublicAccountInfo[]) => {
    setAutoLockedNotice(null);
    if (accounts.length > 0) {
      setSelectedIndex(0);
    }
    setActiveTab("overview");
  };

  const handleStatusUpdated = useCallback(
    (next: WalletStatus) => {
      if (!next.unlocked) {
        applyLockedTransition(next, true);
        return;
      }
      setStatus(next);
    },
    [applyLockedTransition]
  );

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
      if (!updated.unlocked) {
        applyLockedTransition(updated, true);
        return;
      }
      setStatus(updated);
      setAccountState(null);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLock = useCallback(async () => {
    try {
      const locked = await walletApi.lockWallet();
      applyLockedTransition(locked, false);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : String(err));
    }
  }, [applyLockedTransition]);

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
        autoLockedNotice={autoLockedNotice}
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

        {activeTab === "airgap" && (
          <AirGapPanel
            status={status}
            account={activeAccount}
            allAccounts={status.accounts}
            accountState={accountState}
            onBroadcastComplete={refreshActiveAccount}
          />
        )}

        {activeTab === "security" && (
          <BackupSecurityPanel
            status={status}
            account={activeAccount}
            onStatusChange={handleStatusUpdated}
          />
        )}
      </main>
    </div>
  );
};

export default App;
