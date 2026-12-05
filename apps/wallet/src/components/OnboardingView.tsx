import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { walletApi } from "../api";
import type {
  CreateWalletResponse,
  PublicAccountInfo,
  WalletNetwork,
  WalletStatus,
} from "../types";

interface OnboardingViewProps {
  status: WalletStatus | null;
  tauriAvailable: boolean;
  autoLockedNotice?: string | null;
  onUnlocked: (accounts: PublicAccountInfo[]) => void;
  onStatusRefresh: () => Promise<void>;
}

type OnboardingMode = "create" | "recover";

export const OnboardingView: React.FC<OnboardingViewProps> = ({
  status,
  tauriAvailable,
  autoLockedNotice,
  onUnlocked,
  onStatusRefresh,
}) => {
  const isInitialized = status?.initialized ?? false;

  // Unlock state
  const [unlockPassword, setUnlockPassword] = useState("");
  const [showUnlockPw, setShowUnlockPw] = useState(false);

  // Create / Recover toggle
  const [mode, setMode] = useState<OnboardingMode>("create");
  const [network, setNetwork] = useState<WalletNetwork>(
    status?.network ?? "Devnet"
  );
  const [accountLabel, setAccountLabel] = useState("Primary Account");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCreatePw, setShowCreatePw] = useState(false);

  // Recover-specific state
  const [mnemonicInput, setMnemonicInput] = useState("");
  const [recoverCount, setRecoverCount] = useState(1);

  // Mandatory one-time 24-word backup gate after create_wallet
  const [pendingCreation, setPendingCreation] =
    useState<CreateWalletResponse | null>(null);
  const [copiedMnemonic, setCopiedMnemonic] = useState(false);
  const [backupConfirmedCheckbox, setBackupConfirmedCheckbox] = useState(false);
  const [verifyWordInput, setVerifyWordInput] = useState("");

  // Busy & error state
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mnemonicWords = useMemo(
    () =>
      pendingCreation
        ? pendingCreation.mnemonic_once.trim().split(/\s+/)
        : [],
    [pendingCreation]
  );

  // Deterministic challenge word index (#12) to ensure user inspected the backup
  const verifyIndex = 11; // 12th word (1-indexed)
  const expectedVerifyWord = mnemonicWords[verifyIndex] ?? "";

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const accounts = await walletApi.unlockWallet(unlockPassword);
      setUnlockPassword("");
      await onStatusRefresh();
      onUnlocked(accounts);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError("Vault password must be at least 8 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const res = await walletApi.createWallet({
        password,
        network,
        label: accountLabel,
      });
      setPassword("");
      setConfirmPassword("");
      setPendingCreation(res);
      setBackupConfirmedCheckbox(false);
      setVerifyWordInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const words = mnemonicInput.trim().split(/\s+/).filter(Boolean);
    if (words.length !== 24) {
      setError(
        `Expected a 24-word BIP-39 recovery phrase (received ${words.length} words).`
      );
      return;
    }
    if (password.length < 8) {
      setError("Vault password must be at least 8 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const accounts = await walletApi.recoverWallet({
        mnemonic: words.join(" "),
        password,
        network,
        accountCount: recoverCount,
      });
      setMnemonicInput("");
      setPassword("");
      setConfirmPassword("");
      await onStatusRefresh();
      onUnlocked(accounts);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCompleteBackup = async () => {
    if (!pendingCreation) return;
    if (verifyWordInput.trim().toLowerCase() !== expectedVerifyWord.toLowerCase()) {
      setError(`Word #${verifyIndex + 1} does not match your generated phrase.`);
      return;
    }
    const accounts = pendingCreation.accounts;
    // Immediately clear one-time mnemonic from UI memory
    setPendingCreation(null);
    setVerifyWordInput("");
    setBackupConfirmedCheckbox(false);
    await onStatusRefresh();
    onUnlocked(accounts);
  };

  const handleCopyMnemonic = async () => {
    if (!pendingCreation) return;
    await navigator.clipboard.writeText(pendingCreation.mnemonic_once);
    setCopiedMnemonic(true);
    window.setTimeout(() => setCopiedMnemonic(false), 2500);
  };

  // Step 2 of Create Wallet: Mandatory 24-Word Mnemonic Backup Gate
  if (pendingCreation) {
    const canEnter =
      backupConfirmedCheckbox &&
      verifyWordInput.trim().toLowerCase() === expectedVerifyWord.toLowerCase();

    return (
      <div className="onboarding-shell">
        <div className="onboarding-card onboarding-card-wide">
          <div className="brand-header">
            <div className="brand-mark">
              <ShieldCheck size={24} />
            </div>
            <div>
              <h1>Back Up Your 24-Word Recovery Phrase</h1>
              <p className="muted">
                256-bit OS CSPRNG entropy &middot; HKDF-SHA384 &middot; ML-DSA-87 (NIST FIPS 204)
              </p>
            </div>
          </div>

          <div className="alert alert-amber">
            <AlertTriangle size={18} />
            <div>
              <strong>Displayed Once Only:</strong> {pendingCreation.warning}
            </div>
          </div>

          <div className="mnemonic-grid" role="list" aria-label="24-word recovery phrase">
            {mnemonicWords.map((word, idx) => (
              <div key={idx} className="mnemonic-cell" role="listitem">
                <span className="mnemonic-index">{idx + 1}</span>
                <span className="mnemonic-word mono">{word}</span>
              </div>
            ))}
          </div>

          <div className="row-between gap-sm">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleCopyMnemonic}
            >
              {copiedMnemonic ? <Check size={15} /> : <Copy size={15} />}
              {copiedMnemonic ? "Copied to Clipboard" : "Copy Phrase (Store Offline)"}
            </button>
            <span className="muted text-xs">
              Encrypted vault saved on disk &middot; {pendingCreation.network} ({pendingCreation.chain_id_hex})
            </span>
          </div>

          <div className="divider" />

          <div className="form-group">
            <label htmlFor="verify-word">
              Confirm Backup — Enter Word <strong>#{verifyIndex + 1}</strong> from your phrase
            </label>
            <input
              id="verify-word"
              type="text"
              className="input mono"
              placeholder={`Type word #${verifyIndex + 1} to confirm`}
              value={verifyWordInput}
              onChange={(e) => {
                setVerifyWordInput(e.target.value);
                setError(null);
              }}
              autoComplete="off"
              spellCheck={false}
            />
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={backupConfirmedCheckbox}
              onChange={(e) => setBackupConfirmedCheckbox(e.target.checked)}
            />
            <span>
              I have written down all 24 words offline and understand Project Eleva cannot recover a lost phrase or vault password.
            </span>
          </label>

          {error && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{error}</span>
            </div>
          )}

          <button
            type="button"
            className="btn btn-primary btn-lg w-full"
            disabled={!canEnter}
            onClick={handleCompleteBackup}
          >
            <ShieldCheck size={17} />
            Confirm Offline Backup &amp; Enter Wallet
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="onboarding-shell">
      <div className="onboarding-card">
        <div className="brand-header">
          <div className="brand-mark">
            <ShieldCheck size={24} />
          </div>
          <div>
            <div className="title-badge-row">
              <h1>Eleva Desktop Wallet</h1>
              <span className="pill pill-amber">Experimental Testnet</span>
            </div>
            <p className="muted">
              Post-Quantum L1 &middot; ML-DSA-87 (FIPS 204) &middot; Rust-Isolated Vault
            </p>
          </div>
        </div>

        {!tauriAvailable && (
          <div className="alert alert-amber">
            <AlertTriangle size={18} />
            <div>
              <strong>Read-Only Browser Preview:</strong> Private keys, Argon2id vault
              encryption, and ML-DSA-87 signing run exclusively inside the Tauri v2 Rust
              desktop backend. Start the native app with{" "}
              <code className="inline-code">npm run tauri dev</code>.
            </div>
          </div>
        )}

        {isInitialized && status ? (
          <form onSubmit={handleUnlock} className="stack-md">
            {autoLockedNotice && (
              <div className="alert alert-amber">
                <Lock size={16} />
                <span>{autoLockedNotice}</span>
              </div>
            )}
            <div className="vault-meta-box">
              <div className="row-between">
                <span className="muted text-xs">Encrypted Local Vault Detected</span>
                <span className="pill pill-cyan">
                  {status.network} ({status.network === "Devnet" ? "delv1…" : "telv1…"})
                </span>
              </div>
              <div className="row-between text-xs muted">
                <span>Derived Accounts: {status.account_count}</span>
                <span>Argon2id + AES-256-GCM</span>
              </div>
              <div className="mono text-xs muted truncate" title={status.vault_path}>
                {status.vault_path}
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="unlock-pw">Vault Password</label>
              <div className="input-with-action">
                <input
                  id="unlock-pw"
                  type={showUnlockPw ? "text" : "password"}
                  className="input"
                  placeholder="Enter your local vault password"
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  disabled={!tauriAvailable || busy}
                  autoFocus
                />
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setShowUnlockPw((v) => !v)}
                  aria-label={showUnlockPw ? "Hide password" : "Show password"}
                >
                  {showUnlockPw ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {error && (
              <div className="alert alert-danger">
                <AlertTriangle size={16} />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary btn-lg w-full"
              disabled={!tauriAvailable || busy || !unlockPassword}
            >
              {busy ? <RefreshCw size={16} className="spin" /> : <Lock size={16} />}
              {busy ? "Deriving Argon2id Key…" : "Unlock Encrypted Vault"}
            </button>
          </form>
        ) : (
          <div className="stack-md">
            <div className="segmented-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "create"}
                className={`segmented-tab ${mode === "create" ? "active" : ""}`}
                onClick={() => {
                  setMode("create");
                  setError(null);
                }}
              >
                <Sparkles size={15} />
                Create New PQ Wallet
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "recover"}
                className={`segmented-tab ${mode === "recover" ? "active" : ""}`}
                onClick={() => {
                  setMode("recover");
                  setError(null);
                }}
              >
                <KeyRound size={15} />
                Recover 24-Word Mnemonic
              </button>
            </div>

            <form
              onSubmit={mode === "create" ? handleCreate : handleRecover}
              className="stack-md"
            >
              <div className="form-group">
                <label>Target Network</label>
                <div className="network-choice-grid">
                  <button
                    type="button"
                    className={`network-choice ${network === "Devnet" ? "selected" : ""}`}
                    onClick={() => setNetwork("Devnet")}
                  >
                    <span className="network-choice-title">Devnet</span>
                    <span className="mono text-xs muted">delv1… &middot; Local Single-Node</span>
                  </button>
                  <button
                    type="button"
                    className={`network-choice ${network === "Testnet" ? "selected" : ""}`}
                    onClick={() => setNetwork("Testnet")}
                  >
                    <span className="network-choice-title">Testnet</span>
                    <span className="mono text-xs muted">telv1… &middot; Tendermint BFT</span>
                  </button>
                </div>
              </div>

              {mode === "create" ? (
                <div className="form-group">
                  <label htmlFor="acct-label">Initial Account Label</label>
                  <input
                    id="acct-label"
                    type="text"
                    className="input"
                    value={accountLabel}
                    onChange={(e) => setAccountLabel(e.target.value)}
                    placeholder="Primary Account"
                    maxLength={48}
                    disabled={!tauriAvailable || busy}
                  />
                </div>
              ) : (
                <>
                  <div className="form-group">
                    <label htmlFor="mnemonic-input">24-Word BIP-39 Recovery Phrase</label>
                    <textarea
                      id="mnemonic-input"
                      rows={4}
                      className="input mono"
                      placeholder="Enter all 24 space-separated recovery words…"
                      value={mnemonicInput}
                      onChange={(e) => setMnemonicInput(e.target.value)}
                      disabled={!tauriAvailable || busy}
                      spellCheck={false}
                    />
                  </div>
                  <div className="form-group">
                    <label htmlFor="recover-count">
                      Accounts to Derive Initially (HKDF-SHA384 indices 0..N-1)
                    </label>
                    <input
                      id="recover-count"
                      type="number"
                      min={1}
                      max={20}
                      className="input mono"
                      value={recoverCount}
                      onChange={(e) =>
                        setRecoverCount(
                          Math.max(1, Math.min(20, Number(e.target.value) || 1))
                        )
                      }
                      disabled={!tauriAvailable || busy}
                    />
                  </div>
                </>
              )}

              <div className="form-group">
                <label htmlFor="create-pw">Local Vault Encryption Password (min 8 chars)</label>
                <div className="input-with-action">
                  <input
                    id="create-pw"
                    type={showCreatePw ? "text" : "password"}
                    className="input"
                    placeholder="Choose a strong local password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={!tauriAvailable || busy}
                  />
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => setShowCreatePw((v) => !v)}
                    aria-label={showCreatePw ? "Hide password" : "Show password"}
                  >
                    {showCreatePw ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="form-group">
                <label htmlFor="confirm-pw">Confirm Vault Password</label>
                <input
                  id="confirm-pw"
                  type={showCreatePw ? "text" : "password"}
                  className="input"
                  placeholder="Re-enter password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={!tauriAvailable || busy}
                />
              </div>

              {error && (
                <div className="alert alert-danger">
                  <AlertTriangle size={16} />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                className="btn btn-primary btn-lg w-full"
                disabled={!tauriAvailable || busy}
              >
                {busy ? <RefreshCw size={16} className="spin" /> : <ShieldCheck size={17} />}
                {busy
                  ? "Encrypting Vault (Argon2id + AES-256-GCM)…"
                  : mode === "create"
                  ? "Generate Post-Quantum Wallet"
                  : "Recover & Encrypt Vault"}
              </button>
            </form>
          </div>
        )}

        <p className="disclaimer-foot">
          Experimental open-source research software for Devnet/Testnet evaluation only. Not externally audited. Never send real-value assets.
        </p>
      </div>
    </div>
  );
};
