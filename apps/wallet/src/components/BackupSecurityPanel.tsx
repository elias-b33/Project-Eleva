import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import {
  formatAutoLockLong,
  formatIdleRemaining,
  walletApi,
} from "../api";
import type {
  EncryptedBackupResponse,
  PublicAccountInfo,
  WalletStatus,
} from "../types";

const AUTO_LOCK_PRESETS: ReadonlyArray<{
  secs: number;
  label: string;
  tier: string;
}> = [
  { secs: 60, label: "1 min", tier: "Strict" },
  { secs: 300, label: "5 min", tier: "Default" },
  { secs: 900, label: "15 min", tier: "Standard" },
  { secs: 1800, label: "30 min", tier: "Extended" },
];

interface BackupSecurityPanelProps {
  status: WalletStatus;
  account: PublicAccountInfo;
  onStatusChange: (next: WalletStatus) => void;
}

export const BackupSecurityPanel: React.FC<BackupSecurityPanelProps> = ({
  status,
  account,
  onStatusChange,
}) => {
  const [vaultPassword, setVaultPassword] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [backup, setBackup] = useState<EncryptedBackupResponse | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  const [timeoutBusy, setTimeoutBusy] = useState(false);
  const [timeoutError, setTimeoutError] = useState<string | null>(null);
  const [timeoutSaved, setTimeoutSaved] = useState<string | null>(null);

  const handleSelectAutoLock = async (secs: number) => {
    setTimeoutError(null);
    setTimeoutSaved(null);
    setTimeoutBusy(true);
    try {
      const updated = await walletApi.setAutoLockTimeout(secs);
      onStatusChange(updated);
      if (updated.unlocked) {
        setTimeoutSaved(
          `Auto-lock timeout updated to ${formatAutoLockLong(updated.auto_lock_secs)}.`
        );
      }
    } catch (err) {
      setTimeoutError(err instanceof Error ? err.message : String(err));
    } finally {
      setTimeoutBusy(false);
    }
  };

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBackup(null);

    if (!vaultPassword) {
      setError("Enter your current vault password to authorize the export.");
      return;
    }
    if (backupPassword.length < 8) {
      setError("Backup encryption password must be at least 8 characters long.");
      return;
    }
    if (backupPassword !== confirmPassword) {
      setError("Backup passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const res = await walletApi.exportEncryptedBackup(
        account.index,
        vaultPassword,
        backupPassword
      );
      setBackup(res);
      setBackupPassword("");
      setConfirmPassword("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setVaultPassword("");
      setBusy(false);
    }
  };

  const handleDownloadJson = () => {
    if (!backup) return;
    const blob = new Blob([backup.keystore_json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = backup.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyJson = async () => {
    if (!backup) return;
    await navigator.clipboard.writeText(backup.keystore_json);
    setCopiedJson(true);
    window.setTimeout(() => setCopiedJson(false), 2000);
  };

  return (
    <div className="panel-stack">
      <div className="panel-header">
        <div>
          <h2>Backup &amp; Cryptographic Security</h2>
          <p className="muted">
            Export Argon2id + AES-256-GCM encrypted keystores and inspect post-quantum parameters
          </p>
        </div>
        <span className="pill pill-emerald">
          <Lock size={12} /> Rust-Only Key Isolation
        </span>
      </div>

      {/* Auto-Lock Security Timer */}
      <div className="card stack-md">
        <div className="row-between">
          <div>
            <h3>Auto-Lock Security Timer</h3>
            <p className="text-xs muted">
              Automatically locks the vault and wipes in-memory ML-DSA-87 secret keys after
              inactivity. Enforced strictly by the Rust backend (30s–60m; cannot be disabled).
            </p>
          </div>
          <span className="pill pill-cyan mono">
            <Clock size={12} />
            Active: {formatAutoLockLong(status.auto_lock_secs)}
            {status.idle_remaining_secs !== null
              ? ` · ${formatIdleRemaining(status.idle_remaining_secs)} left`
              : ""}
          </span>
        </div>

        <div
          className="timeout-preset-grid"
          role="radiogroup"
          aria-label="Automatic idle lock timeout"
        >
          {AUTO_LOCK_PRESETS.map((preset) => {
            const selected = status.auto_lock_secs === preset.secs;
            return (
              <button
                key={preset.secs}
                type="button"
                role="radio"
                aria-checked={selected}
                disabled={timeoutBusy}
                className={`timeout-preset-btn ${selected ? "selected" : ""}`}
                onClick={() => void handleSelectAutoLock(preset.secs)}
              >
                <span className="timeout-preset-label">{preset.label}</span>
                <span className="text-xs muted">{preset.tier}</span>
              </button>
            );
          })}
        </div>

        {timeoutError && (
          <div className="alert alert-danger">
            <AlertTriangle size={16} />
            <span>{timeoutError}</span>
          </div>
        )}

        {timeoutSaved && (
          <div className="alert alert-success">
            <ShieldCheck size={16} />
            <span>{timeoutSaved}</span>
          </div>
        )}
      </div>

      {/* Encrypted Keystore Export */}
      <div className="card stack-md">
        <div>
          <h3>Export Encrypted Account Keystore Backup</h3>
          <p className="text-xs muted">
            Generates a standards-compliant Project Eleva <code className="inline-code">EncryptedKeystore</code>{" "}
            JSON file for <strong>{account.label}</strong> (<code className="inline-code">{account.address_bech32m}</code>),
            encrypted with Argon2id + AES-256-GCM. Plaintext private keys are never exported.
          </p>
        </div>

        <form onSubmit={handleExport} className="stack-md">
          <div className="form-group">
            <label htmlFor="vault-pw-export">Current Vault Password</label>
            <input
              id="vault-pw-export"
              type="password"
              className="input"
              autoComplete="current-password"
              placeholder="Required again to export a private key"
              value={vaultPassword}
              onChange={(e) => setVaultPassword(e.target.value)}
            />
          </div>

          <div className="two-col-grid">
            <div className="form-group">
              <label htmlFor="backup-pw">Backup Encryption Password (min 8 chars)</label>
              <div className="input-with-action">
                <input
                  id="backup-pw"
                  type={showPw ? "text" : "password"}
                  className="input"
                  placeholder="Strong password for this backup file"
                  value={backupPassword}
                  onChange={(e) => setBackupPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide password" : "Show password"}
                >
                  {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="backup-pw-confirm">Confirm Backup Password</label>
              <input
                id="backup-pw-confirm"
                type={showPw ? "text" : "password"}
                className="input"
                placeholder="Re-enter backup password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
          </div>

          {error && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{error}</span>
            </div>
          )}

          <div className="row-end">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? <RefreshCw size={15} className="spin" /> : <KeyRound size={15} />}
              {busy ? "Encrypting with Argon2id…" : "Generate Encrypted Keystore JSON"}
            </button>
          </div>
        </form>

        {backup && (
          <div className="backup-output stack-sm">
            <div className="row-between">
              <div className="row-start gap-xs">
                <ShieldCheck size={16} className="text-emerald" />
                <span className="font-medium text-sm">{backup.filename}</span>
                <span className="pill pill-cyan">{backup.kdf}</span>
                <span className="pill pill-emerald">{backup.cipher}</span>
              </div>
              <div className="row-end gap-xs">
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => void handleCopyJson()}
                >
                  {copiedJson ? <Check size={13} /> : <Copy size={13} />}
                  {copiedJson ? "Copied" : "Copy JSON"}
                </button>
                <button
                  type="button"
                  className="btn btn-emerald btn-xs"
                  onClick={handleDownloadJson}
                >
                  <Download size={13} />
                  Download .json
                </button>
              </div>
            </div>
            <pre className="code-preview mono">{backup.keystore_json}</pre>
          </div>
        )}
      </div>

      {/* Cryptographic Parameters Inspection */}
      <div className="card stack-md">
        <h3>Post-Quantum Cryptographic Parameters</h3>
        <div className="kv-grid">
          <div className="kv-item">
            <span className="label-caps">Digital Signature Scheme</span>
            <span>ML-DSA-87 (NIST FIPS 204, Security Category 5)</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">Key &amp; Signature Sizes</span>
            <span className="mono">PK 2,592 B &middot; SK 4,896 B &middot; Sig 4,627 B</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">Domain Separation Context</span>
            <span className="mono">ELEVA-TX-v1:{status.chain_id_hex}</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">Cryptographic Hashing</span>
            <span>SHA-384 (NIST FIPS 180-4, 192-bit PQ preimage)</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">HD Key Derivation</span>
            <span>BIP-39 (24 words) + HKDF-SHA384 (RFC 5869)</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">Vault &amp; Keystore Encryption</span>
            <span>Argon2id (64 MiB, t=3, p=1) + AES-256-GCM</span>
          </div>
          <div className="kv-item">
            <span className="label-caps">In-Memory Key Hygiene</span>
            <span>
              Rust-only Zeroizing memory wiped on manual or idle lock (
              {formatAutoLockLong(status.auto_lock_secs)})
            </span>
          </div>
          <div className="kv-item">
            <span className="label-caps">Encrypted Vault Location</span>
            <span className="mono text-xs break-all">{status.vault_path}</span>
          </div>
        </div>
      </div>

      {/* Experimental Research Disclaimer */}
      <div className="alert alert-amber">
        <AlertTriangle size={18} />
        <div>
          <strong>Experimental Research Software — Testnet Only:</strong> Project Eleva (
          <code className="inline-code">ELV</code>) is open-source research software for local
          Devnet and experimental Tendermint BFT Testnet evaluation only. It has{" "}
          <strong>not</strong> undergone an external third-party security audit, must never be
          represented as &ldquo;unhackable&rdquo; or &ldquo;NSA-proof&rdquo;, and carries zero real monetary value.
        </div>
      </div>
    </div>
  );
};
