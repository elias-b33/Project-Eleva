import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  Eye,
  FileCode2,
  Fingerprint,
  KeyRound,
  Radio,
  RefreshCw,
  Send,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { walletApi } from "../api";
import type {
  AccountStateResponse,
  PublicAccountInfo,
  SignedBroadcastPackage,
  SubmitTransferResult,
  UnsignedSigningPackage,
  VerifiedAirGapSummary,
  WalletStatus,
  WatchOnlyAccount,
} from "../types";

type AirGapSubTab = "watch" | "prepare" | "sign" | "broadcast";

interface AirGapPanelProps {
  status: WalletStatus;
  account: PublicAccountInfo;
  allAccounts: PublicAccountInfo[];
  accountState: AccountStateResponse | null;
  onBroadcastComplete: () => Promise<void>;
}

const DEFAULT_FEE_STR = "0.00010000";

function stripElvSuffix(formatted: string | undefined): string {
  if (!formatted) return DEFAULT_FEE_STR;
  return formatted.replace(/\s*ELV$/i, "").trim() || DEFAULT_FEE_STR;
}

function downloadJsonFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const AirGapPanel: React.FC<AirGapPanelProps> = ({
  status,
  account,
  allAccounts,
  accountState,
  onBroadcastComplete,
}) => {
  const minFeeStr = stripElvSuffix(accountState?.status?.min_tx_fee_elv);
  const expectedPrefix = status.network === "Devnet" ? "delv1" : "telv1";

  const [subTab, setSubTab] = useState<AirGapSubTab>("watch");

  // 1. Watch-Only Account Export state
  const [watchBusy, setWatchBusy] = useState(false);
  const [watchError, setWatchError] = useState<string | null>(null);
  const [watchAccount, setWatchAccount] = useState<WatchOnlyAccount | null>(null);
  const [watchCopied, setWatchCopied] = useState(false);

  // 2. Prepare Unsigned Air-Gap Package state (online / watch-only)
  const [prepFrom, setPrepFrom] = useState(account.address_bech32m);
  const [prepTo, setPrepTo] = useState("");
  const [prepAmount, setPrepAmount] = useState("");
  const [prepFee, setPrepFee] = useState(minFeeStr);
  const [prepNonce, setPrepNonce] = useState("0");
  const [prepMemo, setPrepMemo] = useState("");
  const [prepBusy, setPrepBusy] = useState(false);
  const [prepError, setPrepError] = useState<string | null>(null);
  const [preparedPkg, setPreparedPkg] = useState<UnsignedSigningPackage | null>(null);
  const [prepCopied, setPrepCopied] = useState(false);

  // 3. Offline Cold Signer state
  const [coldInputJson, setColdInputJson] = useState("");
  const [inspectedPkg, setInspectedPkg] = useState<UnsignedSigningPackage | null>(null);
  // Backend-held signing preview for exactly the package shown below (single use, expires).
  const [signPreviewId, setSignPreviewId] = useState<string | null>(null);
  const [coldInspectBusy, setColdInspectBusy] = useState(false);
  const [coldSignBusy, setColdSignBusy] = useState(false);
  const [coldError, setColdError] = useState<string | null>(null);
  const [signedPkg, setSignedPkg] = useState<SignedBroadcastPackage | null>(null);
  const [signedCopied, setSignedCopied] = useState(false);

  // 4. Verify & Broadcast state
  const [verifySignedJson, setVerifySignedJson] = useState("");
  const [verifyUnsignedJson, setVerifyUnsignedJson] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [broadcastBusy, setBroadcastBusy] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifiedSummary, setVerifiedSummary] = useState<VerifiedAirGapSummary | null>(null);
  const [broadcastReceipt, setBroadcastReceipt] = useState<SubmitTransferResult | null>(null);
  const [rawHexCopied, setRawHexCopied] = useState(false);

  useEffect(() => {
    setPrepFrom(account.address_bech32m);
    setWatchAccount(null);
    setWatchError(null);
    // A signing preview is bound to the account it was made for.
    setSignPreviewId(null);
    setInspectedPkg(null);
  }, [account.address_bech32m, account.index]);

  useEffect(() => {
    setPrepFee((prev) => (prev === DEFAULT_FEE_STR ? minFeeStr : prev));
  }, [minFeeStr]);

  useEffect(() => {
    if (accountState?.account && prepFrom === account.address_bech32m) {
      setPrepNonce(String(accountState.account.nonce));
    }
  }, [accountState?.account, prepFrom, account.address_bech32m]);

  const otherAccounts = allAccounts.filter((a) => a.index !== account.index);
  const memoByteLen = new TextEncoder().encode(prepMemo).length;

  // --- Handlers: 1. Watch-Only Export ---
  const handleExportWatchOnly = async () => {
    setWatchError(null);
    setWatchBusy(true);
    try {
      const exported = await walletApi.exportWatchOnlyAccount(account.index);
      setWatchAccount(exported);
    } catch (err) {
      setWatchError(err instanceof Error ? err.message : String(err));
    } finally {
      setWatchBusy(false);
    }
  };

  const watchJson = watchAccount ? JSON.stringify(watchAccount, null, 2) : "";

  const handleCopyWatch = async () => {
    if (!watchJson) return;
    await navigator.clipboard.writeText(watchJson);
    setWatchCopied(true);
    window.setTimeout(() => setWatchCopied(false), 1800);
  };

  // --- Handlers: 2. Prepare Unsigned Package ---
  const handlePrepareUnsigned = async (e: React.FormEvent) => {
    e.preventDefault();
    setPrepError(null);
    setPreparedPkg(null);

    if (!prepFrom.trim() || !prepTo.trim()) {
      setPrepError("Enter valid Bech32m sender and recipient addresses.");
      return;
    }
    if (!prepAmount.trim()) {
      setPrepError("Enter a transfer amount in ELV.");
      return;
    }
    const parsedNonce = Number.parseInt(prepNonce.trim(), 10);
    if (!Number.isSafeInteger(parsedNonce) || parsedNonce < 0) {
      setPrepError("Nonce must be a non-negative integer.");
      return;
    }
    if (memoByteLen > 128) {
      setPrepError(`Memo exceeds maximum 128 UTF-8 bytes (${memoByteLen} B).`);
      return;
    }

    setPrepBusy(true);
    try {
      const pkg = await walletApi.prepareUnsignedAirgapTx({
        fromAddress: prepFrom.trim(),
        toAddress: prepTo.trim(),
        amountElv: prepAmount.trim(),
        feeElv: prepFee.trim(),
        nonce: parsedNonce,
        memo: prepMemo,
      });
      setPreparedPkg(pkg);
    } catch (err) {
      setPrepError(err instanceof Error ? err.message : String(err));
    } finally {
      setPrepBusy(false);
    }
  };

  const preparedJson = preparedPkg ? JSON.stringify(preparedPkg, null, 2) : "";

  const handleCopyPrepared = async () => {
    if (!preparedJson) return;
    await navigator.clipboard.writeText(preparedJson);
    setPrepCopied(true);
    window.setTimeout(() => setPrepCopied(false), 1800);
  };

  const handleSendToColdSigner = () => {
    if (!preparedJson) return;
    setColdInputJson(preparedJson);
    setInspectedPkg(null);
    setSignPreviewId(null);
    setSignedPkg(null);
    setColdError(null);
    setVerifyUnsignedJson(preparedJson);
    setSubTab("sign");
  };

  // --- Handlers: 3. Offline Cold Signer ---
  const handleInspectUnsigned = async () => {
    setColdError(null);
    setInspectedPkg(null);
    setSignPreviewId(null);
    setSignedPkg(null);

    if (!coldInputJson.trim()) {
      setColdError("Paste an unsigned air-gap package JSON (`ELEVA-OFFLINE-TX-v1`) first.");
      return;
    }

    setColdInspectBusy(true);
    try {
      // Verified in Rust and held there as the only thing "Sign Offline" can sign.
      const preview = await walletApi.previewAirgapSignature(coldInputJson, account.index);
      setInspectedPkg(preview.package);
      setSignPreviewId(preview.preview_id);
    } catch (err) {
      setColdError(err instanceof Error ? err.message : String(err));
    } finally {
      setColdInspectBusy(false);
    }
  };

  const handleSignOffline = async () => {
    setColdError(null);
    setSignedPkg(null);

    if (!signPreviewId || !inspectedPkg) {
      setColdError("Inspect & verify the package first, then review it before signing.");
      return;
    }

    setColdSignBusy(true);
    try {
      const previewId = signPreviewId;
      setSignPreviewId(null);
      const signed = await walletApi.signAirgapPackageOffline(previewId);
      setSignedPkg(signed);
    } catch (err) {
      setColdError(err instanceof Error ? err.message : String(err));
    } finally {
      setColdSignBusy(false);
    }
  };

  const signedJson = signedPkg ? JSON.stringify(signedPkg, null, 2) : "";

  const handleCopySigned = async () => {
    if (!signedJson) return;
    await navigator.clipboard.writeText(signedJson);
    setSignedCopied(true);
    window.setTimeout(() => setSignedCopied(false), 1800);
  };

  const handleSendToBroadcast = () => {
    if (!signedJson) return;
    setVerifySignedJson(signedJson);
    if (coldInputJson.trim()) {
      setVerifyUnsignedJson(coldInputJson.trim());
    }
    setVerifiedSummary(null);
    setBroadcastReceipt(null);
    setVerifyError(null);
    setSubTab("broadcast");
  };

  // --- Handlers: 4. Verify & Broadcast ---
  const handleVerifySigned = async () => {
    setVerifyError(null);
    setVerifiedSummary(null);
    setBroadcastReceipt(null);

    if (!verifySignedJson.trim()) {
      setVerifyError("Paste a signed broadcast package JSON (`ELEVA-SIGNED-TX-v1`).");
      return;
    }

    setVerifyBusy(true);
    try {
      const summary = await walletApi.verifySignedAirgapPackage(
        verifySignedJson,
        verifyUnsignedJson || null
      );
      setVerifiedSummary(summary);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyBusy(false);
    }
  };

  const handleBroadcastSigned = async () => {
    setVerifyError(null);
    setBroadcastReceipt(null);

    if (!verifySignedJson.trim()) {
      setVerifyError("Paste and verify a signed broadcast package JSON first.");
      return;
    }

    setBroadcastBusy(true);
    try {
      const summary = await walletApi.verifySignedAirgapPackage(
        verifySignedJson,
        verifyUnsignedJson || null
      );
      setVerifiedSummary(summary);
      const res = await walletApi.broadcastSignedAirgapPackage(
        verifySignedJson,
        verifyUnsignedJson || null
      );
      setBroadcastReceipt(res);
      await onBroadcastComplete();
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setBroadcastBusy(false);
    }
  };

  const handleCopyRawHex = async () => {
    if (!verifiedSummary) return;
    await navigator.clipboard.writeText(verifiedSummary.raw_tx_hex);
    setRawHexCopied(true);
    window.setTimeout(() => setRawHexCopied(false), 1800);
  };

  return (
    <div className="panel-stack">
      <div className="panel-header">
        <div>
          <h2>Air-Gap Cold Signing</h2>
          <p className="muted">
            PSBT-style offline post-quantum signing with anti-deception ECBE verification &amp; SAS
            fingerprints
          </p>
        </div>
        <span className="pill pill-emerald">
          <WifiOff size={12} /> Zero-Key Online Prep &middot; Rust ML-DSA-87 Cold Sign
        </span>
      </div>

      {/* 4-Stage Air-Gap Workflow Selector */}
      <div className="airgap-mode-tabs" role="tablist" aria-label="Air-gap signing stages">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "watch"}
          className={`airgap-mode-tab ${subTab === "watch" ? "active" : ""}`}
          onClick={() => setSubTab("watch")}
        >
          <Eye size={14} />
          1. Watch-Only Export
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "prepare"}
          className={`airgap-mode-tab ${subTab === "prepare" ? "active" : ""}`}
          onClick={() => setSubTab("prepare")}
        >
          <FileCode2 size={14} />
          2. Prepare Unsigned
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "sign"}
          className={`airgap-mode-tab ${subTab === "sign" ? "active" : ""}`}
          onClick={() => setSubTab("sign")}
        >
          <KeyRound size={14} />
          3. Offline Cold Signer
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "broadcast"}
          className={`airgap-mode-tab ${subTab === "broadcast" ? "active" : ""}`}
          onClick={() => setSubTab("broadcast")}
        >
          <Radio size={14} />
          4. Verify &amp; Broadcast
        </button>
      </div>

      {/* ================================================================= */}
      {/* TAB 1: WATCH-ONLY ACCOUNT EXPORT                                  */}
      {/* ================================================================= */}
      {subTab === "watch" && (
        <div className="card stack-md">
          <div className="row-between">
            <div>
              <h3>Export Watch-Only Account</h3>
              <p className="text-xs muted">
                Export public verification key &amp; Bech32m address for{" "}
                <strong>{account.label}</strong> (<code className="inline-code">{account.address_bech32m}</code>)
                with SHA-384 integrity binding. Contains <strong>zero</strong> private keys or seeds.
              </p>
            </div>
            <span className="pill pill-cyan">ELEVA-WATCH-ONLY-v1</span>
          </div>

          {watchError && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{watchError}</span>
            </div>
          )}

          <div className="row-between">
            <div className="text-xs muted">
              Transfer this JSON file to an online watch-only host to prepare unsigned transactions
              safely without exposing signing keys.
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={watchBusy}
              onClick={() => void handleExportWatchOnly()}
            >
              {watchBusy ? <RefreshCw size={15} className="spin" /> : <Eye size={15} />}
              {watchBusy ? "Generating…" : "Export Watch-Only JSON"}
            </button>
          </div>

          {watchAccount && (
            <div className="backup-output stack-sm">
              <div className="row-between">
                <div className="row-start gap-xs">
                  <ShieldCheck size={16} className="text-emerald" />
                  <span className="font-medium text-sm">{watchAccount.label}</span>
                  <span className="pill pill-emerald">0 Secret Bytes</span>
                  <span className="pill pill-cyan mono">{watchAccount.network}</span>
                </div>
                <div className="row-end gap-xs">
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    onClick={() => void handleCopyWatch()}
                  >
                    {watchCopied ? <Check size={13} /> : <Copy size={13} />}
                    {watchCopied ? "Copied" : "Copy JSON"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-emerald btn-xs"
                    onClick={() =>
                      downloadJsonFile(
                        `eleva-watch-only-${status.network.toLowerCase()}-acct${account.index}.json`,
                        watchJson
                      )
                    }
                  >
                    <Download size={13} />
                    Download .json
                  </button>
                </div>
              </div>
              <div className="kv-grid">
                <div className="kv-item">
                  <span className="label-caps">Bech32m Address</span>
                  <span className="mono text-xs break-all">{watchAccount.address_bech32m}</span>
                </div>
                <div className="kv-item">
                  <span className="label-caps">SHA-384 Checksum</span>
                  <span className="mono text-xs break-all">{watchAccount.checksum_sha384}</span>
                </div>
              </div>
              <pre className="code-preview mono">{watchJson}</pre>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: PREPARE UNSIGNED PACKAGE (ONLINE / WATCH-ONLY)             */}
      {/* ================================================================= */}
      {subTab === "prepare" && (
        <div className="card stack-md">
          <div className="row-between">
            <div>
              <h3>Prepare Unsigned Air-Gap Package</h3>
              <p className="text-xs muted">
                Constructs a canonical ECBE transaction package (<code className="inline-code">ELEVA-OFFLINE-TX-v1</code>)
                without touching any private key. Works on watch-only online hosts.
              </p>
            </div>
            <span className="pill pill-cyan">No Secret Key Required</span>
          </div>

          <form onSubmit={handlePrepareUnsigned} className="stack-md">
            <div className="form-group">
              <div className="row-between">
                <label htmlFor="airgap-from">
                  Sender / Watch-Only Bech32m Address ({expectedPrefix}…)
                </label>
                <div className="row-end gap-xs">
                  {allAccounts.slice(0, 3).map((a) => (
                    <button
                      key={a.index}
                      type="button"
                      className="chip-btn"
                      onClick={() => setPrepFrom(a.address_bech32m)}
                    >
                      {a.label}
                    </button>
                  ))}
                </div>
              </div>
              <input
                id="airgap-from"
                type="text"
                className="input mono"
                value={prepFrom}
                onChange={(e) => setPrepFrom(e.target.value)}
                placeholder={`${expectedPrefix}1…`}
                spellCheck={false}
              />
            </div>

            <div className="form-group">
              <div className="row-between">
                <label htmlFor="airgap-to">
                  Recipient Bech32m Address ({expectedPrefix}…)
                </label>
                {otherAccounts.length > 0 && (
                  <div className="row-end gap-xs">
                    {otherAccounts.slice(0, 3).map((a) => (
                      <button
                        key={a.index}
                        type="button"
                        className="chip-btn"
                        onClick={() => setPrepTo(a.address_bech32m)}
                      >
                        {a.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <input
                id="airgap-to"
                type="text"
                className="input mono"
                value={prepTo}
                onChange={(e) => setPrepTo(e.target.value)}
                placeholder={`${expectedPrefix}1…`}
                spellCheck={false}
              />
            </div>

            <div className="two-col-grid">
              <div className="form-group">
                <label htmlFor="airgap-amount">Amount (ELV)</label>
                <input
                  id="airgap-amount"
                  type="text"
                  className="input mono"
                  value={prepAmount}
                  onChange={(e) => setPrepAmount(e.target.value)}
                  placeholder="25.00000000"
                />
              </div>
              <div className="form-group">
                <label htmlFor="airgap-fee">Fee (ELV)</label>
                <input
                  id="airgap-fee"
                  type="text"
                  className="input mono"
                  value={prepFee}
                  onChange={(e) => setPrepFee(e.target.value)}
                  placeholder="0.00010000"
                />
              </div>
            </div>

            <div className="two-col-grid">
              <div className="form-group">
                <label htmlFor="airgap-nonce">Sender Account Nonce</label>
                <input
                  id="airgap-nonce"
                  type="number"
                  min={0}
                  step={1}
                  className="input mono"
                  value={prepNonce}
                  onChange={(e) => setPrepNonce(e.target.value)}
                />
              </div>
              <div className="form-group">
                <div className="row-between">
                  <label htmlFor="airgap-memo">Optional Memo (UTF-8)</label>
                  <span className={`text-xs mono ${memoByteLen > 128 ? "text-danger" : "muted"}`}>
                    {memoByteLen}/128 B
                  </span>
                </div>
                <input
                  id="airgap-memo"
                  type="text"
                  className="input"
                  value={prepMemo}
                  onChange={(e) => setPrepMemo(e.target.value)}
                  placeholder="Air-gapped treasury release"
                />
              </div>
            </div>

            {prepError && (
              <div className="alert alert-danger">
                <AlertTriangle size={16} />
                <span>{prepError}</span>
              </div>
            )}

            <div className="row-end">
              <button type="submit" className="btn btn-primary" disabled={prepBusy}>
                {prepBusy ? <RefreshCw size={15} className="spin" /> : <FileCode2 size={15} />}
                {prepBusy ? "Building Canonical Package…" : "Prepare Unsigned Package"}
              </button>
            </div>
          </form>

          {preparedPkg && (
            <div className="stack-md">
              <div className="sas-badge-card">
                <div className="stack-xs">
                  <span className="label-caps">
                    <Fingerprint size={12} className="inline-icon" /> Visual Air-Gap SAS Fingerprint
                  </span>
                  <span className="text-xs muted">
                    Confirm this exact 8-character code on your offline cold signer screen before
                    authorizing the ML-DSA-87 signature.
                  </span>
                </div>
                <div className="sas-code">{preparedPkg.sas_fingerprint}</div>
              </div>

              <div className="backup-output stack-sm">
                <div className="row-between">
                  <div className="row-start gap-xs">
                    <ShieldCheck size={16} className="text-emerald" />
                    <span className="font-medium text-sm">
                      {preparedPkg.amount_elv} (Fee {preparedPkg.fee_elv}, Nonce #{preparedPkg.nonce})
                    </span>
                  </div>
                  <div className="row-end gap-xs">
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => void handleCopyPrepared()}
                    >
                      {prepCopied ? <Check size={13} /> : <Copy size={13} />}
                      {prepCopied ? "Copied" : "Copy JSON"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() =>
                        downloadJsonFile(
                          `eleva-unsigned-${preparedPkg.sas_fingerprint.toLowerCase()}.json`,
                          preparedJson
                        )
                      }
                    >
                      <Download size={13} />
                      Download .json
                    </button>
                    <button
                      type="button"
                      className="btn btn-emerald btn-xs"
                      onClick={handleSendToColdSigner}
                    >
                      Load in Cold Signer
                      <ArrowRight size={13} />
                    </button>
                  </div>
                </div>
                <pre className="code-preview mono">{preparedJson}</pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 3: OFFLINE COLD SIGNER                                        */}
      {/* ================================================================= */}
      {subTab === "sign" && (
        <div className="card stack-md">
          <div className="row-between">
            <div>
              <h3>Offline Cold Signer</h3>
              <p className="text-xs muted">
                Paste an unsigned air-gap JSON package. Rust strictly cross-checks every display
                field against canonical ECBE bytes before signing with{" "}
                <strong>{account.label}</strong> (<code className="inline-code">#{account.index}</code>).
              </p>
            </div>
            <span className="pill pill-emerald">
              <ShieldCheck size={12} /> Anti-Deception Verified in Rust
            </span>
          </div>

          <div className="form-group">
            <label htmlFor="cold-unsigned-json">Unsigned Air-Gap Package JSON (ELEVA-OFFLINE-TX-v1)</label>
            <textarea
              id="cold-unsigned-json"
              className="input airgap-textarea"
              value={coldInputJson}
              onChange={(e) => {
                setColdInputJson(e.target.value);
                setInspectedPkg(null);
                setSignPreviewId(null);
                setSignedPkg(null);
                setColdError(null);
              }}
              placeholder='Paste {"format": "ELEVA-OFFLINE-TX-v1", ...} here'
              spellCheck={false}
            />
          </div>

          {coldError && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{coldError}</span>
            </div>
          )}

          <div className="row-end gap-sm">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={coldInspectBusy || coldSignBusy}
              onClick={() => void handleInspectUnsigned()}
            >
              {coldInspectBusy ? <RefreshCw size={15} className="spin" /> : <ShieldCheck size={15} />}
              Inspect &amp; Verify Package
            </button>
            <button
              type="button"
              className="btn btn-emerald"
              disabled={coldSignBusy || coldInspectBusy || !signPreviewId}
              onClick={() => void handleSignOffline()}
            >
              {coldSignBusy ? <RefreshCw size={15} className="spin" /> : <KeyRound size={15} />}
              {coldSignBusy ? "Signing with ML-DSA-87…" : `Sign Offline with ${account.label}`}
            </button>
          </div>

          {inspectedPkg && (
            <div className="stack-md">
              <div className="sas-badge-card">
                <div className="stack-xs">
                  <span className="label-caps">
                    <Fingerprint size={12} className="inline-icon" /> Rust-Verified Cold SAS Fingerprint
                  </span>
                  <span className="text-xs muted">
                    Human-readable fields match decoded ECBE payload byte-for-byte. Confirm this
                    SAS matches your online machine.
                  </span>
                </div>
                <div className="sas-code">{inspectedPkg.sas_fingerprint}</div>
              </div>

              <div className="confirm-table">
                <div className="confirm-row">
                  <span className="confirm-key">Network</span>
                  <span className="confirm-val mono">
                    {inspectedPkg.network} (0x{inspectedPkg.chain_id.toString(16)})
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Sender</span>
                  <span className="confirm-val mono text-xs break-all">
                    {inspectedPkg.sender_bech32m}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Recipient</span>
                  <span className="confirm-val mono text-xs break-all">
                    {inspectedPkg.recipient_bech32m}
                  </span>
                </div>
                <div className="confirm-row confirm-row-total">
                  <span className="confirm-key">Amount</span>
                  <span className="confirm-val mono font-bold text-cyan">
                    {inspectedPkg.amount_elv}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Fee / Nonce</span>
                  <span className="confirm-val mono">
                    {inspectedPkg.fee_elv} &middot; Nonce #{inspectedPkg.nonce}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Memo</span>
                  <span className="confirm-val">
                    {inspectedPkg.memo_utf8_lossy || <span className="muted">(empty)</span>}
                  </span>
                </div>
              </div>
            </div>
          )}

          {signedPkg && (
            <div className="backup-output stack-sm">
              <div className="row-between">
                <div className="row-start gap-xs">
                  <ShieldCheck size={16} className="text-emerald" />
                  <span className="font-medium text-sm">Signed Offline (ML-DSA-87)</span>
                  <span className="pill pill-cyan mono">SAS {signedPkg.sas_fingerprint}</span>
                </div>
                <div className="row-end gap-xs">
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    onClick={() => void handleCopySigned()}
                  >
                    {signedCopied ? <Check size={13} /> : <Copy size={13} />}
                    {signedCopied ? "Copied" : "Copy Signed JSON"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    onClick={() =>
                      downloadJsonFile(
                        `eleva-signed-${signedPkg.sas_fingerprint.toLowerCase()}.json`,
                        signedJson
                      )
                    }
                  >
                    <Download size={13} />
                    Download .json
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-xs"
                    onClick={handleSendToBroadcast}
                  >
                    Verify &amp; Broadcast
                    <ArrowRight size={13} />
                  </button>
                </div>
              </div>
              <div className="text-xs mono muted break-all">TX ID: {signedPkg.tx_id}</div>
              <pre className="code-preview mono">{signedJson}</pre>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 4: VERIFY & BROADCAST SIGNED PACKAGE                          */}
      {/* ================================================================= */}
      {subTab === "broadcast" && (
        <div className="card stack-md">
          <div className="row-between">
            <div>
              <h3>Verify &amp; Broadcast Signed Package</h3>
              <p className="text-xs muted">
                Independently verifies ML-DSA-87 signature, SHA-384 checksum, and optional
                anti-swap match against the originating unsigned package before broadcasting to{" "}
                <code className="inline-code">{status.rpc_url}</code>.
              </p>
            </div>
            <span className="pill pill-cyan">ELEVA-SIGNED-TX-v1</span>
          </div>

          <div className="form-group">
            <label htmlFor="broadcast-signed-json">Signed Broadcast Package JSON</label>
            <textarea
              id="broadcast-signed-json"
              className="input airgap-textarea"
              value={verifySignedJson}
              onChange={(e) => {
                setVerifySignedJson(e.target.value);
                setVerifiedSummary(null);
                setBroadcastReceipt(null);
                setVerifyError(null);
              }}
              placeholder='Paste {"format": "ELEVA-SIGNED-TX-v1", ...} here'
              spellCheck={false}
            />
          </div>

          <div className="form-group">
            <label htmlFor="broadcast-unsigned-opt">
              Optional: Originating Unsigned Package JSON (enables anti-package-swap cross-check)
            </label>
            <textarea
              id="broadcast-unsigned-opt"
              className="input airgap-textarea"
              style={{ minHeight: 88 }}
              value={verifyUnsignedJson}
              onChange={(e) => {
                setVerifyUnsignedJson(e.target.value);
                setVerifiedSummary(null);
                setVerifyError(null);
              }}
              placeholder="Optional: paste the original ELEVA-OFFLINE-TX-v1 JSON to guarantee zero package swap"
              spellCheck={false}
            />
          </div>

          {verifyError && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{verifyError}</span>
            </div>
          )}

          <div className="row-end gap-sm">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={verifyBusy || broadcastBusy}
              onClick={() => void handleVerifySigned()}
            >
              {verifyBusy ? <RefreshCw size={15} className="spin" /> : <ShieldCheck size={15} />}
              Verify Signature &amp; Payload
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={broadcastBusy || verifyBusy}
              onClick={() => void handleBroadcastSigned()}
            >
              {broadcastBusy ? <RefreshCw size={15} className="spin" /> : <Send size={15} />}
              {broadcastBusy ? "Broadcasting to Node…" : "Broadcast to RPC Node"}
            </button>
          </div>

          {broadcastReceipt && (
            <div className="alert alert-success">
              <Check size={18} />
              <div className="stack-xs w-full">
                <div className="row-between">
                  <strong>Air-Gap Transaction Broadcast ({broadcastReceipt.status})</strong>
                  <span className="mono text-xs">
                    {broadcastReceipt.encoded_bytes.toLocaleString()} bytes ECBE
                  </span>
                </div>
                <div className="mono text-xs">
                  {broadcastReceipt.amount_elv} (Fee {broadcastReceipt.fee_elv}, Nonce #
                  {broadcastReceipt.nonce})
                  {broadcastReceipt.block_height !== null
                    ? ` · Confirmed in Block #${broadcastReceipt.block_height}`
                    : " · Queued in Mempool"}
                </div>
                <code className="inline-code break-all">{broadcastReceipt.tx_id}</code>
              </div>
            </div>
          )}

          {verifiedSummary && (
            <div className="stack-md">
              <div className="sas-badge-card">
                <div className="stack-xs">
                  <span className="label-caps">
                    <ShieldCheck size={12} className="inline-icon" /> Cryptographically Verified (
                    {verifiedSummary.algorithm})
                  </span>
                  <span className="text-xs muted">
                    {verifiedSummary.cross_checked_unsigned
                      ? "Cross-checked against originating unsigned package (zero package swap)."
                      : "Standalone signature verification passed (provide unsigned JSON for anti-swap binding)."}
                  </span>
                </div>
                <div className="sas-code">{verifiedSummary.sas_fingerprint}</div>
              </div>

              <div className="confirm-table">
                <div className="confirm-row">
                  <span className="confirm-key">TX ID (SHA-384)</span>
                  <span className="confirm-val mono text-xs break-all">
                    {verifiedSummary.tx_id}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Sender</span>
                  <span className="confirm-val mono text-xs break-all">
                    {verifiedSummary.sender}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Recipient</span>
                  <span className="confirm-val mono text-xs break-all">
                    {verifiedSummary.recipient}
                  </span>
                </div>
                <div className="confirm-row confirm-row-total">
                  <span className="confirm-key">Amount / Fee</span>
                  <span className="confirm-val mono font-bold text-cyan">
                    {verifiedSummary.amount_elv} &middot; Fee {verifiedSummary.fee_elv}
                  </span>
                </div>
                <div className="confirm-row">
                  <span className="confirm-key">Nonce / Size</span>
                  <span className="confirm-val mono">
                    #{verifiedSummary.nonce} &middot;{" "}
                    {verifiedSummary.encoded_bytes.toLocaleString()} bytes ECBE
                  </span>
                </div>
              </div>

              <div className="backup-output stack-sm">
                <div className="row-between">
                  <span className="font-medium text-xs muted">
                    Canonical Raw TX Hex (ready for POST /api/v1/tx/submit)
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    onClick={() => void handleCopyRawHex()}
                  >
                    {rawHexCopied ? <Check size={13} /> : <Copy size={13} />}
                    {rawHexCopied ? "Copied Hex" : "Copy Raw TX Hex"}
                  </button>
                </div>
                <pre className="code-preview mono" style={{ maxHeight: 110 }}>
                  {verifiedSummary.raw_tx_hex}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
