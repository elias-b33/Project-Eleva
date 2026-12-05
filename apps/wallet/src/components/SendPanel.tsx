import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { walletApi } from "../api";
import { ConfirmTransferModal } from "./ConfirmTransferModal";
import type {
  AccountStateResponse,
  PublicAccountInfo,
  SubmitTransferResult,
  TransferConfirmationPreview,
  WalletStatus,
} from "../types";

interface SendPanelProps {
  status: WalletStatus;
  account: PublicAccountInfo;
  allAccounts: PublicAccountInfo[];
  accountState: AccountStateResponse | null;
  onTransferComplete: () => Promise<void>;
}

const DEFAULT_FEE_STR = "0.00010000";

function stripElvSuffix(formatted: string | undefined): string {
  if (!formatted) return DEFAULT_FEE_STR;
  return formatted.replace(/\s*ELV$/i, "").trim() || DEFAULT_FEE_STR;
}

export const SendPanel: React.FC<SendPanelProps> = ({
  status,
  account,
  allAccounts,
  accountState,
  onTransferComplete,
}) => {
  const minFeeStr = stripElvSuffix(accountState?.status?.min_tx_fee_elv);

  const [recipient, setRecipient] = useState("");
  const [amountElv, setAmountElv] = useState("");
  const [feeElv, setFeeElv] = useState(minFeeStr);
  const [memo, setMemo] = useState("");

  const [reviewing, setReviewing] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [preview, setPreview] = useState<TransferConfirmationPreview | null>(null);
  const [signing, setSigning] = useState(false);
  const [signError, setSignError] = useState<string | null>(null);

  const [receipt, setReceipt] = useState<SubmitTransferResult | null>(null);
  const [copiedTxId, setCopiedTxId] = useState(false);

  useEffect(() => {
    setFeeElv((prev) => (prev === DEFAULT_FEE_STR ? minFeeStr : prev));
  }, [minFeeStr]);

  const memoByteLen = new TextEncoder().encode(memo).length;
  const expectedPrefix = status.network === "Devnet" ? "delv1" : "telv1";
  const otherAccounts = allAccounts.filter((a) => a.index !== account.index);

  const handleReview = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSignError(null);
    setReceipt(null);

    if (!recipient.trim()) {
      setFormError("Enter a valid Bech32m recipient address.");
      return;
    }
    if (!amountElv.trim()) {
      setFormError("Enter a transfer amount in ELV.");
      return;
    }
    if (memoByteLen > 128) {
      setFormError(`Memo exceeds maximum 128 UTF-8 bytes (${memoByteLen} B).`);
      return;
    }

    setReviewing(true);
    try {
      const txPreview = await walletApi.previewTransfer({
        accountIndex: account.index,
        recipientBech32m: recipient.trim(),
        amountElv: amountElv.trim(),
        feeElv: feeElv.trim(),
        memo,
      });
      setPreview(txPreview);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setReviewing(false);
    }
  };

  const handleConfirmAndSign = async () => {
    if (!preview) return;
    setSigning(true);
    setSignError(null);
    try {
      // The backend signs exactly what it previewed under this id; nothing else is sent.
      const res = await walletApi.signAndSendTransfer(preview.preview_id);
      setReceipt(res);
      setPreview(null);
      setRecipient("");
      setAmountElv("");
      setMemo("");
      await onTransferComplete();
    } catch (err) {
      // A preview is single use: any failure needs a fresh review before retrying.
      const msg = err instanceof Error ? err.message : String(err);
      setPreview(null);
      setFormError(`${msg} Review the transaction again to retry.`);
    } finally {
      setSigning(false);
    }
  };

  const handleCopyTxId = async (txId: string) => {
    await navigator.clipboard.writeText(txId);
    setCopiedTxId(true);
    window.setTimeout(() => setCopiedTxId(false), 1800);
  };

  return (
    <div className="panel-stack">
      <div className="panel-header">
        <div>
          <h2>Send ELV</h2>
          <p className="muted">
            Prepare, review, and sign a canonical ML-DSA-87 transfer on {status.network}
          </p>
        </div>
        <span className="pill pill-emerald">
          <ShieldCheck size={12} /> Mandatory Pre-Sign Review
        </span>
      </div>

      {accountState && !accountState.node_online && (
        <div className="alert alert-danger">
          <AlertTriangle size={17} />
          <span>
            RPC node at <code className="inline-code">{status.rpc_url}</code> is offline.
            Transfer review requires live balance &amp; nonce verification.
          </span>
        </div>
      )}

      {accountState?.network_mismatch && (
        <div className="alert alert-amber">
          <AlertTriangle size={17} />
          <span>{accountState.network_mismatch}</span>
        </div>
      )}

      {receipt && (
        <div className="alert alert-success">
          <Check size={18} />
          <div className="stack-xs w-full">
            <div className="row-between">
              <strong>Transaction Signed &amp; Broadcast ({receipt.status})</strong>
              <span className="mono text-xs">
                {receipt.encoded_bytes.toLocaleString()} bytes ECBE
              </span>
            </div>
            <div className="mono text-xs">
              Sent {receipt.amount_elv} (Fee {receipt.fee_elv}, Nonce #{receipt.nonce})
              {receipt.block_height !== null ? ` · Confirmed in Block #${receipt.block_height}` : " · Queued in Mempool"}
            </div>
            <div className="row-between gap-sm">
              <code className="inline-code break-all">{receipt.tx_id}</code>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => void handleCopyTxId(receipt.tx_id)}
              >
                {copiedTxId ? <Check size={12} /> : <Copy size={12} />}
                {copiedTxId ? "Copied" : "Copy TX ID"}
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <div className="sender-strip">
          <div>
            <span className="label-caps">From Account</span>
            <div className="font-medium">
              {account.label} <span className="mono text-xs muted">(#{account.index})</span>
            </div>
            <div className="mono text-xs muted break-all">{account.address_bech32m}</div>
          </div>
          <div className="text-right">
            <span className="label-caps">Live Balance</span>
            <div className="mono font-bold text-cyan">
              {accountState?.account ? accountState.account.balance_elv : "— ELV"}
            </div>
            <div className="mono text-xs muted">
              Confirmed Nonce: {accountState?.account ? accountState.account.nonce : "—"}
            </div>
          </div>
        </div>

        <form onSubmit={handleReview} className="stack-md">
          <div className="form-group">
            <div className="row-between">
              <label htmlFor="send-recipient">
                Recipient Bech32m Address ({expectedPrefix}…)
              </label>
              {otherAccounts.length > 0 && (
                <div className="row-end gap-xs">
                  <span className="text-xs muted">Quick fill:</span>
                  {otherAccounts.slice(0, 3).map((a) => (
                    <button
                      key={a.index}
                      type="button"
                      className="chip-btn"
                      onClick={() => setRecipient(a.address_bech32m)}
                    >
                      {a.label}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <input
              id="send-recipient"
              type="text"
              className="input mono"
              placeholder={`${expectedPrefix}1…`}
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              spellCheck={false}
              autoComplete="off"
            />
          </div>

          <div className="two-col-grid">
            <div className="form-group">
              <label htmlFor="send-amount">Amount (ELV)</label>
              <input
                id="send-amount"
                type="text"
                inputMode="decimal"
                className="input mono"
                placeholder="e.g. 10.5"
                value={amountElv}
                onChange={(e) => setAmountElv(e.target.value)}
                autoComplete="off"
              />
              <span className="text-xs muted">
                Parsed with exact integer arithmetic (8 decimals, zero floating point)
              </span>
            </div>

            <div className="form-group">
              <label htmlFor="send-fee">Transaction Fee (ELV)</label>
              <input
                id="send-fee"
                type="text"
                inputMode="decimal"
                className="input mono"
                value={feeElv}
                onChange={(e) => setFeeElv(e.target.value)}
                autoComplete="off"
              />
              <span className="text-xs muted">
                Node minimum: {accountState?.status?.min_tx_fee_elv ?? `${DEFAULT_FEE_STR} ELV`}
              </span>
            </div>
          </div>

          <div className="form-group">
            <div className="row-between">
              <label htmlFor="send-memo">Optional Memo (UTF-8)</label>
              <span
                className={`mono text-xs ${memoByteLen > 128 ? "text-danger" : "muted"}`}
              >
                {memoByteLen} / 128 bytes
              </span>
            </div>
            <input
              id="send-memo"
              type="text"
              className="input"
              placeholder="Optional public transaction memo"
              value={memo}
              onChange={(e) => setMemo(e.target.value)}
            />
          </div>

          {formError && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{formError}</span>
            </div>
          )}

          <div className="row-between">
            <span className="text-xs muted">
              Next step opens an explicit confirmation screen — nothing is signed yet.
            </span>
            <button
              type="submit"
              className="btn btn-primary btn-lg"
              disabled={reviewing || !accountState?.node_online}
            >
              {reviewing ? (
                <RefreshCw size={15} className="spin" />
              ) : (
                <ArrowUpRight size={16} />
              )}
              {reviewing ? "Verifying On-Chain State…" : "Review Transaction"}
            </button>
          </div>
        </form>
      </div>

      {preview && (
        <ConfirmTransferModal
          preview={preview}
          signing={signing}
          error={signError}
          onCancel={() => {
            if (!signing) {
              setPreview(null);
              setSignError(null);
            }
          }}
          onConfirm={handleConfirmAndSign}
        />
      )}
    </div>
  );
};
