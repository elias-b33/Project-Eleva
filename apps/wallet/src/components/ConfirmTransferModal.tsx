import React from "react";
import { AlertTriangle, RefreshCw, ShieldCheck, X } from "lucide-react";
import type { TransferConfirmationPreview } from "../types";

interface ConfirmTransferModalProps {
  preview: TransferConfirmationPreview;
  signing: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: () => Promise<void>;
}

export const ConfirmTransferModal: React.FC<ConfirmTransferModalProps> = ({
  preview,
  signing,
  error,
  onCancel,
  onConfirm,
}) => {
  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-tx-title"
    >
      <div className="modal-card">
        <div className="modal-header">
          <div className="row-start gap-sm">
            <div className="brand-mark brand-mark-sm">
              <ShieldCheck size={18} />
            </div>
            <div>
              <h3 id="confirm-tx-title">Confirm &amp; Sign Transaction</h3>
              <p className="text-xs muted">
                Verify all canonical signing fields before ML-DSA-87 signature generation
              </p>
            </div>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onCancel}
            disabled={signing}
            aria-label="Close confirmation dialog"
          >
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="pq-banner">
            <ShieldCheck size={16} />
            <span>
              <strong>{preview.sig_alg}</strong> &middot; FIPS 204 domain context{" "}
              <code className="inline-code">ELEVA-TX-v1:{preview.chain_id_hex}</code> &middot;{" "}
              ~{preview.estimated_tx_bytes.toLocaleString()} bytes ECBE
            </span>
          </div>

          <div className="confirm-table">
            <div className="confirm-row">
              <span className="confirm-key">Sender</span>
              <span className="confirm-val mono break-all">{preview.sender}</span>
            </div>
            <div className="confirm-row">
              <span className="confirm-key">Recipient</span>
              <span className="confirm-val mono break-all text-cyan">{preview.recipient}</span>
            </div>
            <div className="confirm-row">
              <span className="confirm-key">Transfer Amount</span>
              <span className="confirm-val mono font-bold">
                {preview.amount_elv}
                <span className="muted text-xs">
                  {" "}
                  ({preview.amount_atomic.toLocaleString()} atomic)
                </span>
              </span>
            </div>
            <div className="confirm-row">
              <span className="confirm-key">Network Fee</span>
              <span className="confirm-val mono">
                {preview.fee_elv}
                <span className="muted text-xs">
                  {" "}
                  ({preview.fee_atomic.toLocaleString()} atomic)
                </span>
              </span>
            </div>
            <div className="confirm-row confirm-row-total">
              <span className="confirm-key">Total Debit</span>
              <span className="confirm-val mono font-bold text-emerald">
                {preview.total_debit_elv}
              </span>
            </div>
            <div className="confirm-row">
              <span className="confirm-key">Nonce &amp; Network</span>
              <span className="confirm-val mono">
                Nonce #{preview.nonce} &middot; {preview.network} ({preview.chain_id_hex})
              </span>
            </div>
            <div className="confirm-row">
              <span className="confirm-key">Memo ({preview.memo_bytes} / 128 B)</span>
              <span className="confirm-val mono">
                {preview.memo ? preview.memo : <span className="muted">(empty)</span>}
              </span>
            </div>
          </div>

          <div className="alert alert-amber">
            <AlertTriangle size={16} />
            <span className="text-xs">
              Finalized Eleva transactions are irreversible. Signing executes strictly inside
              isolated Rust memory — private keys never enter WebView JavaScript.
            </span>
          </div>

          {error && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} />
              <span>{error}</span>
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onCancel}
            disabled={signing}
          >
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void onConfirm()}
            disabled={signing}
          >
            {signing ? (
              <RefreshCw size={15} className="spin" />
            ) : (
              <ShieldCheck size={16} />
            )}
            {signing ? "Signing ML-DSA-87 & Broadcasting…" : "Confirm & Sign with ML-DSA-87"}
          </button>
        </div>
      </div>
    </div>
  );
};
