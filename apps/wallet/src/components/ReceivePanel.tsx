import React, { useState } from "react";
import { AlertTriangle, Check, Copy, ShieldCheck } from "lucide-react";
import { AddressVisual } from "./AddressVisual";
import type { PublicAccountInfo, WalletStatus } from "../types";

interface ReceivePanelProps {
  status: WalletStatus;
  account: PublicAccountInfo;
}

export const ReceivePanel: React.FC<ReceivePanelProps> = ({ status, account }) => {
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const handleCopy = async (key: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedField(key);
    window.setTimeout(() => setCopiedField(null), 2000);
  };

  const expectedPrefix = status.network === "Devnet" ? "delv1" : "telv1";
  const otherNetwork = status.network === "Devnet" ? "Testnet (telv1…)" : "Devnet (delv1…)";

  return (
    <div className="panel-stack">
      <div className="panel-header">
        <div>
          <h2>Receive ELV</h2>
          <p className="muted">
            BIP-350 Bech32m address bound to your ML-DSA-87 public key ({account.label})
          </p>
        </div>
        <span className="pill pill-cyan">
          {status.network} &middot; {expectedPrefix}…
        </span>
      </div>

      <div className="alert alert-amber">
        <AlertTriangle size={18} />
        <div>
          <strong>Network Isolation Warning:</strong> Only send{" "}
          <strong>{status.network}</strong> ELV (<code className="inline-code">{expectedPrefix}…</code>)
          to this address. Addresses from {otherNetwork} use a different Bech32m HRP and chain ID (
          <code className="inline-code">{status.chain_id_hex}</code>) and will be rejected by protocol validation.
        </div>
      </div>

      <div className="card receive-grid">
        <div className="receive-visual-col">
          <AddressVisual address={account.address_bech32m} network={status.network} size={204} />
          <span className="text-xs muted text-center">
            Deterministic SVG Address Fingerprint
          </span>
        </div>

        <div className="receive-info-col">
          <div className="stack-xs">
            <span className="label-caps">Bech32m Receiving Address ({status.network})</span>
            <div className="address-display-box mono">{account.address_bech32m}</div>
            <div className="row-start gap-sm">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleCopy("bech32m", account.address_bech32m)}
              >
                {copiedField === "bech32m" ? <Check size={15} /> : <Copy size={15} />}
                {copiedField === "bech32m" ? "Address Copied" : "Copy Bech32m Address"}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleCopy("hex", account.address_hex)}
              >
                {copiedField === "hex" ? <Check size={15} /> : <Copy size={15} />}
                {copiedField === "hex" ? "Copied Raw Hex" : "Copy Raw Address Hex"}
              </button>
            </div>
          </div>

          <div className="divider" />

          <div className="kv-grid">
            <div className="kv-item">
              <span className="label-caps">Signature Algorithm</span>
              <span className="row-start gap-xs">
                <ShieldCheck size={14} className="text-emerald" />
                {account.sig_alg}
              </span>
            </div>
            <div className="kv-item">
              <span className="label-caps">Public Key Size</span>
              <span className="mono">{account.pubkey_bytes.toLocaleString()} bytes</span>
            </div>
            <div className="kv-item">
              <span className="label-caps">Pubkey SHA-384 Prefix</span>
              <span className="mono">{account.pubkey_fingerprint}</span>
            </div>
            <div className="kv-item">
              <span className="label-caps">HKDF Derivation Path</span>
              <span className="mono">{account.derivation_path}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
