import React from "react";
import { ShieldAlert } from "lucide-react";

export function Footer() {
  return (
    <footer className="mt-12 border-t border-slate-800/80 bg-[#05080d]/90">
      <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-4 rounded-xl border border-amber-500/20 bg-amber-500/[0.04] p-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div className="space-y-1 text-xs leading-relaxed text-slate-400">
              <p className="font-semibold text-amber-200/95">
                Experimental Post-Quantum Research Testnet Disclaimer
              </p>
              <p>
                Project Eleva (<span className="font-mono text-slate-300">ELV</span>) is
                an experimental, open-source Layer-1 research protocol authenticated with{" "}
                <span className="font-mono text-slate-300">NIST FIPS 204 ML-DSA-87</span>{" "}
                signatures and{" "}
                <span className="font-mono text-slate-300">NIST FIPS 180-4 SHA-384</span>{" "}
                hashing. Devnet and Testnet ELV carry zero real-world monetary value. This
                software has not undergone an external third-party security audit, and{" "}
                <span className="font-mono text-slate-300">MainnetReserved</span> is not
                launched.
              </p>
            </div>
          </div>
          <div className="shrink-0 text-left font-mono text-[11px] text-slate-500 sm:text-right">
            <div>1 ELV = 100,000,000 atomic</div>
            <div>Cap: 100,000,000 ELV</div>
          </div>
        </div>
      </div>
    </footer>
  );
}
