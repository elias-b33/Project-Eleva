"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Droplets,
  Hash,
  History,
  Loader2,
  Wallet,
} from "lucide-react";
import { NetworkBadge } from "@/components/Badges";
import { CopyButton } from "@/components/CopyButton";
import { OfflineBanner } from "@/components/OfflineBanner";
import { TransactionTable } from "@/components/TransactionTable";
import { useElevaNetwork } from "@/context/NetworkContext";
import {
  detectAddressNetwork,
  formatElvDisplay,
  formatExactAtomicFromElv,
  truncateMiddle,
} from "@/lib/format";
import { ElevaRpcError, fetchAccount, requestFaucetDrip } from "@/lib/rpc";
import type { AccountDto, FaucetResponse } from "@/lib/types";

export default function AddressPage() {
  const params = useParams<{ address: string }>();
  const rawAddress =
    typeof params.address === "string"
      ? decodeURIComponent(params.address)
      : "";

  const { rpcUrl, status, connectionState, refreshNonce, refreshNow } =
    useElevaNetwork();

  const [account, setAccount] = useState<AccountDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ status: number; message: string } | null>(
    null
  );

  // Testnet Faucet state
  const [faucetLoading, setFaucetLoading] = useState(false);
  const [faucetSuccess, setFaucetSuccess] = useState<FaucetResponse | null>(
    null
  );
  const [faucetError, setFaucetError] = useState<string | null>(null);
  const [cooldownSecs, setCooldownSecs] = useState<number>(0);

  const loadAccount = useCallback(async () => {
    if (!rawAddress) return;
    if (connectionState === "disconnected") {
      setAccount(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await fetchAccount(rpcUrl, rawAddress);
      setAccount(data);
      setError(null);
    } catch (err) {
      setAccount(null);
      if (err instanceof ElevaRpcError) {
        setError({ status: err.status, message: err.message });
      } else {
        setError({
          status: 0,
          message:
            err instanceof Error ? err.message : "Failed to load account.",
        });
      }
    } finally {
      setLoading(false);
    }
  }, [rawAddress, rpcUrl, connectionState]);

  useEffect(() => {
    setFaucetSuccess(null);
    setFaucetError(null);
    setCooldownSecs(0);
  }, [rawAddress, rpcUrl]);

  useEffect(() => {
    if (connectionState === "disconnected") {
      setAccount(null);
      setLoading(false);
      return;
    }
    if (connectionState === "connected") {
      void loadAccount();
    }
  }, [rawAddress, rpcUrl, connectionState, refreshNonce, loadAccount]);

  // Live 1-second cooldown countdown after HTTP 429
  useEffect(() => {
    if (cooldownSecs <= 0) return;
    const timer = setInterval(() => {
      setCooldownSecs((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownSecs]);

  const handleFaucetDrip = async () => {
    if (!account) return;
    setFaucetLoading(true);
    setFaucetError(null);
    setFaucetSuccess(null);
    try {
      const res = await requestFaucetDrip(rpcUrl, account.address_bech32m);
      setFaucetSuccess(res);
      await Promise.all([refreshNow(), loadAccount()]);
    } catch (err) {
      if (err instanceof ElevaRpcError) {
        if (err.status === 429) {
          let retrySecs = err.retryAfterSecs ?? 0;
          if (retrySecs <= 0) {
            const match = err.message.match(/(\d+)\s*s/i);
            if (match && match[1]) {
              retrySecs = Number.parseInt(match[1], 10);
            }
          }
          if (retrySecs > 0) {
            setCooldownSecs(retrySecs);
          }
          setFaucetError(err.message);
        } else {
          setFaucetError(err.message);
        }
      } else {
        setFaucetError(
          err instanceof Error ? err.message : "Faucet request failed."
        );
      }
    } finally {
      setFaucetLoading(false);
    }
  };

  const detectedNet = detectAddressNetwork(account?.address_bech32m ?? rawAddress);
  const canUseFaucet =
    account !== null &&
    status !== null &&
    status.faucet_enabled === true &&
    status.network !== "MainnetReserved";

  return (
    <div className="space-y-6">
      {connectionState === "disconnected" ? <OfflineBanner /> : null}

      {/* Breadcrumb & Title */}
      <div>
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <Link href="/" className="hover:text-cyan-300">
            Overview
          </Link>
          <span>/</span>
          <span className="text-slate-200">Address</span>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-3">
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Wallet className="h-6 w-6 text-cyan-400" />
            Account Overview
          </h1>
          {detectedNet ? <NetworkBadge network={detectedNet} /> : null}
        </div>
      </div>

      {connectionState === "disconnected" ? null : loading && !account ? (
        <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] px-6 py-14 text-center text-sm text-slate-400">
          Querying account state for{" "}
          <span className="font-mono text-slate-200">{rawAddress}</span>…
        </div>
      ) : error ? (
        <div className="rounded-2xl border border-rose-500/35 bg-rose-950/20 p-6">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-rose-100">
                Unable to Resolve Address
              </h2>
              <p className="text-sm text-slate-300">{error.message}</p>
              <p className="text-xs text-slate-400">
                Verify the Bech32m prefix matches the connected node&apos;s network
                (<code className="font-mono">delv1…</code> for Devnet,{" "}
                <code className="font-mono">telv1…</code> for Testnet).
              </p>
            </div>
          </div>
        </div>
      ) : account ? (
        <>
          {/* Address Identifiers Card */}
          <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20 space-y-4">
            <div className="space-y-1.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Bech32m Address
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <code className="break-all rounded-lg border border-slate-800 bg-[#070b12] px-3 py-2 font-mono text-sm text-cyan-200">
                  {account.address_bech32m}
                </code>
                <CopyButton
                  value={account.address_bech32m}
                  label="Copy Address"
                  size="md"
                />
              </div>
            </div>

            <div className="space-y-1.5 border-t border-slate-800/80 pt-3.5">
              <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
                <Hash className="h-3.5 w-3.5" />
                Raw Hex Address (32 bytes · SHA-384 domain-separated public key hash)
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all font-mono text-xs text-slate-300">
                  0x{account.address_hex}
                </code>
                <CopyButton value={account.address_hex} label="Copy Hex" />
              </div>
            </div>
          </section>

          {/* Balance, Nonce & Counts */}
          <section className="grid gap-4 sm:grid-cols-3">
            <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20 sm:col-span-1">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Confirmed Balance
              </div>
              <div className="mt-2.5 font-mono text-2xl font-bold text-white tabular-nums break-words">
                {formatElvDisplay(account.balance_elv)}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-400 tabular-nums">
                {formatExactAtomicFromElv(
                  account.balance_elv,
                  account.balance_atomic
                )}{" "}
                atomic units
              </div>
            </div>

            <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Replay Protection Nonce
              </div>
              <div className="mt-2.5 font-mono text-2xl font-bold text-white tabular-nums">
                {account.nonce.toLocaleString()}
              </div>
              <div className="mt-1 text-xs text-slate-400">
                Next expected outgoing transaction nonce
              </div>
            </div>

            <div className="rounded-2xl border border-slate-800/90 bg-[#0b111c] p-5 shadow-lg shadow-black/20">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Transaction Activity
              </div>
              <div className="mt-2.5 flex items-baseline gap-3 font-mono tabular-nums">
                <span className="text-2xl font-bold text-white">
                  {account.confirmed_tx_count.toLocaleString()}
                </span>
                <span className="text-xs text-slate-400">confirmed</span>
              </div>
              <div className="mt-1 font-mono text-xs text-amber-300/90 tabular-nums">
                {account.pending_txs.length.toLocaleString()} pending in mempool
              </div>
            </div>
          </section>

          {/* Conditional Devnet / Testnet Faucet Card (ONLY when status.faucet_enabled === true) */}
          {canUseFaucet ? (
            <section className="rounded-2xl border border-cyan-500/30 bg-gradient-to-r from-cyan-950/30 via-[#0b1422] to-[#0b111c] p-5 shadow-lg shadow-black/25">
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
                    <Droplets className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-semibold text-white">
                      {status.network} Faucet
                    </h2>
                    <p className="mt-0.5 text-xs text-slate-300">
                      Request a genuine ML-DSA-87 signed test ELV drip to this
                      address. Testnet coins have zero monetary value.
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => void handleFaucetDrip()}
                  disabled={faucetLoading || cooldownSecs > 0}
                  className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl border border-cyan-400/50 bg-cyan-500/20 px-4 py-2.5 text-sm font-semibold text-cyan-100 transition hover:bg-cyan-500/30 disabled:cursor-not-allowed disabled:opacity-55"
                >
                  {faucetLoading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Signing & Sealing…
                    </>
                  ) : cooldownSecs > 0 ? (
                    <>
                      <Clock className="h-4 w-4 text-amber-300" />
                      Cooldown ({cooldownSecs}s)
                    </>
                  ) : (
                    <>
                      <Droplets className="h-4 w-4" />
                      Request Testnet Faucet Drip
                    </>
                  )}
                </button>
              </div>

              {faucetSuccess ? (
                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-100">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                    <span>
                      Dripped{" "}
                      <strong className="font-mono">
                        {formatElvDisplay(faucetSuccess.amount_elv)}
                      </strong>{" "}
                      to this address!
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 font-mono">
                    <Link
                      href={`/tx/${faucetSuccess.tx_id}`}
                      className="text-cyan-300 hover:underline"
                    >
                      Tx: {truncateMiddle(faucetSuccess.tx_id, 10, 8)}
                    </Link>
                    {faucetSuccess.block_height !== null ? (
                      <Link
                        href={`/block/${faucetSuccess.block_height}`}
                        className="text-emerald-300 hover:underline"
                      >
                        Block #{faucetSuccess.block_height.toLocaleString()}
                      </Link>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {faucetError ? (
                <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-100">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>
                    <div className="font-semibold">
                      {cooldownSecs > 0
                        ? `Faucet Cooldown Active (${cooldownSecs}s remaining)`
                        : "Faucet Request Rejected"}
                    </div>
                    <p className="mt-0.5 text-amber-200/90">{faucetError}</p>
                  </div>
                </div>
              ) : null}
            </section>
          ) : null}

          {/* Pending Mempool Transactions for this Address */}
          <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
              <div className="flex items-center gap-2.5">
                <Clock className="h-4 w-4 text-amber-400" />
                <h2 className="text-sm font-semibold text-white">
                  Pending Mempool Transactions
                </h2>
                <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-300 tabular-nums">
                  {account.pending_txs.length}
                </span>
              </div>
            </div>
            <div className="p-2">
              <TransactionTable
                transactions={account.pending_txs}
                perspectiveAddress={account.address_bech32m}
                emptyMessage="No pending mempool transactions for this address."
              />
            </div>
          </section>

          {/* Confirmed Transaction History */}
          <section className="rounded-2xl border border-slate-800/90 bg-[#0b111c] shadow-lg shadow-black/20 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-5 py-4">
              <div className="flex items-center gap-2.5">
                <History className="h-4 w-4 text-emerald-400" />
                <h2 className="text-sm font-semibold text-white">
                  Confirmed Transaction History
                </h2>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300 tabular-nums">
                  {account.confirmed_txs.length}
                  {account.confirmed_tx_count > account.confirmed_txs.length
                    ? ` of ${account.confirmed_tx_count.toLocaleString()}`
                    : ""}
                </span>
              </div>
            </div>
            <div className="p-2">
              <TransactionTable
                transactions={account.confirmed_txs}
                perspectiveAddress={account.address_bech32m}
                emptyMessage="No confirmed transactions yet for this address."
              />
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
