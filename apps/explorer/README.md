# Project Eleva (`ELV`) Block Explorer

A dark-themed **Next.js (App Router) + TypeScript** block explorer for **Project Eleva (`ELV`)**, a post-quantum Layer-1 blockchain authenticated with **NIST FIPS 204 ML-DSA-87** signatures and **NIST FIPS 180-4 SHA-384** hashing.

> **Experimental Research Testnet Notice**
> Project Eleva Devnet and Testnet carry zero real-world monetary value, have not undergone an external third-party security audit, and `MainnetReserved` is not launched. This explorer renders strictly live RPC and WebSocket telemetry and never displays mock or fabricated chain data.

---

## Features

- **Zero Fabricated Data**: Connects directly to `elevad` REST (`/api/v1/*`) and live WebSocket (`/ws`) endpoints. Displays an explicit Offline/Disconnected view when no node is reachable and honestly renders `Awaiting blocks` / `0.00 TPS` when chain height is `< 2`.
- **Live RPC Endpoint Switcher**: Defaults to `NEXT_PUBLIC_ELEVA_RPC_URL` (`http://127.0.0.1:8545`) and lets you switch live in the header (persisted in `localStorage`) across `127.0.0.1:8545`–`8548` or any custom node URL.
- **Real-Time WebSocket + Polling Fallback**: Subscribes to `ChainEvent::NewBlock` and `ChainEvent::PendingTx` on `/ws` with automatic exponential-backoff reconnect and clean HTTP polling fallback.
- **Unified Smart Search** (shortcut `/`): Automatically routes Bech32m addresses (`delv1…`, `telv1…`, `elv1…`), numeric block heights, and 96-character SHA-384 transaction or block hashes.
- **Full Explorer Views**:
  - `/` — Network Health, Supply & Burn Conservation, Peers, Fees, Real Throughput & Block Time, Post-Quantum Cryptography Suite, Latest Blocks, and Latest Transactions & Live Mempool.
  - `/blocks` — Paginated committed block history.
  - `/block/[id]` — Complete block header commitments (`hash`, `prev_hash`, `state_root`, `tx_merkle_root`, proposer, finality, fees, size) and included transactions.
  - `/tx/[txid]` — Transaction confirmation status, block link, exact ELV & atomic units, nonce, UTF-8 & hex memo, ML-DSA-87 algorithm & canonical byte size (auto-updates live when pending).
  - `/address/[address]` — Bech32m & raw hex address, balance (ELV + atomic), nonce, pending & confirmed history, and conditional **Testnet Faucet Drip** (`POST /api/v1/faucet`) enabled only when reported active by the connected Devnet/Testnet node (with HTTP `429` cooldown timer).
  - `/mempool` — Live capacity bars (`tx_count / max_txs`, `total_bytes / max_bytes`), unique senders, fee percentiles (`min` / `median` / `max`), and fee-prioritized pending queue.

---

## Prerequisites

- **Node.js 20+** (tested with Node `v24.16.0`)
- A running Project Eleva node (`elevad devnet` or the 4-node Docker Tendermint BFT testnet)

---

## Running Against Local Devnet (`elevad devnet`)

1. Start the local single-node devnet from the repository root (exposes RPC + WS on `http://127.0.0.1:8545`):

   ```bash
   cargo run --release --bin elevad -- devnet
   ```

2. Install dependencies and start the explorer:

   ```bash
   cd apps/explorer
   npm install
   npm run dev
   ```

   *(On Windows PowerShell with restricted script execution policy, use `npm.cmd install` and `npm.cmd run dev`.)*

3. Open [http://localhost:3000](http://localhost:3000).

---

## Running Against the 4-Node Docker BFT Testnet

1. Launch all four Tendermint BFT validators from the repository root:

   ```bash
   docker compose -f docker/docker-compose.yml up --build
   ```

   This exposes four live validator RPC endpoints on localhost:
   - `eleva-node-0`: `http://127.0.0.1:8545`
   - `eleva-node-1`: `http://127.0.0.1:8546`
   - `eleva-node-2`: `http://127.0.0.1:8547`
   - `eleva-node-3`: `http://127.0.0.1:8548`

2. Start the explorer (`npm run dev` or `npm run build && npm run start`) and use the **RPC Endpoint Switcher** in the top-right header to switch live between any validator node (`:8545`–`:8548`) and inspect consensus parity.

---

## Environment Configuration

Copy `.env.example` to `.env.local` if you want a custom default endpoint:

```env
NEXT_PUBLIC_ELEVA_RPC_URL=http://127.0.0.1:8545
```

### Hosted deployment notes

- `vercel.json` sends a Content-Security-Policy. `connect-src` allows `'self'`, any `https:`/`wss:` endpoint, and plain `http://`/`ws://` only on `localhost` and `127.0.0.1`. A custom RPC URL therefore has to be `https://` unless the node runs on the visitor's own machine (browsers block plain-http calls from an https page anyway). `script-src` keeps `'unsafe-inline'` because Next.js inlines its bootstrap scripts and this app does not use a nonce middleware.
- Reads (`GET`) from the RPC work from any origin. Writes such as the faucet `POST` are only accepted from loopback origins (so `npm run dev` on `localhost:3000` works) or from origins listed in the node's `ELEVA_RPC_CORS_ORIGINS` (comma-separated, e.g. `https://explorer.example.org`). On a hosted explorer without that setting the faucet button fails with HTTP 403.

---

## Verification Scripts

```bash
# Strict TypeScript check
npx tsc --noEmit

# Production Next.js build
npm run build
```
