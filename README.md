<div align="center">

# Project Eleva (`ELV`)

**Clean-Slate Post-Quantum Layer 1 Blockchain in Rust**

[![CI](https://github.com/elias-b33/Project-Eleva/actions/workflows/ci.yml/badge.svg)](https://github.com/elias-b33/Project-Eleva/actions/workflows/ci.yml)
[![Release](https://github.com/elias-b33/Project-Eleva/actions/workflows/release.yml/badge.svg)](https://github.com/elias-b33/Project-Eleva/actions/workflows/release.yml)
[![Rust 1.100.1](https://img.shields.io/badge/Rust-1.100.1-orange.svg)](rust-toolchain.toml)
[![NIST FIPS 204](https://img.shields.io/badge/Signatures-ML--DSA--87%20(FIPS%20204)-00d4ff.svg)](PROTOCOL.md)
[![NIST FIPS 205](https://img.shields.io/badge/Agility-SLH--DSA%20(FIPS%20205)-10b981.svg)](PROTOCOL.md)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE-MIT)

*Post-quantum by design from Block 0 · Zero hidden admin keys · Zero arbitrary minting · 100% integer accounting · Open-source & independently verifiable*

</div>

---

> **Experimental Research Notice**: Project Eleva is open-source experimental software for local development and testnet research. It has **not** undergone an external third-party security audit, is **not** production-ready, carries **no real-money value**, and makes **no** exaggerated claims of being "unhackable" or "NSA-proof". See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

<p align="center">
  <img src="docs/assets/explorer-dashboard.png" alt="Project Eleva Dark-Themed Live Post-Quantum Block Explorer" width="100%" />
</p>

---

## Why Project Eleva?

Legacy Layer 1 blockchains (Bitcoin, Ethereum, Solana) depend on elliptic-curve signatures (`secp256k1` / `Ed25519` / `BLS12-381`) vulnerable to Shor's algorithm on a future Cryptographically Relevant Quantum Computer (CRQC). Retrofitting post-quantum cryptography onto legacy chains requires multi-year hard forks and leaves millions of exposed public keys behind.

**Project Eleva** starts clean at Genesis with finalized NIST post-quantum standards:

- **Primary Signatures**: **ML-DSA-87 (NIST FIPS 204, Security Category 5)** via pure-Rust `fips204 0.5.0`, cross-verified byte-for-byte against RustCrypto `ml-dsa 0.1.2` with FIPS 204 domain-separated contexts (`ELEVA-TX-v1:`, `ELEVA-BLK-v1:`, `ELEVA-VOTE-v1:`).
- **Hybrid Quantum Vaults (`ML-DSA-87 + SLH-DSA`) — library code and CLI demo, not live on chain**: `eleva-core` implements dual-assumption vaults that need **both** a lattice signature (`ML-DSA-87`) and a hash-based signature (`SLH-DSA-SHA2-256s`), plus optional block-height timelocks (measured `0.90 ms` dual verify, `37,240 B` dual-signed payload), shown by `eleva-cli demo-vault`. There is no vault transaction type yet, so nodes neither accept nor execute vault operations.
- **Vesting Schedules — library code and CLI demo, not live on chain**: cliff + pure-integer linear `VestingSchedule` logic in `eleva-core`, shown by `eleva-cli demo-vault`. Block execution does not create or enforce vesting locks today.
- **Staking & Slashing — library code and tests, not live on chain**: validator staking, delegation, unbonding and 20% equivocation slashing with jailing exist in `eleva-core` / `eleva-consensus` with tests, but no transaction type or node code path drives them; the BFT testnet runs a fixed genesis validator set.
- **Crash-Safe BFT WAL (live)**: `elevad testnet` writes an fsynced `bft.wal` so a restarted validator does not double-sign. Each record carries an unkeyed SHA-384 checksum: it detects torn or corrupted writes, but it is not authentication against someone who can write the file.
- **1-Click Public Testnet Deployment Pack**: Ready-to-deploy [deploy/](deploy/PUBLIC_TESTNET_GUIDE.md) stack with Caddy automatic HTTPS/WSS edge proxy, hardened 4-node Docker Compose testnet, and free Vercel deployment config (`apps/explorer/vercel.json`).
- **Hashing & State Commitments**: **SHA-384 (NIST FIPS 180-4)** domain-separated tagged hashing & binary Merkle trees. Block, transaction and state hashes keep the full 384-bit digest (about 192-bit preimage resistance against Grover); addresses use SHA-384 truncated to 256 bits (about 128-bit preimage resistance against Grover and 128-bit classical collision resistance).
- **Monetary Integrity**: Hard cap of **`100,000,000.00000000 ELV`** (`10^16` atomic units, 8 decimals), strict checked `u64`/`u128` arithmetic with `overflow-checks = true` in release builds, zero floating-point math, zero mint opcodes, and global supply conservation asserted on every block & cold boot.
- **Consensus & Networking**: **Tendermint BFT** (arXiv:1807.04938) with >2/3 **ML-DSA-87 Quorum Certificates**, verifiable `EquivocationEvidence`, and `libp2p 0.57.1` dual TCP+Noise & QUIC (`0.14.0`) Gossipsub + block sync (with honest disclosure of upstream non-PQ transport dependencies).
- **Crash-Safe Storage**: Pure-Rust ACID MVCC **`redb 5.0.1`** behind an abstract `LedgerStore` trait with cold-restart genesis, signature, state-root, and supply audits.
- **Desktop Wallet & Explorer**: **Tauri v2** desktop wallet (private keys isolated strictly inside Rust `Zeroizing` memory + Argon2id 64 MiB + AES-256-GCM vault) and **Next.js 16** dark block explorer backed 100% by live REST & WebSocket node telemetry.

---

## Security Status

Project Eleva has **not** had an external audit. An internal security review in December 2026 led to the fixes summarised below. The full list of controls and open items is in [SECURITY.md](SECURITY.md).

**Live on chain today**: ML-DSA-87 transfers (the only transaction type), the single-node devnet and the 4-validator Tendermint BFT testnet with a fixed genesis validator set, `redb` persistence, the mempool, the REST/JSON-RPC/WebSocket API with the devnet/testnet faucet, and the fsynced `bft.wal`.

**Library code and CLI demos only**: hybrid ML-DSA-87 + SLH-DSA vaults, vesting schedules, staking/delegation/unbonding, and equivocation slashing/jailing. They are implemented and tested in `eleva-core` / `eleva-consensus` and shown by `eleva-cli demo-vault`, but no transaction type or block-execution path uses them.

**SLH-DSA**: addresses and signatures are implemented (`slh-dsa` feature, on by default). SLH-DSA-signed transactions are not accepted yet, because a 29,792 B signature exceeds the 16 KiB `MAX_TX_BYTES` limit; a per-algorithm size limit is being added.

**Hardening from the review**
- **RPC**: per-client budgets (per IP, IPv6 per /64) for requests, transaction submission and the faucet, charged after cheap validation; faucet cooldown per address and per client plus a global daily cap; capped and paginated heavy reads, cached status, request timeouts, worker and WebSocket connection caps; browser writes only from configured CORS origins; dev block-sealing endpoints off except on a single-node devnet.
- **Keystores & CLI**: keystores are written atomically with mode `0600`; Argon2id parameters read from files are capped; recipients are checked against the node's network; `eleva-cli` reads passwords from `--password-file`, `--password-env` or a hidden prompt (literal `--password` still works but warns); `wallet-new` prints the recovery phrase only with `--show-mnemonic` and refuses to overwrite without `--force`.
- **Desktop wallet**: vault format v2 authenticates the network, RPC URL and account list; remote RPC must be `https://`; signing is bound to a single-use backend preview with a fee ceiling; key export needs the vault password; 10-minute idle auto-lock; no clipboard copy of the recovery phrase.
- **CI & explorer**: read-only default workflow token, actions pinned to commit SHAs, a bounded `cargo-fuzz` smoke job, and a Content-Security-Policy for the hosted explorer.

**RPC settings for node operators** (read from the environment when `elevad` starts its RPC server):

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ELEVA_RPC_CORS_ORIGINS` | loopback only | Comma-separated `http(s)://` origins allowed to send write requests (`POST`) from a browser, e.g. your explorer's URL; `*` allows any origin. Loopback origins (`localhost`, `127.0.0.0/8`, `[::1]`) are always allowed so a local explorer works out of the box. Reads are open to every origin. |
| `ELEVA_RPC_TRUSTED_PROXIES` | none | Comma-separated IPs/CIDRs of reverse proxies whose `X-Forwarded-For` header is trusted. Set it behind Caddy/nginx, otherwise every user shares the proxy's budget. |
| `ELEVA_RPC_DEV_ENDPOINTS` | on only for single-node devnet | `true`/`false` to force `/api/v1/dev/seal` and `eleva_sealBlock` on or off. |
| `ELEVA_RPC_MAX_REQUESTS_PER_MIN` | `1200` | Per-client request budget across all routes. |
| `ELEVA_RPC_MAX_WS_CONNECTIONS` | `256` | Global WebSocket connection cap (8 per client). |

---

## System Architecture

```mermaid
flowchart TB
    subgraph Apps ["Applications"]
        Wallet["Tauri v2 Desktop Wallet<br/>(Rust-Only ML-DSA-87 Vault)"]
        Explorer["Next.js 16 Block Explorer<br/>(Live REST + WebSocket)"]
        CLI["eleva-cli<br/>(Wallet, Tx & Demo Runner)"]
    end

    subgraph Node ["elevad Full Node"]
        RPC["eleva-rpc<br/>(Axum REST / JSON-RPC 2.0 / WS / Faucet)"]
        Mempool["eleva-mempool<br/>(ML-DSA-87 Verify, RBF, DoS Caps)"]
        Consensus["eleva-consensus<br/>(SingleNode Dev + Tendermint BFT QCs)"]
        Core["eleva-core<br/>(ECBE Codec, STF, Supply Invariants)"]
        Storage["eleva-storage<br/>(ACID redb LedgerStore + Integrity Audit)"]
        P2P["eleva-network<br/>(libp2p 0.57.1 QUIC/TCP Gossipsub & Sync)"]
    end

    Crypto["eleva-crypto<br/>(FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA, SHA-384, Bech32m, Argon2id+AES-256-GCM)"]

    Wallet --> Crypto
    Wallet --> RPC
    Explorer --> RPC
    CLI --> Crypto
    CLI --> RPC
    RPC --> Mempool
    RPC --> Storage
    Mempool --> Core
    Consensus --> Core
    Consensus --> Storage
    Consensus --> P2P
    Core --> Crypto
```

---

## Real Measured Benchmarks (Zero Estimates)

Measured directly via `cargo run --release --bin eleva-bench` on AMD Ryzen 7 7800X3D (16 logical cores, Windows 11, `rustc 1.100.1`, `--release` with `overflow-checks = true`):

| Metric | Actual Measured Result |
| :--- | :--- |
| **ML-DSA-87 KeyGen / Hedged Sign / Stateless Tx Verify** | `0.419 ms` / `1.001 ms` (`0.828 ms` p50) / `0.324 ms` (`3,086.6 tx/s`) |
| **SLH-DSA-SHA2-256s (`--features slh-dsa`)** | KeyGen `28.84 ms` / Sign `472.12 ms` / Verify `0.61 ms` (`29,792 B` sig) |
| **Canonical ML-DSA-87 Transaction Size** | `7,334 B` (0 B memo) · `7,366 B` (32 B) · `7,462 B` (128 B max) |
| **4-Node `libp2p` Block Propagation (`44.1 KiB`, 5 txs)** | **`1.288 ms` mean** (`1.211 ms` median across all 3 peers) |
| **End-to-End Throughput (200 ML-DSA-87 txs, 4×50 blocks)** | **`911.09 tx/s`** full produce + independent re-verify + ACID `redb` commit (`1,596.79 tx/s` verify + commit) |
| **Memory Usage (RSS)** | `12.79 MiB` baseline → `20.10 MiB` (4-node mesh) → **`27.96 MiB` peak RSS** |
| **On-Disk Storage Growth (`ledger.redb`, 100 blocks / 500 txs)** | `0.070 MiB` (Genesis) → `12.254 MiB` (B100) · **`24.95 KiB/tx`** net (`2.91×` raw ECBE incl. indexes) |

Full methodology & breakdown: [PROGRESS.md](PROGRESS.md).

---

## Try It Locally in 60 Seconds

### 1. Run the Post-Quantum & Hybrid Vault Demonstrations
Generates 2 independent ML-DSA-87 wallets, transfers `ELV`, verifies signatures, rejects 5 forged/replay attacks, restarts the node cold from `redb`, and proves exact persistence. `demo-vault` additionally exercises the vesting and dual-signed `ML-DSA-87 + SLH-DSA` Hybrid Vault **library code** (these features are not live on chain):
```bash
cargo run --release --bin eleva-cli -- demo-m2
cargo run --release --bin eleva-cli -- demo-vault
```

### 2. Run the Live Devnet Node + Dark Block Explorer
```bash
# Terminal 1 — Start persistent local devnet (REST, JSON-RPC 2.0, WebSocket & faucet on 127.0.0.1:8545)
cargo run --release --bin elevad -- devnet

# Terminal 2 — Start the dark-themed Next.js 16 Block Explorer (http://127.0.0.1:3000)
cd apps/explorer && npm ci && npm run dev
```

### 3. Run the 4-Node Tendermint BFT Testnet (Docker Compose)
```bash
docker compose -f docker/docker-compose.yml up --build
# Exposes live RPCs on http://127.0.0.1:8545 through :8548
```

### 4. Run the Tauri v2 Post-Quantum Desktop Wallet
```bash
cd apps/wallet && npm ci && npm run tauri dev
```

### 5. Run the Full Verification & Benchmark Suites
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                      # 126 tests at the time of writing (incl. SLH-DSA, vault/vesting/staking library code, BFT WAL, RPC hardening, proptest & 6,400+ fuzz mutations)
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml # 17 Tauri wallet vault/signing tests
cargo run --release --bin eleva-bench                       # Live 8-metric hardware benchmark suite
```

### 6. Deploy a Public Experimental Testnet + Live Explorer URL
See [deploy/PUBLIC_TESTNET_GUIDE.md](deploy/PUBLIC_TESTNET_GUIDE.md) for the 5-minute Ubuntu VPS + Caddy HTTPS/WSS + free Vercel Explorer deployment guide.

---

## Documentation & Specifications

- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, crate boundaries, consensus roadmap & non-PQ `libp2p` transport disclosure
- [PROTOCOL.md](PROTOCOL.md) — Formal ECBE binary encoding, SHA-384 tagged hashing, FIPS 204/205 contexts, STF & Tendermint BFT spec
- [THREAT_MODEL.md](THREAT_MODEL.md) — 13-category formal threat model separating Implemented vs. Proposed security controls
- [SECURITY.md](SECURITY.md) — Honest security posture, cryptographic audit inventory & key-hygiene invariants
- [PROGRESS.md](PROGRESS.md) — Living milestone tracker, test verification matrix & complete measured benchmark tables
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution standards & pre-PR verification checklist
