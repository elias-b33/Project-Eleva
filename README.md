<div align="center">

# Project Eleva (`ELV`)

**Clean-Slate Post-Quantum Layer 1 Blockchain in Rust**

[![CI](https://github.com/elias-b33/Project-Eleva/actions/workflows/ci.yml/badge.svg)](https://github.com/elias-b33/Project-Eleva/actions/workflows/ci.yml)
[![Release](https://github.com/elias-b33/Project-Eleva/actions/workflows/release.yml/badge.svg)](https://github.com/elias-b33/Project-Eleva/actions/workflows/release.yml)
[![Rust 1.100.1](https://img.shields.io/badge/Rust-1.100.1-orange.svg)](rust-toolchain.toml)
[![NIST FIPS 204](https://img.shields.io/badge/Signatures-ML--DSA--87%20(FIPS%20204)-00d4ff.svg)](PROTOCOL.md)
[![NIST FIPS 203](https://img.shields.io/badge/P2P%20KEM-ML--KEM--1024%20(FIPS%20203)-8b5cf6.svg)](docs/AUDIT_PACKAGE.md)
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

- **Primary Signatures**: **ML-DSA-87 (NIST FIPS 204, Security Category 5)** via pure-Rust `fips204 0.5.0`, **3-way cross-verified** byte-for-byte against RustCrypto `ml-dsa 0.1.2` AND Cryspen's Hax/F*-extracted **`libcrux-ml-dsa 0.0.12`** with FIPS 204 domain-separated contexts (`ELEVA-TX-v1:`, `ELEVA-BLK-v1:`, `ELEVA-VOTE-v1:`, `ELEVA-PQ-NET-v1:`).
- **Native Hybrid Quantum Vaults (`ML-DSA-87 + SLH-DSA`)**: Dual-assumption on-chain vaults requiring **both** a lattice signature (`ML-DSA-87`) AND a hash-based signature (`SLH-DSA-SHA2-256s`) plus optional block-height timelocks — verified in **`0.90 ms`** (`37,240 B` dual-signed wire payload), including **2-device air-gapped cold co-signing**. Even if lattice cryptography were ever broken, vault funds remain protected by hash-based signatures.
- **Hybrid Post-Quantum P2P Tunnel (`ML-KEM-1024 + X25519 + ML-DSA-87`)**: Peers negotiate mutually authenticated **NIST FIPS 203 `ML-KEM-1024`** (2-way verified against RustCrypto `ml-kem 0.3.4`) + ephemeral `X25519` + `ML-DSA-87` + `HKDF-SHA384` + `AES-256-GCM` sessions over `/eleva/v1/pq/1.0.0` with monotonic anti-replay sequencing and automatic strike-based peer banning (honestly disclosing that outer TCP/QUIC headers remain classical until upstream `libp2p` PQ Noise ships).
- **Air-Gapped Cold-Signing & Watch-Only Custody**: Hardware-ready `ExternalSigner` trait, Watch-Only account export, offline JSON/ECBE signing packages with visual **`XXXX-XXXX` SAS fingerprints** and anti-deception hot-host verification in both `eleva-cli airgap-*` and the Tauri v2 Desktop Wallet **Air-Gap Signer** tab.
- **Side-Channel Hardening & External Audit Readiness**: `subtle 2.6.1` constant-time helpers, **Dudect-style Welch's t-test** timing harness (`eleva-bench --timing-audit`, all 4 secret-dependent ops `|t| < 1.70`), and complete auditor dossier in [docs/AUDIT_PACKAGE.md](docs/AUDIT_PACKAGE.md).
- **Anti-Rugpull Protocol-Enforced Vesting**: Consensus-enforced cliff + pure-integer linear vesting schedules (`VestingSchedule`) committed into `state_root` — unvested founder/treasury coins are mathematically unspendable before schedule height.
- **Proof-of-Stake Staking, Slashing, Epoch Rotation & Crash-Safe BFT WAL**: On-chain validator staking, delegation, unbonding periods, automatic 20% equivocation slashing & jailing bridged directly from Tendermint `EquivocationEvidence` (slashing burned to `total_burned` with exact supply conservation), dynamic epoch validator rotation (`--epoch-length`), durable `BLOCK_QCS` persistence across restarts, and fsynced SHA-384-authenticated `bft.wal` preventing post-crash double-signing.
- **1-Click Public Testnet Deployment Pack**: Ready-to-deploy [deploy/](deploy/PUBLIC_TESTNET_GUIDE.md) stack with Caddy automatic HTTPS/WSS edge proxy, hardened 4-node Docker Compose testnet, and free Vercel deployment config (`apps/explorer/vercel.json`).
- **Hashing & State Commitments**: **SHA-384 (NIST FIPS 180-4)** domain-separated tagged hashing & binary Merkle trees (192-bit Grover post-quantum preimage resistance).
- **Monetary Integrity**: Hard cap of **`100,000,000.00000000 ELV`** (`10^16` atomic units, 8 decimals), strict checked `u64`/`u128` arithmetic with `overflow-checks = true` in release builds, zero floating-point math, zero mint opcodes, and global supply conservation asserted on every block & cold boot.
- **Consensus & Networking**: **Tendermint BFT** (arXiv:1807.04938) with >2/3 **ML-DSA-87 Quorum Certificates**, verifiable `EquivocationEvidence`, and `libp2p 0.57.1` dual TCP+Noise & QUIC (`0.14.0`) Gossipsub + block sync + **Kademlia DHT** discovery + **automatic strike-based peer banning** (with honest disclosure of upstream non-PQ transport dependencies).
- **Crash-Safe Storage & Verifiable Fast-Sync Snapshots**: Pure-Rust ACID MVCC **`redb 5.0.1`** behind an abstract `LedgerStore` trait persisting accounts, blocks, vesting schedules, hybrid vaults, PoS staking/slashing, and `BLOCK_QCS`, plus cryptographically self-verifying `StateSnapshot` fast-sync (`elevad snapshot-export` / `snapshot-restore`) and cold-restart state-root/supply audits.
- **Desktop Wallet & Explorer**: **Tauri v2** desktop wallet (private keys isolated strictly inside Rust `Zeroizing` memory + Argon2id 64 MiB + AES-256-GCM vault + Rust-enforced idle auto-lock timer) and **Next.js 16** dark block explorer backed 100% by live REST & WebSocket node telemetry.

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
Generates 2 independent ML-DSA-87 wallets, transfers `ELV`, verifies signatures, rejects 5 forged/replay attacks, restarts the node cold from `redb`, and proves exact persistence — plus demonstrates anti-rugpull vesting locks & dual-signed `ML-DSA-87 + SLH-DSA` Hybrid Quantum Vaults:
```bash
cargo run --release --bin eleva-cli -- demo-m2
cargo run --release --bin eleva-cli -- demo-vault
cargo run --release --bin eleva-cli -- airgap-demo
```

### 2. Run the Live Devnet Node + Dark Block Explorer
```bash
# Terminal 1 — Start persistent local devnet (REST, JSON-RPC 2.0, WebSocket & faucet on 127.0.0.1:8545)
cargo run --release --bin elevad -- devnet

# Terminal 2 — Start the dark-themed Next.js 16 Block Explorer (http://127.0.0.1:3000)
cd apps/explorer && npm ci && npm run dev
```

### 3. Run the Reproducible 4-Node Tendermint BFT Testnet (Docker Compose)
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
cargo test --workspace                                      # 113 zero-mock tests (3-way ML-DSA-87, 2-way ML-KEM-1024, SLH-DSA, Hybrid PQ P2P, Air-Gap Cold Signing, Vaults, Vesting, PoS/WAL/QCs, Snapshots, Kademlia+Banning, proptest & 6,400+ fuzz mutations)
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml # 12 Tauri Rust vault isolation, auto-lock & air-gap tests (125 total Rust tests)
cargo run --release --bin eleva-bench                       # Live 8-metric hardware benchmark suite
cargo run --release --bin eleva-bench -- --timing-audit     # Release-mode Dudect Welch's t-test timing side-channel suite
```

### 6. Deploy a Public Experimental Testnet + Live Explorer URL
See [deploy/PUBLIC_TESTNET_GUIDE.md](deploy/PUBLIC_TESTNET_GUIDE.md) for the 5-minute Ubuntu VPS + Caddy HTTPS/WSS + free Vercel Explorer deployment guide.

---

## Documentation & Specifications

- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, crate boundaries, consensus roadmap & non-PQ `libp2p` transport disclosure
- [PROTOCOL.md](PROTOCOL.md) — Formal ECBE binary encoding, SHA-384 tagged hashing, FIPS 204/205 contexts, STF & Tendermint BFT spec
- [THREAT_MODEL.md](THREAT_MODEL.md) — 13-category formal threat model separating Implemented vs. Proposed security controls
- [SECURITY.md](SECURITY.md) — Honest security posture, cryptographic audit inventory & key-hygiene invariants
- [docs/AUDIT_PACKAGE.md](docs/AUDIT_PACKAGE.md) — External auditor dossier: 3-way/2-way differential verification, TB-1..TB-4 trust boundaries, `T1`–`T13` threat-to-test matrix & pre-mainnet audit checklist
- [PROGRESS.md](PROGRESS.md) — Living milestone tracker, test verification matrix & complete measured benchmark tables
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution standards & pre-PR verification checklist
