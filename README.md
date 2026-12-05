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
- **Hash-Based Agility**: Opt-in **SLH-DSA (NIST FIPS 205, `SLH-DSA-SHA2-256s` & `SLH-DSA-SHAKE-256s`)** via `fips205 0.5.0` (`--features slh-dsa`) built directly into versioned Bech32m addresses (`delv1...` / `telv1...` / `elv1...`).
- **Hashing & State Commitments**: **SHA-384 (NIST FIPS 180-4)** domain-separated tagged hashing & binary Merkle trees (192-bit Grover post-quantum preimage resistance).
- **Monetary Integrity**: Hard cap of **`100,000,000.00000000 ELV`** (`10^16` atomic units, 8 decimals), strict checked `u64`/`u128` arithmetic with `overflow-checks = true` in release builds, zero floating-point math, zero mint opcodes, and global supply conservation asserted on every block & cold boot.
- **Consensus & Networking**: **Tendermint BFT** (arXiv:1807.04938) with >2/3 **ML-DSA-87 Quorum Certificates**, verifiable `EquivocationEvidence`, and `libp2p 0.57.1` dual TCP+Noise & QUIC (`0.14.0`) Gossipsub + block sync (with honest disclosure of upstream non-PQ transport dependencies).
- **Crash-Safe Storage**: Pure-Rust ACID MVCC **`redb 5.0.1`** behind an abstract `LedgerStore` trait with cold-restart genesis, signature, state-root, and supply audits.
- **Desktop Wallet & Explorer**: **Tauri v2** desktop wallet (private keys isolated strictly inside Rust `Zeroizing` memory + Argon2id 64 MiB + AES-256-GCM vault) and **Next.js 16** dark block explorer backed 100% by live REST & WebSocket node telemetry.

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

### 1. Run the Post-Quantum End-to-End Demonstration
Generates 2 independent ML-DSA-87 wallets, transfers `ELV`, verifies the signature, rejects 5 forged/replay attacks, restarts the node cold from `redb`, and proves exact balance & supply persistence:
```bash
cargo run --release --bin eleva-cli -- demo-m2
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
cargo test --workspace                                                  # 75 zero-mock tests (incl. proptest & 6,400+ fuzz mutations)
cargo test --release -p eleva-crypto --features slh-dsa --test slh_dsa_agility  # 3 NIST FIPS 205 SLH-DSA agility tests
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml             # 8 Tauri Rust vault isolation tests
cargo run --release --bin eleva-bench                                   # Live 8-metric hardware benchmark suite
```

---

## Documentation & Specifications

- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, crate boundaries, consensus roadmap & non-PQ `libp2p` transport disclosure
- [PROTOCOL.md](PROTOCOL.md) — Formal ECBE binary encoding, SHA-384 tagged hashing, FIPS 204/205 contexts, STF & Tendermint BFT spec
- [THREAT_MODEL.md](THREAT_MODEL.md) — 13-category formal threat model separating Implemented vs. Proposed security controls
- [SECURITY.md](SECURITY.md) — Honest security posture, cryptographic audit inventory & key-hygiene invariants
- [PROGRESS.md](PROGRESS.md) — Living milestone tracker, test verification matrix & complete measured benchmark tables
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution standards & pre-PR verification checklist
