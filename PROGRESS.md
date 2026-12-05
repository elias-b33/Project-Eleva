# Project Eleva (`ELV`) — Development Progress Log

## Milestone Tracker

| Milestone | Scope | Status | Verification Summary |
| :--- | :--- | :--- | :--- |
| **M0** | Architecture, threat model, protocol spec, repository & Rust `1.100.1` setup | **Completed** | `ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `README.md`, pinned `Cargo.toml` + `Cargo.lock` + `rust-toolchain.toml` |
| **M1** | Post-quantum wallet & ML-DSA-87 transaction signatures (`eleva-crypto`, `eleva-core`, `eleva-cli`) | **Completed** | **12/12** `eleva-crypto` tests passing: NIST SHA-384 CAVP vectors, byte-for-byte differential `fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` cross-verification, strict Bech32m, BIP-39+HKDF-SHA384, Argon2id 64MiB + AES-256-GCM keystore & `<REDACTED>` key hygiene |
| **M2** | Single-node blockchain, ACID `redb` persistence, node restart demo (`eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`) | **Completed** | **33/33** baseline tests passing; live release-mode `eleva-cli demo-m2` passed end-to-end |
| **M3** | Mempool, Axum JSON-RPC 2.0 / REST / WebSocket API, testnet faucet & crash-recovery hardening (`eleva-mempool`, `eleva-rpc`, `elevad run/devnet`) | **Completed** | **55/55** workspace tests passing (DoS/RBF mempool, torn `WriteTransaction` rollback, live TCP HTTP+WS & RPC cold-restart persistence) |
| **M4** | Multi-node `libp2p 0.57.1` synchronization, Tendermint BFT consensus (ML-DSA-87 QCs), `elevad testnet` & 4-node Docker Compose testnet | **Completed** | **67/67** workspace tests passing (`clippy --workspace --all-targets -- -D warnings` = 0 warnings): 4-node BFT finality, offline proposer failover, Byzantine equivocation evidence, 2-vs-2 partition safety, real `libp2p` QUIC/TCP Gossipsub & 5th-node block sync, valid Compose spec |
| **M5** | Tauri v2 desktop wallet (`apps/wallet`) & Next.js dark-themed live block explorer (`apps/explorer`) | **Completed** | Explorer: `tsc` 0 errors, `next build` clean (7 routes, 100% live RPC/WS). Wallet: `tsc` 0 errors, `vite build` clean, Tauri Rust backend `clippy` 0 warnings & **8/8** tests passing |
| **M6** | Property-based testing, fuzzing, SLH-DSA optional agility, benchmarks & final docs | In Progress | Next milestone |

---

## Verification Matrix (M0–M4)

Command run on `rustc 1.100.1 (x86_64-pc-windows-msvc)`:
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASSED (0 warnings across 9 crates)**
- `cargo test --workspace`: **67 passed, 0 failed, 0 ignored**
  - `eleva-crypto` (`tests/security_vectors.rs`): **12 passed**
  - `eleva-core` (`tests/security_invariants.rs`): **9 passed**
  - `eleva-storage` (unit + `persistence.rs` + `crash_recovery.rs`): **11 passed**
  - `eleva-consensus` (`single_node.rs` + `tendermint_bft.rs`): **9 passed** (3 single-node + 6 Tendermint BFT safety/liveness/equivocation/partition)
  - `eleva-mempool` (`tests/mempool_tests.rs`): **10 passed**
  - `eleva-network` (unit + `tests/p2p_sync.rs`): **6 passed** (3 protocol codec unit + 3 real multi-node localhost TCP+Noise/QUIC Gossipsub & sync)
  - `eleva-rpc` (`tests/rpc_api.rs`): **8 passed**
  - `eleva-node` (`node_lifecycle.rs` + `rpc_restart.rs`): **2 passed**
- `docker compose -f docker/docker-compose.yml config -q`: **PASSED**
- `cargo run --release --bin eleva-cli -- demo-m2`: **PASSED (exit code 0)**

---

## Measured Benchmarks (Actual Recorded Runs Only)

> **Environment**: Windows x86_64 (`rustc 1.100.1`, `--release` with `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1`). Single-run telemetry captured during `eleva-cli demo-m2` on 2026-12-05 (full statistical `criterion` + multi-node system benchmarks will be added in M6).

| Metric | Actual Measured Value | Notes |
| :--- | :--- | :--- |
| **ML-DSA-87 HD Wallet Keygen** (BIP-39 + HKDF-SHA384 + FIPS 204 KeyGen) | `1.18 ms` – `1.59 ms` | 2 independent wallets generated (`Alice`, `Bob`) |
| **ML-DSA-87 Hedged Transaction Sign** (`ELEVA-TX-v1:<chain_id>`) | `0.44 ms` | `fips204 0.5.0` pure safe Rust |
| **ML-DSA-87 Transaction Verify** (full `verify_stateless`) | `0.28 ms` | Includes ECBE size check, SHA-384 address binding & FIPS 204 verify |
| **ML-DSA-87 Public Key / Secret Key / Signature Sizes** | `2,592 B` / `4,896 B` / `4,627 B` | Exact NIST FIPS 204 constants |
| **Canonical Signed Transaction Size** (ECBE, 38-byte memo) | `7,372 bytes` | ~7.20 KiB per ML-DSA-87 transfer |
| **Canonical Block Size** (1 tx + ML-DSA-87 signed header) | `14,819 bytes` | ~14.47 KiB |
| **Cold Restart + Argon2id (64 MiB) Unlock + Full Integrity Audit** | `71.87 ms` | Reopens `redb`, unlocks validator keystore, checks genesis hash, tip sig, full SHA-384 `state_root` & supply invariant |

---

## Changelog

### 2026-12-05 — Milestone M5 Completed & Pushed
- Built `apps/explorer` (Next.js 16.5.0 + React 19 + TypeScript 5.9 + Tailwind CSS v4): dark-themed live explorer backed strictly by `eleva-rpc` REST & WebSocket `/ws`, pure `BigInt` atomic formatting, unified search, blocks/txs/address/mempool views, optional devnet/testnet faucet integration, and zero fabricated stats (`tsc` = 0 errors, `next build` = clean).
- Built `apps/wallet` (Tauri v2.13.0 Rust backend + React 19/Vite/TypeScript dark UI): Rust-only ML-DSA-87 signing & Argon2id+AES-256-GCM vault isolation, multi-account HKDF-SHA384 derivation, 24-word BIP-39 creation/verification/recovery, mandatory transaction confirmation screen, encrypted backup export, live balance/history verification, network selector, and faucet (`clippy` = 0 warnings, **8/8** Rust vault tests passing, `tsc` + `vite build` clean).

### 2026-12-05 — Milestone M4 Completed & Pushed
- Implemented **Tendermint BFT** (`eleva-consensus/src/bft.rs`) with deterministic round-robin proposers, >2/3 **ML-DSA-87 Quorum Certificates**, cryptographic `EquivocationEvidence`, anti-self-equivocation guard, locked/valid polka rules, and 6 adversarial 4-node fault-tolerance tests (normal finality, offline proposer failover, Byzantine equivocation, 2-vs-2 partition safety, out-of-order gossip).
- Implemented `eleva-network` (`libp2p 0.57.1` dual TCP+Noise+Yamux & QUIC `0.14.0`, SHA-384 Gossipsub `/eleva/v1/txs` & `/eleva/v1/consensus`, length-bounded `/eleva/v1/sync/1.0.0`, explicit non-PQ transport disclosure) verified across 3 real multi-node localhost integration tests.
- Extended `eleva-rpc` (`RpcService::new_bft` + P2P tx broadcast hook + live `active_peers` handle) and `elevad testnet` matching `docker/Dockerfile` & `docker/docker-compose.yml` (4-node reproducible BFT testnet).
- All **67/67** workspace tests and `clippy -- -D warnings` pass cleanly.

### 2026-12-05 — Milestone M3 Completed & Pushed
- Added `eleva-mempool`, `eleva-rpc`, `elevad run` / `elevad devnet`, and `eleva-storage` crash-recovery tests (**55/55** passing).

### 2026-12-05 — Milestones M0, M1 & M2 Completed & Pushed
- Installed pinned Rust `1.100.1`, authored specs, implemented `eleva-crypto`, `eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`, and verified **33/33** baseline tests + live release `demo-m2`.
