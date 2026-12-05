# Project Eleva (`ELV`) — Development Progress Log

## Milestone Tracker

| Milestone | Scope | Status | Verification Summary |
| :--- | :--- | :--- | :--- |
| **M0** | Architecture, threat model, protocol spec, repository & Rust `1.100.1` setup | **Completed** | `ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `README.md`, pinned `Cargo.toml` + `Cargo.lock` + `rust-toolchain.toml` |
| **M1** | Post-quantum wallet & ML-DSA-87 transaction signatures (`eleva-crypto`, `eleva-core`, `eleva-cli`) | **Completed** | **12/12** `eleva-crypto` tests passing: NIST SHA-384 CAVP vectors, byte-for-byte differential `fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` cross-verification, strict Bech32m, BIP-39+HKDF-SHA384, Argon2id 64MiB + AES-256-GCM keystore & `<REDACTED>` key hygiene |
| **M2** | Single-node blockchain, ACID `redb` persistence, node restart demo (`eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`) | **Completed** | **33/33** baseline tests passing; live release-mode `eleva-cli demo-m2` passed end-to-end |
| **M3** | Mempool, Axum JSON-RPC 2.0 / REST / WebSocket API, testnet faucet & crash-recovery hardening (`eleva-mempool`, `eleva-rpc`, `elevad run/devnet`) | **Completed** | **55/55** workspace tests passing (`cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings), including DoS/RBF mempool tests, torn `WriteTransaction` rollback tests, live TCP HTTP+WebSocket tests & RPC cold-restart persistence |
| **M4** | Multi-node `libp2p` synchronization, Tendermint BFT consensus (ML-DSA-87 QCs) & 4-node Docker testnet | In Progress | Next milestone |
| **M5** | Tauri v2 desktop wallet & Next.js dark-themed live block explorer | Planned | — |
| **M6** | Property-based testing, fuzzing, SLH-DSA optional agility, benchmarks & final docs | Planned | — |

---

## Verification Matrix (M0–M3)

Command run on `rustc 1.100.1 (x86_64-pc-windows-msvc)`:
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASSED (0 warnings)**
- `cargo test --workspace`: **55 passed, 0 failed, 0 ignored**
  - `eleva-crypto` (`tests/security_vectors.rs`): **12 passed**
  - `eleva-core` (`tests/security_invariants.rs`): **9 passed**
  - `eleva-storage` (unit + `persistence.rs` + `crash_recovery.rs`): **11 passed** (2 unit + 6 persistence/tamper + 3 crash/torn-tx rollback)
  - `eleva-consensus` (`tests/single_node.rs`): **3 passed**
  - `eleva-mempool` (`tests/mempool_tests.rs`): **10 passed** (ML-DSA-87 admission, RBF, nonce queues, cumulative balance, eviction, block selection, pruning)
  - `eleva-rpc` (`tests/rpc_api.rs`): **8 passed** (REST, JSON-RPC 2.0, live TCP WebSocket events, 64 KiB cap, 429 rate-limit/cooldown, MainnetReserved faucet guard)
  - `eleva-node` (`node_lifecycle.rs` + `rpc_restart.rs`): **2 passed**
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

### 2026-12-05 — Milestone M3 Completed & Pushed
- Added `eleva-mempool`: ML-DSA-87 signature-verified admission, contiguous per-sender nonce queues, >=10% Replace-By-Fee, cumulative queued balance checks, DoS caps (`max_txs`, `max_bytes`, `max_per_sender`), lowest-fee tail eviction, fee-prioritized nonce-safe block selection, and post-commit pruning.
- Added `eleva-rpc`: Axum 0.8.9 server exposing REST (`/health`, `/api/v1/status`, `/blocks`, `/txs`, `/address`, `/mempool`, `/tx/submit`, `/faucet`), JSON-RPC 2.0 (`/rpc`), and RFC 6455 WebSocket (`/ws`) live chain events, hardened with a 64 KiB body cap, sliding-window write rate limiter, and testnet-only cooldown faucet.
- Upgraded `elevad` with async `elevad run` and one-command persistent `elevad devnet`.
- Hardened `eleva-storage` verification with simulated abrupt crash / uncommitted `WriteTransaction` rollback tests and multi-block cold-restart RPC tests.
- All **55/55** workspace tests and `clippy -- -D warnings` pass cleanly.

### 2026-12-05 — Milestones M0, M1 & M2 Completed & Pushed
- Installed pinned Rust `1.100.1` (`x86_64-pc-windows-msvc`) and initialized GitHub repository (`elias-b33/Project-Eleva`).
- Authored living documentation (`ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `PROGRESS.md`, `README.md`).
- Implemented `eleva-crypto`, `eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`, and verified all 33 baseline tests + live release-mode `demo-m2`.
