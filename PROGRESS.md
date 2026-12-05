# Project Eleva (`ELV`) — Development Progress Log

## Milestone Tracker

| Milestone | Scope | Status | Verification Summary |
| :--- | :--- | :--- | :--- |
| **M0** | Architecture, threat model, protocol spec, repository & Rust `1.100.1` setup | **Completed** | `ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `README.md`, pinned `Cargo.toml` + `Cargo.lock` + `rust-toolchain.toml` |
| **M1** | Post-quantum wallet & ML-DSA-87 transaction signatures (`eleva-crypto`, `eleva-core`, `eleva-cli`) | **Completed** | **12/12** `eleva-crypto` tests passing: NIST SHA-384 CAVP vectors, byte-for-byte differential `fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` cross-verification, strict Bech32m, BIP-39+HKDF-SHA384, Argon2id 64MiB + AES-256-GCM keystore & `<REDACTED>` key hygiene |
| **M2** | Single-node blockchain, ACID `redb` persistence, node restart demo (`eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`) | **Completed** | **33/33** workspace tests passing (`cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings); live release-mode `eleva-cli demo-m2` passed end-to-end |
| **M3** | Mempool, JSON-RPC/REST/WS API, testnet faucet & crash-recovery hardening | Planned | Next milestone |
| **M4** | Multi-node libp2p synchronization, Tendermint BFT consensus & 4-node Docker testnet | Planned | — |
| **M5** | Tauri v2 desktop wallet & Next.js dark-themed live block explorer | Planned | — |
| **M6** | Property-based testing, fuzzing, SLH-DSA optional agility, benchmarks & final docs | Planned | — |

---

## Verification Matrix (M0–M2)

Command run on `rustc 1.100.1 (x86_64-pc-windows-msvc)`:
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASSED (0 warnings)**
- `cargo test --workspace`: **33 passed, 0 failed, 0 ignored**
  - `eleva-crypto` (`tests/security_vectors.rs`): **12 passed**
  - `eleva-core` (`tests/security_invariants.rs`): **9 passed**
  - `eleva-storage` (unit + `tests/persistence.rs`): **8 passed** (2 unit + 6 integration, including raw-DB tamper detection)
  - `eleva-consensus` (`tests/single_node.rs`): **3 passed**
  - `eleva-node` (`tests/node_lifecycle.rs`): **1 passed** (multi-block cold-restart continuity)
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

### 2026-12-05 — Milestones M0, M1 & M2 Completed
- Installed pinned Rust `1.100.1` (`x86_64-pc-windows-msvc`) and initialized Git workspace with pinned `Cargo.lock`.
- Authored living documentation: `ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `PROGRESS.md`, `README.md`.
- Implemented `eleva-crypto`: FIPS 204 ML-DSA-87 (`fips204 0.5.0`), SHA-384 tagged hashing & binary Merkle trees, strict BIP-350 Bech32m addresses (`delv1...`/`telv1...`/`elv1...`), BIP-39 + HKDF-SHA384 HD derivation, Argon2id + AES-256-GCM encrypted keystores, `Zeroizing` + `<REDACTED>` key hygiene, and algorithm agility slots for FIPS 205 SLH-DSA.
- Implemented `eleva-core`: pure integer `u64`/`u128` accounting (`100,000,000 ELV` cap, 8 decimals), strict bounds-checked ECBE canonical encoding, `Transaction`, `BlockHeader`, `Block`, `GenesisConfig`, `WorldState`, deterministic `state_root`, and global supply conservation invariant.
- Implemented `eleva-storage`: `LedgerStore` trait + pure-Rust ACID `redb 5.0.1` backend (`RedbLedgerStore`) with atomic single-transaction commits, tx & chronological per-account history indexing, and cold-restart state-root/supply/signature integrity audits.
- Implemented `eleva-consensus`, `eleva-node` (`elevad`), and `eleva-cli` (`wallet-new`, `wallet-info`, `transfer`, `demo-m2`).
- Verified all 33 zero-mock tests, zero `clippy` warnings (`-D warnings`), and live release-mode `demo-m2` persistence demonstration.
