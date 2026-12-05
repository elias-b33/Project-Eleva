# Project Eleva (`ELV`) — Development Progress Log

## Milestone Tracker

| Milestone | Scope | Status | Verification Summary |
| :--- | :--- | :--- | :--- |
| **M0** | Architecture, threat model, protocol spec, repository & Rust `1.100.1` setup | **Completed** | `ARCHITECTURE.md`, `PROTOCOL.md`, `THREAT_MODEL.md`, `SECURITY.md`, `README.md`, pinned `Cargo.toml` + `Cargo.lock` + `rust-toolchain.toml` |
| **M1** | Post-quantum wallet & ML-DSA-87 transaction signatures (`eleva-crypto`, `eleva-core`, `eleva-cli`) | **Completed** | **12/12** `eleva-crypto` default tests passing: NIST SHA-384 CAVP vectors, byte-for-byte differential `fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` cross-verification, strict Bech32m, BIP-39+HKDF-SHA384, Argon2id 64MiB + AES-256-GCM keystore & `<REDACTED>` key hygiene |
| **M2** | Single-node blockchain, ACID `redb` persistence, node restart demo (`eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`) | **Completed** | Live release-mode `eleva-cli demo-m2` verified end-to-end (2 PQ wallets -> transfer -> verify -> reject 5 forged/replay attacks -> cold restart persistence) |
| **M3** | Mempool, Axum JSON-RPC 2.0 / REST / WebSocket API, testnet faucet & crash-recovery hardening (`eleva-mempool`, `eleva-rpc`, `elevad run/devnet`) | **Completed** | DoS/RBF mempool (**10/10**), torn `WriteTransaction` crash rollback (**11/11**), live TCP HTTP + RFC 6455 WebSocket + rate-limited faucet (**8/8**) & RPC cold-restart persistence |
| **M4** | Multi-node `libp2p 0.57.1` synchronization, Tendermint BFT consensus (ML-DSA-87 QCs), `elevad testnet` & 4-node Docker Compose testnet | **Completed** | 4-node BFT finality, offline proposer failover, Byzantine equivocation evidence, 2-vs-2 partition safety (**9/9**); real localhost `libp2p` QUIC/TCP Gossipsub & 5th-node block sync (**6/6**); validated `docker/docker-compose.yml` |
| **M5** | Tauri v2 desktop wallet (`apps/wallet`) & Next.js 16 dark-themed live block explorer (`apps/explorer`) | **Completed** | Explorer: `tsc` 0 errors, `next build` clean (7 routes, 100% live RPC/WS). Wallet: `tsc` 0 errors, `vite build` clean, Tauri Rust backend `clippy` 0 warnings & **8/8** vault/signing/no-leak tests passing |
| **M6** | Property-based testing (`proptest`), structured fuzzing (`fuzz/` + 6,400+ corpus mutations), optional NIST FIPS 205 SLH-DSA agility (`fips205 0.5.0`), Criterion & 8-metric system benchmarks (`eleva-bench`) | **Completed** | **75** default workspace tests + **3** `--features slh-dsa` tests + **8** Tauri wallet tests = **86/86** Rust tests passing (`0` clippy warnings); all 8 real benchmarks measured in release mode |

---

## Verification Matrix (Complete M0–M6 + Defense & Audit-Readiness Hardening)

Verified on `rustc 1.100.1 (x86_64-pc-windows-msvc)` & Node `v24.16.0`:
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASSED (0 warnings across 10 crates)**
- `cargo clippy --manifest-path apps/wallet/src-tauri/Cargo.toml --all-targets -- -D warnings`: **PASSED (0 warnings)**
- `cargo test --workspace`: **113 passed, 0 failed, 0 ignored**
  - `eleva-crypto` (unit 2 + `security_vectors.rs` 12 + `slh_dsa_agility.rs` 3 + `side_channel_and_kat.rs` 3): **20 passed** (3-way ML-DSA-87 `fips204`/`ml-dsa`/`libcrux-ml-dsa`, 2-way ML-KEM-1024 `fips203`/`ml-kem` + implicit rejection, FIPS 205 SLH-DSA, `subtle` constant-time helpers, Welch's t-test harness & hybrid PQ transport unit tests)
  - `eleva-core` (`security_invariants.rs` 9 + `property_invariants.rs` 4 + `fuzz_corpus_regression.rs` 4 + `vesting_vaults_staking.rs` 5 + `offline_airgap.rs` 4): **26 passed** (256-case `proptest` suites, 6,400+ fuzz mutations, vesting locks, Hybrid Quantum Vaults, PoS slashing & air-gapped cold-signing / anti-deception / 2-device vault co-signing)
  - `eleva-storage` (unit 4 + `persistence.rs` 6 + `crash_recovery.rs` 3 + `extended_persistence.rs` 3): **16 passed** (ACID `redb` vesting/vaults/staking/BLOCK_QCS persistence, raw tamper detection & `StateSnapshot` fast-sync export/restore)
  - `eleva-consensus` (`single_node.rs` 3 + `tendermint_bft.rs` 6 + `bft_wal_and_slashing.rs` 5): **14 passed** (fsynced `bft.wal`, PoS slashing bridge, durable `BLOCK_QCS` across cold restart & dynamic epoch PoS validator rotation)
  - `eleva-mempool` (`mempool_tests.rs`): **10 passed**
  - `eleva-network` (unit 4 + `p2p_sync.rs` 3 + `hardening.rs` 4 + `pq_transport.rs` 5): **16 passed** (QUIC/TCP Gossipsub, sync, Kademlia DHT, strike-based peer banning & live 2-node Hybrid `ML-KEM-1024 + X25519 + ML-DSA-87 + AES-256-GCM` PQ tunnel)
  - `eleva-rpc` (`rpc_api.rs`): **9 passed** (REST + JSON-RPC 2.0 + RFC 6455 WebSocket + vesting/vaults/staking endpoints + faucet rate limits)
  - `eleva-node` (`node_lifecycle.rs` 1 + `rpc_restart.rs` 1): **2 passed**
- `cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml`: **12 passed, 0 failed** (Rust vault isolation, idle auto-lock & air-gap watch-only / cold-signing anti-deception tests)
- **Total Rust Tests**: **125/125 passed, 0 failed, 0 ignored**
- `cargo run --bin eleva-cli -- airgap-demo`: **PASSED** (Watch-Only export, ML-DSA-87 air-gap sign, hot-host deception & package-swap rejection, 2-device ML-DSA-87 + SLH-DSA Hybrid Vault co-signing)
- `cargo run --release --bin eleva-bench -- --timing-audit`: **PASSED** (all 4 secret-dependent ops `|t| < 1.70`, well below Dudect `4.5` threshold)
- `cargo bench -p eleva-bench --bench crypto_and_core -- --test`: **PASSED (7 Criterion benchmark groups)**
- `apps/explorer`: `npx.cmd tsc --noEmit` (**0 errors**) + `npm.cmd run build` (Next.js 16.5.0 **clean**)
- `apps/wallet`: `npx.cmd tsc --noEmit` (**0 errors**) + `npm.cmd run build` (Vite 8.4.1 **clean**)
- `docker compose -f docker/docker-compose.yml config -q` & `deploy/docker-compose.public-testnet.yml`: **PASSED**

---

## Measured Benchmarks (Actual Recorded Runs Only — Zero Estimates)

> **Hardware & Build**: AMD Ryzen 7 7800X3D (8 physical / 16 logical cores, `x86_64`), 15.19 GiB RAM, Windows 11 Home, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `--release` (`lto = "thin"`, `codegen-units = 1`, `overflow-checks = true`). Captured via `cargo run --release --bin eleva-bench` and `cargo test --release -p eleva-crypto --features slh-dsa --test slh_dsa_agility -- --nocapture` on 2026-12-05.

### 1 & 2. Signature Generation & Verification (ML-DSA-87 & Optional SLH-DSA)
| Operation | Samples | Min (ms) | Mean (ms) | Median p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ML-DSA-87 KeyGen** (`KeyPair::generate`) | 50 | 0.345 | 0.419 | 0.390 | 0.580 | 0.620 | 2,386.1 |
| **ML-DSA-87 Hedged Sign** (`KeyPair::sign`) | 100 | 0.369 | 1.001 | 0.828 | 2.180 | 2.862 | 999.4 |
| **ML-DSA-87 Raw Verify** (`PublicKey::verify`) | 200 | 0.220 | 0.336 | 0.251 | 0.605 | 1.325 | 2,975.3 |
| **Full Stateless Tx Verify** (`Transaction::verify_stateless`) | 200 | 0.254 | 0.324 | 0.282 | 0.446 | 0.517 | 3,086.6 |
| **SLH-DSA-SHA2-256s** (`--features slh-dsa`, single release op) | 1 | — | KeyGen `28.84` / Sign `472.12` / Verify `0.61` | — | — | — | Emergency/cold-vault fallback |
| **SLH-DSA-SHAKE-256s** (`--features slh-dsa`, single release op) | 1 | — | KeyGen `177.01` / Sign `2,054.89` / Verify `2.61` | — | — | — | Emergency/cold-vault fallback |

### 3. Exact Canonical ECBE Sizes
| Artifact | Exact Bytes | KiB |
| :--- | ---: | ---: |
| ML-DSA-87 Public Key / Secret Key / Signature | `2,592 B` / `4,896 B` / `4,627 B` | `2.53` / `4.78` / `4.52 KiB` |
| SLH-DSA-256s Public Key / Secret Key / Signature (`--features slh-dsa`) | `64 B` / `128 B` / `29,792 B` | `0.06` / `0.13` / `29.09 KiB` |
| Signed ML-DSA-87 `Transaction` (0 B / 32 B / 128 B memo) | `7,334 B` / `7,366 B` / `7,462 B` | `7.16` / `7.19` / `7.29 KiB` |
| Signed `Block` (0 / 1 / 10 / 50 txs, 0 B memo) | `7,447 B` / `14,781 B` / `80,787 B` / `374,147 B` | `7.27` / `14.43` / `78.89` / `365.38 KiB` |

### 4. Block Propagation Latency (4-Node Localhost `libp2p 0.57.1` Mesh)
- **Workload**: 5 real signed ML-DSA-87 blocks × 5 real ML-DSA-87 transactions (`44,117 B` block ECBE / `48,806 B` `Proposal` wire frame) broadcast over `/eleva/v1/consensus` (TCP+Noise+Yamux) to 3 peers.
- **Measured All-3-Peers Latency**: min **`1.133 ms`** | median **`1.211 ms`** | mean **`1.288 ms`** | max **`1.470 ms`**.

### 5. Transactions Per Second (200 Real ML-DSA-87 Txs, 4 Blocks × 50 Txs)
| Pipeline Scope | Wall Time (ms) | Measured TPS |
| :--- | ---: | ---: |
| **Full Pipeline** (`produce_block` + independent `validate_and_apply_block` + atomic ACID `redb` commit) | `219.52 ms` | **`911.09 tx/s`** |
| **Verification + Commit Only** (`validate_and_apply_block` + atomic ACID `redb` commit) | `125.25 ms` | **`1,596.79 tx/s`** |
| *Stage Breakdown*: `produce_block` `94.27 ms` / `validate_and_apply_block` `81.55 ms` / `redb::commit_block` `43.70 ms` | — | — |

### 6 & 7. Process CPU Consumption & Memory Usage (`sysinfo 0.40.5`)
- **CPU Consumption**: Baseline idle `5.88%` (single-core scale); sustained 200-tx burst mean **`94.44%`** single-core (`5.90%` of 16 logical threads), peak **`100.00%`** single-core (`6.25%` total).
- **Memory Usage (RSS)**: Baseline **`12.79 MiB`** → Post-crypto microbench **`13.92 MiB`** → Active 4-node `libp2p` mesh **`20.10 MiB`** → 200-tx burst **`27.27 MiB`** → Peak RSS **`27.96 MiB`**.

### 8. Persistent Storage Growth (`ledger.redb` on Disk, 100 Blocks / 500 Real ML-DSA-87 Txs)
| Checkpoint | Committed Txs | On-Disk `ledger.redb` | Cumulative Raw ECBE Blocks |
| :--- | ---: | ---: | ---: |
| Block 0 (Genesis) | 0 | `73,728 B` (`0.070 MiB`) | `228 B` |
| Block 10 | 50 | `1,609,728 B` (`1.535 MiB`) | `441,398 B` |
| Block 50 | 250 | `6,426,624 B` (`6.129 MiB`) | `2,206,078 B` |
| Block 100 | 500 | `12,849,152 B` (`12.254 MiB`) | `4,411,928 B` |

- **Net On-Disk Growth**: **`25,550.8 B/tx`** (`24.95 KiB/tx`) | **`127,754.2 B/block`** (`124.76 KiB/block`, 5 txs/block) | **`2.91×`** amplification over raw ECBE (includes `redb` B-tree pages + `tx_index` + `account_tx_history` + `accounts`).

### 9. Statistical Timing Side-Channel Verification (`eleva-bench --timing-audit`, Dudect Welch's t-test, 2,000 samples/class)
| Operation | Mean Class A (ns) | Mean Class B (ns) | Welch `|t|` | Threshold (`4.5`) | Result |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `ct_eq_bytes_48B` (`subtle`) | `239.85` | `243.51` | **`1.328`** | `< 4.5` | **PASS** |
| `sha384_tagged_hash_256B` | `668.67` | `678.72` | **`1.695`** | `< 4.5` | **PASS** |
| `aes256gcm_tag_reject` | `155.50` | `159.59` | **`0.478`** | `< 4.5` | **PASS** |
| `ml_kem_1024_decaps_implicit_reject` (`fips203`) | `104,570.85` | `105,136.30` | **`0.653`** | `< 4.5` | **PASS** |
| `ml_dsa_87_verify_mismatch` (public verify `HintBitUnpack`) | `336,718.90` | `51,052.45` | `108.971` | public-only | Expected public early-reject (validates detector sensitivity; zero secret material) |

> **Honest Caveat**: Software Welch's t-tests on a shared OS detect gross data-dependent timing branches and do **not** replace external third-party cryptography audits, FIPS 140-3 CMVP certification, or bare-metal oscilloscope EM/power lab evaluation.

---

## Changelog

### 2026-12-05 — Hybrid PQ P2P Tunnel, Air-Gapped Cold Signing, Side-Channel & Audit Package + `v0.1.0-testnet` Release (125/125 Rust Tests Passing)
- **Published `v0.1.0-testnet` GitHub Prerelease**: All 7/7 release jobs passed, publishing 14 verified assets (Linux/Windows/macOS `elevad` + `eleva-cli` archives, Tauri v2 Desktop Wallet `.exe`/`.msi`/`.dmg`/`.deb` installers, and `.sha384` checksums).
- **Hybrid Post-Quantum P2P Tunnel (`eleva-crypto::pq_transport` + `eleva-network` + `elevad`)**: Implemented mutually authenticated `NIST FIPS 203 ML-KEM-1024 + X25519 + ML-DSA-87 + HKDF-SHA384 + AES-256-GCM` encrypted session framing over `/eleva/v1/pq/1.0.0` with strict monotonic anti-replay sequencing, `Zeroizing` key wipe, redacted `Debug`, automatic strike-based banning of forged handshakes/frames, and auto-negotiation on `elevad testnet` peer connect (**16/16** network tests).
- **Air-Gapped Cold-Signing & Watch-Only Wallet (`eleva-crypto::signer`, `eleva-core::offline`, `eleva-cli`, `apps/wallet`)**: Implemented `ExternalSigner` trait, `WatchOnlyAccount`, `UnsignedSigningPackage` with anti-deception ECBE cross-check + visual `XXXX-XXXX` SAS fingerprints, `SignedBroadcastPackage`, 2-device `ML-DSA-87 + SLH-DSA` Hybrid Quantum Vault offline co-signing, `eleva-cli airgap-*` commands + live `airgap-demo`, and the Tauri v2 Desktop Wallet **Air-Gap Signer** tab (**26/26** core tests, **12/12** wallet tests).
- **Side-Channel Hardening, 3-Way/2-Way Differential Verification & Audit Package**: Added `subtle 2.6.1` constant-time primitives, 3-way ML-DSA-87 cross-verification (`fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` vs Cryspen Hax/F*-extracted `libcrux-ml-dsa 0.0.12`), 2-way ML-KEM-1024 cross-verification (`fips203 0.5.0` vs RustCrypto `ml-kem 0.3.4` including FIPS 203 implicit rejection), Dudect Welch's t-test harness (`eleva-bench --timing-audit`), and external auditor dossier `docs/AUDIT_PACKAGE.md` (**20/20** crypto tests).

### 2026-12-05 — Protocol Hardening Sprint & Public Launch Prep (107/107 Rust Tests Passing)
- **Public Repository**: Opened `github.com/elias-b33/Project-Eleva` publicly with repository description & 10 discoverability topics; verified 5/5 GitHub Actions CI green (including `cargo-audit` RustSec scan across root + Tauri `Cargo.lock` with 0 vulnerabilities).
- **Extended ACID Storage & Fast-Sync Snapshots (`eleva-storage`)**: Added 6 persistent `redb` tables (`VESTING_SCHEDULES`, `HYBRID_VAULTS`, `STAKING_VALIDATORS`, `STAKING_UNBONDINGS`, `STAKING_EVIDENCE`, `BLOCK_QCS`) audited on cold restart, plus cryptographically self-verifying `StateSnapshot` export/restore and `elevad snapshot-export` / `elevad snapshot-restore` CLI commands (**16/16** storage tests).
- **Durable BFT QCs & Dynamic Epoch PoS Rotation (`eleva-consensus` + `eleva-node`)**: Persisted finalized ML-DSA-87 Quorum Certificates in `BLOCK_QCS` (`load_qc_for_height` survives cold restarts for peer sync) and wired automatic epoch-boundary PoS validator rotation (`--epoch-length` on `elevad testnet`; **14/14** consensus tests).
- **Vesting, Hybrid Vault & PoS Staking RPC APIs (`eleva-rpc`)**: Exposed REST (`GET /api/v1/vesting/{address}`, `/api/v1/vaults`, `/api/v1/vaults/{id}`, `/api/v1/staking`) and JSON-RPC 2.0 (`eleva_getVesting`, `eleva_getVaults`, `eleva_getVault`, `eleva_getStaking`) endpoints (**9/9** RPC tests).
- **P2P Kademlia DHT & Strike-Based Peer Banning (`eleva-network` + `eleva-node`)**: Added pure-Rust `libp2p-kad` DHT discovery (`/eleva/v1/kad/1.0.0`), `allow_block_list` banning, and automatic 3-strike disconnection/banning for peers sending malformed gossip or invalid ML-DSA-87 transactions/consensus messages (**10/10** network tests).
- **Desktop Wallet Auto-Lock (`apps/wallet`)**: Added Rust-enforced idle auto-lock timer (default 300s, configurable 30–3600s, zeroizes unlocked keys in Rust memory on timeout) with frontend activity tracking & preset selector UI (**9/9** Tauri Rust tests, `tsc` 0 errors, `vite build` clean).

### 2026-12-05 — Paths 1–4 Major Upgrades Completed & Pushed (94/94 Rust Tests Passing)
- **Path 1 (CI & Tier-1 Showcase)**: Added `.github/workflows/ci.yml` (Rust workspace, SLH-DSA, Tauri wallet, Next.js explorer, Docker Compose validation, `cargo-audit`), `.github/workflows/release.yml` (Linux/Windows/macOS binaries + SHA-384 checksums + Tauri bundles), `LICENSE-MIT`, `CONTRIBUTING.md`, live browser-verified dark Explorer screenshot (`docs/assets/explorer-dashboard.png`), and showcase `README.md`.
- **Path 2 (Anti-Rugpull Vesting & Hybrid Quantum Vaults)**: Enabled NIST FIPS 205 `SLH-DSA` by default with dev-profile crypto optimization (`2.62s` full SLH-DSA test runtime); implemented consensus-enforced `VestingSchedule` locks, native `HybridVault` (`ML-DSA-87 + SLH-DSA-SHA2-256s` dual-signature + timelock, measured `0.90 ms` dual-verify + exec, `37,240 B` wire payload), and `eleva-cli demo-vault`.
- **Path 3 (PoS Staking, Slashing & Crash-Safe BFT WAL)**: Implemented on-chain PoS validator staking, delegation, unbonding, automatic 20% equivocation slashing & permanent jailing (`verify_and_slash_equivocation`, `validator_set_from_pos_state`), and fsynced SHA-384-authenticated `ConsensusWal` (`bft.wal`) wired into `elevad testnet` (**12/12** consensus tests, **86** workspace tests + **8** Tauri tests = **94/94** passing, 0 clippy warnings).
- **Path 4 (Public Testnet Deployment Pack)**: Added `apps/explorer/vercel.json`, `deploy/Caddyfile` (automatic HTTPS/WSS + 64 KiB cap), `deploy/docker-compose.public-testnet.yml` (schema-validated), `deploy/.env.example`, and `deploy/PUBLIC_TESTNET_GUIDE.md`.

### 2026-12-05 — Milestone M6 Completed & Pushed
- Added optional **NIST FIPS 205 SLH-DSA** secondary signature agility (`fips205 0.5.0`, `--features slh-dsa`) supporting `SLH-DSA-SHA2-256s` (`0x02`) and `SLH-DSA-SHAKE-256s` (`0x03`) across keygen, signing, verification, Bech32m addresses, HD derivation, and Argon2id+AES-256-GCM keystores.
- Added `proptest 1.12.0` property-based suites (`property_invariants.rs`), 6,400+ stable-Rust structured fuzz mutations (`fuzz_corpus_regression.rs`), and 4 standalone `cargo-fuzz` targets under `fuzz/`.
- Added `eleva-bench` (`criterion 0.8.2` + `sysinfo 0.40.5` 8-metric system benchmark runner) and recorded actual release-mode measured numbers across all 8 required benchmark categories.

### 2026-12-05 — Milestone M5 Completed & Pushed
- Built `apps/explorer` (Next.js 16.5.0 dark live explorer) and `apps/wallet` (Tauri v2.13.0 Rust-isolated desktop wallet).

### 2026-12-05 — Milestone M4 Completed & Pushed
- Implemented Tendermint BFT (`eleva-consensus`), `libp2p 0.57.1` P2P (`eleva-network`), `elevad testnet`, and 4-node Docker Compose testnet (`docker/`).

### 2026-12-05 — Milestone M3 Completed & Pushed
- Implemented `eleva-mempool`, `eleva-rpc` (REST, JSON-RPC 2.0, WebSocket, faucet), `elevad run/devnet`, and crash-recovery tests.

### 2026-12-05 — Milestones M0, M1 & M2 Completed & Pushed
- Initialized GitHub repo (`elias-b33/Project-Eleva`), authored specifications, implemented `eleva-crypto`, `eleva-core`, `eleva-storage`, `eleva-consensus`, `eleva-node`, `eleva-cli`, and verified live release `demo-m2`.
