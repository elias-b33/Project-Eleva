# Project Eleva (`ELV`) — Security Policy & Controls Inventory

## 1. Honest Security Posture

- Project Eleva is an **experimental, open-source Layer 1 blockchain** built for cryptographic research, education, and local/testnet validation.
- It is **not production-ready**, has **not** been independently audited by a third-party cryptography firm, and must **never** be used to secure real-world monetary value.
- We explicitly reject exaggerated security marketing: Project Eleva is **not** "NSA-proof", **not** "unhackable", and **not** immune to undiscovered software bugs, side-channel leakage, or future cryptanalytic breakthroughs.

---

## 2. Implemented vs. Proposed Security Controls

| Domain | Implemented Controls | Proposed / Future Controls |
| :--- | :--- | :--- |
| **Signatures & Vaults** | NIST FIPS 204 **ML-DSA-87** (`fips204 0.5.0`) + **NIST FIPS 205 SLH-DSA** (`fips205 0.5.0`, active by default) with domain-separated contexts; **3-way differential cross-verification** across `fips204 0.5.0` vs RustCrypto `ml-dsa 0.1.2` vs Cryspen's Hax/F*-extracted **`libcrux-ml-dsa 0.0.12`**; native **Hybrid Quantum Vaults** requiring BOTH ML-DSA-87 AND SLH-DSA signatures + optional timelock | External FIPS 140-3 CMVP audit; evaluation of formally verified `libcrux-ml-dsa` for production signing |
| **Side-Channel & Audit Readiness** | `subtle 2.6.1` constant-time primitives (`ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64`), `Zeroizing` drop wipe, **Dudect-style Welch's t-test** statistical timing harness (`eleva-bench --timing-audit`), and full auditor-facing [docs/AUDIT_PACKAGE.md](docs/AUDIT_PACKAGE.md) (`T1`–`T13` traceability) | Dedicated bare-metal oscilloscope EM/power (TVLA/DPA/CPA) hardware side-channel lab evaluation & external third-party cryptography audit |
| **Hashing & Addresses** | **SHA-384** domain-separated tagged hashing; strict BIP-350 Bech32m addresses binding `version` + `alg_id` + pubkey hash (legacy Bech32 rejected) | — |
| **Wallet Key Hygiene & Air-Gap** | OS CSPRNG entropy, BIP-39 24-word mnemonic, HKDF-SHA384 derivation, Argon2id (64 MiB) + AES-256-GCM encrypted keystore/vault, `Zeroizing` drop wipe, redacted `Debug`, Tauri v2 Rust-only signing boundary (no private keys in JS/WebView), mandatory confirmation screen, backup verification gate, **Rust-enforced idle auto-lock timer** (30–3600s), **`ExternalSigner` hardware-ready trait**, **Watch-Only account export**, **Air-Gapped Cold-Signing Protocol** (anti-deception ECBE cross-check + visual `XXXX-XXXX` SAS fingerprints + 2-device `ML-DSA-87 + SLH-DSA` Hybrid Vault co-signing in `eleva-cli` & Tauri Desktop Wallet) | Dedicated FIPS 204/205 hardware wallet / PKCS#11 HSM APDU drivers; OS code-signing certificates for Tauri installers |
| **Accounting & Anti-Rugpull** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, protocol-enforced cliff + linear `VestingSchedule` locks, staged transactional execution, global supply conservation invariant across liquid + vault + staked + unbonding + burned coins on every block & cold boot; `proptest` verification | Formal TLA+ / machine-checked STF proof |
| **Serialization & Parsing** | Canonical ECBE binary encoding, pre-allocation bounds (`MAX_TX_BYTES`, `MAX_BLOCK_BYTES`, `MAX_MEMO_BYTES`), strict trailing-byte rejection; 6,400+ deterministic adversarial fuzz mutations + 4 `cargo-fuzz` targets under `fuzz/` | Continuous 24/7 OSS-Fuzz / nightly `libFuzzer` cluster |
| **Persistence & Snapshots** | Crash-safe ACID `redb 5.0.1` atomic commits across accounts, blocks, tx indexes, vesting schedules, hybrid vaults, PoS staking/slashing tables & durable `BLOCK_QCS`; cold-restart genesis, state-root & supply audits; torn `WriteTransaction` crash rollback tests; cryptographically self-verifying **`StateSnapshot`** fast-sync export/restore (`elevad snapshot-export` / `snapshot-restore`) | Automated peer-to-peer chunked state-sync protocol & pruned archive modes |
| **Mempool & RPC** | Signature-verified DoS-bounded mempool (`max_txs`, `max_bytes`, `max_per_sender`, contiguous nonce queues, >=10% RBF, cumulative balance check); Axum REST/JSON-RPC 2.0/WS (including vesting, vault & staking read APIs) with 64 KiB body cap, sliding-window write rate limiter & testnet-only cooldown faucet | Wire-level signed transaction submission for Vault/Stake/Slashing operations |
| **Consensus & Hybrid PQ P2P** | Single-node dev (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 QCs** persisted in `BLOCK_QCS`, fsynced SHA-384-authenticated **`bft.wal`** anti-double-sign WAL, on-chain PoS staking/delegation/unbonding, automated 20% equivocation slashing + jailing, epoch-based active PoS validator rotation (`--epoch-length`), `libp2p 0.57.1` dual TCP+Noise & QUIC + **Kademlia DHT** + **automatic strike-based peer banning** (`allow_block_list`), AND **Hybrid Post-Quantum P2P Tunnel (`/eleva/v1/pq/1.0.0`)** combining **NIST FIPS 203 `ML-KEM-1024` (2-way differentially verified vs RustCrypto `ml-kem`) + `X25519` + `ML-DSA-87` mutual auth + `HKDF-SHA384` + `AES-256-GCM`** with strict monotonic anti-replay sequencing (outer TCP/QUIC headers remain classical until upstream `libp2p` PQ Noise ships) | Upstream native `libp2p` PQ Noise/QUIC outer handshake adoption; multi-region WAN chaos testing |
| **Supply Chain** | Minimal pure-Rust core dependencies, pinned workspace versions, committed `Cargo.lock` & `rust-toolchain.toml`, automated GitHub Actions CI + **`cargo-audit`** RustSec scanning on both root and Tauri `Cargo.lock` files, `npm ci` with committed lockfiles, SHA-384 release checksums | Reproducible SLSA provenance attestations & third-party audit |

---

## 3. Cryptographic Dependency Inventory & Limitations

| Crate | Purpose | Audit / Maturity Note |
| :--- | :--- | :--- |
| `fips204` (`0.5.0`) | Primary FIPS 204 ML-DSA-87 implementation | Pure safe Rust, `no_std`, ACVP-tested; **not** FIPS 140-3 CMVP certified |
| `fips205` (`0.5.0`, optional `--features slh-dsa`) | Secondary FIPS 205 SLH-DSA implementation | Pure safe Rust, `no_std`, hash-based fallback; **not** FIPS 140-3 CMVP certified |
| `ml-dsa` (`0.1.2`, dev-dep) | Independent differential cross-verification | RustCrypto pure-Rust FIPS 204; **not** independently audited |
| `sha2` | FIPS 180-4 SHA-384 hashing | Widely deployed RustCrypto crate |
| `hkdf` | RFC 5869 HKDF-SHA384 key derivation | Widely deployed RustCrypto crate |
| `argon2` | RFC 9106 Argon2id keystore KDF | RustCrypto crate |
| `aes-gcm` | NIST SP 800-38D AES-256-GCM keystore AEAD | RustCrypto crate (note: timing side-channel behavior depends on hardware AES-NI vs software fallback) |
| `zeroize` | Compiler-barrier secret zeroing on drop | Standard Rust security crate (best-effort; cannot guarantee OS swap/register copies never occur) |

---

## 4. Non-Negotiable Engineering Rules

1. **No Secret Logging or Transmission**: Private keys, mnemonics, and raw seeds MUST never appear in `tracing`/`println!`, error messages, `Debug` output, RPC payloads, or P2P frames.
2. **No Mocked Security Checks**: Tests MUST execute real ML-DSA-87 verification, real SHA-384 hashing, real Argon2id+AES-256-GCM encryption, and real `redb` disk persistence. Never replace security-critical checks with stubs to make tests pass.
3. **Real Measurements Only**: Every performance number published in `PROGRESS.md` or UI telemetry must come from actual execution on real hardware/nodes — never fabricated estimates.
