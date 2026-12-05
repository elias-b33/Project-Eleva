# Project Eleva (`ELV`) — Security Policy & Controls Inventory

## 1. Honest Security Posture

- Project Eleva is an **experimental, open-source Layer 1 blockchain** built for cryptographic research, education, and local/testnet validation.
- It is **not production-ready**, has **not** been independently audited by a third-party cryptography firm, and must **never** be used to secure real-world monetary value.
- We explicitly reject exaggerated security marketing: Project Eleva is **not** "NSA-proof", **not** "unhackable", and **not** immune to undiscovered software bugs, side-channel leakage, or future cryptanalytic breakthroughs.

---

## 2. Security Status (December 2026 internal review)

No external audit has been done. An internal review in December 2026 found issues that are fixed as follows (regression tests listed in each crate's `tests/`):

| Area | Status |
| :--- | :--- |
| RPC write limiter was global; faucet drainable | **Fixed.** Per-client token buckets (per IP, IPv6 per /64) for requests, tx submits and faucet, charged only after cheap validation; separate faucet budget; per-address and per-client faucet cooldowns; global daily faucet cap; all maps bounded. `X-Forwarded-For` is used only when the direct peer is in `ELEVA_RPC_TRUSTED_PROXIES`. |
| Unbounded RPC reads | **Fixed.** Status cached per tip; account history and recent transactions paginated (max 100 per page, at most 256 blocks scanned); request timeout (15 s) and worker cap (64) with HTTP 503 when saturated; WebSocket caps (256 total, 8 per client). The storage layer still loads an account's full tx-id list before slicing. |
| Permissive CORS; unauthenticated dev seal endpoint | **Fixed.** Reads are open to any origin; browser writes only from loopback origins or those listed in `ELEVA_RPC_CORS_ORIGINS` (cross-origin `POST`s from other origins get 403). `/api/v1/dev/seal` and `eleva_sealBlock` are off unless the node is a single-node devnet (override with `ELEVA_RPC_DEV_ENDPOINTS`). |
| Keystore and CLI secret handling | **Fixed.** Atomic `0600` keystore writes; Argon2id ceiling (`m ≤ 256 MiB`, `t ≤ 16`, `p ≤ 16`); network-checked address parsing; one cached ML-DSA key per keypair instead of a copy per signature; CLI passwords via file, environment variable or hidden prompt; recovery phrase printed only with `--show-mnemonic`. |
| Desktop wallet vault and signing | **Fixed.** Vault format v2 binds network, RPC URL and accounts into the AEAD associated data (v1 files migrate on unlock); atomic `0600` vault writes; KDF ceiling; `https://` required for non-loopback RPC; signing only from a single-use, 120 s backend preview with a fee ceiling; key export requires the vault password; idle auto-lock; no clipboard copy of the recovery phrase. |
| CI / release pipeline | **Fixed.** Read-only default token (`contents: write` only for the two release jobs that publish); all actions pinned to verified commit SHAs; `persist-credentials: false`; bounded `cargo-fuzz` smoke job. |
| Explorer headers | **Fixed.** Content-Security-Policy that still allows a user-chosen `https://`/`wss://` or local RPC endpoint. |
| Documentation accuracy | **Fixed.** Vaults, vesting, staking and slashing are labelled as library code and CLI demos (not live on chain); WAL checksum, SLH-DSA transaction status, hash-strength and WebView wording corrected. |

**Not live on chain** (library code + tests + `eleva-cli demo-vault` only): hybrid ML-DSA-87 + SLH-DSA vaults, vesting schedules, staking/delegation/unbonding, equivocation slashing and jailing. Only `Transfer` transactions exist.

**SLH-DSA**: addresses and signatures are implemented. SLH-DSA-signed transactions are not accepted yet (a 29,792 B signature exceeds `MAX_TX_BYTES` = 16 KiB); a per-algorithm size limit is being added.

**Open items**: no external audit; `libp2p` transport handshakes are not post-quantum (see ARCHITECTURE.md §3.4); the wallet's recovery phrase passes through the WebView at creation and recovery; consensus, networking and storage hardening tracked separately is not covered by this section.

---

## 3. Implemented vs. Proposed Security Controls

| Domain | Implemented Controls (M0–M2) | Proposed / Planned Controls (M3–M6) |
| :--- | :--- | :--- |
| **Signatures** | NIST FIPS 204 **ML-DSA-87** (`fips204 0.5.0`) with domain-separated contexts; differential cross-check against RustCrypto `ml-dsa 0.1.2`. **NIST FIPS 205 SLH-DSA** (`fips205 0.5.0`, `slh-dsa` feature on by default): addresses and signatures implemented; SLH-DSA transactions not yet accepted (signature exceeds `MAX_TX_BYTES`; per-algorithm limit being added). **Hybrid Quantum Vault** library code (ML-DSA-87 AND SLH-DSA + optional timelock), CLI demo only, not live on chain | External FIPS 140-3 CMVP audit; optional swap to formally verified `libcrux-ml-dsa` |
| **Accounting & Anti-Rugpull** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, global supply invariant (liquid + burned on the live chain), `proptest` verification. Cliff + linear `VestingSchedule` locks and the extended invariant over vault/staked/unbonding balances exist as library code with a CLI demo; block execution does not enforce vesting today | Formal TLA+ / machine-checked STF proof (future) |
| **Consensus & Slashing** | Single-node dev (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 QCs**, fsynced **`bft.wal`** anti-double-sign WAL with per-record unkeyed SHA-384 checksums (detects torn/corrupt records; not tamper-proof against someone who can write the file); PoS staking/delegation/unbonding & 20% equivocation slashing + jailing as library code with tests (not wired into the live chain; fixed genesis validator set); `libp2p 0.57.1` QUIC/TCP Gossipsub & sync | On-chain governance & upstream hybrid PQ `libp2p` transport migration |
| **Hashing & Addresses** | **SHA-384** domain-separated tagged hashing; Bech32m addresses binding `version` + `alg_id` + pubkey hash | — |
| **Wallet Key Hygiene** | OS CSPRNG entropy, BIP-39 24-word mnemonic, HKDF-SHA384 derivation, Argon2id (64 MiB; parameters read from disk capped at 256 MiB / t=16 / p=16) + AES-256-GCM encrypted keystore/vault written atomically with mode `0600`, wallet vault v2 with authenticated metadata, `Zeroizing` drop wipe, redacted `Debug`, CLI passwords via file/env/hidden prompt, Tauri v2 Rust-only signing boundary (no private keys or seed in JS/WebView; the 24-word recovery phrase does pass through the WebView once at creation and when typed in for recovery), mandatory confirmation screen & backup verification gate (M1/M5) | Hardware wallet / HSM signing integration (future) |
| **Accounting & State** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, staged state transition, global supply invariant checked on every block & boot; `proptest` property-based verification across random transfer sequences (M2/M6) | Formal TLA+ / machine-checked STF proof (future) |
| **Serialization & Parsing** | Canonical ECBE binary encoding, pre-allocation bounds (`MAX_TX_BYTES`, `MAX_BLOCK_BYTES`, `MAX_MEMO_BYTES`), strict trailing-byte rejection; 6,400+ deterministic adversarial fuzz mutations + 4 `cargo-fuzz` targets under `fuzz/`, each run for 30 s in CI (M1/M6) | Continuous 24/7 OSS-Fuzz / nightly `libFuzzer` cluster (future) |
| **Persistence & Recovery** | Crash-safe ACID `redb` atomic commits; cold-restart genesis check, full state-root recomputation & supply conservation verification; simulated abrupt crash & torn `WriteTransaction` rollback test suite (M3) | — |
| **Mempool & RPC** | Signature-verified DoS-bounded mempool (`max_txs`, `max_bytes`, `max_per_sender`, contiguous nonce queues, >=10% RBF, cumulative balance check); Axum REST/JSON-RPC 2.0/WS with 64 KiB body cap; per-client request, tx-submit and faucet budgets (trusted-proxy-aware), faucet per-address/per-client cooldowns and global daily cap, paginated reads, timeouts, worker and WebSocket caps, origin-restricted CORS writes, dev seal endpoints off outside single-node devnet (M3 + Dec 2026 review) | — |
| **Consensus & Networking** | Single-node dev producer (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 Quorum Certificates**, verifiable `EquivocationEvidence`, anti-self-equivocation guard, and `libp2p 0.57.1` dual TCP+Noise & QUIC Gossipsub + length-bounded block sync (M4); non-PQ `libp2p` transport caveats explicitly disclosed | Permissionless bonded PoS staking/slashing & persistent disk BFT WAL (post-M4); upstream hybrid PQ `libp2p` transport migration |
| **Supply Chain** | Minimal pure-Rust core dependencies, pinned workspace versions, committed `Cargo.lock` & `rust-toolchain.toml`; CI runs `cargo audit` on both lockfiles with a read-only token and SHA-pinned actions | `cargo deny` checks & reproducible Docker builds (M4/M6) |

---

## 4. Cryptographic Dependency Inventory & Limitations

| Crate | Purpose | Audit / Maturity Note |
| :--- | :--- | :--- |
| `fips204` (`0.5.0`) | Primary FIPS 204 ML-DSA-87 implementation | Pure safe Rust, `no_std`, ACVP-tested; **not** FIPS 140-3 CMVP certified |
| `fips205` (`0.5.0`, `slh-dsa` feature, on by default) | Secondary FIPS 205 SLH-DSA implementation | Pure safe Rust, `no_std`, hash-based fallback; **not** FIPS 140-3 CMVP certified |
| `ml-dsa` (`0.1.2`, dev-dep) | Independent differential cross-verification | RustCrypto pure-Rust FIPS 204; **not** independently audited |
| `sha2` | FIPS 180-4 SHA-384 hashing | Widely deployed RustCrypto crate |
| `hkdf` | RFC 5869 HKDF-SHA384 key derivation | Widely deployed RustCrypto crate |
| `argon2` | RFC 9106 Argon2id keystore KDF | RustCrypto crate |
| `aes-gcm` | NIST SP 800-38D AES-256-GCM keystore AEAD | RustCrypto crate (note: timing side-channel behavior depends on hardware AES-NI vs software fallback) |
| `zeroize` | Compiler-barrier secret zeroing on drop | Standard Rust security crate (best-effort; cannot guarantee OS swap/register copies never occur) |

---

## 5. Non-Negotiable Engineering Rules

1. **No Secret Logging or Transmission**: Private keys, mnemonics, and raw seeds MUST never appear in `tracing`/`println!`, error messages, `Debug` output, RPC payloads, or P2P frames.
2. **No Mocked Security Checks**: Tests MUST execute real ML-DSA-87 verification, real SHA-384 hashing, real Argon2id+AES-256-GCM encryption, and real `redb` disk persistence. Never replace security-critical checks with stubs to make tests pass.
3. **Real Measurements Only**: Every performance number published in `PROGRESS.md` or UI telemetry must come from actual execution on real hardware/nodes — never fabricated estimates.
