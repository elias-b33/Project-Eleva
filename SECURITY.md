# Project Eleva (`ELV`) — Security Policy & Controls Inventory

## 1. Honest Security Posture

- Project Eleva is an **experimental, open-source Layer 1 blockchain** built for cryptographic research, education, and local/testnet validation.
- It is **not production-ready**, has **not** been independently audited by a third-party cryptography firm, and must **never** be used to secure real-world monetary value.
- We explicitly reject exaggerated security marketing: Project Eleva is **not** "NSA-proof", **not** "unhackable", and **not** immune to undiscovered software bugs, side-channel leakage, or future cryptanalytic breakthroughs.

---

## 2. Implemented vs. Proposed Security Controls

| Domain | Implemented Controls (M0–M2) | Proposed / Planned Controls (M3–M6) |
| :--- | :--- | :--- |
| **Signatures** | NIST FIPS 204 **ML-DSA-87** (`fips204 0.5.0`) + **NIST FIPS 205 SLH-DSA** (`fips205 0.5.0`, active by default) with domain-separated contexts; differential cross-check against RustCrypto `ml-dsa 0.1.2`; native **Hybrid Quantum Vaults** requiring BOTH ML-DSA-87 AND SLH-DSA signatures + optional timelock | External FIPS 140-3 CMVP audit; optional swap to formally verified `libcrux-ml-dsa` |
| **Accounting & Anti-Rugpull** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, protocol-enforced cliff + linear `VestingSchedule` locks, global supply invariant across liquid + vault + staked + unbonding + burned coins, `proptest` verification | Formal TLA+ / machine-checked STF proof (future) |
| **Consensus & Slashing** | Single-node dev (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 QCs**, fsynced SHA-384-authenticated **`bft.wal`** anti-double-sign WAL, on-chain PoS staking/delegation/unbonding & automated 20% equivocation slashing + jailing, `libp2p 0.57.1` QUIC/TCP Gossipsub & sync | On-chain governance & upstream hybrid PQ `libp2p` transport migration |
| **Hashing & Addresses** | **SHA-384** domain-separated tagged hashing; Bech32m addresses binding `version` + `alg_id` + pubkey hash | — |
| **Wallet Key Hygiene** | OS CSPRNG entropy, BIP-39 24-word mnemonic, HKDF-SHA384 derivation, Argon2id (64 MiB) + AES-256-GCM encrypted keystore/vault, `Zeroizing` drop wipe, redacted `Debug`, Tauri v2 Rust-only signing boundary (no private keys or seed in JS/WebView; the 24-word recovery phrase does pass through the WebView once at creation and when typed in for recovery), mandatory confirmation screen & backup verification gate (M1/M5) | Hardware wallet / HSM signing integration (future) |
| **Accounting & State** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, staged state transition, global supply invariant checked on every block & boot; `proptest` property-based verification across random transfer sequences (M2/M6) | Formal TLA+ / machine-checked STF proof (future) |
| **Serialization & Parsing** | Canonical ECBE binary encoding, pre-allocation bounds (`MAX_TX_BYTES`, `MAX_BLOCK_BYTES`, `MAX_MEMO_BYTES`), strict trailing-byte rejection; 6,400+ deterministic adversarial fuzz mutations + 4 `cargo-fuzz` targets under `fuzz/` (M1/M6) | Continuous 24/7 OSS-Fuzz / nightly `libFuzzer` cluster (future) |
| **Persistence & Recovery** | Crash-safe ACID `redb` atomic commits; cold-restart genesis check, full state-root recomputation & supply conservation verification; simulated abrupt crash & torn `WriteTransaction` rollback test suite (M3) | — |
| **Mempool & RPC** | Signature-verified DoS-bounded mempool (`max_txs`, `max_bytes`, `max_per_sender`, contiguous nonce queues, >=10% RBF, cumulative balance check); Axum REST/JSON-RPC 2.0/WS with 64 KiB body cap, sliding-window write rate limiter & testnet-only cooldown faucet (M3) | — |
| **Consensus & Networking** | Single-node dev producer (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 Quorum Certificates**, verifiable `EquivocationEvidence`, anti-self-equivocation guard, and `libp2p 0.57.1` dual TCP+Noise & QUIC Gossipsub + length-bounded block sync (M4); non-PQ `libp2p` transport caveats explicitly disclosed | Permissionless bonded PoS staking/slashing & persistent disk BFT WAL (post-M4); upstream hybrid PQ `libp2p` transport migration |
| **Supply Chain** | Minimal pure-Rust core dependencies, pinned workspace versions, committed `Cargo.lock` & `rust-toolchain.toml` | `cargo audit` / `cargo deny` checks & reproducible Docker builds (M4/M6) |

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
