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
| Unbounded RPC reads | **Fixed.** Status cached per tip; account history, recent transactions, hybrid vault lists and the staking validator list paginated (max 100 per page, at most 256 blocks scanned); request timeout (15 s) and worker cap (64) with HTTP 503 when saturated; WebSocket caps (256 total, 8 per client). The vesting, vault and staking read endpoints sit behind the same per-client limits, timeout and CORS rules. The storage layer still loads an account's full tx-id list before slicing. |
| Permissive CORS; unauthenticated dev seal endpoint | **Fixed.** Reads are open to any origin; browser writes only from loopback origins or those listed in `ELEVA_RPC_CORS_ORIGINS` (cross-origin `POST`s from other origins get 403). `/api/v1/dev/seal` and `eleva_sealBlock` are off unless the node is a single-node devnet (override with `ELEVA_RPC_DEV_ENDPOINTS`). |
| Keystore and CLI secret handling | **Fixed.** Atomic `0600` keystore writes; Argon2id ceiling (`m ≤ 256 MiB`, `t ≤ 16`, `p ≤ 16`); network-checked address parsing; one cached ML-DSA key per keypair instead of a copy per signature; CLI passwords (including `airgap-sign` and `airgap-watch-export`) via file, environment variable or hidden prompt; `airgap-sign` asks for the password only after printing the verified review; recovery phrase printed only with `--show-mnemonic`. |
| Desktop wallet vault and signing | **Fixed.** Vault format v2 binds network, RPC URL, accounts and the idle auto-lock timeout into the AEAD associated data (v1 files, including v0.2.0 files that carry an auto-lock setting, migrate on unlock; network and timeout changes need an unlocked vault); atomic `0600` vault writes; KDF ceiling; `https://` required for non-loopback RPC, re-checked before every broadcast; transfer and air-gap signing only from a single-use, 120 s backend preview (fee ceiling; for air-gap packages also network, signer address and algorithm checks); key and backup export require the vault password; idle auto-lock enforced in Rust (default 300 s, range 30–3600 s); no clipboard copy of the recovery phrase. |
| Testnet validator keys derivable from source | **Fixed.** `elevad testnet-init` generates random validator and faucet keys in password-encrypted keystores; the legacy deterministic keys refuse to start unless P2P listens on loopback or `--insecure-deterministic-keys-on-public-network` is passed. |
| BFT restart safety (WAL) | **Fixed.** WAL v2 persists the Tendermint lock/valid state and the node's own proposals, takes an exclusive lock, is bound to the chain ID and validator address, and truncates a torn trailing record. Records carry an unkeyed SHA-384 checksum (detects corruption, not tampering by someone who can write the file). |
| Quorum certificates not persisted | **Fixed.** The QC of every finalized block is written atomically with the block (`FINALITY_PROOFS`, one QC store; legacy `block_qcs` rows migrate), the stored tip's QC is verified against the validator set at boot, and block sync is served from storage. |
| Sync, gossip and consensus resource bounds | **Fixed.** Block sync loops to the peer tip with a per-response byte budget; per-height message buffers and verification work are bounded; gossip is validated before forwarding with separate consensus and transaction queues, so transaction load cannot stall consensus; block encoding/decoding is bounded by the block's own bytes; the mempool runs cheap checks before signature verification. |
| Round timing and timestamps | **Fixed.** Per-step round timeouts armed on step entry, growing each round; validators prevote nil for proposals timestamped more than 15 s in the future. |
| Proposal/vote signature confusion | **Fixed.** Proposals and votes are signed over an explicit message-type tag. |
| SLH-DSA accounts could not spend | **Fixed.** Per-algorithm transaction size limits: 16 KiB for ML-DSA-87, 32 KiB for SLH-DSA. |
| Vesting/vault/staking state lost on commit | **Fixed.** This state is now persisted (storage schema v3, with QCs in `FINALITY_PROOFS`) and covered by the state-root and supply checks on reload; a database written by a newer schema is refused. |
| Peer handling | **Fixed.** Peers that send provably invalid gossip (verdict `Reject`) collect strikes and are banned; stale or not-yet-applicable messages (`Ignore`) do not count. Gossipsub peer scoring, persistent node identity, reserved peers, a per-IP connection limit and Kademlia discovery are all active. |
| CI / release pipeline | **Fixed.** Read-only default token (`contents: write` only for the `publish-release` job); all actions pinned to verified commit SHAs; `persist-credentials: false`; bounded `cargo-fuzz` smoke job. |
| Explorer headers | **Fixed.** Content-Security-Policy that still allows a user-chosen `https://`/`wss://` or local RPC endpoint. |
| Documentation accuracy | **Fixed.** Vaults, vesting, staking, slashing, epoch rotation and the PQ tunnel are described as what they are (see below); WAL checksum, SLH-DSA status, hash-strength and WebView wording corrected. |

**Persisted and readable, but not live on chain**: hybrid ML-DSA-87 + SLH-DSA vaults, vesting schedules, staking/delegation/unbonding, equivocation slashing and jailing. They are library code with tests and an `eleva-cli demo-vault` demo; the node persists vesting, vault and staking state and serves it over RPC. `Transfer` is the only transaction type, so none of this state can be created or changed on a running chain. Equivocation evidence is detected but not slashed on chain.

**Epoch rotation** (`elevad testnet --epoch-length`, experimental): rotates the validator set from persisted staking state that no transaction can populate, so the testnet keeps its genesis validator set. The rotated set is not persisted across a restart.

**Hybrid PQ tunnel** (`/eleva/v1/pq/1.0.0`, ML-KEM-1024 + X25519 + ML-DSA-87): `elevad testnet` establishes tunnel sessions with its peers, but gossip, consensus and block sync do not use them; they travel over the ordinary `libp2p` Noise/QUIC channels, whose key exchange is classical.

**SLH-DSA**: addresses, signatures and SLH-DSA-signed transfers are supported.

**Open items**: no external audit; `libp2p` transport handshakes are not post-quantum (see ARCHITECTURE.md §3.4); the PQ tunnel is not used for any protocol traffic; the wallet's recovery phrase passes through the WebView at creation and recovery; snapshot digests are unkeyed, so a snapshot is only as trustworthy as its source (a restored testnet node does verify the tip QC against its validator set at boot).

---

## 3. Implemented vs. Proposed Security Controls

| Domain | Implemented Controls | Proposed / Planned Controls |
| :--- | :--- | :--- |
| **Signatures & Vaults** | NIST FIPS 204 **ML-DSA-87** (`fips204 0.5.0`) with domain-separated contexts; differential cross-checks in tests against RustCrypto `ml-dsa 0.1.2` and Cryspen's Hax/F*-extracted `libcrux-ml-dsa 0.0.12`. **NIST FIPS 205 SLH-DSA** (`fips205 0.5.0`, `slh-dsa` feature on by default): addresses, signatures and transfers, with a 32 KiB per-algorithm transaction limit (16 KiB for ML-DSA-87). **Hybrid Quantum Vault** library code (ML-DSA-87 AND SLH-DSA + optional timelock): persisted and readable over RPC, CLI demo, no transaction type, so not live on chain | External FIPS 140-3 CMVP audit; optional swap to formally verified `libcrux-ml-dsa` for production signing |
| **Side-Channel & Audit Readiness** | `subtle 2.6.1` constant-time helpers (`ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64`), `Zeroizing` drop wipe, a Dudect-style Welch's t-test timing harness (`eleva-bench --timing-audit`), and the auditor-facing [docs/AUDIT_PACKAGE.md](docs/AUDIT_PACKAGE.md) (`T1`–`T13` traceability) | Hardware side-channel lab evaluation (EM/power) and external third-party cryptography audit |
| **Accounting & Anti-Rugpull** | Strict `u64`/`u128` checked math, release `overflow-checks = true`, zero floats, no mint opcode, staged state transition, global supply invariant checked on every block & boot (the invariant also counts vault, staked, unbonding and burned balances, which stay zero on a live chain), `proptest` verification. Cliff + linear `VestingSchedule` locks exist as library code and persisted state; no transaction creates a lock, so vesting is not enforced on a live chain | Formal TLA+ / machine-checked STF proof (future) |
| **Hashing & Addresses** | **SHA-384** domain-separated tagged hashing; Bech32m addresses binding `version` + `alg_id` + pubkey hash (legacy Bech32 rejected) | — |
| **Wallet Key Hygiene & Air-Gap** | OS CSPRNG entropy, BIP-39 24-word mnemonic, HKDF-SHA384 derivation, Argon2id (64 MiB; parameters read from disk capped at 256 MiB / t=16 / p=16) + AES-256-GCM encrypted keystore/vault written atomically with mode `0600`, wallet vault v2 with authenticated metadata (network, RPC URL, accounts, idle timeout), `Zeroizing` drop wipe, redacted `Debug`, CLI passwords via file/env/hidden prompt, Tauri v2 Rust-only signing boundary (no private keys or seed in JS/WebView; the 24-word recovery phrase does pass through the WebView once at creation and when typed in for recovery), mandatory confirmation screen & backup verification gate, Rust-enforced idle auto-lock (30–3600 s), `ExternalSigner` trait, watch-only account export, air-gapped cold-signing packages (ECBE cross-check + visual `XXXX-XXXX` SAS fingerprints) in `eleva-cli` and the wallet, where signing goes through a single-use backend preview | Hardware wallet / HSM signing integration; OS code-signing certificates for Tauri installers |
| **Serialization & Parsing** | Canonical ECBE binary encoding, pre-allocation bounds (per-algorithm tx size, `MAX_BLOCK_BYTES`, `MAX_MEMO_BYTES`), block decoding bounded by the block's own bytes, strict trailing-byte rejection; 6,400+ deterministic adversarial fuzz mutations + 4 `cargo-fuzz` targets under `fuzz/`, each run for 30 s in CI | Continuous 24/7 OSS-Fuzz / nightly `libFuzzer` cluster (future) |
| **Persistence, Recovery & Snapshots** | Crash-safe ACID `redb 5.0.1` atomic commits across accounts, blocks, tx indexes, vesting schedules, hybrid vaults, staking state and the QC of every finalized block (`FINALITY_PROOFS`); cold-restart genesis check, full state-root recomputation & supply conservation verification; simulated abrupt crash & torn `WriteTransaction` rollback tests; `StateSnapshot` export/restore (`elevad snapshot-export` / `snapshot-restore`) that checks the snapshot digest, tip-block signature, state root and supply (the digest is unkeyed, so trust the snapshot's source; a restored testnet node verifies the tip QC against its validator set at boot) | Peer-to-peer chunked state sync & pruned archive modes |
| **Mempool & RPC** | DoS-bounded mempool (`max_txs`, `max_bytes`, `max_per_sender`, contiguous nonce queues, >=10% RBF, cumulative balance check) that runs cheap checks before signature verification; Axum REST/JSON-RPC 2.0/WS (including paginated vesting, vault & staking read APIs) with 64 KiB body cap; per-client request, tx-submit and faucet budgets (trusted-proxy-aware), faucet per-address/per-client cooldowns and global daily cap, paginated reads, timeouts, worker and WebSocket caps, origin-restricted CORS writes, dev seal endpoints off outside single-node devnet | Signed transaction types for vault, staking and slashing operations |
| **Consensus & Networking** | Single-node dev producer (`elevad devnet`) AND multi-node **Tendermint BFT** (`elevad testnet`) with >2/3 **ML-DSA-87 Quorum Certificates** stored with each block, proposals/votes signed over an explicit message-type tag, per-step growing round timeouts, a 15 s future-timestamp bound, bounded per-height buffers, verifiable `EquivocationEvidence` (not slashed on chain), anti-self-equivocation guard, fsynced **`bft.wal`** v2 (exclusive lock, chain/validator binding, torn-tail truncation, persisted lock state; per-record unkeyed SHA-384 checksums detect corruption, not tampering); random testnet keys from `elevad testnet-init` (deterministic keys loopback-only); experimental `--epoch-length` rotation reading staking state no transaction can populate; `libp2p 0.57.1` dual TCP+Noise & QUIC Gossipsub with validation before forwarding, peer scoring, strike-based banning of peers sending provably invalid messages, Kademlia DHT, reserved peers, per-IP connection limit and a byte-budgeted block-sync loop; hybrid PQ tunnel (`/eleva/v1/pq/1.0.0`, ML-KEM-1024 cross-checked against RustCrypto `ml-kem 0.3.4` + X25519 + ML-DSA-87 + HKDF-SHA384 + AES-256-GCM with anti-replay sequencing) whose sessions are established but carry no gossip, consensus or sync traffic; non-PQ `libp2p` transport caveats explicitly disclosed | Permissionless bonded PoS with on-chain staking and slashing transactions; routing protocol traffic through the PQ tunnel or upstream PQ `libp2p` Noise/QUIC; multi-region WAN chaos testing |
| **Supply Chain** | Minimal pure-Rust core dependencies, pinned workspace versions, committed `Cargo.lock` & `rust-toolchain.toml`; CI runs `cargo audit` on both lockfiles with a read-only token and SHA-pinned actions; `npm ci` with committed lockfiles; SHA-384 release checksums | `cargo deny` checks, reproducible builds & SLSA provenance attestations |

---

## 4. Cryptographic Dependency Inventory & Limitations

| Crate | Purpose | Audit / Maturity Note |
| :--- | :--- | :--- |
| `fips204` (`0.5.0`) | Primary FIPS 204 ML-DSA-87 implementation | Pure safe Rust, `no_std`, ACVP-tested; **not** FIPS 140-3 CMVP certified |
| `fips205` (`0.5.0`, `slh-dsa` feature, on by default) | Secondary FIPS 205 SLH-DSA implementation | Pure safe Rust, `no_std`, hash-based fallback; **not** FIPS 140-3 CMVP certified |
| `ml-dsa` (`0.1.2`, dev-dep) | Independent differential cross-verification | RustCrypto pure-Rust FIPS 204; **not** independently audited |
| `libcrux-ml-dsa` (`0.0.12`, dev-dep) | Second independent ML-DSA-87 differential cross-verification | Cryspen, Hax/F*-extracted; used only in tests |
| `fips203` | FIPS 203 ML-KEM-1024 for the hybrid PQ tunnel | Pure Rust; **not** FIPS 140-3 CMVP certified; tunnel sessions carry no protocol traffic today |
| `ml-kem` (`0.3.4`, dev-dep) | Independent ML-KEM-1024 differential cross-verification | RustCrypto; used only in tests |
| `x25519-dalek` | Classical half of the hybrid PQ tunnel key exchange | Widely deployed dalek crate |
| `subtle` (`2.6.1`) | Constant-time comparison/selection helpers | Widely deployed; constant-time behaviour is best-effort under compiler optimisation |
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
