# Project Eleva (`ELV`) — External Security Audit Readiness Dossier

**Document Purpose**: Auditor-facing technical index, cryptographic verification matrix, trust-boundary specification, complete threat-to-test traceability map (`T1`–`T13`), reproducible verification runbook, and mandatory pre-mainnet security checklist for Project Eleva.

---

## 1. Executive Scope & Honest Pre-Mainnet Posture

> [!WARNING]
> **Pre-Audit / Non-Production Status**: Project Eleva (`ELV`) is **NOT** yet audited by an independent third-party cryptography or distributed-systems security firm, is **NOT** FIPS 140-3 CMVP certified, and has **NOT** undergone bare-metal electromagnetic (EM) or differential power analysis (DPA) side-channel lab testing. `Network::MainnetReserved` is explicitly disabled in the wallet, RPC, and faucet layers. `ELV` devnet/testnet tokens have **zero real monetary value**.

### What IS Verified In-Repository Today vs. What Still Requires External Validation

| Assurance Area | Verified In-Repository Today (Zero Mocks) | Still Required Before Any Real-Money Mainnet |
| :--- | :--- | :--- |
| **Post-Quantum Signatures (`ML-DSA-87`, FIPS 204)** | 3-way differential cross-verification across `fips204 0.5.0`, RustCrypto `ml-dsa 0.1.2`, and Cryspen's Hax/F*-extracted `libcrux-ml-dsa 0.0.12` (bidirectional KeyGen, hedged & deterministic Sign, Verify, and forgery/context rejection). | External third-party cryptographic audit of protocol usage and evaluation of switching production signing/verification to formally verified backends (`libcrux`) or FIPS 140-3 CMVP-validated modules. |
| **Post-Quantum KEM (`ML-KEM-1024`, FIPS 203)** | 2-way differential cross-verification between `fips203 0.5.0` and RustCrypto `ml-kem 0.3.4` (both directions, deterministic seed equivalence, and byte-for-byte agreement on FIPS 203 constant-time implicit rejection `J(z \|\| c)`). | Independent protocol proof & audit of the hybrid `ML-KEM-1024 + X25519 + ML-DSA-87` transport handshake, transcript binding, and session rekeying lifecycle. |
| **Side-Channel Hardening** | `subtle 2.6.1` constant-time helpers (`ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64`), `Zeroizing` memory hygiene + redacted `Debug`, and a Dudect-style Welch's t-test software timing harness (`eleva-bench --timing-audit`). | Dedicated bare-metal oscilloscope EM/power (TVLA/DPA/CPA) hardware lab testing and compiler-assembly inspection across target validator CPUs. Software Welch's t-tests on a shared OS **cannot** certify physical side-channel resistance. |
| **Consensus, STF & Fuzzing** | 4-node Tendermint BFT finality/partition/equivocation tests, fsynced `bft.wal` v2 anti-double-sign recovery tests (unkeyed SHA-384 record checksums: corruption detection, not authentication), `proptest` monetary/state invariants, 6,400+ deterministic adversarial mutations, and 4 `cargo-fuzz` / `libFuzzer` targets. | External distributed-systems & consensus audit, formal TLA+/Apalache model checking of epoch transitions & slashing edge cases, and multi-region adversarial WAN chaos/soak testing. |
| **Supply Chain & Build Integrity** | Exact `=x.y.z` pinned workspace dependencies, committed `Cargo.lock` and `rust-toolchain.toml`, release-mode `overflow-checks = true`, and `cargo-audit` RustSec scanning. | Reproducible release builds, hardware-backed OS code-signing certificates (Authenticode EV / Apple Notarization), signed SBOMs, and external legal/compliance review. |

---

## 2. Cryptographic Inventory & Verification Matrix

All cryptographic primitives are pinned to exact versions in the root [`Cargo.toml`](../Cargo.toml) and implemented without legacy ECDSA/RSA/Ed25519 anywhere in the ledger or consensus state machine.

| Primitive / Standard | Security Level | Pinned Production Crate | Primary Code Locations | Independent Verification & Test Coverage |
| :--- | :--- | :--- | :--- | :--- |
| **NIST FIPS 204 `ML-DSA-87`** (Primary Signatures) | NIST Category 5 (`PK=2,592 B`, `SK=4,896 B`, `Sig=4,627 B`) | `fips204 = "=0.5.0"` | `crates/eleva-crypto/src/signature.rs`, `signer.rs`, `pq_transport.rs` | **3-Way Differential**: `fips204 0.5.0` vs RustCrypto `ml-dsa = "=0.1.2"` vs Cryspen Hax/F*-verified `libcrux-ml-dsa = "=0.0.12"` (`tests/side_channel_and_kat.rs`, `tests/security_vectors.rs`). Domain-separated FIPS 204 `ctx` (`ELEVA-TX-v1:`, `ELEVA-BLK-v1:`, `ELEVA-VOTE-v1:`, `ELEVA-PQ-NET-v1:`). |
| **NIST FIPS 203 `ML-KEM-1024`** (PQ Key Encapsulation) | NIST Category 5 (`EK=1,568 B`, `DK=3,168 B`, `CT=1,568 B`, `SS=32 B`) | `fips203 = "=0.5.0"` | `crates/eleva-crypto/src/pq_transport.rs`, `side_channel.rs` | **2-Way Differential**: `fips203 0.5.0` vs RustCrypto `ml-kem = "=0.3.4"` in both directions + byte-for-byte implicit rejection (`J(z \|\| c)`) agreement (`tests/side_channel_and_kat.rs`) + Dudect timing check on decapsulation implicit rejection. |
| **RFC 7748 `X25519`** (Hybrid Classical KEM Component) | ~128-bit classical (paired with Category-5 ML-KEM-1024) | `x25519-dalek = "=3.0.0"` | `crates/eleva-crypto/src/pq_transport.rs` | Hybrid KEX combiner `HKDF-SHA384(salt=transcript_hash, ikm=pq_ss \|\| x25519_ss)` with `was_contributory()` low-order point rejection; security holds if *either* ML-KEM-1024 or X25519 remains unbroken. |
| **NIST FIPS 205 `SLH-DSA`** (`SHA2-256s` & `SHAKE-256s`) | NIST Category 5 stateless hash-based (`PK=64 B`, `SK=128 B`, `Sig=29,792 B`) | `fips205 = "=0.5.0"` (default `slh-dsa` feature) | `crates/eleva-crypto/src/signature.rs`, `crates/eleva-core/src/vault.rs` | Agile address binding (`alg_id = 0x02`/`0x03`), cross-algorithm isolation, HD derivation/keystore roundtrip (`tests/slh_dsa_agility.rs`), and dual-signature Hybrid Quantum Vaults (`ML-DSA-87 + SLH-DSA` + timelock in `crates/eleva-core/tests/vesting_vaults_staking.rs`). |
| **NIST FIPS 180-4 `SHA-384`** | 192-bit collision / 192-bit Grover preimage (`48 B`) | `sha2 = "=0.11.3"` | `crates/eleva-crypto/src/hash.rs` | Official NIST CAVP ShortMsg/LongMsg KAT vectors, `ELEVA-v1:<tag>\0` domain separation, second-preimage-resistant binary Merkle trees (`tests/security_vectors.rs`), Dudect timing test (`sha384_tagged_hash_256B`). |
| **RFC 5869 `HKDF-SHA384`** | 384-bit HMAC extraction/expansion | `hkdf = "=0.13.0"` | `crates/eleva-crypto/src/wallet.rs`, `signature.rs`, `pq_transport.rs` | Deterministic BIP-39 HD key derivation (`m/44'/9876'/alg/idx`), FIPS 205 96-byte seed expansion, and directional PQ transport session key derivation. |
| **RFC 9106 `Argon2id` + NIST SP 800-38D `AES-256-GCM`** | 64 MiB / `t=3` / `p=1` KDF (floor `8 MiB`); 256-bit AEAD (128-bit Grover) | `argon2 = "=0.6.0"`, `aes-gcm = "=0.11.1"` | `crates/eleva-crypto/src/wallet.rs`, `pq_transport.rs`, `apps/wallet/src-tauri/src/vault.rs` | Production parameter roundtrip, KDF downgrade rejection, AAD metadata tamper rejection (`tests/security_vectors.rs`, `vault.rs` tests), and Dudect tag-reject timing test (`aes256gcm_tag_reject`). |
| **BIP-350 `Bech32m` & BIP-39** | 34-byte agile addresses (`ver \|\| alg_id \|\| SHA-384[..32]`), 256-bit mnemonics | `bech32 = "=0.12.0"`, `bip39 = "=3.0.0"` | `crates/eleva-crypto/src/address.rs`, `wallet.rs` | Strict rejection of legacy BIP-173 Bech32, zero addresses, invalid HRPs, and single-char typos (`tests/security_vectors.rs`, `fuzz_address_bech32m`). |
| **Constant-Time Primitives & Secret Hygiene** | Branchless equality/select, automatic drop zeroization | `subtle = "=2.6.1"`, `zeroize = "=1.9.2"` | `crates/eleva-crypto/src/side_channel.rs`, `signature.rs`, `wallet.rs`, `pq_transport.rs` | `ct_eq_bytes`, `ct_eq_hash384`, `ct_select_u64` unit & Welch's t-test verification (`tests/side_channel_and_kat.rs`); zero-secret-leakage `Debug` assertions across keys, mnemonics, PQ sessions, and Tauri wallet DTOs. |

---

## 3. Crate & Trust-Boundary Map

### Workspace Crate Inventory

| Crate / Package | Role | Key Audit Focus |
| :--- | :--- | :--- |
| `crates/eleva-crypto` | PQ signatures (`ML-DSA-87`, `SLH-DSA`), hybrid PQ transport (`ML-KEM-1024 + X25519`), SHA-384, Bech32m, BIP-39/HKDF, Argon2id+AES-256-GCM keystores, `ExternalSigner`, `subtle` + Dudect harness | Constant-time hygiene, domain separation, key zeroization, FIPS 203/204/205 conformance |
| `crates/eleva-core` | Canonical ECBE binary codec, transactions, blocks, deterministic STF, supply conservation, vesting schedules, Hybrid Quantum Vaults, PoS staking/slashing, offline air-gap packages | Integer overflow/underflow, canonical bijectivity, anti-DoS decode bounds, atomic rollback, air-gap anti-deception |
| `crates/eleva-storage` | ACID embedded ledger (`redb 5.0.1`), startup cryptographic integrity audit, QCs stored atomically with blocks (`FINALITY_PROOFS`), extended state tables, state snapshots checked on restore (unkeyed digest, proposer signature, state root, supply) | Atomic crash recovery, offline tamper detection, snapshot integrity verification |
| `crates/eleva-consensus` | Tendermint BFT state machine, ML-DSA-87 Quorum Certificates, equivocation evidence detection (not slashed on chain), fsynced `bft.wal` v2 with unkeyed SHA-384 checksums | Locking/polka safety, crash-safe anti-double-signing, Byzantine $f < n/3$ safety, epoch validator rotation |
| `crates/eleva-mempool` | Bounded transaction admission pool (`32 MiB`, `4,096` txs, `32`/sender), contiguous nonce queuing, $\ge 10\%$ RBF, fee-prioritized eviction | Memory/CPU DoS resistance, stateless pre-checks before ML-DSA-87 verification |
| `crates/eleva-network` | `libp2p 0.57.1` dual TCP+Noise & QUIC (`libp2p-quic 0.14.0`) + hybrid PQ transport framing, Gossipsub, Kademlia DHT, sync protocol, strike-based peer banning | Untrusted peer input bounds, Sybil/flood mitigation, strike-based banning, PQ tunnel session handshake (not yet carrying protocol traffic) |
| `crates/eleva-rpc` | Axum HTTP REST + JSON-RPC 2.0 + WebSocket API (`64 KiB` body cap, write rate limiter, testnet-only faucet cooldown) | Request size caps, rate limiting, `MainnetReserved` refusal, strict validation |
| `crates/eleva-node` | Full-node (`elevad`) coordinator wiring consensus, mempool, storage, P2P, RPC, and epoch staking rotation | End-to-end lifecycle, startup WAL/DB fail-closed checks, peer strike bridging |
| `crates/eleva-cli` | Operator & offline air-gap CLI (`eleva-cli`) | Keystore encryption/decryption hygiene, air-gap watch-only/prepare/sign/broadcast workflow |
| `crates/eleva-bench` | 8-metric zero-mock system benchmark & `--timing-audit` Welch's t-test CLI runner | Reproducible performance and timing-audit telemetry |
| `apps/wallet/src-tauri` | Tauri v2 desktop wallet Rust backend (`vault.rs`, `rpc.rs`) | Strict IPC secret isolation, Argon2id+AES-256-GCM vault AAD, Rust-enforced idle auto-lock |
| `fuzz/` | Standalone `cargo-fuzz` / `libFuzzer` package (4 targets) | Untrusted wire/address decoder panic-freedom & canonical roundtrip enforcement |

### Trust-Boundary Architecture

```mermaid
flowchart LR
    subgraph TB1["TB-1: Wallet & Air-Gap Boundary"]
        WUI["Wallet WebView UI (Untrusted JS)"]
        WBE["Tauri Rust Vault & Air-Gap Signer (Zeroizing Secrets)"]
        KS["Argon2id + AES-256-GCM Keystore"]
        WUI -->|"IPC: Public DTOs Only"| WBE
        WBE <--> KS
    end

    subgraph TB2["TB-2: P2P & Hybrid-PQ Tunnel Boundary"]
        NET["libp2p TCP/QUIC + ML-KEM-1024/X25519/ML-DSA-87 Tunnel"]
        RPC["Axum REST/JSON-RPC (64 KiB Cap, Rate Limit)"]
        MP["Bounded Mempool (32 MiB, Cheap Checks First)"]
        NET -->|"ECBE Bounds + Strike Ban"| MP
        RPC -->|"Stateless Verify"| MP
    end

    subgraph TB3["TB-3: Consensus & BFT WAL Boundary"]
        BFT["Tendermint BFT Engine (ML-DSA-87 QCs, Equivocation Slash)"]
        WAL["fsynced SHA-384 bft.wal (Anti-Double-Sign)"]
        STF["Deterministic STF (Checked Math, Supply Conservation)"]
        BFT <-->|"Fail-Closed Startup"| WAL
        BFT --> STF
    end

    subgraph TB4["TB-4: ACID Storage & Snapshot Boundary"]
        DB["redb 5.0.1 ACID Tables (Blocks, Accounts, QCs, Vaults, Staking)"]
        SNAP["SHA-384 Authenticated State Snapshots"]
        DB <--> SNAP
    end

    WBE -->|"Signed ECBE Tx (No Secrets)"| RPC
    MP --> BFT
    STF -->|"Atomic Commit + Integrity Audit"| DB
```

- **TB-1 (Wallet / Air-Gap Boundary)**: Private keys, 24-word BIP-39 mnemonics, and derived seeds reside exclusively in Rust `Zeroizing` memory or encrypted Argon2id+AES-256-GCM files. WebView JS and hot watch-only hosts never see private keys; air-gap signing envelopes bind exact ECBE payloads, SHA-384 digests, and short authentication strings (SAS) to defeat hot-host display deception.
- **TB-2 (P2P / Hybrid-PQ Tunnel & RPC Boundary)**: Every remote peer and HTTP client is treated as Byzantine. Gossip, consensus and sync travel over `libp2p` TCP+Noise / QUIC (classical key exchange). Nodes also establish mutually authenticated `ML-KEM-1024 + X25519 + ML-DSA-87` tunnel sessions (`pq_transport.rs`, strict monotonic frame sequencing), but no protocol traffic is sent through them yet. Gossip is validated before forwarding; provably invalid messages and forged tunnel frames increment peer strikes and trigger disconnection/banning (`allow_block_list`).
- **TB-3 (Consensus & BFT WAL Boundary)**: Validators verify $\ge \frac{2}{3}n + 1$ distinct ML-DSA-87 Precommit signatures before committing blocks. Every outgoing vote/proposal and the lock/valid state are persisted to an fsynced `bft.wal` (v2: exclusive lock, chain/validator binding, unkeyed SHA-384 record checksums) *before* transmission; a torn trailing record is truncated and any other corruption fails closed on startup to prevent accidental self-equivocation.
- **TB-4 (ACID Storage & Snapshot Boundary)**: `RedbLedgerStore` commits blocks, account updates, vesting/vault/staking state, and `QuorumCertificate`s inside a single ACID write transaction. Cold restarts re-verify chain linkage, state roots, supply conservation, and table consistency (`verify_integrity`), rejecting offline database tampering.

---

## 4. Complete Threat-to-Test Traceability Matrix (`T1`–`T13`)

Every threat category defined in [`THREAT_MODEL.md`](../THREAT_MODEL.md) maps directly to executable, zero-mock tests:

| ID | Threat Category | Primary Implementation Files | Verification Test Files | Exact Executable Audit Command(s) |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | Quantum Attacks vs. Public-Key Crypto (Shor / Grover / HNDL) | `crates/eleva-crypto/src/{signature.rs, hash.rs, pq_transport.rs, wallet.rs}`, `crates/eleva-core/src/vault.rs` | `crates/eleva-crypto/tests/{side_channel_and_kat.rs, slh_dsa_agility.rs, security_vectors.rs}`, `crates/eleva-core/tests/vesting_vaults_staking.rs` | `cargo test -p eleva-crypto`; `cargo test -p eleva-core --test vesting_vaults_staking hybrid_quantum_vault` |
| **T2** | Signature Forgery & Algorithm Substitution | `crates/eleva-crypto/src/{signature.rs, address.rs}`, `crates/eleva-core/src/{codec.rs, transaction.rs, block.rs}` | `crates/eleva-crypto/tests/{side_channel_and_kat.rs, security_vectors.rs, slh_dsa_agility.rs}`, `crates/eleva-core/tests/security_invariants.rs` | `cargo test -p eleva-crypto --test side_channel_and_kat`; `cargo test -p eleva-crypto --test security_vectors ml_dsa_87` |
| **T3** | Malicious Validators & Equivocation | `crates/eleva-consensus/src/{bft.rs, types.rs}`, `crates/eleva-core/src/{execution.rs, staking.rs}` | `crates/eleva-consensus/tests/{tendermint_bft.rs, bft_wal_and_slashing.rs}`, `crates/eleva-core/tests/vesting_vaults_staking.rs` | `cargo test -p eleva-consensus --test bft_wal_and_slashing`; `cargo test -p eleva-consensus --test tendermint_bft byzantine_equivocation` |
| **T4** | Sybil Attacks | `crates/eleva-consensus/src/bft.rs`, `crates/eleva-network/src/{behaviour.rs, service.rs}` | `crates/eleva-network/tests/hardening.rs`, `crates/eleva-consensus/tests/bft_wal_and_slashing.rs` | `cargo test -p eleva-network --test hardening`; `cargo test -p eleva-consensus --test bft_wal_and_slashing epoch_boundary` |
| **T5** | Network Partitioning | `crates/eleva-consensus/src/bft.rs`, `crates/eleva-network/src/{protocol.rs, service.rs}` | `crates/eleva-consensus/tests/tendermint_bft.rs`, `crates/eleva-network/tests/p2p_sync.rs` | `cargo test -p eleva-consensus --test tendermint_bft network_partition_2_vs_2`; `cargo test -p eleva-network --test p2p_sync` |
| **T6** | Eclipse Attacks | `crates/eleva-network/src/{behaviour.rs, service.rs}`, `crates/eleva-consensus/src/types.rs` | `crates/eleva-network/tests/{hardening.rs, p2p_sync.rs}`, `crates/eleva-consensus/tests/tendermint_bft.rs` | `cargo test -p eleva-network --test hardening kademlia`; `cargo test -p eleva-consensus --test tendermint_bft quorum_certificate` |
| **T7** | Transaction & Cross-Chain / Cross-Domain Replay | `crates/eleva-crypto/src/signature.rs`, `crates/eleva-core/src/{transaction.rs, execution.rs}` | `crates/eleva-crypto/tests/{security_vectors.rs, side_channel_and_kat.rs}`, `crates/eleva-core/tests/security_invariants.rs` | `cargo test -p eleva-crypto --test security_vectors ml_dsa_87_forgery`; `cargo test -p eleva-core --test security_invariants forged_and_mutated` |
| **T8** | Consensus Manipulation & Crash Double-Signing | `crates/eleva-consensus/src/{bft.rs, wal.rs}`, `crates/eleva-storage/src/redb_store.rs` | `crates/eleva-consensus/tests/bft_wal_and_slashing.rs`, `crates/eleva-storage/tests/{crash_recovery.rs, extended_persistence.rs}` | `cargo test -p eleva-consensus --test bft_wal_and_slashing wal_persists`; `cargo test -p eleva-consensus --test bft_wal_and_slashing corrupted_or_truncated_wal` |
| **T9** | Denial of Service (OOM Length Bombs, Signature Floods, RPC/Mempool Spam) | `crates/eleva-core/src/codec.rs`, `crates/eleva-mempool/src/pool.rs`, `crates/eleva-rpc/src/router.rs`, `crates/eleva-network/src/service.rs` | `crates/eleva-core/tests/{security_invariants.rs, fuzz_corpus_regression.rs}`, `crates/eleva-mempool/tests/mempool_tests.rs`, `crates/eleva-rpc/tests/rpc_api.rs`, `crates/eleva-network/tests/hardening.rs` | `cargo test -p eleva-core --test security_invariants ecbe_anti_dos`; `cargo test -p eleva-core --test fuzz_corpus_regression`; `cargo test -p eleva-mempool`; `cargo test -p eleva-rpc` |
| **T10** | Integer Overflow & Underflow | `Cargo.toml` (`overflow-checks = true`), `crates/eleva-core/src/{constants.rs, execution.rs, vesting.rs, staking.rs}` | `crates/eleva-core/tests/{property_invariants.rs, security_invariants.rs, vesting_vaults_staking.rs}` | `cargo test -p eleva-core --test property_invariants`; `cargo test -p eleva-core --test security_invariants stateful_policy_overflow` |
| **T11** | Supply Inflation & Double-Spend | `crates/eleva-core/src/{execution.rs, state.rs, genesis.rs}`, `crates/eleva-storage/src/{redb_store.rs, snapshot.rs}` | `crates/eleva-core/tests/{security_invariants.rs, property_invariants.rs, vesting_vaults_staking.rs}`, `crates/eleva-storage/tests/{crash_recovery.rs, extended_persistence.rs}` | `cargo test -p eleva-core --test property_invariants prop_supply_conservation`; `cargo test -p eleva-core --test security_invariants self_transfer`; `cargo test -p eleva-storage` |
| **T12** | Private-Key Compromise, Side-Channel Leakage & Air-Gap Deception | `crates/eleva-crypto/src/{wallet.rs, signature.rs, side_channel.rs, signer.rs}`, `apps/wallet/src-tauri/src/vault.rs`, `crates/eleva-core/tests/offline_airgap.rs` | `crates/eleva-crypto/tests/{security_vectors.rs, side_channel_and_kat.rs}`, `crates/eleva-core/tests/offline_airgap.rs`, `apps/wallet/src-tauri/src/vault.rs` | `cargo test -p eleva-crypto --test security_vectors zero_secret_leakage`; `cargo test -p eleva-core --test offline_airgap`; `cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml`; `cargo run --release --bin eleva-bench -- --timing-audit` |
| **T13** | Dependency Supply-Chain Attacks | `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `apps/wallet/src-tauri/Cargo.lock`, `.github/workflows/` | `crates/eleva-crypto/tests/side_channel_and_kat.rs` (3-way independent crypto verification) | `cargo audit`; `cargo audit --file apps/wallet/src-tauri/Cargo.lock`; `cargo test -p eleva-crypto --test side_channel_and_kat` |

---

## 5. Reproducible Verification & Side-Channel Audit Commands

An independent auditor can reproduce Project Eleva's entire verification suite from a clean checkout in ~5 minutes.

### 5.1 Full Workspace Compilation, Strict Clippy & Test Suite

```bash
# 1. Zero-warning Clippy lint pass across all workspace crates & tests
cargo clippy --workspace --all-targets -- -D warnings

# 2. Full workspace test suite (crypto, core, storage, consensus, mempool, network, rpc, node)
cargo test --workspace

# 3. Desktop wallet Rust backend security tests (zero-secret IPC, AAD tamper, auto-lock)
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml
```

### 5.2 Cryptographic Differential Cross-Verification & Timing Side-Channel Audit

```bash
# 1. 3-way ML-DSA-87 (fips204 vs ml-dsa vs Hax/F* libcrux-ml-dsa),
#    2-way ML-KEM-1024 (fips203 vs ml-kem + implicit rejection),
#    subtle constant-time helpers, and Welch synthetic leak detector test
cargo test -p eleva-crypto --test side_channel_and_kat -- --nocapture

# 2. Release-mode Dudect Welch's t-test statistical timing harness (2,000 samples/class)
cargo run --release --bin eleva-bench -- --timing-audit
```

### 5.3 Property-Based Testing, Deterministic Fuzz Regressions & Continuous `cargo-fuzz`

```bash
# 1. Proptest invariants (monetary arithmetic, ECBE decoders, supply conservation, state roots)
cargo test -p eleva-core --test property_invariants

# 2. 6,400+ deterministic adversarial mutations across transactions, blocks, consensus, Bech32m
cargo test -p eleva-core --test fuzz_corpus_regression

# 3. Coverage-guided libFuzzer + AddressSanitizer (Linux / macOS / WSL2 with nightly Rust)
cargo +nightly fuzz run fuzz_tx_decode -- -max_total_time=60 -rss_limit_mb=2048
cargo +nightly fuzz run fuzz_block_decode -- -max_total_time=60 -rss_limit_mb=2048
cargo +nightly fuzz run fuzz_consensus_msg -- -max_total_time=60 -rss_limit_mb=2048
cargo +nightly fuzz run fuzz_address_bech32m -- -max_total_time=60 -rss_limit_mb=2048
```

### 5.4 Supply-Chain Vulnerability Audit

```bash
# Scan root workspace lockfile and desktop wallet lockfile against RustSec Advisory DB
cargo audit
cargo audit --file apps/wallet/src-tauri/Cargo.lock
```

---

## 6. Concrete Checklist Required Before Any Real-Money Mainnet

No mainnet genesis should be launched — and `Network::MainnetReserved` must remain locked — until **every** gate below is completed with publicly archived reports:

- [ ] **External Cryptography Audit**: Independent specialist review of `eleva-crypto` (`ML-DSA-87`, `SLH-DSA`, `ML-KEM-1024 + X25519` hybrid handshake, HKDF key schedule, Argon2id+AES-256-GCM keystores, `subtle` usage), including assessment of adopting formally verified production backends (`libcrux-ml-dsa` / `libcrux-ml-kem`) or FIPS 140-3 CMVP modules.
- [ ] **External Consensus, STF & Vault Audit**: Independent security audit of `eleva-consensus` (Tendermint BFT safety/liveness, `bft.wal` crash recovery, equivocation evidence & slashing), `eleva-core` (ECBE canonical parser, vesting, Hybrid Quantum Vaults, PoS epoch rotation), `eleva-storage`, and `eleva-network`.
- [ ] **Bare-Metal Side-Channel Lab Evaluation**: Physical oscilloscope electromagnetic (EM) and power analysis (TVLA / DPA / CPA) on reference validator CPUs and air-gapped hardware signers (not merely software Welch's t-tests on general-purpose OS hosts).
- [ ] **Adversarial Multi-Region WAN Chaos & Soak Testing**: Multi-week multi-continent testnet campaign validating Gossipsub peer scoring, ASN/subnet outbound diversity, Byzantine partition recovery, `redb` multi-gigabyte compaction & snapshot restore, and sustained high-load DoS resilience.
- [ ] **Reproducible Builds & OS Code-Signing Certificates**: Deterministic build verification, hardware-backed Windows Authenticode EV and macOS Developer ID / Notarization signing for `elevad`, `eleva-cli`, and the Tauri desktop wallet, plus signed SHA-384 manifests and SBOMs.
- [ ] **Independent Legal, Regulatory & Governance Review**: Jurisdictional compliance review, token distribution transparency, and formal security incident-response / bug-bounty program operational before attributing real monetary value to `ELV`.
