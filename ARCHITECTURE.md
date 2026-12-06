# Project Eleva (`ELV`) — System Architecture

> **Status**: Experimental Research Layer 1 Blockchain (Active Development: Milestones M0–M2).
> **Notice**: Project Eleva is open-source research software for local and experimental testnet use only. It is **not** production-ready, has **not** undergone an external third-party security audit, and must **never** be represented as "unhackable" or "NSA-proof".

---

## 1. Design Philosophy & Core Principles

Project Eleva is an independent Layer 1 blockchain built around **post-quantum cryptographic security from genesis**, written in memory-safe Rust:

1. **Post-Quantum by Design**: Transaction signatures and validator consensus signatures use **ML-DSA-87** (NIST FIPS 204, Security Category 5). Internal block, transaction and state digests use full 384-bit **SHA-384** (NIST FIPS 180-4, about 192-bit preimage resistance under Grover's algorithm); addresses use SHA-384 truncated to 256 bits (about 128-bit under Grover). Local wallet keystores use **Argon2id** + **AES-256-GCM** (128-bit post-quantum symmetric strength).
2. **Cryptographic Agility**: Every address, transaction, and block header carries explicit version and algorithm identifiers (`SignatureAlgorithm`). `0x01` is bound to `ML-DSA-87`; `0x02`/`0x03` are reserved for **SLH-DSA** (NIST FIPS 205, stateless hash-based signatures) as a lattice-independent secondary scheme.
3. **Zero Hidden Privileges & No Arbitrary Minting**: There are no admin keys, freeze authorities, pause switches, or minting opcodes in the state transition function. Total supply is capped at `100,000,000 ELV` (`10^16` atomic units) with strict integer accounting (`u64` / `u128` checked math only — zero floating point) and a conservation invariant verified on every block and node boot.
4. **Correctness & Verifiability Over Raw Throughput**: ML-DSA-87 public keys (`2,592 B`) and signatures (`4,627 B`) make each signed transaction ~`7.4 KB` (~70x larger than classical Ed25519). Project Eleva explicitly designs block limits, fee floors, mempool caps, and verification pipelines around realistic post-quantum byte sizes rather than sacrificing security for headline TPS numbers.
5. **No Custom Cryptography**: Every cryptographic primitive comes from finalized public standards (NIST FIPS 204, FIPS 180-4, SP 800-38D, RFC 5869, RFC 9106, BIP-39, BIP-350) implemented by established Rust libraries.

---

## 2. Workspace & Crate Architecture

```text
eleva-crypto/
├── Cargo.toml                 # Workspace root with pinned dependency versions
├── Cargo.lock                 # Pinned dependency lockfile
├── rust-toolchain.toml        # Pinned Rust compiler channel/version
├── ARCHITECTURE.md            # This document
├── PROTOCOL.md                # Canonical encoding, hashing, signing, STF & consensus spec
├── SECURITY.md                # Security controls matrix (Implemented vs Proposed) & key hygiene
├── THREAT_MODEL.md            # 13-category formal threat model & mitigations
├── PROGRESS.md                # Living milestone log with actual test & benchmark measurements
├── crates/
│   ├── eleva-crypto/          # [M1] ML-DSA-87 (FIPS 204), SHA-384, HKDF, Bech32m, Argon2id+AES-256-GCM
│   ├── eleva-core/            # [M1-M2] Atomic units, ECBE canonical codec, Tx, Block, Merkle, StateRoot, Genesis, STF
│   ├── eleva-storage/         # [M2-M3] LedgerStore trait, ACID redb backend, startup integrity audit
│   ├── eleva-consensus/       # [M2] Single-node deterministic engine -> [M4] Tendermint BFT
│   ├── eleva-mempool/         # [M3] Signature-verified tx pool, nonce queues, fee policy, DoS caps
│   ├── eleva-rpc/             # [M3] Axum JSON-RPC 2.0 / REST / WebSocket API + testnet faucet
│   ├── eleva-network/         # [M4] libp2p QUIC/TCP, Gossipsub, sync protocol, peer scoring
│   ├── eleva-node/            # [M2-M4] Full node runtime & `elevad` binary
│   └── eleva-cli/             # [M1-M2] Wallet CLI, tx signer/verifier & end-to-end demo runner
├── apps/
│   ├── wallet/                # [M5] Tauri v2 desktop wallet (Rust keystore backend + React/TS dark UI)
│   └── explorer/              # [M5] Next.js + TypeScript dark block explorer (live RPC data only)
├── benches/                   # [M6] Criterion micro-benchmarks & system telemetry
├── fuzz/                      # [M6] Structured fuzz targets for decoders & validators
└── docker/                    # [M4] Multi-stage Dockerfile & 4-node testnet compose
```

### Module Dependency Direction

Strict acyclic dependency layering prevents circular imports and isolates cryptographic and consensus logic from I/O:

- `eleva-crypto` depends **only** on pure cryptographic primitives (`fips204`, `sha2`, `hkdf`, `argon2`, `aes-gcm`, `bech32`, `bip39`, `zeroize`, `rand_core`). Zero networking, zero filesystem database, zero async runtime.
- `eleva-core` depends on `eleva-crypto`. Pure, deterministic state machine — identical inputs always produce byte-for-byte identical state roots, block hashes, and validation results across platforms.
- `eleva-storage` depends on `eleva-core` and `redb`. Exposes an abstract `LedgerStore` trait so alternative backends (e.g., `RocksDB` on Linux servers) remain pluggable without changing consensus or node code.
- `eleva-consensus` depends on `eleva-core` and `eleva-storage`.
- `eleva-node` composes storage, consensus, mempool (M3), RPC (M3), and P2P networking (M4).
- `apps/wallet` (M5) links `eleva-crypto` and `eleva-core` directly inside the Tauri Rust process so private keys and the master seed never cross into WebView JavaScript memory. The 24-word recovery phrase is the exception: it is shown in the WebView once at creation and typed into it on recovery.

---

## 3. Architectural Decisions & Tradeoffs

### 3.1 Primary Signature Crate: `fips204` (`0.5.0`) + Differential Testing with `ml-dsa` (`0.1.2`)
- **Decision**: Use pure-Rust `fips204` (`ml_dsa_87`) behind an agility interface in `eleva-crypto`, and cross-validate key generation, signing, and verification against RustCrypto's independent `ml-dsa` crate in test suites plus NIST ACVP test vectors.
- **Why not `pqcrypto-dilithium`**: Legacy `pqcrypto-dilithium` targets NIST Round 3 Dilithium drafts via C FFI (`liboqs`) rather than finalized FIPS 204 with domain-separation context strings (`ctx`).
- **Audit Caveat & Upgrade Path**: Neither `fips204` nor RustCrypto `ml-dsa` has completed a formal FIPS 140-3 CMVP lab audit. Because `eleva-crypto` encapsulates the concrete backend, switching to formally verified `libcrux-ml-dsa` (Hax/F*) or an audited provider requires zero protocol changes.

### 3.2 Embedded Persistent Storage: `redb` Behind `LedgerStore` Trait
- **Decision**: Implement `LedgerStore` with **`redb`** (pure Rust, copy-on-write ACID MVCC B-tree) as the primary embedded database.
- **Rationale vs. RocksDB**: `rust-rocksdb` requires a C++ toolchain, CMake, LLVM/Clang (`bindgen`), and native compression libraries on Windows, and exposes a large C++ FFI memory-safety attack surface. `redb` compiles cleanly in pure Rust on Windows, Linux, and macOS, guarantees crash-safe single-transaction atomic commits across multiple tables (`blocks`, `block_hashes`, `tx_index`, `account_txs`, `accounts`, `chain_meta`), and requires zero unsafe FFI.
- **Startup Integrity Verification**: On every node boot (including post-crash recovery), `eleva-storage` verifies: (1) genesis hash matches configuration, (2) tip block exists and matches `chain_meta`, (3) recomputed deterministic `state_root` over all persisted accounts matches `tip.header.state_root`, and (4) global supply conservation invariant holds exactly.

### 3.3 Consensus Evolution: Single-Node (M2–M3) -> Tendermint BFT (M4) -> Permissionless PoS (Proposed)
- **M2–M3 (Implemented in M2)**: Deterministic single-node block producer signed with a local validator ML-DSA-87 key. Explicitly labeled `SingleNode` development/testing mode; provides **no** Byzantine fault tolerance.
- **M4 (Planned)**: Faithful implementation of **Tendermint BFT** (Buchman, Kwon, Milosevic, *The latest gossip on BFT consensus*, arXiv:1807.04938):
  - Formally proven **Safety** under $< \frac{1}{3}$ Byzantine voting power and **Liveness** under partial synchrony after GST.
  - Three-step round protocol (`Propose` -> `Prevote` -> `Precommit`) with locking/unlocking rules and deterministic single-slot finality.
  - Validator Quorum Certificates consist of explicit **ML-DSA-87** signatures (avoiding BLS12-381 aggregation, which relies on pairing-based discrete-log assumptions broken by Shor's algorithm).
  - Experimental testnet uses $n = 4$ genesis validators ($f = 1$ fault tolerance) deployed via Docker Compose.
- **Long-Term Permissionless Roadmap (Proposed)**: Bonded Proof-of-Stake validator set rotation at epoch boundaries, deterministic equivocation slashing (double-sign evidence already represented in consensus types), and unbonding periods to transition from genesis testnet validators to a permissionless network.

### 3.4 P2P Transport Layer & Non-Post-Quantum Dependency Disclosure (M4)
- **Planned Stack**: `rust-libp2p` (`>= 0.57`, with `libp2p-quic >= 0.13.1` patching `CVE-2026-61544`), Gossipsub for transaction/block/vote dissemination, Kademlia/mDNS for discovery, and Request-Response for state/block catch-up sync.
- **Explicit Non-PQ Transport Dependencies**:
  1. `libp2p-identity` derives `PeerId` from classical **Ed25519** keys (vulnerable to a future CRQC impersonating a `PeerId` at the transport layer).
  2. `libp2p-noise` uses classical **X25519** Diffie-Hellman (vulnerable to harvest-now-decrypt-later confidentiality attacks if TCP+Noise is used).
- **Defense-in-Depth Mitigations**:
  1. Prefer **QUIC (`libp2p-quic`)** over TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`) where provided by the `rustls` crypto provider.
  2. **Zero Trust in Transport Authentication**: The blockchain ledger and consensus engine **never** trust a libp2p `PeerId` for authorization. Every transaction, block header, and Tendermint vote carries its own **ML-DSA-87** signature verified independently against on-chain public keys / addresses.
  3. **Migration Path**: Adopt upstream `libp2p-identity` ML-DSA support and hybrid PQ-Noise (`clatter` / upstream libp2p PQ-Noise) once standardized.
  4. **Hybrid PQ tunnel (experimental, sessions only)**: `elevad testnet` establishes `ML-KEM-1024 + X25519 + ML-DSA-87` sessions with its peers over `/eleva/v1/pq/1.0.0`, but gossip, consensus and block sync are not routed through them, so the harvest-now-decrypt-later exposure above still applies to all protocol traffic.

---

## 4. Data Flow Overview

### Transaction Lifecycle
1. **Wallet Creation**: 256-bit OS CSPRNG entropy -> BIP-39 24-word mnemonic -> HKDF-SHA384 domain-separated derivation per account index -> 32-byte FIPS 204 seed $\xi$ -> deterministic ML-DSA-87 keypair -> Bech32m address -> encrypted local keystore (`Argon2id` + `AES-256-GCM`).
2. **Transaction Construction & Signing**: Canonical ECBE serialization of unsigned fields -> ML-DSA-87 sign using FIPS 204 context `ELEVA-TX-v1:<chain_id_le>`.
3. **Validation & Execution**: Strict ECBE decode -> size & fee bounds -> `chain_id` check -> `derive_address(sig_alg, pubkey) == sender` -> ML-DSA-87 verification -> nonce equality check -> checked balance deduction -> recipient & proposer fee credits -> deterministic `state_root` recomputation -> global supply conservation check.
4. **Atomic Persistence**: Single `redb` ACID commit persists block, header index, tx index, account history, updated account states, and chain metadata atomically.
