# Project Eleva (`ELV`) — Post-Quantum Layer 1 Blockchain

> **Experimental Research Software**: Project Eleva is an independent, open-source Layer 1 cryptocurrency built around **NIST FIPS 204 ML-DSA-87** post-quantum signatures and **SHA-384** hashing. It is for local and experimental testnet use only — **not production-ready**, **not independently audited**, and carries **no real-money value**.

## Core Specifications
- **Asset**: Eleva (`ELV`) — `100,000,000 ELV` max supply (`10^16` atomic units, 8 decimals, strict `u64`/`u128` checked integer accounting).
- **Signatures**: NIST FIPS 204 **ML-DSA-87** (`fips204`) with algorithm agility reserved for NIST FIPS 205 **SLH-DSA**.
- **Hashing**: NIST FIPS 180-4 **SHA-384** with domain-separated tagged hashing.
- **Addresses**: BIP-350 **Bech32m** (`delv1...` devnet / `telv1...` testnet / `elv1...` reserved) committing `version || alg_id || SHA-384(pubkey)[0..32]`.
- **Wallet Encryption**: BIP-39 24-word mnemonic -> HKDF-SHA384 -> deterministic ML-DSA-87 keys stored locally with **Argon2id** + **AES-256-GCM** and `zeroize` memory wiping.
- **Storage**: Crash-safe ACID MVCC **`redb`** behind the `LedgerStore` trait with cold-restart state-root & supply-conservation verification.

## Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — System architecture, crate boundaries, and design decisions
- [PROTOCOL.md](PROTOCOL.md) — Canonical binary encoding (ECBE), cryptography, STF, and consensus specification
- [THREAT_MODEL.md](THREAT_MODEL.md) — 13-category security threat model (Implemented vs. Proposed controls)
- [SECURITY.md](SECURITY.md) — Security posture, cryptographic inventory, and key-hygiene rules
- [PROGRESS.md](PROGRESS.md) — Living milestone status, test verification, and real measured benchmarks

## Quick Start (M0–M6)
```bash
# Run full Rust workspace test suite (75 tests), optional SLH-DSA agility tests (3 tests), & Tauri wallet backend tests (8 tests)
cargo test --workspace
cargo test --release -p eleva-crypto --features slh-dsa --test slh_dsa_agility
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml

# Run the M2 end-to-end demonstration (2 PQ wallets, transfer, verify, reject forged tx, node restart persistence)
cargo run --release --bin eleva-cli -- demo-m2

# Run the full 8-metric release benchmark suite (ML-DSA-87, 4-node libp2p propagation, TPS, CPU/RSS, redb storage growth)
cargo run --release --bin eleva-bench

# Start a persistent single-node devnet daemon with REST, JSON-RPC 2.0, WebSocket & testnet faucet on 127.0.0.1:8545
cargo run --release --bin elevad -- devnet

# Start the reproducible 4-node Tendermint BFT experimental testnet (Docker Compose, RPCs on 8545-8548)
docker compose -f docker/docker-compose.yml up --build

# Launch the dark-themed Next.js live Block Explorer (connects to http://127.0.0.1:8545)
cd apps/explorer && npm install && npm run dev

# Launch the Tauri v2 Post-Quantum Desktop Wallet
cd apps/wallet && npm install && npm run tauri dev
```
