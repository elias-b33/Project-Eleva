# Project Eleva (`ELV`) — Threat Model

**Document Scope**: Comprehensive security threat analysis for Project Eleva covering all 13 required threat classes, trust boundaries, adversary models, and an honest distinction between **[IMPLEMENTED]** controls and **[PROPOSED / PLANNED]** controls.

---

## 1. Adversary Model & Trust Boundaries

We analyze five adversary classes:
1. **Quantum Adversary (CRQC)**: Possesses a future Cryptographically Relevant Quantum Computer capable of running Shor's algorithm (breaking RSA, ECDSA, Ed25519, X25519, BLS pairings) and Grover's algorithm (quadratic speedup on unstructured search / hash preimages).
2. **Byzantine Consensus Adversary**: Controls up to $f < n/3$ validators (in M4 BFT) or attempts equivocation, censorship, or invalid block injection.
3. **Network Adversary**: Controls a subset of P2P peers, can delay/reorder/drop/replay packets, launch Sybil or Eclipse attacks, or flood nodes with malformed data.
4. **Local / Host Adversary**: Attempts to read disk keystores, inspect log files, dump process memory after use, or supply corrupted database files.
5. **Supply-Chain Adversary**: Attempts to inject backdoors via compromised third-party crates, unpinned dependencies, or malicious build artifacts.

**Trust Boundaries**:
- **TB-1 (Wallet Keystore Boundary)**: Private keys live strictly inside encrypted local storage and Rust memory (`Zeroizing`); never transmitted over RPC/P2P or exposed to WebView JS.
- **TB-2 (Node Untrusted Input Boundary)**: All P2P messages, RPC inputs, and deserialized transactions/blocks are untrusted until ECBE decoding, bounds checks, and ML-DSA-87 verification succeed.
- **TB-3 (Persistence Boundary)**: Disk files (`redb`) may be interrupted mid-write by crash/power loss or tampered with offline; startup audits re-verify state roots and invariants.

---

## 2. Threat Matrix (All 13 Required Categories)

### T1. Quantum Attacks Against Traditional Public-Key Cryptography
- **Threat**: Shor's algorithm breaks secp256k1/Ed25519 signatures (allowing theft of funds from any exposed public key and forgery of validator signatures) and X25519/ECDH transport handshakes; Grover's algorithm halves symmetric and hash preimage security bits.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: All wallet keys, transaction signatures, and block proposer signatures use **ML-DSA-87 (NIST FIPS 204, Security Category 5)** — no ECDSA/Ed25519 anywhere in the ledger or consensus state machine.
  - **[IMPLEMENTED — M1/M2]**: All ledger hashes use **SHA-384** (192-bit Grover preimage strength); wallet encryption uses **AES-256-GCM** (128-bit Grover strength); address format embeds `alg_id` for cryptographic agility to **SLH-DSA (FIPS 205)** if lattice assumptions weaken.
  - **[IMPLEMENTED — M4 / PQ Tunnel]**: `libp2p 0.57.1` (with `libp2p-quic 0.14.0` patching CVE-2026-61544) dual TCP+Noise & QUIC transport augmented with Eleva's mutually authenticated **Hybrid Post-Quantum P2P Tunnel (`/eleva/v1/pq/1.0.0`)** combining **NIST FIPS 203 `ML-KEM-1024`** (2-way differentially verified against RustCrypto `ml-kem 0.3.4`) + ephemeral **`X25519`** + **`ML-DSA-87`** full-transcript signatures + **`HKDF-SHA384`** + **`AES-256-GCM`** with strict monotonic anti-replay sequencing. Outer TCP/QUIC headers and `libp2p` peer framing remain classical until upstream `libp2p` adopts native PQ handshakes.
  - **[IMPLEMENTED — M6 / Hardening]**: NIST FIPS 205 **SLH-DSA** (`SLH-DSA-SHA2-256s` & `SLH-DSA-SHAKE-256s` via `fips205 0.5.0`, active by default) powering native **Hybrid Quantum Vaults** (`ML-DSA-87 + SLH-DSA` dual-signature + timelock) independent of module-lattice assumptions; **3-way ML-DSA-87 differential verification** (`fips204` vs `ml-dsa` vs Cryspen Hax/F*-extracted `libcrux-ml-dsa`), `subtle` constant-time helpers, Dudect Welch's t-test timing harness (`eleva-bench --timing-audit`), `proptest` monetary/codec invariants, 6,400+ structured fuzz mutations + 4 `cargo-fuzz` harnesses under `fuzz/`, and auditor dossier `docs/AUDIT_PACKAGE.md`.
  - **[PROPOSED / PLANNED — Future]**: Upstream native `libp2p-identity` ML-DSA & hybrid PQ-Noise outer transport adoption once standardized; external third-party cryptographic, consensus, and bare-metal EM/power hardware side-channel audits.
- **Residual Risk**: Outer TCP/QUIC metadata & peer connection graph remain observable over classical `libp2p` framing; software Welch's t-tests do not replace bare-metal oscilloscope side-channel lab certification; theoretical future break in Module-LWE (mitigated for vault funds by hash-based SLH-DSA).

### T2. Signature Forgery & Algorithm Substitution
- **Threat**: Attacker crafts a valid-looking transaction or block without possessing the private key, mutates signed fields, substitutes a weaker algorithm ID, or exploits malleable encodings.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: Strict ECBE canonical binary encoding with trailing-byte rejection; `Address` commits `SHA-384("ELEVA-v1:ADDR\0" || version || alg_id || pubkey)` so an attacker cannot swap `alg_id` or substitute another public key; FIPS 204 `ctx` domain separation (`ELEVA-TX-v1:<chain_id>`, `ELEVA-BLK-v1:<chain_id>`); differential testing between `fips204` and RustCrypto `ml-dsa` + NIST ACVP vectors.
  - **[PROPOSED / PLANNED — M6]**: Independent third-party cryptographic audit and optional swap to Hax/F*-verified `libcrux-ml-dsa`.
- **Residual Risk**: Pure-Rust `fips204` has not received a formal FIPS 140-3 CMVP audit.

### T3. Malicious Validators
- **Threat**: A block proposer or validator produces invalid state transitions, omits valid fees, signs conflicting blocks at the same height (equivocation), or attempts to steal funds.
- **Controls**:
  - **[IMPLEMENTED — M2]**: Every full node independently re-executes all transactions, verifies all ML-DSA-87 signatures, checks `tx_merkle_root`, `state_root`, and supply conservation before committing any block. A malicious proposer cannot fabricate balances or forge user transactions.
  - **[IMPLEMENTED — M4 / Hardening]**: Tendermint BFT requires $\ge \frac{2}{3}n + 1$ distinct ML-DSA-87 Precommit signatures for finality (persisted durably in `redb` `BLOCK_QCS`), tolerating up to $f < n/3$ Byzantine validators; equivocation detector captures and verifies cryptographic `EquivocationEvidence` bridged directly into on-chain PoS **20% slashing + permanent jailing** (`verify_and_slash_equivocation`) and dynamic epoch validator rotation (`--epoch-length`).
  - **[PROPOSED — Future]**: Wire-level on-chain transaction submission for live PoS delegation/slashing from external clients.
- **Residual Risk**: In M2/M3 single-node mode there is no BFT quorum (explicitly documented as dev/single-node mode); if $\ge 1/3$ validators collude in M4, liveness halts, and if $\ge 2/3$ collude, safety can be violated.

### T4. Sybil Attacks
- **Threat**: Attacker spins up thousands of cheap virtual nodes to dominate peer tables, flood gossip, or influence consensus.
- **Controls**:
  - **[IMPLEMENTED — M2]**: Consensus participation is **not** determined by IP count or libp2p peer count.
  - **[IMPLEMENTED — M4 / Hardening]**: Tendermint BFT voting power is bound strictly to registered validator ML-DSA-87 keys (genesis validator set or dynamic on-chain PoS stake rotation via `--epoch-length`). Automatic **strike-based peer banning** (`allow_block_list::Behaviour<BlockedPeers>`) disconnects and blocks peers spamming malformed gossip or invalid ML-DSA-87 signatures.
  - **[PROPOSED / PLANNED — Future]**: Per-subnet connection quotas and full Gossipsub peer-score tuning across WAN deployments.
- **Residual Risk**: Unpermissioned gossip peers can still consume bandwidth until rate-limited or disconnected.

### T5. Network Partitioning
- **Threat**: Network splits into isolated subsets of nodes, risking diverging chains (safety failure) or permanent stalls.
- **Controls**:
  - **[IMPLEMENTED — M2]**: Deterministic state machine guarantees identical chain tip when synchronized over the same block sequence.
  - **[IMPLEMENTED — M4]**: Tendermint BFT favors **Safety over Liveness** under partitions: verified via 2-vs-2 partition test proving neither side finalizes a conflicting block, and upon healing all nodes converge on an identical ML-DSA-87 Quorum Certificate and catch up via `/eleva/v1/sync/1.0.0`.
- **Residual Risk**: Prolonged partitions where no partition holds $> 2/3$ voting power halt block production until healed (fundamental FLP/CAP property of BFT).

### T6. Eclipse Attacks
- **Threat**: Attacker surrounds a target node with malicious peers to hide the canonical chain or feed stale state.
- **Controls**:
  - **[IMPLEMENTED — Hardening]**: **Kademlia DHT** peer discovery (`libp2p-kad` on `/eleva/v1/kad/1.0.0`), automatic peer banning on malformed/forged payloads, and mandatory ML-DSA-87 Quorum Certificate verification on synced blocks (so eclipsed peers cannot fabricate finalized blocks without $> 2/3$ validator keys).
  - **[PROPOSED / PLANNED — Future]**: Strict ASN/subnet outbound diversity quotas and multi-region seed bootnode infrastructure.
- **Residual Risk**: An eclipsed node cannot forge finality, but can be starved of new blocks (liveness/freshness attack) unless connected to at least one honest peer.

### T7. Transaction Replay
- **Threat**: Valid signed transaction is re-submitted on the same chain (draining account repeatedly), re-submitted on another Eleva network (devnet -> testnet), or reinterpreted as a block/vote signature.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**:
    1. Strict per-account sequential `nonce` (`tx.nonce == account.nonce`, incremented atomically on execution).
    2. Explicit 64-bit `chain_id` checked in validation AND cryptographically bound into the FIPS 204 ML-DSA-87 context string `ELEVA-TX-v1:<chain_id_le>`.
    3. Distinct domain separation tags (`ELEVA-TX-v1:`, `ELEVA-BLK-v1:`, `ELEVA-VOTE-v1:`).

### T8. Consensus Manipulation
- **Threat**: Double-finalization, lock-violation, timestamp manipulation, or long-range history rewrite.
- **Controls**:
  - **[IMPLEMENTED — M2]**: Monotonic block heights, parent hash chaining via SHA-384, monotonic timestamps, and strict proposer signature verification.
  - **[IMPLEMENTED — M4 / Hardening]**: Standard Tendermint BFT locking/polka rules (arXiv:1807.04938), fsynced SHA-384-authenticated **`bft.wal`** crash-safe anti-double-sign log preventing accidental self-equivocation across node restarts (fail-closed on corruption/truncation), durable `BLOCK_QCS` persistence, and configurable PoS unbonding periods.
  - **[PROPOSED — Future]**: Weak-subjectivity checkpoints for long-range PoS protection.

### T9. Denial of Service (DoS)
- **Threat**: Because ML-DSA-87 transactions are ~7.4 KB and signature verification is heavier than Ed25519, attackers may flood invalid signatures, send huge length prefixes to trigger OOM, bloat blocks, or spam zero-fee transactions.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: Pre-allocation length bounds in ECBE decoder (`MAX_TX_BYTES = 16 KiB`, `MAX_MEMO_BYTES = 128 B`, `MAX_BLOCK_BYTES = 2 MiB`, `MAX_BLOCK_TXS = 256`); cheap structural/address/fee/nonce checks execute **before** expensive ML-DSA-87 signature verification; mandatory configurable `min_tx_fee`.
  - **[IMPLEMENTED — M3]**: Mempool hard byte (`32 MiB`) and count (`4,096`) caps, per-sender queued tx cap (`32`), cumulative queued balance checks, >=10% Replace-By-Fee anti-spam threshold, lowest-fee tail eviction, Axum 64 KiB HTTP body-size cap, sliding-window write rate limiter, and per-address testnet faucet cooldown.
  - **[IMPLEMENTED — Hardening]**: P2P message size caps + automatic **strike-based peer banning** (`max_peer_strikes = 3`) in `eleva-network` & `elevad` when peers flood invalid ML-DSA-87 gossip transactions or consensus frames.
  - **[PROPOSED / PLANNED — Future]**: Full Gossipsub explicit peer-scoring calibration under live WAN load.

### T10. Integer Overflow & Underflow
- **Threat**: Wrapping arithmetic on balances, `amount + fee`, `nonce + 1`, or supply totals causes negative balances, free money, or nonce wraparound.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: Zero floating-point types in accounting; every arithmetic operation uses `checked_add` / `checked_sub` / `checked_mul` (and `u128` for aggregate sums); `overflow-checks = true` enabled even in release profiles; property-based testing (`proptest`, M6) targeting boundary values (`0`, `1`, `u64::MAX`, `MAX_SUPPLY_ATOMIC`).

### T11. Supply Inflation & Double-Spend Vulnerabilities
- **Threat**: Bugs in fee distribution, self-transfers (`sender == recipient`), failed mid-block transactions leaving partial state mutated, or hidden mint paths inflate supply beyond `100,000,000 ELV`.
- **Controls**:
  - **[IMPLEMENTED — M2]**:
    1. No minting operation exists anywhere in the STF.
    2. Self-transfers explicitly tested and handled cleanly (debit `amount + fee`, credit `amount`, net decrease = `fee` paid to proposer — zero inflation).
    3. Staged transactional state execution: a failing transaction or block rolls back cleanly with zero partial mutation.
    4. Global conservation invariant (`sum_balances + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC`) asserted on **every** block commit and **every** node restart.

### T12. Private-Key Compromise
- **Threat**: Private keys leaked via logs, panic backtraces, unencrypted disk storage, weak password encryption, lingering heap memory, or WebView XSS in the desktop wallet.
- **Controls**:
  - **[IMPLEMENTED — M1]**:
    1. Secret keys (`4,896 B`) and seeds (`32 B`) wrapped in `Zeroizing` buffers wiped on drop.
    2. Custom `Debug` implementations strictly redact all secret fields (`"<REDACTED>"`); unit tests assert secret bytes never appear in formatted output.
    3. Keystore encrypted at rest using **Argon2id** (`64 MiB`, `t=3`, `p=1`) + **AES-256-GCM** with fresh OS CSPRNG salt and 96-bit nonce.
  - **[IMPLEMENTED — M5 / Air-Gap Hardening]**: Tauri v2 desktop wallet (`apps/wallet/`) performs all BIP-39 generation, HKDF-SHA384 derivation, Argon2id+AES-256-GCM vault decryption, and ML-DSA-87 signing exclusively inside the Rust backend (`Zeroizing` memory wiped on lock); private keys never cross IPC to the frontend UI, verified by automated secret-leakage tests (**12/12** passing), a mandatory confirmation modal displays exact recipient, amount, fee, nonce, `chain_id`, and `ML-DSA-87` badge before signing, a **Rust-enforced idle auto-lock timer** (30–3600s, never disableable) automatically wipes keys after inactivity, AND a full **Air-Gapped Cold-Signing Protocol** (`WatchOnlyAccount`, `UnsignedSigningPackage` with anti-deception ECBE-vs-display verification + `XXXX-XXXX` visual SAS fingerprint, `SignedBroadcastPackage`, and 2-device `ML-DSA-87 + SLH-DSA` Hybrid Vault co-signing via `ExternalSigner`) enables signing on a completely offline machine (`eleva-cli airgap-*` & Tauri Desktop Wallet **Air-Gap Signer** tab).
- **Residual Risk**: A compromised online host can still attempt display deception if the user ignores the offline SAS fingerprint; compromised offline host hardware/firmware requires dedicated secure-element hardware wallets (future `ExternalSigner` APDU driver once hardware vendors ship FIPS 204/205 firmware).

### T13. Dependency Supply-Chain Attacks
- **Threat**: Compromised crates.io or npm package introduces key exfiltration or subtle cryptographic weakening.
- **Controls**:
  - **[IMPLEMENTED — M0/M1]**: Minimal, well-known crate set; exact pinned versions in `Cargo.toml` + committed `Cargo.lock` and `rust-toolchain.toml`; avoiding unnecessary C/C++ native build scripts (`redb` + pure-Rust `fips204` instead of C++ RocksDB / `liboqs`); differential verification across two independent FIPS 204 crates (`fips204` vs `ml-dsa`).
  - **[IMPLEMENTED — CI / Hardening]**: Automated GitHub Actions CI + **`cargo-audit`** RustSec vulnerability scanning on both root `Cargo.lock` and `apps/wallet/src-tauri/Cargo.lock` (0 known vulnerabilities across 500+ transitive packages), plus `npm ci` with committed lockfiles for `apps/explorer` and `apps/wallet`.
