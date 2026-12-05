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
- **TB-1 (Wallet Keystore Boundary)**: Private keys and the HD master seed live only inside encrypted local storage and Rust memory (`Zeroizing`); they are never transmitted over RPC/P2P and no IPC command returns them to WebView JS. **Exception:** the 24-word recovery phrase does pass through the WebView: once when `create_wallet` returns it for the user to write down, and whenever the user types it into the recovery form. Script running in the WebView at those moments (e.g. via XSS or a malicious dependency) can read it. The phrase is not copied to the clipboard and is not persisted by the UI.
- **TB-2 (Node Untrusted Input Boundary)**: All P2P messages, RPC inputs, and deserialized transactions/blocks are untrusted until ECBE decoding, bounds checks, and ML-DSA-87 verification succeed.
- **TB-3 (Persistence Boundary)**: Disk files (`redb`) may be interrupted mid-write by crash/power loss or tampered with offline; startup audits re-verify state roots and invariants.

---

## 2. Threat Matrix (All 13 Required Categories)

### T1. Quantum Attacks Against Traditional Public-Key Cryptography
- **Threat**: Shor's algorithm breaks secp256k1/Ed25519 signatures (allowing theft of funds from any exposed public key and forgery of validator signatures) and X25519/ECDH transport handshakes; Grover's algorithm halves symmetric and hash preimage security bits.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: All wallet keys, transaction signatures, and block proposer signatures use **ML-DSA-87 (NIST FIPS 204, Security Category 5)** — no ECDSA/Ed25519 anywhere in the ledger or consensus state machine.
  - **[IMPLEMENTED — M1/M2]**: Block, transaction and state hashes use full 384-bit **SHA-384** (about 192-bit Grover preimage strength); addresses use SHA-384 truncated to 256 bits (about 128-bit Grover preimage strength); wallet encryption uses **AES-256-GCM** (128-bit Grover strength); address format embeds `alg_id` for cryptographic agility to **SLH-DSA (FIPS 205)** if lattice assumptions weaken.
  - **[IMPLEMENTED — M4]**: `libp2p 0.57.1` (with `libp2p-quic 0.14.0` patching CVE-2026-61544) dual TCP+Noise & QUIC transport explicitly documented as untrusted for ledger authenticity; every gossiped transaction, BFT proposal, vote, and synced block Quorum Certificate is independently verified with **ML-DSA-87**.
  - **[IMPLEMENTED — M6]**: NIST FIPS 205 **SLH-DSA** (`SLH-DSA-SHA2-256s` & `SLH-DSA-SHAKE-256s` via `fips205 0.5.0`, `slh-dsa` feature on by default) addresses and signatures. SLH-DSA-signed transactions are **not** accepted yet: a 29,792 B signature exceeds `MAX_TX_BYTES` (16 KiB), and a per-algorithm size limit is being added; `proptest` monetary/codec invariants and 6,400+ structured fuzz mutations + 4 `cargo-fuzz` harnesses under `fuzz/`.
  - **[PROPOSED / PLANNED — Future]**: Upstream `libp2p-identity` ML-DSA & hybrid PQ-Noise adoption once standardized; external third-party cryptographic and consensus audits.
- **Residual Risk**: Harvest-now-decrypt-later against P2P metadata if TCP+Noise is used; theoretical future cryptanalytic break in Module-LWE/ML-DSA (mitigated by algorithm agility toward hash-based SLH-DSA).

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
  - **[IMPLEMENTED — M4]**: Tendermint BFT requires $\ge \frac{2}{3}n + 1$ distinct ML-DSA-87 Precommit signatures for finality, tolerating up to $f < n/3$ Byzantine validators; equivocation detector captures and verifies cryptographic `EquivocationEvidence` (verified by adversarial 4-node tests).
  - **[PROPOSED — Post-M4]**: On-chain bonded Proof-of-Stake slashing of equivocating validators.
- **Residual Risk**: In M2/M3 single-node mode there is no BFT quorum (explicitly documented as dev/single-node mode); if $\ge 1/3$ validators collude in M4, liveness halts, and if $\ge 2/3$ collude, safety can be violated.

### T4. Sybil Attacks
- **Threat**: Attacker spins up thousands of cheap virtual nodes to dominate peer tables, flood gossip, or influence consensus.
- **Controls**:
  - **[IMPLEMENTED — M2]**: Consensus participation is **not** determined by IP count or libp2p peer count.
  - **[PROPOSED / PLANNED — M4]**: Tendermint BFT voting power is bound strictly to registered validator ML-DSA-87 keys (genesis validator set in M4 testnet; bonded stake weight in proposed PoS). Libp2p connection limits per IP/subnet and Gossipsub peer scoring limit Sybil flooding.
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
  - **[PROPOSED / PLANNED — M4]**: Diverse outbound peer selection across distinct subnets/bootnodes, reserved outbound slots vs inbound slots, Kademlia bucket diversity, and mandatory ML-DSA-87 Quorum Certificate verification on synced blocks (so eclipsed peers cannot fabricate finalized blocks without $> 2/3$ validator keys).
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
  - **[PROPOSED / PLANNED — M4]**: Standard Tendermint BFT locking/polka rules (arXiv:1807.04938), bounded block timestamp skew, and persisted consensus WAL (`height`/`round`/`step`/signed votes) preventing accidental self-equivocation across node restarts.
  - **[PROPOSED — Post-M4]**: Weak-subjectivity checkpoints & unbonding periods for long-range PoS protection.

### T9. Denial of Service (DoS)
- **Threat**: Because ML-DSA-87 transactions are ~7.4 KB and signature verification is heavier than Ed25519, attackers may flood invalid signatures, send huge length prefixes to trigger OOM, bloat blocks, or spam zero-fee transactions.
- **Controls**:
  - **[IMPLEMENTED — M1/M2]**: Pre-allocation length bounds in ECBE decoder (`MAX_TX_BYTES = 16 KiB`, `MAX_MEMO_BYTES = 128 B`, `MAX_BLOCK_BYTES = 2 MiB`, `MAX_BLOCK_TXS = 256`); cheap structural/address/fee/nonce checks execute **before** expensive ML-DSA-87 signature verification; mandatory configurable `min_tx_fee`.
  - **[IMPLEMENTED — M3]**: Mempool hard byte (`32 MiB`) and count (`4,096`) caps, per-sender queued tx cap (`32`), cumulative queued balance checks, >=10% Replace-By-Fee anti-spam threshold, lowest-fee tail eviction, Axum 64 KiB HTTP body-size cap.
  - **[IMPLEMENTED — Dec 2026 review]**: RPC per-client token buckets (per IP, IPv6 per /64; `X-Forwarded-For` honoured only from `ELEVA_RPC_TRUSTED_PROXIES`) for all requests, tx submission and the faucet, charged only after cheap decoding/address validation; faucet per-address and per-client cooldowns plus a global daily cap; bounded client maps; cached status, paginated account/recent-tx reads, 15 s request timeout and 64-worker cap (HTTP 503 when saturated), WebSocket caps (256 total, 8 per client).
  - **[PROPOSED / PLANNED — M4]**: Gossipsub peer scoring & P2P message size cap.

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
  - **[IMPLEMENTED — M5]**: Tauri v2 desktop wallet (`apps/wallet/`) performs all BIP-39 generation, HKDF-SHA384 derivation, Argon2id+AES-256-GCM vault decryption, and ML-DSA-87 signing exclusively inside the Rust backend (`Zeroizing` memory wiped on lock); private keys never cross IPC to the frontend UI (the recovery phrase does, at creation and recovery; see TB-1), verified by automated secret-leakage tests, and a mandatory confirmation modal displays exact recipient, amount, fee, nonce, `chain_id`, and `ML-DSA-87` badge before signing.
  - **[IMPLEMENTED — Dec 2026 review, CLI]**: `eleva-cli` keystores are written atomically with mode `0600`; passwords come from `--*-password-file`, `--*-password-env` or a hidden prompt (a literal `--password` still works but warns); `wallet-new` prints the recovery phrase only with `--show-mnemonic`; Argon2id parameters read from keystore files are capped so a crafted file cannot force huge allocations.
  - **[IMPLEMENTED — Dec 2026 review, desktop wallet]**: Vault file format v2 authenticates the network, RPC URL and account list as AES-GCM associated data (v1 files migrate on unlock); the vault is written atomically with mode `0600`; Argon2id parameters read from disk are capped (`m ≤ 256 MiB`, `t ≤ 16`, `p ≤ 16`); remote RPC URLs must be `https://` (plain `http://` only for loopback); signing accepts only a backend-held, single-use preview id that expires after 120 s, with a fee ceiling of 1000× the node minimum fee; exporting a key backup requires the vault password again; the UI auto-locks after 10 minutes without input.
- **Residual Risk**: Compromised host OS / root malware / physical cold-boot attacks can always inspect active process memory; hardware wallet / HSM signing is a future enhancement.

### T13. Dependency Supply-Chain Attacks
- **Threat**: Compromised crates.io or npm package introduces key exfiltration or subtle cryptographic weakening.
- **Controls**:
  - **[IMPLEMENTED — M0/M1]**: Minimal, well-known crate set; exact pinned versions in `Cargo.toml` + committed `Cargo.lock` and `rust-toolchain.toml`; avoiding unnecessary C/C++ native build scripts (`redb` + pure-Rust `fips204` instead of C++ RocksDB / `liboqs`); differential verification across two independent FIPS 204 crates (`fips204` vs `ml-dsa`).
  - **[IMPLEMENTED — Dec 2026 review]**: CI runs `cargo audit` on both lockfiles and `npm ci` against committed lockfiles; workflows use a read-only token by default (`contents: write` only for the release jobs that publish), every action is pinned to a verified commit SHA, and checkouts do not persist the token.
  - **[PROPOSED / PLANNED — M6]**: `cargo deny` vulnerability & license checks in the verification workflow.
