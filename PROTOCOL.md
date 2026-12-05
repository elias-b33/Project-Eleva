# Project Eleva (`ELV`) — Formal Protocol Specification

**Protocol Version**: `1` (`0x01`)
**Asset Name**: Eleva (`ELV`)

---

## 1. Monetary Constants & Integer Accounting

| Constant | Exact Value | Type | Description |
| :--- | :--- | :--- | :--- |
| `ASSET_NAME` | `"Eleva"` | `&str` | Human-readable asset name |
| `ASSET_SYMBOL` | `"ELV"` | `&str` | Ticker symbol |
| `DECIMALS` | `8` | `u8` | Fractional decimal places |
| `BASE_UNITS_PER_ELV` | `100_000_000` ($10^8$) | `u64` | Atomic base units ("elevons") per 1 ELV |
| `MAX_SUPPLY_ELV` | `100_000_000` ($10^8$) | `u64` | Maximum supply in whole ELV |
| `MAX_SUPPLY_ATOMIC` | `10_000_000_000_000_000` ($10^{16}$) | `u64` | Hard supply ceiling in atomic units |
| `DEFAULT_MIN_TX_FEE` | `10_000` (`0.00010000 ELV`) | `u64` | Default configurable minimum transaction fee |
| `MAX_MEMO_BYTES` | `128` | `usize` | Maximum UTF-8/opaque memo size per tx |
| `MAX_TX_BYTES` | `16_384` (16 KiB) | `usize` | Upper bound for ML-DSA-87 tx decoding |
| `MAX_BLOCK_BYTES` | `2_097_152` (2 MiB) | `usize` | Maximum serialized block payload (~250 ML-DSA-87 txs) |
| `MAX_BLOCK_TXS` | `256` | `usize` | Hard transaction count cap per block |

### Arithmetic & Supply Conservation Invariants
1. **Zero Floating Point**: All balances, amounts, fees, and totals use `u64` with explicit `checked_add`, `checked_sub`, and `u128` intermediate sums where needed. Overflow or underflow MUST fail validation deterministically.
2. **No Minting After Genesis**: Genesis initializes deterministic testnet account balances summing to `genesis_supply <= MAX_SUPPLY_ATOMIC`. No transaction or block rule may create new atomic units.
3. **Conservation Invariant** (checked after every block and on every node startup):
   $$\sum_{a \in \text{State}} \text{balance}(a) + \text{total\_burned} = \text{genesis\_supply} \le 10^{16}$$

---

## 2. Chain Identifiers & Replay Protection

Every network uses a unique 64-bit `chain_id` embedded both in every `Transaction` / `BlockHeader` and inside the FIPS 204 ML-DSA-87 context string:

| Network | `chain_id` (Hex) | Bech32m HRP | Purpose |
| :--- | :--- | :--- | :--- |
| `Devnet` | `0x454C_5641_0000_0001` | `delv` | Single-node local development & demos |
| `Testnet` | `0x454C_5641_0000_0002` | `telv` | Multi-node experimental Tendermint testnet |
| `Mainnet` (Reserved) | `0x454C_5641_0000_0000` | `elv` | Reserved; **not launched** |

---

## 3. ELEVA Canonical Binary Encoding (ECBE)

All hashed and signed objects MUST be serialized using ECBE (never JSON or non-canonical formats):

- **Integers**: Fixed-width little-endian (`u8` = 1 B, `u16` = 2 B, `u32` = 4 B, `u64` = 8 B).
- **Fixed Byte Arrays**: Raw bytes in order with no length prefix (`Hash384` = 48 B, `Address` = 34 B).
- **Variable Byte Slices**: `u32` little-endian byte length followed by exact bytes. Decoders MUST reject any length exceeding the field's protocol maximum **before** allocating memory (DoS prevention).
- **Vectors / Lists**: `u32` little-endian element count followed by each canonically encoded element.
- **Strict Decoding**: Decoders MUST reject trailing unconsumed bytes, unknown version tags, unknown enum discriminants, or non-canonical lengths.

---

## 4. Cryptographic Primitives & Domain Separation

### 4.1 SHA-384 Tagged Hashing
All protocol hashes use **SHA-384** (48-byte output, FIPS 180-4) with unambiguous domain separation:
$$\text{H}_{\text{tag}}(m) = \text{SHA-384}(\texttt{"ELEVA-v1:"} \parallel \text{tag} \parallel \texttt{0x00} \parallel m)$$

Defined tags:
- `ADDR`: Address public-key commitment
- `TXID`: Transaction identifier over full signed ECBE transaction
- `MERKLE_LEAF`: Binary Merkle tree leaf (`0x00 || item_hash`)
- `MERKLE_NODE`: Binary Merkle tree internal node (`left_hash || right_hash`)
- `STATE_LEAF`: Account state leaf (`address[34] || balance_le[8] || nonce_le[8]`)
- `BLOCK_HDR`: Block header hash (over unsigned header payload + proposer identity)
- `GENESIS`: Genesis configuration digest
- `VOTE`: Consensus vote hash (M4)

### 4.2 Signature Algorithms & Agility
| Discriminant | Variant | Standard | PK Size | SK Size | Sig Size | Status |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `0x01` | `MlDsa87` | NIST FIPS 204 | 2,592 B | 4,896 B | 4,627 B | **Implemented (M1)** |
| `0x02` | `SlhDsaSha2_256s` | NIST FIPS 205 | 64 B | 128 B | 29,792 B | Addresses & signatures implemented (`slh-dsa` feature, default on); transactions not yet accepted (exceeds `MAX_TX_BYTES`; per-algorithm limit being added) |
| `0x03` | `SlhDsaShake256s` | NIST FIPS 205 | 64 B | 128 B | 29,792 B | Addresses & signatures implemented (`slh-dsa` feature, default on); transactions not yet accepted (exceeds `MAX_TX_BYTES`; per-algorithm limit being added) |

### 4.3 FIPS 204 Context Strings (`ctx`)
ML-DSA-87 supports a 0–255 byte domain-separation context string passed directly into FIPS 204 `ML-DSA.Sign` and `ML-DSA.Verify`:
- **Transaction signing (`ctx`, 20 bytes)**: `b"ELEVA-TX-v1:" || chain_id.to_le_bytes()`
- **Block header signing (`ctx`, 21 bytes)**: `b"ELEVA-BLK-v1:" || chain_id.to_le_bytes()`
- **Consensus vote signing (`ctx`, 22 bytes, M4)**: `b"ELEVA-VOTE-v1:" || chain_id.to_le_bytes()`

This ensures a signature valid for one `chain_id` or object type can never validate in another context, even if payloads collide structurally.

### 4.4 Deterministic Wallet Derivation & Encrypted Keystore
- **Mnemonic**: 24-word BIP-39 English mnemonic from 256 bits of OS CSPRNG entropy (`OsRng`).
- **Master Seed**: Standard 64-byte BIP-39 PBKDF2 seed (optional user passphrase).
- **Per-Account Key Derivation**:
  $$\xi_i = \text{HKDF-SHA384}(\text{ikm}=\text{master\_seed}, \text{salt}=\texttt{"ELEVA-HD-v1"}, \text{info}=\texttt{"m/44'/9876'/"} \parallel \text{alg\_id}_{\text{u8}} \parallel i_{\text{le32}})[0..32]$$
  The one-byte algorithm id (`0x01` for ML-DSA-87) comes **before** the little-endian 32-bit account index, so the info string is 17 bytes and each algorithm derives independent keys from the same seed. Then `(pk, sk) = ML-DSA-87.KeyGen_internal(xi_i)` (FIPS 204 Algorithm 6).
- **Local Keystore Format (v1, `eleva-cli` / `EncryptedKeystore`)**:
  - KDF: **Argon2id** (`m = 65536 KiB`, `t = 3`, `p = 1`, random 32-byte salt -> 32-byte AES key). Parameters read from a file must lie within `8192 ≤ m ≤ 262144` KiB, `1 ≤ t ≤ 16`, `1 ≤ p ≤ 16`; files outside this range are rejected before any key derivation.
  - AEAD: **AES-256-GCM** with random 12-byte nonce. AAD = `"ELEVA-KEYSTORE-v1|{version}|{alg_id}|{address_hex}|{m_cost_kib}|{t_cost}|{p_cost}"`.
  - Written atomically (temp file created with mode `0600`, fsync, rename, directory fsync). Secret bytes are never written to disk in plaintext and never logged.
- **Desktop Wallet Vault (`vault.eleva.json`, format v2)**:
  - Same Argon2id / AES-256-GCM parameters and limits; the ciphertext holds the BIP-39 mnemonic.
  - The plaintext fields `network`, `rpc_url` and `accounts` (index, label, address, algorithm) are authenticated: AAD = `"ELEVA-VAULT-v2|"` followed by the JSON serialisation of `{version, kdf, kdf_params, salt_hex, cipher, network, rpc_url, accounts}` (that field order). Changing any of them without the password makes decryption fail. On unlock the wallet also re-derives every account and compares it with the stored address.
  - Legacy v1 files (AAD = `"ELEVA-VAULT-v1|1|{m}|{t}|{p}"`, metadata unauthenticated) are decrypted with the v1 AAD and immediately re-sealed as v2 with the same key and salt and a fresh nonce.
  - Metadata changes (new account, network/RPC switch) require an unlocked vault and re-seal the file with a fresh nonce. Written atomically with mode `0600`.

### 4.5 Address Format (`Address`)
Raw binary address (`34 bytes`):
```text
[0]      version: u8          = 0x01
[1]      alg_id:  u8          = 0x01 (MlDsa87)
[2..34]  pk_hash: [u8; 32]    = H_ADDR(version || alg_id || pubkey_bytes)[0..32]
```
Human-readable encoding: **Bech32m (BIP-350)** with network HRP (`delv`, `telv`, `elv`). Total string length is **66 characters** for `delv1...`/`telv1...` and **65 characters** for `elv1...` (strictly within BIP-350's 90-character error-detection bound).
- *Security analysis*: Truncating SHA-384 to 256 bits for addresses preserves 128-bit classical collision resistance, 256-bit classical preimage resistance, and 128-bit Grover quantum preimage resistance while binding both `version` and `alg_id` to prevent algorithm-substitution attacks. All internal ledger hashes use full 384-bit SHA-384 digests.

---

## 5. Data Structures

### 5.1 Transaction (`Transaction`)
**Unsigned Signing Payload (ECBE order)**:
1. `version: u8` (`1`)
2. `chain_id: u64`
3. `tx_type: u8` (`0x01 = Transfer`)
4. `sender: Address` (34 B)
5. `recipient: Address` (34 B)
6. `amount: u64` (atomic units)
7. `fee: u64` (atomic units)
8. `nonce: u64`
9. `memo: Vec<u8>` (`u32` len <= 128 + bytes)
10. `sig_alg: u8` (`0x01 = MlDsa87`)

**Signed Envelope (ECBE order)**:
- All unsigned fields (`1..=10`)
- `sender_pubkey: Vec<u8>` (`u32` len + 2,592 B for ML-DSA-87)
- `signature: Vec<u8>` (`u32` len + 4,627 B for ML-DSA-87)

**Transaction ID (`TxId`)**: `H_TXID(ecbe_encode(signed_transaction))` (48 bytes). Note that because the signature is committed inside `TxId`, transaction malleability is prevented — mutating any byte of the signature invalidates ML-DSA-87 verification.

### 5.2 Binary Merkle Tree & Canonical State Root
- Empty list root = `[0u8; 48]`.
- Leaf hash = `H_MERKLE_LEAF(leaf_digest)`.
- Internal node hash = `H_MERKLE_NODE(left || right)`.
- If a tree level has an odd number of nodes, the final node is paired with itself (`H_MERKLE_NODE(last || last)`), while distinct `MERKLE_LEAF` vs `MERKLE_NODE` tags prevent second-preimage tree-forgery attacks (CVE-2012-2459 style mitigations are also enforced by committing `tx_count` explicitly in `BlockHeader`).
- **State Root**: Collect all accounts where `balance > 0 || nonce > 0`, sort strictly ascending by raw 34-byte `Address`, hash each leaf via `H_STATE_LEAF(addr || balance_le || nonce_le)`, and compute the binary Merkle root.

### 5.3 Block Header & Block
**Unsigned Block Header Payload (ECBE order)**:
1. `version: u8` (`1`)
2. `chain_id: u64`
3. `height: u64` (`0` for genesis)
4. `timestamp_ms: u64`
5. `prev_hash: Hash384` (48 B; `[0u8; 48]` for genesis)
6. `tx_merkle_root: Hash384` (48 B)
7. `state_root: Hash384` (48 B)
8. `proposer: Address` (34 B; zero address for genesis)
9. `tx_count: u32`
10. `total_fees: u64`
11. `proposer_alg: u8` (`0x01 = MlDsa87`)

**Signed Block Header**:
- Unsigned payload (`1..=11`)
- `proposer_pubkey: Vec<u8>` (empty for genesis; 2,592 B for height >= 1)
- `proposer_sig: Vec<u8>` (empty for genesis; 4,627 B ML-DSA-87 signature over unsigned header with `ELEVA-BLK-v1:<chain_id_le>`)

**Block Hash**: `H_BLOCK_HDR(ecbe_encode(signed_block_header))` (48 bytes).

---

## 6. State Transition Validation Rules

To accept block $B_h$ on top of tip $B_{h-1}$ (with state $S_{h-1}$):
1. `header.version == 1` and `header.chain_id == expected_chain_id`.
2. `header.height == prev.height + 1` and `header.prev_hash == prev.hash()`.
3. `header.timestamp_ms >= prev.timestamp_ms` (and bounded future drift in multi-node mode).
4. `block.transactions.len() <= MAX_BLOCK_TXS`, `header.tx_count == block.transactions.len()`, and `ecbe_encode(block).len() <= MAX_BLOCK_BYTES`.
5. Proposer signature is valid (`derive_address(proposer_alg, proposer_pubkey) == header.proposer` and ML-DSA-87 verification passes).
6. For each transaction `tx` in order (operating on a staged copy of state $S$ — no partial mutation on error):
   - `tx.version == 1`, `tx.chain_id == expected_chain_id`, `tx.memo.len() <= MAX_MEMO_BYTES`.
   - `tx.amount > 0` and `tx.fee >= min_tx_fee`.
   - `derive_address(tx.sig_alg, &tx.sender_pubkey) == tx.sender`.
   - ML-DSA-87 signature verifies against canonical unsigned bytes with context `ELEVA-TX-v1:<chain_id_le>`.
   - `sender_acct.nonce == tx.nonce` (strictly monotonic per-account ordering; prevents replay & double-spend).
   - `total_debit = tx.amount.checked_add(tx.fee)` succeeds; `sender_acct.balance >= total_debit`.
   - Update: `sender.balance -= total_debit`, `sender.nonce = tx.nonce.checked_add(1)`, `recipient.balance += tx.amount`, `accumulated_fees += tx.fee`.
7. Credit `header.proposer` with `accumulated_fees` (checked), verify `accumulated_fees == header.total_fees`.
8. Verify `compute_tx_merkle_root(&block.transactions) == header.tx_merkle_root`.
9. Verify `compute_state_root(&staged_state) == header.state_root`.
10. Verify global supply conservation: `sum_balances(&staged_state) + total_burned == genesis_supply <= MAX_SUPPLY_ATOMIC`.
11. Commit block + staged state + indexes atomically in one `redb` ACID transaction.

---

## 7. Multi-Node Consensus Specification (Planned M4 — Tendermint BFT)

In Milestone M4, `eleva-consensus` adds a Tendermint BFT engine (arXiv:1807.04938):
- Validator set $V$ of size $n$ (initially $n=4$ genesis validators with equal voting power; quorum threshold $Q = \lfloor \frac{2n}{3} \rfloor + 1$).
- Round proposer selected deterministically: `proposer = V[(height + round) % n]`.
- Vote types: `Prevote` and `Precommit`, each signed with ML-DSA-87 under context `ELEVA-VOTE-v1:<chain_id_le>`.
- A block reaches **deterministic finality** when accompanied by a `QuorumCertificate` containing $\ge Q$ distinct valid validator `Precommit` signatures for `(height, round, block_hash)`.
- Conflicting votes by the same validator at the same `(height, round, vote_type)` produce cryptographic `EquivocationEvidence` logged and prepared for future PoS slashing.
