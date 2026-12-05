# Project Eleva (`ELV`) — Continuous Fuzzing Suite (`cargo-fuzz` / `libFuzzer`)

This standalone package (`fuzz/`, excluded from the root Cargo workspace) provides four coverage-guided `libFuzzer` targets covering every untrusted network, wire-decoding, and user-input boundary in Project Eleva.

## Fuzz Targets

| Target | Entry Point | Security Invariants Enforced |
|---|---|---|
| `fuzz_tx_decode` | `fuzz_targets/fuzz_tx_decode.rs` | Panic-free ECBE `Transaction::decode_canonical`, zero OOM on adversarial length prefixes, exact canonical re-encode bijectivity (`reencoded == input`), panic-free `tx_id()` and `verify_stateless()`. |
| `fuzz_block_decode` | `fuzz_targets/fuzz_block_decode.rs` | Panic-free ECBE `Block::decode_canonical`, pre-allocation `MAX_BLOCK_BYTES` / `MAX_BLOCK_TXS` bounds, exact canonical re-encode bijectivity, panic-free `hash()`, `compute_tx_merkle_root()`, and `verify_proposer_signature()`. |
| `fuzz_consensus_msg` | `fuzz_targets/fuzz_consensus_msg.rs` | Panic-free ECBE decoding & exact canonical roundtrip for `ConsensusMessage` (`Proposal`, `Vote`, `FinalizedBlock` + `QuorumCertificate`) and P2P `SyncRequest` / `SyncResponse` frames. |
| `fuzz_address_bech32m` | `fuzz_targets/fuzz_address_bech32m.rs` | Panic-free BIP-350 `Address::from_bech32m` (strictly rejecting legacy Bech32 and zero addresses), raw `Address::try_from_slice`, and pure-integer `parse_elv` / `format_elv` roundtrip within `MAX_SUPPLY_ATOMIC`. |

## Prerequisites (Linux / macOS / WSL2)

`cargo-fuzz` relies on LLVM's `libFuzzer` and AddressSanitizer (`-Zsanitizer=address`), which require a **nightly Rust** toolchain on Linux, macOS, or Windows Subsystem for Linux (WSL2):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Running Continuous Fuzzing

Run from the repository root:

```bash
# Fuzz ECBE transaction decoding & stateless verification (60 seconds, 2 GiB RSS cap)
cargo +nightly fuzz run fuzz_tx_decode -- -max_total_time=60 -rss_limit_mb=2048

# Fuzz ECBE block decoding & Merkle/header validation
cargo +nightly fuzz run fuzz_block_decode -- -max_total_time=60 -rss_limit_mb=2048

# Fuzz Tendermint BFT ConsensusMessage & P2P sync wire codecs
cargo +nightly fuzz run fuzz_consensus_msg -- -max_total_time=60 -rss_limit_mb=2048

# Fuzz BIP-350 Bech32m address decoding & pure-integer ELV parsing
cargo +nightly fuzz run fuzz_address_bech32m -- -max_total_time=60 -rss_limit_mb=2048
```

To run indefinitely in CI/soak mode with multi-core workers:

```bash
cargo +nightly fuzz run fuzz_tx_decode -- -jobs=4 -workers=4 -rss_limit_mb=2048
```

To inspect corpus coverage after a fuzzing campaign:

```bash
cargo +nightly fuzz coverage fuzz_tx_decode
```

## Stable-Rust / Windows Deterministic Regression Harness

Because native Windows does not support `libFuzzer` sanitizers directly, Project Eleva also ships two always-on stable-Rust verification suites inside `eleva-core` that run on every `cargo test` (Windows, Linux, macOS):

```bash
# 6,400+ deterministic structured adversarial mutations (length bombs, flips, truncations, trailing bytes, noise)
cargo test -p eleva-core --test fuzz_corpus_regression

# Proptest property-based invariant suite (ELV integer math, ECBE decoders, supply conservation & state root determinism)
cargo test -p eleva-core --test property_invariants
```
