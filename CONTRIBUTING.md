# Contributing to Project Eleva (`ELV`)

Project Eleva is an open-source, post-quantum Layer 1 research blockchain. Contributions, security reviews, cryptanalysis, benchmarks, and bug reports are welcome.

## Core Engineering Rules
1. **No Custom Cryptography**: Only finalized public standards (NIST FIPS 204 ML-DSA-87, NIST FIPS 205 SLH-DSA, FIPS 180-4 SHA-384, RFC 5869 HKDF, RFC 9106 Argon2id, NIST SP 800-38D AES-256-GCM, BIP-39, BIP-350 Bech32m) via established libraries.
2. **Zero Floating Point in Accounting**: All balances, fees, and supply checks use checked `u64`/`u128` integer arithmetic (`overflow-checks = true` even in release).
3. **Zero Private-Key Leakage**: Never log, print in `Debug`, or expose secret keys, seeds, or mnemonics across IPC/RPC/P2P boundaries.
4. **Zero Mocked Security Checks**: Tests must execute real cryptographic verification and real persistent storage.
5. **Honest Documentation**: Clearly separate implemented controls from proposed controls; never fabricate benchmarks or make exaggerated security claims.

## Pre-PR Verification Checklist
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p eleva-crypto --features slh-dsa --all-targets -- -D warnings
cargo test --workspace
cargo test --release -p eleva-crypto --features slh-dsa --test slh_dsa_agility
cargo test --manifest-path apps/wallet/src-tauri/Cargo.toml
cd apps/explorer && npm ci && npx tsc --noEmit && npm run build
cd ../wallet && npm ci && npx tsc --noEmit && npm run build
```

## Security Disclosures
Please review [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md). Report vulnerabilities responsibly via GitHub Security Advisories rather than public issues.
