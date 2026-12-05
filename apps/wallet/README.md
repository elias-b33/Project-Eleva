# Project Eleva (`ELV`) — Tauri v2 Post-Quantum Desktop Wallet

> **Experimental Research Software — Devnet & Testnet Only**
> Project Eleva has **not** undergone an external third-party security audit, must **never** be represented as "unhackable" or "NSA-proof", and carries zero real monetary value.

## Security Architecture

- **Rust-Only Key Isolation**: All BIP-39 24-word mnemonic generation, HKDF-SHA384 multi-account derivation (`eleva-crypto::HdWallet`), Argon2id + AES-256-GCM encrypted vault persistence (`vault.eleva.json`), encrypted keystore export (`EncryptedKeystore`), and NIST FIPS 204 **ML-DSA-87** transaction signing execute exclusively inside `apps/wallet/src-tauri/`.
- **No JavaScript Key Access**: Private keys and master seeds never cross Tauri IPC, are never logged, and are never persisted in browser storage. Opening the UI in a regular browser shows a read-only Tauri-required banner instead of falling back to JavaScript keys.
- **Recovery phrase exception**: The 24-word recovery phrase does pass through the WebView: once when `create_wallet` returns it for you to write down, and when you type it into the recovery form. It is not copied to the clipboard by the UI; write it down by hand.
- **Authenticated vault metadata (format v2)**: `vault.eleva.json` binds the network, RPC URL, account list and idle auto-lock timeout into the AES-GCM associated data, so editing them without the password makes the next unlock fail. Files written by older builds (v1, including v0.2.0 files that store an auto-lock timeout) open normally and are rewritten as v2 on the first unlock; v2 files without a stored timeout use the 5-minute default. Changing the network or the auto-lock timeout requires an unlocked vault. The file is written atomically (temp file, fsync, rename) with mode `0600`, and Argon2id parameters read from it are capped (`m ≤ 256 MiB`, `t ≤ 16`, `p ≤ 16`).
- **Transport**: Remote RPC endpoints must use `https://`; plain `http://` is accepted only for `localhost`, `127.0.0.0/8` and `[::1]`. A vault from an older build that stores a remote `http://` URL keeps opening, but RPC calls are refused until you set an `https://` URL.
- **Auto-lock**: The Rust backend locks the wallet and wipes unlocked keys after a period without activity (default 5 minutes, configurable from 30 s to 60 minutes, cannot be disabled). The UI only reports activity and shows the locked state.
- **Key and backup export**: Exporting an account keystore or an encrypted vault backup requires the vault password again, even while unlocked.
- **Air-gap signing**: A signing package pasted into the **Air-Gap Signer** tab is first inspected by the backend, which checks the network, the fee ceiling, and that the selected account's address and algorithm match the package sender, then stores a single-use preview (expires after 120 s, invalidated by lock or network switch). Signing accepts only that preview id, never package JSON from the WebView.
- **Zeroizing In-Memory Hygiene**: Unlocked secrets are held solely inside `Zeroizing` memory behind `Mutex<VaultRuntimeState>` and wiped immediately upon clicking **Lock Wallet**.
- **Mandatory Pre-Sign Confirmation**: Every transfer queries live node RPC balance, nonce, chain ID, and minimum fee, presenting a full confirmation modal (`recipient`, `amount`, `fee`, `total debit`, `nonce`, `chain_id`, `ML-DSA-87 (NIST FIPS 204)`, exact ECBE byte size) before any signature is created. The backend keeps the exact reviewed parameters under a random `preview_id`; signing accepts only that id (single use, expires after 120 s, invalidated by lock or network switch), so the WebView cannot alter a transfer after review. Fees above 1000× the node minimum fee are refused.

## Prerequisites

- **Rust** `1.100.1+` (`cargo`, `clippy`)
- **Node.js** `24+` (`npm`)
- A running Project Eleva node for live balance, faucet, and broadcast:
  - Local Devnet (`delv1...`): `cargo run -p eleva-node --bin elevad -- devnet` (listens on `http://127.0.0.1:8545`)
  - 4-Node Docker Tendermint Testnet (`telv1...`): `docker compose -f docker/docker-compose.yml up --build` (exposes `http://127.0.0.1:8545`..`8548`)

## Development & Build Commands

Run from `apps/wallet/`:

```bash
# Install frontend dependencies
npm install

# Type-check TypeScript frontend
npx tsc --noEmit

# Build production frontend bundle (outputs to apps/wallet/dist/)
npm run build

# Launch native Tauri v2 desktop wallet in development mode
npm run tauri dev

# Build distributable native desktop installers
npm run tauri build
```

*(On Windows PowerShell where execution policy blocks `.ps1` shims, invoke `npm.cmd` and `npx.cmd` instead of `npm` and `npx`.)*

## Rust Backend Tests & Linting

Run from `apps/wallet/src-tauri/`:

```bash
# Run full unit test suite (vault encryption, HD derivation, ML-DSA-87 signing,
# stateless verification, mnemonic recovery, encrypted backup, zero-secret-leak checks)
cargo test

# Enforce zero Clippy warnings across all targets
cargo clippy --all-targets -- -D warnings
```

## Tauri IPC Command Surface

| Command | Purpose |
| --- | --- |
| `wallet_status` | Public vault status, active network, RPC URL, and public account summaries (never returns secrets) |
| `create_wallet` | Generates 24-word BIP-39 mnemonic, encrypts vault (`Argon2id` + `AES-256-GCM`), unlocks Account #0 |
| `recover_wallet` | Restores deterministic ML-DSA-87 accounts `0..N-1` from a 24-word mnemonic |
| `unlock_wallet` | Decrypts local vault, verifies derived addresses against metadata, loads zeroizing keys |
| `lock_wallet` | Drops & zeroizes all in-memory master seed and ML-DSA-87 private keys |
| `add_account` | Derives next deterministic HKDF-SHA384 ML-DSA-87 account index |
| `set_network` | Switches between `Devnet` (`delv1...`) and `Testnet` (`telv1...`) + custom RPC URL; requires an unlocked vault once one exists |
| `export_encrypted_backup` | Exports an `Argon2id` + `AES-256-GCM` `EncryptedKeystore` JSON backup; takes `vaultPassword` (re-checked) and `backupPassword` |
| `preview_transfer` | Fetches live balance/nonce/min-fee from RPC and builds `TransferConfirmationPreview` (including `preview_id`) |
| `sign_and_send_transfer` | Takes only `previewId`; signs that exact transfer with ML-DSA-87 in Rust and submits via `POST /api/v1/tx/submit` |
| `fetch_account_state` | Queries live `/api/v1/status` and `/api/v1/address/{bech32m}` |
| `request_faucet` | Requests experimental test ELV via `POST /api/v1/faucet` |
