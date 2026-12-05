//! Pure Rust encrypted wallet vault, deterministic post-quantum HD key management,
//! and ML-DSA-87 transaction signing core.
//!
//! ## Security Invariants
//! - All BIP-39 entropy generation, HKDF-SHA384 derivation (`HdWallet`), Argon2id +
//!   AES-256-GCM vault encryption, and NIST FIPS 204 ML-DSA-87 signing execute strictly
//!   inside this module.
//! - Private keys and master seeds are held exclusively in `Zeroizing` memory inside
//!   `Mutex<VaultRuntimeState>` and wiped immediately on manual `lock_wallet` or when the
//!   Rust-enforced automatic idle lock timeout (`auto_lock_secs`, bounded to 30..=3600s) expires.
//! - No public DTO returned across Tauri IPC ever contains private key bytes or master
//!   seeds. The 24-word recovery phrase does cross into the WebView twice by design: once
//!   when `create_wallet` returns it for offline backup, and when the user types it into
//!   the recovery form (`recover_wallet`).
//! - Vault file format v2 authenticates the public metadata (network, RPC URL, account
//!   list and, when present, the idle auto-lock timeout) as AES-GCM associated data, so
//!   editing the file without the password makes the next unlock fail. v1 files (including
//!   v1 files carrying `auto_lock_secs`) are opened with the legacy AAD and rewritten as v2
//!   on unlock.
//! - Signing is bound to a backend-held preview (single use, short expiry): transfers via
//!   [`WalletManager::build_transfer_preview`], air-gap packages via
//!   [`WalletManager::preview_airgap_signature`]. Signing never takes fields from the WebView.

use crate::rpc::{DEFAULT_RPC_URL, RpcAccountDto, RpcNetworkStatusDto};
use aes_gcm::aead::{Aead, Key, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Version};
use eleva_core::{
    CanonicalCodec, DEFAULT_MIN_TX_FEE, MAX_MEMO_BYTES, SignedBroadcastPackage, Transaction, UnsignedSigningPackage,
    UnsignedTransaction, WatchOnlyAccount, format_elv, parse_elv,
};
use eleva_crypto::{
    Address, CryptoError, EncryptedKeystore, HdWallet, KeyPair, KdfParams, ML_DSA_87_PK_LEN,
    Network, SignatureAlgorithm, raw_sha384,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// Vault file schema version written by this build (v2: metadata bound into the AEAD AAD).
pub const VAULT_VERSION: u8 = 2;

/// Legacy vault version (AAD covered only version + KDF params); migrated to v2 on unlock.
pub const LEGACY_VAULT_VERSION_V1: u8 = 1;

/// How long a transfer preview stays valid for signing.
pub const TRANSFER_PREVIEW_TTL: Duration = Duration::from_secs(120);

/// Maximum number of outstanding transfer previews kept in memory.
const MAX_PENDING_PREVIEWS: usize = 16;

/// Fee sanity ceiling, as a multiple of the node's minimum fee.
pub const MAX_FEE_MULTIPLE_OF_MIN: u64 = 1_000;

/// Default filename inside the user's application data directory.
pub const VAULT_FILENAME: &str = "vault.eleva.json";

/// Minimum wallet password length enforced on creation, recovery, and encrypted backup export.
pub const MIN_PASSWORD_LEN: usize = 8;

/// Upper bound on accounts recovered in a single call to prevent accidental resource exhaustion.
pub const MAX_INITIAL_ACCOUNTS: u32 = 20;

/// Maximum accounts supported inside a single local wallet vault.
pub const MAX_VAULT_ACCOUNTS: usize = 64;

/// Default automatic idle vault lock timeout in seconds (5 minutes).
pub const DEFAULT_AUTO_LOCK_SECS: u64 = 300;

/// Minimum allowed automatic idle lock timeout in seconds (auto-lock can never be disabled).
pub const MIN_AUTO_LOCK_SECS: u64 = 30;

/// Maximum allowed automatic idle lock timeout in seconds (1 hour).
pub const MAX_AUTO_LOCK_SECS: u64 = 3600;

/// Structured errors produced by wallet vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("wallet vault is not initialized; create or recover a wallet first")]
    NotInitialized,

    #[error("wallet vault already exists on disk; unlock the existing vault instead")]
    AlreadyInitialized,

    #[error("wallet is locked; unlock with your vault password first")]
    Locked,

    #[error("password must be at least {MIN_PASSWORD_LEN} characters long")]
    WeakPassword,

    #[error(
        "failed to decrypt vault — incorrect password, or the vault file was modified or corrupted"
    )]
    DecryptionFailed,

    #[error("vault integrity check failed: {0}")]
    IntegrityMismatch(String),

    #[error("invalid network '{0}': only experimental 'Devnet' and 'Testnet' are supported")]
    UnsupportedNetwork(String),

    #[error(
        "invalid RPC URL '{0}': use https:// (plain http:// is only allowed for localhost / 127.0.0.1 / [::1])"
    )]
    InvalidRpcUrl(String),

    #[error("transfer preview not found, already used, or expired; review the transfer again")]
    PreviewExpired,

    #[error(
        "invalid auto-lock timeout {0}s: must be between {MIN_AUTO_LOCK_SECS} and {MAX_AUTO_LOCK_SECS} seconds"
    )]
    InvalidAutoLockTimeout(u64),

    #[error("invalid account index {0}")]
    InvalidAccountIndex(u32),

    #[error("account limit reached (maximum {MAX_VAULT_ACCOUNTS} accounts per vault)")]
    AccountLimitReached,

    #[error("invalid transfer parameters: {0}")]
    InvalidTransfer(String),

    #[error("network mismatch: {0}")]
    NetworkMismatch(String),

    #[error("insufficient spendable balance: available {available}, required {required} (amount + fee)")]
    InsufficientBalance { available: String, required: String },

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("protocol core error: {0}")]
    Core(#[from] eleva_core::CoreError),

    #[error("vault I/O error: {0}")]
    Io(String),

    #[error("vault serialization error: {0}")]
    Serialization(String),

    #[error("internal lock error")]
    LockPoisoned,
}

/// Public, non-sensitive summary of a derived ML-DSA-87 wallet account.
///
/// Never contains private keys, seeds, or mnemonic words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAccountInfo {
    pub index: u32,
    pub label: String,
    pub address_bech32m: String,
    pub address_hex: String,
    pub pubkey_fingerprint: String,
    pub pubkey_bytes: usize,
    pub sig_alg: String,
    pub sig_alg_id: u8,
    pub derivation_path: String,
}

/// High-level status returned by `wallet_status` and state-changing lifecycle commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub network: Network,
    pub chain_id_hex: String,
    pub rpc_url: String,
    pub account_count: usize,
    pub accounts: Vec<PublicAccountInfo>,
    pub vault_path: String,
    pub auto_lock_secs: u64,
    pub idle_remaining_secs: Option<u64>,
}

/// One-time response from `create_wallet` containing the freshly generated 24-word mnemonic.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreateWalletResponse {
    pub mnemonic_once: String,
    pub warning: String,
    pub network: Network,
    pub chain_id_hex: String,
    pub rpc_url: String,
    pub accounts: Vec<PublicAccountInfo>,
}

impl fmt::Debug for CreateWalletResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateWalletResponse")
            .field("mnemonic_once", &"<REDACTED>")
            .field("network", &self.network)
            .field("accounts", &self.accounts)
            .finish()
    }
}

/// Encrypted single-account keystore export payload (Argon2id + AES-256-GCM JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupResponse {
    pub filename: String,
    pub keystore_json: String,
    pub address_bech32m: String,
    pub kdf: String,
    pub cipher: String,
}

/// Explicit pre-signing transaction review summary displayed before user confirmation.
///
/// `preview_id` identifies the exact parameters held by the backend; signing accepts only this
/// id (single use, valid for [`TRANSFER_PREVIEW_TTL`]), never parameters from the WebView.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConfirmationPreview {
    pub preview_id: String,
    pub account_index: u32,
    pub sender: String,
    pub recipient: String,
    pub amount_elv: String,
    pub amount_atomic: u64,
    pub fee_elv: String,
    pub fee_atomic: u64,
    pub total_debit_elv: String,
    pub total_debit_atomic: u64,
    pub available_balance_elv: String,
    pub available_balance_atomic: u64,
    pub nonce: u64,
    pub chain_id: u64,
    pub chain_id_hex: String,
    pub network: Network,
    pub memo: String,
    pub memo_bytes: usize,
    pub sig_alg: String,
    pub estimated_tx_bytes: usize,
    pub min_tx_fee_elv: String,
}

/// Result returned after signing inside Rust and broadcasting to the live Eleva node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTransferResult {
    pub tx_id: String,
    pub status: String,
    pub block_height: Option<u64>,
    pub encoded_bytes: usize,
    pub sender: String,
    pub recipient: String,
    pub amount_elv: String,
    pub fee_elv: String,
    pub nonce: u64,
}

/// Result returned after verifying a `SignedBroadcastPackage` inside Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAirGapSummary {
    pub tx_id: String,
    pub network: Network,
    pub chain_id: u64,
    pub sender: String,
    pub recipient: String,
    pub amount_elv: String,
    pub amount_atomic: u64,
    pub fee_elv: String,
    pub fee_atomic: u64,
    pub nonce: u64,
    pub memo: String,
    pub algorithm: String,
    pub sas_fingerprint: String,
    pub encoded_bytes: usize,
    pub cross_checked_unsigned: bool,
    pub raw_tx_hex: String,
}

/// Combined live node health + account balance/history state for the active account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountStateResponse {
    pub node_online: bool,
    pub network_mismatch: Option<String>,
    pub error: Option<String>,
    pub account: Option<RpcAccountDto>,
    pub status: Option<RpcNetworkStatusDto>,
}

/// Public per-account metadata stored in plaintext inside `vault.eleva.json`, authenticated as
/// AEAD associated data (v2) and verified against derived public keys upon every unlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VaultAccountMetadata {
    index: u32,
    label: String,
    address_hex: String,
    sig_alg: u8,
}

/// Encrypted secret payload stored inside AES-256-GCM ciphertext.
#[derive(Serialize, Deserialize)]
struct SecretVaultPayload {
    mnemonic: String,
}

/// On-disk encrypted wallet vault file (`vault.eleva.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u8,
    kdf: String,
    kdf_params: KdfParams,
    salt_hex: String,
    cipher: String,
    nonce_hex: String,
    ciphertext_hex: String,
    network: Network,
    rpc_url: String,
    /// Idle auto-lock timeout. Absent in vaults written before the timeout existed (default
    /// [`DEFAULT_AUTO_LOCK_SECS`]); when present it is part of the v2 AAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_lock_secs: Option<u64>,
    accounts: Vec<VaultAccountMetadata>,
}

/// In-memory unlocked account containing its zeroizing ML-DSA-87 `KeyPair`.
struct UnlockedAccount {
    index: u32,
    label: String,
    keypair: KeyPair,
}

impl fmt::Debug for UnlockedAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedAccount")
            .field("index", &self.index)
            .field("label", &self.label)
            .field("keypair", &"<REDACTED>")
            .finish()
    }
}

/// In-memory unlocked vault held behind `Mutex<VaultRuntimeState>` and dropped on lock.
///
/// `vault_key` is the Argon2id-derived AES key for the on-disk file; it lets metadata changes
/// (new account, network/RPC switch) be re-authenticated without asking for the password again.
struct UnlockedVault {
    hd: HdWallet,
    accounts: Vec<UnlockedAccount>,
    vault_key: Zeroizing<[u8; 32]>,
}

/// Verified air-gap package captured at preview time; the only input air-gap signing accepts.
struct PendingAirGapSignature {
    account_index: u32,
    network: Network,
    package: UnsignedSigningPackage,
    created_at: Instant,
}

/// Backend-held review of an unsigned air-gap package bound to the signing account.
///
/// Signing accepts only `preview_id` (single use, valid for [`TRANSFER_PREVIEW_TTL`]), never a
/// package re-sent from the WebView.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapSigningPreview {
    pub preview_id: String,
    pub account_index: u32,
    pub package: UnsignedSigningPackage,
}

/// Exact transfer parameters captured at preview time; the only input signing accepts.
struct PendingTransfer {
    account_index: u32,
    network: Network,
    recipient: Address,
    amount_atomic: u64,
    fee_atomic: u64,
    nonce: u64,
    memo: String,
    created_at: Instant,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("hd", &"<REDACTED>")
            .field("account_count", &self.accounts.len())
            .finish()
    }
}

struct VaultRuntimeState {
    network: Network,
    rpc_url: String,
    auto_lock_secs: u64,
    last_activity: Option<Instant>,
    unlocked: Option<UnlockedVault>,
    previews: HashMap<String, PendingTransfer>,
    airgap_previews: HashMap<String, PendingAirGapSignature>,
}

impl VaultRuntimeState {
    /// Immediately drops & zeroizes all in-memory master seed and ML-DSA-87 secret key material
    /// and discards every outstanding signing preview.
    fn lock(&mut self) {
        self.unlocked = None;
        self.last_activity = None;
        self.clear_previews();
    }

    fn clear_previews(&mut self) {
        self.previews.clear();
        self.airgap_previews.clear();
    }

    /// Enforces the idle auto-lock timeout evaluated at `now`.
    /// Returns `true` if the vault was unlocked and automatically locked due to inactivity.
    fn enforce_idle_timeout_at(&mut self, now: Instant) -> bool {
        if self.unlocked.is_none() {
            return false;
        }
        let expired = match self.last_activity {
            Some(last) => {
                now.saturating_duration_since(last) >= Duration::from_secs(self.auto_lock_secs)
            }
            // Fail closed: unlocked vault without an activity timestamp must lock immediately.
            None => true,
        };
        if expired {
            self.lock();
            true
        } else {
            false
        }
    }

    /// Computes remaining whole seconds until automatic idle lock, or `None` when locked.
    fn idle_remaining_secs_at(&self, now: Instant) -> Option<u64> {
        self.unlocked.as_ref()?;
        let last = self.last_activity?;
        let elapsed = now.saturating_duration_since(last);
        let timeout = Duration::from_secs(self.auto_lock_secs);
        let remaining = timeout.saturating_sub(elapsed);
        let secs = if remaining.subsec_nanos() > 0 {
            remaining.as_secs().saturating_add(1).min(self.auto_lock_secs)
        } else {
            remaining.as_secs()
        };
        Some(secs)
    }
}

/// Thread-safe Rust-only wallet vault manager.
pub struct WalletManager {
    vault_path: PathBuf,
    kdf_params: KdfParams,
    state: Mutex<VaultRuntimeState>,
}

impl WalletManager {
    /// Creates a wallet manager bound to `vault_path` using production Argon2id parameters
    /// (64 MiB memory, 3 iterations, 1 lane).
    pub fn new(vault_path: PathBuf) -> Self {
        Self::with_kdf_params(vault_path, KdfParams::default())
    }

    /// Creates a wallet manager with explicit `KdfParams` (enforcing `MIN_ARGON2_M_COST_KIB`).
    pub fn with_kdf_params(vault_path: PathBuf, kdf_params: KdfParams) -> Self {
        let (network, rpc_url, auto_lock_secs) = load_vault_file(&vault_path)
            .ok()
            .filter(|v| v.network != Network::MainnetReserved)
            .map(|v| {
                let auto_lock_secs = vault_auto_lock_secs(&v);
                (v.network, v.rpc_url, auto_lock_secs)
            })
            .unwrap_or_else(|| {
                (
                    Network::Devnet,
                    DEFAULT_RPC_URL.to_string(),
                    DEFAULT_AUTO_LOCK_SECS,
                )
            });

        Self {
            vault_path,
            kdf_params,
            state: Mutex::new(VaultRuntimeState {
                network,
                rpc_url,
                auto_lock_secs,
                last_activity: None,
                unlocked: None,
                previews: HashMap::new(),
                airgap_previews: HashMap::new(),
            }),
        }
    }

    /// Resolves the OS-appropriate default path for `vault.eleva.json`.
    pub fn default_vault_path() -> PathBuf {
        let base = dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("ElevaWallet").join(VAULT_FILENAME)
    }

    fn build_status_locked(
        &self,
        guard: &VaultRuntimeState,
        now: Instant,
    ) -> Result<WalletStatus, VaultError> {
        let file_opt = if self.vault_path.exists() {
            Some(load_vault_file(&self.vault_path)?)
        } else {
            None
        };
        let initialized = file_opt.is_some();
        let (unlocked, accounts, account_count) = match &guard.unlocked {
            Some(vault) => {
                let infos = public_accounts(&vault.accounts, guard.network)?;
                let count = infos.len();
                (true, infos, count)
            }
            None => {
                let count = file_opt.as_ref().map_or(0, |f| f.accounts.len());
                (false, Vec::new(), count)
            }
        };

        Ok(WalletStatus {
            initialized,
            unlocked,
            network: guard.network,
            chain_id_hex: format_chain_id_hex(guard.network),
            rpc_url: guard.rpc_url.clone(),
            account_count,
            accounts,
            vault_path: self.vault_path.display().to_string(),
            auto_lock_secs: guard.auto_lock_secs,
            idle_remaining_secs: guard.idle_remaining_secs_at(now),
        })
    }

    /// Checks idle timeout at `Instant::now()` and locks/zeroizes keys if expired.
    pub fn enforce_idle_timeout(&self) -> Result<bool, VaultError> {
        self.enforce_idle_timeout_at(Instant::now())
    }

    /// Deterministic idle-timeout check evaluated at `now`.
    /// Returns `true` if the vault was unlocked and automatically locked & zeroized.
    pub fn enforce_idle_timeout_at(&self, now: Instant) -> Result<bool, VaultError> {
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        Ok(guard.enforce_idle_timeout_at(now))
    }

    /// Returns public wallet status (never includes secrets), enforcing idle timeout first
    /// without resetting the inactivity clock.
    pub fn status(&self) -> Result<WalletStatus, VaultError> {
        self.status_at(Instant::now())
    }

    /// Deterministic status check evaluated at `now`.
    pub fn status_at(&self, now: Instant) -> Result<WalletStatus, VaultError> {
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        self.build_status_locked(&guard, now)
    }

    /// Checks idle expiration first; if still unlocked refreshes `last_activity`, otherwise
    /// returns `unlocked: false` so the UI immediately transitions to the Lock screen.
    pub fn touch_activity(&self) -> Result<WalletStatus, VaultError> {
        self.touch_activity_at(Instant::now())
    }

    /// Deterministic activity touch evaluated at `now`.
    pub fn touch_activity_at(&self, now: Instant) -> Result<WalletStatus, VaultError> {
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        if guard.unlocked.is_some() {
            guard.last_activity = Some(now);
        }
        self.build_status_locked(&guard, now)
    }

    /// Configures the automatic idle vault lock timeout (`30..=3600` seconds so auto-lock can
    /// never be disabled) and refreshes activity.
    ///
    /// Once a vault exists this requires the wallet to be unlocked: the timeout is stored in the
    /// v2-authenticated metadata and re-sealed under the vault key, so it cannot be lengthened
    /// by editing the file.
    pub fn set_auto_lock_timeout(&self, secs: u64) -> Result<WalletStatus, VaultError> {
        self.set_auto_lock_timeout_at(secs, Instant::now())
    }

    /// Deterministic auto-lock timeout update evaluated at `now`.
    pub fn set_auto_lock_timeout_at(
        &self,
        secs: u64,
        now: Instant,
    ) -> Result<WalletStatus, VaultError> {
        let validated = validate_auto_lock_secs(secs)?;
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        if guard.enforce_idle_timeout_at(now) {
            return self.build_status_locked(&guard, now);
        }

        if self.vault_path.exists() {
            let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
            update_vault_metadata(&self.vault_path, &vault.vault_key, |file| {
                file.auto_lock_secs = Some(validated);
            })?;
        }
        guard.auto_lock_secs = validated;
        if guard.unlocked.is_some() {
            guard.last_activity = Some(now);
        }
        self.build_status_locked(&guard, now)
    }

    /// Generates a brand-new 24-word BIP-39 mnemonic, encrypts the vault to disk using
    /// Argon2id + AES-256-GCM, unlocks Account #0, and returns the mnemonic strictly once.
    pub fn create_wallet(
        &self,
        password: &str,
        network: Network,
        label: Option<String>,
    ) -> Result<CreateWalletResponse, VaultError> {
        validate_active_network(network)?;
        validate_password(password)?;
        if self.vault_path.exists() {
            return Err(VaultError::AlreadyInitialized);
        }

        let (hd, mnemonic_phrase) = HdWallet::generate("")?;
        let acct_label = normalize_label(label.as_deref(), 0);
        let keypair = hd.derive_account(0, SignatureAlgorithm::MlDsa87)?;
        let unlocked_accounts = vec![UnlockedAccount {
            index: 0,
            label: acct_label,
            keypair,
        }];

        let (rpc_url, auto_lock_secs) = {
            let guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
            (guard.rpc_url.clone(), guard.auto_lock_secs)
        };

        let (vault_file, vault_key) = encrypt_vault_file(
            mnemonic_phrase.as_str(),
            password,
            self.kdf_params,
            network,
            &rpc_url,
            auto_lock_secs,
            &unlocked_accounts,
        )?;
        save_vault_file(&self.vault_path, &vault_file)?;

        let public_list = public_accounts(&unlocked_accounts, network)?;
        let mnemonic_once = mnemonic_phrase.as_str().to_string();

        {
            let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
            guard.network = network;
            guard.clear_previews();
            guard.unlocked = Some(UnlockedVault {
                hd,
                accounts: unlocked_accounts,
                vault_key,
            });
            guard.last_activity = Some(Instant::now());
        }

        Ok(CreateWalletResponse {
            mnemonic_once,
            warning: "Write these 24 words down offline and store them securely. This phrase is shown ONLY ONCE and is never logged or transmitted. Experimental Devnet/Testnet software — do not use for real funds.".to_string(),
            network,
            chain_id_hex: format_chain_id_hex(network),
            rpc_url,
            accounts: public_list,
        })
    }

    /// Recovers a wallet from an existing 24-word BIP-39 mnemonic, deterministically derives
    /// accounts `0..account_count` via HKDF-SHA384 -> ML-DSA-87, encrypts to disk, and unlocks.
    pub fn recover_wallet(
        &self,
        mnemonic: &str,
        password: &str,
        network: Network,
        account_count: u32,
    ) -> Result<Vec<PublicAccountInfo>, VaultError> {
        validate_active_network(network)?;
        validate_password(password)?;
        if self.vault_path.exists() {
            return Err(VaultError::AlreadyInitialized);
        }
        let count = account_count.clamp(1, MAX_INITIAL_ACCOUNTS);
        let normalized_phrase = Zeroizing::new(
            mnemonic
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        );
        let hd = HdWallet::from_mnemonic(&normalized_phrase, "")?;

        let mut unlocked_accounts = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let keypair = hd.derive_account(idx, SignatureAlgorithm::MlDsa87)?;
            unlocked_accounts.push(UnlockedAccount {
                index: idx,
                label: normalize_label(None, idx),
                keypair,
            });
        }

        let (rpc_url, auto_lock_secs) = {
            let guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
            (guard.rpc_url.clone(), guard.auto_lock_secs)
        };

        let (vault_file, vault_key) = encrypt_vault_file(
            &normalized_phrase,
            password,
            self.kdf_params,
            network,
            &rpc_url,
            auto_lock_secs,
            &unlocked_accounts,
        )?;
        save_vault_file(&self.vault_path, &vault_file)?;

        let public_list = public_accounts(&unlocked_accounts, network)?;

        {
            let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
            guard.network = network;
            guard.clear_previews();
            guard.unlocked = Some(UnlockedVault {
                hd,
                accounts: unlocked_accounts,
                vault_key,
            });
            guard.last_activity = Some(Instant::now());
        }

        Ok(public_list)
    }

    /// Decrypts the encrypted vault file from disk, verifies derived public key addresses
    /// against persisted metadata, and loads zeroizing keys into memory.
    pub fn unlock_wallet(&self, password: &str) -> Result<Vec<PublicAccountInfo>, VaultError> {
        if !self.vault_path.exists() {
            return Err(VaultError::NotInitialized);
        }
        if password.is_empty() {
            return Err(VaultError::DecryptionFailed);
        }

        let mut vault_file = load_vault_file(&self.vault_path)?;
        validate_active_network(vault_file.network)?;
        let (mnemonic, vault_key) = decrypt_vault_mnemonic(&vault_file, password)?;
        let hd = HdWallet::from_mnemonic(&mnemonic, "")?;

        if vault_file.accounts.is_empty() || vault_file.accounts.len() > MAX_VAULT_ACCOUNTS {
            return Err(VaultError::IntegrityMismatch(
                "invalid account list length in vault file".into(),
            ));
        }

        let mut unlocked_accounts = Vec::with_capacity(vault_file.accounts.len());
        for (expected_pos, meta) in vault_file.accounts.iter().enumerate() {
            if meta.index as usize != expected_pos {
                return Err(VaultError::IntegrityMismatch(format!(
                    "non-sequential account index {} at slot {expected_pos}",
                    meta.index
                )));
            }
            let alg = SignatureAlgorithm::from_u8(meta.sig_alg)?;
            let keypair = hd.derive_account(meta.index, alg)?;
            let derived_hex = Address::from_public_key(keypair.public_key()).to_hex();
            if derived_hex != meta.address_hex {
                return Err(VaultError::IntegrityMismatch(format!(
                    "derived address for account #{} does not match vault metadata",
                    meta.index
                )));
            }
            unlocked_accounts.push(UnlockedAccount {
                index: meta.index,
                label: meta.label.clone(),
                keypair,
            });
        }

        // Migrate legacy v1 files: re-seal under the v2 AAD that authenticates the metadata.
        if vault_file.version == LEGACY_VAULT_VERSION_V1 {
            vault_file.version = VAULT_VERSION;
            // A v1 file may carry the (then unauthenticated) auto-lock timeout written by
            // v0.2.0; keep it within bounds, from now on it is authenticated.
            vault_file.auto_lock_secs = vault_file.auto_lock_secs.map(sanitize_auto_lock_secs);
            seal_vault_payload(&mut vault_file, &vault_key, &mnemonic)?;
            save_vault_file(&self.vault_path, &vault_file)?;
        }
        drop(mnemonic);

        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        let active_network = vault_file.network;
        let public_list = public_accounts(&unlocked_accounts, active_network)?;
        guard.network = active_network;
        guard.auto_lock_secs = vault_auto_lock_secs(&vault_file);
        guard.rpc_url = vault_file.rpc_url;
        guard.clear_previews();
        guard.unlocked = Some(UnlockedVault {
            hd,
            accounts: unlocked_accounts,
            vault_key,
        });
        guard.last_activity = Some(Instant::now());

        Ok(public_list)
    }

    /// Drops and zeroizes all in-memory master seed and ML-DSA-87 secret key material.
    pub fn lock_wallet(&self) -> Result<WalletStatus, VaultError> {
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.lock();
        self.build_status_locked(&guard, Instant::now())
    }

    /// Deterministically derives the next HKDF-SHA384 ML-DSA-87 account and updates vault metadata.
    pub fn add_account(&self, label: Option<String>) -> Result<Vec<PublicAccountInfo>, VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let network = guard.network;
        let vault = guard.unlocked.as_mut().ok_or(VaultError::Locked)?;

        if vault.accounts.len() >= MAX_VAULT_ACCOUNTS {
            return Err(VaultError::AccountLimitReached);
        }

        let next_index = u32::try_from(vault.accounts.len())
            .map_err(|_| VaultError::AccountLimitReached)?;
        let acct_label = normalize_label(label.as_deref(), next_index);
        let keypair = vault
            .hd
            .derive_account(next_index, SignatureAlgorithm::MlDsa87)?;
        let addr_hex = Address::from_public_key(keypair.public_key()).to_hex();

        let vault_key = &vault.vault_key;
        update_vault_metadata(&self.vault_path, vault_key, |file| {
            file.accounts.push(VaultAccountMetadata {
                index: next_index,
                label: acct_label.clone(),
                address_hex: addr_hex,
                sig_alg: SignatureAlgorithm::MlDsa87.to_u8(),
            });
        })?;

        vault.accounts.push(UnlockedAccount {
            index: next_index,
            label: acct_label,
            keypair,
        });

        let public_list = public_accounts(&vault.accounts, network)?;
        guard.last_activity = Some(Instant::now());
        Ok(public_list)
    }

    /// Switches between experimental `Devnet` (`delv1...`) and `Testnet` (`telv1...`) plus custom RPC URL,
    /// persisting metadata and re-encoding Bech32m addresses for the active network.
    ///
    /// Once a vault exists this requires the wallet to be unlocked: the new network/RPC URL is
    /// re-authenticated under the vault key, so nobody can redirect the wallet without it.
    pub fn set_network(&self, network: Network, rpc_url: &str) -> Result<WalletStatus, VaultError> {
        validate_active_network(network)?;
        let normalized_url = normalize_rpc_url(rpc_url)?;
        let now = Instant::now();

        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        if self.vault_path.exists() {
            let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
            update_vault_metadata(&self.vault_path, &vault.vault_key, |file| {
                file.network = network;
                file.rpc_url = normalized_url.clone();
            })?;
        }
        guard.network = network;
        guard.rpc_url = normalized_url;
        guard.clear_previews();
        if guard.unlocked.is_some() {
            guard.last_activity = Some(now);
        }

        self.build_status_locked(&guard, now)
    }

    /// Exports an `EncryptedKeystore` JSON backup (Argon2id + AES-256-GCM) for a single account.
    /// Plaintext private keys are never exported. The current vault password is required (an
    /// unlocked session alone is not enough to take the key out of the wallet).
    pub fn export_encrypted_backup(
        &self,
        account_index: u32,
        vault_password: &str,
        backup_password: &str,
    ) -> Result<EncryptedBackupResponse, VaultError> {
        validate_password(backup_password)?;
        {
            let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
            guard.enforce_idle_timeout_at(Instant::now());
            if guard.unlocked.is_none() {
                return Err(VaultError::Locked);
            }
        }
        self.verify_vault_password(vault_password)?;
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(Instant::now());
        let network = guard.network;
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;

        let keystore = EncryptedKeystore::encrypt_keypair_with_params(
            &acct.label,
            network,
            &acct.keypair,
            backup_password,
            self.kdf_params,
        )?;
        let keystore_json = serde_json::to_string_pretty(&keystore)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;

        let short_prefix = &keystore.address_hex[..12.min(keystore.address_hex.len())];
        let filename = format!(
            "eleva-keystore-{}-acct{}-{short_prefix}.json",
            network.hrp_str(),
            acct.index
        );
        guard.last_activity = Some(Instant::now());

        Ok(EncryptedBackupResponse {
            filename,
            keystore_json,
            address_bech32m: keystore.address_bech32m,
            kdf: keystore.kdf,
            cipher: keystore.cipher,
        })
    }

    /// Checks `password` against the on-disk vault (Argon2id + AEAD open). Never caches it.
    pub fn verify_vault_password(&self, password: &str) -> Result<(), VaultError> {
        if password.is_empty() {
            return Err(VaultError::DecryptionFailed);
        }
        let vault_file = load_vault_file(&self.vault_path)?;
        let _ = decrypt_vault_mnemonic(&vault_file, password)?;
        Ok(())
    }

    fn account_rpc_context_inner(
        &self,
        account_index: u32,
        refresh_activity: bool,
    ) -> Result<(String, Network, String), VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;
        let addr = Address::from_public_key(acct.keypair.public_key()).to_bech32m(guard.network)?;
        let rpc_url = normalize_rpc_url(&guard.rpc_url)?;
        let res = (addr, guard.network, rpc_url);
        if refresh_activity {
            guard.last_activity = Some(now);
        }
        Ok(res)
    }

    /// Returns the Bech32m address, active network, and RPC URL for an unlocked account index.
    /// Enforces idle timeout without resetting the inactivity clock (safe for background polling).
    ///
    /// The RPC URL is re-validated here so a vault written by an older build with a remote
    /// plain-`http://` endpoint is refused until the user sets an `https://` URL.
    pub fn account_rpc_context(
        &self,
        account_index: u32,
    ) -> Result<(String, Network, String), VaultError> {
        self.account_rpc_context_inner(account_index, false)
    }

    /// Validates transfer parameters against live node state and constructs a human-verifiable
    /// `TransferConfirmationPreview` before any ML-DSA-87 signature is produced.
    #[allow(clippy::too_many_arguments)]
    pub fn build_transfer_preview(
        &self,
        account_index: u32,
        recipient_bech32m: &str,
        amount_elv: &str,
        fee_elv: &str,
        memo: &str,
        account_dto: &RpcAccountDto,
        status_dto: &RpcNetworkStatusDto,
    ) -> Result<TransferConfirmationPreview, VaultError> {
        let (sender_bech32m, network, _rpc_url) = self.account_rpc_context_inner(account_index, true)?;

        if status_dto.network != network || status_dto.chain_id != network.chain_id() {
            return Err(VaultError::NetworkMismatch(format!(
                "wallet is configured for {:?} ({}) but RPC node is serving {:?} ({})",
                network,
                format_chain_id_hex(network),
                status_dto.network,
                status_dto.chain_id_hex
            )));
        }

        let recipient_trimmed = recipient_bech32m.trim();
        if let Ok((recipient_net, _)) = Address::from_bech32m(recipient_trimmed)
            && recipient_net != network
        {
            return Err(VaultError::NetworkMismatch(format!(
                "recipient address belongs to {:?} ({}1...) but wallet is on {:?} ({}1...)",
                recipient_net,
                recipient_net.hrp_str(),
                network,
                network.hrp_str()
            )));
        }
        let recipient_addr = Address::from_bech32m_for(recipient_trimmed, network)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid recipient address: {e}")))?;
        if recipient_addr.is_zero() {
            return Err(VaultError::InvalidTransfer(
                "zero address is not a valid recipient".into(),
            ));
        }

        let amount_atomic = parse_elv(amount_elv)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid amount: {e}")))?;
        if amount_atomic == 0 {
            return Err(VaultError::InvalidTransfer(
                "transfer amount must be greater than 0 ELV".into(),
            ));
        }

        let fee_atomic = parse_elv(fee_elv)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid fee: {e}")))?;
        if fee_atomic < status_dto.min_tx_fee_atomic {
            return Err(VaultError::InvalidTransfer(format!(
                "fee {} is below the node minimum fee {}",
                format_elv(fee_atomic),
                status_dto.min_tx_fee_elv
            )));
        }
        let fee_ceiling = fee_ceiling_atomic(status_dto.min_tx_fee_atomic);
        if fee_atomic > fee_ceiling {
            return Err(VaultError::InvalidTransfer(format!(
                "fee {} exceeds the sanity ceiling of {} ({MAX_FEE_MULTIPLE_OF_MIN}x the node minimum fee)",
                format_elv(fee_atomic),
                format_elv(fee_ceiling)
            )));
        }

        let memo_bytes = memo.len();
        if memo_bytes > MAX_MEMO_BYTES {
            return Err(VaultError::InvalidTransfer(format!(
                "memo is {memo_bytes} bytes; maximum allowed is {MAX_MEMO_BYTES} bytes"
            )));
        }

        let total_debit_atomic = amount_atomic
            .checked_add(fee_atomic)
            .ok_or_else(|| VaultError::InvalidTransfer("amount + fee overflow".into()))?;

        // Account for any outgoing pending transactions already queued in the mempool.
        let mut pending_outgoing_debit: u64 = 0;
        let mut pending_sender_nonces = HashSet::new();
        for tx in &account_dto.pending_txs {
            if tx.sender_bech32m == sender_bech32m {
                pending_sender_nonces.insert(tx.nonce);
                let tx_debit = tx.amount_atomic.saturating_add(tx.fee_atomic);
                pending_outgoing_debit = pending_outgoing_debit.saturating_add(tx_debit);
            }
        }

        let available_balance_atomic = account_dto
            .balance_atomic
            .saturating_sub(pending_outgoing_debit);

        if available_balance_atomic < total_debit_atomic {
            return Err(VaultError::InsufficientBalance {
                available: format_elv(available_balance_atomic),
                required: format_elv(total_debit_atomic),
            });
        }

        let mut next_nonce = account_dto.nonce;
        while pending_sender_nonces.contains(&next_nonce) {
            next_nonce = next_nonce.saturating_add(1);
        }

        // Exact canonical ECBE encoded size for an ML-DSA-87 v1 transfer:
        // unsigned: version(1) + chain_id(8) + tx_type(1) + sender(34) + recipient(34)
        //           + amount(8) + fee(8) + nonce(8) + memo_len(4) + memo + sig_alg(1) = 107 + memo_bytes
        // envelope: pk_len(4) + 2592 + sig_len(4) + 4627 = 7227
        let estimated_tx_bytes = 107 + memo_bytes + 4 + ML_DSA_87_PK_LEN + 4 + eleva_crypto::ML_DSA_87_SIG_LEN;

        let preview_id = self.store_pending_transfer(PendingTransfer {
            account_index,
            network,
            recipient: recipient_addr,
            amount_atomic,
            fee_atomic,
            nonce: next_nonce,
            memo: memo.to_string(),
            created_at: Instant::now(),
        })?;

        Ok(TransferConfirmationPreview {
            preview_id,
            account_index,
            sender: sender_bech32m,
            recipient: recipient_addr.to_bech32m(network)?,
            amount_elv: format_elv(amount_atomic),
            amount_atomic,
            fee_elv: format_elv(fee_atomic),
            fee_atomic,
            total_debit_elv: format_elv(total_debit_atomic),
            total_debit_atomic,
            available_balance_elv: format_elv(available_balance_atomic),
            available_balance_atomic,
            nonce: next_nonce,
            chain_id: network.chain_id(),
            chain_id_hex: format_chain_id_hex(network),
            network,
            memo: memo.to_string(),
            memo_bytes,
            sig_alg: SignatureAlgorithm::MlDsa87.name().to_string(),
            estimated_tx_bytes,
            min_tx_fee_elv: status_dto.min_tx_fee_elv.clone(),
        })
    }

    fn store_pending_transfer(&self, pending: PendingTransfer) -> Result<String, VaultError> {
        let id = new_preview_id()?;
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard
            .previews
            .retain(|_, p| p.created_at.elapsed() < TRANSFER_PREVIEW_TTL);
        while guard.previews.len() >= MAX_PENDING_PREVIEWS {
            let Some(oldest) = guard
                .previews
                .iter()
                .min_by_key(|(_, p)| p.created_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.previews.remove(&oldest);
        }
        guard.previews.insert(id.clone(), pending);
        Ok(id)
    }

    /// Signs (hedged NIST FIPS 204 ML-DSA-87), locally self-verifies, and ECBE-encodes the
    /// transfer captured by `preview_id` inside Rust without ever exposing secret keys.
    ///
    /// The preview is consumed on the first attempt (single use) and must be younger than
    /// [`TRANSFER_PREVIEW_TTL`]; the network must not have changed since the preview.
    pub fn sign_previewed_transfer(
        &self,
        preview_id: &str,
    ) -> Result<(Transaction, String, String, String, String), VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        if guard.unlocked.is_none() {
            return Err(VaultError::Locked);
        }
        let pending = guard
            .previews
            .remove(preview_id)
            .ok_or(VaultError::PreviewExpired)?;
        if pending.created_at.elapsed() >= TRANSFER_PREVIEW_TTL {
            return Err(VaultError::PreviewExpired);
        }
        let network = guard.network;
        if pending.network != network {
            return Err(VaultError::NetworkMismatch(format!(
                "wallet switched from {:?} to {:?} after the preview",
                pending.network, network
            )));
        }
        let rpc_url = normalize_rpc_url(&guard.rpc_url)?;
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(pending.account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(pending.account_index))?;

        let sender_addr = Address::from_public_key(acct.keypair.public_key());
        let sender_bech32m = sender_addr.to_bech32m(network)?;
        let canonical_recipient = pending.recipient.to_bech32m(network)?;

        let unsigned = UnsignedTransaction::new_transfer(
            network.chain_id(),
            sender_addr,
            pending.recipient,
            pending.amount_atomic,
            pending.fee_atomic,
            pending.nonce,
            pending.memo.as_bytes().to_vec(),
            SignatureAlgorithm::MlDsa87,
        )?;

        let tx = unsigned.sign(&acct.keypair)?;
        // Self-verify ML-DSA-87 signature & protocol invariants before broadcasting.
        tx.verify_stateless(network.chain_id(), 0)?;
        let raw_bytes = tx.encode_canonical()?;
        let raw_hex = hex::encode(raw_bytes);
        guard.last_activity = Some(Instant::now());

        Ok((tx, raw_hex, rpc_url, sender_bech32m, canonical_recipient))
    }

    /// Returns the configured active `(Network, rpc_url)` without requiring an unlocked vault.
    /// The RPC URL is re-validated (remote hosts must use `https://`).
    pub fn rpc_context(&self) -> Result<(Network, String), VaultError> {
        let guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        Ok((guard.network, normalize_rpc_url(&guard.rpc_url)?))
    }

    /// Exports a public [`WatchOnlyAccount`] JSON structure (with SHA-384 integrity checksum
    /// and zero secret material) for the specified unlocked account index.
    pub fn export_watch_only_account(
        &self,
        account_index: u32,
    ) -> Result<WatchOnlyAccount, VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let network = guard.network;
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;

        let watch = WatchOnlyAccount::from_public_key(
            acct.keypair.public_key(),
            network,
            acct.label.clone(),
        )?;
        watch.verify()?;
        guard.last_activity = Some(Instant::now());
        Ok(watch)
    }

    /// Prepares an unsigned air-gap signing package (`ELEVA-OFFLINE-TX-v1`) with visual SAS
    /// fingerprint. Works WITHOUT an unlocked private key so online watch-only hosts can
    /// build unsigned transactions safely.
    pub fn prepare_unsigned_airgap_tx(
        &self,
        from_address: &str,
        to_address: &str,
        amount_elv: &str,
        fee_elv: &str,
        nonce: u64,
        memo: &str,
    ) -> Result<UnsignedSigningPackage, VaultError> {
        let (sender_net, sender_addr) = Address::from_bech32m(from_address.trim())
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid sender address: {e}")))?;
        validate_active_network(sender_net)?;

        let (recipient_net, recipient_addr) = Address::from_bech32m(to_address.trim())
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid recipient address: {e}")))?;
        validate_active_network(recipient_net)?;

        if sender_net != recipient_net {
            return Err(VaultError::NetworkMismatch(format!(
                "sender belongs to {:?} ({}1...) while recipient belongs to {:?} ({}1...)",
                sender_net,
                sender_net.hrp_str(),
                recipient_net,
                recipient_net.hrp_str()
            )));
        }
        if sender_addr.is_zero() || recipient_addr.is_zero() {
            return Err(VaultError::InvalidTransfer(
                "zero address is not permitted in air-gap transfers".into(),
            ));
        }

        let amount_atomic = parse_elv(amount_elv)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid amount: {e}")))?;
        if amount_atomic == 0 {
            return Err(VaultError::InvalidTransfer(
                "transfer amount must be greater than 0 ELV".into(),
            ));
        }
        let fee_atomic = parse_elv(fee_elv)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid fee: {e}")))?;

        let memo_bytes = memo.as_bytes().to_vec();
        if memo_bytes.len() > MAX_MEMO_BYTES {
            return Err(VaultError::InvalidTransfer(format!(
                "memo is {} bytes; maximum allowed is {MAX_MEMO_BYTES} bytes",
                memo_bytes.len()
            )));
        }

        let alg = sender_addr.algorithm()?;
        let unsigned = UnsignedTransaction::new_transfer(
            sender_net.chain_id(),
            sender_addr,
            recipient_addr,
            amount_atomic,
            fee_atomic,
            nonce,
            memo_bytes,
            alg,
        )?;

        let pkg = UnsignedSigningPackage::from_unsigned_tx(&unsigned, sender_net)?;
        pkg.verify_and_extract()?;
        Ok(pkg)
    }

    /// Parses and runs full anti-deception verification on an unsigned air-gap package JSON
    /// inside Rust before displaying it to the user for offline signing approval.
    pub fn inspect_unsigned_airgap_package(
        &self,
        package_json: &str,
    ) -> Result<UnsignedSigningPackage, VaultError> {
        let pkg: UnsignedSigningPackage = serde_json::from_str(package_json.trim())
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid unsigned package JSON: {e}")))?;
        validate_active_network(pkg.network)?;
        pkg.verify_and_extract()?;
        Ok(pkg)
    }

    /// Verifies an unsigned air-gap package (anti-deception checks, network, signing account,
    /// fee ceiling) and stores it as a backend-held signing preview bound to `account_index`.
    ///
    /// The returned `preview_id` is the only input [`Self::sign_airgap_package_offline`]
    /// accepts: the package that is signed is the one verified and shown here, never one
    /// re-sent from the WebView. Requires an unlocked vault.
    pub fn preview_airgap_signature(
        &self,
        package_json: &str,
        account_index: u32,
    ) -> Result<AirGapSigningPreview, VaultError> {
        let package = self.inspect_unsigned_airgap_package(package_json)?;
        let unsigned_tx = package.verify_and_extract()?;
        let fee_ceiling = fee_ceiling_atomic(DEFAULT_MIN_TX_FEE);
        if unsigned_tx.fee > fee_ceiling {
            return Err(VaultError::InvalidTransfer(format!(
                "fee {} exceeds the sanity ceiling of {} ({MAX_FEE_MULTIPLE_OF_MIN}x the protocol minimum fee)",
                format_elv(unsigned_tx.fee),
                format_elv(fee_ceiling)
            )));
        }

        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let active_network = guard.network;
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;
        if package.network != active_network {
            return Err(VaultError::NetworkMismatch(format!(
                "unsigned package targets {:?} ({}1...) but wallet is configured for {:?} ({}1...)",
                package.network,
                package.network.hrp_str(),
                active_network,
                active_network.hrp_str()
            )));
        }
        let signer_addr = Address::from_public_key(acct.keypair.public_key());
        if signer_addr != unsigned_tx.sender || acct.keypair.algorithm() != unsigned_tx.sig_alg {
            return Err(VaultError::InvalidTransfer(format!(
                "package sender {} is not account #{} ({})",
                package.sender_bech32m,
                account_index,
                signer_addr.to_bech32m(active_network)?
            )));
        }

        let preview_id = new_preview_id()?;
        guard
            .airgap_previews
            .retain(|_, p| p.created_at.elapsed() < TRANSFER_PREVIEW_TTL);
        while guard.airgap_previews.len() >= MAX_PENDING_PREVIEWS {
            let Some(oldest) = guard
                .airgap_previews
                .iter()
                .min_by_key(|(_, p)| p.created_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.airgap_previews.remove(&oldest);
        }
        guard.airgap_previews.insert(
            preview_id.clone(),
            PendingAirGapSignature {
                account_index,
                network: active_network,
                package: package.clone(),
                created_at: now,
            },
        );
        guard.last_activity = Some(now);
        Ok(AirGapSigningPreview {
            preview_id,
            account_index,
            package,
        })
    }

    /// Signs the air-gap package captured by `preview_id` offline inside Rust memory with the
    /// bound account's ML-DSA-87 key and self-verifies the result.
    ///
    /// The preview is consumed on the first attempt (single use) and must be younger than
    /// [`TRANSFER_PREVIEW_TTL`]; the network must not have changed since the preview.
    pub fn sign_airgap_package_offline(
        &self,
        preview_id: &str,
    ) -> Result<SignedBroadcastPackage, VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        if guard.unlocked.is_none() {
            return Err(VaultError::Locked);
        }
        let pending = guard
            .airgap_previews
            .remove(preview_id)
            .ok_or(VaultError::PreviewExpired)?;
        if pending.created_at.elapsed() >= TRANSFER_PREVIEW_TTL {
            return Err(VaultError::PreviewExpired);
        }
        let active_network = guard.network;
        if pending.network != active_network || pending.package.network != active_network {
            return Err(VaultError::NetworkMismatch(format!(
                "wallet switched from {:?} to {:?} after the preview",
                pending.network, active_network
            )));
        }
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(pending.account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(pending.account_index))?;

        let signed_pkg = SignedBroadcastPackage::sign_offline(&pending.package, &acct.keypair)?;
        signed_pkg.verify_and_extract(Some(&pending.package))?;
        guard.last_activity = Some(Instant::now());
        Ok(signed_pkg)
    }

    /// Strictly verifies a signed air-gap broadcast package (`ELEVA-SIGNED-TX-v1`), optionally
    /// cross-checking against the originating unsigned package to defeat package-swap attacks.
    /// Works without requiring an unlocked vault.
    pub fn verify_signed_airgap_package(
        &self,
        signed_json: &str,
        unsigned_json_opt: Option<&str>,
    ) -> Result<VerifiedAirGapSummary, VaultError> {
        let signed_pkg: SignedBroadcastPackage = serde_json::from_str(signed_json.trim())
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid signed package JSON: {e}")))?;
        validate_active_network(signed_pkg.network)?;

        let expected_unsigned = match unsigned_json_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let pkg: UnsignedSigningPackage = serde_json::from_str(raw).map_err(|e| {
                    VaultError::InvalidTransfer(format!("invalid unsigned package JSON: {e}"))
                })?;
                Some(pkg)
            }
            None => None,
        };

        let tx = signed_pkg.verify_and_extract(expected_unsigned.as_ref())?;
        let encoded_bytes = tx.encoded_size()?;
        let sender = tx.unsigned.sender.to_bech32m(signed_pkg.network)?;
        let recipient = tx.unsigned.recipient.to_bech32m(signed_pkg.network)?;

        Ok(VerifiedAirGapSummary {
            tx_id: signed_pkg.tx_id,
            network: signed_pkg.network,
            chain_id: signed_pkg.chain_id,
            sender,
            recipient,
            amount_elv: format_elv(tx.unsigned.amount),
            amount_atomic: tx.unsigned.amount,
            fee_elv: format_elv(tx.unsigned.fee),
            fee_atomic: tx.unsigned.fee,
            nonce: tx.unsigned.nonce,
            memo: String::from_utf8_lossy(&tx.unsigned.memo).into_owned(),
            algorithm: tx.unsigned.sig_alg.name().to_string(),
            sas_fingerprint: signed_pkg.sas_fingerprint,
            encoded_bytes,
            cross_checked_unsigned: expected_unsigned.is_some(),
            raw_tx_hex: signed_pkg.signed_ecbe_hex,
        })
    }
}

/// Random 128-bit hex identifier for a backend-held signing preview.
fn new_preview_id() -> Result<String, VaultError> {
    let mut id_bytes = [0u8; 16];
    getrandom::fill(&mut id_bytes).map_err(|_| CryptoError::RngFailure)?;
    Ok(hex::encode(id_bytes))
}

/// Highest fee the wallet will sign for a node whose minimum fee is `min_fee_atomic`.
pub fn fee_ceiling_atomic(min_fee_atomic: u64) -> u64 {
    min_fee_atomic
        .max(1)
        .saturating_mul(MAX_FEE_MULTIPLE_OF_MIN)
}

/// Parses a network label from IPC (`"Devnet"` / `"Testnet"`), rejecting reserved Mainnet.
pub fn parse_wallet_network(raw: &str) -> Result<Network, VaultError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "devnet" => Ok(Network::Devnet),
        "testnet" => Ok(Network::Testnet),
        other => Err(VaultError::UnsupportedNetwork(other.to_string())),
    }
}

/// Validates and normalizes an RPC endpoint URL.
///
/// `https://` is required for every host except loopback (`localhost`, `127.0.0.0/8`, `[::1]`),
/// where plain `http://` is allowed for a local node. Credentials in the URL are rejected.
pub fn normalize_rpc_url(raw: &str) -> Result<String, VaultError> {
    let invalid = || VaultError::InvalidRpcUrl(raw.to_string());
    let trimmed = raw.trim().trim_end_matches('/');
    let (is_https, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(invalid());
    };
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    if host.is_empty() {
        return Err(invalid());
    }
    if !is_https && !is_loopback_host(host) {
        return Err(invalid());
    }
    Ok(trimmed.to_string())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_active_network(network: Network) -> Result<(), VaultError> {
    match network {
        Network::Devnet | Network::Testnet => Ok(()),
        Network::MainnetReserved => Err(VaultError::UnsupportedNetwork(
            "MainnetReserved (not launched)".into(),
        )),
    }
}

fn validate_password(password: &str) -> Result<(), VaultError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(VaultError::WeakPassword);
    }
    Ok(())
}

fn validate_auto_lock_secs(secs: u64) -> Result<u64, VaultError> {
    if !(MIN_AUTO_LOCK_SECS..=MAX_AUTO_LOCK_SECS).contains(&secs) {
        return Err(VaultError::InvalidAutoLockTimeout(secs));
    }
    Ok(secs)
}

/// The vault file's idle auto-lock timeout (default when absent, clamped to the valid range).
fn vault_auto_lock_secs(file: &EncryptedVaultFile) -> u64 {
    file.auto_lock_secs
        .map_or(DEFAULT_AUTO_LOCK_SECS, sanitize_auto_lock_secs)
}

fn sanitize_auto_lock_secs(secs: u64) -> u64 {
    if (MIN_AUTO_LOCK_SECS..=MAX_AUTO_LOCK_SECS).contains(&secs) {
        secs
    } else {
        DEFAULT_AUTO_LOCK_SECS
    }
}

fn normalize_label(label: Option<&str>, index: u32) -> String {
    match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => custom.chars().take(48).collect(),
        None => format!("Account #{}", index + 1),
    }
}

fn format_chain_id_hex(network: Network) -> String {
    format!("0x{:016x}", network.chain_id())
}

fn public_accounts(
    accounts: &[UnlockedAccount],
    network: Network,
) -> Result<Vec<PublicAccountInfo>, VaultError> {
    let mut out = Vec::with_capacity(accounts.len());
    for acct in accounts {
        let pk = acct.keypair.public_key();
        let addr = Address::from_public_key(pk);
        let digest = raw_sha384(pk.as_bytes());
        let pubkey_fingerprint = hex::encode(&digest.as_bytes()[..8]);
        let alg = pk.algorithm();

        out.push(PublicAccountInfo {
            index: acct.index,
            label: acct.label.clone(),
            address_bech32m: addr.to_bech32m(network)?,
            address_hex: addr.to_hex(),
            pubkey_fingerprint,
            pubkey_bytes: pk.as_bytes().len(),
            sig_alg: alg.name().to_string(),
            sig_alg_id: alg.to_u8(),
            derivation_path: format!("m/44'/9876'/{}/{}", alg.to_u8(), acct.index),
        });
    }
    Ok(out)
}

/// Legacy v1 AAD: only the version and KDF parameters were authenticated.
fn build_vault_aad_v1(version: u8, params: KdfParams) -> String {
    format!(
        "ELEVA-VAULT-v1|{version}|{}|{}|{}",
        params.m_cost_kib, params.t_cost, params.p_cost
    )
}

/// Everything in the vault file except the nonce and ciphertext, authenticated as AAD (v2).
#[derive(Serialize)]
struct VaultAadV2<'a> {
    version: u8,
    kdf: &'a str,
    kdf_params: KdfParams,
    salt_hex: &'a str,
    cipher: &'a str,
    network: Network,
    rpc_url: &'a str,
    accounts: &'a [VaultAccountMetadata],
    /// Skipped when absent, so v2 files written before the timeout existed keep their AAD.
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_lock_secs: Option<u64>,
}

fn build_vault_aad(file: &EncryptedVaultFile) -> Result<Vec<u8>, VaultError> {
    match file.version {
        LEGACY_VAULT_VERSION_V1 => Ok(build_vault_aad_v1(file.version, file.kdf_params).into_bytes()),
        VAULT_VERSION => {
            let body = serde_json::to_vec(&VaultAadV2 {
                version: file.version,
                kdf: &file.kdf,
                kdf_params: file.kdf_params,
                salt_hex: &file.salt_hex,
                cipher: &file.cipher,
                network: file.network,
                rpc_url: &file.rpc_url,
                accounts: &file.accounts,
                auto_lock_secs: file.auto_lock_secs,
            })
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
            let mut aad = b"ELEVA-VAULT-v2|".to_vec();
            aad.extend_from_slice(&body);
            Ok(aad)
        }
        other => Err(VaultError::IntegrityMismatch(format!(
            "unsupported vault version {other}"
        ))),
    }
}

fn derive_vault_key(
    password: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    // `validate` enforces both the security floor and the resource ceiling.
    let argon_params = params.validate()?;
    let mut derived_key = Zeroizing::new([0u8; 32]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *derived_key)
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(derived_key)
}

/// Encrypts `mnemonic` under `key` with a fresh nonce and the AAD of `file`'s current metadata.
fn seal_vault_payload(
    file: &mut EncryptedVaultFile,
    key: &Zeroizing<[u8; 32]>,
    mnemonic: &str,
) -> Result<(), VaultError> {
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::RngFailure)?;
    let payload = SecretVaultPayload {
        mnemonic: mnemonic.to_string(),
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| VaultError::Serialization(e.to_string()))?,
    );
    drop(payload);
    let aad = build_vault_aad(file)?;
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(**key));
    let ciphertext = cipher
        .encrypt(
            &Nonce::<U12>::from(nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;
    file.nonce_hex = hex::encode(nonce_bytes);
    file.ciphertext_hex = hex::encode(ciphertext);
    Ok(())
}

/// Decrypts the mnemonic with `key`, authenticating the file's metadata via the AAD.
fn open_vault_payload(
    file: &EncryptedVaultFile,
    key: &Zeroizing<[u8; 32]>,
) -> Result<Zeroizing<String>, VaultError> {
    let nonce_vec = hex::decode(&file.nonce_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid nonce hex".into()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| VaultError::IntegrityMismatch("nonce must be 12 bytes".into()))?;
    let ciphertext = hex::decode(&file.ciphertext_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid ciphertext hex".into()))?;
    let aad = build_vault_aad(file)?;
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(**key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::<U12>::from(nonce_arr),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );
    let payload: SecretVaultPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::DecryptionFailed)?;
    Ok(Zeroizing::new(payload.mnemonic))
}

fn encrypt_vault_file(
    mnemonic: &str,
    password: &str,
    kdf_params: KdfParams,
    network: Network,
    rpc_url: &str,
    auto_lock_secs: u64,
    accounts: &[UnlockedAccount],
) -> Result<(EncryptedVaultFile, Zeroizing<[u8; 32]>), VaultError> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| CryptoError::RngFailure)?;
    let key = derive_vault_key(password, &salt, kdf_params)
        .map_err(|e| match e {
            VaultError::DecryptionFailed => CryptoError::KeystoreEncryptionFailed.into(),
            other => other,
        })?;

    let metadata: Vec<VaultAccountMetadata> = accounts
        .iter()
        .map(|a| VaultAccountMetadata {
            index: a.index,
            label: a.label.clone(),
            address_hex: Address::from_public_key(a.keypair.public_key()).to_hex(),
            sig_alg: a.keypair.algorithm().to_u8(),
        })
        .collect();

    let mut file = EncryptedVaultFile {
        version: VAULT_VERSION,
        kdf: "argon2id-v19".to_string(),
        kdf_params,
        salt_hex: hex::encode(salt),
        cipher: "aes-256-gcm".to_string(),
        nonce_hex: String::new(),
        ciphertext_hex: String::new(),
        network,
        rpc_url: rpc_url.to_string(),
        auto_lock_secs: Some(sanitize_auto_lock_secs(auto_lock_secs)),
        accounts: metadata,
    };
    seal_vault_payload(&mut file, &key, mnemonic)?;
    Ok((file, key))
}

/// Derives the vault key from `password` and opens the payload (v1 or v2 AAD).
fn decrypt_vault_mnemonic(
    file: &EncryptedVaultFile,
    password: &str,
) -> Result<(Zeroizing<String>, Zeroizing<[u8; 32]>), VaultError> {
    if file.version != VAULT_VERSION && file.version != LEGACY_VAULT_VERSION_V1 {
        return Err(VaultError::IntegrityMismatch(format!(
            "unsupported vault version {}",
            file.version
        )));
    }
    if file.kdf != "argon2id-v19" || file.cipher != "aes-256-gcm" {
        return Err(VaultError::IntegrityMismatch(
            "unsupported vault KDF or AEAD cipher".into(),
        ));
    }
    let salt = hex::decode(&file.salt_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid salt hex".into()))?;
    if salt.len() != 32 {
        return Err(VaultError::IntegrityMismatch(
            "salt must be 32 bytes".into(),
        ));
    }
    let key = derive_vault_key(password, &salt, file.kdf_params)?;
    let mnemonic = open_vault_payload(file, &key)?;
    Ok((mnemonic, key))
}

/// Loads the vault, verifies it under `key`, applies `change` to its metadata, re-seals it
/// under the new AAD, and saves it atomically.
fn update_vault_metadata(
    path: &Path,
    key: &Zeroizing<[u8; 32]>,
    change: impl FnOnce(&mut EncryptedVaultFile),
) -> Result<(), VaultError> {
    let mut file = load_vault_file(path)?;
    let mnemonic = open_vault_payload(&file, key)?;
    change(&mut file);
    file.version = VAULT_VERSION;
    seal_vault_payload(&mut file, key, &mnemonic)?;
    save_vault_file(path, &file)
}

/// Writes the vault through `eleva_crypto::write_private_file_atomic` (0600, temp file + fsync +
/// rename), so a crash mid-write can never destroy the only copy of the encrypted mnemonic.
fn save_vault_file(path: &Path, file: &EncryptedVaultFile) -> Result<(), VaultError> {
    let json =
        serde_json::to_string_pretty(file).map_err(|e| VaultError::Serialization(e.to_string()))?;
    eleva_crypto::write_private_file_atomic(path, json.as_bytes())
        .map_err(|e| VaultError::Io(e.to_string()))
}

fn load_vault_file(path: &Path) -> Result<EncryptedVaultFile, VaultError> {
    let raw = fs::read_to_string(path).map_err(|e| VaultError::Io(e.to_string()))?;
    serde_json::from_str(&raw).map_err(|e| VaultError::IntegrityMismatch(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::RpcTransactionDto;
    use eleva_core::{BASE_UNITS_PER_ELV, DEFAULT_MIN_TX_FEE};
    use tempfile::TempDir;

    fn test_manager(dir: &TempDir) -> WalletManager {
        WalletManager::with_kdf_params(dir.path().join(VAULT_FILENAME), KdfParams::fast_test_params())
    }

    fn mock_status(network: Network) -> RpcNetworkStatusDto {
        RpcNetworkStatusDto {
            network,
            chain_id: network.chain_id(),
            chain_id_hex: format_chain_id_hex(network),
            consensus_mode: "SingleNode".to_string(),
            signature_algorithm: SignatureAlgorithm::MlDsa87.name().to_string(),
            hash_algorithm: "SHA-384 (NIST FIPS 180-4)".to_string(),
            tip_height: 12,
            tip_hash: "aa".repeat(48),
            genesis_hash: "bb".repeat(48),
            state_root: "cc".repeat(48),
            circulating_supply_atomic: 100_000_000 * BASE_UNITS_PER_ELV,
            circulating_supply_elv: format_elv(100_000_000 * BASE_UNITS_PER_ELV),
            max_supply_atomic: 100_000_000 * BASE_UNITS_PER_ELV,
            max_supply_elv: format_elv(100_000_000 * BASE_UNITS_PER_ELV),
            total_burned_atomic: 0,
            min_tx_fee_atomic: DEFAULT_MIN_TX_FEE,
            min_tx_fee_elv: format_elv(DEFAULT_MIN_TX_FEE),
            mempool_tx_count: 0,
            mempool_bytes: 0,
            active_peers: 0,
            finality_status: "SingleNodeLocal".to_string(),
            avg_block_time_ms: Some(2000.0),
            recent_tps: 0.5,
            uptime_secs: 60,
            faucet_enabled: true,
        }
    }

    fn funded_account(acct: &PublicAccountInfo, balance_elv: u64, nonce: u64) -> RpcAccountDto {
        RpcAccountDto {
            address_bech32m: acct.address_bech32m.clone(),
            address_hex: acct.address_hex.clone(),
            balance_atomic: balance_elv * BASE_UNITS_PER_ELV,
            balance_elv: format_elv(balance_elv * BASE_UNITS_PER_ELV),
            nonce,
            confirmed_tx_count: nonce as usize,
            confirmed_txs: vec![],
            pending_txs: vec![],
        }
    }

    /// Builds a backend-held preview for account 0 -> `recipient` on the manager's network.
    fn preview_from_first(
        mgr: &WalletManager,
        accounts: &[PublicAccountInfo],
        recipient: &str,
        amount: &str,
        fee: &str,
        memo: &str,
    ) -> Result<TransferConfirmationPreview, VaultError> {
        let network = mgr.status().expect("status").network;
        mgr.build_transfer_preview(
            0,
            recipient,
            amount,
            fee,
            memo,
            &funded_account(&accounts[0], 100, 0),
            &mock_status(network),
        )
    }

    fn vault_path(dir: &TempDir) -> PathBuf {
        dir.path().join(VAULT_FILENAME)
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn create_derive_lock_wrong_password_unlock_roundtrip() {
        let dir = TempDir::new().expect("tempdir");
        let mgr = test_manager(&dir);

        let initial_status = mgr.status().expect("status");
        assert!(!initial_status.initialized);
        assert!(!initial_status.unlocked);

        let created = mgr
            .create_wallet("strong-pq-password!", Network::Devnet, Some("Primary".into()))
            .expect("create_wallet");
        assert_eq!(created.mnemonic_once.split_whitespace().count(), 24);
        assert_eq!(created.accounts.len(), 1);
        assert!(created.accounts[0].address_bech32m.starts_with("delv1"));
        assert_eq!(created.accounts[0].label, "Primary");

        let accts2 = mgr.add_account(Some("Treasury".into())).expect("add acct 2");
        let accts3 = mgr.add_account(None).expect("add acct 3");
        assert_eq!(accts2.len(), 2);
        assert_eq!(accts3.len(), 3);
        assert_ne!(accts3[0].address_bech32m, accts3[1].address_bech32m);
        assert_ne!(accts3[1].address_bech32m, accts3[2].address_bech32m);

        // Lock wallet and confirm in-memory keys are wiped
        let locked = mgr.lock_wallet().expect("lock");
        assert!(locked.initialized);
        assert!(!locked.unlocked);
        assert_eq!(locked.account_count, 3);
        assert!(locked.accounts.is_empty());

        // Operations requiring keys must fail while locked
        assert!(matches!(mgr.add_account(None), Err(VaultError::Locked)));

        // Wrong password must fail
        assert!(matches!(
            mgr.unlock_wallet("wrong-password-123"),
            Err(VaultError::DecryptionFailed)
        ));

        // Correct password restores exact 3 accounts
        let unlocked = mgr.unlock_wallet("strong-pq-password!").expect("unlock");
        assert_eq!(unlocked, accts3);
    }

    #[test]
    fn sign_real_mldsa87_tx_and_verify_stateless() {
        let dir = TempDir::new().expect("tempdir");
        let mgr = test_manager(&dir);

        mgr.create_wallet("vault-pass-9876", Network::Devnet, None)
            .expect("create");
        let accounts = mgr.add_account(Some("Recipient".into())).expect("add acct");

        let preview = preview_from_first(
            &mgr,
            &accounts,
            &accounts[1].address_bech32m,
            "12.5",
            "0.00010000",
            "post-quantum transfer test",
        )
        .expect("preview");
        assert_eq!(preview.nonce, 0);
        let (tx, raw_hex, _rpc, sender, recipient) = mgr
            .sign_previewed_transfer(&preview.preview_id)
            .expect("sign_previewed_transfer");

        assert_eq!(sender, accounts[0].address_bech32m);
        assert_eq!(recipient, accounts[1].address_bech32m);

        // Stateless verification with real NIST FIPS 204 ML-DSA-87
        tx.verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
            .expect("stateless verify must succeed");

        // Canonical ECBE hex decode roundtrip
        let decoded = Transaction::decode_canonical(&hex::decode(&raw_hex).expect("hex"))
            .expect("decode_canonical");
        assert_eq!(decoded, tx);
        assert_eq!(decoded.encoded_size().expect("size"), 7334 + "post-quantum transfer test".len());

        // Cross-network recipient address must be rejected before anything can be signed
        let (_, addr1) = Address::from_bech32m(&accounts[1].address_bech32m).expect("parse");
        let testnet_recipient = addr1.to_bech32m(Network::Testnet).expect("testnet bech32m");
        assert!(matches!(
            preview_from_first(&mgr, &accounts, &testnet_recipient, "1", "0.0001", ""),
            Err(VaultError::NetworkMismatch(_))
        ));
    }

    #[test]
    fn recover_exact_identical_mldsa87_addresses_from_mnemonic() {
        let dir_a = TempDir::new().expect("dir_a");
        let mgr_a = test_manager(&dir_a);
        let created = mgr_a
            .create_wallet("pass-alpha-123", Network::Testnet, None)
            .expect("create");
        mgr_a.add_account(None).expect("acct 1");
        let expected = mgr_a.add_account(None).expect("acct 2");
        assert_eq!(expected.len(), 3);
        assert!(expected[0].address_bech32m.starts_with("telv1"));

        let dir_b = TempDir::new().expect("dir_b");
        let mgr_b = test_manager(&dir_b);
        let recovered = mgr_b
            .recover_wallet(&created.mnemonic_once, "different-pass-456", Network::Testnet, 3)
            .expect("recover");

        assert_eq!(recovered.len(), 3);
        for (a, b) in expected.iter().zip(recovered.iter()) {
            assert_eq!(a.index, b.index);
            assert_eq!(a.address_bech32m, b.address_bech32m);
            assert_eq!(a.address_hex, b.address_hex);
            assert_eq!(a.pubkey_fingerprint, b.pubkey_fingerprint);
        }
    }

    #[test]
    fn export_encrypted_backup_and_decrypt_via_eleva_crypto() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("vault-secret-pw", Network::Devnet, Some("Main".into()))
            .expect("create");
        let accounts = mgr.add_account(Some("Cold".into())).expect("add acct");

        let backup = mgr
            .export_encrypted_backup(1, "vault-secret-pw", "backup-export-pw!")
            .expect("export");
        assert_eq!(backup.address_bech32m, accounts[1].address_bech32m);
        assert_eq!(backup.kdf, "argon2id-v19");
        assert_eq!(backup.cipher, "aes-256-gcm");

        let ks: EncryptedKeystore =
            serde_json::from_str(&backup.keystore_json).expect("valid EncryptedKeystore JSON");
        assert!(ks.decrypt_keypair("wrong-backup-pw").is_err());

        let recovered_kp = ks
            .decrypt_keypair("backup-export-pw!")
            .expect("decrypt keystore");
        let derived_bech32 = Address::from_public_key(recovered_kp.public_key())
            .to_bech32m(Network::Devnet)
            .expect("bech32m");
        assert_eq!(derived_bech32, accounts[1].address_bech32m);
    }

    #[test]
    fn network_switch_reencodes_bech32m_and_rejects_mainnet() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        let created = mgr
            .create_wallet("switch-net-pw", Network::Devnet, None)
            .expect("create");
        assert!(created.accounts[0].address_bech32m.starts_with("delv1"));
        let raw_hex = created.accounts[0].address_hex.clone();

        let switched = mgr
            .set_network(Network::Testnet, "http://127.0.0.1:8546/")
            .expect("set_network");
        assert_eq!(switched.network, Network::Testnet);
        assert_eq!(switched.rpc_url, "http://127.0.0.1:8546");
        assert!(switched.accounts[0].address_bech32m.starts_with("telv1"));
        assert_eq!(switched.accounts[0].address_hex, raw_hex);

        // MainnetReserved is strictly blocked
        assert!(matches!(
            mgr.set_network(Network::MainnetReserved, "http://127.0.0.1:8545"),
            Err(VaultError::UnsupportedNetwork(_))
        ));
        assert!(matches!(
            parse_wallet_network("mainnet"),
            Err(VaultError::UnsupportedNetwork(_))
        ));
    }

    #[test]
    fn serialized_ui_dtos_and_vault_file_never_leak_secrets() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        let created = mgr
            .create_wallet("zero-leak-password", Network::Devnet, Some("Vault0".into()))
            .expect("create");
        let mnemonic = created.mnemonic_once.clone();
        let first_four_words: Vec<&str> = mnemonic.split_whitespace().take(4).collect();
        let mnemonic_fragment = first_four_words.join(" ");

        // Verify Debug on CreateWalletResponse & UnlockedVault redacts secrets
        assert!(!format!("{created:?}").contains(&mnemonic_fragment));
        {
            let guard = mgr.state.lock().unwrap();
            let dbg = format!("{:?}", guard.unlocked.as_ref().unwrap());
            assert!(dbg.contains("<REDACTED>"));
            assert!(!dbg.contains(&mnemonic_fragment));
        }

        // Verify vault.eleva.json on disk never stores plaintext mnemonic
        let disk_contents = fs::read_to_string(dir.path().join(VAULT_FILENAME)).expect("read");
        assert!(!disk_contents.contains(&mnemonic_fragment));
        assert!(!disk_contents.contains(&mnemonic));

        // Verify WalletStatus, PublicAccountInfo, EncryptedBackupResponse contain no mnemonic or secret key fragments
        let status_json = serde_json::to_string(&mgr.status().expect("status")).expect("json");
        let backup = mgr
            .export_encrypted_backup(0, "zero-leak-password", "backup-zero-leak")
            .expect("backup");
        let backup_json = serde_json::to_string(&backup).expect("json");

        assert!(!status_json.contains(&mnemonic_fragment));
        assert!(!backup_json.contains(&mnemonic_fragment));
        assert!(!status_json.contains("secret"));
        assert!(!status_json.contains("private"));
        assert!(!status_json.contains("mnemonic"));

        // Confirm encrypted keystore ciphertext does not match raw secret key bytes
        let ks: EncryptedKeystore =
            serde_json::from_str(&backup.keystore_json).expect("keystore");
        assert_ne!(ks.ciphertext_hex.len(), 0);
        // Secret key for ML-DSA-87 is 4896 bytes; PublicAccountInfo must never include any >100 byte key blob
        assert!(status_json.len() < 1500);
    }

    #[test]
    fn preview_transfer_accounts_for_pending_nonce_and_checks_balance() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("preview-pw-1234", Network::Devnet, None)
            .expect("create");
        let accts = mgr.add_account(None).expect("acct 1");

        let status = mock_status(Network::Devnet);
        let acct_dto = RpcAccountDto {
            address_bech32m: accts[0].address_bech32m.clone(),
            address_hex: accts[0].address_hex.clone(),
            balance_atomic: 10 * BASE_UNITS_PER_ELV,
            balance_elv: format_elv(10 * BASE_UNITS_PER_ELV),
            nonce: 4,
            confirmed_tx_count: 4,
            confirmed_txs: vec![],
            pending_txs: vec![RpcTransactionDto {
                tx_id: "11".repeat(48),
                status: "pending".into(),
                block_height: None,
                block_hash: None,
                chain_id: Network::Devnet.chain_id(),
                sender_bech32m: accts[0].address_bech32m.clone(),
                recipient_bech32m: accts[1].address_bech32m.clone(),
                amount_atomic: 3 * BASE_UNITS_PER_ELV,
                amount_elv: format_elv(3 * BASE_UNITS_PER_ELV),
                fee_atomic: DEFAULT_MIN_TX_FEE,
                fee_elv: format_elv(DEFAULT_MIN_TX_FEE),
                nonce: 4,
                memo_utf8_lossy: "".into(),
                memo_hex: "".into(),
                signature_algorithm: SignatureAlgorithm::MlDsa87.name().into(),
                encoded_bytes: 7334,
                finality_status: "Pending".into(),
            }],
        };

        // Preview should advance nonce to 5 and compute available balance = 10 ELV - (3 ELV + 0.0001 ELV)
        let preview = mgr
            .build_transfer_preview(
                0,
                &accts[1].address_bech32m,
                "2.5",
                "0.00010000",
                "coffee",
                &acct_dto,
                &status,
            )
            .expect("preview");

        assert_eq!(preview.nonce, 5);
        assert_eq!(preview.amount_atomic, 250_000_000);
        assert_eq!(preview.fee_atomic, DEFAULT_MIN_TX_FEE);
        assert_eq!(preview.total_debit_atomic, 250_010_000);
        assert_eq!(preview.available_balance_atomic, 7 * BASE_UNITS_PER_ELV - DEFAULT_MIN_TX_FEE);
        assert_eq!(preview.estimated_tx_bytes, 7334 + "coffee".len());

        // Attempting to spend 8 ELV must fail because 3.0001 ELV is already committed in pending mempool tx
        assert!(matches!(
            mgr.build_transfer_preview(
                0,
                &accts[1].address_bech32m,
                "8",
                "0.00010000",
                "",
                &acct_dto,
                &status,
            ),
            Err(VaultError::InsufficientBalance { .. })
        ));

        // Verify signed tx exact size matches estimated_tx_bytes, and it is exactly the preview.
        let (tx, _, _, _, _) = mgr
            .sign_previewed_transfer(&preview.preview_id)
            .expect("sign");
        assert_eq!(tx.encoded_size().expect("size"), preview.estimated_tx_bytes);
        assert_eq!(tx.unsigned.nonce, 5);
        assert_eq!(tx.unsigned.amount, preview.amount_atomic);
        assert_eq!(tx.unsigned.fee, preview.fee_atomic);
        assert_eq!(tx.unsigned.memo, b"coffee".to_vec());
    }

    #[test]
    fn tampered_vault_metadata_detected_on_unlock() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("tamper-check-pw", Network::Devnet, None)
            .expect("create");
        mgr.lock_wallet().expect("lock");

        // Tamper with stored public account address_hex on disk. Since vault v2 the account list
        // is AEAD associated data, so the edit is caught when the payload is opened.
        let path = dir.path().join(VAULT_FILENAME);
        let original = load_vault_file(&path).expect("load");
        let mut vf = original.clone();
        vf.accounts[0].address_hex = "ff".repeat(34);
        save_vault_file(&path, &vf).expect("save");
        assert!(matches!(
            mgr.unlock_wallet("tamper-check-pw"),
            Err(VaultError::DecryptionFailed)
        ));

        // The derived-key cross-check still runs as a second line of defence: metadata that
        // authenticates correctly (re-sealed with the real key) but does not match the keys
        // derived from the mnemonic is rejected.
        let salt = hex::decode(&original.salt_hex).expect("salt");
        let key = derive_vault_key("tamper-check-pw", &salt, original.kdf_params).expect("key");
        save_vault_file(&path, &original).expect("restore");
        update_vault_metadata(&path, &key, |f| f.accounts[0].address_hex = "ff".repeat(34))
            .expect("re-seal");
        assert!(matches!(
            mgr.unlock_wallet("tamper-check-pw"),
            Err(VaultError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn vault_v2_authenticates_network_rpc_url_and_accounts() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("aad-binding-pw", Network::Devnet, Some("Main".into()))
            .expect("create");
        mgr.add_account(Some("Second".into())).expect("add");
        mgr.lock_wallet().expect("lock");

        let path = vault_path(&dir);
        let original = load_vault_file(&path).expect("load");
        assert_eq!(original.version, VAULT_VERSION);
        assert_eq!(VAULT_VERSION, 2);

        type Tamper = Box<dyn Fn(&mut EncryptedVaultFile)>;
        let tampers: Vec<(&str, Tamper)> = vec![
            ("network", Box::new(|f| f.network = Network::Testnet)),
            (
                "rpc_url",
                Box::new(|f| f.rpc_url = "https://attacker.example".into()),
            ),
            ("label", Box::new(|f| f.accounts[1].label = "Evil".into())),
            (
                "drop account",
                Box::new(|f| {
                    f.accounts.pop();
                }),
            ),
            ("kdf params", Box::new(|f| f.kdf_params.t_cost += 1)),
            (
                "downgrade to v1",
                Box::new(|f| f.version = LEGACY_VAULT_VERSION_V1),
            ),
        ];
        for (what, tamper) in tampers {
            let mut vf = original.clone();
            tamper(&mut vf);
            save_vault_file(&path, &vf).expect("save tampered");
            let res = mgr.unlock_wallet("aad-binding-pw");
            assert!(
                matches!(res, Err(VaultError::DecryptionFailed)),
                "tampered {what} must not unlock: {res:?}"
            );
            assert!(!mgr.status().expect("status").unlocked);
        }

        save_vault_file(&path, &original).expect("restore");
        let accounts = mgr.unlock_wallet("aad-binding-pw").expect("untampered unlocks");
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[1].label, "Second");
    }

    #[test]
    fn legacy_v1_vault_unlocks_and_is_migrated_to_v2() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        let created = mgr
            .create_wallet("legacy-v1-pw", Network::Devnet, None)
            .expect("create");
        let expected = mgr.add_account(None).expect("add");
        mgr.lock_wallet().expect("lock");

        // Rewrite the file exactly as the v1 code did: AAD = "ELEVA-VAULT-v1|1|m|t|p" only.
        let path = vault_path(&dir);
        let mut vf = load_vault_file(&path).expect("load");
        vf.version = LEGACY_VAULT_VERSION_V1;
        let salt = hex::decode(&vf.salt_hex).expect("salt");
        let key = derive_vault_key("legacy-v1-pw", &salt, vf.kdf_params).expect("key");
        let aad = format!(
            "ELEVA-VAULT-v1|1|{}|{}|{}",
            vf.kdf_params.m_cost_kib, vf.kdf_params.t_cost, vf.kdf_params.p_cost
        );
        let plaintext =
            serde_json::to_vec(&serde_json::json!({ "mnemonic": created.mnemonic_once }))
                .expect("json");
        let nonce = [7u8; 12];
        let ct = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key))
            .encrypt(
                &Nonce::<U12>::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .expect("encrypt");
        vf.nonce_hex = hex::encode(nonce);
        vf.ciphertext_hex = hex::encode(ct);
        save_vault_file(&path, &vf).expect("save v1");

        assert!(matches!(
            mgr.unlock_wallet("wrong-password-v1"),
            Err(VaultError::DecryptionFailed)
        ));
        assert_eq!(load_vault_file(&path).expect("still v1").version, 1);
        let unlocked = mgr.unlock_wallet("legacy-v1-pw").expect("v1 unlocks");
        assert_eq!(unlocked, expected);

        let migrated = load_vault_file(&path).expect("reload");
        assert_eq!(migrated.version, VAULT_VERSION);
        assert_eq!(migrated.salt_hex, vf.salt_hex);
        assert_ne!(migrated.nonce_hex, vf.nonce_hex);
        #[cfg(unix)]
        assert_eq!(mode_of(&path), 0o600);

        // After migration the metadata is bound: tampering is now detected.
        mgr.lock_wallet().expect("lock");
        let mut tampered = migrated.clone();
        tampered.rpc_url = "https://attacker.example".into();
        save_vault_file(&path, &tampered).expect("save");
        assert!(matches!(
            mgr.unlock_wallet("legacy-v1-pw"),
            Err(VaultError::DecryptionFailed)
        ));
        save_vault_file(&path, &migrated).expect("restore");
        assert_eq!(mgr.unlock_wallet("legacy-v1-pw").expect("v2 unlock"), expected);
    }

    #[test]
    fn set_network_requires_unlock_and_survives_relock() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);

        // Before a vault exists only the in-memory setting changes.
        let pre = mgr
            .set_network(Network::Testnet, "http://localhost:8546")
            .expect("pre-vault switch");
        assert_eq!(pre.network, Network::Testnet);
        assert!(!vault_path(&dir).exists());

        mgr.create_wallet("net-switch-pw", Network::Devnet, None)
            .expect("create");
        mgr.lock_wallet().expect("lock");
        let before = fs::read(vault_path(&dir)).expect("read");
        assert!(matches!(
            mgr.set_network(Network::Testnet, "https://rpc.example.org"),
            Err(VaultError::Locked)
        ));
        assert_eq!(fs::read(vault_path(&dir)).expect("read"), before);

        mgr.unlock_wallet("net-switch-pw").expect("unlock");
        mgr.set_network(Network::Testnet, "https://rpc.example.org/")
            .expect("switch");
        mgr.add_account(Some("After switch".into())).expect("add");
        mgr.lock_wallet().expect("lock");

        let accounts = mgr.unlock_wallet("net-switch-pw").expect("re-unlock");
        assert_eq!(accounts.len(), 2);
        assert!(accounts[0].address_bech32m.starts_with("telv1"));
        let status = mgr.status().expect("status");
        assert_eq!(status.network, Network::Testnet);
        assert_eq!(status.rpc_url, "https://rpc.example.org");
    }

    #[cfg(unix)]
    #[test]
    fn vault_file_is_written_atomically_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        let path = vault_path(&dir);
        mgr.create_wallet("perm-check-pw", Network::Devnet, None)
            .expect("create");
        assert_eq!(mode_of(&path), 0o600);

        // A vault that was left world-readable is tightened on the next write.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        mgr.add_account(None).expect("add");
        assert_eq!(mode_of(&path), 0o600);
        mgr.set_network(Network::Testnet, "http://127.0.0.1:8546")
            .expect("switch");
        assert_eq!(mode_of(&path), 0o600);

        let names: Vec<String> = fs::read_dir(dir.path())
            .expect("readdir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![VAULT_FILENAME.to_string()], "no temp files left");
    }

    #[test]
    fn crafted_vault_with_huge_kdf_cost_fails_fast() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("kdf-ceiling-pw", Network::Devnet, None)
            .expect("create");
        mgr.lock_wallet().expect("lock");
        let path = vault_path(&dir);
        let mut vf = load_vault_file(&path).expect("load");
        vf.kdf_params = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: u32::MAX,
            p_cost: 1,
        };
        save_vault_file(&path, &vf).expect("save");

        let started = Instant::now();
        let res = mgr.unlock_wallet("kdf-ceiling-pw");
        assert!(
            matches!(res, Err(VaultError::Crypto(CryptoError::InvalidKeystore(_)))),
            "{res:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn remote_rpc_urls_require_https() {
        for ok in [
            "http://127.0.0.1:8545",
            "http://127.9.9.9:1/",
            "http://localhost:8545/",
            "http://LOCALHOST",
            "http://[::1]:8545",
            "https://rpc.example.org",
            "https://rpc.example.org:8443/eleva/",
            "https://10.0.0.5:8545",
        ] {
            assert!(normalize_rpc_url(ok).is_ok(), "{ok} should be accepted");
        }
        for bad in [
            "http://rpc.example.org",
            "http://192.168.1.10:8545",
            "http://10.0.0.5:8545",
            "http://localhost.attacker.example",
            "http://127.0.0.1.attacker.example",
            "http://127.0.0.1@attacker.example",
            "https://user:pw@rpc.example.org",
            "http://attacker.example/127.0.0.1",
            "http://[::ffff:8.8.8.8]",
            "ftp://127.0.0.1",
            "https://",
            "http://:8545",
            "https://rpc.example .org",
            "127.0.0.1:8545",
        ] {
            assert!(
                matches!(normalize_rpc_url(bad), Err(VaultError::InvalidRpcUrl(_))),
                "{bad} should be rejected"
            );
        }

        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("https-only-pw", Network::Devnet, None)
            .expect("create");
        assert!(matches!(
            mgr.set_network(Network::Devnet, "http://rpc.example.org"),
            Err(VaultError::InvalidRpcUrl(_))
        ));
        // A plain-http remote URL persisted by an older build is refused at use time.
        mgr.state.lock().expect("lock").rpc_url = "http://rpc.example.org".into();
        assert!(matches!(
            mgr.account_rpc_context(0),
            Err(VaultError::InvalidRpcUrl(_))
        ));
    }

    #[test]
    fn signing_requires_a_fresh_single_use_preview() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("preview-bind-pw", Network::Devnet, None)
            .expect("create");
        let accounts = mgr.add_account(None).expect("add");
        let to = accounts[1].address_bech32m.clone();

        // Unknown id.
        assert!(matches!(
            mgr.sign_previewed_transfer("00".repeat(16).as_str()),
            Err(VaultError::PreviewExpired)
        ));

        // Single use: the second attempt with the same id fails.
        let p = preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "once").expect("preview");
        assert_eq!(p.preview_id.len(), 32);
        let (tx, _, _, sender, recipient) =
            mgr.sign_previewed_transfer(&p.preview_id).expect("sign");
        assert_eq!(sender, accounts[0].address_bech32m);
        assert_eq!(recipient, to);
        assert_eq!(tx.unsigned.amount, BASE_UNITS_PER_ELV);
        assert!(matches!(
            mgr.sign_previewed_transfer(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // Expired previews are refused.
        let p = preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "").expect("preview");
        {
            let mut guard = mgr.state.lock().expect("lock");
            let entry = guard.previews.get_mut(&p.preview_id).expect("stored");
            entry.created_at = Instant::now()
                .checked_sub(TRANSFER_PREVIEW_TTL + Duration::from_secs(1))
                .expect("instant");
        }
        assert!(matches!(
            mgr.sign_previewed_transfer(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // A network change after the preview invalidates it.
        let p = preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "").expect("preview");
        mgr.set_network(Network::Testnet, "http://127.0.0.1:8546")
            .expect("switch");
        assert!(matches!(
            mgr.sign_previewed_transfer(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));
        mgr.set_network(Network::Devnet, "http://127.0.0.1:8545")
            .expect("switch back");
        let p = preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "").expect("preview");
        mgr.state.lock().expect("lock").network = Network::Testnet;
        assert!(matches!(
            mgr.sign_previewed_transfer(&p.preview_id),
            Err(VaultError::NetworkMismatch(_))
        ));
        mgr.state.lock().expect("lock").network = Network::Devnet;

        // Locking drops outstanding previews.
        let p = preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "").expect("preview");
        mgr.lock_wallet().expect("lock");
        mgr.unlock_wallet("preview-bind-pw").expect("unlock");
        assert!(matches!(
            mgr.sign_previewed_transfer(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // The store is bounded.
        for _ in 0..(MAX_PENDING_PREVIEWS + 5) {
            preview_from_first(&mgr, &accounts, &to, "1", "0.0001", "").expect("preview");
        }
        assert!(mgr.state.lock().expect("lock").previews.len() <= MAX_PENDING_PREVIEWS);
    }

    #[test]
    fn fee_above_sanity_ceiling_is_rejected() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("fee-ceiling-pw", Network::Devnet, None)
            .expect("create");
        let accounts = mgr.add_account(None).expect("add");
        let to = accounts[1].address_bech32m.clone();

        let ceiling = fee_ceiling_atomic(DEFAULT_MIN_TX_FEE);
        assert_eq!(ceiling, DEFAULT_MIN_TX_FEE * MAX_FEE_MULTIPLE_OF_MIN);
        // `format_elv` appends " ELV"; the fee field takes the bare decimal.
        let fee_str = |atomic: u64| format_elv(atomic).trim_end_matches(" ELV").to_string();
        let at = preview_from_first(&mgr, &accounts, &to, "1", &fee_str(ceiling), "")
            .expect("fee at the ceiling is allowed");
        assert_eq!(at.fee_atomic, ceiling);
        assert!(matches!(
            preview_from_first(&mgr, &accounts, &to, "1", &fee_str(ceiling + 1), ""),
            Err(VaultError::InvalidTransfer(msg)) if msg.contains("ceiling")
        ));
        assert!(matches!(
            preview_from_first(&mgr, &accounts, &to, "1", "50", ""),
            Err(VaultError::InvalidTransfer(_))
        ));
    }

    #[test]
    fn export_requires_the_vault_password() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("export-vault-pw", Network::Devnet, None)
            .expect("create");

        assert!(matches!(
            mgr.export_encrypted_backup(0, "not-the-vault-pw", "backup-pw-123"),
            Err(VaultError::DecryptionFailed)
        ));
        assert!(matches!(
            mgr.export_encrypted_backup(0, "", "backup-pw-123"),
            Err(VaultError::DecryptionFailed)
        ));
        assert!(
            mgr.export_encrypted_backup(0, "export-vault-pw", "backup-pw-123")
                .is_ok()
        );

        mgr.lock_wallet().expect("lock");
        assert!(matches!(
            mgr.export_encrypted_backup(0, "export-vault-pw", "backup-pw-123"),
            Err(VaultError::Locked)
        ));
    }

    #[test]
    fn idle_timeout_automatically_locks_and_zeroizes_vault() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);

        mgr.create_wallet("idle-lock-pw-99", Network::Devnet, Some("Primary".into()))
            .expect("create");
        let accounts = mgr.add_account(Some("Recipient".into())).expect("add acct");

        // Default auto-lock timeout is 300s (5 minutes) and vault starts unlocked with live countdown.
        let initial = mgr.status().expect("status");
        assert!(initial.unlocked);
        assert_eq!(initial.auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        assert!(initial.idle_remaining_secs.is_some());

        // Bounds enforcement: auto-lock can never be disabled (0) or set outside 30..=3600s.
        assert!(matches!(
            mgr.set_auto_lock_timeout(0),
            Err(VaultError::InvalidAutoLockTimeout(0))
        ));
        assert!(matches!(
            mgr.set_auto_lock_timeout(MIN_AUTO_LOCK_SECS - 1),
            Err(VaultError::InvalidAutoLockTimeout(29))
        ));
        assert!(matches!(
            mgr.set_auto_lock_timeout(MAX_AUTO_LOCK_SECS + 1),
            Err(VaultError::InvalidAutoLockTimeout(3601))
        ));

        // Configure a 60s timeout at deterministic timestamp `t0`.
        let t0 = Instant::now();
        let configured = mgr
            .set_auto_lock_timeout_at(60, t0)
            .expect("set_auto_lock_timeout_at");
        assert!(configured.unlocked);
        assert_eq!(configured.auto_lock_secs, 60);
        assert_eq!(configured.idle_remaining_secs, Some(60));

        // Mid-window status check reports exact remaining seconds without resetting activity clock.
        let mid = mgr
            .status_at(t0 + Duration::from_secs(30))
            .expect("mid status");
        assert!(mid.unlocked);
        assert_eq!(mid.idle_remaining_secs, Some(30));

        // Active user interaction at t0 + 45s resets the inactivity window to a full 60s.
        let touched = mgr
            .touch_activity_at(t0 + Duration::from_secs(45))
            .expect("touch_activity_at");
        assert!(touched.unlocked);
        assert_eq!(touched.idle_remaining_secs, Some(60));

        // At t0 + 70s (25s after last touch), vault must remain unlocked.
        assert!(
            !mgr.enforce_idle_timeout_at(t0 + Duration::from_secs(70))
                .expect("enforce mid")
        );

        // Once elapsed time since last activity reaches 60s (t0 + 105s), vault auto-locks & zeroizes.
        assert!(
            mgr.enforce_idle_timeout_at(t0 + Duration::from_secs(105))
                .expect("enforce expired")
        );

        // Confirm in-memory UnlockedVault (HdWallet + ML-DSA-87 KeyPairs) was dropped & cleared.
        {
            let guard = mgr.state.lock().expect("state lock");
            assert!(guard.unlocked.is_none());
            assert!(guard.last_activity.is_none());
        }

        let locked_status = mgr.status().expect("locked status");
        assert!(locked_status.initialized);
        assert!(!locked_status.unlocked);
        assert!(locked_status.accounts.is_empty());
        assert_eq!(locked_status.auto_lock_secs, 60);
        assert_eq!(locked_status.idle_remaining_secs, None);

        // Touching activity while locked must NOT unlock the vault.
        let still_locked = mgr.touch_activity().expect("touch while locked");
        assert!(!still_locked.unlocked);
        assert_eq!(still_locked.idle_remaining_secs, None);

        // Signing and other key-gated operations are strictly rejected until re-unlocked.
        // (Merge: signing is preview-bound and export needs the vault password on this line.)
        assert!(matches!(
            preview_from_first(&mgr, &accounts, &accounts[1].address_bech32m, "1", "0.0001", ""),
            Err(VaultError::Locked)
        ));
        assert!(matches!(
            mgr.sign_previewed_transfer(&"00".repeat(16)),
            Err(VaultError::Locked)
        ));
        assert!(matches!(mgr.add_account(None), Err(VaultError::Locked)));
        assert!(matches!(
            mgr.export_encrypted_backup(0, "idle-lock-pw-99", "backup-pass-1234"),
            Err(VaultError::Locked)
        ));

        // Re-unlock with password restores accounts, preserves persisted 60s timeout, and allows signing.
        let restored = mgr.unlock_wallet("idle-lock-pw-99").expect("re-unlock");
        assert_eq!(restored, accounts);
        let preview = preview_from_first(
            &mgr,
            &restored,
            &accounts[1].address_bech32m,
            "1",
            "0.0001",
            "ok",
        )
        .expect("preview after re-unlock");
        mgr.sign_previewed_transfer(&preview.preview_id)
            .expect("sign after re-unlock");

        // Verify `touch_activity_at` also catches an already-expired window before refreshing.
        let t_after_unlock = {
            let guard = mgr.state.lock().expect("state lock");
            guard.last_activity.expect("last_activity after sign")
        };
        let expired_touch = mgr
            .touch_activity_at(t_after_unlock + Duration::from_secs(60))
            .expect("expired touch");
        assert!(!expired_touch.unlocked);
        assert_eq!(expired_touch.idle_remaining_secs, None);
        assert!(matches!(
            preview_from_first(&mgr, &accounts, &accounts[1].address_bech32m, "1", "0.0001", ""),
            Err(VaultError::Locked)
        ));
    }

    #[test]
    fn airgap_watch_only_export_contains_zero_secrets_and_verifies() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);

        let created = mgr
            .create_wallet("airgap-watch-pw!", Network::Devnet, Some("Cold Primary".into()))
            .expect("create");
        let mnemonic_frag: String = created
            .mnemonic_once
            .split_whitespace()
            .take(4)
            .collect::<Vec<_>>()
            .join(" ");

        let watch = mgr.export_watch_only_account(0).expect("export watch-only");
        assert_eq!(watch.format, "ELEVA-WATCH-ONLY-v1");
        assert_eq!(watch.address_bech32m, created.accounts[0].address_bech32m);
        assert_eq!(watch.label, "Cold Primary");

        let (addr, pk) = watch.verify().expect("verify watch-only");
        assert_eq!(addr.to_bech32m(Network::Devnet).expect("bech32m"), watch.address_bech32m);
        assert_eq!(pk.as_bytes().len(), ML_DSA_87_PK_LEN);

        let watch_json = watch.to_json_pretty().expect("json");
        assert!(!watch_json.contains(&mnemonic_frag));
        assert!(!watch_json.contains("secret"));
        assert!(!watch_json.contains("private"));
        assert!(!watch_json.contains("mnemonic"));

        // Exporting watch-only from a locked vault must fail cleanly.
        mgr.lock_wallet().expect("lock");
        assert!(matches!(
            mgr.export_watch_only_account(0),
            Err(VaultError::Locked)
        ));
    }

    #[test]
    fn airgap_prepare_offline_sign_verify_roundtrip_and_works_locked() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);

        mgr.create_wallet("airgap-sign-pw!", Network::Devnet, Some("Cold Vault".into()))
            .expect("create");
        let accounts = mgr.add_account(Some("Recipient".into())).expect("add acct");

        // Lock vault: online watch-only preparation MUST still work without unlocked keys!
        mgr.lock_wallet().expect("lock");
        let unsigned_pkg = mgr
            .prepare_unsigned_airgap_tx(
                &accounts[0].address_bech32m,
                &accounts[1].address_bech32m,
                "42.25",
                "0.00010000",
                3,
                "cold-signed disbursement",
            )
            .expect("prepare_unsigned_airgap_tx while locked");
        assert_eq!(unsigned_pkg.amount_elv, "42.25000000 ELV");
        assert_eq!(unsigned_pkg.fee_elv, "0.00010000 ELV");
        assert_eq!(unsigned_pkg.nonce, 3);
        assert_eq!(unsigned_pkg.sas_fingerprint.len(), 9);

        let unsigned_json = unsigned_pkg.to_json_pretty().expect("unsigned json");

        // Signing while locked MUST fail closed (no preview, no signature).
        assert!(matches!(
            mgr.preview_airgap_signature(&unsigned_json, 0),
            Err(VaultError::Locked)
        ));
        assert!(matches!(
            mgr.sign_airgap_package_offline(&"00".repeat(16)),
            Err(VaultError::Locked)
        ));

        // Unlock cold vault, review (backend-held preview) and sign offline inside Rust memory.
        mgr.unlock_wallet("airgap-sign-pw!").expect("unlock");
        let preview = mgr
            .preview_airgap_signature(&unsigned_json, 0)
            .expect("preview_airgap_signature");
        assert_eq!(preview.package, unsigned_pkg);
        let signed_pkg = mgr
            .sign_airgap_package_offline(&preview.preview_id)
            .expect("sign_airgap_package_offline");
        assert_eq!(signed_pkg.sas_fingerprint, unsigned_pkg.sas_fingerprint);
        let signed_json = signed_pkg.to_json_pretty().expect("signed json");

        // Lock again and verify signed package works on a watch-only locked host.
        mgr.lock_wallet().expect("re-lock");
        let summary = mgr
            .verify_signed_airgap_package(&signed_json, Some(&unsigned_json))
            .expect("verify_signed_airgap_package");
        assert_eq!(summary.tx_id, signed_pkg.tx_id);
        assert_eq!(summary.sender, accounts[0].address_bech32m);
        assert_eq!(summary.recipient, accounts[1].address_bech32m);
        assert_eq!(summary.amount_elv, "42.25000000 ELV");
        assert_eq!(summary.fee_elv, "0.00010000 ELV");
        assert_eq!(summary.sas_fingerprint, unsigned_pkg.sas_fingerprint);
        assert!(summary.cross_checked_unsigned);

        // Decoded raw_tx_hex must pass full stateless ML-DSA-87 verification.
        let decoded = Transaction::decode_canonical(&hex::decode(&summary.raw_tx_hex).expect("hex"))
            .expect("decode canonical tx");
        decoded
            .verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
            .expect("stateless verify");
    }

    #[test]
    fn airgap_rejects_deception_tampering_and_package_swap() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);

        mgr.create_wallet("airgap-tamper-pw!", Network::Devnet, None)
            .expect("create");
        mgr.add_account(Some("Bob".into())).expect("bob");
        let accounts = mgr.add_account(Some("Attacker".into())).expect("attacker");

        let honest = mgr
            .prepare_unsigned_airgap_tx(
                &accounts[0].address_bech32m,
                &accounts[1].address_bech32m,
                "1.0",
                "0.0001",
                0,
                "Pay Bob",
            )
            .expect("honest pkg");
        let evil = mgr
            .prepare_unsigned_airgap_tx(
                &accounts[0].address_bech32m,
                &accounts[2].address_bech32m,
                "50000.0",
                "0.0001",
                0,
                "Drain funds",
            )
            .expect("evil pkg");

        // 1. Naive display tampering (checksum invalid) must be rejected before signing.
        let mut tampered = honest.clone();
        tampered.amount_elv = "0.01000000 ELV".into();
        let tampered_json = tampered.to_json_pretty().expect("json");
        assert!(mgr.inspect_unsigned_airgap_package(&tampered_json).is_err());
        assert!(mgr.preview_airgap_signature(&tampered_json, 0).is_err());

        // 2. Compromised hot host display deception WITH forged valid SHA-384 envelope checksum!
        let mut forged = honest.clone();
        forged.unsigned_ecbe_hex = evil.unsigned_ecbe_hex.clone();
        forged.signing_digest_sha384 = evil.signing_digest_sha384.clone();
        forged.sas_fingerprint = evil.sas_fingerprint.clone();
        let mut enc = eleva_core::Encoder::with_capacity(512);
        for f in [
            forged.format.as_bytes(),
            b"Devnet",
            &forged.chain_id.to_le_bytes(),
            forged.sender_bech32m.as_bytes(),
            forged.recipient_bech32m.as_bytes(),
            &forged.amount_atomic.to_le_bytes(),
            forged.amount_elv.as_bytes(),
            &forged.fee_atomic.to_le_bytes(),
            forged.fee_elv.as_bytes(),
            &forged.nonce.to_le_bytes(),
            forged.memo_utf8_lossy.as_bytes(),
            &[forged.algorithm.to_u8()],
            forged.unsigned_ecbe_hex.as_bytes(),
            forged.signing_digest_sha384.as_bytes(),
            forged.sas_fingerprint.as_bytes(),
        ] {
            enc.write_bytes(f).expect("encode");
        }
        forged.envelope_checksum_sha384 =
            eleva_crypto::tagged_hash("OFFLINE_TX_ENVELOPE", enc.as_bytes()).to_hex();
        let forged_json = forged.to_json_pretty().expect("forged json");

        let deception_err = mgr
            .preview_airgap_signature(&forged_json, 0)
            .expect_err("forged display deception MUST be rejected");
        assert!(deception_err.to_string().contains("display deception"));

        // 3. Package swap: sign evil, try to verify against honest unsigned package -> rejected!
        let evil_preview = mgr
            .preview_airgap_signature(&evil.to_json_pretty().expect("evil json"), 0)
            .expect("preview evil");
        let evil_signed = mgr
            .sign_airgap_package_offline(&evil_preview.preview_id)
            .expect("sign evil");
        let swap_err = mgr
            .verify_signed_airgap_package(
                &evil_signed.to_json_pretty().expect("signed evil json"),
                Some(&honest.to_json_pretty().expect("honest json")),
            )
            .expect_err("swapped package MUST be rejected");
        assert!(swap_err.to_string().contains("package swap"));
    }

    #[test]
    fn airgap_signing_requires_a_fresh_single_use_preview_bound_to_the_sender() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("airgap-preview-pw", Network::Devnet, None)
            .expect("create");
        let accounts = mgr.add_account(None).expect("add");
        let package_json = |fee: &str, nonce: u64| {
            mgr.prepare_unsigned_airgap_tx(
                &accounts[0].address_bech32m,
                &accounts[1].address_bech32m,
                "1",
                fee,
                nonce,
                "",
            )
            .expect("prepare")
            .to_json_pretty()
            .expect("json")
        };

        // Unknown id.
        assert!(matches!(
            mgr.sign_airgap_package_offline(&"00".repeat(16)),
            Err(VaultError::PreviewExpired)
        ));

        // Single use.
        let p = mgr
            .preview_airgap_signature(&package_json("0.0001", 0), 0)
            .expect("preview");
        assert_eq!(p.preview_id.len(), 32);
        assert_eq!(p.account_index, 0);
        mgr.sign_airgap_package_offline(&p.preview_id).expect("sign");
        assert!(matches!(
            mgr.sign_airgap_package_offline(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // The preview is bound to the package sender's account.
        assert!(matches!(
            mgr.preview_airgap_signature(&package_json("0.0001", 1), 1),
            Err(VaultError::InvalidTransfer(_))
        ));

        // Fee sanity ceiling, as for online transfers.
        let ceiling = fee_ceiling_atomic(DEFAULT_MIN_TX_FEE);
        assert!(matches!(
            mgr.preview_airgap_signature(&package_json(&format_elv(ceiling + 1).replace(" ELV", ""), 1), 0),
            Err(VaultError::InvalidTransfer(_))
        ));

        // Expired previews are refused.
        let p = mgr
            .preview_airgap_signature(&package_json("0.0001", 1), 0)
            .expect("preview");
        {
            let mut guard = mgr.state.lock().expect("lock");
            let entry = guard.airgap_previews.get_mut(&p.preview_id).expect("stored");
            entry.created_at = Instant::now()
                .checked_sub(TRANSFER_PREVIEW_TTL + Duration::from_secs(1))
                .expect("instant");
        }
        assert!(matches!(
            mgr.sign_airgap_package_offline(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // A network switch and a lock both drop outstanding previews.
        let p = mgr
            .preview_airgap_signature(&package_json("0.0001", 1), 0)
            .expect("preview");
        mgr.set_network(Network::Devnet, "http://127.0.0.1:8546")
            .expect("switch");
        assert!(matches!(
            mgr.sign_airgap_package_offline(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));
        let p = mgr
            .preview_airgap_signature(&package_json("0.0001", 1), 0)
            .expect("preview");
        mgr.lock_wallet().expect("lock");
        mgr.unlock_wallet("airgap-preview-pw").expect("unlock");
        assert!(matches!(
            mgr.sign_airgap_package_offline(&p.preview_id),
            Err(VaultError::PreviewExpired)
        ));

        // The store is bounded.
        for _ in 0..(MAX_PENDING_PREVIEWS + 5) {
            mgr.preview_airgap_signature(&package_json("0.0001", 1), 0)
                .expect("preview");
        }
        assert!(mgr.state.lock().expect("lock").airgap_previews.len() <= MAX_PENDING_PREVIEWS);
    }

    #[test]
    fn auto_lock_timeout_is_authenticated_and_both_parent_vault_formats_open() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        let path = vault_path(&dir);
        let created = mgr
            .create_wallet("auto-lock-aad-pw", Network::Devnet, None)
            .expect("create");
        let expected = created.accounts.clone();
        mgr.set_auto_lock_timeout(120).expect("set timeout");
        mgr.lock_wallet().expect("lock");

        // Changing the timeout needs the unlocked vault once a vault file exists.
        let before = fs::read(&path).expect("read");
        assert!(matches!(
            mgr.set_auto_lock_timeout(600),
            Err(VaultError::Locked)
        ));
        assert_eq!(fs::read(&path).expect("read"), before);

        // The timeout is authenticated: editing or removing it breaks the unlock.
        let original = load_vault_file(&path).expect("load");
        assert_eq!(original.version, VAULT_VERSION);
        assert_eq!(original.auto_lock_secs, Some(120));
        for tampered_value in [Some(3600), None] {
            let mut vf = original.clone();
            vf.auto_lock_secs = tampered_value;
            save_vault_file(&path, &vf).expect("save tampered");
            assert!(matches!(
                mgr.unlock_wallet("auto-lock-aad-pw"),
                Err(VaultError::DecryptionFailed)
            ));
        }
        save_vault_file(&path, &original).expect("restore");
        mgr.unlock_wallet("auto-lock-aad-pw").expect("unlock");
        assert_eq!(mgr.status().expect("status").auto_lock_secs, 120);
        mgr.lock_wallet().expect("lock");

        let salt = hex::decode(&original.salt_hex).expect("salt");
        let key = derive_vault_key("auto-lock-aad-pw", &salt, original.kdf_params).expect("key");

        // A v2 file written by the audit-fix line (no `auto_lock_secs` field) opens unchanged
        // and gets the default timeout.
        let mut fix_line_v2 = original.clone();
        fix_line_v2.auto_lock_secs = None;
        seal_vault_payload(&mut fix_line_v2, &key, &created.mnemonic_once).expect("seal");
        let raw = serde_json::to_string(&fix_line_v2).expect("json");
        assert!(!raw.contains("auto_lock_secs"));
        save_vault_file(&path, &fix_line_v2).expect("save v2");
        assert_eq!(mgr.unlock_wallet("auto-lock-aad-pw").expect("v2 unlock"), expected);
        assert_eq!(mgr.status().expect("status").auto_lock_secs, DEFAULT_AUTO_LOCK_SECS);
        mgr.lock_wallet().expect("lock");

        // A v1 file written by v0.2.0 (legacy AAD, unauthenticated `auto_lock_secs`) opens,
        // keeps its timeout and is migrated to v2 with the timeout now authenticated.
        let mut v020 = original.clone();
        v020.version = LEGACY_VAULT_VERSION_V1;
        v020.auto_lock_secs = Some(90);
        seal_vault_payload(&mut v020, &key, &created.mnemonic_once).expect("seal v1");
        save_vault_file(&path, &v020).expect("save v1");
        assert_eq!(mgr.unlock_wallet("auto-lock-aad-pw").expect("v1 unlock"), expected);
        assert_eq!(mgr.status().expect("status").auto_lock_secs, 90);
        let migrated = load_vault_file(&path).expect("reload");
        assert_eq!(migrated.version, VAULT_VERSION);
        assert_eq!(migrated.auto_lock_secs, Some(90));
        mgr.lock_wallet().expect("lock");
        let mut tampered = migrated.clone();
        tampered.auto_lock_secs = Some(3600);
        save_vault_file(&path, &tampered).expect("save");
        assert!(matches!(
            mgr.unlock_wallet("auto-lock-aad-pw"),
            Err(VaultError::DecryptionFailed)
        ));

        // Unknown versions fail with a clear error instead of being misread.
        let mut future = migrated.clone();
        future.version = 9;
        save_vault_file(&path, &future).expect("save");
        let err = mgr.unlock_wallet("auto-lock-aad-pw").expect_err("unknown version");
        assert!(err.to_string().contains("unsupported vault version 9"), "{err}");
    }
}
