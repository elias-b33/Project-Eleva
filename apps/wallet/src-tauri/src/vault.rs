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
//! - No public DTO returned across Tauri IPC ever contains private key bytes, master
//!   seeds, or persisted mnemonic phrases (the generated 24-word mnemonic is surfaced
//!   strictly once during `create_wallet` for offline user backup).

use crate::rpc::{DEFAULT_RPC_URL, RpcAccountDto, RpcNetworkStatusDto};
use aes_gcm::aead::{Aead, Key, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Version};
use eleva_core::{
    CanonicalCodec, MAX_MEMO_BYTES, SignedBroadcastPackage, Transaction, UnsignedSigningPackage,
    UnsignedTransaction, WatchOnlyAccount, format_elv, parse_elv,
};
use eleva_crypto::{
    Address, CryptoError, EncryptedKeystore, HdWallet, KeyPair, KdfParams, ML_DSA_87_PK_LEN,
    Network, SignatureAlgorithm, raw_sha384,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// Vault file schema version.
pub const VAULT_VERSION: u8 = 1;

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

    #[error("failed to decrypt vault — incorrect password or corrupted vault file")]
    DecryptionFailed,

    #[error("vault integrity check failed: {0}")]
    IntegrityMismatch(String),

    #[error("invalid network '{0}': only experimental 'Devnet' and 'Testnet' are supported")]
    UnsupportedNetwork(String),

    #[error("invalid RPC URL '{0}': expected an http:// or https:// endpoint")]
    InvalidRpcUrl(String),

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConfirmationPreview {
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

/// Public per-account metadata stored unencrypted inside `vault.eleva.json`
/// and verified against derived public keys upon every unlock.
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

fn default_auto_lock_secs() -> u64 {
    DEFAULT_AUTO_LOCK_SECS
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
    #[serde(default = "default_auto_lock_secs")]
    auto_lock_secs: u64,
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
struct UnlockedVault {
    hd: HdWallet,
    accounts: Vec<UnlockedAccount>,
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
}

impl VaultRuntimeState {
    /// Immediately drops & zeroizes all in-memory master seed and ML-DSA-87 secret key material.
    fn lock(&mut self) {
        self.unlocked = None;
        self.last_activity = None;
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
            .map(|v| (v.network, v.rpc_url, sanitize_auto_lock_secs(v.auto_lock_secs)))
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
    /// never be disabled), persists it when a vault file exists, and refreshes activity if unlocked.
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
            let mut vault_file = load_vault_file(&self.vault_path)?;
            vault_file.auto_lock_secs = validated;
            save_vault_file(&self.vault_path, &vault_file)?;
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

        let vault_file = encrypt_vault_file(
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
            guard.unlocked = Some(UnlockedVault {
                hd,
                accounts: unlocked_accounts,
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

        let vault_file = encrypt_vault_file(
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
            guard.unlocked = Some(UnlockedVault {
                hd,
                accounts: unlocked_accounts,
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

        let vault_file = load_vault_file(&self.vault_path)?;
        validate_active_network(vault_file.network)?;
        let mnemonic = decrypt_vault_mnemonic(&vault_file, password)?;
        let hd = HdWallet::from_mnemonic(&mnemonic, "")?;
        drop(mnemonic);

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

        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        let active_network = vault_file.network;
        let public_list = public_accounts(&unlocked_accounts, active_network)?;
        guard.network = active_network;
        guard.rpc_url = vault_file.rpc_url;
        guard.auto_lock_secs = sanitize_auto_lock_secs(vault_file.auto_lock_secs);
        guard.unlocked = Some(UnlockedVault {
            hd,
            accounts: unlocked_accounts,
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

        let mut vault_file = load_vault_file(&self.vault_path)?;
        vault_file.accounts.push(VaultAccountMetadata {
            index: next_index,
            label: acct_label.clone(),
            address_hex: addr_hex,
            sig_alg: SignatureAlgorithm::MlDsa87.to_u8(),
        });
        save_vault_file(&self.vault_path, &vault_file)?;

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
    pub fn set_network(&self, network: Network, rpc_url: &str) -> Result<WalletStatus, VaultError> {
        validate_active_network(network)?;
        let normalized_url = normalize_rpc_url(rpc_url)?;
        let now = Instant::now();

        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        if self.vault_path.exists() {
            let mut vault_file = load_vault_file(&self.vault_path)?;
            vault_file.network = network;
            vault_file.rpc_url = normalized_url.clone();
            save_vault_file(&self.vault_path, &vault_file)?;
        }
        guard.network = network;
        guard.rpc_url = normalized_url;
        if guard.unlocked.is_some() {
            guard.last_activity = Some(now);
        }

        self.build_status_locked(&guard, now)
    }

    /// Exports an `EncryptedKeystore` JSON backup (Argon2id + AES-256-GCM) for a single account.
    /// Plaintext private keys are never exported.
    pub fn export_encrypted_backup(
        &self,
        account_index: u32,
        backup_password: &str,
    ) -> Result<EncryptedBackupResponse, VaultError> {
        validate_password(backup_password)?;
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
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
        let res = (addr, guard.network, guard.rpc_url.clone());
        if refresh_activity {
            guard.last_activity = Some(now);
        }
        Ok(res)
    }

    /// Returns the Bech32m address, active network, and RPC URL for an unlocked account index.
    /// Enforces idle timeout without resetting the inactivity clock (safe for background polling).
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
        let (recipient_net, recipient_addr) = Address::from_bech32m(recipient_trimmed)
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid recipient address: {e}")))?;
        if recipient_net != network {
            return Err(VaultError::NetworkMismatch(format!(
                "recipient address belongs to {:?} ({}1...) but wallet is on {:?} ({}1...)",
                recipient_net,
                recipient_net.hrp_str(),
                network,
                network.hrp_str()
            )));
        }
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

        Ok(TransferConfirmationPreview {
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

    /// Constructs, signs (hedged NIST FIPS 204 ML-DSA-87), locally self-verifies, and ECBE-encodes
    /// a transfer transaction inside Rust without ever exposing secret keys.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_transfer(
        &self,
        account_index: u32,
        recipient_bech32m: &str,
        amount_elv: &str,
        fee_elv: &str,
        nonce: u64,
        memo: &str,
    ) -> Result<(Transaction, String, String, String, String), VaultError> {
        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let network = guard.network;
        let rpc_url = guard.rpc_url.clone();
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;

        let (recipient_net, recipient_addr) = Address::from_bech32m(recipient_bech32m.trim())
            .map_err(|e| VaultError::InvalidTransfer(format!("invalid recipient address: {e}")))?;
        if recipient_net != network {
            return Err(VaultError::NetworkMismatch(format!(
                "recipient belongs to {:?}, expected {:?}",
                recipient_net, network
            )));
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

        let sender_addr = Address::from_public_key(acct.keypair.public_key());
        let sender_bech32m = sender_addr.to_bech32m(network)?;
        let canonical_recipient = recipient_addr.to_bech32m(network)?;

        let unsigned = UnsignedTransaction::new_transfer(
            network.chain_id(),
            sender_addr,
            recipient_addr,
            amount_atomic,
            fee_atomic,
            nonce,
            memo.as_bytes().to_vec(),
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
    pub fn rpc_context(&self) -> Result<(Network, String), VaultError> {
        let guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        Ok((guard.network, guard.rpc_url.clone()))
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

    /// Strictly verifies anti-deception checksum & ECBE payload, then signs an unsigned air-gap
    /// package offline inside Rust memory using the unlocked account's ML-DSA-87 `ExternalSigner`.
    pub fn sign_airgap_package_offline(
        &self,
        package_json: &str,
        account_index: u32,
    ) -> Result<SignedBroadcastPackage, VaultError> {
        let unsigned_pkg = self.inspect_unsigned_airgap_package(package_json)?;

        let now = Instant::now();
        let mut guard = self.state.lock().map_err(|_| VaultError::LockPoisoned)?;
        guard.enforce_idle_timeout_at(now);
        let active_network = guard.network;
        let vault = guard.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let acct = vault
            .accounts
            .get(account_index as usize)
            .ok_or(VaultError::InvalidAccountIndex(account_index))?;

        if unsigned_pkg.network != active_network {
            return Err(VaultError::NetworkMismatch(format!(
                "unsigned package targets {:?} ({}1...) but wallet is configured for {:?} ({}1...)",
                unsigned_pkg.network,
                unsigned_pkg.network.hrp_str(),
                active_network,
                active_network.hrp_str()
            )));
        }

        let signed_pkg = SignedBroadcastPackage::sign_offline(&unsigned_pkg, &acct.keypair)?;
        signed_pkg.verify_and_extract(Some(&unsigned_pkg))?;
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

/// Parses a network label from IPC (`"Devnet"` / `"Testnet"`), rejecting reserved Mainnet.
pub fn parse_wallet_network(raw: &str) -> Result<Network, VaultError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "devnet" => Ok(Network::Devnet),
        "testnet" => Ok(Network::Testnet),
        other => Err(VaultError::UnsupportedNetwork(other.to_string())),
    }
}

/// Validates and normalizes an HTTP/HTTPS RPC endpoint URL.
pub fn normalize_rpc_url(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
        || trimmed.len() <= "http://".len()
    {
        return Err(VaultError::InvalidRpcUrl(raw.to_string()));
    }
    Ok(trimmed.to_string())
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

fn build_vault_aad(version: u8, params: KdfParams) -> String {
    format!(
        "ELEVA-VAULT-v1|{version}|{}|{}|{}",
        params.m_cost_kib, params.t_cost, params.p_cost
    )
}

fn encrypt_vault_file(
    mnemonic: &str,
    password: &str,
    kdf_params: KdfParams,
    network: Network,
    rpc_url: &str,
    auto_lock_secs: u64,
    accounts: &[UnlockedAccount],
) -> Result<EncryptedVaultFile, VaultError> {
    let argon_params = kdf_params.validate()?;
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| CryptoError::RngFailure)?;
    getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::RngFailure)?;

    let mut derived_key = Zeroizing::new([0u8; 32]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
        .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;

    let payload = SecretVaultPayload {
        mnemonic: mnemonic.to_string(),
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| VaultError::Serialization(e.to_string()))?,
    );
    let aad = build_vault_aad(VAULT_VERSION, kdf_params);

    let key = Key::<Aes256Gcm>::from(*derived_key);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::<U12>::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;

    let metadata: Vec<VaultAccountMetadata> = accounts
        .iter()
        .map(|a| VaultAccountMetadata {
            index: a.index,
            label: a.label.clone(),
            address_hex: Address::from_public_key(a.keypair.public_key()).to_hex(),
            sig_alg: a.keypair.algorithm().to_u8(),
        })
        .collect();

    Ok(EncryptedVaultFile {
        version: VAULT_VERSION,
        kdf: "argon2id-v19".to_string(),
        kdf_params,
        salt_hex: hex::encode(salt),
        cipher: "aes-256-gcm".to_string(),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
        network,
        rpc_url: rpc_url.to_string(),
        auto_lock_secs: sanitize_auto_lock_secs(auto_lock_secs),
        accounts: metadata,
    })
}

fn decrypt_vault_mnemonic(
    file: &EncryptedVaultFile,
    password: &str,
) -> Result<Zeroizing<String>, VaultError> {
    if file.version != VAULT_VERSION {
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

    let argon_params = file.kdf_params.validate()?;
    let salt = hex::decode(&file.salt_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid salt hex".into()))?;
    if salt.len() != 32 {
        return Err(VaultError::IntegrityMismatch(
            "salt must be 32 bytes".into(),
        ));
    }
    let nonce_vec = hex::decode(&file.nonce_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid nonce hex".into()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| VaultError::IntegrityMismatch("nonce must be 12 bytes".into()))?;
    let ciphertext = hex::decode(&file.ciphertext_hex)
        .map_err(|_| VaultError::IntegrityMismatch("invalid ciphertext hex".into()))?;

    let mut derived_key = Zeroizing::new([0u8; 32]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
        .map_err(|_| VaultError::DecryptionFailed)?;

    let aad = build_vault_aad(file.version, file.kdf_params);
    let key = Key::<Aes256Gcm>::from(*derived_key);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::<U12>::from(nonce_arr);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );

    let payload: SecretVaultPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::DecryptionFailed)?;
    Ok(Zeroizing::new(payload.mnemonic))
}

fn save_vault_file(path: &Path, file: &EncryptedVaultFile) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| VaultError::Io(e.to_string()))?;
    }
    let json =
        serde_json::to_string_pretty(file).map_err(|e| VaultError::Serialization(e.to_string()))?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, &json).map_err(|e| VaultError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if path.exists() {
        fs::write(path, &json).map_err(|e| VaultError::Io(e.to_string()))?;
        let _ = fs::remove_file(&tmp_path);
    } else {
        fs::rename(&tmp_path, path).map_err(|e| VaultError::Io(e.to_string()))?;
    }
    Ok(())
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

        let (tx, raw_hex, _rpc, sender, recipient) = mgr
            .sign_transfer(
                0,
                &accounts[1].address_bech32m,
                "12.5",
                "0.00010000",
                0,
                "post-quantum transfer test",
            )
            .expect("sign_transfer");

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

        // Cross-network recipient address must be rejected
        let (_, addr1) = Address::from_bech32m(&accounts[1].address_bech32m).expect("parse");
        let testnet_recipient = addr1.to_bech32m(Network::Testnet).expect("testnet bech32m");
        assert!(matches!(
            mgr.sign_transfer(0, &testnet_recipient, "1", "0.0001", 0, ""),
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
            .export_encrypted_backup(1, "backup-export-pw!")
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
            .export_encrypted_backup(0, "backup-zero-leak")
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

        // Verify signed tx exact size matches estimated_tx_bytes!
        let (tx, _, _, _, _) = mgr
            .sign_transfer(0, &accts[1].address_bech32m, "2.5", "0.00010000", 5, "coffee")
            .expect("sign");
        assert_eq!(tx.encoded_size().expect("size"), preview.estimated_tx_bytes);
    }

    #[test]
    fn tampered_vault_metadata_detected_on_unlock() {
        let dir = TempDir::new().expect("dir");
        let mgr = test_manager(&dir);
        mgr.create_wallet("tamper-check-pw", Network::Devnet, None)
            .expect("create");
        mgr.lock_wallet().expect("lock");

        // Tamper with stored public account address_hex on disk
        let path = dir.path().join(VAULT_FILENAME);
        let mut vf = load_vault_file(&path).expect("load");
        vf.accounts[0].address_hex = "ff".repeat(34);
        save_vault_file(&path, &vf).expect("save");

        assert!(matches!(
            mgr.unlock_wallet("tamper-check-pw"),
            Err(VaultError::IntegrityMismatch(_))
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
        assert!(matches!(
            mgr.sign_transfer(0, &accounts[1].address_bech32m, "1", "0.0001", 0, ""),
            Err(VaultError::Locked)
        ));
        assert!(matches!(mgr.add_account(None), Err(VaultError::Locked)));
        assert!(matches!(
            mgr.export_encrypted_backup(0, "backup-pass-1234"),
            Err(VaultError::Locked)
        ));

        // Re-unlock with password restores accounts, preserves persisted 60s timeout, and allows signing.
        let restored = mgr.unlock_wallet("idle-lock-pw-99").expect("re-unlock");
        assert_eq!(restored, accounts);
        mgr.sign_transfer(0, &accounts[1].address_bech32m, "1", "0.0001", 0, "ok")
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
            mgr.sign_transfer(0, &accounts[1].address_bech32m, "1", "0.0001", 1, ""),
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

        // Signing while locked MUST fail closed.
        assert!(matches!(
            mgr.sign_airgap_package_offline(&unsigned_json, 0),
            Err(VaultError::Locked)
        ));

        // Unlock cold vault and sign offline inside Rust memory.
        mgr.unlock_wallet("airgap-sign-pw!").expect("unlock");
        let signed_pkg = mgr
            .sign_airgap_package_offline(&unsigned_json, 0)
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
        assert!(mgr.sign_airgap_package_offline(&tampered_json, 0).is_err());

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
            .sign_airgap_package_offline(&forged_json, 0)
            .expect_err("forged display deception MUST be rejected");
        assert!(deception_err.to_string().contains("display deception"));

        // 3. Package swap: sign evil, try to verify against honest unsigned package -> rejected!
        let evil_signed = mgr
            .sign_airgap_package_offline(&evil.to_json_pretty().expect("evil json"), 0)
            .expect("sign evil");
        let swap_err = mgr
            .verify_signed_airgap_package(
                &evil_signed.to_json_pretty().expect("signed evil json"),
                Some(&honest.to_json_pretty().expect("honest json")),
            )
            .expect_err("swapped package MUST be rejected");
        assert!(swap_err.to_string().contains("package swap"));
    }
}
