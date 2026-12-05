use crate::address::{Address, Network};
use crate::error::CryptoError;
use crate::signature::{KeyPair, SignatureAlgorithm};
use aes_gcm::aead::{Aead, Key, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::Mnemonic;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// HKDF salt for Eleva deterministic post-quantum HD key derivation.
const HD_HKDF_SALT: &[u8] = b"ELEVA-HD-v1";

/// Recommended default Argon2id parameters for local keystore encryption:
/// 64 MiB memory, 3 iterations, 1 lane.
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Minimum allowed Argon2id parameters when loading keystores (prevents downgrade attacks).
pub const MIN_ARGON2_M_COST_KIB: u32 = 8_192;
pub const MIN_ARGON2_T_COST: u32 = 1;
pub const MIN_ARGON2_P_COST: u32 = 1;

/// Maximum accepted Argon2id parameters. A keystore file is untrusted input: without a ceiling a
/// crafted file could make decryption allocate gigabytes or run for hours before the password
/// is even checked. 256 MiB / 16 passes / 16 lanes is well above the defaults (64 MiB / 3 / 1).
pub const MAX_ARGON2_M_COST_KIB: u32 = 262_144;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MAX_ARGON2_P_COST: u32 = 16;

/// Zeroizing wrapper for a 24-word BIP-39 mnemonic phrase.
/// Never prints the phrase in `Debug`.
#[derive(Clone)]
pub struct MnemonicPhrase(Zeroizing<String>);

impl MnemonicPhrase {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MnemonicPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MnemonicPhrase(<REDACTED>)")
    }
}

/// Deterministic post-quantum HD wallet backed by a 64-byte BIP-39 seed.
#[derive(Clone)]
pub struct HdWallet {
    master_seed: Zeroizing<[u8; 64]>,
}

impl HdWallet {
    /// Generates a new 24-word BIP-39 mnemonic from 256 bits of OS CSPRNG entropy.
    pub fn generate(passphrase: &str) -> Result<(Self, MnemonicPhrase), CryptoError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *entropy).map_err(|_| CryptoError::RngFailure)?;
        let mnemonic = Mnemonic::from_entropy(&*entropy).map_err(|_| CryptoError::InvalidMnemonic)?;
        let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
        let phrase = MnemonicPhrase(Zeroizing::new(mnemonic.to_string()));
        Ok((Self { master_seed: seed }, phrase))
    }

    /// Restores an HD wallet from an existing BIP-39 mnemonic phrase and optional passphrase.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, CryptoError> {
        let mnemonic = Mnemonic::parse_normalized(phrase).map_err(|_| CryptoError::InvalidMnemonic)?;
        let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
        Ok(Self { master_seed: seed })
    }

    /// Derives a deterministic post-quantum `KeyPair` for `account_index` using HKDF-SHA384:
    /// `xi = HKDF-SHA384(ikm=master_seed, salt="ELEVA-HD-v1", info="m/44'/9876'/" || alg_id || index_le32)[0..32]`.
    pub fn derive_account(
        &self,
        account_index: u32,
        alg: SignatureAlgorithm,
    ) -> Result<KeyPair, CryptoError> {
        if !alg.is_active() {
            return Err(CryptoError::UnsupportedAlgorithm(alg.to_u8()));
        }
        let hk = Hkdf::<Sha384>::new(Some(HD_HKDF_SALT), &*self.master_seed);
        let mut info = Vec::with_capacity(18);
        info.extend_from_slice(b"m/44'/9876'/");
        info.push(alg.to_u8());
        info.extend_from_slice(&account_index.to_le_bytes());

        let mut xi = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *xi)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        KeyPair::from_seed(alg, &xi)
    }
}

impl fmt::Debug for HdWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HdWallet { master_seed: <REDACTED> }")
    }
}

/// Argon2id KDF parameters stored inside the encrypted keystore file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl KdfParams {
    /// Lightweight parameters strictly for automated tests (never below `MIN_ARGON2_M_COST_KIB`).
    pub const fn fast_test_params() -> Self {
        Self {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Checks the parameters against the security floor and the resource ceiling, returning
    /// Argon2 parameters. Must be called before any key derivation from untrusted input.
    pub fn validate(&self) -> Result<Params, CryptoError> {
        if self.m_cost_kib < MIN_ARGON2_M_COST_KIB
            || self.t_cost < MIN_ARGON2_T_COST
            || self.p_cost < MIN_ARGON2_P_COST
        {
            return Err(CryptoError::InvalidKeystore(
                "Argon2id parameters below minimum security floor".into(),
            ));
        }
        if self.m_cost_kib > MAX_ARGON2_M_COST_KIB
            || self.t_cost > MAX_ARGON2_T_COST
            || self.p_cost > MAX_ARGON2_P_COST
        {
            return Err(CryptoError::InvalidKeystore(format!(
                "Argon2id parameters above maximum (m <= {MAX_ARGON2_M_COST_KIB} KiB, t <= {MAX_ARGON2_T_COST}, p <= {MAX_ARGON2_P_COST})"
            )));
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| CryptoError::InvalidKeystore("invalid Argon2id params".into()))
    }
}

/// Encrypted local keystore file (v1): Argon2id KDF + AES-256-GCM AEAD.
///
/// Only ciphertext, salt, nonce, and public metadata are stored.
/// Private keys are never written in plaintext.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub version: u8,
    pub label: String,
    pub network: Network,
    pub address_bech32m: String,
    pub address_hex: String,
    pub sig_alg: u8,
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub salt_hex: String,
    pub cipher: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedKeystore {
    pub const VERSION: u8 = 1;

    /// Encrypts `keypair` with `password` using default production Argon2id + AES-256-GCM parameters.
    pub fn encrypt_keypair(
        label: impl Into<String>,
        network: Network,
        keypair: &KeyPair,
        password: &str,
    ) -> Result<Self, CryptoError> {
        Self::encrypt_keypair_with_params(label, network, keypair, password, KdfParams::default())
    }

    /// Encrypts `keypair` with explicit `KdfParams` (enforcing minimum security floor).
    pub fn encrypt_keypair_with_params(
        label: impl Into<String>,
        network: Network,
        keypair: &KeyPair,
        password: &str,
        kdf_params: KdfParams,
    ) -> Result<Self, CryptoError> {
        if password.is_empty() {
            return Err(CryptoError::InvalidKeystore(
                "keystore password must not be empty".into(),
            ));
        }
        let argon_params = kdf_params.validate()?;
        let address = Address::from_public_key(keypair.public_key());
        let address_bech32m = address.to_bech32m(network)?;
        let address_hex = address.to_hex();
        let alg_id = keypair.algorithm().to_u8();

        let mut salt = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut salt).map_err(|_| CryptoError::RngFailure)?;
        getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::RngFailure)?;

        let mut derived_key = Zeroizing::new([0u8; 32]);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
            .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;

        let aad = build_keystore_aad(Self::VERSION, alg_id, &address_hex, kdf_params);
        let key = Key::<Aes256Gcm>::from(*derived_key);
        let cipher = Aes256Gcm::new(&key);
        let nonce = Nonce::<U12>::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: keypair.secret_key().expose_secret_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::KeystoreEncryptionFailed)?;

        Ok(Self {
            version: Self::VERSION,
            label: label.into(),
            network,
            address_bech32m,
            address_hex,
            sig_alg: alg_id,
            kdf: "argon2id-v19".to_string(),
            kdf_params,
            salt_hex: hex::encode(salt),
            cipher: "aes-256-gcm".to_string(),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Decrypts and reconstructs the `KeyPair`, verifying that the recovered public key
    /// derives the exact address recorded in keystore metadata.
    pub fn decrypt_keypair(&self, password: &str) -> Result<KeyPair, CryptoError> {
        if self.version != Self::VERSION {
            return Err(CryptoError::InvalidKeystore(format!(
                "unsupported keystore version {}",
                self.version
            )));
        }
        if self.kdf != "argon2id-v19" || self.cipher != "aes-256-gcm" {
            return Err(CryptoError::InvalidKeystore(
                "unsupported keystore KDF or cipher".into(),
            ));
        }
        let alg = SignatureAlgorithm::from_u8(self.sig_alg)?;
        let argon_params = self.kdf_params.validate()?;

        let salt = hex::decode(&self.salt_hex)
            .map_err(|_| CryptoError::InvalidKeystore("invalid salt hex".into()))?;
        if salt.len() != 32 {
            return Err(CryptoError::InvalidKeystore("salt must be 32 bytes".into()));
        }

        let nonce_vec = hex::decode(&self.nonce_hex)
            .map_err(|_| CryptoError::InvalidKeystore("invalid nonce hex".into()))?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidKeystore("nonce must be 12 bytes".into()))?;

        let ciphertext = hex::decode(&self.ciphertext_hex)
            .map_err(|_| CryptoError::InvalidKeystore("invalid ciphertext hex".into()))?;

        let mut derived_key = Zeroizing::new([0u8; 32]);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
            .map_err(|_| CryptoError::KeystoreDecryptionFailed)?;

        let aad = build_keystore_aad(self.version, self.sig_alg, &self.address_hex, self.kdf_params);
        let key = Key::<Aes256Gcm>::from(*derived_key);
        let cipher = Aes256Gcm::new(&key);
        let nonce = Nonce::<U12>::from(nonce_arr);

        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::KeystoreDecryptionFailed)?;

        let kp = KeyPair::from_secret_bytes(alg, plaintext)?;
        let derived_addr = Address::from_public_key(kp.public_key());
        if derived_addr.to_hex() != self.address_hex {
            return Err(CryptoError::KeystoreDecryptionFailed);
        }
        Ok(kp)
    }

    /// Saves the encrypted keystore JSON to disk (creates parent directories if needed).
    ///
    /// The file is written with [`write_private_file_atomic`]: owner-only permissions (0600 on
    /// Unix), temp file + fsync + rename, so a crash never leaves a truncated keystore behind.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptoError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| CryptoError::InvalidKeystore(e.to_string()))?;
        write_private_file_atomic(path, json.as_bytes())
    }

    /// Loads an encrypted keystore JSON file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, CryptoError> {
        let raw = fs::read_to_string(path).map_err(|e| CryptoError::IoError(e.to_string()))?;
        serde_json::from_str(&raw).map_err(|e| CryptoError::InvalidKeystore(e.to_string()))
    }
}

/// Atomically writes `contents` to `path` with owner-only permissions.
///
/// Steps: create parent directories; write a uniquely named temp file in the same directory,
/// created with mode 0600 on Unix (never world-readable, not even briefly); `fsync` it; rename it
/// over `path`; then `fsync` the directory (Unix) so the rename itself is durable. If any step
/// fails the temp file is removed and an existing file at `path` is left untouched.
pub fn write_private_file_atomic(path: &Path, contents: &[u8]) -> Result<(), CryptoError> {
    let io = |e: std::io::Error| CryptoError::IoError(e.to_string());
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    fs::create_dir_all(&parent).map_err(io)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CryptoError::IoError(format!("invalid file path '{}'", path.display())))?;

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| CryptoError::RngFailure)?;
    let tmp_path = parent.join(format!(
        ".{}.tmp-{}",
        file_name.to_string_lossy(),
        hex::encode(suffix)
    ));

    let result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            fs::File::open(&parent)?.sync_all()?;
        }
        Ok(())
    })();

    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(io(e));
    }
    Ok(())
}

fn build_keystore_aad(version: u8, alg_id: u8, address_hex: &str, params: KdfParams) -> String {
    format!(
        "ELEVA-KEYSTORE-v1|{version}|{alg_id}|{address_hex}|{}|{}|{}",
        params.m_cost_kib, params.t_cost, params.p_cost
    )
}
