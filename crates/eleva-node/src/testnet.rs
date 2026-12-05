//! Public-testnet key material and genesis handling for `elevad testnet-init` / `elevad testnet`.
//!
//! Before this module every public testnet validator and the faucet used keys derived from
//! fixed, published labels (`derive_testnet_seed`), so anyone could sign as any validator and
//! spend the faucet's entire `MAX_SUPPLY` allocation. Now:
//! - `testnet-init` generates fresh random ML-DSA-87 validator keys and a random faucet key,
//!   writes each into its own password-encrypted keystore (file mode `0600` on Unix), and writes a
//!   genesis / validator-set file that contains PUBLIC keys and addresses only;
//! - the faucet allocation is bounded ([`MAX_FAUCET_ALLOCATION_ELV`]);
//! - `testnet` runs from those files; the legacy deterministic-key mode is refused unless the
//!   P2P listener is loopback-only or the operator passes an explicitly insecure flag;
//! - passwords can come from files or environment variables instead of the command line.

#![allow(clippy::result_large_err)]

use crate::error::NodeError;
use eleva_consensus::{ValidatorInfo, ValidatorSet};
use eleva_core::{BASE_UNITS_PER_ELV, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig};
use eleva_crypto::{
    Address, EncryptedKeystore, KdfParams, KeyPair, Network, PublicKey, SignatureAlgorithm,
};
use eleva_network::Multiaddr;
use eleva_network::multiaddr::Protocol;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

/// `format` tag of the testnet genesis / validator-set file.
pub const TESTNET_GENESIS_FORMAT: &str = "eleva-testnet-genesis-v1";
/// File name of the genesis / validator-set file written by `testnet-init`.
pub const TESTNET_GENESIS_FILENAME: &str = "testnet-genesis.json";
/// File name of the faucet keystore written by `testnet-init`.
pub const FAUCET_KEYSTORE_FILENAME: &str = "faucet.keystore.json";
/// Default faucet genesis allocation (whole ELV).
pub const DEFAULT_FAUCET_ALLOCATION_ELV: u64 = 1_000_000;
/// Upper bound on the faucet genesis allocation (whole ELV, 10% of `MAX_SUPPLY`).
pub const MAX_FAUCET_ALLOCATION_ELV: u64 = 10_000_000;
/// Minimum validator count for a BFT testnet (`n = 3f + 1`, `f >= 1`).
pub const MIN_TESTNET_VALIDATORS: u32 = 4;
/// Environment variable consulted for the validator keystore password.
pub const VALIDATOR_PASSWORD_ENV: &str = "ELEVA_VALIDATOR_PASSWORD";
/// Environment variable consulted for the faucet keystore password.
pub const FAUCET_PASSWORD_ENV: &str = "ELEVA_FAUCET_PASSWORD";

/// File name of validator `index`'s keystore written by `testnet-init`.
pub fn validator_keystore_filename(index: u32) -> String {
    format!("validator-{index}.keystore.json")
}

/// One validator entry of the genesis file (public data only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestnetValidatorEntry {
    pub address: String,
    pub public_key_hex: String,
    pub voting_power: u64,
}

/// One genesis allocation of the genesis file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestnetAllocationEntry {
    pub address: String,
    pub amount_atomic: u64,
    pub label: String,
}

/// Genesis + validator-set file shared by all testnet validators. Contains no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestnetGenesisFile {
    pub format: String,
    pub chain_id: u64,
    pub genesis_timestamp_ms: u64,
    pub min_tx_fee: u64,
    pub validators: Vec<TestnetValidatorEntry>,
    pub allocations: Vec<TestnetAllocationEntry>,
}

impl TestnetGenesisFile {
    /// Loads and validates a genesis file.
    pub fn load(path: &Path) -> Result<Self, NodeError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            NodeError::Config(format!("cannot read genesis file {}: {e}", path.display()))
        })?;
        let file: Self = serde_json::from_str(&raw)?;
        file.validator_set()?;
        file.genesis_config()?;
        Ok(file)
    }

    /// Writes the genesis file (refusing to overwrite an existing file).
    pub fn save_new(&self, path: &Path) -> Result<(), NodeError> {
        let json = serde_json::to_string_pretty(self)?;
        write_new_file(path, json.as_bytes(), false)
    }

    /// Builds and validates the validator set (format, chain, public key / address binding).
    pub fn validator_set(&self) -> Result<ValidatorSet, NodeError> {
        if self.format != TESTNET_GENESIS_FORMAT {
            return Err(NodeError::Config(format!(
                "unsupported genesis file format '{}' (expected '{TESTNET_GENESIS_FORMAT}')",
                self.format
            )));
        }
        if self.chain_id != Network::Testnet.chain_id() {
            return Err(NodeError::Config(format!(
                "genesis file chain id 0x{:016x} is not the testnet chain id",
                self.chain_id
            )));
        }
        if self.validators.len() < MIN_TESTNET_VALIDATORS as usize {
            return Err(NodeError::Config(format!(
                "genesis file lists {} validators; at least {MIN_TESTNET_VALIDATORS} are required",
                self.validators.len()
            )));
        }
        let mut infos = Vec::with_capacity(self.validators.len());
        for v in &self.validators {
            let bytes = hex::decode(&v.public_key_hex)
                .map_err(|e| NodeError::Config(format!("invalid validator public key hex: {e}")))?;
            let pk = PublicKey::from_bytes(SignatureAlgorithm::MlDsa87, bytes)?;
            let info = ValidatorInfo::new(pk, v.voting_power)?;
            let (network, listed) = Address::from_bech32m(&v.address)?;
            if network != Network::Testnet || listed != info.address {
                return Err(NodeError::Config(format!(
                    "validator address {} does not match its public key",
                    v.address
                )));
            }
            infos.push(info);
        }
        Ok(ValidatorSet::new(infos)?)
    }

    /// Builds the genesis configuration.
    pub fn genesis_config(&self) -> Result<GenesisConfig, NodeError> {
        let mut allocations = Vec::with_capacity(self.allocations.len());
        for a in &self.allocations {
            let (network, address) = Address::from_bech32m(&a.address)?;
            if network != Network::Testnet {
                return Err(NodeError::Config(format!(
                    "allocation address {} is not a testnet address",
                    a.address
                )));
            }
            allocations.push(GenesisAllocation {
                address,
                amount: a.amount_atomic,
                label: a.label.clone(),
            });
        }
        let cfg = GenesisConfig {
            chain_id: self.chain_id,
            timestamp_ms: self.genesis_timestamp_ms,
            min_tx_fee: self.min_tx_fee,
            allocations,
        };
        cfg.build_genesis()?;
        Ok(cfg)
    }
}

/// Paths written by [`generate_testnet`].
#[derive(Debug, Clone)]
pub struct TestnetInitOutput {
    pub genesis_path: PathBuf,
    pub validator_keystores: Vec<PathBuf>,
    pub faucet_keystore: PathBuf,
    pub genesis: TestnetGenesisFile,
}

/// Parameters for [`generate_testnet`].
#[derive(Debug, Clone)]
pub struct TestnetInitParams<'a> {
    pub out_dir: &'a Path,
    pub validator_count: u32,
    pub validator_password: &'a str,
    pub faucet_password: &'a str,
    pub faucet_allocation_elv: u64,
    pub genesis_timestamp_ms: u64,
    pub kdf: KdfParams,
}

/// Generates fresh random validator and faucet keys, their encrypted keystores, and the public
/// genesis / validator-set file. Refuses to overwrite existing files.
pub fn generate_testnet(p: &TestnetInitParams<'_>) -> Result<TestnetInitOutput, NodeError> {
    if p.validator_count < MIN_TESTNET_VALIDATORS {
        return Err(NodeError::Config(format!(
            "--validator-count must be >= {MIN_TESTNET_VALIDATORS} (n = 3f + 1)"
        )));
    }
    if p.faucet_allocation_elv == 0 || p.faucet_allocation_elv > MAX_FAUCET_ALLOCATION_ELV {
        return Err(NodeError::Config(format!(
            "faucet allocation must be between 1 and {MAX_FAUCET_ALLOCATION_ELV} ELV"
        )));
    }
    let genesis_path = p.out_dir.join(TESTNET_GENESIS_FILENAME);
    let faucet_keystore = p.out_dir.join(FAUCET_KEYSTORE_FILENAME);
    let validator_keystores: Vec<PathBuf> = (0..p.validator_count)
        .map(|i| p.out_dir.join(validator_keystore_filename(i)))
        .collect();
    for path in validator_keystores
        .iter()
        .chain([&genesis_path, &faucet_keystore])
    {
        if path.exists() {
            return Err(NodeError::Config(format!(
                "{} already exists; refusing to overwrite testnet key material",
                path.display()
            )));
        }
    }
    std::fs::create_dir_all(p.out_dir)?;

    let mut validators = Vec::with_capacity(p.validator_count as usize);
    for (i, path) in validator_keystores.iter().enumerate() {
        let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
        let address = Address::from_public_key(kp.public_key());
        let ks = EncryptedKeystore::encrypt_keypair_with_params(
            format!("Eleva Testnet Validator {i}"),
            Network::Testnet,
            &kp,
            p.validator_password,
            p.kdf,
        )?;
        write_new_file(path, serde_json::to_string_pretty(&ks)?.as_bytes(), true)?;
        validators.push(TestnetValidatorEntry {
            address: address.to_bech32m(Network::Testnet)?,
            public_key_hex: hex::encode(kp.public_key().as_bytes()),
            voting_power: 1,
        });
    }

    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87)?;
    let faucet_addr = Address::from_public_key(faucet_kp.public_key());
    let ks = EncryptedKeystore::encrypt_keypair_with_params(
        "Eleva Testnet Faucet",
        Network::Testnet,
        &faucet_kp,
        p.faucet_password,
        p.kdf,
    )?;
    write_new_file(
        &faucet_keystore,
        serde_json::to_string_pretty(&ks)?.as_bytes(),
        true,
    )?;

    let genesis = TestnetGenesisFile {
        format: TESTNET_GENESIS_FORMAT.into(),
        chain_id: Network::Testnet.chain_id(),
        genesis_timestamp_ms: p.genesis_timestamp_ms,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        validators,
        allocations: vec![TestnetAllocationEntry {
            address: faucet_addr.to_bech32m(Network::Testnet)?,
            amount_atomic: p
                .faucet_allocation_elv
                .checked_mul(BASE_UNITS_PER_ELV)
                .ok_or_else(|| NodeError::Config("faucet allocation overflows".into()))?,
            label: "Eleva Testnet Faucet".into(),
        }],
    };
    genesis.validator_set()?;
    genesis.genesis_config()?;
    genesis.save_new(&genesis_path)?;

    Ok(TestnetInitOutput {
        genesis_path,
        validator_keystores,
        faucet_keystore,
        genesis,
    })
}

fn write_new_file(path: &Path, contents: &[u8], secret: bool) -> Result<(), NodeError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = opts
        .open(path)
        .map_err(|e| NodeError::Config(format!("cannot create {}: {e}", path.display())))?;
    f.write_all(contents)?;
    f.sync_all()?;
    Ok(())
}

/// Resolves a keystore password from (in order) an explicit CLI value, a password file (first
/// line, trailing newline stripped), or an environment variable.
pub fn resolve_password(
    cli_value: Option<String>,
    file: Option<&Path>,
    env_var: &str,
    what: &str,
) -> Result<String, NodeError> {
    resolve_password_with_env(cli_value, file, std::env::var(env_var).ok(), env_var, what)
}

fn resolve_password_with_env(
    cli_value: Option<String>,
    file: Option<&Path>,
    env_value: Option<String>,
    env_var: &str,
    what: &str,
) -> Result<String, NodeError> {
    let password = if let Some(p) = cli_value {
        p
    } else if let Some(path) = file {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            NodeError::Config(format!(
                "cannot read {what} password file {}: {e}",
                path.display()
            ))
        })?;
        raw.lines().next().unwrap_or("").to_string()
    } else if let Some(p) = env_value {
        p
    } else {
        return Err(NodeError::Config(format!(
            "{what} password required: pass --{what}-password-file <path> or set {env_var}"
        )));
    };
    if password.is_empty() {
        return Err(NodeError::Config(format!(
            "{what} password must not be empty"
        )));
    }
    Ok(password)
}

/// `true` if every IP in `addr` is a loopback address (and there is at least one; DNS names are
/// not considered loopback).
pub fn multiaddr_is_loopback(addr: &Multiaddr) -> bool {
    let mut saw_ip = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                saw_ip = true;
                if !ip.is_loopback() {
                    return false;
                }
            }
            Protocol::Ip6(ip) => {
                saw_ip = true;
                if !ip.is_loopback() {
                    return false;
                }
            }
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                return false;
            }
            _ => {}
        }
    }
    saw_ip
}

/// `true` if `addr` binds a loopback IP.
pub fn socket_is_loopback(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params<'a>(dir: &'a Path) -> TestnetInitParams<'a> {
        TestnetInitParams {
            out_dir: dir,
            validator_count: 4,
            validator_password: "validator-pass",
            faucet_password: "faucet-pass",
            faucet_allocation_elv: DEFAULT_FAUCET_ALLOCATION_ELV,
            genesis_timestamp_ms: 1_765_000_000_000,
            kdf: KdfParams::fast_test_params(),
        }
    }

    #[test]
    fn testnet_init_generates_random_encrypted_keys_and_public_genesis() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let out_a = generate_testnet(&params(a.path())).unwrap();
        let out_b = generate_testnet(&params(b.path())).unwrap();

        // Fresh random keys every time (the old scheme derived them from published labels).
        assert_ne!(out_a.genesis.validators, out_b.genesis.validators);
        assert_ne!(
            out_a.genesis.allocations[0].address,
            out_b.genesis.allocations[0].address
        );

        // The genesis file holds public data only and round-trips through validation.
        let loaded = TestnetGenesisFile::load(&out_a.genesis_path).unwrap();
        assert_eq!(loaded, out_a.genesis);
        let set = loaded.validator_set().unwrap();
        assert_eq!(set.len(), 4);
        let raw = std::fs::read_to_string(&out_a.genesis_path).unwrap();
        assert!(!raw.contains("ciphertext") && !raw.contains("secret"));

        // Each keystore decrypts with its password to a key that is in the validator set.
        for path in &out_a.validator_keystores {
            let kp = EncryptedKeystore::load_from_file(path)
                .unwrap()
                .decrypt_keypair("validator-pass")
                .unwrap();
            assert!(set.contains(&Address::from_public_key(kp.public_key())));
            assert!(
                EncryptedKeystore::load_from_file(path)
                    .unwrap()
                    .decrypt_keypair("wrong")
                    .is_err()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "keystores are owner-only");
            }
        }

        // The faucet allocation is bounded instead of MAX_SUPPLY.
        let cfg = loaded.genesis_config().unwrap();
        assert_eq!(cfg.allocations.len(), 1);
        assert_eq!(
            cfg.allocations[0].amount,
            DEFAULT_FAUCET_ALLOCATION_ELV * BASE_UNITS_PER_ELV
        );
        let faucet = EncryptedKeystore::load_from_file(&out_a.faucet_keystore)
            .unwrap()
            .decrypt_keypair("faucet-pass")
            .unwrap();
        assert_eq!(
            Address::from_public_key(faucet.public_key()),
            cfg.allocations[0].address
        );

        // Never overwrites existing key material.
        assert!(generate_testnet(&params(a.path())).is_err());
    }

    #[test]
    fn testnet_init_rejects_unbounded_faucet_and_small_validator_sets() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = params(dir.path());
        p.faucet_allocation_elv = MAX_FAUCET_ALLOCATION_ELV + 1;
        assert!(generate_testnet(&p).is_err());
        p.faucet_allocation_elv = 0;
        assert!(generate_testnet(&p).is_err());
        let mut p = params(dir.path());
        p.validator_count = 3;
        assert!(generate_testnet(&p).is_err());
    }

    #[test]
    fn tampered_genesis_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let out = generate_testnet(&params(dir.path())).unwrap();
        let mut g = out.genesis.clone();
        g.validators[0].address = g.validators[1].address.clone();
        assert!(g.validator_set().is_err(), "address must match public key");
        let mut g = out.genesis.clone();
        g.chain_id = Network::Devnet.chain_id();
        assert!(g.validator_set().is_err());
        let mut g = out.genesis;
        g.validators.truncate(3);
        assert!(g.validator_set().is_err());
    }

    #[test]
    fn passwords_resolve_from_cli_file_or_env() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw.txt");
        std::fs::write(&file, "from-file\n").unwrap();
        let r = |cli: Option<&str>, f: Option<&Path>, env: Option<&str>| {
            resolve_password_with_env(
                cli.map(String::from),
                f,
                env.map(String::from),
                VALIDATOR_PASSWORD_ENV,
                "validator",
            )
        };
        assert_eq!(r(Some("cli"), Some(&file), Some("env")).unwrap(), "cli");
        assert_eq!(r(None, Some(&file), Some("env")).unwrap(), "from-file");
        assert_eq!(r(None, None, Some("env")).unwrap(), "env");
        let err = r(None, None, None).unwrap_err().to_string();
        assert!(err.contains("--validator-password-file") && err.contains(VALIDATOR_PASSWORD_ENV));
        std::fs::write(&file, "\n").unwrap();
        assert!(
            r(None, Some(&file), None).is_err(),
            "empty password rejected"
        );
    }

    #[test]
    fn loopback_detection() {
        let lo: Multiaddr = "/ip4/127.0.0.1/tcp/9000".parse().unwrap();
        let lo6: Multiaddr = "/ip6/::1/tcp/9000".parse().unwrap();
        let any: Multiaddr = "/ip4/0.0.0.0/tcp/9000".parse().unwrap();
        let dns: Multiaddr = "/dns4/localhost/tcp/9000".parse().unwrap();
        assert!(multiaddr_is_loopback(&lo) && multiaddr_is_loopback(&lo6));
        assert!(!multiaddr_is_loopback(&any) && !multiaddr_is_loopback(&dns));
        assert!(socket_is_loopback(&"127.0.0.1:8545".parse().unwrap()));
        assert!(!socket_is_loopback(&"0.0.0.0:8545".parse().unwrap()));
    }
}
