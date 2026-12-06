//! Regression tests for audit finding #4: the public testnet ran on publicly derivable validator
//! and faucet keys, and the devnet (hardcoded keystore password, funded faucet) could be bound to
//! any address. Both insecure configurations are now refused unless loopback-only or explicitly
//! opted into with a loudly named flag.

use std::process::Command;

fn elevad() -> Command {
    Command::new(env!("CARGO_BIN_EXE_elevad"))
}

#[test]
fn legacy_deterministic_testnet_refuses_public_p2p_listener() {
    let dir = tempfile::tempdir().unwrap();
    let out = elevad()
        .args([
            "testnet",
            "--validator-index",
            "0",
            "--p2p-listen",
            "/ip4/0.0.0.0/tcp/0",
        ])
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success(), "must refuse to start");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to run the legacy deterministic-key testnet")
            && stderr.contains("testnet-init"),
        "stderr: {stderr}"
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "nothing initialized"
    );
}

#[test]
fn testnet_rejects_mixing_file_and_legacy_modes() {
    let dir = tempfile::tempdir().unwrap();
    let out = elevad()
        .args([
            "testnet",
            "--validator-index",
            "0",
            "--genesis-file",
            "g.json",
        ])
        .args(["--p2p-listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a mix"));
}

#[test]
fn devnet_refuses_public_rpc_bind_without_explicit_flag() {
    let dir = tempfile::tempdir().unwrap();
    let out = elevad()
        .args(["devnet", "--rpc-addr", "0.0.0.0:0"])
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to bind the devnet RPC")
            && stderr.contains("--insecure-allow-public-devnet"),
        "stderr: {stderr}"
    );
}

#[test]
fn testnet_init_requires_passwords_from_file_or_env() {
    let dir = tempfile::tempdir().unwrap();
    let out = elevad()
        .args(["testnet-init", "--out-dir"])
        .arg(dir.path())
        .env_remove("ELEVA_VALIDATOR_PASSWORD")
        .env_remove("ELEVA_FAUCET_PASSWORD")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ELEVA_VALIDATOR_PASSWORD"),
        "stderr: {stderr}"
    );
}
