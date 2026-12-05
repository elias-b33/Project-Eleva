//! `eleva-cli wallet-new` must not need the password on argv, must not print the recovery
//! phrase unless asked to, and must write the keystore owner-only without clobbering files.

use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eleva-cli"))
}

fn looks_like_mnemonic_line(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    words.len() >= 24
        && words[words.len() - 24..]
            .iter()
            .all(|w| w.chars().all(|c| c.is_ascii_lowercase()))
}

#[test]
fn wallet_new_reads_password_file_and_hides_mnemonic_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    std::fs::write(&pw, "correct horse\n").unwrap();
    let ks = dir.path().join("w.json");

    let out = cli()
        .args(["wallet-new", "--label", "t", "--out"])
        .arg(&ks)
        .arg("--password-file")
        .arg(&pw)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("not displayed"), "{stdout}");
    assert!(!stdout.lines().any(looks_like_mnemonic_line), "{stdout}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ks).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // The keystore decrypts with the password from the file (newline stripped).
    let loaded = eleva_crypto::EncryptedKeystore::load_from_file(&ks).unwrap();
    assert!(loaded.decrypt_keypair("correct horse").is_ok());

    // Refuses to overwrite an existing keystore without --force.
    let again = cli()
        .args(["wallet-new", "--label", "t", "--out"])
        .arg(&ks)
        .arg("--password-file")
        .arg(&pw)
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("refusing to overwrite"));
}

#[test]
fn wallet_new_prints_mnemonic_only_on_explicit_opt_in_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let ks = dir.path().join("w.json");
    let out = cli()
        .args(["wallet-new", "--label", "t", "--show-mnemonic", "--out"])
        .arg(&ks)
        .args(["--password-env", "ELEVA_CLI_IT_PW"])
        .env("ELEVA_CLI_IT_PW", "pw-from-env")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.lines().any(looks_like_mnemonic_line), "{stdout}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("WARNING"));
    let loaded = eleva_crypto::EncryptedKeystore::load_from_file(&ks).unwrap();
    assert!(loaded.decrypt_keypair("pw-from-env").is_ok());
}

#[test]
fn wallet_new_without_password_source_fails_when_not_interactive() {
    let dir = tempfile::tempdir().unwrap();
    let ks = dir.path().join("w.json");
    let out = cli()
        .args(["wallet-new", "--label", "t", "--out"])
        .arg(&ks)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a terminal"));
    assert!(!ks.exists());
}
