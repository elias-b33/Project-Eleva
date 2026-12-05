//! Password input for the CLI without putting secrets on the command line.
//!
//! Sources, in order of preference: a password file, an environment variable, an interactive
//! prompt with echo disabled. A literal `--password` argument is still accepted for backwards
//! compatibility but prints a warning, because argv is visible to other local users (process
//! list, `/proc/<pid>/cmdline`) and usually lands in shell history.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Where to read one password from (at most one source may be given).
#[derive(Debug, Default, Clone)]
pub struct PasswordSource {
    /// Human-readable flag prefix used in messages, e.g. `--password` or `--sender-password`.
    pub flag: &'static str,
    pub literal: Option<String>,
    pub file: Option<PathBuf>,
    pub env: Option<String>,
}

impl PasswordSource {
    /// Resolves the password. With no explicit source, prompts on the terminal (twice when
    /// `confirm` is set); fails if stdin is not a terminal.
    pub fn resolve(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, String> {
        let given = [
            self.literal.is_some(),
            self.file.is_some(),
            self.env.is_some(),
        ]
        .iter()
        .filter(|g| **g)
        .count();
        if given > 1 {
            return Err(format!(
                "give only one of {flag}, {flag}-file or {flag}-env",
                flag = self.flag
            ));
        }

        let password = if let Some(path) = &self.file {
            read_password_file(path)?
        } else if let Some(var) = &self.env {
            let value = std::env::var(var).map_err(|_| {
                format!("{}-env: environment variable '{var}' is not set", self.flag)
            })?;
            Zeroizing::new(value)
        } else if let Some(literal) = &self.literal {
            eprintln!(
                "warning: {} puts the password on the command line, where other local users and \
                 shell history can see it; prefer {}-file, {}-env or the interactive prompt",
                self.flag, self.flag, self.flag
            );
            Zeroizing::new(literal.clone())
        } else {
            let first = prompt_hidden(prompt)?;
            if confirm {
                let second = prompt_hidden("Repeat password: ")?;
                if *first != *second {
                    return Err("passwords do not match".into());
                }
            }
            first
        };

        if password.is_empty() {
            return Err(format!("{}: password must not be empty", self.flag));
        }
        Ok(password)
    }
}

/// Reads a password file, stripping exactly one trailing newline (`\n` or `\r\n`).
pub fn read_password_file(path: &Path) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            eprintln!(
                "warning: password file '{}' is readable by other users; chmod 600 it",
                path.display()
            );
        }
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read password file '{}': {e}", path.display()))?,
    );
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Restores terminal echo when dropped (also on early return or panic).
struct EchoGuard {
    active: bool,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            set_echo(true);
        }
    }
}

#[cfg(unix)]
fn set_echo(on: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn set_echo(_on: bool) -> bool {
    false
}

fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err(
            "no password given and stdin is not a terminal; use a --*-password-file or \
             --*-password-env option"
                .into(),
        );
    }
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let hidden = set_echo(false);
    if !hidden {
        eprint!("(warning: input will be visible) ");
        let _ = io::stderr().flush();
    }
    let _guard = EchoGuard { active: hidden };
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read password: {e}"))?;
    eprintln!();
    let trimmed = line.trim_end_matches(['\r', '\n']);
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> PasswordSource {
        PasswordSource {
            flag: "--password",
            ..PasswordSource::default()
        }
    }

    #[test]
    fn file_source_strips_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pw");
        std::fs::write(&path, "s3cret pass\n").unwrap();
        let pw = PasswordSource {
            file: Some(path.clone()),
            ..src()
        }
        .resolve("", false)
        .unwrap();
        assert_eq!(&*pw, "s3cret pass");

        std::fs::write(&path, "with-crlf\r\n").unwrap();
        assert_eq!(&*read_password_file(&path).unwrap(), "with-crlf");
        std::fs::write(&path, "keeps  \n\n").unwrap();
        assert_eq!(&*read_password_file(&path).unwrap(), "keeps  \n");
    }

    #[test]
    fn env_source_reads_named_variable() {
        // SAFETY: the variable name is unique to this test; no other thread reads it.
        unsafe { std::env::set_var("ELEVA_CLI_TEST_PW_7F3A", "from-env") };
        let pw = PasswordSource {
            env: Some("ELEVA_CLI_TEST_PW_7F3A".into()),
            ..src()
        }
        .resolve("", false)
        .unwrap();
        assert_eq!(&*pw, "from-env");
        let missing = PasswordSource {
            env: Some("ELEVA_CLI_TEST_PW_MISSING_7F3A".into()),
            ..src()
        }
        .resolve("", false);
        assert!(missing.is_err());
    }

    #[test]
    fn multiple_sources_and_empty_passwords_are_rejected() {
        let both = PasswordSource {
            literal: Some("a".into()),
            env: Some("X".into()),
            ..src()
        };
        assert!(both.resolve("", false).unwrap_err().contains("only one"));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty");
        std::fs::write(&path, "\n").unwrap();
        let empty = PasswordSource {
            file: Some(path),
            ..src()
        };
        assert!(empty.resolve("", false).is_err());
    }

    #[test]
    fn literal_password_still_works() {
        let pw = PasswordSource {
            literal: Some("legacy".into()),
            ..src()
        }
        .resolve("", false)
        .unwrap();
        assert_eq!(&*pw, "legacy");
    }
}
