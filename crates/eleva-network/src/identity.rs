//! Persistent libp2p node identity.
//!
//! A node that generated a fresh Ed25519 transport key on every start got a new `PeerId` after
//! each restart, which broke `/p2p/<peer id>` bootnode addresses and made it impossible to give
//! known peers (validators) reserved connection slots. The identity is now stored on disk.

use crate::error::NetworkError;
use libp2p::identity::Keypair;
use std::fs;
use std::io::Write;
use std::path::Path;

/// Default file name of the persistent P2P identity inside a node data directory.
pub const P2P_IDENTITY_FILENAME: &str = "p2p-identity.key";

/// Length of the stored Ed25519 secret key.
const ED25519_SECRET_LEN: usize = 32;

/// Loads the Ed25519 libp2p identity stored at `path`, or generates and stores a new one
/// (file mode `0600` on Unix) if the file does not exist.
///
/// The file holds the raw 32-byte Ed25519 secret key. The key only authenticates the libp2p
/// transport (it is never trusted for ledger or consensus authorization).
pub fn load_or_create_identity(path: &Path) -> Result<Keypair, NetworkError> {
    match fs::read(path) {
        Ok(mut bytes) => {
            if bytes.len() != ED25519_SECRET_LEN {
                return Err(NetworkError::Identity(format!(
                    "{} holds {} bytes, expected a {ED25519_SECRET_LEN}-byte Ed25519 secret key",
                    path.display(),
                    bytes.len()
                )));
            }
            Keypair::ed25519_from_bytes(&mut bytes).map_err(|e| {
                NetworkError::Identity(format!("invalid key in {}: {e}", path.display()))
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let keypair = Keypair::generate_ed25519();
            let secret = keypair
                .clone()
                .try_into_ed25519()
                .map_err(|e| NetworkError::Identity(e.to_string()))?
                .secret();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| NetworkError::Identity(format!("{}: {e}", parent.display())))?;
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(path)
                .map_err(|e| NetworkError::Identity(format!("{}: {e}", path.display())))?;
            file.write_all(secret.as_ref())
                .and_then(|()| file.sync_all())
                .map_err(|e| NetworkError::Identity(format!("{}: {e}", path.display())))?;
            Ok(keypair)
        }
        Err(err) => Err(NetworkError::Identity(format!("{}: {err}", path.display()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_created_once_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join(P2P_IDENTITY_FILENAME);
        let first = load_or_create_identity(&path).unwrap();
        let second = load_or_create_identity(&path).unwrap();
        assert_eq!(first.public().to_peer_id(), second.public().to_peer_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::write(&path, b"short").unwrap();
        assert!(matches!(
            load_or_create_identity(&path),
            Err(NetworkError::Identity(_))
        ));
    }
}
