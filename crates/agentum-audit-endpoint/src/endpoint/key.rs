//! Endpoint audit signing key management.
//!
//! Format on disk: raw 32-byte ed25519 seed, mode 0600, owned by the agentum
//! user. First boot auto-generates; subsequent boots load. Fingerprint is
//! `blake3(public_key)[..8]` hex-encoded — short, stable, log-friendly.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey as DalekKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;

use super::log;

const SEED_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("seed at {path} has wrong length ({len} bytes, expected 32)")]
    BadLength { path: PathBuf, len: usize },
}

pub struct SigningKey {
    inner: DalekKey,
    fingerprint: String,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Load the key from `path`, or generate + persist + log if the file is absent.
    ///
    /// `path` parent directory is created with mode 0700 if missing.
    pub fn load_or_generate(path: &Path) -> Result<Self, KeyError> {
        if path.exists() {
            let bytes = fs::read(path).map_err(|e| KeyError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            if bytes.len() != SEED_LEN {
                return Err(KeyError::BadLength {
                    path: path.to_path_buf(),
                    len: bytes.len(),
                });
            }
            let mut seed = [0u8; SEED_LEN];
            seed.copy_from_slice(&bytes);
            let inner = DalekKey::from_bytes(&seed);
            let fingerprint = fingerprint_of(&inner.verifying_key());
            log::log_key_loaded(&fingerprint);
            Ok(Self { inner, fingerprint })
        } else {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| KeyError::Io {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
            let mut seed = [0u8; SEED_LEN];
            OsRng.fill_bytes(&mut seed);
            let inner = DalekKey::from_bytes(&seed);
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .map_err(|e| KeyError::Io {
                    path: path.to_path_buf(),
                    source: e,
                })?;
            f.write_all(&seed).map_err(|e| KeyError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            f.sync_all().map_err(|e| KeyError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            let fingerprint = fingerprint_of(&inner.verifying_key());
            log::log_key_generated(&fingerprint);
            Ok(Self { inner, fingerprint })
        }
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.inner.sign(msg)
    }
}

fn fingerprint_of(vk: &VerifyingKey) -> String {
    let h = blake3::hash(&vk.to_bytes());
    hex::encode(&h.as_bytes()[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn generates_on_first_boot_and_persists() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("device.ed25519");
        let k1 = SigningKey::load_or_generate(&path).unwrap();
        assert!(path.exists());
        let k2 = SigningKey::load_or_generate(&path).unwrap();
        assert_eq!(k1.fingerprint(), k2.fingerprint());
        assert_eq!(k1.verifying_key_bytes(), k2.verifying_key_bytes());
    }

    #[test]
    fn wrong_length_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.ed25519");
        fs::write(&path, b"too short").unwrap();
        let err = SigningKey::load_or_generate(&path).unwrap_err();
        assert!(matches!(err, KeyError::BadLength { .. }));
    }

    #[test]
    fn sign_verify_roundtrip() {
        let dir = TempDir::new().unwrap();
        let k = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let sig = k.sign(b"hello");
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&k.verifying_key_bytes()).unwrap();
        assert!(vk.verify_strict(b"hello", &sig).is_ok());
    }
}
