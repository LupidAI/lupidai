//! Per-device KEK (key-encryption key) management.
//!
//! Linux-first cut. The KEK is a 32-byte AES-256 key wrapping the per-device
//! data-encryption key (DEK) used by the endpoint audit segment cipher.
//! Encryption-at-rest for the KEK itself is handled by `age` with a
//! passphrase from `$AGENTUM_KEK_PASSPHRASE`.
//!
//! TPM 2.0 / Secure Enclave / DPAPI sealing is a follow-up — when
//! that lands, the surface here grows a `seal_with_tpm` constructor without
//! touching call sites; the audit pipeline only sees the unwrapped 32-byte
//! KEK.
//!
//! Lifted from `agentum-shield::key_sealing` so both the shield daemon and
//! the shield-proxy can share the same KEK without `agentum-shield-proxy`
//! taking a heavy crate dep on `agentum-shield`. The original module path
//! survives as a `pub use` shim in `agentum-shield`.
//!
//! ## Threat model (this round)
//!
//! - Adversary has read access to `/var/lib/agentum/keys/kek.age` →
//!   useless without the passphrase.
//! - Adversary has the file *and* the passphrase → game over (TPM/Secure
//!   Enclave binding mitigates this).
//! - Adversary has live memory dump of the daemon → still recovers the KEK
//!   (we keep the unwrapped key in process memory). `zeroize` integration
//!   is deferred.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;
use rand::RngCore;
use thiserror::Error;

const KEK_FILENAME: &str = "kek.age";
const PASSPHRASE_ENV: &str = "AGENTUM_KEK_PASSPHRASE";
const KEK_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum KekError {
    #[error("AGENTUM_KEK_PASSPHRASE is not set; refusing to start the encrypted audit pipeline")]
    PassphraseMissing,
    #[error("AGENTUM_KEK_PASSPHRASE is empty; refusing to start the encrypted audit pipeline")]
    PassphraseEmpty,
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("age encryption failed: {0}")]
    AgeEncrypt(String),
    #[error("age decryption failed: {0}")]
    AgeDecrypt(String),
    #[error("kek length mismatch: expected {KEK_LEN} bytes after unseal, got {0}")]
    KekLength(usize),
}

/// Read the passphrase from `AGENTUM_KEK_PASSPHRASE`. The variable is
/// **required**: the encrypted audit pipeline refuses to start without it.
pub fn passphrase_from_env() -> Result<String, KekError> {
    match std::env::var(PASSPHRASE_ENV) {
        Ok(s) if s.is_empty() => Err(KekError::PassphraseEmpty),
        Ok(s) => Ok(s),
        Err(_) => Err(KekError::PassphraseMissing),
    }
}

/// Bootstrap a per-device KEK at `keys_dir/kek.age`:
/// - if the file exists, age-decrypt + return the wrapped 32 bytes;
/// - otherwise generate 32 random bytes, age-encrypt with `passphrase`,
///   write atomically (tempfile + rename) at mode 0600, and return the
///   bytes. Subsequent boots take the first branch.
pub fn load_or_create(keys_dir: &Path, passphrase: &str) -> Result<[u8; KEK_LEN], KekError> {
    if passphrase.is_empty() {
        return Err(KekError::PassphraseEmpty);
    }
    fs::create_dir_all(keys_dir).map_err(|e| KekError::Io {
        path: keys_dir.to_path_buf(),
        source: e,
    })?;
    let path = keys_dir.join(KEK_FILENAME);
    if path.exists() {
        return unseal_at(&path, passphrase);
    }
    let mut kek = [0u8; KEK_LEN];
    rand::rngs::OsRng.fill_bytes(&mut kek);
    let sealed = seal_kek(&kek, passphrase)?;
    write_atomic_0600(&path, &sealed)?;
    tracing::warn!(
        path = %path.display(),
        "R07A: per-device KEK generated and sealed with $AGENTUM_KEK_PASSPHRASE; \
         escrow this passphrase in your secret manager — losing it bricks all \
         on-device audit segments encrypted by this daemon"
    );
    Ok(kek)
}

/// Unseal an existing KEK from `keys_dir/kek.age`.
pub fn unseal(keys_dir: &Path, passphrase: &str) -> Result<[u8; KEK_LEN], KekError> {
    if passphrase.is_empty() {
        return Err(KekError::PassphraseEmpty);
    }
    let path = keys_dir.join(KEK_FILENAME);
    unseal_at(&path, passphrase)
}

fn seal_kek(kek: &[u8; KEK_LEN], passphrase: &str) -> Result<Vec<u8>, KekError> {
    let encryptor = age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    let mut out = Vec::with_capacity(kek.len() + 256);
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| KekError::AgeEncrypt(e.to_string()))?;
    writer
        .write_all(kek)
        .map_err(|e| KekError::AgeEncrypt(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| KekError::AgeEncrypt(e.to_string()))?;
    Ok(out)
}

fn unseal_at(path: &Path, passphrase: &str) -> Result<[u8; KEK_LEN], KekError> {
    let blob = fs::read(path).map_err(|e| KekError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let decryptor =
        match age::Decryptor::new(&blob[..]).map_err(|e| KekError::AgeDecrypt(e.to_string()))? {
            age::Decryptor::Passphrase(d) => d,
            age::Decryptor::Recipients(_) => {
                return Err(KekError::AgeDecrypt(
                    "kek.age was sealed for x25519 recipients, not a passphrase".into(),
                ));
            }
        };
    let mut reader = decryptor
        .decrypt(&SecretString::from(passphrase.to_owned()), None)
        .map_err(|e| KekError::AgeDecrypt(e.to_string()))?;
    let mut out = Vec::with_capacity(KEK_LEN);
    reader
        .read_to_end(&mut out)
        .map_err(|e| KekError::AgeDecrypt(e.to_string()))?;
    if out.len() != KEK_LEN {
        return Err(KekError::KekLength(out.len()));
    }
    let mut k = [0u8; KEK_LEN];
    k.copy_from_slice(&out);
    Ok(k)
}

/// Write `bytes` to `path` atomically (tempfile + rename), with mode 0600 on
/// Unix. The tempfile lives in the same directory so the rename is atomic on
/// the same filesystem.
fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), KekError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = path.with_extension("age.tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| KekError::Io {
            path: tmp.clone(),
            source: e,
        })?;
        f.write_all(bytes).map_err(|e| KekError::Io {
            path: tmp.clone(),
            source: e,
        })?;
        f.sync_all().map_err(|e| KekError::Io {
            path: tmp.clone(),
            source: e,
        })?;
    }
    fs::rename(&tmp, path).map_err(|e| KekError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    // Best-effort: also fsync the directory so the rename hits disk.
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const TEST_PASS: &str = "correct horse battery staple";

    #[test]
    fn generates_kek_on_first_boot() {
        let dir = TempDir::new().unwrap();
        let kek = load_or_create(dir.path(), TEST_PASS).unwrap();
        let path = dir.path().join(KEK_FILENAME);
        assert!(path.exists(), "kek.age should materialize on first boot");

        // Mode 0600 on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Second call (or explicit unseal) recovers the same bytes.
        let again = load_or_create(dir.path(), TEST_PASS).unwrap();
        assert_eq!(kek, again);
        let unsealed = unseal(dir.path(), TEST_PASS).unwrap();
        assert_eq!(kek, unsealed);
    }

    #[test]
    fn missing_passphrase_aborts() {
        // SAFETY: the test runs single-threaded under cargo test by default,
        // and we restore the env on exit. We're not relying on parallel-test
        // isolation of $AGENTUM_KEK_PASSPHRASE.
        let prev = std::env::var(PASSPHRASE_ENV).ok();
        // SAFETY: see comment above. Test-only env mutation.
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV);
        }
        let r = passphrase_from_env();
        // SAFETY: see comment above. Test-only env mutation.
        unsafe {
            if let Some(v) = prev {
                std::env::set_var(PASSPHRASE_ENV, v);
            }
        }
        assert!(matches!(r, Err(KekError::PassphraseMissing)));
    }

    #[test]
    fn empty_passphrase_aborts() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(
            load_or_create(dir.path(), ""),
            Err(KekError::PassphraseEmpty)
        ));
    }

    #[test]
    fn wrong_passphrase_fails_to_unseal() {
        let dir = TempDir::new().unwrap();
        let kek = load_or_create(dir.path(), TEST_PASS).unwrap();
        assert_eq!(kek.len(), KEK_LEN);
        let r = unseal(dir.path(), "wrong passphrase");
        assert!(matches!(r, Err(KekError::AgeDecrypt(_))));
    }
}
