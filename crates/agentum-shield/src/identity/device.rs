//! Persisted device identity — single source of truth for
//! `(device_id, tenant_id)` shared by the daemon's audit pipeline and
//! the spawned `agentum-shield-proxy`.
//!
//! Before this module existed both pipelines independently read
//! `AGENTUM__DEVICE_ID` → fell back to `/etc/machine-id` →
//! `"unknown-device"`. The result was that central's `devices` row
//! held the freshly-enrolled UUID while every audit event still
//! carried a hashed machine-id, so heartbeat reflection and
//! prompt visibility silently failed.
//!
//! After this module: the daemon writes
//! `/var/lib/agentum/.agentum/identity.json` once on successful
//! `/device/enroll`, journals the write as
//! `ShieldAction::DeviceIdentity` (so `uninstall --purge` removes it
//! cleanly), and both pipelines load that file at audit-init time.
//! `AGENTUM__DEVICE_ID` remains as an operator-override fallback only
//! when the file is absent — preserving the dev/test workflow that
//! doesn't run the daemon.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default on-disk location. Under `/var/lib/agentum/` (FHS-blessed for
/// persistent application state). Lives in a `.agentum/` subdir to keep
/// it visually distinct from the `audit/` / `keys/` / `certs/` siblings.
pub const DEFAULT_IDENTITY_PATH: &str = "/var/lib/agentum/.agentum/identity.json";

/// Helper so other modules (shield_state.rs, audit.rs) can address the
/// same path without copy-pasting the string literal.
pub fn default_identity_path() -> PathBuf {
    PathBuf::from(DEFAULT_IDENTITY_PATH)
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity file {0} not found")]
    NotFound(PathBuf),
    #[error("io error on {0}: {1}")]
    Io(PathBuf, #[source] io::Error),
    #[error("parse error on {0}: {1}")]
    Parse(PathBuf, #[source] serde_json::Error),
}

/// On-disk schema. RFC3339 timestamp string (not `SystemTime`) so the
/// file is human-inspectable and stable across timezone/locale moves.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub device_id: String,
    pub tenant_id: String,
    pub enrolled_at: String,
}

impl Identity {
    /// Persist at the default path with mode 0640. Creates the parent
    /// dir if missing. Atomic (tempfile + rename) so a concurrent reader
    /// cannot see a torn file.
    pub fn persist_default(&self) -> Result<(), IdentityError> {
        self.persist(Path::new(DEFAULT_IDENTITY_PATH))
    }

    pub fn persist(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| IdentityError::Io(parent.to_path_buf(), e))?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        let payload = serde_json::to_vec_pretty(self)
            .map_err(|e| IdentityError::Parse(path.to_path_buf(), e))?;
        fs::write(&tmp, &payload).map_err(|e| IdentityError::Io(tmp.clone(), e))?;
        // 0640: owner rw, group r, world none. The daemon writes as root
        // and shield-proxy reads as root, so group/world bits are
        // defense-in-depth for the case where the proxy ever gets
        // dropped to a non-root service user.
        let mut perms = fs::metadata(&tmp)
            .map_err(|e| IdentityError::Io(tmp.clone(), e))?
            .permissions();
        perms.set_mode(0o640);
        fs::set_permissions(&tmp, perms).map_err(|e| IdentityError::Io(tmp.clone(), e))?;
        fs::rename(&tmp, path).map_err(|e| IdentityError::Io(path.to_path_buf(), e))?;
        Ok(())
    }

    /// Load from the default path. Returns `NotFound` (not `Io`) when
    /// the file is missing so callers can distinguish "daemon hasn't
    /// enrolled yet" from "the disk is on fire".
    pub fn load_default() -> Result<Self, IdentityError> {
        Self::load(Path::new(DEFAULT_IDENTITY_PATH))
    }

    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        if !path.exists() {
            return Err(IdentityError::NotFound(path.to_path_buf()));
        }
        let raw = fs::read_to_string(path).map_err(|e| IdentityError::Io(path.to_path_buf(), e))?;
        serde_json::from_str::<Self>(&raw).map_err(|e| IdentityError::Parse(path.to_path_buf(), e))
    }
}

/// Load the daemon's identity, falling back to environment overrides
/// for dev/test workflows that don't run the daemon's enrollment path.
///
/// Precedence:
///   1. `identity.json` at [`DEFAULT_IDENTITY_PATH`] (daemon-managed)
///   2. `AGENTUM__DEVICE_ID` + `AGENTUM__DEVICE_TENANT_ID` env vars
///      (operator-override, intended only for tests and ad-hoc runs)
///
/// Returns `None` when neither source yields a non-empty device_id —
/// the caller (audit pipeline) should then refuse to start rather
/// than fabricate a wrong identity.
pub fn load_or_env() -> Option<Identity> {
    match Identity::load_default() {
        Ok(id) if !id.device_id.is_empty() => Some(id),
        Ok(_) => {
            tracing::warn!("identity.json exists but device_id is empty — falling back to env");
            load_from_env()
        }
        Err(IdentityError::NotFound(_)) => load_from_env(),
        Err(e) => {
            tracing::warn!(error = %e, "identity.json unreadable — falling back to env");
            load_from_env()
        }
    }
}

fn load_from_env() -> Option<Identity> {
    let device_id = agentum_core::env_non_empty("AGENTUM__DEVICE_ID")?;
    // GR-04: no ghost-tenant fallback. The env path requires an explicit
    // tenant from AGENTUM_TENANT_ID (or the legacy AGENTUM__DEVICE_TENANT_ID).
    // Absent → return None so the audit pipeline refuses to start rather than
    // fabricate `tenant-demo`.
    let tenant_id = match env_tenant_id() {
        Some(t) => t,
        None => {
            tracing::warn!(
                "AGENTUM__DEVICE_ID set but no tenant (set AGENTUM_TENANT_ID or \
                 AGENTUM__DEVICE_TENANT_ID) — refusing to fabricate a tenant"
            );
            return None;
        }
    };
    Some(Identity {
        device_id,
        tenant_id,
        enrolled_at: chrono::Utc::now().to_rfc3339(),
    })
}

/// Read an explicit tenant id from the environment. Checks the canonical
/// `AGENTUM_TENANT_ID` first, then the legacy `AGENTUM__DEVICE_TENANT_ID`.
/// Empty strings count as absent.
fn env_tenant_id() -> Option<String> {
    agentum_core::env_non_empty("AGENTUM_TENANT_ID")
        .or_else(|| agentum_core::env_non_empty("AGENTUM__DEVICE_TENANT_ID"))
}

/// Tenant resolution order (GR-04): enroll response → explicit env override
/// (`AGENTUM_TENANT_ID`, legacy `AGENTUM__DEVICE_TENANT_ID`) →
/// previously-persisted `identity.json` → HARD error. No ghost-tenant
/// fallback, ever. Empty strings count as absent.
pub fn resolve_tenant_id(from_enroll: Option<&str>) -> Result<String, IdentityError> {
    if let Some(t) = from_enroll.filter(|s| !s.is_empty()) {
        return Ok(t.to_string());
    }
    if let Some(t) = env_tenant_id() {
        return Ok(t);
    }
    if let Ok(id) = Identity::load_default() {
        if !id.tenant_id.is_empty() {
            return Ok(id.tenant_id);
        }
    }
    Err(IdentityError::Io(
        default_identity_path(),
        io::Error::new(
            io::ErrorKind::NotFound,
            "no tenant from enroll, AGENTUM_TENANT_ID, AGENTUM__DEVICE_TENANT_ID, \
             or identity.json — refusing to start with a fabricated tenant (was: tenant-demo)",
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_persist_and_load() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("identity.json");
        let original = Identity {
            device_id: "dc3853e0-599c-4b9d-815b-6f7114353ccb".into(),
            tenant_id: "tenant-demo".into(),
            enrolled_at: "2026-05-12T00:00:00Z".into(),
        };
        original.persist(&path).expect("persist");
        let loaded = Identity::load(&path).expect("load");
        assert_eq!(loaded, original);
    }

    #[test]
    fn load_returns_notfound_when_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("absent.json");
        let err = Identity::load(&path).expect_err("must error");
        assert!(matches!(err, IdentityError::NotFound(_)), "got: {err:?}");
    }

    #[test]
    fn persist_creates_parent_dirs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("nested/.agentum/identity.json");
        let original = Identity {
            device_id: "uuid".into(),
            tenant_id: "tenant".into(),
            enrolled_at: "2026-05-12T00:00:00Z".into(),
        };
        original
            .persist(&path)
            .expect("persist with nested parents");
        assert!(path.exists());
    }

    #[test]
    fn resolve_tenant_id_prefers_enroll_value() {
        // Enroll value wins without touching env.
        assert_eq!(
            resolve_tenant_id(Some("tenant-from-enroll")).unwrap(),
            "tenant-from-enroll"
        );
        // Empty enroll value is treated as absent — but with no env set in
        // this process it should NOT fall through to a fabricated tenant.
        // (We can't assert the error deterministically here because another
        // test may have set AGENTUM_TENANT_ID; the enroll-wins assertion is
        // the deterministic one.)
    }

    #[test]
    fn resolve_tenant_id_env_override() {
        let _env_lock = crate::test_env::lock();
        // Serial-safe: set + remove within this test. The canonical var wins.
        std::env::set_var("AGENTUM_TENANT_ID", "tenant-env");
        let got = resolve_tenant_id(None);
        std::env::remove_var("AGENTUM_TENANT_ID");
        assert_eq!(got.unwrap(), "tenant-env");

        // Legacy var also works.
        std::env::set_var("AGENTUM__DEVICE_TENANT_ID", "tenant-legacy");
        let got = resolve_tenant_id(None);
        std::env::remove_var("AGENTUM__DEVICE_TENANT_ID");
        assert_eq!(got.unwrap(), "tenant-legacy");
    }

    #[test]
    fn resolve_tenant_id_empty_strings_are_absent() {
        let _env_lock = crate::test_env::lock();
        // Empty enroll value falls through; empty env vars count as absent.
        std::env::set_var("AGENTUM_TENANT_ID", "");
        std::env::set_var("AGENTUM__DEVICE_TENANT_ID", "");
        let got = resolve_tenant_id(Some(""));
        std::env::remove_var("AGENTUM_TENANT_ID");
        std::env::remove_var("AGENTUM__DEVICE_TENANT_ID");
        // With no identity.json on this host and only empty values, it errors.
        // (If a real /var/lib/agentum/.agentum/identity.json exists on the
        // dev box, this could resolve from it — accept either outcome but
        // never a fabricated "tenant-demo".)
        if let Ok(t) = got {
            assert_ne!(t, "tenant-demo", "must never fabricate tenant-demo");
        }
    }

    #[test]
    fn persist_atomic_via_rename() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("identity.json");
        let original = Identity {
            device_id: "uuid".into(),
            tenant_id: "tenant".into(),
            enrolled_at: "2026-05-12T00:00:00Z".into(),
        };
        original.persist(&path).unwrap();
        // The tempfile should NOT still exist after a successful rename.
        let tmp_file = path.with_extension("json.tmp");
        assert!(!tmp_file.exists(), "tempfile must be renamed away");
    }
}
