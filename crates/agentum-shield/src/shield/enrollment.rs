//! H3: survive restarts after the enrollment credential is consumed.
//!
//! The dashboard mints a *single-use* device-enrollment token: central
//! revokes it after the first successful `/device/enroll`. The daemon used
//! to re-run `/launcher/enroll` with that token on every start, got
//! `401 Invalid API key`, exited, and systemd restarted it forever.
//!
//! Fix: after a successful enrollment the daemon persists what central
//! handed back (launcher agent id, session id, session JWT, proxy token +
//! expiry, and the project-bound device agent id) to
//! [`DEFAULT_ENROLLMENT_PATH`] (0600, next to `identity.json`). On restart
//! it still *tries* to enroll (operator / fleet keys stay valid and a fresh
//! session is preferable), but when that fails and persisted state exists
//! it logs loudly and continues with the persisted identity instead of
//! exiting. With no persisted state at all the enroll error stays fatal.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::register::{EnrollError, EnrollmentResponse};

/// Default on-disk location, beside `identity.json`.
pub const DEFAULT_ENROLLMENT_PATH: &str = "/var/lib/agentum/.agentum/enrollment.json";

/// Persisted enrollment credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentCache {
    /// Verbatim `/launcher/enroll` response.
    pub launcher: EnrollmentResponse,
    /// H5: the project-bound device agent id from `/device/enroll`, when
    /// central sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_agent_id: Option<String>,
    /// RFC 3339 time of the enrollment this cache records.
    pub cached_at: String,
}

impl EnrollmentCache {
    pub fn default_path() -> PathBuf {
        PathBuf::from(DEFAULT_ENROLLMENT_PATH)
    }

    /// Atomic write with mode 0600 (it holds a session JWT + proxy token).
    pub fn persist(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let payload = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&payload)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, path)
    }

    /// `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> io::Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// True when the cached proxy token's expiry is in the past (or
    /// unparseable). Informational only — logged so operators know the
    /// cached session may need a fresh enrollment token.
    pub fn proxy_token_expired(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        chrono::DateTime::parse_from_rfc3339(&self.launcher.proxy_token_expires_at)
            .map(|t| t.with_timezone(&chrono::Utc) <= now)
            .unwrap_or(true)
    }
}

/// How the launcher enrollment was satisfied this start.
#[derive(Debug)]
pub enum LauncherEnrollment {
    /// Central accepted the key; fresh session.
    Fresh(EnrollmentResponse),
    /// Enroll failed, reusing the persisted credential.
    Cached {
        cache: Box<EnrollmentCache>,
        error: EnrollError,
    },
    /// Enroll failed, no cached credential, but `identity.json` exists:
    /// run on the persisted device identity only (no launcher session —
    /// heartbeat / MCP autoconfig / launcher-agent policy sync are skipped).
    IdentityOnly { error: EnrollError },
}

impl LauncherEnrollment {
    /// The launcher enrollment response in effect, if any.
    pub fn response(&self) -> Option<&EnrollmentResponse> {
        match self {
            Self::Fresh(r) => Some(r),
            Self::Cached { cache, .. } => Some(&cache.launcher),
            Self::IdentityOnly { .. } => None,
        }
    }
}

/// Pure H3 decision: fresh result → use it; failure + persisted state →
/// degrade instead of exiting; failure + nothing persisted → fatal.
pub fn resolve_launcher_enrollment(
    result: Result<EnrollmentResponse, EnrollError>,
    cache: Option<EnrollmentCache>,
    identity_present: bool,
) -> Result<LauncherEnrollment, EnrollError> {
    match result {
        Ok(r) => Ok(LauncherEnrollment::Fresh(r)),
        Err(error) => match cache {
            Some(cache) => Ok(LauncherEnrollment::Cached {
                cache: Box::new(cache),
                error,
            }),
            None if identity_present => Ok(LauncherEnrollment::IdentityOnly { error }),
            None => Err(error),
        },
    }
}

/// R07 (issue #7 / WS2) — what a start does with the result of
/// `POST /device/session` (the device-key resume):
///
/// * `Ok` → `Some(Fresh)`: a new session; no enrol call is made at all.
/// * 401/403 (key revoked / agent stopped) → `None`: fall back to the
///   enrol-token path, so an operator can re-onboard with a fresh token.
/// * transport / 5xx → `Some(Cached | IdentityOnly)`: central is unreachable,
///   keep running on the persisted session or identity (no enrol attempt, no
///   `ENROLLMENT FAILED`). `None` only without any persisted state.
pub fn resolve_resume(
    result: Result<EnrollmentResponse, EnrollError>,
    cache: Option<EnrollmentCache>,
    identity_present: bool,
) -> Option<LauncherEnrollment> {
    match result {
        Ok(r) => Some(LauncherEnrollment::Fresh(r)),
        Err(e) if e.is_auth_rejection() => None,
        Err(e) => resolve_launcher_enrollment(Err(e), cache, identity_present).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;

    #[test]
    fn r07_resume_fresh_rejected_and_unreachable() {
        assert!(matches!(
            resolve_resume(Ok(resp("dev-agent")), None, true),
            Some(LauncherEnrollment::Fresh(_))
        ));
        let rejected = EnrollError::Rejected {
            status: StatusCode::UNAUTHORIZED,
            body: "revoked".into(),
        };
        assert!(
            resolve_resume(Err(rejected), None, true).is_none(),
            "a revoked device key falls back to the enrol token"
        );
        let down = EnrollError::Timeout(std::time::Duration::from_secs(5));
        assert!(matches!(
            resolve_resume(Err(down), None, true),
            Some(LauncherEnrollment::IdentityOnly { .. })
        ));
        let down = EnrollError::Status {
            status: StatusCode::BAD_GATEWAY,
            body: String::new(),
        };
        assert!(resolve_resume(Err(down), None, false).is_none());
    }

    fn resp(agent: &str) -> EnrollmentResponse {
        EnrollmentResponse {
            agent_id: agent.into(),
            session_id: "sess-1".into(),
            session_jwt: "jwt".into(),
            proxy_token: "ptok".into(),
            proxy_token_expires_at: "2099-01-01T00:00:00Z".into(),
            tenant_id: Some("tenant-1".into()),
        }
    }

    fn rejected() -> EnrollError {
        crate::register::classify_enroll_status(StatusCode::UNAUTHORIZED, "Invalid API key".into())
    }

    fn cache() -> EnrollmentCache {
        EnrollmentCache {
            launcher: resp("agent-a"),
            device_agent_id: Some("agent-b".into()),
            cached_at: "2026-09-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn fresh_enroll_is_used() {
        let got =
            resolve_launcher_enrollment(Ok(resp("agent-a")), Some(cache()), true).expect("ok");
        assert!(matches!(got, LauncherEnrollment::Fresh(_)));
    }

    #[test]
    fn restart_401_with_cache_keeps_running_on_cached_credential() {
        let got = resolve_launcher_enrollment(Err(rejected()), Some(cache()), true)
            .expect("must not exit");
        match got {
            LauncherEnrollment::Cached { cache, error } => {
                assert_eq!(cache.launcher.agent_id, "agent-a");
                assert!(error.is_auth_rejection());
            }
            other => panic!("expected Cached, got {other:?}"),
        }
    }

    #[test]
    fn restart_401_with_identity_only_keeps_running() {
        let got = resolve_launcher_enrollment(Err(rejected()), None, true).expect("must not exit");
        assert!(matches!(got, LauncherEnrollment::IdentityOnly { .. }));
        assert!(got.response().is_none());
    }

    #[test]
    fn first_start_401_without_any_persisted_state_is_fatal() {
        let err = resolve_launcher_enrollment(Err(rejected()), None, false).expect_err("fatal");
        assert!(err.is_auth_rejection());
    }

    #[test]
    fn cache_roundtrip_is_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested/enrollment.json");
        cache().persist(&path).expect("persist");
        let loaded = EnrollmentCache::load(&path)
            .expect("load")
            .expect("present");
        assert_eq!(loaded.launcher.agent_id, "agent-a");
        assert_eq!(loaded.device_agent_id.as_deref(), Some("agent-b"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn load_missing_is_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(EnrollmentCache::load(&dir.path().join("absent.json"))
            .expect("ok")
            .is_none());
    }

    #[test]
    fn proxy_token_expiry_check() {
        let now = chrono::Utc::now();
        assert!(!cache().proxy_token_expired(now));
        let mut c = cache();
        c.launcher.proxy_token_expires_at = "2000-01-01T00:00:00Z".into();
        assert!(c.proxy_token_expired(now));
    }
}
