//! N1: durable device credential.
//!
//! `POST /api/v1/device/enroll` may return `device_api_key` (plaintext,
//! shown once; absent on re-enrol when an active key already exists and on
//! older centrals) plus `device_api_key_expires_at`. The daemon stores it at
//! [`DEFAULT_DEVICE_KEY_PATH`] (0600) and, for every call made AFTER enrol
//! (heartbeat, SSE subscriber, PDP policy pull, the `AGENTUM__API_KEY` handed
//! to shield-proxy), prefers it over the `--api-key` enrol token. The enrol
//! calls themselves keep using `--api-key`.
//!
//! Kept separate from the H3 `enrollment.json` cache because that file is
//! only rewritten on a *fresh launcher* enrollment, whereas the device key
//! must be kept across every start.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default on-disk location, beside `identity.json` / `enrollment.json`.
/// R06: single source of truth lives in the neutral `agentum-core` reader so
/// shield-proxy and the audit shipper read the same file.
pub const DEFAULT_DEVICE_KEY_PATH: &str = agentum_core::device_credential::DEFAULT_DEVICE_KEY_PATH;

/// Persisted durable device credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCredential {
    /// Plaintext device API key. Never logged.
    pub device_api_key: String,
    /// RFC 3339 expiry, when central set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// RFC 3339 time this record was written.
    pub issued_at: String,
}

impl DeviceCredential {
    pub fn default_path() -> PathBuf {
        PathBuf::from(DEFAULT_DEVICE_KEY_PATH)
    }

    /// Build from the `/device/enroll` fields; `None` when central sent no key.
    pub fn from_enroll(
        device_api_key: Option<String>,
        expires_at: Option<String>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<Self> {
        let key = device_api_key.filter(|k| !k.trim().is_empty())?;
        Some(Self {
            device_api_key: key,
            expires_at,
            issued_at: now.to_rfc3339(),
        })
    }

    /// True when `expires_at` is set and in the past (or unparseable).
    /// Missing `expires_at` means "does not expire".
    pub fn is_expired(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match &self.expires_at {
            None => false,
            Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
                .map(|t| t.with_timezone(&chrono::Utc) <= now)
                .unwrap_or(true),
        }
    }

    /// Atomic write with mode 0600.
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
}

/// R07 (issue #7 / WS2) — start asking central to renew this many days before
/// expiry. Matches central's `DEVICE_API_KEY_RENEW_WINDOW_DAYS` (30); central
/// answers `renewed: false` outside its own window, so a skew is harmless.
pub const RENEW_BEFORE_EXPIRY_DAYS: i64 = 30;

impl DeviceCredential {
    /// R07 — true when the key should be renewed now: it expires within
    /// [`RENEW_BEFORE_EXPIRY_DAYS`] (or its expiry is unparseable). A key with
    /// no expiry never needs renewal.
    pub fn needs_renewal(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match &self.expires_at {
            None => false,
            Some(raw) => match chrono::DateTime::parse_from_rfc3339(raw) {
                Ok(t) => {
                    t.with_timezone(&chrono::Utc) - now
                        <= chrono::Duration::days(RENEW_BEFORE_EXPIRY_DAYS)
                }
                Err(_) => true,
            },
        }
    }
}

/// R07 — one renewal check: load the key, ask central to renew it when it is
/// inside the renew window, and atomically persist the replacement. Every
/// endpoint consumer re-reads the file, so the new key takes effect at once;
/// central keeps the old one valid for a 24 h grace window. Errors are logged
/// and retried on the next tick (the current key stays in use).
pub async fn renew_tick(client: &reqwest::Client, gateway: &str, path: &Path) {
    let now = chrono::Utc::now();
    let current = match DeviceCredential::load(path) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "device key renewal: key file unreadable");
            return;
        }
    };
    if current.device_api_key.is_empty() || !current.needs_renewal(now) {
        return;
    }
    match crate::register::renew_device_key(client, gateway, &current.device_api_key, false).await {
        Ok(r) if r.renewed => {
            let Some(next) =
                DeviceCredential::from_enroll(r.device_api_key, r.device_api_key_expires_at, now)
            else {
                tracing::warn!("device key renewal: central reported renewed but sent no key");
                return;
            };
            match next.persist(path) {
                Ok(()) => tracing::info!(
                    expires_at = next.expires_at.as_deref().unwrap_or("never"),
                    previous_key_valid_until = r.previous_key_valid_until.as_deref().unwrap_or("?"),
                    "device API key renewed and persisted (0600)"
                ),
                Err(e) => tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "device key renewed but could NOT be persisted — the previous key stops \
                     working when its grace window ends; fix the disk and restart"
                ),
            }
        }
        Ok(r) => tracing::debug!(
            expires_at = r.device_api_key_expires_at.as_deref().unwrap_or("?"),
            "device key renewal: central says not yet due"
        ),
        Err(e) => tracing::warn!(error = %e, "device key renewal failed (will retry)"),
    }
}

/// R07 — background renewal loop (first check after 60 s, then every 6 h).
pub fn spawn_renewal_loop(gateway: String, path: PathBuf) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = match crate::register::central_client() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "device key renewal disabled: HTTP client build failed");
                return;
            }
        };
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
        loop {
            interval.tick().await;
            renew_tick(&client, &gateway, &path).await;
        }
    })
}

/// Which credential class a post-enrol call authenticates with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialClass {
    /// Durable per-device key returned by `/device/enroll`.
    DeviceKey,
    /// The configured `--api-key` / `AGENTUM_API_KEY` (enrol token or
    /// operator key).
    OperatorApiKey,
}

impl CredentialClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::DeviceKey => "device_api_key",
            Self::OperatorApiKey => "operator_api_key",
        }
    }
}

/// The credential every post-enrol call uses.
#[derive(Debug, Clone)]
pub struct RuntimeCredential {
    pub value: String,
    pub class: CredentialClass,
}

/// Pure precedence: a persisted, non-expired device key wins; otherwise the
/// configured `--api-key`. An expired key is treated as absent so the daemon
/// keeps working on the operator key rather than 401-ing every call.
pub fn resolve_runtime_credential(
    device: Option<&DeviceCredential>,
    api_key: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> RuntimeCredential {
    match device {
        Some(d) if !d.is_expired(now) && !d.device_api_key.is_empty() => RuntimeCredential {
            value: d.device_api_key.clone(),
            class: CredentialClass::DeviceKey,
        },
        _ => RuntimeCredential {
            value: api_key.to_string(),
            class: CredentialClass::OperatorApiKey,
        },
    }
}

/// Merge a freshly returned credential over the persisted one: a new key
/// from central replaces the stored one; no key keeps what is stored.
pub fn merge_device_credential(
    stored: Option<DeviceCredential>,
    fresh: Option<DeviceCredential>,
) -> Option<DeviceCredential> {
    fresh.or(stored)
}

#[cfg(test)]
mod tests {
    /// One-shot loopback server: replies `status` + `body` to the first
    /// request and hands back the request head.
    async fn oneshot(
        status: &'static str,
        body: String,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn r07_renew_tick_persists_the_new_key_with_the_old_one_as_credential() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device_key.json");
        let soon = (chrono::Utc::now() + chrono::Duration::days(3)).to_rfc3339();
        DeviceCredential {
            device_api_key: "agk_old".into(),
            expires_at: Some(soon),
            issued_at: "x".into(),
        }
        .persist(&path)
        .unwrap();
        let (base, rx) = oneshot(
            "200 OK",
            r#"{"renewed":true,"device_api_key":"agk_new","device_api_key_expires_at":"2099-01-01T00:00:00Z","previous_key_valid_until":"2026-11-13T00:00:00Z"}"#.into(),
        )
        .await;
        renew_tick(&reqwest::Client::new(), &base, &path).await;
        let head = rx.await.unwrap().to_lowercase();
        assert!(head.starts_with("post /api/v1/device/key/renew "), "{head}");
        assert!(head.contains("x-api-key: agk_old"), "{head}");
        let now = DeviceCredential::load(&path).unwrap().unwrap();
        assert_eq!(now.device_api_key, "agk_new");
        assert_eq!(now.expires_at.as_deref(), Some("2099-01-01T00:00:00Z"));
    }

    #[tokio::test]
    async fn r07_renew_tick_leaves_a_fresh_key_alone_and_survives_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device_key.json");
        let later = (chrono::Utc::now() + chrono::Duration::days(200)).to_rfc3339();
        let fresh = DeviceCredential {
            device_api_key: "agk_fresh".into(),
            expires_at: Some(later),
            issued_at: "x".into(),
        };
        fresh.persist(&path).unwrap();
        // Not due → no request at all (closed port would error if called).
        renew_tick(&reqwest::Client::new(), "http://127.0.0.1:1", &path).await;
        assert_eq!(DeviceCredential::load(&path).unwrap().unwrap(), fresh);

        // Due, but central refuses → key file untouched.
        let soon = DeviceCredential {
            device_api_key: "agk_due".into(),
            expires_at: Some((chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339()),
            issued_at: "x".into(),
        };
        soon.persist(&path).unwrap();
        let (base, _rx) = oneshot("403 Forbidden", r#"{"error":"rotated"}"#.into()).await;
        renew_tick(&reqwest::Client::new(), &base, &path).await;
        assert_eq!(DeviceCredential::load(&path).unwrap().unwrap(), soon);
    }

    #[test]
    fn r07_needs_renewal_inside_window_only() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-12T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let cred = |exp: Option<&str>| DeviceCredential {
            device_api_key: "k".into(),
            expires_at: exp.map(str::to_string),
            issued_at: "x".into(),
        };
        assert!(!cred(None).needs_renewal(now));
        assert!(!cred(Some("2027-06-01T00:00:00Z")).needs_renewal(now));
        assert!(cred(Some("2026-12-01T00:00:00Z")).needs_renewal(now));
        assert!(cred(Some("2026-01-01T00:00:00Z")).needs_renewal(now));
        assert!(cred(Some("garbage")).needs_renewal(now));
    }

    use super::*;

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }

    fn cred(exp: Option<&str>) -> DeviceCredential {
        DeviceCredential {
            device_api_key: "agk_device".into(),
            expires_at: exp.map(str::to_string),
            issued_at: "2026-09-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn device_key_wins_over_api_key() {
        let r = resolve_runtime_credential(Some(&cred(None)), "enrol-token", now());
        assert_eq!(r.class, CredentialClass::DeviceKey);
        assert_eq!(r.value, "agk_device");
    }

    #[test]
    fn unexpired_device_key_wins() {
        let r = resolve_runtime_credential(
            Some(&cred(Some("2099-01-01T00:00:00Z"))),
            "enrol-token",
            now(),
        );
        assert_eq!(r.class, CredentialClass::DeviceKey);
    }

    #[test]
    fn expired_or_missing_device_key_falls_back_to_api_key() {
        let r = resolve_runtime_credential(
            Some(&cred(Some("2000-01-01T00:00:00Z"))),
            "enrol-token",
            now(),
        );
        assert_eq!(r.class, CredentialClass::OperatorApiKey);
        assert_eq!(r.value, "enrol-token");

        let r = resolve_runtime_credential(None, "enrol-token", now());
        assert_eq!(r.class, CredentialClass::OperatorApiKey);

        let r = resolve_runtime_credential(Some(&cred(Some("garbage"))), "enrol-token", now());
        assert_eq!(r.class, CredentialClass::OperatorApiKey);
    }

    #[test]
    fn from_enroll_ignores_absent_or_blank_key() {
        assert!(DeviceCredential::from_enroll(None, None, now()).is_none());
        assert!(DeviceCredential::from_enroll(Some("  ".into()), None, now()).is_none());
        let c = DeviceCredential::from_enroll(
            Some("agk_x".into()),
            Some("2027-01-01T00:00:00Z".into()),
            now(),
        )
        .expect("some");
        assert_eq!(c.device_api_key, "agk_x");
        assert_eq!(c.expires_at.as_deref(), Some("2027-01-01T00:00:00Z"));
    }

    #[test]
    fn merge_prefers_fresh_and_keeps_stored_when_absent() {
        let stored = cred(None);
        let mut fresh = cred(None);
        fresh.device_api_key = "agk_new".into();
        assert_eq!(
            merge_device_credential(Some(stored.clone()), Some(fresh.clone())),
            Some(fresh)
        );
        assert_eq!(
            merge_device_credential(Some(stored.clone()), None),
            Some(stored)
        );
        assert_eq!(merge_device_credential(None, None), None);
    }

    #[test]
    fn persist_roundtrip_is_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested/device_key.json");
        let c = cred(Some("2027-01-01T00:00:00Z"));
        c.persist(&path).expect("persist");
        let loaded = DeviceCredential::load(&path)
            .expect("load")
            .expect("present");
        assert_eq!(loaded, c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(DeviceCredential::load(&dir.path().join("absent.json"))
            .expect("ok")
            .is_none());
    }

    #[test]
    fn serde_tolerates_missing_expiry() {
        let c: DeviceCredential =
            serde_json::from_str(r#"{"device_api_key":"k","issued_at":"2026-01-01T00:00:00Z"}"#)
                .expect("parse");
        assert!(c.expires_at.is_none());
        assert!(!c.is_expired(now()));
    }
}
