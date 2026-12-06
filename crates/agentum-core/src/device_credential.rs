//! R06 (issue #5 WS1) — read the endpoint's durable per-device credential.
//!
//! The shield daemon persists the device API key returned by
//! `POST /api/v1/device/enroll` at [`DEFAULT_DEVICE_KEY_PATH`] (0600, root):
//!
//! ```json
//! { "device_api_key": "…", "expires_at": "2027-…Z", "issued_at": "…" }
//! ```
//!
//! That key is the endpoint's ONLY credential to central's service plane
//! (`/api/v1/logs`, bundle / manifest pulls), replacing the deployment-wide
//! `AGENTUM_SERVICE_SECRET_HEX`. Every endpoint process that talks to central
//! (daemon, shield-proxy, the audit shipper) reads it through this one parser
//! — re-reading the file on use, so a rotated key is picked up without a
//! restart — instead of receiving it on a command line.
//!
//! Neutral crate: pure std + serde, no endpoint/cloud coupling.

use std::path::Path;

/// Where the shield daemon persists the device credential.
pub const DEFAULT_DEVICE_KEY_PATH: &str = "/var/lib/agentum/.agentum/device_key.json";

/// Env var a supervisor uses to point a child process at the credential file
/// (a path, never the secret itself).
pub const DEVICE_KEY_FILE_ENV: &str = "AGENTUM__DEVICE_KEY_FILE";

#[derive(serde::Deserialize)]
struct OnDisk {
    device_api_key: String,
    #[serde(default)]
    expires_at: Option<String>,
}

/// Parse the credential file body. Returns the key when it is non-empty and
/// not expired at `now` (a missing `expires_at` means "does not expire"; an
/// unparseable one is treated as expired — fail closed).
pub fn parse_device_api_key(raw: &str, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
    let rec: OnDisk = serde_json::from_str(raw).ok()?;
    let key = rec.device_api_key.trim();
    if key.is_empty() {
        return None;
    }
    if let Some(exp) = rec.expires_at.as_deref() {
        let exp = chrono::DateTime::parse_from_rfc3339(exp).ok()?;
        if exp.with_timezone(&chrono::Utc) <= now {
            return None;
        }
    }
    Some(key.to_string())
}

/// Read the live device key from `path`. `None` when the file is absent,
/// unreadable, malformed, empty or expired.
pub fn read_device_api_key(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_device_api_key(&raw, chrono::Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc.with_ymd_and_hms(2026, 11, 12, 0, 0, 0).unwrap()
    }

    #[test]
    fn live_key_parses() {
        let raw =
            r#"{"device_api_key":"agk_x","expires_at":"2027-11-12T00:00:00Z","issued_at":"x"}"#;
        assert_eq!(parse_device_api_key(raw, now()).as_deref(), Some("agk_x"));
        let no_exp = r#"{"device_api_key":"agk_y","issued_at":"x"}"#;
        assert_eq!(
            parse_device_api_key(no_exp, now()).as_deref(),
            Some("agk_y")
        );
    }

    #[test]
    fn expired_empty_or_malformed_is_none() {
        let expired = r#"{"device_api_key":"agk_x","expires_at":"2026-01-01T00:00:00Z"}"#;
        assert_eq!(parse_device_api_key(expired, now()), None);
        let bad_exp = r#"{"device_api_key":"agk_x","expires_at":"soon"}"#;
        assert_eq!(parse_device_api_key(bad_exp, now()), None);
        assert_eq!(
            parse_device_api_key(r#"{"device_api_key":"  "}"#, now()),
            None
        );
        assert_eq!(parse_device_api_key("not json", now()), None);
        assert_eq!(parse_device_api_key("{}", now()), None);
    }

    #[test]
    fn missing_file_is_none() {
        assert_eq!(
            read_device_api_key(Path::new("/nonexistent/r06/device_key.json")),
            None
        );
    }
}
