//! Private datetime parsers shared across the project-scoped /
//! workspace-scoped route modules.
//!
//! These helpers exist because sqlx's `Any` driver cannot decode
//! `TIMESTAMPTZ` columns into `DateTime<Utc>` reliably across the SQLite
//! test backend and Postgres production backend — handlers therefore
//! select the column as TEXT (`to_char(...)` or the native
//! `TIMESTAMPTZ::TEXT` rendering) and parse it back here.
//!
//! Previously this function was duplicated verbatim in
//! `routes/projects_alerts.rs`, `routes/workspace_posture.rs`, and
//! `routes/projects_devices_timeline.rs` — three drift-prone copies.
//! Reviewer follow-up #6 hoists it to one location. Behaviour is
//! intentionally unchanged: pure parse, no side effects, no
//! `AgentumError` dependency, no I/O.

use chrono::{DateTime, Utc};

/// Parse a Postgres `TIMESTAMPTZ::TEXT` rendering or an RFC3339 string
/// into a `DateTime<Utc>`. Returns `None` on malformed input — callers
/// decide how to surface that (treat as "unknown timestamp", fall back
/// to a sentinel, or propagate as an error).
///
/// Accepted shapes:
///   * RFC3339: `2026-06-01T12:00:00Z` / `2026-06-01T12:00:00+00:00`
///   * Postgres native `TIMESTAMPTZ::TEXT`:
///     `2026-06-01 12:00:00+00`, `2026-06-01 12:00:00.123456+00`
pub(crate) fn parse_dt_str(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = DateTime::parse_from_str(s, fmt) {
            return Some(d.with_timezone(&Utc));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dt_str_accepts_rfc3339() {
        let dt = parse_dt_str("2026-06-01T12:00:00Z").expect("rfc3339 parses");
        assert_eq!(dt.timestamp(), 1780315200);
    }

    #[test]
    fn parse_dt_str_accepts_pg_tz_text() {
        let dt = parse_dt_str("2026-06-01 12:00:00.000000+00").expect("pg tz-text parses");
        assert_eq!(dt.timestamp(), 1780315200);
    }

    #[test]
    fn parse_dt_str_returns_none_on_garbage() {
        assert!(parse_dt_str("").is_none());
        assert!(parse_dt_str("not-a-timestamp").is_none());
    }
}
