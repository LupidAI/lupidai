//! Per-directory CLI state file (`.lupid-state.json`).
//!
//! Written by `lupid revision push` after a successful push, read by
//! every CLI subcommand that needs an `agent_id` so customers don't
//! have to memorize the server-assigned UUID or set
//! `AGENTUM_AGENT_ID` for every invocation.
//!
//! Discovery walks the cwd chain upward (purely lexically, via
//! `PathBuf::pop()`) — symlink loops are impossible. All fields are
//! `#[serde(default)]` so future additions don't break existing
//! state files.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Canonical filename written into the customer's repo by
/// `lupid revision push`. Hidden by convention; customers may either
/// commit it (single-agent repos) or `.gitignore` it (monorepos).
pub const STATE_FILENAME: &str = ".lupid-state.json";

/// Per-directory CLI state captured after a successful
/// `lupid revision push`. Every field uses `#[serde(default)]` so
/// future additions don't break already-written state files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LupidState {
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    pub last_pushed_revision_id: Option<Uuid>,
    #[serde(default)]
    pub last_pushed_at: Option<DateTime<Utc>>,
}

/// Walk upward from the process cwd looking for `.lupid-state.json`.
///
/// Returns `None` (NOT an error) when:
/// - cwd is unavailable
/// - no state file exists in the chain
/// - the state file exists but is malformed (a warning is logged via
///   `tracing` and the caller falls through to the next resolution
///   tier — see `resolve_agent` in `commands/schema.rs`)
///
/// Walking is purely lexical (`PathBuf::pop()`); symlink loops are
/// impossible.
pub fn load_from_cwd() -> Option<LupidState> {
    let cwd = std::env::current_dir().ok()?;
    load_from_dir(&cwd)
}

/// Same as [`load_from_cwd`] but takes an explicit starting directory.
/// Exposed for tests so they can drive discovery without `chdir`-ing
/// the process (which would race the rest of the test suite).
pub fn load_from_dir(start: &Path) -> Option<LupidState> {
    let mut dir = start.to_path_buf();
    loop {
        let candidate = dir.join(STATE_FILENAME);
        if candidate.exists() {
            match std::fs::read_to_string(&candidate) {
                Ok(s) => match serde_json::from_str::<LupidState>(&s) {
                    Ok(state) => return Some(state),
                    Err(e) => {
                        tracing::warn!(
                            path = %candidate.display(),
                            error = %e,
                            "ignoring malformed .lupid-state.json"
                        );
                        return None;
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        path = %candidate.display(),
                        error = %e,
                        "failed to read .lupid-state.json"
                    );
                    return None;
                }
            }
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Atomically write `state` to `<dir>/.lupid-state.json`.
///
/// Writes to a sibling `.tmp` file first, then renames. The state
/// file is non-critical local UX state (no secrets) so we do NOT
/// `fsync` — last-writer-wins semantics are acceptable per the spec.
/// Concurrent pushes from two processes are safe: both pushes
/// succeed server-side, and the state file ends up reflecting one
/// of the two revisions.
pub fn write_atomic(state: &LupidState, dir: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;

    let final_path = dir.join(STATE_FILENAME);
    let tmp_path = dir.join(format!("{STATE_FILENAME}.tmp"));
    let json = serde_json::to_string_pretty(state).context("serialise LupidState to JSON")?;
    std::fs::write(&tmp_path, json).with_context(|| format!("write {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, &final_path)
        .with_context(|| format!("rename {} -> {}", tmp_path.display(), final_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn round_trip_through_write_and_load() {
        let dir = TempDir::new().unwrap();
        let state = LupidState {
            agent_id: Some(Uuid::new_v4()),
            tenant_id: Some(Uuid::new_v4()),
            last_pushed_revision_id: Some(Uuid::new_v4()),
            last_pushed_at: Some(Utc::now()),
        };
        write_atomic(&state, dir.path()).unwrap();

        let loaded = load_from_dir(dir.path()).unwrap();
        assert_eq!(loaded.agent_id, state.agent_id);
        assert_eq!(loaded.tenant_id, state.tenant_id);
        assert_eq!(
            loaded.last_pushed_revision_id,
            state.last_pushed_revision_id
        );
    }

    #[test]
    fn atomic_write_leaves_no_tmp_file() {
        let dir = TempDir::new().unwrap();
        let state = LupidState::default();
        write_atomic(&state, dir.path()).unwrap();
        let tmp = dir.path().join(format!("{STATE_FILENAME}.tmp"));
        assert!(!tmp.exists(), "tmp file should be renamed away");
        assert!(dir.path().join(STATE_FILENAME).exists());
    }

    #[test]
    fn missing_file_returns_none() {
        let dir = TempDir::new().unwrap();
        assert!(load_from_dir(dir.path()).is_none());
    }

    #[test]
    fn malformed_file_returns_none() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(STATE_FILENAME), "{ not json").unwrap();
        assert!(load_from_dir(dir.path()).is_none());
    }

    #[test]
    fn forward_compat_unknown_fields_ignored() {
        let dir = TempDir::new().unwrap();
        let json = serde_json::json!({
            "agent_id": Uuid::new_v4().to_string(),
            "unknown_future_field": "ignored",
        });
        std::fs::write(
            dir.path().join(STATE_FILENAME),
            serde_json::to_string(&json).unwrap(),
        )
        .unwrap();
        let loaded = load_from_dir(dir.path()).expect("forward-compat parse");
        assert!(loaded.agent_id.is_some());
    }
}
