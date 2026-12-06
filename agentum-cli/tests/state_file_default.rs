//! PRE-S2-08a — `.lupid-state.json` discovery + atomic write contract.
//!
//! Verifies the third tier of agent-id resolution: walking the
//! current-directory chain upward for a CLI state file. Discovery is
//! driven through the explicit `load_from_dir` entrypoint so the
//! tests do NOT mutate the process cwd (which would race with every
//! other test in this crate).
//!
//! The bin-only `agentum-cli` crate has no library target; pull
//! `state.rs` in via `#[path]` like the existing
//! `schema_commands.rs` integration test does.

#[allow(dead_code)]
#[path = "../src/state.rs"]
mod state;

use std::fs;

use chrono::Utc;
use tempfile::TempDir;
use uuid::Uuid;

use state::{load_from_dir, write_atomic, LupidState, STATE_FILENAME};

#[test]
fn load_finds_state_in_cwd() {
    let dir = TempDir::new().unwrap();
    let agent_id = Uuid::new_v4();
    write_atomic(
        &LupidState {
            agent_id: Some(agent_id),
            tenant_id: Some(Uuid::new_v4()),
            last_pushed_revision_id: None,
            last_pushed_at: Some(Utc::now()),
        },
        dir.path(),
    )
    .unwrap();

    let loaded = load_from_dir(dir.path()).expect("state file present in cwd");
    assert_eq!(loaded.agent_id, Some(agent_id));
}

#[test]
fn load_walks_up_five_levels() {
    let root = TempDir::new().unwrap();
    let nested = root.path().join("a/b/c/d/e");
    fs::create_dir_all(&nested).unwrap();

    let agent_id = Uuid::new_v4();
    write_atomic(
        &LupidState {
            agent_id: Some(agent_id),
            ..LupidState::default()
        },
        root.path(),
    )
    .unwrap();

    let loaded = load_from_dir(&nested).expect("walk should find state file five levels up");
    assert_eq!(loaded.agent_id, Some(agent_id));
}

#[test]
fn returns_none_when_no_state_file_in_chain() {
    // We start from a fresh tempdir whose path has no `.lupid-state.json`
    // anywhere on its purely-lexical pop chain (`/tmp/xxxx`, `/tmp`, `/`).
    let dir = TempDir::new().unwrap();
    assert!(load_from_dir(dir.path()).is_none());
}

#[test]
fn malformed_json_returns_none_not_error() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join(STATE_FILENAME), "{ not valid json").unwrap();

    // load_from_dir must NOT panic / propagate. It returns None so
    // the caller falls through to the error path with a helpful
    // message.
    assert!(load_from_dir(dir.path()).is_none());
}

#[test]
fn atomic_write_leaves_no_tmp_residue() {
    let dir = TempDir::new().unwrap();
    write_atomic(&LupidState::default(), dir.path()).unwrap();
    let tmp = dir.path().join(format!("{STATE_FILENAME}.tmp"));
    assert!(!tmp.exists(), "tmp sidecar must be renamed away");
    assert!(dir.path().join(STATE_FILENAME).exists());
}

#[test]
fn atomic_write_overwrites_existing() {
    let dir = TempDir::new().unwrap();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();

    write_atomic(
        &LupidState {
            agent_id: Some(first),
            ..LupidState::default()
        },
        dir.path(),
    )
    .unwrap();
    write_atomic(
        &LupidState {
            agent_id: Some(second),
            ..LupidState::default()
        },
        dir.path(),
    )
    .unwrap();

    let loaded = load_from_dir(dir.path()).unwrap();
    assert_eq!(loaded.agent_id, Some(second));
}

#[test]
fn forward_compat_missing_fields_default() {
    // A state file written by an older CLI (only `agent_id`) must
    // still parse cleanly through `#[serde(default)]`.
    let dir = TempDir::new().unwrap();
    let agent_id = Uuid::new_v4();
    let body = serde_json::json!({ "agent_id": agent_id.to_string() });
    fs::write(
        dir.path().join(STATE_FILENAME),
        serde_json::to_string(&body).unwrap(),
    )
    .unwrap();

    let loaded = load_from_dir(dir.path()).expect("legacy-shape state file");
    assert_eq!(loaded.agent_id, Some(agent_id));
    assert!(loaded.tenant_id.is_none());
    assert!(loaded.last_pushed_revision_id.is_none());
    assert!(loaded.last_pushed_at.is_none());
}
