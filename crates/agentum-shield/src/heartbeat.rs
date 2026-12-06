use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// N29: RFC 3339 time this daemon process started, captured once on first
/// use and sent in every heartbeat as `daemon_started_at`. Central uses it
/// to accept a sequence reset after a daemon restart (a new process must be
/// allowed to start over from `seq = 1` without a `409 stale heartbeat
/// seq`). Call [`pin_daemon_started_at`] early in startup so the value is
/// the real process start rather than the first heartbeat.
static DAEMON_STARTED_AT: OnceLock<String> = OnceLock::new();

/// Capture the process start time now (idempotent). Returns the pinned value.
pub fn pin_daemon_started_at() -> &'static str {
    DAEMON_STARTED_AT.get_or_init(|| chrono::Utc::now().to_rfc3339())
}

/// The pinned start time (captures it on first call if nobody pinned it).
pub fn daemon_started_at() -> &'static str {
    pin_daemon_started_at()
}

/// N29: on-disk record of the last heartbeat `seq` this daemon sent for a
/// session. Belt-and-braces alongside `daemon_started_at`: when the daemon
/// restarts on a *cached* launcher enrollment (same `session_id`, see H3)
/// the loop resumes from `last + 1` instead of `1`, so even a central that
/// does not honour the epoch reset keeps accepting heartbeats.
///
/// Keyed by `session_id`: a fresh enrollment yields a new session whose
/// server-side counter is 0, so a record for another session is ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatSeqRecord {
    pub session_id: String,
    pub last_seq: u32,
    /// RFC 3339 time of the last write.
    pub updated_at: String,
}

/// Default on-disk location, beside `enrollment.json` / `device_key.json`.
pub const DEFAULT_HEARTBEAT_SEQ_PATH: &str = "/var/lib/agentum/.agentum/heartbeat_seq.json";

/// Small 0600 file store for [`HeartbeatSeqRecord`].
#[derive(Debug, Clone)]
pub struct HeartbeatSeqStore {
    path: PathBuf,
}

impl HeartbeatSeqStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> Self {
        Self::new(DEFAULT_HEARTBEAT_SEQ_PATH)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Last seq sent for `session_id`, or 0 when there is no record, the
    /// record belongs to another session, or the file is unreadable (a
    /// corrupt record must never stop heartbeats; central's
    /// `daemon_started_at` epoch reset covers that case).
    pub fn load_last_seq(&self, session_id: &str) -> u32 {
        match fs::read_to_string(&self.path) {
            Ok(raw) => match serde_json::from_str::<HeartbeatSeqRecord>(&raw) {
                Ok(rec) if rec.session_id == session_id => rec.last_seq,
                Ok(rec) => {
                    tracing::debug!(
                        path = %self.path.display(),
                        stored_session = %rec.session_id,
                        "heartbeat seq record is for another session; starting at 0"
                    );
                    0
                }
                Err(e) => {
                    tracing::warn!(
                        path = %self.path.display(),
                        error = %e,
                        "heartbeat seq record unreadable; starting at 0"
                    );
                    0
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %e,
                    "heartbeat seq record unreadable; starting at 0"
                );
                0
            }
        }
    }

    /// Atomic 0600 write of `{session_id, seq}`.
    pub fn save(&self, session_id: &str, seq: u32) -> io::Result<()> {
        let rec = HeartbeatSeqRecord {
            session_id: session_id.to_string(),
            last_seq: seq,
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let payload = serde_json::to_vec(&rec).map_err(io::Error::other)?;
        let tmp = self.path.with_extension("json.tmp");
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
        fs::rename(&tmp, &self.path)
    }
}

impl HeartbeatConfig {
    /// R07 — the key to send now: the live device key from `api_key_file`,
    /// else the configured `api_key`.
    pub fn current_api_key(&self) -> String {
        self.api_key_file
            .as_deref()
            .and_then(agentum_core::device_credential::read_device_api_key)
            .unwrap_or_else(|| self.api_key.clone())
    }
}

pub struct HeartbeatConfig {
    pub gateway: String,
    pub session_id: String,
    pub api_key: String,
    /// R07 (issue #7): the per-device credential file. When it yields a live
    /// key it is used instead of `api_key`, re-read per beat, so a key renewed
    /// by the daemon is picked up without a restart.
    pub api_key_file: Option<std::path::PathBuf>,
    pub interval: Duration,
    pub launcher_pid: u32,
    /// When set, the heartbeat loop notifies this on server policy version changes
    /// to trigger an immediate policy re-sync in the PDP sync loop.
    pub policy_sync_trigger: Option<Arc<tokio::sync::Notify>>,
    /// N29: when set, the loop resumes from the persisted `last_seq + 1`
    /// for this session and persists every seq before sending it. `None`
    /// (one-shot `run` sessions, which always enrol afresh) starts at 1.
    pub seq_store: Option<HeartbeatSeqStore>,
}

#[derive(Debug)]
pub enum HeartbeatDirective {
    Pause,
    Terminate,
    RotateToken,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub seq: u32,
    pub launcher_pid: Option<u32>,
    pub active_request_host: Option<String>,
    pub request_count: Option<i32>,
    pub gateway_latency_ms: Option<i32>,
    pub machine_ip: Option<String>,
    pub tool_policy_version: Option<String>,
    /// N29: RFC 3339 process start time (see [`daemon_started_at`]). Always
    /// sent; central treats a changed value as a legitimate seq reset.
    pub daemon_started_at: Option<String>,
    /// R09 (issue #9): version + build id + platform of the running engine,
    /// in EVERY heartbeat, so central knows what each device runs after an
    /// upgrade (the enrol-time `launcher_version` went stale).
    pub engine_version: Option<String>,
    pub engine_build_id: Option<String>,
    pub engine_platform: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HeartbeatResponse {
    #[allow(dead_code)]
    status: String,
    #[allow(dead_code)]
    server_ts: String,
    directive: String,
    policy_version: Option<String>,
}

/// Build the wire body for one heartbeat. Pure, so the N29 fields are unit
/// testable without a server.
pub fn build_heartbeat_request(
    config: &HeartbeatConfig,
    seq: u32,
    tool_policy_version: Option<&str>,
    started_at: &str,
) -> HeartbeatRequest {
    HeartbeatRequest {
        seq,
        launcher_pid: Some(config.launcher_pid),
        active_request_host: None,
        request_count: None,
        gateway_latency_ms: None,
        machine_ip: None,
        tool_policy_version: tool_policy_version.map(String::from),
        daemon_started_at: Some(started_at.to_string()),
        engine_version: Some(agentum_shield::ENGINE_VERSION.to_string()),
        engine_build_id: Some(agentum_shield::ENGINE_BUILD_ID.to_string()),
        engine_platform: Some(agentum_shield::engine_platform()),
    }
}

pub async fn heartbeat_loop(
    config: HeartbeatConfig,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> Result<HeartbeatDirective> {
    // N12: bounded connect + total timeouts so a half-open path fails the
    // attempt (and trips MAX_FAILURES) instead of hanging the loop.
    let client = crate::register::central_client()?;
    // N29: resume from the persisted seq for this session (0 when none).
    let mut seq: u32 = config
        .seq_store
        .as_ref()
        .map(|s| s.load_last_seq(&config.session_id))
        .unwrap_or(0);
    if seq > 0 {
        tracing::info!(
            session_id = %config.session_id,
            resume_from = seq + 1,
            "heartbeat seq resumed from the persisted record"
        );
    }
    let started_at = daemon_started_at();
    let mut consecutive_failures: u32 = 0;
    const MAX_FAILURES: u32 = 5;
    let mut last_server_policy_version: Option<String> = None;

    let url = format!(
        "{}/api/v1/sessions/{}/heartbeat",
        config.gateway, config.session_id
    );

    loop {
        tokio::select! {
            _ = tokio::time::sleep(config.interval) => {}
            _ = shutdown_rx.recv() => {
                // Child exited — send final heartbeat
                tracing::info!("Child exited — sending final heartbeat");
                send_heartbeat(&client, &url, &config, u32::MAX, last_server_policy_version.as_deref(), started_at).await.ok();
                return Ok(HeartbeatDirective::Terminate);
            }
        }

        seq = seq.saturating_add(1);
        // N29: persist BEFORE sending — if we crash mid-send the next start
        // skips at most one number, which stays strictly monotonic for
        // central. Persisting after could resume on a seq central already
        // recorded.
        if let Some(store) = config.seq_store.as_ref() {
            if let Err(e) = store.save(&config.session_id, seq) {
                tracing::warn!(
                    path = %store.path().display(),
                    error = %e,
                    "could not persist heartbeat seq — a restart may hit a stale-seq 409 \
                     until central honours daemon_started_at"
                );
            }
        }
        match send_heartbeat(
            &client,
            &url,
            &config,
            seq,
            last_server_policy_version.as_deref(),
            started_at,
        )
        .await
        {
            Ok(resp) => {
                consecutive_failures = 0;
                match resp.directive.as_str() {
                    "pause" => {
                        tracing::warn!("Gateway directive: PAUSE");
                        return Ok(HeartbeatDirective::Pause);
                    }
                    "resume" => {
                        tracing::info!("Gateway directive: RESUME");
                        // Continue normal operation
                    }
                    "terminate" => {
                        tracing::warn!("Gateway directive: TERMINATE");
                        return Ok(HeartbeatDirective::Terminate);
                    }
                    "rotate_token" => {
                        tracing::info!("Gateway directive: ROTATE_TOKEN");
                        return Ok(HeartbeatDirective::RotateToken);
                    }
                    _ => {} // "continue" — normal
                }

                // Check for policy version change — trigger immediate PDP re-sync.
                if let Some(ref server_ver) = resp.policy_version {
                    if last_server_policy_version.as_ref() != Some(server_ver) {
                        tracing::info!(
                            old = ?last_server_policy_version,
                            new = %server_ver,
                            "Server policy version changed — triggering re-sync"
                        );
                        last_server_policy_version = Some(server_ver.clone());
                        if let Some(ref trigger) = config.policy_sync_trigger {
                            trigger.notify_one();
                        }
                    }
                }
            }
            Err(e) => {
                consecutive_failures += 1;
                tracing::warn!(
                    attempt = consecutive_failures,
                    max = MAX_FAILURES,
                    error = %e,
                    "Heartbeat failed"
                );
                if consecutive_failures >= MAX_FAILURES {
                    tracing::error!(
                        "Heartbeat failed {MAX_FAILURES} consecutive times — terminating"
                    );
                    return Ok(HeartbeatDirective::Terminate);
                }
            }
        }
    }
}

async fn send_heartbeat(
    client: &reqwest::Client,
    url: &str,
    config: &HeartbeatConfig,
    seq: u32,
    tool_policy_version: Option<&str>,
    started_at: &str,
) -> Result<HeartbeatResponse> {
    let body = build_heartbeat_request(config, seq, tool_policy_version, started_at);

    let resp = client
        .post(url)
        .header("X-Api-Key", config.current_api_key())
        .json(&body)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Heartbeat returned {}: {}", status, body);
    }

    Ok(resp.json().await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn cfg(session: &str, store: Option<HeartbeatSeqStore>, gateway: &str) -> HeartbeatConfig {
        HeartbeatConfig {
            gateway: gateway.to_string(),
            session_id: session.to_string(),
            api_key: "k".into(),
            api_key_file: None,
            interval: Duration::from_millis(10),
            launcher_pid: 4242,
            policy_sync_trigger: None,
            seq_store: store,
        }
    }

    // ── N29: daemon_started_at ──────────────────────────────────────────

    #[test]
    fn daemon_started_at_is_pinned_once_and_is_rfc3339() {
        let a = pin_daemon_started_at();
        let b = daemon_started_at();
        assert_eq!(a, b, "start time must be captured exactly once");
        chrono::DateTime::parse_from_rfc3339(a).expect("rfc3339");
    }

    #[test]
    fn heartbeat_body_carries_seq_and_daemon_started_at() {
        let c = cfg("sess-1", None, "http://127.0.0.1:1");
        let body = build_heartbeat_request(&c, 7, Some("v3"), "2026-10-01T08:00:00+00:00");
        let json = serde_json::to_value(&body).expect("json");
        assert_eq!(json["seq"], 7);
        assert_eq!(json["launcher_pid"], 4242);
        assert_eq!(json["tool_policy_version"], "v3");
        assert_eq!(json["daemon_started_at"], "2026-10-01T08:00:00+00:00");
    }

    // ── N29: seq store ──────────────────────────────────────────────────

    #[test]
    fn seq_store_missing_file_starts_at_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HeartbeatSeqStore::new(dir.path().join("absent/heartbeat_seq.json"));
        assert_eq!(store.load_last_seq("sess-1"), 0);
    }

    #[test]
    fn seq_store_roundtrip_is_0600_and_session_scoped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HeartbeatSeqStore::new(dir.path().join("nested/heartbeat_seq.json"));
        store.save("sess-1", 41).expect("save");
        assert_eq!(store.load_last_seq("sess-1"), 41);
        // A fresh enrollment (new session id) must NOT inherit the counter.
        assert_eq!(store.load_last_seq("sess-2"), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path())
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn seq_store_corrupt_record_starts_at_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HeartbeatSeqStore::new(dir.path().join("heartbeat_seq.json"));
        fs::write(store.path(), b"{not json").expect("write");
        assert_eq!(store.load_last_seq("sess-1"), 0);
    }

    // ── N29: the loop resumes from last+1 and sends daemon_started_at ───

    /// Minimal central stand-in: records every heartbeat body and answers
    /// `terminate` so the loop returns after the first beat.
    async fn spawn_fake_central(
        seen: Arc<Mutex<Vec<HeartbeatRequest>>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::{extract::State, routing::post, Json, Router};
        async fn beat(
            State(seen): State<Arc<Mutex<Vec<HeartbeatRequest>>>>,
            Json(body): Json<HeartbeatRequest>,
        ) -> Json<serde_json::Value> {
            seen.lock().expect("lock").push(body);
            Json(serde_json::json!({
                "status": "ok",
                "server_ts": "2026-10-01T00:00:00Z",
                "directive": "terminate",
                "policy_version": null,
            }))
        }
        let app = Router::new()
            .route("/api/v1/sessions/:session_id/heartbeat", post(beat))
            .with_state(seen);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn loop_resumes_from_persisted_seq_plus_one_and_sends_started_at() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HeartbeatSeqStore::new(dir.path().join("heartbeat_seq.json"));
        store.save("sess-1", 41).expect("seed");

        let seen = Arc::new(Mutex::new(Vec::new()));
        let (gateway, server) = spawn_fake_central(Arc::clone(&seen)).await;
        let (_tx, rx) = tokio::sync::broadcast::channel::<()>(1);

        let directive = heartbeat_loop(cfg("sess-1", Some(store.clone()), &gateway), rx)
            .await
            .expect("loop");
        assert!(matches!(directive, HeartbeatDirective::Terminate));
        server.abort();

        let seen = seen.lock().expect("lock");
        assert_eq!(seen.len(), 1, "terminate must stop after one beat");
        assert_eq!(seen[0].seq, 42, "must resume from last+1, not 1");
        let started = seen[0]
            .daemon_started_at
            .as_deref()
            .expect("daemon_started_at present");
        chrono::DateTime::parse_from_rfc3339(started).expect("rfc3339");
        assert_eq!(started, daemon_started_at());
        // Persisted before send → the record already shows 42.
        assert_eq!(store.load_last_seq("sess-1"), 42);
    }

    #[tokio::test]
    async fn loop_without_store_starts_at_one() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (gateway, server) = spawn_fake_central(Arc::clone(&seen)).await;
        let (_tx, rx) = tokio::sync::broadcast::channel::<()>(1);
        heartbeat_loop(cfg("sess-9", None, &gateway), rx)
            .await
            .expect("loop");
        server.abort();
        let seen = seen.lock().expect("lock");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].seq, 1);
    }
}
