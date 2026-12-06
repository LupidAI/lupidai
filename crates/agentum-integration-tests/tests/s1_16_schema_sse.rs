//! S1-16 — HTTP-level tests for the schema-install SSE plane.
//!
//! Covers the new `GET /api/v1/tenants/:tid/schema/stream` endpoint and
//! the broadcast emit at the install commit site. The harness mirrors
//! `s1_08_schema_http.rs`:
//!
//!   - Real Postgres pool via `TEST_DATABASE_URL` (isolated per-test
//!     schema)
//!   - Real ClickHouse for `apply_tenant_schema`
//!   - Real ScyllaDB for the agent registry boot
//!
//! Three cases, all `#[ignore]`-gated to keep the default `cargo test`
//! green on machines without the data tier reachable:
//!
//!   - **happy path**: open a stream, install a schema in a separate
//!     task, observe a `schema_installed` event within 2 s.
//!   - **auth fail**: tenant-A token cannot subscribe to tenant-B's
//!     stream → 403.
//!   - **tenant isolation**: subscriber for tenant A; install schema
//!     for tenant B; no event arrives on A's stream within 500 ms.
//!
//! Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum_test \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests --test s1_16_schema_sse -- --ignored
//! ```

use std::sync::Arc;
use std::time::Duration;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use futures::stream::StreamExt;

// ─── Helpers (copy-pasted verbatim from s1_08_schema_http.rs) ─────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

const TENANT_A: &str = "11111111-1111-1111-1111-111111111111";
const TENANT_B: &str = "22222222-2222-2222-2222-222222222222";

// PRE-S2-08 — per-agent URL surface. Each tenant needs at least one
// registered agent row in `agents` so `agent_resolver.resolve(AGENT_X)`
// returns `(tenant_id = TENANT_X)`. Test harness fixtures must seed
// those rows before running the SSE tests against the new endpoint.
const AGENT_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const AGENT_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

fn make_tenant_header(email: &str, role: &str, tenant_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{tenant_id}|{window}");
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap();
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(AppState::from_config(&cfg, pool).await.unwrap())
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

fn minimal_install_body() -> serde_json::Value {
    serde_json::json!({
        "definition": {
            "version": 1,
            "dimensions": [
                {
                    "name": "a",
                    "source": { "kind": "context", "path": "a" },
                    "clickhouse": {
                        "column": "dim_a",
                        "codec": "String",
                        "materialized": true,
                    },
                },
            ],
        },
    })
}

// ─── Inline SSE parser ────────────────────────────────────────────────────────
//
// Per the spec, this is the first HTTP-layer SSE integration test in the
// codebase; we don't pull in `eventsource-client` for one ~30 LOC parser.
// SSE frames are `\n\n`-separated; each frame has `event:` / `data:` /
// `retry:` lines (and `:`-prefixed comments which we just skip).

#[derive(Debug, Default, Clone)]
struct SseEvent {
    event: Option<String>,
    data: String,
}

/// Parse a raw chunk-aligned SSE buffer into `(events, leftover_partial)`.
/// `leftover_partial` is everything after the last complete `\n\n` frame
/// — keep it across reads and concatenate the next chunk onto it.
fn parse_sse(buf: &str) -> (Vec<SseEvent>, String) {
    let mut frames: Vec<&str> = buf.split("\n\n").collect();
    let leftover = frames.pop().unwrap_or("").to_string();
    let mut out = Vec::new();
    for frame in frames {
        if frame.trim().is_empty() {
            continue;
        }
        let mut ev = SseEvent::default();
        for line in frame.split('\n') {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("event:") {
                ev.event = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("data:") {
                if !ev.data.is_empty() {
                    ev.data.push('\n');
                }
                ev.data.push_str(rest.trim());
            }
        }
        if ev.event.is_some() || !ev.data.is_empty() {
            out.push(ev);
        }
    }
    (out, leftover)
}

/// Read from a streaming response until we observe an event matching
/// `event_name`, or `deadline` elapses. Returns `Some(SseEvent)` on a
/// hit, `None` on timeout.
async fn read_until_event(
    resp: reqwest::Response,
    event_name: &str,
    deadline: Duration,
) -> Option<SseEvent> {
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let timeout = tokio::time::sleep(deadline);
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => return None,
            chunk = stream.next() => {
                let Some(Ok(bytes)) = chunk else { return None; };
                let Ok(s) = std::str::from_utf8(&bytes) else { continue; };
                buf.push_str(s);
                let (events, leftover) = parse_sse(&buf);
                buf = leftover;
                for ev in events {
                    if ev.event.as_deref() == Some(event_name) {
                        return Some(ev);
                    }
                }
            }
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Happy path — open a subscription, install in a separate task, see the
/// `schema_installed` event arrive within 2 s. Locks the end-to-end
/// distribution loop (Spec §Goal).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn schema_stream_happy_path() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let tenant_a_header = make_tenant_header("admin-a@example", "admin", TENANT_A);

    // Open the stream FIRST so the subscriber is live before the install.
    let stream_resp = http
        .get(format!("{base}/api/v1/agents/{AGENT_A}/schema/stream"))
        .header("X-Agentum-Operator", &tenant_a_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("stream request sends");
    assert_eq!(stream_resp.status(), 200, "stream must open with 200");
    assert_eq!(
        stream_resp
            .headers()
            .get("X-Accel-Buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no"),
        "stream must set X-Accel-Buffering: no — proxies must not buffer",
    );

    // Fire the install in a separate task with a small delay so the
    // subscriber has a moment to actually attach to the broadcast
    // channel (the SSE stream future has to be polled at least once).
    let install_http = http.clone();
    let install_header = tenant_a_header.clone();
    let install_base = base.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let resp = install_http
            .post(format!("{install_base}/api/v1/agents/{AGENT_A}/schema"))
            .header("X-Agentum-Operator", &install_header)
            .json(&minimal_install_body())
            .send()
            .await
            .expect("install sends");
        assert!(
            resp.status().is_success(),
            "install must succeed: {}",
            resp.status()
        );
    });

    let ev = read_until_event(stream_resp, "schema_installed", Duration::from_secs(2)).await;
    let ev = ev.expect("schema_installed event must arrive within 2s");

    let payload: serde_json::Value = serde_json::from_str(&ev.data).expect("event data is JSON");
    assert_eq!(
        payload.get("tenant_id").and_then(|v| v.as_str()),
        Some(TENANT_A),
        "event must carry the correct tenant_id: {payload}"
    );
    assert_eq!(
        payload.get("version").and_then(|v| v.as_i64()),
        Some(1),
        "first install bumps version to 1"
    );
    let added = payload
        .get("added_columns")
        .and_then(|v| v.as_array())
        .expect("added_columns is an array");
    let added_strs: Vec<&str> = added.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        added_strs.contains(&"dim_a"),
        "added_columns must include dim_a: {added_strs:?}"
    );
}

/// Auth fail — a tenant-A operator subscribing to tenant-B's stream is
/// rejected by `enforce_tenant_scope` → 403.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn schema_stream_cross_tenant_rejected() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let tenant_a_header = make_tenant_header("admin-a@example", "admin", TENANT_A);

    let resp = http
        .get(format!("{base}/api/v1/agents/{AGENT_B}/schema/stream"))
        .header("X-Agentum-Operator", &tenant_a_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("stream request sends");

    assert_eq!(
        resp.status(),
        403,
        "tenant-A must not be allowed to subscribe to tenant-B's stream"
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(
        body.get("code").and_then(|v| v.as_str()),
        Some("permission_denied"),
    );
}

/// Tenant isolation — a tenant-A subscriber must not observe a tenant-B
/// install. Locks the per-tenant filter in `schema_stream` so the shared
/// broadcast channel never leaks cross-tenant payloads.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn schema_stream_does_not_leak_across_tenants() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let tenant_a_header = make_tenant_header("admin-a@example", "admin", TENANT_A);
    let tenant_b_header = make_tenant_header("admin-b@example", "admin", TENANT_B);

    // Subscribe as tenant-A.
    let stream_resp = http
        .get(format!("{base}/api/v1/agents/{AGENT_A}/schema/stream"))
        .header("X-Agentum-Operator", &tenant_a_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("stream request sends");
    assert_eq!(stream_resp.status(), 200);

    // Install for tenant-B in a separate task.
    let install_http = http.clone();
    let install_header = tenant_b_header.clone();
    let install_base = base.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = install_http
            .post(format!("{install_base}/api/v1/agents/{AGENT_B}/schema"))
            .header("X-Agentum-Operator", &install_header)
            .json(&minimal_install_body())
            .send()
            .await;
    });

    // tenant-A's stream must NOT see a `schema_installed` event within
    // 500 ms. (Keep-alive comment frames `:keep-alive` are ignored by
    // the parser; the `retry:` frame carries no `event:` name so it's
    // skipped too.)
    let ev = read_until_event(stream_resp, "schema_installed", Duration::from_millis(500)).await;
    assert!(
        ev.is_none(),
        "tenant-A must NOT receive tenant-B's schema_installed event: got {ev:?}",
    );
}
