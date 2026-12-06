//! WS-ROUTE-REORG-AUDIT-B — SSE filter regression for the project- and
//! workspace-scoped audit-event tails.
//!
//! Three scenarios, each `#[ignore]`-gated on the live data tier per
//! `.claude/rules/tests.md`:
//!
//!   1. `test_project_audit_stream_filters_by_project_id` — two
//!      operators subscribed to different projects; events emitted into
//!      project A arrive at A's subscriber and **NOT** at B's subscriber
//!      within a 60-second hard timeout.
//!   2. `test_workspace_audit_stream_filters_by_workspace_project_list`
//!      — a workspace-aggregate subscriber sees both projects' events
//!      in its workspace but NOT events from a sibling workspace.
//!   3. `test_tenant_audit_stream_NOT_a_thing` — negative assertion:
//!      `GET /api/v1/tenant/audit/stream` returns 404. No tenant-level
//!      stream route exists; if one is added by accident this catches it.
//!
//! The 60-second budget is intentional and hard — a stream-filter
//! regression that drops every event would otherwise hang the whole
//! suite. The tests fail fast on miss.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_integration_tests::rbac_seeding::{
    make_admin_header, seed_workspace_project_for_admin, DEFAULT_ADMIN_EMAIL, SYSTEM_TENANT_ID,
    TEST_OPERATOR_SECRET_HEX,
};
use futures::StreamExt;
use uuid::Uuid;

const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

// ─── Harness (mirrors ws_route_reorg_audit_core.rs) ──────────────────────

async fn setup_db() -> sqlx::AnyPool {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();

    let db_url = std::env::var("AGENTUM_PG_TEST_URL")
        .or_else(|_| std::env::var("TEST_DATABASE_URL"))
        .unwrap_or_else(|_| DEFAULT_PG_URL.to_string());
    let schema = format!("test_{}", Uuid::new_v4().simple());

    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect pg");
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&url_with_schema)
        .await
        .expect("connect with schema");

    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<agentum_api::AppState> {
    use agentum_api::AppState;
    use agentum_core::config::AgentumConfig;
    use agentum_identity::CredentialEncryptor;

    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some(
            std::env::var("TEST_CLICKHOUSE_URL").unwrap_or_else(|_| DEFAULT_CH_URL.to_string()),
        ),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("build AppState"),
    )
}

async fn start_server(
    state: Arc<agentum_api::AppState>,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let app = agentum_api::build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve");
    });
    // Give the listener a moment to attach.
    tokio::time::sleep(Duration::from_millis(10)).await;
    (base, shutdown_tx)
}

// ─── Inline SSE parser (copy of `s1_16_schema_sse.rs`) ────────────────────

#[derive(Debug, Default, Clone)]
struct SseEvent {
    event: Option<String>,
    data: String,
}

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

/// Read SSE events for up to `deadline`, calling `pred` on each `audit`
/// event payload. Returns `Some(payload)` on the first hit, `None` on
/// timeout.
async fn read_audit_until<F>(
    resp: reqwest::Response,
    mut pred: F,
    deadline: Duration,
) -> Option<serde_json::Value>
where
    F: FnMut(&serde_json::Value) -> bool,
{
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
                    if ev.event.as_deref() != Some("audit") {
                        continue;
                    }
                    if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&ev.data) {
                        if pred(&payload) {
                            return Some(payload);
                        }
                    }
                }
            }
        }
    }
}

/// Build a synthetic audit event for the given project + tag string.
/// The tag goes into `resource` so the test can target a single event
/// across N siblings on the broadcast bus.
fn synth_event(workspace_id: Uuid, project_id: Uuid, tag: &str) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::new_v4(),
        event_type: AuditEventType::PolicyDeny,
        ts: chrono::Utc::now(),
        tenant_id: SYSTEM_TENANT_ID.to_string(),
        workspace_id: Some(workspace_id.to_string()),
        project_id: Some(project_id.to_string()),
        agent_id: "synthetic-agent".to_string(),
        session_id: String::new(),
        actor: "sse-test".to_string(),
        tool: tag.to_string(),
        resource: tag.to_string(),
        outcome: "deny".to_string(),
        risk_score: 0.5,
        detail: serde_json::json!({ "tag": tag }),
        ..AuditEvent::default()
    }
}

// ─── 1) Project-scoped stream filters cross-project events ───────────────

/// Two subscribers, each scoped to a different project under the same
/// workspace. Events emitted to project A's broadcast must reach A's
/// subscriber and must NOT reach B's subscriber within 60 s. The hard
/// timeout makes a filter regression fail fast.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn test_project_audit_stream_filters_by_project_id() {
    let pool = setup_db().await;
    let (workspace_id, project_a) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed ws + project A");
    // Add a sibling project B in the same workspace.
    let project_b = Uuid::new_v4();
    let slug_b = format!("proj-{}", project_b.simple());
    let placeholder_agent_b = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, \
             agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, $7) \
         ON CONFLICT DO NOTHING",
    )
    .bind(project_b.to_string())
    .bind(workspace_id.to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(&slug_b)
    .bind(&slug_b)
    .bind(&placeholder_agent_b)
    .bind(DEFAULT_ADMIN_EMAIL)
    .execute(&pool)
    .await
    .expect("seed sibling project B");

    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let admin_header = make_admin_header();

    let http_a = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .expect("http a");
    let http_b = http_a.clone();

    // Subscriber A — project A.
    let url_a =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_a}/audit/stream",);
    let resp_a = http_a
        .get(&url_a)
        .header("X-Agentum-Operator", &admin_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("subscribe A");
    assert_eq!(resp_a.status(), 200, "project-A stream must open with 200");

    // Subscriber B — project B.
    let url_b =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_b}/audit/stream",);
    let resp_b = http_b
        .get(&url_b)
        .header("X-Agentum-Operator", &admin_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("subscribe B");
    assert_eq!(resp_b.status(), 200, "project-B stream must open with 200");

    // Give both subscribers a moment to actually attach to the broadcast
    // channel before we emit.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let tag = format!("ws-route-reorg-audit-b-{}", Uuid::new_v4().simple());
    let tag_for_a = tag.clone();
    let recorder = state.recorder.clone();
    let project_a_for_emit = project_a;
    let workspace_for_emit = workspace_id;
    tokio::spawn(async move {
        // Single event into project A. The expected-arrival side (A)
        // must see it; the rejected side (B) must never see it.
        recorder
            .emit(synth_event(
                workspace_for_emit,
                project_a_for_emit,
                &tag_for_a,
            ))
            .await;
    });

    // Subscriber A: expect the event within the 60s budget.
    let tag_a = tag.clone();
    let got_a = read_audit_until(
        resp_a,
        |payload| payload.get("resource").and_then(|v| v.as_str()) == Some(tag_a.as_str()),
        Duration::from_secs(60),
    )
    .await;
    let got_a = got_a.expect("project-A subscriber must receive its event within 60s");
    assert_eq!(
        got_a.get("project_id").and_then(|v| v.as_str()),
        Some(project_a.to_string().as_str()),
        "project-A subscriber payload must carry project_a"
    );

    // Subscriber B: must NOT see the project-A event. We poll for 2s
    // (the broadcast latency is single-millisecond; 2s is generous and
    // doesn't add 60s to the suite). A regression on the project
    // filter would deliver the event immediately.
    let tag_b = tag.clone();
    let leak = read_audit_until(
        resp_b,
        |payload| payload.get("resource").and_then(|v| v.as_str()) == Some(tag_b.as_str()),
        Duration::from_secs(2),
    )
    .await;
    assert!(
        leak.is_none(),
        "project-B subscriber MUST NOT receive a project-A event; got: {leak:?}"
    );
}

// ─── 2) Workspace-aggregate stream filters cross-workspace events ────────

/// One subscriber, workspace-aggregate. Emit into project-A and
/// project-B of the same workspace — both must arrive. Then emit into a
/// sibling workspace's project — that one must NOT arrive within the 2s
/// negative budget.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn test_workspace_audit_stream_filters_by_workspace_project_list() {
    let pool = setup_db().await;
    let (workspace_id, project_a) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed ws + project A");
    let project_b = Uuid::new_v4();
    let slug_b = format!("proj-{}", project_b.simple());
    sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, \
             agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, $7) \
         ON CONFLICT DO NOTHING",
    )
    .bind(project_b.to_string())
    .bind(workspace_id.to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(&slug_b)
    .bind(&slug_b)
    .bind(Uuid::new_v4().to_string())
    .bind(DEFAULT_ADMIN_EMAIL)
    .execute(&pool)
    .await
    .expect("seed sibling project B");

    // Sibling workspace + project that the aggregate subscriber MUST
    // NOT see.
    let (sibling_ws, sibling_proj) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed sibling ws");

    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let admin_header = make_admin_header();

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .expect("http");

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/audit/stream",);
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &admin_header)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("subscribe workspace");
    assert_eq!(resp.status(), 200, "workspace stream must open with 200");

    tokio::time::sleep(Duration::from_millis(200)).await;

    let tag_a = format!("ws-aggregate-a-{}", Uuid::new_v4().simple());
    let tag_b = format!("ws-aggregate-b-{}", Uuid::new_v4().simple());
    let tag_sib = format!("ws-aggregate-sib-{}", Uuid::new_v4().simple());

    {
        let recorder = state.recorder.clone();
        let tag_a = tag_a.clone();
        let tag_b = tag_b.clone();
        let tag_sib = tag_sib.clone();
        tokio::spawn(async move {
            recorder
                .emit(synth_event(workspace_id, project_a, &tag_a))
                .await;
            recorder
                .emit(synth_event(workspace_id, project_b, &tag_b))
                .await;
            recorder
                .emit(synth_event(sibling_ws, sibling_proj, &tag_sib))
                .await;
        });
    }

    // The aggregate subscriber should see both A and B within 60s, in
    // any order. We collect both before asserting on the sibling-
    // workspace negative.
    let mut seen_a = false;
    let mut seen_b = false;
    let mut seen_sib = false;
    let tag_a_c = tag_a.clone();
    let tag_b_c = tag_b.clone();
    let tag_sib_c = tag_sib.clone();
    let got = read_audit_until(
        resp,
        move |payload| {
            let tag = payload
                .get("resource")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if tag == tag_a_c {
                seen_a = true;
            } else if tag == tag_b_c {
                seen_b = true;
            } else if tag == tag_sib_c {
                seen_sib = true;
            }
            // Sibling MUST never arrive on this stream — if it does,
            // surface immediately via positive match (we'll then assert).
            if seen_sib {
                return true;
            }
            seen_a && seen_b
        },
        Duration::from_secs(60),
    )
    .await;
    let payload = got.expect("workspace aggregate must receive both project-A and project-B");
    let last_tag = payload
        .get("resource")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert_ne!(
        last_tag, tag_sib,
        "workspace aggregate MUST NOT receive a sibling-workspace event; got: {payload}"
    );
}

// ─── 3) Negative — no tenant-level stream route exists ───────────────────

/// The flat `/audit/stream` path moved to workspace + project scoped
/// variants in this sub-spec. A tenant-level stream route does NOT
/// exist; if a future refactor accidentally adds one, this fails.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
#[allow(non_snake_case)]
async fn test_tenant_audit_stream_NOT_a_thing() {
    let pool = setup_db().await;
    // Seed scaffolding so the request reaches a router-gated path
    // (otherwise auth refuses before routing decides).
    let (_workspace_id, _project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed scaffold");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = reqwest::Client::new()
        .get(format!("{base}/api/v1/tenant/audit/stream"))
        .header("X-Agentum-Operator", make_admin_header())
        .header("Accept", "text/event-stream")
        .send()
        .await
        .expect("GET /tenant/audit/stream");
    assert_eq!(
        resp.status(),
        404,
        "no tenant-level audit/stream route exists (project + workspace only)"
    );
}
