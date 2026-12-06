//! EV-BE-FIRING-NOTES (A.3 — audit + alert + endpoint observability plan).
//!
//! Handler-level integration tests for
//! `GET  /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
//! `PUT  /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/notes`
//!
//! All cases are `#[ignore]` and require a live Postgres reachable at
//! `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL`. Mirrors the harness in
//! `ev_be_firing_detail.rs` (A.2) so the two suites share scaffolding
//! and stay green together. ClickHouse + Scylla are also bootstrapped
//! because the full `AppState` requires them, but neither is exercised
//! by these tests.
//!
//! Scenarios covered (per spec §"Test approach"):
//!   1. PUT then GET roundtrip.
//!   2. PUT body > 16 KiB → 413.
//!   3. PUT then PUT replaces (second `notes_updated_at` >= first).
//!   4. PUT empty string clears notes (subsequent GET returns
//!      `notes_md: null`).
//!   5. Tenant-A user GET on tenant-B alert → 404.
//!   6. Tenant-A user PUT on tenant-B alert → 404.
//!   7. Unknown alert_id → 404.
//!   8. After PUT, A.2's `FiringDetail.notes_md` reflects the new note
//!      (one-handler-two-paths invariant).
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the
//! suite stays green under `make test-unit` without external DBs.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute a valid `X-Agentum-Operator` HMAC header. Mirrors
/// `ev_be_firing_detail.rs::make_operator_header`.
fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{tenant_id}|{window}");
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

/// Build a per-test AppState + spin up the full Axum router on a random
/// port. Same shape as `ev_be_firing_detail.rs::start_handler_app`.
async fn start_handler_app() -> (
    String,
    Arc<agentum_api::AppState>,
    tokio::sync::oneshot::Sender<()>,
) {
    use agentum_api::{build_router, AppState};
    use agentum_core::config::AgentumConfig;
    use agentum_identity::CredentialEncryptor;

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
        .unwrap_or_else(|_| DEFAULT_DB_URL.to_string());

    let schema = format!("test_{}", Uuid::new_v4().simple());
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("bootstrap connect");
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

    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: url_with_schema.clone(),
        clickhouse_url: Some(
            std::env::var("TEST_CLICKHOUSE_URL")
                .unwrap_or_else(|_| "http://agentum:agentum_secret@localhost:8123".to_string()),
        ),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    let state = Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("build AppState"),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");

    let app = build_router(state.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    (base_url, state, shutdown_tx)
}

/// Seed the chain `tenant → workspace → project → agent` and grant the
/// operator the requested project-plane role. `ProjectEditor` is needed
/// for PUT (write surface); `ProjectViewer` is sufficient for GET.
async fn seed_chain_and_grant(
    pool: &sqlx::AnyPool,
    operator_email: &str,
    role: &str,
) -> (String, Uuid, Uuid, String) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("agt_evbe_n_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evbe-n-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'evbe-n@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'evbe-n@example.com', 'evbe-n-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nevbe-n-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-evbe-n-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'evbe-n@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-evbe-n-{}", &tenant_id[..8]))
    .bind(format!("proj-evbe-n-{}", &tenant_id[..8]))
    .bind(&agent_id)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(project_id.to_string())
        .bind(&agent_id)
        .execute(pool)
        .await
        .expect("link agent to project");

    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'project', $5, 'evbe-n-test@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert role_grants");

    (tenant_id, workspace_id, project_id, agent_id)
}

/// Seed an alert row scoped to (tenant, workspace, project, agent) with
/// `notes_md` initially NULL. `dedup_key` is unique per call so
/// consecutive seeds don't collide on `u_alerts_open_dedup` (mig 087).
async fn seed_alert_row(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
) -> String {
    let alert_id = format!("alt_evbe_n_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:evbe-n:{}", Uuid::new_v4().simple());
    let first_seen = chrono::Utc::now() - chrono::Duration::minutes(30);
    let last_seen = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, agent_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, 'evbe_n_test', 'warning', 'evbe-n seed', '{}', 'open', \
                 $4, $5, 1, $6, $7::uuid, $8::uuid)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert alert");
    alert_id
}

// ────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_put_then_get_roundtrips() {
    // PUT a note, then GET — body must match, notes_updated_at must be
    // populated (non-null timestamp), notes_updated_by must equal the
    // operator email.
    let operator_email = "notes-roundtrip@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id =
        seed_alert_row(&state.pool, &tenant_id, workspace_id, project_id, &agent_id).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    let put = reqwest::Client::new()
        .put(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .json(&serde_json::json!({"notes_md": "## Postmortem\n\nRoot cause: …"}))
        .send()
        .await
        .expect("send PUT");
    assert_eq!(put.status(), reqwest::StatusCode::OK, "PUT must 200");
    let put_body: serde_json::Value = put.json().await.expect("json");
    assert_eq!(
        put_body["notes_md"],
        serde_json::Value::String("## Postmortem\n\nRoot cause: …".into())
    );
    assert!(
        put_body["notes_updated_at"].is_string(),
        "notes_updated_at must be populated; got {:?}",
        put_body["notes_updated_at"]
    );
    assert_eq!(
        put_body["notes_updated_by"],
        serde_json::Value::String(operator_email.into())
    );

    let get = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(get.status(), reqwest::StatusCode::OK);
    let get_body: serde_json::Value = get.json().await.expect("json");
    assert_eq!(get_body, put_body, "GET must echo PUT response shape");
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_put_over_16_kib_returns_413() {
    // 17 KiB raw body — must short-circuit at the extractor with 413
    // before the handler runs.
    let operator_email = "notes-413@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id =
        seed_alert_row(&state.pool, &tenant_id, workspace_id, project_id, &agent_id).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    // 17 KiB string payload — the JSON envelope adds a few bytes so
    // the total wire body comfortably exceeds the 16 KiB cap.
    let big = "x".repeat(17 * 1024);
    let resp = reqwest::Client::new()
        .put(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .json(&serde_json::json!({"notes_md": big}))
        .send()
        .await
        .expect("send PUT");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "17 KiB body must 413; body: {:?}",
        resp.text().await
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_second_put_replaces_first() {
    // Two consecutive PUTs — the second response's `notes_md` must
    // equal the second payload (not the concatenation). Re-fetch via
    // GET to confirm the row was overwritten.
    let operator_email = "notes-replace@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id =
        seed_alert_row(&state.pool, &tenant_id, workspace_id, project_id, &agent_id).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    let header = make_operator_header(operator_email, "admin", &tenant_id);

    let first = reqwest::Client::new()
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": "first note"}))
        .send()
        .await
        .expect("send PUT 1");
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    let first_body: serde_json::Value = first.json().await.expect("json");

    // Sleep ~1.1s so the second `notes_updated_at` is strictly later
    // (Postgres TIMESTAMPTZ has microsecond resolution; a sleep
    // shorter than the on-wire RFC3339 microsecond precision is
    // enough but we keep margin).
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let second = reqwest::Client::new()
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": "REPLACED"}))
        .send()
        .await
        .expect("send PUT 2");
    assert_eq!(second.status(), reqwest::StatusCode::OK);
    let second_body: serde_json::Value = second.json().await.expect("json");
    assert_eq!(
        second_body["notes_md"],
        serde_json::Value::String("REPLACED".into()),
        "second PUT replaces first (no concat)"
    );

    let t1 = first_body["notes_updated_at"]
        .as_str()
        .expect("ts1 string")
        .to_string();
    let t2 = second_body["notes_updated_at"]
        .as_str()
        .expect("ts2 string")
        .to_string();
    assert!(
        t2 > t1,
        "second timestamp must sort lexicographically after first: {t1} → {t2}"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_empty_string_clears_to_null() {
    // PUT a note, then PUT empty string. Subsequent GET must return
    // `notes_md: null` (NULL is the canonical "no notes" state — the
    // handler maps empty string → NULL on the row).
    let operator_email = "notes-clear@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id =
        seed_alert_row(&state.pool, &tenant_id, workspace_id, project_id, &agent_id).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    let header = make_operator_header(operator_email, "admin", &tenant_id);

    reqwest::Client::new()
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": "to be cleared"}))
        .send()
        .await
        .expect("seed note");

    let clear = reqwest::Client::new()
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": ""}))
        .send()
        .await
        .expect("clear note");
    assert_eq!(clear.status(), reqwest::StatusCode::OK);
    let cleared_body: serde_json::Value = clear.json().await.expect("json");
    assert!(
        cleared_body["notes_md"].is_null(),
        "empty string clears notes; expected null, got {:?}",
        cleared_body["notes_md"]
    );
    // `notes_updated_at` / `notes_updated_by` still get stamped even
    // on clears — an operator must be able to see who wiped the note.
    assert!(
        cleared_body["notes_updated_at"].is_string(),
        "clears still stamp notes_updated_at; got {:?}",
        cleared_body["notes_updated_at"]
    );
    assert_eq!(
        cleared_body["notes_updated_by"],
        serde_json::Value::String(operator_email.into())
    );

    let get = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("send GET");
    let get_body: serde_json::Value = get.json().await.expect("json");
    assert!(
        get_body["notes_md"].is_null(),
        "GET after clear returns null"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_get_cross_tenant_returns_404() {
    // Tenant A's alert; tenant B's operator tries to read it. Must
    // 404 (never 403, never leak existence).
    let op_a = "notes-cross-tenant-a@example.com";
    let op_b = "notes-cross-tenant-b@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_a, ws_a, proj_a, agent_a) =
        seed_chain_and_grant(&state.pool, op_a, "ProjectEditor").await;
    let (tenant_b, _ws_b, _proj_b, _agent_b) =
        seed_chain_and_grant(&state.pool, op_b, "ProjectEditor").await;
    let alert_a = seed_alert_row(&state.pool, &tenant_a, ws_a, proj_a, &agent_a).await;

    let url = format!("{base}/api/v1/workspaces/{ws_a}/projects/{proj_a}/alerts/{alert_a}/notes");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(op_b, "admin", &tenant_b),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cross-tenant GET must collapse to 404 (never 403)"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_put_cross_tenant_returns_404() {
    // Symmetric to the GET case — PUT from tenant B against tenant A's
    // alert must 404, not silently write or 403.
    let op_a = "notes-put-cross-a@example.com";
    let op_b = "notes-put-cross-b@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_a, ws_a, proj_a, agent_a) =
        seed_chain_and_grant(&state.pool, op_a, "ProjectEditor").await;
    let (tenant_b, _ws_b, _proj_b, _agent_b) =
        seed_chain_and_grant(&state.pool, op_b, "ProjectEditor").await;
    let alert_a = seed_alert_row(&state.pool, &tenant_a, ws_a, proj_a, &agent_a).await;

    let url = format!("{base}/api/v1/workspaces/{ws_a}/projects/{proj_a}/alerts/{alert_a}/notes");
    let resp = reqwest::Client::new()
        .put(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(op_b, "admin", &tenant_b),
        )
        .json(&serde_json::json!({"notes_md": "evil note"}))
        .send()
        .await
        .expect("send PUT");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cross-tenant PUT must 404 (and must NOT mutate)"
    );

    // Defence-in-depth: explicitly confirm the row was unchanged.
    use sqlx::Row;
    let row = sqlx::query("SELECT notes_md FROM alerts WHERE alert_id = $1")
        .bind(&alert_a)
        .fetch_one(&state.pool)
        .await
        .expect("select notes_md");
    let notes_md: Option<String> = row.try_get("notes_md").ok();
    assert!(
        notes_md.is_none(),
        "cross-tenant PUT must NOT mutate; row leaked: {notes_md:?}"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn notes_unknown_alert_returns_404() {
    let operator_email = "notes-404@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, _agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id = format!("alt_evbe_n_unknown_{}", Uuid::new_v4().simple());
    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    let header = make_operator_header(operator_email, "admin", &tenant_id);

    let get = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("send GET");
    assert_eq!(get.status(), reqwest::StatusCode::NOT_FOUND);

    let put = reqwest::Client::new()
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": "won't land"}))
        .send()
        .await
        .expect("send PUT");
    assert_eq!(put.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_reflects_notes_after_put() {
    // The A.2 firing-detail endpoint extends its SELECT to also pull
    // `notes_md`. PUT a note via A.3, then GET the firing detail —
    // `notes_md` must reflect the new value (one row, two paths).
    let operator_email = "notes-firing-detail@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email, "ProjectEditor").await;
    let alert_id =
        seed_alert_row(&state.pool, &tenant_id, workspace_id, project_id, &agent_id).await;

    let notes_url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/notes"
    );
    let detail_url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}");
    let header = make_operator_header(operator_email, "admin", &tenant_id);

    reqwest::Client::new()
        .put(&notes_url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"notes_md": "cross-handler verified"}))
        .send()
        .await
        .expect("PUT note");

    let detail = reqwest::Client::new()
        .get(&detail_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("send GET detail");
    assert_eq!(detail.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = detail.json().await.expect("json");
    assert_eq!(
        body["notes_md"],
        serde_json::Value::String("cross-handler verified".into()),
        "FiringDetail.notes_md must reflect A.3 writes"
    );
}
