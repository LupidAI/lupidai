//! EV-BE-WORKSPACE-POSTURE (B.1 — audit + alert + endpoint observability
//! plan).
//!
//! Handler-level integration tests for
//! `GET /workspaces/:workspace_id/posture`.
//!
//! All cases are `#[ignore]` and require a live Postgres reachable at
//! `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL` (plus ClickHouse + Scylla
//! for the cases that spin up the full `AppState` — the build path
//! requires both, but neither is directly exercised here; the
//! audit-chain-break ClickHouse helper returns 0 against a clean
//! `audit_events` table). Mirrors the harness in `ev_be_firing_detail.rs`
//! (A.2) and `ev_be_firing_notes.rs` (A.3) so the three suites share
//! scaffolding and stay green together.
//!
//! Scenarios covered (per spec §"Test approach"):
//!   1. Empty workspace → zeroed stat band, empty `hot_firings[]` /
//!      `projects[]`, 200.
//!   2. Workspace with 2 projects, mixed alerts (1 critical in A, 2
//!      warning in B), 3 silent devices split (2 in A + 1 in B) →
//!      response shows correct workspace + per-project rollups, and the
//!      single critical alert surfaces in `hot_firings`.
//!   3. Cross-tenant `workspace_id` → 404 (NOT 403). 404-not-403 is the
//!      invariant from A.2/A.3 that A.1's existing surfaces also obey.
//!   4. Unknown `workspace_id` → 404.
//!   5. Principal without `WorkspaceAuditRead` → 403.
//!   6. `hot_firings` is capped at 5 and ordered (severity DESC then
//!      last_seen_at DESC). All seeded firings are CRITICAL so the
//!      tie-break is last_seen_at DESC — the assertion locks both.
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the
//! suite stays green under `make test-unit` without external DBs.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute a valid `X-Agentum-Operator` HMAC header. Mirrors the helper
/// in `ev_be_firing_detail.rs` / `ev_be_firing_notes.rs`.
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

/// Build a per-test `AppState` + spin up the full Axum router on a random
/// localhost port. Mirrors `ev_be_firing_detail.rs::start_handler_app`.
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

/// Insert a tenant + workspace + return their ids. Tenant gets a UUID
/// `tenant_id` so cross-tenant tests can spin up two isolated tenants
/// in the same per-test schema.
async fn seed_tenant_and_workspace(pool: &sqlx::AnyPool) -> (String, Uuid) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evbe-wp-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'evbe-wp@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    (tenant_id, workspace_id)
}

/// Grant the operator a workspace-scoped role. `WorkspaceAuditor` /
/// `WorkspaceViewer` both expose `WorkspaceAuditRead`; we use
/// `WorkspaceViewer` because it's the lowest-privileged role that
/// passes the gate (mirrors the spec — Cedar gate is the only thing
/// being tested).
async fn grant_workspace_role(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    operator_email: &str,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'workspace', $5, 'evbe-wp@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await
    .expect("insert role_grants");
}

/// Insert a project under the workspace. Returns its id.
async fn seed_project(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    suffix: &str,
) -> Uuid {
    let project_id = Uuid::new_v4();
    let agent_id = format!(
        "agt_wp_{}_{}",
        suffix,
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'evbe-wp@example.com', 'wp-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nwp-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("agent-wp-{suffix}"))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'evbe-wp@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{suffix}"))
    .bind(format!("proj-{suffix}"))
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

    project_id
}

/// Insert a `devices` row + an `agents` row that references it, both
/// scoped to (tenant, project). `last_heartbeat_at = NULL` makes the
/// device count as "silent" against the 30m threshold. Returns the
/// device_id (UUID string) so further inserts can reference it.
async fn seed_silent_device(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    project_id: Uuid,
    suffix: &str,
) -> String {
    let device_id = Uuid::new_v4().to_string();
    let agent_id = format!(
        "agt_dev_{}_{}",
        suffix,
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let now = chrono::Utc::now().to_rfc3339();

    // The devices table accepts NULL last_heartbeat_at (column is
    // nullable per mig 034). Status defaults to 'active'.
    sqlx::query(
        "INSERT INTO devices (device_id, tenant_id, machine_hostname, platform, \
                              launcher_version, last_heartbeat_at) \
         VALUES ($1, $2, $3, 'linux', '1.0.0', NULL)",
    )
    .bind(&device_id)
    .bind(tenant_id)
    .bind(format!("host-{suffix}"))
    .execute(pool)
    .await
    .expect("insert device");

    // The agent links the device → project. The posture query joins
    // through agents.project_id, so without the link the device is
    // invisible to the per-project silent count.
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at, \
                             project_id, device_id) \
         VALUES ($1, $2, $3, 'evbe-wp@example.com', 'wp-dev', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nwp-dev\n-----END PUBLIC KEY-----', \
                 '', $4, $4, $5::uuid, $6)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("dev-agent-{suffix}"))
    .bind(&now)
    .bind(project_id.to_string())
    .bind(&device_id)
    .execute(pool)
    .await
    .expect("insert dev agent");

    device_id
}

/// Insert one open alert into the workspace/project. `severity` is one
/// of `info` / `warning` / `critical`. Returns the alert_id.
async fn seed_alert(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    severity: &str,
    last_seen: chrono::DateTime<chrono::Utc>,
) -> String {
    let alert_id = format!("alt_wp_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:wp:{}", Uuid::new_v4().simple());
    let first_seen = last_seen - chrono::Duration::minutes(5);

    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, 'wp_test', $3, $4, '{}', 'open', \
                 $5, $6, 1, $7, $8::uuid, $9::uuid)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(severity)
    .bind(format!("wp seed {severity}"))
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

/// Insert an open alert that is currently snoozed (snoozed_until = far
/// future). The alert is open but must be excluded from `severity_band`
/// computations — snoozed = hidden from incident view. Returns the alert_id.
async fn seed_snoozed_alert(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    severity: &str,
    last_seen: chrono::DateTime<chrono::Utc>,
) -> String {
    let alert_id = format!("alt_snz_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:snz:{}", Uuid::new_v4().simple());
    let first_seen = last_seen - chrono::Duration::minutes(5);
    // Snoozed until 24h in the future — definitely excluded by
    // `snoozed_until > NOW()` predicate in the CTE.
    let snoozed_until = chrono::Utc::now() + chrono::Duration::hours(24);

    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id, snoozed_until) \
         VALUES ($1, $2, 'wp_test', $3, $4, '{}', 'open', \
                 $5, $6, 1, $7, $8::uuid, $9::uuid, $10::timestamptz)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(severity)
    .bind(format!("wp snooze seed {severity}"))
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .bind(snoozed_until.to_rfc3339())
    .execute(pool)
    .await
    .expect("insert snoozed alert");

    alert_id
}

/// F-41 — insert an open alert that carries `project_id` but a NULL
/// `workspace_id` (the buggy shape system-bridge alerts used to land in
/// before the audit→alert bridge stamped the owning workspace). Returns the
/// alert_id. Used to prove the posture CTE drops NULL-`workspace_id` rows,
/// which is exactly why the upstream stamping in `spawn_audit_alert_bridge`
/// is load-bearing.
async fn seed_alert_null_workspace(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    project_id: Uuid,
    severity: &str,
    last_seen: chrono::DateTime<chrono::Utc>,
) -> String {
    let alert_id = format!("alt_nullws_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let dedup_key = format!("v1:nullws:{}", Uuid::new_v4().simple());
    let first_seen = last_seen - chrono::Duration::minutes(5);

    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, 'wp_test', $3, $4, '{}', 'open', \
                 $5, $6, 1, $7, NULL, $8::uuid)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(severity)
    .bind(format!("wp null-ws seed {severity}"))
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert null-ws alert");

    alert_id
}

// ────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn empty_workspace_returns_zeroed_response() {
    // Scenario 1 — workspace with no projects, no alerts, no devices.
    // The handler must return `stat_band` with all zeroes, `hot_firings:
    // []`, `projects: []`, and a 200 status code.
    let operator_email = "empty-ws@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "empty workspace must 200"
    );
    let body: serde_json::Value = resp.json().await.expect("json");

    assert!(body["projects"].is_array() && body["projects"].as_array().unwrap().is_empty());
    assert!(body["hot_firings"].is_array() && body["hot_firings"].as_array().unwrap().is_empty());
    assert_eq!(body["stat_band"]["silent_devices"], 0);
    assert_eq!(body["stat_band"]["stale_policy_devices"], 0);
    assert_eq!(body["stat_band"]["audit_anomalies_24h"], 0);
    // Empty map → JSON object (`{}`), not null.
    assert!(body["stat_band"]["open_alerts_by_severity"].is_object());
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn workspace_with_two_projects_mixed_alerts() {
    // Scenario 2 — workspace with 2 projects: A has 1 open CRITICAL
    // alert + 2 silent devices; B has 2 open WARNING alerts + 1 silent
    // device. Expected:
    //   * stat_band.open_alerts_by_severity = {critical: 1, warning: 2}
    //   * stat_band.silent_devices = 3
    //   * hot_firings has 1 entry (the critical alert, project A)
    //   * projects has 2 rows; A.open_critical=1, A.silent_devices=2,
    //     B.open_warning=2, B.silent_devices=1
    let operator_email = "two-projects@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let project_a = seed_project(&state.pool, &tenant_id, workspace_id, "a").await;
    let project_b = seed_project(&state.pool, &tenant_id, workspace_id, "b").await;

    seed_silent_device(&state.pool, &tenant_id, project_a, "a1").await;
    seed_silent_device(&state.pool, &tenant_id, project_a, "a2").await;
    seed_silent_device(&state.pool, &tenant_id, project_b, "b1").await;

    let now = chrono::Utc::now();
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_a,
        "critical",
        now,
    )
    .await;
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_b,
        "warning",
        now,
    )
    .await;
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_b,
        "warning",
        now,
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json");

    assert_eq!(body["stat_band"]["open_alerts_by_severity"]["critical"], 1);
    assert_eq!(body["stat_band"]["open_alerts_by_severity"]["warning"], 2);
    assert_eq!(body["stat_band"]["silent_devices"], 3);

    // hot_firings — only the critical fires here.
    let firings = body["hot_firings"].as_array().expect("array");
    assert_eq!(firings.len(), 1, "exactly one critical firing");
    assert_eq!(firings[0]["severity"], "critical");
    assert_eq!(firings[0]["status"], "open");
    assert_eq!(firings[0]["project_id"], project_a.to_string());

    // projects — two rows, lookup by id (order is unspecified).
    let projects = body["projects"].as_array().expect("array");
    assert_eq!(projects.len(), 2);
    let a = projects
        .iter()
        .find(|p| p["project_id"] == project_a.to_string())
        .expect("project A row");
    let b = projects
        .iter()
        .find(|p| p["project_id"] == project_b.to_string())
        .expect("project B row");
    assert_eq!(a["open_critical"], 1);
    assert_eq!(a["open_warning"], 0);
    assert_eq!(a["silent_devices"], 2);
    assert_eq!(b["open_critical"], 0);
    assert_eq!(b["open_warning"], 2);
    assert_eq!(b["silent_devices"], 1);
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn cross_tenant_workspace_id_returns_404() {
    // Scenario 3 — operator on tenant A asks for tenant B's workspace.
    // The middleware's `lookup_workspace_cascade` scopes by tenant, so
    // it returns `ResourceNotFound` → 404 (NOT 403). Same posture as
    // A.2/A.3.
    let operator_email = "cross-tenant@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_a, _ws_a) = seed_tenant_and_workspace(&state.pool).await;
    let (_tenant_b, ws_b) = seed_tenant_and_workspace(&state.pool).await;
    // Grant on tenant A's workspace; the request hits tenant B's id.
    // We don't even need a grant here — the resolver short-circuits to
    // 404 before consulting the action set — but having one ensures the
    // failure isn't masquerading as "no grant on own tenant".
    grant_workspace_role(
        &state.pool,
        &tenant_a,
        ws_b, /* unused — operator has tenant_a in their identity */
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{ws_b}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_a),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cross-tenant workspace_id must 404, not 403"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn unknown_workspace_id_returns_404() {
    // Scenario 4 — workspace_id that doesn't exist for any tenant.
    // Middleware sees no `workspaces` row and 404s.
    let operator_email = "unknown-ws@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, _real_ws) = seed_tenant_and_workspace(&state.pool).await;
    let bogus_ws = Uuid::new_v4();

    let url = format!("{base}/api/v1/workspaces/{bogus_ws}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "unknown workspace_id must 404"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn principal_without_workspace_audit_read_returns_403() {
    // Scenario 5 — operator with NO grant on the workspace (and a
    // non-Owner/Admin tenant-level role) is denied with 403. The
    // workspace EXISTS in their tenant (so the middleware doesn't
    // 404), and the operator-identity loop allows the request through
    // initial auth, but `require_action(WorkspaceAuditRead)` fails.
    let operator_email = "no-grant@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    // No grant inserted — operator passes auth but the action gate
    // resolves to an empty action set on this workspace.

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            // Use a non-admin role so the operator doesn't auto-pass via
            // any tenant-level cascade.
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "ungranted in-tenant principal must 403, not 404"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn hot_firings_capped_at_five_and_ordered_by_last_seen_desc() {
    // Scenario 6 — seed 7 open critical firings with strictly
    // descending `last_seen_at`. Expect exactly 5 entries in
    // `hot_firings`, in the seed order (newest first). All are critical
    // so severity is a tie — the secondary ORDER BY (last_seen_at DESC)
    // is the load-bearing one.
    let operator_email = "cap-firings@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;
    let project_id = seed_project(&state.pool, &tenant_id, workspace_id, "cap").await;

    let now = chrono::Utc::now();
    let mut expected_top_five: Vec<String> = Vec::with_capacity(5);
    for i in 0..7i64 {
        // i=0 → newest; i=6 → oldest. Offset each by 1 minute so they
        // strictly order.
        let last_seen = now - chrono::Duration::minutes(i);
        let id = seed_alert(
            &state.pool,
            &tenant_id,
            workspace_id,
            project_id,
            "critical",
            last_seen,
        )
        .await;
        if (i as usize) < 5 {
            expected_top_five.push(id);
        }
    }

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json");

    let firings = body["hot_firings"].as_array().expect("array");
    assert_eq!(firings.len(), 5, "cap is 5; got {}", firings.len());

    let actual: Vec<String> = firings
        .iter()
        .map(|f| f["alert_id"].as_str().expect("alert_id").to_string())
        .collect();
    assert_eq!(
        actual, expected_top_five,
        "hot_firings must be the 5 newest by last_seen_at DESC"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn project_with_high_severity_alert_reports_high_band() {
    // Scenario 7 — a project with a single open `high`-severity alert
    // must surface `severity_band: "high"`. A second project with no
    // open alerts must surface `severity_band: "ok"`.
    let operator_email = "sev-band@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let project_hot = seed_project(&state.pool, &tenant_id, workspace_id, "hot").await;
    let project_quiet = seed_project(&state.pool, &tenant_id, workspace_id, "quiet").await;

    let now = chrono::Utc::now();
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_hot,
        "high",
        now,
    )
    .await;
    // `project_quiet` has no open alerts → band should be "ok".

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json");

    let projects = body["projects"].as_array().expect("array");
    let hot = projects
        .iter()
        .find(|p| p["project_id"] == project_hot.to_string())
        .expect("hot project row");
    let quiet = projects
        .iter()
        .find(|p| p["project_id"] == project_quiet.to_string())
        .expect("quiet project row");

    assert_eq!(
        hot["severity_band"], "high",
        "project with open high alert must report severity_band=high"
    );
    assert_eq!(
        quiet["severity_band"], "ok",
        "project with no open alerts must report severity_band=ok"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn snoozed_alert_excluded_from_severity_band() {
    // Scenario 8 — a project has one snoozed `critical` alert and one
    // open `low` alert. The snoozed critical must be excluded from
    // severity_band; the band must reflect only the open `low` alert.
    let operator_email = "sev-snooze@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let project_id = seed_project(&state.pool, &tenant_id, workspace_id, "snooze").await;
    let now = chrono::Utc::now();

    // Snoozed critical — must NOT inflate the band.
    seed_snoozed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        "critical",
        now,
    )
    .await;
    // Open low — must drive the band.
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        "low",
        now,
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.expect("json");

    let projects = body["projects"].as_array().expect("array");
    let proj = projects
        .iter()
        .find(|p| p["project_id"] == project_id.to_string())
        .expect("snooze project row");

    assert_eq!(
        proj["severity_band"], "low",
        "snoozed critical must be excluded; band driven by open low alert"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn null_workspace_alert_invisible_but_stamped_alert_counts() {
    // F-41 — the posture alert CTE filters `a.workspace_id = $ws AND
    // a.project_id IS NOT NULL`. An alert that carries `project_id` but a
    // NULL `workspace_id` (the system-bridge shape before the fix) is
    // therefore invisible to the workspace posture / threat rollup — it
    // under-reports open alerts to ZERO. The same alert with `workspace_id`
    // stamped (what the fixed audit→alert bridge now does by resolving the
    // workspace from the owning agent/project) IS counted. This test pins
    // both halves at the query layer.
    let operator_email = "f41-nullws@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id) = seed_tenant_and_workspace(&state.pool).await;
    grant_workspace_role(
        &state.pool,
        &tenant_id,
        workspace_id,
        operator_email,
        "WorkspaceViewer",
    )
    .await;

    let project_id = seed_project(&state.pool, &tenant_id, workspace_id, "f41").await;
    let now = chrono::Utc::now();

    // (a) A project-scoped alert with NULL workspace_id — the buggy shape.
    seed_alert_null_workspace(&state.pool, &tenant_id, project_id, "critical", now).await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/posture");
    let client = reqwest::Client::new();
    let body: serde_json::Value = client
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET")
        .json()
        .await
        .expect("json");

    // The NULL-workspace_id critical is dropped by the CTE — posture shows
    // ZERO open critical alerts despite one being open in the DB. This is
    // the F-41 symptom that the upstream stamping fix prevents.
    assert!(
        body["stat_band"]["open_alerts_by_severity"]
            .get("critical")
            .is_none(),
        "NULL-workspace_id alert must be invisible to the posture rollup; got {:?}",
        body["stat_band"]["open_alerts_by_severity"]
    );

    // (b) Now seed the SAME logical alert WITH workspace_id stamped (what the
    // fixed bridge produces). It must surface in the posture rollup.
    seed_alert(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        "critical",
        now,
    )
    .await;

    let body2: serde_json::Value = client
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET")
        .json()
        .await
        .expect("json");

    assert_eq!(
        body2["stat_band"]["open_alerts_by_severity"]["critical"], 1,
        "workspace_id-stamped alert must be counted by the posture rollup"
    );
    let projects = body2["projects"].as_array().expect("array");
    let proj = projects
        .iter()
        .find(|p| p["project_id"] == project_id.to_string())
        .expect("project row");
    assert_eq!(
        proj["open_critical"], 1,
        "the stamped alert must roll up onto its owning project"
    );
}
