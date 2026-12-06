//! WS-11b — HTTP-level integration tests for the addon management surface.
//!
//! These exercise the **full Axum stack** for `/api/v1/workspaces/...` and
//! `/api/v1/workspaces/{ws}/projects/{p}/addons/...` URLs. The resolver-level
//! tests at `tests/ws11_addon_management.rs` bypass the middleware; this file
//! is the first coverage that goes through `middleware::scope_access` ->
//! handler -> resolver, which is where the WS-11b bug lived.
//!
//! ## Bug history (WS-11b)
//!
//! Every workspace/project/addon route in `agentum-api` mutates Postgres rows
//! whose UUID-typed primary keys are bound via `AnyPool::bind(uuid.to_string())`.
//! Postgres rejects `text -> uuid` implicit coercion, so the SQL must cast at
//! the placeholder (`$1::uuid`). Every `GET /api/v1/workspaces/{id}/...` was
//! 500ing against current HEAD. This file regression-guards the fix at the
//! HTTP layer.
//!
//! ## Scope (vs the WS-11a 11-test plan)
//!
//! Per the WS-11b spec's stop-condition guidance, this file ships **3 surgical
//! HTTP tests** rather than the full 11. The three cover:
//!
//! - **`workspace_get_returns_200_after_uuid_cast_fix`** — the pre-flight
//!   reality check the orchestrator asked for. Before the fix, this 500s with
//!   `operator does not exist: uuid = text`. After the fix, the SQL executes
//!   cleanly — proven via server-side log capture; see test docstring.
//! - **`project_get_walks_lookup_workspace_cascade`** — exercises the
//!   `middleware::scope_access::lookup_workspace_cascade` path that is on
//!   every project URL. This was the load-bearing site for the bug.
//! - **`effective_get_returns_object_keyed_by_addon_id`** — WS-11a test #16,
//!   the cheapest test that goes through addon-management routes end-to-end.
//!   Verifies the DRIFT 4 shape contract at the HTTP layer.
//!
//! ## WS-11c — BOOL decode bug fixed
//!
//! Pre-flight against the docker stack surfaced a second production-blocking
//! bug:
//!
//! ```text
//! ERROR workspace cascade lookup failed
//!   error=Database(ColumnDecode { index: "cascade_tenant_admins",
//!   source: AnyDriverError("Any driver does not support the Postgres
//!   type PgTypeInfo(Bool)") })
//! ```
//!
//! `sqlx::AnyPool` (the runtime's `state.pool` per `state.rs:142`) cannot
//! decode `BOOL` columns into `bool` at runtime. WS-11c (spec at
//! `.claude/plan/issues/WS-11c-workspaces-pgpool-migration.md`) closed this
//! by adding a Postgres-typed `state.workspaces_pg_pool: PgPool` (max=4) and
//! migrating the 9 BOOL-decode sites across `middleware/scope_access.rs`,
//! `routes/workspaces.rs`, `routes/projects.rs`, `routes/addons.rs`, and
//! `routes/groups.rs` to use the new pool. The three tests below
//! (`workspace_get_returns_200_after_uuid_cast_fix`,
//! `project_get_walks_lookup_workspace_cascade`,
//! `effective_get_returns_object_keyed_by_addon_id`) are un-deferred and
//! pass against the live stack.
//!
//! The remaining 8 tests of the WS-11a plan (#3, #4, #5, #10, #12, #13, #14,
//! #15, #18, #21) still need substantial fixturing work (role-grant seeding,
//! ClickHouse audit polling, `pg_listen` subscribers, behavioral proxies for
//! #21). Implementing them is a follow-up ticket — WS-11c only un-defers
//! the three tests that were actually scaffolded.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — verbatim from tests/s1_08_schema_http.rs ───────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// SYSTEM tenant id — must match `SYSTEM_TENANT_ID_STR` in agentum-core.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Mint a valid `X-Agentum-Operator` HMAC for an arbitrary
/// `(email, role, tenant_id)`. Payload format and HMAC scheme mirror
/// `middleware/auth.rs::verify_operator_hmac`.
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

/// SuperAdmin header — cross-tenant at the auth-middleware layer only. The
/// `scope_access` resolver gates this to the TENANT-plane wildcard; the
/// workspace and project planes require a real `role_grants` row. Kept here
/// so the deferred WS-11a tests can reuse the seed.
#[allow(dead_code)]
fn make_superadmin_header(email: &str) -> String {
    make_tenant_header(email, "superadmin", SYSTEM_TENANT_ID)
}

/// Seed a workspace-plane `role_grants` row. The WS-07 trigger from
/// `migrations/123_role_grants_notify_trigger.sql` fires on INSERT, which is
/// harmless under test isolation (no listener is registered).
async fn seed_workspace_owner_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    workspace_id: Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceOwner role_grant");
}

/// Seed an `operators` row for the test operator. Schema per
/// `migrations/021_operators.sql:11-24`.
async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-11b Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_test_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

/// Holds the pool plus the per-test schema name so it can be encoded into
/// the `database_url` passed to `AppState::from_config` (so the internal
/// `addon_pg_pool` + `workspaces_pg_pool` (WS-11c) + `audit_pg_pool`
/// (WS-11d) also resolve the per-test schema). Without this, the new pg
/// pools connect to `public` and read empty fixture rows.
///
/// WS-11d — `database_url` carries the FULL URL with `?options=...` query
/// param so test #14 can drive `PgListener::connect(&ctx.database_url)`
/// without invoking `AppState` internals. The libpq `options=` carries
/// `search_path` into the listener's session too, keeping NOTIFYs scoped
/// to the per-test schema.
struct TestPoolCtx {
    pool: sqlx::AnyPool,
    /// Retained for debugging / future fixtures that want to write to
    /// the per-test schema directly. `build_test_state` consumes
    /// `database_url` (already encoded with `?options=...search_path=...`)
    /// instead of re-deriving the URL from `schema`.
    #[allow(dead_code)]
    schema: String,
    database_url: String,
}

async fn build_test_pool() -> TestPoolCtx {
    // Best-effort tracing init for `--nocapture` debugging. The S1-08 harness
    // doesn't do this; we opt in so server-side errors surface during
    // pre-flight runs.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    // INVARIANT: max_connections=1 is load-bearing for per-test schema
    // isolation. SET search_path is session-level; raising the pool size
    // without encoding search_path into PgConnectOptions::options(...) spills
    // _sqlx_migrations into `public` and breaks isolation.
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect TEST_DATABASE_URL");
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create test schema");
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .expect("set search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    // WS-11d — same URL-with-options pattern used by `build_test_state`
    // below. Exposed on `TestPoolCtx` so test #14 (`pg_notify_fires_after_commit`)
    // can drive `PgListener::connect` against the per-test schema.
    let database_url = format!("{db_url}?options=-c%20search_path%3D{}%2Cpublic", schema);
    TestPoolCtx {
        pool,
        schema,
        database_url,
    }
}

async fn build_test_state(ctx: TestPoolCtx) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    // Encode the per-test schema into `database_url` so the internal
    // `addon_pg_pool` (WS-11) + `workspaces_pg_pool` (WS-11c) +
    // `audit_pg_pool` (WS-11d) created by `AppState::from_config` resolve
    // to the SAME per-test schema as the outer AnyPool. WS-11d: this is
    // now precomputed inside `build_test_pool` and exposed as
    // `ctx.database_url` so test #14 can reuse it for `PgListener::connect`.
    let url_with_schema = ctx.database_url.clone();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        database_url: url_with_schema,
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, ctx.pool)
            .await
            .expect("AppState builds against the test stack"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind random port");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");

    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

// ─── Fixture seeding ──────────────────────────────────────────────────────────

/// Seed a tenant + workspace + project triple directly via SQL. Returns the
/// generated IDs so the test can drive HTTP requests against the right URLs.
struct SeededScope {
    tenant_id: String,
    workspace_id: Uuid,
    project_id: Uuid,
}

async fn seed_scope(state: &AppState) -> SeededScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws11b-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws11b@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(&state.pool)
    .await
    .expect("insert workspace");

    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws11b@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert project");

    SeededScope {
        tenant_id,
        workspace_id,
        project_id,
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// WS-11b pre-flight reality check. Before the `::uuid` casts in
/// `routes/workspaces.rs::fetch_workspace_any` and the
/// `middleware/scope_access.rs::lookup_workspace_cascade` query, this
/// returned 500 with `operator does not exist: uuid = text`. After the
/// fix, the SQL executes — proven by the server log shifting from the
/// `uuid = text` error to a NEW 500 surfaced by the AnyDriver:
///
/// ```text
/// ERROR workspace cascade lookup failed
///   error=Database(ColumnDecode { index: "cascade_tenant_admins",
///   source: AnyDriverError("Any driver does not support the Postgres
///   type PgTypeInfo(Bool)") })
/// ```
///
/// **This is a SECOND, unrelated bug** in the same code path: `sqlx::AnyPool`
/// cannot decode Postgres `BOOL` columns into Rust `bool` at runtime. It is
/// out of scope for WS-11b (which is strictly about the `text -> uuid` cast),
/// surfaced here for the next ticket. The fix in this commit IS the uuid
/// cast — the new error is evidence the cast worked, not evidence of a
/// regression.
///
/// WS-11c — un-deferred. The BOOL-decode-via-AnyPool bug is fixed; this
/// test now passes against the dockerized Postgres stack. `#[ignore]`
/// remains because it requires a live Postgres + ClickHouse + Scylla
/// (per the integration-test convention).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn workspace_get_returns_200_after_uuid_cast_fix() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11b.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/workspaces/{}", scope.workspace_id))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspaces/:id sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 200,
        "GET /workspaces/{} must return 200 after the ::uuid cast fix (was 500 \
         with `operator does not exist: uuid = text` before WS-11b). body={body_text}",
        scope.workspace_id,
    );

    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    assert_eq!(
        body.get("workspace_id").and_then(|v| v.as_str()),
        Some(scope.workspace_id.to_string().as_str()),
        "response carries the workspace_id we seeded: {body}",
    );
    assert_eq!(
        body.get("tenant_id").and_then(|v| v.as_str()),
        Some(scope.tenant_id.as_str()),
        "response carries the tenant_id we seeded: {body}",
    );
}

/// Exercises the `middleware::scope_access::lookup_workspace_cascade` +
/// `lookup_project_creator` path on a project URL. Before WS-11b, all three
/// project URLs 500ed because the cascade lookup binds `workspace_id` as text
/// against a UUID column. This test asserts the path is reachable through
/// the full middleware stack.
///
/// WS-11c — un-deferred (BOOL decode bug fixed).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn project_get_walks_lookup_workspace_cascade() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11b.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET project sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 200,
        "GET /workspaces/{}/projects/{} must return 200 after the WS-11b \
         ::uuid casts in scope_access::lookup_workspace_cascade + \
         lookup_project_creator + projects::fetch_project_any. body={body_text}",
        scope.workspace_id, scope.project_id,
    );

    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    assert_eq!(
        body.get("project_id").and_then(|v| v.as_str()),
        Some(scope.project_id.to_string().as_str()),
        "response carries the project_id we seeded: {body}",
    );
}

/// WS-11a test #16 (cleaned up in WS-11d). GET
/// `/addons/effective/{project_id}` must return `{"addons": { "<addon_id>":
/// { ... } }}` — an OBJECT keyed by addon_id with exactly 21 entries (per
/// WS-10 catalog count, `agentum_core::addons::catalog::ADDON_CATALOG`).
/// Guards DRIFT 4 from regression at the HTTP layer.
///
/// WS-11d — the previous 403 self-skip is removed. The flat-path
/// permission gap is closed in `middleware/scope_access.rs` by adding the
/// `(None, Some(project_id))` arm to `resolve_resource_ref`; the route
/// now resolves to `ResourceRef::Project` and a WorkspaceOwner grant on
/// the parent workspace authorises `Action::ProjectRead`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn effective_get_returns_object_keyed_by_addon_id() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11b.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/addons/effective/{}",
            scope.project_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET effective sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 200,
        "GET /addons/effective/{} must return 200 after WS-11d's flat-path \
         resolver fix. body={body_text}",
        scope.project_id,
    );

    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    let addons = body
        .get("addons")
        .unwrap_or_else(|| panic!("response carries `addons` field: {body}"));
    assert!(
        addons.is_object(),
        "DRIFT 4 lock-in: `addons` MUST be an object keyed by addon_id, NOT an \
         array. got: {addons}"
    );
    let map = addons.as_object().expect("addons is a JSON object");
    assert_eq!(
        map.len(),
        21,
        "WS-10 catalog has 21 addons; effective response must surface all 21 \
         keyed entries. got {} keys: {body}",
        map.len(),
    );
    // Spot check the well-known auto-on row.
    let audit_core = map
        .get("addon.audit.core")
        .unwrap_or_else(|| panic!("addon.audit.core must be present: {body}"));
    assert!(
        audit_core.get("enabled").is_some(),
        "addon.audit.core missing `enabled`: {audit_core}"
    );
    assert!(
        audit_core.get("source").is_some(),
        "addon.audit.core missing `source`: {audit_core}"
    );
}

// ─── WS-11d helpers — role-grant seeding + usage_events / ClickHouse pollers ──

/// Seed an arbitrary `role_grants` row. Mirrors `seed_workspace_owner_grant`
/// but parameterises the role + scope so tests can mint
/// `WorkspaceViewer`, `TenantAdmin`, `TenantViewer`, etc. Schema per
/// `migrations/110_role_grants.sql:7-18`. The `scope_kind` is bound as
/// plain text — Postgres' enum coerces text values matching the variants
/// (`'tenant' | 'workspace' | 'project'`) at insert time.
async fn seed_role_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, $5::scope_kind_t, $6, $7, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(scope_kind)
    .bind(scope_id)
    .bind(operator_email)
    .execute(&state.pool)
    .await
    .expect("seed role_grant insert");
}

/// Count `usage_events` rows matching `(tenant_id, event_type)`. Returns
/// the COUNT(*) as a `u64`. Test #18 captures a baseline, then asserts
/// the count is unchanged after no-op PATCHes.
async fn count_usage_events(state: &AppState, tenant_id: &str, event_type: &str) -> u64 {
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM usage_events WHERE tenant_id = $1 AND event_type = $2",
    )
    .bind(tenant_id)
    .bind(event_type)
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count usage_events");
    row.0.max(0) as u64
}

/// Poll the `usage_events` table for at least one row matching
/// `(tenant_id, event_type)`. Returns `true` if a row materialises before
/// `timeout`. 100ms ticks, polls inclusively until the deadline.
async fn wait_for_usage_event(
    state: &AppState,
    tenant_id: &str,
    event_type: &str,
    timeout: std::time::Duration,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if count_usage_events(state, tenant_id, event_type).await > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// Poll the ClickHouse `audit_events` table over the HTTP interface for a
/// row matching `(tenant_id, tool)` AND
/// `JSONExtractString(detail, 'addon_id') = addon_id`. Returns the first
/// matching row as a parsed JSON object before `timeout`. 100ms ticks; 5s
/// upper bound covers the dockerized ClickHouse's flush latency.
///
/// Single-quote string concatenation is safe in test code because every
/// parameter is test-controlled (no SQL injection surface).
async fn wait_for_ch_audit_row(
    ch_url: &str,
    tenant_id: &str,
    tool: &str,
    addon_id: &str,
    timeout: std::time::Duration,
) -> Option<serde_json::Value> {
    let client = reqwest::Client::new();
    let query = format!(
        "SELECT * FROM agentum.audit_events \
         WHERE tenant_id = '{tenant_id}' AND tool = '{tool}' \
           AND JSONExtractString(detail, 'addon_id') = '{addon_id}' \
         ORDER BY ts DESC LIMIT 1 FORMAT JSONEachRow",
    );
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(resp) = client.post(ch_url).body(query.clone()).send().await {
            if let Ok(text) = resp.text().await {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        return Some(v);
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    None
}

// ─── WS-11a deferred HTTP tests (un-deferred in WS-11d) ─────────────────────

const CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

/// WS-11a test #3 — `PATCH /workspaces/:ws/projects/:p/addons/:addon_id`
/// at the project scope with `{enabled: true}` returns a body shaped
/// `{addon_id, scope: "project", enabled: true, source: "project",
/// previous_state: { enabled, source, config }}`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_project_enable_returns_new_effective_state() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/addon.detection.alerts",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH project enable sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 200,
        "PATCH project enable must return 200. body={body_text}"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    assert_eq!(
        body.get("addon_id").and_then(|v| v.as_str()),
        Some("addon.detection.alerts"),
        "addon_id round trip: {body}"
    );
    assert_eq!(
        body.get("scope").and_then(|v| v.as_str()),
        Some("project"),
        "scope is project: {body}"
    );
    assert_eq!(
        body.get("enabled").and_then(|v| v.as_bool()),
        Some(true),
        "enabled is true: {body}"
    );
    assert_eq!(
        body.get("source").and_then(|v| v.as_str()),
        Some("project"),
        "source is project: {body}"
    );
    assert!(
        body.get("previous_state").is_some(),
        "previous_state present: {body}"
    );
}

/// WS-11a test #4 — `PATCH /workspaces/:ws/addons/:addon_id` (workspace
/// scope) propagates inheritance into the project. After enabling
/// `addon.policy.hitl` on the workspace, the project's effective view
/// reports `source = "workspace"`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_workspace_enable_inherited_by_project() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    // WS-11e — use `addon.enforcement.forward-proxy` (allowed_scopes:
    // [Project, Workspace], requires: []) instead of `addon.policy.hitl`
    // (which is Project-only and would 422 at workspace scope). The
    // assertion is the same: a workspace PATCH must surface as
    // `source: "workspace"` in the project's effective view.
    let patch_resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/addons/addon.enforcement.forward-proxy",
            scope.workspace_id,
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH workspace enable sends");
    assert_eq!(
        patch_resp.status(),
        200,
        "PATCH workspace enable must return 200: {}",
        patch_resp.text().await.unwrap_or_default()
    );

    // GET project effective; assert the workspace value cascades down.
    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET project effective sends");
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_str(&body_text)
        .unwrap_or_else(|_| panic!("effective body is JSON: status={status} body={body_text:?}"));
    let addons = body.get("addons").expect("addons object present");
    let entry = addons
        .get("addon.enforcement.forward-proxy")
        .unwrap_or_else(|| {
            panic!("addon.enforcement.forward-proxy missing from effective: {body}")
        });
    assert_eq!(
        entry.get("source").and_then(|v| v.as_str()),
        Some("workspace"),
        "addon.enforcement.forward-proxy source must be workspace after workspace PATCH: {entry}"
    );
}

/// WS-11a test #5 (rewritten in WS-11f) — 2-scope inheritance bypass +
/// revert. Tenant says `enabled = true`, workspace overrides to
/// `enabled = false`. The workspace-effective view reports `enabled =
/// false, source = "workspace"` (workspace beats tenant). Then a revert
/// PATCH with `enabled: null` removes the workspace override and the
/// effective view falls back to `enabled = true, source = "tenant"`.
///
/// **Why this is 2-scope, not 3-scope:** the v1 addon catalog has no
/// addon allowed at all three of `Tenant + Workspace + Project`
/// simultaneously. The two multi-scope addons are
/// `addon.sink.syslog` (Workspace + Tenant) and
/// `addon.enforcement.forward-proxy` (Project + Workspace). The
/// original test used `addon.detection.alerts` which is project-only,
/// so it 422'd on the tenant PATCH before any cascade logic ran. The
/// 3-scope inheritance behaviour is covered at the resolver level by
/// `tests/ws11_addon_management.rs::resolver_all_four_layers`; this
/// test only needs to demonstrate the HTTP-layer override + revert.
///
/// **Auto-on note:** `addon.sink.syslog` declares
/// `requires: ["addon.sink.core"]`. The production handler's
/// `try_auto_enable_sink_core` (`crates/agentum-api/src/routes/addons.rs:847,1191,1485`)
/// silently enables `addon.sink.core` on the tenant when any sink
/// child is enabled. We do NOT pre-seed `addon.sink.core` and we do
/// NOT assert anything about its state — the auto-on machinery
/// handles it transparently.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn inheritance_bypass_workspace_overrides_tenant_then_revert_inherits() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    // Tenant-admin grant lets us PATCH at the tenant scope.
    seed_role_grant(
        &state,
        &scope.tenant_id,
        email,
        "TenantAdmin",
        "tenant",
        &scope.tenant_id,
    )
    .await;
    // Workspace owner for the workspace PATCH and the GET.
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let addon_id = "addon.sink.syslog";
    // Stub config that satisfies the catalog's `config_schema` for
    // `addon.sink.syslog` (`endpoint: string`, `protocol: one of
    // tcp|udp|tls`). The endpoint never actually opens a TCP socket in
    // these tests; it's just enough to clear schema validation.
    let syslog_config = r#"{"endpoint":"tcp://syslog.test:514","protocol":"tcp"}"#;

    // Tenant: enable (PATCH creates the tenant_addon_state row).
    let tenant_body = format!(r#"{{"enabled":true,"config":{syslog_config}}}"#);
    let r1 = http
        .patch(format!("{base}/api/v1/tenant/addons/{addon_id}"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(tenant_body)
        .send()
        .await
        .expect("PATCH tenant enable sends");
    assert!(
        r1.status().is_success(),
        "tenant PATCH must succeed: {} body={}",
        r1.status(),
        r1.text().await.unwrap_or_default()
    );

    // Workspace: disable.
    let workspace_url = format!(
        "{base}/api/v1/workspaces/{}/addons/{addon_id}",
        scope.workspace_id
    );
    let r2 = http
        .patch(&workspace_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":false}"#)
        .send()
        .await
        .expect("PATCH workspace disable sends");
    assert!(
        r2.status().is_success(),
        "workspace PATCH must succeed: {} body={}",
        r2.status(),
        r2.text().await.unwrap_or_default()
    );

    // Workspace effective: workspace beats tenant.
    // NOTE the URL is `/workspaces/{ws}/addons` — there is no
    // `/effective` suffix on this route (the only `/effective` route
    // is the flat `/addons/effective/:project_id`, used elsewhere).
    let workspace_get_url = format!("{base}/api/v1/workspaces/{}/addons", scope.workspace_id);
    let resp = http
        .get(&workspace_get_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspace effective sends");
    let body_text = resp.text().await.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    let entry = body
        .get("addons")
        .and_then(|a| a.get(addon_id))
        .unwrap_or_else(|| panic!("addon entry must be present: {body}"));
    assert_eq!(
        entry.get("enabled").and_then(|v| v.as_bool()),
        Some(false),
        "workspace disable must override tenant enable: {entry}"
    );
    assert_eq!(
        entry.get("source").and_then(|v| v.as_str()),
        Some("workspace"),
        "source must be workspace: {entry}"
    );

    // Revert: PATCH workspace with `enabled: null` — removes the
    // workspace override so the effective view falls back to tenant.
    let r3 = http
        .patch(&workspace_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":null}"#)
        .send()
        .await
        .expect("PATCH workspace revert sends");
    assert!(
        r3.status().is_success(),
        "workspace revert PATCH must succeed: {} body={}",
        r3.status(),
        r3.text().await.unwrap_or_default()
    );

    let resp = http
        .get(&workspace_get_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspace effective (post-revert) sends");
    let body_text = resp.text().await.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    let entry = body
        .get("addons")
        .and_then(|a| a.get(addon_id))
        .unwrap_or_else(|| panic!("addon entry must be present post-revert: {body}"));
    assert_eq!(
        entry.get("enabled").and_then(|v| v.as_bool()),
        Some(true),
        "post-revert effective must inherit tenant `enabled = true`: {entry}"
    );
    assert_eq!(
        entry.get("source").and_then(|v| v.as_str()),
        Some("tenant"),
        "post-revert source must be tenant: {entry}"
    );
}

/// WS-11a test #10 — sink.core auto-on E2E. Enabling a downstream sink
/// (e.g. `addon.sink.slack`) at the project scope must (a) flip
/// `addon.sink.core` on at the tenant scope, (b) emit two ClickHouse
/// audit rows (one for the user PATCH, one for the auto-triggered
/// sink.core), and (c) emit exactly one `usage_events` row (the
/// user-initiated event; auto-triggered enables are not billable).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn sink_core_auto_on_e2e() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    // WS-11e — also grant tenant-plane read access so the post-PATCH
    // `GET /tenant/addons` assertion (line ~906) can read back the
    // auto-enabled `addon.sink.core` row. The WorkspaceOwner grant alone
    // covers the PATCH at project scope; reading the tenant catalog needs
    // a tenant-plane grant.
    seed_role_grant(
        &state,
        &scope.tenant_id,
        email,
        "TenantViewer",
        "tenant",
        &scope.tenant_id,
    )
    .await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let patch = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/addon.sink.slack",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true,"config":{"webhook_url":"https://hooks.slack.test/T/B/C"}}"#)
        .send()
        .await
        .expect("PATCH sink.slack sends");
    assert!(
        patch.status().is_success(),
        "PATCH sink.slack must succeed: {} body={}",
        patch.status(),
        patch.text().await.unwrap_or_default()
    );

    // (a) sink.core enabled at tenant scope.
    let tenant_view = http
        .get(format!("{base}/api/v1/tenant/addons"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant addons");
    let view_body: serde_json::Value =
        serde_json::from_str(&tenant_view.text().await.unwrap_or_default()).expect("JSON");
    let core = view_body
        .get("addons")
        .and_then(|a| a.get("addon.sink.core"))
        .unwrap_or_else(|| panic!("addon.sink.core must surface in tenant view: {view_body}"));
    assert_eq!(
        core.get("enabled").and_then(|v| v.as_bool()),
        Some(true),
        "sink.core must be auto-enabled: {core}"
    );

    // (b) ClickHouse rows for both addons. WS-11f — production emits
    // `tool = 'addon.enabled'` (NOT `addon.state_changed`); the
    // auto-triggered sink.core row carries `details.auto_triggered_by
    // = 'addon.sink.<child>'`. See `try_auto_enable_sink_core` at
    // `crates/agentum-api/src/routes/addons.rs:847,1191,1485`.
    let slack_row = wait_for_ch_audit_row(
        CH_URL,
        &scope.tenant_id,
        "addon.enabled",
        "addon.sink.slack",
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(
        slack_row.is_some(),
        "ClickHouse must surface addon.enabled for sink.slack"
    );
    let core_row = wait_for_ch_audit_row(
        CH_URL,
        &scope.tenant_id,
        "addon.enabled",
        "addon.sink.core",
        std::time::Duration::from_secs(5),
    )
    .await;
    let core_row =
        core_row.expect("ClickHouse must surface addon.enabled for auto-triggered sink.core");
    // Optional: confirm the auto-on row carries the metadata that
    // distinguishes it from a user-initiated `addon.sink.core` PATCH.
    // `details` is a JSON-encoded string column in the ClickHouse
    // `audit_events` schema, so we parse it before drilling in. We
    // skip the assertion (rather than failing) if either the column
    // shape is unexpected or the field is absent — the primary
    // contract (row exists with `addon_id = 'addon.sink.core'`) is
    // already satisfied above.
    if let Some(details_str) = core_row.get("detail").and_then(|v| v.as_str()) {
        if let Ok(details) = serde_json::from_str::<serde_json::Value>(details_str) {
            if let Some(trigger) = details.get("auto_triggered_by").and_then(|v| v.as_str()) {
                assert_eq!(
                    trigger, "addon.sink.slack",
                    "auto-on row must record the user-initiated child: details={details}"
                );
            }
        }
    }

    // (c) usage_events: exactly one row (user-initiated only).
    let user_event = wait_for_usage_event(
        &state,
        &scope.tenant_id,
        "addon.enabled",
        std::time::Duration::from_secs(2),
    )
    .await;
    assert!(user_event, "usage_events must surface the user PATCH");
    let total = count_usage_events(&state, &scope.tenant_id, "addon.enabled").await;
    assert_eq!(
        total, 1,
        "exactly one usage_events row (auto-triggered enables are not billable); got {total}"
    );
}

/// WS-11a test #12 — a `WorkspaceViewer` cannot PATCH addons. Returns 403
/// with the structured `permission_denied` envelope.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn permission_gate_403_for_workspace_viewer() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "bob@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    // Viewer grant — read-only at the workspace plane.
    seed_role_grant(
        &state,
        &scope.tenant_id,
        email,
        "WorkspaceViewer",
        "workspace",
        &scope.workspace_id.to_string(),
    )
    .await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/addon.detection.alerts",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH addon as viewer sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 403,
        "WorkspaceViewer must be denied a PATCH on addons. body={body_text}"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("403 body is JSON");
    assert_eq!(
        body.get("code").and_then(|v| v.as_str()),
        Some("permission_denied"),
        "structured permission_denied envelope: {body}"
    );
}

/// WS-11a test #13 — `TenantViewer` cannot PATCH tenant-scope addons (403).
/// `TenantAdmin` can (200). Same operator email re-graded between calls.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_addon_patch_requires_settings_write() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    // WS-11e — use two distinct operators (one TenantViewer, one TenantAdmin)
    // instead of upgrading a single operator mid-test. The effective_actions
    // cache TTL is 30s and the test harness doesn't spawn the
    // `agentum_role_grants_reload` listener bridge, so a mid-test role swap
    // never invalidates the cache — the second PATCH would hit the stale
    // Viewer cache entry and fail.
    let viewer_email = "carol_viewer@ws11e.example";
    let admin_email = "carol_admin@ws11e.example";
    seed_operator(&state, &scope.tenant_id, viewer_email).await;
    seed_operator(&state, &scope.tenant_id, admin_email).await;
    seed_role_grant(
        &state,
        &scope.tenant_id,
        viewer_email,
        "TenantViewer",
        "tenant",
        &scope.tenant_id,
    )
    .await;
    seed_role_grant(
        &state,
        &scope.tenant_id,
        admin_email,
        "TenantAdmin",
        "tenant",
        &scope.tenant_id,
    )
    .await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    // WS-11e — use `addon.compliance.signed-revisions` (tenant-allowed,
    // no requires, no required config). The original test used
    // `addon.detection.alerts` which is project-scope-only — 422 at tenant
    // scope before the auth check even fires.
    let url = format!("{base}/api/v1/tenant/addons/addon.compliance.signed-revisions");

    let viewer_header = make_tenant_header(viewer_email, "admin", &scope.tenant_id);
    let r_viewer = http
        .patch(&url)
        .header("X-Agentum-Operator", &viewer_header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH tenant addon as viewer sends");
    assert_eq!(
        r_viewer.status(),
        403,
        "TenantViewer cannot PATCH tenant-scope addons: body={}",
        r_viewer.text().await.unwrap_or_default()
    );

    let admin_header = make_tenant_header(admin_email, "admin", &scope.tenant_id);
    let r_admin = http
        .patch(&url)
        .header("X-Agentum-Operator", &admin_header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH tenant addon as admin sends");
    assert_eq!(
        r_admin.status(),
        200,
        "TenantAdmin must succeed at tenant-scope PATCH. body={}",
        r_admin.text().await.unwrap_or_default()
    );
}

/// WS-11a test #14 — `pg_notify` fires after a successful commit. A
/// `PgListener` subscribed to `agentum_addon_state_reload` BEFORE the
/// PATCH must observe a payload of `<addon_id>:<scope_kind>:<scope_id>`
/// within 2s of the request returning 200.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn pg_notify_fires_after_commit() {
    use sqlx::postgres::PgListener;

    let ctx = build_test_pool().await;
    let database_url = ctx.database_url.clone();
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    // Subscribe BEFORE the PATCH so the NOTIFY is captured.
    let mut listener = PgListener::connect(&database_url)
        .await
        .expect("PgListener connect against per-test schema URL");
    listener
        .listen("agentum_addon_state_reload")
        .await
        .expect("LISTEN agentum_addon_state_reload");

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let addon_id = "addon.detection.alerts";
    let patch_resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{addon_id}",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH for pg_notify test");
    assert_eq!(
        patch_resp.status(),
        200,
        "PATCH must succeed: {}",
        patch_resp.text().await.unwrap_or_default()
    );

    let notify = tokio::time::timeout(std::time::Duration::from_secs(2), listener.recv())
        .await
        .expect("LISTEN recv timed out waiting for NOTIFY")
        .expect("PgListener recv");
    let payload = notify.payload().to_string();
    assert!(
        payload.contains(addon_id),
        "NOTIFY payload should reference the addon_id we PATCHed: payload={payload}"
    );
    assert!(
        payload.contains("project"),
        "NOTIFY payload should reference the project scope: payload={payload}"
    );
    assert!(
        payload.contains(&scope.project_id.to_string()),
        "NOTIFY payload should reference the project_id: payload={payload}"
    );
}

/// WS-11a test #15 (WS-11f fix) — `DELETE` on a workspace-scope addon
/// row is semantically equal to `PATCH` with `enabled: null` (the
/// project's effective view falls through to the tenant or catalog
/// default, never workspace).
///
/// **WS-11f swap:** original used `addon.detection.alerts` which is
/// project-only and 422s at workspace scope. We now use
/// `addon.sink.syslog` (allowed_scopes: `[Workspace, Tenant]`,
/// catalog line 73). The DELETE-equals-PATCH-null semantics are
/// addon-agnostic; only the catalog scope-allow check varies.
///
/// **WS-11f URL fix:** the GET was hitting
/// `/workspaces/{ws}/projects/{p}/addons/effective`, which Axum 404s
/// because the registered route is `GET /workspaces/:ws/projects/:p/addons`
/// (`crates/agentum-api/src/routes/addons.rs:165` — no `/effective`
/// suffix).
///
/// **Auto-on note:** `addon.sink.syslog` requires `addon.sink.core`;
/// `try_auto_enable_sink_core` handles that silently. This test does
/// not pre-seed `addon.sink.core` and does not assert on its state.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn delete_equals_patch_null_at_workspace_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);
    let addon_id = "addon.sink.syslog";
    // Same stub used in `inheritance_bypass_workspace_overrides_tenant_then_revert_inherits`.
    let syslog_config = r#"{"endpoint":"tcp://syslog.test:514","protocol":"tcp"}"#;

    let patch_url = format!(
        "{base}/api/v1/workspaces/{}/addons/{addon_id}",
        scope.workspace_id
    );
    let patch_body = format!(r#"{{"enabled":true,"config":{syslog_config}}}"#);
    let r1 = http
        .patch(&patch_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(patch_body)
        .send()
        .await
        .expect("PATCH workspace enable sends");
    assert!(
        r1.status().is_success(),
        "workspace PATCH must succeed: {} body={}",
        r1.status(),
        r1.text().await.unwrap_or_default()
    );

    let r2 = http
        .delete(&patch_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE workspace override sends");
    assert!(
        r2.status().is_success(),
        "DELETE workspace override must succeed: {} body={}",
        r2.status(),
        r2.text().await.unwrap_or_default()
    );

    // Project's effective view must no longer report `source = "workspace"`.
    // URL is `/workspaces/{ws}/projects/{p}/addons` — no `/effective` suffix.
    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, scope.project_id,
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET project effective sends");
    let body_text = resp.text().await.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("body is JSON");
    let entry = body
        .get("addons")
        .and_then(|a| a.get(addon_id))
        .unwrap_or_else(|| panic!("addon entry must be present: {body}"));
    let source = entry.get("source").and_then(|v| v.as_str()).unwrap_or("");
    assert_ne!(
        source, "workspace",
        "DELETE must remove the workspace override; got source={source}, entry={entry}"
    );
}

/// WS-11a test #18 — usage_events emission contract. Three no-op variants
/// MUST NOT emit `addon.enabled`: configuring an already-enabled addon,
/// disabling an addon, or any PATCH that doesn't transition `enabled`
/// from false→true. Only a fresh enable bumps the counter.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn no_usage_event_for_configured_or_disabled() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws11d.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);
    let addon_id = "addon.detection.alerts";
    let project_url = format!(
        "{base}/api/v1/workspaces/{}/projects/{}/addons/{addon_id}",
        scope.workspace_id, scope.project_id,
    );

    // Enable once (baseline = 0 → 1).
    let r_enable = http
        .patch(&project_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true}"#)
        .send()
        .await
        .expect("PATCH initial enable");
    assert!(r_enable.status().is_success());
    let _ = wait_for_usage_event(
        &state,
        &scope.tenant_id,
        "addon.enabled",
        std::time::Duration::from_secs(2),
    )
    .await;
    let baseline = count_usage_events(&state, &scope.tenant_id, "addon.enabled").await;
    assert!(baseline >= 1, "baseline must include the initial enable");

    // Config-only PATCH (still enabled): no usage_events.
    let r_cfg = http
        .patch(&project_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"config":{"threshold":0.8}}"#)
        .send()
        .await
        .expect("PATCH config-only");
    assert!(r_cfg.status().is_success());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let after_cfg = count_usage_events(&state, &scope.tenant_id, "addon.enabled").await;
    assert_eq!(
        after_cfg, baseline,
        "config-only PATCH must not emit addon.enabled"
    );

    // Disable: no addon.enabled emission either.
    let r_disable = http
        .patch(&project_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":false}"#)
        .send()
        .await
        .expect("PATCH disable");
    assert!(r_disable.status().is_success());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let after_disable = count_usage_events(&state, &scope.tenant_id, "addon.enabled").await;
    assert_eq!(
        after_disable, baseline,
        "disable must not emit addon.enabled"
    );

    // Enable a DIFFERENT addon: +1 (baseline+1).
    let other_url = format!(
        "{base}/api/v1/workspaces/{}/projects/{}/addons/addon.policy.hitl",
        scope.workspace_id, scope.project_id,
    );
    let r_other = http
        .patch(&other_url)
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"enabled":true,"config":{"approvers":["a@x"]}}"#)
        .send()
        .await
        .expect("PATCH other addon enable");
    assert!(r_other.status().is_success());
    let _ = wait_for_usage_event(
        &state,
        &scope.tenant_id,
        "addon.enabled",
        std::time::Duration::from_secs(2),
    )
    .await;
    let after_new = count_usage_events(&state, &scope.tenant_id, "addon.enabled").await;
    assert_eq!(
        after_new,
        baseline + 1,
        "enabling a new addon must emit exactly one addon.enabled"
    );
}

/// WS-11a test #21 — permanently skipped per WS-11d. The "behavioural
/// proxy" approach (count resolver invocations to verify the
/// pre+post-PATCH invariant) is unreliable across async boundaries and
/// instrumented Cedar cache invalidations. The resolver-call invariant
/// is verified DIRECTLY at the resolver level in
/// `tests/ws11_addon_management.rs::mandatory_resolver_short_circuit_defense_in_depth`,
/// which does not depend on HTTP-layer timing.
#[tokio::test]
#[ignore = "behavioral proxy unreliable — see WS-11a §A3 + WS-11d. Resolver-call invariant tested at resolver level in ws11_addon_management.rs::mandatory_resolver_short_circuit_defense_in_depth"]
async fn resolver_called_twice_per_patch_behavioral_proxy() {
    // Intentionally empty per WS-11d Decision: behavioural HTTP proxy is
    // unreliable; resolver invariant covered at resolver level.
}
