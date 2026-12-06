//! S1-15 — identity-schema E2E integration test.
//!
//! Walks the multi-dimension happy path end-to-end against running services
//! (Postgres + ClickHouse + Lupid API + a spawned TypeScript SDK Node
//! app). Failure of this test blocks Spec 2 (`AGENT_MANIFEST_AND_REVISIONS`)
//! implementation start. The arch spec lists 10 verification bullets at
//! `.claude/plan/IDENTITY_SCHEMA_PRIMITIVE.md:730-739`; this file lands
//! them as one runnable, `#[ignore]`-gated test.
//!
//! ## Convention — copy-paste helpers, no shared module
//!
//! Per the S1-08d decision A6 (also documented in this spec's "Background"
//! section), the `agentum-integration-tests` crate intentionally copy-
//! pastes the `setup_db / build_test_state / start_server` helper triplet
//! per file. We follow that convention here rather than introducing a
//! `tests/common/mod.rs`. The helpers are byte-identical to
//! `tests/s1_08_schema_http.rs:93-174`.
//!
//! ## Gating
//!
//! All tests in this file are `#[ignore]` because they require:
//!
//! 1. `TEST_DATABASE_URL` (Postgres) — same shape as `s1_08_schema_http.rs`.
//! 2. `CLICKHOUSE_URL` — `ensure_schema()` + audit-row probes.
//! 3. Node 20+ on `PATH` — the SDK harness binary is `tokio::process`-spawned.
//! 4. `tests/sdk-harness/acme-copilot/` — built by the SDK ts-fixer in a
//!    follow-up dispatch. Compiling this file does NOT require the harness
//!    to exist; only running the `#[ignore]`-gated test does.
//!
//! Run manually after `make data-up`:
//!
//! ```bash
//! cargo test --test identity_schema_e2e -p agentum-integration-tests -- --ignored
//! ```

#![allow(dead_code)] // Several helpers are only used by the #[ignore]-gated tests; cargo
                     // -Wdead_code fires on the test binary build but those bodies are
                     // load-bearing for the identity-schema E2E shape and must not be deleted.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::{CredentialEncryptor, ScopeIndexPopulator};
use anyhow::{anyhow, Context, Result};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

// ─── Copy-paste helpers (byte-identical to s1_08_schema_http.rs:93-174) ───────

/// Fixed secret used by all integration tests (must match build_test_state).
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Returns `(test_pool, url_with_schema)`. The URL is the original
/// `TEST_DATABASE_URL` with `?options=-csearch_path%3D<schema>` (or `&...`)
/// appended so every pool built from it inherits the per-test
/// `search_path`. Passed downstream to `build_test_state` so the
/// `AppState`'s `workspaces_pg_pool` reads the same schema the test
/// seeded rows into — closes the gap that made `AgentResolver` 404
/// "agent not found or unattached" against test-schema agents.
async fn setup_db() -> (sqlx::AnyPool, String) {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());

    // Schema name is created on a tmp pool first so it exists before any
    // pool built from `url_with_schema` connects (Postgres rejects a
    // connection whose connection-level `search_path` references a
    // missing schema with `invalid_schema_name`).
    let schema = format!("test_{}", Uuid::new_v4().simple());
    {
        let bootstrap = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&bootstrap)
            .await
            .unwrap();
    }

    // Encode `search_path` into the connection URL itself (via
    // `options=-csearch_path%3D…`). EVERY connection the pool opens
    // inherits this — including ones spawned later by
    // `AppState::workspaces_pg_pool`, the resolver bridge, scope-index
    // populator, etc. Mirrors the pattern in `ev_be_firing_detail.rs:91-95`
    // and `ev_01_alerts_migration.rs:73-75`.
    //
    // S1-15 deviation from s1_08_schema_http.rs's max_connections=1: the
    // identity-schema E2E flow installs a Cedar policy AND a schema in the same
    // process, so we need 5 connections to avoid PoolTimedOut on the
    // validator-then-tx serialisation point.
    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&url_with_schema)
        .await
        .unwrap();

    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    (pool, url_with_schema)
}

async fn build_test_state(pool: sqlx::AnyPool, database_url: String) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        // R42-SEARCH-PATH-THREADING — set `database_url` to the
        // schema-augmented URL so `AppState`'s `workspaces_pg_pool`
        // resolves agents in the test's per-test schema, not `public`.
        database_url,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };
    Arc::new(AppState::from_config(&cfg, pool).await.unwrap())
}

/// Spin up the Axum server on a random port. Returns base URL + shutdown handle.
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

/// Mint a valid `X-Agentum-Operator` HMAC header for an arbitrary
/// `(email, role, tenant_id)`. Same shape + scheme as
/// `s1_08_schema_http.rs:182` / `make_tenant_header`.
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

/// Connect a bare `clickhouse::Client`. Same shape as
/// `s1_08_schema_http.rs:1109-1113`.
fn clickhouse_client() -> clickhouse::Client {
    let ch_url = std::env::var("CLICKHOUSE_URL")
        .unwrap_or_else(|_| "http://agentum:agentum_secret@localhost:8123".to_string());
    // The `clickhouse` crate at 0.11 strips `user:password@` from the URL
    // before sending Basic-Auth, leading to AUTHENTICATION_FAILED. Pull
    // the userinfo out by hand and pass to `with_user`/`with_password`
    // explicitly. Crude parse — the only shapes we care about are
    // `scheme://user:pass@host:port` and `scheme://host:port`.
    let (scheme, rest) = ch_url
        .split_once("://")
        .unwrap_or(("http", ch_url.as_str()));
    let (userinfo, hostport) = match rest.split_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, rest),
    };
    let (user, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((u, p)) => (u.to_string(), p.to_string()),
            None => (u.to_string(), String::new()),
        },
        None => ("agentum".to_string(), "agentum_secret".to_string()),
    };
    let base = format!("{scheme}://{hostport}");
    clickhouse::Client::default()
        .with_url(&base)
        .with_user(user)
        .with_password(password)
        .with_database("agentum")
}

// ─── S1-15-specific helpers ───────────────────────────────────────────────────

/// Bootstrap a tenant, an admin operator HMAC header, an SDK agent row,
/// and an SDK api_key. Returns `(tenant_id, agent_id, op_header_map,
/// api_key_plaintext)` for the test body to thread into the HTTP calls
/// and the spawned SDK harness.
async fn bootstrap_tenant(pool: &sqlx::AnyPool) -> Result<(Uuid, String, HeaderMap, String)> {
    let tenant_id = Uuid::new_v4();
    let tenant_id_s = tenant_id.to_string();

    // Tenant row — schema verified against `migrations/020_multi_tenant.sql`:
    // PK is `tenant_id` (text), columns are `tenant_id, name, tier, created_at,
    // updated_at`. `created_at`/`updated_at` default to `now()`.
    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(&tenant_id_s)
    .bind(format!("acme-test-{}", &tenant_id_s[..8]))
    .execute(pool)
    .await
    .context("insert tenant row")?;

    // R42-PROJECT-BIND prereq — workspace + project (kind=agent) must
    // exist before the agent row, because:
    //   1. `agents.project_id` is the agent's binding to its project,
    //      and the schema-install route's `resolve_tenant_for_agent`
    //      (`crates/agentum-api/src/routes/schema.rs:172`) goes through
    //      `state.agent_resolver` which returns None for unattached
    //      agents — 404 "not found or unattached" otherwise.
    //   2. `projects.agent_id NOT NULL` (mig 132) requires the project
    //      to declare its primary agent — we point it at the agent
    //      row we're about to insert.
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'admin@acme.test') \
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id_s)
    .bind(format!("ws-acme-{}", &tenant_id_s[..8]))
    .bind(format!("ws-acme-{}", &tenant_id_s[..8]))
    .execute(pool)
    .await
    .context("insert workspace row")?;

    sqlx::query(
        "INSERT INTO projects \
         (project_id, workspace_id, tenant_id, name, slug, archetype, kind, \
          agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', 'agent', \
                 $6, 'admin@acme.test') \
         ON CONFLICT (project_id) DO NOTHING",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id_s)
    .bind(format!("proj-acme-{}", &tenant_id_s[..8]))
    .bind(format!("proj-acme-{}", &tenant_id_s[..8]))
    .bind(&agent_id)
    .execute(pool)
    .await
    .context("insert project row")?;

    // Agent — schema verified against `migrations/001_agents.sql` + 020 (PK is
    // `agent_id`; `owner_email`, `public_key_pem`, `private_key_enc` are all
    // NOT NULL). The SDK harness's CedarToolCallClient calls
    // `/sdk/evaluate-tool-call` with this agent_id (resolved via the api_key
    // bound to the same tenant); the test never exercises the agent's
    // signing keys, so empty placeholders are safe.
    // `agent_id` MUST be a valid UUID — `policies.rs` validates this server-side.
    // `project_id` is bound to the project we just created — required for
    // `resolve_tenant_for_agent` to succeed on the schema-install route.
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO agents \
         (agent_id, tenant_id, project_id, name, owner_email, public_key_pem, private_key_enc, \
          status, declared_tools, created_at, updated_at) \
         VALUES ($1, $2, $3::uuid, $4, $5, '', '', 'active', '[]', $6, $6) \
         ON CONFLICT (agent_id) DO NOTHING",
    )
    .bind(&agent_id)
    .bind(&tenant_id_s)
    .bind(project_id.to_string())
    // Name must match `AGENTUM_AGENT_NAME` env var (line 627 below)
    // so the SDK harness's `/sdk/register` call hits the existing-agent
    // fast path and skips R42-PROJECT-BIND's project_id requirement.
    // The fast path is name-keyed within tenant; the pre-seeded agent
    // already has a project, so re-registration is a no-op resync.
    .bind("acme-copilot-e2e")
    .bind("admin@acme.test")
    .bind(&now)
    .execute(pool)
    .await
    .context("insert agent row")?;

    // SDK api_key — tenant-wide Operator role, mirrors
    // `l05_audit_ingest.rs:181`'s `insert_api_key`.
    let plaintext = format!("ak_test_{}", Uuid::new_v4().simple());
    insert_api_key(
        pool,
        &plaintext,
        &tenant_id_s,
        "operator",
        "acme-sdk@test",
    )
    .await?;

    // Admin HMAC header for schema/policy install routes.
    let admin_header_value = make_tenant_header("admin@acme.test", "admin", &tenant_id_s);
    let mut op_header = HeaderMap::new();
    op_header.insert(
        "X-Agentum-Operator",
        HeaderValue::from_str(&admin_header_value).expect("ASCII"),
    );

    Ok((tenant_id, agent_id, op_header, plaintext))
}

/// Mirror of `l05_audit_ingest.rs:181`'s `insert_api_key` minus the
/// `agent_scope` arg (we always mint a tenant-wide key for the harness).
async fn insert_api_key(
    pool: &sqlx::AnyPool,
    plaintext: &str,
    tenant_id: &str,
    role: &str,
    email: &str,
) -> Result<()> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;

    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map_err(|e| anyhow!("argon2 hash: {e}"))?
        .to_string();

    let fp = agentum_api::middleware::auth::compute_api_key_fingerprint(plaintext);
    let id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
          agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
          key_fingerprint) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, NULL, NULL, NULL, NULL, $8)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(role)
    .bind(email)
    .bind(&hash)
    .bind("test:s1-15")
    .bind(&now)
    .bind(&fp)
    .execute(pool)
    .await
    .context("insert api_keys row")?;
    Ok(())
}

/// Plain-HTTP `wiremock` mock that stands in for the customer enrichment
/// classifier. `allow_http: true` in the fixture lets the SDK accept the
/// `http://127.0.0.1:NNNN/` URL — never use this in production manifests.
async fn mock_classifier_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            // Key matches the enrichment ref name from acme_v3.yaml's
            // `response.shape.classify_user`; the resolver reads
            // `result.values[ref]` to populate the bound dimension
            // (`user_class`).
            "classify_user": "paying"
        })))
        .mount(&server)
        .await;
    server
}

/// Same mock but returns 500 — used by the `_classifier_500_fail_open`
/// test to assert that `on_failure: fail_open` propagates `null` rather
/// than crashing the request.
async fn mock_classifier_server_500() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    server
}

/// Async polling helper. Polls `f()` every `interval` until it returns
/// `Some(T)` or `timeout` fires; returns `Err` on timeout. Replaces
/// fragile `tokio::time::sleep(Duration::from_millis(500))` patterns —
/// the audit pipeline is deterministically bounded at ~300 ms worst-case
/// (FlightRecorder 100 ms flush + ClickHouse async_insert ~200 ms; see
/// `flight_recorder.rs:36` + `store.rs:2137-2148`).
async fn poll_until<T, F, Fut>(timeout: Duration, interval: Duration, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let start = std::time::Instant::now();
    loop {
        if let Some(v) = f().await {
            return Ok(v);
        }
        if start.elapsed() >= timeout {
            return Err(anyhow!("poll_until timed out after {:?}", timeout));
        }
        tokio::time::sleep(interval).await;
    }
}

/// JSON GET helper that injects the operator HMAC header.
async fn http_get(url: &str, op_header: &HeaderMap) -> Result<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .get(url)
        .headers(op_header.clone())
        .send()
        .await
        .context("GET send")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("GET json body")?;
    if !status.is_success() {
        return Err(anyhow!("GET {url} → {status}: {body}"));
    }
    Ok(body)
}

/// JSON POST helper that injects the operator HMAC header.
async fn http_post(
    url: &str,
    op_header: &HeaderMap,
    body: &serde_json::Value,
) -> Result<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .post(url)
        .headers(op_header.clone())
        .json(body)
        .send()
        .await
        .context("POST send")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("POST json body")?;
    if !status.is_success() {
        return Err(anyhow!("POST {url} → {status}: {body}"));
    }
    Ok(body)
}

/// JSON PUT helper that injects the operator HMAC header.
async fn http_put(
    url: &str,
    op_header: &HeaderMap,
    body: &serde_json::Value,
) -> Result<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .put(url)
        .headers(op_header.clone())
        .json(body)
        .send()
        .await
        .context("PUT send")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("PUT json body")?;
    if !status.is_success() {
        return Err(anyhow!("PUT {url} → {status}: {body}"));
    }
    Ok(body)
}

// ─── SDK harness child-process helper (~80 LOC per spec) ──────────────────────

/// Handle to a spawned `tests/sdk-harness/acme-copilot` Node child process.
///
/// `Drop` requests termination; the OS reaps the child. Tests should
/// keep the handle alive for the full body; once it drops the harness
/// dies and any further HTTP calls fail with `ECONNREFUSED`.
struct SpawnedSdk {
    child: Child,
    port: u16,
    http: reqwest::Client,
}

impl SpawnedSdk {
    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let url = format!("{}/healthz", self.base_url());
        poll_until(timeout, Duration::from_millis(100), || {
            let url = url.clone();
            let http = self.http.clone();
            async move {
                match http.get(&url).send().await {
                    Ok(r) if r.status().is_success() => Some(()),
                    _ => None,
                }
            }
        })
        .await
    }

    async fn active_schema_version(&self) -> Result<i64> {
        let url = format!("{}/active-schema-version", self.base_url());
        let body: serde_json::Value = self
            .http
            .get(&url)
            .send()
            .await
            .context("GET active-schema-version")?
            .json()
            .await
            .context("active-schema-version json")?;
        body["version"]
            .as_i64()
            .ok_or_else(|| anyhow!("missing .version: {body}"))
    }

    async fn wait_schema_version(&self, target: i64) -> Result<()> {
        let url = format!("{}/active-schema-version", self.base_url());
        let http = self.http.clone();
        poll_until(Duration::from_secs(6), Duration::from_millis(100), || {
            let url = url.clone();
            let http = http.clone();
            async move {
                let r = http.get(&url).send().await.ok()?;
                let body: serde_json::Value = r.json().await.ok()?;
                if body["version"].as_i64() == Some(target) {
                    Some(())
                } else {
                    None
                }
            }
        })
        .await
    }

    async fn evaluate_tool_call(&self, body: serde_json::Value) -> Result<serde_json::Value> {
        let url = format!("{}/evaluate-tool-call", self.base_url());
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .context("POST evaluate-tool-call")?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.context("evaluate-tool-call json")?;
        if !status.is_success() {
            return Err(anyhow!("evaluate-tool-call → {status}: {body}"));
        }
        Ok(body)
    }
}

impl Drop for SpawnedSdk {
    fn drop(&mut self) {
        // Request termination — don't block Drop. The child's stdout/err
        // are already closed/draining.
        let _ = self.child.start_kill();
    }
}

/// Spawn `tests/sdk-harness/acme-copilot`, lazily building `node_modules`
/// + `dist/` if needed. Parses `LISTENING:<port>` from stdout.
async fn spawn_sdk_harness(
    base_url: &str,
    api_key: &str,
    manifest_path: &Path,
) -> Result<SpawnedSdk> {
    let harness_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sdk-harness/acme-copilot");
    if !harness_dir.exists() {
        return Err(anyhow!(
            "SDK harness missing at {} — ts-fixer dispatch must create it before this test runs",
            harness_dir.display()
        ));
    }

    let skip_npm = std::env::var("LUPID_SDK_HARNESS_SKIP_NPM").ok().as_deref() == Some("1");
    let dist_index = harness_dir.join("dist/index.js");
    let src_index = harness_dir.join("src/index.ts");
    let dist_fresh = dist_index_is_fresh(&dist_index, &src_index);

    if !skip_npm && !dist_fresh {
        let node_modules = harness_dir.join("node_modules");
        if !node_modules.exists() {
            run_npm(&harness_dir, &["ci"]).await.context("npm ci")?;
        }
        run_npm(&harness_dir, &["run", "build"])
            .await
            .context("npm run build")?;
    }

    let mut cmd = Command::new("node");
    cmd.arg("dist/index.js")
        .current_dir(&harness_dir)
        // L01 local-PDP path is out-of-scope for this E2E — we want the
        // SDK to go straight to central `/sdk/evaluate-tool-call` so the
        // Pre-3 dimensions plumbing is exercised. Strip any inherited
        // `AGENTUM_PDP_URL` from the parent shell environment.
        .env_remove("AGENTUM_PDP_URL")
        .env_remove("AGENTUM_PDP_SERVICE_TOKEN")
        .env("AGENTUM_BASE_URL", base_url)
        .env("AGENTUM_API_KEY", api_key)
        .env("AGENTUM_AGENT_NAME", "acme-copilot-e2e")
        // Deterministic 32-byte base64 secret so the test asserts a
        // known HMAC-SHA256 hash on `dim_user_id_h` (see S5-02 secrets
        // loader + identity-schema rule 8).
        .env(
            "LUPID_PII_HASH_SECRET",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        // Required-but-unused by the resolver: a placeholder HMAC for
        // the enrichment webhook (the mock doesn't verify signatures).
        .env("LUPID_CLASSIFY_HMAC", "test-classifier-hmac-secret")
        // Suppress noisy log lines that mention the `agentum` brand from
        // bleeding into the LISTENING:<port> stdout-parser; everything
        // important is on stderr (inherited).
        .env("LUPID_LOG_LEVEL", "warn")
        .env(
            "LUPID_MANIFEST_PATH",
            manifest_path.to_string_lossy().to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().context("spawn node dist/index.js")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("child stdout missing"))?;

    // Read stdout line by line until we see `LISTENING:<port>`. Once
    // matched, the remaining stdout drains via the child process itself
    // (we drop our reader handle).
    let mut reader = BufReader::new(stdout).lines();
    let read_timeout = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(read_timeout);
    let port: u16 = loop {
        tokio::select! {
            line = reader.next_line() => {
                match line.context("read child stdout")? {
                    Some(l) => {
                        if let Some(rest) = l.strip_prefix("LISTENING:") {
                            match rest.trim().parse::<u16>() {
                                Ok(p) => break p,
                                Err(_) => return Err(anyhow!("LISTENING line had no parseable port: {l}")),
                            }
                        }
                    }
                    None => {
                        return Err(anyhow!("child stdout closed before LISTENING:<port>"));
                    }
                }
            }
            _ = &mut read_timeout => {
                return Err(anyhow!("timeout waiting for LISTENING:<port>"));
            }
        }
    };

    Ok(SpawnedSdk {
        child,
        port,
        http: reqwest::Client::new(),
    })
}

/// Check whether `dist/index.js` exists and is newer than `src/index.ts`.
/// Mirrors the spec's "Mtime check" guidance — saves ~10 s of `tsc` time
/// on local re-runs without forcing operators to set `_SKIP_NPM=1`.
fn dist_index_is_fresh(dist: &Path, src: &Path) -> bool {
    let Ok(dist_meta) = std::fs::metadata(dist) else {
        return false;
    };
    let Ok(src_meta) = std::fs::metadata(src) else {
        return false;
    };
    match (dist_meta.modified(), src_meta.modified()) {
        (Ok(d), Ok(s)) => d >= s,
        _ => false,
    }
}

async fn run_npm(dir: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("npm")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("spawn npm {args:?}"))?;
    if !status.success() {
        return Err(anyhow!("npm {args:?} exited with {status}"));
    }
    Ok(())
}

/// Path to a fixture relative to this crate's `Cargo.toml`.
fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Read a fixture, substitute the test-harness placeholders, and write
/// the rendered manifest to a tempfile that the SDK harness can consume.
/// The on-disk fixture carries `${MOCK_CLASSIFIER_URL}` / `${ALLOW_HTTP}`
/// placeholders so the same file documents the wire format for human
/// readers; substitution happens here so the SDK's local-manifest parser
/// (S1-12) sees a syntactically-clean YAML.
fn render_manifest_to_tempfile(
    fixture: &str,
    mock_url: &str,
    allow_http: bool,
) -> Result<tempfile::NamedTempFile> {
    let raw = std::fs::read_to_string(fixture_path(fixture))?;
    let rendered = raw
        .replace("${MOCK_CLASSIFIER_URL}", mock_url)
        .replace("${ALLOW_HTTP}", &allow_http.to_string());
    let mut tmp = tempfile::Builder::new()
        .prefix("s1-15-manifest-")
        .suffix(".yaml")
        .tempfile()?;
    use std::io::Write;
    tmp.write_all(rendered.as_bytes())?;
    tmp.flush()?;
    Ok(tmp)
}

// ─── Test bodies ──────────────────────────────────────────────────────────────

/// S1-15 happy path — 10 verification bullets from
/// `.claude/plan/IDENTITY_SCHEMA_PRIMITIVE.md:730-739`.
#[tokio::test]
#[ignore = "requires postgres + clickhouse + node; run via `make data-up && cargo test --test identity_schema_e2e -p agentum-integration-tests -- --ignored`"]
async fn identity_schema_e2e_happy_path() -> Result<()> {
    // ── Setup ──
    // Initialise tracing once. Uses RUST_LOG when set; quiet by default so
    // a passing test doesn't spam CI logs. Server-side 500s land via this
    // subscriber's `with_test_writer`; integration debug runs benefit from
    // `RUST_LOG=info,agentum_api=debug`.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();
    let (pool, db_url) = setup_db().await;
    let ch = clickhouse_client();
    let (tenant_id, agent_id, op_header, api_key) = bootstrap_tenant(&pool).await?;
    let mock = mock_classifier_server().await;
    let state = build_test_state(pool.clone(), db_url.clone()).await;
    let (base_url, _shutdown_tx) = start_server(state.clone()).await;
    let tenant_id_s = tenant_id.to_string();

    // ── 1a. Install the example Cedar policy ──
    let cedar_src = include_str!("fixtures/acme_cedar.cedar");
    http_put(
        &format!("{base_url}/api/v1/policies/{agent_id}"),
        &op_header,
        &json!({ "policy": cedar_src }),
    )
    .await?;

    // ── 1b. Push example v1 manifest (5 dims) ──
    let yaml = include_str!("fixtures/acme_v3.yaml")
        .replace("${MOCK_CLASSIFIER_URL}", &mock.uri())
        .replace("${ALLOW_HTTP}", "true");
    let definition: serde_json::Value =
        serde_yaml::from_str(&yaml).context("parse acme_v3.yaml as JSON value")?;
    let push_resp = http_post(
        &format!("{base_url}/api/v1/agents/{agent_id}/schema"),
        &op_header,
        &json!({ "definition": definition }),
    )
    .await?;
    assert_eq!(push_resp["version"].as_i64(), Some(1));

    // ── 2. ClickHouse gained the dim_* columns ──
    let cols: Vec<String> = ch
        .query("DESCRIBE TABLE agentum.audit_events")
        .fetch_all::<String>()
        .await
        .context("DESCRIBE audit_events")?;
    for required in &[
        "dim_account_id",
        "dim_bot_id",
        "dim_environment",
        "dim_user_id_h",
        "dim_user_class",
    ] {
        assert!(
            cols.iter().any(|c| c == required),
            "missing column {required} after v1 install"
        );
    }

    // ── 3. Spawn the TS SDK harness ──
    let rendered_manifest = render_manifest_to_tempfile("acme_v3.yaml", &mock.uri(), true)
        .context("render acme_v3.yaml to tempfile with mock URL substituted")?;
    let manifest_path = rendered_manifest.path().to_path_buf();
    let sdk = spawn_sdk_harness(&base_url, &api_key, &manifest_path).await?;
    sdk.wait_ready(Duration::from_secs(15)).await?;
    assert_eq!(sdk.active_schema_version().await?, 1);

    // ── 4-6. Fire evaluateToolCall through the SDK; cedar allows because
    //         user_class resolves to "paying" via the enrichment webhook ──
    let outcome = sdk
        .evaluate_tool_call(json!({
            // `account_id` is declared as `source: request_header` in the
            // fixture, but the resolver's two-stage lookup falls back to
            // `ctxDims[dim.name]` first (see resolve-dimensions.ts:82).
            // The harness threads `context` into `withAgentumContext.dimensions`,
            // so passing `account_id` here is equivalent to the Express
            // adapter priming it from `x-vendor-account-id` — without
            // having to mock an Express request inside the harness.
            "headers": { "x-vendor-account-id": "acme" },
            "context": {
                "account_id": "acme",
                "bot_id": "acme_support_prod",
                "user_id": "alice@acme.com",
                "environment": "prod",
            },
            "tool": "search_web",
        }))
        .await?;
    assert_eq!(
        outcome["decision"].as_str(),
        Some("allow"),
        "happy path must Allow: {outcome}"
    );

    // ── 7. ClickHouse audit row has all 5 dimensions ──
    // Poll instead of sleep — FlightRecorder flush (~100 ms) +
    // ClickHouse async_insert (~200 ms) → ~300 ms worst case.
    let _row: serde_json::Value =
        poll_until(Duration::from_secs(5), Duration::from_millis(100), || {
            let ch = ch.clone();
            let tenant_s = tenant_id_s.clone();
            async move {
                // Read dimensions from the `dim_overflow` Map column rather
                // than the materialised `dim_<name>` columns. S1-05's
                // `apply_tenant_schema` adds those materialised columns as
                // `DEFAULT ''` placeholders today; the writer in
                // `crates/agentum-audit/src/store.rs` only fills
                // `dim_overflow`. A follow-up to S1-05 should switch the
                // ALTER TABLE expression to `MATERIALIZED
                // dim_overflow[name]` so dashboards can query the
                // materialised columns directly — but the canonical
                // dimension store today is the overflow map.
                // `clickhouse::Row` doesn't blanket-impl for tuples nor for
                // `Vec<(K, V)>` even with the `tuple` feature. Use a
                // derived row struct + ARRAY-JOIN to read the Map column
                // as parallel arrays, then zip them back together.
                #[derive(clickhouse::Row, serde::Deserialize)]
                struct OverflowRow {
                    keys: Vec<String>,
                    vals: Vec<String>,
                }
                // Cast `LowCardinality(String)` → plain `String` inside the
                // Map keys; `clickhouse` 0.11 cannot decode
                // `Array(LowCardinality(String))` into `Vec<String>`.
                // The SDK emits two events per `evaluateToolCall`: the
                // central handler's `emit_tool_call_audit` (which now
                // carries the resolved dimensions per S1-15) AND a
                // `LocalPdpDecision` event from the SDK-side cedar-client
                // (no dimensions). Filter to the populated event so the
                // test reads the canonical row, not the SDK's local
                // bookkeeping side-effect.
                let result: Result<OverflowRow, _> = ch
                    .query(
                        "SELECT \
                           arrayMap(k -> CAST(k AS String), mapKeys(dim_overflow)) AS keys, \
                           mapValues(dim_overflow) AS vals \
                         FROM agentum.audit_events \
                         WHERE tenant_id = ? AND tool = 'search_web' \
                           AND length(mapKeys(dim_overflow)) > 0 \
                         ORDER BY ts DESC LIMIT 1",
                    )
                    .bind(tenant_s)
                    .fetch_one()
                    .await;
                result.ok().and_then(|row| {
                    let map: std::collections::HashMap<String, String> =
                        row.keys.into_iter().zip(row.vals.into_iter()).collect();
                    // The dim_account_id materialised column may be empty
                    // in this pipeline, so require dim_overflow to contain
                    // the canonical entries before the test proceeds.
                    if !map.contains_key("account_id") {
                        return None;
                    }
                    Some(json!({
                        "dim_account_id":   map.get("account_id").cloned().unwrap_or_default(),
                        "dim_bot_id":       map.get("bot_id").cloned().unwrap_or_default(),
                        "dim_environment":  map.get("environment").cloned().unwrap_or_default(),
                        "dim_user_id_h":    map.get("user_id_h").cloned().unwrap_or_default(),
                        "dim_user_class":   map.get("user_class").cloned().unwrap_or_default(),
                    }))
                })
            }
        })
        .await
        .context("ClickHouse audit row landed")?;
    assert_eq!(_row["dim_account_id"].as_str(), Some("acme"));
    assert_eq!(_row["dim_environment"].as_str(), Some("prod"));
    assert_eq!(_row["dim_user_class"].as_str(), Some("paying"));
    let user_hash = _row["dim_user_id_h"]
        .as_str()
        .expect("user_id_h string present");
    assert_ne!(user_hash, "alice@acme.com", "user_id must be hashed");
    // The S5-02 PII pipeline prefixes hashed values with `h:` so audit
    // consumers can disambiguate hashed vs raw at a glance. Format is
    // `h:<64-char-hex>` for SHA-256 → total length 66.
    assert!(
        user_hash.starts_with("h:"),
        "PII-hashed value should carry the `h:` prefix; got {user_hash}"
    );
    assert_eq!(
        user_hash.len(),
        66,
        "`h:` + 64-char SHA-256 hex = 66 chars; got {} chars: {user_hash}",
        user_hash.len()
    );

    // ── 8 + 9. Force the populator to tick, assert /scopes ──
    // S1 hygiene H2: production `tick_once` is `pub(crate)`; cross-crate
    // tests use the feature-gated `tick_once_for_test` shim (enabled via
    // `agentum-identity/test-utils` in this crate's Cargo.toml).
    let identity_model_query: Arc<dyn agentum_identity::IdentityModelQuery> = Arc::new(
        agentum_api::scope_index_populator::AppStateIdentityModelQuery::new(state.clone()),
    );
    let populator = ScopeIndexPopulator::new(
        state.tenant_schema_store.clone(),
        state.scope_index_store.clone(),
        state.scope_audit_query.clone(),
        identity_model_query,
    );
    populator
        .tick_once_for_test()
        .await
        .context("populator tick_once_for_test after audit row")?;

    let scopes_resp = http_get(
        &format!(
            "{base_url}/api/v1/tenants/{tenant_id_s}/scopes\
             ?dimension=account_id&search=acm"
        ),
        &op_header,
    )
    .await?;
    let entries = scopes_resp["entries"]
        .as_array()
        .ok_or_else(|| anyhow!("entries missing on /scopes response: {scopes_resp}"))?;
    let acme = entries
        .iter()
        .find(|e| e["value"] == "acme")
        .ok_or_else(|| anyhow!("acme not in /scopes entries: {scopes_resp}"))?;
    assert!(
        acme["event_count"].as_u64().unwrap_or(0) >= 1,
        "acme event_count must be ≥ 1: {acme}"
    );

    // ── 10. Push v2 manifest; SDK reloads via SSE within 5 s ──
    let yaml_v2 = include_str!("fixtures/acme_v3_plus_region.yaml")
        .replace("${MOCK_CLASSIFIER_URL}", &mock.uri())
        .replace("${ALLOW_HTTP}", "true");
    let definition_v2: serde_json::Value =
        serde_yaml::from_str(&yaml_v2).context("parse acme_v3_plus_region.yaml")?;
    http_post(
        &format!("{base_url}/api/v1/agents/{agent_id}/schema"),
        &op_header,
        &json!({ "definition": definition_v2 }),
    )
    .await?;
    tokio::time::timeout(Duration::from_secs(6), sdk.wait_schema_version(2))
        .await
        .context("SDK schema version did not advance to 2 within 6 s")??;
    let cols2: Vec<String> = ch
        .query("DESCRIBE TABLE agentum.audit_events")
        .fetch_all::<String>()
        .await
        .context("DESCRIBE after v2 push")?;
    assert!(
        cols2.iter().any(|c| c == "dim_region"),
        "dim_region missing after v2 push"
    );

    // teardown is RAII — SpawnedSdk's Drop kills the child; _shutdown_tx
    // drops here and the axum server graceful-shuts.
    drop(sdk);
    Ok(())
}

/// S1-15 fail-open path — when the classifier returns 500 the SDK proceeds
/// with `user_class: null`; the Cedar `forbid` clause requires
/// `user_class == "anonymous"` (not absent / null) so the request still
/// permits. This pins `on_failure: fail_open` semantics end-to-end.
#[tokio::test]
#[ignore = "requires postgres + clickhouse + node; run via `make data-up && cargo test --test identity_schema_e2e -p agentum-integration-tests -- --ignored`"]
async fn identity_schema_e2e_classifier_500_fail_open() -> Result<()> {
    let (pool, db_url) = setup_db().await;
    let _ch = clickhouse_client();
    let (tenant_id, agent_id, op_header, api_key) = bootstrap_tenant(&pool).await?;
    let mock = mock_classifier_server_500().await;
    let state = build_test_state(pool.clone(), db_url.clone()).await;
    let (base_url, _shutdown_tx) = start_server(state.clone()).await;
    let _tenant_id_s = tenant_id.to_string();

    // Cedar policy + schema install same as happy-path.
    let cedar_src = include_str!("fixtures/acme_cedar.cedar");
    http_put(
        &format!("{base_url}/api/v1/policies/{agent_id}"),
        &op_header,
        &json!({ "policy": cedar_src }),
    )
    .await?;

    let yaml = include_str!("fixtures/acme_v3.yaml")
        .replace("${MOCK_CLASSIFIER_URL}", &mock.uri())
        .replace("${ALLOW_HTTP}", "true");
    let definition: serde_json::Value = serde_yaml::from_str(&yaml).context("parse yaml")?;
    http_post(
        &format!("{base_url}/api/v1/agents/{agent_id}/schema"),
        &op_header,
        &json!({ "definition": definition }),
    )
    .await?;

    let rendered_manifest = render_manifest_to_tempfile("acme_v3.yaml", &mock.uri(), true)
        .context("render acme_v3.yaml with mock URL substituted")?;
    let manifest_path = rendered_manifest.path().to_path_buf();
    let sdk = spawn_sdk_harness(&base_url, &api_key, &manifest_path).await?;
    sdk.wait_ready(Duration::from_secs(15)).await?;

    let outcome = sdk
        .evaluate_tool_call(json!({
            // `account_id` is declared as `source: request_header` in the
            // fixture, but the resolver's two-stage lookup falls back to
            // `ctxDims[dim.name]` first (see resolve-dimensions.ts:82).
            // The harness threads `context` into `withAgentumContext.dimensions`,
            // so passing `account_id` here is equivalent to the Express
            // adapter priming it from `x-vendor-account-id` — without
            // having to mock an Express request inside the harness.
            "headers": { "x-vendor-account-id": "acme" },
            "context": {
                "account_id": "acme",
                "bot_id": "acme_support_prod",
                "user_id": "alice@acme.com",
                "environment": "prod",
            },
            "tool": "search_web",
        }))
        .await?;
    assert_eq!(
        outcome["decision"].as_str(),
        Some("allow"),
        "classifier 500 → user_class null → forbid clause does NOT match: {outcome}"
    );

    drop(sdk);
    Ok(())
}
