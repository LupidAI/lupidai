//! 2026-06-03 audit-hierarchy plan — Task 1.2.
//!
//! Verifies that `POST /alerts` writes `rule_id`, `workspace_id`,
//! `project_id` as first-class columns (not just smeared into the
//! `detail` JSON). Migration 147 added the `rule_id` column; 137 added
//! `workspace_id` / `project_id`. Without this wire-up the columns stay
//! NULL and the post-R40 column-indexed read path can't find the row.
//!
//! Harness mirrors `r25_alert_rules.rs`: per-run Postgres schema, live
//! ClickHouse + Scylla, real `AppState`, real Axum router, real reqwest
//! client with an HMAC admin header — no `nock`-style fakes. Surfaces
//! missing infra with a clear panic per `.claude/rules/tests.md`.

use std::sync::Arc;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use sqlx::Row;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
/// Pre-seeded by migration 020 (`tenants` PK is `tenant_id TEXT`); the
/// FK on `alerts.tenant_id` is satisfied without inserting a row.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const CH_8123: &str = "http://agentum:agentum_secret@localhost:8123";

fn make_admin_header() -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("test@agentum.dev|admin|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn admin_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_admin_header())
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

async fn setup_db() -> (sqlx::AnyPool, String) {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_dualwrite_{}", uuid::Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "rule_id_dual_write integration test requires Postgres at \
                     TEST_DATABASE_URL ({base_url}); connect failed: {e}. Start the \
                     agentum data tier (PG on host 5432)."
                )
            });
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }

    let url_with_schema = if base_url.contains('?') {
        format!("{base_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{base_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against rule_id_dual_write schema");
    (pool, url_with_schema)
}

async fn build_state(pool: sqlx::AnyPool, schema_url: String) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: schema_url.clone(),
        postgres_url: Some(schema_url),
        clickhouse_url: Some(CH_8123.to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("rule_id_dual_write integration test requires reachable ClickHouse + Scylla"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = agentum_api::build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (base_url, shutdown_tx)
}

#[tokio::test]
async fn alert_rest_insert_writes_rule_id_column() {
    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let rule_id = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    let project = Uuid::new_v4();

    let payload = serde_json::json!({
        "alert_type": "policy_deny",
        "severity": "warning",
        "title": "rule_id dual-write test",
        "detail": { "source": "tenant_rule", "rule_id": rule_id.to_string() },
        "rule_id": rule_id.to_string(),
        "workspace_id": workspace.to_string(),
        "project_id": project.to_string(),
    });

    let resp = http
        .post(format!("{base}/api/v1/alerts"))
        .json(&payload)
        .send()
        .await
        .expect("POST /alerts");
    let status = resp.status();
    let body_bytes = resp.bytes().await.expect("read body bytes");
    assert_eq!(
        status,
        201,
        "POST /alerts must be 201 — body: {:?}",
        std::str::from_utf8(&body_bytes).unwrap_or("<non-utf8>"),
    );
    let body: serde_json::Value =
        serde_json::from_slice(&body_bytes).expect("response body is JSON");
    let alert_id: String = body["alert_id"]
        .as_str()
        .expect("alert_id present in response")
        .to_string();

    // Read directly back through the same per-test schema pool. `rule_id`,
    // `workspace_id`, `project_id` are UUID columns — bind as Strings the
    // pool understands, parse as Uuid on assert. `alert_id` is TEXT (mig 006).
    let row =
        sqlx::query("SELECT rule_id::text, workspace_id::text, project_id::text FROM alerts WHERE alert_id = $1")
            .bind(&alert_id)
            .fetch_one(&pool)
            .await
            .expect("fetch the row we just inserted");

    let got_rule: String = row.try_get(0).expect("rule_id column readable");
    let got_ws: String = row.try_get(1).expect("workspace_id column readable");
    let got_proj: String = row.try_get(2).expect("project_id column readable");

    assert_eq!(
        Uuid::parse_str(&got_rule).expect("rule_id parses as uuid"),
        rule_id,
        "rule_id column was not populated by the REST INSERT"
    );
    assert_eq!(
        Uuid::parse_str(&got_ws).expect("workspace_id parses as uuid"),
        workspace,
        "workspace_id column was not populated by the REST INSERT"
    );
    assert_eq!(
        Uuid::parse_str(&got_proj).expect("project_id parses as uuid"),
        project,
        "project_id column was not populated by the REST INSERT"
    );

    let _ = shutdown.send(());
}

// ---------------------------------------------------------------------------
// 2026-06-03 plan Task 1.3 — engine `insert_with_dedup` dual-write.
//
// Calls the lifecycle crate's notifier directly (the engine fire path), bypassing
// HTTP. Verifies the widened UPSERT (Task 1.3 Step 5) writes `rule_id`,
// `workspace_id`, `project_id` onto the first-class columns. Uses the same
// per-run Postgres schema harness as the REST test above so the workspace
// migrations seed the real column shapes (mig 137 + 147).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn alert_engine_dedup_insert_writes_rule_id_column() {
    let (pool, _schema_url) = setup_db().await;
    let notifier = agentum_lifecycle::notifier::AlertNotifier::new(pool.clone(), None);

    let rule_id = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    let project = Uuid::new_v4();
    // Tenant-scoped so the row lands on the FK-satisfied system tenant
    // seeded by mig 020 — matches the REST test above.
    let tenant_id: &str = SYSTEM_TENANT_ID;
    // Per-call dedup `resource` — uuid keeps the test row distinct from
    // any neighbouring runs against the same schema.
    let resource = format!("engine-fire-{}", Uuid::new_v4());

    let detail = serde_json::json!({
        "source": "tenant_rule",
        "rule_id": rule_id.to_string(),
        "resource": resource,
    });

    let alert_id = notifier
        .insert_with_dedup(
            "warning",
            "engine path",
            "policy_deny",
            Some("test-agent"),
            Some(tenant_id),
            &resource,
            detail,
            Some(rule_id),
            Some(workspace),
            Some(project),
            // R50 — device_id not exercised by this test; the dedicated
            // `notifier_writes_device_id` test pins the column shape.
            None,
        )
        .await
        .expect("engine insert_with_dedup");

    assert!(!alert_id.is_empty(), "returned alert_id must be populated");

    // Read columns directly via ::text casts (same pattern as the REST
    // test) so the AnyPool decoder doesn't need a UUID codec path.
    let row = sqlx::query(
        "SELECT rule_id::text, workspace_id::text, project_id::text \
           FROM alerts WHERE alert_id = $1",
    )
    .bind(&alert_id)
    .fetch_one(&pool)
    .await
    .expect("fetch the row we just inserted via the notifier");

    let got_rule: String = row.try_get(0).expect("rule_id column readable");
    let got_ws: String = row.try_get(1).expect("workspace_id column readable");
    let got_proj: String = row.try_get(2).expect("project_id column readable");

    assert_eq!(
        Uuid::parse_str(&got_rule).expect("rule_id parses as uuid"),
        rule_id,
        "rule_id column was not populated by the engine UPSERT"
    );
    assert_eq!(
        Uuid::parse_str(&got_ws).expect("workspace_id parses as uuid"),
        workspace,
        "workspace_id column was not populated by the engine UPSERT"
    );
    assert_eq!(
        Uuid::parse_str(&got_proj).expect("project_id parses as uuid"),
        project,
        "project_id column was not populated by the engine UPSERT"
    );
}

// ---------------------------------------------------------------------------
// 2026-06-03 plan Task 1.4 — R40 supersede must read `rule_id` column.
//
// Seeds an `alerts` row with `rule_id` populated ONLY on the new column
// (detail = '{}') — i.e. the post-Task-1.2 dual-write era where the column is
// authoritative and the legacy JSON path would return NULL. Then PUTs an
// alert-rule UPSERT for that same rule_id. R40 must close the seed row via the
// new column branch; the legacy `(detail::jsonb)->>'rule_id'` branch would
// fail to find it and leave the row stuck at `status='open'`.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r40_supersede_uses_rule_id_column_not_json_path() {
    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let rule_id = Uuid::new_v4();
    let alert_id = Uuid::new_v4().to_string();
    let dedup_key = format!("k:{rule_id}");

    // Seed a row where `rule_id` is set ONLY in the column. `detail = '{}'`
    // means `(detail::jsonb)->>'rule_id'` is NULL — the legacy R40 path
    // cannot find this row. Casts (`$N::uuid`, `$N::timestamptz`) keep
    // `sqlx::Any` from guessing on bound types.
    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, ts, agent_id, alert_type, severity, title, \
          detail, status, first_seen_at, last_seen_at, occurrence_count, \
          dedup_key, rule_id) \
         VALUES ($1, $2, now(), NULL, 'policy_deny', 'warning', \
                 'task1.4 supersede seed', '{}', 'open', now(), now(), 1, \
                 $3, $4::uuid)",
    )
    .bind(&alert_id)
    .bind(SYSTEM_TENANT_ID)
    .bind(&dedup_key)
    .bind(rule_id.to_string())
    .execute(&pool)
    .await
    .expect("seed open alert row keyed by rule_id column only");

    // Sanity: the seed row really does have detail='{}' (the JSON path returns
    // NULL) and rule_id populated on the column. If this assertion fails the
    // test is no longer exercising the column-vs-JSON-path branch the fix is
    // about, so a passing "post-fix" run would be a false green.
    // `COALESCE(..., '')` keeps the column type non-NULL so `sqlx::Any`
    // can decode it as `String` (the AnyPool driver cannot bind a NULL
    // result into an `Option<String>` for untyped JSON-path expressions).
    let seeded_json_rule: String = sqlx::query_scalar(
        "SELECT COALESCE((detail::jsonb)->>'rule_id', '') \
           FROM alerts WHERE alert_id = $1",
    )
    .bind(&alert_id)
    .fetch_one(&pool)
    .await
    .expect("read back legacy JSON path on seed row");
    assert!(
        seeded_json_rule.is_empty(),
        "seed row must NOT carry rule_id in detail JSON; got {seeded_json_rule:?}"
    );

    // PUT a rule update — the R40 supersede branch fires at the end of
    // `put_rule` when `exists == 1`. We don't need a pre-existing
    // `alert_rules` row; the same PUT creates it and then runs supersede.
    let put_payload = serde_json::json!({
        "name": "task1.4 — supersede via column",
        "enabled": true,
        "match_predicate": {
            "leaf": { "field": "event_type", "op": "eq", "value": "policy_deny" }
        },
        "window_secs": 60,
        "threshold": 1,
        "action": {
            "alert_type": "policy_deny",
            "severity": "warning",
            "title_template": "task1.4 {{tenant_id}}",
            "dedup_key_template": "k:{{rule_id}}",
            "suppress_system": false
        },
        "metric": "count"
    });

    // First PUT to create the rule row (so `exists == 1` on the next PUT
    // triggers the supersede branch). Discard status — only the second
    // PUT exercises the path under test.
    let create_resp = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .json(&put_payload)
        .send()
        .await
        .expect("first PUT alert-rule");
    assert!(
        create_resp.status().is_success(),
        "initial PUT must succeed; got {} — body {:?}",
        create_resp.status(),
        create_resp.text().await
    );

    // Second PUT — `exists == 1`, R40 supersede branch executes.
    let update_resp = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .json(&put_payload)
        .send()
        .await
        .expect("second PUT alert-rule");
    assert!(
        update_resp.status().is_success(),
        "supersede PUT must succeed; got {} — body {:?}",
        update_resp.status(),
        update_resp.text().await
    );

    // The seed row must now be `superseded`. Pre-fix it stays `open`
    // because the legacy query keys off detail->>'rule_id' which is NULL.
    let status: String = sqlx::query_scalar("SELECT status FROM alerts WHERE alert_id = $1")
        .bind(&alert_id)
        .fetch_one(&pool)
        .await
        .expect("read alert status after PUT");
    assert_eq!(
        status, "superseded",
        "R40 supersede must close the open row via the rule_id column \
         (detail JSON was empty); got status={status:?}"
    );

    let _ = shutdown.send(());
}
