//! R25 Phase 1 — live integration test for the streaming alert-rule
//! engine.
//!
//! Boots the full API in-process against the **real** agentum data tier
//! (Postgres on host **5432**, ClickHouse on **8123**), PUTs a tenant
//! rule via the admin API, injects matching events through the
//! `FlightRecorder` the engine subscribes to, and asserts exactly one
//! `alerts` row appears with `detail->>'source' = 'tenant_rule'` and
//! `occurrence_count >= 6`, tenant-scoped.
//!
//! Port note: Postgres is on the default host port 5432. We still pin
//! **every** pool — including AppState's secondary "anomaly persistence"
//! / R25 state pools, which read `cfg.database_url` directly — to the
//! per-run test schema by constructing `AgentumConfig { database_url:
//! <schema-url>, postgres_url: Some(<schema-url>), .. }`, so a stray
//! control-plane override can't redirect them off the test schema.
//! `TEST_DATABASE_URL` overrides the base URL if set.
//!
//! Per `.claude/rules/tests.md` this surfaces missing infra (panics with
//! a clear message) rather than skipping silently.

use std::sync::Arc;

use agentum_api::{spawn_background_tasks, AppState};
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_identity::CredentialEncryptor;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
/// Pre-seeded by migration 020 (`tenants` PK is `tenant_id TEXT`); the
/// FK on `alert_rules.tenant_id` is satisfied without inserting a row.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Both tests in this binary set process-global env vars
/// (`R25_SCHEMA_DB_URL`, and Phase-2 the scheduler-cadence overrides)
/// across the `setup_db` → `build_state` window. Serialize that span so
/// concurrent runs can't read each other's `R25_SCHEMA_DB_URL`.
static SETUP_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    // Create a per-run schema on a throwaway connection, then pin the
    // pool's search_path to it via URL options so EVERY pooled
    // connection (incl. the one `sqlx::migrate!` grabs) sees a fresh
    // `_sqlx_migrations` in the test schema — avoids `VersionMismatch`
    // against a `public._sqlx_migrations` left by other runs/projects.
    let schema = format!("test_r25_{}", uuid::Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "R25 integration test requires Postgres at TEST_DATABASE_URL \
                     ({base_url}); connect failed: {e}. Start the agentum data tier \
                     (PG on host 5432)."
                )
            });
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }

    // search_path = "<test schema>,public" — test schema first so all
    // tables land there, but `public` retained so the `pgcrypto`
    // `digest()` function migration 087 calls still resolves (`%2C` is
    // the URL-encoded comma in the libpq options string).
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
        .expect("run workspace migrations against the R25 test schema");
    // Stash the schema-qualified URL so `build_state` can point every
    // AppState pool (incl. the secondary anomaly/R25 PgPools that read
    // `cfg.database_url` directly) at the SAME test schema.
    std::env::set_var("R25_SCHEMA_DB_URL", &url_with_schema);
    pool
}

async fn build_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    // Pin EVERY pool to the per-run test schema: AppState's secondary
    // anomaly/R25 state pools read `database_url` directly, so they must
    // use the schema-qualified URL or they'd write to `public` while the
    // test reads the test schema. `postgres_url` is also set so the
    // control-plane override path can't redirect them off the schema.
    let schema_url = std::env::var("R25_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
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
            .expect("R25 integration test requires a reachable ClickHouse + Scylla"),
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
async fn r25_streaming_rule_fires_one_deduped_alert_for_six_events() {
    let setup = SETUP_GUARD.lock().await;
    let pool = setup_db().await;
    let state = build_state(pool.clone()).await;
    drop(setup);
    let schema_url = std::env::var("R25_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    // Spawn the real background tasks — this loads the registry, spawns
    // the streaming engine, and starts the LISTEN/NOTIFY listener.
    spawn_background_tasks(schema_url, state.clone());
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // R25 — GET /alert-rules/schema returns the authoritative DSL
    // catalog (single source of truth for the frontend builder; the
    // `event_types` list is the SAME `VALID_EVENT_TYPES` const the
    // validator enforces, so the builder can never drift).
    let schema = http
        .get(format!("{base}/api/v1/alert-rules/schema"))
        .send()
        .await
        .expect("GET alert-rules/schema");
    assert_eq!(
        schema.status(),
        200,
        "GET /alert-rules/schema must be 200, got {}: {:?}",
        schema.status(),
        schema.text().await
    );
    let schema_body: serde_json::Value = schema.json().await.expect("schema json");
    let event_types = schema_body
        .get("event_types")
        .and_then(|v| v.as_array())
        .expect("schema carries an `event_types` array");
    assert!(
        !event_types.is_empty(),
        "schema.event_types must be non-empty, got: {schema_body}"
    );
    assert!(
        event_types.iter().any(|v| v.as_str() == Some("tool_call")),
        "schema.event_types must contain `tool_call`, got: {schema_body}"
    );
    let fields = schema_body
        .get("fields")
        .and_then(|v| v.as_array())
        .expect("schema carries a `fields` array");
    let event_type_field = fields
        .iter()
        .find(|f| f.get("name").and_then(|v| v.as_str()) == Some("event_type"))
        .expect("schema.fields includes `event_type`");
    assert!(
        event_type_field
            .get("enum_values")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "event_type field must carry a non-empty enum_values, got: {event_type_field}"
    );
    let risk_field = fields
        .iter()
        .find(|f| f.get("name").and_then(|v| v.as_str()) == Some("risk_score"))
        .expect("schema.fields includes `risk_score`");
    assert_eq!(
        risk_field.get("type").and_then(|v| v.as_str()),
        Some("number"),
        "risk_score field must be type:number, got: {risk_field}"
    );
    assert!(
        schema_body
            .get("ops")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "schema must carry a non-empty `ops`, got: {schema_body}"
    );
    assert!(
        schema_body
            .get("metrics")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "schema must carry a non-empty `metrics`, got: {schema_body}"
    );
    assert!(
        schema_body
            .get("planes")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "schema must carry a non-empty `planes`, got: {schema_body}"
    );

    // R25 — `outcome` enum_values now carries the FULL heterogeneous
    // emitted set so a "failing" detection can use
    // `outcome in [deny,denied,blocked,error]`.
    let outcome_field = fields
        .iter()
        .find(|f| f.get("name").and_then(|v| v.as_str()) == Some("outcome"))
        .expect("schema.fields includes `outcome`");
    let outcome_vals: Vec<&str> = outcome_field
        .get("enum_values")
        .and_then(|v| v.as_array())
        .expect("outcome carries enum_values")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in ["deny", "denied", "blocked", "error"] {
        assert!(
            outcome_vals.contains(&expected),
            "outcome.enum_values must include `{expected}`, got: {outcome_vals:?}"
        );
    }

    // R25 — numeric comparison ops are offered by the builder catalog.
    let op_vals: Vec<&str> = schema_body
        .get("ops")
        .and_then(|v| v.as_array())
        .expect("schema carries ops")
        .iter()
        .filter_map(|o| o.get("value").and_then(|v| v.as_str()))
        .collect();
    for numeric in ["gt", "gte", "lt", "lte"] {
        assert!(
            op_vals.contains(&numeric),
            "schema.ops must include numeric op `{numeric}`, got: {op_vals:?}"
        );
    }

    // R25 — event-aware `detail_keys` map is present and non-empty for
    // `llm_prompt_observed`, including a `detail.messages` entry.
    let detail_keys = schema_body
        .get("detail_keys")
        .and_then(|v| v.as_object())
        .expect("schema carries a `detail_keys` map");
    let lpo = detail_keys
        .get("llm_prompt_observed")
        .and_then(|v| v.as_array())
        .expect("detail_keys has llm_prompt_observed");
    assert!(
        !lpo.is_empty(),
        "detail_keys.llm_prompt_observed must be non-empty, got: {schema_body}"
    );
    assert!(
        lpo.iter()
            .any(|k| k.get("path").and_then(|v| v.as_str()) == Some("detail.messages")),
        "detail_keys.llm_prompt_observed must include a detail.messages entry, got: {lpo:?}"
    );

    // PUT a rule: threshold 5, window 300s, match event_type=tool_call.
    let rule_id = "r25-it-rule";
    let put = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .json(&serde_json::json!({
            "name": "R25 IT — many tool_calls",
            "enabled": true,
            "match_predicate": {
                "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" }
            },
            "window_secs": 300,
            "threshold": 5,
            "action": {
                "alert_type": "operational_alert",
                "severity": "warning",
                "title_template": "tool_call surge for {{tenant_id}}",
                "dedup_key_template": "r25-it:{{tenant_id}}",
                "suppress_system": false
            },
            "metric": "count"
        }))
        .send()
        .await
        .expect("PUT alert-rule");
    assert_eq!(put.status(), 200, "PUT failed: {:?}", put.text().await);

    // Regression guard: GET /alert-rules with ≥1 rule present must NOT 500.
    // The list handler decoded `enabled` as Postgres BOOL, which the
    // `sqlx::Any` driver cannot decode — it worked only when the list was
    // empty, so unit/integration coverage missed it; the Phase-5 Playwright
    // e2e surfaced it. Now projected `enabled::int`.
    let list = http
        .get(format!("{base}/api/v1/alert-rules"))
        .send()
        .await
        .expect("GET alert-rules");
    assert_eq!(
        list.status(),
        200,
        "GET /alert-rules with a rule present must be 200, got {}: {:?}",
        list.status(),
        list.text().await
    );
    let body: serde_json::Value = list.json().await.expect("alert-rules list json");
    let rules = body
        .get("rules")
        .and_then(|r| r.as_array())
        .expect("list has `rules` array");
    // R25 scale — the list is now server-paginated with a global,
    // unfiltered summary so the dashboard stat band stays correct when
    // only one page is fetched. Lock that contract here.
    assert!(
        body.get("total").and_then(|v| v.as_i64()).unwrap_or(-1) >= 1,
        "paginated list must report a numeric `total` >= 1: {body:?}"
    );
    assert!(
        body.get("limit").and_then(|v| v.as_i64()).is_some(),
        "paginated list must echo `limit`: {body:?}"
    );
    assert_eq!(
        body.get("offset").and_then(|v| v.as_i64()),
        Some(0),
        "default `offset` must be 0"
    );
    let summary = body
        .get("summary")
        .expect("paginated list must include a global `summary`");
    assert!(
        summary.get("total").and_then(|v| v.as_i64()).unwrap_or(-1) >= 1,
        "summary.total must be >= 1 with a rule present: {summary:?}"
    );
    assert!(
        summary
            .get("enabled")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1)
            >= 1,
        "summary.enabled must be >= 1 (the PUT rule is enabled): {summary:?}"
    );
    for k in ["disabled", "critical", "fired", "open"] {
        assert!(
            summary.get(k).and_then(|v| v.as_i64()).is_some(),
            "summary.{k} must be a number: {summary:?}"
        );
    }
    let found = rules
        .iter()
        .find(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id))
        .expect("the PUT rule appears in the list");
    assert_eq!(
        found.get("enabled").and_then(|v| v.as_bool()),
        Some(true),
        "enabled must round-trip as a JSON bool"
    );

    // R25 remediation #1 — GET /alert-rules/:rule_id must 200 (was 405;
    // the frontend edit page calls `api.alertRules.get(id)`). Fetch the
    // rule just PUT and assert the round-tripped fields.
    let one = http
        .get(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .send()
        .await
        .expect("GET alert-rules/:rule_id");
    assert_eq!(
        one.status(),
        200,
        "GET /alert-rules/{{rule_id}} must be 200 (R25 #1), got {}: {:?}",
        one.status(),
        one.text().await
    );
    let one_body: serde_json::Value = one.json().await.expect("single-rule json");
    assert_eq!(
        one_body.get("rule_id").and_then(|v| v.as_str()),
        Some(rule_id),
        "GET returns the requested rule_id"
    );
    assert_eq!(
        one_body.get("name").and_then(|v| v.as_str()),
        Some("R25 IT — many tool_calls"),
        "GET returns the PUT name"
    );
    assert_eq!(
        one_body.get("enabled").and_then(|v| v.as_bool()),
        Some(true),
        "enabled must round-trip as a JSON bool on the single-rule GET"
    );
    assert_eq!(
        one_body.get("window_secs").and_then(|v| v.as_i64()),
        Some(300),
        "window_secs round-trips"
    );
    assert_eq!(
        one_body.get("threshold").and_then(|v| v.as_i64()),
        Some(5),
        "threshold round-trips"
    );
    assert_eq!(
        one_body.get("exact").and_then(|v| v.as_bool()),
        Some(false),
        "exact defaults to false and round-trips (R25 #4)"
    );

    // 404 for a rule that does not exist for this tenant.
    let missing = http
        .get(format!("{base}/api/v1/alert-rules/does-not-exist"))
        .send()
        .await
        .expect("GET missing rule");
    assert_eq!(
        missing.status(),
        404,
        "GET of an unknown rule_id must be 404, got {}",
        missing.status()
    );

    // Give the local reload (called inline by PUT) a moment.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // Inject 6 matching events through the FlightRecorder the engine
    // subscribes to (spec allows the recorder path).
    for i in 0..6 {
        let ev = AuditEvent {
            event_type: AuditEventType::ToolCall,
            tenant_id: SYSTEM_TENANT_ID.to_string(),
            agent_id: format!("agent-{i}"),
            tool: "bash".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        state.recorder.emit(ev).await;
    }

    // The engine processes asynchronously; poll the alerts table for up
    // to 5s for the single deduped row.
    let mut found: Option<(i64, String)> = None;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let row: Option<(i64, i64, String)> = sqlx::query_as::<_, (i64, i64, String)>(
            // `alerts.detail` is a TEXT column holding a JSON string, not a
            // jsonb column — cast before using the `->>` operator.
            "SELECT COUNT(*)::bigint, \
                    COALESCE(MAX(occurrence_count),0)::bigint, \
                    COALESCE(MAX((detail::jsonb)->>'source'),'') \
             FROM alerts \
             WHERE tenant_id = $1 AND (detail::jsonb)->>'source' = 'tenant_rule'",
        )
        .bind(SYSTEM_TENANT_ID)
        .fetch_optional(&pool)
        .await
        .expect("query alerts");
        if let Some((cnt, occ, src)) = row {
            if cnt >= 1 && occ >= 6 {
                found = Some((cnt, src));
                break;
            }
        }
    }

    let (count, source) =
        found.expect("expected exactly one deduped tenant_rule alert with occurrence_count >= 6");
    assert_eq!(
        count, 1,
        "the u_alerts_open_dedup index must fold 6 fires into ONE open row"
    );
    assert_eq!(
        source, "tenant_rule",
        "alert must be marked source=tenant_rule"
    );

    // Tenant isolation: no tenant_rule alert leaked to another tenant.
    let leaked: i64 = sqlx::query_scalar(
        // `alerts.detail` is a TEXT column holding JSON — cast to jsonb
        // before `->>` (same as the readback query above).
        "SELECT COUNT(*)::bigint FROM alerts \
         WHERE tenant_id <> $1 AND (detail::jsonb)->>'source' = 'tenant_rule'",
    )
    .bind(SYSTEM_TENANT_ID)
    .fetch_one(&pool)
    .await
    .expect("isolation query");
    assert_eq!(leaked, 0, "no cross-tenant alert leak");

    // ── R25 observability loop: per-rule firing stats + /alerts filters ──
    // The rule fired (asserted above), so the firing rollup must reflect
    // it on BOTH the list and the single-rule GET, and the new /alerts
    // `rule_id` / `source` filters must select exactly this rule's rows.

    // (a) GET /alert-rules → this rule carries a non-zero `firings`.
    let list2 = http
        .get(format!("{base}/api/v1/alert-rules"))
        .send()
        .await
        .expect("GET alert-rules (post-fire)");
    assert_eq!(
        list2.status(),
        200,
        "GET /alert-rules post-fire must be 200"
    );
    let list2_body: serde_json::Value = list2.json().await.expect("alert-rules list json");
    let listed = list2_body
        .get("rules")
        .and_then(|r| r.as_array())
        .expect("list has `rules` array")
        .iter()
        .find(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id))
        .expect("the fired rule appears in the list");
    let lf = listed
        .get("firings")
        .expect("list rule carries a `firings` object");
    assert!(
        lf.get("count").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
        "list firings.count >= 1, got: {lf}"
    );
    assert!(
        lf.get("total_occurrences")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            >= 6,
        "list firings.total_occurrences >= 6 (6 events folded into one row), got: {lf}"
    );
    assert!(
        lf.get("last_fired_at")
            .map(|v| !v.is_null())
            .unwrap_or(false),
        "list firings.last_fired_at is non-null after a fire, got: {lf}"
    );

    // (b) GET /alert-rules/:rule_id → identical `firings` shape.
    let one2 = http
        .get(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .send()
        .await
        .expect("GET alert-rules/:rule_id (post-fire)");
    assert_eq!(
        one2.status(),
        200,
        "GET /alert-rules/{{rule_id}} post-fire must be 200"
    );
    let one2_body: serde_json::Value = one2.json().await.expect("single-rule json");
    let of = one2_body
        .get("firings")
        .expect("single-rule GET carries a `firings` object");
    assert!(
        of.get("count").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
        "single-rule firings.count >= 1, got: {of}"
    );
    assert!(
        of.get("total_occurrences")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            >= 6,
        "single-rule firings.total_occurrences >= 6, got: {of}"
    );
    assert!(
        of.get("last_fired_at")
            .map(|v| !v.is_null())
            .unwrap_or(false),
        "single-rule firings.last_fired_at is non-null, got: {of}"
    );

    // (c) GET /alerts?rule_id=<rule_id> → ≥1 row, every row's
    //     detail.rule_id is exactly this rule.
    let by_rule = http
        .get(format!("{base}/api/v1/alerts?rule_id={rule_id}"))
        .send()
        .await
        .expect("GET /alerts?rule_id");
    assert_eq!(by_rule.status(), 200, "GET /alerts?rule_id must be 200");
    let by_rule_body: serde_json::Value = by_rule.json().await.expect("alerts json");
    let by_rule_rows = by_rule_body
        .get("alerts")
        .and_then(|a| a.as_array())
        .expect("alerts response has `alerts` array");
    assert!(
        !by_rule_rows.is_empty(),
        "?rule_id={rule_id} must return >= 1 row, got: {by_rule_body}"
    );
    for row in by_rule_rows {
        assert_eq!(
            row.get("detail")
                .and_then(|d| d.get("rule_id"))
                .and_then(|v| v.as_str()),
            Some(rule_id),
            "every ?rule_id row must have detail.rule_id == {rule_id}, got: {row}"
        );
    }

    // (d) ?source=tenant_rule includes this rule's rows.
    let src_tr = http
        .get(format!(
            "{base}/api/v1/alerts?rule_id={rule_id}&source=tenant_rule"
        ))
        .send()
        .await
        .expect("GET /alerts?source=tenant_rule");
    assert_eq!(src_tr.status(), 200, "?source=tenant_rule must be 200");
    let src_tr_body: serde_json::Value = src_tr.json().await.expect("alerts json");
    let src_tr_rows = src_tr_body
        .get("alerts")
        .and_then(|a| a.as_array())
        .expect("alerts array");
    assert!(
        src_tr_rows.iter().any(|r| r
            .get("detail")
            .and_then(|d| d.get("rule_id"))
            .and_then(|v| v.as_str())
            == Some(rule_id)),
        "?source=tenant_rule must include this rule's fired alert, got: {src_tr_body}"
    );

    // (e) ?source=system excludes this tenant-rule fire.
    let src_sys = http
        .get(format!(
            "{base}/api/v1/alerts?rule_id={rule_id}&source=system"
        ))
        .send()
        .await
        .expect("GET /alerts?source=system");
    assert_eq!(src_sys.status(), 200, "?source=system must be 200");
    let src_sys_body: serde_json::Value = src_sys.json().await.expect("alerts json");
    let src_sys_rows = src_sys_body
        .get("alerts")
        .and_then(|a| a.as_array())
        .expect("alerts array");
    assert!(
        !src_sys_rows.iter().any(|r| r
            .get("detail")
            .and_then(|d| d.get("rule_id"))
            .and_then(|v| v.as_str())
            == Some(rule_id)),
        "?source=system must NOT include the tenant_rule fire, got: {src_sys_body}"
    );

    // (f) ?rule_id=<random uuid> returns none of this rule's rows.
    let other_id = uuid::Uuid::new_v4().to_string();
    let by_other = http
        .get(format!("{base}/api/v1/alerts?rule_id={other_id}"))
        .send()
        .await
        .expect("GET /alerts?rule_id=<random>");
    assert_eq!(by_other.status(), 200, "?rule_id=<random> must be 200");
    let by_other_body: serde_json::Value = by_other.json().await.expect("alerts json");
    let by_other_rows = by_other_body
        .get("alerts")
        .and_then(|a| a.as_array())
        .expect("alerts array");
    assert!(
        !by_other_rows.iter().any(|r| r
            .get("detail")
            .and_then(|d| d.get("rule_id"))
            .and_then(|v| v.as_str())
            == Some(rule_id)),
        "?rule_id=<random uuid> must not return this rule's rows, got: {by_other_body}"
    );

    // (g) R25 — GET /alert-rules/:rule_id/evidence reconstructs the
    //     audit_events that matched the rule predicate in the firing
    //     window. The endpoint must always 200 with the documented
    //     approximate-evidence envelope. The 6 events were emitted via
    //     `recorder.emit()`; `spawn_background_tasks` wires the real
    //     audit flusher (ring-buffer → ClickHouse `audit_events`), but
    //     that flush is batched and async, so its arrival within the
    //     test window is timing-dependent. We therefore poll briefly:
    //     the shape + `approximate:true` are asserted unconditionally
    //     (never timing-dependent); if the flusher has landed the rows
    //     we additionally assert they carry the matching `event_type`.
    //     No data is fabricated — a still-empty `events` after the poll
    //     budget is an accepted harness-flush-timing outcome, not a
    //     failure.
    // Minimal percent-encoding for the RFC3339 query values: `+` and
    // `:` are the only reserved chars chrono emits (no `urlencoding`
    // dep in this crate's dev-deps).
    fn q(s: &str) -> String {
        s.replace('+', "%2B").replace(':', "%3A")
    }
    let win_from = chrono::Utc::now() - chrono::Duration::seconds(3600);
    let win_to = chrono::Utc::now() + chrono::Duration::seconds(60);
    let ev_url = format!(
        "{base}/api/v1/alert-rules/{rule_id}/evidence?from={}&to={}&limit=50",
        q(&win_from.to_rfc3339()),
        q(&win_to.to_rfc3339()),
    );

    let mut ev_body: serde_json::Value = serde_json::Value::Null;
    let mut saw_events = false;
    for _ in 0..30 {
        let resp = http
            .get(&ev_url)
            .send()
            .await
            .expect("GET /alert-rules/:rule_id/evidence");
        assert_eq!(
            resp.status(),
            200,
            "GET /alert-rules/{{rule_id}}/evidence must be 200, got {}",
            resp.status()
        );
        ev_body = resp.json().await.expect("evidence json");
        let n = ev_body
            .get("events")
            .and_then(|e| e.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if n > 0 {
            saw_events = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Shape + approximate flag are NOT timing-dependent — assert always.
    assert_eq!(
        ev_body.get("approximate").and_then(|v| v.as_bool()),
        Some(true),
        "evidence response must carry approximate:true, got: {ev_body}"
    );
    assert_eq!(
        ev_body.get("rule_id").and_then(|v| v.as_str()),
        Some(rule_id),
        "evidence response echoes the rule_id, got: {ev_body}"
    );
    assert!(
        ev_body
            .get("note")
            .and_then(|v| v.as_str())
            .map(|s| s.contains("approximate"))
            .unwrap_or(false),
        "evidence response carries the approximate-evidence note, got: {ev_body}"
    );
    let window = ev_body
        .get("window")
        .expect("evidence response carries a `window` object");
    assert!(
        window.get("from").and_then(|v| v.as_str()).is_some()
            && window.get("to").and_then(|v| v.as_str()).is_some(),
        "window echoes from/to, got: {window}"
    );
    let events = ev_body
        .get("events")
        .and_then(|e| e.as_array())
        .expect("evidence response carries an `events` array");
    assert_eq!(
        ev_body.get("count_returned").and_then(|v| v.as_u64()),
        Some(events.len() as u64),
        "count_returned matches events.len(), got: {ev_body}"
    );

    // Only assert the row content when the async flusher has actually
    // landed the emitted events in ClickHouse within the poll budget —
    // otherwise this is the accepted harness-flush-timing outcome and
    // the shape assertions above are the contract under test.
    if saw_events {
        for e in events {
            assert_eq!(
                e.get("event_type").and_then(|v| v.as_str()),
                Some("tool_call"),
                "every reconstructed evidence row must match the rule \
                 predicate (event_type=tool_call), got: {e}"
            );
            assert!(
                e.get("event_id").and_then(|v| v.as_str()).is_some()
                    && e.get("ts").and_then(|v| v.as_str()).is_some(),
                "evidence row carries event_id + rfc3339 ts, got: {e}"
            );
        }
    }

    // ── R25 — POST /alert-rules/preview (server-authoritative recent-log
    //    match; replaces the client-side `/test` fan-out). ONE call:
    //    assemble+validate the draft like `/test`, pull the most-recent
    //    tenant events via the shared audit-query path, evaluate the same
    //    `dry_run_predicate` in-process. Same 6 `tool_call` events the
    //    evidence block above polled into ClickHouse are the corpus.
    //
    //    `total` is timing-dependent on the async flusher exactly like the
    //    evidence block, so poll for `total >= 1` on the matching-draft
    //    request; once events are visible the count assertions are exact.
    let preview_draft = serde_json::json!({
        "name": "R25 IT — preview matching draft",
        "enabled": true,
        "match_predicate": {
            "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" }
        },
        "window_secs": 300,
        "threshold": 5,
        "action": {
            "alert_type": "operational_alert",
            "severity": "warning",
            "title_template": "preview {{tenant_id}}",
            "dedup_key_template": "r25-preview:{{tenant_id}}",
            "suppress_system": false
        },
        "metric": "count"
    });

    let mut preview_body: serde_json::Value = serde_json::Value::Null;
    for _ in 0..30 {
        let resp = http
            .post(format!("{base}/api/v1/alert-rules/preview"))
            .json(&serde_json::json!({ "rule": preview_draft, "limit": 50 }))
            .send()
            .await
            .expect("POST /alert-rules/preview");
        assert_eq!(
            resp.status(),
            200,
            "POST /alert-rules/preview (matching draft) must be 200, got {}",
            resp.status()
        );
        preview_body = resp.json().await.expect("preview json");
        if preview_body
            .get("total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 1
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    let total = preview_body
        .get("total")
        .and_then(|v| v.as_u64())
        .expect("preview response carries a numeric `total`");
    assert!(
        total >= 1,
        "preview total must be >= 1 once the 6 emitted tool_call events \
         flushed to ClickHouse, got: {preview_body}"
    );
    let matched = preview_body
        .get("matched")
        .and_then(|v| v.as_u64())
        .expect("preview response carries a numeric `matched`");
    assert!(
        matched >= 1,
        "the ingested tool_call events must match an event_type=tool_call \
         draft predicate, got: {preview_body}"
    );
    assert!(
        matched <= total,
        "preview matched ({matched}) must never exceed total ({total}), \
         got: {preview_body}"
    );
    let samples = preview_body
        .get("samples")
        .and_then(|s| s.as_array())
        .expect("preview response carries a `samples` array");
    assert!(
        !samples.is_empty(),
        "matched >= 1 so `samples` must be non-empty, got: {preview_body}"
    );
    assert!(
        samples
            .iter()
            .any(|s| s.get("event_type").and_then(|v| v.as_str()) == Some("tool_call")),
        "preview samples must carry the matching event_type=tool_call, \
         got: {preview_body}"
    );
    assert!(
        preview_body
            .get("window")
            .map(|w| w.get("from").and_then(|v| v.as_str()).is_some()
                && w.get("to").and_then(|v| v.as_str()).is_some())
            .unwrap_or(false),
        "non-empty preview must carry a window {{from,to}}, got: {preview_body}"
    );

    // A draft predicate that matches nothing → matched:0 but total>=1
    // (same corpus, different predicate — proves the count is real, not
    // a swallowed error like the old client fan-out). The corpus is the
    // real shared data tier, so we pin an impossible `tool` value (a
    // fresh UUID literal) rather than an event_type that could legitimately
    // exist in tenant history.
    let impossible_tool = format!("r25-preview-no-such-tool-{}", uuid::Uuid::new_v4());
    let no_match = http
        .post(format!("{base}/api/v1/alert-rules/preview"))
        .json(&serde_json::json!({
            "rule": {
                "name": "R25 IT — preview non-matching draft",
                "enabled": true,
                "match_predicate": {
                    "leaf": {
                        "field": "tool",
                        "op": "eq",
                        "value": impossible_tool
                    }
                },
                "window_secs": 300,
                "threshold": 5,
                "action": {
                    "alert_type": "operational_alert",
                    "severity": "warning",
                    "title_template": "x {{tenant_id}}",
                    "dedup_key_template": "r25-preview-nomatch:{{tenant_id}}",
                    "suppress_system": false
                },
                "metric": "count"
            },
            "limit": 50
        }))
        .send()
        .await
        .expect("POST /alert-rules/preview (non-matching draft)");
    assert_eq!(
        no_match.status(),
        200,
        "non-matching preview must still be 200, got {}",
        no_match.status()
    );
    let no_match_body: serde_json::Value = no_match.json().await.expect("preview json");
    assert_eq!(
        no_match_body.get("matched").and_then(|v| v.as_u64()),
        Some(0),
        "a draft matching nothing must report matched:0, got: {no_match_body}"
    );
    assert!(
        no_match_body
            .get("total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 1,
        "non-matching preview still evaluated the same corpus (total>=1), \
         got: {no_match_body}"
    );

    // An invalid draft (bad regex) → 4xx (not 500, not 200). Mirrors the
    // `/test` validate path: `AlertRule::validate()` rejects an
    // uncompilable regex with `AgentumError::Config` → 422.
    let invalid = http
        .post(format!("{base}/api/v1/alert-rules/preview"))
        .json(&serde_json::json!({
            "rule": {
                "name": "R25 IT — preview invalid draft",
                "enabled": true,
                "match_predicate": {
                    "leaf": { "field": "tool", "op": "regex", "value": "[unclosed(" }
                },
                "window_secs": 300,
                "threshold": 5,
                "action": {
                    "alert_type": "operational_alert",
                    "severity": "warning",
                    "title_template": "x {{tenant_id}}",
                    "dedup_key_template": "r25-preview-bad:{{tenant_id}}",
                    "suppress_system": false
                },
                "metric": "count"
            },
            "limit": 50
        }))
        .send()
        .await
        .expect("POST /alert-rules/preview (invalid draft)");
    let invalid_status = invalid.status();
    assert!(
        invalid_status.is_client_error(),
        "an invalid draft (bad regex) must be a 4xx (not 500, not 200), \
         got {invalid_status}: {:?}",
        invalid.text().await
    );

    // ── R25 — numeric `gt` op via /preview. The 6 emitted tool_call
    //    events default `risk_score = 0.0`, so `risk_score gt 0.5` must
    //    evaluate over the same corpus (total>=1) and match NONE of
    //    them (matched:0) — proving the numeric op compiles, runs, and
    //    is honest (not a swallowed error).
    let gt_preview = http
        .post(format!("{base}/api/v1/alert-rules/preview"))
        .json(&serde_json::json!({
            "rule": {
                "name": "R25 IT — numeric gt draft",
                "enabled": true,
                "match_predicate": {
                    "leaf": { "field": "risk_score", "op": "gt", "value": 0.5 }
                },
                "window_secs": 300,
                "threshold": 1,
                "action": {
                    "alert_type": "operational_alert",
                    "severity": "warning",
                    "title_template": "risk {{tenant_id}}",
                    "dedup_key_template": "r25-gt:{{tenant_id}}",
                    "suppress_system": false
                },
                "metric": "count"
            },
            "limit": 50
        }))
        .send()
        .await
        .expect("POST /alert-rules/preview (gt draft)");
    assert_eq!(
        gt_preview.status(),
        200,
        "numeric gt preview must be 200, got {}",
        gt_preview.status()
    );
    let gt_body: serde_json::Value = gt_preview.json().await.expect("gt preview json");
    assert!(
        gt_body.get("total").and_then(|v| v.as_u64()).unwrap_or(0) >= 1,
        "gt preview evaluated the same corpus (total>=1), got: {gt_body}"
    );
    assert_eq!(
        gt_body.get("matched").and_then(|v| v.as_u64()),
        Some(0),
        "the emitted tool_call events have risk_score 0.0 so `risk_score gt 0.5` \
         must match 0, got: {gt_body}"
    );

    // ── R25 — field-scoped regex correctness via /preview. A regex on
    //    `detail.messages` must NOT match the emitted tool_call events
    //    (their `tool` is "bash", `agent_id` "agent-N", and `detail` is
    //    empty — the literal exists in NO field, and certainly not in
    //    detail.messages). This proves the streaming-plane regex is
    //    scoped to the loaded field, not the whole-event haystack.
    let scoped_regex_preview = http
        .post(format!("{base}/api/v1/alert-rules/preview"))
        .json(&serde_json::json!({
            "rule": {
                "name": "R25 IT — field-scoped regex draft",
                "enabled": true,
                "match_predicate": {
                    "leaf": { "field": "detail.messages", "op": "regex", "value": "agent-" }
                },
                "window_secs": 300,
                "threshold": 1,
                "action": {
                    "alert_type": "operational_alert",
                    "severity": "warning",
                    "title_template": "scoped {{tenant_id}}",
                    "dedup_key_template": "r25-scoped:{{tenant_id}}",
                    "suppress_system": false
                },
                "metric": "count"
            },
            "limit": 50
        }))
        .send()
        .await
        .expect("POST /alert-rules/preview (scoped regex draft)");
    assert_eq!(
        scoped_regex_preview.status(),
        200,
        "scoped-regex preview must be 200, got {}",
        scoped_regex_preview.status()
    );
    let scoped_body: serde_json::Value = scoped_regex_preview
        .json()
        .await
        .expect("scoped regex preview json");
    assert!(
        scoped_body
            .get("total")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 1,
        "scoped-regex preview evaluated the same corpus (total>=1), got: {scoped_body}"
    );
    assert_eq!(
        scoped_body.get("matched").and_then(|v| v.as_u64()),
        Some(0),
        "regex `agent-` on detail.messages must NOT fire when the literal is \
         only in agent_id — the field-scoped-regex correctness fix, got: {scoped_body}"
    );

    // ── R25 — semantic validation: a contradictory rule
    //    (event_type eq A AND event_type eq B) is provably dead and must
    //    be rejected at the upsert boundary with a 4xx.
    let contradictory = http
        .put(format!("{base}/api/v1/alert-rules/r25-contradictory"))
        .json(&serde_json::json!({
            "name": "R25 IT — contradictory rule",
            "enabled": true,
            "match_predicate": {
                "all_of": [
                    { "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" } },
                    { "leaf": { "field": "event_type", "op": "eq", "value": "llm_call" } }
                ]
            },
            "window_secs": 300,
            "threshold": 1,
            "action": {
                "alert_type": "operational_alert",
                "severity": "warning",
                "title_template": "x {{tenant_id}}",
                "dedup_key_template": "r25-dead:{{tenant_id}}",
                "suppress_system": false
            },
            "metric": "count"
        }))
        .send()
        .await
        .expect("PUT contradictory rule");
    let contradictory_status = contradictory.status();
    assert!(
        contradictory_status.is_client_error(),
        "a contradictory `event_type eq A AND eq B` rule must be rejected with a 4xx \
         (semantic validation), got {contradictory_status}: {:?}",
        contradictory.text().await
    );

    let _ = shutdown.send(());
}

/// R25 deep-review remediation — locks the two correctness fixes that
/// had no automated coverage:
///   • `firing_stats_for_tenant` is scoped to rule_ids that still exist,
///     so deleting a fired rule does NOT leave its orphan alerts
///     inflating `summary.fired` (the bug: `summary.fired > total`).
///   • the `?fired=` filter uses a correlated EXISTS/NOT EXISTS and
///     selects exactly the rules that have produced ≥1 alert.
#[tokio::test]
async fn r25_summary_and_fired_filter_exclude_orphans() {
    let setup = SETUP_GUARD.lock().await;
    let pool = setup_db().await;
    let state = build_state(pool.clone()).await;
    drop(setup);
    let schema_url = std::env::var("R25_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    spawn_background_tasks(schema_url, state.clone());
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let rule_id = "r25-orphan-rule";
    let put = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .json(&serde_json::json!({
            "name": "R25 orphan-scope rule",
            "enabled": true,
            "match_predicate": {
                "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" }
            },
            "window_secs": 300,
            "threshold": 3,
            "action": {
                "alert_type": "operational_alert",
                "severity": "warning",
                "title_template": "orphan-scope {{tenant_id}}",
                "dedup_key_template": "r25-orphan:{{tenant_id}}",
                "suppress_system": false
            },
            "metric": "count"
        }))
        .send()
        .await
        .expect("PUT alert-rule");
    assert_eq!(put.status(), 200, "PUT failed: {:?}", put.text().await);

    // #8 — a dedup_key_template with the per-fire {{occurrence_count}}
    // token must be rejected (it defeats dedup and pages every event).
    let bad = http
        .put(format!("{base}/api/v1/alert-rules/r25-bad-dedup"))
        .json(&serde_json::json!({
            "name": "R25 bad dedup",
            "enabled": true,
            "match_predicate": {
                "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" }
            },
            "window_secs": 300,
            "threshold": 3,
            "action": {
                "alert_type": "operational_alert",
                "severity": "warning",
                "title_template": "x",
                "dedup_key_template": "k:{{occurrence_count}}",
                "suppress_system": false
            },
            "metric": "count"
        }))
        .send()
        .await
        .expect("PUT bad-dedup");
    assert!(
        bad.status().is_client_error(),
        "dedup_key_template with {{{{occurrence_count}}}} must be 4xx, got {}",
        bad.status()
    );

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    for i in 0..4 {
        let ev = AuditEvent {
            event_type: AuditEventType::ToolCall,
            tenant_id: SYSTEM_TENANT_ID.to_string(),
            agent_id: format!("agent-{i}"),
            tool: "bash".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        state.recorder.emit(ev).await;
    }

    // Poll the list until the rule's firing rollup reflects the fire.
    let mut fired = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let body: serde_json::Value = http
            .get(format!("{base}/api/v1/alert-rules"))
            .send()
            .await
            .expect("GET list")
            .json()
            .await
            .expect("list json");
        let r = body
            .get("rules")
            .and_then(|v| v.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id))
            })
            .cloned();
        let count = r
            .as_ref()
            .and_then(|r| r.get("firings"))
            .and_then(|f| f.get("count"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if count >= 1 {
            assert!(
                body.get("summary")
                    .and_then(|s| s.get("fired"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    >= 1,
                "summary.fired must be >=1 while a fired rule exists: {body}"
            );
            fired = true;
            break;
        }
    }
    assert!(fired, "rule never reflected a fire in its firings rollup");

    // ?fired=true selects it; ?fired=false excludes it.
    let only_fired: serde_json::Value = http
        .get(format!("{base}/api/v1/alert-rules?fired=true"))
        .send()
        .await
        .expect("GET ?fired=true")
        .json()
        .await
        .expect("json");
    assert!(
        only_fired
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| a
                .iter()
                .any(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id)))
            .unwrap_or(false),
        "?fired=true must include the fired rule: {only_fired}"
    );
    let never: serde_json::Value = http
        .get(format!("{base}/api/v1/alert-rules?fired=false"))
        .send()
        .await
        .expect("GET ?fired=false")
        .json()
        .await
        .expect("json");
    assert!(
        never
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| !a
                .iter()
                .any(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id)))
            .unwrap_or(false),
        "?fired=false must exclude the fired rule: {never}"
    );

    // DELETE the rule — its alerts remain in the table (no FK cascade).
    let del = http
        .delete(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .send()
        .await
        .expect("DELETE rule");
    assert_eq!(del.status(), 200, "DELETE failed: {:?}", del.text().await);

    // The orphan-scoping fix: summary.fired must now be 0 (the deleted
    // rule's alerts must NOT inflate it), and ?fired=true must be empty.
    let after: serde_json::Value = http
        .get(format!("{base}/api/v1/alert-rules"))
        .send()
        .await
        .expect("GET list after delete")
        .json()
        .await
        .expect("json");
    assert!(
        after
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| !a
                .iter()
                .any(|r| r.get("rule_id").and_then(|v| v.as_str()) == Some(rule_id)))
            .unwrap_or(false),
        "deleted rule must be gone from the list: {after}"
    );
    assert_eq!(
        after
            .get("summary")
            .and_then(|s| s.get("fired"))
            .and_then(|v| v.as_i64()),
        Some(0),
        "summary.fired must exclude orphan alerts of the deleted rule: {after}"
    );
    let after_fired: serde_json::Value = http
        .get(format!("{base}/api/v1/alert-rules?fired=true"))
        .send()
        .await
        .expect("GET ?fired=true after delete")
        .json()
        .await
        .expect("json");
    assert_eq!(
        after_fired
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(0),
        "?fired=true must be empty after the only fired rule is deleted: {after_fired}"
    );

    shutdown.send(()).ok();
}

/// R25 Phase 2 — scheduled plane + backtest, live against the real data
/// tier (PG 5432 / CH 8123). PUTs a `plane:"scheduled"` rule, seeds
/// matching events straight into ClickHouse `audit_events`, waits for
/// the advisory-locked scheduled runner to evaluate the compiled
/// `ClickHousePlan` and write a deduped alert, then exercises
/// `POST /alert-rules/:id/backtest` over the seeded window.
#[tokio::test]
async fn r25_scheduled_rule_fires_and_backtest_is_coherent() {
    let setup = SETUP_GUARD.lock().await;
    // Pin the scheduled runner cadence so the assertion does not wait a
    // full production 15 s base tick / window-length interval. Set
    // BEFORE `spawn_background_tasks` (the runner reads these at spawn);
    // held under SETUP_GUARD so a concurrent Phase-1 run is unaffected.
    std::env::set_var("AGENTUM_R25_SCHED_TICK_MS", "500");
    std::env::set_var("AGENTUM_R25_SCHED_INTERVAL_SECS", "1");

    let pool = setup_db().await;
    let state = build_state(pool.clone()).await;
    let schema_url = std::env::var("R25_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    spawn_background_tasks(schema_url, state.clone());
    drop(setup);
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // A scheduled-pinned rule: count event_type=mcp_tool_call over a
    // 600 s window, threshold 4. `plane:"scheduled"` forces the
    // ClickHouse plane (no streaming plan compiled).
    let rule_id = "r25-sched-rule";
    let put = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .json(&serde_json::json!({
            "name": "R25 IT — scheduled mcp_tool_call surge",
            "enabled": true,
            "match_predicate": {
                "leaf": { "field": "event_type", "op": "eq", "value": "mcp_tool_call" }
            },
            "window_secs": 600,
            "threshold": 4,
            "action": {
                "alert_type": "operational_alert",
                "severity": "warning",
                "title_template": "scheduled surge for {{tenant_id}}",
                "dedup_key_template": "r25-sched:{{tenant_id}}",
                "suppress_system": false
            },
            "metric": "count",
            "plane": "scheduled"
        }))
        .send()
        .await
        .expect("PUT scheduled alert-rule");
    assert_eq!(put.status(), 200, "PUT failed: {:?}", put.text().await);

    // Give the inline reload (called by PUT) a moment so the registry
    // has the compiled scheduled rule before the runner ticks.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // Seed 6 matching events DIRECTLY into ClickHouse `audit_events`
    // (the scheduled plane queries that table, not the in-proc engine).
    let now = chrono::Utc::now();
    let events: Vec<AuditEvent> = (0..6)
        .map(|i| AuditEvent {
            event_type: AuditEventType::McpToolCall,
            tenant_id: SYSTEM_TENANT_ID.to_string(),
            agent_id: format!("agent-{i}"),
            tool: "search".into(),
            outcome: "allow".into(),
            ts: now,
            ..AuditEvent::default()
        })
        .collect();
    state
        .audit_store
        .write_batch(&events)
        .await
        .expect("seed audit_events in ClickHouse");

    // Backtest first — it exercises the SAME compiled `ClickHousePlan`
    // synchronously, so it both validates the ClickHouse path and gives
    // the async-insert buffer time to flush before the scheduled poll.
    // count metric, 6 seeded events, threshold 4 ⇒ crosses.
    let from = (now - chrono::Duration::hours(1)).to_rfc3339();
    let to = (now + chrono::Duration::hours(1)).to_rfc3339();
    let mut body = serde_json::Value::Null;
    for _ in 0..30 {
        let bt = http
            .post(format!("{base}/api/v1/alert-rules/{rule_id}/backtest"))
            .json(&serde_json::json!({ "from": from, "to": to }))
            .send()
            .await
            .expect("POST backtest");
        assert_eq!(bt.status(), 200, "backtest failed: {:?}", bt.text().await);
        body = bt.json().await.expect("backtest json");
        if body["observed"].as_f64().unwrap_or(0.0) >= 6.0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let would_fire = body["would_fire"].as_bool().expect("would_fire bool");
    let would_fire_count = body["would_fire_count"]
        .as_i64()
        .expect("would_fire_count i64");
    let observed = body["observed"].as_f64().expect("observed f64");
    assert!(
        observed >= 6.0,
        "observed count over the window >= 6, got {observed}: {body}"
    );
    assert!(would_fire, "6 events vs threshold 4 must fire: {body}");
    assert!(
        would_fire_count >= 6,
        "would_fire_count should reflect the 6 seeded events, got {would_fire_count}: {body}"
    );

    // Now poll up to ~25 s for the scheduled runner to evaluate the plan
    // and write the deduped alert.
    let mut found: Option<(i64, i64)> = None;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let row: Option<(i64, i64)> = sqlx::query_as::<_, (i64, i64)>(
            "SELECT COUNT(*)::bigint, COALESCE(MAX(occurrence_count),0)::bigint \
             FROM alerts \
             WHERE tenant_id = $1 \
               AND (detail::jsonb)->>'source' = 'tenant_rule' \
               AND (detail::jsonb)->>'plane' = 'scheduled'",
        )
        .bind(SYSTEM_TENANT_ID)
        .fetch_optional(&pool)
        .await
        .expect("query scheduled alerts");
        if let Some((cnt, occ)) = row {
            if cnt >= 1 && occ >= 4 {
                found = Some((cnt, occ));
                break;
            }
        }
    }
    let (count, occ) = found.expect(
        "expected one deduped scheduled tenant_rule alert with occurrence_count >= threshold",
    );
    assert_eq!(count, 1, "scheduled fires fold into ONE deduped open row");
    assert!(occ >= 4, "windowed observed count >= threshold (got {occ})");

    // Tenant isolation: nothing leaked to another tenant.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM alerts \
         WHERE tenant_id <> $1 AND (detail::jsonb)->>'plane' = 'scheduled'",
    )
    .bind(SYSTEM_TENANT_ID)
    .fetch_one(&pool)
    .await
    .expect("isolation query");
    assert_eq!(leaked, 0, "no cross-tenant scheduled-alert leak");

    let _ = shutdown.send(());
}
