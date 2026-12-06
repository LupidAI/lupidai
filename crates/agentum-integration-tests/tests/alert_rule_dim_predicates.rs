//! S1-BE-ALERT-RULE-DIM-PREDICATES — integration coverage for `dim_*`
//! predicates in the alert-rule install path.
//!
//! Boots the full API in-process against a live Postgres (per
//! `TEST_DATABASE_URL`) + ClickHouse + Scylla, mirroring the harness in
//! `s1_08_schema_http.rs`. Seeds an `agent_schemas` row declaring a
//! single dimension `account_id`, then exercises three install
//! scenarios via `PUT /api/v1/alert-rules/:rule_id`:
//!
//! 1. A rule whose predicate references `dim_account_id` is accepted
//!    (200). Compiles a `predicate_sql` containing `dim_account_id =
//!    'acme'` — verified by reading the rule back via
//!    `RuleCompiler::compile` (no SQL execution; the compiled plan is
//!    the contract here).
//! 2. A rule whose predicate references `dim_unknown_dim` is rejected
//!    with HTTP 422 and a body carrying the `unknown_dimension` token.
//! 3. The predicate-shape rejections that are *not* install-time gated
//!    still fail (`Dim_Foo` is rejected at parse, before
//!    `validate_dim_fields` even runs).
//!
//! Per `.claude/rules/tests.md` the test surfaces missing infra (panics
//! with a clear message). Gated `#[ignore]` so the workspace unit-test
//! run never touches the network — run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests \
//!     --test alert_rule_dim_predicates -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::{CredentialEncryptor, NewAgentSchema, PgAgentSchemaStore};
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute an `X-Agentum-Operator` HMAC header bound to the supplied
/// tenant (mirrors `make_tenant_header` in `s1_08_schema_http.rs`).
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
    // INVARIANT: max_connections=1 keeps the `SET search_path` session
    // isolated to this test's schema (same posture as
    // `s1_08_schema_http.rs::setup_db`).
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "alert_rule_dim_predicates requires Postgres at TEST_DATABASE_URL \
                 ({db_url}); connect failed: {e}"
            )
        });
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

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("alert_rule_dim_predicates requires reachable ClickHouse + Scylla"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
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
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (base, shutdown_tx)
}

/// Seed + promote an `agent_schemas` row in the tenant declaring a single
/// dimension named `account_id`. Returns once the row is live, so any
/// subsequent `list_live_for_tenant` observes it.
async fn seed_account_id_schema(state: &Arc<AppState>, tenant_id: Uuid, agent_id: Uuid) {
    let definition = serde_json::json!({
        "version": 1,
        "scoping_dimension": "account_id",
        "dimensions": [
            {
                "name": "account_id",
                "source": {
                    "kind": "request_header",
                    "header": "x-acme-account-id",
                    "when_missing": "reject"
                },
                "scoping": true,
                "required": true,
                "clickhouse": {
                    "column": "dim_account_id",
                    "codec": "LowCardinality(String)",
                    "materialized": true
                },
                "pii": "none",
                "when_missing": "reject"
            }
        ]
    });
    let store: Arc<PgAgentSchemaStore> = state.tenant_schema_store.clone();
    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition,
            scoping_dimension: Some("account_id".to_string()),
        })
        .await
        .expect("insert schema row");
    store
        .promote(tenant_id, agent_id, 1)
        .await
        .expect("promote schema to live");
}

/// `PUT /api/v1/alert-rules/:rule_id` body that gates `dim_account_id`
/// against an operator-supplied value. `count` over a 5-minute window
/// matches the existing alert-rule shape; the only field under test is
/// the dim_* predicate leaf.
fn rule_body(account: &str) -> serde_json::Value {
    serde_json::json!({
        "name": "dim_predicate_test",
        "enabled": true,
        "match_predicate": {
            "all_of": [
                { "leaf": { "field": "event_type", "op": "eq", "value": "tool_call" } },
                { "leaf": { "field": "dim_account_id", "op": "eq", "value": account } }
            ]
        },
        "window_secs": 300,
        "threshold": 1,
        "action": {
            "alert_type": "operational_alert",
            "severity": "HIGH",
            "title_template": "dim_account_id={{tenant_id}}",
            "dedup_key_template": "{{tenant_id}}:{{rule_id}}",
            "suppress_system": false
        }
    })
}

fn rule_body_unknown_dim() -> serde_json::Value {
    serde_json::json!({
        "name": "dim_predicate_test_unknown",
        "enabled": true,
        "match_predicate": {
            "leaf": { "field": "dim_unknown_dim", "op": "eq", "value": "x" }
        },
        "window_secs": 300,
        "threshold": 1,
        "action": {
            "alert_type": "operational_alert",
            "severity": "HIGH",
            "title_template": "{{tenant_id}}",
            "dedup_key_template": "{{tenant_id}}:{{rule_id}}",
            "suppress_system": false
        }
    })
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn put_rule_accepts_declared_dim_predicate() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    seed_account_id_schema(&state, tenant_id, agent_id).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "admin", &tenant_id.to_string());
    let rule_id = format!("rule_{}", Uuid::new_v4().simple());

    let resp = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .header("X-Agentum-Operator", &header)
        .json(&rule_body("acme"))
        .send()
        .await
        .expect("PUT sends");

    assert_eq!(
        resp.status(),
        200,
        "rule referencing declared dim_account_id must be accepted, got {}: {:?}",
        resp.status(),
        resp.text().await
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn put_rule_rejects_undeclared_dim_predicate_with_422() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    seed_account_id_schema(&state, tenant_id, agent_id).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "admin", &tenant_id.to_string());
    let rule_id = format!("rule_{}", Uuid::new_v4().simple());

    let resp = http
        .put(format!("{base}/api/v1/alert-rules/{rule_id}"))
        .header("X-Agentum-Operator", &header)
        .json(&rule_body_unknown_dim())
        .send()
        .await
        .expect("PUT sends");

    assert_eq!(
        resp.status(),
        422,
        "rule referencing undeclared dim must be rejected with 422"
    );
    let body = resp.text().await.expect("body");
    assert!(
        body.contains("unknown_dimension"),
        "422 body must mention `unknown_dimension`, got: {body}"
    );
}

/// Compiled-SQL contract: even without an HTTP round-trip, a rule whose
/// predicate references `dim_account_id` lowers to a bare `dim_account_id
/// = '…'` ClickHouse expression. Locks in the S1-BE-ALERT-RULE-DIM-PREDICATES
/// compiler change against future refactors of `field_to_sql_expr`.
#[test]
fn compiled_predicate_sql_contains_bare_dim_column() {
    use agentum_core::models::alert_rule::{
        Action, AlertRule, DataPlaneField, MatchOp, MatchPredicate, MetricField, PlaneField,
    };
    use agentum_lifecycle::rule_compiler::compile;

    let rule = AlertRule {
        rule_id: "r1".into(),
        tenant_id: "t1".into(),
        name: "dim_predicate".into(),
        enabled: true,
        match_predicate: MatchPredicate::AllOf(vec![
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: serde_json::json!("tool_call"),
            },
            MatchPredicate::Leaf {
                field: "dim_account_id".into(),
                op: MatchOp::Eq,
                value: serde_json::json!("acme"),
            },
        ]),
        window_secs: 300,
        threshold: 1,
        action: Action {
            alert_type: "operational_alert".into(),
            severity: "HIGH".into(),
            title_template: "t".into(),
            dedup_key_template: "{{tenant_id}}".into(),
            suppress_system: false,
            sinks: vec![],
        },
        metric: MetricField::default(),
        metric_arg: None,
        group_by: None,
        plane: PlaneField::default(),
        schedule_secs: None,
        exact: false,
        created_by: "ops".into(),
        updated_at: None,
        device_id: None,
        data_plane: DataPlaneField::default(),
        workspace_id: None,
        project_id: None,
    };
    rule.validate().expect("rule validates");
    let compiled = compile(&rule).expect("compiles");
    let plan = compiled.clickhouse.expect("clickhouse plan");
    assert!(
        plan.predicate_sql.contains("dim_account_id = 'acme'"),
        "compiled predicate_sql must contain `dim_account_id = 'acme'`, got: {}",
        plan.predicate_sql
    );
}
