//! Y07 — integration tests for the `pii_health_findings` ClickHouse
//! table and the [`ClickHouseAuditStore::insert_pii_health_finding`]
//! writer.
//!
//! Gating: requires `CLICKHOUSE_URL` AND `TEST_DATABASE_URL` per
//! `.claude/rules/tests.md`. If either is unset the test prints a skip
//! message and returns cleanly — production CI provides both.

use std::sync::Arc;

use agentum_audit::{AuditStore, ClickHouseAuditStore, PiiHealthFinding};

/// Returns `(clickhouse_url, db_url)` or `None` to skip — used by every
/// test below to short-circuit when the integration deps aren't reachable.
fn read_gating_env() -> Option<(String, String)> {
    let ch_url = match std::env::var("CLICKHOUSE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "Y07 integration test skipped — set CLICKHOUSE_URL to verify \
                 pii_health_findings DDL + INSERT round-trips."
            );
            return None;
        }
    };
    let db_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "Y07 integration test skipped — TEST_DATABASE_URL is required \
                 to construct the PgAgentSchemaStore plumbing."
            );
            return None;
        }
    };
    Some((ch_url, db_url))
}

/// OPEN-07 — true if `token` matches the masked shape `^[0-9a-f]{8}/[0-9]+c$`.
/// Avoids a `regex` dev-dep; the format is simple enough to check by hand.
fn regex_like_token(token: &str) -> bool {
    let Some((hex, rest)) = token.split_once('/') else {
        return false;
    };
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Some(digits) = rest.strip_suffix('c') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Build a `ClickHouseAuditStore` against a freshly-created database, plus
/// the bootstrap client we use to drop the database on exit. Mirrors the
/// `governing_revision_id.rs` setup.
async fn make_store(
    ch_url: &str,
    db_url: &str,
    test_slug: &str,
) -> (ClickHouseAuditStore, clickhouse::Client, String) {
    sqlx::any::install_default_drivers();
    let _pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(db_url)
        .await
        .expect("connect to TEST_DATABASE_URL");

    let pg_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(db_url)
        .await
        .expect("connect TEST_DATABASE_URL (postgres pool for schema store)");
    let tenant_schema_store = agentum_identity::tenant_schema::store::PgAgentSchemaStore::new(
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(db_url)
            .await
            .expect("any pool for schema store"),
    );

    let database = format!(
        "agentum_test_y07_{test_slug}_{}",
        uuid::Uuid::new_v4().simple()
    );

    let bootstrap = clickhouse::Client::default().with_url(ch_url);
    bootstrap
        .query(&format!("CREATE DATABASE IF NOT EXISTS {database}"))
        .execute()
        .await
        .expect("create test database");

    let agent_resolver = agentum_core::agent_resolver::AgentResolver::new(
        pg_pool.clone(),
        16,
        std::time::Duration::from_secs(60),
    );
    let device_resolver = agentum_core::device_resolver::DeviceResolver::new(
        pg_pool,
        16,
        std::time::Duration::from_secs(60),
    );
    // TB1-followup — tier resolver not exercised here; lazy-connect stub
    // pool so `.resolve()` demotes to "unknown" without a real Postgres hit.
    let tier_resolver = agentum_core::tenant_tier_resolver::TenantTierResolver::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://stub:stub@127.0.0.1:1/stub")
            .expect("lazy PgPool for tier resolver stub"),
        16,
        std::time::Duration::from_secs(60),
    );
    let store = ClickHouseAuditStore::new(
        ch_url,
        &database,
        tenant_schema_store,
        agent_resolver,
        device_resolver,
        Arc::new(agentum_core::UsageEmitter::disabled()),
        tier_resolver,
    );
    (store, bootstrap, database)
}

/// Spec § Verification — `ensure_schema()` creates `pii_health_findings`
/// once, and calling it again is a no-op. The DDL uses `CREATE TABLE IF
/// NOT EXISTS`; a regression that swaps it for `CREATE TABLE` would
/// surface here as a "table already exists" error on the second call.
#[tokio::test]
async fn ensure_schema_creates_pii_health_findings_idempotently() {
    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "schema").await;

    store
        .ensure_schema()
        .await
        .expect("first ensure_schema call");
    store
        .ensure_schema()
        .await
        .expect("second ensure_schema call must be idempotent");

    // Confirm the table exists and has the columns we expect.
    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");
    let names: Vec<String> = client
        .query(&format!(
            "SELECT name FROM system.columns \
             WHERE database = '{database}' AND table = 'pii_health_findings' \
             ORDER BY position"
        ))
        .fetch_all::<String>()
        .await
        .expect("query system.columns for pii_health_findings");
    assert!(
        names.iter().any(|n| n == "finding_id"),
        "missing finding_id column; got {names:?}"
    );
    assert!(names.iter().any(|n| n == "tenant_id"));
    assert!(names.iter().any(|n| n == "pattern_id"));
    assert!(names.iter().any(|n| n == "field_path"));
    assert!(names.iter().any(|n| n == "sample_token"));
    assert!(names.iter().any(|n| n == "severity"));
    assert!(names.iter().any(|n| n == "sdk_pii_key_id"));

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}

/// Spec § Verification — INSERT then SELECT a finding round-trips every
/// field byte-for-byte through the `clickhouse::Row` wire path. Confirms
/// the column order in the DDL matches the `PiiHealthFindingWire` struct
/// field order (the RowBinary format is positional).
#[tokio::test]
async fn insert_pii_health_finding_round_trips() {
    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "rt").await;
    store.ensure_schema().await.expect("ensure_schema");

    let finding = PiiHealthFinding {
        tenant_id: "tenant-y07".to_string(),
        agent_id: "agent-y07".to_string(),
        event_id: uuid::Uuid::new_v4().to_string(),
        pattern_id: "email".to_string(),
        field_path: "detail.args.body".to_string(),
        // OPEN-07 — masked token, never raw PII.
        sample_token: "a3f8b2c1/17c".to_string(),
        severity: "medium".to_string(),
        sdk_pii_key_id: Some("0123456789abcdef".to_string()),
    };
    store
        .insert_pii_health_finding(finding.clone())
        .await
        .expect("insert_pii_health_finding");

    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");

    #[derive(clickhouse::Row, serde::Deserialize)]
    struct ReadRow {
        tenant_id: String,
        agent_id: String,
        event_id: String,
        pattern_id: String,
        field_path: String,
        sample_token: String,
        severity: String,
        sdk_pii_key_id: Option<String>,
    }
    let rows: Vec<ReadRow> = client
        .query(
            "SELECT tenant_id, agent_id, event_id, pattern_id, field_path, sample_token, severity, sdk_pii_key_id \
             FROM pii_health_findings WHERE tenant_id = ?",
        )
        .bind(&finding.tenant_id)
        .fetch_all::<ReadRow>()
        .await
        .expect("select pii_health_findings");

    assert_eq!(rows.len(), 1, "expected exactly one row");
    let r = &rows[0];
    assert_eq!(r.tenant_id, finding.tenant_id);
    assert_eq!(r.agent_id, finding.agent_id);
    assert_eq!(r.event_id, finding.event_id);
    assert_eq!(r.pattern_id, finding.pattern_id);
    assert_eq!(r.field_path, finding.field_path);
    assert_eq!(r.sample_token, finding.sample_token);
    // OPEN-07 — token shape, never raw PII.
    assert!(
        regex_like_token(&r.sample_token),
        "sample_token not masked: {}",
        r.sample_token
    );
    assert_eq!(r.severity, finding.severity);
    assert_eq!(r.sdk_pii_key_id, finding.sdk_pii_key_id);

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}

/// Spec § Verification — a finding with `sdk_pii_key_id = None` writes a
/// SQL NULL (not the empty string). Required because the column is
/// `Nullable(String)` and operator queries filter on `IS NULL`.
#[tokio::test]
async fn insert_pii_health_finding_null_pii_key() {
    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "null_pii_key").await;
    store.ensure_schema().await.expect("ensure_schema");

    let finding = PiiHealthFinding {
        tenant_id: "tenant-y07-null".to_string(),
        agent_id: "agent-y07-null".to_string(),
        event_id: uuid::Uuid::new_v4().to_string(),
        pattern_id: "ssn_us".to_string(),
        field_path: "detail.body".to_string(),
        sample_token: "b1c2d3e4/11c".to_string(),
        severity: "high".to_string(),
        sdk_pii_key_id: None,
    };
    store
        .insert_pii_health_finding(finding.clone())
        .await
        .expect("insert finding");

    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");
    let null_count: u64 = client
        .query(
            "SELECT count() FROM pii_health_findings \
             WHERE tenant_id = ? AND sdk_pii_key_id IS NULL",
        )
        .bind(&finding.tenant_id)
        .fetch_one::<u64>()
        .await
        .expect("count NULL pii_key_id rows");
    assert_eq!(null_count, 1, "expected one NULL-key row");

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}
