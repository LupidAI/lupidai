//! S2-A04 — integration tests for governing-revision attribution on
//! ClickHouse `audit_events`.
//!
//! Covers four wire-format invariants:
//!   - INSERT then SELECT a row carrying a non-NULL `governing_revision_id`
//!     round-trips the UUID byte-for-byte (spec §Tests #2).
//!   - INSERT then SELECT a row with `governing_revision_id = NULL` is
//!     legal at the ClickHouse layer — `Nullable(UUID)` accepts NULL, and
//!     the `clickhouse::serde::uuid::option` adapter encodes `None`
//!     correctly (spec §Tests #3).
//!   - `acl_resolver_resolved_at` keeps microsecond precision across the
//!     `DateTime<Utc>` → `DateTime64(6)` boundary; the conversion is
//!     symmetrical via `timestamp_micros` / `from_timestamp_micros`
//!     (spec §Tests #4).
//!   - Calling `ensure_schema()` twice in a row does not error — every
//!     ALTER added by S2-A04 uses `ADD COLUMN IF NOT EXISTS`
//!     (spec §Tests #5).
//!
//! Gating: requires `CLICKHOUSE_URL` AND `TEST_DATABASE_URL` per
//! `.claude/rules/tests.md`. If either is unset the test prints a skip
//! message and returns cleanly — production CI provides both.
//!
//! Parity (spec §Tests #1) is asserted at compile time by the
//! `agentum_audit_macros::assert_audit_event_clickhouse_parity!` macro
//! block in `src/store.rs`; removing any of the three S2-A04 columns from
//! either struct makes the workspace fail to build.

use std::sync::Arc;

use agentum_audit::ClickHouseAuditStore;

/// Returns `(clickhouse_url, db_url)` or `None` to skip — used by every
/// test below to short-circuit when the integration deps aren't reachable.
fn read_gating_env() -> Option<(String, String)> {
    let ch_url = match std::env::var("CLICKHOUSE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "S2-A04 integration test skipped — set CLICKHOUSE_URL to verify \
                 governing-revision wire-format round-trips."
            );
            return None;
        }
    };
    let db_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "S2-A04 integration test skipped — TEST_DATABASE_URL is required \
                 to construct the PgAgentSchemaStore plumbing (even though this \
                 test does not exercise the schema store directly)."
            );
            return None;
        }
    };
    Some((ch_url, db_url))
}

/// Build a `ClickHouseAuditStore` against a freshly-created database, plus
/// the bootstrap client we use to drop the database on exit. Returns
/// `(store, bootstrap, database)`. Mirrors the `dim_overflow_write.rs`
/// setup so the two integration tests share a known-good harness.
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
        "agentum_test_s2_a04_{test_slug}_{}",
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
    // merge/project-mode-choice: ClickHouseAuditStore::new gained a device_resolver
    // parameter (WS-MC-06). Test passes a tiny-capacity resolver against the same pool.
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

/// Hand-rolled minimal `audit_events` schema that includes every column
/// `ClickHouseAuditRow` currently emits in struct-declaration order. The
/// `clickhouse::Row` derive serialises rows positionally on the wire so
/// the DDL order MUST match the struct field order — any drift surfaces
/// as a deserialize error on read.
///
/// We deliberately do NOT call `store.ensure_schema()` here because the
/// production path walks `tenant_schemas` and applies materialised
/// `dim_*` columns for every live tenant, which depends on real Postgres
/// state. The S2-A04 columns we test are still on this hand-rolled
/// schema; the `ensure_schema_is_idempotent` test below exercises the
/// real path against an empty tenant_schemas table.
async fn create_minimal_audit_events_table(client: &clickhouse::Client, database: &str) {
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                event_type LowCardinality(String), \
                ts DateTime, \
                log_timestamp Nullable(DateTime), \
                tenant_id LowCardinality(String), \
                target_tenant_id LowCardinality(String) DEFAULT '', \
                workspace_id Nullable(String), \
                project_id Nullable(String), \
                agent_id String, \
                session_id String, \
                actor String, \
                tool String, \
                resource String, \
                outcome LowCardinality(String), \
                rule_id Nullable(String), \
                policy_hash String DEFAULT '', \
                advice String DEFAULT '', \
                decision_source String DEFAULT '', \
                risk_score Float32 DEFAULT 0.0, \
                severity Nullable(String), \
                classification Nullable(String), \
                source_ip Nullable(String), \
                request_id Nullable(String), \
                http_context Nullable(String), \
                before_value Nullable(String), \
                after_value Nullable(String), \
                changed_fields Nullable(String), \
                operator_email Nullable(String), \
                operator_role Nullable(String), \
                tags Nullable(String), \
                detail String, \
                user_id String DEFAULT '', \
                user_email String DEFAULT '', \
                user_trust String DEFAULT '', \
                resource_id String DEFAULT '', \
                trace_id String DEFAULT '', \
                sequence_no Nullable(UInt64), \
                agent_user_id Nullable(String), \
                operator_id Nullable(String), \
                span_id Nullable(String), \
                parent_span_id Nullable(String), \
                risk_decomposition Nullable(String), \
                dim_overflow Map(LowCardinality(String), String) DEFAULT map(), \
                governing_revision_id Nullable(UUID), \
                governing_revision_hash Nullable(String), \
                acl_resolver_resolved_at Nullable(DateTime64(6)) \
            ) ENGINE = MergeTree() ORDER BY (tenant_id, ts, agent_id, event_id)"
        ))
        .execute()
        .await
        .expect("create audit_events table");
}

#[tokio::test]
async fn insert_and_select_governing_revision_id() {
    use agentum_audit::AuditStore;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};
    use chrono::TimeZone;

    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "rt").await;
    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");
    create_minimal_audit_events_table(client, &database).await;

    let rev_id = uuid::Uuid::new_v4();
    let rev_hash: String = "a".repeat(64);
    // S2-A04 §Tests #4 — microsecond precision on `DateTime64(6)`.
    // Pick a value whose last three digits are non-zero so any
    // truncation-to-millis regression flips the assertion.
    let resolved_at = chrono::Utc
        .timestamp_micros(1_725_000_123_456_789)
        .single()
        .expect("static micros must convert to a single DateTime");

    let event_id = uuid::Uuid::new_v4();
    let mut event = AuditEvent {
        event_id,
        event_type: AuditEventType::PolicyAllow,
        tenant_id: "tenant-s2-a04".into(),
        agent_id: String::new(), // skip the scope resolver fast-path
        session_id: "session-z".into(),
        actor: "agent:agent-z".into(),
        tool: "search".into(),
        resource: "https://example.com".into(),
        outcome: "allow".into(),
        ..AuditEvent::default()
    };
    event.governing_revision_id = Some(rev_id);
    event.governing_revision_hash = Some(rev_hash.clone());
    event.acl_resolver_resolved_at = Some(resolved_at);

    store
        .write_batch(std::slice::from_ref(&event))
        .await
        .expect("write_batch must accept the S2-A04 fields");

    // Read back the three columns. `Nullable(UUID)` deserialises to
    // `Option<Uuid>` via the same serde adapter the row uses on insert.
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct Readback {
        #[serde(with = "clickhouse::serde::uuid::option")]
        governing_revision_id: Option<uuid::Uuid>,
        governing_revision_hash: Option<String>,
        // `DateTime64(6)` ⇒ raw `i64` micros (no chrono feature on
        // clickhouse 0.11). Compare against `timestamp_micros()` of the
        // original DateTime to assert no precision loss.
        acl_resolver_resolved_at: Option<i64>,
    }

    let row: Readback = client
        .query(&format!(
            "SELECT governing_revision_id, governing_revision_hash, acl_resolver_resolved_at \
             FROM {database}.audit_events WHERE event_id = ?"
        ))
        .bind(event_id.to_string())
        .fetch_one()
        .await
        .expect("select governing-revision columns");

    assert_eq!(row.governing_revision_id, Some(rev_id));
    assert_eq!(
        row.governing_revision_hash.as_deref(),
        Some(rev_hash.as_str())
    );
    // Microsecond round-trip: every digit must survive.
    assert_eq!(
        row.acl_resolver_resolved_at,
        Some(resolved_at.timestamp_micros()),
        "acl_resolver_resolved_at must round-trip with microsecond precision",
    );

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}

#[tokio::test]
async fn null_governing_revision_id_is_legal() {
    use agentum_audit::AuditStore;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};

    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "null").await;
    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");
    create_minimal_audit_events_table(client, &database).await;

    // Default event — every S2-A04 field is None.
    let event_id = uuid::Uuid::new_v4();
    let event = AuditEvent {
        event_id,
        event_type: AuditEventType::PolicyAllow,
        tenant_id: "tenant-s2-a04-null".into(),
        agent_id: String::new(),
        session_id: "session-null".into(),
        actor: "agent:agent-null".into(),
        tool: "search".into(),
        resource: "https://example.com".into(),
        outcome: "allow".into(),
        ..AuditEvent::default()
    };
    assert!(event.governing_revision_id.is_none());

    store
        .write_batch(std::slice::from_ref(&event))
        .await
        .expect("write_batch must accept None for all three S2-A04 fields");

    #[derive(clickhouse::Row, serde::Deserialize)]
    struct Readback {
        #[serde(with = "clickhouse::serde::uuid::option")]
        governing_revision_id: Option<uuid::Uuid>,
        governing_revision_hash: Option<String>,
        acl_resolver_resolved_at: Option<i64>,
    }

    let row: Readback = client
        .query(&format!(
            "SELECT governing_revision_id, governing_revision_hash, acl_resolver_resolved_at \
             FROM {database}.audit_events WHERE event_id = ?"
        ))
        .bind(event_id.to_string())
        .fetch_one()
        .await
        .expect("select must succeed even when the row carries NULL columns");

    assert!(row.governing_revision_id.is_none());
    assert!(row.governing_revision_hash.is_none());
    assert!(row.acl_resolver_resolved_at.is_none());

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}

#[tokio::test]
async fn ensure_schema_is_idempotent() {
    let (ch_url, db_url) = match read_gating_env() {
        Some(p) => p,
        None => return,
    };
    let (store, bootstrap, database) = make_store(&ch_url, &db_url, "idemp").await;

    // First call: creates the table + adds every column from scratch.
    // Second call: every ALTER hits `ADD COLUMN IF NOT EXISTS` and is a
    // metadata-only no-op. Errors propagate via `?` in `ensure_schema`
    // (the new ALTERs sit inside the legacy silent-`.ok()` batch but the
    // S1-05 emit/tenant_schemas paths after it propagate errors); a
    // genuine codec-conflict regression would surface from either pass.
    store
        .ensure_schema()
        .await
        .expect("first ensure_schema call");
    store
        .ensure_schema()
        .await
        .expect("second ensure_schema call must be idempotent");

    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}
