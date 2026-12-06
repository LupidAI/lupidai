//! S1-06b — load-bearing integration test for the
//! `AuditEvent.dimensions` → `dim_overflow Map(LowCardinality(String), String)`
//! wire-format round-trip.
//!
//! The `clickhouse 0.11` RowBinary serializer has no `Map` support
//! (`serialize_map` is `todo!()` and panics at runtime). The store
//! projection in `src/store.rs` ships `Vec<(String, String)>` instead,
//! relying on the LEB128-length-prefixed sequence emitted by
//! `serialize_seq` being wire-compatible with the CH `Map(K, V)` column.
//! This test is the only place that compatibility is actually validated
//! end-to-end. If `Vec<(String, String)>` ever stops round-tripping
//! through `Map(...)` (e.g. a future `clickhouse` crate upgrade), this
//! test catches it before the change reaches main.
//!
//! Gating: requires `CLICKHOUSE_URL` AND `TEST_DATABASE_URL` per
//! `.claude/rules/tests.md`. If either is unset, the test prints a
//! skip message and returns cleanly (not an error). Production CI
//! provides both; offline-dev workstations skip silently.

use std::collections::BTreeMap;
use std::sync::Arc;

use agentum_audit::{AuditStore, ClickHouseAuditStore};
use agentum_core::models::audit::{AuditEvent, AuditEventType, DimensionValue};
use agentum_identity::tenant_schema::store::PgAgentSchemaStore;

#[tokio::test]
async fn dim_overflow_round_trips_through_clickhouse_map_column() {
    // Skip cleanly when the integration deps are absent.
    let ch_url = match std::env::var("CLICKHOUSE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "S1-06b integration test skipped — set CLICKHOUSE_URL to verify \
                 the Vec<(String, String)> -> Map(LowCardinality(String), String) \
                 wire-format round-trip."
            );
            return;
        }
    };
    let db_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "S1-06b integration test skipped — TEST_DATABASE_URL is required \
                 to construct the PgAgentSchemaStore plumbing (even though this \
                 test does not exercise it directly)."
            );
            return;
        }
    };

    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect to TEST_DATABASE_URL");
    let tenant_schema_store = PgAgentSchemaStore::new(pool);

    // Use a per-run database name so concurrent CI shards don't collide.
    // ClickHouse `CREATE DATABASE IF NOT EXISTS` is idempotent; we drop on
    // exit best-effort.
    let database = format!("agentum_test_s1_06b_{}", uuid::Uuid::new_v4().simple());

    // Bootstrap: create the database via a bare `clickhouse::Client` (the
    // `ClickHouseAuditStore::new` constructor binds to a specific database
    // up-front, so we need it created beforehand).
    let bootstrap = clickhouse::Client::default().with_url(&ch_url);
    bootstrap
        .query(&format!("CREATE DATABASE IF NOT EXISTS {database}"))
        .execute()
        .await
        .expect("create test database");

    // WS-14 — `ClickHouseAuditStore::new` now requires an `AgentResolver`
    // handle. This test doesn't exercise scope resolution; construct a
    // resolver against a lazily-connected `PgPool` that never gets hit.
    let resolver_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy(&db_url)
        .expect("lazy PgPool for resolver stub");
    let agent_resolver = agentum_core::agent_resolver::AgentResolver::new(
        resolver_pool.clone(),
        16,
        std::time::Duration::from_secs(60),
    );
    // WS-MC-06 — endpoint-plane device resolver. This test doesn't
    // exercise device-scope resolution; lazy PgPool, never hit.
    let device_resolver = agentum_core::device_resolver::DeviceResolver::new(
        resolver_pool,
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
        &ch_url,
        &database,
        Arc::clone(&tenant_schema_store),
        agent_resolver,
        device_resolver,
        // WS-16 — tests don't exercise billing; pass a disabled emitter
        // (no Postgres pool, all emit calls no-op + debug log).
        Arc::new(agentum_core::UsageEmitter::disabled()),
        tier_resolver,
    );

    // We deliberately do NOT call `store.ensure_schema()` here because that
    // path walks `tenant_schemas` and applies materialised `dim_*` columns
    // for every live tenant, which depends on real Postgres state. Instead,
    // we hand-roll the minimum schema needed to exercise the `dim_overflow`
    // projection: every column on `ClickHouseAuditRow` plus the `Map`
    // column under test. Schema must match `ClickHouseAuditRow` field order
    // because the `clickhouse::Row` derive emits an ordered INSERT.
    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client");
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                event_type LowCardinality(String), \
                ts DateTime, \
                log_timestamp Nullable(DateTime), \
                tenant_id LowCardinality(String), \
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
                dim_overflow Map(LowCardinality(String), String) DEFAULT map() \
            ) ENGINE = MergeTree() ORDER BY (tenant_id, ts, agent_id, event_id)"
        ))
        .execute()
        .await
        .expect("create audit_events table");

    // Emit an event with three dimensions through the production write
    // path. `BTreeMap` ensures deterministic key ordering on the wire.
    let event_id = uuid::Uuid::new_v4();
    let mut dimensions: BTreeMap<String, DimensionValue> = BTreeMap::new();
    dimensions.insert("account_id".into(), DimensionValue::String("acme".into()));
    dimensions.insert("bot_id".into(), DimensionValue::String("acme".into()));
    dimensions.insert("env".into(), DimensionValue::String("prod".into()));

    let event = AuditEvent {
        event_id,
        event_type: AuditEventType::PolicyAllow,
        tenant_id: "tenant-s1-06b".into(),
        agent_id: "agent-1".into(),
        dimensions,
        ..AuditEvent::default()
    };

    store
        .write_batch(std::slice::from_ref(&event))
        .await
        .expect("write_batch must accept the dim_overflow projection");

    // Read back via the Map subscript syntax — this is the operator-facing
    // query contract for v1. If `Vec<(String, String)>` did NOT serialize
    // wire-compatibly with `Map(...)`, either the INSERT would fail above
    // or the subscript reads would return empty strings here.
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct DimReadback {
        account: String,
        bot: String,
        env: String,
    }

    let row: DimReadback = client
        .query(&format!(
            "SELECT \
                dim_overflow['account_id'] AS account, \
                dim_overflow['bot_id']     AS bot, \
                dim_overflow['env']        AS env \
             FROM {database}.audit_events \
             WHERE event_id = ?"
        ))
        .bind(event_id.to_string())
        .fetch_one()
        .await
        .expect("subscript read against dim_overflow");

    assert_eq!(row.account, "acme");
    assert_eq!(row.bot, "acme");
    assert_eq!(row.env, "prod");

    // Bonus: assert `mapKeys` returns all three keys. This proves the
    // round-trip preserves keys, not just values reachable by subscript.
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct KeysReadback {
        keys: Vec<String>,
    }

    let keys: KeysReadback = client
        .query(&format!(
            "SELECT mapKeys(dim_overflow) AS keys \
             FROM {database}.audit_events \
             WHERE event_id = ?"
        ))
        .bind(event_id.to_string())
        .fetch_one()
        .await
        .expect("mapKeys read");

    // ClickHouse `Map` does not guarantee key order on read. Sort before
    // asserting so the test is robust to engine-internal reorderings.
    let mut sorted = keys.keys.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec!["account_id".to_string(), "bot_id".into(), "env".into()],
        "round-trip must preserve all three keys",
    );

    // Cleanup — best-effort. Failures here are not test failures.
    let _ = bootstrap
        .query(&format!("DROP DATABASE IF EXISTS {database}"))
        .execute()
        .await;
}
