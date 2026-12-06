//! S1-11a — integration coverage for `probe_dropped_dims_have_data`.
//!
//! Validates that the probe (a) reports a hit when the materialised
//! `dim_<name>` column has non-empty data within the window, (b)
//! reports clean when the column is empty or out-of-window, and (c)
//! refuses to interpolate an unsafe column name.
//!
//! Gating: requires `CLICKHOUSE_URL`. `TEST_DATABASE_URL` is needed
//! only to satisfy `ClickHouseAuditStore::new`'s tenant-schema-store
//! parameter; the probe path itself does not touch Postgres.
//!
//! When either env is unset the test prints a skip line and returns
//! cleanly (mirrors `dim_overflow_write.rs`).

use agentum_audit::{AuditStore, ClickHouseAuditStore, DroppedDim};
use agentum_identity::tenant_schema::store::PgAgentSchemaStore;
use uuid::Uuid;

#[tokio::test]
async fn probe_reports_data_for_populated_dim_column() {
    let Some((store, database, client)) =
        bootstrap("probe_reports_data_for_populated_dim_column").await
    else {
        return;
    };

    let tenant_id = Uuid::new_v4();

    // Hand-build a minimal schema with one materialised dim column. We
    // skip `ensure_schema()` for the same reason as the dim_overflow
    // test — it touches real PG state.
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                tenant_id LowCardinality(String), \
                ts DateTime DEFAULT now(), \
                dim_account_id LowCardinality(String) DEFAULT '' \
             ) ENGINE = MergeTree() ORDER BY (tenant_id, ts)"
        ))
        .execute()
        .await
        .expect("create audit_events");

    // One row with non-empty data → probe should report it.
    client
        .query(&format!(
            "INSERT INTO {database}.audit_events (event_id, tenant_id, dim_account_id) \
             VALUES (?, ?, ?)"
        ))
        .bind(Uuid::new_v4().to_string())
        .bind(tenant_id.to_string())
        .bind("acme")
        .execute()
        .await
        .expect("insert with data");

    let hits = store
        .probe_dropped_dims_have_data(
            tenant_id,
            &[DroppedDim {
                logical_name: "account_id".into(),
                column: Some("dim_account_id".into()),
            }],
            30,
        )
        .await
        .expect("probe should succeed");

    assert_eq!(hits.len(), 1, "expected one hit, got {hits:?}");
    assert_eq!(hits[0].0, "account_id");
}

#[tokio::test]
async fn probe_reports_clean_when_dim_column_only_holds_default() {
    let Some((store, database, client)) =
        bootstrap("probe_reports_clean_when_dim_column_only_holds_default").await
    else {
        return;
    };

    let tenant_id = Uuid::new_v4();
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                tenant_id LowCardinality(String), \
                ts DateTime DEFAULT now(), \
                dim_account_id LowCardinality(String) DEFAULT '' \
             ) ENGINE = MergeTree() ORDER BY (tenant_id, ts)"
        ))
        .execute()
        .await
        .expect("create audit_events");

    // Row exists but `dim_account_id` defaults to '' — `notEmpty(...)`
    // should reject it. An IS-NOT-NULL probe would falsely flag this.
    client
        .query(&format!(
            "INSERT INTO {database}.audit_events (event_id, tenant_id) VALUES (?, ?)"
        ))
        .bind(Uuid::new_v4().to_string())
        .bind(tenant_id.to_string())
        .execute()
        .await
        .expect("insert without data");

    let hits = store
        .probe_dropped_dims_have_data(
            tenant_id,
            &[DroppedDim {
                logical_name: "account_id".into(),
                column: Some("dim_account_id".into()),
            }],
            30,
        )
        .await
        .expect("probe should succeed");

    assert!(
        hits.is_empty(),
        "expected no hits for default-only rows, got {hits:?} — \
         the probe is using `IS NOT NULL` instead of `notEmpty()`"
    );
}

#[tokio::test]
async fn probe_rejects_invalid_column_name() {
    let Some((store, _database, _client)) = bootstrap("probe_rejects_invalid_column_name").await
    else {
        return;
    };

    // `validate_column_name` requires `^dim_[a-z][a-z0-9_]{0,31}$`.
    // Anything else (including a SQL-injection probe) must fail
    // BEFORE `format!` interpolates it into the query string.
    let result = store
        .probe_dropped_dims_have_data(
            Uuid::new_v4(),
            &[DroppedDim {
                logical_name: "account_id".into(),
                column: Some("dim_account_id; DROP TABLE audit_events; --".into()),
            }],
            30,
        )
        .await;

    assert!(
        result.is_err(),
        "probe must reject names that fail validate_column_name"
    );
}

#[tokio::test]
async fn probe_reports_data_for_overflow_only_dim() {
    // S1-11a O1 closed — a dim that lives only in `dim_overflow` must
    // not slip past the probe. `column: None` exercises the overflow-
    // only path; the probe queries `dim_overflow['<name>']`.
    let Some((store, database, client)) =
        bootstrap("probe_reports_data_for_overflow_only_dim").await
    else {
        return;
    };

    let tenant_id = Uuid::new_v4();
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                tenant_id LowCardinality(String), \
                ts DateTime DEFAULT now(), \
                dim_overflow Map(LowCardinality(String), String) DEFAULT map() \
             ) ENGINE = MergeTree() ORDER BY (tenant_id, ts)"
        ))
        .execute()
        .await
        .expect("create audit_events with overflow");

    // Seed one row whose `dim_overflow['account_id']` is non-empty.
    // We cannot bind a Map directly via the test client; build the
    // Map literal in SQL with positional binds for the key + value.
    client
        .query(&format!(
            "INSERT INTO {database}.audit_events (event_id, tenant_id, dim_overflow) \
             VALUES (?, ?, map(?, ?))"
        ))
        .bind(Uuid::new_v4().to_string())
        .bind(tenant_id.to_string())
        .bind("account_id")
        .bind("acme")
        .execute()
        .await
        .expect("insert with overflow value");

    let hits = store
        .probe_dropped_dims_have_data(
            tenant_id,
            &[DroppedDim {
                logical_name: "account_id".into(),
                column: None, // overflow-only — no materialised column
            }],
            30,
        )
        .await
        .expect("probe should succeed");

    assert_eq!(
        hits.len(),
        1,
        "overflow probe must detect non-empty Map entry, got {hits:?}"
    );
    assert_eq!(hits[0].0, "account_id");
}

#[tokio::test]
async fn probe_reports_clean_when_overflow_key_holds_empty_string() {
    // Mirror of the materialised-column `notEmpty` trap, on the overflow
    // side: writing `dim_overflow['account_id'] = ''` must not register
    // as data. Without the `notEmpty(dim_overflow[...])` predicate the
    // probe would false-positive on cleanup writes.
    let Some((store, database, client)) =
        bootstrap("probe_reports_clean_when_overflow_key_holds_empty_string").await
    else {
        return;
    };

    let tenant_id = Uuid::new_v4();
    client
        .query(&format!(
            "CREATE TABLE IF NOT EXISTS {database}.audit_events ( \
                event_id String, \
                tenant_id LowCardinality(String), \
                ts DateTime DEFAULT now(), \
                dim_overflow Map(LowCardinality(String), String) DEFAULT map() \
             ) ENGINE = MergeTree() ORDER BY (tenant_id, ts)"
        ))
        .execute()
        .await
        .expect("create audit_events with overflow");

    client
        .query(&format!(
            "INSERT INTO {database}.audit_events (event_id, tenant_id, dim_overflow) \
             VALUES (?, ?, map(?, ?))"
        ))
        .bind(Uuid::new_v4().to_string())
        .bind(tenant_id.to_string())
        .bind("account_id")
        .bind("")
        .execute()
        .await
        .expect("insert with empty overflow value");

    let hits = store
        .probe_dropped_dims_have_data(
            tenant_id,
            &[DroppedDim {
                logical_name: "account_id".into(),
                column: None,
            }],
            30,
        )
        .await
        .expect("probe should succeed");

    assert!(
        hits.is_empty(),
        "expected no hits when overflow key holds '', got {hits:?} — \
         the probe is missing the `notEmpty(dim_overflow[...])` predicate"
    );
}

#[tokio::test]
async fn probe_returns_clean_on_empty_input() {
    // Even without CH available, the empty-input fast path should
    // return Ok(vec![]) — it short-circuits before any query.
    let Some((store, _database, _client)) = bootstrap("probe_returns_clean_on_empty_input").await
    else {
        return;
    };

    let hits = store
        .probe_dropped_dims_have_data(Uuid::new_v4(), &[], 30)
        .await
        .expect("empty input must short-circuit");
    assert!(hits.is_empty());
}

// ─── helpers ─────────────────────────────────────────────────────────────

async fn bootstrap(label: &str) -> Option<(ClickHouseAuditStore, String, clickhouse::Client)> {
    let ch_url = match std::env::var("CLICKHOUSE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set CLICKHOUSE_URL to run");
            return None;
        }
    };
    let db_url = match std::env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!(
                "{label} skipped — TEST_DATABASE_URL required (ClickHouseAuditStore \
                 constructor needs a tenant_schema_store handle)"
            );
            return None;
        }
    };

    sqlx::any::install_default_drivers();
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect TEST_DATABASE_URL");
    let tenant_schema_store = PgAgentSchemaStore::new(pool);

    let database = format!("agentum_test_s1_11a_{}", Uuid::new_v4().simple());
    let bootstrap = clickhouse::Client::default().with_url(&ch_url);
    bootstrap
        .query(&format!("CREATE DATABASE IF NOT EXISTS {database}"))
        .execute()
        .await
        .expect("create test database");

    // WS-14 — resolver stub via lazy PgPool; the probe tests don't
    // exercise scope resolution but the constructor now requires the
    // handle.
    let resolver_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy(&db_url)
        .expect("lazy PgPool for resolver stub");
    let agent_resolver = agentum_core::agent_resolver::AgentResolver::new(
        resolver_pool.clone(),
        16,
        std::time::Duration::from_secs(60),
    );
    // WS-MC-06 — device resolver. Probe tests don't exercise scope
    // resolution; lazy PgPool, never hit.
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
        tenant_schema_store,
        agent_resolver,
        device_resolver,
        // WS-16 — billing not under test; disabled emitter is no-op.
        std::sync::Arc::new(agentum_core::UsageEmitter::disabled()),
        tier_resolver,
    );
    let client = store
        .clickhouse_client()
        .expect("store exposes its clickhouse client")
        .clone();
    Some((store, database, client))
}
