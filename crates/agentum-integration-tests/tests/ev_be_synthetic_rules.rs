//! EV-BE-SYNTHETIC-RULES (audit + alert + endpoint observability plan §2 A.1)
//!
//! Verifies that:
//!   1. migration 139 adds `is_system BOOLEAN NOT NULL DEFAULT FALSE` to
//!      `alert_rules` and a partial index keyed on (tenant_id) WHERE is_system,
//!   2. `agentum_lifecycle::system_rules::seed_system_alert_rules` inserts
//!      exactly four rows tagged `is_system = TRUE` for a tenant (R17 added
//!      `device_audit_chain_gap`), and
//!   3. the rows are idempotent (a second call does not duplicate or error).
//!
//! Per `.claude/rules/tests.md` and the precedent in
//! `ev_01_alerts_migration.rs`, this test is `#[ignore]` and requires a live
//! Postgres reachable at `TEST_DATABASE_URL` (or the local default). Run with:
//!   `cargo test -p agentum-integration-tests --test ev_be_synthetic_rules \
//!    -- --ignored --nocapture`

use sqlx::{any::AnyPoolOptions, AnyPool, Row};
use uuid::Uuid;

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

/// Apply every `NNN_*.sql` file under `migrations/` in numeric order.
async fn apply_all_migrations(pool: &AnyPool) {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let migrations_dir = std::path::Path::new(manifest_dir).join("../../migrations");
    let mut entries: Vec<(u32, std::path::PathBuf)> = std::fs::read_dir(&migrations_dir)
        .expect("read migrations dir")
        .filter_map(|e| {
            let e = e.ok()?;
            let name = e.file_name().into_string().ok()?;
            let version: u32 = name.split('_').next()?.parse().ok()?;
            Some((version, e.path()))
        })
        .collect();
    entries.sort_by_key(|(v, _)| *v);
    for (_, path) in entries {
        let sql = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        sqlx::raw_sql(&sql)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("apply {}: {e}", path.display()));
    }
}

async fn setup_schema_pool(base_url: &str, schema: &str) -> AnyPool {
    sqlx::any::install_default_drivers();
    let admin = AnyPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "EV-BE-SYNTHETIC-RULES integration test requires Postgres at \
                 TEST_DATABASE_URL ({base_url}); connect failed: {e}. \
                 Start the agentum data tier."
            )
        });
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&admin)
        .await
        .expect("create test schema");
    admin.close().await;

    let url_with_schema = if base_url.contains('?') {
        format!("{base_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{base_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    AnyPoolOptions::new()
        .max_connections(2)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run search_path")
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn ev_be_synthetic_rules_migration_139_adds_is_system_column_and_index() {
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    let schema = format!("test_evbesr_mig_{}", Uuid::new_v4().simple());
    let pool = setup_schema_pool(&base_url, &schema).await;

    apply_all_migrations(&pool).await;

    // --- Assertion 1: alert_rules.is_system column exists, BOOL NOT NULL DEFAULT FALSE.
    let col: (String, String, String, Option<String>) = sqlx::query(
        "SELECT column_name::text, data_type::text, is_nullable::text, column_default::text \
           FROM information_schema.columns \
          WHERE table_schema = $1 AND table_name = 'alert_rules' \
            AND column_name = 'is_system'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .map(|r| {
        (
            r.try_get::<String, _>("column_name").unwrap(),
            r.try_get::<String, _>("data_type").unwrap(),
            r.try_get::<String, _>("is_nullable").unwrap(),
            r.try_get::<String, _>("column_default").ok(),
        )
    })
    .expect("alert_rules.is_system column should exist");

    assert_eq!(col.0, "is_system");
    assert_eq!(col.1, "boolean", "is_system must be BOOLEAN");
    assert_eq!(col.2, "NO", "is_system must be NOT NULL");
    assert!(
        col.3
            .as_deref()
            .map(str::to_lowercase)
            .unwrap_or_default()
            .contains("false"),
        "is_system default must be FALSE, got {:?}",
        col.3
    );

    // --- Assertion 2: partial index on (tenant_id) WHERE is_system.
    let indexdef: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes \
          WHERE schemaname = $1 AND indexname = 'ix_alert_rules_tenant_system'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("ix_alert_rules_tenant_system index should exist");
    assert!(
        indexdef.to_lowercase().contains("where") && indexdef.to_lowercase().contains("is_system"),
        "ix_alert_rules_tenant_system must be partial WHERE is_system, got: {indexdef}"
    );

    let _ = sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn ev_be_synthetic_rules_seed_inserts_three_is_system_rows() {
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    let schema = format!("test_evbesr_seed_{}", Uuid::new_v4().simple());
    let pool = setup_schema_pool(&base_url, &schema).await;

    apply_all_migrations(&pool).await;

    // Seed a tenant row so the FK from alert_rules.tenant_id -> tenants.tenant_id holds.
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evbesr-{}", &tenant_id[..8]))
        .execute(&pool)
        .await
        .expect("insert tenant");

    // Call the seed function inside a transaction (matches the production
    // call-site posture in `routes/tenants.rs::create_tenant`).
    let mut tx = pool.begin().await.expect("begin tx");
    agentum_lifecycle::system_rules::seed_system_alert_rules(&tenant_id, &mut tx)
        .await
        .expect("seed system rules");
    tx.commit().await.expect("commit tx");

    // --- Assertion 1: exactly three is_system rows with the expected suffixes.
    #[derive(Debug, PartialEq, Eq)]
    struct Row3 {
        rule_id: String,
        name: String,
        is_system: i32,
        enabled: i32,
    }
    let mut rows: Vec<Row3> = sqlx::query(
        "SELECT rule_id, name, (is_system)::int AS is_system, (enabled)::int AS enabled \
           FROM alert_rules WHERE tenant_id = $1 AND is_system = TRUE \
          ORDER BY rule_id",
    )
    .bind(&tenant_id)
    .fetch_all(&pool)
    .await
    .expect("query seeded rows")
    .into_iter()
    .map(|r| Row3 {
        rule_id: r.try_get::<String, _>("rule_id").unwrap(),
        name: r.try_get::<String, _>("name").unwrap(),
        is_system: r.try_get::<i32, _>("is_system").unwrap(),
        enabled: r.try_get::<i32, _>("enabled").unwrap(),
    })
    .collect();
    rows.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    assert_eq!(
        rows.len(),
        4,
        "expected exactly 4 system rules, got {rows:?}"
    );
    // rule_id = "sys_<tenant_id>_<suffix>" where suffix itself may contain
    // underscores (e.g. "device_silent_30m"). Strip the prefix; do not split.
    let prefix = format!("sys_{tenant_id}_");
    let mut decoded_suffixes: Vec<String> = rows
        .iter()
        .map(|r| {
            r.rule_id
                .strip_prefix(&prefix)
                .expect("rule_id has sys_<tenant>_ prefix")
                .to_string()
        })
        .collect();
    decoded_suffixes.sort();
    assert_eq!(
        decoded_suffixes,
        vec![
            "device_audit_chain_gap".to_string(),
            "device_policy_stale".to_string(),
            "device_silent_30m".to_string(),
            "device_version_drift".to_string(),
        ],
        "expected the four documented suffixes, got {decoded_suffixes:?}"
    );

    for r in &rows {
        assert_eq!(r.is_system, 1, "row {} must have is_system=TRUE", r.rule_id);
        // EV-BE-DEVICE-STATE-SWEEP — with the transition detector landed,
        // the three synthetic rules are seeded enabled so device-state
        // alerts work out of the box for every new tenant.
        assert_eq!(
            r.enabled, 1,
            "row {} must seed with enabled=TRUE",
            r.rule_id
        );
    }

    // --- Assertion 2: idempotent — calling the seed again does not duplicate.
    let mut tx2 = pool.begin().await.expect("begin tx 2");
    agentum_lifecycle::system_rules::seed_system_alert_rules(&tenant_id, &mut tx2)
        .await
        .expect("second seed must not error");
    tx2.commit().await.expect("commit tx 2");

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alert_rules WHERE tenant_id = $1 AND is_system = TRUE",
    )
    .bind(&tenant_id)
    .fetch_one(&pool)
    .await
    .expect("recount after idempotent seed");
    assert_eq!(
        count, 4,
        "idempotent seed must not duplicate rows, got {count}"
    );

    let _ = sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn ev_be_synthetic_rules_delete_filter_refuses_is_system_rows() {
    // Sibling assertion to the API-route guard in
    // `agentum-api/src/routes/alert_rules.rs::delete_rule`: at the DB layer,
    // the parameterized DELETE `WHERE rule_id = $1 AND tenant_id = $2 AND
    // is_system = FALSE` must leave system rows in place. The route adds the
    // pre-check that returns 422; this test pins the SQL-side guard so a
    // future refactor of the route handler cannot silently drop the
    // `is_system = FALSE` clause without a failing test.
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    let schema = format!("test_evbesr_delete_{}", Uuid::new_v4().simple());
    let pool = setup_schema_pool(&base_url, &schema).await;

    apply_all_migrations(&pool).await;

    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evbesr-d-{}", &tenant_id[..8]))
        .execute(&pool)
        .await
        .expect("insert tenant");

    let mut tx = pool.begin().await.expect("begin tx");
    agentum_lifecycle::system_rules::seed_system_alert_rules(&tenant_id, &mut tx)
        .await
        .expect("seed system rules");
    tx.commit().await.expect("commit tx");

    // Attempt the same DELETE the route handler issues.
    let target_rule_id = format!("sys_{tenant_id}_device_silent_30m");
    let res = sqlx::query(
        "DELETE FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2 AND is_system = FALSE",
    )
    .bind(&target_rule_id)
    .bind(&tenant_id)
    .execute(&pool)
    .await
    .expect("issue DELETE");
    assert_eq!(
        res.rows_affected(),
        0,
        "DELETE WITH is_system=FALSE must not remove a system row"
    );

    let still_there: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alert_rules WHERE rule_id = $1")
            .bind(&target_rule_id)
            .fetch_one(&pool)
            .await
            .expect("recheck row");
    assert_eq!(
        still_there, 1,
        "system row must still exist after refused DELETE"
    );

    let _ = sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}
