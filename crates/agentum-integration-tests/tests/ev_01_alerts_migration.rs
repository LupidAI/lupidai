//! EV-01 — Phase A migration test for endpoint-visibility scope columns.
//!
//! Asserts that migrations 137 (`alerts` gets workspace_id/project_id/device_id
//! together with indexes and a one-shot backfill) and 138 (`alert_rules` gains
//! a nullable `device_id` and a partial index) land the expected schema, and
//! that the migration-137 backfill populates `alerts.workspace_id` and
//! `alerts.project_id` from the `alerts → agents → projects` two-hop join.
//!
//! Pattern matches `ws33_endpoint_enroll.rs`: per-run Postgres schema, all
//! migrations applied via `sqlx::migrate!`, then the test runs assertions
//! against `information_schema` / `pg_indexes` / the seeded alert row.
//!
//! The backfill assertion needs pre-migration-137 state in the table, so the
//! test applies migrations 1..136 via a manual file-by-file pass, seeds the
//! linked chain, then applies the remaining migrations (137+).
//!
//! Per `.claude/rules/tests.md`: `#[ignore]` so `make test-unit` stays clean.

use sqlx::{any::AnyPoolOptions, AnyPool, Row};
use uuid::Uuid;

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

/// Apply every `NNN_*.sql` file under `migrations/` where `NNN` falls in
/// `[min_inclusive, max_inclusive]`, in numeric order, on `pool`.
///
/// Lets the test seed test rows into the table BEFORE migration 137 runs so
/// the one-shot backfill UPDATE on migration 137 has something to populate.
async fn apply_migrations_in_range(pool: &AnyPool, min_inclusive: u32, max_inclusive: u32) {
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
        .filter(|(v, _)| *v >= min_inclusive && *v <= max_inclusive)
        .collect();
    entries.sort_by_key(|(v, _)| *v);
    for (_, path) in entries {
        let sql = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        // sqlx_core::raw_sql handles multi-statement scripts.
        sqlx::raw_sql(&sql)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("apply {}: {e}", path.display()));
    }
}

async fn setup_schema_pool(base_url: &str, schema: &str) -> (AnyPool, String) {
    sqlx::any::install_default_drivers();
    let admin = AnyPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "EV-01 integration test requires Postgres at TEST_DATABASE_URL \
                 ({base_url}); connect failed: {e}. Start the agentum data tier."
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
    let pool = AnyPoolOptions::new()
        .max_connections(2)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run search_path");
    (pool, url_with_schema)
}

/// Three-step seed because `agents.project_id ↔ projects.agent_id` are mutually
/// FK'd (mig 113 + 132). Mirrors `ws33_endpoint_enroll.rs:130-178`.
async fn seed_linked_chain(pool: &AnyPool) -> (Uuid, Uuid, String, String) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("agt_ev01_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let alert_id = format!("alt_ev01_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ev01-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ev01@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    // 1) Agent with project_id NULL
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'ev01@example.com', 'ev01-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nev01-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-ev01-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent (step 1, project_id NULL)");

    // 2) Project pointing at agent
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ev01@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-ev01-{}", &tenant_id[..8]))
    .bind(format!("proj-ev01-{}", &tenant_id[..8]))
    .bind(&agent_id)
    .execute(pool)
    .await
    .expect("insert project (step 2)");

    // 3) Link agent → project
    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(project_id.to_string())
        .bind(&agent_id)
        .execute(pool)
        .await
        .expect("link agent to project (step 3)");

    // 4) Alert row tied to the agent. Pre-migration-137, no workspace/project/device cols.
    sqlx::query(
        "INSERT INTO alerts (alert_id, tenant_id, agent_id, alert_type, severity, title) \
         VALUES ($1, $2, $3, 'ev01_test', 'warning', 'ev01 seed alert')",
    )
    .bind(&alert_id)
    .bind(&tenant_id)
    .bind(&agent_id)
    .execute(pool)
    .await
    .expect("insert alert");

    (workspace_id, project_id, agent_id, alert_id)
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn ev_01_migration_137_138_adds_scope_columns_indexes_and_backfills() {
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    let schema = format!("test_ev01_{}", Uuid::new_v4().simple());
    let (pool, _url) = setup_schema_pool(&base_url, &schema).await;

    // --- Pre-state: migrations 1..136 only -------------------------------
    apply_migrations_in_range(&pool, 1, 136).await;

    // --- Seed linked chain (tenant → ws → project → agent → alert) -------
    let (workspace_id, project_id, _agent_id, alert_id) = seed_linked_chain(&pool).await;

    // --- Apply migration 137 + 138 + anything after ----------------------
    apply_migrations_in_range(&pool, 137, 9999).await;

    // === Assertion 1: alerts gained workspace_id / project_id / device_id ===
    let alerts_cols: Vec<(String, String, String)> = sqlx::query(
        "SELECT column_name::text, data_type::text, is_nullable::text \
           FROM information_schema.columns \
          WHERE table_schema = $1 \
            AND table_name = 'alerts' \
            AND column_name IN ('workspace_id', 'project_id', 'device_id') \
          ORDER BY column_name",
    )
    .bind(&schema)
    .fetch_all(&pool)
    .await
    .expect("query alerts columns")
    .into_iter()
    .map(|r| {
        (
            r.try_get::<String, _>("column_name").unwrap(),
            r.try_get::<String, _>("data_type").unwrap(),
            r.try_get::<String, _>("is_nullable").unwrap(),
        )
    })
    .collect();

    assert_eq!(
        alerts_cols,
        vec![
            ("device_id".into(), "uuid".into(), "YES".into()),
            ("project_id".into(), "uuid".into(), "YES".into()),
            ("workspace_id".into(), "uuid".into(), "YES".into()),
        ],
        "alerts missing one or more scope columns / wrong type / wrong nullability"
    );

    // === Assertion 2: alerts gained the three scope indexes ===
    let alerts_indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes \
          WHERE schemaname = $1 AND tablename = 'alerts' \
            AND indexname IN ('ix_alerts_workspace_status_ts', \
                              'ix_alerts_project_status_ts', \
                              'ix_alerts_device_ts') \
          ORDER BY indexname",
    )
    .bind(&schema)
    .fetch_all(&pool)
    .await
    .expect("query alerts indexes");

    assert_eq!(
        alerts_indexes,
        vec![
            "ix_alerts_device_ts".to_string(),
            "ix_alerts_project_status_ts".to_string(),
            "ix_alerts_workspace_status_ts".to_string(),
        ],
        "alerts missing one or more scope indexes"
    );

    // === Assertion 3: the seed alert row was backfilled from the agent chain ===
    let row = sqlx::query(
        "SELECT workspace_id::text AS ws, project_id::text AS pj \
           FROM alerts WHERE alert_id = $1",
    )
    .bind(&alert_id)
    .fetch_one(&pool)
    .await
    .expect("fetch backfilled alert");
    let ws: Option<String> = row.try_get("ws").ok();
    let pj: Option<String> = row.try_get("pj").ok();
    assert_eq!(
        ws,
        Some(workspace_id.to_string()),
        "alerts.workspace_id was not backfilled from agents→projects join"
    );
    assert_eq!(
        pj,
        Some(project_id.to_string()),
        "alerts.project_id was not backfilled from agents join"
    );

    // === Assertion 4: alert_rules gained device_id (uuid, nullable) ===
    let rule_col: Vec<(String, String, String)> = sqlx::query(
        "SELECT column_name::text, data_type::text, is_nullable::text \
           FROM information_schema.columns \
          WHERE table_schema = $1 \
            AND table_name = 'alert_rules' \
            AND column_name = 'device_id'",
    )
    .bind(&schema)
    .fetch_all(&pool)
    .await
    .expect("query alert_rules.device_id")
    .into_iter()
    .map(|r| {
        (
            r.try_get::<String, _>("column_name").unwrap(),
            r.try_get::<String, _>("data_type").unwrap(),
            r.try_get::<String, _>("is_nullable").unwrap(),
        )
    })
    .collect();

    assert_eq!(
        rule_col,
        vec![("device_id".into(), "uuid".into(), "YES".into())],
        "alert_rules missing device_id (or wrong type / nullability)"
    );

    // === Assertion 5: alert_rules gained the partial device index ===
    let rule_idx: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes \
          WHERE schemaname = $1 AND indexname = 'ix_alert_rules_device'",
    )
    .bind(&schema)
    .fetch_all(&pool)
    .await
    .expect("query alert_rules.device_id index");
    assert_eq!(
        rule_idx,
        vec!["ix_alert_rules_device".to_string()],
        "alert_rules missing partial device index"
    );

    // The partial index must filter to non-null device_id rows so writes
    // with NULL aren't indexed. `pg_indexes.indexdef` carries the WHERE clause.
    let indexdef: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes \
          WHERE schemaname = $1 AND indexname = 'ix_alert_rules_device'",
    )
    .bind(&schema)
    .fetch_one(&pool)
    .await
    .expect("fetch ix_alert_rules_device indexdef");
    assert!(
        indexdef.to_lowercase().contains("where") && indexdef.contains("device_id IS NOT NULL"),
        "ix_alert_rules_device must be a partial index WHERE device_id IS NOT NULL, got: {indexdef}"
    );

    // Clean up the per-run schema; if this fails the test schema lingers
    // (harmless — `setup_schema_pool` uses a UUID-suffixed name).
    let _ = sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}
