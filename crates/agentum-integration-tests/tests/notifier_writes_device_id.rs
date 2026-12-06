//! R50 regression: notifier::insert_with_dedup must persist device_id
//! when provided.
//!
//! Prior to R50 the `device_id` column on `alerts` was unbound by the
//! notifier even though the table carries it (mig 137). The frontend
//! firing-detail page then rendered an empty "Device:" row for every
//! alert minted via the engine fire path. This test pins the column
//! to the caller-supplied UUID.
//!
//! Harness mirrors `rule_id_dual_write.rs`: per-run Postgres schema with
//! workspace migrations applied; the test surfaces missing infra as a
//! clear panic per `.claude/rules/tests.md`.

use sqlx::Row;
use uuid::Uuid;

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
/// Pre-seeded by migration 020; `alerts.tenant_id` FK is satisfied without
/// any extra setup.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_notifier_devid_{}", Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "notifier_writes_device_id integration test requires Postgres at \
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
        .expect("run workspace migrations against notifier_writes_device_id schema");
    pool
}

#[tokio::test]
async fn insert_with_dedup_writes_device_id_column() {
    let pool = setup_db().await;
    let notifier = agentum_lifecycle::notifier::AlertNotifier::new(pool.clone(), None);

    let device_id = Uuid::new_v4();
    let resource = format!("device-fire-{}", Uuid::new_v4());
    let detail = serde_json::json!({
        "source": "tenant_rule",
        "device_id": device_id.to_string(),
        "resource": resource,
    });

    let alert_id = notifier
        .insert_with_dedup(
            "critical",
            "Test alert",
            "policy_denied",
            Some("agent-7"),
            Some(SYSTEM_TENANT_ID),
            &resource,
            detail,
            None,
            None,
            None,
            Some(device_id),
        )
        .await
        .expect("insert_with_dedup succeeds");

    assert!(!alert_id.is_empty(), "returned alert_id must be populated");

    let row = sqlx::query("SELECT device_id::text AS device_id FROM alerts WHERE alert_id = $1")
        .bind(&alert_id)
        .fetch_one(&pool)
        .await
        .expect("alert row exists");

    let written: Option<String> = row.try_get("device_id").expect("device_id column readable");
    assert_eq!(
        written,
        Some(device_id.to_string()),
        "device_id column must hold the UUID we passed (not NULL)"
    );
}
