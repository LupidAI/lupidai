//! C1 (2026-06-05 audit+alert iteration) — incident grouping window.
//!
//! Pins the SQL invariant that `FIRST_VALUE(alert_id) OVER (PARTITION BY
//! (workspace_id, project_id, device_id) ORDER BY ts::timestamptz RANGE
//! BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW)` collapses
//! alerts fired within a five-minute trailing window in the same scope
//! partition into a single "incident root" (the earliest alert_id in
//! that window), and that a row fired more than five minutes after the
//! previous one starts a fresh incident.
//!
//! No incident table is introduced; the field is computed at read time
//! only — see `crates/agentum-api/src/routes/alerts.rs` (the `list_sql`
//! string in the generic alerts list handler).
//!
//! ## Gating
//!
//! - `TEST_DATABASE_URL` unset → the test prints a skip line and
//!   returns cleanly. This mirrors `tests/schema_install.rs`.
//! - This test builds a minimal `alerts` table directly (the columns
//!   load-bearing for the window function) rather than replaying every
//!   workspace migration; that keeps the test fast and self-contained.

use std::env;

use sqlx::any::AnyPoolOptions;
use sqlx::Row;
use uuid::Uuid;

/// Bootstrap an isolated Postgres schema for one test. Returns `None`
/// when `TEST_DATABASE_URL` is unset.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_c1_incident_{}", Uuid::new_v4().simple());

    let bootstrap = match AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{label} skipped — could not connect to TEST_DATABASE_URL: {e}");
            return None;
        }
    };
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create test schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(2)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    // Minimal `alerts` table — only the columns the window function
    // references. Real schema is the union of mig 006 + 020 + 087 + 137;
    // this test only needs alert_id (TEXT), ts (TEXT — ISO-8601),
    // workspace_id / project_id / device_id (UUID NULL).
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id     TEXT PRIMARY KEY,
            ts           TEXT NOT NULL,
            workspace_id UUID NULL,
            project_id   UUID NULL,
            device_id    UUID NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal alerts table");

    Some(pool)
}

/// C1 — three alerts in the same (workspace_id, project_id, device_id)
/// partition. The 5-minute (300s) window using `FIRST_VALUE +
/// RANGE PRECEDING` is chained: a row whose trailing window contains
/// any prior peer inherits that peer's root, not its own. To pin an
/// unambiguous "row3 starts a fresh incident" invariant we shift row3
/// well past row2's 5-minute window:
///
/// - Row1 (T+0): own root (no prior row in window).
/// - Row2 (T+120s): row1 is 120s before → within 5 min → root = row1.
/// - Row3 (T+700s): row1 is 700s before (outside 5 min); row2 is 580s
///                  before (also outside 5 min). Row3's trailing window
///                  (T+400s, T+700s] contains no peer, so FIRST_VALUE
///                  picks row3 itself.
///
/// row3 is placed >10 min from row2 to sidestep the FIRST_VALUE
/// chained-window gotcha (a row N min before row3 with N<5 would
/// become row3's root, not row3 itself).
#[tokio::test]
async fn three_alerts_collapse_to_two_incidents() {
    let Some(pool) = bootstrap_pool("three_alerts_collapse_to_two_incidents").await else {
        return;
    };

    let ws = Uuid::new_v4();
    let project = Uuid::new_v4();
    let device = Uuid::new_v4();

    // Use timestamps far apart enough that text-sort ordering matches
    // the chronological ordering — important because the OUTER `ORDER
    // BY ts DESC` in the production query is a TEXT sort. Stick to a
    // fixed base hour to keep the ISO-8601 lexicographic order stable.
    let row1_id = "alert-row1";
    let row2_id = "alert-row2";
    let row3_id = "alert-row3";
    let ts1 = "2026-06-05 12:00:00+00";
    let ts2 = "2026-06-05 12:02:00+00"; // T+120s — within 5 min of row1
    let ts3 = "2026-06-05 12:11:40+00"; // T+700s — outside 5 min of both row1 and row2

    for (id, ts) in [(row1_id, ts1), (row2_id, ts2), (row3_id, ts3)] {
        sqlx::query(
            "INSERT INTO alerts (alert_id, ts, workspace_id, project_id, device_id) \
             VALUES ($1, $2, $3::uuid, $4::uuid, $5::uuid)",
        )
        .bind(id)
        .bind(ts)
        .bind(ws.to_string())
        .bind(project.to_string())
        .bind(device.to_string())
        .execute(&pool)
        .await
        .expect("seed alerts row");
    }

    // Mirror the exact window expression the handler emits. Selecting
    // ORDER BY ts ASC so row1 sorts first, making the assertions
    // independent of the outer `ORDER BY ts DESC LIMIT` the handler
    // applies on top.
    let rows = sqlx::query(
        r#"
        SELECT alert_id,
               COALESCE(FIRST_VALUE(alert_id) OVER (
                   PARTITION BY COALESCE(workspace_id::text,''),
                                COALESCE(project_id::text,''),
                                COALESCE(device_id::text,'')
                   ORDER BY ts::timestamptz
                   RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
               ), '') AS incident_root_alert_id
        FROM alerts
        ORDER BY ts::timestamptz ASC
        "#,
    )
    .fetch_all(&pool)
    .await
    .expect("query incident grouping");

    assert_eq!(rows.len(), 3, "expected three seeded rows");

    let r0_id: String = rows[0].get("alert_id");
    let r0_root: String = rows[0].get("incident_root_alert_id");
    let r1_id: String = rows[1].get("alert_id");
    let r1_root: String = rows[1].get("incident_root_alert_id");
    let r2_id: String = rows[2].get("alert_id");
    let r2_root: String = rows[2].get("incident_root_alert_id");

    assert_eq!(r0_id, row1_id);
    assert_eq!(r1_id, row2_id);
    assert_eq!(r2_id, row3_id);

    // Row 1 is the earliest in its window → its own root.
    assert_eq!(r0_root, row1_id, "row1 is its own incident root");
    // Row 2 is within 5 min of row1 → collapses to row1.
    assert_eq!(
        r1_root, row1_id,
        "row2 (T+120s) is within 5 min of row1 and must collapse to row1's id"
    );
    // Row 3 fired 700s after row1 and 580s after row2 — both outside the
    // 5-min trailing window — so row3's window is empty of peers and
    // FIRST_VALUE picks row3 itself.
    assert_eq!(
        r2_root, row3_id,
        "row3 is far enough out that it starts a fresh incident root"
    );
}

/// C1 — rows in different scope partitions never collapse. Two alerts
/// fired one second apart but on different devices each get their own
/// root.
#[tokio::test]
async fn different_partitions_do_not_collapse() {
    let Some(pool) = bootstrap_pool("different_partitions_do_not_collapse").await else {
        return;
    };

    let ws = Uuid::new_v4();
    let project = Uuid::new_v4();
    let device_a = Uuid::new_v4();
    let device_b = Uuid::new_v4();

    let ts_a = "2026-06-05 12:00:00+00";
    let ts_b = "2026-06-05 12:00:01+00";

    sqlx::query(
        "INSERT INTO alerts (alert_id, ts, workspace_id, project_id, device_id) \
         VALUES ($1, $2, $3::uuid, $4::uuid, $5::uuid)",
    )
    .bind("a-on-device-a")
    .bind(ts_a)
    .bind(ws.to_string())
    .bind(project.to_string())
    .bind(device_a.to_string())
    .execute(&pool)
    .await
    .expect("seed a");

    sqlx::query(
        "INSERT INTO alerts (alert_id, ts, workspace_id, project_id, device_id) \
         VALUES ($1, $2, $3::uuid, $4::uuid, $5::uuid)",
    )
    .bind("b-on-device-b")
    .bind(ts_b)
    .bind(ws.to_string())
    .bind(project.to_string())
    .bind(device_b.to_string())
    .execute(&pool)
    .await
    .expect("seed b");

    let rows = sqlx::query(
        r#"
        SELECT alert_id,
               COALESCE(FIRST_VALUE(alert_id) OVER (
                   PARTITION BY COALESCE(workspace_id::text,''),
                                COALESCE(project_id::text,''),
                                COALESCE(device_id::text,'')
                   ORDER BY ts::timestamptz
                   RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
               ), '') AS incident_root_alert_id
        FROM alerts
        ORDER BY alert_id ASC
        "#,
    )
    .fetch_all(&pool)
    .await
    .expect("query different-partition grouping");

    assert_eq!(rows.len(), 2);
    let id_a: String = rows[0].get("alert_id");
    let root_a: String = rows[0].get("incident_root_alert_id");
    let id_b: String = rows[1].get("alert_id");
    let root_b: String = rows[1].get("incident_root_alert_id");

    assert_eq!(id_a, "a-on-device-a");
    assert_eq!(id_b, "b-on-device-b");
    assert_eq!(
        root_a, id_a,
        "device A's alert is its own root (no peer in same partition)"
    );
    assert_eq!(
        root_b, id_b,
        "device B's alert is its own root (no peer in same partition)"
    );
}
