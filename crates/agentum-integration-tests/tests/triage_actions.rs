//! Triage actions end-to-end. #[ignore] — requires DATABASE_URL Postgres.

#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn alerts_table_has_triage_columns_after_migration() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let row: (bool, bool, bool) = sqlx::query_as(
        "SELECT \
            EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='resolved_at'), \
            EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='resolved_by'), \
            EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='alerts' AND column_name='suppressed_until')"
    ).fetch_one(&pool).await.unwrap();
    assert!(row.0, "resolved_at missing");
    assert!(row.1, "resolved_by missing");
    assert!(row.2, "suppressed_until missing");
}

#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn alert_comments_table_exists_after_migration() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let exists: (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name='alert_comments')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(exists.0, "alert_comments table missing");
}

#[tokio::test]
#[ignore = "requires DATABASE_URL"]
async fn ack_then_resolve_round_trips_through_pg() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let tenant = uuid::Uuid::new_v4();
    let alert_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO alerts (alert_id, tenant_id, ts, alert_type, severity, title, detail, acked, status) \
         VALUES ($1, $2, now(), 'block', 'High', 'test', '{}', 0, 'open') \
         ON CONFLICT DO NOTHING",
    )
    .bind(alert_id)
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();

    // Ack
    sqlx::query("UPDATE alerts SET acked = 1, acked_by = 'op@test', acked_at = now(), status = 'investigating' WHERE alert_id = $1")
        .bind(alert_id)
        .execute(&pool)
        .await
        .unwrap();

    // Resolve
    sqlx::query("UPDATE alerts SET status = 'resolved', resolved_at = now(), resolved_by = 'op@test' WHERE alert_id = $1")
        .bind(alert_id)
        .execute(&pool)
        .await
        .unwrap();

    let (status, resolved_by): (String, Option<String>) =
        sqlx::query_as("SELECT status::text, resolved_by FROM alerts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "resolved");
    assert_eq!(resolved_by.as_deref(), Some("op@test"));
}
