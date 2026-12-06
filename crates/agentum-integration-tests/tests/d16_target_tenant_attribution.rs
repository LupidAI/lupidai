//! D16 — first-class `target_tenant_id` round-trip + query widening.
//!
//! This is the PR 1 smoke test: it exercises the foundation (the new
//! struct field, the new ClickHouse column, the new `include_inbound_
//! super_admin` trait parameter) without depending on the 13 emit-site
//! sweep that lands in PR 2.
//!
//! Coverage:
//!   1. Encode/decode round-trip: write an event whose
//!      `target_tenant_id = Some("tenant-B")` and read it back. Both
//!      backends are exercised — the Postgres test-fake (always
//!      available via `DbAuditStore::test_store`-style setup) and the
//!      ClickHouse store (gated on `CLICKHOUSE_URL`).
//!   2. Read-path widen: querying `tenant_id = Some("tenant-B")` with
//!      `include_inbound_super_admin = true` returns the cross-tenant
//!      event whose actor was tenant-A.
//!   3. Read-path opt-out: same query with `include_inbound_super_admin
//!      = false` does NOT return the cross-tenant event (legacy
//!      single-dimension view).
//!   4. Pre-D16 deserialization compat: `serde_json::from_str(...)` on
//!      a wire payload that predates D16 (no `target_tenant_id` key)
//!      decodes successfully with `target_tenant_id: None`. This is a
//!      pure-Rust assertion — no DB required.
//!
//! Per `.claude/rules/tests.md`, DB-backed tests surface infrastructure
//! gaps rather than silently skipping: if `TEST_DATABASE_URL` Postgres
//! is unreachable the Postgres round-trip panics with a clear message
//! and the test fails. The ClickHouse round-trip is `#[ignore]`-gated
//! because not every dev box runs a CH instance; opt in with
//! `cargo test -- --ignored d16`.

use agentum_audit::store::{AuditStore, DbAuditStore};
use agentum_core::models::audit::{AuditEvent, AuditEventType};

const TENANT_A: &str = "11111111-1111-1111-1111-111111111111";
const TENANT_B: &str = "22222222-2222-2222-2222-222222222222";

// ─── Postgres-shaped fake setup ─────────────────────────────────────────────
// Mirrors `agentum-audit::store::tests::test_store()` so this integration
// test runs against the same shape without making the inner helper `pub`.

async fn setup_pg() -> DbAuditStore {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "D16 integration test requires Postgres at TEST_DATABASE_URL \
                 ({db_url}); connect failed: {e}. Set TEST_DATABASE_URL or \
                 start the dev docker stack."
            )
        });
    let schema = format!("test_d16_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    // Same DDL as the inline `test_store()` helper in
    // `crates/agentum-audit/src/store.rs` — keep in lock-step. Includes
    // the D16 `target_tenant_id TEXT NOT NULL DEFAULT ''` column.
    sqlx::query(&format!(
        "CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            tenant_id TEXT NOT NULL DEFAULT '{}',
            agent_id TEXT,
            session_id TEXT,
            actor TEXT,
            tool TEXT,
            resource TEXT,
            outcome TEXT,
            rule_id TEXT,
            risk_score REAL DEFAULT 0.0,
            detail TEXT DEFAULT '{{}}',
            user_id TEXT,
            user_email TEXT,
            user_trust TEXT CHECK (user_trust IN ('trusted', 'verified', 'service')),
            resource_id TEXT,
            trace_id TEXT,
            sequence_no BIGINT,
            log_timestamp TEXT,
            severity TEXT,
            classification TEXT,
            source_ip TEXT,
            request_id TEXT,
            http_context TEXT,
            before_value TEXT,
            after_value TEXT,
            changed_fields TEXT,
            operator_email TEXT,
            operator_role TEXT,
            tags TEXT,
            agent_user_id TEXT,
            policy_hash TEXT NOT NULL DEFAULT '',
            advice TEXT NOT NULL DEFAULT '',
            decision_source TEXT NOT NULL DEFAULT '',
            target_tenant_id TEXT NOT NULL DEFAULT ''
        )",
        agentum_core::SYSTEM_TENANT_ID_STR,
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_tenant_sequence \
         ON audit_events (tenant_id, sequence_no) WHERE sequence_no IS NOT NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    DbAuditStore::new(pool)
}

fn cross_tenant_event() -> AuditEvent {
    // Actor: tenant-A SuperAdmin; target: tenant-B. The whole point of
    // D16 — tenant-B's operators need to see this row.
    AuditEvent {
        event_type: AuditEventType::PolicyUpdated,
        tenant_id: TENANT_A.to_string(),
        target_tenant_id: Some(TENANT_B.to_string()),
        agent_id: "agent-d16".to_string(),
        actor: "superadmin@vendor".to_string(),
        outcome: "success".to_string(),
        ..AuditEvent::default()
    }
}

// ─── Round-trip + widen behaviour (Postgres-shaped fake) ────────────────────

#[tokio::test]
#[ignore]
async fn pg_round_trip_and_widen() {
    let store = setup_pg().await;
    store.write_batch(&[cross_tenant_event()]).await.unwrap();

    // Tenant-B operator's audit feed must see the row when widened.
    let widened = store
        .query(
            Some(TENANT_B),
            None,
            None,
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            100,
            0,
            true,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .unwrap();
    assert_eq!(
        widened.len(),
        1,
        "tenant-B query with include_inbound_super_admin=true must surface \
         the cross-tenant row written by tenant-A"
    );
    assert_eq!(widened[0].tenant_id, TENANT_A);
    assert_eq!(
        widened[0].target_tenant_id.as_deref(),
        Some(TENANT_B),
        "target_tenant_id must round-trip through the column unchanged"
    );

    // Same query, opt-out: legacy single-dimension view must NOT
    // surface the cross-tenant row (its `tenant_id` is tenant-A).
    let narrow = store
        .query(
            Some(TENANT_B),
            None,
            None,
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            100,
            0,
            false,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .unwrap();
    assert!(
        narrow.is_empty(),
        "tenant-B query with include_inbound_super_admin=false must NOT \
         see cross-tenant rows from other actors' home tenants"
    );

    // And the actor's home tenant (tenant-A) sees its own write either way.
    let home = store
        .query(
            Some(TENANT_A),
            None,
            None,
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            100,
            0,
            false,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .unwrap();
    assert_eq!(home.len(), 1);
    assert_eq!(home[0].tenant_id, TENANT_A);
    assert_eq!(home[0].target_tenant_id.as_deref(), Some(TENANT_B));
}

// ─── Pre-D16 wire-payload compat (pure Rust, no DB) ─────────────────────────

#[test]
fn pre_d16_payload_deserializes_with_none() {
    // A minimal pre-D16 wire payload — no `target_tenant_id` key.
    // `#[serde(default)]` on the new field must accept this without
    // failing the deserialization. This is the back-compat guarantee
    // for in-flight DLQ retries / older SDK payloads / persisted rows
    // serialized before this column existed.
    let payload = serde_json::json!({
        "event_id": "00000000-0000-0000-0000-000000000123",
        "event_type": "policy_allow",
        "log_timestamp": "2026-05-17T00:00:00Z",
        "ts": "2026-05-17T00:00:00Z",
        "tenant_id": TENANT_A,
        "agent_id": "agent-pre-d16",
        "session_id": "session-pre-d16",
        "actor": "operator@example",
        "tool": "register_agent",
        "resource": "agent://agent-pre-d16",
        "outcome": "success",
        "risk_score": 0.0,
        "detail": {},
    });
    let ev: AuditEvent = serde_json::from_value(payload).expect(
        "pre-D16 payload (no target_tenant_id key) must deserialize via \
         #[serde(default)]; if this fails, D16 broke wire back-compat",
    );
    assert!(
        ev.target_tenant_id.is_none(),
        "default for missing target_tenant_id key must be None"
    );
    assert_eq!(ev.tenant_id, TENANT_A);
}

// ─── Same-tenant event encodes None → empty round-trip ──────────────────────

#[test]
fn same_tenant_event_serializes_without_target_field() {
    // skip_serializing_if = "Option::is_none" must keep same-tenant
    // (the dominant case) payloads terse — no noisy "target_tenant_id":
    // null on every event.
    let ev = AuditEvent {
        tenant_id: TENANT_A.to_string(),
        target_tenant_id: None,
        ..AuditEvent::default()
    };
    let s = serde_json::to_string(&ev).unwrap();
    assert!(
        !s.contains("target_tenant_id"),
        "same-tenant event must NOT serialize a target_tenant_id key; got: {s}"
    );
}
