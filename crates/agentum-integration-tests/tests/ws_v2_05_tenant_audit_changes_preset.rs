//! WS-V2-05 — `GET /api/v1/tenant/audit/changes` access-change preset.
//!
//! Emits a `workspace.member.added` state-transition (an access change)
//! and an unrelated `tool_call` event; the preset must return ONLY the
//! access-change event. Proves the `tool_patterns` + `state_transition`
//! filtering threaded into `AuditStore::{query,count}`.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`.

#![cfg(test)]

mod ws_v2_05_common;

use std::time::Duration;

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use uuid::Uuid;
use ws_v2_05_common::{
    make_tenant_header, seed_operator, seed_role_grant, start_server, test_state_and_tenant,
};

fn event(
    tenant_id: &str,
    event_type: AuditEventType,
    tool: &str,
    ts: chrono::DateTime<chrono::Utc>,
) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::new_v4(),
        event_type,
        ts,
        tenant_id: tenant_id.to_string(),
        tool: tool.to_string(),
        resource: "res".to_string(),
        outcome: "permit".to_string(),
        ..AuditEvent::default()
    }
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_tenant_audit_changes_preset() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_changes").await;
    // The caller needs TenantAuditReadCrossWorkspace — TenantAuditor grants it.
    let auditor = "wsv205-changes-auditor@example.com";
    seed_operator(&state, &tenant_id, auditor).await;
    seed_role_grant(
        &state,
        &tenant_id,
        auditor,
        "TenantAuditor",
        "tenant",
        &tenant_id,
    )
    .await;

    let now = chrono::Utc::now();
    state
        .audit_store
        .write_batch(&[
            // Access change — state_transition + tool matches "workspace.%".
            event(
                &tenant_id,
                AuditEventType::StateTransition,
                "workspace.member.added",
                now,
            ),
            // Unrelated — a tool_call (NOT a state_transition, tool does
            // not match any access-change pattern).
            event(
                &tenant_id,
                AuditEventType::ToolCall,
                "search.web",
                now - chrono::Duration::seconds(1),
            ),
        ])
        .await
        .expect("write_batch");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    // Z-suffixed (use_z=true) to match how real clients (frontend Date.toISOString())
    // and the existing /tenant/audit/events tests send timestamps. Plain to_rfc3339()
    // emits a "+00:00" offset whose `+` decodes to a space in the query string before
    // serde parses DateTime<Utc>, yielding a 400.
    let from =
        (now - chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let to = (now + chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // Poll for ClickHouse propagation.
    let mut events_len = usize::MAX;
    let mut total = -1_i64;
    let mut last: serde_json::Value = serde_json::Value::Null;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resp = http
            .get(format!(
                "{base}/api/v1/tenant/audit/changes?from={from}&to={to}"
            ))
            .header("X-Agentum-Operator", &header)
            .send()
            .await
            .expect("GET tenant/audit/changes");
        assert_eq!(resp.status().as_u16(), 200, "preset must 200");
        let v: serde_json::Value = resp.json().await.expect("json");
        events_len = v["events"].as_array().map(|a| a.len()).unwrap_or(0);
        total = v["total"].as_i64().unwrap_or(-1);
        last = v;
        if events_len >= 1 {
            break;
        }
    }

    assert_eq!(
        events_len, 1,
        "only the access-change event must be returned; got {last:?}"
    );
    assert_eq!(total, 1, "count must reflect the preset narrowing");
    let tool = last["events"][0]["tool"].as_str().unwrap_or_default();
    assert!(
        tool.starts_with("workspace."),
        "the surfaced event must be the workspace access change; got tool={tool}"
    );
}
