//! WS-V2-05 — `GET /workspaces/{ws}/access` tenant-cascade arm fidelity.
//!
//! Proves the Arm-3 fix: ALL tenant roles cascade when
//! `cascade_tenant_admins = TRUE`, not just admin/owner roles. A
//! `TenantViewer` (a read-only tenant role) must appear under `cascade`
//! when the flag is set — matching `cascade_allowed` in `scope_access.rs`,
//! which does NOT filter the tenant cascade by role. When the flag is
//! FALSE the same grant must NOT cascade.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`.

#![cfg(test)]

mod ws_v2_05_common;

use ws_v2_05_common::{
    make_tenant_header, seed_operator, seed_role_grant, seed_workspace, start_server,
    test_state_and_tenant,
};

async fn cascade_emails(base: &str, header: &str, ws: &uuid::Uuid) -> Vec<(String, String)> {
    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{base}/api/v1/workspaces/{ws}/access"))
        .header("X-Agentum-Operator", header)
        .send()
        .await
        .expect("GET workspaces/{ws}/access");
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().await.expect("json");
    v["rows"]
        .as_array()
        .expect("rows array")
        .iter()
        .filter(|r| r["source"].as_str() == Some("cascade"))
        .map(|r| {
            (
                r["email"].as_str().unwrap_or_default().to_string(),
                r["role"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_workspace_access_cascade_all_tenant_roles() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_ws_cascade").await;
    // Caller has a tenant-plane role so it can read the panel via cascade
    // when the flag is set; on the no-cascade workspace it reads via a
    // direct workspace grant.
    let admin = "wsv205-cascade-admin@example.com";
    let tenant_viewer = "wsv205-cascade-tviewer@example.com";
    seed_operator(&state, &tenant_id, admin).await;
    seed_operator(&state, &tenant_id, tenant_viewer).await;

    // A read-only tenant role (NOT admin/owner) — the fidelity probe.
    seed_role_grant(
        &state,
        &tenant_id,
        tenant_viewer,
        "TenantViewer",
        "tenant",
        &tenant_id,
    )
    .await;
    // Caller is TenantAdmin (tenant plane) so it cascades into the
    // flag-on workspace's access panel.
    seed_role_grant(
        &state,
        &tenant_id,
        admin,
        "TenantAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

    // Workspace WITH cascade enabled.
    let ws_on = seed_workspace(&state, &tenant_id, "cascade-on", true).await;
    // Workspace WITHOUT cascade.
    let ws_off = seed_workspace(&state, &tenant_id, "cascade-off", false).await;
    // Give the caller a DIRECT workspace grant on BOTH workspaces so it can
    // read each panel. Workspace-plane actions (WorkspaceAccessRead) require a
    // workspace-plane grant — a TenantAdmin grant does NOT confer them even
    // with cascade on (effective_actions extends the tenant role's own
    // action set, which is tenant-plane only; workspace sovereignty). The
    // caller's own TenantAdmin grant still appears in ws_on's cascade arm,
    // but the assertion below targets the separate TenantViewer operator.
    for ws in [&ws_on, &ws_off] {
        seed_role_grant(
            &state,
            &tenant_id,
            admin,
            "WorkspaceAdmin",
            "workspace",
            &ws.to_string(),
        )
        .await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(admin, "viewer", &tenant_id);

    // Flag ON — the TenantViewer must show up under cascade.
    let on = cascade_emails(&base, &header, &ws_on).await;
    assert!(
        on.iter()
            .any(|(email, role)| email == tenant_viewer && role == "TenantViewer"),
        "TenantViewer must cascade when cascade_tenant_admins=TRUE; got {on:?}"
    );

    // Flag OFF — no tenant cascade at all.
    let off = cascade_emails(&base, &header, &ws_off).await;
    assert!(
        !off.iter().any(|(email, _)| email == tenant_viewer),
        "TenantViewer must NOT cascade when cascade_tenant_admins=FALSE; got {off:?}"
    );
}
