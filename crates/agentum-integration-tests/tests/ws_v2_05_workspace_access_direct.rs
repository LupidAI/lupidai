//! WS-V2-05 — `GET /workspaces/{ws}/access` direct-grant arm.
//!
//! A direct `role_grants` row at the workspace scope must surface as one
//! `source: "direct"` access row with no group provenance.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`
//! so it runs only under `make test-integration` / `cargo test -- --ignored`.

#![cfg(test)]

mod ws_v2_05_common;

use ws_v2_05_common::{
    make_tenant_header, seed_operator, seed_role_grant, seed_workspace, start_server,
    test_state_and_tenant,
};

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_workspace_access_direct() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_ws_direct").await;
    let admin = "wsv205-ws-direct-admin@example.com";
    let member = "wsv205-ws-direct-member@example.com";
    seed_operator(&state, &tenant_id, admin).await;
    seed_operator(&state, &tenant_id, member).await;

    let ws = seed_workspace(&state, &tenant_id, "wsv205-direct", false).await;

    // Caller — WorkspaceAdmin, can read the access panel.
    seed_role_grant(
        &state,
        &tenant_id,
        admin,
        "WorkspaceAdmin",
        "workspace",
        &ws.to_string(),
    )
    .await;
    // Subject — a direct WorkspaceViewer grant.
    seed_role_grant(
        &state,
        &tenant_id,
        member,
        "WorkspaceViewer",
        "workspace",
        &ws.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(admin, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/workspaces/{ws}/access"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspaces/{ws}/access");
    assert_eq!(resp.status().as_u16(), 200, "access panel must 200");

    let v: serde_json::Value = resp.json().await.expect("json");
    let rows = v["rows"].as_array().expect("rows array");

    let member_rows: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| r["email"].as_str() == Some(member))
        .collect();
    assert_eq!(
        member_rows.len(),
        1,
        "exactly one direct row for the member; got {member_rows:?}"
    );
    let row = member_rows[0];
    assert_eq!(row["source"].as_str(), Some("direct"));
    assert_eq!(row["role"].as_str(), Some("WorkspaceViewer"));
    assert!(row["group_id"].is_null(), "direct row has no group_id");
    assert!(row["group_name"].is_null(), "direct row has no group_name");
    assert!(
        row["granted_at"].as_str().is_some(),
        "granted_at present as text"
    );
}
