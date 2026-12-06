//! WS-V2-05 — `GET /workspaces/{ws}/access` group-mediated arm.
//!
//! A workspace grant whose grantee is a GROUP must surface one
//! `source: "group"` row per group member, annotated with the group's
//! id + name.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`.

#![cfg(test)]

mod ws_v2_05_common;

use ws_v2_05_common::{
    make_tenant_header, seed_group, seed_group_membership, seed_group_role_grant, seed_operator,
    seed_role_grant, seed_workspace, start_server, test_state_and_tenant,
};

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_05_workspace_access_group() {
    let (state, tenant_id) = test_state_and_tenant("wsv205_ws_group").await;
    let admin = "wsv205-ws-group-admin@example.com";
    let member = "wsv205-ws-group-member@example.com";
    seed_operator(&state, &tenant_id, admin).await;
    seed_operator(&state, &tenant_id, member).await;

    let ws = seed_workspace(&state, &tenant_id, "wsv205-group", false).await;

    // Caller — direct WorkspaceAdmin.
    seed_role_grant(
        &state,
        &tenant_id,
        admin,
        "WorkspaceAdmin",
        "workspace",
        &ws.to_string(),
    )
    .await;

    // Subject — a group with one member, granted WorkspaceEditor on the
    // workspace.
    let group = seed_group(&state, &tenant_id, "wsv205-grp").await;
    seed_group_membership(&state, group, member).await;
    seed_group_role_grant(
        &state,
        &tenant_id,
        group,
        "WorkspaceEditor",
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
    assert_eq!(resp.status().as_u16(), 200);

    let v: serde_json::Value = resp.json().await.expect("json");
    let rows = v["rows"].as_array().expect("rows array");

    let group_rows: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| r["email"].as_str() == Some(member) && r["source"].as_str() == Some("group"))
        .collect();
    assert_eq!(
        group_rows.len(),
        1,
        "exactly one group-mediated row for the member; got {group_rows:?}"
    );
    let row = group_rows[0];
    assert_eq!(row["role"].as_str(), Some("WorkspaceEditor"));
    assert_eq!(
        row["group_id"].as_str(),
        Some(group.to_string().as_str()),
        "group_id annotated on group rows"
    );
    assert!(
        row["group_name"].as_str().is_some(),
        "group_name annotated on group rows"
    );
}
