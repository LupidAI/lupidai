//! EV-BE-ENDPOINT-ACTIVITY (audit + activity + posture refinement plan,
//! Phase 4 Task 4.1).
//!
//! Live-DB integration test stubs for
//! `GET /workspaces/:workspace_id/projects/:project_id/activity`.
//!
//! Bodies are intentionally `unimplemented!()` here; the per-route
//! unit-level shape contracts ship in
//! `crates/agentum-api/src/routes/endpoint_activity.rs` (`mod tests`)
//! and the audit-store trait default contract is pinned in
//! `crates/agentum-audit/src/store.rs` (`mod endpoint_activity_tests`).
//! The live harness lands in a follow-on once the ClickHouse fixture
//! is shared with the sibling EV-BE-DEVICE-TIMELINE / EV-BE-FIRING-DETAIL
//! suites — they're all `#[ignore]`-gated by the same posture.
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the
//! suite stays green under `make test-unit` without external DBs.

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_empty_returns_empty_events() {
    // GET on a project with no endpoint_audit_events rows returns
    // `{"events": []}`. Cedar gate `WorkspaceAuditRead` is enforced by
    // `require_action`; this stub seeds an authorised operator.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_csv_filter_sni_narrows_rows() {
    // Seed three endpoint_audit_events with distinct `sni` payload
    // values; `?sni=a.example,b.example` must drop the third row.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_default_window_is_24h() {
    // Without `from_ts`/`to_ts`, only rows whose `occurred_at` falls
    // in `[now-24h, now]` are returned. Seed one row at `now-25h`
    // (excluded) and one at `now-1h` (included).
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_has_firing_intersects_with_alerts() {
    // Seed an alert whose rule's `contributing_event_ids` includes
    // exactly one of two seeded audit rows; `?has_firing=true` must
    // return only that row, with `firings: [<chip>]`.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_limit_capped_at_200() {
    // Seed 250 endpoint_audit_events; the route + store both clamp
    // the page to 200 regardless of `?limit=10000`.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_cross_tenant_404() {
    // Operator A on tenant T1 hits the route for a project owned by
    // T2 — `require_action` middleware returns 404 (no kind / scope
    // leak).
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_device_id_filter_narrows() {
    // `?device_id=<uuid>` narrows the audit-store read; rows from
    // other devices in the same project are excluded.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_endpoint_activity_order_by_occurred_at_desc() {
    // Three rows seeded at t0 < t1 < t2 — response order is t2, t1, t0.
    unimplemented!("live-DB fixture pending")
}

// ───── Phase 4 Task 4.2 — device-scope sibling route ────────────────

#[tokio::test]
#[ignore]
async fn device_scope_filters_to_path_device_only() {
    // Seed `endpoint_audit_events` rows for two devices (`d1`, `d2`) in
    // the same (tenant, workspace, project); GET
    // `/workspaces/:ws/projects/:p/devices/d1/activity` returns only
    // `d1`'s rows. Cedar gate `WorkspaceAuditRead` matches the
    // project-scope sibling — the device-scope route inherits the
    // workspace audit-read grant rather than introducing a new
    // per-device action.
    unimplemented!("live-DB fixture pending")
}
