//! EV-BE-DEVICE-TIMELINE (A.6 — audit + alert + endpoint observability plan).
//!
//! Live-DB integration test stubs for
//! `GET /workspaces/:workspace_id/projects/:project_id/devices/:device_id/timeline`.
//!
//! All cases are `#[ignore]` and require a live Postgres + ClickHouse
//! reachable per `crates/agentum-integration-tests/tests/ev_be_firing_detail.rs`.
//! Pin the spec checklist here so a reviewer can map the eight A.6 acceptance
//! scenarios to the integration suite without grepping. Bodies are
//! intentionally `unimplemented!()` for now — the unit-level shape contracts
//! ship in `crates/agentum-api/src/routes/projects_devices_timeline.rs`
//! (`mod ev_be_device_timeline_tests`); the live-DB harness lands in a
//! follow-on once the Postgres + ClickHouse fixture is wired in.
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the suite
//! stays green under `make test-unit` without external DBs.

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_empty_returns_empty_list_and_null_cursor() {
    // GET on a device with no audit/firing/heartbeat/policy_apply rows
    // returns `{"items": [], "next_cursor": null}` (with `next_cursor`
    // omitted via `skip_serializing_if`).
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_mixed_kinds_merge_ordered_ts_desc() {
    // Seed one row per kind (audit, firing, heartbeat, policy_apply) at
    // four distinct timestamps; assert the merge is strictly `ts DESC`.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_cursor_pagination_three_then_two() {
    // Seed five rows; `?limit=3` returns 3 + next_cursor; the second
    // call with `?cursor=...` returns the remaining 2 + no cursor.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_cross_tenant_device_returns_404() {
    // Operator A queries device-B from tenant B → 404, not 403, and the
    // response body does not leak the device's existence.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_unknown_device_returns_404() {
    // Unknown device_id → 404 with the same error shape as cross-tenant.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_without_read_action_returns_403() {
    // Operator without `Action::ProjectDevicesRead` in `effective_actions`
    // for this project → 403 from the `require_action` middleware.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_kind_discriminator_round_trips_to_lowercase() {
    // Each kind in a real response serialises as snake_case
    // (`audit` / `firing` / `heartbeat` / `policy_apply`) — the FE
    // byte-matches on this tag.
    unimplemented!("live-DB fixture pending")
}

#[test]
#[ignore = "requires live Postgres + ClickHouse fixture"]
fn ev_be_device_timeline_tied_ts_resolves_on_id_desc() {
    // Two items at the identical `ts` (e.g. an audit row and a firing
    // row stamped to the same microsecond) tie-break on `id DESC` so
    // cursor boundaries are deterministic across requests.
    unimplemented!("live-DB fixture pending")
}
