//! PRE-S2-01 — compile-fail harness for
//! `agentum_audit_macros::assert_audit_event_clickhouse_parity!`.
//!
//! Asserts that a fixture struct with an `AuditEvent`-side persisted field
//! that has no `ClickHouseAuditRow`-side counterpart fails the parity check
//! at build time. The trybuild fixture is in `tests/compile_fail/`; the
//! expected error fragment is pinned in the matching `.stderr` file.
//!
//! This test is the load-bearing regression guard: without it, the parity
//! macro could silently degrade to a tautology and a future hand edit that
//! removes the assert! would slip through.

#[test]
fn parity_macro_rejects_missing_clickhouse_field() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/missing_clickhouse_field.rs");
}
