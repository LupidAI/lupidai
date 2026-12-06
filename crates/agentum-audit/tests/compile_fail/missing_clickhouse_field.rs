//! PRE-S2-01 compile-fail fixture.
//!
//! `FakeAuditEvent` declares `important_new_field` as persisted; the
//! sibling `FakeClickHouseRow` does NOT carry the column. The parity
//! macro must surface this drift as a build-time error.

use agentum_audit_macros::{
    assert_audit_event_clickhouse_parity, AuditEventColumns, ClickHouseAuditRowColumns,
};

#[derive(AuditEventColumns)]
#[allow(dead_code)]
struct FakeAuditEvent {
    event_id: String,
    important_new_field: Option<String>,
}

#[derive(ClickHouseAuditRowColumns)]
#[allow(dead_code)]
struct FakeClickHouseRow {
    event_id: String,
    // important_new_field deliberately omitted — this is the drift.
}

// The derives emit `AUDIT_EVENT_PERSISTED_FIELDS` (pub) and
// `CLICKHOUSE_AUDIT_ROW_FIELDS` (pub(crate)) at module scope. The parity
// macro reads both and asserts persisted ⊆ row.
assert_audit_event_clickhouse_parity! {
    audit_event_fields = AUDIT_EVENT_PERSISTED_FIELDS,
    clickhouse_row_fields = CLICKHOUSE_AUDIT_ROW_FIELDS,
}

fn main() {}
