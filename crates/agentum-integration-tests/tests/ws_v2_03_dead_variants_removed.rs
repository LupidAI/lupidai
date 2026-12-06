//! WS-V2-03 (Fix 3) — the `RoleAssigned`, `RoleRevoked`, and
//! `ResourcePermissionChanged` audit-event variants are deleted.
//!
//! Two angles:
//!   1. Compile-time — the variants no longer exist, so a reference to
//!      `AuditEventType::RoleAssigned` would fail to compile. We document
//!      that here rather than write code that cannot build.
//!   2. Runtime — any historical ClickHouse row carrying the old wire
//!      strings (`"role_assigned"`, `"role_revoked"`,
//!      `"resource_permission_changed"`) still deserializes safely to the
//!      `#[serde(other)] Unknown` catch-all (no 500s on read).
//!
//! This is a pure unit test — no live infra — so it runs in the default
//! `make test-unit` tier (not `#[ignore]`d).

#![cfg(test)]

use agentum_core::models::audit::AuditEventType;

#[test]
fn ws_v2_03_dead_wire_strings_deserialize_to_unknown() {
    for s in [
        "role_assigned",
        "role_revoked",
        "resource_permission_changed",
    ] {
        let parsed: AuditEventType = serde_json::from_value(serde_json::Value::String(s.into()))
            .unwrap_or_else(|e| panic!("'{s}' must deserialize (got error: {e})"));
        assert_eq!(
            parsed,
            AuditEventType::Unknown,
            "historical wire string '{s}' must map to the #[serde(other)] Unknown catch-all \
             now that the typed variant is deleted; got {parsed:?}"
        );
    }
}

#[test]
fn ws_v2_03_live_variants_still_deserialize() {
    // Sanity: deleting the three dead variants did not disturb sibling
    // identity-lifecycle / data-access variants.
    let cases = [
        ("user_provisioned", AuditEventType::UserProvisioned),
        ("user_deprovisioned", AuditEventType::UserDeprovisioned),
        (
            "sensitive_data_accessed",
            AuditEventType::SensitiveDataAccessed,
        ),
        ("data_exported", AuditEventType::DataExported),
        ("state_transition", AuditEventType::StateTransition),
    ];
    for (wire, expected) in cases {
        let parsed: AuditEventType = serde_json::from_value(serde_json::Value::String(wire.into()))
            .unwrap_or_else(|e| panic!("'{wire}' must deserialize (got error: {e})"));
        assert_eq!(parsed, expected, "'{wire}' must map to {expected:?}");
    }
}
