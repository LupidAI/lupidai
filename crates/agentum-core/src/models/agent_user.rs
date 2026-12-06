//! Canonical user registry.
//!
//! `agent_users` is a Postgres table populated at session start and read by
//! the analytics surfaces (`/agents/:id/users`, `/agents/:id/analytics`,
//! `/users/:agent_user_id`). One row per `(tenant, agent, canonical_user_id)`.
//! The PK is deterministic — `Uuid::new_v5(NAMESPACE_OID,
//! "{tenant}:{agent}:{canonical_user_id}")` — so the SDK and the API agree
//! on the id without an extra round-trip.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Which `SessionUser` field is treated as canonical for the user registry.
/// Configured per-tenant in `tenant_settings.identity_config`.
///
/// **Wire format is `snake_case` to match migration 093's JSONB column
/// default `{"field": "user_id"}`.** Using `rename_all = "lowercase"` would
/// produce `"userid"` and silently fall through `unwrap_or_default()` in
/// `load_identity_config`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityField {
    #[default]
    UserId,
    Email,
    /// Read from `SessionUser.attributes[custom_key]`. Falls back to
    /// `SessionUser.id` when the key is missing.
    Custom,
}

/// Tenant-level identity-resolution policy. Serialised to / from
/// `tenant_settings.identity_config` (JSONB column added in migration 093).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfig {
    #[serde(default)]
    pub field: IdentityField,
    /// Only consulted when `field = Custom`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_key: Option<String>,
}

/// One row in `agent_users`. Persistent across session expiration; the
/// reaper deletes anonymous rows older than
/// `tenant_settings.anon_retention_days`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUser {
    pub agent_user_id: Uuid,
    pub tenant_id: String,
    pub agent_id: String,
    pub canonical_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_trust: Option<String>,
    pub is_anonymous: bool,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub total_sessions: i64,
    pub total_requests: i64,
    pub total_tool_calls: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_ip: Option<String>,
    pub ip_change_count: i64,
}

/// One row in `user_activity_snapshots`. Populated hourly by the
/// materialiser in `agentum-api::lib::spawn_user_activity_materializer`.
/// `agent_user_id` is `None` when the originating user has been GC'd by
/// the reaper (per `ON DELETE SET NULL` in migration 095) — the row
/// itself stays so agent-level aggregates remain accurate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserActivitySnapshot {
    pub snapshot_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_user_id: Option<Uuid>,
    pub tenant_id: String,
    pub agent_id: String,
    pub bucket_date: chrono::NaiveDate,
    pub session_count: i64,
    pub request_count: i64,
    pub tool_call_count: i64,
    pub unique_ips: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_latency_ms: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `identity_config` JSONB column defaults to
    /// `{"field": "user_id"}` on tenants created before migration 093.
    /// Verify the Rust default matches that shape.
    #[test]
    fn identity_config_default_field_is_user_id() {
        let cfg = IdentityConfig::default();
        assert_eq!(cfg.field, IdentityField::UserId);
        assert!(cfg.custom_key.is_none());
    }

    /// `identity_config` round-trips through serde JSON shaped
    /// exactly like the migration-093 default (`field` lowercase, no
    /// `custom_key` key when unset).
    #[test]
    fn identity_config_serializes_without_null_custom_key() {
        let cfg = IdentityConfig::default();
        let json = serde_json::to_value(&cfg).expect("serialise");
        assert_eq!(json["field"], "user_id");
        assert!(
            json.get("custom_key").is_none(),
            "custom_key must be omitted when None"
        );

        let custom = IdentityConfig {
            field: IdentityField::Custom,
            custom_key: Some("employee_id".into()),
        };
        let json = serde_json::to_value(&custom).expect("serialise");
        assert_eq!(json["field"], "custom");
        assert_eq!(json["custom_key"], "employee_id");

        // Deserialise the migration-093 default literal.
        let round: IdentityConfig =
            serde_json::from_value(serde_json::json!({ "field": "user_id", "custom_key": null }))
                .expect("deserialise default literal");
        assert_eq!(round.field, IdentityField::UserId);
        assert!(round.custom_key.is_none());
    }

    /// `IdentityField::Email` and `IdentityField::Custom` deserialise
    /// from the lowercase strings used in `tenant_settings.identity_config`.
    #[test]
    fn identity_field_lowercase_variants() {
        let email: IdentityField = serde_json::from_str(r#""email""#).expect("email");
        assert_eq!(email, IdentityField::Email);
        let custom: IdentityField = serde_json::from_str(r#""custom""#).expect("custom");
        assert_eq!(custom, IdentityField::Custom);
    }
}
