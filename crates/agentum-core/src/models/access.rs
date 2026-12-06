//! "Who can access this?" response shapes.
//!
//! Backs the read-only access panels at `GET /workspaces/{ws}/access`
//! and `GET /workspaces/{ws}/projects/{p}/access`. Each [`AccessRow`]
//! annotates *how* the operator got the role: a direct grant
//! ([`AccessSource::Direct`]), a group-mediated grant
//! ([`AccessSource::Group`]), or a cascaded grant from a parent scope
//! ([`AccessSource::Cascade`]).
//!
//! These are informational provenance views — the cascade SQL that
//! populates them must stay faithful to the authoritative resolver
//! `scope_access.rs::effective_actions`; a property test
//! (`cascade_matches_resolver`) enforces parity.
//!
//! `granted_at` is a `String` (the `::text`-cast of the source
//! `TIMESTAMPTZ`) to stay decode-compatible with both AnyPool and
//! PgPool, matching the `list_members` precedent.

use serde::{Deserialize, Serialize};

/// Provenance of a single access row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessSource {
    /// A direct `role_grants` row at the resource's own scope.
    Direct,
    /// A grant mediated by a group the operator belongs to.
    Group,
    /// A grant cascaded from a parent scope (workspace → project, or
    /// tenant → workspace/project when `cascade_tenant_admins = TRUE`).
    Cascade,
}

/// One row in an access panel response. Operators with multiple
/// provenance edges (direct + group + cascade) appear in multiple rows;
/// the UI renders the full union for transparency (no dedupe).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessRow {
    pub email: String,
    pub role: String,
    pub source: AccessSource,
    /// Present only when `source == Group`.
    pub group_id: Option<String>,
    /// Present only when `source == Group`.
    pub group_name: Option<String>,
    pub granted_at: String,
}

/// `GET /workspaces/{ws}/access` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceAccessResponse {
    pub rows: Vec<AccessRow>,
}

/// `GET /workspaces/{ws}/projects/{p}/access` response. Carries
/// `workspace_id` so the UI can deep-link cascade rows back to
/// the parent workspace.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectAccessResponse {
    pub workspace_id: String,
    pub rows: Vec<AccessRow>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_source_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&AccessSource::Direct).unwrap(),
            "\"direct\""
        );
        assert_eq!(
            serde_json::to_string(&AccessSource::Group).unwrap(),
            "\"group\""
        );
        assert_eq!(
            serde_json::to_string(&AccessSource::Cascade).unwrap(),
            "\"cascade\""
        );
    }

    #[test]
    fn access_source_round_trips() {
        for s in [
            AccessSource::Direct,
            AccessSource::Group,
            AccessSource::Cascade,
        ] {
            let json = serde_json::to_string(&s).unwrap();
            let back: AccessSource = serde_json::from_str(&json).unwrap();
            assert_eq!(s, back);
        }
    }
}
