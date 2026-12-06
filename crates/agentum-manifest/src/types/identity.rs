//! `spec.identity_schema.entity_types` + `acl_sources` typed shapes.
//!
//! S2-D01 introduces typed declarations for the manifest-side custom entity
//! types and ACL provenance providers. Spec 1's [`AgentSchema`] still stores
//! these as opaque `serde_json::Value` for round-trip preservation; the
//! manifest crate is the authoritative typed parser.
//!
//! Rule 18 (`EntityTypeNameDuplicate`), rule 19 (`SubagentEntityModeMismatch`,
//! warning), and rule 20 (`AclSourceModeMismatch`) consume these.
//!
//! [`AgentSchema`]: agentum_identity_schema::AgentSchema

use serde::{Deserialize, Serialize};

/// One entry of `spec.identity_schema.entity_types[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntityTypeDecl {
    /// Cedar entity type name, e.g. `Subagent`, `Channel`.
    pub name: String,
    /// Optional documentation string.
    #[serde(default)]
    pub description: Option<String>,
    /// Cedar entity attribute declarations. Free-form for now — Spec 1
    /// stores as opaque JSON; the manifest crate keeps the typed shape
    /// minimal until S2-C01 wires emission.
    #[serde(default)]
    pub attributes: serde_json::Value,
}

/// One entry of `spec.identity_schema.acl_sources[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AclSourceDecl {
    /// ACL source name, e.g. `salesforce_groups`.
    pub name: String,
    /// Mode: typically `pull` (server polls source) or `push` (source POSTs
    /// to webhook). Rule 20 validates this.
    pub mode: String,
    /// Optional source URL / webhook URL.
    #[serde(default)]
    pub url: Option<String>,
}

/// Allowed `acl_sources[].mode` values (rule 20).
pub const ALLOWED_ACL_SOURCE_MODES: &[&str] = &["pull", "push"];
