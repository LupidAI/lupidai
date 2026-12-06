//! Declarative per-agent identity schema types.
//!
//! Types live in `schema` / `source`; the YAML/JSON parser, 10 validation
//! rules and `diff_against` live in `parse`; the derived-template AST + parser
//! live in `derive`. Storage of the parsed schema (`agent_schemas` Postgres
//! table, formerly `tenant_schemas`) lives in `agentum-identity::tenant_schema`
//! and is unaffected by this crate.
//!
//! ## `TenantSchema` rename
//!
//! `TenantSchema` was renamed to `AgentSchema` to reflect that the data
//! source IS per-agent (the SDK + PDP in the customer's codebase). The
//! YAML body itself is unchanged — only the type name moved. A
//! `#[deprecated]` alias is retained for one cycle.

pub mod derive;
pub mod error;
pub mod parse;
pub mod resolve;
pub mod schema;
pub mod source;

pub use derive::{DerivedOp, DerivedTemplate, Placeholder, Segment};
pub use error::SchemaError;
pub use parse::SchemaDiff;
pub use resolve::{resolve_dimensions, ResolverInputs};
pub use schema::{
    AgentSchema, CedarBinding, CedarType, ClickhouseHint, Dimension, EnrichmentDef, FailureMode,
    PiiMode, WhenMissing,
};
pub use source::Source;

/// Canonical B2B2B end-user tier taxonomy. A tenant's schema MAY declare a
/// `user_tier` dimension with its own `enum_values` (extending/overriding this);
/// when it declares `user_tier` WITHOUT enum_values, this is the default vocab,
/// and it is the fallback the ingest validators normalize toward.
/// `anonymous` = non-logged-in end-user.
pub const CANONICAL_USER_TIER_VOCAB: &[&str] = &["enterprise", "paid", "free", "anonymous"];

/// The declared identity-schema dimension name that carries the end-user tier.
pub const USER_TIER_DIMENSION: &str = "user_tier";

/// Safest default tier (least privilege) — the normalization target for an
/// out-of-vocab forwarded `user_tier`.
pub const DEFAULT_USER_TIER: &str = "anonymous";

/// **Deprecated.** Renamed to [`AgentSchema`] — the identity
/// schema is per-agent, not per-tenant.
#[deprecated(note = "Renamed to AgentSchema per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type TenantSchema = AgentSchema;

#[cfg(test)]
mod taxonomy_tests {
    use super::*;

    #[test]
    fn canonical_user_tier_vocab_contains_default() {
        // The least-privilege default MUST be a member of the canonical vocab,
        // otherwise normalization would emit an out-of-vocab tier.
        assert!(CANONICAL_USER_TIER_VOCAB.contains(&DEFAULT_USER_TIER));
        assert_eq!(DEFAULT_USER_TIER, "anonymous");
        assert_eq!(USER_TIER_DIMENSION, "user_tier");
        assert_eq!(
            CANONICAL_USER_TIER_VOCAB,
            &["enterprise", "paid", "free", "anonymous"]
        );
    }
}
