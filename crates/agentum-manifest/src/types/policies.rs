//! `spec.policies[]` — Cedar policy declarations attached to capabilities.
//!
//! Rule 11 (`PolicyOrphanCapabilityRef`) checks each policy's `capability`
//! resolves to a declared capability ID. Rule 12 (`AdviceParseError`)
//! validates the optional `advice` annotation through
//! [`crate::advice_parser::parse_require_hitl`].

use serde::{Deserialize, Serialize};

/// One entry of `spec.policies[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyDecl {
    /// Stable policy id, e.g. `p_web_search_business_hours`.
    pub id: String,
    /// Optional capability binding — must reference a declared capability ID.
    /// Rule 11 raises if this is set and missing from capabilities.
    #[serde(default)]
    pub capability: Option<String>,
    /// Raw Cedar policy text. Lints itself at S2-C01; for D01 we only require
    /// it be present.
    #[serde(default)]
    pub cedar: Option<String>,
    /// Optional `@advice("require_hitl[:approvals=N,timeout=S]")` body.
    /// Rule 12 parses this through the duplicated advice parser.
    #[serde(default)]
    pub advice: Option<String>,
}

/// One entry of `spec.customer_policies[]` (B3 slice 1).
///
/// A per-customer-segment Cedar sub-policy. Compiled into a Cedar policy
/// guarded by `principal.customer_id` and/or `context.user_tier` so a tenant
/// can impose stricter (or looser) rules on a specific customer or tier — the
/// core B2B2B "impose customer-specific policy" primitive.
///
/// The enforcement infra already exists on all planes: `principal.customer_id`
/// is projected from the identity model primary key, and `context.user_tier`
/// (preferred) / `principal.user_tier` both reach Cedar. This slice only
/// teaches the manifest to *author* such policies; the
/// revision→emit→apply→`cedar_policies`→pg_notify+SSE→PDP-refetch chain
/// carries the emitted Cedar verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomerPolicyDecl {
    /// Stable policy id, e.g. `cp_acme_no_export`.
    pub id: String,
    /// Match guard on `principal.customer_id == <value>`. When both this and
    /// [`Self::match_user_tier`] are `None` the scope is unbounded — that
    /// belongs in `policies[]`, so validation rejects it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_customer_id: Option<String>,
    /// Match guard on `context.user_tier == <value>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_user_tier: Option<String>,
    /// Verbatim Cedar body (`permit(...)` or `forbid(...)`). Emitted
    /// unchanged except for the appended match-guard `when { ... }` clause.
    pub cedar: String,
    /// Optional `@advice("require_hitl[:approvals=N,timeout=S]")` body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
    /// Reserved for Slice 2 (per-scope posture). Parsed now so the manifest
    /// shape is stable; not yet emitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<String>,
}
