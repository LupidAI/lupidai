//! Manifest types.
//!
//! S2-B01 shipped a skeleton with `RuntimeBlock`, `EnforcementBlock`,
//! `Capability`, `DeclaredTool`, `DeployBlock`, `ApplyBlock` inlined here.
//! S2-D01 keeps those skeleton names re-exported so downstream crates that
//! took a path-dep on `agentum_manifest::types::*` still compile, and adds
//! the rich sub-types (`CapabilityDecl`, `PolicyDecl`, `PiiBlock`,
//! `ApprovalBlock`, `EnrichmentBlock`, `EntityTypeDecl`, `AclSourceDecl`)
//! in dedicated modules.

pub mod approval;
pub mod capabilities;
pub mod deploy;
pub mod enrichment;
pub mod identity;
pub mod pii;
pub mod policies;
pub mod runtime;

use agentum_identity_schema::AgentSchema;
use serde::{Deserialize, Serialize};

pub use approval::{ApprovalBlock, ApprovalRule, KNOWN_DIFF_CHANGES};
pub use capabilities::{CapabilityDecl, Risk};
pub use deploy::{ApplyBlock, DeployBlock, AIRGAP_FORBIDDEN_SURFACES, ALLOWED_DEPLOY_TARGETS};
pub use enrichment::{EnrichmentBlock, EnrichmentWebhook};
pub use identity::{AclSourceDecl, EntityTypeDecl, ALLOWED_ACL_SOURCE_MODES};
pub use pii::{PiiBlock, PiiMode, PiiRule};
pub use policies::{CustomerPolicyDecl, PolicyDecl};
pub use runtime::{EnforcementBlock, RuntimeBlock, ALLOWED_BINDING_MODES};

/// Spec 2 manifest root.
///
/// Mirrors the YAML shape documented in
/// `.claude/plan/AGENT_MANIFEST_AND_REVISIONS.md` (§ "Manifest skeleton").
///
/// Deny unknown top-level fields so a typo (`spc:`) becomes a parse error
/// rather than a silent no-op.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentManifest {
    /// Manifest API version, e.g. `"lupid.dev/v1"`.
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// Manifest kind, e.g. `"AgentManifest"`.
    pub kind: String,
    /// Identifying metadata (slug, ids, labels).
    pub metadata: ManifestMetadata,
    /// Behavioural spec — runtime + identity schema + capabilities + tools + deploy.
    pub spec: ManifestSpec,
}

/// Manifest metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManifestMetadata {
    /// Agent slug.
    pub name: String,
    /// Optional agent UUID echo. Rule 24 enforces UUID shape when present.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Optional tenant UUID echo. Rule 25 enforces UUID shape when present.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Optional labels (free-form `String -> String`).
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// Manifest `spec` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManifestSpec {
    /// Required: runtime binding mode + entry / sub-agents / enforcement.
    pub runtime: RuntimeBlock,
    /// Optional: identity-schema sub-block.
    #[serde(default)]
    pub identity_schema: Option<AgentSchema>,
    /// Typed shadow of `identity_schema.entity_types`. Spec 1 stores opaque
    /// JSON; the manifest crate also keeps a typed view for rules 18 + 19.
    #[serde(default)]
    pub entity_types: Vec<EntityTypeDecl>,
    /// Typed shadow of `identity_schema.acl_sources`. Used by rule 20.
    #[serde(default)]
    pub acl_sources: Vec<AclSourceDecl>,
    /// Declared capabilities (rich form). Rules 5, 6, 7, 8, 10, 11.
    #[serde(default)]
    pub capabilities: Vec<CapabilityDecl>,
    /// Declared tools — names + the capability each implements.
    #[serde(default)]
    pub declared_tools: Vec<DeclaredTool>,
    /// Cedar policy declarations attached to capabilities.
    #[serde(default)]
    pub policies: Vec<PolicyDecl>,
    /// Per-customer / per-tier Cedar sub-policies (B3 slice 1). Compiled into
    /// match-guarded Cedar (`principal.customer_id` / `context.user_tier`).
    /// `deny_unknown_fields` on this struct requires the field be explicit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub customer_policies: Vec<CustomerPolicyDecl>,
    /// PII masking block. Rule 13 (warning at MVP-1).
    #[serde(default)]
    pub pii: Option<PiiBlock>,
    /// Approval workflow.
    #[serde(default)]
    pub approval: Option<ApprovalBlock>,
    /// Enrichment webhook fan-out.
    #[serde(default)]
    pub enrichment: Option<EnrichmentBlock>,
    /// Multi-replica deploy block.
    #[serde(default)]
    pub deploy: Option<DeployBlock>,
}

/// Declared tool — names a concrete tool and the capability it implements.
///
/// Kept inline here for the S2-B01 skeleton compatibility. The richer
/// per-capability tool list lives in [`CapabilityDecl::tools`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeclaredTool {
    /// Tool name, e.g. `tavily_search`.
    pub name: String,
    /// Capability ID the tool implements.
    pub capability: String,
}

/// Legacy alias preserved for the S2-B01 surface.
///
/// Downstream crates (`agentum-revisions`, `agentum-cli`, `agentum-api`)
/// that import `agentum_manifest::types::Capability` keep compiling. The
/// richer [`CapabilityDecl`] is the authoritative type from S2-D01.
pub type Capability = CapabilityDecl;
