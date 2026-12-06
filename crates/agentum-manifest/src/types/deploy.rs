//! `spec.deploy` — target + apply (multi-replica) shape.
//!
//! Rule 16 (`DeployTargetNotInAllowedSet`) validates `target`. Rule 17
//! (`AirgapRejectsCloudSurface`) rejects cloud-only sub-surfaces when
//! `target = air_gapped`.

use serde::{Deserialize, Serialize};

/// `spec.deploy` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DeployBlock {
    /// Deploy target: `cloud`, `hybrid`, `air_gapped`. Rule 16 enforces.
    #[serde(default)]
    pub target: Option<String>,
    /// Multi-replica apply behaviour.
    #[serde(default)]
    pub apply: Option<ApplyBlock>,
    /// Surfaces enabled at this target. Used by rule 17 to reject e.g. a
    /// `slack` surface inside `air_gapped`.
    #[serde(default)]
    pub surfaces: Vec<String>,
}

/// `spec.deploy.apply` block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyBlock {
    /// Quorum mode: `"all"`, `"majority"`, or `"min:N"`.
    #[serde(default)]
    pub quorum: Option<String>,
    /// On-partial behaviour: `"rollback"` or `"retain"`.
    #[serde(default)]
    pub on_partial: Option<String>,
}

/// Allowed `deploy.target` values (rule 16).
pub const ALLOWED_DEPLOY_TARGETS: &[&str] = &["cloud", "hybrid", "air_gapped"];

/// Surfaces explicitly forbidden in `air_gapped` deployments (rule 17).
/// These transport to cloud-hosted endpoints that the air-gapped customer
/// can't reach.
pub const AIRGAP_FORBIDDEN_SURFACES: &[&str] = &["slack_cloud", "teams_cloud", "pagerduty_cloud"];
