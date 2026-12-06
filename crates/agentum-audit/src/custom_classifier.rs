//! Per-tenant custom classification rules.
//!
//! A [`CustomClassificationRule`] declares a tenant-specific PII/PHI/PCI
//! pattern that the Stage-1 audit annotator should flag alongside the
//! built-in scanner's email / SSN / CC / phone regexes. Rules can be:
//!
//! * **regex-only** — `pattern` matches anywhere inside the `detail` JSON.
//! * **regex + field paths** — `pattern` evaluated only at the given dotted
//!   paths (e.g. `detail.routing_number`). Useful when a generic 9-digit
//!   pattern would false-positive against unrelated numeric fields.
//! * **path-only** — `pattern = None` with non-empty `field_paths`. Always
//!   flags the listed paths regardless of value (e.g. `detail.legal_memo`
//!   is always "privileged" content).
//!
//! The loader layer (`agentum-api::custom_classifications_provider`)
//! compiles rules once per tenant and caches them; the pipeline calls
//! [`CustomClassifications::classifications_for`] on every batch.
//!
//! The crate is intentionally I/O-free — this module only defines the
//! trait, the rule shape, and the in-memory [`StaticCustomClassifications`]
//! used by tests and the default no-op impl.

use std::collections::HashMap;
use std::sync::Arc;

use agentum_core::models::audit::FieldSensitivity;
use regex::Regex;

/// A single tenant-defined classification rule. Compiled form; the DB
/// serialisation lives in `agentum-api::custom_classifications_provider`.
#[derive(Debug, Clone)]
pub struct CustomClassificationRule {
    /// Stable rule identifier (UUID). Surfaced in the dashboard so the
    /// operator can edit / delete a specific row.
    pub id: String,
    /// Classifier label — surfaces in `AuditEvent.field_labels`. Convention
    /// matches the built-in labels (`CLASS:SPECIFIC`, e.g. `PHI:MRN`).
    pub label: String,
    /// Regex to match against string values. `None` means path-only
    /// (requires `field_paths` non-empty).
    pub pattern: Option<Regex>,
    /// Dotted detail paths the rule applies to. Empty means "any path".
    /// Entries are matched as exact prefixes against the annotator's
    /// accumulated `detail.<path>` key (see [`path_matches`]).
    pub field_paths: Vec<String>,
    /// Sensitivity class recorded in `AuditEvent.field_sensitivity` on a
    /// hit. The masker uses this for the auto-PII catch-all path when
    /// there is no per-label override configured.
    pub sensitivity: FieldSensitivity,
}

impl CustomClassificationRule {
    /// Returns true when the rule applies at `path`. Paths are compared
    /// against `field_paths` as exact matches; the empty `field_paths`
    /// vec means the rule is global (applies to every path).
    pub fn applies_to_path(&self, path: &str) -> bool {
        self.field_paths.is_empty() || self.field_paths.iter().any(|p| p == path)
    }
}

/// Resolves the custom-rule set for a tenant. **Sync** to match the rest
/// of the `PolicyProvider` family — the masking pipeline cannot await
/// inside its per-field loop. DB-backed providers cache compiled rules
/// and hydrate asynchronously at startup / on write.
pub trait CustomClassifications: Send + Sync {
    /// Returns the (possibly empty) rule set for a tenant. The returned
    /// `Arc` lets the pipeline hold a snapshot for the duration of a
    /// batch without blocking writers.
    fn classifications_for(&self, tenant_id: &str) -> Arc<Vec<CustomClassificationRule>>;
}

/// No-op provider — every tenant gets an empty rule set. Used by default
/// in `AuditPipeline::with_default_policy` and in callers that haven't
/// wired the DB-backed provider.
pub struct NoCustomClassifications {
    empty: Arc<Vec<CustomClassificationRule>>,
}

impl NoCustomClassifications {
    pub fn new() -> Self {
        Self {
            empty: Arc::new(Vec::new()),
        }
    }
}

impl Default for NoCustomClassifications {
    fn default() -> Self {
        Self::new()
    }
}

impl CustomClassifications for NoCustomClassifications {
    fn classifications_for(&self, _tenant_id: &str) -> Arc<Vec<CustomClassificationRule>> {
        Arc::clone(&self.empty)
    }
}

/// Test-oriented provider: seed a fixed per-tenant map + an optional
/// fallback rule set.
pub struct StaticCustomClassifications {
    by_tenant: HashMap<String, Arc<Vec<CustomClassificationRule>>>,
    fallback: Arc<Vec<CustomClassificationRule>>,
}

impl StaticCustomClassifications {
    pub fn new() -> Self {
        Self {
            by_tenant: HashMap::new(),
            fallback: Arc::new(Vec::new()),
        }
    }

    pub fn with_tenant(
        mut self,
        tenant_id: impl Into<String>,
        rules: Vec<CustomClassificationRule>,
    ) -> Self {
        self.by_tenant.insert(tenant_id.into(), Arc::new(rules));
        self
    }
}

impl Default for StaticCustomClassifications {
    fn default() -> Self {
        Self::new()
    }
}

impl CustomClassifications for StaticCustomClassifications {
    fn classifications_for(&self, tenant_id: &str) -> Arc<Vec<CustomClassificationRule>> {
        self.by_tenant
            .get(tenant_id)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.fallback))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(label: &str, paths: &[&str]) -> CustomClassificationRule {
        CustomClassificationRule {
            id: uuid::Uuid::new_v4().to_string(),
            label: label.to_string(),
            pattern: None,
            field_paths: paths.iter().map(|s| s.to_string()).collect(),
            sensitivity: FieldSensitivity::Pii,
        }
    }

    #[test]
    fn empty_paths_means_global_match() {
        let r = rule("PHI:MRN", &[]);
        assert!(r.applies_to_path("detail.anything"));
        assert!(r.applies_to_path("detail.user.name"));
    }

    #[test]
    fn non_empty_paths_constrains() {
        let r = rule("PCI:ROUTING", &["detail.routing_number"]);
        assert!(r.applies_to_path("detail.routing_number"));
        assert!(!r.applies_to_path("detail.other"));
    }

    #[test]
    fn static_provider_returns_tenant_rules() {
        let p =
            StaticCustomClassifications::new().with_tenant("tenant-a", vec![rule("PHI:MRN", &[])]);
        assert_eq!(p.classifications_for("tenant-a").len(), 1);
        assert_eq!(p.classifications_for("tenant-b").len(), 0);
    }

    #[test]
    fn no_op_provider_always_empty() {
        let p = NoCustomClassifications::new();
        assert!(p.classifications_for("anything").is_empty());
    }
}
