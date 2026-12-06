//! Risk model types — see
//! `docs/superpowers/specs/2026-06-03-audit-and-alert-page-design.md` §2.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Worst-wins ordering: Healthy < Watch < AtRisk < Critical.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLabel {
    #[default]
    Healthy,
    Watch,
    AtRisk,
    Critical,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskCounts {
    #[serde(default)]
    pub blocks: u64,
    #[serde(default)]
    pub redactions: u64,
    #[serde(default)]
    pub hitl_denials: u64,
    #[serde(default)]
    pub anomalies: u64,
    #[serde(default)]
    pub exfil: u64,
    #[serde(default)]
    pub quota: u64,
}

impl RiskCounts {
    pub fn total(&self) -> u64 {
        self.blocks
            .saturating_add(self.redactions)
            .saturating_add(self.hitl_denials)
            .saturating_add(self.anomalies)
            .saturating_add(self.exfil)
            .saturating_add(self.quota)
    }
}

/// One minute (or one hour for windows > 24h) sparkline bucket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SparklineBucket {
    /// Unix epoch seconds, truncated to the bucket boundary.
    pub ts: u32,
    pub count: u64,
}

/// Top contributing rule (device-scope only initially).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopRule {
    pub rule_id: String,
    pub rule_name: String,
    pub hits: u64,
}

/// Aggregated risk view for one scope, sized to a single rolling window
/// (`1h` / `24h` / `7d` / `30d`).
///
/// The snapshot bundles three views over the same window: the worst-wins
/// `label`, the numeric `weighted_score` that drives ordering across
/// peers, and the per-category `counts` plus a `sparkline` time series so
/// the UI can render both "how bad now" and "how it trended." `top_rules`
/// is populated only at device scope (and only when the caller asks for
/// it) because rule rollups become noise above the device level.
///
/// Snapshots are pure data — the aggregator
/// (`agentum-lifecycle::risk_aggregator`) is the only producer and the
/// shape is wire-stable: kebab-case for the `RiskLabel`, snake-case for
/// the scope kind, and a `window` string that round-trips back through
/// `window_bounds`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSnapshot {
    pub window: String,
    pub label: RiskLabel,
    pub weighted_score: f64,
    pub counts: RiskCounts,
    pub sparkline: Vec<SparklineBucket>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_rules: Vec<TopRule>,
}

/// The scope a `RiskSnapshot` describes. Mirrors the operator-facing
/// org hierarchy `Tenant > Workspace > Project > {Fleet, Device}` —
/// fleets and devices are siblings under a project, not a chain.
///
/// `Tenant` is the root rollup (no IDs). `Workspace` and `Project`
/// carry their respective UUIDs; `Fleet` and `Device` additionally carry
/// the enclosing `workspace_id` + `project_id` so the audit-side query
/// can scope without an extra lookup. `Fleet` aggregation is computed
/// in application code by unioning member-device queries — see the
/// `ScopeFilter::Fleet` comment in `agentum-lifecycle::risk_aggregator`.
///
/// The `#[serde(tag = "kind", rename_all = "snake_case")]` shape is the
/// wire contract the dashboard reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiskScope {
    Tenant,
    Workspace {
        workspace_id: Uuid,
    },
    Project {
        workspace_id: Uuid,
        project_id: Uuid,
    },
    Fleet {
        workspace_id: Uuid,
        project_id: Uuid,
        fleet_id: Uuid,
    },
    Device {
        workspace_id: Uuid,
        project_id: Uuid,
        device_id: Uuid,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn risk_label_orders_healthy_lowest_critical_highest() {
        assert!(RiskLabel::Healthy < RiskLabel::Watch);
        assert!(RiskLabel::Watch < RiskLabel::AtRisk);
        assert!(RiskLabel::AtRisk < RiskLabel::Critical);
    }

    #[test]
    fn risk_counts_default_is_all_zero() {
        let c = RiskCounts::default();
        assert_eq!(c.blocks, 0);
        assert_eq!(c.redactions, 0);
        assert_eq!(c.hitl_denials, 0);
        assert_eq!(c.anomalies, 0);
        assert_eq!(c.exfil, 0);
        assert_eq!(c.quota, 0);
    }

    #[test]
    fn risk_label_serializes_as_lowercase_kebab() {
        assert_eq!(
            serde_json::to_value(RiskLabel::AtRisk).unwrap(),
            json!("at-risk")
        );
        assert_eq!(
            serde_json::to_value(RiskLabel::Critical).unwrap(),
            json!("critical")
        );
    }

    #[test]
    fn risk_scope_round_trips_via_serde() {
        let s = RiskScope::Workspace {
            workspace_id: uuid::Uuid::nil(),
        };
        let v = serde_json::to_value(s).unwrap();
        let back: RiskScope = serde_json::from_value(v).unwrap();
        assert_eq!(
            back,
            RiskScope::Workspace {
                workspace_id: uuid::Uuid::nil()
            }
        );
    }
}
