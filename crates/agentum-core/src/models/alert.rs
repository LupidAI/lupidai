use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Routing severity stamped on every alert at insertion time.
///
/// `Critical` alerts surface immediately on the dashboard with an
/// animated indicator and bypass any "summarise quietly" filters;
/// `Warning` alerts are batched into the standard feed; `Info` alerts
/// are operator hints that need attention only when looking at a
/// related dashboard. The mapping from audit-event-type → severity
/// lives in `agentum-api/src/lib.rs::spawn_audit_alert_bridge`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl std::fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSeverity::Info => write!(f, "info"),
            AlertSeverity::Warning => write!(f, "warning"),
            AlertSeverity::Critical => write!(f, "critical"),
        }
    }
}

/// Lifecycle state of an alert.
///
/// Migration 087 introduced this column with a CHECK constraint; the
/// enum mirrors that constraint exactly. Pre-Slice-2 rows are
/// backfilled to `Open` (default) or `Resolved` (when the legacy
/// `acked` column was 1).
///
/// Transitions the API enforces:
///   * `Open`           → `Investigating` | `Resolved` | `FalsePositive` | `Suppressed`
///   * `Investigating`  → `Open` | `Resolved` | `FalsePositive` | `Suppressed`
///   * `Resolved`       → `Open` (re-open from a future occurrence;
///     the dedup invariant frees the slot
///     so a fresh occurrence is a new row)
///   * `FalsePositive`  → `Open`
///   * `Suppressed`     → `Open`  (ops un-mute)
///
/// Side-effects:
///   * setting `Resolved` / `FalsePositive` / `Suppressed` releases the
///     `(tenant_id, dedup_key)` unique-index slot so a recurrence
///     creates a fresh row rather than bumping the resolved one.
///   * the dashboard only renders `Open` and `Investigating` rows by
///     default (the others are accessible via the "include resolved"
///     toggle, replacing the old "show acked" toggle).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    Open,
    Investigating,
    Resolved,
    FalsePositive,
    Suppressed,
}

impl AlertStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertStatus::Open => "open",
            AlertStatus::Investigating => "investigating",
            AlertStatus::Resolved => "resolved",
            AlertStatus::FalsePositive => "false_positive",
            AlertStatus::Suppressed => "suppressed",
        }
    }
    /// `true` iff this status occupies the unique partial index — i.e.
    /// new occurrences with the same `dedup_key` will fold into this
    /// row rather than creating a new one. Centralised here so the
    /// notifier and the migration agree on the invariant.
    pub fn is_open_dedup_slot(&self) -> bool {
        matches!(self, AlertStatus::Open | AlertStatus::Investigating)
    }
    /// Validate a status transition. Used by the PATCH endpoint to
    /// reject nonsensical moves (e.g. `Suppressed` → `Investigating`).
    pub fn can_transition_to(&self, next: AlertStatus) -> bool {
        use AlertStatus::*;
        match (*self, next) {
            (a, b) if a == b => true,
            (Open, Investigating)
            | (Open, Resolved)
            | (Open, FalsePositive)
            | (Open, Suppressed) => true,
            (Investigating, Open)
            | (Investigating, Resolved)
            | (Investigating, FalsePositive)
            | (Investigating, Suppressed) => true,
            (Resolved, Open) => true,
            (FalsePositive, Open) => true,
            (Suppressed, Open) => true,
            _ => false,
        }
    }
}

impl std::fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for AlertStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(AlertStatus::Open),
            "investigating" => Ok(AlertStatus::Investigating),
            "resolved" => Ok(AlertStatus::Resolved),
            "false_positive" => Ok(AlertStatus::FalsePositive),
            "suppressed" => Ok(AlertStatus::Suppressed),
            other => Err(format!("unknown alert status: {other}")),
        }
    }
}

/// One alert row as it appears on the wire (and in
/// `agentum-lifecycle::AlertNotifier::list`).
///
/// `acked` / `acked_by` / `acked_at` are kept on the wire for
/// backwards-compat with pre-Slice-2 dashboard clients. Going
/// forward, prefer `status` (which is the source of truth) and the
/// PATCH endpoint for transitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: Uuid,
    pub ts: DateTime<Utc>,
    pub agent_id: Option<String>,
    pub alert_type: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub detail: serde_json::Value,
    /// Pre-Slice-2 ack flag. Mirrors `status == Resolved`. Kept so old
    /// SDK / dashboard clients keep deserialising. New code reads `status`.
    pub acked: bool,
    pub acked_by: Option<String>,
    pub acked_at: Option<DateTime<Utc>>,
    /// Lifecycle state. Default for fresh alerts is `Open`.
    #[serde(default = "default_open_status")]
    pub status: AlertStatus,
    /// Roll-up identifier — multiple alerts that belong to one incident
    /// (same blast radius, same investigation) carry the same value so
    /// the dashboard can collapse them into a single row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Email of the operator currently working on this alert. `None`
    /// before assignment, set when an operator clicks "Take this".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_to: Option<String>,
    /// The wall-clock time of the very first matching occurrence. For
    /// a row that's never been merged, equals `ts`. For a merged row,
    /// records when the pattern first appeared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<DateTime<Utc>>,
    /// The wall-clock time of the most-recent matching occurrence.
    /// Bumped by the notifier on every dedup hit. Drives the "fired
    /// 5m ago" relative-time render.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<DateTime<Utc>>,
    /// How many times this `(tenant, dedup_key)` has fired while the
    /// row was in an open dedup slot. Starts at 1 on first insert and
    /// increments on every ON CONFLICT DO UPDATE.
    #[serde(default = "default_occurrence_count")]
    pub occurrence_count: i64,
    /// SHA-256-derived stable key over (tenant, alert_type, agent,
    /// resource). The notifier and the audit→alert bridge hash this
    /// once per emit; the unique partial index `u_alerts_open_dedup`
    /// (migration 087) enforces the invariant. Optional on the wire
    /// because pre-Slice-2 rows are backfilled to a `legacy:<uuid>`
    /// sentinel that the bridge won't collide with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
}

fn default_open_status() -> AlertStatus {
    AlertStatus::Open
}

fn default_occurrence_count() -> i64 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_can_transition() {
        use AlertStatus::*;
        assert!(Open.can_transition_to(Investigating));
        assert!(Open.can_transition_to(Resolved));
        assert!(Open.can_transition_to(FalsePositive));
        assert!(Open.can_transition_to(Suppressed));
        assert!(Investigating.can_transition_to(Resolved));
        assert!(Resolved.can_transition_to(Open));
        assert!(FalsePositive.can_transition_to(Open));
        assert!(Suppressed.can_transition_to(Open));
        // No-op transitions are allowed (idempotent PATCH).
        assert!(Resolved.can_transition_to(Resolved));
    }

    #[test]
    fn status_rejects_invalid_transitions() {
        use AlertStatus::*;
        // From a terminal-ish state, only re-opening is allowed.
        assert!(!Resolved.can_transition_to(Investigating));
        assert!(!Resolved.can_transition_to(FalsePositive));
        assert!(!Resolved.can_transition_to(Suppressed));
        assert!(!Suppressed.can_transition_to(Investigating));
        assert!(!FalsePositive.can_transition_to(Suppressed));
    }

    #[test]
    fn status_is_open_dedup_slot() {
        use AlertStatus::*;
        assert!(Open.is_open_dedup_slot());
        assert!(Investigating.is_open_dedup_slot());
        assert!(!Resolved.is_open_dedup_slot());
        assert!(!FalsePositive.is_open_dedup_slot());
        assert!(!Suppressed.is_open_dedup_slot());
    }

    #[test]
    fn alert_serialises_with_lifecycle_fields() {
        let a = Alert {
            alert_id: Uuid::nil(),
            ts: Utc::now(),
            agent_id: None,
            alert_type: "test".into(),
            severity: AlertSeverity::Critical,
            title: "x".into(),
            detail: serde_json::json!({}),
            acked: false,
            acked_by: None,
            acked_at: None,
            status: AlertStatus::Investigating,
            incident_id: Some("inc-1".into()),
            assigned_to: Some("op@x.com".into()),
            first_seen_at: None,
            last_seen_at: None,
            occurrence_count: 7,
            dedup_key: Some("v1:abc".into()),
        };
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["status"], "investigating");
        assert_eq!(v["incident_id"], "inc-1");
        assert_eq!(v["occurrence_count"], 7);
        assert_eq!(v["dedup_key"], "v1:abc");
    }
}
