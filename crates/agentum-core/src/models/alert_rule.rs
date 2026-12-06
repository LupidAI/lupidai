//! User-defined alert-rule DSL model + validation.
//!
//! These are the serde shapes that mirror the `alert_rules` table
//! (migration 103) and the DSL grammar
//! (`metric`, `metric_arg`, `group_by`, `plane`, `schedule_secs`).
//!
//! `validate()` is the single upsert-boundary gate: it enforces the same
//! injection-safe posture as `AuditStore::query` (the `ch_string_safe`
//! reject-`'`-and-`\` rule and the `event_type` whitelist mirrored from
//! `crates/agentum-audit/src/store.rs`), the numeric ranges, the
//! field whitelist, and a 4 KB-capped `regex`-crate compile check.
//!
//! No engine, no registry, no I/O here — pure data + validation.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::AgentumError;

/// Hard cap on enabled rules per tenant. Enforcement of the
/// count is a registry concern; this constant is the single source
/// of truth so the registry and tests agree.
pub const MAX_RULES_PER_TENANT: usize = 50;

/// Maximum byte length of a `regex` operand pattern (RE2 / no
/// catastrophic backtracking, but still bounded to keep compile cost tiny).
pub const MAX_REGEX_PATTERN_BYTES: usize = 4096;

/// Minimum / maximum sliding-window length, seconds (migration 103 CHECK).
const WINDOW_SECS_MIN: i32 = 60;
const WINDOW_SECS_MAX: i32 = 86_400;

/// Minimum / maximum scheduled-plane interval, seconds (migration 103 CHECK).
const SCHEDULE_SECS_MIN: i32 = 30;
const SCHEDULE_SECS_MAX: i32 = 86_400;

/// Whitelisted top-level predicate fields. Any other bare field is
/// rejected; `detail.<path>` is accepted via the prefix below.
const WHITELISTED_FIELDS: &[&str] = &[
    "event_type",
    "severity",
    "agent_id",
    "tenant_id",
    "outcome",
    "tool",
    "resource",
    "user_id",
    "risk_score",
];

/// Prefix that admits structured `detail.<json.path>` predicate fields.
const DETAIL_FIELD_PREFIX: &str = "detail.";

/// Canonical event-type whitelist, mirrored from `agentum-audit`'s
/// `VALID_EVENT_TYPES` in `crates/agentum-audit/src/store.rs`. Kept here
/// (not imported) to avoid a dependency cycle — `agentum-core` is the leaf
/// crate every other crate depends on, so it must not depend on
/// `agentum-audit`. This is the **single source of truth** within the
/// non-audit crates: `agentum-lifecycle::rule_compiler` imports this const
/// rather than keeping its own copy, so the two can never drift.
///
/// R38: the union of cloud-plane (`audit_events`) and endpoint-plane
/// (`endpoint_audit_events`) event types. Per-plane sub-whitelists are
/// applied in [`AlertRule::validate`] against the rule's `data_plane`
/// (cloud-only events are rejected for `Endpoint` rules; endpoint-only
/// events are rejected for `Cloud` rules; `Any` accepts the union).
pub const VALID_EVENT_TYPES: &[&str] = &[
    "agent_registered",
    "session_started",
    "session_ended",
    "auth_failed",
    "policy_allow",
    "policy_deny",
    "capability_exceeded",
    "data_redacted",
    "state_transition",
    "emergency_revocation",
    "credential_rotated",
    "shadow_detected",
    "approval_requested",
    "approval_granted",
    "approval_denied",
    "policy_updated",
    "agent_updated",
    "mcp_tool_call",
    "mcp_tool_deny",
    "tool_call",
    "tool_start",
    "tool_end",
    "tool_error",
    "policy_check",
    "credential_issued",
    "credential_revoked",
    "credential_read",
    "llm_call",
    "llm_end",
    "llm_error",
    "chain_start",
    "chain_end",
    "chain_error",
    "groupchat_message",
    "assistant_run_poll",
    "assistant_run_end",
    "session_start",
    "session_end",
    "prompt_near_duplicate",
    "prompt_injection_detected",
    "llm_tool_call_allowed",
    "llm_tool_call_blocked",
    "llm_tool_call_observed",
    "tool_schema_filtered",
    "device_enrolled",
    // Transition events emitted by the 5-min
    // device-state sweep + the launcher heartbeat handler.
    "device_silent",
    "device_recovered",
    "device_policy_stale",
    "device_version_drift",
    // R16/R17 — endpoint audit chain gap recorded / chain reset by an operator.
    "device_audit_chain_gap",
    "device_audit_chain_reset",
    "llm_request_scanned",
    "llm_prompt_observed",
    "request_start",
    "request_end",
    "request_denied",
    "webhook_receive",
    "mcp_server_registered",
    "mcp_server_updated",
    "mcp_server_deleted",
    "mcp_access_granted",
    "mcp_access_revoked",
    "policy_deleted",
    "policy_inline_loaded",
    "policies_reloaded",
    "policy_proposed",
    "policy_proposal_approved",
    "policy_proposal_rejected",
    "api_key_minted",
    "api_key_revoked",
    "api_key_rotated",
    "jwks_refreshed",
    "bootstrap_completed",
    "tenant_signup",
    "webhook_delivered",
    "webhook_delivery_failed",
    "mcp_token_refresh_failed",
    "mcp_credential_fetch_failed",
    "tenant_audit_keys_rotated",
    "audit_raw_bypass",
    "compliance_profile_activated",
    "classification_rule_created",
    "classification_rule_updated",
    "classification_rule_deleted",
    "retention_tier_transition",
    "data_subject_export",
    "data_subject_erasure_requested",
    "data_subject_erased",
    "breach_investigation_opened",
    "anomaly_auth_spike",
    "anomaly_new_geo",
    "anomaly_off_hours",
    "anomaly_bulk_access",
    "anomaly_privilege_escalation",
    "anomaly_audit_dump",
    "anomaly_policy_change_storm",
    "anomaly_config_tamper",
    "bundle_applied_from_commit",
    "audit_accessed",
    "operational_alert",
    "local_pdp_decision",
    "local_pdp_stale",
    // Whitelist matches the `AuditEventType` enum.
    "tool_call_blocked",
    "approval_key_minted",
    "approval_key_rotated",
    "approval_key_revoked",
    "launcher_enrol_token_minted",
    "launcher_enrol_token_revoked",
    "tenant_quota_exceeded",
    "tenant_override_changed",
    "legal_hold_opened",
    "legal_hold_released",
    "legal_hold_blocked_retention",
    "legal_hold_blocked_erasure",
    "audit_ingest_throttled",
    "replay_attempt",
    "evidence_pack_exported",
    "finops_reviewed",
    "agent_reasoning_step",
    "agent_plan_step",
    "agent_observation",
    "reasoning_capture_recorded",
    "auth_succeeded",
    "session_invalidated",
    "session_hijack_detected",
    "session_hijack_suspect",
    "password_reset",
    "password_changed",
    "mfa_disabled",
    "account_lockout",
    "user_provisioned",
    "user_deprovisioned",
    "data_exported",
    "sensitive_data_accessed",
    "service_started",
    "service_stopped",
    "configuration_drift",
    "tenant_configuration_changed",
    "audit_logging_config_changed",
    "anomaly_rapid_credential_rotation",
    "anomaly_account_enumeration",
    "anomaly_impossible_travel",
    "audit_sequence_gap_detected",
    "prompt",
    "anomaly_local_pdp_stale",
    "push_token_issued",
    "push_principal_added",
    "push_principal_revoked",
    "capability_toggled",
    // R38: endpoint-plane event types (`endpoint_audit_events.kind`). Only
    // valid on rules whose `data_plane` is `Endpoint` or `Any`.
    "prompt_captured",
    "audit_gap",
    // gap-3: alertable endpoint kinds emitted by `event_kind_tag` in
    // `crates/agentum-api/src/routes/endpoint_logs.rs`. Without these a
    // scheduled endpoint rule with e.g. `event_type = 'decision_emitted'`
    // failed to compile ("not a known type"). Registered the same way as
    // `prompt_captured` (also listed in ENDPOINT_ONLY_EVENT_TYPES below).
    "decision_emitted",
    "tool_call_observed",
    "process_exec_blocked",
    "arg_redaction",
    "prompt_dlp_finding",
];

/// R38: event types that exist ONLY in the cloud `audit_events` table.
/// A rule with `data_plane = Endpoint` must not match on these — endpoint
/// pipeline never produces them.
///
/// This list is the explicit cloud-only subset called out in the R38 spec
/// (auth / policy / tenant / api_key + a few cloud-only operational types).
/// Event types not listed here AND not in `ENDPOINT_ONLY_EVENT_TYPES` are
/// considered shared (acceptable on either plane).
const CLOUD_ONLY_EVENT_TYPES: &[&str] = &[
    "agent_registered",
    "policy_allow",
    "policy_deny",
    "auth_failed",
    "policy_updated",
    "api_key_minted",
    "api_key_revoked",
    "api_key_rotated",
    "tenant_signup",
    "tenant_audit_keys_rotated",
];

/// R38: event types that exist ONLY in the endpoint `endpoint_audit_events`
/// table. A rule with `data_plane = Cloud` must not match on these.
const ENDPOINT_ONLY_EVENT_TYPES: &[&str] = &[
    "prompt_captured",
    "audit_gap",
    // gap-3: alertable endpoint kinds (see VALID_EVENT_TYPES above). These
    // exist only in `endpoint_audit_events`; a `Cloud`-plane rule must not
    // match on them.
    "decision_emitted",
    "tool_call_observed",
    "process_exec_blocked",
    "arg_redaction",
    "prompt_dlp_finding",
];

/// `true` iff `s` is safe to inline into a ClickHouse single-quoted string
/// literal. Identical posture to `ch_string_safe()` in
/// `crates/agentum-audit/src/store.rs` — rejects `'` (string breakout) and
/// `\` (breakout when `allow_backslash_escapes=1`).
fn ch_string_safe(s: &str) -> bool {
    !s.contains('\'') && !s.contains('\\')
}

/// Comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    Eq,
    Neq,
    In,
    NotIn,
    Contains,
    Regex,
    /// Numeric `>`. The operand must
    /// parse as a finite `f64`; the field value is compared numerically
    /// (non-numeric event value ⇒ predicate false, never a panic).
    Gt,
    /// Numeric `>=`.
    Gte,
    /// Numeric `<`.
    Lt,
    /// Numeric `<=`.
    Lte,
}

impl MatchOp {
    /// `true` for the numeric comparison operators (`gt`/`gte`/`lt`/`lte`).
    /// These bypass the string-literal / Aho-Corasick fast path and
    /// require a finite-`f64` operand.
    pub fn is_numeric(self) -> bool {
        matches!(
            self,
            MatchOp::Gt | MatchOp::Gte | MatchOp::Lt | MatchOp::Lte
        )
    }
}

/// Recursive boolean predicate tree (`match_predicate` JSONB).
///
/// Externally tagged so the JSON shape is
/// `{"all_of":[...]}` / `{"any_of":[...]}` / `{"not":{...}}` /
/// `{"leaf":{"field":"...","op":"eq","value":...}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchPredicate {
    AllOf(Vec<MatchPredicate>),
    AnyOf(Vec<MatchPredicate>),
    Not(Box<MatchPredicate>),
    Leaf {
        field: String,
        op: MatchOp,
        value: serde_json::Value,
    },
}

impl MatchPredicate {
    /// Evaluate this predicate **synchronously** against a flat JSON object
    /// of fields (the scope-entry `metadata` JSONB shape used by the
    /// identity-model classification rules — R39 part A). This is the
    /// canonical, in-memory realization of the MatchPredicate DSL for the
    /// classification path: no compile step, no ClickHouse plan, no
    /// `event_type`/`dim_*` whitelist — a `Leaf.field` is looked up directly
    /// as a top-level key of `fields`.
    ///
    /// Operator semantics mirror the streaming interpreter
    /// (`agentum_lifecycle::rule_engine::eval_program`): a field is
    /// stringified for `eq`/`neq`/`in`/`not_in`/`contains`/`regex`, parsed
    /// as `f64` for numeric ops, and a missing field or shape mismatch makes
    /// the leaf `false` (never a panic). A malformed `regex` operand makes
    /// the leaf `false` rather than erroring — PUT-time validation rejects
    /// the rule before it is stored, so by the time we evaluate the pattern
    /// has already compiled at least once.
    pub fn eval_against_object(&self, fields: &serde_json::Value) -> bool {
        match self {
            MatchPredicate::AllOf(children) => {
                children.iter().all(|c| c.eval_against_object(fields))
            }
            MatchPredicate::AnyOf(children) => {
                children.iter().any(|c| c.eval_against_object(fields))
            }
            MatchPredicate::Not(inner) => !inner.eval_against_object(fields),
            MatchPredicate::Leaf { field, op, value } => eval_leaf(fields, field, *op, value),
        }
    }
}

/// Stringify a JSON field value the way the streaming interpreter's
/// `field_value` does: strings pass through, scalars stringify, absent /
/// object / array → empty string (so a leaf against a missing field is
/// `false`, never a panic).
fn field_as_string(fields: &serde_json::Value, field: &str) -> String {
    match fields.get(field) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn eval_leaf(
    fields: &serde_json::Value,
    field: &str,
    op: MatchOp,
    value: &serde_json::Value,
) -> bool {
    if op.is_numeric() {
        let operand = match value {
            serde_json::Value::Number(n) => n.as_f64(),
            serde_json::Value::String(s) => s.parse::<f64>().ok(),
            _ => None,
        };
        let Some(operand) = operand.filter(|v| v.is_finite()) else {
            return false;
        };
        return field_as_string(fields, field)
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| match op {
                MatchOp::Gt => v > operand,
                MatchOp::Gte => v >= operand,
                MatchOp::Lt => v < operand,
                MatchOp::Lte => v <= operand,
                _ => false,
            })
            .unwrap_or(false);
    }

    let lhs = field_as_string(fields, field);
    match op {
        MatchOp::Eq => value.as_str().map(|s| s == lhs).unwrap_or(false),
        MatchOp::Neq => value.as_str().map(|s| s != lhs).unwrap_or(false),
        MatchOp::Contains => value.as_str().map(|s| lhs.contains(s)).unwrap_or(false),
        MatchOp::In => value
            .as_array()
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).any(|s| s == lhs))
            .unwrap_or(false),
        MatchOp::NotIn => value
            .as_array()
            .map(|arr| !arr.iter().filter_map(|v| v.as_str()).any(|s| s == lhs))
            .unwrap_or(false),
        MatchOp::Regex => value
            .as_str()
            .and_then(|p| regex::Regex::new(p).ok())
            .map(|re| re.is_match(&lhs))
            .unwrap_or(false),
        // Numeric ops handled above.
        MatchOp::Gt | MatchOp::Gte | MatchOp::Lt | MatchOp::Lte => false,
    }
}

/// Aggregation metric (`metric` column CHECK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    Count,
    DistinctCount,
    AvgRisk,
    DenyRate,
    PRisk,
}

impl FromStr for Metric {
    type Err = AgentumError;

    /// Parse the `metric` column's stored snake_case token (mirrors the
    /// migration-103 `CHECK (metric IN (...))` set) into the typed enum.
    /// Replaces the `serde_json::from_str(&format!("\"{}\"", ..))`
    /// JSON-literal round-trip in the registry / API decode paths.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "count" => Ok(Metric::Count),
            "distinct_count" => Ok(Metric::DistinctCount),
            "avg_risk" => Ok(Metric::AvgRisk),
            "deny_rate" => Ok(Metric::DenyRate),
            "p_risk" => Ok(Metric::PRisk),
            other => Err(AgentumError::Config(format!(
                "unknown alert-rule metric '{other}'"
            ))),
        }
    }
}

/// Evaluation plane (`plane` column CHECK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    Auto,
    Streaming,
    Scheduled,
}

impl FromStr for Plane {
    type Err = AgentumError;

    /// Parse the `plane` column's stored snake_case token (mirrors the
    /// migration-103 `CHECK (plane IN (...))` set) into the typed enum.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Plane::Auto),
            "streaming" => Ok(Plane::Streaming),
            "scheduled" => Ok(Plane::Scheduled),
            other => Err(AgentumError::Config(format!(
                "unknown alert-rule plane '{other}'"
            ))),
        }
    }
}

/// Data plane that the alert rule consumes events from (R38). Orthogonal
/// to [`Plane`] (which describes scheduling cadence).
///
/// - `Cloud` (default, backward-compatible) — rule reads `audit_events`
///   (cloud control-plane events: policy decisions, agent registry, …).
/// - `Endpoint` — rule reads `endpoint_audit_events` (shield/eBPF /
///   shield-proxy events: `prompt_captured`, `tool_*`, `device_*`, …).
/// - `Any` — rule reads a `UNION ALL` of both tables (normalised); use
///   sparingly because the union doubles the per-tick scan cost.
///
/// Per-plane event-type sub-whitelists are enforced in
/// [`AlertRule::validate`]: `Cloud` rejects endpoint-only types; `Endpoint`
/// rejects cloud-only types; `Any` accepts the union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataPlane {
    Cloud,
    Endpoint,
    Any,
}

impl FromStr for DataPlane {
    type Err = AgentumError;

    /// Parse the `data_plane` column's stored lowercase token (mirrors
    /// migration `145_alert_rules_data_plane.sql`'s `DEFAULT 'cloud'`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cloud" => Ok(DataPlane::Cloud),
            "endpoint" => Ok(DataPlane::Endpoint),
            "any" => Ok(DataPlane::Any),
            other => Err(AgentumError::Config(format!(
                "unknown alert-rule data_plane '{other}'"
            ))),
        }
    }
}

impl DataPlane {
    /// The canonical token persisted in `alert_rules.data_plane` (lowercase).
    pub fn as_str(self) -> &'static str {
        match self {
            DataPlane::Cloud => "cloud",
            DataPlane::Endpoint => "endpoint",
            DataPlane::Any => "any",
        }
    }
}

/// What firing the rule produces (fed into the existing
/// `alerts` table + `AlertSink`). Template fields use the allow-listed
/// substitution contract; rendering itself happens elsewhere.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    /// Audit event type emitted when the rule fires.
    pub alert_type: String,
    /// Severity stamped onto the resulting `alerts` row.
    pub severity: String,
    /// Allow-listed template for the alert title.
    pub title_template: String,
    /// Allow-listed template for the dedup key (folds duplicates via the
    /// existing `u_alerts_open_dedup` partial unique index). Valid
    /// placeholders: `{{tenant_id}}`, `{{agent_id}}`, `{{occurrence_count}}`,
    /// `{{tool}}`, `{{rule_id}}`, `{{rule_name}}`, `{{customer_id}}` (F-51 —
    /// the firing's end-customer, for an explicit per-customer grain; the
    /// customer dimension is also folded into the dedup key by default when
    /// the event carries one).
    pub dedup_key_template: String,
    /// When a tenant rule covers a hardcoded system arm, suppress the
    /// system-emitted duplicate.
    #[serde(default)]
    pub suppress_system: bool,
    /// OPEN-45 (S04): named sinks (rows in the `sinks` table, by `name`)
    /// this rule routes alert notifications to when it fires — e.g.
    /// `["secops", "datadog"]`. Empty (the default) means no extra
    /// delivery: the alert still lands in the `alerts` table and the
    /// audit/SIEM-config fan-out is unchanged. `#[serde(default)]` makes
    /// every existing rule (whose stored `action` JSONB has no `sinks`
    /// key) deserialize with `sinks: vec![]` — zero behavior change.
    #[serde(default)]
    pub sinks: Vec<String>,
}

/// A user-defined alert rule — mirrors the `alert_rules` table (migration 103).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRule {
    pub rule_id: String,
    /// Stringified tenant UUID. The Postgres column is `UUID`; the in-memory
    /// key normalizes to `String` to match `AuditEvent.tenant_id` (the same
    /// convention `anomaly.rs` uses).
    pub tenant_id: String,
    pub name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub match_predicate: MatchPredicate,
    pub window_secs: i32,
    pub threshold: i32,
    pub action: Action,
    #[serde(default)]
    pub metric: MetricField,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,
    #[serde(default)]
    pub plane: PlaneField,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_secs: Option<i32>,
    /// Operator's "this `distinct_count` / `p_risk` rule needs an
    /// audit-grade exact answer" flag. When set, a
    /// `plane='auto'` rule is routed to the scheduled plane (exact
    /// `uniqExact` / `quantile`) instead of the streaming sketch
    /// (HLL / DDSketch). Replaces the former `exact:` `metric_arg`
    /// prefix hack — `metric_arg` now carries only the distinct field
    /// / percentile. Mirrors the `alert_rules.exact` column
    /// (migration 104, `BOOLEAN NOT NULL DEFAULT false`).
    #[serde(default)]
    pub exact: bool,
    pub created_by: String,
    /// Server-owned mutation timestamp (RFC3339), echoed on read so the
    /// editor can pass it back as an optimistic-concurrency token.
    /// Never set by clients; absent on construction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Endpoint-plane device target (`alert_rules.device_id`, migration
    /// 138). When `Some`, the rule only fires for audit events whose
    /// device identity matches this id — the evaluator structurally
    /// pre-filters by it before running the predicate program. `None`
    /// (the default) keeps the historical "any device" behaviour, so
    /// tenant/workspace/project rules are unaffected. Read-side only:
    /// not exposed in `WHITELISTED_FIELDS` (the structural filter is
    /// sufficient for current product needs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// R38: data source the rule consumes events from. Defaults to
    /// [`DataPlane::Cloud`] for backward compatibility (existing rules
    /// keep reading `audit_events`). `Endpoint` switches the SQL builders
    /// to `endpoint_audit_events`; `Any` unions both.
    #[serde(default)]
    pub data_plane: DataPlaneField,
    /// Endpoint-plane workspace target (stringified UUID). Carried for
    /// symmetry with `project_id`; the scheduled runner does not yet
    /// structurally filter on it (project scoping is the operative grain),
    /// but it is read so the value round-trips through the registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Endpoint-plane project target (stringified UUID). When `Some` and
    /// non-empty on an `Endpoint`-plane rule, the scheduled-rule query
    /// adds a `project_id = '<uuid>'` filter so a project-scoped rule fires
    /// only on that project's events instead of the whole tenant. `None`
    /// keeps the historical tenant-wide behaviour. Cloud-plane rules ignore
    /// it (`audit_events` carries no endpoint project grain here).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

/// Newtype defaulting wrappers so `serde(default)` matches the SQL
/// `DEFAULT 'count'` / `DEFAULT 'auto'` column defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MetricField(pub Metric);

impl Default for MetricField {
    fn default() -> Self {
        MetricField(Metric::Count)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlaneField(pub Plane);

impl Default for PlaneField {
    fn default() -> Self {
        PlaneField(Plane::Auto)
    }
}

/// R38: `serde(default)` wrapper for [`DataPlane`] so absence of the field
/// in inbound JSON / DB rows decodes as [`DataPlane::Cloud`] (matches the
/// SQL `DEFAULT 'cloud'` in migration `145_alert_rules_data_plane.sql`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DataPlaneField(pub DataPlane);

impl Default for DataPlaneField {
    fn default() -> Self {
        DataPlaneField(DataPlane::Cloud)
    }
}

fn default_enabled() -> bool {
    true
}

impl AlertRule {
    /// Resolve the effective metric.
    pub fn metric(&self) -> Metric {
        self.metric.0
    }

    /// Resolve the effective plane.
    pub fn plane(&self) -> Plane {
        self.plane.0
    }

    /// Resolve the effective data plane (R38). Defaults to
    /// [`DataPlane::Cloud`] for rules that don't specify one (existing
    /// rows in `alert_rules` rely on this default).
    pub fn data_plane(&self) -> DataPlane {
        self.data_plane.0
    }

    /// Upsert-boundary validation gate. Returns
    /// `AgentumError::Config` (HTTP 422 at the API boundary) on any breach so
    /// a malformed rule never reaches the registry or the engine.
    pub fn validate(&self) -> Result<(), AgentumError> {
        if !(WINDOW_SECS_MIN..=WINDOW_SECS_MAX).contains(&self.window_secs) {
            return Err(AgentumError::Config(format!(
                "window_secs {} out of range [{}, {}]",
                self.window_secs, WINDOW_SECS_MIN, WINDOW_SECS_MAX
            )));
        }

        if self.threshold <= 0 {
            return Err(AgentumError::Config(format!(
                "threshold {} must be > 0",
                self.threshold
            )));
        }

        if let Some(schedule_secs) = self.schedule_secs {
            if !(SCHEDULE_SECS_MIN..=SCHEDULE_SECS_MAX).contains(&schedule_secs) {
                return Err(AgentumError::Config(format!(
                    "schedule_secs {} out of range [{}, {}]",
                    schedule_secs, SCHEDULE_SECS_MIN, SCHEDULE_SECS_MAX
                )));
            }
        }

        if let Some(group_by) = &self.group_by {
            if !is_whitelisted_field(group_by) {
                return Err(AgentumError::Config(format!(
                    "group_by field '{group_by}' is not whitelisted"
                )));
            }
        }

        validate_predicate(&self.match_predicate, self.data_plane())
    }
}

/// R38: returns `true` iff `event_type` is allowed on the given data plane.
/// Cloud-only event types (`policy_deny`, `auth_failed`, `api_key_*`, …)
/// are rejected for `Endpoint`; endpoint-only types (`prompt_captured`,
/// `audit_gap`) are rejected for `Cloud`; `Any` accepts the union.
fn event_type_allowed_on_plane(event_type: &str, plane: DataPlane) -> bool {
    if !VALID_EVENT_TYPES.contains(&event_type) {
        return false;
    }
    match plane {
        DataPlane::Cloud => !ENDPOINT_ONLY_EVENT_TYPES.contains(&event_type),
        DataPlane::Endpoint => !CLOUD_ONLY_EVENT_TYPES.contains(&event_type),
        DataPlane::Any => true,
    }
}

/// `true` iff `field` is in the whitelisted set, a `detail.<path>` prefix,
/// or a `dim_<name>` dimension column.
///
/// Static prefix whitelist:
/// any `dim_<name>` whose `<name>` matches `^[a-z_][a-z0-9_]*$` is accepted
/// here. The actual existence of the dimension in the tenant's live agent
/// schema is verified at rule-install time (see
/// `routes/alert_rules.rs::validate_dim_fields`) — a typo like
/// `dim_acccount_id` parses but is rejected with `unknown_dimension` at
/// install. The character set mirrors `validate_name` in
/// `agentum-identity-schema::parse` (`^[a-z][a-z0-9_]{0,31}$`); we
/// additionally tolerate a leading underscore here so an internal alias
/// would still parse — install-time validation is the real gate.
fn is_whitelisted_field(field: &str) -> bool {
    if let Some(rest) = field.strip_prefix(DETAIL_FIELD_PREFIX) {
        // `detail.` alone (empty path) is not a valid field.
        return !rest.is_empty() && ch_string_safe(rest);
    }
    if WHITELISTED_FIELDS.contains(&field) {
        return true;
    }
    is_dim_field(field)
}

/// `true` iff `field` is a syntactically valid `dim_<name>` reference. The
/// `<name>` suffix must be non-empty and contain only ASCII lowercase
/// letters, digits and underscores. Existence-of-dimension validation is
/// install-time (per spec); this is the pure shape check.
pub fn is_dim_field(field: &str) -> bool {
    let Some(suffix) = field.strip_prefix("dim_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Append every field name referenced anywhere in `pred` to `out`. Used by
/// the rule-install handler to walk a predicate and validate `dim_*`
/// references against the tenant's live agent schemas.
pub fn collect_referenced_fields(pred: &MatchPredicate, out: &mut Vec<String>) {
    match pred {
        MatchPredicate::AllOf(children) | MatchPredicate::AnyOf(children) => {
            for child in children {
                collect_referenced_fields(child, out);
            }
        }
        MatchPredicate::Not(inner) => collect_referenced_fields(inner, out),
        MatchPredicate::Leaf { field, .. } => out.push(field.clone()),
    }
}

/// Recursively validate a predicate subtree: every field whitelisted, every
/// string value injection-safe, every `event_type` value a known type, every
/// `regex` operand compiling under the `regex` crate within the size cap.
///
/// R38: also enforces the per-`data_plane` event-type sub-whitelist (cloud
/// rules reject endpoint-only types, endpoint rules reject cloud-only types).
fn validate_predicate(pred: &MatchPredicate, plane: DataPlane) -> Result<(), AgentumError> {
    match pred {
        MatchPredicate::AllOf(children) => {
            // An empty combinator is a
            // dead/meaningless rule (`all_of []` ≡ always-true,
            // `any_of []` ≡ never; either is almost certainly an
            // authoring mistake — reject conservatively).
            if children.is_empty() {
                return Err(AgentumError::Config(
                    "predicate `all_of` must contain at least one leaf".to_string(),
                ));
            }
            for child in children {
                validate_predicate(child, plane)?;
            }
            // Two leaves on the SAME field
            // each pinned to a DIFFERENT `eq` literal under the same
            // `all_of` can never both hold — the rule is provably dead.
            reject_conflicting_eq(children)?;
            Ok(())
        }
        MatchPredicate::AnyOf(children) => {
            if children.is_empty() {
                return Err(AgentumError::Config(
                    "predicate `any_of` must contain at least one leaf".to_string(),
                ));
            }
            for child in children {
                validate_predicate(child, plane)?;
            }
            Ok(())
        }
        MatchPredicate::Not(inner) => validate_predicate(inner, plane),
        MatchPredicate::Leaf { field, op, value } => validate_leaf(field, *op, value, plane),
    }
}

/// Within a single `all_of`, if two **direct**
/// leaf children constrain the same field with `eq` to two different scalar
/// string values, the conjunction is unsatisfiable (a field has exactly one
/// value at a time). Flag only this provably-dead case — `event_type in
/// [A,B]`, `field eq X AND field neq Y`, and nested combinators are left
/// alone (conservative; never over-reject a valid rule).
fn reject_conflicting_eq(children: &[MatchPredicate]) -> Result<(), AgentumError> {
    use std::collections::HashMap;
    let mut seen: HashMap<&str, &str> = HashMap::new();
    for child in children {
        if let MatchPredicate::Leaf {
            field,
            op: MatchOp::Eq,
            value,
        } = child
        {
            if let Some(v) = value.as_str() {
                if let Some(prev) = seen.insert(field.as_str(), v) {
                    if prev != v {
                        return Err(AgentumError::Config(format!(
                            "predicate `all_of` is unsatisfiable: field '{field}' \
                             cannot equal both '{prev}' and '{v}'"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_leaf(
    field: &str,
    op: MatchOp,
    value: &serde_json::Value,
    plane: DataPlane,
) -> Result<(), AgentumError> {
    if !is_whitelisted_field(field) {
        return Err(AgentumError::Config(format!(
            "predicate field '{field}' is not whitelisted"
        )));
    }

    // R38: cloud-only top-level fields (`tool`, `risk_score`, `user_id`)
    // do not exist in `endpoint_audit_events`. Reject them at the upsert
    // boundary for `Endpoint` rules so a dead predicate never reaches SQL.
    // `Any` is permitted to use them — the union SELECT projects NULL for
    // the endpoint side, which makes those leaves false (never a panic).
    if matches!(plane, DataPlane::Endpoint) && matches!(field, "tool" | "risk_score" | "user_id") {
        return Err(AgentumError::Config(format!(
            "predicate field '{field}' is not available on endpoint-plane rules"
        )));
    }

    // Numeric comparison operators (`gt`/`gte`/`lt`/`lte`): the
    // operand must be a finite `f64` (as a JSON number OR a numeric
    // string — the DSL stores operands as JSON, and the frontend may
    // send the value either way). Non-numeric ⇒ reject at the upsert
    // boundary so a dead/uncomputable comparison never reaches SQL or
    // the streaming program.
    if op.is_numeric() {
        let n = match value {
            serde_json::Value::Number(num) => num.as_f64(),
            serde_json::Value::String(s) => {
                if s.is_empty() {
                    return Err(AgentumError::Config(format!(
                        "predicate value for op {op:?} on field '{field}' must not be empty"
                    )));
                }
                s.parse::<f64>().ok()
            }
            _ => None,
        };
        match n {
            Some(v) if v.is_finite() => return Ok(()),
            _ => {
                return Err(AgentumError::Config(format!(
                    "predicate value for numeric op {op:?} on field '{field}' \
                     must parse as a finite number, got {value}"
                )))
            }
        }
    }

    // An empty `value` is a dead predicate.
    // A scalar op (`eq`/`neq`/`contains`/`regex`) with `""` matches
    // nothing meaningful; `in`/`not_in` with `[]` is `0`/`1` (the
    // ClickHouse plane already special-cases the empty list, but an
    // empty-list operand is always an authoring mistake — reject early).
    match op {
        MatchOp::Eq | MatchOp::Neq | MatchOp::Contains | MatchOp::Regex => {
            if value.as_str() == Some("") {
                return Err(AgentumError::Config(format!(
                    "predicate value for op {op:?} on field '{field}' must not be empty"
                )));
            }
        }
        MatchOp::In | MatchOp::NotIn => {
            if value.as_array().map(|a| a.is_empty()).unwrap_or(false) {
                return Err(AgentumError::Config(format!(
                    "predicate value list for op {op:?} on field '{field}' must not be empty"
                )));
            }
        }
        // Numeric ops returned above.
        MatchOp::Gt | MatchOp::Gte | MatchOp::Lt | MatchOp::Lte => {}
    }

    // Every string operand (scalar or inside an array) must be
    // injection-safe; `event_type` values additionally must be a known type;
    // `regex` operands must compile within the size cap.
    for s in collect_strings(value) {
        if !ch_string_safe(s) {
            return Err(AgentumError::Config(format!(
                "predicate value '{s}' contains a forbidden character (' or \\)"
            )));
        }
        if field == "event_type" && !event_type_allowed_on_plane(s, plane) {
            // R38: distinguish "unknown" from "wrong plane" so the
            // operator's error message is actionable.
            return if VALID_EVENT_TYPES.contains(&s) {
                Err(AgentumError::Config(format!(
                    "predicate value '{s}' is not valid on data_plane='{}'",
                    plane.as_str()
                )))
            } else {
                Err(AgentumError::Config(format!(
                    "predicate value '{s}' is not a known event_type"
                )))
            };
        }
        if op == MatchOp::Regex {
            if s.len() > MAX_REGEX_PATTERN_BYTES {
                return Err(AgentumError::Config(format!(
                    "regex pattern of {} bytes exceeds the {} byte cap",
                    s.len(),
                    MAX_REGEX_PATTERN_BYTES
                )));
            }
            regex::Regex::new(s).map_err(|e| {
                AgentumError::Config(format!("regex pattern '{s}' failed to compile: {e}"))
            })?;
        }
    }

    Ok(())
}

/// Flatten a JSON value into the borrowed string scalars it carries (scalar
/// string, or every string element of a one-level array — `in`/`not_in`).
fn collect_strings(value: &serde_json::Value) -> Vec<&str> {
    match value {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_str()).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_rule(predicate: MatchPredicate) -> AlertRule {
        AlertRule {
            rule_id: "r1".into(),
            tenant_id: "t1".into(),
            name: "rule one".into(),
            enabled: true,
            match_predicate: predicate,
            window_secs: 300,
            threshold: 5,
            action: Action {
                alert_type: "operational_alert".into(),
                severity: "HIGH".into(),
                title_template: "{{tool}} hot".into(),
                dedup_key_template: "{{tenant_id}}:{{tool}}".into(),
                suppress_system: false,
                sinks: vec![],
            },
            metric: MetricField::default(),
            metric_arg: None,
            group_by: None,
            plane: PlaneField::default(),
            schedule_secs: None,
            exact: false,
            created_by: "operator@example.com".into(),
            updated_at: None,
            device_id: None,
            data_plane: DataPlaneField::default(),
            workspace_id: None,
            project_id: None,
        }
    }

    fn leaf(field: &str, op: MatchOp, value: serde_json::Value) -> MatchPredicate {
        MatchPredicate::Leaf {
            field: field.into(),
            op,
            value,
        }
    }

    #[test]
    fn accepts_well_formed_rule() {
        let rule = base_rule(MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            leaf("tool", MatchOp::In, json!(["bash", "python_exec"])),
            leaf("resource", MatchOp::Regex, json!("^/etc/.*")),
        ]));
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn accepts_detail_path_field() {
        let rule = base_rule(leaf("detail.http.method", MatchOp::Eq, json!("POST")));
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn rejects_bad_regex() {
        let rule = base_rule(leaf("resource", MatchOp::Regex, json!("(unclosed")));
        let err = rule.validate().unwrap_err();
        assert!(matches!(err, AgentumError::Config(_)), "got {err:?}");
    }

    #[test]
    fn rejects_oversized_regex() {
        let huge = "a".repeat(MAX_REGEX_PATTERN_BYTES + 1);
        let rule = base_rule(leaf("resource", MatchOp::Regex, json!(huge)));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_out_of_range_window() {
        let mut rule = base_rule(leaf("tool", MatchOp::Eq, json!("bash")));
        rule.window_secs = 30;
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
        rule.window_secs = 90_000;
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_out_of_range_schedule_secs() {
        let mut rule = base_rule(leaf("tool", MatchOp::Eq, json!("bash")));
        rule.schedule_secs = Some(10);
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
        rule.schedule_secs = Some(100_000);
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
        rule.schedule_secs = Some(3600);
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn rejects_non_positive_threshold() {
        let mut rule = base_rule(leaf("tool", MatchOp::Eq, json!("bash")));
        rule.threshold = 0;
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_unknown_field() {
        let rule = base_rule(leaf("not_a_field", MatchOp::Eq, json!("x")));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_unknown_event_type() {
        let rule = base_rule(leaf("event_type", MatchOp::Eq, json!("totally_made_up")));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_value_with_single_quote() {
        let rule = base_rule(leaf("tool", MatchOp::Eq, json!("ba'sh")));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_value_with_backslash_in_array() {
        let rule = base_rule(leaf("tool", MatchOp::In, json!(["ok", "ba\\d"])));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn rejects_unknown_group_by() {
        let mut rule = base_rule(leaf("tool", MatchOp::Eq, json!("bash")));
        rule.group_by = Some("bogus".into());
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
        rule.group_by = Some("agent_id".into());
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn metric_and_plane_from_str_round_trip_stored_tokens() {
        assert_eq!("count".parse::<Metric>().unwrap(), Metric::Count);
        assert_eq!(
            "distinct_count".parse::<Metric>().unwrap(),
            Metric::DistinctCount
        );
        assert_eq!("p_risk".parse::<Metric>().unwrap(), Metric::PRisk);
        assert!(matches!(
            "bogus".parse::<Metric>(),
            Err(AgentumError::Config(_))
        ));

        assert_eq!("auto".parse::<Plane>().unwrap(), Plane::Auto);
        assert_eq!("scheduled".parse::<Plane>().unwrap(), Plane::Scheduled);
        assert!(matches!(
            "nope".parse::<Plane>(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn accepts_numeric_ops_on_risk_and_detail() {
        for op in [MatchOp::Gt, MatchOp::Gte, MatchOp::Lt, MatchOp::Lte] {
            // Numeric JSON operand.
            assert!(base_rule(leaf("risk_score", op, json!(0.8)))
                .validate()
                .is_ok());
            // Numeric string operand (the frontend may send a string).
            assert!(base_rule(leaf("risk_score", op, json!("0.8")))
                .validate()
                .is_ok());
            // detail.<numeric path>
            assert!(base_rule(leaf("detail.total_tokens", op, json!(1000)))
                .validate()
                .is_ok());
        }
    }

    #[test]
    fn rejects_non_numeric_operand_for_numeric_op() {
        for op in [MatchOp::Gt, MatchOp::Gte, MatchOp::Lt, MatchOp::Lte] {
            assert!(matches!(
                base_rule(leaf("risk_score", op, json!("not-a-number"))).validate(),
                Err(AgentumError::Config(_))
            ));
            assert!(matches!(
                base_rule(leaf("risk_score", op, json!(["1"]))).validate(),
                Err(AgentumError::Config(_))
            ));
            assert!(matches!(
                base_rule(leaf("risk_score", op, serde_json::Value::Null)).validate(),
                Err(AgentumError::Config(_))
            ));
        }
    }

    #[test]
    fn match_op_numeric_serde_tokens() {
        assert_eq!(serde_json::to_string(&MatchOp::Gt).unwrap(), "\"gt\"");
        assert_eq!(serde_json::to_string(&MatchOp::Gte).unwrap(), "\"gte\"");
        assert_eq!(serde_json::to_string(&MatchOp::Lt).unwrap(), "\"lt\"");
        assert_eq!(serde_json::to_string(&MatchOp::Lte).unwrap(), "\"lte\"");
        assert_eq!(
            serde_json::from_str::<MatchOp>("\"gte\"").unwrap(),
            MatchOp::Gte
        );
    }

    #[test]
    fn rejects_contradictory_eq_in_all_of() {
        let rule = base_rule(MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            leaf("event_type", MatchOp::Eq, json!("llm_call")),
        ]));
        assert!(matches!(rule.validate(), Err(AgentumError::Config(_))));
    }

    #[test]
    fn allows_non_contradictory_compound_rules() {
        // event_type in [A,B] is fine.
        assert!(base_rule(MatchPredicate::AllOf(vec![leaf(
            "event_type",
            MatchOp::In,
            json!(["tool_call", "llm_call"])
        )]))
        .validate()
        .is_ok());
        // field eq X AND field neq Y is fine.
        assert!(base_rule(MatchPredicate::AllOf(vec![
            leaf("tool", MatchOp::Eq, json!("bash")),
            leaf("tool", MatchOp::Neq, json!("curl")),
        ]))
        .validate()
        .is_ok());
        // same eq value twice is fine (redundant, not contradictory).
        assert!(base_rule(MatchPredicate::AllOf(vec![
            leaf("tool", MatchOp::Eq, json!("bash")),
            leaf("tool", MatchOp::Eq, json!("bash")),
        ]))
        .validate()
        .is_ok());
    }

    #[test]
    fn rejects_empty_combinators() {
        assert!(matches!(
            base_rule(MatchPredicate::AllOf(vec![])).validate(),
            Err(AgentumError::Config(_))
        ));
        assert!(matches!(
            base_rule(MatchPredicate::AnyOf(vec![])).validate(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn rejects_empty_value_leaves() {
        for op in [MatchOp::Eq, MatchOp::Neq, MatchOp::Contains, MatchOp::Regex] {
            assert!(
                matches!(
                    base_rule(leaf("tool", op, json!(""))).validate(),
                    Err(AgentumError::Config(_))
                ),
                "op {op:?} with empty string must be rejected"
            );
        }
        assert!(matches!(
            base_rule(leaf("tool", MatchOp::In, json!([]))).validate(),
            Err(AgentumError::Config(_))
        ));
        assert!(matches!(
            base_rule(leaf("tool", MatchOp::NotIn, json!([]))).validate(),
            Err(AgentumError::Config(_))
        ));
    }

    // `dim_<name>` is accepted at the
    // predicate-validator boundary. Existence-against-the-live-schema is
    // a separate install-time check; here we only assert the static
    // prefix whitelist's shape rules.
    #[test]
    fn accepts_dim_field_with_canonical_shape() {
        assert!(is_whitelisted_field("dim_account_id"));
        assert!(is_whitelisted_field("dim_bot"));
        assert!(is_whitelisted_field("dim_x9"));
        // Leaf containing a dim_* field validates end-to-end.
        let rule = base_rule(leaf("dim_account_id", MatchOp::Eq, json!("acme")));
        assert!(rule.validate().is_ok());
    }

    #[test]
    fn rejects_dim_with_empty_suffix() {
        assert!(!is_whitelisted_field("dim_"));
        assert!(matches!(
            base_rule(leaf("dim_", MatchOp::Eq, json!("x"))).validate(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn rejects_dim_with_uppercase_prefix() {
        // strip_prefix is case-sensitive; `Dim_` does not match `dim_`.
        assert!(!is_whitelisted_field("Dim_account"));
        assert!(matches!(
            base_rule(leaf("Dim_account", MatchOp::Eq, json!("x"))).validate(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn rejects_dim_with_hyphen_in_suffix() {
        assert!(!is_whitelisted_field("dim_account-id"));
        assert!(matches!(
            base_rule(leaf("dim_account-id", MatchOp::Eq, json!("x"))).validate(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn rejects_dim_with_uppercase_in_suffix() {
        assert!(!is_whitelisted_field("dim_accountId"));
    }

    #[test]
    fn collect_referenced_fields_walks_tree() {
        let pred = MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            MatchPredicate::AnyOf(vec![
                leaf("dim_account_id", MatchOp::Eq, json!("acme")),
                MatchPredicate::Not(Box::new(leaf("tool", MatchOp::Eq, json!("bash")))),
            ]),
        ]);
        let mut fields = Vec::new();
        collect_referenced_fields(&pred, &mut fields);
        assert_eq!(
            fields,
            vec![
                "event_type".to_string(),
                "dim_account_id".to_string(),
                "tool".to_string(),
            ]
        );
    }

    #[test]
    fn eval_against_object_eq_and_numeric() {
        let meta = json!({ "customer_tier": "free", "event_count": 4200 });
        // eq match / miss
        assert!(leaf("customer_tier", MatchOp::Eq, json!("free")).eval_against_object(&meta));
        assert!(!leaf("customer_tier", MatchOp::Eq, json!("enterprise")).eval_against_object(&meta));
        // numeric (number-valued field)
        assert!(leaf("event_count", MatchOp::Gte, json!(3800)).eval_against_object(&meta));
        assert!(!leaf("event_count", MatchOp::Lt, json!(3800)).eval_against_object(&meta));
    }

    #[test]
    fn eval_against_object_missing_field_is_false() {
        let meta = json!({});
        assert!(!leaf("customer_tier", MatchOp::Eq, json!("free")).eval_against_object(&meta));
        // neq on a missing field: lhs is "" which != "free" → true
        assert!(leaf("customer_tier", MatchOp::Neq, json!("free")).eval_against_object(&meta));
        // numeric op on a missing field is false (non-numeric "")
        assert!(!leaf("event_count", MatchOp::Gt, json!(1)).eval_against_object(&meta));
    }

    #[test]
    fn eval_against_object_in_contains_regex_and_combinators() {
        let meta = json!({ "tier": "scale", "label": "acme-prod" });
        assert!(
            leaf("tier", MatchOp::In, json!(["scale", "enterprise"])).eval_against_object(&meta)
        );
        assert!(leaf("tier", MatchOp::NotIn, json!(["free"])).eval_against_object(&meta));
        assert!(leaf("label", MatchOp::Contains, json!("prod")).eval_against_object(&meta));
        assert!(leaf("label", MatchOp::Regex, json!("^acme-")).eval_against_object(&meta));
        // all_of / any_of / not
        let pred = MatchPredicate::AllOf(vec![
            leaf("tier", MatchOp::Eq, json!("scale")),
            MatchPredicate::Not(Box::new(leaf("label", MatchOp::Eq, json!("blocked")))),
        ]);
        assert!(pred.eval_against_object(&meta));
        let pred2 = MatchPredicate::AnyOf(vec![
            leaf("tier", MatchOp::Eq, json!("free")),
            leaf("label", MatchOp::Contains, json!("acme")),
        ]);
        assert!(pred2.eval_against_object(&meta));
    }

    #[test]
    fn predicate_round_trips_through_json() {
        let pred = MatchPredicate::AnyOf(vec![
            MatchPredicate::Not(Box::new(leaf("outcome", MatchOp::Eq, json!("allow")))),
            leaf("severity", MatchOp::In, json!(["HIGH", "CRITICAL"])),
        ]);
        let s = serde_json::to_string(&pred).expect("serialize");
        let back: MatchPredicate = serde_json::from_str(&s).expect("deserialize");
        assert_eq!(pred, back);
    }

    // ---------- R38 ----------

    #[test]
    fn data_plane_from_str_round_trip() {
        assert_eq!("cloud".parse::<DataPlane>().unwrap(), DataPlane::Cloud);
        assert_eq!(
            "endpoint".parse::<DataPlane>().unwrap(),
            DataPlane::Endpoint
        );
        assert_eq!("any".parse::<DataPlane>().unwrap(), DataPlane::Any);
        assert!(matches!(
            "bogus".parse::<DataPlane>(),
            Err(AgentumError::Config(_))
        ));
    }

    #[test]
    fn data_plane_serde_tokens_are_lowercase() {
        assert_eq!(
            serde_json::to_string(&DataPlane::Cloud).unwrap(),
            "\"cloud\""
        );
        assert_eq!(
            serde_json::to_string(&DataPlane::Endpoint).unwrap(),
            "\"endpoint\""
        );
        assert_eq!(serde_json::to_string(&DataPlane::Any).unwrap(), "\"any\"");
    }

    #[test]
    fn data_plane_field_default_is_cloud() {
        assert_eq!(DataPlaneField::default().0, DataPlane::Cloud);
    }

    #[test]
    fn data_plane_absent_in_json_decodes_as_cloud() {
        // An old rule row without `data_plane` must round-trip as Cloud.
        let rule_json = serde_json::json!({
            "rule_id": "r1",
            "tenant_id": "t1",
            "name": "rule",
            "match_predicate": {"leaf": {"field": "tool", "op": "eq", "value": "bash"}},
            "window_secs": 300,
            "threshold": 5,
            "action": {
                "alert_type": "operational_alert",
                "severity": "HIGH",
                "title_template": "x",
                "dedup_key_template": "y"
            },
            "created_by": "x"
        });
        let rule: AlertRule = serde_json::from_value(rule_json).expect("decode");
        assert_eq!(rule.data_plane(), DataPlane::Cloud);
    }

    #[test]
    fn cloud_rule_rejects_endpoint_only_event_type() {
        let mut rule = base_rule(leaf("event_type", MatchOp::Eq, json!("prompt_captured")));
        rule.data_plane = DataPlaneField(DataPlane::Cloud);
        let err = rule.validate().unwrap_err();
        let msg = format!("{err}");
        assert!(matches!(err, AgentumError::Config(_)), "got {msg}");
        assert!(
            msg.contains("data_plane='cloud'"),
            "expected plane-mismatch wording, got {msg}"
        );
    }

    #[test]
    fn endpoint_rule_rejects_cloud_only_event_type() {
        for et in CLOUD_ONLY_EVENT_TYPES {
            let mut rule = base_rule(leaf("event_type", MatchOp::Eq, json!(*et)));
            rule.data_plane = DataPlaneField(DataPlane::Endpoint);
            let err = rule.validate().unwrap_err();
            assert!(matches!(err, AgentumError::Config(_)), "{et}: got {err:?}");
            assert!(
                format!("{err}").contains("data_plane='endpoint'"),
                "{et}: expected plane-mismatch wording, got {err:?}"
            );
        }
    }

    #[test]
    fn endpoint_rule_accepts_endpoint_event_types() {
        for et in ["prompt_captured", "audit_gap", "tool_start", "tool_end"] {
            let mut rule = base_rule(leaf("event_type", MatchOp::Eq, json!(et)));
            rule.data_plane = DataPlaneField(DataPlane::Endpoint);
            assert!(
                rule.validate().is_ok(),
                "endpoint rule on '{et}' should validate"
            );
        }
    }

    #[test]
    fn any_rule_accepts_either_plane_event_types() {
        for et in ["prompt_captured", "policy_deny", "tool_call"] {
            let mut rule = base_rule(leaf("event_type", MatchOp::Eq, json!(et)));
            rule.data_plane = DataPlaneField(DataPlane::Any);
            assert!(
                rule.validate().is_ok(),
                "any-plane rule on '{et}' should validate"
            );
        }
    }

    #[test]
    fn endpoint_rule_rejects_cloud_only_predicate_fields() {
        for field in ["tool", "risk_score", "user_id"] {
            let mut rule = base_rule(leaf(field, MatchOp::Eq, json!("bash")));
            rule.data_plane = DataPlaneField(DataPlane::Endpoint);
            let err = rule.validate().unwrap_err();
            assert!(
                matches!(err, AgentumError::Config(_)),
                "field '{field}' should be rejected on endpoint, got {err:?}"
            );
        }
    }

    #[test]
    fn cloud_rule_still_accepts_cloud_only_predicate_fields() {
        // Sanity: the per-plane field gate must not regress the cloud path.
        for field in ["tool", "risk_score", "user_id"] {
            let value = if field == "risk_score" {
                json!(0.5)
            } else {
                json!("x")
            };
            let op = if field == "risk_score" {
                MatchOp::Gt
            } else {
                MatchOp::Eq
            };
            let rule = base_rule(leaf(field, op, value));
            assert!(
                rule.validate().is_ok(),
                "cloud rule on '{field}' should validate"
            );
        }
    }

    #[test]
    fn endpoint_only_event_types_listed_are_in_valid_event_types() {
        // Guard the source-of-truth invariant: every endpoint-only type
        // must also be in the union VALID_EVENT_TYPES (the validator's
        // first gate).
        for et in ENDPOINT_ONLY_EVENT_TYPES {
            assert!(
                VALID_EVENT_TYPES.contains(et),
                "'{et}' missing from VALID_EVENT_TYPES"
            );
        }
        for et in CLOUD_ONLY_EVENT_TYPES {
            assert!(
                VALID_EVENT_TYPES.contains(et),
                "'{et}' missing from VALID_EVENT_TYPES"
            );
        }
    }
}
