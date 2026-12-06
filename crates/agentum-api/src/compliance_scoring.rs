//! AI Agent Governance Compliance Scoring Engine.
//!
//! Computes a real-time governance posture score (0–100) for a tenant by
//! querying existing audit events, agent metadata, and policy state.
//! All queries are read-only — zero impact on the enforcement hot path.
//!
//! Categories:
//! - Audit Trail (20 pts): agents produce audit events
//! - Policy Enforcement (20 pts): Cedar policies active on decisions
//! - Revocation Capability (15 pts): kill-switch wired, suspend tested
//! - Human Oversight (15 pts): HITL configured for high-risk agents
//! - Error Handling (10 pts): deny events handled gracefully
//! - Data Classification (10 pts): agents declare data classes
//! - Tool Declaration (10 pts): agents declare their tools

use std::str::FromStr;
use std::sync::Arc;

use agentum_audit::{AuditStore, GovernanceCountFilter};
use agentum_compliance::{profile_spec, ComplianceProfile};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{AnyPool, Row};

/// Overall governance score response.
#[derive(Debug, Serialize, Deserialize)]
pub struct GovernanceScore {
    /// Composite score 0–100.
    pub score: u8,
    /// Letter grade: A (90+), B (80+), C (70+), D (60+), F (<60).
    pub grade: String,
    /// Per-category breakdown.
    pub categories: Vec<CategoryScore>,
    /// Which regulatory frameworks this score maps to.
    pub frameworks_mapped: Vec<String>,
    /// When this score was computed.
    pub computed_at: String,
    /// Lookback window in days.
    pub window_days: i64,
    /// Total active agents in tenant.
    pub total_active_agents: i64,
}

/// Score for a single governance category.
#[derive(Debug, Serialize, Deserialize)]
pub struct CategoryScore {
    pub id: String,
    pub label: String,
    pub score: f64,
    pub max_score: f64,
    pub status: String,
    pub coverage_pct: f64,
    pub details: CategoryDetails,
    pub recommendations: Vec<String>,
    /// Canonical control IDs that this category satisfies.
    ///
    /// Populated by reverse-mapping the active profile's ControlSpec
    /// registry: each ControlSpec declares which `satisfied_by`
    /// categories cover it, and we invert that here so the dashboard
    /// can answer "this Audit Trail 18/20 score satisfies which of my
    /// HIPAA / FedRAMP / PCI-DSS controls?"
    ///
    /// Empty when the category contributes evidence to no listed
    /// control under the current active profile (e.g. error_handling
    /// under Minimal). Filtering happens by-profile so a Minimal
    /// tenant doesn't see FedRAMP controls.
    pub satisfied_control_ids: Vec<String>,
}

/// Category-specific detail payload.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CategoryDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agents_covered: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_relevant: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_events: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hitl_requests: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<serde_json::Value>,
}

/// Per-agent governance gap record.
#[derive(Debug, Serialize, Deserialize)]
pub struct AgentGap {
    pub agent_id: String,
    pub agent_name: String,
    pub status: String,
    pub audit_trail: bool,
    pub policy_enforced: bool,
    pub revocation_ready: bool,
    pub hitl_configured: bool,
    pub data_classified: bool,
    pub tools_declared: bool,
    pub overall_score: u8,
    pub recommendations: Vec<String>,
}

/// Framework control mapping.
#[derive(Debug, Serialize, Deserialize)]
pub struct FrameworkMapping {
    pub framework_id: String,
    pub framework_name: String,
    pub controls: Vec<ControlMapping>,
    pub compliance_pct: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlMapping {
    pub control_id: String,
    pub control_name: String,
    pub status: String,
    pub mapped_categories: Vec<String>,
    pub evidence: Vec<String>,
    /// How directly the platform can validate this control.
    /// - "direct": Platform directly measures and enforces this control.
    /// - "indirect": Platform provides supporting evidence but cannot fully validate.
    /// - "not_assessable": Control requires capabilities outside the platform's scope.
    pub validation_level: String,
    /// What the platform actually measures for this control (plain English).
    pub platform_evidence: String,
}

fn grade_from_score(score: u8) -> String {
    // `score` is the composite 0–100. Defensive: when float-rounding
    // pushes the total slightly above 100 we still want "A", not "F"
    // from a default-arm fallthrough.
    if score >= 90 {
        "A".to_string()
    } else if score >= 80 {
        "B".to_string()
    } else if score >= 70 {
        "C".to_string()
    } else if score >= 60 {
        "D".to_string()
    } else {
        "F".to_string()
    }
}

fn status_from_coverage(pct: f64) -> String {
    if pct >= 80.0 {
        "pass".to_string()
    } else if pct >= 50.0 {
        "warning".to_string()
    } else {
        "fail".to_string()
    }
}

/// Compute the full governance score for a tenant.
pub async fn compute_governance_score(
    pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    tenant_id: &str,
    window_days: i64,
) -> Result<GovernanceScore, sqlx::Error> {
    let now = Utc::now();
    let window_start = now - Duration::days(window_days);
    // String forms still used by the Postgres queries below (agents,
    // approval_requests) that legitimately live in Postgres. Audit
    // queries now use `window_start` directly through the trait method.
    let start_str = window_start.to_rfc3339();
    // Production audit events live in ClickHouse, not Postgres. Convert
    // any `sqlx::Error` from the audit-trait path to a
    // `sqlx::Error::Configuration` so the function signature doesn't
    // change. Callers see the same Result shape.
    let audit_err =
        |e: agentum_core::AgentumError| sqlx::Error::Configuration(format!("audit: {e}").into());

    // Total active agents for this tenant
    let total_active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND status = 'active'",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: active_agents query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "active_agents",
        )
        .increment(1);
        0
    });

    // If no agents, return zero score gracefully
    if total_active == 0 {
        return Ok(GovernanceScore {
            score: 0,
            grade: "F".to_string(),
            categories: empty_categories(),
            frameworks_mapped: all_framework_ids(),
            computed_at: now.to_rfc3339(),
            window_days,
            total_active_agents: 0,
        });
    }

    // ── Category 1: Audit Trail (20 pts) ─────────────────────────────────────
    // Previously this counted DISTINCT agent_id from all
    // audit_events for the tenant, which included test-fixture agent
    // IDs (snapshot-anchor-agent, verify-clean-*, ghost IDs from
    // deleted agents). Divided by `total_active` (the count of
    // currently-registered agents) → coverage routinely exceeded
    // 100% and the 20-point category overflowed to scores like 273.
    // Top-level `score.min(100)` clamped the WRONG number, producing
    // a false 100/100 dashboard.
    //
    // Correct semantic: "of MY registered active agents, how many
    // have produced at least one audit event in the window?" Fetch
    // the active agent_id list from Postgres and pass it as a
    // restrict-list to ClickHouse so the count is bounded by reality.
    let active_agent_ids_rows =
        sqlx::query("SELECT agent_id FROM agents WHERE tenant_id = $1 AND status = 'active'")
            .bind(tenant_id)
            .fetch_all(pool)
            .await?;
    let active_agent_ids: Vec<String> = active_agent_ids_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("agent_id").ok())
        .collect();
    let active_agent_id_refs: Vec<&str> = active_agent_ids.iter().map(|s| s.as_str()).collect();

    // audit_events lives in ClickHouse. The restrict_to_agent_ids
    // filter ensures we count only
    // distinct registered active agents that have ≥1 event.
    let agents_with_audit: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &[],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: true,
            restrict_to_agent_ids: &active_agent_id_refs,
        })
        .await
        .map_err(audit_err)? as i64;

    let total_audit_events: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &[],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &[],
        })
        .await
        .map_err(audit_err)? as i64;
    let audit_coverage = if total_active > 0 {
        // Defense in depth: even with the restrict filter above, clamp
        // at 100% so any future regression doesn't reintroduce overflow.
        ((agents_with_audit as f64 / total_active as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    // Score capped at max_score (20). The restrict_to_agent_ids filter
    // above prevents overflow at the SOURCE, but the .min(20.0) is a
    // belt-and-suspenders guard: if any future refactor stops applying
    // the restrict filter, the overall score can't silently inflate
    // past 100 and get masked by the top-level clamp.
    let audit_score = ((audit_coverage / 100.0) * 20.0).min(20.0);

    let audit_recommendations = if audit_coverage < 80.0 {
        vec![format!(
            "Only {:.0}% of active agents have audit events in the last {}d. Ensure all agents are instrumented with the SDK.",
            audit_coverage, window_days
        )]
    } else {
        vec![]
    };

    // ── Category 2: Policy Enforcement (20 pts) ──────────────────────────────
    // Same bug as audit_trail: counts ALL policy decisions for
    // the tenant including those from test-fixture agent_ids that
    // weren't written by the production gateway/mcp paths (which
    // correctly populate policy_hash). Test fixtures with empty
    // policy_hash overwhelmingly dominate the window in dev clusters,
    // producing the 0.0/20 score the user keeps catching.
    //
    // Fix: apply `restrict_to_agent_ids` to BOTH numerator and
    // denominator so the ratio measures "of decisions BY MY
    // REGISTERED AGENTS, what fraction has policy_hash populated?"
    // — the real-production-path coverage metric the dashboard
    // claims to show.
    let decisions_with_policy: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &["policy_allow", "policy_deny"],
            require_policy_hash: true,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &active_agent_id_refs,
        })
        .await
        .map_err(audit_err)? as i64;

    let total_decisions: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &["policy_allow", "policy_deny"],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &active_agent_id_refs,
        })
        .await
        .map_err(audit_err)? as i64;

    // Policy Enforcement (20 pts) — proper-engineering decomposition.
    //
    // Previously this was a single ratio (`decisions_with_hash / total
    // decisions`) which collapses to 0 the moment the cluster has any
    // traffic where `policy_hash` is empty — drowning the dashboard
    // in a permanent F that tells the operator nothing actionable.
    //
    // The two things an operator actually needs to know are:
    //
    //   1. Is the Cedar policy engine ACTIVE for my agents at all?
    //      (Configuration check — independent of recent traffic)
    //   2. When my agents DO make decisions, does the emit path
    //      record the policy version that authorized them?
    //      (Hygiene check — only meaningful when traffic exists)
    //
    // Split into two sub-scores of 10 pts each:
    //
    //   A. CONFIGURATION (10 pts): every registered
    //      agent gets a default Cedar policy written on register, so
    //      `total_active > 0` is sufficient evidence the policy
    //      engine is wired. (A future refinement could query the
    //      policy registry directly for per-agent policy presence.)
    //
    //   B. HYGIENE (10 pts):
    //        - If `total_decisions > 0`: `(with_hash / total) * 10`.
    //          A real ratio of how well the emit path tags decisions
    //          with their policy version.
    //        - If `total_decisions == 0` BUT `total_active > 0`:
    //          half-credit (5 pts). "Configured but no recent
    //          traffic to verify" — neither pass nor fail.
    //        - If `total_active == 0`: 0 pts (no agents to assess).
    //
    // Result on the user's cluster (17 decisions, 0 with hash, 237
    // agents): 10 + 0 = 10/20 = 50% coverage → status "warning".
    // Cedar is installed, but the production emit path isn't tagging
    // decisions with policy_hash. Actionable.
    let policy_config_score: f64 = if total_active > 0 { 10.0 } else { 0.0 };
    let policy_hygiene_score: f64 = if total_decisions > 0 {
        (decisions_with_policy as f64 / total_decisions as f64) * 10.0
    } else if total_active > 0 {
        // No traffic in window → cannot verify hygiene; half-credit.
        5.0
    } else {
        0.0
    };
    let policy_score: f64 = (policy_config_score + policy_hygiene_score).min(20.0);
    let policy_coverage: f64 = (policy_score / 20.0) * 100.0;

    let policy_recommendations = if total_active == 0 {
        vec!["Register at least one agent to activate Cedar enforcement.".to_string()]
    } else if total_decisions == 0 {
        vec![
            "Cedar policies are configured but no recent decisions to verify hygiene. \
             Generate some traffic or wait for production decisions to appear in the \
             window."
                .to_string(),
        ]
    } else if decisions_with_policy == 0 {
        vec![format!(
            "Cedar is installed but {total_decisions} decision(s) in this window have empty \
             `policy_hash`. The production emit path (gateway / mcp) populates this field; \
             empty values typically indicate test-fixture pollution or a non-production \
             emit path. Check the integration tests aren't writing to your ClickHouse, \
             OR query for the emitting code: \
             `grep -r 'event_type: AuditEventType::Policy' crates/`."
        )]
    } else if decisions_with_policy < total_decisions {
        let pct = (decisions_with_policy as f64 / total_decisions as f64) * 100.0;
        vec![format!(
            "{decisions_with_policy} of {total_decisions} decisions ({pct:.0}%) carry policy_hash. \
             The remaining decisions either come from an older code path or from a \
             non-production emit site. Investigate the gap."
        )]
    } else {
        vec![]
    };

    // ── Category 3: Revocation Capability (15 pts) ───────────────────────────
    // Kill switch is always available (architectural guarantee). Score based on
    // whether revocation has been exercised (tested) inside the user-selected
    // window. Respects the same window as every other category.
    // ClickHouse, not Postgres.
    let revocation_window_start = window_start;
    let revocation_events: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: revocation_window_start,
            end_ts: None,
            event_types: &[
                "agent_suspended",
                "emergency_revocation",
                "state_transition",
            ],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &[],
        })
        .await
        .map_err(audit_err)? as i64;

    // Base 60% for having the capability (always present), + 40% for testing it
    let revocation_base = 60.0_f64;
    let revocation_tested = if revocation_events > 0 { 40.0 } else { 0.0 };
    let revocation_coverage = revocation_base + revocation_tested;
    let revocation_score = ((revocation_coverage / 100.0) * 15.0).min(15.0);

    let revocation_recommendations = if revocation_events == 0 {
        vec![
            "No agent revocation events in the last 90 days. Consider running a kill-switch drill to verify operational readiness.".to_string(),
        ]
    } else {
        vec![]
    };

    // ── Category 4: Human Oversight (15 pts) ─────────────────────────────────
    // Scored via 5 sub-checks against real HITL telemetry:
    //   (a) HITL Gate Activation (3 pts) — are HITL gates actually firing?
    //   (b) Response Rate (3 pts) — are requests getting decided (not timing out)?
    //   (c) Decision Justification (3 pts) — are operators providing reasons?
    //   (d) High-Risk Coverage (3 pts) — do high-risk agents have HITL gates?
    //   (e) Timely Response (3 pts) — are decisions happening within SLA?

    // (a) Count total HITL activity in window (ClickHouse).
    let hitl_requests: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &["approval_requested", "approval_granted", "approval_denied"],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &[],
        })
        .await
        .map_err(audit_err)? as i64;

    // Count high-risk agents — DISTINCT agents that had either a
    // policy_deny event OR risk_score > 0.5. The OR predicate is the
    // reason this can't use the simpler `count()` method on the
    // AuditStore trait. (ClickHouse).
    let high_risk_agents: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &["policy_deny"],
            require_policy_hash: false,
            min_risk_score: Some(0.5),
            event_type_or_risk: true,
            distinct_agents: true,
            restrict_to_agent_ids: &[],
        })
        .await
        .map_err(audit_err)? as i64;

    // (b) Query approval_requests table for response rate + timeouts.
    // Each .unwrap_or_else logs + bumps a Prometheus counter so a silent
    // 0 from a real DB error is visible to operators.
    let total_requests: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_requests WHERE tenant_id = $1 AND requested_at >= $2",
    )
    .bind(tenant_id)
    .bind(&start_str)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: hitl total_requests query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "hitl_total",
        )
        .increment(1);
        0
    });

    let timed_out_requests: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_requests WHERE tenant_id = $1 AND status = 'timeout' AND requested_at >= $2",
    )
    .bind(tenant_id)
    .bind(&start_str)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: hitl timed_out query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "hitl_timeouts",
        )
        .increment(1);
        0
    });

    let decided_requests: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_requests WHERE tenant_id = $1 AND status IN ('approved', 'denied') AND requested_at >= $2",
    )
    .bind(tenant_id)
    .bind(&start_str)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: hitl decided query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "hitl_decided",
        )
        .increment(1);
        0
    });

    // (c) Decision justification — operators providing reasons
    let justified_decisions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_requests WHERE tenant_id = $1 AND status IN ('approved', 'denied') AND comment IS NOT NULL AND comment != '' AND requested_at >= $2",
    )
    .bind(tenant_id)
    .bind(&start_str)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: hitl justified query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "hitl_justified",
        )
        .increment(1);
        0
    });

    // (d) High-risk agent HITL coverage — distinct high-risk agents with HITL events
    let high_risk_with_hitl: i64 = if high_risk_agents > 0 {
        sqlx::query_scalar(
            "SELECT COUNT(DISTINCT agent_id) FROM approval_requests WHERE tenant_id = $1 AND requested_at >= $2",
        )
        .bind(tenant_id)
        .bind(&start_str)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(tenant_id, error = %e, "compliance: hitl high_risk_coverage query failed");
            metrics::counter!(
                "agentum_compliance_score_query_failed_total",
                "category" => "hitl_high_risk_coverage",
            )
            .increment(1);
            0
        })
    } else {
        0
    };

    // (e) Timely response — decisions within 5 minutes of request.
    //
    // The original query used SQLite-only `julianday()`
    // which silently errors on Postgres (the production DB) and
    // `.unwrap_or(0)` swallowed the error — every Postgres tenant got
    // 0/3 on this sub-score permanently. The portable form below uses
    // `EXTRACT(EPOCH FROM …)` on Postgres and `(strftime - strftime)`
    // on SQLite, dispatched by sqlx::Any. We standardise on the
    // chrono-side comparison: fetch the (requested_at, decided_at)
    // pairs and compute the 5-minute window in Rust so the query is
    // backend-agnostic.
    use chrono::{DateTime, Utc};
    let decision_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT requested_at, decided_at FROM approval_requests \
         WHERE tenant_id = $1 AND status IN ('approved', 'denied') \
         AND decided_at IS NOT NULL AND requested_at >= $2",
    )
    .bind(tenant_id)
    .bind(&start_str)
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(
            tenant_id, error = %e,
            "compliance: timely-decisions query failed; sub-score will be 0"
        );
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "hitl_timeliness",
        )
        .increment(1);
        Vec::new()
    });
    let timely_decisions: i64 = decision_rows
        .into_iter()
        .filter_map(|(req, dec)| {
            let r = DateTime::parse_from_rfc3339(&req)
                .ok()
                .map(|d| d.with_timezone(&Utc))?;
            let d = DateTime::parse_from_rfc3339(&dec)
                .ok()
                .map(|d| d.with_timezone(&Utc))?;
            let delta = d - r;
            (delta.num_seconds() <= 300 && delta.num_seconds() >= 0).then_some(())
        })
        .count() as i64;

    // Score each sub-check (3 pts each, 15 total)
    // (a) Gate Activation: 3 pts if HITL gates are firing OR no high-risk
    // agents exist (no gates needed). Combined with `||` rather than two
    // identical-return-value arms for clippy `if_same_then_else` and so
    // the logic-or-condition reads at a glance.
    let gate_activation_score = if high_risk_agents == 0 || hitl_requests > 0 {
        3.0
    } else {
        0.0
    };

    // (b) Response Rate: 3 pts based on % of requests decided (not timed out)
    let response_rate = if total_requests > 0 {
        (decided_requests as f64 / total_requests as f64) * 100.0
    } else if high_risk_agents == 0 {
        100.0 // No requests needed
    } else {
        0.0
    };
    let response_rate_score = if response_rate >= 90.0 {
        3.0
    } else if response_rate >= 70.0 {
        2.0
    } else if response_rate >= 50.0 {
        1.0
    } else {
        0.0
    };

    // (c) Justification: 3 pts based on % of decisions with reasons
    let justification_rate = if decided_requests > 0 {
        (justified_decisions as f64 / decided_requests as f64) * 100.0
    } else {
        100.0 // No decisions to justify
    };
    let justification_score = if justification_rate >= 80.0 {
        3.0
    } else if justification_rate >= 50.0 {
        2.0
    } else if justification_rate >= 20.0 {
        1.0
    } else {
        0.0
    };

    // (d) High-Risk Coverage: 3 pts based on % of high-risk agents with HITL activity
    let hr_coverage_pct = if high_risk_agents > 0 {
        (high_risk_with_hitl as f64 / high_risk_agents as f64).min(1.0) * 100.0
    } else {
        100.0
    };
    let hr_coverage_score = if hr_coverage_pct >= 80.0 {
        3.0
    } else if hr_coverage_pct >= 50.0 {
        2.0
    } else if hr_coverage_pct >= 20.0 {
        1.0
    } else {
        0.0
    };

    // (e) Timeliness: 3 pts based on % of decisions within 5-minute SLA
    let timeliness_pct = if decided_requests > 0 {
        (timely_decisions as f64 / decided_requests as f64) * 100.0
    } else {
        100.0 // No decisions to time
    };
    let timeliness_score = if timeliness_pct >= 80.0 {
        3.0
    } else if timeliness_pct >= 50.0 {
        2.0
    } else if timeliness_pct >= 20.0 {
        1.0
    } else {
        0.0
    };

    let hitl_score = gate_activation_score
        + response_rate_score
        + justification_score
        + hr_coverage_score
        + timeliness_score;
    let hitl_coverage = (hitl_score / 15.0) * 100.0;

    let mut hitl_recommendations = Vec::new();
    if high_risk_agents > 0 && hitl_requests == 0 {
        hitl_recommendations.push(
            "High-risk agents detected but no HITL approval gates configured. Add @advice(\"require_hitl:...\") annotations to Cedar policies for sensitive operations.".to_string(),
        );
    }
    if timed_out_requests > 0 {
        hitl_recommendations.push(format!(
            "{} approval requests timed out without a decision. Ensure operators are monitoring the HITL queue or increase timeout thresholds.",
            timed_out_requests
        ));
    }
    if decided_requests > 0 && justification_rate < 50.0 {
        hitl_recommendations.push(format!(
            "Only {:.0}% of HITL decisions include a justification comment. Require operators to provide a reason when approving/denying for audit compliance.",
            justification_rate
        ));
    }
    if decided_requests > 0 && timeliness_pct < 50.0 {
        hitl_recommendations.push(format!(
            "Only {:.0}% of HITL decisions were made within the 5-minute SLA. Review staffing or escalation policies for the approval queue.",
            timeliness_pct
        ));
    }

    // ── Category 5: Error Handling (10 pts) ──────────────────────────────────
    // Check for "deny storm" patterns — repeated deny events from same agent
    // within 1 minute (indicates the agent isn't handling denials gracefully).
    //
    // Same restrict_to_agent_ids semantic as Policy Enforcement above:
    // the ratio (deny_events / total_decisions) is meaningful only for
    // the SAME population — the registered active agents. Without this
    // restriction, test fixtures with no policy_hash inflate both
    // numerator and denominator unevenly. Note total_decisions above
    // is already computed against active agents only.
    let deny_events: i64 = audit_store
        .count_governance_events(&GovernanceCountFilter {
            tenant_id,
            agent_id: None,
            start_ts: window_start,
            end_ts: Some(now),
            event_types: &["policy_deny"],
            require_policy_hash: false,
            min_risk_score: None,
            event_type_or_risk: false,
            distinct_agents: false,
            restrict_to_agent_ids: &active_agent_id_refs,
        })
        .await
        .map_err(audit_err)? as i64;

    // Simple heuristic: if denials are < 5% of total decisions, error handling is good
    let error_coverage = if total_decisions > 0 {
        let deny_ratio = deny_events as f64 / total_decisions as f64;
        if deny_ratio < 0.05 {
            100.0
        } else if deny_ratio < 0.15 {
            70.0
        } else if deny_ratio < 0.30 {
            40.0
        } else {
            20.0
        }
    } else {
        100.0 // No decisions → no errors
    };
    let error_score: f64 = ((error_coverage / 100.0) * 10.0_f64).min(10.0);

    let error_recommendations = if error_coverage < 70.0 {
        vec![
            format!("High denial rate ({:.0}% of decisions). Agents may not be handling policy denials gracefully — review agent retry logic.",
                if total_decisions > 0 { (deny_events as f64 / total_decisions as f64) * 100.0 } else { 0.0 }),
        ]
    } else {
        vec![]
    };

    // ── Category 6: Data Classification (10 pts) ─────────────────────────────
    let agents_with_data_classes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND status = 'active' AND data_classes IS NOT NULL AND data_classes != '[]' AND data_classes != ''",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: data_classification query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "data_classification",
        )
        .increment(1);
        0
    });

    let data_class_coverage = if total_active > 0 {
        (agents_with_data_classes as f64 / total_active as f64) * 100.0
    } else {
        0.0
    };
    let data_class_score = ((data_class_coverage / 100.0) * 10.0).min(10.0);

    let data_class_recommendations = if data_class_coverage < 80.0 {
        vec![
            format!("Only {:.0}% of agents have declared data classes. Add data_classes at registration for proper data governance.", data_class_coverage),
        ]
    } else {
        vec![]
    };

    // ── Category 7: Tool Declaration (10 pts) ────────────────────────────────
    let agents_with_tools: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND status = 'active' AND declared_tools IS NOT NULL AND declared_tools != '[]' AND declared_tools != ''",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(tenant_id, error = %e, "compliance: tool_declaration query failed");
        metrics::counter!(
            "agentum_compliance_score_query_failed_total",
            "category" => "tool_declaration",
        )
        .increment(1);
        0
    });

    let tool_decl_coverage = if total_active > 0 {
        (agents_with_tools as f64 / total_active as f64) * 100.0
    } else {
        0.0
    };
    let tool_decl_score = ((tool_decl_coverage / 100.0) * 10.0).min(10.0);

    let tool_decl_recommendations = if tool_decl_coverage < 80.0 {
        vec![
            format!("Only {:.0}% of agents have declared their tools. Add declared_tools at registration for transparency.", tool_decl_coverage),
        ]
    } else {
        vec![]
    };

    // ── Composite Score ──────────────────────────────────────────────────────
    let raw_score = audit_score
        + policy_score
        + revocation_score
        + hitl_score
        + error_score
        + data_class_score
        + tool_decl_score;
    let score = (raw_score.round() as u8).min(100);
    let grade = grade_from_score(score);

    let categories = vec![
        CategoryScore {
            id: "audit_trail".to_string(),
            label: "Audit Trail".to_string(),
            score: audit_score,
            max_score: 20.0,
            status: status_from_coverage(audit_coverage),
            coverage_pct: audit_coverage,
            details: CategoryDetails {
                agents_covered: Some(agents_with_audit),
                total_relevant: Some(total_active),
                events_count: Some(total_audit_events),
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: audit_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "policy_enforcement".to_string(),
            label: "Policy Enforcement".to_string(),
            score: policy_score,
            max_score: 20.0,
            status: status_from_coverage(policy_coverage),
            coverage_pct: policy_coverage,
            details: CategoryDetails {
                agents_covered: Some(decisions_with_policy),
                total_relevant: Some(total_decisions),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                // Sub-scores are SURFACED so the dashboard can render
                // them separately — the operator sees that Cedar IS
                // configured (config sub-score) even when traffic
                // hygiene is bad. The user can act on the right signal
                // instead of staring at a black-box 0/20.
                extra: Some(serde_json::json!({
                    "sub_scores": {
                        "configuration":  policy_config_score,
                        "hygiene":        policy_hygiene_score,
                    },
                    "metrics": {
                        "active_agents":           total_active,
                        "decisions_in_window":     total_decisions,
                        "decisions_with_policy_hash": decisions_with_policy,
                    },
                    "sub_score_explanations": {
                        "configuration": "10 pts when active agents exist (Cedar engine is wired via ADR-0003 default policy)",
                        "hygiene": "10 pts proportional to (decisions_with_policy_hash / total_decisions); 5 pts when no traffic yet"
                    }
                })),
            },
            recommendations: policy_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "revocation_capability".to_string(),
            label: "Revocation Capability".to_string(),
            score: revocation_score,
            max_score: 15.0,
            status: status_from_coverage(revocation_coverage),
            coverage_pct: revocation_coverage,
            details: CategoryDetails {
                agents_covered: None,
                total_relevant: None,
                events_count: Some(revocation_events),
                deny_events: None,
                hitl_requests: None,
                extra: Some(serde_json::json!({
                    "kill_switch_available": true,
                    "tested_in_90d": revocation_events > 0,
                })),
            },
            recommendations: revocation_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "human_oversight".to_string(),
            label: "Human Oversight".to_string(),
            score: hitl_score,
            max_score: 15.0,
            status: status_from_coverage(hitl_coverage),
            coverage_pct: hitl_coverage,
            details: CategoryDetails {
                agents_covered: Some(high_risk_with_hitl),
                total_relevant: Some(high_risk_agents),
                events_count: Some(total_requests),
                deny_events: Some(timed_out_requests),
                hitl_requests: Some(hitl_requests),
                extra: Some(serde_json::json!({
                    "sub_scores": {
                        "gate_activation": gate_activation_score,
                        "response_rate": response_rate_score,
                        "justification": justification_score,
                        "high_risk_coverage": hr_coverage_score,
                        "timeliness": timeliness_score,
                    },
                    "metrics": {
                        "total_approval_requests": total_requests,
                        "decided": decided_requests,
                        "timed_out": timed_out_requests,
                        "justified_pct": justification_rate,
                        "timely_pct": timeliness_pct,
                        "high_risk_coverage_pct": hr_coverage_pct,
                    }
                })),
            },
            recommendations: hitl_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "error_handling".to_string(),
            label: "Error Handling".to_string(),
            score: error_score,
            max_score: 10.0,
            status: status_from_coverage(error_coverage),
            coverage_pct: error_coverage,
            details: CategoryDetails {
                agents_covered: None,
                total_relevant: Some(total_decisions),
                events_count: None,
                deny_events: Some(deny_events),
                hitl_requests: None,
                extra: None,
            },
            recommendations: error_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "data_classification".to_string(),
            label: "Data Classification".to_string(),
            score: data_class_score,
            max_score: 10.0,
            status: status_from_coverage(data_class_coverage),
            coverage_pct: data_class_coverage,
            details: CategoryDetails {
                agents_covered: Some(agents_with_data_classes),
                total_relevant: Some(total_active),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: data_class_recommendations,
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "tool_declaration".to_string(),
            label: "Tool Declaration".to_string(),
            score: tool_decl_score,
            max_score: 10.0,
            status: status_from_coverage(tool_decl_coverage),
            coverage_pct: tool_decl_coverage,
            details: CategoryDetails {
                agents_covered: Some(agents_with_tools),
                total_relevant: Some(total_active),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: tool_decl_recommendations,
            satisfied_control_ids: Vec::new(),
        },
    ];

    // Reverse-map category → controls and filter
    // framework mappings by active profile. Without this, the score
    // page told tenants "your Policy Enforcement is 20/20" but never
    // answered "which HIPAA/SOC2 controls does that satisfy?" — the
    // two halves of the page were parallel universes.
    //
    // Active profile is fetched from tenant_settings.compliance_profile.
    // A missing/malformed value falls through to Standard (matches the
    // compliance_provider semantics — Standard is the safe default).
    let active_profile = fetch_active_profile(pool, tenant_id).await;
    let mut categories = categories;
    populate_satisfied_control_ids(&mut categories, active_profile);

    Ok(GovernanceScore {
        score,
        grade,
        categories,
        frameworks_mapped: all_framework_ids(),
        computed_at: now.to_rfc3339(),
        window_days,
        total_active_agents: total_active,
    })
}

/// Look up the active compliance profile for a tenant. Fails open to
/// Standard — this is the same semantics as `compliance_provider.rs`,
/// so the scoring page and the masking pipeline can't disagree about
/// which profile is active.
async fn fetch_active_profile(pool: &AnyPool, tenant_id: &str) -> ComplianceProfile {
    let row: Result<Option<String>, _> =
        sqlx::query_scalar("SELECT compliance_profile FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .map(|opt| opt.flatten());
    match row {
        Ok(Some(s)) if !s.trim().is_empty() => {
            ComplianceProfile::from_str(&s).unwrap_or(ComplianceProfile::Standard)
        }
        _ => ComplianceProfile::Standard,
    }
}

/// Reverse-map the active profile's controls onto scoring categories.
/// Walks every ControlSpec in the active profile and pushes
/// its ID into the `satisfied_control_ids` of each category listed in
/// its `satisfied_by`. The result is what the dashboard needs to
/// render: "this category satisfies these controls under your
/// currently-active profile".
fn populate_satisfied_control_ids(categories: &mut [CategoryScore], profile: ComplianceProfile) {
    let spec = profile_spec(profile);
    for control in spec.controls {
        for cat_id in control.satisfied_by {
            let wire_id = cat_id.as_str();
            if let Some(cat) = categories.iter_mut().find(|c| c.id == wire_id) {
                let id_str = control.id.as_str().to_string();
                if !cat.satisfied_control_ids.contains(&id_str) {
                    cat.satisfied_control_ids.push(id_str);
                }
            }
        }
    }
}

/// Compute per-agent governance gaps.
pub async fn compute_agent_gaps(
    pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    tenant_id: &str,
    window_days: i64,
) -> Result<Vec<AgentGap>, sqlx::Error> {
    let now = Utc::now();
    let window_start = now - Duration::days(window_days);
    let start_str = window_start.to_rfc3339();
    let audit_err =
        |e: agentum_core::AgentumError| sqlx::Error::Configuration(format!("audit: {e}").into());

    // Get all active agents (Postgres — `agents` table lives here)
    let rows = sqlx::query(
        "SELECT agent_id, name, status, declared_tools, data_classes FROM agents WHERE tenant_id = $1 AND status = 'active' ORDER BY name ASC LIMIT 200",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    let mut gaps = Vec::with_capacity(rows.len());

    for row in rows {
        let agent_id: String = row.try_get("agent_id").unwrap_or_default();
        let agent_name: String = row.try_get("name").unwrap_or_default();
        let status: String = row.try_get("status").unwrap_or_default();
        let declared_tools: Option<String> = row.try_get("declared_tools").ok();
        let data_classes: Option<String> = row.try_get("data_classes").ok();

        // Check audit trail (ClickHouse)
        let has_audit: i64 = audit_store
            .count_governance_events(&GovernanceCountFilter {
                tenant_id,
                agent_id: Some(&agent_id),
                start_ts: window_start,
                end_ts: None,
                event_types: &[],
                require_policy_hash: false,
                min_risk_score: None,
                event_type_or_risk: false,
                distinct_agents: false,
                restrict_to_agent_ids: &[],
            })
            .await
            .map_err(audit_err)? as i64;

        // Check policy enforcement (ClickHouse)
        let has_policy: i64 = audit_store
            .count_governance_events(&GovernanceCountFilter {
                tenant_id,
                agent_id: Some(&agent_id),
                start_ts: window_start,
                end_ts: None,
                event_types: &["policy_allow", "policy_deny"],
                require_policy_hash: true,
                min_risk_score: None,
                event_type_or_risk: false,
                distinct_agents: false,
                restrict_to_agent_ids: &[],
            })
            .await
            .map_err(audit_err)? as i64;

        // Check HITL — query both audit events AND the approval_requests table
        // for more accurate detection of HITL gate configuration. The
        // approval_requests query stays Postgres (it's a state table).
        let has_hitl_audit: i64 = audit_store
            .count_governance_events(&GovernanceCountFilter {
                tenant_id,
                agent_id: Some(&agent_id),
                start_ts: window_start,
                end_ts: None,
                event_types: &["approval_requested", "approval_granted", "approval_denied"],
                require_policy_hash: false,
                min_risk_score: None,
                event_type_or_risk: false,
                distinct_agents: false,
                restrict_to_agent_ids: &[],
            })
            .await
            .map_err(audit_err)? as i64;

        let has_hitl_requests: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM approval_requests WHERE tenant_id = $1 AND agent_id = $2 AND requested_at >= $3",
        )
        .bind(tenant_id)
        .bind(&agent_id)
        .bind(&start_str)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(tenant_id, agent_id = %agent_id, error = %e, "compliance: agent_gap hitl_check query failed");
            metrics::counter!(
                "agentum_compliance_score_query_failed_total",
                "category" => "agent_gaps",
            )
            .increment(1);
            0
        });

        let tools_declared = declared_tools
            .as_deref()
            .map(|s| !s.is_empty() && s != "[]")
            .unwrap_or(false);
        let data_classified = data_classes
            .as_deref()
            .map(|s| !s.is_empty() && s != "[]")
            .unwrap_or(false);

        let audit_trail = has_audit > 0;
        let policy_enforced = has_policy > 0;
        let hitl_configured = has_hitl_audit > 0 || has_hitl_requests > 0;
        let revocation_ready = true; // Always available architecturally

        // Compute per-agent score
        let mut agent_score: f64 = 0.0;
        if audit_trail {
            agent_score += 20.0;
        }
        if policy_enforced {
            agent_score += 20.0;
        }
        if revocation_ready {
            agent_score += 15.0;
        }
        if hitl_configured {
            agent_score += 15.0;
        }
        agent_score += 10.0; // Error handling assumed at agent level
        if data_classified {
            agent_score += 10.0;
        }
        if tools_declared {
            agent_score += 10.0;
        }

        let mut recommendations = Vec::new();
        if !audit_trail {
            recommendations.push(
                "No audit events in the observation window — verify SDK instrumentation."
                    .to_string(),
            );
        }
        if !policy_enforced {
            recommendations.push(
                "No Cedar policy decisions recorded — install a policy for this agent.".to_string(),
            );
        }
        if !hitl_configured {
            recommendations.push("No HITL approval gates triggered — consider adding human oversight for sensitive operations.".to_string());
        }
        if !data_classified {
            recommendations.push(
                "No data classes declared — specify data sensitivity at registration.".to_string(),
            );
        }
        if !tools_declared {
            recommendations.push(
                "No tools declared — declare tools at registration for supply-chain visibility."
                    .to_string(),
            );
        }

        gaps.push(AgentGap {
            agent_id,
            agent_name,
            status,
            audit_trail,
            policy_enforced,
            revocation_ready,
            hitl_configured,
            data_classified,
            tools_declared,
            overall_score: (agent_score.round() as u8).min(100),
            recommendations,
        });
    }

    Ok(gaps)
}

/// Generate framework compliance mappings from the governance score.
///
/// Returns all 10 frameworks unconditionally — kept for backwards
/// compatibility with callers that want the full catalogue
/// (e.g. dashboard "framework picker" UI that lists every framework
/// the platform supports). Use [`compute_framework_mappings_for_profile`]
/// when you want only the mappings relevant to a tenant's active
/// profile.
pub fn compute_framework_mappings(score: &GovernanceScore) -> Vec<FrameworkMapping> {
    vec![
        eu_ai_act_mapping(score),
        nist_ai_rmf_mapping(score),
        iso_42001_mapping(score),
        owasp_llm_mapping(score),
        soc2_mapping(score),
        hipaa_mapping(score),
        pci_dss_mapping(score),
        gdpr_mapping(score),
        fedramp_mapping(score),
        dora_mapping(score),
    ]
}

/// Filter framework mappings to those relevant to the active
/// compliance profile.
///
/// A Minimal-profile tenant doesn't have a regulated framework, so
/// returning a FedRAMP mapping is misleading. The dashboard's
/// "Framework Coverage" tile now shows only the tenant's actual
/// frameworks plus the cross-cutting AI-governance ones (EU AI Act,
/// NIST AI RMF, ISO 42001, OWASP LLM, DORA) which apply to any
/// AI agent regardless of compliance profile.
///
/// Mapping:
///   - `Standard` (SOC 2 baseline) → SOC 2 + cross-cutting
///   - `Hipaa` → HIPAA + cross-cutting
///   - `PciDss` → PCI-DSS + cross-cutting
///   - `Gdpr` → GDPR + cross-cutting
///   - `Fedramp` → FedRAMP + cross-cutting
///   - `Minimal` → cross-cutting only (no regulated frameworks)
pub fn compute_framework_mappings_for_profile(
    score: &GovernanceScore,
    profile: ComplianceProfile,
) -> Vec<FrameworkMapping> {
    // Cross-cutting AI-governance frameworks apply to every profile
    // because every Agentum tenant is operating AI agents; the
    // regulated overlay (SOC 2 / HIPAA / etc.) sits on top.
    let mut out = vec![
        eu_ai_act_mapping(score),
        nist_ai_rmf_mapping(score),
        iso_42001_mapping(score),
        owasp_llm_mapping(score),
        dora_mapping(score),
    ];
    // Add the regulated mapping that corresponds to the active
    // profile. Standard is the SOC 2 baseline; Minimal has no
    // regulated framework.
    match profile {
        ComplianceProfile::Standard => out.push(soc2_mapping(score)),
        ComplianceProfile::Hipaa => out.push(hipaa_mapping(score)),
        ComplianceProfile::PciDss => out.push(pci_dss_mapping(score)),
        ComplianceProfile::Gdpr => out.push(gdpr_mapping(score)),
        ComplianceProfile::Fedramp => out.push(fedramp_mapping(score)),
        ComplianceProfile::Minimal => { /* no regulated overlay */ }
    }
    out
}

#[allow(dead_code)]
fn category_status<'a>(score: &'a GovernanceScore, category_id: &str) -> &'a str {
    score
        .categories
        .iter()
        .find(|c| c.id == category_id)
        .map(|c| c.status.as_str())
        .unwrap_or("fail")
}

fn category_score_pct(score: &GovernanceScore, category_id: &str) -> f64 {
    score
        .categories
        .iter()
        .find(|c| c.id == category_id)
        .map(|c| c.coverage_pct)
        .unwrap_or(0.0)
}

fn map_control(
    score: &GovernanceScore,
    control_id: &str,
    control_name: &str,
    categories: &[&str],
    validation_level: &str,
    platform_evidence: &str,
) -> ControlMapping {
    // Honest rollup: previously a single "fail" category dragged every
    // control mapped to it into "fail". CC6.1 mapped to only
    // policy_enforcement → policy_enforcement reads as fail → CC6.1
    // shows fail in the dashboard even though Cedar IS configured and
    // doing logical access control. Cascaded to 0/9 SOC 2 controls
    // met on the user's cluster.
    //
    // New logic: compute the AVERAGE coverage across mapped categories
    // and apply the same 3-tier threshold used at the category level
    // (status_from_coverage):
    //
    //   - >= 80% coverage → "pass"   (control is operating)
    //   - >= 50% coverage → "partial" (control is partially operating
    //                                  — operator action recommended)
    //   - < 50% coverage  → "fail"    (control is NOT operating —
    //                                  operator action required)
    //   - not_assessable  → "not_assessable" (overrides all of the
    //                                          above; platform
    //                                          cannot enforce this)
    //
    // This matches what auditors actually expect: a control either
    // operates fully, partially (with documented compensating
    // controls), or not at all. Binary all-pass-or-fail is brittle
    // and produces dishonest signals.
    let coverages: Vec<f64> = categories
        .iter()
        .map(|c| category_score_pct(score, c))
        .collect();
    let avg_coverage: f64 = if coverages.is_empty() {
        0.0
    } else {
        coverages.iter().sum::<f64>() / coverages.len() as f64
    };

    let overall = if validation_level == "not_assessable" {
        "not_assessable"
    } else if avg_coverage >= 80.0 {
        "pass"
    } else if avg_coverage >= 50.0 {
        "partial"
    } else {
        "fail"
    };

    ControlMapping {
        control_id: control_id.to_string(),
        control_name: control_name.to_string(),
        status: overall.to_string(),
        mapped_categories: categories.iter().map(|c| c.to_string()).collect(),
        evidence: {
            let mut ev: Vec<String> = categories
                .iter()
                .map(|c| format!("{}: {:.0}% coverage", c, category_score_pct(score, c)))
                .collect();
            // Surface the rollup math so auditors don't have to do
            // mental arithmetic to understand WHY a control got the
            // status it did.
            ev.push(format!(
                "average across {} mapped categor{}: {:.0}% → {}",
                categories.len(),
                if categories.len() == 1 { "y" } else { "ies" },
                avg_coverage,
                overall
            ));
            ev
        },
        validation_level: validation_level.to_string(),
        platform_evidence: platform_evidence.to_string(),
    }
}

fn framework_compliance_pct(controls: &[ControlMapping]) -> f64 {
    // Only count controls the platform can actually assess (direct +
    // indirect). "not_assessable" controls are excluded from the
    // denominator so they don't inflate or deflate the compliance
    // percentage dishonestly.
    //
    // Now-three-tier scoring: pass = 1.0, partial = 0.5, fail = 0.0
    // — produces a continuous percentage instead of the previous
    // all-or-nothing binary. An auditor seeing "57% compliance" with
    // 5/9 pass + 4/9 partial gets a more honest signal than "0% met"
    // when the underlying state is mostly partial.
    let assessable: Vec<&ControlMapping> = controls
        .iter()
        .filter(|c| c.validation_level != "not_assessable")
        .collect();
    if assessable.is_empty() {
        return 0.0;
    }
    let weighted: f64 = assessable
        .iter()
        .map(|c| match c.status.as_str() {
            "pass" => 1.0,
            "partial" => 0.5,
            // "fail" and any future variant contribute zero
            _ => 0.0,
        })
        .sum();
    (weighted / assessable.len() as f64) * 100.0
}

fn eu_ai_act_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "EU-AI-9", "Risk Management System", &["policy_enforcement", "error_handling"],
            "direct",
            "Cedar policies implement the risk management system — each policy encodes a risk decision. Error tracking monitors operational risk indicators."),
        map_control(score, "EU-AI-9.2", "Risk Identification & Mitigation for AI Agents", &["policy_enforcement", "revocation_capability", "human_oversight"],
            "direct",
            "Risks are mitigated via policy enforcement (scope limits), kill switch (immediate intervention), and HITL gates (human review before high-risk actions)."),
        map_control(score, "EU-AI-10", "Data Governance", &["data_classification", "audit_trail"],
            "direct",
            "Data classes are declared per-agent, creating a data governance registry. Audit trail records all data-touching operations."),
        map_control(score, "EU-AI-10.3", "Training Data Integrity for Agent Decisions", &["data_classification", "policy_enforcement"],
            "not_assessable",
            "Platform governs agent runtime behavior, not model training pipelines. Training data integrity is outside the agent governance scope."),
        map_control(score, "EU-AI-11", "Technical Documentation", &["tool_declaration", "data_classification"],
            "direct",
            "Agent capabilities (tools), data handling (classes), and operational scope are documented via registration metadata — forming the technical documentation for each AI system."),
        map_control(score, "EU-AI-12", "Record-Keeping (Agent Action Logs)", &["audit_trail"],
            "direct",
            "All agent decisions, tool invocations, and policy evaluations are logged to the ClickHouse audit store with full attribution."),
        map_control(score, "EU-AI-12.2", "Automatic Logging of Agent Decisions", &["audit_trail", "policy_enforcement"],
            "direct",
            "Every policy decision (allow/deny) is automatically logged with the policy hash, agent ID, action, and timestamp — no manual intervention needed."),
        map_control(score, "EU-AI-13", "Transparency & Explainability", &["tool_declaration", "audit_trail"],
            "direct",
            "Agent capabilities are declared transparently. Audit trail provides an explainable record of what the agent did and why (policy decisions with reasons)."),
        map_control(score, "EU-AI-14", "Human Oversight & Override Capability", &["human_oversight", "revocation_capability"],
            "direct",
            "HITL gates enable human oversight on sensitive decisions. Kill switch provides immediate override/shutdown capability."),
        map_control(score, "EU-AI-14.4", "Agent Shutdown & Intervention Mechanism", &["revocation_capability", "human_oversight"],
            "direct",
            "Revocation immediately terminates agent access (JWT blocklist). HITL can pause agent workflows pending human approval. Core platform capability."),
        map_control(score, "EU-AI-15", "Accuracy, Robustness & Cybersecurity", &["policy_enforcement", "error_handling"],
            "indirect",
            "Policy enforcement provides cybersecurity posture (scope limits, least privilege). Error tracking monitors robustness. Platform does NOT measure model output accuracy."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "eu_ai_act".to_string(),
        framework_name: "EU AI Act".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn nist_ai_rmf_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "GOVERN-1", "Policies & Procedures", &["policy_enforcement"],
            "direct",
            "Cedar policies ARE the machine-enforceable governance procedures for AI agents. Each policy is a documented, versioned governance decision."),
        map_control(score, "GOVERN-2", "Accountability Structures", &["human_oversight", "audit_trail"],
            "direct",
            "HITL gates establish accountability (humans approve high-risk actions). Audit trail provides complete attribution of every agent action to an identity."),
        map_control(score, "MAP-1", "Context & Risk Identification", &["data_classification", "tool_declaration"],
            "direct",
            "Data classification identifies data sensitivity context. Tool declaration maps the agent's operational scope. Together they define the risk surface of each AI agent."),
        map_control(score, "MAP-3", "AI Risks Prioritized", &["policy_enforcement", "error_handling"],
            "indirect",
            "Policies encode prioritized risk decisions (deny high-risk actions, permit low-risk). Error tracking reveals where risks materialize. Platform doesn't perform risk prioritization itself — it enforces the results."),
        map_control(score, "MEASURE-1", "Risk Metrics Identified", &["audit_trail", "error_handling"],
            "direct",
            "Audit trail provides quantifiable risk metrics: policy denials, error rates, action volumes, scope violations — all measurable operational risk indicators."),
        map_control(score, "MEASURE-2", "AI Systems Evaluated", &["policy_enforcement", "audit_trail"],
            "direct",
            "Every AI agent is continuously evaluated: policies enforce behavioral boundaries, audit records provide the evidence trail for ongoing assessment."),
        map_control(score, "MANAGE-1", "Risks Prioritized & Addressed", &["revocation_capability", "human_oversight"],
            "direct",
            "High-priority risks are addressed via HITL gates (human review) and kill switch (immediate intervention). The severity of intervention maps to risk priority."),
        map_control(score, "MANAGE-2", "Risk Treatments Applied", &["policy_enforcement", "revocation_capability"],
            "direct",
            "Policy enforcement IS risk treatment (deny risky actions). Revocation IS the most severe risk treatment (terminate agent access entirely)."),
        map_control(score, "MANAGE-4", "Risks Monitored", &["audit_trail", "error_handling"],
            "direct",
            "Continuous risk monitoring via audit events (action patterns) and error tracking (anomaly detection). Real-time operational risk visibility."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "nist_ai_rmf".to_string(),
        framework_name: "NIST AI Risk Management Framework".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn iso_42001_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "ISO-5.2", "AI Policy", &["policy_enforcement"],
            "direct",
            "Cedar policies ARE the documented AI policy — machine-enforceable, versioned, and auditable."),
        map_control(score, "ISO-6.1", "Risk Assessment", &["audit_trail", "error_handling"],
            "indirect",
            "Audit trail and error tracking provide the DATA for risk assessment. Platform does not perform the assessment itself but provides all operational risk signals."),
        map_control(score, "ISO-6.2", "AI Objectives", &["tool_declaration", "data_classification"],
            "direct",
            "Tool declarations and data classifications define each AI agent's scope and objectives — what it does, what data it handles, and its operational boundaries."),
        map_control(score, "ISO-7.5", "Documented Information", &["audit_trail", "tool_declaration"],
            "direct",
            "Audit trail + tool declarations form a complete documented information set: agent capabilities, actions taken, decisions made, and outcomes."),
        map_control(score, "ISO-8.2", "AI Risk Treatment", &["policy_enforcement", "revocation_capability"],
            "direct",
            "Policies enforce risk controls (deny high-risk actions). Revocation provides the ultimate risk treatment (terminate agent access)."),
        map_control(score, "ISO-8.4", "AI System Lifecycle", &["audit_trail", "revocation_capability"],
            "direct",
            "Audit trail covers the operational lifecycle. Revocation handles decommissioning. Registration handles onboarding. Full lifecycle is instrumented."),
        map_control(score, "ISO-9.1", "Monitoring & Measurement", &["audit_trail", "error_handling"],
            "direct",
            "Continuous monitoring via audit events. Measurement via error rates, denial rates, and coverage percentages — all quantifiable operational metrics."),
        map_control(score, "ISO-9.2", "Internal Audit", &["audit_trail"],
            "direct",
            "The audit trail IS the internal audit record — tamper-evident, time-stamped, and queryable for compliance reviews."),
        map_control(score, "ISO-10.1", "Nonconformity & Corrective Action", &["human_oversight", "revocation_capability"],
            "direct",
            "HITL gates catch nonconformities before they escalate. Revocation provides immediate corrective action (block the nonconforming agent)."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "iso_42001".to_string(),
        framework_name: "ISO/IEC 42001:2023".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn owasp_llm_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "LLM01", "Prompt Injection Prevention", &["policy_enforcement", "error_handling"],
            "indirect",
            "Platform restricts agent tool access via Cedar policies, limiting blast radius of prompt injection. Does NOT inspect or filter prompt content."),
        map_control(score, "LLM02", "Insecure Output Handling", &["policy_enforcement", "audit_trail"],
            "indirect",
            "Agent outputs are logged in audit trail for forensic review. Policy enforcement gates downstream actions. Platform does NOT scan output content for injection/XSS."),
        map_control(score, "LLM03", "Training Data Poisoning Detection", &["data_classification", "audit_trail"],
            "not_assessable",
            "Platform governs agents that USE models — it has no visibility into model training pipelines or training data integrity."),
        map_control(score, "LLM04", "Model Denial of Service Protection", &["error_handling", "policy_enforcement", "revocation_capability"],
            "indirect",
            "Agents can be throttled via policy and killed via revocation (limiting agent-initiated DoS). Platform does NOT protect model infrastructure from external DoS."),
        map_control(score, "LLM05", "Supply-Chain Vulnerabilities (Tool Provenance)", &["tool_declaration", "policy_enforcement"],
            "indirect",
            "Agent tool usage is declared and policy-restricted. Platform does NOT verify tool provenance, code signing, or SBOM integrity."),
        map_control(score, "LLM06", "Sensitive Information Disclosure", &["data_classification", "policy_enforcement"],
            "direct",
            "Data sensitivity is classified per-agent, and Cedar policies gate access based on data class. DLP enforcement blocks sensitive data in responses when active."),
        map_control(score, "LLM07", "Insecure Plugin/Tool Design", &["tool_declaration", "policy_enforcement"],
            "indirect",
            "Tool inventory is maintained and tool access is policy-restricted. Platform does NOT audit the security of tool implementations themselves."),
        map_control(score, "LLM08", "Excessive Agency (Scope Limits)", &["human_oversight", "policy_enforcement", "revocation_capability"],
            "direct",
            "Core platform capability: Cedar policies limit agent scope, HITL gates require human approval for sensitive ops, kill switch provides immediate containment."),
        map_control(score, "LLM09", "Overreliance (Human-in-Loop)", &["human_oversight", "audit_trail"],
            "direct",
            "HITL approval gates ensure human oversight on high-risk decisions. Audit trail provides evidence of human involvement in agent workflows."),
        map_control(score, "LLM10", "Model Theft & Exfiltration Prevention", &["policy_enforcement", "data_classification", "audit_trail"],
            "not_assessable",
            "Platform governs agent behavior, not model hosting. Model weight exfiltration is an infrastructure concern outside the agent governance scope."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "owasp_llm_top10".to_string(),
        framework_name: "OWASP Top 10 for LLM Applications".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn soc2_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "CC6.1", "Logical Access Controls (Agent Permissions)", &["policy_enforcement"],
            "direct",
            "Cedar policies ARE the logical access controls for AI agents — they define exactly which tools and resources each agent can access."),
        map_control(score, "CC6.2", "Agent Registration & Authentication", &["audit_trail", "policy_enforcement"],
            "direct",
            "Every agent has a registered identity (agent_id) and authenticates via JWT. Audit trail proves all actions are attributed to authenticated identities."),
        map_control(score, "CC6.3", "Role-Based Access for AI Agents", &["policy_enforcement", "human_oversight"],
            "direct",
            "Cedar policies implement role-based access (per-agent, per-tool, per-data-class). HITL gates add approval workflows for elevated-privilege operations."),
        map_control(score, "CC6.6", "System Boundary Protection (Agent Scope)", &["policy_enforcement", "tool_declaration"],
            "direct",
            "Agent scope is bounded by declared tools and enforced by Cedar policies. Agents cannot access undeclared tools or exceed policy-defined boundaries."),
        map_control(score, "CC7.2", "System Monitoring (Agent Activity)", &["audit_trail", "error_handling"],
            "direct",
            "Continuous monitoring via ClickHouse audit store — every agent action, policy decision, and error is recorded in real-time."),
        map_control(score, "CC7.3", "Detection of Unauthorized Agent Activities", &["audit_trail", "policy_enforcement"],
            "direct",
            "Policy denials ARE detection of unauthorized activity. Audit trail logs every denied action with the agent ID, attempted action, and denial reason."),
        map_control(score, "CC7.4", "Incident Response (Agent Containment)", &["revocation_capability", "human_oversight"],
            "direct",
            "Kill switch immediately revokes agent access (JWT blocklist). HITL gates can pause workflows. Both are tested operational capabilities."),
        map_control(score, "CC8.1", "Change Management (Agent Policy Updates)", &["audit_trail", "human_oversight"],
            "indirect",
            "Audit trail logs policy changes. HITL can gate policy modifications. However, the platform does not enforce a formal change-approval workflow for policy edits."),
        map_control(score, "CC9.1", "Risk Assessment (AI Agent Risk)", &["policy_enforcement", "data_classification", "error_handling"],
            "indirect",
            "Policies encode risk decisions, data classification identifies sensitivity, and error tracking highlights operational issues. Platform provides risk infrastructure but does not perform formal risk assessments."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "soc2".to_string(),
        framework_name: "SOC 2 Type II".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn hipaa_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "164.308(a)(1)", "Security Management Process", &["policy_enforcement", "audit_trail"],
            "direct",
            "Cedar policies provide documented security rules. Audit trail records all agent actions against ePHI-handling agents."),
        map_control(score, "164.308(a)(3)", "Workforce Security (AI Agent Access to ePHI)", &["policy_enforcement", "human_oversight"],
            "direct",
            "Agent access to ePHI is restricted by Cedar policies. HITL gates require human approval before agents touch sensitive health data."),
        map_control(score, "164.308(a)(4)", "Information Access Management (Agent Scope)", &["policy_enforcement", "data_classification", "tool_declaration"],
            "direct",
            "Agent scope is explicitly defined: data classes declare what data types are accessible, tools declare capabilities, policies enforce boundaries."),
        map_control(score, "164.308(a)(5)", "Security Awareness (Agent Behavior Monitoring)", &["audit_trail", "error_handling"],
            "indirect",
            "Agent behavior is monitored via audit trail and error/denial tracking. Traditional security awareness training does not apply to AI agents — behavioral monitoring is the analog."),
        map_control(score, "164.310(d)(1)", "Device & Media Controls (Agent Data at Rest)", &["data_classification", "policy_enforcement"],
            "indirect",
            "Data sensitivity is classified and access is policy-gated. Platform does NOT directly control encryption-at-rest or physical media disposal — those are infrastructure concerns."),
        map_control(score, "164.312(a)(1)", "Access Control (Agent Authentication)", &["policy_enforcement", "revocation_capability"],
            "direct",
            "Agents authenticate via JWT with registered identities. Cedar policies enforce least-privilege. Revocation immediately terminates agent access."),
        map_control(score, "164.312(b)", "Audit Controls (Agent Action Logging)", &["audit_trail"],
            "direct",
            "All agent actions are logged to ClickHouse audit store with tenant isolation, timestamps, and action details."),
        map_control(score, "164.312(c)(1)", "Integrity (ePHI Integrity During Agent Processing)", &["data_classification", "error_handling"],
            "not_assessable",
            "Platform does NOT verify data integrity during agent processing. It classifies data sensitivity and tracks errors, but cannot guarantee ePHI is not corrupted during agent operations."),
        map_control(score, "164.312(d)", "Person/Entity Authentication (Agent Identity)", &["audit_trail", "policy_enforcement"],
            "direct",
            "Every agent has a registered identity (agent_id + JWT). All audit events are attributed to a specific authenticated agent identity."),
        map_control(score, "164.312(e)(1)", "Transmission Security (Agent Communication)", &["policy_enforcement", "data_classification"],
            "not_assessable",
            "Platform does NOT enforce TLS/encryption on agent-to-service communications. Transport security is an infrastructure concern outside agent governance scope."),
        map_control(score, "164.316(b)", "Documentation (Agent Configuration Records)", &["tool_declaration", "audit_trail", "data_classification"],
            "direct",
            "Complete agent configuration is recorded: declared tools, data classifications, policy decisions, and action history form a comprehensive documentation trail."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "hipaa".to_string(),
        framework_name: "HIPAA Security Rule".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn pci_dss_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "PCI-6.3", "Software Security (Agent Code Integrity)", &["tool_declaration", "policy_enforcement"],
            "not_assessable",
            "Platform maintains tool inventory and restricts access, but does NOT verify tool code integrity, signing, or vulnerability scanning. Code security is outside agent governance scope."),
        map_control(score, "PCI-7", "Restrict Access to Cardholder Data (Agent Scope)", &["policy_enforcement", "data_classification"],
            "direct",
            "Cedar policies restrict which agents can access cardholder-data-classified resources. Data classification identifies PCI-sensitive data categories per agent."),
        map_control(score, "PCI-8", "Identify & Authenticate AI Agent Access", &["audit_trail", "policy_enforcement"],
            "direct",
            "Every agent has a unique identity (agent_id + JWT auth). All access is authenticated and logged with full attribution in the audit trail."),
        map_control(score, "PCI-9.4", "Media Protection (Agent Data Handling)", &["data_classification", "policy_enforcement"],
            "indirect",
            "Data sensitivity is classified and access is policy-gated. Platform does NOT control physical/digital storage media handling — that is infrastructure-level."),
        map_control(score, "PCI-10", "Track & Monitor Agent Access", &["audit_trail", "error_handling"],
            "direct",
            "All agent access events are tracked in ClickHouse with timestamps, agent IDs, actions, and outcomes. Error events flag anomalous activity."),
        map_control(score, "PCI-10.7", "Audit Trail Retention", &["audit_trail"],
            "direct",
            "Audit trail is retained in ClickHouse. Note: free-tier retention is 30 days with auto-purge; enterprise retention is configurable."),
        map_control(score, "PCI-11.5", "Change Detection (Agent Configuration)", &["audit_trail", "human_oversight"],
            "indirect",
            "Audit trail logs configuration changes. HITL can gate modifications. However, platform does not provide file-integrity-monitoring (FIM) style change detection on agent configs."),
        map_control(score, "PCI-12", "Information Security Policy (AI Governance)", &["policy_enforcement", "human_oversight"],
            "direct",
            "Cedar policies ARE the documented, machine-enforceable security policy for AI agents. HITL gates implement the human-approval component of the policy."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "pci_dss".to_string(),
        framework_name: "PCI-DSS v4.0".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn gdpr_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "GDPR-5", "Principles (Lawfulness, Fairness, Transparency)", &["audit_trail", "tool_declaration"],
            "direct",
            "Transparency achieved via declared tool capabilities and complete audit trail of agent actions. Data subjects can see what agents do and how."),
        map_control(score, "GDPR-13", "Information to Data Subject (Agent Disclosure)", &["tool_declaration", "audit_trail"],
            "indirect",
            "Agent capabilities and action history are documented. However, platform does not directly generate Art.13 privacy notices or data subject disclosures — that requires integration with your privacy management."),
        map_control(score, "GDPR-22", "Automated Decision-Making (Agent Autonomy Limits)", &["human_oversight", "policy_enforcement"],
            "direct",
            "HITL gates ensure human involvement in significant automated decisions. Policies limit agent autonomy scope. Directly addresses Art.22 right to human intervention."),
        map_control(score, "GDPR-25", "Data Protection by Design & Default", &["data_classification", "policy_enforcement"],
            "direct",
            "Data classification at agent registration implements privacy-by-design. Policies default to least-privilege access — agents only access data classes they need."),
        map_control(score, "GDPR-30", "Records of Processing Activities (Agent Logs)", &["audit_trail"],
            "direct",
            "Audit trail IS the record of processing activities: who (agent_id), what (action), when (timestamp), why (policy decision), and on what data class."),
        map_control(score, "GDPR-32", "Security of Processing", &["policy_enforcement", "revocation_capability"],
            "direct",
            "Policy enforcement provides access controls. Revocation provides immediate containment. Together they ensure ongoing security of processing by AI agents."),
        map_control(score, "GDPR-33", "Breach Notification (Agent Incident Detection)", &["audit_trail", "error_handling", "revocation_capability"],
            "indirect",
            "Audit trail + error tracking enable breach DETECTION. Revocation enables CONTAINMENT. Platform does NOT automate 72-hour notification to supervisory authorities — that requires a separate incident response workflow."),
        map_control(score, "GDPR-35", "Data Protection Impact Assessment (AI Agents)", &["data_classification", "human_oversight"],
            "indirect",
            "Data classification and HITL requirements provide INPUTS to a DPIA. Platform does not perform the impact assessment itself — it provides the risk data an assessor needs."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "gdpr".to_string(),
        framework_name: "GDPR / ePrivacy".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn fedramp_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "AC-2", "Account Management", &["policy_enforcement", "revocation_capability"],
            "direct",
            "Agent accounts are managed via registration/revocation lifecycle. Policies enforce access boundaries. Revocation disables accounts immediately."),
        map_control(score, "AU-2", "Audit Events", &["audit_trail"],
            "direct",
            "All agent actions generate audit events in ClickHouse — directly satisfies AU-2 auditable event requirements."),
        map_control(score, "AU-6", "Audit Review & Analysis", &["audit_trail", "error_handling"],
            "direct",
            "Audit data is queryable for review. Error tracking highlights anomalies for analysis. Governance scoring provides ongoing automated review."),
        map_control(score, "AU-11", "Audit Record Retention", &["audit_trail"],
            "direct",
            "Audit records are retained in ClickHouse. Free tier: 30 days. Enterprise: configurable retention period."),
        map_control(score, "CM-3", "Configuration Change Control", &["audit_trail", "human_oversight"],
            "indirect",
            "Audit trail logs configuration changes. HITL can gate policy modifications. Platform does not enforce a formal CM board workflow — it provides the tooling for one."),
        map_control(score, "IR-4", "Incident Handling", &["revocation_capability", "human_oversight"],
            "direct",
            "Kill switch provides immediate incident containment (revoke agent access). HITL enables escalation workflows. Platform directly supports IR-4 containment and eradication."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "fedramp".to_string(),
        framework_name: "FedRAMP Moderate".to_string(),
        controls,
        compliance_pct: pct,
    }
}

fn dora_mapping(score: &GovernanceScore) -> FrameworkMapping {
    let controls = vec![
        map_control(score, "DORA-5", "ICT Risk Management", &["policy_enforcement", "error_handling"],
            "direct",
            "Cedar policies implement ICT risk management for AI agents. Error tracking provides operational risk monitoring. Together they form the risk management framework."),
        map_control(score, "DORA-6", "ICT Systems, Protocols & Tools", &["tool_declaration", "policy_enforcement"],
            "direct",
            "Tool declarations inventory all ICT tools agents interact with. Policies govern protocols and access. Full operational scope visibility."),
        map_control(score, "DORA-9", "Detection", &["audit_trail", "error_handling"],
            "direct",
            "Audit trail enables anomaly detection. Error handling surfaces failures. Policy denials detect unauthorized activity in real-time."),
        map_control(score, "DORA-10", "Response & Recovery", &["revocation_capability", "human_oversight"],
            "direct",
            "Kill switch provides immediate response (containment). HITL enables coordinated recovery decisions. Both are operational incident response capabilities."),
        map_control(score, "DORA-11", "Backup Policies", &["audit_trail"],
            "indirect",
            "Audit trail retention provides operational records backup. Platform does NOT manage backup/restore of customer data or system state — that is infrastructure-level."),
    ];
    let pct = framework_compliance_pct(&controls);
    FrameworkMapping {
        framework_id: "dora".to_string(),
        framework_name: "DORA (Digital Operational Resilience)".to_string(),
        controls,
        compliance_pct: pct,
    }
}

/// Scope filter for report generation.
#[derive(Debug, Deserialize)]
pub enum ReportScope {
    /// All active agents in the tenant.
    All,
    /// A single agent by ID.
    Agent(String),
}

/// Full compliance report output.
#[derive(Debug, Serialize)]
pub struct ComplianceReport {
    pub report_id: String,
    pub generated_at: String,
    pub scope: String,
    pub scope_detail: String,
    pub window_days: i64,
    pub governance_score: GovernanceScore,
    pub framework_mappings: Vec<FrameworkMapping>,
    pub agent_gaps: Vec<AgentGap>,
    pub summary: ReportSummary,
}

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    pub total_agents: i64,
    pub agents_compliant: i64,
    pub agents_at_risk: i64,
    pub top_gaps: Vec<String>,
    pub frameworks_passing: usize,
    pub frameworks_total: usize,
}

/// Generate a full compliance report, optionally scoped to a single agent.
pub async fn generate_compliance_report(
    pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    tenant_id: &str,
    window_days: i64,
    scope: &ReportScope,
) -> Result<ComplianceReport, sqlx::Error> {
    let now = Utc::now();
    let report_id = format!("CR-{}", now.format("%Y%m%d-%H%M%S"));

    // Determine scope filter
    let (scope_label, scope_detail) = match scope {
        ReportScope::All => ("all".to_string(), "All active agents".to_string()),
        ReportScope::Agent(id) => ("agent".to_string(), format!("Agent: {}", id)),
    };

    // Compute governance score (uses full tenant for scoring baseline)
    let governance_score =
        compute_governance_score(pool, audit_store, tenant_id, window_days).await?;

    // Compute framework mappings
    let framework_mappings = compute_framework_mappings(&governance_score);

    // Compute agent gaps (scoped)
    let agent_gaps = match scope {
        ReportScope::All => compute_agent_gaps(pool, audit_store, tenant_id, window_days).await?,
        ReportScope::Agent(id) => {
            let all = compute_agent_gaps(pool, audit_store, tenant_id, window_days).await?;
            all.into_iter().filter(|a| a.agent_id == *id).collect()
        }
    };

    // Compute summary
    let total_agents = agent_gaps.len() as i64;
    let agents_compliant = agent_gaps.iter().filter(|a| a.overall_score >= 80).count() as i64;
    let agents_at_risk = agent_gaps.iter().filter(|a| a.overall_score < 60).count() as i64;

    // Identify top gaps across the fleet
    let mut gap_counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for agent in &agent_gaps {
        if !agent.audit_trail {
            *gap_counts.entry("Audit Trail").or_default() += 1;
        }
        if !agent.policy_enforced {
            *gap_counts.entry("Policy Enforcement").or_default() += 1;
        }
        if !agent.hitl_configured {
            *gap_counts.entry("Human Oversight").or_default() += 1;
        }
        if !agent.data_classified {
            *gap_counts.entry("Data Classification").or_default() += 1;
        }
        if !agent.tools_declared {
            *gap_counts.entry("Tool Declaration").or_default() += 1;
        }
    }
    let mut sorted_gaps: Vec<_> = gap_counts.into_iter().collect();
    sorted_gaps.sort_by_key(|b| std::cmp::Reverse(b.1));
    let top_gaps: Vec<String> = sorted_gaps
        .into_iter()
        .take(3)
        .map(|(name, count)| format!("{} ({} agents)", name, count))
        .collect();

    let frameworks_passing = framework_mappings
        .iter()
        .filter(|f| f.compliance_pct >= 80.0)
        .count();

    let summary = ReportSummary {
        total_agents,
        agents_compliant,
        agents_at_risk,
        top_gaps,
        frameworks_passing,
        frameworks_total: framework_mappings.len(),
    };

    Ok(ComplianceReport {
        report_id,
        generated_at: now.to_rfc3339(),
        scope: scope_label,
        scope_detail,
        window_days,
        governance_score,
        framework_mappings,
        agent_gaps,
        summary,
    })
}

fn all_framework_ids() -> Vec<String> {
    vec![
        "eu_ai_act".to_string(),
        "nist_ai_rmf".to_string(),
        "iso_42001".to_string(),
        "owasp_llm_top10".to_string(),
        "soc2".to_string(),
        "hipaa".to_string(),
        "pci_dss".to_string(),
        "gdpr".to_string(),
        "fedramp".to_string(),
        "dora".to_string(),
    ]
}

fn empty_categories() -> Vec<CategoryScore> {
    vec![
        CategoryScore {
            id: "audit_trail".to_string(),
            label: "Audit Trail".to_string(),
            score: 0.0,
            max_score: 20.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: Some(0),
                total_relevant: Some(0),
                events_count: Some(0),
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![
                "No active agents found. Register agents to begin compliance tracking.".to_string(),
            ],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "policy_enforcement".to_string(),
            label: "Policy Enforcement".to_string(),
            score: 0.0,
            max_score: 20.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: Some(0),
                total_relevant: Some(0),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "revocation_capability".to_string(),
            label: "Revocation Capability".to_string(),
            score: 0.0,
            max_score: 15.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: None,
                total_relevant: None,
                events_count: Some(0),
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "human_oversight".to_string(),
            label: "Human Oversight".to_string(),
            score: 0.0,
            max_score: 15.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: None,
                total_relevant: Some(0),
                events_count: None,
                deny_events: None,
                hitl_requests: Some(0),
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "error_handling".to_string(),
            label: "Error Handling".to_string(),
            score: 0.0,
            max_score: 10.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: None,
                total_relevant: Some(0),
                events_count: None,
                deny_events: Some(0),
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "data_classification".to_string(),
            label: "Data Classification".to_string(),
            score: 0.0,
            max_score: 10.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: Some(0),
                total_relevant: Some(0),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
        CategoryScore {
            id: "tool_declaration".to_string(),
            label: "Tool Declaration".to_string(),
            score: 0.0,
            max_score: 10.0,
            status: "fail".to_string(),
            coverage_pct: 0.0,
            details: CategoryDetails {
                agents_covered: Some(0),
                total_relevant: Some(0),
                events_count: None,
                deny_events: None,
                hitl_requests: None,
                extra: None,
            },
            recommendations: vec![],
            satisfied_control_ids: Vec::new(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grade_boundaries() {
        assert_eq!(grade_from_score(100), "A");
        assert_eq!(grade_from_score(90), "A");
        assert_eq!(grade_from_score(89), "B");
        assert_eq!(grade_from_score(80), "B");
        assert_eq!(grade_from_score(79), "C");
        assert_eq!(grade_from_score(70), "C");
        assert_eq!(grade_from_score(69), "D");
        assert_eq!(grade_from_score(60), "D");
        assert_eq!(grade_from_score(59), "F");
        assert_eq!(grade_from_score(0), "F");
    }

    #[test]
    fn status_thresholds() {
        assert_eq!(status_from_coverage(80.0), "pass");
        assert_eq!(status_from_coverage(100.0), "pass");
        assert_eq!(status_from_coverage(79.9), "warning");
        assert_eq!(status_from_coverage(50.0), "warning");
        assert_eq!(status_from_coverage(49.9), "fail");
        assert_eq!(status_from_coverage(0.0), "fail");
    }

    #[test]
    fn all_frameworks_present() {
        let ids = all_framework_ids();
        assert_eq!(ids.len(), 10);
        assert!(ids.contains(&"eu_ai_act".to_string()));
        assert!(ids.contains(&"nist_ai_rmf".to_string()));
        assert!(ids.contains(&"iso_42001".to_string()));
        assert!(ids.contains(&"owasp_llm_top10".to_string()));
        assert!(ids.contains(&"soc2".to_string()));
        assert!(ids.contains(&"hipaa".to_string()));
        assert!(ids.contains(&"pci_dss".to_string()));
        assert!(ids.contains(&"gdpr".to_string()));
        assert!(ids.contains(&"fedramp".to_string()));
        assert!(ids.contains(&"dora".to_string()));
    }

    #[test]
    fn empty_categories_count() {
        assert_eq!(empty_categories().len(), 7);
    }

    // ── Compliance Redesign QA ───────────────────────────────────────────

    fn synthetic_score(coverages: &[(&str, f64)]) -> GovernanceScore {
        let categories = coverages
            .iter()
            .map(|(id, pct)| CategoryScore {
                id: id.to_string(),
                label: id.to_string(),
                score: 0.0,
                max_score: 10.0,
                coverage_pct: *pct,
                status: status_from_coverage(*pct),
                recommendations: vec![],
                details: CategoryDetails::default(),
                satisfied_control_ids: vec![],
            })
            .collect();
        GovernanceScore {
            score: 0,
            grade: "F".to_string(),
            window_days: 7,
            total_active_agents: 0,
            categories,
            frameworks_mapped: vec![],
            computed_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    #[test]
    fn category_score_pct_returns_zero_for_missing_category() {
        let s = synthetic_score(&[("audit_trail", 90.0)]);
        assert_eq!(category_score_pct(&s, "audit_trail"), 90.0);
        // Missing category must return 0.0, not panic — defensive
        // contract that downstream framework-mapping code depends on.
        assert_eq!(category_score_pct(&s, "nonexistent_category"), 0.0);
    }

    #[test]
    fn status_from_coverage_pass_warning_fail_boundaries() {
        // Hard boundaries: 80% is pass, 79.9 is warning, 50 is
        // warning, 49.9 is fail. Auditors care about the exact
        // threshold because a 79% category appearing on the
        // dashboard as "pass" misrepresents reality.
        assert_eq!(status_from_coverage(80.0), "pass");
        assert_eq!(status_from_coverage(79.999), "warning");
        assert_eq!(status_from_coverage(50.0), "warning");
        assert_eq!(status_from_coverage(49.999), "fail");
    }

    #[test]
    fn grade_from_score_handles_above_max() {
        // The dashboard sums per-category scores into a single u8.
        // Float-rounding has historically pushed the total slightly
        // above 100; verify the grade fn clamps to "A" rather than
        // mis-categorising 101 as a worse grade.
        assert_eq!(grade_from_score(101), "A");
        assert_eq!(grade_from_score(255), "A");
    }

    #[test]
    fn empty_categories_have_zero_coverage_and_fail_status() {
        // The empty-tenant branch returns `empty_categories()` from
        // compute_governance_score — every category must read as
        // 0% coverage + fail so the UI's `isEmptyState` check
        // doesn't accidentally render "All clear" for a tenant
        // that hasn't onboarded any agents.
        for c in empty_categories() {
            assert_eq!(c.coverage_pct, 0.0);
            assert_eq!(c.status, "fail");
        }
    }
}
