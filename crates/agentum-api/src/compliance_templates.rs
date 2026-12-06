//! Auditor-facing compliance report generators.
//!
//! # What this module does
//!
//! Produces SOC 2 / HIPAA / PCI-DSS / GDPR / FedRAMP report bodies
//! consumable by external auditors. Each report enumerates the
//! framework's relevant controls, marks each one with its actual
//! status (not "Enforced" by default), and attaches real evidence
//! counts pulled from the audit pipeline.
//!
//! # What changed
//!
//! Before this rewrite, each framework had a hand-written generator
//! function (`generate_soc2`, `generate_hipaa`, `generate_pci_dss`)
//! with:
//!   - Hardcoded control IDs (no shared taxonomy with the rest of
//!     the compliance code — `compliance_scoring.rs` used different
//!     prefixes, `profiles.rs` used a third).
//!   - Boilerplate `ControlStatus::Enforced` on most controls even
//!     when no machinery actually enforced them. SOC 2 CC6.2/CC6.3
//!     were unconditional Pass without any backing query.
//!   - Audit event counts queried directly against the Postgres
//!     `audit_events` table via `sqlx::query_scalar(...).fetch_one(pool)`
//!     — but production audit data lives in ClickHouse. Production
//!     reports showed near-zero counts because the queries hit the
//!     wrong database (the same bug that was fixed in
//!     `compliance_scoring.rs` but missed here).
//!   - `HIPAA-164.312(e)(1)` (Transmission Security) reported as
//!     `Enforced` with evidence "TLS enforced via gateway MITM proxy"
//!     — but the MITM proxy crate is out-of-scope for v1.
//!     False compliance claim that would fail an
//!     auditor's verification.
//!   - HIPAA PHI detection used `tool LIKE '%phi%' OR resource LIKE
//!     '%phi%'` — agent-controlled string match, trivially gamed.
//!
//! After:
//!   - All three reports are produced by a single registry-driven
//!     function `generate_report_from_profile` that walks the
//!     `ProfileSpec.controls` registry from `agentum-compliance`.
//!     Adding a new profile → automatic report; renaming a control
//!     → compiler error.
//!   - Each control's report status comes from the authoritative
//!     `ControlStatus` on `ControlSpec` (Enforced / Configured /
//!     Aspirational / CustomerResponsibility / NotImplemented), not
//!     a per-call ad-hoc choice. The auditor sees the truth.
//!   - Evidence counts route through `AuditStore::count_governance_events`
//!     against ClickHouse — same path as the scoring fix.
//!   - The three legacy entry points (`generate_soc2 / hipaa /
//!     pci_dss`) remain as thin wrappers that call the registry
//!     function with the matching profile, so existing route
//!     handlers continue to work without signature changes.

use std::sync::Arc;

use agentum_audit::{AuditStore, GovernanceCountFilter};
use agentum_compliance::{profile_spec, ComplianceProfile, ControlStatus};
use chrono::Utc;
use serde::Serialize;
use sqlx::AnyPool;

/// One control's report section.
///
/// `control_id` and `control_name` come from the `ControlSpec` registry
/// so the wire form matches `effective_control_ids` returned by
/// `GET /admin/tenant-settings/:id` — auditors get a single ID format
/// across every endpoint.
#[derive(Debug, Serialize)]
pub struct ComplianceSection {
    pub control_id: String,
    pub control_name: String,
    /// Per-period assessment: Pass / Fail / NeedsReview / NotApplicable.
    /// Derived from the control's `ControlStatus` and its evidence
    /// count for the period.
    pub status: ComplianceStatus,
    /// Authoritative status of the control as documented by the
    /// platform — matches `agentum_compliance::ControlStatus`.
    pub control_status: ControlStatus,
    pub evidence: Vec<String>,
    pub findings: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceStatus {
    Pass,
    Fail,
    NotApplicable,
    NeedsReview,
}

#[derive(Debug, Serialize)]
pub struct ComplianceReport {
    pub framework: String,
    pub generated_at: String,
    pub period_start: String,
    pub period_end: String,
    pub window_days: i64,
    pub sections: Vec<ComplianceSection>,
    pub summary: ComplianceSummary,
}

#[derive(Debug, Serialize)]
pub struct ComplianceSummary {
    pub total_controls: usize,
    pub passed: usize,
    pub failed: usize,
    pub needs_review: usize,
    pub not_applicable: usize,
}

impl ComplianceReport {
    fn summarize(sections: &[ComplianceSection]) -> ComplianceSummary {
        ComplianceSummary {
            total_controls: sections.len(),
            passed: sections
                .iter()
                .filter(|s| s.status == ComplianceStatus::Pass)
                .count(),
            failed: sections
                .iter()
                .filter(|s| s.status == ComplianceStatus::Fail)
                .count(),
            needs_review: sections
                .iter()
                .filter(|s| s.status == ComplianceStatus::NeedsReview)
                .count(),
            not_applicable: sections
                .iter()
                .filter(|s| s.status == ComplianceStatus::NotApplicable)
                .count(),
        }
    }

    /// Render the report as CSV for download by auditors. The columns
    /// match the JSON shape so downstream tooling can use either.
    pub fn to_csv(&self) -> String {
        let mut csv = String::from(
            "control_id,control_name,status,control_status,evidence_count,findings_count\n",
        );
        for section in &self.sections {
            csv.push_str(&format!(
                "\"{}\",\"{}\",{},{},{},{}\n",
                section.control_id.replace('"', "\"\""),
                section.control_name.replace('"', "\"\""),
                match section.status {
                    ComplianceStatus::Pass => "pass",
                    ComplianceStatus::Fail => "fail",
                    ComplianceStatus::NotApplicable => "not_applicable",
                    ComplianceStatus::NeedsReview => "needs_review",
                },
                section.control_status.as_str(),
                section.evidence.len(),
                section.findings.len(),
            ));
        }
        csv
    }
}

/// Generate a compliance report for any profile, driven by the
/// `ControlSpec` registry. Single source of truth for every framework.
///
/// Evidence counts come from ClickHouse via the audit_store trait —
/// the same path used by `compliance_scoring.rs`.
///
/// For each control:
///   - **`ControlStatus::Enforced`** + evidence_count > 0 →
///     `Pass`. The control is actively enforced and the period shows
///     it firing.
///   - **`ControlStatus::Enforced`** + evidence_count == 0 →
///     `NeedsReview`. Enforced controls SHOULD have evidence; zero
///     events in a window is a signal worth explaining (idle period?
///     misconfiguration?).
///   - **`ControlStatus::Configured`** → `NeedsReview`. Config-time
///     check exists; auditor must verify the runtime state matches.
///   - **`ControlStatus::Aspirational`** → `NeedsReview`. Listed for
///     framework completeness; manual operator process required.
///   - **`ControlStatus::CustomerResponsibility`** → `NotApplicable`
///     to the platform. The customer must demonstrate enforcement
///     separately.
///   - **`ControlStatus::NotImplemented`** → `Fail`. Honest: the
///     platform claims neither configuration nor runtime check.
pub async fn generate_report_from_profile(
    audit_store: &Arc<dyn AuditStore>,
    days: i64,
    tenant_id: &str,
    profile: ComplianceProfile,
) -> ComplianceReport {
    let spec = profile_spec(profile);
    let period_end = Utc::now();
    let period_start = period_end - chrono::Duration::days(days);

    let mut sections = Vec::with_capacity(spec.controls.len());
    for control in spec.controls {
        // Count evidence events for this control. Empty
        // `evidence_event_types` means "any event in the tenant +
        // window constitutes evidence of the audit pipeline existing"
        // — that maps to a `&[]` event_types filter on the trait.
        let evidence_count = audit_store
            .count_governance_events(&GovernanceCountFilter {
                tenant_id,
                agent_id: None,
                start_ts: period_start,
                end_ts: Some(period_end),
                event_types: control.evidence_event_types,
                require_policy_hash: false,
                min_risk_score: None,
                event_type_or_risk: false,
                distinct_agents: false,
                restrict_to_agent_ids: &[],
            })
            .await
            // The auditor would rather see a 0-count than a 500 on a
            // transient ClickHouse hiccup; fail-SAFE to 0 and let the
            // status logic mark it `NeedsReview`. The metric counter
            // emitted by AuditStore::count_governance_events on error
            // is the observability hook for operations.
            .unwrap_or(0);

        let status = derive_status_from_control(control.status, evidence_count);
        let evidence = build_evidence_text(control, evidence_count);
        let findings = build_findings(control, evidence_count);

        sections.push(ComplianceSection {
            control_id: control.id.as_str().to_string(),
            control_name: control.description.to_string(),
            status,
            control_status: control.status,
            evidence,
            findings,
        });
    }

    let summary = ComplianceReport::summarize(&sections);
    ComplianceReport {
        framework: spec.framework.to_string(),
        generated_at: period_end.to_rfc3339(),
        period_start: period_start.to_rfc3339(),
        period_end: period_end.to_rfc3339(),
        window_days: days,
        sections,
        summary,
    }
}

/// Derive a per-period `ComplianceStatus` from the control's
/// authoritative status and its evidence count in the window. See
/// the doc-comment on `generate_report_from_profile` for the matrix.
fn derive_status_from_control(
    control_status: ControlStatus,
    evidence_count: u64,
) -> ComplianceStatus {
    match control_status {
        ControlStatus::Enforced => {
            if evidence_count > 0 {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::NeedsReview
            }
        }
        ControlStatus::Configured => ComplianceStatus::NeedsReview,
        ControlStatus::Aspirational => ComplianceStatus::NeedsReview,
        ControlStatus::CustomerResponsibility => ComplianceStatus::NotApplicable,
        ControlStatus::NotImplemented => ComplianceStatus::Fail,
    }
}

/// Build the human-readable evidence text. Includes the count and a
/// status-specific note explaining what the auditor should look for.
fn build_evidence_text(
    control: &agentum_compliance::ControlSpec,
    evidence_count: u64,
) -> Vec<String> {
    let mut evidence = Vec::new();

    let event_label = if control.evidence_event_types.is_empty() {
        "audit events in tenant".to_string()
    } else {
        format!(
            "events matching [{}]",
            control.evidence_event_types.join(", ")
        )
    };
    evidence.push(format!(
        "Evidence count for period: {evidence_count} {event_label}"
    ));

    match control.status {
        ControlStatus::Enforced => {
            evidence.push(
                "Runtime check enforces this control; events listed above are direct \
                 evidence of operation."
                    .to_string(),
            );
        }
        ControlStatus::Configured => {
            evidence.push(
                "Config-time floor enforced (validate_override rejects loosening); \
                 runtime is operator's responsibility to verify against this evidence."
                    .to_string(),
            );
        }
        ControlStatus::Aspirational => {
            evidence.push(
                "Listed for framework completeness; no platform machinery actively \
                 enforces. Auditor should verify the customer's external process."
                    .to_string(),
            );
        }
        ControlStatus::CustomerResponsibility => {
            evidence.push(
                "Customer-side responsibility — platform cannot enforce. Auditor \
                 should verify deployment topology and external controls."
                    .to_string(),
            );
        }
        ControlStatus::NotImplemented => {
            evidence.push(
                "Platform does NOT yet implement this control. Listed for honesty \
                 so the auditor is not misled. Tracking ticket attached in \
                 documentation."
                    .to_string(),
            );
        }
    }

    evidence
}

/// Build operator-facing findings (alerts that an auditor would flag).
fn build_findings(control: &agentum_compliance::ControlSpec, evidence_count: u64) -> Vec<String> {
    let mut findings = Vec::new();
    // An Enforced control with zero events in a non-trivial window is
    // a signal worth surfacing — either the system is idle (benign)
    // or the enforcement path is misconfigured (concerning).
    if matches!(control.status, ControlStatus::Enforced) && evidence_count == 0 {
        findings.push(format!(
            "Control {} is marked Enforced but produced zero evidence events in the period — \
             verify the enforcement path is wired (or confirm the period was genuinely idle).",
            control.id.as_str()
        ));
    }
    // NotImplemented controls always produce a finding so the auditor
    // sees the platform gap explicitly.
    if matches!(control.status, ControlStatus::NotImplemented) {
        findings.push(format!(
            "Control {} is NotImplemented on this platform version. The customer \
             must satisfy this control through external means or accept the gap.",
            control.id.as_str()
        ));
    }
    findings
}

// ─── Legacy entry points (thin wrappers) ──────────────────────────────────────

/// Generate a SOC 2 Type II report. Thin wrapper around the
/// registry-driven [`generate_report_from_profile`] so existing
/// route handlers keep working.
pub async fn generate_soc2(
    _pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    days: i64,
    tenant_id: &str,
) -> ComplianceReport {
    generate_report_from_profile(audit_store, days, tenant_id, ComplianceProfile::Standard).await
}

/// Generate a PCI-DSS v4.0 report.
pub async fn generate_pci_dss(
    _pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    days: i64,
    tenant_id: &str,
) -> ComplianceReport {
    generate_report_from_profile(audit_store, days, tenant_id, ComplianceProfile::PciDss).await
}

/// Generate a HIPAA Security Rule report.
pub async fn generate_hipaa(
    _pool: &AnyPool,
    audit_store: &Arc<dyn AuditStore>,
    days: i64,
    tenant_id: &str,
) -> ComplianceReport {
    generate_report_from_profile(audit_store, days, tenant_id, ComplianceProfile::Hipaa).await
}
