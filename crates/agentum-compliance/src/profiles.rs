//! Built-in compliance profile catalog.
//!
//! Each [`ComplianceProfile`] resolves to a [`ProfileSpec`] describing
//! the minimum posture — masking defaults, retention floor, required
//! audit fields, required alert rules. Tenants can **tighten** the spec
//! via `tenant_settings.compliance_overrides` (see the crate root for
//! the merge semantics) but cannot loosen it.
//!
//! The six profiles intentionally mirror the plan's table. Adding a new
//! framework means:
//!   1. Add a variant here and a match arm in [`profile_spec`].
//!   2. Add the canonical `"name"` to [`ALL_PROFILES`].
//!   3. Extend the dashboard selector if it surfaces profile names.

use agentum_audit::{AnomalyRule, MaskingMode};
use serde::{Deserialize, Serialize};

use crate::controls::{ControlId, ControlSpec, ControlStatus, ScoreCategory};

// Shared evidence-event lists for the common control-evidence shapes.
// Centralising these makes "what counts as evidence" obvious on review.
// Add new shapes here as new controls reference them, rather than
// inlining strings in each ControlSpec.
const EVIDENCE_AUDIT_PIPELINE: &[&str] = &[]; // any event → evidence of pipeline existence
const EVIDENCE_POLICY_DECISIONS: &[&str] = &["policy_allow", "policy_deny"];
const EVIDENCE_AUTH: &[&str] = &["auth_succeeded", "auth_failed", "session_created"];
const EVIDENCE_REVOCATION: &[&str] = &[
    "agent_suspended",
    "emergency_revocation",
    "state_transition",
];

/// The built-in compliance postures. Parse via [`FromStr`]; activate via
/// the `PUT /admin/tenant-settings/:tenant_id` handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceProfile {
    /// SOC 2 Type II baseline. PII → HMAC for equality-preserving
    /// correlation without exposing cleartext. 1-year hot / 7-year cold.
    Standard,
    /// HIPAA Security Rule (45 CFR §164.312). PHI + PII → reversible
    /// encryption so authorised responders can investigate breaches.
    /// 6-year retention (§164.530(j)).
    Hipaa,
    /// PCI-DSS v4.0. Cardholder data → tokenize. PII → HMAC. 1-year hot /
    /// 3-year cold.
    PciDss,
    /// GDPR + ePrivacy. PII → per-subject encryption so crypto-shredding
    /// supports right-to-erasure. Retention is per-purpose — the defaults
    /// below are conservative starting points.
    Gdpr,
    /// FedRAMP Moderate (NIST SP 800-53). All fields → encrypt. 3-year
    /// retention (per AU-11).
    Fedramp,
    /// Dev / staging default. Everything is plaintext; 90-day retention.
    /// Do NOT activate in production tenants.
    Minimal,
}

impl ComplianceProfile {
    /// Wire-format name (`"hipaa"`, `"pci_dss"`, …). Matches the serde
    /// rename rule.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Hipaa => "hipaa",
            Self::PciDss => "pci_dss",
            Self::Gdpr => "gdpr",
            Self::Fedramp => "fedramp",
            Self::Minimal => "minimal",
        }
    }
}

impl std::str::FromStr for ComplianceProfile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "standard" => Ok(Self::Standard),
            "hipaa" => Ok(Self::Hipaa),
            "pci_dss" => Ok(Self::PciDss),
            "gdpr" => Ok(Self::Gdpr),
            "fedramp" => Ok(Self::Fedramp),
            "minimal" => Ok(Self::Minimal),
            other => Err(format!(
                "unknown compliance profile '{other}' — accepted: {}",
                ALL_PROFILE_NAMES.join(", ")
            )),
        }
    }
}

/// Wire-format list of every accepted profile name. Used by the API to
/// render a clear error on a bad activation request.
pub const ALL_PROFILE_NAMES: &[&str] =
    &["standard", "hipaa", "pci_dss", "gdpr", "fedramp", "minimal"];

/// Every profile variant, in declaration order. Handy for iteration in
/// tests and the dashboard.
pub const ALL_PROFILES: &[ComplianceProfile] = &[
    ComplianceProfile::Standard,
    ComplianceProfile::Hipaa,
    ComplianceProfile::PciDss,
    ComplianceProfile::Gdpr,
    ComplianceProfile::Fedramp,
    ComplianceProfile::Minimal,
];

/// Immutable description of a compliance profile. Field lists use
/// `&'static` so the spec is zero-cost to look up and never depends on
/// allocation.
#[derive(Debug, Clone)]
pub struct ProfileSpec {
    /// Wire-format profile name (same as [`ComplianceProfile::as_str`]).
    pub name: &'static str,
    /// Human-readable framework label (e.g. `"HIPAA Security Rule"`).
    /// Used by the dashboard.
    pub framework: &'static str,
    /// Short description shown in the profile picker.
    pub description: &'static str,
    /// Per-field masking floors. Keys follow `MaskingPolicy.fields`
    /// conventions (`user_email`, `user_id`, `resource_id`,
    /// `detail.source_ip`, …).
    pub masking_defaults: &'static [(&'static str, MaskingMode)],
    /// Catch-all mode for any field not in `masking_defaults`.
    pub masking_global_default: MaskingMode,
    /// Mode for `detail.<leaf>` strings the Stage-1 PII scanner flagged.
    pub detail_pii_mode: MaskingMode,
    /// Minimum hot-tier retention in days. Tenants may tighten (increase).
    pub retention_hot_days: u32,
    /// Minimum cold-tier retention in days. Tenants may tighten (increase).
    pub retention_cold_days: u32,
    /// Audit fields that MUST be populated on every event. Validated at
    /// activation time; missing required fields surface as a warning on
    /// the activation response.
    pub required_audit_fields: &'static [&'static str],
    /// Alert rules that MUST be enabled for this profile.
    ///
    /// Strongly typed: every entry is a real `AnomalyRule` variant
    /// (compile-checked). `effective_required_alerts` maps to canonical
    /// names via `AnomalyRule::name()` for wire compatibility.
    pub required_alerts: &'static [AnomalyRule],

    /// Typed control specifications this profile satisfies (replaces
    /// the prior `control_ids: &[&str]` field).
    ///
    /// Each entry carries:
    ///   - `id`: canonical control identifier (`SOC2-CC6.1` style)
    ///   - `framework`, `description`: human-readable metadata
    ///   - `status`: honest assessment of what the system delivers —
    ///     `Enforced`, `Configured`, `Aspirational`,
    ///     `CustomerResponsibility`, or `NotImplemented`. The whole
    ///     point of the typed status is that auditors and operators
    ///     see the truth, not aspirational strings claiming
    ///     enforcement that doesn't exist.
    ///   - `satisfied_by`: which scoring categories contribute
    ///     evidence toward this control. Empty when the control isn't
    ///     scored — we list it for framework completeness but don't
    ///     claim coverage.
    ///   - `evidence_event_types`: audit event types that constitute
    ///     evidence for this control. Used by the evidence-pack
    ///     endpoint to filter the event stream on `control_ids`.
    ///
    /// Empty for profiles with no formal framework (`Minimal`).
    pub controls: &'static [ControlSpec],
}

/// Resolve a [`ComplianceProfile`] to its [`ProfileSpec`].
pub fn profile_spec(profile: ComplianceProfile) -> &'static ProfileSpec {
    match profile {
        ComplianceProfile::Standard => &STANDARD,
        ComplianceProfile::Hipaa => &HIPAA,
        ComplianceProfile::PciDss => &PCI_DSS,
        ComplianceProfile::Gdpr => &GDPR,
        ComplianceProfile::Fedramp => &FEDRAMP,
        ComplianceProfile::Minimal => &MINIMAL,
    }
}

/// Look up a [`ControlSpec`] by its canonical ID string across every
/// profile in the registry. Returns `None` for unknown IDs.
///
/// The evidence-pack endpoint accepts `control_ids` and uses this to map
/// each ID to its evidence event types so the returned bundle is actually
/// filtered to control-relevant events.
///
/// Walks all 6 profiles' control lists. Linear, but the total
/// control count is ~40 — fast enough for the per-request use case.
/// If a control appears in multiple profiles (e.g. shared cross-
/// framework controls in the future), the first match wins; identity
/// is by ID, so the metadata is the same.
pub fn lookup_control(id: &str) -> Option<&'static crate::controls::ControlSpec> {
    for profile in ALL_PROFILES {
        let spec = profile_spec(*profile);
        for control in spec.controls {
            if control.id.as_str() == id {
                return Some(control);
            }
        }
    }
    None
}

// ─── Profile catalog ────────────────────────────────────────────────────────

/// SOC 2 baseline. What every production tenant gets by default.
/// Mirrors `MaskingPolicy::standard_default` in agentum-audit.
static STANDARD: ProfileSpec = ProfileSpec {
    name: "standard",
    framework: "SOC 2 Type II",
    description:
        "Default SOC 2 baseline. PII is HMAC-correlated; 1 year hot / 7 year cold retention.",
    masking_defaults: &[
        ("user_email", MaskingMode::Hmac),
        ("user_id", MaskingMode::Hmac),
        ("actor", MaskingMode::Hmac),
        ("resource_id", MaskingMode::Plaintext),
        ("detail.source_ip", MaskingMode::Partial),
    ],
    masking_global_default: MaskingMode::Plaintext,
    detail_pii_mode: MaskingMode::Redact,
    retention_hot_days: 365,
    retention_cold_days: 365 * 7,
    required_audit_fields: &["user_email", "user_id", "user_trust"],
    // SOC 2 CC7.2 ("system monitors the system to detect threats and
    // failures") requires anomaly detection on access patterns. Auth
    // spikes are the canonical signal of brute-force or credential
    // stuffing — the engine's `anomaly_auth_spike` rule fires on >N
    // failed authentications per agent per window.
    required_alerts: &[AnomalyRule::AuthSpike],
    controls: STANDARD_CONTROLS,
};

/// SOC 2 Type II control specifications. The AICPA TSC 2017 set has
/// 60+ Common Criteria entries; this is the subset directly evidenced
/// by the platform. Controls not listed here aren't claimed — Standard
/// tenants needing broader SOC 2 coverage layer in their own checks.
static STANDARD_CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        id: ControlId::new("SOC2-CC6.1"),
        framework: "SOC 2 Type II",
        description: "Logical access controls — restrict access to systems, applications, and data based on least privilege.",
        // Cedar PolicyEngine enforces logical access at every decision;
        // policy_allow / policy_deny events are the evidence stream.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("SOC2-CC6.7"),
        framework: "SOC 2 Type II",
        description: "Transmission of confidential information — encrypted in transit.",
        // The SDK enforcement plane v1 does not own TLS termination
        // (no MITM proxy), so this is the customer's deployment
        // responsibility, not a platform check.
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("SOC2-CC7.2"),
        framework: "SOC 2 Type II",
        description: "System monitoring — detect and respond to anomalies.",
        // The anomaly engine (AuthSpike, BulkAccess, etc.) actively
        // runs on every event and fires alerts.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail, ScoreCategory::PolicyEnforcement],
        evidence_event_types: &[
            "anomaly_auth_spike",
            "anomaly_new_geo",
            "anomaly_off_hours",
            "anomaly_bulk_access",
        ],
    },
    ControlSpec {
        id: ControlId::new("SOC2-CC7.3"),
        framework: "SOC 2 Type II",
        description: "Incident response — investigation and remediation.",
        // Revocation primitives exist (suspend agent, kill switch);
        // operators must exercise them — drill cadence is config-only.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::RevocationCapability],
        evidence_event_types: EVIDENCE_REVOCATION,
    },
];

/// HIPAA Security Rule posture. Reversible encryption so authorised
/// responders can investigate incidents; 6-year retention per §164.530(j).
///
/// `Encrypt` currently degrades to `Redact` in the runtime pipeline (see
/// the crate-root notes). Once crypto-shred lands, the already-configured
/// tenants automatically get reversible encryption without re-activation.
static HIPAA: ProfileSpec = ProfileSpec {
    name: "hipaa",
    framework: "HIPAA Security Rule (45 CFR §164.312)",
    description:
        "PHI + PII reversibly encrypted with per-tenant DEK. 6-year retention (§164.530(j)).",
    masking_defaults: &[
        ("user_email", MaskingMode::Encrypt),
        ("user_id", MaskingMode::Encrypt),
        ("actor", MaskingMode::Hmac),
        ("resource_id", MaskingMode::Encrypt),
        ("detail.source_ip", MaskingMode::Partial),
    ],
    // Plan intent: "PHI/PII → encrypt", NOT "every audit field → redact".
    // Per-field PII floors above + `detail_pii_mode = Encrypt` catch the
    // regulated data; `masking_global_default = Plaintext` preserves
    // non-PII audit context (outcome, http_status, request_id, …) so the
    // audit trail stays usable under HIPAA's audit-control requirements
    // (§164.312(b)). A tenant that wants a stricter blanket can tighten
    // via `compliance_overrides.masking_global_default = "redact"`.
    masking_global_default: MaskingMode::Plaintext,
    detail_pii_mode: MaskingMode::Encrypt,
    // 6 years = 2190 days. HIPAA permits hot vs cold split; we default to
    // 1 year hot / 5 years cold. Tenants with stricter storage policies
    // can raise either.
    retention_hot_days: 365,
    retention_cold_days: 2190 - 365,
    required_audit_fields: &["user_email", "user_id", "user_trust", "resource_id"],
    // HIPAA §164.308(a)(1)(ii)(D) — "regular review of records of
    // information system activity". Canonical mapping documented at
    // each ControlSpec's evidence_event_types.
    required_alerts: &[
        AnomalyRule::BulkAccess,
        AnomalyRule::OffHours,
        AnomalyRule::AuthSpike,
    ],
    controls: HIPAA_CONTROLS,
};

/// HIPAA Security Rule control specifications — 45 CFR Part 164
/// Subpart C. Status fields are honest: HIPAA `Art.17`-equivalent
/// erasure semantics (crypto-shred, §164.530 implementation
/// guidance) are NOT yet built; transmission security relies on the
/// customer's deployment topology since the SDK enforcement plane
/// doesn't own TLS termination.
static HIPAA_CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        id: ControlId::new("HIPAA-164.308(a)(1)"),
        framework: "HIPAA Security Rule",
        description: "Security management process — risk analysis, risk management, sanction policy.",
        // Policy engine enforces the agent-level "least privilege"
        // dimension at every decision; revocation primitives cover
        // the sanction dimension. Both are runtime-enforced.
        status: ControlStatus::Enforced,
        satisfied_by: &[
            ScoreCategory::PolicyEnforcement,
            ScoreCategory::RevocationCapability,
        ],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.308(a)(1)(ii)(D)"),
        framework: "HIPAA Security Rule",
        description: "Information system activity review — regular review of audit logs and access reports.",
        // Anomaly engine actively reviews logs; BulkAccess + OffHours
        // are the canonical HIPAA-relevant rules.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: &["anomaly_bulk_access", "anomaly_off_hours"],
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.308(a)(4)"),
        framework: "HIPAA Security Rule",
        description: "Information access management — authorize / supervise / clear access to ePHI.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.312(a)(1)"),
        framework: "HIPAA Security Rule",
        description: "Access control — unique user identification, emergency access, automatic logoff, encryption.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.312(a)(2)(iv)"),
        framework: "HIPAA Security Rule",
        description: "Encryption and decryption — implement a mechanism to encrypt and decrypt ePHI.",
        // The HIPAA profile declares Encrypt masking for PII fields,
        // and validate_override enforces the floor at PUT time — so
        // the CONFIGURATION is enforced. BUT the runtime currently
        // degrades Encrypt → Redact pending crypto-shred.
        // `masking_mode_degraded` warns operators that reversible
        // encryption is not yet delivered. Status reflects both:
        // configured floor + missing runtime crypto.
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.312(b)"),
        framework: "HIPAA Security Rule",
        description: "Audit controls — hardware/software/procedural mechanisms that record and examine access to ePHI.",
        // The audit pipeline records all access; the integrity log
        // (Merkle chain) makes it tamper-evident.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        // Any event is evidence of the audit pipeline existing; the
        // PHI dimension is filtered downstream by the data
        // classifier on emit.
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.312(c)(1)"),
        framework: "HIPAA Security Rule",
        description: "Integrity — protect ePHI from improper alteration or destruction.",
        // The Merkle-chained audit_integrity table provides
        // tamper-evidence for the audit trail itself; ePHI integrity
        // at the data-plane is the customer's responsibility (we
        // don't store their ePHI, only their audit records).
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.312(e)(1)"),
        framework: "HIPAA Security Rule",
        description: "Transmission security — guard against unauthorized access to ePHI during transmission.",
        // v1's SDK enforcement plane does NOT include TLS termination
        // (the MITM proxy crate is out-of-scope per CLAUDE.md). The
        // customer enforces TLS at their network boundary. The prior
        // template falsely claimed "TLS enforced via gateway MITM
        // proxy" — corrected here.
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("HIPAA-164.530(j)"),
        framework: "HIPAA Security Rule",
        description: "Documentation retention — retain documentation for 6 years from creation or last effective date.",
        // The retention floor is enforced at config time
        // (validate_override blocks override < profile.retention_*);
        // runtime purge happens via the retention engine. Reads as
        // Configured rather than Enforced because nothing periodically
        // verifies survival end-to-end.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
];

/// PCI-DSS v4.0 posture. Cardholder data tokenised; PII HMAC-correlated;
/// 1 year hot / 3 year cold per Req 10.
static PCI_DSS: ProfileSpec = ProfileSpec {
    name: "pci_dss",
    framework: "PCI-DSS v4.0",
    description: "Cardholder data tokenized, PII HMAC'd. 1 year hot / 3 year cold (Req 10).",
    masking_defaults: &[
        ("user_email", MaskingMode::Hmac),
        ("user_id", MaskingMode::Hmac),
        ("actor", MaskingMode::Hmac),
        ("resource_id", MaskingMode::Hmac),
        ("detail.source_ip", MaskingMode::Partial),
        ("detail.pan", MaskingMode::Tokenize),
        ("detail.card_number", MaskingMode::Tokenize),
    ],
    // Same rationale as HIPAA — per-field PCI floors + detail-PII scanner
    // catch the regulated data; non-PCI audit metadata (transaction IDs,
    // HTTP status) stays visible so PCI Req 10 ("Track and monitor all
    // access") is actually monitorable.
    masking_global_default: MaskingMode::Plaintext,
    detail_pii_mode: MaskingMode::Redact,
    retention_hot_days: 365,
    retention_cold_days: 365 * 3,
    required_audit_fields: &["user_email", "user_id", "user_trust"],
    required_alerts: &[AnomalyRule::AuthSpike, AnomalyRule::PrivilegeEscalation],
    controls: PCI_DSS_CONTROLS,
};

/// PCI-DSS v4.0 control specifications. The full standard has 12
/// top-level requirements with hundreds of sub-requirements; this
/// list covers the Req 7/8/10 axis (access control + audit) that
/// the platform actively serves. PAN-related controls (Req 3.4/3.5)
/// are Aspirational — the platform doesn't store PAN data; tenants
/// who do must enforce tokenization on their side.
static PCI_DSS_CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        id: ControlId::new("PCI-DSS-3.4"),
        framework: "PCI-DSS v4.0",
        description: "Render PAN unreadable anywhere it is stored (encryption, tokenization, or strong hash).",
        // The profile declares Tokenize for `detail.pan` and
        // `detail.card_number`, but Tokenize degrades to Redact at
        // runtime (same as Encrypt, pending crypto primitives).
        // Tokenization-with-reversal is not delivered; redaction IS
        // delivered. Honest status: NotImplemented for
        // the framework's tokenization expectation, since the
        // platform can't recover the PAN at all (irreversible redact).
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-3.5"),
        framework: "PCI-DSS v4.0",
        description: "Protect cryptographic keys used to render PAN unreadable.",
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-7.1"),
        framework: "PCI-DSS v4.0",
        description: "Limit access to system components and cardholder data to those whose job requires it.",
        // Cedar policies enforce least-privilege at every decision.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-8.2"),
        framework: "PCI-DSS v4.0",
        description: "Strong authentication for users and administrators (incl. MFA).",
        // Auth pipeline enforces JWT validation; MFA itself is the
        // customer's IdP responsibility (we federate via Zitadel /
        // customer SSO).
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUTH,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-10.1"),
        framework: "PCI-DSS v4.0",
        description: "Implement audit trails linking access to system components to each individual user.",
        // user_email, user_id, actor are all on every audit event.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-10.2"),
        framework: "PCI-DSS v4.0",
        description: "Automated audit trails for all system components.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-10.5"),
        framework: "PCI-DSS v4.0",
        description: "Secure audit trails so they cannot be altered.",
        // Merkle-chained audit_integrity table with Ed25519
        // signatures.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-10.6"),
        framework: "PCI-DSS v4.0",
        description: "Review audit logs daily for anomalies and suspicious activity.",
        // The anomaly engine reviews CONTINUOUSLY (not just daily),
        // but the "operator-acknowledged review" cadence requires
        // an external SOC process. We provide the alerts; the
        // operator must respond. Status: Configured because the
        // technical capability exists but the cadence is a process
        // commitment outside the platform.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: &[
            "anomaly_auth_spike",
            "anomaly_privilege_escalation",
            "anomaly_bulk_access",
            "anomaly_new_geo",
            "anomaly_off_hours",
        ],
    },
    ControlSpec {
        id: ControlId::new("PCI-DSS-10.7"),
        framework: "PCI-DSS v4.0",
        description: "Retain audit trail history for at least one year, with three months immediately available.",
        // Retention floor (PCI: 365 hot + 1095 cold) enforced at
        // config time.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
];

/// GDPR + ePrivacy posture. Per-subject encryption so crypto-shredding
/// supports Article 17 (right to erasure). Retention is nominally per
/// -purpose; the defaults below are conservative starting points that
/// a tenant can tighten via overrides per its processing record.
static GDPR: ProfileSpec = ProfileSpec {
    name: "gdpr",
    framework: "GDPR / ePrivacy",
    description:
        "Per-subject encryption for crypto-shred erasure. Per-purpose retention (2-year default).",
    masking_defaults: &[
        ("user_email", MaskingMode::Encrypt),
        ("user_id", MaskingMode::Encrypt),
        ("actor", MaskingMode::Hmac),
        ("resource_id", MaskingMode::Encrypt),
        ("detail.source_ip", MaskingMode::Partial),
        ("detail.data_subject_id", MaskingMode::Encrypt),
    ],
    // Same rationale as HIPAA/PCI — per-field GDPR floors + detail-PII
    // scanner catch regulated data; non-PII audit metadata stays visible
    // so Article 30 processing-record audits are usable.
    masking_global_default: MaskingMode::Plaintext,
    detail_pii_mode: MaskingMode::Encrypt,
    retention_hot_days: 180,
    retention_cold_days: 365 * 2,
    required_audit_fields: &["user_email", "user_id", "user_trust", "resource_id"],
    required_alerts: &[AnomalyRule::NewGeo, AnomalyRule::AuthSpike],
    controls: GDPR_CONTROLS,
};

/// GDPR + ePrivacy control specifications. Right-to-erasure
/// (Art.17) and the 72-hour breach notification clock (Art.33) are
/// explicitly NotImplemented — those require crypto-shred and an
/// automated notification timer respectively. Listing them as
/// Aspirational would be misleading; they're real GDPR obligations
/// the platform doesn't yet automate.
static GDPR_CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        id: ControlId::new("GDPR-Art.25"),
        framework: "GDPR",
        description: "Data protection by design and by default.",
        // The compliance profile picker IS the "by design" — every
        // tenant gets a default profile floor; tightening overrides
        // are validate_override-enforced.
        status: ControlStatus::Enforced,
        satisfied_by: &[
            ScoreCategory::PolicyEnforcement,
            ScoreCategory::DataClassification,
        ],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.30"),
        framework: "GDPR",
        description: "Records of processing activities — what data, what purpose, who has access.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.32"),
        framework: "GDPR",
        description:
            "Security of processing — confidentiality, integrity, availability, resilience.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement, ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.32(1)(a)"),
        framework: "GDPR",
        description: "Pseudonymisation and encryption of personal data.",
        // Same as HIPAA-164.312(a)(2)(iv): Encrypt is configured but
        // the runtime degrades to Redact. NotImplemented until
        // crypto-shred lands.
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.32(1)(d)"),
        framework: "GDPR",
        description: "Regular testing, assessing, and evaluating the effectiveness of measures.",
        // The anomaly engine continuously evaluates; operators
        // schedule penetration tests externally.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.33"),
        framework: "GDPR",
        description: "Breach notification to supervisory authority within 72 hours.",
        // The platform produces forensic snapshots and alert
        // webhooks; the 72-hour clock is a process commitment by
        // the data controller, not an automated platform check.
        // Honest status: NotImplemented for the automated-timer
        // dimension. Aspirational for the listing.
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("GDPR-Art.17"),
        framework: "GDPR",
        description: "Right to erasure (right to be forgotten).",
        // Crypto-shred is the canonical mechanism, not yet landed.
        // Without it, erasure semantics are not honored.
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("EPR-Art.5"),
        framework: "ePrivacy Directive",
        description: "Confidentiality of communications — protect against unauthorized access.",
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
];

/// FedRAMP Moderate (NIST SP 800-53). All fields encrypted; 3-year
/// retention (AU-11). Most restrictive profile shy of `drop`.
static FEDRAMP: ProfileSpec = ProfileSpec {
    name: "fedramp",
    framework: "FedRAMP Moderate (NIST SP 800-53)",
    description: "All fields encrypted. 3-year retention (AU-11). Configuration-change and MFA alerts required.",
    masking_defaults: &[
        ("user_email", MaskingMode::Encrypt),
        ("user_id", MaskingMode::Encrypt),
        ("actor", MaskingMode::Encrypt),
        ("resource_id", MaskingMode::Encrypt),
        ("detail.source_ip", MaskingMode::Encrypt),
    ],
    masking_global_default: MaskingMode::Encrypt,
    detail_pii_mode: MaskingMode::Encrypt,
    retention_hot_days: 365,
    // FedRAMP AU-11 requires a 3-year audit retention TOTAL. The
    // lifespan is hot+cold (events age from hot
    // → cold and purge from cold at end-of-life), so:
    //   hot_days (365) + cold_days (730) = 1095 days = 3 years exactly.
    // The previous expression `365 * 3 - 365` was correct arithmetic
    // but misleading on read. Written explicitly now to remove that
    // confusion and to make the AU-11 mapping unambiguous on review.
    retention_cold_days: 730, // 2 years cold; combined with 365 hot = AU-11's 3-year total
    required_audit_fields: &[
        "user_email",
        "user_id",
        "user_trust",
        "resource_id",
    ],
    required_alerts: &[
        AnomalyRule::ConfigTamper,
        AnomalyRule::AuthSpike,
        AnomalyRule::PolicyChangeStorm,
    ],
    controls: FEDRAMP_CONTROLS,
};

/// NIST SP 800-53 r5 control specifications for the FedRAMP Moderate
/// baseline. Previously, 5 of the 11 listed control IDs (SC-13,
/// SC-28, IA-2, AC-3, IR-4) had no scoring coverage at all — tenants
/// believed they were covered but no engine touched them. Now every
/// control has an honest status reflecting what the platform
/// actually delivers.
static FEDRAMP_CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        id: ControlId::new("NIST-800-53-AU-2"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Event logging — identify event types the system must capable of logging.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AU-3"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Content of audit records — what, when, where, source, outcome, identity.",
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail, ScoreCategory::ToolDeclaration],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AU-6"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Audit record review, analysis, and reporting — including correlation across systems.",
        // Anomaly engine fires alerts for suspicious patterns; the
        // operator-correlation dimension is partially platform-side
        // (alert webhooks, SIEM integration) and partially process.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: &[
            "anomaly_auth_spike",
            "anomaly_config_tamper",
            "anomaly_policy_change_storm",
            "anomaly_privilege_escalation",
        ],
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AU-9"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Protection of audit information — protect from unauthorized access, modification, deletion.",
        // Merkle-chained integrity log + Ed25519 signatures on
        // batch commits.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AU-11"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Audit record retention — retain audit records for 3 years.",
        // Hot 365d + cold 730d = 1095 days = AU-11's 3-year total.
        // validate_override enforces the floor at config time.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AC-2"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Account management — establish, activate, modify, review, disable, remove accounts.",
        // Agent lifecycle + revocation primitives. operators must
        // exercise periodic reviews.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::RevocationCapability],
        evidence_event_types: EVIDENCE_REVOCATION,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-AC-3"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Access enforcement — enforce approved authorizations.",
        // Cedar policy engine runs on every authz check. Previously
        // listed in ProfileSpec but not scored — now wired.
        status: ControlStatus::Enforced,
        satisfied_by: &[ScoreCategory::PolicyEnforcement],
        evidence_event_types: EVIDENCE_POLICY_DECISIONS,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-IA-2"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Identification and authentication — unique identification of organizational users (incl. MFA).",
        // Auth pipeline validates JWTs / API keys; MFA itself is
        // federated to the customer IdP. Honest status:
        // CustomerResponsibility for MFA, Configured for the
        // identification half. Previously listed in ProfileSpec
        // but not scored at all.
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUTH,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-IR-4"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Incident handling — preparation, detection, analysis, containment, eradication, recovery.",
        // Anomaly + revocation primitives + forensic snapshots
        // cover detection + containment. Previously listed in
        // ProfileSpec but not scored.
        status: ControlStatus::Configured,
        satisfied_by: &[ScoreCategory::RevocationCapability, ScoreCategory::AuditTrail],
        evidence_event_types: EVIDENCE_REVOCATION,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-SC-13"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Cryptographic protection — implement approved cryptography.",
        // Audit-integrity Ed25519 signatures (FIPS 186-4 ed25519)
        // exist. PII-encrypt is NotImplemented (pending crypto-shred).
        // Honest status: NotImplemented for the data-plane crypto
        // dimension; audit-plane crypto is Configured.
        // Previously listed but not scored.
        status: ControlStatus::NotImplemented,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
    ControlSpec {
        id: ControlId::new("NIST-800-53-SC-28"),
        framework: "NIST SP 800-53 r5 (FedRAMP Moderate)",
        description: "Protection of information at rest — confidentiality and integrity of data at rest.",
        // ClickHouse and Postgres encryption-at-rest is the
        // operator's deployment choice (KMS-backed volumes,
        // database TDE). Platform does not enforce. Previously
        // listed but not scored.
        status: ControlStatus::CustomerResponsibility,
        satisfied_by: &[],
        evidence_event_types: EVIDENCE_AUDIT_PIPELINE,
    },
];

/// Minimal / dev posture. Everything plaintext, 90-day retention. Do
/// NOT activate on production tenants — there is no data protection here.
static MINIMAL: ProfileSpec = ProfileSpec {
    name: "minimal",
    framework: "none (dev/test)",
    description: "No masking, no alerts, 90-day retention. Dev / staging only.",
    masking_defaults: &[],
    masking_global_default: MaskingMode::Plaintext,
    detail_pii_mode: MaskingMode::Plaintext,
    retention_hot_days: 90,
    retention_cold_days: 90,
    required_audit_fields: &[],
    required_alerts: &[],
    // No formal framework — empty by design. Auditor exports skip
    // Minimal-profile tenants. The `minimal_profile_in_use` warning
    // emitted by compute_compliance_warnings ensures this is visible
    // in the activation response.
    controls: &[],
};
