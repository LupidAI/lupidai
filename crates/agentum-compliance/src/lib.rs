//! Compliance profile engine for Agentum.
//!
//! Provides a catalog of named compliance postures (SOC 2 baseline, HIPAA,
//! PCI-DSS v4.0, GDPR, FedRAMP Moderate, plus a `minimal` dev profile) and
//! the override-merge logic that turns a profile + tenant-supplied JSON
//! overrides into a concrete [`agentum_audit::MaskingPolicy`].
//!
//! The crate is deliberately **pure data + logic** — no I/O, no DB, no
//! async. The `agentum-api` crate wraps it in a [`PolicyProvider`] impl
//! that reads `tenant_settings.compliance_profile` and
//! `tenant_settings.compliance_overrides` and caches the synthesized
//! `MaskingPolicy` per tenant.
//!
//! # Tightening-only override semantics
//! Overrides are allowed to **tighten** the profile's floor (HIPAA tenant
//! bumping retention from 6 years to 10; PCI-DSS tenant moving `user_email`
//! from `hmac` to `encrypt`). They are **never** allowed to loosen
//! (HIPAA tenant cannot set `user_email` → `plaintext`; GDPR tenant
//! cannot cut retention below the profile floor). [`validate_override`]
//! enforces this and returns a structured [`ComplianceViolation`] on
//! rejection.
//!
//! # Masking mode strength ordering
//! From weakest to strongest, for tightening-check purposes:
//!
//! 1. `Plaintext`  — no transformation
//! 2. `Partial`    — leaks structural hints
//! 3. `Hmac`       — equality-preserving, non-reversible
//! 4. `Redact`     — `[REDACTED:label]`, non-reversible
//! 5. `Tokenize`   — reversible via access-controlled lookup
//! 6. `Encrypt`    — reversible via per-tenant DEK
//! 7. `Drop`       — strongest minimisation
//!
//! This ordering is the same one `MaskingMode::effective()` in
//! `agentum-audit` uses; `Encrypt`/`Tokenize` currently degrade to
//! `Redact` in the runtime pipeline but profile validation still enforces
//! the stronger mode at config time so that when crypto-shred lands the
//! already-configured tenants automatically get the upgraded behaviour
//! without re-activation.
//!
//! # Alerts and retention — enforced
//! `required_alerts` and `retention_hot_days` / `retention_cold_days` are
//! stored on the profile spec and round-tripped through overrides. The
//! tiered retention engine is wired via `AppState::retention`.
//! The anomaly engine (8 rules: auth spike, new geo, off-hours, bulk access,
//! priv-esc, audit dump, policy storm, config tamper) is wired via
//! `AppState::anomaly`. Alert webhook delivery is operational.
//! Storing these in the profile gives the dashboard something to render and
//! gives downstream engines a pre-built consumer.

use std::collections::BTreeMap;
use std::str::FromStr;

use agentum_audit::{MaskingMode, MaskingPolicy};
use serde::{Deserialize, Serialize};

pub mod controls;
pub mod profiles;

pub use controls::{ControlId, ControlSpec, ControlStatus, ScoreCategory};
pub use profiles::{profile_spec, ComplianceProfile, ProfileSpec};

// ─── Overrides wire format ───────────────────────────────────────────────────

/// JSON shape persisted to `tenant_settings.compliance_overrides`.
///
/// All fields are optional — a tenant that activates a profile without
/// tightening anything simply stores `{}`. BTreeMap so the serialized
/// form is deterministic (easier to diff in the audit feed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceOverrides {
    /// Override the masking mode for specific fields. Keys match the
    /// `MaskingPolicy.fields` namespace (`user_email`, `user_id`,
    /// `resource_id`, `detail.source_ip`, etc.).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub masking: BTreeMap<String, MaskingMode>,
    /// Override the `MaskingPolicy.default` catch-all (applies to any
    /// field not explicitly listed in `fields`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masking_global_default: Option<MaskingMode>,
    /// Override `MaskingPolicy.detail_pii` — the mode applied to string
    /// leaves inside `detail` that the Stage-1 PII scanner flagged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_pii_mode: Option<MaskingMode>,
    /// Tighten hot-retention (days). Must be ≥ profile floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_hot_days: Option<u32>,
    /// Tighten cold-retention (days). Must be ≥ profile floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_cold_days: Option<u32>,
    /// Additional required audit fields on top of the profile's floor.
    /// Tenants can only add, never remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_required_fields: Vec<String>,
    /// Additional required alert rules on top of the profile's floor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_required_alerts: Vec<String>,
    /// Masking mode keyed by classifier label
    /// (e.g. `"PHI:MRN" → encrypt`). Tenants declare their custom
    /// classification rules via `tenant_classifications` (migration 055)
    /// and configure the masking mode for each label here.
    ///
    /// **Floor enforcement:** profiles don't ship per-label
    /// modes, but `by_label` values still flow into the final
    /// `MaskingPolicy.by_label` which OVERRIDES per-field masking in the
    /// pipeline (`pipeline.rs:747-752`). Without a floor check, a HIPAA
    /// tenant could set `by_label["PHI:MRN"] = Plaintext` and bypass the
    /// HIPAA Encrypt floor on every event carrying that classifier.
    /// `validate_override` now enforces:
    ///   `rank(by_label_mode) >= rank(profile.masking_global_default)`
    /// — i.e. a per-label override may not be weaker than the profile's
    /// catch-all default. This is the right floor because (a) per-label
    /// modes apply to records that aren't otherwise covered by the
    /// per-field map, so the global default is the relevant baseline,
    /// and (b) the per-field map's per-key floor already constrains
    /// modes for known fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_label: BTreeMap<String, MaskingMode>,
}

// ─── Violation type ──────────────────────────────────────────────────────────

/// Returned when an override attempts to loosen a profile's floor.
///
/// Serialised as the `detail` body of a `400 ComplianceViolation`
/// response by the `PUT /admin/tenant-settings/:tenant_id` handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error(
    "compliance violation: field '{field}' requires {required:?} under profile '{profile}', \
     but override requested {requested:?}"
)]
pub struct ComplianceViolation {
    /// Field path (`user_email`, `retention_hot_days`, …) that the
    /// override tried to loosen.
    pub field: String,
    /// Profile floor — the minimum the tenant must satisfy.
    pub required: String,
    /// What the override supplied.
    pub requested: String,
    /// Profile name (e.g. `"hipaa"`).
    pub profile: String,
}

// ─── Strength ordering + merge ───────────────────────────────────────────────

/// Numeric strength rank for a masking mode. Higher = stronger. The
/// override validator rejects any override that decreases the rank vs
/// the profile floor. `Drop` ranks highest because dropping a field is
/// the most minimising outcome — once the field doesn't exist it cannot
/// leak.
pub(crate) fn mode_rank(mode: MaskingMode) -> u8 {
    match mode {
        MaskingMode::Plaintext => 0,
        MaskingMode::Partial => 1,
        MaskingMode::Hmac => 2,
        MaskingMode::Redact => 3,
        MaskingMode::Tokenize => 4,
        MaskingMode::Encrypt => 5,
        MaskingMode::Drop => 6,
    }
}

fn mode_name(mode: MaskingMode) -> &'static str {
    match mode {
        MaskingMode::Plaintext => "plaintext",
        MaskingMode::Partial => "partial",
        MaskingMode::Hmac => "hmac",
        MaskingMode::Redact => "redact",
        MaskingMode::Tokenize => "tokenize",
        MaskingMode::Encrypt => "encrypt",
        MaskingMode::Drop => "drop",
    }
}

/// Validate an override against a profile's floor.
///
/// - Per-field masking: override must be ≥ profile floor in
///   [`mode_rank`]. If the profile lists `user_email → encrypt` and the
///   override supplies `user_email → plaintext`, rejected.
/// - Global masking default: same rule.
/// - `detail_pii_mode`: same rule.
/// - Retention: override must be ≥ profile floor. Lower values are
///   rejected (HIPAA tenant can't drop retention below 6 years).
/// - `additional_required_fields` / `additional_required_alerts`: any
///   set is accepted; the validation only checks that removals aren't
///   attempted (enforced by JSON shape — the field is additive).
pub fn validate_override(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> Result<(), ComplianceViolation> {
    let spec = profile_spec(profile);

    // Per-field masking check
    for (field, requested) in overrides.masking.iter() {
        let floor = spec
            .masking_defaults
            .iter()
            .find(|(k, _)| *k == field.as_str())
            .map(|(_, m)| *m)
            .unwrap_or(spec.masking_global_default);
        if mode_rank(*requested) < mode_rank(floor) {
            return Err(ComplianceViolation {
                field: field.clone(),
                required: mode_name(floor).to_string(),
                requested: mode_name(*requested).to_string(),
                profile: spec.name.to_string(),
            });
        }
    }

    // Global default check
    if let Some(requested) = overrides.masking_global_default {
        if mode_rank(requested) < mode_rank(spec.masking_global_default) {
            return Err(ComplianceViolation {
                field: "<masking_global_default>".to_string(),
                required: mode_name(spec.masking_global_default).to_string(),
                requested: mode_name(requested).to_string(),
                profile: spec.name.to_string(),
            });
        }
    }

    // detail_pii_mode check
    if let Some(requested) = overrides.detail_pii_mode {
        if mode_rank(requested) < mode_rank(spec.detail_pii_mode) {
            return Err(ComplianceViolation {
                field: "detail_pii_mode".to_string(),
                required: mode_name(spec.detail_pii_mode).to_string(),
                requested: mode_name(requested).to_string(),
                profile: spec.name.to_string(),
            });
        }
    }

    // by_label floor check. Per-label overrides flow straight into
    // `MaskingPolicy.by_label` and the audit pipeline applies them with
    // HIGHER precedence than the per-field map (`pipeline.rs:747-752`).
    // Without this floor, a HIPAA tenant could set
    // `by_label["PHI:MRN"] = Plaintext` and defeat the profile's Encrypt
    // floor on every record carrying that classifier label.
    //
    // Floor choice: `masking_global_default`. Rationale —
    //   - Per-label modes apply to records that aren't named in
    //     `masking_defaults`, so the catch-all is the relevant baseline.
    //   - Stricter alternative (max of every per-field floor) would block
    //     legitimate tenant configurations where a classifier maps to a
    //     less-sensitive field. The global default catches the actual
    //     attack: weakening a regulated profile on classified records.
    for (label, requested) in overrides.by_label.iter() {
        if mode_rank(*requested) < mode_rank(spec.masking_global_default) {
            return Err(ComplianceViolation {
                field: format!("by_label[{label}]"),
                required: mode_name(spec.masking_global_default).to_string(),
                requested: mode_name(*requested).to_string(),
                profile: spec.name.to_string(),
            });
        }
    }

    // Retention checks — tenants may only increase days
    if let Some(hot) = overrides.retention_hot_days {
        if hot < spec.retention_hot_days {
            return Err(ComplianceViolation {
                field: "retention_hot_days".to_string(),
                required: format!(">= {}", spec.retention_hot_days),
                requested: hot.to_string(),
                profile: spec.name.to_string(),
            });
        }
    }
    if let Some(cold) = overrides.retention_cold_days {
        if cold < spec.retention_cold_days {
            return Err(ComplianceViolation {
                field: "retention_cold_days".to_string(),
                required: format!(">= {}", spec.retention_cold_days),
                requested: cold.to_string(),
                profile: spec.name.to_string(),
            });
        }
    }

    Ok(())
}

/// Synthesize the effective [`MaskingPolicy`] for a (profile, overrides)
/// pair. Callers must have already run [`validate_override`] — this
/// function assumes the override is legal and simply merges.
///
/// Merge rules:
/// - Start from the profile's `masking_defaults`.
/// - For each override entry, clone into the merged map (override wins).
/// - `detail_pii_mode` / `masking_global_default`: override if present,
///   otherwise the profile value.
pub fn effective_masking_policy(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> MaskingPolicy {
    let spec = profile_spec(profile);
    let mut fields: std::collections::HashMap<String, MaskingMode> = spec
        .masking_defaults
        .iter()
        .map(|(k, v)| ((*k).to_string(), *v))
        .collect();
    for (k, v) in overrides.masking.iter() {
        fields.insert(k.clone(), *v);
    }
    MaskingPolicy {
        default: overrides
            .masking_global_default
            .unwrap_or(spec.masking_global_default),
        fields,
        detail_pii: overrides.detail_pii_mode.unwrap_or(spec.detail_pii_mode),
        // Per-label modes flow straight through; no profile floor applies
        // (profiles don't ship custom labels).
        by_label: overrides
            .by_label
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
    }
}

/// Returns the effective (hot, cold) retention in days after applying
/// overrides on top of the profile floor. Callers that need retention
/// enforcement wire the tiered retention engine to this function.
pub fn effective_retention_days(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> (u32, u32) {
    let spec = profile_spec(profile);
    (
        overrides
            .retention_hot_days
            .unwrap_or(spec.retention_hot_days),
        overrides
            .retention_cold_days
            .unwrap_or(spec.retention_cold_days),
    )
}

/// Returns the union of profile-floor and override-supplied required
/// audit fields. Used by the activation validator to emit a warning
/// (or reject) if the tenant's current config doesn't populate them.
pub fn effective_required_fields(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> Vec<String> {
    let spec = profile_spec(profile);
    let mut out: Vec<String> = spec
        .required_audit_fields
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for f in overrides.additional_required_fields.iter() {
        if !out.contains(f) {
            out.push(f.clone());
        }
    }
    out
}

/// Returns the union of profile-floor and override-supplied required
/// alert rules, as their canonical `AnomalyRule::name()` strings.
///
/// Profile floors are `&'static [AnomalyRule]` (typed,
/// compile-checked) and we map each to its canonical name here. Override
/// strings remain `Vec<String>` for wire compatibility but are silently
/// dropped if they don't parse as a real `AnomalyRule` — see the
/// per-string filter below. This keeps the response shape stable while
/// closing the long-standing "required alert that doesn't exist" gap.
pub fn effective_required_alerts(
    profile: ComplianceProfile,
    overrides: &ComplianceOverrides,
) -> Vec<String> {
    let spec = profile_spec(profile);
    let mut out: Vec<String> = spec
        .required_alerts
        .iter()
        .map(|r| r.name().to_string())
        .collect();
    for a in overrides.additional_required_alerts.iter() {
        // Validate that the override string corresponds to a real
        // anomaly rule. Unknown rule names are dropped with a warning
        // rather than silently passed through — otherwise the
        // dashboard would surface phantom required-alert names that
        // never resolve to a real engine rule.
        match agentum_audit::AnomalyRule::from_str(a) {
            Ok(rule) => {
                let canonical = rule.name().to_string();
                if !out.contains(&canonical) {
                    out.push(canonical);
                }
            }
            Err(_) => {
                tracing::warn!(
                    requested_alert = %a,
                    profile = %spec.name,
                    "additional_required_alerts entry does not resolve to a known \
                     AnomalyRule; dropping from effective list. Valid names: see \
                     AnomalyRule::ALL via AnomalyRule::name()"
                );
                metrics::counter!(
                    "agentum_compliance_unknown_required_alert_total",
                    "profile" => spec.name.to_string(),
                )
                .increment(1);
            }
        }
    }
    out
}
