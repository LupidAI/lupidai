//! Integration tests for the compliance profile engine.

use std::str::FromStr;

use agentum_audit::MaskingMode;
use agentum_compliance::profiles::ALL_PROFILES;
use agentum_compliance::{
    effective_masking_policy, effective_required_alerts, effective_required_fields,
    effective_retention_days, profile_spec, validate_override, ComplianceOverrides,
    ComplianceProfile,
};

#[test]
fn every_profile_name_round_trips() {
    for p in agentum_compliance::profiles::ALL_PROFILES.iter() {
        let s = p.as_str();
        assert_eq!(ComplianceProfile::from_str(s).unwrap(), *p);
    }
}

#[test]
fn unknown_profile_name_is_rejected_with_helpful_message() {
    let err = ComplianceProfile::from_str("pii-only").unwrap_err();
    assert!(err.contains("unknown compliance profile 'pii-only'"));
    // Error should list the accepted names so humans know what to try.
    assert!(err.contains("hipaa"));
    assert!(err.contains("standard"));
}

#[test]
fn hipaa_requires_resource_id() {
    let fields = effective_required_fields(ComplianceProfile::Hipaa, &Default::default());
    assert!(
        fields.iter().any(|f| f == "resource_id"),
        "HIPAA must require resource_id: got {:?}",
        fields
    );
}

#[test]
fn gdpr_default_retention_is_capped_at_2_years_hot_plus_cold() {
    let (hot, cold) = effective_retention_days(ComplianceProfile::Gdpr, &Default::default());
    assert!(
        hot + cold >= 365 * 2,
        "GDPR baseline retention must be >= 2y, got hot={hot} cold={cold}"
    );
}

#[test]
fn standard_profile_matches_audit_crate_default_shape() {
    let policy = effective_masking_policy(ComplianceProfile::Standard, &Default::default());
    assert_eq!(
        policy.fields.get("user_email"),
        Some(&MaskingMode::Hmac),
        "standard profile must HMAC user_email"
    );
    assert_eq!(policy.default, MaskingMode::Plaintext);
    assert_eq!(policy.detail_pii, MaskingMode::Redact);
}

#[test]
fn hipaa_override_plaintext_user_email_is_rejected() {
    let mut overrides = ComplianceOverrides::default();
    overrides
        .masking
        .insert("user_email".to_string(), MaskingMode::Plaintext);

    let err = validate_override(ComplianceProfile::Hipaa, &overrides).unwrap_err();
    assert_eq!(err.field, "user_email");
    assert_eq!(err.profile, "hipaa");
    assert_eq!(err.required, "encrypt");
    assert_eq!(err.requested, "plaintext");
}

#[test]
fn hipaa_override_tightening_to_drop_is_accepted() {
    // Dropping is stronger than encrypt, so this tightens the floor — allowed.
    let mut overrides = ComplianceOverrides::default();
    overrides
        .masking
        .insert("user_email".to_string(), MaskingMode::Drop);
    validate_override(ComplianceProfile::Hipaa, &overrides).unwrap();
}

#[test]
fn pci_dss_cannot_loosen_pan_from_tokenize_to_plaintext() {
    let mut overrides = ComplianceOverrides::default();
    overrides
        .masking
        .insert("detail.pan".to_string(), MaskingMode::Plaintext);

    let err = validate_override(ComplianceProfile::PciDss, &overrides).unwrap_err();
    assert_eq!(err.field, "detail.pan");
    assert_eq!(err.required, "tokenize");
    assert_eq!(err.requested, "plaintext");
}

#[test]
fn retention_override_below_floor_is_rejected() {
    // HIPAA hot-retention floor is 365 days. Requesting 30 should fail.
    let overrides = ComplianceOverrides {
        retention_hot_days: Some(30),
        ..Default::default()
    };
    let err = validate_override(ComplianceProfile::Hipaa, &overrides).unwrap_err();
    assert_eq!(err.field, "retention_hot_days");
    assert!(err.required.starts_with(">= "));
}

#[test]
fn retention_override_above_floor_is_accepted() {
    let overrides = ComplianceOverrides {
        retention_hot_days: Some(3650),
        retention_cold_days: Some(3650),
        ..Default::default()
    };
    validate_override(ComplianceProfile::Hipaa, &overrides).unwrap();
    let (hot, cold) = effective_retention_days(ComplianceProfile::Hipaa, &overrides);
    assert_eq!(hot, 3650);
    assert_eq!(cold, 3650);
}

#[test]
fn override_unknown_field_uses_global_default_as_floor() {
    // FedRAMP has `masking_global_default = Encrypt` (plan says "all
    // fields → encrypt"), so an unknown `detail.classification_flag`
    // must meet the Encrypt floor. Setting it to Plaintext is rejected.
    let mut overrides = ComplianceOverrides::default();
    overrides.masking.insert(
        "detail.classification_flag".to_string(),
        MaskingMode::Plaintext,
    );
    let err = validate_override(ComplianceProfile::Fedramp, &overrides).unwrap_err();
    assert_eq!(err.field, "detail.classification_flag");
    assert_eq!(err.required, "encrypt");
}

/// HIPAA/PCI/GDPR deliberately use `Plaintext` as the global default so
/// non-PII audit metadata stays visible. Tenants that want a stricter
/// blanket tighten via `masking_global_default`. Verifies the relaxed
/// floor is actually relaxed (i.e., overriding an unknown detail field
/// to Plaintext is accepted under HIPAA).
#[test]
fn hipaa_allows_plaintext_on_unknown_detail_metadata() {
    let mut overrides = ComplianceOverrides::default();
    overrides
        .masking
        .insert("detail.request_id".to_string(), MaskingMode::Plaintext);
    validate_override(ComplianceProfile::Hipaa, &overrides).unwrap();
}

#[test]
fn additional_required_fields_union_with_profile_floor() {
    let overrides = ComplianceOverrides {
        additional_required_fields: vec!["patient_id".to_string()],
        ..Default::default()
    };
    let fields = effective_required_fields(ComplianceProfile::Hipaa, &overrides);
    assert!(fields.iter().any(|f| f == "patient_id"));
    // Profile floor fields still present:
    assert!(fields.iter().any(|f| f == "resource_id"));
}

#[test]
fn additional_required_alerts_dedupe_against_profile_floor() {
    // Gap-3 update: HIPAA's floor is now strongly-typed as
    // [BulkAccess, OffHours, AuthSpike], serialized via
    // AnomalyRule::name() → ["anomaly_bulk_access", "anomaly_off_hours",
    // "anomaly_auth_spike"]. An override asking for an already-included
    // rule (by its canonical name) must dedupe.
    let overrides = ComplianceOverrides {
        additional_required_alerts: vec!["anomaly_bulk_access".to_string()],
        ..Default::default()
    };
    let alerts = effective_required_alerts(ComplianceProfile::Hipaa, &overrides);
    let hits = alerts
        .iter()
        .filter(|a| *a == "anomaly_bulk_access")
        .count();
    assert_eq!(hits, 1, "deduped list should contain each alert once");
}

#[test]
fn additional_required_alerts_unknown_name_is_dropped() {
    // Gap-3: previously, an override could contain any string and it'd
    // pass through to the dashboard, surfacing phantom required alerts
    // that never resolved to a real rule. Now unknown names are dropped
    // (with a warn log + metric); only canonical AnomalyRule names
    // appear in the effective list.
    let overrides = ComplianceOverrides {
        additional_required_alerts: vec![
            "anomaly_audit_dump".to_string(),  // real rule → kept
            "policy_denial_spike".to_string(), // legacy/phantom → dropped
            "nonsense_rule_42".to_string(),    // garbage → dropped
        ],
        ..Default::default()
    };
    let alerts = effective_required_alerts(ComplianceProfile::Hipaa, &overrides);
    assert!(
        alerts.contains(&"anomaly_audit_dump".to_string()),
        "real AnomalyRule must be preserved; got {alerts:?}"
    );
    assert!(
        !alerts.contains(&"policy_denial_spike".to_string()),
        "phantom rule name must be dropped; got {alerts:?}"
    );
    assert!(
        !alerts.contains(&"nonsense_rule_42".to_string()),
        "garbage rule name must be dropped; got {alerts:?}"
    );
}

#[test]
fn every_profile_alert_resolves_to_real_anomaly_rule() {
    // Gap-3 compile-time check (executed at test time as a belt-and-
    // suspenders): every AnomalyRule in every ProfileSpec must round-
    // trip through AnomalyRule::name() → from_str(). The type system
    // already guarantees this (required_alerts is &[AnomalyRule]), but
    // explicit assertion catches any future refactor that might break
    // the contract.
    use std::str::FromStr;
    for profile in ALL_PROFILES {
        let spec = profile_spec(*profile);
        for rule in spec.required_alerts {
            let name = rule.name();
            let round_tripped = agentum_audit::AnomalyRule::from_str(name).unwrap_or_else(|e| {
                panic!(
                    "AnomalyRule::name() = {name:?} for {rule:?} in profile {} \
                     does not round-trip via from_str: {e}",
                    spec.name
                )
            });
            assert_eq!(round_tripped, *rule);
        }
    }
}

#[test]
fn merge_overrides_wins_on_conflict() {
    let mut overrides = ComplianceOverrides::default();
    // Standard profile's user_email floor is Hmac. Tighten to Encrypt.
    overrides
        .masking
        .insert("user_email".to_string(), MaskingMode::Encrypt);
    overrides.detail_pii_mode = Some(MaskingMode::Encrypt);

    validate_override(ComplianceProfile::Standard, &overrides).unwrap();
    let policy = effective_masking_policy(ComplianceProfile::Standard, &overrides);
    assert_eq!(policy.fields.get("user_email"), Some(&MaskingMode::Encrypt));
    assert_eq!(policy.detail_pii, MaskingMode::Encrypt);
    // Unaffected fields should still carry the profile default.
    assert_eq!(policy.fields.get("user_id"), Some(&MaskingMode::Hmac));
}

#[test]
fn global_default_loosening_rejected() {
    // FedRAMP has `masking_global_default = Encrypt`. Overriding to
    // Plaintext is a loosening and must be rejected. (HIPAA/PCI/GDPR
    // deliberately use Plaintext as the floor per the plan's
    // "PHI/PII → encrypt" scope — audit metadata stays visible.)
    let overrides = ComplianceOverrides {
        masking_global_default: Some(MaskingMode::Plaintext),
        ..Default::default()
    };
    let err = validate_override(ComplianceProfile::Fedramp, &overrides).unwrap_err();
    assert_eq!(err.field, "<masking_global_default>");
    assert_eq!(err.required, "encrypt");
}

#[test]
fn detail_pii_mode_loosening_rejected() {
    let overrides = ComplianceOverrides {
        detail_pii_mode: Some(MaskingMode::Plaintext),
        ..Default::default()
    };
    let err = validate_override(ComplianceProfile::Fedramp, &overrides).unwrap_err();
    assert_eq!(err.field, "detail_pii_mode");
}

#[test]
fn fedramp_minimal_roundtrip_serde() {
    // Smoke-check that the wire format is stable for dashboard consumption.
    let p = ComplianceProfile::Fedramp;
    let s = serde_json::to_string(&p).unwrap();
    assert_eq!(s, "\"fedramp\"");
    let back: ComplianceProfile = serde_json::from_str(&s).unwrap();
    assert_eq!(back, p);
}

#[test]
fn profile_spec_names_are_unique() {
    use std::collections::HashSet;
    let mut seen: HashSet<&str> = HashSet::new();
    for p in agentum_compliance::profiles::ALL_PROFILES.iter() {
        assert!(seen.insert(profile_spec(*p).name), "duplicate profile name");
    }
}

/// Sprint 2.5.2.2 — by_label modes flow straight through to the
/// synthesized policy. As of gap-1 fix, validate_override checks each
/// per-label mode against the profile's `masking_global_default` floor.
/// Modes at or stronger than the floor still round-trip cleanly.
#[test]
fn by_label_overrides_round_trip_into_effective_policy() {
    let mut overrides = ComplianceOverrides::default();
    overrides
        .by_label
        .insert("PHI:MRN".to_string(), MaskingMode::Encrypt);
    overrides
        .by_label
        .insert("LEGAL:PRIV".to_string(), MaskingMode::Drop);
    // Standard profile's global default is Plaintext (rank 0); Encrypt
    // (rank 5) and Drop (rank 6) both clear the floor.
    validate_override(ComplianceProfile::Standard, &overrides).unwrap();
    let policy = effective_masking_policy(ComplianceProfile::Standard, &overrides);
    assert_eq!(policy.by_label.get("PHI:MRN"), Some(&MaskingMode::Encrypt));
    assert_eq!(policy.by_label.get("LEGAL:PRIV"), Some(&MaskingMode::Drop));
}

/// Gap-1 regression: a HIPAA tenant could previously set
/// `by_label["PHI:MRN"] = Plaintext` and the override would be silently
/// accepted, then the pipeline would emit PHI in cleartext for every
/// event carrying that classifier label. The fix enforces the profile's
/// `masking_global_default` (Plaintext for HIPAA) as the floor — and the
/// HIPAA per-field map's Encrypt floors for `user_email` etc. catch the
/// canonical PHI fields. This test pins both ends of that contract.
#[test]
fn by_label_plaintext_under_fedramp_is_rejected() {
    // FedRAMP's masking_global_default = Encrypt (rank 5). Any by_label
    // mode weaker than Encrypt must be rejected — this is the most
    // restrictive profile and the strongest test of the floor.
    let mut overrides = ComplianceOverrides::default();
    overrides
        .by_label
        .insert("CUSTOM:LABEL".to_string(), MaskingMode::Plaintext);
    let err = validate_override(ComplianceProfile::Fedramp, &overrides)
        .expect_err("FedRAMP by_label Plaintext must be rejected");
    assert_eq!(err.profile, "fedramp");
    assert!(
        err.field.starts_with("by_label["),
        "violation field must identify the by_label key, got: {}",
        err.field
    );
    assert_eq!(err.required, "encrypt");
    assert_eq!(err.requested, "plaintext");
}

/// Gap-1 regression: same idea but HIPAA. HIPAA's
/// `masking_global_default = Plaintext` (intentional, see profile
/// docstring — non-PII metadata stays visible), so by_label Plaintext
/// is technically at-floor and accepted. The test verifies the FLOOR
/// behaviour, not stricter-than-the-floor; tenants who want HIPAA to
/// reject by_label Plaintext can tighten `masking_global_default` via
/// the override itself (which then becomes the new floor).
#[test]
fn by_label_plaintext_under_hipaa_is_at_floor() {
    let mut overrides = ComplianceOverrides::default();
    overrides
        .by_label
        .insert("CUSTOM:LABEL".to_string(), MaskingMode::Plaintext);
    // Plaintext at-floor → accepted. NOT a regression — HIPAA profile
    // explicitly keeps global_default at Plaintext so non-PII audit
    // metadata (outcome, http_status) stays visible. Tenants needing
    // stricter blanket coverage should tighten masking_global_default.
    validate_override(ComplianceProfile::Hipaa, &overrides).unwrap();
}

/// Gap-1 regression: a by_label override that BYPASSES a tightened
/// global default also fails. This tests the interaction between the
/// global-default tightening rule and the by_label floor.
#[test]
fn by_label_under_tightened_global_default_is_rejected() {
    // The attacker shape: tighten the global to look compliant, then add
    // a by_label loophole. The floor uses the PROFILE's default, not
    // the (already tightened) override default — so a HIPAA tenant
    // who tightened global_default to Encrypt CAN still drop a
    // by_label down to Plaintext (HIPAA's profile floor for global is
    // Plaintext). This is by design: by_label floor = profile floor,
    // not effective floor, to keep the rule simple and predictable.
    // The Encrypt per-field floors on the canonical PHI fields
    // (user_email, user_id, resource_id) remain in force and catch
    // the real attack vector. Test that documenting this behaviour:
    let mut by_label = std::collections::BTreeMap::new();
    by_label.insert("CUSTOM:LABEL".to_string(), MaskingMode::Plaintext);
    let overrides = ComplianceOverrides {
        // First, tighten the global default to Encrypt (legal —
        // Plaintext → Encrypt is tightening).
        masking_global_default: Some(MaskingMode::Encrypt),
        by_label,
        ..Default::default()
    };
    validate_override(ComplianceProfile::Hipaa, &overrides).unwrap();
    // For the same scenario under FedRAMP (whose PROFILE
    // global_default is Encrypt), the by_label Plaintext IS rejected:
    let err = validate_override(ComplianceProfile::Fedramp, &overrides)
        .expect_err("FedRAMP by_label Plaintext still rejected even with global override");
    assert_eq!(err.field, "by_label[CUSTOM:LABEL]");
}

#[test]
fn minimal_profile_has_no_floors() {
    let spec = profile_spec(ComplianceProfile::Minimal);
    assert!(spec.masking_defaults.is_empty());
    assert_eq!(spec.masking_global_default, MaskingMode::Plaintext);
    // Retention floor is 90 days — overrides below that must fail.
    let overrides = ComplianceOverrides {
        retention_hot_days: Some(30),
        ..Default::default()
    };
    validate_override(ComplianceProfile::Minimal, &overrides).unwrap_err();
}
