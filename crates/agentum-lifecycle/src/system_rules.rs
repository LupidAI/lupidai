//! Seed three `is_system = TRUE` alert rules at tenant-create time. The
//! synthetic rules mirror three of the four `DeviceStateChip` states
//! — `silent`, `policy_stale`, `version_drift` —
//! except the chip surfaces the *current* device state badge while these
//! rules drive the alert *history* (firings, ack, suppress) via the same
//! per-tenant `alert_rules` engine operators already use.
//!
//! Operators can disable but not delete a system rule. The DELETE handler
//! at `crates/agentum-api/src/routes/alert_rules.rs::delete_rule` returns
//! 422 when `is_system = TRUE`; this module is the seed side of that
//! contract.
//!
//! ## Evaluator wiring
//!
//! The three synthetic predicates (`device_silent_30m`,
//! `device_policy_stale`, `device_version_drift`) target *device-state*
//! signals that live in the Postgres `devices` table, not in
//! `audit_events`. A hybrid path closes the gap: a 5-minute
//! transition detector in `agentum-api`
//! (`background/device_state_sweep.rs`) emits one audit event per
//! device-state crossing — `device_silent`, `device_policy_stale`,
//! `device_version_drift` (and the heartbeat handler emits
//! `device_recovered`). The existing rule evaluator (streaming +
//! scheduled planes in `rule_engine.rs` / `scheduled_rules.rs`) then
//! fires unchanged because the predicates resolve to real
//! `VALID_EVENT_TYPES` entries.
//!
//! With the sweep landed the three rules are seeded `enabled = TRUE` so
//! operators get device-state alerts out of the box. Operators can
//! still flip `enabled = FALSE` per rule via the alert-rules admin
//! surface; the DELETE-refusal contract (`is_system = TRUE`) is
//! unchanged.
//!
//! ## Endpoint audit chain gap (R17)
//!
//! A fourth rule, `device_audit_chain_gap`, alerts when central accepts an
//! endpoint audit segment that does not link to the last one it accepted
//! (`routes/endpoint_logs.rs::ingest_logs` emits the event): audit from that
//! device was lost on the way. Tenants that existed before it was added get it
//! from migration `235_device_audit_chain_gap_rule.sql`, which must stay in
//! step with the entry below (`migration_235_matches_the_seeded_rule`).

use agentum_core::AgentumError;

/// Stable rule-id suffixes for the three synthetic rules. The full
/// `rule_id` is `sys_<tenant_id>_<suffix>` so a single tenant cannot
/// hold two copies (PRIMARY KEY on `rule_id`) and the IDs are
/// deterministic for tests + audit-log correlation.
const SUFFIX_SILENT: &str = "device_silent_30m";
const SUFFIX_POLICY_STALE: &str = "device_policy_stale";
const SUFFIX_VERSION_DRIFT: &str = "device_version_drift";
const SUFFIX_AUDIT_CHAIN_GAP: &str = "device_audit_chain_gap";

/// Silent-device threshold in seconds. A device counts as "silent"
/// when its `last_heartbeat_at` is older than this many seconds
/// (or NULL — has never heartbeated). 30 minutes.
///
/// Re-used by the workspace-posture stat band so the posture band
/// matches the alert engine's default rule — moving one without the
/// other silently desyncs the dashboard from the firing surface.
pub const SILENT_DEVICE_THRESHOLD_SECS: i64 = 1_800;

/// Stale-policy threshold in seconds. A device counts as "stale" when
/// the last apply was more than this many seconds ago. 24 hours. Same
/// re-use rationale as [`SILENT_DEVICE_THRESHOLD_SECS`].
pub const STALE_POLICY_THRESHOLD_SECS: i64 = 86_400;

/// `created_by` marker for system-seeded rows. Mirrors the bootstrap
/// audit-event posture (`granted_by_email = 'system'` in `tenants.rs`).
const SYSTEM_CREATED_BY: &str = "system";

/// Spec for one synthetic rule. Names are stable per-tenant; the seed
/// also relies on the `(tenant_id, name)` unique index (mig 120) to
/// double-guard against duplicate seeds, but the primary defense is the
/// idempotent `ON CONFLICT (rule_id) DO NOTHING`.
struct SystemRule {
    /// `rule_id` suffix (stable token, snake_case).
    suffix: &'static str,
    /// Human-visible rule name. Matches the chip-state label.
    name: &'static str,
    /// Severity stamped onto the eventual `alerts` row (info / warning).
    severity: &'static str,
    /// Allow-listed audit `event_type` the predicate hangs off. Must be
    /// in `VALID_EVENT_TYPES`; `device_enrolled` is the closest existing
    /// device-scoped event. The evaluator-side gap is documented at the
    /// top of this module.
    event_type: &'static str,
    /// Title template fed into `AlertSink::fire`'s render contract.
    title_template: &'static str,
    /// Dedup-key template. Stable per-(tenant, device) so the same
    /// device-state issue collapses occurrences instead of paging on
    /// every fire.
    dedup_key_template: &'static str,
    /// Window in seconds — the cadence at which the evaluator re-checks.
    window_secs: i32,
    /// Threshold (count). Synthetic rules fire on the first occurrence.
    threshold: i32,
}

/// The three synthetic rules, in deterministic order (matches the
/// alphabetical order returned by the seed-check test).
const SYSTEM_RULES: &[SystemRule] = &[
    SystemRule {
        suffix: SUFFIX_AUDIT_CHAIN_GAP,
        name: "Endpoint audit chain gap",
        // Audit evidence from a governed device is missing from central.
        severity: "critical",
        event_type: "device_audit_chain_gap",
        title_template:
            "Audit gap on device {{device_id}}: some of its audit never reached central",
        dedup_key_template: "{{tenant_id}}:device_audit_chain_gap:{{device_id}}",
        // Fires on the first gap; the window keeps it on the streaming plane.
        window_secs: 3_600,
        threshold: 1,
    },
    SystemRule {
        suffix: SUFFIX_POLICY_STALE,
        name: "Device policy is stale",
        severity: "warning",
        event_type: "device_policy_stale",
        title_template: "Device {{agent_id}} policy not applied in 24h",
        dedup_key_template: "{{tenant_id}}:device_policy_stale:{{agent_id}}",
        // 24h window (in seconds) — matches the spec's stale threshold.
        window_secs: STALE_POLICY_THRESHOLD_SECS as i32,
        threshold: 1,
    },
    SystemRule {
        suffix: SUFFIX_SILENT,
        name: "Device silent for 30 minutes",
        severity: "warning",
        event_type: "device_silent",
        title_template: "Device {{agent_id}} has been silent for 30+ minutes",
        dedup_key_template: "{{tenant_id}}:device_silent_30m:{{agent_id}}",
        // 30min window in seconds.
        window_secs: SILENT_DEVICE_THRESHOLD_SECS as i32,
        threshold: 1,
    },
    SystemRule {
        suffix: SUFFIX_VERSION_DRIFT,
        name: "Device launcher version drift",
        severity: "info",
        event_type: "device_version_drift",
        title_template: "Device {{agent_id}} is 2+ minor versions behind",
        dedup_key_template: "{{tenant_id}}:device_version_drift:{{agent_id}}",
        // 1h re-check cadence; the actual delta is evaluator-side.
        window_secs: 3_600,
        threshold: 1,
    },
];

/// Build the `match_predicate` JSON for a system rule. Structurally
/// valid against `MatchPredicate` / `validate_predicate` so the row
/// passes the upsert-boundary gates that operator-authored PUTs hit.
fn match_predicate_json(event_type: &str) -> serde_json::Value {
    serde_json::json!({
        "leaf": {
            "field": "event_type",
            "op": "eq",
            "value": event_type,
        }
    })
}

/// Build the `action` JSON for a system rule (matches the
/// `agentum_core::models::alert_rule::Action` serde shape).
fn action_json(rule: &SystemRule) -> serde_json::Value {
    serde_json::json!({
        "alert_type": "operational_alert",
        "severity": rule.severity,
        "title_template": rule.title_template,
        "dedup_key_template": rule.dedup_key_template,
        "suppress_system": false,
    })
}

/// Seed the three `is_system = TRUE` alert rules for `tenant_id` inside
/// the caller's transaction. Idempotent via `ON CONFLICT (rule_id) DO
/// NOTHING` so a retried tenant-create call cannot duplicate rows.
///
/// The rules are seeded `enabled = TRUE` (see module docs); the
/// device-state-sweep transition detector lands the matching
/// `device_silent`/`device_policy_stale`/`device_version_drift` audit
/// events so the existing rule evaluator fires unchanged. Operators
/// can disable a rule via the alert-rules admin surface; the
/// DELETE-refusal (`is_system = TRUE`) contract is unchanged.
pub async fn seed_system_alert_rules(
    tenant_id: &str,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
) -> Result<(), AgentumError> {
    let now = chrono::Utc::now().to_rfc3339();

    for rule in SYSTEM_RULES {
        let rule_id = format!("sys_{tenant_id}_{}", rule.suffix);
        let mp = serde_json::to_string(&match_predicate_json(rule.event_type))
            .map_err(AgentumError::Serialization)?;
        let action_s =
            serde_json::to_string(&action_json(rule)).map_err(AgentumError::Serialization)?;

        sqlx::query(
            "INSERT INTO alert_rules \
             (rule_id, tenant_id, name, enabled, match_predicate, window_secs, \
              threshold, action, metric, plane, created_at, updated_at, created_by, is_system) \
             VALUES ($1, $2, $3, TRUE, $4::jsonb, $5, $6, $7::jsonb, 'count', 'auto', \
                     $8::timestamptz, $8::timestamptz, $9, TRUE) \
             ON CONFLICT (rule_id) DO NOTHING",
        )
        .bind(&rule_id)
        .bind(tenant_id)
        .bind(rule.name)
        .bind(&mp)
        .bind(rule.window_secs)
        .bind(rule.threshold)
        .bind(&action_s)
        .bind(&now)
        .bind(SYSTEM_CREATED_BY)
        .execute(&mut **tx)
        .await
        .map_err(AgentumError::Database)?;
        // Note: `&mut **tx` derefs `&mut Transaction` → `Transaction` →
        // the inner connection executor. sqlx's `Executor` impl on the
        // `Any` backend lands on `&mut <C as Connection>::Database`.
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::alert_rule::MatchPredicate;

    #[test]
    fn match_predicate_json_round_trips_through_typed_decoder() {
        // The seeded `match_predicate` value must decode cleanly into the
        // typed `MatchPredicate` enum — this is the same shape the API
        // handlers + rule registry expect on read.
        for rule in SYSTEM_RULES {
            let v = match_predicate_json(rule.event_type);
            let s = serde_json::to_string(&v).expect("serialize predicate");
            let _: MatchPredicate = serde_json::from_str(&s)
                .unwrap_or_else(|e| panic!("rule {} predicate must decode: {e}", rule.suffix));
        }
    }

    #[test]
    fn system_rules_use_only_whitelisted_event_types() {
        use agentum_core::models::alert_rule::VALID_EVENT_TYPES;
        for rule in SYSTEM_RULES {
            assert!(
                VALID_EVENT_TYPES.contains(&rule.event_type),
                "system rule {} references non-whitelisted event_type {}",
                rule.suffix,
                rule.event_type
            );
        }
    }

    #[test]
    fn system_rules_are_distinct_and_four() {
        let mut suffixes: Vec<&str> = SYSTEM_RULES.iter().map(|r| r.suffix).collect();
        suffixes.sort();
        assert_eq!(
            suffixes,
            vec![
                "device_audit_chain_gap",
                "device_policy_stale",
                "device_silent_30m",
                "device_version_drift"
            ]
        );
    }

    /// R17 — migration 235 backfills the chain-gap rule for tenants that
    /// existed before it. Its literal SQL must carry exactly what the seed
    /// writes for new tenants, or the two populations drift apart.
    #[test]
    fn migration_235_matches_the_seeded_rule() {
        let sql = include_str!("../../../migrations/235_device_audit_chain_gap_rule.sql");
        let rule = SYSTEM_RULES
            .iter()
            .find(|r| r.suffix == SUFFIX_AUDIT_CHAIN_GAP)
            .expect("chain-gap rule is seeded");
        // Field by field, not whole-object string equality: serde_json key
        // order depends on crate features, and jsonb normalises it anyway.
        for needle in [
            format!("'sys_' || t.tenant_id || '_{}'", rule.suffix),
            format!("'{}'", rule.name),
            format!("\"value\":\"{}\"", rule.event_type),
            "\"alert_type\":\"operational_alert\"".to_string(),
            format!("\"severity\":\"{}\"", rule.severity),
            format!("\"title_template\":\"{}\"", rule.title_template),
            format!("\"dedup_key_template\":\"{}\"", rule.dedup_key_template),
            "\"suppress_system\":false".to_string(),
            format!(" {}, {},", rule.window_secs, rule.threshold),
        ] {
            assert!(sql.contains(&needle), "migration 235 must contain {needle}");
        }
    }
}
