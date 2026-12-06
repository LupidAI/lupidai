//! F-14 — canonical audit `outcome` vocabulary.
//!
//! The audit `outcome` field historically carried three orthogonal axes
//! (governance decision, enforcement action, severity/lifecycle) collapsed
//! into one free-form string emitted by ~140 sites in three planes. The
//! resulting fragmentation (`deny` vs `denied` vs `block` vs `blocked`,
//! `ok`/`allow`/`allowed`/`permit`/`success`, …) silently zeroed multiple
//! deny-rate consumers and painted the Overview enforcement chart green.
//!
//! [`canonical_outcome`] maps every known governance-decision string onto the
//! 7-value canonical set and passes everything else through unchanged.
//!
//! Canonical set (the only decision-axis values a consumer should ever match):
//!
//! | leaf       | meaning                                              |
//! |------------|------------------------------------------------------|
//! | `allowed`  | permitted / succeeded (governance-allow ∪ op-ok ∪ CRUD) |
//! | `blocked`  | enforced deny — request/tool stopped at the decision plane |
//! | `filtered` | enforcement acted (DLP/PII mask, tool strip) but the call proceeded |
//! | `observed` | observe/advisory recorded — **includes `would_block`** |
//! | `hold`     | HITL pending — awaiting human approval                |
//! | `error`    | operation/engine failure — NOT a governance decision  |
//! | `alert`    | severity/notification fired — orthogonal to the decision axis |
//!
//! Everything else (lifecycle / admin / billing strings: `reloaded`, `usage`,
//! `decommissioned`, `partial_failure`, `exit_code_N`, `{N}_failed`, agent
//! status strings, …) is **passed through verbatim** by the identity-default.
//! These are not decisions; no decision-aggregator buckets them.
//!
//! ## The three correctness traps
//!
//! 1. **`would_block` / `allow_would_block` → `observed`, NEVER `blocked`.**
//!    They contain the substring "block" but are observe-mode counterfactuals,
//!    not enforced denies. Mapping them to `blocked` would inflate the
//!    enforced-deny rate with shadow signals and fire false deny-spike alerts.
//!    The match is exact-string, never substring, precisely to avoid this.
//! 2. **Identity passthrough is the default.** Unknown / lifecycle / admin
//!    strings (`reloaded`, `usage`, `decommissioned`, `partial_failure`,
//!    status strings, `exit_code_N`, `{N}_failed`) are returned UNCHANGED. The
//!    function never invents a value. Note `partial_failure` is deliberately
//!    NOT mapped to `error` (ORCHESTRATOR RESOLUTION 2026-06-25): the admin
//!    pipeline reads it as its own vocabulary.
//! 3. **Canonical → canonical is a no-op (idempotent).** Re-running the
//!    function on an already-canonical value returns it unchanged, so the
//!    flight-recorder chokepoint and the storage-layer `From`-impl guard can
//!    both fire without double-mapping.

use std::borrow::Cow;

/// Canonicalize a raw audit `outcome` string to its canonical leaf.
///
/// Returns a `&'static str` (wrapped in `Cow::Borrowed`) for every recognized
/// governance-decision string, and `Cow::Owned(raw.to_string())` for unknown /
/// lifecycle / admin strings (identity passthrough). Idempotent: canonical
/// inputs map to themselves.
///
/// See the module docs for the full mapping and the three correctness traps.
pub fn canonical_outcome(raw: &str) -> Cow<'static, str> {
    match raw {
        // ── Decision axis → ALLOW → `allowed` ──────────────────────────────
        // governance-allow ∪ operational-ok ∪ CRUD-success synonyms.
        "allow"
        | "allowed"
        | "permit"
        | "ok"
        | "success"
        | "passthrough"
        | "Allow"
        | "allow_observed_drift" => Cow::Borrowed("allowed"),

        // ── Decision axis → DENY/BLOCK → `blocked` ─────────────────────────
        // NOTE: `allow_would_block` and `would_block` are NOT here — they are
        // observe-mode counterfactuals (see the `observed` arm below).
        "deny" | "denied" | "blocked" | "blocked_unconfirmed" | "Deny" | "throttled" => {
            Cow::Borrowed("blocked")
        }

        // ── Observe axis → `observed` ──────────────────────────────────────
        // `would_block` / `allow_would_block` belong HERE, not in `blocked`.
        // Trap #1: do not let the substring "block" route them to `blocked`.
        "observed" | "would_block" | "allow_would_block" | "shadow_recorded" | "observe" => {
            Cow::Borrowed("observed")
        }

        // ── Enforcement-action axis → `filtered` ───────────────────────────
        "filtered" | "redacted" | "transform" => Cow::Borrowed("filtered"),

        // ── HITL pending → `hold` ──────────────────────────────────────────
        "pending" => Cow::Borrowed("hold"),

        // ── Error axis → `error` ───────────────────────────────────────────
        // `partial_failure` is intentionally absent — it passes through (admin
        // namespace, ORCHESTRATOR RESOLUTION 2026-06-25).
        "error" | "failure" | "heartbeat_error" => Cow::Borrowed("error"),

        // ── Severity/notification → `alert` ────────────────────────────────
        "alert" | "warn" | "flagged" => Cow::Borrowed("alert"),

        // ── Identity passthrough (Trap #2) ─────────────────────────────────
        // Everything else — already-canonical values (Trap #3, idempotent),
        // lifecycle / admin / billing strings (`reloaded`, `usage`,
        // `decommissioned`, `partial_failure`, `exit_code_N`, `{N}_failed`,
        // status strings, …) and any unknown future emitter string — is kept
        // verbatim. The function never invents a value.
        other => Cow::Owned(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full §1 ALLOW table.
    #[test]
    fn allow_synonyms_map_to_allowed() {
        for raw in [
            "allow",
            "allowed",
            "permit",
            "ok",
            "success",
            "passthrough",
            "Allow",
            "allow_observed_drift",
        ] {
            assert_eq!(canonical_outcome(raw), "allowed", "raw={raw}");
        }
    }

    /// The full §1 DENY/BLOCK table — minus the would_block pair (trap #1).
    #[test]
    fn deny_synonyms_map_to_blocked() {
        for raw in [
            "deny",
            "denied",
            "blocked",
            "blocked_unconfirmed",
            "Deny",
            "throttled",
        ] {
            assert_eq!(canonical_outcome(raw), "blocked", "raw={raw}");
        }
    }

    /// Trap #1 — the single easiest mis-mapping in the whole table.
    /// `would_block` AND `allow_would_block` are observe-mode counterfactuals;
    /// they must go to `observed`, NEVER `blocked`, despite containing "block".
    #[test]
    fn would_block_pair_maps_to_observed_not_blocked() {
        assert_eq!(canonical_outcome("would_block"), "observed");
        assert_eq!(canonical_outcome("allow_would_block"), "observed");
        // Belt-and-suspenders: assert they are NOT blocked.
        assert_ne!(canonical_outcome("would_block"), "blocked");
        assert_ne!(canonical_outcome("allow_would_block"), "blocked");
    }

    #[test]
    fn observe_synonyms_map_to_observed() {
        for raw in [
            "observed",
            "would_block",
            "allow_would_block",
            "shadow_recorded",
            "observe",
        ] {
            assert_eq!(canonical_outcome(raw), "observed", "raw={raw}");
        }
    }

    #[test]
    fn filter_synonyms_map_to_filtered() {
        for raw in ["filtered", "redacted", "transform"] {
            assert_eq!(canonical_outcome(raw), "filtered", "raw={raw}");
        }
    }

    #[test]
    fn pending_maps_to_hold() {
        assert_eq!(canonical_outcome("pending"), "hold");
    }

    #[test]
    fn error_synonyms_map_to_error() {
        for raw in ["error", "failure", "heartbeat_error"] {
            assert_eq!(canonical_outcome(raw), "error", "raw={raw}");
        }
    }

    #[test]
    fn alert_synonyms_map_to_alert() {
        for raw in ["alert", "warn", "flagged"] {
            assert_eq!(canonical_outcome(raw), "alert", "raw={raw}");
        }
    }

    /// Trap #2 — identity passthrough. Lifecycle / admin / billing strings are
    /// kept verbatim. `partial_failure` MUST NOT become `error`; `usage` MUST
    /// stay `usage` (B3 session-cost keys on the literal).
    #[test]
    fn lifecycle_and_admin_strings_pass_through_unchanged() {
        for raw in [
            "reloaded",
            "usage",
            "decommissioned",
            "partial_failure",
            "explicit_enabled",
            "started",
            "provisioning",
            "active",
            "inactive",
            "suspended",
            "quarantined",
            "terminated_by_heartbeat",
            "policy_revocation",
            "exit_code_0",
            "exit_code_137",
            "3_failed",
            "test",
            "reviewed",
            "gap_detected",
            "shadow_probe",
            // an entirely unknown future emitter string
            "some_brand_new_outcome",
        ] {
            assert_eq!(canonical_outcome(raw), raw, "raw={raw} must pass through");
        }
    }

    /// `partial_failure` specifically — the spec's drop-from-map decision.
    #[test]
    fn partial_failure_is_not_mapped_to_error() {
        assert_eq!(canonical_outcome("partial_failure"), "partial_failure");
        assert_ne!(canonical_outcome("partial_failure"), "error");
    }

    /// Trap #3 — idempotency. Every canonical value maps to itself, so the
    /// chokepoint and the storage-layer guard can both fire.
    #[test]
    fn canonical_values_are_idempotent() {
        for canon in [
            "allowed", "blocked", "filtered", "observed", "hold", "error", "alert",
        ] {
            assert_eq!(canonical_outcome(canon), canon, "canon={canon}");
            // Double application is also a no-op.
            let once = canonical_outcome(canon).into_owned();
            assert_eq!(canonical_outcome(&once), canon, "double canon={canon}");
        }
    }

    /// Known governance strings return a borrowed &'static str (no allocation);
    /// passthrough strings return owned.
    #[test]
    fn known_strings_borrow_unknown_strings_own() {
        assert!(matches!(canonical_outcome("deny"), Cow::Borrowed(_)));
        assert!(matches!(canonical_outcome("allowed"), Cow::Borrowed(_)));
        assert!(matches!(canonical_outcome("reloaded"), Cow::Owned(_)));
        assert!(matches!(canonical_outcome("usage"), Cow::Owned(_)));
    }
}
