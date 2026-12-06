//! VG-01: request-boundary stale-bundle fail-CLOSED gate (engine gap G1).
//!
//! Central going dark must NOT let the engine enforce a frozen enforcement
//! bundle forever — a capability revoke / suspend pushed AFTER the engine lost
//! contact would never land. When the operator configures a non-zero
//! `max_staleness_secs`, both decision surfaces (`/v1/authorize{,/batch}` and
//! the R22 LLM reverse proxy) consult this helper at the request boundary and
//! refuse to serve once central has been UNREACHABLE for longer than the window
//! (fail CLOSED).
//!
//! ## VG-01b: key on last-CONTACT, not last-CHANGE
//!
//! Staleness is measured from the last time the syncer's `fetch_policy()`
//! returned `Ok(_)` (central answered — `Changed`, `Unchanged`, or `Absent`),
//! NOT from the last bundle content change. VG-01 as first shipped read
//! `engine.status().synced_at`, which advances only on a bundle content CHANGE
//! (`LocalEngine::load`). A STABLE policy therefore froze that timestamp at boot
//! while central kept answering every poll, so the gate spuriously denied ALL
//! traffic after the window even with central perfectly healthy. The gate now
//! reads a shared last-successful-CONTACT clock ([`crate::sync::SyncClock`])
//! instead: `0` = never contacted this session (fail closed — no freshness
//! evidence yet), any positive value = unix seconds of the last `Ok(_)` fetch.
//!
//! ## Why here and not in `LocalEngine::authorize`
//!
//! `LocalEngine::authorize` is the pure, clock-free Cedar cache path (L01
//! sync-purity): reading the wall clock inside it would poison the
//! generation-keyed decision cache and break the sync contract. This helper is
//! the request-boundary check instead — it reads the wall clock ONCE per
//! request and compares it to the last-contact clock, leaving the engine's
//! decision path untouched.

use chrono::Utc;

/// Details of a fired stale-bundle gate. Surfaced by both decision surfaces
/// (deny audit + wire reason) and by `/v1/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleInfo {
    /// Age (seconds) since the last successful contact with central, or `None`
    /// when central has NOT been reached this session at all (fail closed
    /// rather than open — no freshness evidence yet).
    pub bundle_age_secs: Option<u64>,
    /// The configured staleness window (seconds) that was exceeded.
    pub max_staleness_secs: u64,
}

impl StaleInfo {
    /// Human-readable deny reason for the wire / audit row.
    pub fn reason(&self) -> String {
        match self.bundle_age_secs {
            Some(age) => format!(
                "enforcement bundle is stale: {age}s since last successful sync exceeds \
                 max_staleness_secs={} (central unreachable — failing closed)",
                self.max_staleness_secs
            ),
            None => format!(
                "central never reached this session and max_staleness_secs={} is set \
                 (no freshness evidence — failing closed)",
                self.max_staleness_secs
            ),
        }
    }
}

/// Return `Some(StaleInfo)` when the max-staleness gate is ENABLED
/// (`max_staleness_secs` is `Some(n)` with `n > 0`) AND either:
///   - central has NOT been contacted this session (`last_contact_secs == 0`),
///     OR
///   - the last successful contact is older than the window.
///
/// Returns `None` when the gate is DISABLED (`None` / `Some(0)`), regardless of
/// contact age — a pure back-compat no-op (VG-01 test (b)).
///
/// `last_contact_secs` is the unix-seconds value read from the shared
/// [`crate::sync::SyncClock`] (`0` = never contacted this session). The syncer
/// stores `Utc::now().timestamp()` into it on every `Ok(_)` fetch outcome, so a
/// STABLE policy that keeps syncing successfully never trips the gate (VG-01b).
///
/// Reads the wall clock at the request boundary. Deliberately NOT invoked from
/// `LocalEngine::authorize` so the sync decision cache stays clock-free (L01).
///
/// A benign forward clock slew (last-contact stored in the future) yields a
/// non-positive age, which is treated as fresh — the `age > max` comparison is
/// never satisfied by a negative age. A backward slew / stalled clock only
/// makes contact look older, which fails CLOSED (the safe direction).
///
/// ## ENG-6 B1a: cold-boot grace
///
/// With the gate now fail-CLOSED by default, a cold boot while central is
/// briefly unreachable would deny ALL traffic from t=0 — even though a valid
/// disk-cached bundle is loaded. `boot_grace_until_secs` (unix seconds; `0` =
/// no grace) suppresses ONLY the never-contacted (`last_contact_secs == 0`)
/// deny while `now < boot_grace_until_secs`, letting the engine serve off the
/// disk cache during a bounded startup window. Once the grace elapses (or if
/// central was ever contacted and later went stale), the gate fails CLOSED as
/// before. The grace never widens the aged-contact deny path.
pub fn stale_bundle_denial(
    last_contact_secs: i64,
    max_staleness_secs: Option<u64>,
    boot_grace_until_secs: i64,
) -> Option<StaleInfo> {
    let max = max_staleness_secs.filter(|n| *n > 0)?;
    let now = Utc::now().timestamp();
    // Gate enabled but central never reached this session.
    if last_contact_secs == 0 {
        // ENG-6 B1a: during the bounded boot grace, serve off the disk-cached
        // bundle — a transient central blip at startup must not deny ALL
        // traffic from t=0. Fail closed once the grace elapses.
        if boot_grace_until_secs > 0 && now < boot_grace_until_secs {
            return None;
        }
        return Some(StaleInfo {
            bundle_age_secs: None,
            max_staleness_secs: max,
        });
    }
    let age = now - last_contact_secs;
    if age > max as i64 {
        Some(StaleInfo {
            // `age > max >= 1 > 0`, so the cast is always non-negative.
            bundle_age_secs: Some(age as u64),
            max_staleness_secs: max,
        })
    } else {
        None
    }
}

/// Seconds since the last successful contact with central, or `None` when
/// central has NOT been reached this session (`last_contact_secs == 0`). Used by
/// `/v1/health` to report `bundle_age_secs` from the SAME last-contact clock the
/// staleness gate reads, so `stale` and the reported age stay consistent. A
/// negative raw age (forward clock slew) is clamped to `0`.
pub fn bundle_age_secs(last_contact_secs: i64) -> Option<u64> {
    if last_contact_secs == 0 {
        return None;
    }
    Some((Utc::now().timestamp() - last_contact_secs).max(0) as u64)
}

/// ENG-7 S2: the single source of truth for the `(stale, bundle_age_secs)` pair
/// both `/v1/health` bodies report. The decision-plane `/v1/health`
/// (`server.rs::health`) and the R22 proxy `/v1/health`
/// (`proxy.rs::proxy_health`) BOTH call this so the two bodies can never drift
/// apart again (they previously did — the proxy body omitted `stale` +
/// `bundle_age_secs` entirely).
///
/// - `stale` mirrors the fail-closed gate exactly: `true` iff
///   [`stale_bundle_denial`] fires for the same `(last_contact, max, grace)`
///   inputs the request-boundary gate reads. Default-OFF (`max` `None`/`0`) →
///   always `false`.
/// - `bundle_age_secs` derives from the SAME last-contact clock via
///   [`bundle_age_secs`], so the reported age is consistent with the deny
///   decision (`None` until the first successful contact).
///
/// The caller AND-s `stale` with its own readiness (HTTP 200) where relevant —
/// this helper reports the pure gate posture and does not know the engine's
/// bundle-loaded state.
pub fn health_staleness(
    last_contact_secs: i64,
    max_staleness_secs: Option<u64>,
    boot_grace_until_secs: i64,
) -> (bool, Option<u64>) {
    let stale =
        stale_bundle_denial(last_contact_secs, max_staleness_secs, boot_grace_until_secs).is_some();
    (stale, bundle_age_secs(last_contact_secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::LocalEngine;
    use crate::state::EnforcementBundle;

    const PERMIT_ALL: &str = "permit(principal, action, resource);";

    /// (b) The gate is a pure no-op when disabled (`None` and `Some(0)`),
    /// regardless of contact age — the back-compat guard.
    #[test]
    fn disabled_gate_is_noop_regardless_of_contact() {
        let now = Utc::now().timestamp();
        // Fresh contact, ancient contact, and never-contacted (0) all no-op
        // while the gate is disabled.
        for last_contact in [now, now - 10_000, 0] {
            // Grace disabled (`0`): the disabled gate is a no-op regardless.
            assert!(stale_bundle_denial(last_contact, None, 0).is_none());
            assert!(stale_bundle_denial(last_contact, Some(0), 0).is_none());
        }
    }

    /// (c1) Never contacted central this session (clock `0`) + gate enabled +
    /// NO boot grace (`0`) → fail closed immediately (`Some`, age `None`).
    #[test]
    fn never_contacted_fails_closed_when_enabled() {
        let info = stale_bundle_denial(0, Some(120), 0).expect("must fail closed");
        assert_eq!(info.bundle_age_secs, None);
        assert_eq!(info.max_staleness_secs, 120);
        assert!(info.reason().contains("never reached"));
    }

    /// ENG-6 B1a (1): never-contacted + gate enabled + `now < boot_grace_until`
    /// → served during the bounded boot grace (`None`, off the disk cache).
    #[test]
    fn never_contacted_served_during_boot_grace() {
        // Grace deadline 120s in the future → `now < grace`.
        let grace_until = Utc::now().timestamp() + 120;
        assert!(
            stale_bundle_denial(0, Some(900), grace_until).is_none(),
            "never-contacted must serve off disk cache during the boot grace"
        );
    }

    /// ENG-6 B1a (2): never-contacted + gate enabled + `now >= boot_grace_until`
    /// (grace already elapsed) → fail CLOSED (`Some`, age `None`).
    #[test]
    fn never_contacted_fails_closed_after_boot_grace() {
        // Grace deadline 10s in the PAST → `now >= grace`.
        let grace_until = Utc::now().timestamp() - 10;
        let info = stale_bundle_denial(0, Some(900), grace_until)
            .expect("must fail closed once the boot grace elapses");
        assert_eq!(info.bundle_age_secs, None);
        assert_eq!(info.max_staleness_secs, 900);
        assert!(info.reason().contains("never reached"));
    }

    /// (c2) A fresh successful contact (clock == now) is NOT stale under any
    /// positive window.
    #[test]
    fn fresh_contact_is_not_stale() {
        let now = Utc::now().timestamp();
        assert!(stale_bundle_denial(now, Some(120), 0).is_none());
        // Even the strictest enabled window (1s): contact happened this second.
        assert!(stale_bundle_denial(now, Some(1), 0).is_none());
    }

    /// VG-01b REGRESSION: the production-breaking bug. A STABLE policy freezes
    /// the loaded bundle's own `synced_at` at boot while central keeps answering
    /// every poll. Pre-fix the gate read `engine.status().synced_at` and denied
    /// ALL traffic after the window even with central healthy. The gate now
    /// keys on the last-CONTACT clock, so a bundle whose CONTENT age is
    /// arbitrarily old is NOT stale as long as contact is fresh.
    #[test]
    fn fresh_contact_with_old_bundle_content_is_not_stale() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("load");
        // Age the loaded bundle content well past the strictest window.
        std::thread::sleep(std::time::Duration::from_millis(1_200));
        // ...but central was just contacted this instant (clock = now).
        let last_contact = Utc::now().timestamp();
        assert!(
            stale_bundle_denial(last_contact, Some(1), 0).is_none(),
            "fresh contact must NOT be stale even with an old bundle (VG-01b)"
        );
        // And the health-age helper reflects the fresh contact, not the old
        // bundle content.
        assert_eq!(bundle_age_secs(last_contact), Some(0));
    }

    /// (c3) Last contact older than the window → `Some` with the reported age.
    /// Deterministic (no sleep): synthesise a contact 200s in the past against a
    /// 120s window.
    #[test]
    fn contact_older_than_window_is_stale() {
        let last_contact = Utc::now().timestamp() - 200;
        let info =
            stale_bundle_denial(last_contact, Some(120), 0).expect("must be stale after 200s gap");
        let age = info.bundle_age_secs.expect("aged contact reports an age");
        assert!((200..=205).contains(&age), "expected age ~200s, got {age}");
        assert_eq!(info.max_staleness_secs, 120);
        assert!(info.reason().contains("stale"));
    }

    /// ENG-7 S2: `health_staleness` returns a `(stale, age)` pair consistent
    /// with the gate + the age helper for the SAME inputs, so both `/v1/health`
    /// bodies (server.rs + proxy.rs) can't drift.
    #[test]
    fn health_staleness_is_consistent_with_gate_and_age() {
        let now = Utc::now().timestamp();
        // Gate disabled → never stale, but age still reports off the clock.
        let (stale, age) = health_staleness(now - 5, None, 0);
        assert!(!stale);
        assert_eq!(age, bundle_age_secs(now - 5));
        // Gate enabled + aged past the window → stale, age reported.
        let (stale, age) = health_staleness(now - 200, Some(120), 0);
        assert!(stale);
        assert!(age.expect("aged contact reports an age") >= 200);
        // Gate enabled + fresh contact → not stale.
        let (stale, _) = health_staleness(now, Some(120), 0);
        assert!(!stale);
        // Never contacted + enabled + no grace → stale, age None.
        let (stale, age) = health_staleness(0, Some(120), 0);
        assert!(stale);
        assert_eq!(age, None);
    }

    /// `bundle_age_secs` is `None` before first contact, `Some(0..)` after.
    #[test]
    fn bundle_age_secs_reflects_last_contact() {
        assert!(bundle_age_secs(0).is_none());
        let now = Utc::now().timestamp();
        assert_eq!(bundle_age_secs(now), Some(0));
        let age = bundle_age_secs(now - 5).expect("positive contact reports an age");
        assert!((5..=10).contains(&age), "expected age ~5s, got {age}");
    }
}
