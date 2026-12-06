//! Task G (2026-10-07): live endpoint governance posture.
//!
//! The endpoint proxy governs ONE bound agent. Central ships that agent's
//! `governance_posture` on the bundle (`"observe"` | `"enforce"` | `null`);
//! the policy sync loop re-reads it on every refresh and stores it here, and
//! the Gate-2 closures read it at DECISION time — so a flip lands on in-flight
//! and new connections (H1 and H2 alike) without a restart.
//!
//! R01 §4 — Observe is **audit-only**. Under [`PostureMode::Observe`] EVERY
//! non-allow Gate-2 verdict (shell analyzable or not, explicit `forbid`,
//! catalog hard floor, Unknown tier, non-shell tools, Gate-3 argument
//! blocklist `Block`) becomes `allowed = true, would_block = true` with the
//! reason `posture=observe: would deny: <first deny reason>`, keeping the full
//! evaluation for audit, and request-side DLP `Block` outcomes are downgraded
//! to warn-and-audit. The ONLY thing observe still blocks is the central kill
//! switch: an agent suspended by central (`deny_code = agent_suspended`, or a
//! non-active bundle `agent_status` ⇒ `deny_agent_inactive`) — see
//! `mitm::authorize_endpoint_tool_call`.
//!
//! "Observe" can only be in force after a bundle with `posture=observe` was
//! applied (the handle starts in Enforce), so a structural "no policy loaded"
//! under Observe means "a previously-seen bundle said observe": it is
//! softened; a cold start with no bundle ever loaded stays Enforce and
//! therefore stays deny (fail-closed).
//!
//! Staleness (fail-closed reversion, unchanged in kind): an Observe not
//! refreshed by a successful bundle poll within the TTL (default 24 h,
//! [`DEFAULT_POSTURE_TTL`]) reverts to Enforce. While the bundle is merely
//! overdue (older than [`STALE_WARN_AFTER`], still inside the TTL) a WARN is
//! logged at most every [`STALE_WARN_INTERVAL`] so a central outage is visible
//! long before the posture flips.
//!
//! R05 — a restart is invisible: the last-known-good record
//! (`crate::last_good`) re-installs the persisted posture at start through
//! [`EndpointPosture::restore`], as a refresh that was already `age` old (so
//! a restored Observe still reverts `ttl − age` from now), with the
//! posture-epoch ordering state seeded from the record.
//!
//! Deliberately NOT the engine's `EnforcementBundle::governance_posture`:
//! on the endpoint plane that field stays `None` (inherit) because the
//! engine's Observe neuters the declared-tools and MCP fences wholesale (not
//! only the default deny), and its Enforce turns an empty `declared_tools`
//! into deny-all-tools. Nor is it `MitmContext::gateway_mode` (the legacy
//! VG-17-S4 mode-gate). The MCP `tools/call`, `ws.connect` and WebSocket
//! prompt gates honour this posture too (`mitm::request_deny_disposition`):
//! under Observe an ordinary deny forwards with a `would_block` audit row,
//! while the kill switch and an unbound PDP still block.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The posture Gate-2 applies to one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostureMode {
    /// Every deny blocks (the default; also what missing/unknown maps to).
    #[default]
    Enforce,
    /// Audit-only: every deny (except the central kill switch) is allowed
    /// through with `would_block = true`.
    Observe,
}

impl PostureMode {
    /// Map the bundle's wire value. ONLY the exact string `"observe"` (case-
    /// and whitespace-insensitive) yields [`PostureMode::Observe`]; `null`,
    /// absent, `"enforce"`, `"inherit"`, any other string or a non-string all
    /// yield [`PostureMode::Enforce`] (fail-closed).
    pub fn from_wire(value: Option<&serde_json::Value>) -> Self {
        match value.and_then(serde_json::Value::as_str) {
            Some(s) if s.trim().eq_ignore_ascii_case("observe") => Self::Observe,
            _ => Self::Enforce,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Observe => "observe",
        }
    }
}

/// Fix round 1 (R4): env var overriding the posture TTL, in seconds.
pub const POSTURE_TTL_ENV: &str = "AGENTUM__POSTURE_TTL_SECS";

/// Default posture TTL — an Observe posture not refreshed by a successful
/// bundle poll within this window reverts to Enforce.
///
/// R01 §4: 24 h (was 300 s). The observe pilot must not flip to enforce on a
/// short central blip; posture changes are authenticated bundle data, and a
/// stale bundle is surfaced by the [`STALE_WARN_INTERVAL`] WARN long before
/// the reversion. `AGENTUM__POSTURE_TTL_SECS` still overrides it.
pub const DEFAULT_POSTURE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// R01 §4: an Observe bundle older than this (but inside the TTL) is "stale":
/// still honoured, but a WARN is logged (rate-limited by
/// [`STALE_WARN_INTERVAL`]). Equal to [`MIN_POSTURE_TTL`] — two missed 30 s
/// sync intervals.
pub const STALE_WARN_AFTER: Duration = MIN_POSTURE_TTL;

/// R01 §4: minimum spacing between "bundle is stale" WARNs.
pub const STALE_WARN_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Fix round 2: the TTL floor — 2× the 30 s bundle sync interval, so one
/// slow / missed poll cannot flap the posture.
pub const MIN_POSTURE_TTL: Duration = Duration::from_secs(60);

/// Parse a [`POSTURE_TTL_ENV`] value. Absent, unparseable or `0` ⇒
/// [`DEFAULT_POSTURE_TTL`] (fail-closed: a bad setting never disables the
/// TTL); below [`MIN_POSTURE_TTL`] ⇒ clamped up, with a warning.
pub fn ttl_from_env_value(value: Option<&str>) -> Duration {
    let ttl = value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map_or(DEFAULT_POSTURE_TTL, Duration::from_secs);
    if ttl < MIN_POSTURE_TTL {
        tracing::warn!(
            requested_secs = ttl.as_secs(),
            min_secs = MIN_POSTURE_TTL.as_secs(),
            "{POSTURE_TTL_ENV} below 2x the bundle sync interval — clamped"
        );
        return MIN_POSTURE_TTL;
    }
    ttl
}

/// Sentinel for [`Inner::last_stale_warn_ms`]: no stale WARN logged yet.
const NO_WARN_YET: u64 = u64::MAX;

#[derive(Debug)]
struct Inner {
    /// The posture last installed by a successful bundle refresh.
    observe: AtomicBool,
    /// When it was installed, in ms since `epoch`.
    refreshed_ms: AtomicU64,
    /// R05: how old (ms) the installed refresh already was when it was
    /// installed — non-zero only after [`EndpointPosture::restore`]
    /// re-installed a persisted posture; every live install resets it.
    age_offset_ms: AtomicU64,
    epoch: Instant,
    ttl: Duration,
    /// R01 §4: when the last stale-bundle WARN was logged, in ms since
    /// `epoch`; [`NO_WARN_YET`] before the first one.
    last_stale_warn_ms: AtomicU64,
    /// Fix round 2 (R9) + Task M #5: posture-refresh ordering state.
    ordering: Mutex<EpochOrdering>,
}

/// Task M #5: ordering state for posture refreshes.
#[derive(Debug, Default)]
struct EpochOrdering {
    /// Agent the high-water mark belongs to. A bundle for a DIFFERENT bound
    /// agent resets `high_water` (its `posture_epoch_ms` is that agent row's
    /// clock, not comparable with the previous agent's).
    agent_id: Option<String>,
    /// Highest `posture_epoch_ms` applied for `agent_id` (`None` = none yet).
    high_water: Option<i64>,
    /// Sticky: some bundle carried `posture_epoch_ms`, i.e. central emits it.
    /// From then on a field-less Observe is a replayed / downgraded response
    /// and is rejected. Deliberately NOT reset on an agent change (the same
    /// central serves every agent — stricter, fail-closed).
    epoch_seen: bool,
}

impl EpochOrdering {
    /// Fix round 2 (R9) + Task M #5: admit (`true`) or reject a posture
    /// install for `agent_id` from a bundle stamped `bundle_epoch`, updating
    /// the high-water mark. Shared by live refreshes and the R05 restore, so
    /// both apply exactly the same ordering rule.
    fn admit(&mut self, mode: PostureMode, bundle_epoch: Option<i64>, agent_id: &str) -> bool {
        if self.agent_id.as_deref() != Some(agent_id) {
            if self.agent_id.is_some() {
                tracing::info!(
                    agent_id,
                    "bound agent changed — resetting the posture epoch high-water mark"
                );
            }
            self.agent_id = Some(agent_id.to_string());
            self.high_water = None;
        }
        match bundle_epoch {
            Some(e) => {
                if mode == PostureMode::Observe && self.high_water.is_some_and(|hw| e < hw) {
                    tracing::warn!(
                        bundle_epoch = e,
                        last_applied_epoch = self.high_water,
                        "rejected posture=observe from a bundle older than the last applied one"
                    );
                    return false;
                }
                self.epoch_seen = true;
                self.high_water = Some(self.high_water.map_or(e, |hw| hw.max(e)));
            }
            None => {
                if mode == PostureMode::Observe && self.epoch_seen {
                    tracing::warn!(
                        "rejected posture=observe from a bundle without posture_epoch_ms \
                         (central emits the field)"
                    );
                    return false;
                }
            }
        }
        true
    }

    /// R05: seed the state from a persisted snapshot for `binding` (at
    /// start). Monotone — it only raises the high-water mark and only sets
    /// `epoch_seen` — so seeding can only ever reject MORE Observes.
    fn seed(&mut self, snapshot: OrderingSnapshot, binding: &str) {
        if self.agent_id.as_deref() != Some(binding) {
            self.agent_id = Some(binding.to_string());
            self.high_water = None;
        }
        self.high_water = match (self.high_water, snapshot.high_water) {
            (Some(live), Some(saved)) => Some(live.max(saved)),
            (live, saved) => live.or(saved),
        };
        self.epoch_seen |= snapshot.epoch_seen;
    }
}

/// R05: the posture-epoch ordering state, as persisted in the last-known-good
/// record (read when saving, seeded back on restore) so a replayed older
/// Observe stays rejected across a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OrderingSnapshot {
    /// Highest `posture_epoch_ms` applied for the bound agent.
    pub high_water: Option<i64>,
    /// Sticky: some bundle carried `posture_epoch_ms`.
    pub epoch_seen: bool,
}

/// R05: a posture persisted in the last-known-good record, re-installed at
/// start by [`EndpointPosture::restore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredPosture {
    /// The posture to restore: the persisted bundle's, already Enforce when
    /// the caller must not restore Observe (e.g. a future `fetched_at`).
    pub mode: PostureMode,
    /// The persisted bundle's `posture_epoch_ms`.
    pub bundle_epoch: Option<i64>,
    /// How old the persisted refresh is now (`now − fetched_at`).
    pub age: Duration,
    /// The ordering state when the record was saved.
    pub ordering: OrderingSnapshot,
}

/// Shared, lock-free handle to the live posture. Cloning shares the same
/// cell (every per-connection context clone sees later updates).
///
/// Fix round 1 (R4): Observe is honoured only while FRESH — if no successful
/// bundle refresh installed it within the TTL, [`EndpointPosture::mode`]
/// returns Enforce and the stored posture is reverted (logged + audited once).
#[derive(Debug, Clone)]
pub struct EndpointPosture(Arc<Inner>);

impl Default for EndpointPosture {
    fn default() -> Self {
        Self::with_ttl(DEFAULT_POSTURE_TTL)
    }
}

impl EndpointPosture {
    /// A fresh handle in [`PostureMode::Enforce`] with the default TTL.
    pub fn enforce() -> Self {
        Self::default()
    }

    /// A fresh handle in [`PostureMode::Enforce`] with TTL `ttl`.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self(Arc::new(Inner {
            observe: AtomicBool::new(false),
            refreshed_ms: AtomicU64::new(0),
            age_offset_ms: AtomicU64::new(0),
            epoch: Instant::now(),
            ttl,
            last_stale_warn_ms: AtomicU64::new(NO_WARN_YET),
            ordering: Mutex::new(EpochOrdering::default()),
        }))
    }

    /// A fresh handle in `mode` (refreshed now), default TTL.
    pub fn new(mode: PostureMode) -> Self {
        let p = Self::default();
        p.set(mode);
        p
    }

    fn ms_at(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.0.epoch).as_millis()).unwrap_or(u64::MAX)
    }

    /// Age of the installed refresh at `now`, in ms. R05: in-process time
    /// since the install plus the age it already had when installed.
    fn age_ms_at(&self, now: Instant) -> u64 {
        self.ms_at(now)
            .saturating_sub(self.0.refreshed_ms.load(Ordering::Acquire))
            .saturating_add(self.0.age_offset_ms.load(Ordering::Acquire))
    }

    fn ttl_ms(&self) -> u64 {
        u64::try_from(self.0.ttl.as_millis()).unwrap_or(u64::MAX)
    }

    fn stale_at(&self, now: Instant) -> bool {
        self.age_ms_at(now) > self.ttl_ms()
    }

    /// The posture TTL this handle enforces.
    pub fn ttl(&self) -> Duration {
        self.0.ttl
    }

    /// The posture to apply to the decision being made now.
    pub fn mode(&self) -> PostureMode {
        self.mode_at(Instant::now())
    }

    /// [`Self::mode`] at `now` (test seam). A stale Observe reverts to Enforce.
    pub fn mode_at(&self, now: Instant) -> PostureMode {
        if !self.0.observe.load(Ordering::Acquire) {
            return PostureMode::Enforce;
        }
        if self.stale_at(now) {
            self.revert_stale();
            return PostureMode::Enforce;
        }
        self.warn_if_overdue(now);
        PostureMode::Observe
    }

    /// R01 §4: log "the Observe bundle is overdue" at most once per
    /// [`STALE_WARN_INTERVAL`]. A no-op unless Observe is stored, the bundle
    /// is older than [`STALE_WARN_AFTER`] (and still inside the TTL — past it
    /// the posture reverts instead). Returns `true` when this call logged
    /// (test seam). Concurrent callers race on a compare-exchange, so exactly
    /// one logs per interval.
    pub(crate) fn warn_if_overdue(&self, now: Instant) -> bool {
        if !self.0.observe.load(Ordering::Acquire) {
            return false;
        }
        let now_ms = self.ms_at(now);
        let age_ms = self.age_ms_at(now);
        let warn_after_ms = u64::try_from(STALE_WARN_AFTER.as_millis()).unwrap_or(u64::MAX);
        if age_ms <= warn_after_ms {
            return false;
        }
        let interval_ms = u64::try_from(STALE_WARN_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        let last = self.0.last_stale_warn_ms.load(Ordering::Acquire);
        if last != NO_WARN_YET && now_ms.saturating_sub(last) < interval_ms {
            return false;
        }
        if self
            .0
            .last_stale_warn_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        tracing::warn!(
            posture = "observe",
            bundle_age_secs = age_ms / 1000,
            reverts_to_enforce_in_secs = self.ttl_ms().saturating_sub(age_ms) / 1000,
            "endpoint governance bundle is stale (central unreachable?) — posture=observe is \
             still honoured until the posture TTL elapses, then it reverts to enforce"
        );
        true
    }

    /// Install `mode` as freshly refreshed now; returns the previous stored
    /// mode. Call ONLY after a successful bundle refresh (R5: after the
    /// bundle's policy loaded).
    pub fn set(&self, mode: PostureMode) -> PostureMode {
        self.set_at(mode, Instant::now())
    }

    /// [`Self::set`] at `now` (test seam).
    pub fn set_at(&self, mode: PostureMode, now: Instant) -> PostureMode {
        // R05: a live install is fresh — drop any age a restore carried.
        self.0.age_offset_ms.store(0, Ordering::Release);
        self.0
            .refreshed_ms
            .store(self.ms_at(now), Ordering::Release);
        // A fresh bundle ends the stale episode: the next one warns promptly.
        self.0
            .last_stale_warn_ms
            .store(NO_WARN_YET, Ordering::Release);
        let was_observe = self
            .0
            .observe
            .swap(mode == PostureMode::Observe, Ordering::AcqRel);
        if was_observe {
            PostureMode::Observe
        } else {
            PostureMode::Enforce
        }
    }

    /// Fix round 2 (R9) + Task M #5: install `mode` from a bundle for the
    /// proxy's CONFIGURED binding `agent_id` (an `agent:<id>` / `device:<id>`
    /// label — never the response body's `agent_id`) carrying the ordering field `bundle_epoch`
    /// (`posture_epoch_ms`). Returns `false` (posture and TTL untouched) for a
    /// rejected Observe:
    /// - one OLDER than the newest epoch applied for this agent (a replayed /
    ///   reordered response cannot reinstate observe);
    /// - one WITHOUT the field once any bundle carried it (a pre-epoch
    ///   replay or a downgraded central).
    ///
    /// Enforce is always accepted (fail-closed) and never lowers the
    /// high-water mark. A different `agent_id` than the last applied one
    /// resets the high-water mark. With no epoch ever seen (older central)
    /// a field-less Observe keeps the legacy, unordered behaviour.
    pub fn set_ordered(
        &self,
        mode: PostureMode,
        bundle_epoch: Option<i64>,
        agent_id: &str,
    ) -> bool {
        self.set_ordered_at(mode, bundle_epoch, agent_id, Instant::now())
    }

    /// [`Self::set_ordered`] at `now` (test seam).
    pub fn set_ordered_at(
        &self,
        mode: PostureMode,
        bundle_epoch: Option<i64>,
        agent_id: &str,
        now: Instant,
    ) -> bool {
        let admitted = self.ordering().admit(mode, bundle_epoch, agent_id);
        if admitted {
            self.set_at(mode, now);
        }
        admitted
    }

    /// The ordering state, locked.
    fn ordering(&self) -> std::sync::MutexGuard<'_, EpochOrdering> {
        // A poisoned lock only means another thread panicked mid-update; the
        // state is plain data, so keep using it (no panic here).
        self.0
            .ordering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// R05: the current posture-epoch ordering state, persisted with the
    /// last-known-good record.
    pub fn ordering_snapshot(&self) -> OrderingSnapshot {
        let ord = self.ordering();
        OrderingSnapshot {
            high_water: ord.high_water,
            epoch_seen: ord.epoch_seen,
        }
    }

    /// R05: seed ONLY the posture-epoch ordering from a last-known-good
    /// record for `binding` — used at start when the record's policy does
    /// not load, so nothing else is restored. Monotone: it can only reject
    /// more Observes (a replayed older Observe stays rejected after the
    /// restart, as in the running proxy). The posture itself is unchanged.
    pub fn seed_ordering(&self, snapshot: OrderingSnapshot, binding: &str) {
        self.ordering().seed(snapshot, binding);
    }

    /// R05: re-install the posture of a persisted last-known-good bundle at
    /// start, as the running proxy had it: the ordering state is seeded from
    /// the record (`agent_id = binding`), the bundle's own posture passes the
    /// same ordering rule as a live refresh (an Observe the running proxy had
    /// rejected is not reinstated), and an Observe is installed only while
    /// `age < ttl`, as a refresh already `age` old — it reverts `ttl − age`
    /// from now, and the overdue WARN fires promptly with the true age.
    /// Returns the posture now in force. Call ONLY after the persisted
    /// bundle's policy loaded.
    pub fn restore(&self, restored: RestoredPosture, binding: &str) -> PostureMode {
        self.restore_at(restored, binding, Instant::now())
    }

    /// [`Self::restore`] at `now` (test seam).
    pub fn restore_at(
        &self,
        restored: RestoredPosture,
        binding: &str,
        now: Instant,
    ) -> PostureMode {
        let admitted = {
            let mut ord = self.ordering();
            ord.seed(restored.ordering, binding);
            ord.admit(restored.mode, restored.bundle_epoch, binding)
        };
        let age_ms = u64::try_from(restored.age.as_millis()).unwrap_or(u64::MAX);
        let wants_observe = admitted && restored.mode == PostureMode::Observe;
        let observe = wants_observe && age_ms < self.ttl_ms();
        if wants_observe && !observe {
            tracing::warn!(
                bundle_age_secs = restored.age.as_secs(),
                ttl_secs = self.0.ttl.as_secs(),
                "observe posture expired while the engine was down — restored posture=enforce"
            );
        }
        self.0.age_offset_ms.store(age_ms, Ordering::Release);
        self.0
            .refreshed_ms
            .store(self.ms_at(now), Ordering::Release);
        self.0
            .last_stale_warn_ms
            .store(NO_WARN_YET, Ordering::Release);
        self.0.observe.store(observe, Ordering::Release);
        if observe {
            PostureMode::Observe
        } else {
            PostureMode::Enforce
        }
    }

    /// Revert a stale Observe to Enforce (logged + audited once). Returns
    /// `true` when this call performed the reversion. The sync loop calls it
    /// every tick so the reversion is reported even with no traffic.
    pub fn expire_if_stale(&self) -> bool {
        self.expire_if_stale_at(Instant::now())
    }

    /// [`Self::expire_if_stale`] at `now` (test seam).
    pub fn expire_if_stale_at(&self, now: Instant) -> bool {
        if !self.0.observe.load(Ordering::Acquire) {
            return false;
        }
        if self.stale_at(now) {
            return self.revert_stale();
        }
        // Not expired: surface an overdue bundle even with no traffic.
        self.warn_if_overdue(now);
        false
    }

    fn revert_stale(&self) -> bool {
        if !self.0.observe.swap(false, Ordering::AcqRel) {
            return false;
        }
        let ttl_secs = self.0.ttl.as_secs();
        tracing::warn!(
            posture = "enforce",
            ttl_secs,
            "endpoint governance posture reverted observe -> enforce: no successful bundle \
             refresh within the posture TTL"
        );
        if let Some(ctx) = agentum_audit_endpoint::endpoint::device_context() {
            let ev = agentum_audit_endpoint::endpoint::AuditEvent::new(
                ctx.tenant_id.clone(),
                ctx.device_id.clone(),
                agentum_audit_endpoint::endpoint::EventKind::ShieldState {
                    tier: "governance_posture".into(),
                    attached: true,
                    detail: Some(format!(
                        "posture=enforce reverted from observe: no successful bundle refresh \
                         within {ttl_secs}s"
                    )),
                },
            );
            let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn from_wire_only_observe_is_observe() {
        assert_eq!(
            PostureMode::from_wire(Some(&json!("observe"))),
            PostureMode::Observe
        );
        assert_eq!(
            PostureMode::from_wire(Some(&json!(" Observe "))),
            PostureMode::Observe
        );
        for v in [
            json!("enforce"),
            json!("inherit"),
            json!(""),
            json!("observe-ish"),
            json!(null),
            json!(true),
            json!({"posture": "observe"}),
        ] {
            assert_eq!(
                PostureMode::from_wire(Some(&v)),
                PostureMode::Enforce,
                "{v}"
            );
        }
        assert_eq!(PostureMode::from_wire(None), PostureMode::Enforce);
    }

    #[test]
    fn ttl_env_parse_is_fail_closed() {
        assert_eq!(ttl_from_env_value(None), DEFAULT_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some("")), DEFAULT_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some("0")), DEFAULT_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some("-5")), DEFAULT_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some("abc")), DEFAULT_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some(" 60 ")), Duration::from_secs(60));
        assert_eq!(ttl_from_env_value(Some("120")), Duration::from_secs(120));
        // Fix round 2: clamped to ≥ 2× the 30 s sync interval.
        assert_eq!(ttl_from_env_value(Some("10")), MIN_POSTURE_TTL);
        assert_eq!(ttl_from_env_value(Some("59")), Duration::from_secs(60));
        // R01 §4: the default is 24 h.
        assert_eq!(DEFAULT_POSTURE_TTL, Duration::from_secs(24 * 60 * 60));
        assert_eq!(
            ttl_from_env_value(Some("300")),
            Duration::from_secs(300),
            "the env var still overrides the default"
        );
        assert_eq!(ttl_from_env_value(Some("86400")), DEFAULT_POSTURE_TTL);
    }

    /// R01 §4: the DEFAULT handle keeps Observe through a long central outage
    /// (well past the old 300 s) and only reverts after 24 h.
    #[test]
    fn default_ttl_keeps_observe_for_24h() {
        let p = EndpointPosture::default();
        let t0 = Instant::now();
        p.set_at(PostureMode::Observe, t0);
        for secs in [301_u64, 3_600, 12 * 3_600, 24 * 3_600 - 1] {
            assert_eq!(
                p.mode_at(t0 + Duration::from_secs(secs)),
                PostureMode::Observe,
                "still observe at {secs}s"
            );
        }
        assert_eq!(
            p.mode_at(t0 + Duration::from_secs(24 * 3_600 + 1)),
            PostureMode::Enforce,
            "reverts (fail-closed) once the 24h TTL elapses"
        );
        // A refresh re-arms it.
        let t1 = t0 + Duration::from_secs(25 * 3_600);
        p.set_at(PostureMode::Observe, t1);
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(60)),
            PostureMode::Observe
        );
    }

    /// R01 §4: an overdue (but not expired) Observe bundle WARNs at most once
    /// per 5 minutes; a fresh refresh re-arms the warning; an Enforce handle
    /// never warns.
    #[test]
    fn stale_bundle_warns_at_most_every_five_minutes() {
        let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let t0 = Instant::now();
        p.set_at(PostureMode::Observe, t0);
        let at = |s: u64| t0 + Duration::from_secs(s);
        // Fresh (≤ 60 s): silent.
        assert!(!p.warn_if_overdue(at(30)));
        assert!(!p.warn_if_overdue(at(60)));
        // First overdue read warns; further reads within 5 min do not.
        assert!(p.warn_if_overdue(at(61)));
        assert!(!p.warn_if_overdue(at(62)));
        assert!(!p.warn_if_overdue(at(61 + 299)));
        // 5 min after the last WARN: warns again, once.
        assert!(p.warn_if_overdue(at(61 + 300)));
        assert!(!p.warn_if_overdue(at(61 + 301)));
        // The read path and the sweep both feed the limiter (and still honour
        // observe while overdue).
        assert_eq!(p.mode_at(at(61 + 302)), PostureMode::Observe);
        assert!(!p.expire_if_stale_at(at(61 + 303)));
        assert!(
            p.expire_if_stale_at(at(3_601)),
            "TTL elapsed ⇒ reverts once"
        );
        // A reverted / Enforce handle is silent.
        assert!(!p.warn_if_overdue(at(4_000)));
        let enforce = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        assert!(!enforce.warn_if_overdue(Instant::now() + Duration::from_secs(10_000)));
        // A fresh refresh re-arms the first-warning-is-prompt behaviour.
        let t1 = t0 + Duration::from_secs(5_000);
        p.set_at(PostureMode::Observe, t1);
        assert!(!p.warn_if_overdue(t1 + Duration::from_secs(30)));
        assert!(p.warn_if_overdue(t1 + Duration::from_secs(61)));
    }

    /// R4: an Observe posture not refreshed within the TTL reverts to
    /// Enforce (on read AND via the sync-loop sweep), once; a fresh refresh
    /// restores it.
    #[test]
    fn stale_observe_reverts_to_enforce_until_next_refresh() {
        let p = EndpointPosture::with_ttl(Duration::from_secs(300));
        let t0 = Instant::now();
        p.set_at(PostureMode::Observe, t0);
        let clone = p.clone();
        assert_eq!(
            clone.mode_at(t0 + Duration::from_secs(299)),
            PostureMode::Observe
        );
        assert_eq!(
            clone.mode_at(t0 + Duration::from_secs(301)),
            PostureMode::Enforce
        );
        // Reverted in the shared cell, not just for that read.
        assert_eq!(p.mode_at(t0 + Duration::from_secs(1)), PostureMode::Enforce);
        assert!(
            !p.expire_if_stale_at(t0 + Duration::from_secs(400)),
            "already reverted"
        );

        let t1 = t0 + Duration::from_secs(500);
        p.set_at(PostureMode::Observe, t1);
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(10)),
            PostureMode::Observe
        );
        assert!(!p.expire_if_stale_at(t1 + Duration::from_secs(100)));
        assert!(
            p.expire_if_stale_at(t1 + Duration::from_secs(301)),
            "sweep reverts once"
        );
        assert!(!p.expire_if_stale_at(t1 + Duration::from_secs(302)));
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(302)),
            PostureMode::Enforce
        );
    }

    /// Fix round 2 (R9): an Observe from a bundle OLDER than the last applied
    /// one is rejected; Enforce is always accepted (fail-closed); bundles
    /// without the ordering field keep the legacy behaviour.
    #[test]
    fn stale_bundle_cannot_reinstate_observe() {
        let p = EndpointPosture::enforce();
        let t = Instant::now();
        assert!(p.set_ordered_at(PostureMode::Observe, Some(100), "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
        // Newer enforce lands.
        assert!(p.set_ordered_at(PostureMode::Enforce, Some(200), "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
        // A replayed / reordered older observe is rejected.
        assert!(!p.set_ordered_at(PostureMode::Observe, Some(150), "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
        // Same-generation repeat is accepted (steady-state polling).
        assert!(p.set_ordered_at(PostureMode::Observe, Some(200), "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
        // An older ENFORCE is still accepted (fail-closed direction) and does
        // not move the high-water mark back.
        assert!(p.set_ordered_at(PostureMode::Enforce, Some(1), "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
        assert!(!p.set_ordered_at(PostureMode::Observe, Some(199), "a", t));
        // Task M #5: once ANY epoch has been applied, a field-less Observe
        // (a replayed pre-epoch response / downgraded central) is rejected;
        // a field-less Enforce is still accepted (fail-closed direction).
        assert!(!p.set_ordered_at(PostureMode::Observe, None, "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce, "untouched");
        assert!(p.set_ordered_at(PostureMode::Enforce, None, "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
        assert!(!p.set_ordered_at(PostureMode::Observe, None, "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
    }

    /// Task M #5: with no epoch ever applied (older central), a field-less
    /// Observe keeps the legacy, unordered behaviour.
    #[test]
    fn fieldless_observe_accepted_only_before_any_epoch() {
        let p = EndpointPosture::enforce();
        let t = Instant::now();
        assert!(p.set_ordered_at(PostureMode::Observe, None, "a", t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
        assert!(p.set_ordered_at(PostureMode::Observe, Some(10), "a", t));
        assert!(!p.set_ordered_at(PostureMode::Observe, None, "a", t));
    }

    /// Task M #5: the high-water mark belongs to the bound agent — a bundle
    /// for a different agent resets it (its epoch is another row's clock),
    /// but a field-less Observe stays rejected once central emits epochs.
    #[test]
    fn agent_change_resets_high_water_mark() {
        let p = EndpointPosture::enforce();
        let t = Instant::now();
        assert!(p.set_ordered_at(PostureMode::Observe, Some(5_000), "a", t));
        assert!(!p.set_ordered_at(PostureMode::Observe, Some(4_000), "a", t));
        // Rebound to agent b with an older-looking epoch: accepted.
        assert!(p.set_ordered_at(PostureMode::Observe, Some(100), "b", t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
        assert!(!p.set_ordered_at(PostureMode::Observe, Some(99), "b", t));
        assert!(!p.set_ordered_at(PostureMode::Observe, None, "b", t));
        // Back to a: its old mark is gone too (reset on every change).
        assert!(p.set_ordered_at(PostureMode::Observe, Some(1), "a", t));
    }

    // ── R05: restore from the last-known-good record ────────────────────

    const BOUND: &str = "device:d1";

    fn restored(
        mode: PostureMode,
        bundle_epoch: Option<i64>,
        age_secs: u64,
        high_water: Option<i64>,
        epoch_seen: bool,
    ) -> RestoredPosture {
        RestoredPosture {
            mode,
            bundle_epoch,
            age: Duration::from_secs(age_secs),
            ordering: OrderingSnapshot {
                high_water,
                epoch_seen,
            },
        }
    }

    /// R05: a restored Observe inside the TTL is honoured, and reverts
    /// `ttl − age` after the restore — not a full TTL later.
    #[test]
    fn restored_observe_expires_at_ttl_minus_age() {
        let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let t0 = Instant::now();
        let got = p.restore_at(
            restored(PostureMode::Observe, Some(100), 600, Some(100), true),
            BOUND,
            t0,
        );
        assert_eq!(got, PostureMode::Observe);
        assert_eq!(
            p.mode_at(t0 + Duration::from_secs(2_999)),
            PostureMode::Observe
        );
        assert_eq!(
            p.mode_at(t0 + Duration::from_secs(3_001)),
            PostureMode::Enforce,
            "reverts at ttl − age (3 000 s), not after a full ttl"
        );
        assert!(
            !p.expire_if_stale_at(t0 + Duration::from_secs(3_002)),
            "already reverted"
        );
    }

    /// R05: an Observe whose age reached the TTL while the engine was down is
    /// restored as Enforce; a persisted Enforce is Enforce at any age.
    #[test]
    fn restored_observe_past_ttl_is_enforce() {
        for age in [3_600_u64, 3_601, 7 * 24 * 3_600] {
            let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
            let t0 = Instant::now();
            let got = p.restore_at(
                restored(PostureMode::Observe, Some(1), age, Some(1), true),
                BOUND,
                t0,
            );
            assert_eq!(got, PostureMode::Enforce, "age {age}s");
            assert_eq!(p.mode_at(t0), PostureMode::Enforce, "age {age}s");
        }
        let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let got = p.restore_at(
            restored(PostureMode::Enforce, Some(1), 0, Some(1), true),
            BOUND,
            Instant::now(),
        );
        assert_eq!(got, PostureMode::Enforce);
    }

    /// R05: an Observe restored one second inside the TTL is honoured and
    /// reverts exactly at the TTL edge — the age is not rounded up.
    #[test]
    fn restored_observe_just_below_the_ttl_reverts_at_the_edge() {
        let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let t0 = Instant::now();
        let got = p.restore_at(
            restored(PostureMode::Observe, Some(7), 3_599, Some(7), true),
            BOUND,
            t0,
        );
        assert_eq!(got, PostureMode::Observe);
        assert_eq!(p.mode_at(t0), PostureMode::Observe);
        assert_eq!(
            p.mode_at(t0 + Duration::from_millis(999)),
            PostureMode::Observe
        );
        assert_eq!(
            p.mode_at(t0 + Duration::from_millis(1_000)),
            PostureMode::Observe,
            "exactly at the TTL is not yet past it"
        );
        assert_eq!(
            p.mode_at(t0 + Duration::from_millis(1_001)),
            PostureMode::Enforce
        );
    }

    /// R05: seeding only the ordering (the record's policy did not load)
    /// leaves the posture alone and can only reject more Observes.
    #[test]
    fn seed_ordering_only_rejects_more() {
        let t = Instant::now();
        let p = EndpointPosture::enforce();
        p.seed_ordering(
            OrderingSnapshot {
                high_water: Some(500),
                epoch_seen: true,
            },
            BOUND,
        );
        assert_eq!(p.mode_at(t), PostureMode::Enforce, "posture untouched");
        assert!(
            !p.set_ordered_at(PostureMode::Observe, Some(100), BOUND, t),
            "a replayed older Observe stays rejected"
        );
        assert!(!p.set_ordered_at(PostureMode::Observe, None, BOUND, t));

        // Monotone: a lower or empty snapshot never lowers the mark.
        p.seed_ordering(OrderingSnapshot::default(), BOUND);
        p.seed_ordering(
            OrderingSnapshot {
                high_water: Some(10),
                epoch_seen: false,
            },
            BOUND,
        );
        assert_eq!(
            p.ordering_snapshot(),
            OrderingSnapshot {
                high_water: Some(500),
                epoch_seen: true
            }
        );
        assert!(p.set_ordered_at(PostureMode::Observe, Some(500), BOUND, t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
    }

    /// R05: a live install drops the restored age — a refreshed Observe gets
    /// the full TTL again.
    #[test]
    fn live_install_resets_restored_age() {
        let p = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let t0 = Instant::now();
        p.restore_at(
            restored(PostureMode::Observe, Some(10), 3_000, Some(10), true),
            BOUND,
            t0,
        );
        assert_eq!(
            p.mode_at(t0 + Duration::from_secs(59)),
            PostureMode::Observe
        );
        // The first live poll (same epoch: steady state) at t0 + 60 s.
        let t1 = t0 + Duration::from_secs(60);
        assert!(p.set_ordered_at(PostureMode::Observe, Some(10), BOUND, t1));
        // Without the reset the restored age would revert it at t0 + 600 s.
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(541)),
            PostureMode::Observe
        );
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(3_599)),
            PostureMode::Observe
        );
        assert_eq!(
            p.mode_at(t1 + Duration::from_secs(3_601)),
            PostureMode::Enforce
        );
    }

    /// R05: the overdue WARN counts the true bundle age — it fires at once
    /// after restoring a bundle older than `STALE_WARN_AFTER`, and for a
    /// younger one only once the remainder has passed.
    #[test]
    fn overdue_warn_fires_promptly_after_restore() {
        let t0 = Instant::now();
        let old = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        old.restore_at(
            restored(PostureMode::Observe, None, 120, None, false),
            BOUND,
            t0,
        );
        assert!(
            old.warn_if_overdue(t0),
            "a 120 s old bundle is overdue at once"
        );
        assert!(
            !old.warn_if_overdue(t0 + Duration::from_secs(1)),
            "rate-limited"
        );

        let young = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        young.restore_at(
            restored(PostureMode::Observe, None, 30, None, false),
            BOUND,
            t0,
        );
        assert!(!young.warn_if_overdue(t0));
        assert!(!young.warn_if_overdue(t0 + Duration::from_secs(30)));
        assert!(young.warn_if_overdue(t0 + Duration::from_secs(31)));
    }

    /// R05: the ordering state is seeded from the record, so after a restart
    /// a replayed older Observe — or a field-less one once central emits
    /// epochs — is still rejected. A fresh, unseeded handle (today's cold
    /// start) would have accepted it.
    #[test]
    fn restore_seeds_epoch_ordering() {
        let t = Instant::now();
        let cold = EndpointPosture::enforce();
        assert!(cold.set_ordered_at(PostureMode::Observe, Some(200), BOUND, t));

        let p = EndpointPosture::enforce();
        let got = p.restore_at(
            restored(PostureMode::Enforce, Some(300), 10, Some(300), true),
            BOUND,
            t,
        );
        assert_eq!(got, PostureMode::Enforce);
        assert!(
            !p.set_ordered_at(PostureMode::Observe, Some(200), BOUND, t),
            "older observe rejected after the restart"
        );
        assert!(
            !p.set_ordered_at(PostureMode::Observe, None, BOUND, t),
            "field-less observe rejected once epochs were seen"
        );
        assert_eq!(p.mode_at(t), PostureMode::Enforce);
        assert!(p.set_ordered_at(PostureMode::Observe, Some(300), BOUND, t));
        assert_eq!(p.mode_at(t), PostureMode::Observe);
    }

    /// R05: the persisted bundle's own posture passes the same ordering rule
    /// — an Observe the running proxy had rejected (older than the saved
    /// high-water mark, or field-less once epochs were seen) is not
    /// reinstated by a restart.
    #[test]
    fn restore_does_not_reinstate_a_rejected_observe() {
        let t = Instant::now();
        let p = EndpointPosture::enforce();
        let got = p.restore_at(
            restored(PostureMode::Observe, Some(150), 10, Some(200), true),
            BOUND,
            t,
        );
        assert_eq!(got, PostureMode::Enforce);
        assert_eq!(p.mode_at(t), PostureMode::Enforce);

        let p = EndpointPosture::enforce();
        let got = p.restore_at(
            restored(PostureMode::Observe, None, 10, Some(200), true),
            BOUND,
            t,
        );
        assert_eq!(got, PostureMode::Enforce);
        assert_eq!(
            p.ordering_snapshot(),
            OrderingSnapshot {
                high_water: Some(200),
                epoch_seen: true
            },
            "the seeded state stands"
        );
    }

    /// R05: the snapshot the save path persists mirrors the live ordering.
    #[test]
    fn ordering_snapshot_tracks_live_installs() {
        let t = Instant::now();
        let p = EndpointPosture::enforce();
        assert_eq!(p.ordering_snapshot(), OrderingSnapshot::default());
        assert!(p.set_ordered_at(PostureMode::Observe, None, BOUND, t));
        assert_eq!(p.ordering_snapshot(), OrderingSnapshot::default());
        assert!(p.set_ordered_at(PostureMode::Observe, Some(5), BOUND, t));
        let seen5 = OrderingSnapshot {
            high_water: Some(5),
            epoch_seen: true,
        };
        assert_eq!(p.ordering_snapshot(), seen5);
        assert!(!p.set_ordered_at(PostureMode::Observe, Some(4), BOUND, t));
        assert_eq!(p.ordering_snapshot(), seen5);
    }

    #[test]
    fn handle_defaults_to_enforce_and_clones_share_updates() {
        let p = EndpointPosture::default();
        assert_eq!(p.mode(), PostureMode::Enforce);
        let clone = p.clone();
        assert_eq!(p.set(PostureMode::Observe), PostureMode::Enforce);
        assert_eq!(clone.mode(), PostureMode::Observe);
        assert_eq!(clone.set(PostureMode::Enforce), PostureMode::Observe);
        assert_eq!(p.mode(), PostureMode::Enforce);
        assert_eq!(
            EndpointPosture::new(PostureMode::Observe).mode(),
            PostureMode::Observe
        );
    }
}
