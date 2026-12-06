//! Anomaly-detection engine.
//!
//! Subscribes to the live [`FlightRecorder`] broadcast stream, folds each
//! event into a set of sliding-window counters, and emits a follow-up audit
//! event whenever one of eight pre-built rules fires. The emitted event's
//! `event_type` matches the rule name (e.g. `anomaly_bulk_access`), which
//! means the existing per-tenant webhook dispatcher delivers
//! alerts to any tenant endpoint subscribed to that event type — no
//! additional routing is required.
//!
//! # Pattern overlap with `tenant_webhooks`
//!
//! This module mirrors [`crate::flight_recorder::FlightRecorder::subscribe`]
//! consumer pattern used by the tenant-webhook dispatcher: one long-lived
//! broadcast receiver per process, lagged-subscriber warning, feedback-loop
//! filtering (the engine filters out its own alert emissions so a tenant
//! subscribing to `anomaly_*` cannot cause an alert storm on itself).
//!
//! # Rule catalog
//!
//! | Rule                         | Window  | Trigger                                                                 | Profiles                       |
//! |------------------------------|---------|-------------------------------------------------------------------------|--------------------------------|
//! | `anomaly_auth_spike`         | 5 min   | `AuthFailed` count > 3× the trailing 24-hour baseline (baseline ≥ 5)    | all                            |
//! | `anomaly_new_geo`            | 30 days | Auth from an IP resolving to a country not seen in the rolling window   | hipaa, pci_dss, fedramp        |
//! | `anomaly_off_hours`          | 1 hit   | Authorization activity outside the tenant's business-hours window       | hipaa, pci_dss                 |
//! | `anomaly_bulk_access`        | 1 hour  | Single principal touches > 50 unique `resource_id` values               | hipaa, gdpr                    |
//! | `anomaly_privilege_escalation` | 10 min | Principal gains a new role then immediately hits a high-sensitivity resource | all                            |
//! | `anomaly_audit_dump`         | 10 min  | > 1000 audit-query calls from a single operator (recorded via `record_audit_query`) | all                            |
//! | `anomaly_policy_change_storm`| 1 hour  | > 5 policy-modifying events from the same operator                      | all                            |
//! | `anomaly_config_tamper`      | 1 hit   | Masking/classification/key-rotation events                              | all                            |
//!
//! All counters live in memory (DashMap + DashMap). Restart loses state,
//! which is acceptable because every rule has a sub-hour window — the next
//! burst after restart is re-evaluated cleanly.
//!
//! # Dedup
//!
//! For every (tenant, rule, principal) triple the engine remembers the last
//! fire timestamp and suppresses duplicate alerts within a 15-minute window.
//! Entries older than 15 minutes are garbage-collected opportunistically on
//! every `handle_event` call so the map size stays bounded.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use ahash::RandomState;
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Timelike, Utc, Weekday};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use agentum_core::models::audit::{AuditEvent, AuditEventType};

use crate::flight_recorder::FlightRecorder;

// ─── Public types ─────────────────────────────────────────────────────────────

/// The ten pre-built rules the engine evaluates. String repr matches the
/// emitted `event_type` column so tenants can subscribe via
/// `tenant_webhooks.event_types`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyRule {
    AuthSpike,
    NewGeo,
    OffHours,
    BulkAccess,
    PrivilegeEscalation,
    AuditDump,
    PolicyChangeStorm,
    ConfigTamper,
    /// More than 3 credential-rotation events in 10 min — indicates
    /// potential key compromise and automated re-keying attempt (ATT&CK T1098).
    RapidCredentialRotation,
    /// More than 20 distinct resource_ids from one principal in 2 min —
    /// indicates systematic resource enumeration (ATT&CK T1087).
    AccountEnumeration,
    /// Same principal authenticates from two different countries
    /// within an impossibly short time window (< 1 h) — physically impossible
    /// cross-country travel. Emits `AnomalyNewGeo` event with
    /// `impossible_travel: true` in detail to allow SIEM differentiation.
    /// Requires a real GeoResolver (MaxMind/cloud); silently disabled with
    /// the default NoGeoResolver stub.
    ImpossibleTravel,
    /// More than 50 `LocalPdpStale` events per (tenant, agent) inside a
    /// 5-minute window. Indicates the SDK's local PDP is observing
    /// sustained policy-hash drift relative to central — either the
    /// policy-distribution channel is broken or someone is
    /// rolling out a long-running deploy. Modeled on `auth_spike` and
    /// re-uses the same `EventWindow` primitive.
    LocalPdpStale,
}

impl AnomalyRule {
    pub const ALL: &'static [AnomalyRule] = &[
        AnomalyRule::AuthSpike,
        AnomalyRule::NewGeo,
        AnomalyRule::OffHours,
        AnomalyRule::BulkAccess,
        AnomalyRule::PrivilegeEscalation,
        AnomalyRule::AuditDump,
        AnomalyRule::PolicyChangeStorm,
        AnomalyRule::ConfigTamper,
        AnomalyRule::RapidCredentialRotation,
        AnomalyRule::AccountEnumeration,
        AnomalyRule::ImpossibleTravel,
        AnomalyRule::LocalPdpStale,
    ];

    /// Maps to the concrete `AuditEventType` variant the engine emits.
    pub fn event_type(self) -> AuditEventType {
        match self {
            AnomalyRule::AuthSpike => AuditEventType::AnomalyAuthSpike,
            AnomalyRule::NewGeo => AuditEventType::AnomalyNewGeo,
            AnomalyRule::OffHours => AuditEventType::AnomalyOffHours,
            AnomalyRule::BulkAccess => AuditEventType::AnomalyBulkAccess,
            AnomalyRule::PrivilegeEscalation => AuditEventType::AnomalyPrivilegeEscalation,
            AnomalyRule::AuditDump => AuditEventType::AnomalyAuditDump,
            AnomalyRule::PolicyChangeStorm => AuditEventType::AnomalyPolicyChangeStorm,
            AnomalyRule::ConfigTamper => AuditEventType::AnomalyConfigTamper,
            AnomalyRule::RapidCredentialRotation => AuditEventType::AnomalyRapidCredentialRotation,
            AnomalyRule::AccountEnumeration => AuditEventType::AnomalyAccountEnumeration,
            AnomalyRule::ImpossibleTravel => AuditEventType::AnomalyImpossibleTravel,
            // Separate alert event type (`AnomalyLocalPdpStale`) so
            // the engine's own alert emissions don't feed back into the
            // window. The rule consumes `LocalPdpStale` ingests and emits
            // `AnomalyLocalPdpStale` alerts, mirroring the `AuthFailed →
            // AnomalyAuthSpike` shape.
            AnomalyRule::LocalPdpStale => AuditEventType::AnomalyLocalPdpStale,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AnomalyRule::AuthSpike => "anomaly_auth_spike",
            AnomalyRule::NewGeo => "anomaly_new_geo",
            AnomalyRule::OffHours => "anomaly_off_hours",
            AnomalyRule::BulkAccess => "anomaly_bulk_access",
            AnomalyRule::PrivilegeEscalation => "anomaly_privilege_escalation",
            AnomalyRule::AuditDump => "anomaly_audit_dump",
            AnomalyRule::PolicyChangeStorm => "anomaly_policy_change_storm",
            AnomalyRule::ConfigTamper => "anomaly_config_tamper",
            AnomalyRule::RapidCredentialRotation => "anomaly_rapid_credential_rotation",
            AnomalyRule::AccountEnumeration => "anomaly_account_enumeration",
            AnomalyRule::ImpossibleTravel => "anomaly_impossible_travel",
            AnomalyRule::LocalPdpStale => "anomaly_local_pdp_stale",
        }
    }
}

impl FromStr for AnomalyRule {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "anomaly_auth_spike" => Ok(AnomalyRule::AuthSpike),
            "anomaly_new_geo" => Ok(AnomalyRule::NewGeo),
            "anomaly_off_hours" => Ok(AnomalyRule::OffHours),
            "anomaly_bulk_access" => Ok(AnomalyRule::BulkAccess),
            "anomaly_privilege_escalation" => Ok(AnomalyRule::PrivilegeEscalation),
            "anomaly_audit_dump" => Ok(AnomalyRule::AuditDump),
            "anomaly_policy_change_storm" => Ok(AnomalyRule::PolicyChangeStorm),
            "anomaly_config_tamper" => Ok(AnomalyRule::ConfigTamper),
            "anomaly_rapid_credential_rotation" => Ok(AnomalyRule::RapidCredentialRotation),
            "anomaly_account_enumeration" => Ok(AnomalyRule::AccountEnumeration),
            "anomaly_impossible_travel" => Ok(AnomalyRule::ImpossibleTravel),
            "anomaly_local_pdp_stale" => Ok(AnomalyRule::LocalPdpStale),
            _ => Err(format!("unknown anomaly rule: {}", s)),
        }
    }
}

/// Compliance-profile names this engine understands.  Matches the string
/// form of `agentum_compliance::ComplianceProfile`.  Duplicated here rather
/// than imported so the audit crate does not take a direct dep on the
/// compliance crate (the engine should work in test harnesses without it).
pub fn rules_for_profile(profile: &str) -> &'static [AnomalyRule] {
    match profile {
        "hipaa" => &[
            AnomalyRule::AuthSpike,
            AnomalyRule::NewGeo,
            AnomalyRule::OffHours,
            AnomalyRule::BulkAccess,
            AnomalyRule::PrivilegeEscalation,
            AnomalyRule::AuditDump,
            AnomalyRule::PolicyChangeStorm,
            AnomalyRule::ConfigTamper,
            AnomalyRule::RapidCredentialRotation,
            AnomalyRule::AccountEnumeration,
            AnomalyRule::ImpossibleTravel,
            AnomalyRule::LocalPdpStale,
        ],
        "pci_dss" => &[
            AnomalyRule::AuthSpike,
            AnomalyRule::NewGeo,
            AnomalyRule::OffHours,
            AnomalyRule::PrivilegeEscalation,
            AnomalyRule::AuditDump,
            AnomalyRule::PolicyChangeStorm,
            AnomalyRule::ConfigTamper,
            AnomalyRule::RapidCredentialRotation,
            AnomalyRule::AccountEnumeration,
            AnomalyRule::ImpossibleTravel,
            AnomalyRule::LocalPdpStale,
        ],
        "fedramp" => &[
            AnomalyRule::AuthSpike,
            AnomalyRule::NewGeo,
            AnomalyRule::PrivilegeEscalation,
            AnomalyRule::AuditDump,
            AnomalyRule::PolicyChangeStorm,
            AnomalyRule::ConfigTamper,
            AnomalyRule::RapidCredentialRotation,
            AnomalyRule::AccountEnumeration,
            AnomalyRule::ImpossibleTravel,
            AnomalyRule::LocalPdpStale,
        ],
        "gdpr" => &[
            AnomalyRule::AuthSpike,
            AnomalyRule::BulkAccess,
            AnomalyRule::PrivilegeEscalation,
            AnomalyRule::AuditDump,
            AnomalyRule::PolicyChangeStorm,
            AnomalyRule::ConfigTamper,
            AnomalyRule::RapidCredentialRotation,
            AnomalyRule::AccountEnumeration,
            AnomalyRule::ImpossibleTravel,
            AnomalyRule::LocalPdpStale,
        ],
        // standard / minimal / unknown → only the "all-profile" rules fire.
        _ => &[
            AnomalyRule::AuthSpike,
            AnomalyRule::PrivilegeEscalation,
            AnomalyRule::AuditDump,
            AnomalyRule::PolicyChangeStorm,
            AnomalyRule::ConfigTamper,
            AnomalyRule::RapidCredentialRotation,
            AnomalyRule::AccountEnumeration,
            AnomalyRule::ImpossibleTravel,
            AnomalyRule::LocalPdpStale,
        ],
    }
}

/// Per-tenant settings that the engine needs to evaluate business-hours and
/// profile-gated rules. Produced from `tenant_settings` rows by the API
/// crate's resolver (see `AnomalyTenantResolver`).
#[derive(Debug, Clone)]
pub struct AnomalyTenantContext {
    pub tenant_id: String,
    pub compliance_profile: String,
    pub business_hours_start: u8,
    pub business_hours_end: u8,
    pub business_days: Vec<Weekday>,
    pub business_timezone: String,
}

impl AnomalyTenantContext {
    /// Default-and-safe context for tenants with no row: "standard" profile,
    /// 9-17 UTC Mon-Fri. Matches the defaults in migration 058.
    pub fn default_for(tenant_id: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            compliance_profile: "standard".to_string(),
            business_hours_start: 9,
            business_hours_end: 17,
            business_days: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ],
            business_timezone: "UTC".to_string(),
        }
    }

    fn enabled_rules(&self) -> &'static [AnomalyRule] {
        rules_for_profile(&self.compliance_profile)
    }

    fn is_business_hours(&self, ts: DateTime<Utc>) -> bool {
        // Resolve the tenant's IANA timezone (e.g. "America/New_York"); fall
        // back to UTC when the string is missing or unparseable so a typo in
        // tenant_settings never silently breaks off-hours detection.
        use chrono::TimeZone;
        let tz: chrono_tz::Tz = self.business_timezone.parse().unwrap_or(chrono_tz::Tz::UTC);
        let local = tz.from_utc_datetime(&ts.naive_utc());
        let hour = local.hour() as u8;
        let weekday = local.weekday();
        if !self.business_days.contains(&weekday) {
            return false;
        }
        if self.business_hours_end <= self.business_hours_start {
            // Misconfigured window — treat as "always business hours" so
            // off_hours never fires rather than firing constantly.
            return true;
        }
        hour >= self.business_hours_start && hour < self.business_hours_end
    }
}

/// Resolver that returns the per-tenant context needed by the engine.
/// Injected so the audit crate doesn't need to reach into the API crate's
/// database helpers directly.
#[async_trait]
pub trait AnomalyTenantResolver: Send + Sync {
    async fn resolve(&self, tenant_id: &str) -> AnomalyTenantContext;
}

/// Default resolver that returns `standard`-profile defaults for every
/// tenant. Used in tests and by harnesses that don't wire a DB-backed
/// resolver. Production plumbs a `DbAnomalyTenantResolver`.
pub struct StaticAnomalyResolver;

#[async_trait]
impl AnomalyTenantResolver for StaticAnomalyResolver {
    async fn resolve(&self, tenant_id: &str) -> AnomalyTenantContext {
        AnomalyTenantContext::default_for(tenant_id)
    }
}

/// IP → country string resolver for the `anomaly_new_geo` rule. The default
/// impl returns `None`, which disables the rule (no false positives when no
/// geo provider is configured). Production can plug in MaxMind or a cloud
/// provider without touching the engine.
pub trait GeoResolver: Send + Sync {
    fn country_for(&self, ip: &str) -> Option<String>;
    /// Returns true when this resolver is the no-op sentinel (`NoGeoResolver`).
    /// Used to emit a startup warning when geo-anomaly detection is disabled.
    fn is_noop(&self) -> bool {
        false
    }
}

/// Dormant default: never resolves. Keeps `new_geo` silent.
pub struct NoGeoResolver;

impl GeoResolver for NoGeoResolver {
    fn country_for(&self, _ip: &str) -> Option<String> {
        None
    }
    fn is_noop(&self) -> bool {
        true
    }
}

// ─── Internal state ──────────────────────────────────────────────────────────

/// A timestamped observation kept in a sliding window. Cheap to clone.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Timestamped<T> {
    ts: DateTime<Utc>,
    value: T,
}

/// Per-(tenant, principal) rolling counter used by `auth_spike`,
/// `audit_dump`, `policy_change_storm`. Not Copy — needs Vec storage.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EventWindow {
    /// Timestamps only; most rules are pure counts. Kept sorted ascending.
    hits: Vec<DateTime<Utc>>,
}

impl EventWindow {
    fn record(&mut self, ts: DateTime<Utc>, window: ChronoDuration) {
        // Insert at the sorted position so out-of-order timestamps (clock skew,
        // backfill) don't desync `partition_point`-based eviction. Use the max
        // timestamp in the window — not `ts` — as the eviction anchor so a
        // late-arriving event never causes premature eviction of newer events.
        let idx = self.hits.partition_point(|t| *t <= ts);
        self.hits.insert(idx, ts);
        let max_ts = self.hits.last().copied().unwrap_or(ts);
        self.evict(max_ts - window);
    }

    fn evict(&mut self, cutoff: DateTime<Utc>) {
        let idx = self.hits.partition_point(|t| *t < cutoff);
        if idx > 0 {
            self.hits.drain(..idx);
        }
    }

    fn count(&self) -> usize {
        self.hits.len()
    }
}

/// Per-(tenant, principal) bulk-access tracker — keeps distinct resource ids
/// observed in the last hour.
///
/// `distinct` is a refcount map (resource_id → number of live entries in
/// `entries`) so eviction is O(expired) rather than rebuilding the set from
/// scratch on every call. The map is `#[serde(skip)]`-marked and rebuilt on
/// deserialize via the manual `Deserialize` impl below.
#[derive(Debug, Clone, Default, Serialize)]
struct ResourceWindow {
    entries: Vec<Timestamped<String>>,
    #[serde(skip)]
    distinct: HashMap<String, usize>,
}

impl<'de> Deserialize<'de> for ResourceWindow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Helper {
            #[serde(default)]
            entries: Vec<Timestamped<String>>,
        }
        let helper = Helper::deserialize(deserializer)?;
        let mut distinct: HashMap<String, usize> = HashMap::with_capacity(helper.entries.len());
        for e in &helper.entries {
            *distinct.entry(e.value.clone()).or_insert(0) += 1;
        }
        Ok(ResourceWindow {
            entries: helper.entries,
            distinct,
        })
    }
}

impl ResourceWindow {
    fn record(&mut self, ts: DateTime<Utc>, resource: String, window: ChronoDuration) {
        self.entries.push(Timestamped {
            ts,
            value: resource.clone(),
        });
        *self.distinct.entry(resource).or_insert(0) += 1;
        // Anchor eviction on the max observed timestamp in the buffer so
        // out-of-order arrivals don't prematurely drop newer entries.
        let max_ts = self.entries.iter().map(|e| e.ts).max().unwrap_or(ts);
        self.evict(max_ts - window);
    }

    fn evict(&mut self, cutoff: DateTime<Utc>) {
        // Entries are appended in observation order but timestamps may arrive
        // slightly out of order (clock skew). Iterate everything and split on
        // the cutoff predicate so correctness doesn't depend on monotonic ts.
        // Only expired entries touch the distinct refcount map → O(expired).
        if self.entries.is_empty() {
            return;
        }
        let mut keep: Vec<Timestamped<String>> = Vec::with_capacity(self.entries.len());
        let drained = std::mem::take(&mut self.entries);
        for e in drained {
            if e.ts < cutoff {
                if let Some(count) = self.distinct.get_mut(&e.value) {
                    *count -= 1;
                    if *count == 0 {
                        self.distinct.remove(&e.value);
                    }
                }
            } else {
                keep.push(e);
            }
        }
        self.entries = keep;
    }

    fn distinct_count(&self) -> usize {
        self.distinct.len()
    }
}

/// Per-(tenant, country) "first seen at" for the `new_geo` rolling window.
#[derive(Debug, Clone, Default)]
struct GeoWindow {
    /// Country → last seen timestamp. The rule fires on a country whose
    /// last-seen is older than `GEO_WINDOW` (or absent).
    countries: DashMap<String, DateTime<Utc>, RandomState>,
}

impl Serialize for GeoWindow {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // DashMap doesn't impl Serialize — extract to Vec<(String, DateTime)>.
        let entries: Vec<(String, DateTime<Utc>)> = self
            .countries
            .iter()
            .map(|kv| (kv.key().clone(), *kv.value()))
            .collect();
        entries.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GeoWindow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let entries: Vec<(String, DateTime<Utc>)> = Vec::deserialize(deserializer)?;
        let countries = DashMap::with_hasher(RandomState::new());
        for (k, v) in entries {
            countries.insert(k, v);
        }
        Ok(GeoWindow { countries })
    }
}

// Tunables. Internal — adjust here rather than exposing a config surface.
const DEDUP_WINDOW: ChronoDuration = ChronoDuration::minutes(15);
const AUTH_SPIKE_WINDOW: ChronoDuration = ChronoDuration::minutes(5);
const AUTH_SPIKE_BASELINE_WINDOW: ChronoDuration = ChronoDuration::hours(24);
const AUTH_SPIKE_MULTIPLIER: f64 = 3.0;
const AUTH_SPIKE_MIN_BASELINE: f64 = 5.0;
const BULK_ACCESS_WINDOW: ChronoDuration = ChronoDuration::hours(1);
const BULK_ACCESS_THRESHOLD: usize = 50;
const PRIVILEGE_ESC_WINDOW: ChronoDuration = ChronoDuration::minutes(10);
const AUDIT_DUMP_WINDOW: ChronoDuration = ChronoDuration::minutes(10);
const AUDIT_DUMP_THRESHOLD: usize = 1000;
const POLICY_STORM_WINDOW: ChronoDuration = ChronoDuration::hours(1);
const POLICY_STORM_THRESHOLD: usize = 5;
const GEO_WINDOW: ChronoDuration = ChronoDuration::days(30);
/// Maximum elapsed seconds between two cross-country authentications that
/// can still be physically possible. 1 hour covers even the fastest
/// short-haul flights + airport security (conservative; most cross-continental
/// flights are > 5 hours). Any cross-country gap < this threshold fires.
const IMPOSSIBLE_TRAVEL_WINDOW_SECS: i64 = 3600;
/// Sliding window for `local_pdp_stale` rule. 5 minutes mirrors
/// `auth_spike` and is short enough that a transient policy-distribution
/// hiccup self-resolves before the rule fires.
const LOCAL_PDP_STALE_WINDOW: ChronoDuration = ChronoDuration::minutes(5);
/// Fire threshold for the `local_pdp_stale` rule. Tuned to absorb a
/// single rolling deploy without paging while still surfacing sustained
/// drift. Recommended shadow-mode for the first deploy.
const LOCAL_PDP_STALE_THRESHOLD: usize = 50;

/// Live snapshot of in-memory anomaly state for admin observability.
/// Field names match the underlying DashMap field names so a JSON dump is
/// self-describing.
#[derive(Debug, Clone, Serialize)]
pub struct AnomalyStateSizes {
    pub dedup: usize,
    pub auth_failed: usize,
    pub bulk: usize,
    pub audit_queries: usize,
    pub policy_changes: usize,
    pub recent_role_grants: usize,
    pub geo_seen: usize,
    pub cred_rotations: usize,
    pub enum_accesses: usize,
    pub last_auth_location: usize,
    /// Per (tenant, agent) sliding window of `LocalPdpStale` events.
    pub pdp_stale: usize,
}

// ─── Engine ──────────────────────────────────────────────────────────────────

/// Long-lived anomaly-detection state. Cheap to clone — every map lives
/// behind an `Arc` so handles passed into spawned tasks share state.
// reason: every field is an `Arc<DashMap<(tenant_or_principal_key), state>>` —
// the keys are inherently composite tuples and the state types are local; type
// aliases would only push the structure one level up without simplifying the
// reading site. The shape is documented in the per-field doc comments.
#[allow(clippy::type_complexity)]
#[derive(Clone)]
pub struct AnomalyEngine {
    recorder: Option<Arc<FlightRecorder>>,
    resolver: Arc<dyn AnomalyTenantResolver>,
    geo: Arc<dyn GeoResolver>,
    /// Optional DB pool for state persistence. When present,
    /// `spawn()` saves state every 60 s and restores on startup.
    /// NOTE: Postgres-only. The `AnyPool` abstraction cannot support typed
    /// bindings for chrono::DateTime, so we require PgPool explicitly.
    pool: Option<sqlx::PgPool>,
    /// (tenant, rule, principal) → last fired. Dedup guard.
    dedup: Arc<DashMap<(String, AnomalyRule, String), DateTime<Utc>, RandomState>>,
    /// (tenant, principal) → 5-minute auth_failed window + 24h baseline.
    auth_failed: Arc<DashMap<(String, String), AuthFailedState, RandomState>>,
    /// (tenant, principal) → last-hour distinct-resource tracker.
    bulk: Arc<DashMap<(String, String), ResourceWindow, RandomState>>,
    /// (tenant, principal) → 10-minute audit-query window. Populated via
    /// `record_audit_query()` because audit queries don't always emit
    /// first-class audit events of their own.
    audit_queries: Arc<DashMap<(String, String), EventWindow, RandomState>>,
    /// (tenant, principal) → 1-hour policy-change window.
    policy_changes: Arc<DashMap<(String, String), EventWindow, RandomState>>,
    /// (tenant, principal) → last role-grant timestamp for privilege-esc.
    recent_role_grants: Arc<DashMap<(String, String), DateTime<Utc>, RandomState>>,
    /// (tenant, principal) → country-last-seen map for the new_geo rolling
    /// window. Keyed per-principal so one user's first visit to a country
    /// does not mask another user's "new geo" for the same country.
    geo_seen: Arc<DashMap<(String, String), GeoWindow, RandomState>>,
    /// Throttle handle for full `dedup` GC sweeps. Stores the next allowed
    /// run time as Unix-epoch seconds. Set on engine init.
    next_dedup_gc_at: Arc<AtomicI64>,
    /// (tenant, principal) → 10-minute credential-rotation window.
    /// Populated on every TenantAuditKeysRotated / ApiKeyRotated / ApiKeyRevoked.
    cred_rotations: Arc<DashMap<(String, String), EventWindow, RandomState>>,
    /// (tenant, principal) → 2-minute distinct-resource-id window
    /// for account enumeration detection.
    enum_accesses: Arc<DashMap<(String, String), ResourceWindow, RandomState>>,
    /// (tenant, principal) → (last_country, last_auth_ts) for
    /// impossible-travel detection. Fires when country changes within
    /// IMPOSSIBLE_TRAVEL_WINDOW (1 h).
    last_auth_location: Arc<DashMap<(String, String), (String, DateTime<Utc>), RandomState>>,
    /// (tenant, principal) → 5-minute sliding window of `LocalPdpStale`
    /// events. Fires when the count crosses `LOCAL_PDP_STALE_THRESHOLD`.
    /// Re-uses the existing `EventWindow` primitive — there is no new
    /// counter type. Principal is the SDK agent identifier (typically the
    /// agent UUID) so noise from one customer's stale rollout doesn't mask
    /// a different customer's drift.
    pdp_stale: Arc<DashMap<(String, String), EventWindow, RandomState>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuthFailedState {
    recent: EventWindow,
    /// Long-window hits used to derive the baseline rate.
    baseline: EventWindow,
}

impl AnomalyEngine {
    pub fn new(
        recorder: Arc<FlightRecorder>,
        resolver: Arc<dyn AnomalyTenantResolver>,
        geo: Arc<dyn GeoResolver>,
    ) -> Self {
        Self {
            recorder: Some(recorder),
            resolver,
            geo,
            pool: None,
            dedup: Arc::new(DashMap::with_hasher(RandomState::new())),
            auth_failed: Arc::new(DashMap::with_hasher(RandomState::new())),
            bulk: Arc::new(DashMap::with_hasher(RandomState::new())),
            audit_queries: Arc::new(DashMap::with_hasher(RandomState::new())),
            policy_changes: Arc::new(DashMap::with_hasher(RandomState::new())),
            recent_role_grants: Arc::new(DashMap::with_hasher(RandomState::new())),
            geo_seen: Arc::new(DashMap::with_hasher(RandomState::new())),
            cred_rotations: Arc::new(DashMap::with_hasher(RandomState::new())),
            enum_accesses: Arc::new(DashMap::with_hasher(RandomState::new())),
            last_auth_location: Arc::new(DashMap::with_hasher(RandomState::new())),
            pdp_stale: Arc::new(DashMap::with_hasher(RandomState::new())),
            next_dedup_gc_at: Arc::new(AtomicI64::new(0)),
        }
    }

    /// Builder method to enable state persistence.
    /// Accepts a `PgPool` (not `AnyPool`) because typed bindings for
    /// `chrono::DateTime` are Postgres-specific in sqlx 0.7.
    pub fn with_persistence(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Test-only constructor: no recorder attached, so alerts are dropped
    /// silently. Used by unit tests that assert via direct inspection of
    /// engine state or by capturing via an injected mock recorder.
    #[cfg(test)]
    pub fn new_no_recorder(
        resolver: Arc<dyn AnomalyTenantResolver>,
        geo: Arc<dyn GeoResolver>,
    ) -> Self {
        Self {
            recorder: None,
            resolver,
            geo,
            pool: None,
            dedup: Arc::new(DashMap::with_hasher(RandomState::new())),
            auth_failed: Arc::new(DashMap::with_hasher(RandomState::new())),
            bulk: Arc::new(DashMap::with_hasher(RandomState::new())),
            audit_queries: Arc::new(DashMap::with_hasher(RandomState::new())),
            policy_changes: Arc::new(DashMap::with_hasher(RandomState::new())),
            recent_role_grants: Arc::new(DashMap::with_hasher(RandomState::new())),
            geo_seen: Arc::new(DashMap::with_hasher(RandomState::new())),
            cred_rotations: Arc::new(DashMap::with_hasher(RandomState::new())),
            enum_accesses: Arc::new(DashMap::with_hasher(RandomState::new())),
            last_auth_location: Arc::new(DashMap::with_hasher(RandomState::new())),
            pdp_stale: Arc::new(DashMap::with_hasher(RandomState::new())),
            next_dedup_gc_at: Arc::new(AtomicI64::new(0)),
        }
    }

    /// Spawn a long-lived task subscribed to the [`FlightRecorder`] lossless
    /// critical-event channel. All events (critical + non-critical) feed every
    /// rule. Call once during AppState setup (from `spawn_background_tasks`).
    ///
    /// Uses `recorder.subscribe_critical()` (bounded MPSC) rather than
    /// `recorder.subscribe()` (lossy broadcast). Anomaly detections
    /// are compliance-critical in their own right; losing anomaly inputs due
    /// to back-pressure would hide security incidents.
    pub fn spawn(self: Arc<Self>, recorder: &FlightRecorder) {
        // Critical-event-only subscriber for compliance-critical events.
        let (mut critical_rx, critical_handle) =
            recorder.subscribe_critical_named("anomaly_engine_critical");
        // Best-effort broadcast for non-critical events (most events).
        let (mut broadcast_rx, broadcast_handle) =
            recorder.subscribe_named("anomaly_engine_broadcast");

        tokio::spawn(async move {
            // Move both registry handles into the spawned task so the
            // entries persist for the lifetime of the engine task.
            let _critical_handle = critical_handle;
            let _broadcast_handle = broadcast_handle;
            // Warn if no real geo provider is configured — new_geo anomaly rule is disabled.
            if self.geo.is_noop() {
                tracing::warn!(
                    "anomaly: NoGeoResolver is active — geographic anomaly detection \
                     (new_geo rule) is disabled. Configure a MaxMind or cloud geo provider \
                     via GeoResolver to enable this control in production."
                );
            }

            // Restore persisted state on startup if pool present.
            if self.pool.is_some() {
                if let Err(e) = self.restore_state().await {
                    tracing::warn!(error = ?e, "failed to restore anomaly state — starting fresh");
                    metrics::counter!("agentum_anomaly_state_restore_failures_total").increment(1);
                }
            }

            // State-persistence interval (60 seconds).
            let mut persist_interval = tokio::time::interval(StdDuration::from_secs(60));
            persist_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            // Vacuum old state rows (24-hour interval).
            let mut vacuum_interval = tokio::time::interval(StdDuration::from_secs(24 * 60 * 60));
            vacuum_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            // Full dedup GC interval — retains entire map every DEDUP_WINDOW to
            // guarantee stale entries are removed. The opportunistic gc_dedup() on
            // each handle_event call keeps hot paths fast but only scans 32 entries;
            // this periodic pass ensures the map size stays bounded across the full
            // key space (all tenants × rules × principals).
            let mut dedup_gc_interval = tokio::time::interval(StdDuration::from_secs(
                DEDUP_WINDOW.num_seconds().unsigned_abs(),
            ));
            dedup_gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    Some(ev) = critical_rx.recv() => {
                        self.handle_event(ev).await;
                    }
                    result = broadcast_rx.recv() => {
                        match result {
                            Ok(ev) => {
                                // Skip if already critical — prevents double-processing.
                                if !ev.event_type.is_compliance_critical() {
                                    self.handle_event(ev).await;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                tracing::warn!(
                                    skipped = n,
                                    "anomaly subscriber lagged on broadcast channel (non-critical events)"
                                );
                                metrics::counter!("agentum_anomaly_events_lagged_total").increment(n);
                                // Unified cross-subscriber lag counter — see
                                // tenant_webhooks for the convention.
                                metrics::counter!(
                                    "agentum_audit_broadcast_lagged_total",
                                    "subscriber" => "anomaly_engine"
                                ).increment(n);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                tracing::info!("anomaly subscriber exiting — broadcast closed");
                                return;
                            }
                        }
                    }
                    _ = persist_interval.tick() => {
                        if let Err(e) = self.save_state().await {
                            tracing::warn!(error = ?e, "failed to persist anomaly state");
                        }
                    }
                    _ = vacuum_interval.tick() => {
                        if let Err(e) = self.vacuum_old_state().await {
                            tracing::warn!(error = ?e, "failed to vacuum old anomaly state");
                        }
                    }
                    _ = dedup_gc_interval.tick() => {
                        let cutoff = Utc::now() - DEDUP_WINDOW;
                        let before = self.dedup.len();
                        self.dedup.retain(|_, last_fired| *last_fired >= cutoff);
                        let removed = before - self.dedup.len();
                        if removed > 0 {
                            tracing::debug!(
                                removed,
                                remaining = self.dedup.len(),
                                "anomaly dedup GC: pruned expired entries"
                            );
                        }
                    }
                }
            }
        });
    }

    /// Live observability snapshot of the engine's in-memory state.
    /// Consumed by the admin /flight-recorder route to surface map
    /// pressure to operators without a Prometheus scrape. All accessors
    /// are O(1) — DashMap.len() walks shard counts, not entries.
    pub fn state_sizes(&self) -> AnomalyStateSizes {
        AnomalyStateSizes {
            dedup: self.dedup.len(),
            auth_failed: self.auth_failed.len(),
            bulk: self.bulk.len(),
            audit_queries: self.audit_queries.len(),
            policy_changes: self.policy_changes.len(),
            recent_role_grants: self.recent_role_grants.len(),
            geo_seen: self.geo_seen.len(),
            cred_rotations: self.cred_rotations.len(),
            enum_accesses: self.enum_accesses.len(),
            last_auth_location: self.last_auth_location.len(),
            pdp_stale: self.pdp_stale.len(),
        }
    }

    /// Whether anomaly state persistence is wired (Postgres pool present).
    pub fn persistence_enabled(&self) -> bool {
        self.pool.is_some()
    }

    /// Whether a real GeoResolver is configured (vs the no-op default).
    /// When false, `new_geo` and `impossible_travel` rules are silent.
    pub fn geo_enabled(&self) -> bool {
        !self.geo.is_noop()
    }

    /// Record that `principal` ran an audit query under `tenant_id`.
    /// Emits `anomaly_audit_dump` if the principal crosses the threshold.
    pub async fn record_audit_query(&self, tenant_id: &str, principal: &str) {
        if tenant_id.is_empty() || principal.is_empty() {
            return;
        }
        let now = Utc::now();
        let key = (tenant_id.to_string(), principal.to_string());
        let mut entry = self.audit_queries.entry(key).or_default();
        entry.record(now, AUDIT_DUMP_WINDOW);
        if entry.count() > AUDIT_DUMP_THRESHOLD {
            let count = entry.count();
            drop(entry);
            self.maybe_fire(
                tenant_id,
                AnomalyRule::AuditDump,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::AuditDump.name(),
                    "principal": principal,
                    "window_seconds": AUDIT_DUMP_WINDOW.num_seconds(),
                    "trigger_count": count,
                    "threshold": AUDIT_DUMP_THRESHOLD,
                }),
                Some(principal.to_string()),
                now,
            )
            .await;
        }
    }

    /// Save all sliding-window state to `audit_anomaly_state`
    /// table. Called every 60 s by the `spawn()` loop. Serializes each
    /// DashMap entry to TEXT (JSON string). Dedup table uses a special
    /// "dedup:<rule>" rule_id. No-op if `pool` is None.
    ///
    /// Atomicity: all writes run inside one Postgres transaction so a partial
    /// failure (network blip, statement timeout) rolls back instead of
    /// leaving the table in a half-updated state where some rule's window is
    /// from `now` and another rule's is from `now - 60s`.
    ///
    /// Snapshot consistency: each DashMap section is collected into a `Vec`
    /// **before** any DB I/O. Without this, holding a DashMap iterator
    /// across `.await` could observe a torn read on a shard whose value was
    /// concurrently swapped — serializing the partial state to JSON would
    /// silently corrupt the persisted blob.
    async fn save_state(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pool = match &self.pool {
            Some(p) => p,
            None => return Ok(()), // No persistence configured.
        };

        let now = Utc::now();
        let mut tx = pool.begin().await?;

        // 1. Dedup state: (tenant, rule, principal) → last_fired_at.
        let dedup_snap: Vec<((String, AnomalyRule, String), DateTime<Utc>)> = self
            .dedup
            .iter()
            .map(|kv| (kv.key().clone(), *kv.value()))
            .collect();
        for ((tenant_id, rule, principal), last_fired) in dedup_snap {
            let rule_id = format!("dedup:{}", rule.name());
            let state_blob = serde_json::to_string(&serde_json::json!({
                "last_fired": last_fired,
            }))?;
            sqlx::query("DELETE FROM audit_anomaly_state WHERE tenant_id = $1 AND rule_id = $2 AND principal = $3")
                .bind(&tenant_id)
                .bind(&rule_id)
                .bind(&principal)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)"
            )
            .bind(&tenant_id)
            .bind(&rule_id)
            .bind(&principal)
            .bind(last_fired)
            .bind(last_fired)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 2. auth_failed: (tenant, principal) → AuthFailedState.
        let auth_snap: Vec<((String, String), AuthFailedState)> = self
            .auth_failed
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), state) in auth_snap {
            let (window_start, window_end) =
                Self::window_bounds(&state.recent.hits, &state.baseline.hits);
            let state_blob = serde_json::to_string(&state)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("auth_spike")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 3. bulk: (tenant, principal) → ResourceWindow.
        let bulk_snap: Vec<((String, String), ResourceWindow)> = self
            .bulk
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in bulk_snap {
            if window.entries.is_empty() {
                continue;
            }
            let window_start = window.entries.first().map(|e| e.ts).unwrap_or(now);
            let window_end = window.entries.last().map(|e| e.ts).unwrap_or(now);
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("bulk_access")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 4. audit_queries: (tenant, principal) → EventWindow.
        let aq_snap: Vec<((String, String), EventWindow)> = self
            .audit_queries
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in aq_snap {
            if window.hits.is_empty() {
                continue;
            }
            let window_start = *window.hits.first().unwrap();
            let window_end = *window.hits.last().unwrap();
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("audit_dump")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 5. policy_changes: (tenant, principal) → EventWindow.
        let pc_snap: Vec<((String, String), EventWindow)> = self
            .policy_changes
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in pc_snap {
            if window.hits.is_empty() {
                continue;
            }
            let window_start = *window.hits.first().unwrap();
            let window_end = *window.hits.last().unwrap();
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("policy_change_storm")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 6. recent_role_grants: (tenant, principal) → DateTime.
        let rg_snap: Vec<((String, String), DateTime<Utc>)> = self
            .recent_role_grants
            .iter()
            .map(|kv| (kv.key().clone(), *kv.value()))
            .collect();
        for ((tenant_id, principal), last_grant) in rg_snap {
            let state_blob = serde_json::to_string(&serde_json::json!({
                "last_grant": last_grant,
            }))?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("privilege_escalation")
            .bind(&principal)
            .bind(last_grant)
            .bind(last_grant)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 7. geo_seen: (tenant, principal) → GeoWindow.
        // Snapshot first because GeoWindow contains an inner DashMap; the
        // .clone() copies that map atomically per shard.
        let geo_snap: Vec<((String, String), GeoWindow)> = self
            .geo_seen
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in geo_snap {
            if window.countries.is_empty() {
                continue;
            }
            let timestamps: Vec<DateTime<Utc>> =
                window.countries.iter().map(|kv| *kv.value()).collect();
            let window_start = timestamps.iter().copied().min().unwrap_or(now);
            let window_end = timestamps.iter().copied().max().unwrap_or(now);
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("new_geo")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 8. cred_rotations: (tenant, principal) → EventWindow.
        let cr_snap: Vec<((String, String), EventWindow)> = self
            .cred_rotations
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in cr_snap {
            if window.hits.is_empty() {
                continue;
            }
            let window_start = *window.hits.first().unwrap();
            let window_end = *window.hits.last().unwrap();
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("rapid_credential_rotation")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 9. enum_accesses: (tenant, principal) → ResourceWindow.
        let en_snap: Vec<((String, String), ResourceWindow)> = self
            .enum_accesses
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), window) in en_snap {
            if window.entries.is_empty() {
                continue;
            }
            let window_start = window.entries.first().map(|e| e.ts).unwrap_or(now);
            let window_end = window.entries.last().map(|e| e.ts).unwrap_or(now);
            let state_blob = serde_json::to_string(&window)?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("account_enumeration")
            .bind(&principal)
            .bind(window_start)
            .bind(window_end)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        // 10. last_auth_location: (tenant, principal) → (country, ts) for
        //     impossible_travel.
        // reason: this snapshot type matches the inner DashMap layout 1:1 to keep
        // the destructure on the next loop trivially correct; lifting it to a
        // type alias would force a definition far from its only use site.
        #[allow(clippy::type_complexity)]
        let loc_snap: Vec<((String, String), (String, DateTime<Utc>))> = self
            .last_auth_location
            .iter()
            .map(|kv| (kv.key().clone(), kv.value().clone()))
            .collect();
        for ((tenant_id, principal), (country, ts)) in loc_snap {
            let state_blob = serde_json::to_string(&serde_json::json!({
                "country": country,
                "ts": ts,
            }))?;
            sqlx::query(
                "INSERT INTO audit_anomaly_state (tenant_id, rule_id, principal, window_start, window_end, state_blob, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, rule_id, principal) DO UPDATE
                 SET window_start = EXCLUDED.window_start, window_end = EXCLUDED.window_end, state_blob = EXCLUDED.state_blob, updated_at = EXCLUDED.updated_at"
            )
            .bind(&tenant_id)
            .bind("impossible_travel")
            .bind(&principal)
            .bind(ts)
            .bind(ts)
            .bind(state_blob)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Restore state from `audit_anomaly_state` on startup.
    /// Loads rows WHERE updated_at > now() - INTERVAL '30 days' (GEO_WINDOW max).
    async fn restore_state(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pool = match &self.pool {
            Some(p) => p,
            None => return Ok(()),
        };

        let cutoff = Utc::now() - GEO_WINDOW;

        let rows = sqlx::query(
            "SELECT tenant_id, rule_id, principal, state_blob FROM audit_anomaly_state WHERE updated_at > $1"
        )
        .bind(cutoff)
        .fetch_all(pool)
        .await?;

        for row in &rows {
            let tenant_id: String = row.try_get("tenant_id")?;
            let rule_id: String = row.try_get("rule_id")?;
            let principal: String = row.try_get("principal")?;
            let state_blob_text: String = row.try_get("state_blob")?;

            // Parse JSON from TEXT column.
            let state_blob: serde_json::Value = match serde_json::from_str(&state_blob_text) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = ?e, rule_id, tenant_id, "anomaly restore: failed to parse state_blob JSON — skipping row");
                    metrics::counter!(
                        "agentum_anomaly_state_restore_row_failures_total",
                        "rule_id" => rule_id.clone(),
                    )
                    .increment(1);
                    continue;
                }
            };

            // Dedup: rule_id = "dedup:<rule_name>".
            if let Some(rule_name) = rule_id.strip_prefix("dedup:") {
                if let Ok(rule) = AnomalyRule::from_str(rule_name) {
                    if let Some(last_fired) = state_blob
                        .get("last_fired")
                        .and_then(|v: &serde_json::Value| v.as_str())
                    {
                        if let Ok(ts) = DateTime::parse_from_rfc3339(last_fired) {
                            self.dedup
                                .insert((tenant_id.clone(), rule, principal.clone()), ts.into());
                        }
                    }
                }
                continue;
            }

            // Rule-specific state.
            match rule_id.as_str() {
                "auth_spike" => {
                    if let Ok(state) = serde_json::from_value::<AuthFailedState>(state_blob) {
                        self.auth_failed.insert((tenant_id, principal), state);
                    }
                }
                "bulk_access" => {
                    if let Ok(window) = serde_json::from_value::<ResourceWindow>(state_blob) {
                        self.bulk.insert((tenant_id, principal), window);
                    }
                }
                "audit_dump" => {
                    if let Ok(window) = serde_json::from_value::<EventWindow>(state_blob) {
                        self.audit_queries.insert((tenant_id, principal), window);
                    }
                }
                "policy_change_storm" => {
                    if let Ok(window) = serde_json::from_value::<EventWindow>(state_blob) {
                        self.policy_changes.insert((tenant_id, principal), window);
                    }
                }
                "privilege_escalation" => {
                    if let Some(last_grant) = state_blob
                        .get("last_grant")
                        .and_then(|v: &serde_json::Value| v.as_str())
                    {
                        if let Ok(ts) = DateTime::parse_from_rfc3339(last_grant) {
                            self.recent_role_grants
                                .insert((tenant_id, principal), ts.into());
                        }
                    }
                }
                "new_geo" => {
                    if let Ok(window) = serde_json::from_value::<GeoWindow>(state_blob) {
                        // Historical rows persisted with principal="" (tenant-
                        // scoped). Replay them under the empty-principal key;
                        // the next live event will populate the proper
                        // (tenant, principal) entry. Newer rows preserve the
                        // exact principal they were saved with.
                        self.geo_seen.insert((tenant_id, principal), window);
                    }
                }
                "rapid_credential_rotation" => {
                    if let Ok(window) = serde_json::from_value::<EventWindow>(state_blob) {
                        self.cred_rotations.insert((tenant_id, principal), window);
                    }
                }
                "account_enumeration" => {
                    if let Ok(window) = serde_json::from_value::<ResourceWindow>(state_blob) {
                        self.enum_accesses.insert((tenant_id, principal), window);
                    }
                }
                "impossible_travel" => {
                    let country = state_blob
                        .get("country")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let ts = state_blob
                        .get("ts")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|d| d.with_timezone(&Utc));
                    if let (Some(country), Some(ts)) = (country, ts) {
                        self.last_auth_location
                            .insert((tenant_id, principal), (country, ts));
                    }
                }
                _ => {
                    tracing::debug!(rule_id, "unknown rule_id in restored state — skipping");
                }
            }
        }

        tracing::info!(rows = rows.len(), cutoff = %cutoff, "restored anomaly state from DB");
        Ok(())
    }

    /// Helper: compute (window_start, window_end) for auth_failed's two EventWindows.
    fn window_bounds(
        recent: &[DateTime<Utc>],
        baseline: &[DateTime<Utc>],
    ) -> (DateTime<Utc>, DateTime<Utc>) {
        let all: Vec<DateTime<Utc>> = recent.iter().chain(baseline.iter()).copied().collect();
        let start = all.iter().copied().min().unwrap_or_else(Utc::now);
        let end = all.iter().copied().max().unwrap_or_else(Utc::now);
        (start, end)
    }

    /// Vacuum old state rows older than `VACUUM_RETENTION`
    /// (60 days = 2 × GEO_WINDOW). Called every 24 hours by the `spawn()`
    /// loop. No-op if `pool` is None. Uses the `(updated_at)` index from
    /// migration 067 (`idx_audit_anomaly_state_updated`) so the DELETE is a
    /// bounded index scan rather than a sequential table scan.
    async fn vacuum_old_state(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const VACUUM_RETENTION: ChronoDuration = ChronoDuration::days(60);
        let pool = match &self.pool {
            Some(p) => p,
            None => return Ok(()),
        };
        let cutoff = Utc::now() - VACUUM_RETENTION;
        let result = sqlx::query("DELETE FROM audit_anomaly_state WHERE updated_at < $1")
            .bind(cutoff)
            .execute(pool)
            .await?;
        tracing::info!(
            rows_deleted = result.rows_affected(),
            cutoff = %cutoff,
            "vacuumed old anomaly state"
        );
        Ok(())
    }

    /// Public for `FlightRecorder`-less tests. Production goes through
    /// `spawn()`.
    pub async fn handle_event(&self, ev: AuditEvent) {
        // Feedback-loop guard — never process our own alerts.
        if Self::is_anomaly_event(&ev.event_type) {
            return;
        }
        let tenant_id = ev.tenant_id.clone();
        if tenant_id.is_empty() {
            return;
        }
        let ctx = self.resolver.resolve(&tenant_id).await;
        let enabled: HashSet<AnomalyRule> = ctx.enabled_rules().iter().copied().collect();
        let principal = Self::principal_of(&ev);

        // Rule dispatch — order mirrors the docstring table. Each branch
        // touches a single DashMap so there's no lock ordering concern.
        if enabled.contains(&AnomalyRule::AuthSpike)
            && matches!(ev.event_type, AuditEventType::AuthFailed)
        {
            self.eval_auth_spike(&tenant_id, &principal, ev.ts).await;
        }

        if enabled.contains(&AnomalyRule::NewGeo) {
            if let Some(ip) = extract_source_ip(&ev) {
                self.eval_new_geo(&tenant_id, &principal, &ip, ev.ts).await;
            }
        }

        // Impossible-travel rule. Distinct from NewGeo: fires when
        // the SAME principal authenticates from two different countries within
        // IMPOSSIBLE_TRAVEL_WINDOW_SECS, regardless of whether the country was
        // previously seen in the 30-day rolling window.
        if enabled.contains(&AnomalyRule::ImpossibleTravel) && Self::is_auth_like(&ev.event_type) {
            if let Some(ip) = extract_source_ip(&ev) {
                self.eval_impossible_travel(&tenant_id, &principal, &ip, ev.ts)
                    .await;
            }
        }

        if enabled.contains(&AnomalyRule::OffHours) && Self::is_auth_like(&ev.event_type) {
            self.eval_off_hours(&tenant_id, &principal, &ctx, ev.ts)
                .await;
        }

        if enabled.contains(&AnomalyRule::BulkAccess) && Self::is_access_like(&ev.event_type) {
            if let Some(rid) = ev.resource_id.as_deref() {
                self.eval_bulk_access(&tenant_id, &principal, rid, ev.ts)
                    .await;
            }
        }

        if enabled.contains(&AnomalyRule::PrivilegeEscalation) {
            self.eval_privilege_escalation(&tenant_id, &principal, &ev)
                .await;
        }

        if enabled.contains(&AnomalyRule::PolicyChangeStorm)
            && Self::is_policy_change(&ev.event_type)
        {
            self.eval_policy_change_storm(&tenant_id, &principal, ev.ts)
                .await;
        }

        if enabled.contains(&AnomalyRule::ConfigTamper) && Self::is_config_tamper(&ev.event_type) {
            self.eval_config_tamper(&tenant_id, &principal, &ev).await;
        }

        if enabled.contains(&AnomalyRule::RapidCredentialRotation)
            && Self::is_credential_rotation(&ev.event_type)
        {
            self.eval_rapid_credential_rotation(&tenant_id, &principal, ev.ts)
                .await;
        }

        if enabled.contains(&AnomalyRule::AccountEnumeration) {
            if let Some(rid) = ev.resource_id.as_deref() {
                if Self::is_access_like(&ev.event_type) {
                    self.eval_account_enumeration(&tenant_id, &principal, rid, ev.ts)
                        .await;
                }
            }
        }

        // Sliding-window count of `LocalPdpStale` events. Rule
        // `event_type()` maps to `LocalPdpStale` for the alert, so
        // `eval_pdp_stale` filters on `actor` to avoid self-recording the
        // engine's own alert emissions back into the window.
        if enabled.contains(&AnomalyRule::LocalPdpStale)
            && matches!(ev.event_type, AuditEventType::LocalPdpStale)
        {
            self.eval_pdp_stale(&tenant_id, &principal, &ev).await;
        }
    }

    // ─── Rule evaluators ─────────────────────────────────────────────────────

    async fn eval_auth_spike(&self, tenant: &str, principal: &str, ts: DateTime<Utc>) {
        let key = (tenant.to_string(), principal.to_string());
        let mut state = self.auth_failed.entry(key).or_default();
        state.recent.record(ts, AUTH_SPIKE_WINDOW);
        state.baseline.record(ts, AUTH_SPIKE_BASELINE_WINDOW);
        let recent_count = state.recent.count();
        let baseline_count = state.baseline.count();
        drop(state);

        // Baseline is the *historical* rate — i.e. failures in the trailing
        // 24h **excluding** the current 5-min spike — normalised to a 5-min
        // rate. Without the subtraction the spike inflates its own baseline,
        // which masks the very pattern we're trying to detect (a sustained
        // 3x burst would push the baseline up, never crossing the multiplier).
        // Divide by (24h - 5min) to project onto a 5-min window.
        let history_count = baseline_count.saturating_sub(recent_count) as f64;
        let history_secs = (AUTH_SPIKE_BASELINE_WINDOW - AUTH_SPIKE_WINDOW).num_seconds() as f64;
        let baseline_rate = if history_secs > 0.0 {
            history_count * (AUTH_SPIKE_WINDOW.num_seconds() as f64 / history_secs)
        } else {
            0.0
        };

        if baseline_rate < AUTH_SPIKE_MIN_BASELINE {
            // Insufficient history — stay silent rather than alert on noise.
            return;
        }
        // `>=` so an exact 3× crossing fires (the rule says "≥ 3× baseline").
        if (recent_count as f64) >= AUTH_SPIKE_MULTIPLIER * baseline_rate {
            self.maybe_fire(
                tenant,
                AnomalyRule::AuthSpike,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::AuthSpike.name(),
                    "principal": principal,
                    "window_seconds": AUTH_SPIKE_WINDOW.num_seconds(),
                    "trigger_count": recent_count,
                    "baseline_per_window": baseline_rate,
                    "multiplier": AUTH_SPIKE_MULTIPLIER,
                }),
                Some(principal.to_string()),
                ts,
            )
            .await;
        }
    }

    /// Sliding-window count of `LocalPdpStale` events per
    /// (tenant, principal). Modelled on `eval_auth_spike`: re-uses the
    /// `EventWindow` primitive, fires when the window count crosses the
    /// `LOCAL_PDP_STALE_THRESHOLD` inside `LOCAL_PDP_STALE_WINDOW`.
    ///
    /// Defense-in-depth: skip events from the engine itself in case a
    /// future caller mis-attributes an alert as a fresh ingest. The
    /// primary feedback-loop guard is the separate `AnomalyLocalPdpStale`
    /// alert variant routed through `is_anomaly_event`.
    async fn eval_pdp_stale(&self, tenant: &str, principal: &str, ev: &AuditEvent) {
        if ev.actor == "system:anomaly_detector" {
            return;
        }
        let key = (tenant.to_string(), principal.to_string());
        let mut state = self.pdp_stale.entry(key).or_default();
        state.record(ev.ts, LOCAL_PDP_STALE_WINDOW);
        let count = state.count();
        drop(state);

        if count >= LOCAL_PDP_STALE_THRESHOLD {
            self.maybe_fire(
                tenant,
                AnomalyRule::LocalPdpStale,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::LocalPdpStale.name(),
                    "principal": principal,
                    "window_seconds": LOCAL_PDP_STALE_WINDOW.num_seconds(),
                    "trigger_count": count,
                    "threshold": LOCAL_PDP_STALE_THRESHOLD,
                }),
                Some(principal.to_string()),
                ev.ts,
            )
            .await;
        }
    }

    async fn eval_new_geo(&self, tenant: &str, principal: &str, ip: &str, ts: DateTime<Utc>) {
        let Some(country) = self.geo.country_for(ip) else {
            return;
        };
        let key = (tenant.to_string(), principal.to_string());
        let window = self.geo_seen.entry(key).or_default();
        let last_seen = window.countries.get(&country).map(|entry| *entry.value());
        let cutoff = ts - GEO_WINDOW;
        let is_new = match last_seen {
            None => true,
            Some(prev) => prev < cutoff,
        };
        window.countries.insert(country.clone(), ts);
        drop(window);
        if is_new {
            self.maybe_fire(
                tenant,
                AnomalyRule::NewGeo,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::NewGeo.name(),
                    "principal": principal,
                    "country": country,
                    "source_ip": ip,
                    "window_days": GEO_WINDOW.num_days(),
                }),
                Some(country.clone()),
                ts,
            )
            .await;
        }
    }

    /// Impossible travel detection.
    ///
    /// Tracks the last (country, timestamp) per (tenant, principal). Fires when:
    /// 1. The new authentication resolves to a *different* country from the last.
    /// 2. The time gap between the two auths is < `IMPOSSIBLE_TRAVEL_WINDOW_SECS`.
    ///
    /// Emits `AnomalyNewGeo` with `"impossible_travel": true` in detail so SIEM
    /// rules can filter on `detail.impossible_travel == true`. Risk score 0.95 —
    /// higher than plain new_geo (0.8) because velocity makes this near-certain
    /// account compromise rather than a legitimate new location.
    async fn eval_impossible_travel(
        &self,
        tenant: &str,
        principal: &str,
        ip: &str,
        ts: DateTime<Utc>,
    ) {
        let Some(country) = self.geo.country_for(ip) else {
            return;
        };

        let key = (tenant.to_string(), principal.to_string());
        let prev = self
            .last_auth_location
            .get(&key)
            .map(|v| (v.0.clone(), v.1));
        // Update before firing so a second concurrent call doesn't double-fire.
        self.last_auth_location.insert(key, (country.clone(), ts));

        if let Some((prev_country, prev_ts)) = prev {
            if prev_country != country {
                let gap_secs = (ts - prev_ts).num_seconds().abs();
                if gap_secs < IMPOSSIBLE_TRAVEL_WINDOW_SECS {
                    self.maybe_fire(
                        tenant,
                        AnomalyRule::ImpossibleTravel,
                        principal,
                        serde_json::json!({
                            "rule": "anomaly_impossible_travel",
                            "impossible_travel": true,
                            "principal": principal,
                            "from_country": prev_country,
                            "to_country": country,
                            "source_ip": ip,
                            "gap_seconds": gap_secs,
                            "max_plausible_seconds": IMPOSSIBLE_TRAVEL_WINDOW_SECS,
                        }),
                        Some(country),
                        ts,
                    )
                    .await;
                }
            }
        }
    }

    async fn eval_off_hours(
        &self,
        tenant: &str,
        principal: &str,
        ctx: &AnomalyTenantContext,
        ts: DateTime<Utc>,
    ) {
        if ctx.is_business_hours(ts) {
            return;
        }
        self.maybe_fire(
            tenant,
            AnomalyRule::OffHours,
            principal,
            serde_json::json!({
                "rule": AnomalyRule::OffHours.name(),
                "principal": principal,
                "hour_utc": ts.hour(),
                "weekday": ts.weekday().to_string(),
                "business_hours_start": ctx.business_hours_start,
                "business_hours_end": ctx.business_hours_end,
                "business_timezone": ctx.business_timezone,
            }),
            Some(principal.to_string()),
            ts,
        )
        .await;
    }

    async fn eval_bulk_access(
        &self,
        tenant: &str,
        principal: &str,
        resource_id: &str,
        ts: DateTime<Utc>,
    ) {
        let key = (tenant.to_string(), principal.to_string());
        let mut window = self.bulk.entry(key).or_default();
        window.record(ts, resource_id.to_string(), BULK_ACCESS_WINDOW);
        let distinct = window.distinct_count();
        drop(window);
        if distinct > BULK_ACCESS_THRESHOLD {
            self.maybe_fire(
                tenant,
                AnomalyRule::BulkAccess,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::BulkAccess.name(),
                    "principal": principal,
                    "window_seconds": BULK_ACCESS_WINDOW.num_seconds(),
                    "distinct_resources": distinct,
                    "threshold": BULK_ACCESS_THRESHOLD,
                    "sample_resource_id": resource_id,
                }),
                Some(principal.to_string()),
                ts,
            )
            .await;
        }
    }

    async fn eval_privilege_escalation(&self, tenant: &str, principal: &str, ev: &AuditEvent) {
        // Stage 1: role grants — record the grant under every identity the
        // future access event might present. An api-key mint can produce a
        // detail with `key_id` only (no email); the access event by that
        // api-key has actor `api_key:<id>` and `user_email = None`. So we
        // index the grant under all plausible identities found in the detail
        // payload AND under the actor principal as a final fallback. On
        // conflict we keep the latest timestamp.
        if Self::is_role_grant(&ev.event_type) {
            let candidate_keys = [
                "target_email",
                "target_operator_email",
                "target_user_id",
                "email",
                "key_id",
                "api_key_id",
                "principal",
            ];
            let mut targets: Vec<String> = candidate_keys
                .iter()
                .filter_map(|k| ev.detail.get(*k).and_then(|v| v.as_str()))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            // Always include the actor principal so post-grant access by the
            // same identity (e.g. an operator updating their own role) maps
            // back to a known grant.
            let actor_principal = principal.to_string();
            if !actor_principal.is_empty() && !targets.iter().any(|t| t == &actor_principal) {
                targets.push(actor_principal);
            }
            // For api-key mints, also synthesize the `api_key:<id>` form the
            // identity layer uses as the actor on subsequent calls.
            for k in ["key_id", "api_key_id"] {
                if let Some(id) = ev.detail.get(k).and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        let synth = format!("api_key:{}", id);
                        if !targets.iter().any(|t| t == &synth) {
                            targets.push(synth);
                        }
                    }
                }
            }
            for target in targets {
                self.recent_role_grants
                    .entry((tenant.to_string(), target))
                    .and_modify(|prev| {
                        if ev.ts > *prev {
                            *prev = ev.ts;
                        }
                    })
                    .or_insert(ev.ts);
            }
            return;
        }

        // Stage 2: high-sensitivity access — check whether `principal` is in
        // the recent-grants map.
        if !Self::is_high_sensitivity_access(ev) {
            return;
        }
        let key = (tenant.to_string(), principal.to_string());
        let cutoff = ev.ts - PRIVILEGE_ESC_WINDOW;
        let granted = self
            .recent_role_grants
            .get(&key)
            .map(|entry| *entry.value());
        let Some(grant_ts) = granted else { return };
        if grant_ts < cutoff {
            return;
        }
        self.maybe_fire(
            tenant,
            AnomalyRule::PrivilegeEscalation,
            principal,
            serde_json::json!({
                "rule": AnomalyRule::PrivilegeEscalation.name(),
                "principal": principal,
                "grant_ts": grant_ts.to_rfc3339(),
                "resource_id": ev.resource_id,
                "event_type": ev.event_type.to_string(),
                "elapsed_seconds": (ev.ts - grant_ts).num_seconds(),
            }),
            Some(principal.to_string()),
            ev.ts,
        )
        .await;
    }

    async fn eval_policy_change_storm(&self, tenant: &str, principal: &str, ts: DateTime<Utc>) {
        let key = (tenant.to_string(), principal.to_string());
        let mut win = self.policy_changes.entry(key).or_default();
        win.record(ts, POLICY_STORM_WINDOW);
        let count = win.count();
        drop(win);
        if count > POLICY_STORM_THRESHOLD {
            self.maybe_fire(
                tenant,
                AnomalyRule::PolicyChangeStorm,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::PolicyChangeStorm.name(),
                    "principal": principal,
                    "window_seconds": POLICY_STORM_WINDOW.num_seconds(),
                    "trigger_count": count,
                    "threshold": POLICY_STORM_THRESHOLD,
                }),
                Some(principal.to_string()),
                ts,
            )
            .await;
        }
    }

    async fn eval_config_tamper(&self, tenant: &str, principal: &str, ev: &AuditEvent) {
        self.maybe_fire(
            tenant,
            AnomalyRule::ConfigTamper,
            principal,
            serde_json::json!({
                "rule": AnomalyRule::ConfigTamper.name(),
                "principal": principal,
                "event_type": ev.event_type.to_string(),
                "resource_id": ev.resource_id,
            }),
            Some(ev.event_type.to_string()),
            ev.ts,
        )
        .await;
    }

    /// RapidCredentialRotation: > 3 credential-rotation events
    /// (TenantAuditKeysRotated, ApiKeyRotated, ApiKeyRevoked) in 10 min from
    /// the same principal. First-time mint (`ApiKeyMinted`) is excluded —
    /// see `is_credential_rotation`. Indicates potential key compromise +
    /// automated re-keying (ATT&CK T1098 — Account Manipulation).
    async fn eval_rapid_credential_rotation(
        &self,
        tenant: &str,
        principal: &str,
        ts: DateTime<Utc>,
    ) {
        const WINDOW: ChronoDuration = ChronoDuration::minutes(10);
        const THRESHOLD: usize = 3;
        let key = (tenant.to_string(), principal.to_string());
        let mut entry = self.cred_rotations.entry(key).or_default();
        entry.record(ts, WINDOW);
        let count = entry.count();
        drop(entry);
        if count > THRESHOLD {
            self.maybe_fire(
                tenant,
                AnomalyRule::RapidCredentialRotation,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::RapidCredentialRotation.name(),
                    "principal": principal,
                    "window_seconds": WINDOW.num_seconds(),
                    "trigger_count": count,
                    "threshold": THRESHOLD,
                    "mitre": "T1098",
                }),
                Some(principal.to_string()),
                ts,
            )
            .await;
        }
    }

    /// AccountEnumeration: > 20 distinct resource_ids from one
    /// principal in 2 min. Indicates systematic resource enumeration
    /// (ATT&CK T1087 — Account Discovery / resource enumeration).
    async fn eval_account_enumeration(
        &self,
        tenant: &str,
        principal: &str,
        resource_id: &str,
        ts: DateTime<Utc>,
    ) {
        const WINDOW: ChronoDuration = ChronoDuration::minutes(2);
        const THRESHOLD: usize = 20;
        let key = (tenant.to_string(), principal.to_string());
        let mut entry = self.enum_accesses.entry(key).or_default();
        entry.record(ts, resource_id.to_string(), WINDOW);
        let distinct = entry.distinct_count();
        drop(entry);
        if distinct > THRESHOLD {
            self.maybe_fire(
                tenant,
                AnomalyRule::AccountEnumeration,
                principal,
                serde_json::json!({
                    "rule": AnomalyRule::AccountEnumeration.name(),
                    "principal": principal,
                    "window_seconds": WINDOW.num_seconds(),
                    "distinct_resources": distinct,
                    "threshold": THRESHOLD,
                    "mitre": "T1087",
                }),
                Some(principal.to_string()),
                ts,
            )
            .await;
        }
    }

    // ─── Alert emission ──────────────────────────────────────────────────────

    async fn maybe_fire(
        &self,
        tenant: &str,
        rule: AnomalyRule,
        principal: &str,
        detail: serde_json::Value,
        resource_id: Option<String>,
        ts: DateTime<Utc>,
    ) {
        let key = (tenant.to_string(), rule, principal.to_string());
        let cutoff = ts - DEDUP_WINDOW;

        // Opportunistic GC of stale dedup entries, bounded to ~32 per call so
        // the cost stays O(1) on average.
        self.gc_dedup(cutoff);

        match self.dedup.get(&key) {
            Some(entry) if *entry.value() >= cutoff => return,
            _ => {}
        }
        self.dedup.insert(key, ts);

        let Some(recorder) = self.recorder.as_ref() else {
            return;
        };
        let event_type = rule.event_type();
        // Anomaly alerts are always Security events; severity is derived
        // centrally in FlightRecorder::enrich() from the event_type, but we
        // can pre-set it here for clarity and SIEM-routing accuracy.
        let severity = Some(event_type.default_severity());
        let classification = Some(event_type.default_classification());
        let alert = AuditEvent {
            event_type,
            ts,
            tenant_id: tenant.to_string(),
            actor: "system:anomaly_detector".into(),
            tool: "anomaly".into(),
            resource: format!("anomaly://{}", rule.name()),
            outcome: "alert".into(),
            detail,
            resource_id,
            user_email: None,
            severity,
            classification,
            ..AuditEvent::default()
        };
        recorder.emit(alert).await;
    }

    /// Garbage-collect stale dedup entries.
    ///
    /// Uses dashmap's per-shard locking via `retain` for a full O(n) sweep,
    /// but rate-limited to once per 60 s via `next_dedup_gc_at` so a hot
    /// path firing thousands of events per second doesn't pay the sweep
    /// cost on every call. The periodic `dedup_gc_interval` task in
    /// `spawn()` runs the same sweep every `DEDUP_WINDOW` regardless, so
    /// even an idle engine eventually cleans up.
    fn gc_dedup(&self, cutoff: DateTime<Utc>) {
        const MIN_GC_INTERVAL_SECS: i64 = 60;
        let now_secs = Utc::now().timestamp();
        let next = self.next_dedup_gc_at.load(Ordering::Relaxed);
        if now_secs < next {
            return;
        }
        // CAS so concurrent fires don't both run the sweep. If we lose the
        // race, the winner has already updated `next_dedup_gc_at` and we
        // return without scanning.
        if self
            .next_dedup_gc_at
            .compare_exchange(
                next,
                now_secs + MIN_GC_INTERVAL_SECS,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return;
        }
        self.dedup.retain(|_, last_fired| *last_fired >= cutoff);
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    fn principal_of(ev: &AuditEvent) -> String {
        if let Some(email) = ev.user_email.as_deref() {
            if !email.is_empty() {
                return email.to_string();
            }
        }
        if !ev.actor.is_empty() {
            return ev.actor.clone();
        }
        if !ev.agent_id.is_empty() {
            return format!("agent:{}", ev.agent_id);
        }
        "unknown".to_string()
    }

    fn is_anomaly_event(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::AnomalyAuthSpike
                | AuditEventType::AnomalyNewGeo
                | AuditEventType::AnomalyOffHours
                | AuditEventType::AnomalyBulkAccess
                | AuditEventType::AnomalyPrivilegeEscalation
                | AuditEventType::AnomalyAuditDump
                | AuditEventType::AnomalyPolicyChangeStorm
                | AuditEventType::AnomalyConfigTamper
                | AuditEventType::AnomalyRapidCredentialRotation
                | AuditEventType::AnomalyAccountEnumeration
                // Anomaly aggregate for sustained PDP staleness.
                | AuditEventType::AnomalyLocalPdpStale
        )
    }

    /// Credential rotation events that feed the
    /// `rapid_credential_rotation` rule (ATT&CK T1098). `ApiKeyMinted` is
    /// deliberately excluded: first-time mint is provisioning, not rotation,
    /// and would conflate "new agent onboarded" with "compromised key
    /// re-keyed".
    fn is_credential_rotation(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::TenantAuditKeysRotated
                | AuditEventType::ApiKeyRotated
                | AuditEventType::ApiKeyRevoked
        )
    }

    fn is_auth_like(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::PolicyAllow
                | AuditEventType::PolicyDeny
                | AuditEventType::AuthFailed
                | AuditEventType::SessionStarted
                | AuditEventType::McpToolCall
                | AuditEventType::ToolCall
                // Session hijack detected outside business hours is a
                // high-value signal for off-hours attack activity.
                | AuditEventType::SessionHijackDetected
        )
    }

    fn is_access_like(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::PolicyAllow
                | AuditEventType::ToolCall
                | AuditEventType::McpToolCall
                | AuditEventType::DataSubjectExport
        )
    }

    fn is_policy_change(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::PolicyUpdated
                | AuditEventType::PolicyProposed
                | AuditEventType::PolicyProposalApproved
                | AuditEventType::PolicyDeleted
                | AuditEventType::PoliciesReloaded
                | AuditEventType::PolicyInlineLoaded
        )
    }

    fn is_config_tamper(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::ComplianceProfileActivated
                | AuditEventType::ClassificationRuleCreated
                | AuditEventType::ClassificationRuleUpdated
                | AuditEventType::ClassificationRuleDeleted
                | AuditEventType::TenantAuditKeysRotated
                // Audit-log config changes and MFA disablement are config-tamper
                // signals that should immediately fire the ConfigTamper anomaly alert.
                | AuditEventType::AuditLoggingConfigChanged
                | AuditEventType::MfaDisabled
        )
    }

    fn is_role_grant(t: &AuditEventType) -> bool {
        matches!(
            t,
            AuditEventType::ApiKeyMinted
                | AuditEventType::ApiKeyRotated
                | AuditEventType::AgentUpdated
        )
    }

    fn is_high_sensitivity_access(ev: &AuditEvent) -> bool {
        // Either the caller tagged the resource explicitly, or the event
        // type itself is inherently high-impact.
        matches!(
            ev.event_type,
            AuditEventType::PolicyAllow
                | AuditEventType::McpToolCall
                | AuditEventType::ToolCall
                | AuditEventType::DataSubjectExport
                | AuditEventType::BreachInvestigationOpened
        ) && ev
            .detail
            .get("resource_sensitivity")
            .and_then(|v| v.as_str())
            .map(|s| matches!(s, "phi" | "pci" | "secret"))
            .unwrap_or_else(|| {
                matches!(
                    ev.event_type,
                    AuditEventType::DataSubjectExport | AuditEventType::BreachInvestigationOpened
                )
            })
    }
}

/// Read `detail.source_ip` when present. Mirrors
/// `routes/breach_investigation.rs::extract_source_ip`.
fn extract_source_ip(ev: &AuditEvent) -> Option<String> {
    ev.detail
        .get("source_ip")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

// ─── Business-days helper ────────────────────────────────────────────────────

/// Parse the business-days JSON column. Used by the API-crate resolver.
pub fn parse_business_days(raw: &str) -> Vec<Weekday> {
    let parsed: Result<Vec<String>, _> = serde_json::from_str(raw);
    let Ok(names) = parsed else {
        return vec![
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
            Weekday::Thu,
            Weekday::Fri,
        ];
    };
    names
        .into_iter()
        .filter_map(|s| weekday_from_lower(&s))
        .collect()
}

fn weekday_from_lower(s: &str) -> Option<Weekday> {
    match s.to_ascii_lowercase().as_str() {
        "mon" | "monday" => Some(Weekday::Mon),
        "tue" | "tuesday" => Some(Weekday::Tue),
        "wed" | "wednesday" => Some(Weekday::Wed),
        "thu" | "thursday" => Some(Weekday::Thu),
        "fri" | "friday" => Some(Weekday::Fri),
        "sat" | "saturday" => Some(Weekday::Sat),
        "sun" | "sunday" => Some(Weekday::Sun),
        _ => None,
    }
}

/// Parse the string form of `AuditEventType`. Forgiving of unknown names —
/// returns `AuditEventType::Unknown` rather than erroring so callers that
/// merge heterogeneous inputs (e.g. audit ingest) don't panic on drift.
pub fn parse_event_type(s: &str) -> AuditEventType {
    AuditEventType::from_str(s).unwrap_or(AuditEventType::Unknown)
}

/// Compatibility shim: tests can avoid the async subscribe path by constructing
/// a fake `reqwest::Client`-less `AnomalyEngine` and pushing events directly
/// through [`AnomalyEngine::handle_event`].
#[allow(dead_code)]
pub(crate) const SPAWN_BACKOFF: StdDuration = StdDuration::from_millis(1);

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::AuditEventType;
    use chrono::TimeZone;
    use serde_json::json;

    fn tenant_ctx(profile: &str) -> AnomalyTenantContext {
        let mut ctx = AnomalyTenantContext::default_for("t1");
        ctx.compliance_profile = profile.to_string();
        ctx
    }

    struct FixedResolver(AnomalyTenantContext);
    #[async_trait]
    impl AnomalyTenantResolver for FixedResolver {
        async fn resolve(&self, _tenant_id: &str) -> AnomalyTenantContext {
            self.0.clone()
        }
    }

    struct FixedGeo(std::collections::HashMap<String, String>);
    impl GeoResolver for FixedGeo {
        fn country_for(&self, ip: &str) -> Option<String> {
            self.0.get(ip).cloned()
        }
    }

    fn engine_with_profile(profile: &str) -> Arc<AnomalyEngine> {
        let resolver = Arc::new(FixedResolver(tenant_ctx(profile)));
        Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(NoGeoResolver),
        ))
    }

    fn base_event(ts: DateTime<Utc>, et: AuditEventType) -> AuditEvent {
        AuditEvent {
            event_type: et,
            ts,
            tenant_id: "t1".into(),
            actor: "admin:alice@example.com".into(),
            user_email: Some("alice@example.com".into()),
            tool: "x".into(),
            resource: "r".into(),
            outcome: "allow".into(),
            detail: json!({}),
            ..AuditEvent::default()
        }
    }

    #[tokio::test]
    async fn rules_for_profile_hipaa_includes_bulk_access() {
        let rules = rules_for_profile("hipaa");
        assert!(rules.contains(&AnomalyRule::BulkAccess));
        assert!(rules.contains(&AnomalyRule::NewGeo));
        assert!(rules.contains(&AnomalyRule::OffHours));
    }

    #[tokio::test]
    async fn rules_for_profile_standard_excludes_geo_and_hours() {
        let rules = rules_for_profile("standard");
        assert!(!rules.contains(&AnomalyRule::NewGeo));
        assert!(!rules.contains(&AnomalyRule::OffHours));
        assert!(!rules.contains(&AnomalyRule::BulkAccess));
        assert!(rules.contains(&AnomalyRule::AuthSpike));
    }

    #[tokio::test]
    async fn auth_spike_requires_baseline() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        // Only a handful of events → baseline too low → no alert.
        for i in 0..4 {
            let ev = base_event(
                now - ChronoDuration::seconds(i * 10),
                AuditEventType::AuthFailed,
            );
            engine.handle_event(ev).await;
        }
        // No dedup entry means no fire happened.
        assert!(engine.dedup.is_empty());
    }

    #[tokio::test]
    async fn auth_spike_fires_on_3x_baseline() {
        let engine = engine_with_profile("standard");
        let base = Utc::now() - ChronoDuration::minutes(30);
        // Baseline normaliser is (5min / 24h) = 1/288. For the minimum
        // baseline rate of 5.0 we need at least 5 * 288 = 1440 events in
        // the trailing 24h window. Spread 2000 events over 20h so the
        // baseline is comfortably above the floor.
        for i in 0..2000 {
            let ev = base_event(
                base - ChronoDuration::seconds(i * 36),
                AuditEventType::AuthFailed,
            );
            engine.handle_event(ev).await;
        }
        // 2000 / 288 ≈ 6.94 per 5-min window → 3x ≈ 20.8. Burst 30 events
        // in 30 seconds so everything lands inside AUTH_SPIKE_WINDOW.
        let now = Utc::now();
        for i in 0..30 {
            let ev = base_event(now - ChronoDuration::seconds(i), AuditEventType::AuthFailed);
            engine.handle_event(ev).await;
        }
        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::AuthSpike),
            "expected auth_spike fire"
        );
    }

    #[tokio::test]
    async fn bulk_access_fires_at_51_resources() {
        let engine = engine_with_profile("hipaa");
        let now = Utc::now();
        for i in 0..51 {
            let mut ev = base_event(now, AuditEventType::ToolCall);
            ev.resource_id = Some(format!("patient-{i}"));
            engine.handle_event(ev).await;
        }
        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::BulkAccess),
            "expected bulk_access fire at 51 distinct resources"
        );
    }

    #[tokio::test]
    async fn bulk_access_below_threshold_silent() {
        let engine = engine_with_profile("hipaa");
        let now = Utc::now();
        for i in 0..50 {
            let mut ev = base_event(now, AuditEventType::ToolCall);
            ev.resource_id = Some(format!("patient-{i}"));
            engine.handle_event(ev).await;
        }
        assert!(
            !engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::BulkAccess),
            "should not fire with exactly 50 resources"
        );
    }

    #[tokio::test]
    async fn bulk_access_gated_by_profile() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        for i in 0..100 {
            let mut ev = base_event(now, AuditEventType::ToolCall);
            ev.resource_id = Some(format!("r-{i}"));
            engine.handle_event(ev).await;
        }
        assert!(
            !engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::BulkAccess),
            "bulk_access must be silent on standard profile"
        );
    }

    #[tokio::test]
    async fn dedup_prevents_second_fire_within_window() {
        let engine = engine_with_profile("hipaa");
        let now = Utc::now();
        for i in 0..100 {
            let mut ev = base_event(now, AuditEventType::ToolCall);
            ev.resource_id = Some(format!("r-{i}"));
            engine.handle_event(ev).await;
        }
        let fires_first: Vec<_> = engine
            .dedup
            .iter()
            .filter(|e| e.key().1 == AnomalyRule::BulkAccess)
            .map(|e| *e.value())
            .collect();
        assert_eq!(fires_first.len(), 1);
        // Another batch should not re-fire within 15 min.
        for i in 100..200 {
            let mut ev = base_event(now + ChronoDuration::seconds(1), AuditEventType::ToolCall);
            ev.resource_id = Some(format!("r-{i}"));
            engine.handle_event(ev).await;
        }
        assert_eq!(
            engine
                .dedup
                .iter()
                .filter(|e| e.key().1 == AnomalyRule::BulkAccess)
                .count(),
            1,
            "dedup should suppress second fire in 15-min window"
        );
    }

    #[tokio::test]
    async fn off_hours_fires_on_sunday_for_hipaa() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(NoGeoResolver),
        ));
        // Pick a known Sunday 14:00 UTC — outside the default Mon-Fri window.
        let sunday = Utc.with_ymd_and_hms(2026, 4, 19, 14, 0, 0).unwrap();
        assert_eq!(sunday.weekday(), Weekday::Sun);
        let ev = base_event(sunday, AuditEventType::PolicyAllow);
        engine.handle_event(ev).await;
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::OffHours));
    }

    #[tokio::test]
    async fn off_hours_silent_on_weekday_9_to_5() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(NoGeoResolver),
        ));
        let noon_tuesday = Utc.with_ymd_and_hms(2026, 4, 21, 12, 0, 0).unwrap();
        assert_eq!(noon_tuesday.weekday(), Weekday::Tue);
        let ev = base_event(noon_tuesday, AuditEventType::PolicyAllow);
        engine.handle_event(ev).await;
        assert!(engine.dedup.is_empty());
    }

    #[tokio::test]
    async fn audit_dump_fires_above_threshold() {
        let engine = engine_with_profile("standard");
        for _ in 0..(AUDIT_DUMP_THRESHOLD + 1) {
            engine.record_audit_query("t1", "admin@example.com").await;
        }
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::AuditDump));
    }

    #[tokio::test]
    async fn policy_change_storm_fires_at_6_in_an_hour() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        for _ in 0..(POLICY_STORM_THRESHOLD + 1) {
            let ev = base_event(now, AuditEventType::PolicyUpdated);
            engine.handle_event(ev).await;
        }
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::PolicyChangeStorm));
    }

    #[tokio::test]
    async fn privilege_escalation_fires_on_grant_then_sensitive_access() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        // Grant: api key minted for target.
        let mut grant = base_event(now, AuditEventType::ApiKeyMinted);
        grant.detail = json!({"target_email": "bob@example.com"});
        engine.handle_event(grant).await;
        // Access within 10 minutes: DataSubjectExport by bob (inherently high-sensitivity).
        let mut access = base_event(
            now + ChronoDuration::minutes(2),
            AuditEventType::DataSubjectExport,
        );
        access.user_email = Some("bob@example.com".into());
        access.actor = "admin:bob@example.com".into();
        engine.handle_event(access).await;
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::PrivilegeEscalation));
    }

    #[tokio::test]
    async fn privilege_escalation_silent_without_grant() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        let mut access = base_event(now, AuditEventType::DataSubjectExport);
        access.user_email = Some("bob@example.com".into());
        engine.handle_event(access).await;
        assert!(engine.dedup.is_empty());
    }

    #[tokio::test]
    async fn config_tamper_fires_on_compliance_profile_change() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        let ev = base_event(now, AuditEventType::ComplianceProfileActivated);
        engine.handle_event(ev).await;
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::ConfigTamper));
    }

    #[tokio::test]
    async fn new_geo_silent_when_resolver_returns_none() {
        let engine = engine_with_profile("hipaa");
        let now = Utc::now();
        let mut ev = base_event(now, AuditEventType::PolicyAllow);
        ev.detail = json!({"source_ip": "1.2.3.4"});
        engine.handle_event(ev).await;
        assert!(!engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::NewGeo));
    }

    #[tokio::test]
    async fn new_geo_fires_on_unseen_country() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let mut geo = std::collections::HashMap::new();
        geo.insert("1.2.3.4".to_string(), "NZ".to_string());
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(FixedGeo(geo)),
        ));
        let now = Utc::now();
        let mut ev = base_event(now, AuditEventType::PolicyAllow);
        ev.detail = json!({"source_ip": "1.2.3.4"});
        engine.handle_event(ev).await;
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::NewGeo));
    }

    #[tokio::test]
    async fn feedback_loop_filters_anomaly_events() {
        let engine = engine_with_profile("hipaa");
        let now = Utc::now();
        let mut alert = base_event(now, AuditEventType::AnomalyBulkAccess);
        alert.resource_id = Some("r".into());
        engine.handle_event(alert).await;
        // The alert itself must not have produced a new alert.
        assert!(engine.dedup.is_empty());
    }

    #[test]
    fn parse_business_days_defaults_on_junk() {
        assert_eq!(
            parse_business_days("not json"),
            vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri
            ]
        );
    }

    #[test]
    fn parse_business_days_honours_custom_list() {
        let days = parse_business_days(r#"["sat","sun"]"#);
        assert_eq!(days, vec![Weekday::Sat, Weekday::Sun]);
    }

    #[test]
    fn rule_event_type_names_match_variants() {
        for rule in AnomalyRule::ALL {
            let et = rule.event_type();
            assert_eq!(
                et.to_string(),
                rule.name(),
                "rule {rule:?} display mismatch"
            );
        }
    }

    /// Round-trip every rule type through serialize/deserialize.
    #[test]
    fn anomaly_state_round_trip_all_rule_types() {
        let now = Utc::now();
        let ts1 = now - ChronoDuration::minutes(10);
        let ts2 = now - ChronoDuration::minutes(5);

        // 1. EventWindow (used by auth_spike.recent, audit_dump, policy_change_storm).
        let window = EventWindow {
            hits: vec![ts1, ts2],
        };
        let json = serde_json::to_string(&window).unwrap();
        let restored: EventWindow = serde_json::from_str(&json).unwrap();
        assert_eq!(window.hits.len(), restored.hits.len());
        assert_eq!(window.hits, restored.hits);

        // 2. AuthFailedState (used by auth_spike with separate recent + baseline windows).
        let auth_state = AuthFailedState {
            recent: EventWindow { hits: vec![ts1] },
            baseline: EventWindow {
                hits: vec![ts2, ts1],
            },
        };
        let json = serde_json::to_string(&auth_state).unwrap();
        let restored: AuthFailedState = serde_json::from_str(&json).unwrap();
        assert_eq!(auth_state.recent.hits, restored.recent.hits);
        assert_eq!(auth_state.baseline.hits, restored.baseline.hits);

        // 3. ResourceWindow (used by bulk_access).
        let mut resource_window = ResourceWindow::default();
        resource_window.record(ts1, "resource1".into(), BULK_ACCESS_WINDOW);
        resource_window.record(ts2, "resource2".into(), BULK_ACCESS_WINDOW);
        let json = serde_json::to_string(&resource_window).unwrap();
        let restored: ResourceWindow = serde_json::from_str(&json).unwrap();
        assert_eq!(resource_window.entries.len(), restored.entries.len());
        assert_eq!(resource_window.distinct_count(), restored.distinct_count());

        // 4. GeoWindow (used by new_geo).
        let geo_window = GeoWindow::default();
        geo_window.countries.insert("US".into(), ts1);
        geo_window.countries.insert("CA".into(), ts2);
        let json = serde_json::to_string(&geo_window).unwrap();
        let restored: GeoWindow = serde_json::from_str(&json).unwrap();
        assert_eq!(geo_window.countries.len(), restored.countries.len());
        assert_eq!(
            geo_window.countries.get("US").map(|v| *v),
            restored.countries.get("US").map(|v| *v)
        );
        assert_eq!(
            geo_window.countries.get("CA").map(|v| *v),
            restored.countries.get("CA").map(|v| *v)
        );

        // 5. Dedup state (last_fired timestamp).
        let dedup_blob = serde_json::json!({ "last_fired": ts1.to_rfc3339() });
        let json = serde_json::to_string(&dedup_blob).unwrap();
        let restored: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            dedup_blob.get("last_fired").and_then(|v| v.as_str()),
            restored.get("last_fired").and_then(|v| v.as_str())
        );

        // 6. recent_role_grants (privilege_escalation — single timestamp).
        let role_grant_blob = serde_json::json!({ "last_grant": ts2.to_rfc3339() });
        let json = serde_json::to_string(&role_grant_blob).unwrap();
        let restored: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            role_grant_blob.get("last_grant").and_then(|v| v.as_str()),
            restored.get("last_grant").and_then(|v| v.as_str())
        );
    }

    /// Round-trip: cred_rotations, enum_accesses,
    /// last_auth_location all serialize/deserialize cleanly.
    #[test]
    fn anomaly_state_round_trip_sprint_2_9_types() {
        let now = Utc::now();
        let ts1 = now - ChronoDuration::minutes(8);
        let ts2 = now - ChronoDuration::minutes(3);

        // cred_rotations: EventWindow.
        let cred = EventWindow {
            hits: vec![ts1, ts2],
        };
        let s = serde_json::to_string(&cred).unwrap();
        let r: EventWindow = serde_json::from_str(&s).unwrap();
        assert_eq!(cred.hits, r.hits);

        // enum_accesses: ResourceWindow with refcounted distinct map.
        let mut en = ResourceWindow::default();
        en.record(ts1, "r1".into(), ChronoDuration::minutes(2));
        en.record(ts2, "r2".into(), ChronoDuration::minutes(2));
        en.record(ts2, "r1".into(), ChronoDuration::minutes(2));
        let before = en.distinct_count();
        let s = serde_json::to_string(&en).unwrap();
        let r: ResourceWindow = serde_json::from_str(&s).unwrap();
        assert_eq!(en.entries.len(), r.entries.len());
        assert_eq!(before, r.distinct_count());
        assert_eq!(r.distinct_count(), 2);

        // last_auth_location: (country, ts) tuple shaped as JSON object.
        let blob = serde_json::json!({ "country": "US", "ts": ts1.to_rfc3339() });
        let s = serde_json::to_string(&blob).unwrap();
        let r: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(r.get("country").and_then(|v| v.as_str()), Some("US"));
        assert_eq!(
            r.get("ts").and_then(|v| v.as_str()),
            Some(ts1.to_rfc3339()).as_deref()
        );
    }

    /// Grant carrying only `key_id`, accessed by `api_key:<id>`
    /// actor → privilege_escalation must fire.
    #[tokio::test]
    async fn privilege_escalation_fires_for_api_key_actor() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        let mut grant = base_event(now, AuditEventType::ApiKeyMinted);
        grant.user_email = None;
        grant.actor = "operator:root@example.com".into();
        grant.detail = json!({"key_id": "ak_xyz"});
        engine.handle_event(grant).await;

        // Subsequent access by the api-key has actor `api_key:ak_xyz` and
        // no user_email — pre-fix this would have lookup-missed.
        let mut access = base_event(
            now + ChronoDuration::minutes(2),
            AuditEventType::DataSubjectExport,
        );
        access.user_email = None;
        access.actor = "api_key:ak_xyz".into();
        engine.handle_event(access).await;

        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::PrivilegeEscalation),
            "grant indexed by key_id should map to api_key:<id> actor"
        );
    }

    /// Per-(tenant, principal) geo keying — User B's first visit to
    /// a country fires even after User A already visited that country.
    #[tokio::test]
    async fn new_geo_per_principal_keying() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let mut geo = std::collections::HashMap::new();
        geo.insert("1.2.3.4".to_string(), "NZ".to_string());
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(FixedGeo(geo)),
        ));
        let now = Utc::now();

        // User A visits NZ first.
        let mut ev_a = base_event(now, AuditEventType::PolicyAllow);
        ev_a.user_email = Some("alice@example.com".into());
        ev_a.detail = json!({"source_ip": "1.2.3.4"});
        engine.handle_event(ev_a).await;
        assert!(engine
            .dedup
            .iter()
            .any(|e| e.key().1 == AnomalyRule::NewGeo && e.key().2 == "alice@example.com"));

        // User B visits NZ next — must also fire.
        let mut ev_b = base_event(
            now + ChronoDuration::seconds(1),
            AuditEventType::PolicyAllow,
        );
        ev_b.user_email = Some("bob@example.com".into());
        ev_b.detail = json!({"source_ip": "1.2.3.4"});
        engine.handle_event(ev_b).await;
        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::NewGeo && e.key().2 == "bob@example.com"),
            "new_geo must fire for User B even though User A already visited"
        );
    }

    /// Business-hours respects IANA timezone string.
    #[test]
    fn business_hours_respects_iana_timezone() {
        let mut ctx = AnomalyTenantContext::default_for("t1");
        ctx.business_timezone = "America/New_York".into();
        // 14:00 ET on Tue 2026-04-21 → 18:00 UTC.
        let utc_business = Utc.with_ymd_and_hms(2026, 4, 21, 18, 0, 0).unwrap();
        assert!(
            ctx.is_business_hours(utc_business),
            "14:00 ET on Tuesday should be business hours"
        );
        // 03:00 ET on Tue 2026-04-21 → 07:00 UTC.
        let utc_off_hours = Utc.with_ymd_and_hms(2026, 4, 21, 7, 0, 0).unwrap();
        assert!(
            !ctx.is_business_hours(utc_off_hours),
            "03:00 ET on Tuesday should be off-hours"
        );
    }

    #[test]
    fn business_hours_invalid_tz_falls_back_to_utc() {
        let mut ctx = AnomalyTenantContext::default_for("t1");
        ctx.business_timezone = "Mars/Olympus_Mons".into();
        // 12:00 UTC Tuesday is business hours under UTC default 9-17 Mon-Fri.
        let noon_tue = Utc.with_ymd_and_hms(2026, 4, 21, 12, 0, 0).unwrap();
        assert!(ctx.is_business_hours(noon_tue));
        // 03:00 UTC Tuesday is off-hours.
        let three_am = Utc.with_ymd_and_hms(2026, 4, 21, 3, 0, 0).unwrap();
        assert!(!ctx.is_business_hours(three_am));
    }

    /// Impossible-travel rule fires when the same principal
    /// authenticates from two countries within `IMPOSSIBLE_TRAVEL_WINDOW_SECS`.
    #[tokio::test]
    async fn impossible_travel_fires_on_cross_country_within_hour() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let mut geo = std::collections::HashMap::new();
        geo.insert("1.1.1.1".to_string(), "US".to_string());
        geo.insert("2.2.2.2".to_string(), "JP".to_string());
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(FixedGeo(geo)),
        ));
        let base = Utc::now();

        // Auth from US.
        let mut ev_us = base_event(base, AuditEventType::SessionStarted);
        ev_us.user_email = Some("victim@example.com".into());
        ev_us.detail = json!({"source_ip": "1.1.1.1"});
        engine.handle_event(ev_us).await;

        // Auth from JP 30 minutes later — physically impossible.
        let mut ev_jp = base_event(
            base + ChronoDuration::minutes(30),
            AuditEventType::SessionStarted,
        );
        ev_jp.user_email = Some("victim@example.com".into());
        ev_jp.detail = json!({"source_ip": "2.2.2.2"});
        engine.handle_event(ev_jp).await;

        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::ImpossibleTravel
                    && e.key().2 == "victim@example.com"),
            "impossible_travel must fire for cross-country auth within 1h"
        );
    }

    /// Impossible-travel does NOT fire when gap exceeds the
    /// plausibility window (slow international travel is allowed).
    #[tokio::test]
    async fn impossible_travel_silent_outside_window() {
        let resolver = Arc::new(FixedResolver(tenant_ctx("hipaa")));
        let mut geo = std::collections::HashMap::new();
        geo.insert("1.1.1.1".to_string(), "US".to_string());
        geo.insert("2.2.2.2".to_string(), "JP".to_string());
        let engine = Arc::new(AnomalyEngine::new_no_recorder(
            resolver,
            Arc::new(FixedGeo(geo)),
        ));
        let base = Utc::now();

        let mut ev_us = base_event(base, AuditEventType::SessionStarted);
        ev_us.user_email = Some("victim@example.com".into());
        ev_us.detail = json!({"source_ip": "1.1.1.1"});
        engine.handle_event(ev_us).await;

        // 2 hours later — outside the 1-hour impossible-travel window.
        let mut ev_jp = base_event(
            base + ChronoDuration::hours(2),
            AuditEventType::SessionStarted,
        );
        ev_jp.user_email = Some("victim@example.com".into());
        ev_jp.detail = json!({"source_ip": "2.2.2.2"});
        engine.handle_event(ev_jp).await;

        assert!(
            !engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::ImpossibleTravel),
            "impossible_travel must NOT fire when gap exceeds window"
        );
    }

    /// `LocalPdpStale` rule fires when ≥ `LOCAL_PDP_STALE_THRESHOLD`
    /// (50) stale events arrive inside the 5-minute window. Modeled on
    /// `auth_spike_fires_on_3x_baseline`.
    #[tokio::test]
    async fn local_pdp_stale_fires_at_threshold() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        // Burst exactly the threshold-many events inside the 5-min window.
        for i in 0..LOCAL_PDP_STALE_THRESHOLD {
            let ev = base_event(
                now - ChronoDuration::seconds(i as i64),
                AuditEventType::LocalPdpStale,
            );
            engine.handle_event(ev).await;
        }
        assert!(
            engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::LocalPdpStale),
            "expected local_pdp_stale fire at threshold"
        );
    }

    /// Below-threshold burst does NOT fire the rule.
    #[tokio::test]
    async fn local_pdp_stale_silent_below_threshold() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        let below = LOCAL_PDP_STALE_THRESHOLD - 1;
        for i in 0..below {
            let ev = base_event(
                now - ChronoDuration::seconds(i as i64),
                AuditEventType::LocalPdpStale,
            );
            engine.handle_event(ev).await;
        }
        assert!(
            !engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::LocalPdpStale),
            "local_pdp_stale must NOT fire below threshold"
        );
    }

    /// Engine-emitted alerts (actor `system:anomaly_detector`) are
    /// NOT recorded back into the window, preventing a feedback loop given
    /// that the rule's alert event_type matches its ingest event_type.
    #[tokio::test]
    async fn local_pdp_stale_skips_self_emitted_alerts() {
        let engine = engine_with_profile("standard");
        let now = Utc::now();
        // Synthesize a "self-emission" — same event type, system actor.
        for i in 0..LOCAL_PDP_STALE_THRESHOLD {
            let mut ev = base_event(
                now - ChronoDuration::seconds(i as i64),
                AuditEventType::LocalPdpStale,
            );
            ev.actor = "system:anomaly_detector".into();
            ev.user_email = None;
            engine.handle_event(ev).await;
        }
        assert!(
            !engine
                .dedup
                .iter()
                .any(|e| e.key().1 == AnomalyRule::LocalPdpStale),
            "self-emitted alerts must not feed back into the window"
        );
    }
}
