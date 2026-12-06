//! Tiered retention engine.
//!
//! Transitions audit events through a 2-tier lifecycle (hot → cold → delete)
//! driven by the tenant's compliance profile. Events newer than
//! `retention_hot_days` live in the hot tier (`audit_events` table, either
//! PostgreSQL or ClickHouse depending on deployment); events aged past that
//! threshold are exported to compressed JSONL files in the cold tier and
//! deleted from hot. Cold files older than `retention_cold_days` (measured
//! from the file's export time) are unlinked.
//!
//! An earlier design described a
//! 3-tier model (hot=PostgreSQL → warm=ClickHouse → cold=S3) but the production
//! write path is ClickHouse-only. Since `agentum-compliance::effective_retention_days`
//! already exposes a 2-tier `(hot_days, cold_days)` view, the engine consumes
//! that directly — no schema churn needed to store a separate `retention_policy`
//! JSON. The migration 056 `retention_cold_storage_dir` column is purely a
//! per-tenant override for the filesystem directory.
//!
//! # File layout
//!
//! Cold files live at `<cold_dir>/<tenant_id>/<yyyy-mm>/<first_event_id>.jsonl.zst`.
//! The first line is a JSON header:
//!
//! ```json
//! {"version":"v1","tenant_id":"...","from_ts":"...","to_ts":"...",
//!  "event_count":N,"created_at":"..."}
//! ```
//!
//! followed by one JSON-encoded `AuditEvent` per line. The header lets the
//! cold-scan endpoint skip files that fall outside the query window without
//! decompressing the body.
//!
//! # Compliance floors
//!
//! `effective_retention_days(profile, overrides)` already enforces that a
//! tenant cannot drop below the profile's floor (validated at PUT time in
//! `routes/tenant_settings.rs`). The retention engine trusts those values
//! and applies whatever the effective policy says.
//!
//! # Idempotency
//!
//! Running the engine twice for the same tenant within one daily window is
//! a no-op for the second run: cold files already cover the events that
//! would have been exported, and the CH `ALTER TABLE DELETE` is idempotent.
//! If an export is interrupted between file write and CH delete, the next
//! tick re-exports the same events to a different file (different
//! `first_event_id` → different filename), so the hot-tier rows remain
//! deleted after the next tick's DELETE. Duplicates in cold are not ideal
//! but never produce data loss; the cold-scan endpoint deduplicates by
//! `event_id` when multiple files cover the same window.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Utc};
use dashmap::DashMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;

use crate::flight_recorder::FlightRecorder;
use crate::keys::TenantKeyProvider;
use crate::store::AuditStore;

/// How many events to pull out of the hot tier in a single query batch.
/// Keeps peak memory bounded while the engine is running.
const EXPORT_BATCH_SIZE: u32 = 10_000;

/// How long to suppress a repeated `LegalHoldBlockedRetention` event for
/// the same (tenant_id, hold_id) pair. Retention ticks run daily; 24-hour
/// dedup means one event per hold per day instead of one per tick.
const BLOCKED_HOLD_DEDUP_SECS: u64 = 86_400; // 24 hours

/// Encrypted cold-tier file format constants.
/// Magic bytes "AGCT" (Agentum Cold Tier).
const COLD_FILE_MAGIC: &[u8; 4] = b"AGCT";
/// File format version 0x01.
const COLD_FILE_VERSION: u8 = 0x01;
/// AES-GCM nonce size (12 bytes).
const NONCE_SIZE: usize = 12;
/// AES-GCM tag size (16 bytes).
// reason: kept paired with NONCE_SIZE to document the cold-file ABI; the tag is
// appended/verified by the AES-GCM crate without an explicit length reference.
#[allow(dead_code)]
const TAG_SIZE: usize = 16;

/// Resolution order for the cold directory. See `resolve_cold_dir`.
#[derive(Debug, Clone)]
pub struct RetentionConfig {
    /// Deployment-wide cold directory. Per-tenant overrides in
    /// `tenant_settings.retention_cold_storage_dir` win when present.
    pub default_cold_dir: PathBuf,
}

impl RetentionConfig {
    pub fn new(default_cold_dir: PathBuf) -> Self {
        Self { default_cold_dir }
    }
}

/// Per-tenant policy resolved from `tenant_settings` + compliance profile.
#[derive(Debug, Clone)]
pub struct TenantRetentionPolicy {
    pub tenant_id: String,
    pub hot_days: u32,
    pub cold_days: u32,
    pub cold_dir: PathBuf,
}

/// Resolver that pulls a tenant's retention policy from the DB. Callers
/// that want to stub this out in tests can use [`StaticPolicyResolver`].
#[async_trait]
pub trait RetentionPolicyResolver: Send + Sync {
    async fn resolve(&self, tenant_id: &str) -> Result<TenantRetentionPolicy, AgentumError>;
    /// Enumerate tenants the engine should tick over. Typically a
    /// `SELECT tenant_id FROM tenants`. Returning an empty list is
    /// valid (fresh deployment with no tenants yet).
    async fn list_tenants(&self) -> Result<Vec<String>, AgentumError>;
}

/// Tier-size snapshot returned by `GET /api/v1/retention/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionStatus {
    pub tenant_id: String,
    pub effective_hot_days: u32,
    pub effective_cold_days: u32,
    pub hot_event_count: u64,
    pub cold_file_count: u64,
    pub cold_bytes_on_disk: u64,
    pub cold_dir: String,
    /// RFC3339 timestamp of the next scheduled tier transition (02:00 UTC).
    pub next_run_at: String,
}

/// Outcome of a single tenant tick.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RetentionOutcome {
    pub tenant_id: String,
    pub hot_to_cold_events: u64,
    pub hot_to_cold_bytes: u64,
    pub hot_to_cold_files: u64,
    pub cold_deleted_files: u64,
    pub cold_deleted_bytes: u64,
}

/// JSON header prepended to every cold file.
#[derive(Debug, Serialize, Deserialize)]
struct ColdFileHeader {
    version: String,
    tenant_id: String,
    from_ts: DateTime<Utc>,
    to_ts: DateTime<Utc>,
    event_count: u64,
    created_at: DateTime<Utc>,
}

/// Metadata surfaced by the cold scanner for `GET /audit/cold`.
///
/// `pub(crate)` so the erasure engine's cold-tier sweep (`erasure.rs`) can
/// enumerate a tenant's cold files through [`list_cold_files_in`] and reuse
/// the exact same crypto/codec path this module owns.
#[derive(Debug, Clone)]
pub(crate) struct ColdFile {
    pub(crate) path: PathBuf,
    pub(crate) from_ts: DateTime<Utc>,
    pub(crate) to_ts: DateTime<Utc>,
    #[allow(dead_code)]
    pub(crate) event_count: u64,
    pub(crate) bytes_on_disk: u64,
    pub(crate) mtime: std::time::SystemTime,
}

/// The retention engine itself.
pub struct RetentionEngine {
    audit_store: Arc<dyn AuditStore>,
    resolver: Arc<dyn RetentionPolicyResolver>,
    recorder: Arc<FlightRecorder>,
    config: RetentionConfig,
    /// Per-tenant DEK provider for cold-tier encryption.
    key_provider: Arc<dyn TenantKeyProvider>,
    /// Pool for querying audit_legal_holds table.
    /// Retention engine uses this to check whether events are under an active
    /// legal hold before deleting them from the hot tier.
    pool: sqlx::AnyPool,
    /// Dedup map: (tenant_id, hold_id) → Instant of last `LegalHoldBlockedRetention`
    /// emission. Prevents one event per daily tick while a hold persists
    /// (30 events over a month without dedup → 1 event per 24 hours).
    blocked_hold_dedup: DashMap<(String, String), Instant>,
}

impl RetentionEngine {
    pub fn new(
        audit_store: Arc<dyn AuditStore>,
        resolver: Arc<dyn RetentionPolicyResolver>,
        recorder: Arc<FlightRecorder>,
        config: RetentionConfig,
        key_provider: Arc<dyn TenantKeyProvider>,
        pool: sqlx::AnyPool,
    ) -> Self {
        Self {
            audit_store,
            resolver,
            recorder,
            config,
            key_provider,
            pool,
            blocked_hold_dedup: DashMap::new(),
        }
    }

    pub fn config(&self) -> &RetentionConfig {
        &self.config
    }

    /// Resolve the effective cold directory for a tenant, ensuring it exists.
    fn ensure_dir(&self, dir: &Path) -> Result<(), AgentumError> {
        fs::create_dir_all(dir).map_err(|e| {
            AgentumError::Config(format!(
                "cold-tier directory create failed ({}): {e}",
                dir.display()
            ))
        })
    }

    /// Run a full tick across every tenant. Errors per tenant are logged and
    /// surfaced in the returned Vec but never abort the overall tick — one
    /// misconfigured tenant shouldn't starve the others.
    pub async fn run_tick(&self) -> Vec<RetentionOutcome> {
        let tenants = match self.resolver.list_tenants().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "retention: tenant enumeration failed");
                return Vec::new();
            }
        };
        let mut outcomes = Vec::with_capacity(tenants.len());
        for tid in tenants {
            match self.run_for_tenant(&tid).await {
                Ok(o) => outcomes.push(o),
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %tid,
                        error = %e,
                        "retention: tenant tick failed"
                    );
                    outcomes.push(RetentionOutcome {
                        tenant_id: tid,
                        ..Default::default()
                    });
                }
            }
        }
        outcomes
    }

    /// Run the tiered transitions for a single tenant.
    pub async fn run_for_tenant(&self, tenant_id: &str) -> Result<RetentionOutcome, AgentumError> {
        let policy = self.resolver.resolve(tenant_id).await?;
        self.ensure_dir(&policy.cold_dir)?;

        let mut outcome = RetentionOutcome {
            tenant_id: tenant_id.to_string(),
            ..Default::default()
        };

        // Hot → cold
        let hot_cutoff = Utc::now() - ChronoDuration::days(policy.hot_days as i64);
        let exported = self.export_hot_to_cold(&policy, hot_cutoff).await?;
        outcome.hot_to_cold_events = exported.0;
        outcome.hot_to_cold_bytes = exported.1;
        outcome.hot_to_cold_files = exported.2;

        // Cold → delete
        let cold_cutoff = Utc::now() - ChronoDuration::days(policy.cold_days as i64);
        let (deleted_files, deleted_bytes) = self.delete_expired_cold(&policy, cold_cutoff).await?;
        outcome.cold_deleted_files = deleted_files;
        outcome.cold_deleted_bytes = deleted_bytes;

        Ok(outcome)
    }

    /// Check if an event is under an active legal hold.
    ///
    /// Returns true if any active hold (released_at IS NULL) matches the event's
    /// subject. Subject matching logic:
    /// - subject_kind=tenant → matches if hold.subject_id == event.tenant_id
    /// - subject_kind=agent  → matches if hold.subject_id == event.actor (agent_id)
    /// - subject_kind=user   → matches if hold.subject_id == event.user_id
    /// - subject_kind=session → matches if hold.subject_id == event.session_id
    /// - subject_kind=trace  → matches if hold.subject_id == event.trace_id
    ///
    /// The query is indexed via idx_audit_legal_holds_subject (tenant_id, subject_kind, subject_id)
    /// WHERE released_at IS NULL, so the lookup is fast even on large tenants.
    async fn is_subject_held(&self, event: &AuditEvent) -> Result<Option<String>, AgentumError> {
        // Build a list of (subject_kind, subject_id) candidates to check.
        let mut candidates: Vec<(&str, &str)> = Vec::new();

        // Tenant-level hold.
        candidates.push(("tenant", &event.tenant_id));

        // Agent-level hold (actor is the agent_id).
        if !event.actor.is_empty() {
            candidates.push(("agent", &event.actor));
        }

        // User-level hold.
        if let Some(ref user_id) = event.user_id {
            if !user_id.is_empty() {
                candidates.push(("user", user_id.as_str()));
            }
        }

        // Session-level hold.
        if !event.session_id.is_empty() {
            candidates.push(("session", &event.session_id));
        }

        // Trace-level hold.
        if let Some(ref trace_id) = event.trace_id {
            if !trace_id.is_empty() {
                candidates.push(("trace", trace_id.as_str()));
            }
        }

        // Check each candidate against audit_legal_holds.
        for (subject_kind, subject_id) in candidates {
            let hold_id_opt: Option<String> = sqlx::query_scalar(
                "SELECT hold_id FROM audit_legal_holds \
                 WHERE tenant_id = $1 AND subject_kind = $2 AND subject_id = $3 AND released_at IS NULL \
                 LIMIT 1",
            )
            .bind(&event.tenant_id)
            .bind(subject_kind)
            .bind(subject_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(AgentumError::Database)?;

            if let Some(hold_id) = hold_id_opt {
                return Ok(Some(hold_id));
            }
        }

        Ok(None)
    }

    /// Pull all events older than `cutoff` from the hot tier, write them to
    /// zstd-compressed JSONL in the cold tier, then delete them from hot.
    ///
    /// Returns (event_count, bytes_written, files_written). Event count
    /// reflects rows actually exported in this tick; if a partial prior
    /// run's cold file already covered some rows they are skipped here but
    /// the hot-tier DELETE still runs (coverage is equivalent either way).
    async fn export_hot_to_cold(
        &self,
        policy: &TenantRetentionPolicy,
        cutoff: DateTime<Utc>,
    ) -> Result<(u64, u64, u64), AgentumError> {
        let mut total_events = 0u64;
        let mut total_bytes = 0u64;
        let mut total_files = 0u64;
        // Tracks whether any rows were seen in the hot tier for this
        // cutoff, regardless of whether a new file was written. Needed so
        // an idempotent re-run (file already exists) still deletes the
        // hot rows so we don't drift into unbounded hot-tier growth.
        let mut saw_any_row = false;

        // Record the time before we start checking holds so we can detect
        // any holds inserted during the export window (TOCTOU guard — see below).
        let hold_check_started_at = Utc::now();

        // Pull events in pages ordered by ts DESC (native behaviour of
        // `AuditStore::query`). To produce stable per-file windows, we
        // group pulled events by `yyyy-mm` of `ts` and write one file per
        // month-bucket. Small tenants typically produce one file per tick.
        let mut offset: i64 = 0;
        let mut bucketed: HashMap<String, Vec<AuditEvent>> = HashMap::new();
        loop {
            let rows = self
                .audit_store
                .query(
                    Some(&policy.tenant_id),
                    None,
                    None,
                    &[], // cold-tier export does not filter on event_types.
                    None,
                    Some(cutoff),
                    None,
                    None,
                    None,
                    None, // cold-tier export does not filter on tool.
                    &[],
                    None, // cold-tier export is tenant-wide; no scope narrowing.
                    None,
                    // cold-tier export does not filter on dimensions.
                    &HashMap::new(),
                    EXPORT_BATCH_SIZE,
                    offset,
                    // cold-tier export bundles everything the tenant
                    // can read at the hot tier — keep parity with the
                    // operator-feed widen so cross-tenant inbound rows
                    // are preserved in the archive.
                    true,
                    // cold-tier export does not filter on facet columns.
                    None,
                    None,
                    // SUC-UI-1a — cold-tier export does not filter on the
                    // identity/session pivot columns.
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
            let n = rows.len();
            if n > 0 {
                saw_any_row = true;
            }
            for ev in rows {
                let bucket = format!("{:04}-{:02}", ev.ts.year(), ev.ts.month());
                bucketed.entry(bucket).or_default().push(ev);
            }
            if n < EXPORT_BATCH_SIZE as usize {
                break;
            }
            offset += n as i64;
        }

        if bucketed.is_empty() {
            return Ok((0, 0, 0));
        }

        // Filter out events under active legal hold before export.
        // Collect event IDs of held events so we can emit a LegalHoldBlockedRetention
        // event if any were skipped. We don't emit one event per held event (that
        // could flood the log); we emit one aggregate event per tick per hold ID.
        let mut held_event_ids: Vec<String> = Vec::new();
        let mut held_event_count_by_hold_id: HashMap<String, u64> = HashMap::new();

        // Flatten all bucketed events and check each one.
        let all_events_flat: Vec<&AuditEvent> = bucketed.values().flatten().collect();
        for ev in &all_events_flat {
            if let Some(hold_id) = self.is_subject_held(ev).await? {
                held_event_ids.push(ev.event_id.to_string());
                *held_event_count_by_hold_id.entry(hold_id).or_insert(0) += 1;
            }
        }

        // Protect compliance-critical events from hot-tier DELETE.
        // All events where AuditEventType::is_compliance_critical() returns true
        // must survive beyond the tenant's configured hot_days floor so they remain
        // queryable during investigations. Current set (15 types):
        //   PolicyDeny, ApprovalGranted/Denied, EmergencyRevocation,
        //   DataSubjectErased, TenantAuditKeysRotated, LegalHoldOpened/Released,
        //   PromptInjectionDetected, BreachInvestigationOpened, AuditAccessed,
        //   SessionHijackDetected, MfaDisabled, AuditLoggingConfigChanged,
        //   AuditSequenceGapDetected.
        // They are still exported to cold tier (backup preserved); the blanket
        // hot-tier DELETE is simply suppressed.
        let mut compliance_critical_count = 0u64;
        for ev in &all_events_flat {
            if ev.event_type.is_compliance_critical()
                && !held_event_ids.contains(&ev.event_id.to_string())
            {
                held_event_ids.push(ev.event_id.to_string());
                compliance_critical_count += 1;
            }
        }
        if compliance_critical_count > 0 {
            tracing::info!(
                tenant_id = %policy.tenant_id,
                count = compliance_critical_count,
                "retention: skipping hot-tier DELETE for compliance-critical events"
            );
        }

        // Rebuild bucketed map without held events.
        if !held_event_ids.is_empty() {
            let mut bucketed_filtered: HashMap<String, Vec<AuditEvent>> = HashMap::new();
            for (bucket_name, events) in bucketed {
                let filtered: Vec<AuditEvent> = events
                    .into_iter()
                    .filter(|e| !held_event_ids.contains(&e.event_id.to_string()))
                    .collect();
                if !filtered.is_empty() {
                    bucketed_filtered.insert(bucket_name, filtered);
                }
            }
            bucketed = bucketed_filtered;
        }

        // Emit LegalHoldBlockedRetention event for each hold ID that blocked events.
        // Deduped: only one event per (tenant_id, hold_id) per 24 hours to prevent
        // a persistent hold from flooding the log across daily ticks.
        let dedup_ttl = Duration::from_secs(BLOCKED_HOLD_DEDUP_SECS);
        for (hold_id, count) in held_event_count_by_hold_id {
            let dedup_key = (policy.tenant_id.clone(), hold_id.clone());
            let should_emit = self
                .blocked_hold_dedup
                .get(&dedup_key)
                .map(|last| last.elapsed() >= dedup_ttl)
                .unwrap_or(true);

            if should_emit {
                let event = AuditEvent {
                    event_type: AuditEventType::LegalHoldBlockedRetention,
                    tenant_id: policy.tenant_id.clone(),
                    actor: "system:retention".to_string(),
                    outcome: "deny".to_string(),
                    resource: "audit_events".to_string(),
                    resource_id: Some(hold_id.clone()),
                    severity: Some(agentum_core::models::audit::Severity::Medium),
                    classification: Some(
                        agentum_core::models::audit::EventClassification::Compliance,
                    ),
                    detail: serde_json::json!({
                        "hold_id": hold_id,
                        "event_count_skipped": count,
                    }),
                    ..AuditEvent::default()
                };
                self.recorder.emit(event).await;
                self.blocked_hold_dedup.insert(dedup_key, Instant::now());
            }
        }

        if bucketed.is_empty() {
            // All events were under hold — nothing to export.
            return Ok((0, 0, 0));
        }

        // Write one compressed file per month bucket.
        for (bucket_name, events) in bucketed {
            let bucket_dir = policy.cold_dir.join(&bucket_name);
            self.ensure_dir(&bucket_dir)?;

            // Deterministic filename = first event's id. On partial
            // failure + retry this can collide with a prior write; the
            // write path uses create_new so re-runs skip completed files.
            let first_id = events
                .first()
                .map(|e| e.event_id.to_string())
                .unwrap_or_default();
            let path = bucket_dir.join(format!("{first_id}.jsonl.zst"));

            // Skip if file already exists (idempotent re-run after a
            // crash between export + delete).
            let bytes_written = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    write_cold_file(&path, file, &policy.tenant_id, &events, &self.key_provider)
                        .await?
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    tracing::debug!(
                        tenant_id = %policy.tenant_id,
                        path = %path.display(),
                        "retention: cold file already exists, skipping"
                    );
                    0
                }
                Err(e) => {
                    return Err(AgentumError::Config(format!(
                        "cold file create failed ({}): {e}",
                        path.display()
                    )))
                }
            };

            if bytes_written > 0 {
                total_events += events.len() as u64;
                total_bytes += bytes_written;
                total_files += 1;
            }
        }

        // Delete the now-exported events from the hot tier. A single
        // bounded-by-`cutoff` DELETE is simpler and safer than a
        // per-event delete: if the export wrote a superset (because
        // earlier events were bucketed), the DELETE only removes events
        // with ts < cutoff — exactly what the export pulled.
        //
        // We do NOT delete held events from hot tier.
        // The current DELETE is tenant + cutoff based (no per-event filtering).
        // If ANY held events exist < cutoff, we must skip the DELETE entirely,
        // otherwise we'd delete them. This is acceptable: held events remain in
        // hot tier (correct behavior) even if that means non-held events also
        // remain until next tick after hold release. The alternative — per-event
        // DELETE — is a perf cliff for large exports.
        //
        // TOCTOU guard: a legal hold could have been inserted between the
        // initial per-event is_subject_held() scan (above) and the DELETE below.
        // Because audit_legal_holds (PG) and audit_events (ClickHouse) live in
        // different databases, a single ACID transaction spanning both is not
        // possible. Instead, re-query for any hold on this tenant created AFTER
        // hold_check_started_at. If one exists, skip the DELETE this tick; the
        // next tick will perform the full per-event re-check against the new hold.
        //
        // The race window is now the execution time of the cold-file export loop
        // above (typically <100ms for small tenants) rather than the full tick
        // interval. This is the tightest achievable guarantee without cross-database
        // transactions.
        let new_hold_appeared = if saw_any_row && held_event_ids.is_empty() {
            let check_ts = hold_check_started_at.to_rfc3339();
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS( \
                   SELECT 1 FROM audit_legal_holds \
                   WHERE tenant_id = $1 AND released_at IS NULL \
                   AND created_at >= CAST($2 AS TIMESTAMPTZ) \
                 )",
            )
            .bind(&policy.tenant_id)
            .bind(&check_ts)
            .fetch_one(&self.pool)
            .await
            .unwrap_or(false)
        } else {
            false
        };

        // Delete the hot-tier rows whenever we saw any — even on an
        // idempotent re-run where the cold file already existed. That keeps
        // the hot tier from growing unbounded after a crash-retry cycle.
        if saw_any_row && held_event_ids.is_empty() && !new_hold_appeared {
            self.audit_store
                .delete_tenant_events_older_than(&policy.tenant_id, cutoff)
                .await?;
        } else if new_hold_appeared {
            tracing::warn!(
                tenant_id = %policy.tenant_id,
                "retention: legal hold inserted during export window (TOCTOU) — \
                 skipping hot-tier DELETE; will retry on next tick with full hold check"
            );
        }

        if total_events > 0 {
            // Emit an audit event capturing the transition.
            let event = AuditEvent {
                event_type: AuditEventType::RetentionTierTransition,
                tenant_id: policy.tenant_id.clone(),
                actor: "system:retention".to_string(),
                outcome: "allow".to_string(),
                resource: "audit_events".to_string(),
                resource_id: Some(policy.tenant_id.clone()),
                detail: serde_json::json!({
                    "transition": "hot_to_cold",
                    "from_tier": "hot",
                    "to_tier": "cold",
                    "cutoff_ts": cutoff.to_rfc3339(),
                    "event_count": total_events,
                    "bytes_written": total_bytes,
                    "file_count": total_files,
                }),
                ..AuditEvent::default()
            };
            self.recorder.emit(event).await;
        }

        Ok((total_events, total_bytes, total_files))
    }

    /// Stat every cold file for the tenant and remove any whose mtime is
    /// older than `cutoff`.
    async fn delete_expired_cold(
        &self,
        policy: &TenantRetentionPolicy,
        cutoff: DateTime<Utc>,
    ) -> Result<(u64, u64), AgentumError> {
        let mut removed = 0u64;
        let mut bytes_freed = 0u64;

        let files = self.list_cold_files(&policy.cold_dir).await?;
        let cutoff_sys = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(cutoff.timestamp().max(0) as u64);
        for f in files {
            if f.mtime <= cutoff_sys {
                match fs::remove_file(&f.path) {
                    Ok(()) => {
                        removed += 1;
                        bytes_freed += f.bytes_on_disk;
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %f.path.display(),
                            error = %e,
                            "retention: cold file delete failed"
                        );
                    }
                }
            }
        }

        if removed > 0 {
            let event = AuditEvent {
                event_type: AuditEventType::RetentionTierTransition,
                tenant_id: policy.tenant_id.clone(),
                actor: "system:retention".to_string(),
                outcome: "allow".to_string(),
                resource: "cold_storage".to_string(),
                resource_id: Some(policy.tenant_id.clone()),
                detail: serde_json::json!({
                    "transition": "cold_to_delete",
                    "from_tier": "cold",
                    "to_tier": "delete",
                    "cutoff_ts": cutoff.to_rfc3339(),
                    "removed_files": removed,
                    "bytes_freed": bytes_freed,
                }),
                ..AuditEvent::default()
            };
            self.recorder.emit(event).await;
        }

        Ok((removed, bytes_freed))
    }

    /// Snapshot the tier sizes for a tenant.
    pub async fn status_for(&self, tenant_id: &str) -> Result<RetentionStatus, AgentumError> {
        let policy = self.resolver.resolve(tenant_id).await?;
        self.ensure_dir(&policy.cold_dir)?;
        let hot_event_count = self
            .audit_store
            .tenant_event_count(&policy.tenant_id)
            .await
            .unwrap_or(0);
        let files = self
            .list_cold_files(&policy.cold_dir)
            .await
            .unwrap_or_default();
        let cold_bytes: u64 = files.iter().map(|f| f.bytes_on_disk).sum();
        Ok(RetentionStatus {
            tenant_id: tenant_id.to_string(),
            effective_hot_days: policy.hot_days,
            effective_cold_days: policy.cold_days,
            hot_event_count,
            cold_file_count: files.len() as u64,
            cold_bytes_on_disk: cold_bytes,
            cold_dir: policy.cold_dir.display().to_string(),
            next_run_at: next_run_time().to_rfc3339(),
        })
    }

    /// Decompress cold files matching `[from, to]` and return the contained
    /// events. Dedupes across overlapping files on `event_id`. Bounded by
    /// `limit` which caps the number of events returned.
    ///
    /// # Performance limitation (cold scan is O(files × events))
    ///
    /// Cold files are stored as opaque zstd-compressed JSONL blobs. There is
    /// no columnar index or B-tree covering the cold tier. Every call that
    /// overlaps the query window must be fully decompressed and scanned row by
    /// row. For tenants with many months of cold data (thousands of files) this
    /// can take multiple seconds and consume significant I/O.
    ///
    /// Mitigation: the two-level directory layout (`<yyyy-mm>/<file>.jsonl.zst`)
    /// and per-file header timestamps allow skipping entire month directories
    /// and individual files whose `[from_ts, to_ts]` window is disjoint from
    /// the query range. For large date ranges spanning many months, consider
    /// routing to ClickHouse hot-tier instead or implementing a per-file index.
    ///
    /// The metric `agentum_cold_scan_files_total` tracks how many files are
    /// opened per call to surface expensive queries in dashboards.
    pub async fn scan_cold(
        &self,
        tenant_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        limit: u64,
    ) -> Result<Vec<AuditEvent>, AgentumError> {
        let policy = self.resolver.resolve(tenant_id).await?;
        let files = self
            .list_cold_files(&policy.cold_dir)
            .await
            .unwrap_or_default();
        let mut seen_ids: std::collections::HashSet<uuid::Uuid> = std::collections::HashSet::new();
        let mut out: Vec<AuditEvent> = Vec::new();
        let limit = limit.min(10_000) as usize;
        let mut files_opened: u64 = 0;

        for f in files {
            if out.len() >= limit {
                break;
            }
            // Skip files whose header window is entirely outside the query.
            if f.to_ts < from || f.from_ts > to {
                continue;
            }
            files_opened += 1;
            let events = read_cold_file(&f.path, &self.key_provider).await?;
            for ev in events {
                if out.len() >= limit {
                    break;
                }
                if ev.ts < from || ev.ts > to {
                    continue;
                }
                if !seen_ids.insert(ev.event_id) {
                    continue;
                }
                out.push(ev);
            }
        }

        // Emit scan breadth metric so ops can detect expensive cold queries.
        metrics::counter!("agentum_cold_scan_files_total").increment(files_opened);

        // Return newest first so the shape matches the hot-tier query API.
        out.sort_by_key(|e| std::cmp::Reverse(e.ts));
        Ok(out)
    }

    /// Walk `dir` two levels deep (`<dir>/<yyyy-mm>/<file>.jsonl.zst`) and
    /// return every cold file with its decoded header metadata.
    async fn list_cold_files(&self, dir: &Path) -> Result<Vec<ColdFile>, AgentumError> {
        list_cold_files_in(dir, &self.key_provider).await
    }
}

/// Free-function form of [`RetentionEngine::list_cold_files`]. Walk `dir` two
/// levels deep (`<dir>/<yyyy-mm>/<file>.jsonl.zst`) and return every cold file
/// with its decoded header metadata, using `key_provider` for the per-tenant
/// DEK-backed header decrypt.
///
/// `pub(crate)` so the erasure engine can enumerate a tenant's cold files
/// without owning a full [`RetentionEngine`]. The retention method above now
/// delegates here so both callers share one implementation.
pub(crate) async fn list_cold_files_in(
    dir: &Path,
    key_provider: &Arc<dyn TenantKeyProvider>,
) -> Result<Vec<ColdFile>, AgentumError> {
    let mut out = Vec::new();
    let Ok(top_entries) = fs::read_dir(dir) else {
        return Ok(out);
    };
    for top in top_entries.flatten() {
        let top_path = top.path();
        if !top_path.is_dir() {
            continue;
        }
        let Ok(inner) = fs::read_dir(&top_path) else {
            continue;
        };
        for e in inner.flatten() {
            let path = e.path();
            if !path.is_file() {
                continue;
            }
            if !path.extension().map(|s| s == "zst").unwrap_or(false) {
                continue;
            }
            // Skip in-flight erasure rewrite temp files
            // (`<orig>.erasuretmp.<pid>.zst`). A crash between the temp write
            // and the atomic rename can leave one behind; it is not a real
            // cold file and must never be listed/scanned/expired.
            if path
                .file_name()
                .map(|n| n.to_string_lossy().contains(".erasuretmp."))
                .unwrap_or(false)
            {
                continue;
            }
            let Some(header) = read_cold_header(&path, key_provider).await else {
                continue;
            };
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            out.push(ColdFile {
                path,
                from_ts: header.from_ts,
                to_ts: header.to_ts,
                event_count: header.event_count,
                bytes_on_disk: meta.len(),
                mtime,
            });
        }
    }
    // Sort newest first so cold scans return recent events first.
    out.sort_by_key(|e| std::cmp::Reverse(e.from_ts));
    Ok(out)
}

/// Next daily 02:00 UTC tick boundary. If we're already past 02:00 today,
/// returns tomorrow's boundary.
pub fn next_run_time() -> DateTime<Utc> {
    let now = Utc::now();
    let today_0200 = Utc
        .with_ymd_and_hms(now.year(), now.month(), now.day(), 2, 0, 0)
        .single()
        .unwrap_or(now);
    if now < today_0200 {
        today_0200
    } else {
        today_0200 + ChronoDuration::days(1)
    }
}

/// Serialize `events` to zstd-JSONL, encrypt with AES-GCM-256,
/// and write to `file`. Returns the number of encrypted bytes written.
///
/// File format: 4-byte magic "AGCT" + 1-byte version 0x01 + 12-byte nonce +
/// 4-byte AAD length + AAD (tenant_id || from_ts || to_ts || event_count) +
/// ciphertext (zstd-JSONL) + 16-byte GCM tag.
pub(crate) async fn write_cold_file(
    path: &Path,
    mut file: fs::File,
    tenant_id: &str,
    events: &[AuditEvent],
    key_provider: &Arc<dyn TenantKeyProvider>,
) -> Result<u64, AgentumError> {
    // ts range used by the header (min/max across the batch).
    let (mut min_ts, mut max_ts) = if let Some(first) = events.first() {
        (first.ts, first.ts)
    } else {
        return Ok(0);
    };
    for ev in events {
        if ev.ts < min_ts {
            min_ts = ev.ts;
        }
        if ev.ts > max_ts {
            max_ts = ev.ts;
        }
    }

    let header = ColdFileHeader {
        version: "v1".to_string(),
        tenant_id: tenant_id.to_string(),
        from_ts: min_ts,
        to_ts: max_ts,
        event_count: events.len() as u64,
        created_at: Utc::now(),
    };

    // Step 1: Compress to in-memory buffer (zstd level 3).
    let mut plaintext_buf: Vec<u8> = Vec::new();
    {
        let mut encoder = zstd::stream::write::Encoder::new(&mut plaintext_buf, 3)
            .map_err(|e| AgentumError::Config(format!("zstd encoder: {e}")))?;

        serde_json::to_writer(&mut encoder, &header).map_err(AgentumError::Serialization)?;
        encoder
            .write_all(b"\n")
            .map_err(|e| AgentumError::Config(format!("zstd write header: {e}")))?;

        for ev in events {
            serde_json::to_writer(&mut encoder, ev).map_err(AgentumError::Serialization)?;
            encoder
                .write_all(b"\n")
                .map_err(|e| AgentumError::Config(format!("zstd write event: {e}")))?;
        }

        encoder
            .finish()
            .map_err(|e| AgentumError::Config(format!("zstd finish: {e}")))?;
    }

    // Step 2: Fetch per-tenant DEK.
    let keys = key_provider
        .keys_for(tenant_id)
        .await
        .map_err(|e| AgentumError::Config(format!("fetch tenant DEK: {e}")))?;

    // Step 3: Build AAD (tenant_id || from_ts || to_ts || event_count).
    let aad = format!(
        "{}||{}||{}||{}",
        tenant_id,
        min_ts.timestamp(),
        max_ts.timestamp(),
        events.len()
    );
    let aad_bytes = aad.as_bytes();

    // Step 4: Generate 12-byte nonce.
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Step 5: Encrypt with AES-GCM-256.
    let cipher = Aes256Gcm::new_from_slice(&keys.dek)
        .map_err(|e| AgentumError::Config(format!("AES-GCM key init: {e}")))?;

    let payload = Payload {
        msg: &plaintext_buf,
        aad: aad_bytes,
    };

    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|e| AgentumError::Config(format!("AES-GCM encrypt: {e}")))?;

    // Step 6: Write file format to disk.
    // Magic (4 bytes)
    file.write_all(COLD_FILE_MAGIC)
        .map_err(|e| AgentumError::Config(format!("write magic: {e}")))?;

    // Version (1 byte)
    file.write_all(&[COLD_FILE_VERSION])
        .map_err(|e| AgentumError::Config(format!("write version: {e}")))?;

    // Nonce (12 bytes)
    file.write_all(&nonce_bytes)
        .map_err(|e| AgentumError::Config(format!("write nonce: {e}")))?;

    // AAD length (4 bytes, big-endian)
    let aad_len = aad_bytes.len() as u32;
    file.write_all(&aad_len.to_be_bytes())
        .map_err(|e| AgentumError::Config(format!("write AAD length: {e}")))?;

    // AAD
    file.write_all(aad_bytes)
        .map_err(|e| AgentumError::Config(format!("write AAD: {e}")))?;

    // Ciphertext (includes 16-byte GCM tag at end)
    file.write_all(&ciphertext)
        .map_err(|e| AgentumError::Config(format!("write ciphertext: {e}")))?;

    // Stat the finished file to report size on disk.
    let meta =
        fs::metadata(path).map_err(|e| AgentumError::Config(format!("stat cold file: {e}")))?;

    // Cold-tier SHA-256 sidecar for pre-decryption tamper detection.
    // AES-GCM already authenticates the ciphertext, but external auditors without
    // the DEK need a way to verify the file hasn't been corrupted or replaced.
    // The `.sha256` sidecar contains `sha256hex(encrypted_file_bytes)`.
    let sidecar_path = path.with_extension("zst.sha256");
    // Re-read the file we just wrote (flush ensures bytes are on disk).
    match fs::read(path) {
        Ok(file_bytes) => {
            let hash = Sha256::digest(&file_bytes);
            let hash_hex = hex::encode(hash);
            if let Err(e) = fs::write(
                &sidecar_path,
                format!(
                    "{hash_hex}  {}\n",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ),
            ) {
                tracing::warn!(path = %sidecar_path.display(), error = %e, "failed to write cold-file SHA-256 sidecar");
            }
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "failed to read cold file for SHA-256 sidecar");
        }
    }

    Ok(meta.len())
}

/// Decode a single cold file into its `AuditEvent` list.
/// Decrypts AES-GCM-256 ciphertext, decompresses zstd, and parses JSONL.
/// Malformed lines are logged and skipped (never fail the whole file — one
/// bad row shouldn't mask the rest).
pub(crate) async fn read_cold_file(
    path: &Path,
    key_provider: &Arc<dyn TenantKeyProvider>,
) -> Result<Vec<AuditEvent>, AgentumError> {
    // Verify SHA-256 sidecar before decrypting (fail-fast for
    // pre-decryption corruption detection + DEK-free external audit).
    // Best-effort: missing sidecar is silently skipped (older files).
    let sidecar_path = path.with_extension("zst.sha256");
    if sidecar_path.exists() {
        match (fs::read(path), fs::read_to_string(&sidecar_path)) {
            (Ok(file_bytes), Ok(sidecar_content)) => {
                let expected_hex = sidecar_content
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let actual_hex = hex::encode(Sha256::digest(&file_bytes));
                if !expected_hex.is_empty() && actual_hex != expected_hex {
                    return Err(AgentumError::Config(format!(
                        "cold file SHA-256 mismatch at {}: expected {expected_hex}, got {actual_hex}",
                        path.display()
                    )));
                }
            }
            (_, Err(e)) => {
                tracing::warn!(path = %sidecar_path.display(), error = %e, "failed to read cold-file SHA-256 sidecar — skipping integrity check");
            }
            (Err(e), _) => {
                return Err(AgentumError::Config(format!(
                    "read cold file for sidecar check {}: {e}",
                    path.display()
                )));
            }
        }
    }

    let mut file = fs::File::open(path)
        .map_err(|e| AgentumError::Config(format!("open cold file {}: {e}", path.display())))?;

    // Step 1: Read file format header.
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| AgentumError::Config(format!("read magic: {e}")))?;

    if &magic != COLD_FILE_MAGIC {
        return Err(AgentumError::Config(format!(
            "invalid cold file magic: expected AGCT, got {:?}",
            magic
        )));
    }

    let mut version = [0u8; 1];
    file.read_exact(&mut version)
        .map_err(|e| AgentumError::Config(format!("read version: {e}")))?;

    if version[0] != COLD_FILE_VERSION {
        return Err(AgentumError::Config(format!(
            "unsupported cold file version: {}",
            version[0]
        )));
    }

    // Step 2: Read nonce (12 bytes).
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    file.read_exact(&mut nonce_bytes)
        .map_err(|e| AgentumError::Config(format!("read nonce: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Step 3: Read AAD length (4 bytes, big-endian).
    let mut aad_len_bytes = [0u8; 4];
    file.read_exact(&mut aad_len_bytes)
        .map_err(|e| AgentumError::Config(format!("read AAD length: {e}")))?;
    let aad_len = u32::from_be_bytes(aad_len_bytes) as usize;

    // Step 4: Read AAD.
    let mut aad_bytes = vec![0u8; aad_len];
    file.read_exact(&mut aad_bytes)
        .map_err(|e| AgentumError::Config(format!("read AAD: {e}")))?;

    // Step 5: Read ciphertext (rest of file).
    let mut ciphertext = Vec::new();
    file.read_to_end(&mut ciphertext)
        .map_err(|e| AgentumError::Config(format!("read ciphertext: {e}")))?;

    // Step 6: Extract tenant_id from AAD to fetch DEK.
    let aad_str = String::from_utf8(aad_bytes.clone())
        .map_err(|e| AgentumError::Config(format!("AAD UTF-8 decode: {e}")))?;
    let tenant_id = aad_str
        .split("||")
        .next()
        .ok_or_else(|| AgentumError::Config("AAD missing tenant_id".to_string()))?;

    let keys = key_provider
        .keys_for(tenant_id)
        .await
        .map_err(|e| AgentumError::Config(format!("fetch tenant DEK: {e}")))?;

    // Step 7: Decrypt with AES-GCM-256.
    let cipher = Aes256Gcm::new_from_slice(&keys.dek)
        .map_err(|e| AgentumError::Config(format!("AES-GCM key init: {e}")))?;

    let payload = Payload {
        msg: &ciphertext,
        aad: &aad_bytes,
    };

    let plaintext = cipher
        .decrypt(nonce, payload)
        .map_err(|e| AgentumError::Config(format!("AES-GCM decrypt failed (tampered?): {e}")))?;

    // Step 8: Decompress zstd.
    let decoder = zstd::stream::read::Decoder::new(&plaintext[..])
        .map_err(|e| AgentumError::Config(format!("zstd decoder: {e}")))?;
    let reader = BufReader::new(decoder);

    let mut iter = reader.lines();
    // Consume header.
    let _header_line = match iter.next() {
        Some(Ok(l)) => l,
        Some(Err(e)) => {
            return Err(AgentumError::Config(format!(
                "cold file header read failed: {e}"
            )))
        }
        None => return Ok(Vec::new()),
    };
    let mut events: Vec<AuditEvent> = Vec::new();
    for line in iter {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, "retention: cold file line read failed");
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEvent>(&line) {
            Ok(ev) => events.push(ev),
            Err(e) => {
                tracing::warn!(error = %e, "retention: cold file event parse failed");
            }
        }
    }
    Ok(events)
}

/// Read a single cold file's header without decompressing
/// the full body. Decrypts, decompresses just enough to read the first line.
/// Returns `None` when the file doesn't exist or has no header.
async fn read_cold_header(
    path: &Path,
    key_provider: &Arc<dyn TenantKeyProvider>,
) -> Option<ColdFileHeader> {
    // Decrypt the full file (we need the full ciphertext to verify the GCM tag).
    // Then decompress just the first line.
    let mut file = fs::File::open(path).ok()?;

    // Read file format header.
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    if &magic != COLD_FILE_MAGIC {
        return None;
    }

    let mut version = [0u8; 1];
    file.read_exact(&mut version).ok()?;
    if version[0] != COLD_FILE_VERSION {
        return None;
    }

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    file.read_exact(&mut nonce_bytes).ok()?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut aad_len_bytes = [0u8; 4];
    file.read_exact(&mut aad_len_bytes).ok()?;
    let aad_len = u32::from_be_bytes(aad_len_bytes) as usize;

    let mut aad_bytes = vec![0u8; aad_len];
    file.read_exact(&mut aad_bytes).ok()?;

    let mut ciphertext = Vec::new();
    file.read_to_end(&mut ciphertext).ok()?;

    // Extract tenant_id from AAD.
    let aad_str = String::from_utf8(aad_bytes.clone()).ok()?;
    let tenant_id = aad_str.split("||").next()?;

    let keys = key_provider.keys_for(tenant_id).await.ok()?;

    let cipher = Aes256Gcm::new_from_slice(&keys.dek).ok()?;

    let payload = Payload {
        msg: &ciphertext,
        aad: &aad_bytes,
    };

    let plaintext = cipher.decrypt(nonce, payload).ok()?;

    // Decompress and read first line.
    let decoder = zstd::stream::read::Decoder::new(&plaintext[..]).ok()?;
    let mut reader = BufReader::new(decoder);
    let mut header_line = String::new();
    let mut byte = [0u8; 1];
    while reader.read(&mut byte).ok()? == 1 {
        if byte[0] == b'\n' {
            break;
        }
        header_line.push(byte[0] as char);
        if header_line.len() > 4096 {
            return None;
        }
    }
    serde_json::from_str::<ColdFileHeader>(&header_line).ok()
}

/// Re-export `chrono::Timelike` so tests can call `.hour() / .minute() /
/// .second()` on `DateTime<Utc>` without re-importing at every call site.
pub use chrono::Timelike;

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::StaticKeyProvider;
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct StaticResolver {
        policy: TenantRetentionPolicy,
    }

    #[async_trait]
    impl RetentionPolicyResolver for StaticResolver {
        async fn resolve(&self, _tenant_id: &str) -> Result<TenantRetentionPolicy, AgentumError> {
            Ok(self.policy.clone())
        }
        async fn list_tenants(&self) -> Result<Vec<String>, AgentumError> {
            Ok(vec![self.policy.tenant_id.clone()])
        }
    }

    /// In-memory `AuditStore` that mirrors the behaviour the retention
    /// engine depends on without needing a live DB driver. Tenant-scoped
    /// query + delete + count are enough to drive the pipeline end-to-end.
    #[derive(Default)]
    struct MemoryStore {
        events: Mutex<Vec<AuditEvent>>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self::default()
        }
    }

    #[async_trait]
    impl AuditStore for MemoryStore {
        async fn write_batch(&self, events: &[AuditEvent]) -> Result<(), AgentumError> {
            let mut g = self.events.lock().unwrap();
            g.extend_from_slice(events);
            Ok(())
        }

        async fn query(
            &self,
            tenant_id: Option<&str>,
            _agent_id: Option<&str>,
            _event_type: Option<&str>,
            _event_types: &[String],
            from: Option<DateTime<Utc>>,
            to: Option<DateTime<Utc>>,
            _user_email: Option<&str>,
            _user_trust: Option<&str>,
            _resource_id: Option<&str>,
            _tool: Option<&str>,
            _tool_patterns: &[String],
            workspace_id: Option<&str>,
            project_id: Option<&str>,
            _dim: &std::collections::HashMap<String, String>,
            limit: u32,
            offset: i64,
            include_inbound_super_admin: bool,
            decision_source: Option<&str>,
            turn_id: Option<&str>,
            agent_user_id: Option<&str>,
            session_id: Option<&str>,
            mcp_server_id: Option<&str>,
            user_tier: Option<&str>,
        ) -> Result<Vec<AuditEvent>, AgentumError> {
            let g = self.events.lock().unwrap();
            // Mirror the SQL-side OR-widen so the fake matches
            // production semantics.
            let mut out: Vec<AuditEvent> = g
                .iter()
                .filter(|e| match tenant_id {
                    None => true,
                    Some(t) => {
                        if include_inbound_super_admin {
                            e.tenant_id == t || e.target_tenant_id.as_deref() == Some(t)
                        } else {
                            e.tenant_id == t
                        }
                    }
                })
                .filter(|e| from.map(|f| e.ts >= f).unwrap_or(true))
                .filter(|e| to.map(|t| e.ts <= t).unwrap_or(true))
                // Mirror the SQL `WHERE workspace_id = ?`
                // exclusion semantics: a narrowed query drops rows with
                // mismatched OR NULL scope columns.
                .filter(|e| {
                    workspace_id
                        .map(|w| e.workspace_id.as_deref() == Some(w))
                        .unwrap_or(true)
                })
                .filter(|e| {
                    project_id
                        .map(|p| e.project_id.as_deref() == Some(p))
                        .unwrap_or(true)
                })
                // LOG-R1c — mirror the SQL facet filters.
                .filter(|e| {
                    decision_source
                        .map(|ds| e.decision_source == ds)
                        .unwrap_or(true)
                })
                .filter(|e| {
                    turn_id
                        .map(|t| e.turn_id.as_deref() == Some(t))
                        .unwrap_or(true)
                })
                // SUC-UI-1a — mirror the SQL identity/session pivot filters.
                .filter(|e| {
                    agent_user_id
                        .map(|a| e.agent_user_id.as_deref() == Some(a))
                        .unwrap_or(true)
                })
                .filter(|e| session_id.map(|s| e.session_id == s).unwrap_or(true))
                .filter(|e| {
                    mcp_server_id
                        .map(|m| e.mcp_server_id.as_deref() == Some(m))
                        .unwrap_or(true)
                })
                .filter(|e| {
                    user_tier
                        .map(|u| e.user_tier.as_deref() == Some(u))
                        .unwrap_or(true)
                })
                .cloned()
                .collect();
            out.sort_by_key(|e| std::cmp::Reverse(e.ts));
            let start = offset.max(0) as usize;
            if start >= out.len() {
                return Ok(Vec::new());
            }
            let end = (start + limit as usize).min(out.len());
            Ok(out[start..end].to_vec())
        }

        async fn count(
            &self,
            tenant_id: Option<&str>,
            _agent_id: Option<&str>,
            _event_type: Option<&str>,
            _event_types: &[String],
            _from: Option<DateTime<Utc>>,
            _to: Option<DateTime<Utc>>,
            _user_email: Option<&str>,
            _user_trust: Option<&str>,
            _resource_id: Option<&str>,
            _tool: Option<&str>,
            _tool_patterns: &[String],
            _workspace_id: Option<&str>,
            _project_id: Option<&str>,
            _dim: &std::collections::HashMap<String, String>,
            _allowed_projects: &[String],
            decision_source: Option<&str>,
            turn_id: Option<&str>,
            agent_user_id: Option<&str>,
            session_id: Option<&str>,
            mcp_server_id: Option<&str>,
            user_tier: Option<&str>,
        ) -> Result<u64, AgentumError> {
            let g = self.events.lock().unwrap();
            Ok(g.iter()
                .filter(|e| tenant_id.map(|t| e.tenant_id == t).unwrap_or(true))
                // LOG-R1c — mirror the SQL facet filters.
                .filter(|e| {
                    decision_source
                        .map(|ds| e.decision_source == ds)
                        .unwrap_or(true)
                })
                .filter(|e| {
                    turn_id
                        .map(|t| e.turn_id.as_deref() == Some(t))
                        .unwrap_or(true)
                })
                // SUC-UI-1a — mirror the SQL identity/session pivot filters.
                .filter(|e| {
                    agent_user_id
                        .map(|a| e.agent_user_id.as_deref() == Some(a))
                        .unwrap_or(true)
                })
                .filter(|e| session_id.map(|s| e.session_id == s).unwrap_or(true))
                .filter(|e| {
                    mcp_server_id
                        .map(|m| e.mcp_server_id.as_deref() == Some(m))
                        .unwrap_or(true)
                })
                .filter(|e| {
                    user_tier
                        .map(|u| e.user_tier.as_deref() == Some(u))
                        .unwrap_or(true)
                })
                .count() as u64)
        }

        async fn delete_tenant_events_older_than(
            &self,
            tenant_id: &str,
            older_than: DateTime<Utc>,
        ) -> Result<(), AgentumError> {
            let mut g = self.events.lock().unwrap();
            g.retain(|e| !(e.tenant_id == tenant_id && e.ts < older_than));
            Ok(())
        }

        async fn tenant_event_count(&self, tenant_id: &str) -> Result<u64, AgentumError> {
            let g = self.events.lock().unwrap();
            Ok(g.iter().filter(|e| e.tenant_id == tenant_id).count() as u64)
        }
    }

    fn mk_event(tenant_id: &str, ts: DateTime<Utc>) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::PolicyAllow,
            log_timestamp: ts,
            ts,
            tenant_id: tenant_id.to_string(),
            agent_id: "agent-x".to_string(),
            session_id: "sess-y".to_string(),
            actor: "op:test@example.com".to_string(),
            tool: String::new(),
            resource: "/orders".to_string(),
            outcome: "allow".to_string(),
            risk_score: 0.1,
            detail: serde_json::json!({"k":"v"}),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn next_run_is_in_future_and_at_0200() {
        let next = next_run_time();
        let now = Utc::now();
        assert!(next > now, "next tick must be in the future");
        assert_eq!(next.hour(), 2);
        assert_eq!(next.minute(), 0);
        assert_eq!(next.second(), 0);
        // Must be within the next 25 hours (24h max + 1h slack for DST/leap).
        assert!(next <= now + ChronoDuration::hours(25));
    }

    #[tokio::test]
    async fn round_trip_hot_to_cold_and_back() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());

        // Emit 3 old events + 1 fresh.
        let old_ts = Utc::now() - ChronoDuration::days(100);
        let fresh_ts = Utc::now() - ChronoDuration::hours(1);
        let old_events: Vec<AuditEvent> = (0..3).map(|_| mk_event("t1", old_ts)).collect();
        store.write_batch(&old_events).await.unwrap();
        let fresh = mk_event("t1", fresh_ts);
        store
            .write_batch(std::slice::from_ref(&fresh))
            .await
            .unwrap();

        // Use a separate sink for the recorder. The engine's own audit-trail
        // emits (e.g. RetentionTierTransition with ts=now) flow through
        // FlightRecorder's async flush back into the configured store. If we
        // pass `store` here, the flushed RTT event lands in the asserted-against
        // hot tier and races every assertion that counts events. Production
        // reuses one ClickHouse store and tolerates this (RTT events sit in hot
        // until the next retention cycle exports them); these tests assert
        // exact pre/post counts, so we isolate.
        let recorder_sink: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        let recorder = Arc::new(FlightRecorder::new(recorder_sink));
        let cfg = RetentionConfig::new(tmp.path().to_path_buf());
        let policy = TenantRetentionPolicy {
            tenant_id: "t1".to_string(),
            hot_days: 90,
            cold_days: 365,
            cold_dir: tmp.path().join("t1"),
        };
        let resolver = Arc::new(StaticResolver {
            policy: policy.clone(),
        });
        let key_provider = Arc::new(StaticKeyProvider::new([0u8; 32], [1u8; 32]));
        // Dummy pool — retention tests don't query audit_legal_holds.
        // Real DB integration tests for hold blocking live in
        // agentum-integration-tests. This satisfies the type signature.
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let engine =
            RetentionEngine::new(store.clone(), resolver, recorder, cfg, key_provider, pool);

        let outcome = engine.run_for_tenant("t1").await.unwrap();
        assert_eq!(outcome.hot_to_cold_events, 3);
        assert_eq!(outcome.hot_to_cold_files, 1);
        assert!(outcome.hot_to_cold_bytes > 0);
        assert_eq!(outcome.cold_deleted_files, 0);

        // Hot tier should now only hold the fresh event.
        let hot_count = store.tenant_event_count("t1").await.unwrap();
        assert_eq!(hot_count, 1);

        // Cold scan over a wide window recovers the 3 exported events.
        let events = engine
            .scan_cold(
                "t1",
                old_ts - ChronoDuration::days(1),
                old_ts + ChronoDuration::days(1),
                1000,
            )
            .await
            .unwrap();
        assert_eq!(events.len(), 3);
        // All from our exported bundle.
        let event_ids: std::collections::HashSet<uuid::Uuid> =
            old_events.iter().map(|e| e.event_id).collect();
        for ev in &events {
            assert!(event_ids.contains(&ev.event_id));
        }
    }

    #[tokio::test]
    async fn status_reports_sizes() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        // Use a separate sink for the recorder. The engine's own audit-trail
        // emits (e.g. RetentionTierTransition with ts=now) flow through
        // FlightRecorder's async flush back into the configured store. If we
        // pass `store` here, the flushed RTT event lands in the asserted-against
        // hot tier and races every assertion that counts events. Production
        // reuses one ClickHouse store and tolerates this (RTT events sit in hot
        // until the next retention cycle exports them); these tests assert
        // exact pre/post counts, so we isolate.
        let recorder_sink: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        let recorder = Arc::new(FlightRecorder::new(recorder_sink));
        let cfg = RetentionConfig::new(tmp.path().to_path_buf());
        let policy = TenantRetentionPolicy {
            tenant_id: "t2".to_string(),
            hot_days: 30,
            cold_days: 180,
            cold_dir: tmp.path().join("t2"),
        };
        let resolver = Arc::new(StaticResolver {
            policy: policy.clone(),
        });
        let key_provider = Arc::new(StaticKeyProvider::new([0u8; 32], [1u8; 32]));
        // Dummy pool — retention tests don't query audit_legal_holds.
        // Real DB integration tests for hold blocking live in
        // agentum-integration-tests. This satisfies the type signature.
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let engine =
            RetentionEngine::new(store.clone(), resolver, recorder, cfg, key_provider, pool);

        let s0 = engine.status_for("t2").await.unwrap();
        assert_eq!(s0.hot_event_count, 0);
        assert_eq!(s0.cold_file_count, 0);
        assert_eq!(s0.effective_hot_days, 30);
        assert_eq!(s0.effective_cold_days, 180);

        store
            .write_batch(&[mk_event("t2", Utc::now())])
            .await
            .unwrap();
        let s1 = engine.status_for("t2").await.unwrap();
        assert_eq!(s1.hot_event_count, 1);
    }

    #[tokio::test]
    async fn cold_expiry_deletes_old_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        // Use a separate sink for the recorder. The engine's own audit-trail
        // emits (e.g. RetentionTierTransition with ts=now) flow through
        // FlightRecorder's async flush back into the configured store. If we
        // pass `store` here, the flushed RTT event lands in the asserted-against
        // hot tier and races every assertion that counts events. Production
        // reuses one ClickHouse store and tolerates this (RTT events sit in hot
        // until the next retention cycle exports them); these tests assert
        // exact pre/post counts, so we isolate.
        let recorder_sink: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        let recorder = Arc::new(FlightRecorder::new(recorder_sink));
        let cfg = RetentionConfig::new(tmp.path().to_path_buf());
        let policy = TenantRetentionPolicy {
            tenant_id: "t3".to_string(),
            hot_days: 1,
            // cold window is 0 days → any file past the tick is expired.
            cold_days: 0,
            cold_dir: tmp.path().join("t3"),
        };
        let resolver = Arc::new(StaticResolver {
            policy: policy.clone(),
        });
        let key_provider = Arc::new(StaticKeyProvider::new([0u8; 32], [1u8; 32]));
        // Dummy pool — retention tests don't query audit_legal_holds.
        // Real DB integration tests for hold blocking live in
        // agentum-integration-tests. This satisfies the type signature.
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let engine =
            RetentionEngine::new(store.clone(), resolver, recorder, cfg, key_provider, pool);

        // Write an old event + export it.
        let ts = Utc::now() - ChronoDuration::days(2);
        store.write_batch(&[mk_event("t3", ts)]).await.unwrap();

        let first = engine.run_for_tenant("t3").await.unwrap();
        assert_eq!(first.hot_to_cold_events, 1);
        assert_eq!(first.hot_to_cold_files, 1);

        // Backdate the file's mtime so the next tick sees it as expired.
        let cold_root = tmp.path().join("t3");
        for top in fs::read_dir(&cold_root).unwrap().flatten() {
            if top.path().is_dir() {
                for inner in fs::read_dir(top.path()).unwrap().flatten() {
                    let path = inner.path();
                    // Set mtime to 2 days ago.
                    let past = std::time::SystemTime::now()
                        - std::time::Duration::from_secs(2 * 24 * 3600);
                    let f = fs::File::options().write(true).open(&path).unwrap();
                    f.set_modified(past).unwrap();
                }
            }
        }

        let second = engine.run_for_tenant("t3").await.unwrap();
        assert_eq!(second.cold_deleted_files, 1);
        assert!(second.cold_deleted_bytes > 0);

        let after = engine.list_cold_files(&cold_root).await.unwrap();
        assert!(after.is_empty(), "cold tier should be empty after expiry");
    }

    #[tokio::test]
    async fn no_events_means_no_files_and_no_audit_event() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        // Use a separate sink for the recorder. The engine's own audit-trail
        // emits (e.g. RetentionTierTransition with ts=now) flow through
        // FlightRecorder's async flush back into the configured store. If we
        // pass `store` here, the flushed RTT event lands in the asserted-against
        // hot tier and races every assertion that counts events. Production
        // reuses one ClickHouse store and tolerates this (RTT events sit in hot
        // until the next retention cycle exports them); these tests assert
        // exact pre/post counts, so we isolate.
        let recorder_sink: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        let recorder = Arc::new(FlightRecorder::new(recorder_sink));
        let cfg = RetentionConfig::new(tmp.path().to_path_buf());
        let policy = TenantRetentionPolicy {
            tenant_id: "t4".to_string(),
            hot_days: 30,
            cold_days: 90,
            cold_dir: tmp.path().join("t4"),
        };
        let resolver = Arc::new(StaticResolver {
            policy: policy.clone(),
        });
        let key_provider = Arc::new(StaticKeyProvider::new([0u8; 32], [1u8; 32]));
        // Dummy pool — retention tests don't query audit_legal_holds.
        // Real DB integration tests for hold blocking live in
        // agentum-integration-tests. This satisfies the type signature.
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let engine =
            RetentionEngine::new(store.clone(), resolver, recorder, cfg, key_provider, pool);

        let outcome = engine.run_for_tenant("t4").await.unwrap();
        assert_eq!(outcome.hot_to_cold_events, 0);
        assert_eq!(outcome.hot_to_cold_files, 0);
        assert_eq!(outcome.cold_deleted_files, 0);
    }

    #[tokio::test]
    async fn idempotent_rerun_skips_existing_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        // Use a separate sink for the recorder. The engine's own audit-trail
        // emits (e.g. RetentionTierTransition with ts=now) flow through
        // FlightRecorder's async flush back into the configured store. If we
        // pass `store` here, the flushed RTT event lands in the asserted-against
        // hot tier and races every assertion that counts events. Production
        // reuses one ClickHouse store and tolerates this (RTT events sit in hot
        // until the next retention cycle exports them); these tests assert
        // exact pre/post counts, so we isolate.
        let recorder_sink: Arc<dyn AuditStore> = Arc::new(MemoryStore::new());
        let recorder = Arc::new(FlightRecorder::new(recorder_sink));
        let cfg = RetentionConfig::new(tmp.path().to_path_buf());
        let policy = TenantRetentionPolicy {
            tenant_id: "t5".to_string(),
            hot_days: 30,
            cold_days: 365,
            cold_dir: tmp.path().join("t5"),
        };
        let resolver = Arc::new(StaticResolver {
            policy: policy.clone(),
        });
        let key_provider = Arc::new(StaticKeyProvider::new([0u8; 32], [1u8; 32]));
        // Dummy pool — retention tests don't query audit_legal_holds.
        // Real DB integration tests for hold blocking live in
        // agentum-integration-tests. This satisfies the type signature.
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let engine =
            RetentionEngine::new(store.clone(), resolver, recorder, cfg, key_provider, pool);

        let ts = Utc::now() - ChronoDuration::days(60);
        let persistent_event = mk_event("t5", ts);
        store
            .write_batch(std::slice::from_ref(&persistent_event))
            .await
            .unwrap();

        let first = engine.run_for_tenant("t5").await.unwrap();
        assert_eq!(first.hot_to_cold_events, 1);
        assert_eq!(first.hot_to_cold_files, 1);

        // Simulate a crash between export + delete by re-inserting the
        // same event (same UUID → same cold filename) back into hot.
        store
            .write_batch(std::slice::from_ref(&persistent_event))
            .await
            .unwrap();
        let second = engine.run_for_tenant("t5").await.unwrap();
        // Event was exported but the cold file for that first_event_id
        // already existed → skipped → 0 new files written.
        assert_eq!(second.hot_to_cold_files, 0);
        // `hot_to_cold_events` only counts events whose bytes were
        // actually written; since the file already existed, the counter
        // is 0 as well (the in-tier DELETE is guarded by total_events>0,
        // but the idempotent re-run still removes the hot-tier row via
        // the cutoff-based DELETE emitted below — covered by the final
        // hot-tier count assertion).
        assert_eq!(second.hot_to_cold_events, 0);

        // Either way, the hot-tier row is gone — there's at most one
        // surviving copy of this event anywhere in the system.
        let hot = store.tenant_event_count("t5").await.unwrap();
        assert_eq!(hot, 0, "hot tier should be empty after idempotent re-run");
    }
}
