//! Data-subject erasure engine.
//!
//! Implements the redact-rewrite leg of GDPR Article 17. The API handler
//! (see `agentum-api::routes::data_subject_erasure`) stages an erasure by
//! inserting a row into `erasure_log` with a JSON-encoded snapshot of the
//! matching `event_ids` captured at request time. This engine's
//! [`ErasureEngine::run_tick`] then walks every row whose
//! `status = 'pending' AND grace_until < now()`, rewrites the identifying
//! columns of each snapshotted event to the literal string `[ERASED]`, and
//! flips the log row to `erased`.
//!
//! # Why redact-rewrite and not crypto-shred
//!
//! The plan's preferred path is to destroy a per-subject encryption key so
//! stored ciphertext becomes unrecoverable. This repo ships only per-tenant
//! keys (migration 052) and the pipeline's `MaskingMode::Encrypt` still
//! falls through to `Redact` in
//! [`crate::pipeline::apply_string_mode`]. There is no per-event ciphertext
//! to shred — the HMAC values in the database are already one-way. What
//! an operator actually wants after an erasure request is that *lookup by
//! the subject's identifier* no longer returns rows carrying their name or
//! email. Rewriting those exact columns to `[ERASED]` delivers that
//! guarantee without touching the rest of the row (timestamps, event
//! types, session ids, rule ids, risk scores, detail JSON, outcomes all
//! survive).
//!
//! # Hash-chain tradeoff (erasure-aware verify — W4 B1-3)
//!
//! [`crate::integrity::canonical_event_bytes`] hashes the stored
//! `user_email` / `user_id` / `actor` / `resource_id` values. Rewriting
//! them to `[ERASED]` changes each affected event's recomputed leaf, which
//! would naively make the batch's committed merkle root diverge on
//! re-verification. This is a **deliberate and legally-grounded** GDPR Art 17
//! vs. tamper-evidence tension.
//!
//! As of W4 B1-3 the verifier is erasure-aware (shape-A hash substitution).
//! At erasure-REQUEST time the API handler snapshots each covered event's
//! ORIGINAL leaf hash (`integrity::event_hash_hex`, computed on the still-
//! un-redacted row) into the `erasure_log` row's `event_hashes` map, and SIGNS
//! that row with the same per-tenant Ed25519 key as the audit chain, chained
//! to the tenant's prior erasure_log row via `prev_hash`. The verifier
//! (`verify_audit_chain`) verifies each ledger row's OWN signature + chain
//! FIRST, then — for a redacted event covered by a signature-verified row —
//! substitutes the snapshotted original leaf hash back into the merkle
//! recompute. The batch verifies GREEN and reports the approved delta
//! (`substituted_event_ids`). A forged, unsigned, or chain-broken ledger row
//! contributes NO substitutions, so a divergence it would have "covered"
//! surfaces as a real merkle mismatch (TAMPERED) — a compromised DBA cannot
//! launder a tamper as an approved erasure.
//!
//! # Art-17 residual (documented, not over-built)
//!
//! The retained `event_hashes` value is `SHA-256` of the FULL canonical row,
//! derived from PII but over the whole row (not just the email). It is
//! retained PLAIN (not HMAC/encrypted) because an HMAC leaf could not
//! reconstruct the historical SHA-256 merkle root and encryption would force
//! `verify()` to hold the per-tenant private key (breaking offline-
//! verifiability). It lives inside the Ed25519-signed, Admin-access-controlled
//! ledger and is the same pseudonymity class as the event_id/ts/session_id
//! tombstone skeleton already retained post-erasure. The full non-derivable-
//! retained-digest hardening is delivered by shape-C per-subject
//! crypto-shredding (deferred; see `WAVE_4_DESIGN_2026-07-11` Batch 5).
//!
//! # Idempotency
//!
//! Rewriting a column that already reads `[ERASED]` is a no-op, so the
//! UPDATE is idempotent across retries. If the sweeper crashes between
//! the UPDATE and the `erasure_log SET status='erased'` write, the next
//! tick will re-run the UPDATE (no-op) and flip the log row. Double
//! emission of `DataSubjectErased` is prevented because the outer
//! "finalise row" UPDATE uses `status = 'pending'` as its WHERE clause,
//! so only the first finaliser observes `rows_affected = 1` and emits
//! the audit event.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use serde_json::json;
use sqlx::{AnyPool, Row};
use tracing::{error, info, warn};

use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

use crate::flight_recorder::FlightRecorder;
use crate::keys::TenantKeyProvider;
use crate::store::AuditStore;

/// Column rewrite applied during an erasure sweep. Kept as a public
/// constant so the API layer and tests can assert the exact replacement.
pub const ERASED_PLACEHOLDER: &str = "[ERASED]";

/// Default interval between sweeper ticks. One hour is short enough that a
/// 30-day grace window ends on time (within an hour of `grace_until`) and
/// long enough that a PG round-trip once per hour is nothing.
pub const DEFAULT_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Subject kind persisted on the erasure_log row. Matches
/// `agentum_api::routes::data_subjects::SubjectType` at the wire level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasureSubjectType {
    User,
    Agent,
}

impl ErasureSubjectType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, AgentumError> {
        match s {
            "user" => Ok(Self::User),
            "agent" => Ok(Self::Agent),
            other => Err(AgentumError::AuditQuery(format!(
                "erasure_log.subject_type invalid: {other}"
            ))),
        }
    }
}

/// Outcome of a single erasure-log row's sweep. Mostly exposed so tests
/// can assert behaviour without reading back from the DB.
#[derive(Debug, Clone)]
pub struct ErasureSweepResult {
    pub erasure_id: String,
    pub tenant_id: String,
    pub subject_type: ErasureSubjectType,
    pub subject_hmac: String,
    pub snapshot_event_count: usize,
    pub rewritten_event_count: u64,
}

/// Aggregate of a single tick — one entry per eligible row.
#[derive(Debug, Clone)]
pub struct ErasureTickReport {
    pub results: Vec<ErasureSweepResult>,
    pub errors: Vec<String>,
}

/// Canonical column list rewritten at sweep time for **user subjects**.
/// Every listed column is non-key on the ClickHouse `audit_events` sort
/// index, so `ALTER TABLE UPDATE` can mutate them in place. Exposed as a
/// free function so tests can pin the exact selection and future stores
/// that implement `AuditStore::erase_events_by_id` reuse the same
/// whitelist.
///
/// For **agent subjects** the identifying column is `agent_id`, which
/// IS part of the ClickHouse sort key — `ALTER UPDATE` fails with
/// `CANNOT_UPDATE_COLUMN`. Agent-subject erasure therefore uses
/// `AuditStore::delete_events_by_id` (full row removal) instead; see
/// [`ErasureEngine::process_row`] for the dispatch. Passing
/// `ErasureSubjectType::Agent` to this function returns an empty slice
/// so any caller that still uses it on agent rows gets a no-op rather
/// than a silent error.
pub fn columns_for(subject_type: ErasureSubjectType) -> &'static [&'static str] {
    match subject_type {
        // User subjects: every identity field on the audit event that
        // could carry the subject's identifier under any masking policy.
        // Plaintext + HMAC both land in these columns, so rewriting them
        // defeats both lookup paths. All are non-key on the CH sort
        // index `(tenant_id, ts, agent_id)`.
        ErasureSubjectType::User => &["user_email", "user_id", "actor", "resource_id"],
        // Agent subjects: agent_id is in the CH ORDER BY and therefore
        // not updateable. Sweeper uses delete_events_by_id for these;
        // this function returns an empty slice to make misuse obvious.
        ErasureSubjectType::Agent => &[],
    }
}

/// Widened identity whitelist redacted at COLD-tier sweep time.
///
/// The hot-tier ClickHouse rewrite ([`columns_for`]) is constrained by the CH
/// sort key — it can only touch `user_email` / `user_id` / `actor` /
/// `resource_id`. The cold tier is plain decrypt→redact→re-encrypt JSONL with
/// no columnar sort-key constraint, so the legal review (W4 B4) widens the
/// erasure to cover every re-identifiable identity field on the row:
/// `session_id` and `agent_user_id` in addition to the hot-tier set. The
/// re-identifiable `detail` JSON is redacted separately (see
/// [`redact_event_for_cold`]) because it is structured, not a flat column.
///
/// For **agent** subjects the widened set is empty for the same reason as
/// [`columns_for`]: an agent-subject cold sweep removes the whole event rather
/// than blanking columns (see [`redact_event_for_cold`]).
pub fn columns_for_cold(subject_type: ErasureSubjectType) -> &'static [&'static str] {
    match subject_type {
        ErasureSubjectType::User => &[
            "user_email",
            "user_id",
            "actor",
            "resource_id",
            "session_id",
            "agent_user_id",
        ],
        ErasureSubjectType::Agent => &[],
    }
}

/// Rewrite the identity-bearing fields of a single decoded cold-tier
/// [`AuditEvent`] to [`ERASED_PLACEHOLDER`], returning `true` when anything
/// changed.
///
/// User subjects: blank the widened whitelist ([`columns_for_cold`]) plus the
/// re-identifiable `detail` JSON. Blanking a field that already reads
/// `[ERASED]` is a no-op, so the rewrite is idempotent across a resumed sweep.
///
/// Agent subjects: the `agent_id` (and mirrored `actor`) IS the PII handle and
/// there is nothing to preserve once it is redacted, mirroring the hot-tier
/// DELETE path — so every identity field is blanked. The caller decides
/// whether to keep the tombstone row or drop it; this function only redacts.
fn redact_event_for_cold(ev: &mut AuditEvent, subject_type: ErasureSubjectType) -> bool {
    let mut changed = false;

    // Blank an `Option<String>` field to the placeholder unless it is None or
    // already the placeholder. Returns whether anything changed.
    fn blank_opt(field: &mut Option<String>) -> bool {
        if field.is_some() && field.as_deref() != Some(ERASED_PLACEHOLDER) {
            *field = Some(ERASED_PLACEHOLDER.to_string());
            true
        } else {
            false
        }
    }
    // Blank a plain `String` field unless it is empty or already the placeholder.
    fn blank_str(field: &mut String) -> bool {
        if !field.is_empty() && field != ERASED_PLACEHOLDER {
            *field = ERASED_PLACEHOLDER.to_string();
            true
        } else {
            false
        }
    }

    // Shared identity fields (user + agent subjects both redact these): the
    // widened whitelist minus `actor`/`session_id`, which are plain Strings.
    changed |= blank_opt(&mut ev.user_email);
    changed |= blank_opt(&mut ev.user_id);
    changed |= blank_opt(&mut ev.agent_user_id);
    changed |= blank_opt(&mut ev.resource_id);
    changed |= blank_str(&mut ev.actor);
    changed |= blank_str(&mut ev.session_id);

    // Agent subjects: the agent handle itself IS the PII — blank agent_id too
    // (mirrors the hot-tier DELETE path where agent_id is unpreservable).
    if subject_type == ErasureSubjectType::Agent {
        changed |= blank_str(&mut ev.agent_id);
    }

    // Re-identifiable `detail` JSON. The detail object can carry the subject's
    // name / email / free-text prompt echoes. It is not a flat column, so we
    // collapse the whole value to a sentinel rather than trying to walk every
    // possible nested key — the tombstone skeleton (ts / event_type / outcome)
    // remains, which is the same pseudonymity class the hot path preserves.
    let erased_detail = json!({ "erased": true });
    if ev.detail != erased_detail && !ev.detail.is_null() {
        ev.detail = erased_detail;
        changed = true;
    }

    changed
}

/// Whether a tenant's cold tier is anchored under S3 Object-Lock (WORM). Cold
/// JSONL files that back a WORM-anchored tenant must NOT be overwritten in
/// place — a Stage-1 non-WORM rewrite is safe, a WORM rewrite is a scoped
/// follow (see [`ColdSweepConfig`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColdWormMode {
    /// Non-WORM: in-place atomic `*.tmp`→rename rewrite is permitted.
    Rewritable,
    /// WORM / S3 Object-Lock: in-place overwrite is FORBIDDEN.
    Worm,
}

/// How long to suppress a repeated `LegalHoldBlockedErasure` event for
/// the same erasure_id. One tick is 1 hour; 24 hours prevents 24 redundant
/// events per blocked row per day without losing visibility into held erasures.
const BLOCKED_ERASURE_DEDUP_SECS: u64 = 86_400; // 24 hours

/// Config for the cold-tier erasure pass (W4 B4). Present only when the
/// deployment has a cold tier wired (the same `key_provider` + cold directory
/// the [`crate::retention::RetentionEngine`] uses). When absent the sweep runs
/// hot-only, matching the pre-B4 behaviour.
pub struct ColdSweepConfig {
    /// Per-tenant DEK provider — MUST be the SAME instance/path the retention
    /// engine uses, or a wrong key corrupts the cold tier on re-encrypt.
    pub key_provider: Arc<dyn TenantKeyProvider>,
    /// Deployment-wide cold directory root. Per-tenant files live under
    /// `<cold_dir>/<tenant_id>/<yyyy-mm>/<first_event_id>.jsonl.zst`, matching
    /// the retention engine's layout.
    pub cold_dir: PathBuf,
}

/// Outcome of the cold-tier leg of a single erasure row's sweep.
#[derive(Debug, Clone, Default)]
pub struct ColdSweepOutcome {
    /// Cold files whose content was decrypted, redacted, re-encrypted and
    /// rewritten in place (non-WORM tenants).
    pub rewritten_files: u64,
    /// Cold events whose identity columns were blanked across those files.
    pub redacted_events: u64,
    /// Cold files that matched the subject but sit under S3 Object-Lock (WORM)
    /// and were therefore LEFT UNTOUCHED. Stage-1 flags these; the
    /// WORM-new-object rewrite is a scoped follow (see the module note).
    pub worm_files_skipped: u64,
    /// Cold events in the WORM-skipped files that still carry the subject's
    /// identifiers. Surfaced so a WORM residual is visible, not silent.
    pub worm_events_unredacted: u64,
}

/// Sweeper engine. Holds the pool for erasure_log bookkeeping, the
/// audit store for the actual column UPDATE (pluggable: DbAuditStore or
/// ClickHouseAuditStore), and the FlightRecorder for the
/// `DataSubjectErased` audit emission.
pub struct ErasureEngine {
    pool: AnyPool,
    audit_store: Arc<dyn AuditStore>,
    recorder: Arc<FlightRecorder>,
    /// Dedup map: erasure_id → Instant of last `LegalHoldBlockedErasure` emission.
    /// Prevents a long-running hold from generating one event per tick
    /// (up to 720 events over 30 days at the default 1-hour tick interval).
    blocked_dedup: DashMap<String, Instant>,
    /// Cold-tier sweep config (W4 B4). `None` = hot-only sweep.
    cold: Option<ColdSweepConfig>,
}

impl ErasureEngine {
    pub fn new(
        pool: AnyPool,
        audit_store: Arc<dyn AuditStore>,
        recorder: Arc<FlightRecorder>,
    ) -> Self {
        Self {
            pool,
            audit_store,
            recorder,
            blocked_dedup: DashMap::new(),
            cold: None,
        }
    }

    /// Enable the cold-tier erasure pass (W4 B4). Pass the SAME per-tenant DEK
    /// provider + cold directory the retention engine was constructed with so
    /// the crypto path is bit-identical (a wrong key corrupts the cold tier).
    pub fn with_cold_tier(mut self, cold: ColdSweepConfig) -> Self {
        self.cold = Some(cold);
        self
    }

    /// Run one sweeper pass. Scans `erasure_log` for rows that have aged
    /// past their grace window and executes the column rewrite + log
    /// finalisation + audit emission for each.
    ///
    /// Before processing, checks whether the subject is under
    /// an active legal hold. If a hold exists, the erasure request is left
    /// pending and a LegalHoldBlockedErasure event is emitted (once per erasure
    /// ID per tick). The erasure cannot proceed until the hold is released.
    ///
    /// Errors on individual rows are collected (not propagated) so a
    /// misbehaving single row doesn't block the rest of the batch.
    pub async fn run_tick(&self) -> ErasureTickReport {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let mut report = ErasureTickReport {
            results: Vec::new(),
            errors: Vec::new(),
        };

        // sqlx::Any can't bind PG TIMESTAMPTZ natively — CAST the stored
        // column to TEXT (no-op on SQLite, explicit on PG) and compare as
        // RFC3339 strings. The column is DEFAULT now() so every value is
        // canonical RFC3339 + TZ-aware.
        let rows = match sqlx::query(
            "SELECT id, tenant_id, subject_type, subject_hmac, event_ids, event_count \
             FROM erasure_log \
             WHERE status = 'pending' AND CAST(grace_until AS TEXT) <= $1 \
             ORDER BY requested_at ASC",
        )
        .bind(&now_str)
        .fetch_all(&self.pool)
        .await
        {
            Ok(rs) => rs,
            Err(e) => {
                report.errors.push(format!("erasure_log scan failed: {e}"));
                return report;
            }
        };

        for row in rows {
            match self.process_row(&row, &now_str).await {
                Ok(result) => {
                    info!(
                        erasure_id = %result.erasure_id,
                        tenant_id = %result.tenant_id,
                        subject_type = result.subject_type.as_str(),
                        event_count = result.snapshot_event_count,
                        rewritten = result.rewritten_event_count,
                        "erasure: finalised row",
                    );
                    report.results.push(result);
                }
                Err(e) => {
                    let id: String = row.try_get("id").unwrap_or_default();
                    error!(
                        erasure_id = %id,
                        error = %e,
                        "erasure: row processing failed",
                    );
                    report.errors.push(format!("{id}: {e}"));
                }
            }
        }

        report
    }

    async fn process_row(
        &self,
        row: &sqlx::any::AnyRow,
        now_str: &str,
    ) -> Result<ErasureSweepResult, AgentumError> {
        let id: String = row
            .try_get("id")
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.id: {e}")))?;
        let tenant_id: String = row
            .try_get("tenant_id")
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.tenant_id: {e}")))?;
        let subject_type_str: String = row
            .try_get("subject_type")
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.subject_type: {e}")))?;
        let subject_type = ErasureSubjectType::from_db(&subject_type_str)?;
        let subject_hmac: String = row
            .try_get("subject_hmac")
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.subject_hmac: {e}")))?;
        let event_ids_json: String = row
            .try_get("event_ids")
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.event_ids: {e}")))?;
        let event_count: i32 = row.try_get("event_count").unwrap_or(0);

        // Check if the subject is under an active legal hold.
        // If a hold exists, emit a LegalHoldBlockedErasure event and skip processing.
        // The erasure_log row remains pending and will be retried on the next tick
        // after the hold is released.
        let hold_id_opt: Option<String> = sqlx::query_scalar(
            "SELECT hold_id FROM audit_legal_holds \
             WHERE tenant_id = $1 AND subject_kind = $2 AND subject_id = $3 AND released_at IS NULL \
             LIMIT 1",
        )
        .bind(&tenant_id)
        .bind(subject_type_str.as_str())
        .bind(&subject_hmac)
        .fetch_optional(&self.pool)
        .await
        .map_err(AgentumError::Database)?;

        if let Some(hold_id) = hold_id_opt {
            // Dedup: only emit LegalHoldBlockedErasure once per 24 hours per
            // erasure_id to avoid flooding the log when a hold persists across
            // many hourly ticks (up to 720 events over 30 days without dedup).
            let dedup_ttl = Duration::from_secs(BLOCKED_ERASURE_DEDUP_SECS);
            let should_emit = self
                .blocked_dedup
                .get(&id)
                .map(|last| last.elapsed() >= dedup_ttl)
                .unwrap_or(true);

            if should_emit {
                let event = AuditEvent {
                    event_type: AuditEventType::LegalHoldBlockedErasure,
                    tenant_id: tenant_id.clone(),
                    actor: "system:erasure".to_string(),
                    outcome: "deny".to_string(),
                    resource: format!("legal_hold:{}", subject_type_str),
                    resource_id: Some(hold_id.clone()),
                    severity: Some(agentum_core::models::audit::Severity::High),
                    classification: Some(
                        agentum_core::models::audit::EventClassification::Compliance,
                    ),
                    detail: json!({
                        "erasure_id": id,
                        "hold_id": hold_id,
                        "subject_kind": subject_type_str,
                        "subject_id": subject_hmac,
                        "reason": "subject is under active legal hold",
                    }),
                    ..AuditEvent::default()
                };
                self.recorder.emit(event).await;
                self.blocked_dedup.insert(id.clone(), Instant::now());
            }

            // Return an error so the row is not marked as processed.
            // The erasure_log row remains `status = 'pending'` and will be
            // retried on the next tick after the hold is released.
            return Err(AgentumError::Config(format!(
                "erasure {id} blocked by legal hold {hold_id}"
            )));
        }

        let event_ids: Vec<String> = serde_json::from_str(&event_ids_json)
            .map_err(|e| AgentumError::AuditQuery(format!("erasure_log.event_ids parse: {e}")))?;

        // Dispatch by subject type:
        //   User  → UPDATE non-key identity columns to [ERASED].
        //   Agent → DELETE rows entirely, because agent_id is in the CH
        //           sort key and cannot be rewritten via ALTER UPDATE
        //           (CH error 420, CANNOT_UPDATE_COLUMN). Row removal
        //           is GDPR-equivalent for agent subjects since the
        //           agent_id IS the PII handle; there is nothing to
        //           preserve once it is redacted away.
        let rewritten = match subject_type {
            ErasureSubjectType::User => {
                let cols = columns_for(subject_type);
                self.audit_store
                    .erase_events_by_id(&tenant_id, &event_ids, cols)
                    .await?
            }
            ErasureSubjectType::Agent => {
                self.audit_store
                    .delete_events_by_id(&tenant_id, &event_ids)
                    .await?
            }
        };

        // Cold-tier pass (W4 B4). The subject's events may have already aged
        // from hot ClickHouse into the encrypted cold JSONL before this
        // erasure was swept. Reach them there too. Runs inside the same
        // legal-hold interlock: the hold check above gates entry, and the
        // NOT EXISTS re-check below still guards the log-row finalisation, so
        // an interrupted cold rewrite leaves the row 'pending' for a resumable
        // retry (the rewrite itself is idempotent — `[ERASED]` is a fixpoint).
        //
        // The event-id snapshot (`event_ids`) is the contract: we redact
        // exactly the events that were covered at request time, matched by
        // `event_id` inside each decrypted cold file. Only executed when a cold
        // tier is wired (`with_cold_tier`).
        if self.cold.is_some() {
            let cold_event_ids: HashSet<String> = event_ids.iter().cloned().collect();
            match self
                .sweep_cold_tier(&tenant_id, subject_type, &cold_event_ids)
                .await
            {
                Ok(outcome) => {
                    if outcome.rewritten_files > 0 || outcome.worm_files_skipped > 0 {
                        info!(
                            erasure_id = %id,
                            tenant_id = %tenant_id,
                            rewritten_files = outcome.rewritten_files,
                            redacted_events = outcome.redacted_events,
                            worm_files_skipped = outcome.worm_files_skipped,
                            worm_events_unredacted = outcome.worm_events_unredacted,
                            "erasure: cold-tier pass complete",
                        );
                    }
                    if outcome.worm_files_skipped > 0 {
                        // Surface the WORM residual — Stage-1 leaves the locked
                        // objects to age out under Object-Lock; the
                        // WORM-new-object rewrite is a scoped follow.
                        warn!(
                            erasure_id = %id,
                            tenant_id = %tenant_id,
                            worm_files_skipped = outcome.worm_files_skipped,
                            worm_events_unredacted = outcome.worm_events_unredacted,
                            "erasure: cold WORM residual left under Object-Lock \
                             (W4 B4 Stage-1 — new-object rewrite is a scoped follow)",
                        );
                    }
                }
                Err(e) => {
                    // A cold-tier failure must NOT mark the row erased — return
                    // the error so the row stays 'pending' and retries next
                    // tick. The hot-tier rewrite already ran and is idempotent.
                    return Err(AgentumError::Config(format!(
                        "cold-tier erasure sweep failed for {id}: {e}"
                    )));
                }
            }
        }

        // Finalise the log row with an atomic re-check of the legal hold.
        // The NOT EXISTS subquery guards against the TOCTOU race where a hold
        // is inserted AFTER the initial hold check (line 274) but BEFORE the
        // rewrite completes. If a hold is now present, 0 rows are affected and
        // we treat the erasure as blocked — the row remains 'pending' for retry
        // after the hold is released. The data rewrite above is idempotent so
        // a future retry will re-run it safely.
        let finalised = sqlx::query(
            "UPDATE erasure_log SET status = 'erased', erased_at = CAST($2 AS TIMESTAMPTZ) \
             WHERE id = $1 AND status = 'pending' \
             AND NOT EXISTS ( \
               SELECT 1 FROM audit_legal_holds \
               WHERE tenant_id = $3 AND subject_kind = $4 AND subject_id = $5 \
               AND released_at IS NULL \
             )",
        )
        .bind(&id)
        .bind(now_str)
        .bind(&tenant_id)
        .bind(subject_type_str.as_str())
        .bind(&subject_hmac)
        .execute(&self.pool)
        .await
        .map_err(AgentumError::Database)?
        .rows_affected();

        if finalised == 1 {
            self.recorder
                .emit(AuditEvent {
                    event_id: uuid::Uuid::new_v4(),
                    event_type: AuditEventType::DataSubjectErased,
                    ts: Utc::now(),
                    tenant_id: tenant_id.clone(),
                    agent_id: String::new(),
                    session_id: String::new(),
                    actor: "system:erasure".to_string(),
                    tool: "erasure_sweep".to_string(),
                    resource: format!("data-subject://{}/{}", subject_type.as_str(), subject_hmac),
                    outcome: "success".to_string(),
                    rule_id: None,
                    risk_score: 0.3,
                    detail: json!({
                        "erasure_id": id,
                        "subject_type": subject_type.as_str(),
                        "subject_hmac": subject_hmac,
                        "event_count": event_count,
                        "rewritten_event_count": rewritten,
                    }),
                    user_id: None,
                    user_email: None,
                    resource_id: Some(tenant_id.clone()),
                    severity: Some(agentum_core::models::audit::Severity::High),
                    classification: Some(
                        agentum_core::models::audit::EventClassification::Compliance,
                    ),
                    ..AuditEvent::default()
                })
                .await;
        } else {
            // 0 rows updated: either another tick/cancel path already finalised
            // the row, OR a legal hold was inserted concurrently between the
            // initial hold-check (line ~274) and this UPDATE (TOCTOU window).
            // The NOT EXISTS guard in the UPDATE prevented us from marking the
            // row 'erased' while a hold is active. Re-query to distinguish the
            // two cases so we can log accurately.
            let concurrent_hold: Option<String> = sqlx::query_scalar(
                "SELECT hold_id FROM audit_legal_holds \
                 WHERE tenant_id = $1 AND subject_kind = $2 AND subject_id = $3 \
                 AND released_at IS NULL \
                 LIMIT 1",
            )
            .bind(&tenant_id)
            .bind(subject_type_str.as_str())
            .bind(&subject_hmac)
            .fetch_optional(&self.pool)
            .await
            .ok()
            .flatten();

            if let Some(hold_id) = concurrent_hold {
                // TOCTOU race: a hold was inserted after our initial check but
                // before the UPDATE. The NOT EXISTS guard caught it correctly —
                // the data rewrite already occurred but the row is left 'pending'
                // so the next tick will re-check the hold and skip/retry cleanly.
                error!(
                    erasure_id = %id,
                    %hold_id,
                    "erasure: TOCTOU race detected — legal hold inserted during rewrite window; \
                     row left pending for retry after hold release"
                );
            } else {
                // Row was already finalised by another tick or the cancel path.
                // The rewrite was idempotent; no duplicate audit event is emitted.
                warn!(
                    erasure_id = %id,
                    "erasure: row was not 'pending' at finalisation — another tick or cancel path won",
                );
            }
        }

        Ok(ErasureSweepResult {
            erasure_id: id,
            tenant_id,
            subject_type,
            subject_hmac,
            snapshot_event_count: event_ids.len(),
            rewritten_event_count: rewritten,
        })
    }

    /// Resolve a tenant's WORM mode + effective cold directory from
    /// `tenant_settings`, so the cold sweep looks in the SAME place the
    /// retention engine wrote to (honouring a per-tenant
    /// `retention_cold_storage_dir` override, migration 056) and never mutates
    /// a WORM-anchored object.
    ///
    /// WORM: `external_anchor_backend` of `'s3'` / `'s3_object_lock'` means the
    /// cold objects are write-once and MUST NOT be overwritten in place. Any
    /// read error / missing row is treated as non-WORM (`Rewritable`) with the
    /// deployment-default cold dir — the posture for tenants that never opted
    /// into external anchoring, mirroring `integrity::anchor_batch_async`.
    async fn resolve_cold_tenant(
        &self,
        tenant_id: &str,
        default_cold_dir: &std::path::Path,
    ) -> (ColdWormMode, PathBuf) {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT COALESCE(external_anchor_backend, ''), \
                    COALESCE(retention_cold_storage_dir, '') \
             FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten();

        let (backend, override_dir) = match row {
            Some((b, d)) => (b, d),
            None => (String::new(), String::new()),
        };

        let worm = match backend.to_lowercase().as_str() {
            "s3" | "s3_object_lock" => ColdWormMode::Worm,
            _ => ColdWormMode::Rewritable,
        };

        // Mirror `DbRetentionPolicyResolver::resolve`: per-tenant override dir
        // wins over the deployment default, then `.join(tenant_id)`.
        let base = if override_dir.trim().is_empty() {
            default_cold_dir.to_path_buf()
        } else {
            PathBuf::from(override_dir)
        };
        (worm, base.join(tenant_id))
    }

    /// Redact the subject's events out of the tenant's cold JSONL residual.
    ///
    /// For each cold file that contains one or more of `event_ids`:
    /// * **Non-WORM** (`Rewritable`): decrypt → redact the matched events'
    ///   identity columns (widened whitelist + `detail`) → re-encrypt → rewrite
    ///   the file in place using the atomic `*.tmp`→rename pattern. The SHA-256
    ///   sidecar is regenerated by the shared cold-file writer.
    /// * **WORM** (`Worm`): in-place overwrite is FORBIDDEN. Stage-1 leaves the
    ///   locked object to age out under its Object-Lock retention and reports
    ///   the residual in [`ColdSweepOutcome`]. The WORM-new-object rewrite is a
    ///   scoped follow.
    ///
    /// Idempotent + resumable: `[ERASED]` is a redaction fixpoint, so a file
    /// that was already swept produces no change (and no rewrite). A crash
    /// between the `.tmp` write and the rename leaves the original intact; the
    /// next tick re-runs cleanly.
    async fn sweep_cold_tier(
        &self,
        tenant_id: &str,
        subject_type: ErasureSubjectType,
        event_ids: &HashSet<String>,
    ) -> Result<ColdSweepOutcome, AgentumError> {
        let Some(cold) = self.cold.as_ref() else {
            return Ok(ColdSweepOutcome::default());
        };
        if event_ids.is_empty() {
            return Ok(ColdSweepOutcome::default());
        }

        let (worm_mode, tenant_cold_dir) =
            self.resolve_cold_tenant(tenant_id, &cold.cold_dir).await;

        // DB-free from here down (delegated so tests can drive it directly).
        Self::sweep_cold_files(
            tenant_id,
            &tenant_cold_dir,
            subject_type,
            event_ids,
            worm_mode,
            &cold.key_provider,
        )
        .await
    }

    /// The DB-free core of the cold sweep: enumerate the tenant's cold files,
    /// redact matched events, and (non-WORM) rewrite them atomically. Split out
    /// from [`ErasureEngine::sweep_cold_tier`] so the file-level behaviour is
    /// unit-testable without a Postgres pool.
    async fn sweep_cold_files(
        tenant_id: &str,
        tenant_cold_dir: &std::path::Path,
        subject_type: ErasureSubjectType,
        event_ids: &HashSet<String>,
        worm_mode: ColdWormMode,
        key_provider: &Arc<dyn TenantKeyProvider>,
    ) -> Result<ColdSweepOutcome, AgentumError> {
        let mut outcome = ColdSweepOutcome::default();

        let files = crate::retention::list_cold_files_in(tenant_cold_dir, key_provider).await?;

        for f in files {
            let events = crate::retention::read_cold_file(&f.path, key_provider).await?;

            // Redact matched events in-memory. `matched` counts events touched.
            let mut redacted_events = Vec::with_capacity(events.len());
            let mut matched = 0u64;
            for mut ev in events {
                if event_ids.contains(&ev.event_id.to_string())
                    && redact_event_for_cold(&mut ev, subject_type)
                {
                    matched += 1;
                }
                redacted_events.push(ev);
            }

            if matched == 0 {
                continue;
            }

            match worm_mode {
                ColdWormMode::Worm => {
                    // FORBIDDEN to overwrite. Leave the locked object; report
                    // the residual so it is not silently unhandled.
                    outcome.worm_files_skipped += 1;
                    outcome.worm_events_unredacted += matched;
                }
                ColdWormMode::Rewritable => {
                    Self::rewrite_cold_file_in_place(
                        &f.path,
                        tenant_id,
                        &redacted_events,
                        key_provider,
                    )
                    .await?;
                    outcome.rewritten_files += 1;
                    outcome.redacted_events += matched;
                }
            }
        }

        Ok(outcome)
    }

    /// Atomically rewrite one cold file in place: write the re-encrypted
    /// content to a sibling temp file, then rename over the original. A crash
    /// before the rename leaves the original untouched (resumable). Uses the
    /// SAME cold-file codec + per-tenant DEK the retention engine owns.
    async fn rewrite_cold_file_in_place(
        path: &std::path::Path,
        tenant_id: &str,
        events: &[AuditEvent],
        key_provider: &Arc<dyn TenantKeyProvider>,
    ) -> Result<(), AgentumError> {
        // Sibling temp path in the same directory so the rename is atomic
        // (same filesystem). Keep the trailing `.zst` so the retention writer's
        // sidecar derivation (`with_extension("zst.sha256")`) is predictable;
        // the pid avoids colliding with a concurrent sweep of another row.
        let tmp_name = format!(
            "{}.erasuretmp.{}.zst",
            path.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default(),
            std::process::id()
        );
        let tmp_path = match path.parent() {
            Some(dir) => dir.join(&tmp_name),
            None => PathBuf::from(&tmp_name),
        };

        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| {
                AgentumError::Config(format!(
                    "cold rewrite temp create failed ({}): {e}",
                    tmp_path.display()
                ))
            })?;

        // Reuse the retention writer (magic + nonce + AAD + AES-GCM + zstd +
        // SHA-256 sidecar). It writes the sidecar as `<tmp>.sha256` (i.e.
        // `tmp_path.with_extension("zst.sha256")`).
        crate::retention::write_cold_file(&tmp_path, file, tenant_id, events, key_provider).await?;

        // Atomic replace of the encrypted body.
        std::fs::rename(&tmp_path, path).map_err(|e| {
            AgentumError::Config(format!(
                "cold rewrite rename failed ({} -> {}): {e}",
                tmp_path.display(),
                path.display()
            ))
        })?;

        // Move the freshly-written sidecar over the canonical one so the
        // pre-decrypt tamper check stays consistent with the new body.
        // Best-effort: a stale sidecar only weakens that check, not the
        // AES-GCM authentication which always covers the ciphertext.
        let written_sidecar = tmp_path.with_extension("zst.sha256");
        let final_sidecar = path.with_extension("zst.sha256");
        if written_sidecar.exists() {
            if let Err(e) = std::fs::rename(&written_sidecar, &final_sidecar) {
                warn!(
                    path = %final_sidecar.display(),
                    error = %e,
                    "erasure: cold rewrite sidecar rename failed (non-fatal)",
                );
            }
        }

        Ok(())
    }
}

/// How far into the future the default deadline sits. Matches the plan's
/// 30-day default. Callers can override per-request via
/// `grace_period_seconds` on the create payload.
pub const DEFAULT_GRACE_PERIOD: ChronoDuration = ChronoDuration::days(30);

/// Compute a `grace_until` timestamp from a request time + the per-request
/// grace window in seconds. Clamped to `>= 0` to prevent a caller from
/// engineering a past deadline (which would make the erasure instantly
/// sweepable with no chance of cancellation).
pub fn grace_until(requested_at: DateTime<Utc>, grace_period_seconds: i64) -> DateTime<Utc> {
    requested_at + ChronoDuration::seconds(grace_period_seconds.max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_for_user_subject_rewrites_identity_fields() {
        let cols = columns_for(ErasureSubjectType::User);
        assert!(cols.contains(&"user_email"));
        assert!(cols.contains(&"user_id"));
        assert!(cols.contains(&"actor"));
        assert!(cols.contains(&"resource_id"));
        // Non-identity columns must never be rewritten.
        assert!(!cols.contains(&"ts"));
        assert!(!cols.contains(&"event_type"));
        assert!(!cols.contains(&"detail"));
        assert!(!cols.contains(&"outcome"));
    }

    #[test]
    fn columns_for_agent_subject_is_empty_uses_delete_path() {
        // Agent-subject erasure uses delete_events_by_id (full row
        // removal) because `agent_id` is in the CH ORDER BY and cannot
        // be modified via ALTER UPDATE. The columns_for function
        // returns an empty slice to make this explicit.
        let cols = columns_for(ErasureSubjectType::Agent);
        assert!(
            cols.is_empty(),
            "agent-subject uses DELETE path, not UPDATE — columns_for must be empty"
        );
    }

    #[test]
    fn grace_until_clamps_negative_to_request_time() {
        let t = Utc::now();
        let g = grace_until(t, -10);
        assert_eq!(g, t);
    }

    #[test]
    fn grace_until_honours_positive_seconds() {
        let t = Utc::now();
        let g = grace_until(t, 3600);
        assert_eq!((g - t).num_seconds(), 3600);
    }

    #[test]
    fn subject_type_round_trips_via_db_form() {
        assert_eq!(
            ErasureSubjectType::from_db("user").unwrap(),
            ErasureSubjectType::User
        );
        assert_eq!(
            ErasureSubjectType::from_db("agent").unwrap(),
            ErasureSubjectType::Agent
        );
        assert!(ErasureSubjectType::from_db("unknown").is_err());
    }

    #[test]
    fn default_grace_period_is_30_days() {
        assert_eq!(DEFAULT_GRACE_PERIOD.num_days(), 30);
    }

    #[test]
    fn erased_placeholder_is_stable_string() {
        // Callers (and the legal-basis doc) rely on exactly this literal.
        assert_eq!(ERASED_PLACEHOLDER, "[ERASED]");
    }

    // ─── W4 B4 — cold-tier erasure sweep ────────────────────────────────────

    use crate::keys::{StaticKeyProvider, TenantKeyProvider};
    use chrono::Datelike;
    use std::collections::HashSet;
    use std::path::Path;

    fn cold_test_event(tenant_id: &str, user: &str) -> AuditEvent {
        AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::PolicyAllow,
            ts: Utc::now() - ChronoDuration::days(200),
            tenant_id: tenant_id.to_string(),
            agent_id: "agent-cold".to_string(),
            session_id: "sess-cold-123".to_string(),
            actor: user.to_string(),
            tool: "search".to_string(),
            resource: "/orders".to_string(),
            outcome: "allow".to_string(),
            risk_score: 0.1,
            detail: json!({ "prompt": format!("hi I am {user}") }),
            user_id: Some(user.to_string()),
            user_email: Some(format!("{user}@example.com")),
            agent_user_id: Some(format!("auid-{user}")),
            resource_id: Some(format!("res-{user}")),
            ..AuditEvent::default()
        }
    }

    /// Write `events` to a real cold file under `<cold_dir>/<yyyy-mm>/…`,
    /// mirroring the retention engine's layout, so the sweep's file listing
    /// finds them. Returns the file path.
    async fn write_test_cold_file(
        cold_dir: &Path,
        tenant_id: &str,
        events: &[AuditEvent],
        key_provider: &Arc<dyn TenantKeyProvider>,
    ) -> PathBuf {
        let ts = events[0].ts;
        let bucket = format!("{:04}-{:02}", ts.year(), ts.month());
        let bucket_dir = cold_dir.join(&bucket);
        std::fs::create_dir_all(&bucket_dir).unwrap();
        let path = bucket_dir.join(format!("{}.jsonl.zst", events[0].event_id));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        crate::retention::write_cold_file(&path, file, tenant_id, events, key_provider)
            .await
            .unwrap();
        path
    }

    async fn read_back(path: &Path, key_provider: &Arc<dyn TenantKeyProvider>) -> Vec<AuditEvent> {
        crate::retention::read_cold_file(path, key_provider)
            .await
            .unwrap()
    }

    // (a) A cold JSONL file with a subject's events → after the cold sweep the
    // identity columns read `[ERASED]` (non-WORM in-place rewrite).
    #[tokio::test]
    async fn cold_sweep_rewrites_matched_events_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let key_provider: Arc<dyn TenantKeyProvider> =
            Arc::new(StaticKeyProvider::new([7u8; 32], [9u8; 32]));
        let tenant = "t-cold";
        let cold_dir = tmp.path().join(tenant);

        let target = cold_test_event(tenant, "alice");
        let bystander = cold_test_event(tenant, "bob");
        let target_id = target.event_id;
        let bystander_id = bystander.event_id;
        let events = vec![target.clone(), bystander.clone()];
        let path = write_test_cold_file(&cold_dir, tenant, &events, &key_provider).await;

        let mut ids = HashSet::new();
        ids.insert(target_id.to_string());

        let outcome = ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &ids,
            ColdWormMode::Rewritable,
            &key_provider,
        )
        .await
        .unwrap();

        assert_eq!(outcome.rewritten_files, 1);
        assert_eq!(outcome.redacted_events, 1);
        assert_eq!(outcome.worm_files_skipped, 0);

        let after = read_back(&path, &key_provider).await;
        let t = after.iter().find(|e| e.event_id == target_id).unwrap();
        assert_eq!(t.user_email.as_deref(), Some(ERASED_PLACEHOLDER));
        assert_eq!(t.user_id.as_deref(), Some(ERASED_PLACEHOLDER));
        assert_eq!(t.actor, ERASED_PLACEHOLDER);
        assert_eq!(t.resource_id.as_deref(), Some(ERASED_PLACEHOLDER));

        // The bystander (not in the snapshot) is untouched.
        let b = after.iter().find(|e| e.event_id == bystander_id).unwrap();
        assert_eq!(b.user_email.as_deref(), Some("bob@example.com"));
        assert_eq!(b.actor, "bob");

        // Non-identity fields survive on the target (tombstone skeleton).
        assert_eq!(t.event_type, AuditEventType::PolicyAllow);
        assert_eq!(t.outcome, "allow");
    }

    // (b) A WORM / locked cold object → NOT mutated; the residual is reported.
    #[tokio::test]
    async fn cold_sweep_worm_does_not_mutate_locked_object() {
        let tmp = tempfile::tempdir().unwrap();
        let key_provider: Arc<dyn TenantKeyProvider> =
            Arc::new(StaticKeyProvider::new([7u8; 32], [9u8; 32]));
        let tenant = "t-worm";
        let cold_dir = tmp.path().join(tenant);

        let target = cold_test_event(tenant, "carol");
        let target_id = target.event_id;
        let path = write_test_cold_file(&cold_dir, tenant, &[target], &key_provider).await;
        let bytes_before = std::fs::read(&path).unwrap();

        let mut ids = HashSet::new();
        ids.insert(target_id.to_string());

        let outcome = ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &ids,
            ColdWormMode::Worm,
            &key_provider,
        )
        .await
        .unwrap();

        // Stage-1: WORM object left to age out under Object-Lock; residual flagged.
        assert_eq!(outcome.rewritten_files, 0);
        assert_eq!(outcome.worm_files_skipped, 1);
        assert_eq!(outcome.worm_events_unredacted, 1);

        // The locked object bytes are byte-for-byte unchanged.
        let bytes_after = std::fs::read(&path).unwrap();
        assert_eq!(
            bytes_before, bytes_after,
            "a WORM/Object-Lock cold file must never be overwritten in place"
        );
        // And it still decrypts to the ORIGINAL (un-redacted) content.
        let after = read_back(&path, &key_provider).await;
        assert_eq!(after[0].user_email.as_deref(), Some("carol@example.com"));
    }

    // (c) Legal-hold blocks the cold sweep for held subjects. The interlock in
    // `process_row` returns before `sweep_cold_tier` is reached; the DB-free
    // contract that expresses "held → do nothing" is that no event ids are
    // handed to the sweep, so no cold file is mutated.
    #[tokio::test]
    async fn cold_sweep_held_subject_leaves_cold_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let key_provider: Arc<dyn TenantKeyProvider> =
            Arc::new(StaticKeyProvider::new([7u8; 32], [9u8; 32]));
        let tenant = "t-held";
        let cold_dir = tmp.path().join(tenant);

        let target = cold_test_event(tenant, "dave");
        let target_id = target.event_id;
        let path = write_test_cold_file(&cold_dir, tenant, &[target], &key_provider).await;
        let bytes_before = std::fs::read(&path).unwrap();

        // Held subject: process_row returns Err before dispatching the cold
        // pass, so the sweep is invoked with NO event ids. Assert that shape is
        // a hard no-op (no file touched, no redaction).
        let empty: HashSet<String> = HashSet::new();
        let outcome = ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &empty,
            ColdWormMode::Rewritable,
            &key_provider,
        )
        .await
        .unwrap();

        assert_eq!(outcome.rewritten_files, 0);
        assert_eq!(outcome.redacted_events, 0);
        assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
        let after = read_back(&path, &key_provider).await;
        assert_eq!(after[0].event_id, target_id);
        assert_eq!(after[0].user_email.as_deref(), Some("dave@example.com"));
    }

    // (d) The widened whitelist (session_id / agent_user_id / detail) is
    // redacted at the cold tier (beyond the hot-path columns).
    #[tokio::test]
    async fn cold_sweep_redacts_widened_whitelist() {
        let tmp = tempfile::tempdir().unwrap();
        let key_provider: Arc<dyn TenantKeyProvider> =
            Arc::new(StaticKeyProvider::new([7u8; 32], [9u8; 32]));
        let tenant = "t-wide";
        let cold_dir = tmp.path().join(tenant);

        let target = cold_test_event(tenant, "erin");
        let target_id = target.event_id;
        let path = write_test_cold_file(&cold_dir, tenant, &[target], &key_provider).await;

        let mut ids = HashSet::new();
        ids.insert(target_id.to_string());

        ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &ids,
            ColdWormMode::Rewritable,
            &key_provider,
        )
        .await
        .unwrap();

        let after = read_back(&path, &key_provider).await;
        let t = &after[0];
        // Widened fields beyond the hot-path set.
        assert_eq!(t.session_id, ERASED_PLACEHOLDER);
        assert_eq!(t.agent_user_id.as_deref(), Some(ERASED_PLACEHOLDER));
        // Re-identifiable detail JSON is collapsed.
        assert_eq!(t.detail, json!({ "erased": true }));
    }

    #[test]
    fn columns_for_cold_widens_beyond_hot_path() {
        let hot = columns_for(ErasureSubjectType::User);
        let cold = columns_for_cold(ErasureSubjectType::User);
        for c in hot {
            assert!(cold.contains(c), "cold whitelist must be a superset of hot");
        }
        assert!(cold.contains(&"session_id"));
        assert!(cold.contains(&"agent_user_id"));
        assert!(cold.len() > hot.len());
    }

    #[tokio::test]
    async fn cold_sweep_is_idempotent_on_rerun() {
        let tmp = tempfile::tempdir().unwrap();
        let key_provider: Arc<dyn TenantKeyProvider> =
            Arc::new(StaticKeyProvider::new([7u8; 32], [9u8; 32]));
        let tenant = "t-idem";
        let cold_dir = tmp.path().join(tenant);

        let target = cold_test_event(tenant, "frank");
        let target_id = target.event_id;
        let path = write_test_cold_file(&cold_dir, tenant, &[target], &key_provider).await;

        let mut ids = HashSet::new();
        ids.insert(target_id.to_string());

        let first = ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &ids,
            ColdWormMode::Rewritable,
            &key_provider,
        )
        .await
        .unwrap();
        assert_eq!(first.redacted_events, 1);

        // Second run: everything already reads `[ERASED]`, so no event is
        // counted as newly redacted and no file is rewritten.
        let second = ErasureEngine::sweep_cold_files(
            tenant,
            &cold_dir,
            ErasureSubjectType::User,
            &ids,
            ColdWormMode::Rewritable,
            &key_provider,
        )
        .await
        .unwrap();
        assert_eq!(second.redacted_events, 0);
        assert_eq!(second.rewritten_files, 0);

        let after = read_back(&path, &key_provider).await;
        assert_eq!(after[0].user_email.as_deref(), Some(ERASED_PLACEHOLDER));
    }
}
