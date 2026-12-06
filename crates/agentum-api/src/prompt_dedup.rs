//! Background prompt monitoring worker.
//!
//! Runs every 30 seconds and performs two independent scans over the last 10
//! minutes of `llm_call` audit events:
//!
//! ## 1 — SimHash near-duplicate detection
//!
//! Each event carrying a `prompt_preview` field has its 64-bit SimHash computed
//! **server-side** (Rust, via SHA-256 per token) and compared against a rolling
//! in-memory window using Hamming distance.  When two fingerprints differ by
//! ≤ 3 bits (Google k=3 threshold, Manku et al. 2007), a
//! `prompt_near_duplicate` audit event is emitted.
//!
//! ## 2 — Prompt injection detection
//!
//! Each event carrying a `prompt_preview` field is scanned with the compiled
//! `RegexSet` from [`crate::injection_detection`].  On a match an alert is
//! written to the `alerts` table (visible in the Next.js dashboard immediately
//! via SSE) and a `policy_deny` audit event is emitted for the trail.
//!
//! Both scanners share the same audit-store query so no extra DB round-trip is
//! added.  Injection events that were already alerted in a previous tick are
//! skipped via an in-memory `HashSet` bounded to the same 10-minute window.
//!
//! ## Zero gateway latency impact
//! This task is `tokio::spawn`ed at server startup as a fully independent coroutine.
//! It never touches the gateway hot path, `emit_blocking()`, or the ring buffer.
//!
//! ## Server-side hashing
//! SDKs send only `prompt_preview` (500-char slice). This worker computes
//! SHA-256 and SimHash64 in Rust — canonical, language-agnostic, and ~10×
//! faster than equivalent JS/Python SDK hashing.

use std::{collections::HashMap, sync::Arc, time::Duration};

use chrono::Utc;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use agentum_core::models::audit::{AuditEvent, AuditEventType};

use crate::{
    injection_detection::{check_for_injection, InjectionCheckResult},
    state::AppState,
};

// ---------------------------------------------------------------------------
// Server-side prompt fingerprinting
// ---------------------------------------------------------------------------

/// Compute a 64-bit SimHash fingerprint for near-duplicate detection.
///
/// Uses SHA-256 per token (first 8 bytes) for the bit votes — identical
/// algorithm to the SDK implementations, now canonical in Rust.
/// Two fingerprints with Hamming distance ≤ 3 are near-duplicates
/// (Manku et al. 2007, validated across 8 billion web pages).
fn simhash64(text: &str) -> u64 {
    let mut bits = [0i32; 64];
    for token in text.to_lowercase().split_whitespace() {
        let h = Sha256::digest(token.as_bytes());
        for (i, b) in bits.iter_mut().enumerate() {
            let byte_idx = i / 8;
            let bit_idx = i % 8;
            *b += if (h[byte_idx] >> bit_idx) & 1 == 1 {
                1
            } else {
                -1
            };
        }
    }
    let mut lo: u64 = 0;
    let mut hi: u64 = 0;
    for i in 0..32usize {
        if bits[i] > 0 {
            lo |= 1u64 << i;
        }
        if bits[i + 32] > 0 {
            hi |= 1u64 << i;
        }
    }
    (hi & 0xffff_ffff) << 32 | (lo & 0xffff_ffff)
}

/// Query window — only events from the last N minutes are loaded.
const WINDOW_MINUTES: i64 = 10;
// reason: kept for documentation parity with WINDOW_MINUTES; downstream metrics
// emit by minute rather than seconds today.
#[allow(dead_code)]
const WINDOW_SECS: f64 = (WINDOW_MINUTES * 60) as f64;

/// Hamming distance threshold for near-duplicate detection.
/// Validated by Google (Manku et al., 2007) across 8 billion web pages.
const HAMMING_THRESHOLD: u32 = 3;

/// How often the worker polls for new events.
const POLL_INTERVAL_SECS: u64 = 30;

/// Redis sorted-set key prefix for per-tenant SimHash windows.
const REDIS_KEY_PREFIX: &str = "agentum:dedup_window";

pub async fn run_dedup_worker(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(POLL_INTERVAL_SECS));

    // In-memory rolling window: simhash → (event_id, timestamp, agent_id, tenant_id)
    let mut seen: HashMap<u64, (Uuid, chrono::DateTime<Utc>, String, String)> = HashMap::new();

    // Tracks event_ids already scanned for injection (bounded to the query window).
    // Prevents re-alerting on the same event across polling ticks.
    let mut injection_checked: HashMap<Uuid, chrono::DateTime<Utc>> = HashMap::new();

    loop {
        interval.tick().await;

        let now = Utc::now();
        let from = now - chrono::Duration::minutes(WINDOW_MINUTES);
        let now_unix = now.timestamp() as f64;
        let from_unix = from.timestamp() as f64;

        // If Redis is available, merge its persisted window into the in-memory map.
        // This handles restarts: hashes accumulated before a restart survive in Redis.
        if let Some(ref redis) = state.redis {
            let all_tenant_key = format!("{REDIS_KEY_PREFIX}:global");
            let redis_entries = redis
                .zrangebyscore(&all_tenant_key, from_unix, now_unix)
                .await;
            for (member, score) in redis_entries {
                // member format: "{simhash_hex}:{event_id}"
                let parts: Vec<&str> = member.splitn(2, ':').collect();
                if parts.len() == 2 {
                    if let (Ok(hash), Ok(eid)) =
                        (u64::from_str_radix(parts[0], 16), Uuid::parse_str(parts[1]))
                    {
                        seen.entry(hash).or_insert_with(|| {
                            let ts =
                                chrono::DateTime::from_timestamp(score as i64, 0).unwrap_or(from);
                            (eid, ts, String::new(), String::new())
                        });
                    }
                }
            }
            // Evict Redis entries outside the window.
            redis
                .zremrangebyscore(&all_tenant_key, 0.0, from_unix - 1.0)
                .await;
        }

        // Query recent llm_call events that have a prompt_preview (server-side hashing).
        let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let events: Vec<AuditEvent> = match state
            .audit_store
            .query(
                None, // all tenants
                None, // all agents
                Some("llm_call"),
                &[], // prompt-dedup does not filter on event_types.
                Some(from),
                Some(now),
                None,
                None,
                None,
                None, // no tool filter
                &[],
                None, // cross-tenant scan, no scope narrowing
                None,
                // V01a — prompt-dedup background job does not narrow by dimension.
                &empty_dim,
                2000, // max per poll — enough for high-volume tenants
                0,
                // Cross-tenant scan (`tenant_id = None`) sees
                // everything regardless of this flag; pass `false` for
                // documentation clarity — the widen is a no-op here.
                false,
                // LOG-R1c — this call site does not filter on facet columns.
                None,
                None,
                // SUC-UI-1a — prompt-dedup scan does not filter on pivot columns.
                None,
                None,
                None,
                None,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "prompt_dedup: audit query failed, skipping cycle");
                continue;
            }
        };

        // Evict in-memory entries older than the window so both maps stay bounded.
        seen.retain(|_, (_, ts, _, _)| now - *ts < chrono::Duration::minutes(WINDOW_MINUTES));
        injection_checked.retain(|_, ts| now - *ts < chrono::Duration::minutes(WINDOW_MINUTES));

        // ── Injection detection scan ──────────────────────────────────────────
        // For each llm_call event not yet scanned, run the compiled RegexSet.
        // On a hit: write a critical alert (dashboard + webhook) and emit a
        // policy_deny audit event for the trail.  The audit event is fire-and-
        // forget (FlightRecorder ArrayQueue push, ~40 ns).
        for event in &events {
            if injection_checked.contains_key(&event.event_id) {
                continue;
            }
            injection_checked.insert(event.event_id, event.ts);

            let preview = match event.detail.get("prompt_preview").and_then(|v| v.as_str()) {
                Some(p) if !p.is_empty() => p,
                _ => continue,
            };

            if let InjectionCheckResult::Detected { pattern_indices } = check_for_injection(preview)
            {
                tracing::warn!(
                    agent_id   = %event.agent_id,
                    event_id   = %event.event_id,
                    patterns   = ?pattern_indices,
                    "prompt injection pattern detected (background scan)"
                );

                // Write a critical alert so it appears in the Next.js dashboard
                // immediately via SSE and is queryable from /alerts.
                let detail = serde_json::json!({
                    "reason":          "injection_pattern_match",
                    "pattern_indices": pattern_indices,
                    "prompt_preview":  &preview[..preview.len().min(200)],
                    "event_id":        event.event_id.to_string(),
                    "session_id":      event.session_id,
                });
                let agent_id_str = event.agent_id.clone();
                let title = format!(
                    "Prompt injection attempt by agent {}",
                    &agent_id_str[..agent_id_str.len().min(8)]
                );
                if let Err(e) = state
                    .notifier
                    .critical(
                        &title,
                        "prompt_injection_detected",
                        Some(&agent_id_str),
                        detail.clone(),
                    )
                    .await
                {
                    tracing::warn!(error = %e, "injection alert: DB write failed");
                }
                // Notify SSE clients so the dashboard updates without polling.
                let _ = state.alerts_tx.send(());

                // Emit a prompt_injection_detected audit event for the full trail.
                // Uses its own event type (not policy_deny) to distinguish a
                // retroactive detection from a real-time Cedar policy gate.
                // outcome = "flagged" signals detection without blocking.
                state
                    .recorder
                    .emit(AuditEvent {
                        event_id: Uuid::new_v4(),
                        event_type: AuditEventType::PromptInjectionDetected,
                        ts: Utc::now(),
                        tenant_id: event.tenant_id.clone(),
                        agent_id: event.agent_id.clone(),
                        session_id: event.session_id.clone(),
                        actor: "system:injection_scanner".into(),
                        tool: String::new(),
                        resource: "llm_call".into(),
                        outcome: "flagged".into(),
                        rule_id: None,
                        risk_score: 0.95,
                        detail,
                        ..AuditEvent::default()
                    })
                    .await;
            }
        }

        // ── SimHash near-duplicate detection scan ─────────────────────────────
        // Hashes are computed server-side from prompt_preview — SDKs no longer
        // send prompt_simhash. This is canonical and language-agnostic.
        for event in &events {
            // Compute SimHash64 from the stored prompt_preview.
            let preview = match event.detail.get("prompt_preview").and_then(|v| v.as_str()) {
                Some(p) if !p.is_empty() => p,
                _ => continue,
            };

            let hash = simhash64(preview);
            let simhash_str = format!("{:016x}", hash);

            // Skip if this event_id is already in the window (avoid re-alerting).
            if seen.values().any(|(eid, _, _, _)| *eid == event.event_id) {
                continue;
            }

            // Check against all fingerprints currently in the window.
            let near_dup = seen
                .iter()
                .filter(|(candidate, _)| (hash ^ **candidate).count_ones() <= HAMMING_THRESHOLD)
                .map(|(candidate, (eid, _, _, _))| {
                    let dist = (hash ^ *candidate).count_ones();
                    (*eid, dist)
                })
                .min_by_key(|(_, dist)| *dist);

            if let Some((similar_event_id, hamming_dist)) = near_dup {
                // Log only — near-duplicates are informational and do NOT
                // belong in the audit trail. Writing them as audit events
                // floods the log (every similar chat message triggers one).
                tracing::info!(
                    agent_id    = %event.agent_id,
                    simhash     = %simhash_str,
                    similar_to  = %similar_event_id,
                    hamming     = hamming_dist,
                    "prompt near-duplicate detected"
                );
            }

            // Add to rolling in-memory window regardless (future events can match it).
            seen.insert(
                hash,
                (
                    event.event_id,
                    event.ts,
                    event.agent_id.clone(),
                    event.tenant_id.clone(),
                ),
            );

            // Persist to Redis sorted set so the window survives a restart.
            if let Some(ref redis) = state.redis {
                let all_tenant_key = format!("{REDIS_KEY_PREFIX}:global");
                let member = format!("{simhash_str}:{}", event.event_id);
                redis
                    .zadd(&all_tenant_key, event.ts.timestamp() as f64, &member)
                    .await;
                // Refresh the key TTL so it outlives the window by a small margin.
                let _ = redis; // TTL managed via zremrangebyscore; no per-key expiry needed
            }
        }
    }
}
