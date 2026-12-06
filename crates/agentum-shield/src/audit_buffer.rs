//! Local audit event buffer for connectivity-resilient audit logging.
//!
//! The `lupid launch` wrapper buffers audit events in memory and flushes
//! them to the gateway's batch ingest endpoint on each successful heartbeat.
//! Events are retained during network outages and flushed when
//! connectivity resumes.
//!
//! ## Audit ingest contract (OPEN-20)
//!
//! This buffer ships unframed JSON to `POST {gateway}/api/v1/audit/batch`,
//! authenticated by the operator `X-Api-Key`. That route is **live** and
//! handled by `crates/agentum-api/src/routes/launcher.rs::batch_audit_ingest`
//! (mounted in `api_routes()` behind `api_key_middleware`); the handler's
//! `BatchEvent` shape mirrors [`LocalAuditEvent`] field-for-field and sources
//! `tenant_id` from the operator identity.
//!
//! This is the **launcher / operator-credential** ingest plane and is
//! deliberately distinct from the **device signed-segment** endpoint plane
//! used by the long-running shield daemon and shield-proxy, which ship
//! zstd+ed25519 framed segments to `POST /api/v1/logs` via
//! `agentum_audit_endpoint::endpoint::AuditPipeline`. The two planes have different
//! auth (operator key vs. device ed25519 chain), different payload framing
//! (JSON vs. signed binary segments), and different tamper-evidence
//! guarantees; they are NOT unified into a single route by design.
//!
//! The launcher path is not migrated to `AuditPipeline` because its events
//! (`device_enrolled`, `policy_decision`, child lifecycle, vault resolution)
//! carry a generic `{agent_id, session_id, tool, resource, outcome, detail}`
//! shape that the typed `endpoint::EventKind` variants (MITM/eBPF-shaped:
//! `RequestReceived`, `DecisionEmitted`, `TlsPassthrough*`, …) cannot
//! represent without lossy flattening, and the launcher runs on operator
//! credentials without a provisioned device signing key.

use std::collections::VecDeque;
use std::sync::Mutex;

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};

/// Maximum number of events to buffer locally before dropping oldest.
const DEFAULT_MAX_EVENTS: usize = 10_000;

/// A lightweight audit event for local buffering.
/// This is a subset of the full AuditEvent model — the server normalizes
/// it into the full format on ingest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAuditEvent {
    pub event_type: String,
    pub agent_id: String,
    pub session_id: String,
    pub tool: String,
    pub resource: String,
    pub outcome: String,
    pub detail: serde_json::Value,
    pub ts: String,
}

impl LocalAuditEvent {
    pub fn new(event_type: &str, agent_id: &str, session_id: &str, outcome: &str) -> Self {
        Self {
            event_type: event_type.to_string(),
            agent_id: agent_id.to_string(),
            session_id: session_id.to_string(),
            tool: String::new(),
            resource: String::new(),
            outcome: outcome.to_string(),
            detail: serde_json::json!({}),
            ts: Utc::now().to_rfc3339(),
        }
    }
}

/// In-memory audit event buffer with bounded capacity.
///
/// Uses `VecDeque` for O(1) front removal on overflow (ISS-017) and a
/// persistent `reqwest::Client` for connection pooling (ISS-016).
pub struct LocalAuditBuffer {
    events: Mutex<VecDeque<LocalAuditEvent>>,
    max_events: usize,
    client: reqwest::Client,
}

impl LocalAuditBuffer {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_EVENTS)
    }

    pub fn with_capacity(max_events: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(128)),
            max_events,
            client: reqwest::Client::new(),
        }
    }

    /// Append an audit event to the local buffer.
    /// If the buffer is at capacity, the oldest event is dropped (O(1)).
    /// Sprint B P3-11: bump `agentum_shield_audit_dropped_total` so
    /// dashboards can alert on overflow rate (was warn-log only).
    pub fn append(&self, event: LocalAuditEvent) {
        let mut events = self.events.lock().unwrap();
        if events.len() >= self.max_events {
            events.pop_front();
            tracing::warn!("local audit buffer full — dropping oldest event");
            metrics::counter!("agentum_shield_audit_dropped_total").increment(1);
        }
        events.push_back(event);
    }

    /// Return the number of buffered events.
    // reason: useful for ops/test introspection; not yet wired to a metric.
    #[allow(dead_code)]
    pub fn pending_count(&self) -> usize {
        self.events.lock().unwrap().len()
    }

    /// Flush all buffered events to the gateway's batch ingest endpoint.
    /// On success, clears the buffer. On failure, events are retained for retry.
    ///
    /// Returns the number of events successfully flushed.
    pub async fn flush_to_gateway(&self, gateway: &str, api_key: &str) -> Result<usize> {
        let events: Vec<LocalAuditEvent> = {
            let mut buf = self.events.lock().unwrap();
            if buf.is_empty() {
                return Ok(0);
            }
            buf.drain(..).collect()
        };

        let count = events.len();

        let resp = self
            .client
            .post(format!("{}/api/v1/audit/batch", gateway))
            .header("X-Api-Key", api_key)
            .json(&serde_json::json!({ "events": events }))
            .send()
            .await?;

        if resp.status().is_success() {
            tracing::debug!(count, "flushed local audit events to gateway");
            Ok(count)
        } else {
            // Put events back into the buffer for retry
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            {
                let mut buf = self.events.lock().unwrap();
                // Prepend the failed events back (they're older than any new arrivals)
                let new_events_count = buf.len();
                for event in events.into_iter().rev() {
                    buf.push_front(event);
                }
                // Truncate if over capacity (drop newest restored events that exceed)
                while buf.len() > self.max_events {
                    // Keep newest (back) events, drop oldest restored overflow
                    // Actually, we want to keep the buffer at max. Drop from back
                    // of the restored section (which is the oldest+count boundary).
                    // Simpler: just truncate from back since we prepended.
                    let _ = buf.pop_back();
                }
                let _ = new_events_count; // suppress unused warning
            }
            anyhow::bail!("audit flush failed ({}): {}", status, body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_count() {
        let buf = LocalAuditBuffer::new();
        assert_eq!(buf.pending_count(), 0);
        buf.append(LocalAuditEvent::new("test", "agent-1", "sess-1", "allow"));
        assert_eq!(buf.pending_count(), 1);
        buf.append(LocalAuditEvent::new("test", "agent-1", "sess-1", "deny"));
        assert_eq!(buf.pending_count(), 2);
    }

    #[test]
    fn overflow_drops_oldest() {
        let buf = LocalAuditBuffer::with_capacity(3);
        for i in 0..5 {
            buf.append(LocalAuditEvent::new(
                &format!("event-{i}"),
                "agent-1",
                "sess-1",
                "allow",
            ));
        }
        assert_eq!(buf.pending_count(), 3);
        // Oldest 2 events should have been dropped (O(1) via VecDeque::pop_front)
        let events = buf.events.lock().unwrap();
        assert_eq!(events[0].event_type, "event-2");
        assert_eq!(events[1].event_type, "event-3");
        assert_eq!(events[2].event_type, "event-4");
    }

    #[test]
    fn empty_flush_returns_zero() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let buf = LocalAuditBuffer::new();
        let result = rt.block_on(buf.flush_to_gateway("http://localhost:9999", "key"));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
    }
}
