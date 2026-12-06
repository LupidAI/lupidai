//! Single audit-emit facade.
//!
//! Wraps [`FlightRecorder`] with a pre-emit validation hook and re-exports
//! the canonical [`compute_target_tenant_id`] helper that was triplicated
//! across `routes/schema.rs`, `routes/scopes.rs`, and `routes/agents.rs`
//! (cross-tenant audit attribution).
//!
//! This ships the facade plus a migration of three high-traffic
//! API route files. The remaining emit-site files continue to call
//! `recorder.emit(...)` directly until they are migrated.
//!
//! `FlightRecorder::emit` returns `()` (drop-on-ring-buffer-full with a
//! warn log) — the facade matches that contract. Validation failures
//! emit `tracing::warn!` and the event proceeds; this mirrors the
//! warn-only posture of `FlightRecorder::normalize_tenant`.

use std::sync::Arc;

use agentum_core::models::audit::AuditEvent;

use crate::flight_recorder::FlightRecorder;

/// Thin wrapper around [`FlightRecorder`] that runs pre-emit validation.
///
/// Construct one per `AppState` and share via `Arc`. The wrapped recorder
/// is cloned cheaply because it is itself behind an `Arc` at every call
/// site today.
pub struct AuditEmitter {
    recorder: Arc<FlightRecorder>,
}

impl AuditEmitter {
    pub fn new(recorder: Arc<FlightRecorder>) -> Self {
        Self { recorder }
    }

    /// Validate and emit. Validation is warn-only.
    pub async fn emit(&self, event: AuditEvent) {
        crate::event_validation::validate(&event);
        self.recorder.emit(event).await;
    }

    /// Synchronous validate-and-emit. Mirrors
    /// [`FlightRecorder::emit_blocking`] for hot paths and sync callbacks
    /// that cannot `.await` (tool-call decision path, observe path,
    /// capability-toggle adapter, policy-reload callback closure).
    ///
    /// Like the async `emit`, validation is warn-only and `emit_blocking`
    /// does not block on storage — it pushes to the in-process queue and
    /// returns. The added `event_validation::validate` call is synchronous
    /// and O(field-count); latency impact is sub-microsecond.
    pub fn emit_blocking(&self, event: AuditEvent) {
        crate::event_validation::validate(&event);
        self.recorder.emit_blocking(event);
    }
}

/// First-class cross-tenant audit attribution. Returns
/// `Some(target)` only when the actor's home tenant differs from the
/// tenant whose data is being mutated (the SuperAdmin cross-tenant
/// path); otherwise `None` so the ClickHouse column stays empty and
/// the index locality on `(tenant_id, ts, agent_id, event_id)` is
/// preserved for the dominant same-tenant traffic pattern.
///
/// This is the single canonical home for the helper. Previously
/// the body was duplicated identically in three `routes/*.rs`
/// files (`schema.rs`, `scopes.rs`, `agents.rs`).
pub fn compute_target_tenant_id(actor_tenant_id: &str, target_tenant_id: &str) -> Option<String> {
    (actor_tenant_id != target_tenant_id).then(|| target_tenant_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_target_tenant_id_same_tenant_returns_none() {
        assert_eq!(compute_target_tenant_id("tenant-a", "tenant-a"), None);
    }

    #[test]
    fn compute_target_tenant_id_cross_tenant_returns_some() {
        assert_eq!(
            compute_target_tenant_id("tenant-a", "tenant-b"),
            Some("tenant-b".to_string())
        );
    }
}
