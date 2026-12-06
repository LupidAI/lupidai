//! Pre-emit audit-event invariants (warn-only).
//!
//! Pure inspection of an [`AuditEvent`] before the facade hands it to
//! [`crate::FlightRecorder::emit`]. Failures emit `tracing::warn!` with
//! the `audit.validation` target; the event proceeds regardless. This
//! matches the warn-and-continue posture of
//! `FlightRecorder::normalize_tenant` — a hard-fail mode is deferred.
//!
//! Adding asserts on tracing output requires the `tracing-test` dev
//! dependency, which is intentionally NOT introduced here. This ships a
//! smoke test only.

use agentum_core::models::audit::AuditEvent;

/// Warn on shape violations. Always returns; never drops events.
pub fn validate(event: &AuditEvent) {
    if event.event_id.is_nil() {
        tracing::warn!(
            target: "audit.validation",
            tool = %event.tool,
            tenant_id = %event.tenant_id,
            "audit event has nil event_id"
        );
    }
    if event.tenant_id.is_empty() {
        // Note: FlightRecorder::normalize_tenant already remaps empty
        // tenant_id to SYSTEM_TENANT with a warn. This second warn at
        // the facade boundary means the source emit site is in the log
        // context, not the flush-loop boundary — easier to triage.
        tracing::warn!(
            target: "audit.validation",
            tool = %event.tool,
            "audit event has empty tenant_id at emit site"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};
    use uuid::Uuid;

    #[test]
    fn validate_passes_well_formed_event() {
        let event = AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::StateTransition,
            tenant_id: "tenant-a".to_string(),
            tool: "test".to_string(),
            ..AuditEvent::default()
        };
        // Smoke test — validate returns unit and must not panic on a
        // well-formed event. Warn-line assertions are deferred (see
        // module-level comment on the `tracing-test` dev-dep).
        validate(&event);
    }
}
