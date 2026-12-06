//! Producer-facing MPSC sink.
//!
//! Hot path: [`AuditSink::emit`] is a single non-blocking `try_send` into a
//! bounded flume channel. Ring-full → increment a drop counter, return
//! [`EmitError::Full`]; the producer must not block on audit. This preserves
//! the <5µs per-request budget.
//!
//! Consumer side (flusher thread) lives in [`super::flusher`] (O.2). For O.1
//! the sink only exposes the channel receiver so the wiring is testable.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use flume::{Receiver, Sender, TrySendError};
use thiserror::Error;

use super::event::{AuditEvent, SharedEvent};
use super::log;

/// Default ring capacity. 65_536 × ~256B ≈ 16MB max resident.
pub const DEFAULT_RING_CAPACITY: usize = 65_536;

#[derive(Debug, Clone)]
pub struct AuditSinkConfig {
    pub ring_capacity: usize,
    pub strict_mode: bool,
    pub segment_dir: String,
    pub central_url: Option<String>,
}

impl Default for AuditSinkConfig {
    fn default() -> Self {
        Self {
            ring_capacity: DEFAULT_RING_CAPACITY,
            strict_mode: false,
            segment_dir: "/var/lib/agentum/audit/segments".to_string(),
            central_url: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum EmitError {
    #[error("audit ring full — event dropped")]
    Full,
    #[error("audit pipeline shut down")]
    Shutdown,
}

/// Cheaply-cloneable handle. Every producer holds one.
#[derive(Clone)]
pub struct AuditSink {
    tx: Sender<SharedEvent>,
    dropped: Arc<AtomicU64>,
    strict_mode: bool,
}

impl AuditSink {
    /// Build a sink and return the receiver for the flusher thread.
    ///
    /// In strict mode, the producer treats ring-full as a hard error so the
    /// caller can refuse the request (fail-closed audit). Default is
    /// fail-open: drop + counter + gap marker in the next flush.
    pub fn new(cfg: &AuditSinkConfig) -> (Self, Receiver<SharedEvent>) {
        log::log_startup(
            &cfg.segment_dir,
            cfg.central_url.as_deref(),
            cfg.ring_capacity,
            cfg.strict_mode,
        );
        let (tx, rx) = flume::bounded(cfg.ring_capacity);
        let sink = Self {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            strict_mode: cfg.strict_mode,
        };
        (sink, rx)
    }

    /// Non-blocking. ~80ns uncontended. Never awaits.
    pub fn emit(&self, event: AuditEvent) -> Result<(), EmitError> {
        let shared: SharedEvent = Arc::new(event);
        match self.tx.try_send(shared) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if total.is_power_of_two() {
                    log::log_emit_dropped("ring_full", total);
                }
                if self.strict_mode {
                    Err(EmitError::Full)
                } else {
                    Ok(())
                }
            }
            Err(TrySendError::Disconnected(_)) => {
                log::log_emit_dropped("shutdown", self.dropped.load(Ordering::Relaxed));
                Err(EmitError::Shutdown)
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::event::{Decision, EventKind};
    use super::*;

    fn decision_event() -> AuditEvent {
        AuditEvent::new(
            "tenant-x",
            "device-y",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec!["p1".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 123,
                detail: None,
            },
        )
    }

    #[test]
    fn emit_delivers_event() {
        let (sink, rx) = AuditSink::new(&AuditSinkConfig::default());
        sink.emit(decision_event()).unwrap();
        let got = rx.try_recv().unwrap();
        assert_eq!(got.tenant_id, "tenant-x");
    }

    #[test]
    fn ring_full_increments_drop_counter_in_default_mode() {
        let cfg = AuditSinkConfig {
            ring_capacity: 2,
            ..Default::default()
        };
        let (sink, _rx) = AuditSink::new(&cfg);
        sink.emit(decision_event()).unwrap();
        sink.emit(decision_event()).unwrap();
        // Third emit fills the ring; default mode must not error.
        sink.emit(decision_event()).unwrap();
        assert_eq!(sink.dropped_count(), 1);
    }

    #[test]
    fn strict_mode_returns_error_on_full() {
        let cfg = AuditSinkConfig {
            ring_capacity: 1,
            strict_mode: true,
            ..Default::default()
        };
        let (sink, _rx) = AuditSink::new(&cfg);
        sink.emit(decision_event()).unwrap();
        let err = sink.emit(decision_event()).unwrap_err();
        assert!(matches!(err, EmitError::Full));
    }
}
