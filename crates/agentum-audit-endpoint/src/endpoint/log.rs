//! Tracing helpers for endpoint audit lifecycle.
//!
//! The audit subsystem must itself be observable. Every install step, error,
//! and unexpected path logs through these helpers so operators can tail
//! journald and see exactly what the Shield daemon is doing.

use tracing::{error, info, warn};

/// Target name used for all endpoint audit logs. SOC teams can filter on this.
pub const TARGET: &str = "agentum::audit::endpoint";

pub fn log_startup(
    segment_dir: &str,
    central_url: Option<&str>,
    ring_capacity: usize,
    strict_mode: bool,
) {
    info!(
        target: TARGET,
        segment_dir,
        central_url = central_url.unwrap_or("<unset>"),
        ring_capacity,
        strict_mode,
        "audit pipeline starting"
    );
}

pub fn log_key_generated(fingerprint: &str) {
    warn!(
        target: TARGET,
        fingerprint,
        "audit signing key auto-generated on first boot — register with central"
    );
}

pub fn log_key_loaded(fingerprint: &str) {
    info!(target: TARGET, fingerprint, "audit signing key loaded");
}

pub fn log_emit_dropped(reason: &str, dropped_total: u64) {
    warn!(
        target: TARGET,
        reason,
        dropped_total,
        "audit event dropped — ring full or shutdown"
    );
}

pub fn log_shipper_degraded(consecutive_failures: u32, err: &str) {
    warn!(
        target: TARGET,
        consecutive_failures,
        error = err,
        "audit shipper degraded — circuit breaker tripping"
    );
}

pub fn log_shipper_recovered(queued_segments: usize) {
    info!(
        target: TARGET,
        queued_segments,
        "audit shipper recovered — draining queued segments"
    );
}

pub fn log_offline(unacked_bytes: u64) {
    warn!(
        target: TARGET,
        unacked_bytes,
        "audit subsystem offline — accumulating locally"
    );
}

/// Shipper hit a 422 prev_root rejection. The chain's pinned root on
/// central diverged from this segment's `prev_root`, so no further segments
/// from this chain can be accepted until central's chain state for the
/// (device_id, pubkey) tuple is reset. The shipper holds the head of its
/// queue and keeps retrying with backoff; an operator must intervene
/// (reset endpoint or central restart-with-fresh-store) to unstick.
///
/// Logged once on entry into the paused state, not per attempt, to avoid
/// log spam. `log_chain_resumed` fires when the next 2xx arrives.
pub fn log_chain_paused(segment_path: &std::path::Path, queued_bytes: u64) {
    error!(
        target: TARGET,
        segment = %segment_path.display(),
        queued_bytes,
        "audit shipper paused — chain prev_root mismatch with central; \
         segments held on disk; operator must reset chain state for this \
         device+pubkey before shipping resumes (R11)"
    );
}

pub fn log_chain_resumed(queued_segments: usize) {
    info!(
        target: TARGET,
        queued_segments,
        "audit shipper recovered from chain pause — central accepted next segment"
    );
}

/// The shipper was kicked out of a chain-paused sleep by an in-process
/// caller (operator-initiated reset or self-heal). The next ship attempt
/// fires immediately and the chain-paused attempt counter resets to zero.
pub fn log_chain_kick(queue_depth: usize) {
    info!(
        target: TARGET,
        queue_depth,
        "R14: shipper kicked, retry now"
    );
}

/// The shipper auto-quarantined a head segment after `attempts`
/// consecutive ChainBroken outcomes on the same `(seq, merkle_root)`. Data is
/// preserved — the segment files are moved to the quarantine directory, not
/// deleted, so an operator can later reconcile. The queue advances to the next
/// segment without sleeping.
pub fn log_chain_auto_healed(seq: u64, attempts: u32, queue_depth: usize) {
    warn!(
        target: TARGET,
        seq,
        attempts,
        queue_depth,
        "R15: chain auto-heal quarantined stuck segment"
    );
}

pub fn log_unexpected(context: &str, err: &dyn std::error::Error) {
    error!(
        target: TARGET,
        context,
        error = %err,
        "unexpected audit pipeline error"
    );
}
