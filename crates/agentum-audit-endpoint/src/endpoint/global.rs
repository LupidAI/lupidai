//! Process-wide audit sink registration.
//!
//! One audit pipeline per process. Producers across crates call [`global`]
//! to get a handle without threading one through constructor chains. `None`
//! means no pipeline installed (tests, clients that disabled audit); emit
//! call sites should be a silent no-op in that case.

use std::sync::OnceLock;

use super::sink::AuditSink;

static GLOBAL_SINK: OnceLock<AuditSink> = OnceLock::new();
static DEVICE_CONTEXT: OnceLock<DeviceContext> = OnceLock::new();

/// Tenant + device identity threaded into every event emitted via
/// [`try_emit`]. Set once at daemon startup, then immutable.
#[derive(Debug, Clone)]
pub struct DeviceContext {
    pub tenant_id: String,
    pub device_id: String,
}

pub fn install_device_context(ctx: DeviceContext) -> Result<(), DeviceContext> {
    DEVICE_CONTEXT.set(ctx)
}

pub fn device_context() -> Option<&'static DeviceContext> {
    DEVICE_CONTEXT.get()
}

/// Install the process-wide sink. Idempotent-ish: a second call returns the
/// existing sink wrapped in `Err`; callers who don't care should ignore it.
pub fn install_global(sink: AuditSink) -> Result<(), AuditSink> {
    GLOBAL_SINK.set(sink)
}

/// Get a handle to the installed sink, if any.
pub fn global() -> Option<&'static AuditSink> {
    GLOBAL_SINK.get()
}

/// Shortcut: build + emit an event only if a sink is installed. Returns
/// true if the event was accepted into the ring. Always returns false in
/// test environments where no pipeline is running — call sites are
/// allowed to rely on this being cheap and infallible.
pub fn try_emit(event: super::event::AuditEvent) -> bool {
    match global() {
        Some(sink) => sink.emit(event).is_ok(),
        None => false,
    }
}
