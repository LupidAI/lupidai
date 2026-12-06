//! Test-only serialisation for process environment mutations (N30).
//!
//! `std::env::set_var` / `remove_var` are process-global while cargo runs
//! tests on parallel threads, so two tests that touch the environment race
//! (`resolve_tenant_id_env_override` and `env_var_driven_loader_end_to_end`
//! failed intermittently on full runs). Every test that mutates the
//! environment holds [`lock`] for its whole body.

use std::sync::{Mutex, MutexGuard, PoisonError};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Hold for the duration of a test that mutates the process environment.
/// A panic in another env test must not cascade, so poisoning is ignored.
pub(crate) fn lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}
