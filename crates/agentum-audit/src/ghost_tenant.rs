//! Ghost-tenant detection for the audit key-provisioning path (WD1 Defect 2).
//!
//! `tenant_audit_keys` and `audit_integrity_keys` both FK-reference
//! `public.tenants(tenant_id)`. The audit pipeline, however, also sees
//! historical / replayed tenant_ids (e.g. ClickHouse replay paths) that no
//! longer have — or never had — a `tenants` row. Provisioning a key for such
//! a "ghost" tenant trips a foreign-key violation on *every* flush cycle,
//! which previously spammed the log and fabricated integrity-chain gaps.
//!
//! These helpers let the provisioning + integrity paths recognise the
//! tenant-missing FK case and degrade gracefully: warn at most once per
//! tenant_id and skip (returning [`agentum_core::AgentumError::NotFound`]),
//! rather than emitting a loud `Gateway` error and bumping the
//! integrity-write-failure counter per cycle.

use std::collections::HashSet;
use std::sync::Mutex;

use once_cell::sync::Lazy;

/// True when `err` is a foreign-key violation against a `*_tenant_id_fkey`
/// constraint (i.e. the referenced `tenants` row does not exist).
///
/// `sqlx::Any` does not reliably expose SQLSTATE across backends, so we match
/// on the error *message*. The match is intentionally broad — any FK error
/// naming a tenant constraint counts — and anything that does not match keeps
/// the original loud error path.
pub fn is_missing_tenant_fk(err: &sqlx::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("tenant_id_fkey")
        || (msg.contains("foreign key")
            && msg.contains("tenant")
            && (msg.contains("tenants") || msg.contains("tenant_id")))
}

/// Process-wide dedup set so a ghost tenant warns at most once per `tenant_id`
/// for the lifetime of the process.
static SEEN_GHOST_TENANTS: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));

/// Warn once per process per `tenant_id` that a ghost tenant is being skipped.
/// Subsequent calls for the same `tenant_id` are silent.
pub fn warn_ghost_tenant_once(tenant_id: &str) {
    let first_seen = {
        // Recover from a poisoned lock: a panic in another thread must not
        // wedge audit-key provisioning. We only mutate a HashSet here.
        let mut guard = match SEEN_GHOST_TENANTS.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(tenant_id.to_string())
    };
    if first_seen {
        tracing::warn!(
            tenant_id = %tenant_id,
            "audit key provisioning skipped: tenant has no public.tenants row \
             (ghost / unprovisioned tenant); falling back to bootstrap salt and \
             skipping integrity for this tenant"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tenant_audit_keys_fkey() {
        let err = sqlx::Error::Protocol(
            "error returned from database: insert or update on table \
             \"tenant_audit_keys\" violates foreign key constraint \
             \"tenant_audit_keys_tenant_id_fkey\""
                .to_string(),
        );
        assert!(is_missing_tenant_fk(&err));
    }

    #[test]
    fn detects_audit_integrity_keys_fkey() {
        let err = sqlx::Error::Protocol(
            "violates foreign key constraint \"audit_integrity_keys_tenant_id_fkey\"".to_string(),
        );
        assert!(is_missing_tenant_fk(&err));
    }

    #[test]
    fn ignores_unrelated_errors() {
        let err = sqlx::Error::Protocol("connection reset by peer".to_string());
        assert!(!is_missing_tenant_fk(&err));
    }

    #[test]
    fn warn_once_is_idempotent_per_tenant() {
        // Use a unique tenant id so re-runs of the suite stay independent of
        // the process-wide set.
        let t = format!("ghost-{}", uuid::Uuid::new_v4());
        warn_ghost_tenant_once(&t);
        warn_ghost_tenant_once(&t);
        // No assertion on log output; this asserts the path doesn't panic and
        // the lock round-trips. The first-seen bookkeeping is exercised by the
        // insert() return value inside the function.
    }
}
