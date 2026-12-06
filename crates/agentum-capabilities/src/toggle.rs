//! Customer-facing toggle write path (S3-11).
//!
//! Composes the four prior pieces of the capability primitive:
//!
//! - **Registry** ([`crate::registry::list_live`]) — pulls the live revision's
//!   capability catalog.
//! - **Effective set** ([`crate::effective::compute_effective_set`]) — pure
//!   resolver that turns `(catalog, overrides)` into the set of effective-ON
//!   capability ids.
//! - **Side effects** ([`crate::effective::compute_side_effects`]) — classifies
//!   why each ON→OFF transition happened (parent gating vs `requires_caps`).
//! - **Cache** ([`crate::cache::EffectiveSetCache`]) — write-through L3 → L2 →
//!   L1 of the materialized set.
//!
//! Plus an `AuditEmit` channel that the caller supplies so the toggle event
//! reaches the ClickHouse audit pipeline without this crate having to depend
//! on `agentum-audit`.
//!
//! ## Public entry points
//!
//! | function | what it does |
//! |----------|--------------|
//! | [`toggle_capability`] | UPSERT an explicit override row, recompute, write the cache, emit audit |
//! | [`reset_override`]    | DELETE the explicit override row, recompute, write the cache, emit audit |
//!
//! ## Write sequence (master design §Toggle write semantics)
//!
//! 1. Resolve the live revision capability catalog via
//!    [`crate::registry::list_live`].
//! 2. Validate the request against that catalog (existence, `customer_visible`,
//!    `requires_caps` deps for enables, `irreversible_when_disabled` for
//!    redundant disables).
//! 3. Load the pre-toggle override map for the scope.
//! 4. Begin a Postgres transaction.
//! 5. UPSERT (or DELETE for reset) the `customer_capability_state` row.
//! 6. INSERT a `capability_toggle_history` row carrying both transition states.
//! 7. Commit the transaction.
//! 8. Write the new materialized set via [`EffectiveSetCache::put`] (outside
//!    the tx — cache has its own UPSERT and L3 is authoritative on its own).
//! 9. Fire-and-forget audit emit via the supplied [`AuditEmit`] channel. Not in
//!    the tx (per S3-00 § Risk — synchronous audit emit during a held lock
//!    risks deadlock against the audit pipeline).
//!
//! Bulk toggle atomicity is **out of scope** for this ticket — the consumer
//! (S3-13 HTTP handler) decides per-tx-or-per-call. The `Bulk` `via` variant
//! exists so a future bulk path can stamp its origin correctly without S3-13
//! having to invent a string.

use crate::cache::{CachedEffectiveSet, EffectiveSetCache, ScopeKey};
use crate::effective::{compute_effective_set, compute_side_effects, SideEffects};
use crate::error::{CapabilityError, Result};
use crate::registry::{self, Capability};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use uuid::Uuid;

// ─── Public types ───────────────────────────────────────────────────────────

/// The operator (or service) attributed to a toggle write. `id` and `role` are
/// passed through from the host BFF's `X-On-Behalf-Of-Actor` / `-Role`
/// headers; Lupid does not validate role authority (per
/// `.claude/rules/capabilities.md` § Invariants #8). The values land in both
/// `customer_capability_state.set_by_actor_{id,role}` and the
/// `capability_toggle_history.actor_{id,role}` audit columns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Actor {
    pub id: String,
    pub role: String,
}

/// How the toggle write entered the system. Values are 1:1 with the CHECK
/// constraint on `customer_capability_state.set_via` and
/// `capability_toggle_history.via` in `migrations/165_customer_capability_state.sql`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ToggleVia {
    Embed,
    Console,
    Api,
    Bulk,
}

impl ToggleVia {
    /// Stable string projection that matches the CHECK constraint vocabulary
    /// in migration 165. Used to bind into the `set_via` / `via` columns.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Embed => "embed",
            Self::Console => "console",
            Self::Api => "api",
            Self::Bulk => "bulk",
        }
    }
}

/// Outcome of a successful toggle write. Returned to the HTTP layer (S3-13)
/// so the PUT response body can render the new effective set and the
/// `descendants_now_effective_off` / `dependents_now_effective_off` cascade
/// previews the UI uses for confirmation dialogs.
///
/// `from_state` / `to_state` use the CHECK-constrained vocabulary from
/// `capability_toggle_history.from_state` / `to_state`:
/// `'default_enabled' | 'default_disabled' | 'explicit_enabled' | 'explicit_disabled'`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleOutcome {
    pub new_effective_set: BTreeSet<String>,
    pub side_effects: SideEffects,
    pub from_state: String,
    pub to_state: String,
}

/// Type-erased audit channel. Caller (the HTTP / handler layer) supplies an
/// implementation that funnels the event into the ClickHouse audit pipeline.
///
/// Kept as a trait local to this crate so `agentum-capabilities` does not
/// depend on `agentum-audit`. Implementations are expected to be
/// fire-and-forget (per S3-00 § Risk): a slow or failing audit pipeline must
/// not stall the toggle write path.
pub trait AuditEmit: Send + Sync {
    fn emit_capability_toggled(&self, event: CapabilityToggledEvent);
}

/// The single audit-event payload this crate emits. Mirrors the columns the
/// ClickHouse `audit_events` `CapabilityToggled` variant will carry; the
/// `AuditEmit` implementation maps these fields onto its own schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToggledEvent {
    pub tenant_id: Uuid,
    pub agent_name: String,
    pub scope_dimension: String,
    pub scope_value: String,
    pub capability_id: String,
    pub from_state: String,
    pub to_state: String,
    pub actor_id: String,
    pub actor_role: String,
    pub via: String,
    pub reason: Option<String>,
}

// ─── State-vocabulary constants ─────────────────────────────────────────────
//
// Stringly-typed because the CHECK constraint in migration 165 is the source
// of truth. Centralised here so the bind sites can't drift apart.

const STATE_DEFAULT_ENABLED: &str = "default_enabled";
const STATE_DEFAULT_DISABLED: &str = "default_disabled";
const STATE_EXPLICIT_ENABLED: &str = "explicit_enabled";
const STATE_EXPLICIT_DISABLED: &str = "explicit_disabled";

// ─── toggle_capability ──────────────────────────────────────────────────────

/// Single-capability toggle write — the canonical S3-11 entry point.
///
/// Per the master design §Toggle write semantics:
///
/// 1. Resolves `key.tenant_id` × `project_id`'s live revision capability
///    catalog via [`registry::list_live`].
/// 2. Validates the request:
///    - Capability exists in the live revision (else
///      [`CapabilityError::NotFound`]).
///    - `customer_visible == true` (else
///      [`CapabilityError::NotCustomerVisible`]). System / hidden capabilities
///      are managed by ops only — never via this path.
///    - For `enabled = true`: every dep listed in
///      [`Capability::requires_caps`] is **already effective-ON** in the
///      pre-toggle effective set. (Bulk enable that lifts dep + dependent
///      together belongs in S3-13's bulk path.)
///    - For `enabled = false`: if the capability is already effective-OFF
///      *and* `irreversible_when_disabled`, reject — re-disabling an
///      irreversible cap is a foot-gun the UI must confirm explicitly.
/// 3. Loads the pre-toggle override map via [`load_overrides`].
/// 4. Begins a Postgres transaction.
/// 5. UPSERT the `customer_capability_state` row using the CHECK-constrained
///    `set_via` vocabulary.
/// 6. INSERT a `capability_toggle_history` row carrying `from_state` /
///    `to_state` per the CHECK constraint vocabulary in migration 165.
/// 7. Commits the transaction.
/// 8. Recomputes the new effective set + side effects via S3-09 and writes
///    the materialized snapshot through the S3-10 cache. The cache `put`
///    runs **outside** the tx — `EffectiveSetCache::put` performs its own L3
///    UPSERT and L3 is authoritative on its own.
/// 9. Fires the `CapabilityToggled` audit event via the supplied
///    [`AuditEmit`] channel (fire-and-forget — never in the tx, per S3-00
///    § Risk).
///
/// Returns a [`ToggleOutcome`] so the HTTP layer (S3-13) can render the new
/// effective set and the cascading-disable preview to the operator.
#[allow(clippy::too_many_arguments)]
pub async fn toggle_capability(
    pool: &PgPool,
    cache: &EffectiveSetCache,
    audit: Arc<dyn AuditEmit>,
    project_id: Uuid,
    key: &ScopeKey,
    capability_id: &str,
    enabled: bool,
    actor: &Actor,
    via: ToggleVia,
    reason: Option<&str>,
) -> Result<ToggleOutcome> {
    // Single-entry path owns its own transaction. Validation + DB writes are
    // delegated to [`toggle_capability_in_tx`] so the bulk path (S3-13 /
    // OPEN-04) and the single-entry path share one implementation and one set
    // of invariant checks.
    let mut tx = pool.begin().await.map_err(CapabilityError::Database)?;

    let prepared = toggle_capability_in_tx(
        &mut tx,
        pool,
        project_id,
        key,
        capability_id,
        enabled,
        actor,
        via,
        reason,
    )
    .await?;

    tx.commit().await.map_err(CapabilityError::Database)?;

    // Cache write-through + audit emit run AFTER commit (per S3-00 risk note —
    // never inside the held tx). The bulk caller performs these steps itself
    // after committing the batch, which is why `toggle_capability_in_tx` does
    // not do them.
    prepared.write_cache(cache).await?;
    prepared.emit_audit(&audit);

    Ok(prepared.outcome)
}

/// Result of applying a single toggle's DB writes inside a caller-supplied
/// transaction. Holds the [`ToggleOutcome`] plus the data the caller needs to
/// perform the post-commit cache write-through and audit emit.
///
/// Constructed only by [`toggle_capability_in_tx`]; the cache + audit side
/// effects are deferred to [`PreparedToggle::write_cache`] /
/// [`PreparedToggle::emit_audit`] so the caller controls the ordering relative
/// to `tx.commit()`.
#[derive(Debug)]
pub struct PreparedToggle {
    /// The toggle outcome returned to the HTTP layer.
    pub outcome: ToggleOutcome,
    scope_key: ScopeKey,
    capability_id: String,
    new_effective: BTreeSet<String>,
    revision_id: Uuid,
    actor: Actor,
    via: ToggleVia,
    reason: Option<String>,
}

impl PreparedToggle {
    /// Write-through the post-toggle effective set to the S3-10 cache. MUST be
    /// called after the enclosing transaction commits.
    pub async fn write_cache(&self, cache: &EffectiveSetCache) -> Result<()> {
        let cached = CachedEffectiveSet::from_set(self.new_effective.clone(), self.revision_id);
        cache.put(&self.scope_key, &cached).await
    }

    /// Fire-and-forget the `CapabilityToggled` audit event. MUST be called
    /// after the enclosing transaction commits.
    pub fn emit_audit(&self, audit: &Arc<dyn AuditEmit>) {
        audit.emit_capability_toggled(CapabilityToggledEvent {
            tenant_id: self.scope_key.tenant_id,
            agent_name: self.scope_key.agent_name.clone(),
            scope_dimension: self.scope_key.scope_dimension.clone(),
            scope_value: self.scope_key.scope_value.clone(),
            capability_id: self.capability_id.clone(),
            from_state: self.outcome.from_state.clone(),
            to_state: self.outcome.to_state.clone(),
            actor_id: self.actor.id.clone(),
            actor_role: self.actor.role.clone(),
            via: self.via.as_str().to_string(),
            reason: self.reason.clone(),
        });
    }
}

/// Like [`toggle_capability`] but operates inside an *existing* transaction
/// supplied by the caller. Used by the bulk path (S3-13 / OPEN-04) so the
/// entire batch is wrapped in a single `BEGIN`/`COMMIT` — invariant 10
/// (bulk operations are atomic, all-or-nothing).
///
/// Validation (catalog lookup, `customer_visible`, `requires_caps`,
/// `irreversible_when_disabled`, parent-OFF) is identical to
/// [`toggle_capability`]. DB writes go through `tx`. Cache + audit emit are
/// **not** performed here — the returned [`PreparedToggle`] exposes
/// [`PreparedToggle::write_cache`] / [`PreparedToggle::emit_audit`] which the
/// caller invokes once after `tx.commit()` (per `capabilities.md` invariant 10
/// + S3-00 risk note: synchronous audit during a held lock risks deadlock).
///
/// The pre-toggle override snapshot is read via `pool` (not `tx`) before any
/// within-tx mutation. For a bulk batch this means each entry's parent-OFF and
/// `requires_caps` checks see the consistent pre-batch view. Operators must
/// therefore order parent-enable before child-enable within a single bulk body
/// (documented on the bulk handler).
#[allow(clippy::too_many_arguments)]
pub async fn toggle_capability_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &PgPool,
    project_id: Uuid,
    key: &ScopeKey,
    capability_id: &str,
    enabled: bool,
    actor: &Actor,
    via: ToggleVia,
    reason: Option<&str>,
) -> Result<PreparedToggle> {
    // 1. Live-revision capability catalog.
    let caps = registry::list_live(pool, key.tenant_id, project_id).await?;
    let cap = caps
        .iter()
        .find(|c| c.capability_id == capability_id)
        .ok_or_else(|| CapabilityError::NotFound(capability_id.to_string()))?
        .clone();

    // 2. customer_visible gate (S3-11 spec validation order step 2).
    if !cap.customer_visible {
        return Err(CapabilityError::NotCustomerVisible(
            capability_id.to_string(),
        ));
    }

    // 3. Pre-toggle override map + effective set.
    let overrides_before = load_overrides(pool, key, project_id).await?;
    let old_effective = compute_effective_set(&caps, &overrides_before);
    let was_effective_on = old_effective.contains(capability_id);
    let from_state = classify_state(&caps, &overrides_before, capability_id);

    // 4. Validate enable / disable preconditions (S3-11 spec validation
    // order steps 3 + 4). Both checks depend on the pre-toggle effective set,
    // so they have to run after the load above.
    if enabled {
        for dep in &cap.requires_caps {
            if !old_effective.contains(dep) {
                return Err(CapabilityError::RequiresNotSatisfied {
                    cap: capability_id.to_string(),
                    missing: dep.clone(),
                });
            }
        }

        // Invariant 3 (capabilities.md): a child cannot lift the parent gate.
        // Walk the parent_id chain and reject if any ancestor is not
        // effective-ON in the pre-toggle set. Runs after the requires_caps
        // checks so validation order in the doc comment is preserved.
        let mut current = cap.parent_id.as_deref();
        while let Some(parent_id) = current {
            if !old_effective.contains(parent_id) {
                return Err(CapabilityError::ParentOff {
                    child: capability_id.to_string(),
                    parent: parent_id.to_string(),
                });
            }
            // Advance up the chain.
            current = caps
                .iter()
                .find(|c| c.capability_id == parent_id)
                .and_then(|c| c.parent_id.as_deref());
        }
    } else if cap.irreversible_when_disabled && !was_effective_on {
        // Re-disabling an already-OFF irreversible cap is rejected: the
        // operator either misunderstands the state or wants confirmation.
        return Err(CapabilityError::IrreversiblyDisabled(
            capability_id.to_string(),
        ));
    }

    // 5. Tx-bounded writes: UPSERT override row + INSERT history row.
    sqlx::query(
        "INSERT INTO customer_capability_state ( \
             tenant_id, project_id, agent_name, scope_dimension, scope_value, \
             capability_id, enabled, set_by_actor_id, set_by_actor_role, \
             set_via, reason \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (tenant_id, project_id, scope_dimension, scope_value, capability_id) \
         DO UPDATE SET \
             enabled = EXCLUDED.enabled, \
             set_by_actor_id = EXCLUDED.set_by_actor_id, \
             set_by_actor_role = EXCLUDED.set_by_actor_role, \
             set_at = NOW(), \
             set_via = EXCLUDED.set_via, \
             reason = EXCLUDED.reason",
    )
    .bind(key.tenant_id)
    .bind(project_id)
    .bind(&key.agent_name)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .bind(capability_id)
    .bind(enabled)
    .bind(&actor.id)
    .bind(&actor.role)
    .bind(via.as_str())
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(CapabilityError::Database)?;

    let to_state = if enabled {
        STATE_EXPLICIT_ENABLED
    } else {
        STATE_EXPLICIT_DISABLED
    };

    sqlx::query(
        "INSERT INTO capability_toggle_history ( \
             tenant_id, agent_name, scope_dimension, scope_value, \
             capability_id, from_state, to_state, actor_id, actor_role, \
             via, reason \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(key.tenant_id)
    .bind(&key.agent_name)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .bind(capability_id)
    .bind(&from_state)
    .bind(to_state)
    .bind(&actor.id)
    .bind(&actor.role)
    .bind(via.as_str())
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(CapabilityError::Database)?;

    // 6. Recompute the post-toggle effective set + side effects.
    let mut overrides_after = overrides_before;
    overrides_after.insert(capability_id.to_string(), enabled);
    let new_effective = compute_effective_set(&caps, &overrides_after);
    let side_effects = compute_side_effects(&caps, &old_effective, &new_effective);

    // caps is non-empty (we matched a cap above) and all rows from list_live
    // share the live revision_id.
    let revision_id = cap.revision_id;

    Ok(PreparedToggle {
        outcome: ToggleOutcome {
            new_effective_set: new_effective.clone(),
            side_effects,
            from_state,
            to_state: to_state.to_string(),
        },
        scope_key: key.clone(),
        capability_id: capability_id.to_string(),
        new_effective,
        revision_id,
        actor: actor.clone(),
        via,
        reason: reason.map(|s| s.to_string()),
    })
}

// ─── reset_override ─────────────────────────────────────────────────────────

/// Delete the explicit override row for `(scope, capability_id)`, reverting
/// the capability to its catalog default.
///
/// Mirrors [`toggle_capability`] but:
///
/// - Skips the `requires_caps` precondition check — removing an override
///   only ever reverts to default, which the catalog declares legal by
///   construction.
/// - Skips the `irreversible_when_disabled` check — that check guards
///   *disabling* an irreversible cap; resetting an explicit value back to
///   default is allowed regardless of the cap's irreversibility marker.
/// - DELETEs (not UPSERTs) the `customer_capability_state` row. If no
///   override existed, the DELETE is a harmless no-op; we still write the
///   history row and emit audit so the operator's intent is recorded.
/// - `to_state` becomes `default_enabled` / `default_disabled` based on
///   `Capability::default_enabled` (the catalog's view of the default).
///
/// Returns a [`ToggleOutcome`] shaped identically to the toggle path so
/// S3-13 can render a single response type.
#[allow(clippy::too_many_arguments)]
pub async fn reset_override(
    pool: &PgPool,
    cache: &EffectiveSetCache,
    audit: Arc<dyn AuditEmit>,
    project_id: Uuid,
    key: &ScopeKey,
    capability_id: &str,
    actor: &Actor,
    via: ToggleVia,
    reason: Option<&str>,
) -> Result<ToggleOutcome> {
    // 1. Live-revision catalog (same as toggle).
    let caps = registry::list_live(pool, key.tenant_id, project_id).await?;
    let cap = caps
        .iter()
        .find(|c| c.capability_id == capability_id)
        .ok_or_else(|| CapabilityError::NotFound(capability_id.to_string()))?
        .clone();

    if !cap.customer_visible {
        return Err(CapabilityError::NotCustomerVisible(
            capability_id.to_string(),
        ));
    }

    // 2. Pre-reset overrides + effective set.
    let overrides_before = load_overrides(pool, key, project_id).await?;
    let old_effective = compute_effective_set(&caps, &overrides_before);
    let from_state = classify_state(&caps, &overrides_before, capability_id);

    let to_state = if cap.default_enabled {
        STATE_DEFAULT_ENABLED
    } else {
        STATE_DEFAULT_DISABLED
    };

    // 3. Tx-bounded writes: DELETE override row + INSERT history row.
    let mut tx = pool.begin().await.map_err(CapabilityError::Database)?;

    sqlx::query(
        "DELETE FROM customer_capability_state \
         WHERE tenant_id = $1 AND project_id = $2 \
            AND scope_dimension = $3 AND scope_value = $4 \
            AND capability_id = $5",
    )
    .bind(key.tenant_id)
    .bind(project_id)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .bind(capability_id)
    .execute(&mut *tx)
    .await
    .map_err(CapabilityError::Database)?;

    sqlx::query(
        "INSERT INTO capability_toggle_history ( \
             tenant_id, agent_name, scope_dimension, scope_value, \
             capability_id, from_state, to_state, actor_id, actor_role, \
             via, reason \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(key.tenant_id)
    .bind(&key.agent_name)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .bind(capability_id)
    .bind(&from_state)
    .bind(to_state)
    .bind(&actor.id)
    .bind(&actor.role)
    .bind(via.as_str())
    .bind(reason)
    .execute(&mut *tx)
    .await
    .map_err(CapabilityError::Database)?;

    tx.commit().await.map_err(CapabilityError::Database)?;

    // 4. Recompute post-reset effective set + side effects.
    let mut overrides_after = overrides_before;
    overrides_after.remove(capability_id);
    let new_effective = compute_effective_set(&caps, &overrides_after);
    let side_effects = compute_side_effects(&caps, &old_effective, &new_effective);

    // 5. Write-through the cache.
    let revision_id = cap.revision_id;
    let cached = CachedEffectiveSet::from_set(new_effective.clone(), revision_id);
    cache.put(key, &cached).await?;

    // 6. Fire-and-forget audit emit.
    audit.emit_capability_toggled(CapabilityToggledEvent {
        tenant_id: key.tenant_id,
        agent_name: key.agent_name.clone(),
        scope_dimension: key.scope_dimension.clone(),
        scope_value: key.scope_value.clone(),
        capability_id: capability_id.to_string(),
        from_state: from_state.clone(),
        to_state: to_state.to_string(),
        actor_id: actor.id.clone(),
        actor_role: actor.role.clone(),
        via: via.as_str().to_string(),
        reason: reason.map(|s| s.to_string()),
    });

    Ok(ToggleOutcome {
        new_effective_set: new_effective,
        side_effects,
        from_state,
        to_state: to_state.to_string(),
    })
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// Load the sparse explicit override map for `(scope, project)`.
///
/// `customer_capability_state` is sparse — only rows where the customer's
/// choice differs from the catalog default exist. The returned `HashMap`
/// shape matches what `compute_effective_set` accepts.
pub(crate) async fn load_overrides(
    pool: &PgPool,
    key: &ScopeKey,
    project_id: Uuid,
) -> Result<HashMap<String, bool>> {
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT capability_id, enabled FROM customer_capability_state \
         WHERE tenant_id = $1 AND project_id = $2 \
            AND scope_dimension = $3 AND scope_value = $4",
    )
    .bind(key.tenant_id)
    .bind(project_id)
    .bind(&key.scope_dimension)
    .bind(&key.scope_value)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)?;
    Ok(rows.into_iter().collect())
}

/// Classify a capability's pre-toggle state for the
/// `capability_toggle_history.from_state` column.
///
/// Vocabulary is the migration-165 CHECK constraint:
///   `'default_enabled' | 'default_disabled' | 'explicit_enabled' | 'explicit_disabled'`.
///
/// An unknown capability id resolves to `default_disabled` (safe-deny). In
/// practice we only call this after `caps.iter().find(...)` succeeded, so the
/// unknown branch is unreachable, but defaulting safely costs nothing.
pub(crate) fn classify_state(
    caps: &[Capability],
    overrides: &HashMap<String, bool>,
    cap_id: &str,
) -> String {
    let cap = caps.iter().find(|c| c.capability_id == cap_id);
    let override_val = overrides.get(cap_id).copied();
    match (cap.map(|c| c.default_enabled), override_val) {
        (_, Some(true)) => STATE_EXPLICIT_ENABLED.to_string(),
        (_, Some(false)) => STATE_EXPLICIT_DISABLED.to_string(),
        (Some(true), None) => STATE_DEFAULT_ENABLED.to_string(),
        (Some(false), None) => STATE_DEFAULT_DISABLED.to_string(),
        (None, None) => STATE_DEFAULT_DISABLED.to_string(),
    }
}

// ─── Unit tests ─────────────────────────────────────────────────────────────
//
// Pure-Rust helpers (classify_state, ToggleVia::as_str) are exercised here
// without a database. The full DB round-trip (UPSERT + history INSERT + cache
// put + audit emit) lives in `tests/toggle.rs`, gated on `DATABASE_URL`.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Capability;
    use chrono::{DateTime, Utc};

    fn cap(capability_id: &str, default_enabled: bool, customer_visible: bool) -> Capability {
        Capability {
            tenant_id: Uuid::nil(),
            project_id: Uuid::nil(),
            agent_name: "test-agent".to_string(),
            revision_id: Uuid::nil(),
            capability_id: capability_id.to_string(),
            parent_id: None,
            display: None,
            description: None,
            customer_visible,
            default_enabled,
            risk: "low".to_string(),
            irreversible_when_disabled: false,
            tools: vec![],
            requires_caps: vec![],
            display_order: 0,
            declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn toggle_via_as_str_matches_migration_check_vocabulary() {
        assert_eq!(ToggleVia::Embed.as_str(), "embed");
        assert_eq!(ToggleVia::Console.as_str(), "console");
        assert_eq!(ToggleVia::Api.as_str(), "api");
        assert_eq!(ToggleVia::Bulk.as_str(), "bulk");
    }

    #[test]
    fn classify_state_default_enabled_no_override() {
        let caps = vec![cap("a", true, true)];
        let overrides = HashMap::new();
        assert_eq!(
            classify_state(&caps, &overrides, "a"),
            STATE_DEFAULT_ENABLED
        );
    }

    #[test]
    fn classify_state_default_disabled_no_override() {
        let caps = vec![cap("a", false, true)];
        let overrides = HashMap::new();
        assert_eq!(
            classify_state(&caps, &overrides, "a"),
            STATE_DEFAULT_DISABLED
        );
    }

    #[test]
    fn classify_state_explicit_enabled_overrides_default() {
        let caps = vec![cap("a", false, true)];
        let mut overrides = HashMap::new();
        overrides.insert("a".to_string(), true);
        assert_eq!(
            classify_state(&caps, &overrides, "a"),
            STATE_EXPLICIT_ENABLED
        );
    }

    #[test]
    fn classify_state_explicit_disabled_overrides_default() {
        let caps = vec![cap("a", true, true)];
        let mut overrides = HashMap::new();
        overrides.insert("a".to_string(), false);
        assert_eq!(
            classify_state(&caps, &overrides, "a"),
            STATE_EXPLICIT_DISABLED
        );
    }

    #[test]
    fn classify_state_unknown_capability_defaults_to_disabled() {
        let caps: Vec<Capability> = vec![];
        let overrides = HashMap::new();
        assert_eq!(
            classify_state(&caps, &overrides, "ghost"),
            STATE_DEFAULT_DISABLED
        );
    }

    #[test]
    fn state_constants_match_migration_check_vocabulary() {
        // If migration 165's CHECK constraint vocabulary ever drifts, this
        // test surfaces it before the next runtime INSERT explodes.
        assert_eq!(STATE_DEFAULT_ENABLED, "default_enabled");
        assert_eq!(STATE_DEFAULT_DISABLED, "default_disabled");
        assert_eq!(STATE_EXPLICIT_ENABLED, "explicit_enabled");
        assert_eq!(STATE_EXPLICIT_DISABLED, "explicit_disabled");
    }
}
