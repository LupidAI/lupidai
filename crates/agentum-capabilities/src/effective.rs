//! Effective-set resolution algorithm.
//!
//! Pure-function core of the capability primitive. Given a flat capability
//! catalog plus an explicit override map, computes the set of capabilities
//! that are effective-ON, applying:
//!
//! 1. Capability defaults from the revision's catalog.
//! 2. Explicit operator overrides (sparse map; only present where the
//!    customer's choice differs from default).
//! 3. Parent gating (a child can only be effective-ON if every ancestor is).
//! 4. `requires` gating (a capability with a `requires_caps:` clause is only
//!    effective-ON if every required capability is also effective-ON).
//! 5. Cycle defense — should be unreachable post-validation
//!    ([`crate::closure::build_closure`] checks `parent_id`; S3-20 will add
//!    the upfront cycle check on `requires_caps`). When defense triggers,
//!    every capability in the cycle resolves to effective-OFF (safe-deny).
//!
//! ## Surface
//!
//! | function | call site |
//! |----------|-----------|
//! | [`compute_effective_set`] | S3-11 toggle write, S3-19 revision apply |
//! | [`compute_side_effects`]  | S3-11 toggle write (PUT response) |
//!
//! ## Pure-function contract
//!
//! Neither function touches the database, opens a transaction, awaits, or
//! mutates its inputs. The DB load + write path is **S3-11**; the L1/L2
//! cache write is **S3-10**. Tests exercise the algorithm directly against
//! constructed [`Capability`] fixtures — no Postgres required.
//!
//! Implementation per spec **S3-09** (`.claude/plan/issues/S3-09-*.md`).

use crate::registry::Capability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Classification of caps whose effective state dropped ON→OFF as a
/// downstream consequence of a toggle. Surfaced to the operator in the
/// toggle PUT response so the UI can confirm cascading impact before commit.
///
/// **Attribution precedence:** when a single cap is dropped for BOTH
/// hierarchy AND `requires` reasons (e.g., its parent flipped off AND one
/// of its `requires_caps` deps flipped off), it is recorded under
/// `descendants_now_effective_off` only. Hierarchy is the more-specific
/// signal — the operator wants to know "X is off because its category is
/// off", not "X is off because some leaf dep is off". This matches the
/// master design recommendation (`.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md`
/// §Effective-set computation).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SideEffects {
    /// Caps whose effective state dropped ON→OFF because an ancestor in the
    /// `parent_id` chain flipped off.
    pub descendants_now_effective_off: Vec<String>,
    /// Caps whose effective state dropped ON→OFF because a `requires_caps`
    /// dependency flipped off (and the cap is **not** also under a flipped
    /// ancestor — see attribution precedence above).
    pub dependents_now_effective_off: Vec<String>,
}

/// Canonical effective-set resolution.
///
/// Two passes per the master design at
/// `.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md` §Effective-set
/// computation (lines 331–410):
///
/// 1. `resolved[c] = overrides.get(c).copied().unwrap_or(c.default_enabled)`
///    — ignores hierarchy / `requires_caps`.
/// 2. `effective[c] = resolved[c] AND effective[parent(c)] AND ∀d ∈ requires(c) effective[d]`
///    — memoized recursion, cycle-safe via a `visiting` set.
///
/// Returns the set of `capability_id`s that are effective-ON. Unknown caps
/// referenced as `parent_id` or in `requires_caps` resolve to false
/// (safe-deny); this should be unreachable for catalogs that survived
/// [`crate::closure::build_closure`] validation, but the defense costs
/// nothing.
///
/// O(N) where N = `caps.len()`. At reference scale (≤ 200 caps per revision)
/// sub-millisecond on any 2026 CPU.
pub fn compute_effective_set(
    caps: &[Capability],
    overrides: &HashMap<String, bool>,
) -> BTreeSet<String> {
    // Pass 1: per-cap resolved state (default ⊕ override), ignoring hierarchy.
    let by_id: HashMap<&str, &Capability> =
        caps.iter().map(|c| (c.capability_id.as_str(), c)).collect();
    let resolved: HashMap<&str, bool> = caps
        .iter()
        .map(|c| {
            (
                c.capability_id.as_str(),
                overrides
                    .get(&c.capability_id)
                    .copied()
                    .unwrap_or(c.default_enabled),
            )
        })
        .collect();

    // Pass 2: memoized recursion across the parent chain + requires DAG.
    let mut memo: HashMap<String, bool> = HashMap::new();
    let mut visiting: HashSet<String> = HashSet::new();

    for cap in caps {
        let _ = effective_inner(
            &cap.capability_id,
            &by_id,
            &resolved,
            &mut memo,
            &mut visiting,
        );
    }

    memo.into_iter()
        .filter(|(_, v)| *v)
        .map(|(k, _)| k)
        .collect()
}

/// Recursive memoized helper. Returns `false` on cycle (safe-deny).
fn effective_inner(
    cap_id: &str,
    by_id: &HashMap<&str, &Capability>,
    resolved: &HashMap<&str, bool>,
    memo: &mut HashMap<String, bool>,
    visiting: &mut HashSet<String>,
) -> bool {
    if let Some(&v) = memo.get(cap_id) {
        return v;
    }
    if !visiting.insert(cap_id.to_string()) {
        // Cycle in `parent_id` or `requires_caps` — safe-deny. Should be
        // unreachable for catalogs that survived build_closure validation.
        return false;
    }

    let cap = match by_id.get(cap_id) {
        Some(c) => *c,
        None => {
            // Unknown cap referenced (dangling parent_id or requires_caps).
            // Safe-deny and cache the negative so siblings don't redo the
            // lookup.
            visiting.remove(cap_id);
            memo.insert(cap_id.to_string(), false);
            return false;
        }
    };

    // Start from the resolved (default ⊕ override) state. If the cap is
    // explicitly OFF, no amount of parent/requires resolution can flip it ON,
    // so we short-circuit the recursion (and avoid spuriously marking ancestors
    // as visited mid-walk).
    let mut result = resolved.get(cap_id).copied().unwrap_or(false);

    if result {
        if let Some(parent) = &cap.parent_id {
            result &= effective_inner(parent, by_id, resolved, memo, visiting);
        }
        for dep in &cap.requires_caps {
            if !result {
                break;
            }
            result &= effective_inner(dep, by_id, resolved, memo, visiting);
        }
    }

    visiting.remove(cap_id);
    memo.insert(cap_id.to_string(), result);
    result
}

/// Classify why each ON→OFF transition happened between two effective sets.
///
/// Inputs: `caps` is the full catalog (so we can walk parent chains and
/// inspect `requires_caps`); `old` and `new` are the effective sets before
/// and after a toggle. The toggled cap itself may or may not appear in the
/// diff — the caller knows which cap they toggled, so we don't attribute it
/// here.
///
/// For each cap that was ON in `old` but OFF in `new`:
///
/// - Walk its `parent_id` chain. If **any** ancestor is now OFF (i.e. not
///   in `new`), record under `descendants_now_effective_off`.
/// - Otherwise, if **any** entry in its `requires_caps` is now OFF, record
///   under `dependents_now_effective_off`.
/// - Otherwise, don't attribute — the cap must have been the target of the
///   override itself, and the caller already knows.
///
/// See [`SideEffects`] for the attribution-precedence rationale (hierarchy
/// wins over `requires`).
pub fn compute_side_effects(
    caps: &[Capability],
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
) -> SideEffects {
    let by_id: HashMap<&str, &Capability> =
        caps.iter().map(|c| (c.capability_id.as_str(), c)).collect();

    let mut descendants_now_effective_off = Vec::new();
    let mut dependents_now_effective_off = Vec::new();

    for cap_id in old.difference(new) {
        let cap = match by_id.get(cap_id.as_str()) {
            Some(c) => *c,
            None => continue,
        };

        // Did this drop because an ancestor flipped off?
        let mut current_parent = cap.parent_id.as_deref();
        let mut by_hierarchy = false;
        while let Some(p) = current_parent {
            if !new.contains(p) {
                by_hierarchy = true;
                break;
            }
            current_parent = by_id.get(p).and_then(|c| c.parent_id.as_deref());
        }

        // Did this drop because a `requires_caps` dep flipped off?
        let by_requires = cap.requires_caps.iter().any(|r| !new.contains(r));

        // Prefer hierarchy attribution when both apply.
        if by_hierarchy {
            descendants_now_effective_off.push(cap_id.clone());
        } else if by_requires {
            dependents_now_effective_off.push(cap_id.clone());
        }
        // Neither → the cap itself was explicitly overridden; caller knows.
    }

    SideEffects {
        descendants_now_effective_off,
        dependents_now_effective_off,
    }
}

#[cfg(test)]
mod tests {
    //! Inline smoke tests for the algorithm's no-input edge cases. The full
    //! fixture corpus (linear / balanced / diamond / cycle / requires-chain
    //! plus side-effects scenarios) lives in `tests/effective.rs` per the
    //! S3-09 spec — that file is the load-bearing semantic test bed.

    use super::*;

    #[test]
    fn empty_inputs_yield_empty_set() {
        let caps: Vec<Capability> = vec![];
        let overrides: HashMap<String, bool> = HashMap::new();
        assert!(compute_effective_set(&caps, &overrides).is_empty());
    }

    #[test]
    fn empty_inputs_yield_empty_side_effects() {
        let caps: Vec<Capability> = vec![];
        let old: BTreeSet<String> = BTreeSet::new();
        let new: BTreeSet<String> = BTreeSet::new();
        let se = compute_side_effects(&caps, &old, &new);
        assert!(se.descendants_now_effective_off.is_empty());
        assert!(se.dependents_now_effective_off.is_empty());
    }
}
