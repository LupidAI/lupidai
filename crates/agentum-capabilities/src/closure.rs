//! Closure-table computation + ancestry queries.
//!
//! Builds the `capability_closure` table on revision apply (one row per
//! `(ancestor, descendant, depth)` pair for every capability in the
//! revision's tree) so the effective-set algorithm can answer
//! ancestor / descendant lookups in O(1) instead of recursive walks.
//!
//! ## Surface
//!
//! | function           | call site |
//! |--------------------|-----------|
//! | [`build_closure`]  | S3-19 revision-apply (in-tx bulk insert) |
//! | [`ancestors_of`]   | S3-09 effective-set algorithm (parent gating) |
//! | [`descendants_of`] | S3-11 toggle write (side-effect computation) |
//! | [`is_ancestor`]    | spot checks + Cedar emission (S3-18) |
//!
//! ## Algorithm
//!
//! `build_closure` is intentionally two-pass:
//!
//! 1. **Validate + materialise** every closure row into a `Vec<ClosureRow>`
//!    in memory. Cycle detection (per-walk `HashSet`), max-depth check, and
//!    `parent_id` resolution all happen here, **before** any database
//!    writes. A validation error therefore leaves the caller's transaction
//!    untouched.
//! 2. **Bulk INSERT** every row under the caller's transaction. The caller
//!    owns commit / rollback; this function never opens a connection.
//!
//! Walks are single-parent (tree, not DAG) per the schema in
//! `migrations/164_capabilities.sql` (`parent_id TEXT`, singular). A future
//! DAG model would need a BFS-shortest-path rewrite; out of scope for v1.
//!
//! Implementation per spec **S3-08** (`.claude/plan/issues/S3-08-*.md`).

use crate::error::{CapabilityError, Result};
use crate::registry::Capability;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Maximum allowed chain depth between any capability and its furthest
/// ancestor. Master design (`.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md`
/// §Hierarchy) caps trees at 6 levels — anything deeper indicates a model
/// that should be flattened first. Mirrored by the error message in
/// [`CapabilityError::MaxDepthExceeded`].
pub const MAX_DEPTH: u32 = 6;

/// In-memory mirror of one `capability_closure` row.
///
/// Field order matches the column order in `migrations/164_capabilities.sql`
/// (S3-03) so `sqlx::FromRow` derive stays consistent with `SELECT *`.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ClosureRow {
    pub tenant_id: Uuid,
    pub project_id: Uuid,
    pub agent_name: String,
    pub revision_id: Uuid,
    pub ancestor: String,
    pub descendant: String,
    /// 0 for self-edges; ≥1 for proper ancestors. `i32` to match the
    /// underlying Postgres `INTEGER` column without a runtime cast.
    pub depth: i32,
}

/// Build the closure-table rows for a flat capability list and bulk-INSERT
/// them under the caller's transaction.
///
/// **Pre-validates** the entire row set before issuing any INSERT. Cycle
/// detection, `MAX_DEPTH` checks, and missing-parent resolution all surface
/// as typed errors **before** the database is touched, so a validation
/// failure never leaves dangling closure rows in the caller's transaction.
///
/// Self-edges `(cap, cap, 0)` are always included. Walks `parent_id`
/// chains; for each cap and each ancestor at distance `d`, emits one row
/// with `depth = d`.
///
/// Per the v1 tree model (single `parent_id` per capability — see
/// `migrations/164_capabilities.sql`), each `(ancestor, descendant)` pair
/// occurs at most once across the entire output set, so the bulk INSERT
/// can't collide on the closure table's PK for well-formed input.
///
/// Returns the number of rows inserted (= rows produced by the walk).
///
/// # Errors
///
/// - [`CapabilityError::Cycle`] when a `parent_id` chain revisits a cap.
/// - [`CapabilityError::MaxDepthExceeded`] when a chain exceeds [`MAX_DEPTH`].
/// - [`CapabilityError::InvalidParent`] when a `parent_id` does not appear
///   in the input set.
/// - [`CapabilityError::Database`] on any underlying `sqlx` failure during
///   the post-validation bulk INSERT.
pub async fn build_closure(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    project_id: Uuid,
    agent_name: &str,
    revision_id: Uuid,
    caps: &[Capability],
) -> Result<usize> {
    let rows = compute_closure_rows(tenant_id, project_id, agent_name, revision_id, caps)?;

    for row in &rows {
        sqlx::query(
            "INSERT INTO capability_closure ( \
                 tenant_id, project_id, agent_name, revision_id, \
                 ancestor, descendant, depth \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(row.tenant_id)
        .bind(row.project_id)
        .bind(&row.agent_name)
        .bind(row.revision_id)
        .bind(&row.ancestor)
        .bind(&row.descendant)
        .bind(row.depth)
        .execute(&mut **tx)
        .await
        .map_err(CapabilityError::Database)?;
    }

    Ok(rows.len())
}

/// Pure-Rust closure-row computation. Extracted so the validation invariants
/// (cycle, max-depth, invalid-parent) are unit-testable without a database.
///
/// On success, the returned `Vec` contains one self-edge per capability plus
/// one row for every `(ancestor, descendant)` pair reachable through
/// `parent_id` walks.
fn compute_closure_rows(
    tenant_id: Uuid,
    project_id: Uuid,
    agent_name: &str,
    revision_id: Uuid,
    caps: &[Capability],
) -> Result<Vec<ClosureRow>> {
    let cap_by_id: HashMap<&str, &Capability> =
        caps.iter().map(|c| (c.capability_id.as_str(), c)).collect();

    // Worst-case capacity: each cap contributes (1 self + MAX_DEPTH ancestors).
    let mut rows: Vec<ClosureRow> = Vec::with_capacity(caps.len() * (MAX_DEPTH as usize + 1));

    for cap in caps {
        // Self-edge — always.
        rows.push(ClosureRow {
            tenant_id,
            project_id,
            agent_name: agent_name.to_string(),
            revision_id,
            ancestor: cap.capability_id.clone(),
            descendant: cap.capability_id.clone(),
            depth: 0,
        });

        // Walk the parent chain.
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(cap.capability_id.as_str());

        let mut current: Option<&str> = cap.parent_id.as_deref();
        let mut depth: i32 = 1;

        while let Some(parent_id) = current {
            // Cycle: parent already visited on this walk.
            if !visited.insert(parent_id) {
                return Err(CapabilityError::Cycle(format!(
                    "{} (revisited at depth {} while walking from {})",
                    parent_id, depth, cap.capability_id,
                )));
            }

            // Depth bound: a row at depth > MAX_DEPTH would violate the
            // master-design invariant.
            if depth > MAX_DEPTH as i32 {
                return Err(CapabilityError::MaxDepthExceeded(depth as u32));
            }

            // Resolve the parent against the input set.
            let parent_cap =
                cap_by_id
                    .get(parent_id)
                    .ok_or_else(|| CapabilityError::InvalidParent {
                        cap_id: cap.capability_id.clone(),
                        parent_id: parent_id.to_string(),
                    })?;

            rows.push(ClosureRow {
                tenant_id,
                project_id,
                agent_name: agent_name.to_string(),
                revision_id,
                ancestor: parent_id.to_string(),
                descendant: cap.capability_id.clone(),
                depth,
            });

            current = parent_cap.parent_id.as_deref();
            depth += 1;
        }
    }

    Ok(rows)
}

/// Return the ancestor chain of `cap_id` (closest parent first, root last).
///
/// Self-edges (`depth = 0`) are excluded so the result is exactly the set
/// of proper ancestors. Empty `Vec` means `cap_id` is a root (or absent
/// from the revision); either is a valid runtime state, not an error.
///
/// Used by S3-09 (effective-set parent gating).
pub async fn ancestors_of(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    cap_id: &str,
) -> Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT ancestor FROM capability_closure \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
            AND descendant = $4 AND depth > 0 \
         ORDER BY depth ASC",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .bind(cap_id)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Return all descendants of `cap_id` in BFS order (closest descendants
/// first; deterministic tie-break by `descendant ASC`).
///
/// Self-edges excluded. Empty `Vec` means `cap_id` is a leaf (or absent).
/// Used by S3-11 (toggle write side-effect computation:
/// `descendants_now_effective_off`).
pub async fn descendants_of(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    cap_id: &str,
) -> Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT descendant FROM capability_closure \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
            AND ancestor = $4 AND depth > 0 \
         ORDER BY depth ASC, descendant ASC",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .bind(cap_id)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Return `true` when `ancestor` is in the ancestor chain of `descendant`
/// (or when `ancestor == descendant` — self-edges qualify so callers can
/// use this as a generic "is X in the subtree rooted at Y?" check without a
/// separate equality branch).
///
/// Spot-check helper for S3-18 (Cedar emission).
pub async fn is_ancestor(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    ancestor: &str,
    descendant: &str,
) -> Result<bool> {
    let hit: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM capability_closure \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
            AND ancestor = $4 AND descendant = $5 \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .bind(ancestor)
    .bind(descendant)
    .fetch_optional(pool)
    .await
    .map_err(CapabilityError::Database)?;
    Ok(hit.is_some())
}

// ─── Tests ──────────────────────────────────────────────────────────────────
//
// Builder-side invariants (cycle, max-depth, invalid-parent, row counts) are
// pure-Rust and exercised here without a database. Query-helper integration
// tests live in `tests/closure.rs`, gated on `DATABASE_URL`.

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};

    fn cap(capability_id: &str, parent_id: Option<&str>) -> Capability {
        Capability {
            tenant_id: Uuid::nil(),
            project_id: Uuid::nil(),
            agent_name: "test-agent".to_string(),
            revision_id: Uuid::nil(),
            capability_id: capability_id.to_string(),
            parent_id: parent_id.map(|s| s.to_string()),
            display: None,
            description: None,
            customer_visible: false,
            default_enabled: false,
            risk: "low".to_string(),
            irreversible_when_disabled: false,
            tools: vec![],
            requires_caps: vec![],
            display_order: 0,
            declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
        }
    }

    fn build(caps: &[Capability]) -> Result<Vec<ClosureRow>> {
        compute_closure_rows(Uuid::nil(), Uuid::nil(), "test-agent", Uuid::nil(), caps)
    }

    /// Linear chain A → B → C → D (A is the root, D is the leaf).
    /// Expected closure rows: 4 self-edges + 6 ancestor edges = 10 total.
    /// Ancestor edges: (A,B,1), (A,C,2), (B,C,1), (A,D,3), (B,D,2), (C,D,1).
    #[test]
    fn linear_chain_row_count() {
        let caps = vec![
            cap("A", None),
            cap("B", Some("A")),
            cap("C", Some("B")),
            cap("D", Some("C")),
        ];
        let rows = build(&caps).expect("linear chain should build");
        assert_eq!(rows.len(), 10, "4 self + 6 ancestor edges");

        // Verify the (A, D, 3) edge specifically — the deepest ancestor walk.
        let a_d = rows
            .iter()
            .find(|r| r.ancestor == "A" && r.descendant == "D")
            .expect("A→D edge must exist");
        assert_eq!(a_d.depth, 3);

        // Self-edges have depth 0.
        for cap_id in ["A", "B", "C", "D"] {
            let self_edge = rows
                .iter()
                .find(|r| r.ancestor == cap_id && r.descendant == cap_id)
                .expect("self-edge must exist");
            assert_eq!(self_edge.depth, 0);
        }
    }

    /// Balanced tree with root R, two children C1/C2, four grandchildren
    /// G1..G4 (2 per child). Expected row count:
    ///   self: 7
    ///   R → C1, R → C2: 2 (depth 1)
    ///   R → G1..G4: 4 (depth 2)
    ///   C1 → G1, C1 → G2, C2 → G3, C2 → G4: 4 (depth 1)
    /// Total = 7 + 2 + 4 + 4 = 17.
    #[test]
    fn balanced_tree_row_count() {
        let caps = vec![
            cap("R", None),
            cap("C1", Some("R")),
            cap("C2", Some("R")),
            cap("G1", Some("C1")),
            cap("G2", Some("C1")),
            cap("G3", Some("C2")),
            cap("G4", Some("C2")),
        ];
        let rows = build(&caps).expect("balanced tree should build");
        assert_eq!(rows.len(), 17);

        // Spot-check one root→grandchild edge at depth 2.
        let r_g1 = rows
            .iter()
            .find(|r| r.ancestor == "R" && r.descendant == "G1")
            .expect("R→G1 edge must exist");
        assert_eq!(r_g1.depth, 2);
    }

    /// Single-parent model: a "diamond" in declaration order — where two
    /// branches happen to converge in *intent* — still produces unique
    /// `(ancestor, descendant)` pairs because each capability has exactly
    /// one `parent_id`. Verify no duplicate-key tuple is emitted.
    ///
    /// Layout: A is root; B and C both parented to A; D is parented to B
    /// (not to C — we cannot express two parents in this model).
    #[test]
    fn diamond_shaped_tree_has_no_duplicate_pairs() {
        let caps = vec![
            cap("A", None),
            cap("B", Some("A")),
            cap("C", Some("A")),
            cap("D", Some("B")),
        ];
        let rows = build(&caps).expect("diamond-ish tree should build");

        // Pair-uniqueness invariant (the closure-table PK is on
        // `(tenant_id, project_id, revision_id, ancestor, descendant)`).
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for r in &rows {
            assert!(
                seen.insert((r.ancestor.clone(), r.descendant.clone())),
                "duplicate (ancestor, descendant) pair: ({}, {})",
                r.ancestor,
                r.descendant,
            );
        }

        // 4 self + (A,B,1), (A,C,1), (A,D,2), (B,D,1) = 8 rows.
        assert_eq!(rows.len(), 8);
    }

    /// Cycle A → B → A: walking from B revisits A.
    #[test]
    fn cycle_returns_cycle_error() {
        let caps = vec![cap("A", Some("B")), cap("B", Some("A"))];
        let err = build(&caps).expect_err("cycle must be detected");
        assert!(
            matches!(err, CapabilityError::Cycle(_)),
            "expected Cycle, got {:?}",
            err,
        );
    }

    /// Self-cycle X → X: a cap whose `parent_id` is itself.
    #[test]
    fn self_cycle_returns_cycle_error() {
        let caps = vec![cap("X", Some("X"))];
        let err = build(&caps).expect_err("self-cycle must be detected");
        assert!(
            matches!(err, CapabilityError::Cycle(_)),
            "expected Cycle, got {:?}",
            err,
        );
    }

    /// Chain of 8 capabilities (depths 0..=7) must exceed MAX_DEPTH = 6.
    /// (A chain of 7 caps fits inside the budget — depths 0..=6 — and is
    /// allowed; we test the next step up to prove the bound bites.)
    #[test]
    fn chain_exceeding_max_depth_returns_max_depth_error() {
        // c0 ← c1 ← c2 ← c3 ← c4 ← c5 ← c6 ← c7. Walking from c7 reaches
        // c0 at depth 7 > MAX_DEPTH (6).
        let caps: Vec<Capability> = (0..8)
            .map(|i| {
                let id = format!("c{}", i);
                let parent = if i == 0 {
                    None
                } else {
                    Some(format!("c{}", i - 1))
                };
                cap(&id, parent.as_deref())
            })
            .collect();
        let err = build(&caps).expect_err("over-deep chain must error");
        assert!(
            matches!(err, CapabilityError::MaxDepthExceeded(d) if d > MAX_DEPTH),
            "expected MaxDepthExceeded(>{}), got {:?}",
            MAX_DEPTH,
            err,
        );
    }

    /// A capability whose `parent_id` is not in the input set returns
    /// `InvalidParent` carrying both ids.
    #[test]
    fn missing_parent_returns_invalid_parent_error() {
        let caps = vec![cap("orphan", Some("ghost"))];
        let err = build(&caps).expect_err("orphan parent must error");
        match err {
            CapabilityError::InvalidParent { cap_id, parent_id } => {
                assert_eq!(cap_id, "orphan");
                assert_eq!(parent_id, "ghost");
            }
            other => panic!("expected InvalidParent, got {:?}", other),
        }
    }

    /// Empty input ⇒ empty output, no error.
    #[test]
    fn empty_input_produces_empty_output() {
        let rows = build(&[]).expect("empty input must succeed");
        assert!(rows.is_empty());
    }

    /// Single root cap ⇒ exactly one self-edge.
    #[test]
    fn single_root_produces_one_self_edge() {
        let caps = vec![cap("root", None)];
        let rows = build(&caps).expect("single root must build");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ancestor, "root");
        assert_eq!(rows[0].descendant, "root");
        assert_eq!(rows[0].depth, 0);
    }
}
