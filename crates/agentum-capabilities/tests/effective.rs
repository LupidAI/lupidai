//! Fixture-corpus tests for the S3-09 effective-set algorithm.
//!
//! Pure-function — **no Postgres required**. These tests run unconditionally
//! under `cargo test -p agentum-capabilities` and are the load-bearing
//! semantic bed for the resolution rules listed in
//! `.claude/rules/capabilities.md` § Invariants 1.1–1.6.
//!
//! Mirrors the 10-fixture corpus enumerated in the S3-09 spec § Verification:
//!
//! 1. Linear chain, all defaults ON.
//! 2. Linear chain, parent OFF override (Rule 1 — parent gate beats explicit
//!    child override). **Load-bearing semantic test.**
//! 3. Linear chain, child OFF override (Rule 2 — precision wins).
//! 4. Balanced tree.
//! 5. Diamond via `requires_caps` + override-off of a leg.
//! 6. Cycle in `requires_caps` (cycle defense).
//! 7. Mixed parent + `requires` chain.
//! 8. Empty input.
//! 9. Side-effects: hierarchy cascade attribution.
//! 10. Side-effects: requires cascade attribution.

use agentum_capabilities::effective::{compute_effective_set, compute_side_effects};
use agentum_capabilities::registry::Capability;
use chrono::{DateTime, Utc};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

// ─── Fixture builder (mirrors tests/closure.rs cap_fixture convention) ──────

fn cap(capability_id: &str, parent_id: Option<&str>, default_enabled: bool) -> Capability {
    cap_with_requires(capability_id, parent_id, default_enabled, vec![])
}

fn cap_with_requires(
    capability_id: &str,
    parent_id: Option<&str>,
    default_enabled: bool,
    requires_caps: Vec<&str>,
) -> Capability {
    Capability {
        tenant_id: Uuid::nil(),
        project_id: Uuid::nil(),
        agent_name: "test-agent".to_string(),
        revision_id: Uuid::nil(),
        capability_id: capability_id.to_string(),
        parent_id: parent_id.map(|s| s.to_string()),
        display: None,
        description: None,
        customer_visible: true,
        default_enabled,
        risk: "low".to_string(),
        irreversible_when_disabled: false,
        tools: vec![],
        requires_caps: requires_caps.into_iter().map(|s| s.to_string()).collect(),
        display_order: 0,
        declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
    }
}

fn set_of<'a, I: IntoIterator<Item = &'a str>>(items: I) -> BTreeSet<String> {
    items.into_iter().map(|s| s.to_string()).collect()
}

// ─── Fixture 1: linear chain, all defaults ON ──────────────────────────────

#[test]
fn fixture_01_linear_chain_all_default_on() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("B"), true),
    ];
    let overrides: HashMap<String, bool> = HashMap::new();

    let effective = compute_effective_set(&caps, &overrides);

    assert_eq!(effective, set_of(["A", "B", "C"]));
}

// ─── Fixture 2: parent OFF override → all descendants OFF ──────────────────
//
// **LOAD-BEARING SEMANTIC TEST.** Per S3-00 § Risk + the
// `.claude/rules/capabilities.md` Rule 1: parent OFF beats explicit child
// ON. The algorithm achieves this naturally because `result &=
// effective(parent)` flips the child OFF regardless of its own resolved
// state. We additionally pin the child to an `explicit_enabled=true`
// override to prove the gate, not the default, is what bites.

#[test]
fn fixture_02_parent_off_override_gates_all_descendants() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("B"), true),
    ];
    let mut overrides: HashMap<String, bool> = HashMap::new();
    overrides.insert("A".to_string(), false);
    // Belt-and-braces: even an explicit ON on C must be gated by the
    // ancestor flip. If this is the only assertion that breaks, the
    // parent-gating direction is inverted.
    overrides.insert("C".to_string(), true);

    let effective = compute_effective_set(&caps, &overrides);

    assert_eq!(
        effective,
        BTreeSet::new(),
        "parent OFF must gate every descendant even with explicit child ON override"
    );
}

// ─── Fixture 3: child OFF override wins over parent ON ─────────────────────

#[test]
fn fixture_03_child_off_override_precision_wins() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("B"), true),
    ];
    let mut overrides: HashMap<String, bool> = HashMap::new();
    overrides.insert("C".to_string(), false);

    let effective = compute_effective_set(&caps, &overrides);

    assert_eq!(effective, set_of(["A", "B"]));
}

// ─── Fixture 4: balanced tree, all defaults ON ─────────────────────────────

#[test]
fn fixture_04_balanced_tree_all_default_on() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("A"), true),
        cap("D", Some("B"), true),
        cap("E", Some("B"), true),
        cap("F", Some("C"), true),
    ];
    let overrides: HashMap<String, bool> = HashMap::new();

    let effective = compute_effective_set(&caps, &overrides);

    assert_eq!(effective, set_of(["A", "B", "C", "D", "E", "F"]));
}

// ─── Fixture 5: diamond via requires_caps, leg override OFF ────────────────

#[test]
fn fixture_05_diamond_via_requires_with_leg_disabled() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("A"), true),
        cap_with_requires("D", Some("A"), true, vec!["B", "C"]),
    ];

    // First: all ON → diamond closes, D is effective.
    let overrides_all_on: HashMap<String, bool> = HashMap::new();
    let effective_all = compute_effective_set(&caps, &overrides_all_on);
    assert_eq!(effective_all, set_of(["A", "B", "C", "D"]));

    // Then: override B=false → D drops because requires-dep B is OFF.
    let mut overrides_b_off: HashMap<String, bool> = HashMap::new();
    overrides_b_off.insert("B".to_string(), false);
    let effective_b_off = compute_effective_set(&caps, &overrides_b_off);
    assert_eq!(effective_b_off, set_of(["A", "C"]));
}

// ─── Fixture 6: cycle in requires_caps (cycle defense) ─────────────────────

#[test]
fn fixture_06_cycle_in_requires_safe_deny() {
    let caps = vec![
        cap_with_requires("A", None, true, vec!["B"]),
        cap_with_requires("B", None, true, vec!["A"]),
    ];
    let overrides: HashMap<String, bool> = HashMap::new();

    let effective = compute_effective_set(&caps, &overrides);

    assert_eq!(
        effective,
        BTreeSet::new(),
        "cycle in requires_caps must safe-deny every cap in the cycle"
    );
}

// ─── Fixture 7: requires chain + parent chain ──────────────────────────────

#[test]
fn fixture_07_requires_chain_with_parent_chain() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap_with_requires("C", None, true, vec!["A"]),
    ];

    // All ON.
    let overrides_all_on: HashMap<String, bool> = HashMap::new();
    let effective_all = compute_effective_set(&caps, &overrides_all_on);
    assert_eq!(effective_all, set_of(["A", "B", "C"]));

    // Override A=false → B drops via parent gate, C drops via requires.
    let mut overrides_a_off: HashMap<String, bool> = HashMap::new();
    overrides_a_off.insert("A".to_string(), false);
    let effective_a_off = compute_effective_set(&caps, &overrides_a_off);
    assert_eq!(effective_a_off, BTreeSet::new());
}

// ─── Fixture 8: empty input ────────────────────────────────────────────────

#[test]
fn fixture_08_empty_input() {
    let caps: Vec<Capability> = vec![];
    let overrides: HashMap<String, bool> = HashMap::new();

    let effective = compute_effective_set(&caps, &overrides);

    assert!(effective.is_empty());
}

// ─── Fixture 9: side-effects — hierarchy cascade attribution ───────────────

#[test]
fn fixture_09_side_effects_hierarchy_cascade() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap("C", Some("B"), true),
    ];

    let old = set_of(["A", "B", "C"]);
    let new = BTreeSet::new();

    let se = compute_side_effects(&caps, &old, &new);

    // A is the toggled cap → caller knows; we don't attribute.
    // B and C dropped because their ancestor A flipped off → hierarchy.
    let mut want_descendants: Vec<String> = vec!["B".to_string(), "C".to_string()];
    let mut got_descendants = se.descendants_now_effective_off.clone();
    want_descendants.sort();
    got_descendants.sort();
    assert_eq!(got_descendants, want_descendants);
    assert!(se.dependents_now_effective_off.is_empty());
}

// ─── Fixture 10: side-effects — requires cascade attribution ───────────────
//
// `B requires A` (not parent-of-A). When A flips OFF, B drops, and the
// attribution must be `dependents_now_effective_off` (NOT descendants) —
// B is not in A's parent chain.

#[test]
fn fixture_10_side_effects_requires_cascade() {
    let caps = vec![
        cap("A", None, true),
        cap_with_requires("B", None, true, vec!["A"]),
    ];

    let old = set_of(["A", "B"]);
    let new = BTreeSet::new();

    let se = compute_side_effects(&caps, &old, &new);

    assert!(
        se.descendants_now_effective_off.is_empty(),
        "B is not a descendant of A in the hierarchy — must not be attributed there"
    );
    assert_eq!(se.dependents_now_effective_off, vec!["B".to_string()]);
}

// ─── Bonus: input purity — repeated calls yield equal outputs ──────────────

#[test]
fn pure_function_repeated_call_equality() {
    let caps = vec![
        cap("A", None, true),
        cap("B", Some("A"), true),
        cap_with_requires("C", None, true, vec!["A"]),
    ];
    let mut overrides: HashMap<String, bool> = HashMap::new();
    overrides.insert("A".to_string(), false);

    let first = compute_effective_set(&caps, &overrides);
    let second = compute_effective_set(&caps, &overrides);
    assert_eq!(first, second);
}
