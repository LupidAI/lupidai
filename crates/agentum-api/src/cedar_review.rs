//! Task I — readable review of CedarPolicy revisions.
//!
//! Three pieces, all read-only:
//!
//! 1. [`semantic_diff`]: a semantic summary of a Cedar change (added /
//!    removed permits and forbids with the effective approval tier of every
//!    shell sub-action, `widens` / `narrows`, a classification label). It is
//!    built on the SAME policy-set parsing + canonical multiset diff the
//!    Task D self-approval gate uses ([`crate::self_approval`]) — there is
//!    one Cedar differ, not two.
//! 2. [`unified_diff`]: a plain unified text diff of the Cedar source
//!    (replaces the old YAML-envelope before/after wrapper).
//! 3. [`resolve_review`] + [`live_on_devices`]: which text the change is
//!    compared against (the CURRENT live policy for a pending revision, the
//!    text the revision replaced for a historical one) and whether the
//!    endpoint devices bound to the agent have fetched the applied policy.
//!
//! Fail-closed: anything that cannot be analysed is reported as
//! `classification = "unknown"` with a `parse_error`, never as "no effect".

use std::collections::{BTreeSet, HashMap};

use cedar_policy::{ActionConstraint, Effect, EntityUid, Policy, PrincipalConstraint};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::self_approval::{
    cedar_target_agent, parse_set, policy_fingerprint, policy_multiset_diff, sorted_json,
    ABSENT_POLICY_FINGERPRINT, BASE_POLICY_FINGERPRINT_KEY,
};
use crate::shell_tiers::{is_concrete_shell_sub_action, TierResolver};
use crate::state::AppState;

/// Cedar entity type of every action id the engine evaluates.
const ACTION_ENTITY_TYPE: &str = "Agentum::Action";
/// Cedar entity type of agent principals.
const AGENT_ENTITY_TYPE: &str = "Agentum::Agent";
/// Pseudo-action used when a policy constrains no action at all.
pub(crate) const ALL_ACTIONS: &str = "*";

/// One action of a permit / forbid entry, with its effective approval tier
/// when it is a concrete shell sub-action.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ActionSummary {
    /// The action id (`tool:bash:journalctl`) for `Agentum::Action`
    /// entities, the full uid otherwise; [`ALL_ACTIONS`] for "any action".
    pub action: String,
    /// `low` | `medium` | `high` | `unknown` for shell sub-actions; `None`
    /// for anything else (not a shell command — no catalog tier).
    pub tier: Option<&'static str>,
    /// `catalog` | `override` (tenant catalog override applied).
    pub tier_source: Option<&'static str>,
    /// Catalog hard floor (never allowable).
    pub hard_floor: bool,
    /// Fix round 1 (I1): an umbrella / wildcard grant — the shell tool
    /// itself (`tool:bash`), any `*` segment (`tool:bash:*`), or an
    /// unconstrained action. Always reported as tier `high`.
    pub all_commands: bool,
}

/// One added / removed permit or forbid (or the added / removed actions of
/// an existing one whose action list changed).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyChange {
    /// Human-readable principal scope (`Agentum::Agent::"<id>"`, `any
    /// principal`, `in Agentum::Group::"x"`, …).
    pub principal: String,
    /// The agent id when the principal is `== Agentum::Agent::"<id>"`.
    pub principal_agent_id: Option<String>,
    pub actions: Vec<ActionSummary>,
    /// The policy has `when` / `unless` conditions (its effect is narrower
    /// than the scope suggests).
    pub conditional: bool,
    /// The policy constrains `resource`.
    pub resource_constrained: bool,
    /// `true` when this entry is the delta of an EXISTING policy whose action
    /// list was extended / reduced (not a whole new / deleted statement).
    pub modifies_existing: bool,
}

/// Semantic diff of a Cedar change: CURRENT (`live`) vs proposed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CedarSemanticDiff {
    pub added_permits: Vec<PolicyChange>,
    pub removed_permits: Vec<PolicyChange>,
    pub added_forbids: Vec<PolicyChange>,
    pub removed_forbids: Vec<PolicyChange>,
    /// Policies changed in a way that is neither an added/removed statement
    /// nor an action-list change (conditions, resource, annotations such as
    /// `@advice`). Direction unknown ⇒ classification at least `mixed`.
    pub changed_other: usize,
    /// Permits added / extended or forbids removed.
    pub widens: bool,
    /// Permits removed / reduced or forbids added.
    pub narrows: bool,
    /// `widens` | `narrows` | `mixed` | `no_effect` | `unknown`.
    pub classification: &'static str,
    /// `widens access` | `narrows access` | `mixed` | `no effect` |
    /// `could not analyse`.
    pub label: &'static str,
    /// Set when either side could not be parsed / analysed.
    pub parse_error: Option<String>,
}

impl CedarSemanticDiff {
    fn unknown(reason: impl Into<String>) -> Self {
        Self {
            added_permits: Vec::new(),
            removed_permits: Vec::new(),
            added_forbids: Vec::new(),
            removed_forbids: Vec::new(),
            changed_other: 0,
            widens: false,
            narrows: false,
            classification: "unknown",
            label: "could not analyse",
            parse_error: Some(reason.into()),
        }
    }

    /// Wire bucket counts for the revision list / detail `changes` summary.
    pub(crate) fn bucket_counts(&self) -> (i32, i32, i32) {
        let widened = (self.added_permits.len() + self.removed_forbids.len()) as i32;
        let narrowed = (self.removed_permits.len() + self.added_forbids.len()) as i32;
        let mut neutral = self.changed_other as i32;
        if self.classification == "unknown" || widened + narrowed + neutral == 0 {
            neutral = neutral.max(1);
        }
        (widened, narrowed, neutral)
    }
}

fn classify(widens: bool, narrows: bool, changed_other: usize) -> (&'static str, &'static str) {
    match (widens, narrows) {
        (true, true) => ("mixed", "mixed"),
        (true, false) if changed_other == 0 => ("widens", "widens access"),
        (false, true) if changed_other == 0 => ("narrows", "narrows access"),
        (false, false) if changed_other == 0 => ("no_effect", "no effect"),
        // A change whose direction cannot be derived is never reported as a
        // clean "narrows" / "no effect".
        _ => ("mixed", "mixed"),
    }
}

fn action_id(uid: &EntityUid) -> String {
    if uid.type_name().to_string() == ACTION_ENTITY_TYPE {
        uid.id().unescaped().to_string()
    } else {
        uid.to_string()
    }
}

/// `None` = unconstrained (any action).
fn action_set(p: &Policy) -> Option<BTreeSet<String>> {
    match p.action_constraint() {
        ActionConstraint::Any => None,
        ActionConstraint::Eq(uid) => Some(std::iter::once(action_id(&uid)).collect()),
        ActionConstraint::In(uids) => Some(uids.iter().map(action_id).collect()),
    }
}

fn principal_text(p: &Policy) -> (String, Option<String>) {
    match p.principal_constraint() {
        PrincipalConstraint::Any => ("any principal".to_string(), None),
        PrincipalConstraint::Eq(uid) => {
            let agent = (uid.type_name().to_string() == AGENT_ENTITY_TYPE)
                .then(|| uid.id().unescaped().to_string());
            (uid.to_string(), agent)
        }
        PrincipalConstraint::In(uid) => (format!("in {uid}"), None),
        PrincipalConstraint::Is(t) => (format!("is {t}"), None),
        PrincipalConstraint::IsIn(t, uid) => (format!("is {t} in {uid}"), None),
    }
}

/// Canonical policy text with the `action` scope removed: two policies with
/// the same "shape" differ only in their action list.
fn shape_key(p: &Policy) -> Result<String, &'static str> {
    let mut est = p.to_json().map_err(|_| "policy_not_serializable")?;
    if let Some(obj) = est.as_object_mut() {
        obj.remove("action");
    }
    Ok(sorted_json(&est))
}

/// Canonical text without conditions / annotations / resource: same effect,
/// principal and action list ⇒ an "other" change of the same statement.
fn statement_key(p: &Policy) -> Result<String, &'static str> {
    let est = p.to_json().map_err(|_| "policy_not_serializable")?;
    let keep = serde_json::json!({
        "effect": est.get("effect"),
        "principal": est.get("principal"),
        "action": est.get("action"),
    });
    Ok(sorted_json(&keep))
}

/// `big`'s scope contains `small`'s: same effect, action list and
/// annotations; `big`'s principal / resource is unconstrained or equal; and
/// `big` has no conditions or the same ones.
fn scope_contains(big: &Policy, small: &Policy) -> Result<bool, &'static str> {
    let b = big.to_json().map_err(|_| "policy_not_serializable")?;
    let s = small.to_json().map_err(|_| "policy_not_serializable")?;
    let same = |k: &str| sorted_json(&b[k]) == sorted_json(&s[k]);
    let wider = |k: &str| same(k) || b[k].get("op").and_then(|v| v.as_str()) == Some("All");
    let conds_wider = same("conditions") || b["conditions"].as_array().is_some_and(Vec::is_empty);
    Ok(same("effect")
        && same("action")
        && same("annotations")
        && wider("principal")
        && wider("resource")
        && conds_wider)
}

fn is_conditional(p: &Policy) -> bool {
    p.to_json()
        .ok()
        .and_then(|est| {
            est.get("conditions")
                .and_then(|c| c.as_array())
                .map(|a| !a.is_empty())
        })
        .unwrap_or(true)
}

/// Umbrella / wildcard action: unconstrained, any `*` in it, the bare /
/// non-concrete id of a configured shell tool (`tool:bash`), or R01's
/// `tool:<shell>:@unanalyzable` (it covers every command that could not be
/// analysed). Gate-2 v2 remote (`@ssm:…`) and `aws:<svc>:<op>` ids are
/// concrete programs, not umbrellas (untiered: they are not catalogued).
fn is_umbrella_action(tiers: &TierResolver<'_>, a: &str) -> bool {
    use crate::shell_tiers::{shell_action_form, ShellActionForm};
    if a == ALL_ACTIONS || a.contains('*') {
        return true;
    }
    match a.strip_prefix("tool:") {
        Some(rest) => {
            let tool = rest.split(':').next().unwrap_or("");
            tiers.cfg().is_shell_tool(tool)
                && matches!(
                    shell_action_form(tiers.cfg(), a),
                    ShellActionForm::Unanalyzable | ShellActionForm::Other
                )
        }
        None => false,
    }
}

fn summarize_actions(actions: &BTreeSet<String>, tiers: &TierResolver<'_>) -> Vec<ActionSummary> {
    actions
        .iter()
        .map(|a| {
            if is_umbrella_action(tiers, a) {
                ActionSummary {
                    action: a.clone(),
                    tier: Some(agentum_llm_filter::Tier::High.as_str()),
                    tier_source: Some("umbrella"),
                    hard_floor: false,
                    all_commands: true,
                }
            } else if is_concrete_shell_sub_action(tiers.cfg(), a) {
                let (tier, source) = tiers.effective_tier(a);
                ActionSummary {
                    action: a.clone(),
                    tier: Some(tier.as_str()),
                    tier_source: Some(source),
                    hard_floor: tiers.hard_floor(a),
                    all_commands: false,
                }
            } else {
                ActionSummary {
                    action: a.clone(),
                    tier: None,
                    tier_source: None,
                    hard_floor: tiers.hard_floor(a),
                    all_commands: false,
                }
            }
        })
        .collect()
}

fn change_for(
    p: &Policy,
    actions: &BTreeSet<String>,
    modifies_existing: bool,
    tiers: &TierResolver<'_>,
) -> PolicyChange {
    let (principal, principal_agent_id) = principal_text(p);
    PolicyChange {
        principal,
        principal_agent_id,
        actions: summarize_actions(actions, tiers),
        conditional: is_conditional(p),
        resource_constrained: p.resource_constraint() != cedar_policy::ResourceConstraint::Any,
        modifies_existing,
    }
}

fn all_actions_set() -> BTreeSet<String> {
    std::iter::once(ALL_ACTIONS.to_string()).collect()
}

/// Semantic diff of `live` (current, `""` when absent) vs `proposed`.
pub(crate) fn semantic_diff(
    live: &str,
    proposed: &str,
    tiers: &TierResolver<'_>,
) -> CedarSemanticDiff {
    match semantic_diff_inner(live, proposed, tiers) {
        Ok(d) => d,
        Err(reason) => CedarSemanticDiff::unknown(reason),
    }
}

fn semantic_diff_inner(
    live: &str,
    proposed: &str,
    tiers: &TierResolver<'_>,
) -> Result<CedarSemanticDiff, &'static str> {
    let live_set = parse_set(live, "live_policy_unparseable")?;
    let proposed_set = parse_set(proposed, "proposed_policy_unparseable")?;
    let (added, removed) = policy_multiset_diff(&live_set, &proposed_set)?;

    let mut out = CedarSemanticDiff {
        added_permits: Vec::new(),
        removed_permits: Vec::new(),
        added_forbids: Vec::new(),
        removed_forbids: Vec::new(),
        changed_other: 0,
        widens: false,
        narrows: false,
        classification: "no_effect",
        label: "no effect",
        parse_error: None,
    };

    let mut added_used = vec![false; added.len()];
    let mut removed_used = vec![false; removed.len()];

    // Pass 1: same shape, different action list ⇒ an existing statement
    // whose actions were extended and/or reduced.
    let added_shapes: Vec<String> = added
        .iter()
        .map(|p| shape_key(p))
        .collect::<Result<_, _>>()?;
    for (ri, r) in removed.iter().enumerate() {
        let r_shape = shape_key(r)?;
        let Some(ai) = (0..added.len()).find(|&i| !added_used[i] && added_shapes[i] == r_shape)
        else {
            continue;
        };
        added_used[ai] = true;
        removed_used[ri] = true;
        let a = added[ai];
        let (plus, minus) = match (action_set(a), action_set(r)) {
            (Some(an), Some(old)) => (
                an.difference(&old).cloned().collect::<BTreeSet<_>>(),
                old.difference(&an).cloned().collect::<BTreeSet<_>>(),
            ),
            (None, Some(_)) => (all_actions_set(), BTreeSet::new()),
            (Some(_), None) => (BTreeSet::new(), all_actions_set()),
            // Identical shape and both unconstrained ⇒ identical canonical
            // text; cannot be in the diff. Treat defensively as "other".
            (None, None) => {
                out.changed_other += 1;
                continue;
            }
        };
        let is_permit = a.effect() == Effect::Permit;
        if !plus.is_empty() {
            let c = change_for(a, &plus, true, tiers);
            if is_permit {
                out.added_permits.push(c);
            } else {
                out.added_forbids.push(c);
            }
        }
        if !minus.is_empty() {
            let c = change_for(r, &minus, true, tiers);
            if is_permit {
                out.removed_permits.push(c);
            } else {
                out.removed_forbids.push(c);
            }
        }
    }

    // Pass 1b (fix round 1): same effect + action list, one statement's
    // scope contains the other's (unconstrained principal / resource, or no
    // conditions vs some) ⇒ the rule was broadened or restricted.
    for (ri, r) in removed.iter().enumerate() {
        if removed_used[ri] {
            continue;
        }
        let found = (0..added.len()).find_map(|i| {
            if added_used[i] {
                return None;
            }
            match (scope_contains(added[i], r), scope_contains(r, added[i])) {
                (Ok(true), _) => Some((i, true)),
                (_, Ok(true)) => Some((i, false)),
                _ => None,
            }
        });
        let Some((ai, broadened)) = found else {
            continue;
        };
        added_used[ai] = true;
        removed_used[ri] = true;
        let a = added[ai];
        let acts = action_set(a).unwrap_or_else(all_actions_set);
        match (a.effect() == Effect::Permit, broadened) {
            (true, true) => out.added_permits.push(change_for(a, &acts, true, tiers)),
            (true, false) => out.removed_permits.push(change_for(r, &acts, true, tiers)),
            (false, true) => out.added_forbids.push(change_for(a, &acts, true, tiers)),
            (false, false) => out.removed_forbids.push(change_for(r, &acts, true, tiers)),
        }
    }

    // Pass 2: same effect + principal + action list, different conditions /
    // resource / annotations ⇒ changed_other (direction unknown).
    let added_stmts: Vec<String> = added
        .iter()
        .map(|p| statement_key(p))
        .collect::<Result<_, _>>()?;
    for (ri, r) in removed.iter().enumerate() {
        if removed_used[ri] {
            continue;
        }
        let r_stmt = statement_key(r)?;
        if let Some(ai) = (0..added.len()).find(|&i| !added_used[i] && added_stmts[i] == r_stmt) {
            added_used[ai] = true;
            removed_used[ri] = true;
            out.changed_other += 1;
        }
    }

    // Pass 3: whole statements added / removed.
    for (i, a) in added.iter().enumerate() {
        if added_used[i] {
            continue;
        }
        let acts = action_set(a).unwrap_or_else(all_actions_set);
        let c = change_for(a, &acts, false, tiers);
        if a.effect() == Effect::Permit {
            out.added_permits.push(c);
        } else {
            out.added_forbids.push(c);
        }
    }
    for (i, r) in removed.iter().enumerate() {
        if removed_used[i] {
            continue;
        }
        let acts = action_set(r).unwrap_or_else(all_actions_set);
        let c = change_for(r, &acts, false, tiers);
        if r.effect() == Effect::Permit {
            out.removed_permits.push(c);
        } else {
            out.removed_forbids.push(c);
        }
    }

    out.widens = !out.added_permits.is_empty() || !out.removed_forbids.is_empty();
    out.narrows = !out.removed_permits.is_empty() || !out.added_forbids.is_empty();
    let (classification, label) = classify(out.widens, out.narrows, out.changed_other);
    out.classification = classification;
    out.label = label;
    Ok(out)
}

// ───── Unified text diff ─────────────────────────────────────────────────

/// Above this many LCS cells the diff degrades to a whole-file replace hunk.
const MAX_LCS_CELLS: usize = 4_000_000;

/// Plain unified diff (`--- live` / `+++ proposed`, `@@` hunks, `context`
/// lines around each change). Empty string when the texts are equal.
pub(crate) fn unified_diff(before: &str, after: &str, context: usize) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    // ops: (tag, a_idx, b_idx) with tag ' ' | '-' | '+'.
    let ops: Vec<(char, usize, usize)> = if a.len().saturating_mul(b.len()) > MAX_LCS_CELLS {
        let mut v: Vec<(char, usize, usize)> = (0..a.len()).map(|i| ('-', i, 0)).collect();
        v.extend((0..b.len()).map(|j| ('+', a.len(), j)));
        v
    } else {
        lcs_ops(&a, &b)
    };

    let mut out = String::from("--- live\n+++ proposed\n");
    let n = ops.len();
    let mut i = 0;
    while i < n {
        if ops[i].0 == ' ' {
            i += 1;
            continue;
        }
        // Hunk: extend while changes are within 2*context of each other.
        let start = i.saturating_sub(context);
        let mut end = i;
        let mut j = i;
        while j < n {
            if ops[j].0 != ' ' {
                end = j;
                j += 1;
                continue;
            }
            // run of equal lines
            let mut k = j;
            while k < n && ops[k].0 == ' ' {
                k += 1;
            }
            if k < n && k - j <= 2 * context {
                j = k;
            } else {
                break;
            }
        }
        let stop = (end + 1 + context).min(n);
        let (mut a_start, mut b_start, mut a_len, mut b_len) = (None, None, 0usize, 0usize);
        let mut body = String::new();
        for op in &ops[start..stop] {
            match op.0 {
                ' ' => {
                    a_start.get_or_insert(op.1);
                    b_start.get_or_insert(op.2);
                    a_len += 1;
                    b_len += 1;
                    body.push(' ');
                    body.push_str(a[op.1]);
                }
                '-' => {
                    a_start.get_or_insert(op.1);
                    a_len += 1;
                    body.push('-');
                    body.push_str(a[op.1]);
                }
                _ => {
                    b_start.get_or_insert(op.2);
                    b_len += 1;
                    body.push('+');
                    body.push_str(b[op.2]);
                }
            }
            body.push('\n');
        }
        let a_from = if a_len == 0 {
            a_start.unwrap_or(0)
        } else {
            a_start.unwrap_or(0) + 1
        };
        let b_from = if b_len == 0 {
            b_start.unwrap_or(0)
        } else {
            b_start.unwrap_or(0) + 1
        };
        out.push_str(&format!("@@ -{a_from},{a_len} +{b_from},{b_len} @@\n"));
        out.push_str(&body);
        i = stop;
    }
    out
}

fn lcs_ops(a: &[&str], b: &[&str]) -> Vec<(char, usize, usize)> {
    let (n, m) = (a.len(), b.len());
    // dp[i][j] = LCS length of a[i..], b[j..]
    let w = m + 1;
    let mut dp = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * w + j] = if a[i] == b[j] {
                dp[(i + 1) * w + j + 1] + 1
            } else {
                dp[(i + 1) * w + j].max(dp[i * w + j + 1])
            };
        }
    }
    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', i, j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * w + j] >= dp[i * w + j + 1] {
            ops.push(('-', i, j));
            i += 1;
        } else {
            ops.push(('+', i, j));
            j += 1;
        }
    }
    while i < n {
        ops.push(('-', i, j));
        i += 1;
    }
    while j < m {
        ops.push(('+', i, j));
        j += 1;
    }
    ops
}

// ───── Revision review (baseline resolution) ─────────────────────────────

/// Revision states in which the change has not been applied yet: the diff
/// is computed against the CURRENT live policy (what apply would replace).
pub(crate) fn is_pending_state(state: &str) -> bool {
    matches!(
        state,
        "draft" | "validating" | "simulating" | "awaiting_approval" | "approved"
    )
}

/// The Cedar text a CedarPolicy revision installs (`""` for `delete`).
pub(crate) fn proposed_text(payload: &serde_json::Value) -> Option<String> {
    match payload.get("op").and_then(serde_json::Value::as_str) {
        Some("delete") => Some(String::new()),
        Some(_) => payload
            .get("policy")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        None => None,
    }
}

/// SHA-256 hex of the text the bundle builder hashes for an agent's policy
/// (`policies.rs::compute_policy_hash` — absent row ⇒ empty text).
pub(crate) fn bundle_policy_hash(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Fingerprint → policy text of every CedarPolicy proposal recorded for
/// `(tenant, carrier agent)` (most recent 500), plus the live text. Used to
/// recover the text a historical revision replaced from its submit-time
/// `base_policy_sha256`.
#[derive(Debug, Default, Clone)]
pub(crate) struct PriorTexts(HashMap<String, String>);

impl PriorTexts {
    pub(crate) async fn load(pool: &sqlx::PgPool, tenant_id: Uuid, agent_id: Uuid) -> Self {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT manifest_yaml FROM agent_revisions \
             WHERE tenant_id = $1 AND agent_id = $2 \
               AND manifest_yaml LIKE 'lupid_internal:%' \
             ORDER BY submitted_at DESC LIMIT 500",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "prior Cedar texts lookup failed; historical diffs unavailable");
            Vec::new()
        });
        let mut map = HashMap::new();
        for yaml in rows {
            let Ok(env) = agentum_revisions::parse_lupid_internal_envelope(&yaml) else {
                continue;
            };
            if env.diff_class != agentum_revisions::ProposedDiffClass::CedarPolicy {
                continue;
            }
            if let Some(text) = proposed_text(&env.diff_payload) {
                if !text.is_empty() {
                    map.entry(policy_fingerprint(Some(&text))).or_insert(text);
                }
            }
        }
        Self(map)
    }
}

/// Everything the review surfaces need about one CedarPolicy revision.
#[derive(Debug, Clone)]
pub(crate) struct CedarReview {
    /// `op` of the payload (`update` / `delete` / `load_inline` / …).
    pub op: String,
    /// The agent whose `cedar_policies` row the revision writes.
    pub target_agent: String,
    /// `live_policy` | `previous_revision` | `empty` | `unavailable`.
    pub baseline: &'static str,
    pub before: Option<String>,
    pub after: String,
    /// Pending revision only: the live row changed since submit (apply
    /// would be refused as stale — re-propose).
    pub live_changed_since_submit: Option<bool>,
    pub semantic: CedarSemanticDiff,
}

/// Is `row` a CedarPolicy console-edit revision? Returns its envelope.
pub(crate) fn cedar_envelope(
    row: &agentum_revisions::dao::agent_revisions::AgentRevision,
) -> Option<agentum_revisions::LupidInternalEnvelope> {
    if !row
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:")
    {
        return None;
    }
    let env = agentum_revisions::parse_lupid_internal_envelope(&row.manifest_yaml).ok()?;
    (env.diff_class == agentum_revisions::ProposedDiffClass::CedarPolicy).then_some(env)
}

/// Per-tenant tier resolver inputs (overrides). Error ⇒ catalog only is NOT
/// used (fail closed: the tier column would understate risk), the semantic
/// diff reports `unknown`.
pub(crate) async fn load_overrides(
    state: &AppState,
    tenant_id: &str,
) -> Option<HashMap<String, agentum_llm_filter::Tier>> {
    crate::shell_tiers::load_override_map(&state.workspaces_pg_pool, tenant_id)
        .await
        .map_err(|e| tracing::warn!(tenant_id, error = %e, "override map load failed"))
        .ok()
}

/// Per-request cache of live policy reads keyed by `(tenant, agent)`.
pub(crate) type LiveCache = HashMap<(String, String), Result<Option<String>, String>>;

/// Build the review of a CedarPolicy revision. `prior` resolves the text a
/// historical revision replaced; `overrides` = `None` ⇒ tiers unavailable;
/// `live_cache` dedups live-policy reads across rows of one request.
pub(crate) async fn resolve_review(
    state: &AppState,
    row: &agentum_revisions::dao::agent_revisions::AgentRevision,
    envelope: &agentum_revisions::LupidInternalEnvelope,
    prior: &PriorTexts,
    overrides: Option<&HashMap<String, agentum_llm_filter::Tier>>,
    live_cache: &mut LiveCache,
) -> CedarReview {
    let payload = &envelope.diff_payload;
    let op = payload
        .get("op")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let target_agent = cedar_target_agent(row.agent_id, payload);
    let tenant = row.tenant_id.to_string();
    let base_fp = payload
        .get(BASE_POLICY_FINGERPRINT_KEY)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    let Some(after) = proposed_text(payload) else {
        return CedarReview {
            op,
            target_agent,
            baseline: "unavailable",
            before: None,
            after: String::new(),
            live_changed_since_submit: None,
            semantic: CedarSemanticDiff::unknown("proposed_policy_missing"),
        };
    };

    let key = (tenant.clone(), target_agent.clone());
    let live: Result<Option<String>, String> = match live_cache.get(&key) {
        Some(v) => v.clone(),
        None => {
            let v = state
                .policy
                .store()
                .get_policy(&tenant, &target_agent)
                .await
                .map(|p| p.map(|p| p.cedar_source))
                .map_err(|e| e.to_string());
            live_cache.insert(key, v.clone());
            v
        }
    };

    let (baseline, before, live_changed) = if is_pending_state(&row.state) {
        match &live {
            Ok(text) => {
                let changed = base_fp
                    .as_deref()
                    .map(|b| b != policy_fingerprint(text.as_deref()));
                (
                    "live_policy",
                    Some(text.clone().unwrap_or_default()),
                    changed,
                )
            }
            Err(_) => ("unavailable", None, None),
        }
    } else {
        match base_fp.as_deref() {
            Some(ABSENT_POLICY_FINGERPRINT) => ("empty", Some(String::new()), None),
            Some(fp) => match prior.0.get(fp) {
                Some(text) => ("previous_revision", Some(text.clone()), None),
                None => match &live {
                    Ok(Some(text)) if policy_fingerprint(Some(text)) == fp => {
                        ("previous_revision", Some(text.clone()), None)
                    }
                    _ => ("unavailable", None, None),
                },
            },
            None => ("unavailable", None, None),
        }
    };

    let semantic = match (&before, overrides) {
        (Some(b), Some(ov)) => {
            let cfg = crate::routes::endpoint_observed_commands::central_shell_tool_config();
            let tiers = TierResolver::with_overrides(&cfg, ov.clone());
            semantic_diff(b, &after, &tiers)
        }
        (Some(_), None) => CedarSemanticDiff::unknown("tier_overrides_unavailable"),
        (None, _) => CedarSemanticDiff::unknown(if is_pending_state(&row.state) {
            "live_policy_unavailable"
        } else {
            "baseline_unavailable"
        }),
    };

    CedarReview {
        op,
        target_agent,
        baseline,
        before,
        after,
        live_changed_since_submit: live_changed,
        semantic,
    }
}

// ───── Live on devices ───────────────────────────────────────────────────

/// One endpoint device bound to the revision's agent.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceLiveWire {
    pub device_id: String,
    pub hostname: Option<String>,
    pub agent_id: String,
    /// The last bundle central served for this agent carried exactly this
    /// revision's policy (the device FETCHED it — not an apply ack).
    pub fetched: bool,
    /// Device heartbeat (`devices.last_heartbeat_at`).
    pub last_seen: Option<String>,
    /// When central last served this agent's enforcement bundle.
    pub bundle_fetched_at: Option<String>,
    /// SHA-256 of the agent policy text in that bundle (`policy_hash`).
    pub reported_bundle_hash: Option<String>,
    /// Always `bundle_fetch`: the endpoint does not report back which Cedar
    /// policy it applied; central records what it SERVED on each pull.
    pub signal: &'static str,
}

/// What a device must have fetched for a revision to count as live on it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum LiveExpectation<'a> {
    /// A Cedar policy revision: the last served bundle's `policy_hash`.
    PolicyHash(&'a str),
    /// A governance-posture revision: a bundle carrying `posture` (`""` =
    /// no per-agent override) served at or after the switch went live.
    Posture {
        posture: &'a str,
        since: chrono::DateTime<chrono::Utc>,
    },
}

impl LiveExpectation<'_> {
    /// Whether a served bundle (`served_hash`, `served_posture`, served at
    /// `served_at`) satisfies this expectation. Unknown ⇒ `false`.
    pub(crate) fn fetched(
        &self,
        served_hash: Option<&str>,
        served_posture: Option<&str>,
        served_at: Option<&str>,
    ) -> bool {
        match *self {
            LiveExpectation::PolicyHash(h) => served_hash == Some(h),
            LiveExpectation::Posture { posture, since } => {
                // A stamp written before migration 231 carries no posture
                // (NULL ⇒ None): unknown, never "fetched".
                let Some(served_posture) = served_posture else {
                    return false;
                };
                let at = served_at.and_then(crate::routes::agents::parse_db_timestamp);
                served_posture == posture && at.is_some_and(|t| t >= since)
            }
        }
    }
}

/// Explains what [`DeviceLiveWire::fetched`] means (rendered by the UI).
pub(crate) const LIVE_SIGNAL_NOTE: &str =
    "The endpoint does not report the Cedar policy it enforces. \
\"Fetched\" means the last policy bundle central served for this agent carried this exact \
policy, i.e. the device fetched this policy. A policy-decision sidecar pulling the same \
agent's bundle also counts as a fetch.";

/// [`LIVE_SIGNAL_NOTE`] for a governance-posture revision.
pub(crate) const POSTURE_LIVE_SIGNAL_NOTE: &str =
    "The endpoint does not report the posture it enforces. \
\"Fetched\" means central served this agent a policy bundle carrying the new posture after \
the switch went live, i.e. the device fetched it.";

/// Devices bound to `agent_id` in `tenant_id` with their last bundle fetch,
/// compared against `expected`.
pub(crate) async fn live_on_devices(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    expected: LiveExpectation<'_>,
) -> Result<Vec<DeviceLiveWire>, sqlx::Error> {
    // AnyPool cannot decode SQL NULL into Option<String>: COALESCE to ''
    // and map empty back to None. The posture keeps NULL distinct from ''
    // ('' is a real value: "no per-agent override") via a 0/1 flag.
    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, String, String, String, String, i32)> = sqlx::query_as(
        "SELECT d.device_id, COALESCE(d.machine_hostname, ''), \
                    COALESCE(CAST(d.last_heartbeat_at AS TEXT), ''), \
                    COALESCE(a.bundle_served_at, ''), COALESCE(a.bundle_served_policy_hash, ''), \
                    COALESCE(a.bundle_served_posture, ''), \
                    CASE WHEN a.bundle_served_posture IS NULL THEN 0 ELSE 1 END \
             FROM agents a JOIN devices d \
               ON d.device_id = a.device_id AND d.tenant_id = a.tenant_id \
             WHERE a.agent_id = $1 AND a.tenant_id = $2 \
               AND COALESCE(d.status, 'active') <> 'terminated' \
             ORDER BY d.device_id",
    )
    .bind(agent_id)
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(device_id, hostname, last_seen, fetched_at, hash, posture, has_posture)| {
                let opt = |v: String| (!v.is_empty()).then_some(v);
                let posture = (has_posture != 0).then_some(posture);
                (
                    device_id,
                    opt(hostname),
                    opt(last_seen),
                    opt(fetched_at),
                    opt(hash),
                    posture,
                )
            },
        )
        .map(
            |(device_id, hostname, last_seen, fetched_at, hash, posture)| DeviceLiveWire {
                fetched: expected.fetched(
                    hash.as_deref(),
                    posture.as_deref(),
                    fetched_at.as_deref(),
                ),
                device_id,
                hostname,
                agent_id: agent_id.to_string(),
                last_seen,
                bundle_fetched_at: fetched_at,
                reported_bundle_hash: hash,
                signal: "bundle_fetch",
            },
        )
        .collect())
}

/// The posture a served bundle carried, as recorded in
/// `agents.bundle_served_posture`: the override (`observe` / `enforce`), or
/// `""` when the bundle carried none (`governance_posture: null` — the agent
/// inherits). Never NULL: NULL in the column means "no stamp yet" (pre-231),
/// which must stay distinguishable from "no override served".
pub(crate) fn bundle_served_posture(bundle: &serde_json::Value) -> String {
    bundle
        .get("governance_posture")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// Minimum age of the `bundle_served_at` stamp before an unchanged hash is
/// re-stamped (the proxy pulls every ~30 s; don't write on every pull).
const BUNDLE_SERVED_RESTAMP_SECS: i64 = 300;

/// Record that central served `agent_id`'s enforcement bundle whose agent
/// policy hashes to `policy_hash` and whose `governance_posture` is
/// `posture` (`None` = no per-agent override; service bundle pulls). Writes
/// only when the hash or posture changed or the stamp is older than 5
/// minutes. Best-effort: errors are logged, never surfaced. Returns whether
/// a row was written.
pub(crate) async fn record_bundle_served(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    policy_hash: &str,
    posture: Option<&str>,
) -> bool {
    let now = chrono::Utc::now();
    let stale_before = (now - chrono::Duration::seconds(BUNDLE_SERVED_RESTAMP_SECS)).to_rfc3339();
    match sqlx::query(
        "UPDATE agents SET bundle_served_at = $1, bundle_served_policy_hash = $2, \
                bundle_served_posture = $6 \
         WHERE agent_id = $3 AND tenant_id = $4 \
           AND (bundle_served_policy_hash IS DISTINCT FROM $2 \
                OR bundle_served_posture IS DISTINCT FROM $6 \
                OR bundle_served_at IS NULL \
                OR CAST(bundle_served_at AS TIMESTAMPTZ) < CAST($5 AS TIMESTAMPTZ))",
    )
    .bind(now.to_rfc3339())
    .bind(policy_hash)
    .bind(agent_id)
    .bind(tenant_id)
    .bind(stale_before)
    .bind(posture.unwrap_or(""))
    .execute(&state.pool)
    .await
    {
        Ok(r) => r.rows_affected() > 0,
        Err(e) => {
            tracing::warn!(agent_id, error = %e, "record_bundle_served failed (non-fatal)");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_llm_filter::{CatalogEntry, Tier};

    const AGENT: &str = "11111111-1111-1111-1111-111111111111";

    fn cfg() -> agentum_llm_filter::ShellToolConfig {
        crate::routes::endpoint_observed_commands::central_shell_tool_config()
    }
    fn action_where(pred: impl Fn(&CatalogEntry) -> bool) -> String {
        let e = agentum_llm_filter::catalog_entries()
            .find(|e| pred(e))
            .expect("catalog entry");
        format!("tool:bash:{}", e.action_suffix())
    }
    fn low() -> String {
        action_where(|e| e.tier == Tier::Low && !e.hard_floor)
    }
    fn low2() -> String {
        let first = low();
        agentum_llm_filter::catalog_entries()
            .filter(|e| e.tier == Tier::Low && !e.hard_floor)
            .map(|e| format!("tool:bash:{}", e.action_suffix()))
            .find(|a| *a != first)
            .expect("second low")
    }
    fn floor() -> String {
        action_where(|e| e.hard_floor)
    }
    fn pinned(actions: &[String]) -> String {
        let list: Vec<String> = actions
            .iter()
            .map(|a| format!("Agentum::Action::\"{a}\""))
            .collect();
        format!(
            "permit(principal == Agentum::Agent::\"{AGENT}\", action in [{}], resource);\n",
            list.join(", ")
        )
    }
    const BASE: &str = "permit(principal, action in [Agentum::Action::\"tool:bash\"], resource);\nforbid(principal, action == Agentum::Action::\"tool:bash:rm\", resource);\n";

    fn diff(live: &str, proposed: &str) -> CedarSemanticDiff {
        let c = cfg();
        let tiers = TierResolver::catalog_only(&c);
        semantic_diff(live, proposed, &tiers)
    }

    #[test]
    fn added_permit_widens_with_tiers() {
        let d = diff(BASE, &format!("{BASE}{}", pinned(&[low()])));
        assert_eq!(d.classification, "widens");
        assert_eq!(d.label, "widens access");
        assert!(d.widens && !d.narrows);
        assert_eq!(d.added_permits.len(), 1);
        let p = &d.added_permits[0];
        assert_eq!(p.principal_agent_id.as_deref(), Some(AGENT));
        assert!(!p.modifies_existing);
        assert_eq!(p.actions[0].action, low());
        assert_eq!(p.actions[0].tier, Some("low"));
        assert_eq!(p.actions[0].tier_source, Some("catalog"));
        assert!(!p.actions[0].hard_floor);
        assert_eq!(d.bucket_counts(), (1, 0, 0));
    }

    #[test]
    fn extending_pinned_permit_lists_only_new_actions() {
        let live = format!("{BASE}{}", pinned(&[low()]));
        let proposed = format!("{BASE}{}", pinned(&[low(), low2()]));
        let d = diff(&live, &proposed);
        assert_eq!(d.classification, "widens");
        assert_eq!(d.added_permits.len(), 1);
        assert!(d.added_permits[0].modifies_existing);
        let acts: Vec<&str> = d.added_permits[0]
            .actions
            .iter()
            .map(|a| a.action.as_str())
            .collect();
        assert_eq!(acts, vec![low2().as_str()]);
        assert!(d.removed_permits.is_empty());
    }

    #[test]
    fn reducing_pinned_permit_narrows() {
        let live = format!("{BASE}{}", pinned(&[low(), low2()]));
        let proposed = format!("{BASE}{}", pinned(&[low()]));
        let d = diff(&live, &proposed);
        assert_eq!(d.classification, "narrows");
        assert_eq!(d.removed_permits.len(), 1);
        assert!(d.removed_permits[0].modifies_existing);
    }

    #[test]
    fn removed_forbid_widens_and_added_forbid_narrows() {
        let without_forbid =
            "permit(principal, action in [Agentum::Action::\"tool:bash\"], resource);\n";
        let d = diff(BASE, without_forbid);
        assert_eq!(d.classification, "widens");
        assert_eq!(d.removed_forbids.len(), 1);
        assert_eq!(d.removed_forbids[0].actions[0].action, "tool:bash:rm");
        assert_eq!(d.removed_forbids[0].principal, "any principal");

        let d = diff(without_forbid, BASE);
        assert_eq!(d.classification, "narrows");
        assert_eq!(d.added_forbids.len(), 1);
    }

    #[test]
    fn add_permit_and_remove_forbid_together_is_mixed_only_when_narrowing_too() {
        // widening + narrowing at once ⇒ mixed
        let live = format!("{BASE}{}", pinned(&[low()]));
        let proposed = format!(
            "permit(principal, action in [Agentum::Action::\"tool:bash\"], resource);\nforbid(principal, action == Agentum::Action::\"tool:bash:cat\", resource);\n{}",
            pinned(&[low()])
        );
        let d = diff(&live, &proposed);
        // rm forbid removed (widens), cat forbid added (narrows) — same shape
        // so it is one existing forbid whose action changed.
        assert!(d.widens && d.narrows, "{d:?}");
        assert_eq!(d.classification, "mixed");
    }

    #[test]
    fn changed_condition_is_changed_other_and_mixed() {
        let cond = |v: u8| {
            format!(
                "permit(principal == Agentum::Agent::\"{AGENT}\", action in [Agentum::Action::\"{}\"], resource) when {{ context.x == {v} }};\n",
                low()
            )
        };
        let (live, proposed) = (cond(1), cond(2));
        let d = diff(&live, &proposed);
        assert_eq!(d.changed_other, 1, "{d:?}");
        assert!(!d.widens && !d.narrows);
        assert_eq!(d.classification, "mixed");
        assert_eq!(d.bucket_counts(), (0, 0, 1));
    }

    #[test]
    fn reformatting_is_no_effect() {
        let reformatted = BASE.replace(", resource", ",\n    resource");
        let d = diff(BASE, &format!("// comment\n{reformatted}"));
        assert_eq!(d.classification, "no_effect");
        assert_eq!(d.label, "no effect");
        assert_eq!(d.bucket_counts(), (0, 0, 1));
    }

    #[test]
    fn parse_error_is_unknown_never_no_effect() {
        let d = diff(BASE, "permit(principal, action");
        assert_eq!(d.classification, "unknown");
        assert_eq!(
            d.parse_error.as_deref(),
            Some("proposed_policy_unparseable")
        );
        assert!(!d.widens && !d.narrows);
        let d = diff("garbage(", BASE);
        assert_eq!(d.parse_error.as_deref(), Some("live_policy_unparseable"));
    }

    #[test]
    fn hard_floor_and_unconstrained_actions_are_flagged() {
        let d = diff("", &pinned(&[floor()]));
        assert!(d.added_permits[0].actions[0].hard_floor);
        let d = diff("", "permit(principal, action, resource);\n");
        assert_eq!(d.added_permits[0].actions[0].action, ALL_ACTIONS);
        assert_eq!(d.added_permits[0].principal, "any principal");
    }

    /// Fix round 1 (I1): umbrella / wildcard / unconstrained grants are the
    /// broadest — always tier High and flagged `all_commands`.
    #[test]
    fn umbrella_and_wildcard_actions_are_high_all_commands() {
        for (policy, action) in [
            (
                "permit(principal, action == Agentum::Action::\"tool:bash\", resource);\n",
                "tool:bash",
            ),
            (
                "permit(principal, action == Agentum::Action::\"tool:bash:*\", resource);\n",
                "tool:bash:*",
            ),
            (
                "permit(principal, action == Agentum::Action::\"tool:bash:git:*\", resource);\n",
                "tool:bash:git:*",
            ),
            ("permit(principal, action, resource);\n", ALL_ACTIONS),
        ] {
            let d = diff("", policy);
            let a = serde_json::to_value(&d.added_permits[0].actions[0]).unwrap();
            assert_eq!(a["action"], action, "{a}");
            assert_eq!(a["tier"], "high", "{a}");
            assert_eq!(a["all_commands"], true, "{a}");
            assert_eq!(d.classification, "widens");
        }
        // A concrete sub-action is not an umbrella.
        let d = diff("", &pinned(&[low()]));
        let a = serde_json::to_value(&d.added_permits[0].actions[0]).unwrap();
        assert_eq!(a["all_commands"], false, "{a}");
    }

    /// Fix round 1: widening a permit's principal or dropping its condition
    /// is a widening (not "mixed") when nothing is narrowed.
    #[test]
    fn principal_widening_and_condition_removal_widen() {
        let pinned_low = pinned(&[low()]);
        let any_low = format!(
            "permit(principal, action in [Agentum::Action::\"{}\"], resource);\n",
            low()
        );
        let d = diff(&pinned_low, &any_low);
        assert_eq!(d.classification, "widens", "{d:?}");
        assert_eq!(d.changed_other, 0);
        assert_eq!(d.added_permits.len(), 1);
        assert!(d.added_permits[0].modifies_existing);
        assert_eq!(d.added_permits[0].principal, "any principal");
        assert!(d.removed_permits.is_empty());

        let conditional = format!(
            "permit(principal == Agentum::Agent::\"{AGENT}\", action in [Agentum::Action::\"{}\"], resource) when {{ context.x == 1 }};\n",
            low()
        );
        let d = diff(&conditional, &pinned_low);
        assert_eq!(d.classification, "widens", "{d:?}");
        assert!(!d.added_permits[0].conditional);
        // The reverse (adding a condition / pinning the principal) narrows.
        assert_eq!(diff(&pinned_low, &conditional).classification, "narrows");
        assert_eq!(diff(&any_low, &pinned_low).classification, "narrows");
        // A forbid whose scope is narrowed widens access.
        let forbid_any =
            "forbid(principal, action == Agentum::Action::\"tool:bash:rm\", resource);\n";
        let forbid_pinned = format!(
            "forbid(principal == Agentum::Agent::\"{AGENT}\", action == Agentum::Action::\"tool:bash:rm\", resource);\n"
        );
        assert_eq!(diff(forbid_any, &forbid_pinned).classification, "widens");
        assert_eq!(diff(&forbid_pinned, forbid_any).classification, "narrows");
    }

    #[test]
    fn override_tier_source_is_reported() {
        let c = cfg();
        let medium = action_where(|e| e.tier == Tier::Medium && !e.hard_floor);
        let mut ov = HashMap::new();
        ov.insert(medium.clone(), Tier::Low);
        let tiers = TierResolver::with_overrides(&c, ov);
        let d = semantic_diff("", &pinned(&[medium]), &tiers);
        assert_eq!(d.added_permits[0].actions[0].tier, Some("low"));
        assert_eq!(d.added_permits[0].actions[0].tier_source, Some("override"));
    }

    #[test]
    fn unified_diff_shapes() {
        assert_eq!(unified_diff("a\nb\n", "a\nb\n", 3), "");
        let u = unified_diff("a\nb\nc\n", "a\nB\nc\nd\n", 1);
        assert!(
            u.starts_with("--- live\n+++ proposed\n@@ -1,3 +1,4 @@\n"),
            "{u}"
        );
        assert!(u.contains("\n-b\n+B\n"), "{u}");
        assert!(u.ends_with("+d\n"), "{u}");
        let u = unified_diff("", "x\n", 3);
        assert!(u.contains("@@ -0,0 +1,1 @@\n+x\n"), "{u}");
        // Two far-apart changes ⇒ two hunks.
        let before: String = (0..20).map(|i| format!("l{i}\n")).collect();
        let after = before.replace("l1\n", "L1\n").replace("l18\n", "L18\n");
        let u = unified_diff(&before, &after, 2);
        assert_eq!(u.matches("@@ ").count(), 2, "{u}");
    }

    #[test]
    fn proposed_text_per_op() {
        assert_eq!(
            proposed_text(&serde_json::json!({"op":"delete"})).as_deref(),
            Some("")
        );
        assert_eq!(
            proposed_text(&serde_json::json!({"op":"update","policy":"x"})).as_deref(),
            Some("x")
        );
        assert_eq!(proposed_text(&serde_json::json!({"op":"update"})), None);
        assert_eq!(bundle_policy_hash(""), policy_fingerprint(Some("")));
    }

    #[test]
    fn pending_states() {
        assert!(is_pending_state("awaiting_approval"));
        assert!(is_pending_state("approved"));
        assert!(!is_pending_state("live"));
        assert!(!is_pending_state("superseded"));
    }
}
