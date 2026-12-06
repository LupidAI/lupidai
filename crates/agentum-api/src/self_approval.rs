//! Task D — single-operator low-risk self-approval gate.
//!
//! Owner decision (2026-10-07): with the tenant setting
//! `allow_self_approve_low_risk_shell` ON, an Owner/TenantSuperAdmin may
//! approve their OWN revision only if the change the SERVER recomputes at
//! approve time consists solely of ADDED plain `permit` statements whose
//! actions are all effective-Low shell sub-actions
//! (`tool:<shell>:<bin>[:<verb>]`, override-aware, never hard floor, never a
//! chain-risk bin — git / kubectl / env / printenv / jq). No
//! removals, no forbid changes, nothing else. A non-hard-floor shell catalog
//! override revision (`ShellCatalogOverride`) is likewise self-approvable.
//! Everything else keeps the normal two-person flow.
//!
//! Nothing stored at submit time is trusted for eligibility: the diff is
//! recomputed from the CURRENT live policy row vs the proposed text. The only
//! submit-time datum used is the live-policy fingerprint
//! (`base_policy_sha256`) — and only to make the check STRICTER: if the live
//! row changed since submit, the revision is not self-approvable.
//!
//! Any parse failure, missing datum or lookup error ⇒ NOT eligible
//! (fail-closed; the caller falls back to the strict SoD path).

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use agentum_revisions::approval::AttestationClass;
use agentum_revisions::{parse_lupid_internal_envelope, ProposedDiffClass};
use cedar_policy::{
    ActionConstraint, Effect, EntityUid, Policy, PolicySet, PrincipalConstraint, ResourceConstraint,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::middleware::{OperatorIdentity, OperatorRole};
use crate::shell_tiers::{is_concrete_shell_sub_action, TierResolver};
use crate::state::AppState;
use agentum_llm_filter::Tier;

/// Cedar entity type of every action id the engine evaluates.
const ACTION_ENTITY_TYPE: &str = "Agentum::Action";

/// Cedar entity type of agent principals.
const AGENT_ENTITY_TYPE: &str = "Agentum::Agent";

/// Fingerprint of a missing live policy row.
pub(crate) const ABSENT_POLICY_FINGERPRINT: &str = "absent";

/// Key under which the policy-write handlers persist the live-policy
/// fingerprint at submit time (CedarPolicy `diff_payload`).
pub(crate) const BASE_POLICY_FINGERPRINT_KEY: &str = "base_policy_sha256";

/// Hex SHA-256 of a live policy source, or [`ABSENT_POLICY_FINGERPRINT`].
pub(crate) fn policy_fingerprint(source: Option<&str>) -> String {
    match source {
        Some(s) => hex::encode(Sha256::digest(s.as_bytes())),
        None => ABSENT_POLICY_FINGERPRINT.to_string(),
    }
}

/// Fingerprint of an agent's live operator-authored Cedar row. `Err` on a
/// store failure (callers treat that as "not eligible").
pub(crate) async fn live_policy_fingerprint(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Result<String, String> {
    state
        .policy
        .store()
        .get_policy(tenant_id, agent_id)
        .await
        .map(|p| policy_fingerprint(p.as_ref().map(|p| p.cedar_source.as_str())))
        .map_err(|e| e.to_string())
}

/// The agent whose `cedar_policies` row a CedarPolicy revision writes:
/// the tenant-wide inline slot for `load_inline`, else the carrier agent.
pub(crate) fn cedar_target_agent(agent_id: Uuid, payload: &serde_json::Value) -> String {
    match (
        payload.get("op").and_then(serde_json::Value::as_str),
        payload
            .get("inline_agent_id")
            .and_then(serde_json::Value::as_str),
    ) {
        (Some("load_inline"), Some(inline)) => inline.to_string(),
        _ => agent_id.to_string(),
    }
}

/// Fix round 1 compare-and-swap: the CURRENT live row of the revision's
/// target agent must still match the fingerprint recorded at submit
/// (`base_policy_sha256`). Missing / null baseline or a store error ⇒ refuse.
pub(crate) async fn cedar_base_matches(
    state: &AppState,
    tenant_id: &str,
    agent_id: Uuid,
    payload: &serde_json::Value,
) -> Result<(), &'static str> {
    payload
        .get(BASE_POLICY_FINGERPRINT_KEY)
        .and_then(serde_json::Value::as_str)
        .ok_or("no_submit_time_baseline")?;
    let target = cedar_target_agent(agent_id, payload);
    let live = live_policy_fingerprint(state, tenant_id, &target)
        .await
        .map_err(|_| "live_policy_unavailable")?;
    cedar_base_matches_fingerprint(payload, &live)
}

/// Pure half of [`cedar_base_matches`]: compare a live-row fingerprint
/// (from [`policy_fingerprint`]) against the submit-time baseline. Used by
/// the apply-time CAS, which reads the live row `FOR UPDATE` itself.
pub(crate) fn cedar_base_matches_fingerprint(
    payload: &serde_json::Value,
    live_fingerprint: &str,
) -> Result<(), &'static str> {
    let base = payload
        .get(BASE_POLICY_FINGERPRINT_KEY)
        .and_then(serde_json::Value::as_str)
        .ok_or("no_submit_time_baseline")?;
    if live_fingerprint == base {
        Ok(())
    } else {
        Err("live_policy_changed_since_submit")
    }
}

/// Fix round 1 compare-and-swap for `ShellCatalogOverride`: the tenant's
/// override row for the action must be unchanged since the proposal
/// (`base_override`).
pub(crate) async fn override_base_matches(
    state: &AppState,
    tenant_id: &str,
    payload: &serde_json::Value,
) -> Result<(), &'static str> {
    let action = payload
        .get("action")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing_override_action")?;
    payload
        .get("base_override")
        .and_then(serde_json::Value::as_str)
        .ok_or("no_submit_time_baseline")?;
    let row = crate::shell_tiers::get_override(&state.workspaces_pg_pool, tenant_id, action)
        .await
        .map_err(|_| "overrides_unavailable")?;
    override_base_matches_row(payload, row.as_ref())
}

/// Pure half of [`override_base_matches`]: compare the (already read, e.g.
/// row-locked) override row against the proposal-time baseline.
pub(crate) fn override_base_matches_row(
    payload: &serde_json::Value,
    row: Option<&crate::shell_tiers::ShellCatalogOverrideRow>,
) -> Result<(), &'static str> {
    let base = payload
        .get("base_override")
        .and_then(serde_json::Value::as_str)
        .ok_or("no_submit_time_baseline")?;
    if override_fingerprint(row) == base {
        Ok(())
    } else {
        Err("override_changed_since_submit")
    }
}

/// Proven-eligible Cedar change: the sorted, de-duplicated actions added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EligibleAdditions {
    pub added_actions: Vec<String>,
    pub added_policies: usize,
}

/// Canonical text of a policy: its JSON EST with object keys sorted
/// recursively (independent of formatting, comments and policy ids).
pub(crate) fn canonical(policy: &Policy) -> Result<String, &'static str> {
    let v = policy.to_json().map_err(|_| "policy_not_serializable")?;
    Ok(sorted_json(&v))
}

pub(crate) fn sorted_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::Value::String(k.clone()),
                        sorted_json(&m[k.as_str()])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(sorted_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

pub(crate) fn parse_set(src: &str, which: &'static str) -> Result<PolicySet, &'static str> {
    let set = PolicySet::from_str(src).map_err(|_| which)?;
    if set.templates().next().is_some() || set.policies().any(|p| !p.is_static()) {
        return Err("templates_present");
    }
    Ok(set)
}

/// Multiset difference of two policy sets by canonical text (formatting,
/// comments and policy ids ignored). Returns `(added, removed)`: policies of
/// `proposed` not matched in `live`, and policies of `live` not matched in
/// `proposed`. A CHANGED policy shows up as one removal + one addition.
/// Shared by the self-approval gate and the Task I review diff.
pub(crate) fn policy_multiset_diff<'p>(
    live_set: &'p PolicySet,
    proposed_set: &'p PolicySet,
) -> Result<(Vec<&'p Policy>, Vec<&'p Policy>), &'static str> {
    let mut remaining: HashMap<String, usize> = HashMap::new();
    for p in live_set.policies() {
        *remaining.entry(canonical(p)?).or_insert(0) += 1;
    }
    let mut added: Vec<&Policy> = Vec::new();
    for p in proposed_set.policies() {
        let key = canonical(p)?;
        match remaining.get_mut(&key) {
            Some(n) if *n > 0 => *n -= 1,
            _ => added.push(p),
        }
    }
    let mut removed: Vec<&Policy> = Vec::new();
    for p in live_set.policies() {
        let key = canonical(p)?;
        if let Some(n) = remaining.get_mut(&key) {
            if *n > 0 {
                *n -= 1;
                removed.push(p);
            }
        }
    }
    Ok((added, removed))
}

/// Action UIDs of a plain agent-pinned permit:
/// `permit(principal == Agentum::Agent::"<agent_id>", action (== A | in [..]), resource);`
/// with no annotations and no `when`/`unless`. `Err(reason)` names the first
/// violated property (stable machine strings, see module docs).
fn pinned_permit_actions(p: &Policy, agent_id: &str) -> Result<Vec<EntityUid>, &'static str> {
    if p.effect() != Effect::Permit {
        return Err("adds_forbid");
    }
    if p.annotations().next().is_some() {
        return Err("annotated_policy");
    }
    let est = p.to_json().map_err(|_| "policy_not_serializable")?;
    let unconditional = est
        .get("conditions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(Vec::is_empty);
    if !unconditional {
        return Err("has_conditions");
    }
    // Fix round 1: the tenant PolicySet merges every agent's rows, so an
    // unconstrained `principal` would grant EVERY agent in the tenant.
    // An added permit must be pinned to exactly this revision's agent.
    match p.principal_constraint() {
        PrincipalConstraint::Eq(uid)
            if uid.type_name().to_string() == AGENT_ENTITY_TYPE
                && uid.id().unescaped() == agent_id => {}
        _ => return Err("principal_not_this_agent"),
    }
    if p.resource_constraint() != ResourceConstraint::Any {
        return Err("resource_constrained");
    }
    match p.action_constraint() {
        ActionConstraint::Eq(uid) => Ok(vec![uid]),
        ActionConstraint::In(uids) if !uids.is_empty() => Ok(uids),
        _ => Err("action_unconstrained"),
    }
}

/// Structural (tier-independent) part of the semantic diff: the change must
/// consist solely of ADDED agent-pinned plain permits, or of WIDENING an
/// existing agent-pinned plain permit's action list (Task E merges new
/// actions into its marked block — semantically identical to adding a
/// permit for just the new actions). Every newly permitted action must be a
/// concrete, non-hard-floor `Agentum::Action` shell sub-action. Returns the
/// sorted, de-duplicated newly permitted actions.
pub(crate) fn cedar_permit_additions(
    live: &str,
    proposed: &str,
    tiers: &TierResolver<'_>,
    agent_id: &str,
) -> Result<EligibleAdditions, &'static str> {
    let live_set = parse_set(live, "live_policy_unparseable")?;
    let proposed_set = parse_set(proposed, "proposed_policy_unparseable")?;
    let (added, removed) = policy_multiset_diff(&live_set, &proposed_set)?;
    if added.is_empty() {
        return Err(if removed.is_empty() {
            "no_added_policies"
        } else {
            "removes_or_changes_existing_policy"
        });
    }

    // Pair every removed policy with an added one that WIDENS it: both
    // plain permits pinned to this agent, proposed action set ⊇ live set.
    // Anything else removed ⇒ not an addition-only change.
    let mut paired_base: Vec<Option<BTreeSet<String>>> = vec![None; added.len()];
    for r in &removed {
        let Ok(r_actions) = pinned_permit_actions(r, agent_id) else {
            return Err("removes_or_changes_existing_policy");
        };
        let r_set: BTreeSet<String> = r_actions.iter().map(ToString::to_string).collect();
        let slot = added.iter().enumerate().position(|(i, a)| {
            paired_base[i].is_none()
                && pinned_permit_actions(a, agent_id).is_ok_and(|acts| {
                    let a_set: BTreeSet<String> = acts.iter().map(ToString::to_string).collect();
                    a_set.is_superset(&r_set)
                })
        });
        match slot {
            Some(i) => paired_base[i] = Some(r_set),
            None => return Err("removes_or_changes_existing_policy"),
        }
    }

    let mut actions: BTreeSet<String> = BTreeSet::new();
    for (p, base) in added.iter().zip(paired_base.iter()) {
        let uids = pinned_permit_actions(p, agent_id)?;
        for uid in uids {
            if base.as_ref().is_some_and(|b| b.contains(&uid.to_string())) {
                continue; // already permitted by the widened live policy
            }
            if uid.type_name().to_string() != ACTION_ENTITY_TYPE {
                return Err("action_not_shell_sub_action");
            }
            let id = uid.id().unescaped();
            if !is_concrete_shell_sub_action(tiers.cfg(), id) {
                return Err("action_not_shell_sub_action");
            }
            if tiers.hard_floor(id) {
                return Err("hard_floor_action");
            }
            actions.insert(id.to_string());
        }
    }
    if actions.is_empty() {
        return Err("no_added_policies");
    }
    Ok(EligibleAdditions {
        added_actions: actions.into_iter().collect(),
        added_policies: added.len(),
    })
}

/// Pure semantic diff + eligibility (see module docs). `live` is the current
/// live operator-authored policy text (`""` when no row), `proposed` the
/// revision's full replacement text. Structural checks
/// ([`cedar_permit_additions`]) plus: no newly permitted action is a
/// chain-risk catalog entry (`chain_risk_action`), and every newly permitted
/// action's effective tier (overrides applied) is exactly Low.
pub(crate) fn cedar_additions_eligibility(
    live: &str,
    proposed: &str,
    tiers: &TierResolver<'_>,
    agent_id: &str,
) -> Result<EligibleAdditions, &'static str> {
    let ok = cedar_permit_additions(live, proposed, tiers, agent_id)?;
    // Task M #3 — chain-risk bins (git / kubectl / env / printenv / jq, any
    // verb: `lowering_self_approvable() == false`) are never self-approvable
    // as permit additions either, whatever their (possibly override-lowered)
    // tier: repo / kube config can run programs and the env printers
    // disclose secrets — a second approver must look.
    // Fix round 1: keyed on the BIN (uncatalogued verbs, bare forms), plus
    // any catalog entry that is not lowering-self-approvable.
    if ok.added_actions.iter().any(|a| {
        agentum_llm_filter::is_chain_risk_shell_action(a)
            || agentum_llm_filter::entry_for_shell_action(tiers.cfg(), a)
                .is_some_and(|e| !e.lowering_self_approvable())
    }) {
        return Err("chain_risk_action");
    }
    if ok
        .added_actions
        .iter()
        .any(|a| tiers.effective_tier(a).0 != Tier::Low)
    {
        return Err("action_not_low_tier");
    }
    Ok(ok)
}

/// Gate preconditions independent of the change itself.
pub(crate) fn gate_preconditions(
    setting_on: bool,
    approver_is_submitter: bool,
    approver_is_tenant_owner: bool,
    class: AttestationClass,
) -> Result<(), &'static str> {
    if class == AttestationClass::BreakGlass {
        return Err("break_glass_not_gated");
    }
    if !approver_is_submitter {
        return Err("approver_is_not_submitter");
    }
    if !setting_on {
        return Err("setting_off");
    }
    if !approver_is_tenant_owner {
        return Err("approver_not_tenant_owner_or_superadmin");
    }
    Ok(())
}

/// Credential strength of the approving session (fix round 1). The
/// EFFECTIVE role is `min(key/session role, highest tenant-scope grant)` and
/// must be Owner or SuperAdmin; agent-scoped and read-only keys never
/// qualify. `tenant_grant` is the highest TENANT-scope `TenantOwner`
/// (→ Owner) / `TenantSuperAdmin` (→ SuperAdmin) grant, `None` if absent.
pub(crate) fn approver_credentials(
    session_role: &OperatorRole,
    agent_scoped: bool,
    read_only: bool,
    tenant_grant: Option<OperatorRole>,
) -> Result<(), &'static str> {
    if agent_scoped {
        return Err("agent_scoped_key");
    }
    if read_only {
        return Err("read_only_key");
    }
    let Some(grant) = tenant_grant else {
        return Err("approver_not_tenant_owner_or_superadmin");
    };
    let effective = std::cmp::min(session_role.clone(), grant);
    if effective >= OperatorRole::Owner {
        Ok(())
    } else {
        Err("approver_not_tenant_owner_or_superadmin")
    }
}

/// `approver_credentials` for an [`OperatorIdentity`] (DB lookup of the
/// tenant-scope grant).
pub(crate) async fn check_approver_credentials(
    pool: &sqlx::AnyPool,
    op: &OperatorIdentity,
    tenant_id: &str,
) -> Result<(), &'static str> {
    let read_only = op
        .scope_features
        .as_ref()
        .is_some_and(|f| f.iter().any(|x| x == "read_only"));
    let grant = highest_tenant_admin_grant(pool, tenant_id, &op.email).await;
    approver_credentials(&op.role, op.agent_scope.is_some(), read_only, grant)
}

/// Tenant setting `allow_self_approve_low_risk_shell` (migration 227).
/// Row absent / NULL / 0 / read error ⇒ OFF.
pub(crate) async fn self_approval_setting_on(pool: &sqlx::PgPool, tenant_id: &str) -> bool {
    match sqlx::query_scalar::<_, Option<i16>>(
        "SELECT allow_self_approve_low_risk_shell FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(Some(v))) => v == 1,
        Ok(_) => false,
        Err(e) => {
            tracing::warn!(tenant_id, error = %e,
                "allow_self_approve_low_risk_shell read failed; treating as OFF");
            false
        }
    }
}

/// Highest active TENANT-scope `TenantOwner` / `TenantSuperAdmin` grant of
/// `email` in `tenant_id` (directly or via a group), mapped onto the
/// operator ladder. Verified against `role_grants`; lookup error ⇒ `None`.
pub(crate) async fn highest_tenant_admin_grant(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    email: &str,
) -> Option<OperatorRole> {
    let res: Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "SELECT rg.role FROM role_grants rg \
         WHERE rg.tenant_id = $1 AND rg.scope_kind = 'tenant' \
           AND rg.role IN ('TenantOwner', 'TenantSuperAdmin') \
           AND (rg.expires_at IS NULL OR rg.expires_at > NOW()) \
           AND ( \
             (rg.grantee_kind = 'operator' AND LOWER(rg.grantee_id) = $2) \
             OR (rg.grantee_kind = 'group' AND rg.grantee_id IN ( \
                 SELECT CAST(gm.group_id AS TEXT) FROM group_memberships gm \
                 WHERE LOWER(gm.operator_email) = $2)) \
           )",
    )
    .bind(tenant_id)
    .bind(email.to_ascii_lowercase())
    .fetch_all(pool)
    .await;
    match res {
        Ok(roles) => roles
            .iter()
            .filter_map(|r| match r.as_str() {
                "TenantSuperAdmin" => Some(OperatorRole::SuperAdmin),
                "TenantOwner" => Some(OperatorRole::Owner),
                _ => None,
            })
            .max(),
        Err(e) => {
            tracing::warn!(tenant_id, error = %e,
                "tenant owner grant lookup failed; self-approval refused");
            None
        }
    }
}

/// Granted self-approval: the evidence persisted on the decision row and in
/// the `revision_self_approved` audit event.
#[derive(Debug, Clone)]
pub(crate) struct SelfApprovalGrant {
    pub evidence: serde_json::Value,
}

/// Fix round 1 escalation ceiling: in single-operator mode a catalog
/// override is self-approvable ONLY for Medium → Low. High/Unknown → Low and
/// High/Unknown → Medium always need a second approver.
pub(crate) fn override_self_approvable(current: Tier, target: Tier) -> Result<(), &'static str> {
    if current == Tier::Medium && target == Tier::Low {
        Ok(())
    } else {
        Err("override_lowering_not_self_approvable")
    }
}

/// Task G fix round 2 (R8) — Task D parked item: a tier LOWERING of a
/// chain-risk catalog entry (git / kubectl / env / printenv / jq, every verb —
/// [`agentum_llm_filter::CatalogEntry::lowering_self_approvable`]) is never
/// self-approvable, even Medium → Low: repo / kube config can run programs and
/// the environment-printing commands disclose secrets. Uncatalogued actions
/// pass here (the tier ceiling already refuses them).
pub(crate) fn chain_risk_lowering_ok(
    cfg: &agentum_llm_filter::ShellToolConfig,
    action: &str,
) -> Result<(), &'static str> {
    // Fix round 1: keyed on the BIN, so uncatalogued verbs (`git:myalias`,
    // `kubectl:myplugin`) and bare forms are chain-risk too.
    if agentum_llm_filter::is_chain_risk_shell_action(action) {
        return Err("override_lowering_not_self_approvable_chain_risk");
    }
    match agentum_llm_filter::entry_for_shell_action(cfg, action) {
        Some(e) if !e.lowering_self_approvable() => {
            Err("override_lowering_not_self_approvable_chain_risk")
        }
        _ => Ok(()),
    }
}

/// Current-state fingerprint of a tenant's override row for `action`:
/// `(tier, updated_at)` or `"none"`. Recorded at proposal time and compared
/// at approve / apply time (compare-and-swap).
pub(crate) fn override_fingerprint(
    row: Option<&crate::shell_tiers::ShellCatalogOverrideRow>,
) -> String {
    match row {
        Some(r) => format!("{}@{}", r.tier, r.updated_at.timestamp_micros()),
        None => "none".to_string(),
    }
}

/// Change-dependent eligibility of a revision (shared by approve and apply).
/// `tenant_id` is the REVISION's tenant.
async fn change_eligibility(
    state: &AppState,
    tenant_id: &str,
    row: &agentum_revisions::dao::agent_revisions::AgentRevision,
) -> Result<serde_json::Value, &'static str> {
    if !self_approval_setting_on(&state.workspaces_pg_pool, tenant_id).await {
        return Err("setting_off");
    }
    let envelope = parse_lupid_internal_envelope(&row.manifest_yaml)
        .map_err(|_| "not_a_console_edit_revision")?;
    change_eligibility_for(
        state,
        tenant_id,
        row.agent_id,
        envelope.diff_class,
        &envelope.diff_payload,
    )
    .await
}

/// Change-dependent eligibility of a proposed console-edit change, given its
/// `(diff_class, diff_payload)` and carrier agent — the single source of
/// truth behind [`change_eligibility`] (persisted revisions) AND the Task H2
/// allow-commands dry run (a change that has not been proposed yet). Reads
/// only; never writes.
pub(crate) async fn change_eligibility_for(
    state: &AppState,
    tenant_id: &str,
    agent_uuid: Uuid,
    diff_class: ProposedDiffClass,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    if !self_approval_setting_on(&state.workspaces_pg_pool, tenant_id).await {
        return Err("setting_off");
    }
    let cfg = crate::routes::endpoint_observed_commands::central_shell_tool_config();
    let overrides = crate::shell_tiers::load_override_map(&state.workspaces_pg_pool, tenant_id)
        .await
        .map_err(|_| "overrides_unavailable")?;
    let tiers = TierResolver::with_overrides(&cfg, overrides);
    let agent_id = agent_uuid.to_string();

    match diff_class {
        ProposedDiffClass::CedarPolicy => {
            if payload.get("op").and_then(serde_json::Value::as_str) != Some("update") {
                return Err("unsupported_cedar_policy_op");
            }
            let proposed = payload
                .get("policy")
                .and_then(serde_json::Value::as_str)
                .ok_or("missing_policy_text")?;
            let base = payload
                .get(BASE_POLICY_FINGERPRINT_KEY)
                .and_then(serde_json::Value::as_str)
                .ok_or("no_submit_time_baseline")?;
            let live = state
                .policy
                .store()
                .get_policy(tenant_id, &agent_id)
                .await
                .map_err(|_| "live_policy_unavailable")?;
            let live_src = live.as_ref().map(|p| p.cedar_source.as_str());
            if policy_fingerprint(live_src) != base {
                return Err("live_policy_changed_since_submit");
            }
            // R01: compare against the text the device carries for the live
            // row (an unchanged v1 endpoint default is served upgraded, with
            // the floor forbid), so a one-click allow built on it is still a
            // pure permit addition. The fingerprint check above stays on the
            // STORED row.
            let served = live_src
                .map(|t| crate::routes::policies::served_endpoint_policy_text(t, &agent_id));
            let ok = cedar_additions_eligibility(
                served.as_deref().unwrap_or(""),
                proposed,
                &tiers,
                &agent_id,
            )?;
            Ok(serde_json::json!({
                "diff_class": "cedar_policy",
                "agent_id": agent_id,
                "added_actions": ok.added_actions,
                "added_policies": ok.added_policies,
                "live_policy_sha256": base,
                "catalog_version": agentum_llm_filter::CATALOG_VERSION,
            }))
        }
        ProposedDiffClass::ShellCatalogOverride => {
            let action = payload
                .get("action")
                .and_then(serde_json::Value::as_str)
                .ok_or("missing_override_action")?;
            if !is_concrete_shell_sub_action(&cfg, action) {
                return Err("action_not_shell_sub_action");
            }
            if tiers.hard_floor(action) {
                return Err("hard_floor_action");
            }
            let current_row =
                crate::shell_tiers::get_override(&state.workspaces_pg_pool, tenant_id, action)
                    .await
                    .map_err(|_| "overrides_unavailable")?;
            let base = payload
                .get("base_override")
                .and_then(serde_json::Value::as_str)
                .ok_or("no_submit_time_baseline")?;
            if override_fingerprint(current_row.as_ref()) != base {
                return Err("override_changed_since_submit");
            }
            let op = payload.get("op").and_then(serde_json::Value::as_str);
            let target = match op {
                Some("upsert") => payload
                    .get("tier")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::shell_tiers::parse_override_tier)
                    .ok_or("malformed_override_payload")?,
                Some("delete") => tiers.catalog_tier(action),
                _ => return Err("malformed_override_payload"),
            };
            let current = tiers.effective_tier(action).0;
            override_self_approvable(current, target)?;
            chain_risk_lowering_ok(&cfg, action)?;
            Ok(serde_json::json!({
                "diff_class": "shell_catalog_override",
                "action": action,
                "op": op,
                "from_tier": current.as_str(),
                "to_tier": target.as_str(),
                "catalog_version": agentum_llm_filter::CATALOG_VERSION,
            }))
        }
        _ => Err("diff_class_not_self_approvable"),
    }
}

/// Full approve-time gate. `Ok` ⇒ the caller may record a gated
/// self-approval; `Err(reason)` ⇒ unchanged strict SoD behaviour.
pub(crate) async fn evaluate_self_approval_gate(
    state: &AppState,
    op: &OperatorIdentity,
    row: &agentum_revisions::dao::agent_revisions::AgentRevision,
    approver_pseudonym_id: Uuid,
    class: AttestationClass,
) -> Result<SelfApprovalGrant, &'static str> {
    // The gate works on the REVISION's tenant and refuses any mismatch with
    // the session tenant (defence in depth over load_and_authorize).
    let tenant_id = row.tenant_id.to_string();
    gate_operator_checks(
        state,
        op,
        &tenant_id,
        row.submitted_by == approver_pseudonym_id,
        class,
    )
    .await?;
    let evidence = change_eligibility(state, &tenant_id, row).await?;
    Ok(SelfApprovalGrant { evidence })
}

/// Change-independent half of the gate: tenant match, attestation class,
/// approver == submitter, tenant setting ON, strong approver credentials.
async fn gate_operator_checks(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
    approver_is_submitter: bool,
    class: AttestationClass,
) -> Result<(), &'static str> {
    if op.tenant_id != tenant_id {
        return Err("tenant_mismatch");
    }
    gate_preconditions(true, approver_is_submitter, true, class)?;
    let setting_on = self_approval_setting_on(&state.workspaces_pg_pool, tenant_id).await;
    gate_preconditions(setting_on, true, true, class)?;
    check_approver_credentials(&state.pool, op, tenant_id).await
}

/// Task H2 — the SAME gate as [`evaluate_self_approval_gate`], evaluated for
/// a change that has NOT been proposed yet (allow-commands `dry_run`): the
/// caller would be both submitter and approver, so `approver_is_submitter`
/// holds by construction. `diff_payload` must be exactly what the real
/// proposal would persist. Read-only.
pub(crate) async fn evaluate_self_approval_gate_for_change(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
    agent_uuid: Uuid,
    diff_class: ProposedDiffClass,
    diff_payload: &serde_json::Value,
    class: AttestationClass,
) -> Result<SelfApprovalGrant, &'static str> {
    gate_operator_checks(state, op, tenant_id, true, class).await?;
    let evidence =
        change_eligibility_for(state, tenant_id, agent_uuid, diff_class, diff_payload).await?;
    Ok(SelfApprovalGrant { evidence })
}

/// Apply-time re-check of a revision that was self-approved through the gate
/// (fix round 1): setting still ON and the change still eligible against the
/// CURRENT state (live policy unchanged, tiers / overrides still Low, override
/// row unchanged). The approver's credentials were verified at approve time.
pub(crate) async fn recheck_self_approved_at_apply(
    state: &AppState,
    row: &agentum_revisions::dao::agent_revisions::AgentRevision,
) -> Result<(), &'static str> {
    change_eligibility(state, &row.tenant_id.to_string(), row)
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_llm_filter::{catalog_entries, ShellToolConfig};

    const AGENT: &str = "11111111-2222-3333-4444-555555555555";

    fn action_where(pred: impl Fn(&agentum_llm_filter::CatalogEntry) -> bool) -> String {
        let e = catalog_entries().find(|e| pred(e)).expect("catalog entry");
        format!("tool:bash:{}", e.action_suffix())
    }
    // Tier fixtures exclude the chain-risk bins (never self-approvable,
    // Task M #3) so they exercise the tier rule alone.
    fn low() -> String {
        action_where(|e| e.tier == Tier::Low && e.lowering_self_approvable())
    }
    fn low2() -> String {
        let first = low();
        catalog_entries()
            .filter(|e| e.tier == Tier::Low && e.lowering_self_approvable())
            .map(|e| format!("tool:bash:{}", e.action_suffix()))
            .find(|a| *a != first)
            .expect("second low entry")
    }
    fn medium() -> String {
        action_where(|e| e.tier == Tier::Medium && e.lowering_self_approvable())
    }
    fn floor() -> String {
        action_where(|e| e.hard_floor)
    }
    /// `permit(principal == <this agent>, action == A, resource);`
    fn pinned(action_clause: &str) -> String {
        format!("permit(principal == Agentum::Agent::\"{AGENT}\", {action_clause}, resource);")
    }

    const LIVE: &str = r#"
        permit(principal, action in [Agentum::Action::"tool:bash"], resource);
        forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);
    "#;

    fn check(proposed_extra: &str) -> Result<EligibleAdditions, &'static str> {
        check_with(LIVE, &format!("{LIVE}\n{proposed_extra}"), HashMap::new())
    }

    fn check_with(
        live: &str,
        proposed: &str,
        overrides: HashMap<String, Tier>,
    ) -> Result<EligibleAdditions, &'static str> {
        let cfg = ShellToolConfig::default();
        let r = TierResolver::with_overrides(&cfg, overrides);
        cedar_additions_eligibility(live, proposed, &r, AGENT)
    }

    #[test]
    fn pure_low_addition_pinned_to_this_agent_is_eligible() {
        let (a, b) = (low(), low2());
        let ok = check(&format!(
            "// lupid:allowed-commands\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{a}\", Agentum::Action::\"{b}\"]"
            ))
        ))
        .expect("eligible");
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(ok.added_actions, want);
        assert_eq!(ok.added_policies, 1);
        let a = low();
        assert!(check(&pinned(&format!("action == Agentum::Action::\"{a}\""))).is_ok());
    }

    #[test]
    fn unconstrained_or_other_principal_is_not_eligible() {
        let a = low();
        // Tenant-wide: the PolicySet is merged per tenant.
        assert_eq!(
            check(&format!(
                "permit(principal, action == Agentum::Action::\"{a}\", resource);"
            )),
            Err("principal_not_this_agent")
        );
        for p in [
            "principal == Agentum::Agent::\"other\"".to_string(),
            format!("principal in Agentum::Agent::\"{AGENT}\""),
            "principal is Agentum::Agent".to_string(),
            format!("principal == Agentum::User::\"{AGENT}\""),
        ] {
            assert_eq!(
                check(&format!(
                    "permit({p}, action == Agentum::Action::\"{a}\", resource);"
                )),
                Err("principal_not_this_agent"),
                "{p}"
            );
        }
    }

    #[test]
    fn reformatting_existing_policies_is_not_a_removal() {
        let a = low();
        let reformatted = r#"forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);
permit(principal,action in [Agentum::Action::"tool:bash"],resource);"#;
        let ok = check_with(
            LIVE,
            &format!(
                "{reformatted}\n{}",
                pinned(&format!("action == Agentum::Action::\"{a}\""))
            ),
            HashMap::new(),
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn medium_action_is_not_eligible() {
        let m = medium();
        assert_eq!(
            check(&pinned(&format!("action == Agentum::Action::\"{m}\""))),
            Err("action_not_low_tier")
        );
        let a = low();
        assert_eq!(
            check(&pinned(&format!(
                "action in [Agentum::Action::\"{a}\", Agentum::Action::\"{m}\"]"
            ))),
            Err("action_not_low_tier")
        );
    }

    #[test]
    fn hard_floor_action_is_not_eligible_even_with_override() {
        let f = floor();
        let mut o = HashMap::new();
        o.insert(f.clone(), Tier::Low);
        assert_eq!(
            check_with(
                LIVE,
                &format!(
                    "{LIVE}\n{}",
                    pinned(&format!("action == Agentum::Action::\"{f}\""))
                ),
                o
            ),
            Err("hard_floor_action")
        );
        // Family hard floor (not a catalog entry), any case.
        for bin in ["PYTHON3", "python3.12", "vim", "docker:run"] {
            assert_eq!(
                check(&pinned(&format!(
                    "action == Agentum::Action::\"tool:bash:{bin}\""
                ))),
                Err("hard_floor_action"),
                "{bin}"
            );
        }
    }

    #[test]
    fn override_lowered_medium_becomes_eligible_and_raised_low_does_not() {
        let m = medium();
        let mut o = HashMap::new();
        o.insert(m.clone(), Tier::Low);
        let prop = format!(
            "{LIVE}\n{}",
            pinned(&format!("action == Agentum::Action::\"{m}\""))
        );
        assert!(check_with(LIVE, &prop, o).is_ok());
        let a = low();
        let mut o = HashMap::new();
        o.insert(a.clone(), Tier::Medium);
        let prop = format!(
            "{LIVE}\n{}",
            pinned(&format!("action == Agentum::Action::\"{a}\""))
        );
        assert_eq!(check_with(LIVE, &prop, o), Err("action_not_low_tier"));
    }

    #[test]
    fn smuggled_forbid_removal_is_not_eligible() {
        let a = low();
        let proposed = format!(
            "permit(principal, action in [Agentum::Action::\"tool:bash\"], resource);\n{}",
            pinned(&format!("action == Agentum::Action::\"{a}\""))
        );
        assert_eq!(
            check_with(LIVE, &proposed, HashMap::new()),
            Err("removes_or_changes_existing_policy")
        );
    }

    #[test]
    fn changed_existing_policy_is_not_eligible() {
        let a = low();
        let proposed = format!(
            "permit(principal, action in [Agentum::Action::\"tool:bash\", Agentum::Action::\"tool:curl\"], resource);\n\
             forbid(principal, action == Agentum::Action::\"tool:bash:rm\", resource);\n{}",
            pinned(&format!("action == Agentum::Action::\"{a}\""))
        );
        assert_eq!(
            check_with(LIVE, &proposed, HashMap::new()),
            Err("removes_or_changes_existing_policy")
        );
    }

    /// Task E: the one-click Allow MERGES new actions into its existing
    /// marked agent-pinned block. Widening such a block with Low actions is
    /// an addition (only the new actions are tier-checked).
    #[test]
    fn widening_a_pinned_permit_with_low_actions_is_eligible() {
        let (a, b) = (low(), low2());
        let live = format!(
            "{LIVE}\n{}",
            pinned(&format!("action in [Agentum::Action::\"{a}\"]"))
        );
        let proposed = format!(
            "{LIVE}\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{a}\", Agentum::Action::\"{b}\"]"
            ))
        );
        let ok = check_with(&live, &proposed, HashMap::new()).expect("eligible");
        assert_eq!(ok.added_actions, vec![b]);
        assert_eq!(ok.added_policies, 1);
    }

    #[test]
    fn widening_only_checks_new_actions_but_new_ones_must_be_low() {
        let (a, m) = (low(), medium());
        // A live pinned permit already holding a Medium action (approved by
        // two people earlier) may be widened with a Low action.
        let live = format!(
            "{LIVE}\n{}",
            pinned(&format!("action in [Agentum::Action::\"{m}\"]"))
        );
        let proposed = format!(
            "{LIVE}\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{m}\", Agentum::Action::\"{a}\"]"
            ))
        );
        assert_eq!(
            check_with(&live, &proposed, HashMap::new()).map(|o| o.added_actions),
            Ok(vec![a.clone()])
        );
        // Widening with a Medium action is not.
        let live = format!(
            "{LIVE}\n{}",
            pinned(&format!("action in [Agentum::Action::\"{a}\"]"))
        );
        let proposed = format!(
            "{LIVE}\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{a}\", Agentum::Action::\"{m}\"]"
            ))
        );
        assert_eq!(
            check_with(&live, &proposed, HashMap::new()),
            Err("action_not_low_tier")
        );
    }

    #[test]
    fn narrowing_or_reshaping_a_pinned_permit_is_not_eligible() {
        let (a, b) = (low(), low2());
        let live = format!(
            "{LIVE}\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{a}\", Agentum::Action::\"{b}\"]"
            ))
        );
        // Drops an action.
        let proposed = format!(
            "{LIVE}\n{}",
            pinned(&format!("action in [Agentum::Action::\"{a}\"]"))
        );
        assert_eq!(
            check_with(&live, &proposed, HashMap::new()),
            Err("removes_or_changes_existing_policy")
        );
        // Same actions but a condition added.
        let proposed = format!(
            "{LIVE}\npermit(principal == Agentum::Agent::\"{AGENT}\", action in [Agentum::Action::\"{a}\", Agentum::Action::\"{b}\"], resource) when {{ context.x == 1 }};"
        );
        assert_eq!(
            check_with(&live, &proposed, HashMap::new()),
            Err("removes_or_changes_existing_policy")
        );
        // Re-pinned to another agent.
        let proposed = format!(
            "{LIVE}\npermit(principal == Agentum::Agent::\"other\", action in [Agentum::Action::\"{a}\", Agentum::Action::\"{b}\"], resource);"
        );
        assert_eq!(
            check_with(&live, &proposed, HashMap::new()),
            Err("removes_or_changes_existing_policy")
        );
    }

    #[test]
    fn added_forbid_is_not_eligible() {
        let a = low();
        assert_eq!(
            check(&format!(
                "forbid(principal == Agentum::Agent::\"{AGENT}\", action == Agentum::Action::\"{a}\", resource);"
            )),
            Err("adds_forbid")
        );
    }

    #[test]
    fn when_or_unless_condition_is_not_eligible() {
        let a = low();
        for cond in ["when { context.x == 1 }", "unless { false }"] {
            assert_eq!(
                check(&format!(
                    "permit(principal == Agentum::Agent::\"{AGENT}\", action == Agentum::Action::\"{a}\", resource) {cond};"
                )),
                Err("has_conditions"),
                "{cond}"
            );
        }
    }

    #[test]
    fn resource_constrained_is_not_eligible() {
        let a = low();
        assert_eq!(
            check(&format!(
                "permit(principal == Agentum::Agent::\"{AGENT}\", action == Agentum::Action::\"{a}\", resource == Agentum::Resource::\"x\");"
            )),
            Err("resource_constrained")
        );
    }

    #[test]
    fn wildcard_umbrella_and_non_shell_actions_are_not_eligible() {
        for act in [
            "tool:bash:*",
            "tool:bash",
            "tool:github:cat",
            "tool:bash:kubectl:*",
        ] {
            assert_eq!(
                check(&pinned(&format!("action == Agentum::Action::\"{act}\""))),
                Err("action_not_shell_sub_action"),
                "{act}"
            );
        }
        assert_eq!(check(&pinned("action")), Err("action_unconstrained"));
        let a = low();
        assert_eq!(
            check(&pinned(&format!("action == Action::\"{a}\""))),
            Err("action_not_shell_sub_action")
        );
    }

    #[test]
    fn annotations_are_not_eligible() {
        let a = low();
        assert_eq!(
            check(&format!(
                "@advice(\"require_hitl\")\n{}",
                pinned(&format!("action == Agentum::Action::\"{a}\""))
            )),
            Err("annotated_policy")
        );
    }

    #[test]
    fn malformed_cedar_is_not_eligible() {
        assert_eq!(
            check_with(LIVE, "permit(principal, action ==", HashMap::new()),
            Err("proposed_policy_unparseable")
        );
        assert_eq!(
            check_with(
                "forbid(",
                "permit(principal, action, resource);",
                HashMap::new()
            ),
            Err("live_policy_unparseable")
        );
    }

    #[test]
    fn no_op_or_template_is_not_eligible() {
        assert_eq!(
            check_with(LIVE, LIVE, HashMap::new()),
            Err("no_added_policies")
        );
        let a = low();
        assert_eq!(
            check(&format!(
                "permit(principal == ?principal, action == Agentum::Action::\"{a}\", resource);"
            )),
            Err("templates_present")
        );
    }

    #[test]
    fn empty_live_policy_with_only_low_additions_is_eligible() {
        let a = low();
        let prop = pinned(&format!("action == Agentum::Action::\"{a}\""));
        assert!(check_with("", &prop, HashMap::new()).is_ok());
    }

    #[test]
    fn gate_preconditions_matrix() {
        use AttestationClass::*;
        assert_eq!(gate_preconditions(true, true, true, ServerAttested), Ok(()));
        assert_eq!(gate_preconditions(true, true, true, ClientAttested), Ok(()));
        assert_eq!(
            gate_preconditions(false, true, true, ServerAttested),
            Err("setting_off")
        );
        assert_eq!(
            gate_preconditions(true, true, false, ServerAttested),
            Err("approver_not_tenant_owner_or_superadmin")
        );
        assert_eq!(
            gate_preconditions(true, false, true, ServerAttested),
            Err("approver_is_not_submitter")
        );
        assert_eq!(
            gate_preconditions(true, true, true, BreakGlass),
            Err("break_glass_not_gated")
        );
    }

    #[test]
    fn approver_credentials_use_min_of_session_and_grant() {
        use OperatorRole::*;
        let ok =
            |r: OperatorRole, g: Option<OperatorRole>| approver_credentials(&r, false, false, g);
        assert_eq!(ok(Owner, Some(Owner)), Ok(()));
        assert_eq!(ok(SuperAdmin, Some(SuperAdmin)), Ok(()));
        assert_eq!(ok(SuperAdmin, Some(Owner)), Ok(()));
        // Weak session key with an owner email ⇒ refused.
        assert!(ok(Viewer, Some(SuperAdmin)).is_err());
        assert!(ok(Admin, Some(SuperAdmin)).is_err());
        assert!(ok(Operator, Some(Owner)).is_err());
        // No tenant grant ⇒ refused even with a superadmin session.
        assert!(ok(SuperAdmin, None).is_err());
        assert_eq!(
            approver_credentials(&SuperAdmin, true, false, Some(SuperAdmin)),
            Err("agent_scoped_key")
        );
        assert_eq!(
            approver_credentials(&SuperAdmin, false, true, Some(SuperAdmin)),
            Err("read_only_key")
        );
    }

    #[test]
    fn override_ceiling_only_medium_to_low() {
        assert_eq!(override_self_approvable(Tier::Medium, Tier::Low), Ok(()));
        for (from, to) in [
            (Tier::High, Tier::Low),
            (Tier::Unknown, Tier::Low),
            (Tier::High, Tier::Medium),
            (Tier::Unknown, Tier::Medium),
            (Tier::Unknown, Tier::High),
            (Tier::Low, Tier::Low),
        ] {
            assert!(override_self_approvable(from, to).is_err(), "{from}→{to}");
        }
    }

    /// Task G fix round 2 (R8) — Task D parked item: lowering a chain-risk
    /// entry (git / kubectl / env / printenv / jq, any verb) is never
    /// self-approvable, even Medium → Low; other entries are unaffected.
    #[test]
    fn chain_risk_lowering_never_self_approvable() {
        let cfg = agentum_llm_filter::ShellToolConfig::default();
        for a in [
            "tool:bash:git:log",
            "tool:bash:git:status",
            "tool:bash:kubectl:get",
            "tool:bash:env",
            "tool:bash:printenv",
            "tool:bash:jq",
        ] {
            assert_eq!(
                chain_risk_lowering_ok(&cfg, a),
                Err("override_lowering_not_self_approvable_chain_risk"),
                "{a}"
            );
        }
        for a in [
            "tool:bash:dig",
            "tool:bash:ss",
            "tool:bash:lsof",
            "tool:bash:frobnicate",
        ] {
            assert_eq!(chain_risk_lowering_ok(&cfg, a), Ok(()), "{a}");
        }
    }

    /// Task M #3 — a permit ADDING a chain-risk action (git / kubectl / env /
    /// printenv / jq) is never self-approvable even when its tier is Low
    /// (catalog or lowered by override): a second approver is required.
    #[test]
    fn chain_risk_permit_addition_never_self_approvable() {
        let cfg = ShellToolConfig::default();
        let chain: Vec<String> = catalog_entries()
            .filter(|e| !e.hard_floor && !e.lowering_self_approvable())
            .map(|e| format!("tool:bash:{}", e.action_suffix()))
            .collect();
        assert!(!chain.is_empty());
        for a in &chain {
            // Force Low via an override so the tier check alone would pass.
            let mut ov = HashMap::new();
            ov.insert(a.clone(), Tier::Low);
            let proposed = format!(
                "{LIVE}\n{}",
                pinned(&format!("action == Agentum::Action::\"{a}\""))
            );
            assert_eq!(
                check_with(LIVE, &proposed, ov),
                Err("chain_risk_action"),
                "{a}"
            );
            assert!(agentum_llm_filter::entry_for_shell_action(&cfg, a).is_some());
        }
        // Mixed with an eligible Low action: still refused.
        let (l, g) = (low(), chain[0].clone());
        let mut ov = HashMap::new();
        ov.insert(g.clone(), Tier::Low);
        let proposed = format!(
            "{LIVE}\n{}",
            pinned(&format!(
                "action in [Agentum::Action::\"{l}\", Agentum::Action::\"{g}\"]"
            ))
        );
        assert_eq!(check_with(LIVE, &proposed, ov), Err("chain_risk_action"));
    }

    /// Task M fix round 1 — chain-risk is keyed on the BIN: uncatalogued
    /// verbs (git aliases, kubectl plugins) and bare forms are chain-risk too.
    #[test]
    fn chain_risk_is_keyed_on_the_bin() {
        let cfg = ShellToolConfig::default();
        for a in [
            "tool:bash:git:myalias",
            "tool:bash:kubectl:myplugin",
            "tool:bash:git",
            "tool:bash:kubectl",
            "tool:bash:GIT:log",
            "tool:bash:jq",
        ] {
            assert_eq!(
                chain_risk_lowering_ok(&cfg, a),
                Err("override_lowering_not_self_approvable_chain_risk"),
                "{a}"
            );
            let mut ov = HashMap::new();
            ov.insert(a.to_string(), Tier::Low);
            let proposed = format!(
                "{LIVE}\n{}",
                pinned(&format!("action == Agentum::Action::\"{a}\""))
            );
            assert_eq!(
                check_with(LIVE, &proposed, ov),
                Err("chain_risk_action"),
                "{a}"
            );
        }
        // Lookalike bins are not chain-risk.
        assert_eq!(chain_risk_lowering_ok(&cfg, "tool:bash:gitk"), Ok(()));
        assert_eq!(chain_risk_lowering_ok(&cfg, "tool:bash:envsubst"), Ok(()));
    }

    #[test]
    fn fingerprint_distinguishes_absent_and_content() {
        assert_eq!(policy_fingerprint(None), "absent");
        assert_ne!(policy_fingerprint(Some("")), "absent");
        assert_ne!(policy_fingerprint(Some("a")), policy_fingerprint(Some("b")));
        assert_eq!(override_fingerprint(None), "none");
    }
}
