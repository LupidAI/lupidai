//! Semantic validation pass over a parsed [`crate::types::AgentManifest`].
//!
//! Rules 26 and 27 are deferred (push-time / printer respectively); rules 1,
//! 2, 4 are handled at [`crate::parse`] / the `serde` layer; rule 9 (empty
//! tools array) needs no code. S3-20 added rules 28-30 (capability hierarchy
//! depth, combined parent+requires cycle, and customer-visible display
//! requirement). The master design § Validation rules 8-10 enumerate
//! explicitly-legal capability shapes and are covered by regression tests,
//! not by validator logic.
//!
//! Each `rule_NN_*` function is a pure pass over the typed manifest that
//! pushes 0 or more [`ValidationIssue`] into the shared `Vec`. Order in
//! [`validate`] is rule number — the issue stream is stable for downstream
//! consumers.

use std::collections::{BTreeSet, HashMap, HashSet};

pub use crate::error::{Severity, ValidationIssue, ValidationIssueCode};

use crate::advice_parser::parse_require_hitl;
use crate::path::{ptr, root_spec};
use crate::types::{
    AgentManifest, AIRGAP_FORBIDDEN_SURFACES, ALLOWED_ACL_SOURCE_MODES, ALLOWED_BINDING_MODES,
    ALLOWED_DEPLOY_TARGETS, KNOWN_DIFF_CHANGES,
};
use regex::Regex;

/// Cap recursion depth for the cycle DFS (rule 8) to defend against
/// pathologically deep manifests.
const MAX_CAPABILITY_DEPTH: usize = 100;

/// Hierarchy-tree depth cap for rule 28.
///
/// Master design `.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md` § Hierarchy
/// caps capability trees at 6 levels. This **must** match
/// `agentum_capabilities::closure::MAX_DEPTH` (single source of truth at the
/// closure-builder layer). The two crates do not have a dep edge between
/// them (see `crates/agentum-capabilities/Cargo.toml` skeleton comments) so
/// the constant is duplicated here; a const-eval check below makes any drift
/// a compile-time failure once the dep edge is added.
const MAX_CAPABILITY_HIERARCHY_DEPTH: u32 = 6;

// Compile-time tripwire: the literal must stay 6. If a future ticket bumps
// the master-design cap, both this constant and `agentum_capabilities::
// closure::MAX_DEPTH` move together.
const _: () = assert!(
    MAX_CAPABILITY_HIERARCHY_DEPTH == 6,
    "S3-20 rule 28 cap must match agentum_capabilities::closure::MAX_DEPTH = 6"
);

/// Validate a parsed manifest. Returns the list of issues found.
///
/// Each rule is invoked in numeric order; the issue list is the union.
/// Severity::Error in the result means the manifest must be rejected
/// before install.
pub fn validate(m: &AgentManifest) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    // Rules 1, 2 — handled by parse().
    rule_03_binding_mode(m, &mut issues);
    rule_04_printer_version(m, &mut issues);
    rule_05_capability_id_format(m, &mut issues);
    rule_06_capability_id_unique(m, &mut issues);
    rule_07_capability_requires_resolve(m, &mut issues);
    rule_08_capability_requires_acyclic(m, &mut issues);
    // Rule 9 — no validation needed.
    rule_10_tool_name_unique(m, &mut issues);
    rule_11_policy_capability_refs(m, &mut issues);
    rule_12_advice_parse(m, &mut issues);
    rule_13_pii_mask_kind(m, &mut issues);
    rule_14_approval_predicate_syntax(m, &mut issues);
    rule_15_approval_diff_change(m, &mut issues);
    rule_16_deploy_target(m, &mut issues);
    rule_17_airgap_no_cloud(m, &mut issues);
    rule_18_entity_type_unique(m, &mut issues);
    rule_19_subagent_entity_mode(m, &mut issues);
    rule_20_acl_source_mode(m, &mut issues);
    rule_21_enrichment_webhook_https(m, &mut issues);
    rule_22_approval_timeout(m, &mut issues);
    rule_23_framework_for_framework_hook(m, &mut issues);
    rule_24_agent_id_uuid(m, &mut issues);
    rule_25_tenant_id_uuid(m, &mut issues);
    // Rule 26 — deferred to push-time (filesystem check).
    // Rule 27 — deferred to printer.
    rule_28_capability_hierarchy_depth(m, &mut issues);
    rule_29_capability_hierarchy_cycle(m, &mut issues);
    rule_30_capability_customer_visible_display(m, &mut issues);
    rule_31_declared_tool_backing_permit(m, &mut issues);
    rule_32_customer_policy_bounded(m, &mut issues);
    rule_33_customer_policy_id_unique(m, &mut issues);
    issues
}

// ---------- rule 3 ----------

fn rule_03_binding_mode(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let mode = &m.spec.runtime.binding_mode;
    if !ALLOWED_BINDING_MODES.contains(&mode.as_str()) {
        issues.push(ValidationIssue {
            code: ValidationIssueCode::BindingModeNotInAllowedSet,
            severity: Severity::Error,
            message: format!(
                "binding_mode {:?} is not one of {:?}",
                mode, ALLOWED_BINDING_MODES
            ),
            path: ptr(&[root_spec(), "runtime", "binding_mode"]),
        });
    }
}

// ---------- rule 4 ----------

fn rule_04_printer_version(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    if let Some(v) = m.spec.runtime.printer_version {
        if v < 1 {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::PrinterVersionNotPositiveInteger,
                severity: Severity::Error,
                message: format!("printer_version must be >= 1, got {v}"),
                path: ptr(&[root_spec(), "runtime", "printer_version"]),
            });
        }
    }
}

// ---------- rule 5 ----------

fn rule_05_capability_id_format(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    // `^[a-z][a-z0-9_]{0,63}$`
    let re = match Regex::new(r"^[a-z][a-z0-9_]{0,63}$") {
        Ok(r) => r,
        Err(_) => return,
    };
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        if !re.is_match(&cap.id) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::CapabilityIdMalformed,
                severity: Severity::Error,
                message: format!(
                    "capability id {:?} must match ^[a-z][a-z0-9_]{{0,63}}$",
                    cap.id
                ),
                path: ptr(&[root_spec(), "capabilities", &i.to_string(), "id"]),
            });
        }
    }
}

// ---------- rule 6 ----------

fn rule_06_capability_id_unique(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        if let Some(&first) = seen.get(cap.id.as_str()) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::CapabilityIdDuplicate,
                severity: Severity::Error,
                message: format!(
                    "capability id {:?} duplicates earlier entry at index {first}",
                    cap.id
                ),
                path: ptr(&[root_spec(), "capabilities", &i.to_string(), "id"]),
            });
        } else {
            seen.insert(cap.id.as_str(), i);
        }
    }
}

// ---------- rule 7 ----------

fn rule_07_capability_requires_resolve(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let declared: HashSet<&str> = m.spec.capabilities.iter().map(|c| c.id.as_str()).collect();
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        for (j, req) in cap.requires.iter().enumerate() {
            if !declared.contains(req.as_str()) {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::CapabilityRequiresOrphan,
                    severity: Severity::Error,
                    message: format!(
                        "capability {:?} requires unknown capability {:?}",
                        cap.id, req
                    ),
                    path: ptr(&[
                        root_spec(),
                        "capabilities",
                        &i.to_string(),
                        "requires",
                        &j.to_string(),
                    ]),
                });
            }
        }
    }
}

// ---------- rule 8 ----------

fn rule_08_capability_requires_acyclic(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    // DFS with grey/white/black colouring.
    let by_id: HashMap<&str, &Vec<String>> = m
        .spec
        .capabilities
        .iter()
        .map(|c| (c.id.as_str(), &c.requires))
        .collect();
    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=white, 1=grey, 2=black
    let mut reported: HashSet<&str> = HashSet::new();

    fn visit<'a>(
        node: &'a str,
        by_id: &'a HashMap<&'a str, &'a Vec<String>>,
        state: &mut HashMap<&'a str, u8>,
        reported: &mut HashSet<&'a str>,
        issues: &mut Vec<ValidationIssue>,
        depth: usize,
    ) {
        if depth > MAX_CAPABILITY_DEPTH {
            return;
        }
        let entry = state.entry(node).or_insert(0);
        match *entry {
            1 => {
                if reported.insert(node) {
                    issues.push(ValidationIssue {
                        code: ValidationIssueCode::CapabilityRequiresCycle,
                        severity: Severity::Error,
                        message: format!(
                            "capability requires graph contains a cycle reaching {node:?}"
                        ),
                        path: format!("/spec/capabilities (cycle at {node})"),
                    });
                }
                return;
            }
            2 => return,
            _ => {}
        }
        *entry = 1;
        if let Some(reqs) = by_id.get(node) {
            for r in reqs.iter() {
                visit(r.as_str(), by_id, state, reported, issues, depth + 1);
            }
        }
        state.insert(node, 2);
    }

    for cap in &m.spec.capabilities {
        if state.get(cap.id.as_str()).copied().unwrap_or(0) == 0 {
            visit(
                cap.id.as_str(),
                &by_id,
                &mut state,
                &mut reported,
                issues,
                0,
            );
        }
    }
}

// ---------- rule 10 ----------

fn rule_10_tool_name_unique(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    // First-occurrence tracker — (capability_index, tool_index, capability_shared).
    let mut seen: HashMap<&str, (usize, usize, bool)> = HashMap::new();
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        for (j, tool) in cap.tools.iter().enumerate() {
            if let Some(&(first_i, _first_j, first_shared)) = seen.get(tool.as_str()) {
                let both_shared = first_shared && cap.shared;
                if !both_shared {
                    issues.push(ValidationIssue {
                        code: ValidationIssueCode::ToolNameDuplicateUnshared,
                        severity: Severity::Error,
                        message: format!(
                            "tool {:?} bound to capability index {first_i} and {i}; \
                             mark both capabilities `shared: true` to allow",
                            tool
                        ),
                        path: ptr(&[
                            root_spec(),
                            "capabilities",
                            &i.to_string(),
                            "tools",
                            &j.to_string(),
                        ]),
                    });
                }
            } else {
                seen.insert(tool.as_str(), (i, j, cap.shared));
            }
        }
    }
}

// ---------- rule 11 ----------

fn rule_11_policy_capability_refs(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let declared: HashSet<&str> = m.spec.capabilities.iter().map(|c| c.id.as_str()).collect();
    for (i, pol) in m.spec.policies.iter().enumerate() {
        if let Some(cap) = pol.capability.as_deref() {
            if !declared.contains(cap) {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::PolicyOrphanCapabilityRef,
                    severity: Severity::Error,
                    message: format!(
                        "policy {:?} references unknown capability {:?}",
                        pol.id, cap
                    ),
                    path: ptr(&[root_spec(), "policies", &i.to_string(), "capability"]),
                });
            }
        }
    }
}

// ---------- rule 12 ----------

fn rule_12_advice_parse(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    for (i, pol) in m.spec.policies.iter().enumerate() {
        if let Some(advice) = pol.advice.as_deref() {
            if advice.starts_with("require_hitl") {
                if let Err(e) = parse_require_hitl(advice) {
                    issues.push(ValidationIssue {
                        code: ValidationIssueCode::AdviceParseError,
                        severity: Severity::Error,
                        message: format!("policy {:?} advice failed to parse: {e}", pol.id),
                        path: ptr(&[root_spec(), "policies", &i.to_string(), "advice"]),
                    });
                }
            }
        }
    }
}

// ---------- rule 13 (ERROR — PII field-rule path syntax) ----------

/// Validate the wire shape of each `spec.pii.rules[]` entry.
///
/// Sub-A of Y03 promotes this rule from a WARNING ("Spec 5 not yet shipped")
/// to an ERROR that enforces JSONPath syntax. The TS-side trie compiler
/// (`sdk/typescript/src/pii/field-rule-trie.ts`) is the authoritative
/// runtime traverser; Rust only verifies the syntax of `path` so that
/// invalid manifests are rejected at install time.
///
/// The accepted subset is documented in
/// `.claude/plan/issues/Y03-pii-field-rule-trie.md` §Risk:
/// `$.` root, `.<key>` / `["<key>"]` segments, `*` / `[*]` wildcards,
/// `..` recursive descent, `[N]` and `[N:M]` array indexing.
///
/// `tool` is currently a free string (`"*"` for all tools). The legacy
/// `mask` field was removed in favour of a typed [`crate::types::PiiMode`]
/// enum, so the historical "mask kind unknown" check is no longer needed
/// at this layer.
fn rule_13_pii_mask_kind(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(block) = m.spec.pii.as_ref() else {
        return;
    };
    for (i, rule) in block.rules.iter().enumerate() {
        if let Err(reason) = validate_jsonpath(&rule.path) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::PiiMaskKindUnknown,
                severity: Severity::Error,
                message: format!(
                    "pii.rules[{i}].path {:?} is not a valid JSONPath expression: {reason}",
                    rule.path
                ),
                path: ptr(&[root_spec(), "pii", "rules", &i.to_string(), "path"]),
            });
        }
    }
}

/// Syntactic JSONPath check — does not evaluate, only enforces the
/// supported subset's lexical shape.
fn validate_jsonpath(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("path is empty");
    }
    if path.starts_with('/') {
        return Err("JSON-pointer syntax is no longer accepted; use JSONPath ($. …)");
    }
    if !(path.starts_with("$.") || path.starts_with("$[")) {
        return Err("JSONPath expression must begin with `$.` or `$[`");
    }
    // Balanced brackets — both `[` `]` (indices/wildcards/slices) and any
    // accidental `(` `)` callers might write. We treat them as separate
    // counters so an opening mismatch can't be masked by the other kind.
    let mut sq: i32 = 0;
    let mut pa: i32 = 0;
    for ch in path.chars() {
        match ch {
            '[' => sq += 1,
            ']' => {
                sq -= 1;
                if sq < 0 {
                    return Err("unbalanced `]` — closing bracket without matching `[`");
                }
            }
            '(' => pa += 1,
            ')' => {
                pa -= 1;
                if pa < 0 {
                    return Err("unbalanced `)` — closing paren without matching `(`");
                }
            }
            _ => {}
        }
    }
    if sq != 0 {
        return Err("unbalanced `[` — opening bracket without matching `]`");
    }
    if pa != 0 {
        return Err("unbalanced `(` — opening paren without matching `)`");
    }
    Ok(())
}

// ---------- rule 14 (WARNING — predicate lexer not shipped) ----------

fn rule_14_approval_predicate_syntax(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(block) = m.spec.approval.as_ref() else {
        return;
    };
    for (i, rule) in block.rules.iter().enumerate() {
        if let Some(predicate) = rule.if_predicate.as_deref() {
            // Trivial well-formedness — balanced parentheses. Anything more
            // belongs to the full predicate lexer.
            if !parens_balanced(predicate) {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::ApprovalRulePredicateSyntax,
                    severity: Severity::Warning,
                    message: format!(
                        "approval.rules[{i}].if has unbalanced parentheses; \
                         full predicate validation lands in S2-F04"
                    ),
                    path: ptr(&[root_spec(), "approval", "rules", &i.to_string(), "if"]),
                });
            } else {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::ApprovalRulePredicateSyntax,
                    severity: Severity::Warning,
                    message: format!(
                        "approval.rules[{i}].if accepted without full lexer \
                         validation (S2-F04 not yet shipped)"
                    ),
                    path: ptr(&[root_spec(), "approval", "rules", &i.to_string(), "if"]),
                });
            }
        }
    }
}

fn parens_balanced(s: &str) -> bool {
    let mut depth: i32 = 0;
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

// ---------- rule 15 ----------

fn rule_15_approval_diff_change(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(block) = m.spec.approval.as_ref() else {
        return;
    };
    let known: BTreeSet<&str> = KNOWN_DIFF_CHANGES.iter().copied().collect();
    for (i, rule) in block.rules.iter().enumerate() {
        if let Some(dc) = rule.diff_change.as_deref() {
            if !known.contains(dc) {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::ApprovalRuleDiffChangeUnknown,
                    severity: Severity::Error,
                    message: format!(
                        "approval.rules[{i}].diff_change {dc:?} is not one of {:?}",
                        KNOWN_DIFF_CHANGES
                    ),
                    path: ptr(&[
                        root_spec(),
                        "approval",
                        "rules",
                        &i.to_string(),
                        "diff_change",
                    ]),
                });
            }
        }
    }
}

// ---------- rule 16 ----------

fn rule_16_deploy_target(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(deploy) = m.spec.deploy.as_ref() else {
        return;
    };
    let Some(target) = deploy.target.as_deref() else {
        return;
    };
    if !ALLOWED_DEPLOY_TARGETS.contains(&target) {
        issues.push(ValidationIssue {
            code: ValidationIssueCode::DeployTargetNotInAllowedSet,
            severity: Severity::Error,
            message: format!(
                "deploy.target {target:?} is not one of {:?}",
                ALLOWED_DEPLOY_TARGETS
            ),
            path: ptr(&[root_spec(), "deploy", "target"]),
        });
    }
}

// ---------- rule 17 ----------

fn rule_17_airgap_no_cloud(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(deploy) = m.spec.deploy.as_ref() else {
        return;
    };
    if deploy.target.as_deref() != Some("air_gapped") {
        return;
    }
    for (i, surface) in deploy.surfaces.iter().enumerate() {
        if AIRGAP_FORBIDDEN_SURFACES.contains(&surface.as_str()) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::AirgapRejectsCloudSurface,
                severity: Severity::Error,
                message: format!(
                    "deploy.target=air_gapped rejects cloud surface {:?}",
                    surface
                ),
                path: ptr(&[root_spec(), "deploy", "surfaces", &i.to_string()]),
            });
        }
    }
}

// ---------- rule 18 ----------

fn rule_18_entity_type_unique(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (i, et) in m.spec.entity_types.iter().enumerate() {
        if let Some(&first) = seen.get(et.name.as_str()) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::EntityTypeNameDuplicate,
                severity: Severity::Error,
                message: format!(
                    "entity_types[{i}].name {:?} duplicates entry at index {first}",
                    et.name
                ),
                path: ptr(&[root_spec(), "entity_types", &i.to_string(), "name"]),
            });
        } else {
            seen.insert(et.name.as_str(), i);
        }
    }
}

// ---------- rule 19 (WARNING) ----------

fn rule_19_subagent_entity_mode(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    if m.spec.runtime.binding_mode != "per_subagent" {
        return;
    }
    let has_subagent_entity = m.spec.entity_types.iter().any(|et| et.name == "Subagent");
    if !has_subagent_entity {
        issues.push(ValidationIssue {
            code: ValidationIssueCode::SubagentEntityModeMismatch,
            severity: Severity::Warning,
            message: "binding_mode=per_subagent without a `Subagent` entity_type — \
                      capability checks on sub-agent principals will silently never match"
                .to_string(),
            path: ptr(&[root_spec(), "entity_types"]),
        });
    }
}

// ---------- rule 20 ----------

fn rule_20_acl_source_mode(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    for (i, src) in m.spec.acl_sources.iter().enumerate() {
        if !ALLOWED_ACL_SOURCE_MODES.contains(&src.mode.as_str()) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::AclSourceModeMismatch,
                severity: Severity::Error,
                message: format!(
                    "acl_sources[{i}].mode {:?} is not one of {:?}",
                    src.mode, ALLOWED_ACL_SOURCE_MODES
                ),
                path: ptr(&[root_spec(), "acl_sources", &i.to_string(), "mode"]),
            });
        }
    }
}

// ---------- rule 21 ----------

fn rule_21_enrichment_webhook_https(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(block) = m.spec.enrichment.as_ref() else {
        return;
    };
    for (i, hook) in block.webhooks.iter().enumerate() {
        let is_https = hook.url.starts_with("https://");
        if !is_https && !hook.allow_http {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::EnrichmentWebhookNotHttps,
                severity: Severity::Error,
                message: format!(
                    "enrichment.webhooks[{i}].url must use https:// (set allow_http: true \
                     for dev only)"
                ),
                path: ptr(&[root_spec(), "enrichment", "webhooks", &i.to_string(), "url"]),
            });
        } else if !is_https && hook.allow_http {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::EnrichmentWebhookNotHttps,
                severity: Severity::Warning,
                message: format!(
                    "enrichment.webhooks[{i}].url is http:// with allow_http=true (dev only)"
                ),
                path: ptr(&[root_spec(), "enrichment", "webhooks", &i.to_string(), "url"]),
            });
        }
    }
}

// ---------- rule 22 ----------

fn rule_22_approval_timeout(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let Some(block) = m.spec.approval.as_ref() else {
        return;
    };
    if let Some(t) = block.timeout.as_deref() {
        if !is_parseable_duration(t) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::ApprovalTimeoutUnparseable,
                severity: Severity::Error,
                message: format!(
                    "approval.timeout {t:?} is not parseable as Ns/Nm/Nh (e.g. 30s, 5m, 2h)"
                ),
                path: ptr(&[root_spec(), "approval", "timeout"]),
            });
        }
    }
    for (i, rule) in block.rules.iter().enumerate() {
        if let Some(t) = rule.timeout.as_deref() {
            if !is_parseable_duration(t) {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::ApprovalTimeoutUnparseable,
                    severity: Severity::Error,
                    message: format!(
                        "approval.rules[{i}].timeout {t:?} is not parseable as Ns/Nm/Nh"
                    ),
                    path: ptr(&[root_spec(), "approval", "rules", &i.to_string(), "timeout"]),
                });
            }
        }
    }
}

fn is_parseable_duration(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 2 {
        return false;
    }
    let (head, tail) = s.split_at(s.len() - 1);
    if !matches!(tail, "s" | "m" | "h") {
        return false;
    }
    if head.is_empty() {
        return false;
    }
    head.parse::<u64>().map(|n| n > 0).unwrap_or(false)
}

// ---------- rule 23 ----------

fn rule_23_framework_for_framework_hook(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    if m.spec.runtime.binding_mode != "framework_hook" {
        return;
    }
    match m.spec.runtime.framework.as_deref() {
        None => {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::FrameworkRequiredForFrameworkHook,
                severity: Severity::Error,
                message: "binding_mode=framework_hook requires runtime.framework to be set"
                    .to_string(),
                path: ptr(&[root_spec(), "runtime", "framework"]),
            });
        }
        Some(fw) if fw == "custom" || fw.is_empty() => {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::FrameworkRequiredForFrameworkHook,
                severity: Severity::Error,
                message: format!(
                    "binding_mode=framework_hook requires runtime.framework to be a \
                     concrete framework (got {fw:?})"
                ),
                path: ptr(&[root_spec(), "runtime", "framework"]),
            });
        }
        _ => {}
    }
}

// ---------- rule 24 ----------

fn rule_24_agent_id_uuid(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    if let Some(id) = m.metadata.agent_id.as_deref() {
        if uuid::Uuid::parse_str(id).is_err() {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::AgentIdNotUuid,
                severity: Severity::Error,
                message: format!("metadata.agent_id {id:?} is not a valid UUID"),
                path: ptr(&["metadata", "agent_id"]),
            });
        }
    }
}

// ---------- rule 25 ----------

fn rule_25_tenant_id_uuid(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    if let Some(id) = m.metadata.tenant_id.as_deref() {
        if uuid::Uuid::parse_str(id).is_err() {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::TenantIdNotUuid,
                severity: Severity::Error,
                message: format!("metadata.tenant_id {id:?} is not a valid UUID"),
                path: ptr(&["metadata", "tenant_id"]),
            });
        }
    }
}

// ---------- rule 28 (S3-20) — capability hierarchy depth ----------

/// Walk each capability's `parent_id` chain. Reject any chain that would
/// require more than `MAX_CAPABILITY_HIERARCHY_DEPTH` steps to reach a
/// root.
///
/// A cycle in `parent_id` is independently caught by rule 29; here we
/// guard against infinite loops with a per-walk `visited` set so a
/// pathological manifest can't hang the validator.
fn rule_28_capability_hierarchy_depth(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let by_id: HashMap<&str, &crate::types::CapabilityDecl> = m
        .spec
        .capabilities
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        let mut depth: u32 = 0;
        let mut current = cap.parent_id.as_deref();
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(cap.id.as_str());
        while let Some(parent) = current {
            if !visited.insert(parent) {
                // Cycle through parent_id — rule 29 reports it.
                break;
            }
            depth += 1;
            if depth > MAX_CAPABILITY_HIERARCHY_DEPTH {
                issues.push(ValidationIssue {
                    code: ValidationIssueCode::CapabilityHierarchyDepthExceeded,
                    severity: Severity::Error,
                    message: format!(
                        "capability {:?} parent chain exceeds max depth {} \
                         (matches agentum_capabilities::closure::MAX_DEPTH)",
                        cap.id, MAX_CAPABILITY_HIERARCHY_DEPTH
                    ),
                    path: ptr(&[root_spec(), "capabilities", &i.to_string(), "parent_id"]),
                });
                break;
            }
            current = by_id.get(parent).and_then(|c| c.parent_id.as_deref());
        }
    }
}

// ---------- rule 29 (S3-20) — combined parent+requires cycle ----------

/// DFS over the union of *hierarchy* (`parent → child`) and *requires*
/// (`dependent → dep`) edges. Rule 8 already catches `requires`-only
/// cycles; rule 29 catches mixed-edge cycles per master design § Validation
/// rule 6: "A's child B requires A — circular".
///
/// **Edge direction convention** — chosen so master design rule 6 maps to a
/// standard graph cycle:
///
/// - `parent_id` is stored on the child (B.parent_id = "A"), but the edge
///   is emitted as `A → B` ("A is the parent of B"). The storage direction
///   is inverted to match the master-design dependency-shortcut language.
/// - `requires` is stored on the dependent (B.requires = [A]) and the edge
///   is emitted as `B → A` ("B depends on A").
///
/// Master design rule 6 ("A's child B requires A") therefore becomes the
/// cycle `A → B → A`.
///
/// We use white/grey/black colouring. Back-edges to a grey node are cycles;
/// we report each cycle once via the `reported` set, keyed on the node where
/// the back-edge was detected.
fn rule_29_capability_hierarchy_cycle(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    // Build the union edge map up front so we walk each capability once.
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    // Ensure every declared id has a (possibly empty) bucket so DFS roots
    // start from white state.
    for c in &m.spec.capabilities {
        edges.entry(c.id.as_str()).or_default();
    }
    for c in &m.spec.capabilities {
        // Hierarchy: parent → child (inverted from on-disk `parent_id`).
        if let Some(parent) = c.parent_id.as_deref() {
            edges.entry(parent).or_default().push(c.id.as_str());
        }
        // Requires: dependent → dep (storage direction).
        let bucket = edges.entry(c.id.as_str()).or_default();
        for r in &c.requires {
            bucket.push(r.as_str());
        }
    }

    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=white, 1=grey, 2=black
    let mut reported: HashSet<&str> = HashSet::new();

    fn visit<'a>(
        node: &'a str,
        edges: &'a HashMap<&'a str, Vec<&'a str>>,
        state: &mut HashMap<&'a str, u8>,
        reported: &mut HashSet<&'a str>,
        issues: &mut Vec<ValidationIssue>,
        depth: usize,
    ) {
        if depth > MAX_CAPABILITY_DEPTH {
            return;
        }
        let entry = state.entry(node).or_insert(0);
        match *entry {
            1 => {
                if reported.insert(node) {
                    issues.push(ValidationIssue {
                        code: ValidationIssueCode::CapabilityHierarchyCycle,
                        severity: Severity::Error,
                        message: format!(
                            "capability hierarchy (parent_id + requires) contains a cycle \
                             reaching {node:?}"
                        ),
                        path: format!("/spec/capabilities (cycle at {node})"),
                    });
                }
                return;
            }
            2 => return,
            _ => {}
        }
        *entry = 1;
        if let Some(succs) = edges.get(node) {
            for s in succs {
                visit(s, edges, state, reported, issues, depth + 1);
            }
        }
        state.insert(node, 2);
    }

    for cap in &m.spec.capabilities {
        if state.get(cap.id.as_str()).copied().unwrap_or(0) == 0 {
            visit(
                cap.id.as_str(),
                &edges,
                &mut state,
                &mut reported,
                issues,
                0,
            );
        }
    }
}

// ---------- rule 30 (S3-20) — customer_visible requires non-empty display ----------

/// Any capability that surfaces in the customer-facing toggle UI must
/// carry a non-empty human-readable label. `display = None` and
/// `display = Some("")` are both rejected.
fn rule_30_capability_customer_visible_display(
    m: &AgentManifest,
    issues: &mut Vec<ValidationIssue>,
) {
    for (i, cap) in m.spec.capabilities.iter().enumerate() {
        if !cap.customer_visible {
            continue;
        }
        let empty_display = cap
            .display
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if empty_display {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::CapabilityCustomerVisibleMissingDisplay,
                severity: Severity::Error,
                message: format!(
                    "capability {:?} sets customer_visible=true and must declare a \
                     non-empty `display` label",
                    cap.id
                ),
                path: ptr(&[root_spec(), "capabilities", &i.to_string(), "display"]),
            });
        }
    }
}

// ---------- rule 31 (M2/G15) — declared tool must have a backing permit ----------

/// Warn on any `spec.declared_tools[].name` that has no backing Cedar
/// permit. Enforcement is a strict dual-gate — the B7 `declared_tools`
/// fence AND a Cedar `permit(tool:<name>)` must both pass — but the
/// auto-permit emitter (`printer::v1::emit_capability_permits`) only emits
/// a permit for tools bound to a `capabilities[].tools` list, NOT for a
/// bare `declared_tools[]` entry. A declared-but-unpermitted tool therefore
/// silently denies at Cedar (`deny_cedar_policy`), surprising authors.
///
/// A declared tool is considered *backed* when either:
///   - its name appears in some `capabilities[].tools` list (the
///     capability auto-permit covers it), OR
///   - some `spec.policies[]` Cedar body references `tool:<name>` (an
///     operator-authored permit — e.g. `action == Agentum::Action::"tool:<name>"`).
///
/// MCP-shape tool names (`____mcp` / `_mcp_` markers) are exempt — those
/// are grant-governed via the MCP fence, not declared-tool-governed, so
/// they never need a `tool:<name>` permit.
///
/// Warning-level (not Error): existing manifests carrying unpermitted
/// declared tools must still parse, but the footgun surfaces in
/// `validation_issues` so the revision approver sees it.
fn rule_31_declared_tool_backing_permit(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    // Union of every tool name bound to a capability — those are covered by
    // the auto-permit emitter.
    let capability_tools: HashSet<&str> = m
        .spec
        .capabilities
        .iter()
        .flat_map(|c| c.tools.iter().map(|t| t.as_str()))
        .collect();

    for (i, dt) in m.spec.declared_tools.iter().enumerate() {
        let name = dt.name.as_str();

        // MCP-shape names are grant-governed, not declared-tool-governed.
        if is_mcp_shaped_tool_name(name) {
            continue;
        }

        if capability_tools.contains(name) {
            continue;
        }

        // Fall back to an operator-authored policy that permits this tool.
        let needle = format!("tool:{name}");
        let policy_permits = m.spec.policies.iter().any(|p| {
            p.cedar
                .as_deref()
                .map(|c| c.contains(&needle))
                .unwrap_or(false)
        });
        if policy_permits {
            continue;
        }

        issues.push(ValidationIssue {
            code: ValidationIssueCode::DeclaredToolNoBackingPermit,
            severity: Severity::Warning,
            message: format!(
                "declared tool {name:?} has no backing Cedar permit — it is not \
                 bound to any capability's `tools` list and no policy permits \
                 `tool:{name}`; under the strict dual-gate this tool will \
                 silently deny at Cedar (deny_cedar_policy)"
            ),
            path: ptr(&[root_spec(), "declared_tools", &i.to_string(), "name"]),
        });
    }
}

/// MCP-namespaced tool names carry a `____mcp` (LLM-plane) or `_mcp_` (SDK)
/// marker; they are resolved to the canonical `mcp.tool.call` fence and
/// governed by MCP grants, so they are exempt from the declared-tool permit
/// check. Mirrors the marker detection in
/// `agentum-pdp::proxy::parse_mcp_tool_name`.
fn is_mcp_shaped_tool_name(name: &str) -> bool {
    name.contains("____mcp") || name.contains("_mcp_")
}

// ---------- rule 32 (B3 slice 1) — customer policy must be bounded ----------

/// Reject any `spec.customer_policies[]` entry that leaves BOTH
/// `match_customer_id` and `match_user_tier` unset. Such a policy has an
/// unbounded scope — it applies to every principal — which is what
/// `policies[]` is for. A `customer_policies[]` entry must scope to a
/// customer, a tier, or both.
fn rule_32_customer_policy_bounded(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    for (i, cp) in m.spec.customer_policies.iter().enumerate() {
        if cp.match_customer_id.is_none() && cp.match_user_tier.is_none() {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::CustomerPolicyUnbounded,
                severity: Severity::Error,
                message: format!(
                    "customer_policy {:?} sets neither match_customer_id nor \
                     match_user_tier — an unbounded scope belongs in spec.policies[]",
                    cp.id
                ),
                path: ptr(&[root_spec(), "customer_policies", &i.to_string()]),
            });
        }
    }
}

// ---------- rule 33 (B3 slice 1) — customer policy id unique ----------

/// Reject duplicate `spec.customer_policies[].id` values so each emitted
/// Cedar block carries a distinct `// customer_policy: <id>` attribution.
fn rule_33_customer_policy_id_unique(m: &AgentManifest, issues: &mut Vec<ValidationIssue>) {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (i, cp) in m.spec.customer_policies.iter().enumerate() {
        if let Some(&first) = seen.get(cp.id.as_str()) {
            issues.push(ValidationIssue {
                code: ValidationIssueCode::CustomerPolicyIdDuplicate,
                severity: Severity::Error,
                message: format!(
                    "customer_policy id {:?} duplicates earlier entry at index {first}",
                    cp.id
                ),
                path: ptr(&[root_spec(), "customer_policies", &i.to_string(), "id"]),
            });
        } else {
            seen.insert(cp.id.as_str(), i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    const MIN: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
"#;

    #[test]
    fn min_manifest_no_errors() {
        let m = parse(MIN).expect("parse");
        let issues = validate(&m);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    #[test]
    fn binding_mode_rejected() {
        let bad = MIN.replace("orchestrator", "unknown_mode");
        let m = parse(&bad).expect("parse");
        let issues = validate(&m);
        assert!(issues.iter().any(
            |i| i.code == ValidationIssueCode::BindingModeNotInAllowedSet
                && i.severity == Severity::Error
        ));
    }

    #[test]
    fn cycle_detected() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: a
      default_enabled: false
      risk: medium
      requires: [b]
    - id: b
      default_enabled: false
      risk: medium
      requires: [a]
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(issues
            .iter()
            .any(|i| i.code == ValidationIssueCode::CapabilityRequiresCycle));
    }

    #[test]
    fn duration_parser() {
        assert!(is_parseable_duration("30s"));
        assert!(is_parseable_duration("5m"));
        assert!(is_parseable_duration("2h"));
        assert!(!is_parseable_duration("30"));
        assert!(!is_parseable_duration("s"));
        assert!(!is_parseable_duration("0s"));
        assert!(!is_parseable_duration("forever"));
    }

    // ---- Y03 Sub-A: PII field-rule wire shape -----------------------------

    /// The canonical happy-path: a `pii.field_rules` entry with a JSONPath
    /// `path` and a typed `mode` parses cleanly and produces zero errors.
    #[test]
    fn pii_jsonpath_valid_produces_no_errors() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  pii:
    rules:
      - tool: search
        path: $.args.query
        mode: hash
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let pii_issues: Vec<_> = issues
            .iter()
            .filter(|i| i.code == ValidationIssueCode::PiiMaskKindUnknown)
            .collect();
        assert!(
            pii_issues.is_empty(),
            "unexpected PII issues: {pii_issues:#?}"
        );
    }

    /// Y03 Sub-A promotes rule 13 from a WARNING to an ERROR when the
    /// `path` is the legacy JSON-pointer shape (`/args/email`).
    #[test]
    fn pii_json_pointer_path_is_error_not_warning() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  pii:
    rules:
      - tool: search
        path: /args/email
        mode: hash
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let hits: Vec<_> = issues
            .iter()
            .filter(|i| i.code == ValidationIssueCode::PiiMaskKindUnknown)
            .collect();
        assert_eq!(hits.len(), 1, "expected exactly one rule-13 issue");
        assert_eq!(
            hits[0].severity,
            Severity::Error,
            "rule 13 must now be ERROR, not WARNING"
        );
        assert_eq!(hits[0].path, "/spec/pii/rules/0/path");
    }

    #[test]
    fn pii_unbalanced_brackets_path_is_error() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  pii:
    rules:
      - tool: search
        path: "$.tools[0.args.email"
        mode: hash
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(issues
            .iter()
            .any(|i| i.code == ValidationIssueCode::PiiMaskKindUnknown
                && i.severity == Severity::Error));
    }

    #[test]
    fn pii_mode_serde_is_snake_case() {
        use crate::types::PiiMode;
        assert_eq!(serde_json::to_string(&PiiMode::Drop).unwrap(), "\"drop\"");
        assert_eq!(serde_json::to_string(&PiiMode::Hash).unwrap(), "\"hash\"");
        assert_eq!(
            serde_json::to_string(&PiiMode::Tokenize).unwrap(),
            "\"tokenize\""
        );
        assert_eq!(serde_json::to_string(&PiiMode::Mask).unwrap(), "\"mask\"");
        let parsed: PiiMode = serde_json::from_str("\"tokenize\"").unwrap();
        assert_eq!(parsed, PiiMode::Tokenize);
    }

    #[test]
    fn validate_jsonpath_subset() {
        // Valid forms.
        assert!(validate_jsonpath("$.args.email").is_ok());
        assert!(validate_jsonpath("$.args.*").is_ok());
        assert!(validate_jsonpath("$..email").is_ok());
        assert!(validate_jsonpath("$.tools[0].args.email").is_ok());
        assert!(validate_jsonpath("$.tools[*].args.email").is_ok());
        assert!(validate_jsonpath("$[\"args\"].email").is_ok());

        // Invalid forms.
        assert!(validate_jsonpath("").is_err());
        assert!(validate_jsonpath("/args/email").is_err());
        assert!(validate_jsonpath("args.email").is_err());
        assert!(validate_jsonpath("$.tools[0.args").is_err());
        assert!(validate_jsonpath("$.tools0].args").is_err());
    }

    // ---- S3-20 rule 28 — capability hierarchy depth ---------------------

    /// 7-deep parent chain (one step over the cap of 6) triggers rule 28.
    #[test]
    fn rule_28_chain_of_eight_caps_exceeds_depth() {
        // c0 ← c1 ← c2 ← ... ← c7 (c7's chain to c0 is 7 hops, > 6).
        // Every cap declares the S3-19a required fields with safe-by-default
        // values — the test exercises the rule, not the field semantics.
        let mut caps = String::new();
        caps.push_str("    - id: c0\n      default_enabled: false\n      risk: medium\n");
        for i in 1..=7 {
            caps.push_str(&format!(
                "    - id: c{i}\n      default_enabled: false\n      risk: medium\n      parent_id: c{}\n",
                i - 1
            ));
        }
        let yaml = format!(
            r#"apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
{caps}
"#
        );
        let m = parse(&yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            issues.iter().any(
                |i| i.code == ValidationIssueCode::CapabilityHierarchyDepthExceeded
                    && i.severity == Severity::Error
            ),
            "expected hierarchy depth error, got {issues:#?}"
        );
    }

    /// A chain exactly at the depth cap (6) is legal.
    #[test]
    fn rule_28_chain_at_max_depth_is_legal() {
        // c0 ← c1 ← c2 ← c3 ← c4 ← c5 ← c6 — six hops from c6 to c0.
        let mut caps = String::new();
        caps.push_str("    - id: c0\n      default_enabled: false\n      risk: medium\n");
        for i in 1..=6 {
            caps.push_str(&format!(
                "    - id: c{i}\n      default_enabled: false\n      risk: medium\n      parent_id: c{}\n",
                i - 1
            ));
        }
        let yaml = format!(
            r#"apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
{caps}
"#
        );
        let m = parse(&yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CapabilityHierarchyDepthExceeded),
            "chain at MAX_DEPTH must not violate rule 28; got {issues:#?}"
        );
    }

    // ---- S3-20 rule 29 — combined parent+requires cycle -----------------

    /// Master design § Validation rule 6: A's child B requires A → circular
    /// through the union of parent + requires edges.
    #[test]
    fn rule_29_parent_child_requires_back_to_parent_is_cycle() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: a
      default_enabled: false
      risk: medium
    - id: b
      default_enabled: false
      risk: medium
      parent_id: a
      requires: [a]
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CapabilityHierarchyCycle
                    && i.severity == Severity::Error),
            "expected combined-graph cycle error, got {issues:#?}"
        );
    }

    /// Hierarchy-only path with no requires edges must not trigger rule 29
    /// (it's a tree, not a cycle).
    #[test]
    fn rule_29_tree_without_requires_is_not_a_cycle() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: a
      default_enabled: false
      risk: medium
    - id: b
      default_enabled: false
      risk: medium
      parent_id: a
    - id: c
      default_enabled: false
      risk: medium
      parent_id: b
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CapabilityHierarchyCycle),
            "tree must not be flagged as cycle; got {issues:#?}"
        );
    }

    // ---- S3-20 rule 30 — customer_visible ⇒ non-empty display ----------

    #[test]
    fn rule_30_customer_visible_without_display_is_error() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: visible_cap
      default_enabled: true
      risk: low
      customer_visible: true
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            issues.iter().any(|i| i.code
                == ValidationIssueCode::CapabilityCustomerVisibleMissingDisplay
                && i.severity == Severity::Error),
            "expected display-missing error, got {issues:#?}"
        );
    }

    #[test]
    fn rule_30_customer_visible_with_empty_string_display_is_error() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: visible_cap
      default_enabled: true
      risk: low
      customer_visible: true
      display: ""
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            issues.iter().any(|i| i.code
                == ValidationIssueCode::CapabilityCustomerVisibleMissingDisplay
                && i.severity == Severity::Error),
            "expected display-missing error for empty string, got {issues:#?}"
        );
    }

    #[test]
    fn rule_30_customer_visible_with_display_is_legal() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: visible_cap
      default_enabled: true
      risk: low
      customer_visible: true
      display: "Visible capability"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CapabilityCustomerVisibleMissingDisplay),
            "legal shape must not be flagged; got {issues:#?}"
        );
    }

    #[test]
    fn rule_30_customer_visible_false_does_not_require_display() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: hidden_cap
      default_enabled: false
      risk: medium
      customer_visible: false
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CapabilityCustomerVisibleMissingDisplay),
            "customer_visible=false must not require display; got {issues:#?}"
        );
    }

    // ---- Master design § Validation rules 8/9/10 — explicit legal shapes -

    /// Rule 8: `customer_visible: false` parent with a `customer_visible:
    /// true` child is allowed (parent acts as a group header).
    #[test]
    fn legal_shape_invisible_parent_visible_child() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: group_header
      default_enabled: false
      risk: medium
      customer_visible: false
    - id: visible_child
      default_enabled: true
      risk: low
      parent_id: group_header
      customer_visible: true
      display: "Child capability"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Rule 9: `customer_visible: true` with a `customer_visible: false`
    /// parent is allowed (orphan checkbox, less ideal UI but legal).
    #[test]
    fn legal_shape_visible_child_invisible_parent() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: hidden_parent
      default_enabled: false
      risk: medium
      customer_visible: false
    - id: orphan_visible
      default_enabled: true
      risk: low
      parent_id: hidden_parent
      customer_visible: true
      display: "Orphan toggle"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    // ---- M2/G15 rule 31 — declared tool must have a backing permit ------

    /// A `declared_tools[]` entry whose name is neither bound to a
    /// capability nor permitted by a policy surfaces a warning-level issue.
    #[test]
    fn rule_31_declared_tool_without_permit_warns() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  declared_tools:
    - name: foo
      capability: some_cap
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let hits: Vec<_> = issues
            .iter()
            .filter(|i| i.code == ValidationIssueCode::DeclaredToolNoBackingPermit)
            .collect();
        assert_eq!(hits.len(), 1, "expected one G15 issue, got {issues:#?}");
        assert_eq!(hits[0].severity, Severity::Warning);
        assert_eq!(hits[0].path, "/spec/declared_tools/0/name");
        assert!(hits[0].message.contains("foo"));
    }

    /// A declared tool whose name IS bound to a `capabilities[].tools`
    /// list is auto-permitted — no G15 issue.
    #[test]
    fn rule_31_declared_tool_backed_by_capability_is_clean() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: read_data
      default_enabled: true
      risk: low
      tools: [foo]
  declared_tools:
    - name: foo
      capability: read_data
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::DeclaredToolNoBackingPermit),
            "capability-backed declared tool must not warn; got {issues:#?}"
        );
    }

    /// A declared tool permitted by an operator `policies[].cedar` body
    /// (referencing `tool:foo`) is backed — no G15 issue.
    #[test]
    fn rule_31_declared_tool_backed_by_policy_is_clean() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  declared_tools:
    - name: foo
      capability: some_cap
  policies:
    - id: p_foo
      cedar: 'permit(principal, action == Agentum::Action::"tool:foo", resource);'
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::DeclaredToolNoBackingPermit),
            "policy-permitted declared tool must not warn; got {issues:#?}"
        );
    }

    /// MCP-shape declared tool names are grant-governed and exempt.
    #[test]
    fn rule_31_mcp_shaped_declared_tool_is_exempt() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  declared_tools:
    - name: agentum-fs____read_file____mcp
      capability: some_cap
    - name: read_file_mcp_agentum-fs
      capability: some_cap
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::DeclaredToolNoBackingPermit),
            "MCP-shape declared tools must be exempt; got {issues:#?}"
        );
    }

    // ---- B3 slice 1 rule 32/33 — customer_policies[] validation ---------

    #[test]
    fn rule_32_unbounded_customer_policy_is_error() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  customer_policies:
    - id: cp_unbounded
      cedar: "forbid(principal, action, resource);"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let hits: Vec<_> = issues
            .iter()
            .filter(|i| i.code == ValidationIssueCode::CustomerPolicyUnbounded)
            .collect();
        assert_eq!(hits.len(), 1, "expected one rule-32 issue, got {issues:#?}");
        assert_eq!(hits[0].severity, Severity::Error);
        assert_eq!(hits[0].path, "/spec/customer_policies/0");
    }

    #[test]
    fn rule_32_customer_scoped_policy_is_clean() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  customer_policies:
    - id: cp_acme
      match_customer_id: acme
      cedar: "forbid(principal, action, resource);"
    - id: cp_free
      match_user_tier: free
      cedar: "forbid(principal, action, resource);"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            !issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CustomerPolicyUnbounded),
            "bounded customer policies must not warn; got {issues:#?}"
        );
    }

    #[test]
    fn rule_33_duplicate_customer_policy_id_is_error() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  customer_policies:
    - id: cp_dup
      match_customer_id: acme
      cedar: "forbid(principal, action, resource);"
    - id: cp_dup
      match_user_tier: pro
      cedar: "permit(principal, action, resource);"
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        assert!(
            issues
                .iter()
                .any(|i| i.code == ValidationIssueCode::CustomerPolicyIdDuplicate
                    && i.severity == Severity::Error),
            "expected duplicate-id error, got {issues:#?}"
        );
    }

    #[test]
    fn customer_policy_round_trips_through_parse() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  customer_policies:
    - id: cp_acme
      match_customer_id: acme
      match_user_tier: pro
      cedar: "forbid(principal, action, resource);"
      advice: "require_hitl:approvals=2"
      posture: enforce
"#;
        let m = parse(yaml).expect("parse");
        let cp = &m.spec.customer_policies[0];
        assert_eq!(cp.id, "cp_acme");
        assert_eq!(cp.match_customer_id.as_deref(), Some("acme"));
        assert_eq!(cp.match_user_tier.as_deref(), Some("pro"));
        assert_eq!(cp.posture.as_deref(), Some("enforce"));
        let issues = validate(&m);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Rule 10: `tools` may be empty — capability serves as grouping /
    /// policy-rails marker.
    #[test]
    fn legal_shape_capability_with_empty_tools() {
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: policy_marker
      default_enabled: false
      risk: medium
      tools: []
"#;
        let m = parse(yaml).expect("parse");
        let issues = validate(&m);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }
}
