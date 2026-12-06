//! Canonical Cedar printer — v1.
//!
//! Emits canonical Cedar text from an [`AgentManifest`]. The output is
//! byte-deterministic: same input produces the same byte output regardless of
//! process, host OS, time zone, locale, or `RUST_HASH_SEED`. That guarantee
//! is the foundation of `manifest_hash` (the hash chain) and `lupid
//! revision verify`.
//!
//! ## Output shape
//!
//! ```text
//! # printer_version: 3
//! # --- schema ---
//! entity User in [] { capabilities: Set<String> };
//! entity Action in [];
//! entity Resource in [];
//! …                  // additional entities driven by binding_mode + entity_types
//!
//! # --- policies ---
//! // p_default
//! permit(principal, action, resource);
//!
//! // p_hitl
//! @advice("require_hitl:approvals=2,timeout=600")
//! permit(...);
//! ```
//!
//! ## Determinism strategy
//!
//! Every aggregate we serialize is keyed by a stable string and sorted
//! lexicographically via [`BTreeMap`] / [`Vec::sort`]. We never reach for
//! `serde_json::Map` or `HashMap` — `cedar-policy-core` enables
//! `serde_json/preserve_order` transitively, so a `serde_json::Map` would
//! preserve insertion order and flip output depending on parse path.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::error::PrintError;
use crate::types::{
    AclSourceDecl, AgentManifest, CapabilityDecl, CustomerPolicyDecl, EntityTypeDecl, PolicyDecl,
};

/// Canonical-form version embedded in the `# printer_version: N` prefix.
///
/// **Distinct from [`crate::error::PrinterVersion`]** (the dispatcher
/// identifier that picks which `printer/vN.rs` module runs): this constant
/// is the version of the canonical-text *output shape*. The two travel in
/// lockstep most of the time, but the convention is:
///
/// - Bumping `PrinterVersion` introduces a sibling `vN.rs` module and a
///   new dispatcher arm.
/// - Bumping `CANONICAL_FORM_VERSION` (this constant) marks a
///   backward-incompatible change to the bytes emitted by the existing
///   module — `manifest_hash` will differ even for inputs that semantically
///   match a pre-bump manifest. Used when this module evolves in-place
///   (e.g. S3-19a added five `CapabilityDecl` fields and emits two more
///   in the per-capability metadata line).
///
/// Invariant 2 of `.claude/rules/manifest.md` requires bumping one or the
/// other on any canonicalization change.
///
/// History:
/// - `1` — initial S2-C01 shape.
/// - `2` — S3-19a adds `default_enabled` + `risk` to the capability
///   metadata line.
/// - `3` — B3 slice 1 adds the `customer_policies[]` block (per-customer /
///   per-tier match-guarded Cedar) after operator policies.
/// - `4` — B3-FINDING guards each customer-policy match with a Cedar `has`
///   existence check (`principal has customer_id && ...`,
///   `context has user_tier && ...`) so the rule fail-SAFES to non-match on
///   planes/requests where the attribute is absent, instead of raising a
///   Cedar missing-attribute error that fails the whole evaluation closed.
pub const CANONICAL_FORM_VERSION: u32 = 4;

/// Emit the canonical Cedar text for the supplied manifest under printer
/// version 1 (canonical-form version 2 as of S3-19a).
///
/// Returns the full document including the `# printer_version: N` prefix
/// line (where `N` = [`CANONICAL_FORM_VERSION`]) and the two section
/// dividers (`# --- schema ---`, `# --- policies ---`). The returned string
/// is byte-deterministic for a given manifest.
pub fn emit(manifest: &AgentManifest) -> Result<String, PrintError> {
    let mut out = String::new();

    // Version prefix is load-bearing — manifest_hash inputs always begin
    // with this exact line. Do not move it.
    let _ = writeln!(out, "# printer_version: {CANONICAL_FORM_VERSION}");

    out.push_str("# --- schema ---\n");
    emit_schema(&mut out, manifest);
    out.push('\n');

    out.push_str("# --- policies ---\n");
    emit_policies(&mut out, manifest);

    Ok(out)
}

/// Emit ONLY the loadable Cedar **policy** text for the supplied manifest
/// under printer version 1 — the `@advice(...)` + `permit/forbid ... when
/// {...};` statements that the auto-permit emitter and operator policies
/// produce, with `//` comments and no schema/header lines.
///
/// Unlike [`emit`], this output is intended to be fed directly to
/// `cedar_policy::PolicySet::from_str`: it contains **no** `# printer_version`
/// header, **no** `# --- schema/policies ---` separators, and **no**
/// `entity ... {}` schema declarations (Cedar's policy grammar rejects all of
/// those — `#` is not a Cedar comment, and `entity` is schema grammar). For a
/// zero-capability manifest with no operator policies the output is the empty
/// string, which `PolicySet::from_str` accepts as the empty (deny-all)
/// PolicySet.
///
/// The embedded entity schema in [`emit`] is dead for parse purposes (the
/// Cedar validator's schema comes from `agent_schemas`, not the printer
/// block), so dropping it here loses nothing — it is purely the human-readable
/// preview + `manifest_hash` input that [`emit`] retains. This emitter is what
/// [`crate::printer::emit_cedar_policies`] dispatches to; see R72.
///
/// Determinism is identical to [`emit_policies`]: capabilities sorted by id,
/// tools sorted within each capability, requires sorted, operator policies
/// sorted by id. This text does NOT feed `manifest_hash` (that stays on
/// [`emit`]), so its byte shape is free to diverge from the combined doc.
pub fn emit_cedar_policies(manifest: &AgentManifest) -> Result<String, PrintError> {
    let mut out = String::new();
    emit_policies(&mut out, manifest);
    Ok(out)
}

// --------------------------------------------------------------------------
// schema emission
// --------------------------------------------------------------------------

fn emit_schema(out: &mut String, manifest: &AgentManifest) {
    let runtime = &manifest.spec.runtime;
    let binding_mode = runtime.binding_mode.as_str();

    // Baseline entities (always emitted, in fixed order).
    out.push_str("entity User in [] { capabilities: Set<String> };\n");
    out.push_str("entity Action in [];\n");
    out.push_str("entity Resource in [];\n");

    // Binding-mode-driven entity declarations + custom entity_types.
    // We collect declared-entity-type names into a set so we can dispatch
    // both on `binding_mode` AND on whatever the manifest explicitly
    // declared. The dispatch is data-driven, NOT archetype-gated.
    let declared: BTreeSet<&str> = manifest
        .spec
        .entity_types
        .iter()
        .map(|e: &EntityTypeDecl| e.name.as_str())
        .collect();

    let needs_subagent = binding_mode == "per_subagent" || declared.contains("Subagent");
    if needs_subagent {
        out.push_str("entity Subagent in [User] { capabilities: Set<String>, parent: User };\n");
    }

    if binding_mode == "acl_edge" || declared.contains("AclSource") {
        out.push_str("entity AclSource = String;\n");
    }

    if declared.contains("Channel") {
        out.push_str("entity Channel = String;\n");
    }

    if binding_mode == "actor_per_instance" || declared.contains("Instance") {
        out.push_str("entity Instance in [] { actor_id: String };\n");
    }

    // Any *other* declared entity types — emitted in sorted order to keep
    // output stable when operators add a new custom type. We skip the names
    // we've already handled above so they don't double-emit.
    let already_emitted: &[&str] = &["Subagent", "AclSource", "Channel", "Instance"];
    for entity in &collect_custom_entity_types(&declared, already_emitted) {
        // Custom types we don't know the shape of: emit as opaque string
        // entity. Operators that need richer attributes should declare them
        // explicitly via a future schema-evolution change.
        let _ = writeln!(out, "entity {entity} = String;");
    }

    emit_acl_sources(out, &manifest.spec.acl_sources, binding_mode);

    // Framework-hook binding mode is annotated as a comment-only signal so
    // the schema stays minimal; the actual runtime hook lives in the SDK.
    if binding_mode == "framework_hook" {
        if let Some(fw) = runtime.framework.as_deref() {
            let _ = writeln!(out, "// framework_hook: {fw}");
        }
    }
}

fn collect_custom_entity_types<'a>(
    declared: &BTreeSet<&'a str>,
    already_emitted: &[&str],
) -> Vec<&'a str> {
    let mut out: Vec<&str> = declared
        .iter()
        .copied()
        .filter(|n| !already_emitted.contains(n))
        .collect();
    out.sort();
    out
}

fn emit_acl_sources(out: &mut String, sources: &[AclSourceDecl], binding_mode: &str) {
    if sources.is_empty() {
        return;
    }
    // Emit `// acl_source: <name> mode=<mode>` comments in sorted name order.
    // Bigger semantic emission (entity-relation attachment) belongs to a
    // future binding-mode-specific schema change; here we just preserve the
    // declaration deterministically.
    let mut sorted: Vec<&AclSourceDecl> = sources.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let _ = writeln!(out, "// binding_mode: {binding_mode}");
    for s in sorted {
        let _ = writeln!(out, "// acl_source: {} mode={}", s.name, s.mode);
    }
}

// --------------------------------------------------------------------------
// policies emission
// --------------------------------------------------------------------------

fn emit_policies(out: &mut String, manifest: &AgentManifest) {
    // Capability listing (comment-only metadata so the policy section is
    // self-describing without polluting Cedar parse). Sorted by id.
    let mut caps: Vec<&CapabilityDecl> = manifest.spec.capabilities.iter().collect();
    caps.sort_by(|a, b| a.id.cmp(&b.id));
    for cap in &caps {
        emit_capability_metadata(out, cap);
    }
    if !caps.is_empty() {
        out.push('\n');
    }

    // Tools — sorted lexicographically by (capability_id, tool_name).
    let tool_lines = collect_tool_lines(manifest);
    for line in &tool_lines {
        let _ = writeln!(out, "{line}");
    }
    if !tool_lines.is_empty() {
        out.push('\n');
    }

    // Auto-emitted capability permits (S3-18). For every capability with a
    // non-empty `tools` list, emit one `permit` per (capability, tool) pair
    // gated on `principal.capabilities.contains("<cap_id>")` plus the
    // `.contains(...)` chain for the requires graph. These permits ship
    // alongside operator-authored policies; any-permit-wins is Cedar's
    // default. The `@advice("capability:<cap_id>")` annotation lets
    // downstream consumers (audit, policy debugger) attribute a decision
    // back to its source capability. Emission order is deterministic —
    // capabilities sorted by id, tools sorted within each capability —
    // because the canonical Cedar text feeds `manifest_hash`.
    let auto_emitted = emit_capability_permits(out, manifest);

    // Policies — sorted by stable policy id. The Cedar body inside each
    // policy is verbatim from the manifest; operators control its shape and
    // we never reformat their syntax.
    let mut policies: Vec<&PolicyDecl> = manifest.spec.policies.iter().collect();
    policies.sort_by(|a, b| a.id.cmp(&b.id));
    // If we emitted auto-permits AND have operator policies to follow,
    // separate the two sections with a blank line for readability. The
    // auto-permit block already ends with a newline.
    if auto_emitted && !policies.is_empty() {
        out.push('\n');
    }
    for (i, policy) in policies.iter().enumerate() {
        emit_policy(out, policy);
        if i + 1 < policies.len() {
            out.push('\n');
        }
    }

    // Customer policies (B3 slice 1) — per-customer / per-tier match-guarded
    // Cedar, emitted AFTER the capability-permit block and operator policies.
    // `has_prior` decides whether a blank-line separator precedes the block.
    let has_prior = auto_emitted || !policies.is_empty();
    emit_customer_policies(out, manifest, has_prior);
}

/// Emit Cedar for every `spec.customer_policies[]` entry, sorted by `id`.
///
/// Each entry produces a leading `// customer_policy: <id>` comment, an
/// optional `@advice(...)` annotation, and the operator's verbatim `cedar`
/// body with a `when { ... }` match guard appended before the trailing `;`.
/// Each match is `has`-guarded so an absent attribute yields a non-match
/// (fail-safe) instead of a Cedar missing-attribute error (B3-FINDING):
///
/// - both matches → `when { principal has customer_id && principal.customer_id == "X" && context has user_tier && context.user_tier == "Y" }`
/// - only customer → `when { principal has customer_id && principal.customer_id == "X" }`
/// - only tier     → `when { context has user_tier && context.user_tier == "Y" }`
///
/// The `cedar` body is treated as VERBATIM (supports `permit` and `forbid`);
/// we only strip a single trailing `;` and append our guard as an additional
/// `when` clause — Cedar ANDs multiple `when` clauses, so any operator-authored
/// `when` is preserved and combined with the guard. `has_prior` inserts a
/// blank-line separator when earlier policy blocks were emitted.
fn emit_customer_policies(out: &mut String, manifest: &AgentManifest, has_prior: bool) {
    let mut policies: Vec<&CustomerPolicyDecl> = manifest.spec.customer_policies.iter().collect();
    policies.sort_by(|a, b| a.id.cmp(&b.id));

    for (i, cp) in policies.iter().enumerate() {
        // Separator: a blank line before the first entry if earlier blocks
        // exist, and between consecutive entries.
        if (i == 0 && has_prior) || i > 0 {
            out.push('\n');
        }

        let _ = writeln!(out, "// customer_policy: {}", cp.id);
        if let Some(advice) = cp.advice.as_deref() {
            let _ = writeln!(out, "@advice(\"{}\")", escape_cedar_string(advice));
        }

        // Verbatim body, minus a single trailing `;`, plus the match guard.
        let body = cp.cedar.trim_end();
        let body = body.strip_suffix(';').unwrap_or(body).trim_end();
        let _ = writeln!(out, "{body} when {{ {} }};", customer_policy_guard_expr(cp));
    }
}

/// Build the Cedar boolean expression for a customer policy's match guard.
///
/// At least one of `match_customer_id` / `match_user_tier` is guaranteed
/// non-`None` by validation rule 32 (unbounded scope is rejected); this
/// helper is defensive and simply omits any `None` side.
///
/// Each match is prefixed with a Cedar `has` existence check so that a
/// request whose principal/context lacks the attribute simply does NOT match
/// (correct — you cannot apply a customer/tier rule to a request that carries
/// no customer/tier) rather than raising a Cedar missing-attribute error.
/// Cedar treats an unguarded missing-attribute access as an evaluation error
/// and the engine fails closed, which on the central `/sdk/evaluate` plane
/// (where `principal.customer_id` was historically unprojected) bricked ALL
/// evaluation for the agent. The `has` guard makes the rule fail-SAFE
/// (non-match) instead (B3-FINDING).
fn customer_policy_guard_expr(cp: &CustomerPolicyDecl) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(cid) = cp.match_customer_id.as_deref() {
        parts.push(format!(
            "principal has customer_id && principal.customer_id == \"{}\"",
            escape_cedar_string(cid)
        ));
    }
    if let Some(tier) = cp.match_user_tier.as_deref() {
        parts.push(format!(
            "context has user_tier && context.user_tier == \"{}\"",
            escape_cedar_string(tier)
        ));
    }
    parts.join(" && ")
}

/// Auto-emit Cedar permits for every (capability, tool) binding in the
/// manifest. Returns `true` if at least one permit was emitted (so the
/// caller can decide whether to insert a section separator).
///
/// Output shape, per (capability, tool):
///
/// ```text
/// @advice("capability:<cap_id>")
/// permit(principal, action == Agentum::Action::"tool:<tool>", resource)
/// when { principal.capabilities.contains("<cap_id>") [&& principal.capabilities.contains("<req>") …] };
/// ```
///
/// Determinism: capabilities are sorted by `id`, tools within each
/// capability are sorted lexicographically, and the `requires` chain is
/// sorted by id before being AND'd into the `when` clause. The `manifest_hash`
/// contract depends on byte-equal output across compiles.
fn emit_capability_permits(out: &mut String, manifest: &AgentManifest) -> bool {
    // Sort capabilities by id for deterministic output.
    let mut caps: Vec<&CapabilityDecl> = manifest.spec.capabilities.iter().collect();
    caps.sort_by(|a, b| a.id.cmp(&b.id));

    let mut emitted_any = false;
    for cap in caps {
        if cap.tools.is_empty() {
            continue;
        }

        // Sort tools alphabetically — within a capability, the per-tool
        // permits emit in stable order regardless of YAML key order.
        let mut tools: Vec<&str> = cap.tools.iter().map(|s| s.as_str()).collect();
        tools.sort_unstable();

        // Pre-sort the requires chain. Cedar `.contains()` ANDs commute, so
        // sort by id to keep the emitted text byte-stable.
        let mut requires: Vec<&str> = cap.requires.iter().map(|s| s.as_str()).collect();
        requires.sort_unstable();

        for tool in tools {
            // Separator between consecutive auto-permits keeps the output
            // grep-friendly without trailing blank lines.
            if emitted_any {
                out.push('\n');
            }
            let _ = writeln!(
                out,
                "@advice(\"capability:{}\")",
                escape_cedar_string(&cap.id)
            );
            let _ = writeln!(
                out,
                "permit(principal, action == Agentum::Action::\"tool:{}\", resource)",
                escape_cedar_string(tool)
            );
            let _ = write!(
                out,
                "when {{ principal.capabilities.contains(\"{}\")",
                escape_cedar_string(&cap.id)
            );
            for req in &requires {
                let _ = write!(
                    out,
                    " && principal.capabilities.contains(\"{}\")",
                    escape_cedar_string(req)
                );
            }
            out.push_str(" };\n");
            emitted_any = true;
        }
    }
    emitted_any
}

fn emit_capability_metadata(out: &mut String, cap: &CapabilityDecl) {
    // Sort `requires` for determinism.
    let mut requires: Vec<&str> = cap.requires.iter().map(|s| s.as_str()).collect();
    requires.sort_unstable();
    let requires_str = if requires.is_empty() {
        String::from("[]")
    } else {
        format!("[{}]", requires.join(","))
    };
    // S3-19a — `default_enabled` and `risk` are appended at the end of the
    // metadata line in fixed order so the canonical text is byte-stable
    // and grep-friendly. Bumping `CANONICAL_FORM_VERSION` to 2 records
    // the schema change for the hash chain.
    let _ = writeln!(
        out,
        "// capability: {} requires={} require_hitl={} shared={} default_enabled={} risk={}",
        cap.id,
        requires_str,
        cap.require_hitl,
        cap.shared,
        cap.default_enabled,
        cap.risk.as_str(),
    );
}

fn collect_tool_lines(manifest: &AgentManifest) -> Vec<String> {
    // Sort by (capability_id, tool_name). Dedupe — a tool name may appear
    // in multiple shared capabilities (rule 10 allows this) but the
    // canonical emission collapses duplicates within a single (cap, tool)
    // pair.
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for cap in &manifest.spec.capabilities {
        for tool in &cap.tools {
            pairs.insert((cap.id.clone(), tool.clone()));
        }
    }
    // Also fold in the legacy top-level `declared_tools` — both shapes
    // co-exist and the canonical view is the union.
    for dt in &manifest.spec.declared_tools {
        pairs.insert((dt.capability.clone(), dt.name.clone()));
    }

    pairs
        .into_iter()
        .map(|(cap, tool)| format!("// tool: {tool} capability={cap}"))
        .collect()
}

fn emit_policy(out: &mut String, policy: &PolicyDecl) {
    let _ = writeln!(out, "// policy: {}", policy.id);
    if let Some(cap) = policy.capability.as_deref() {
        let _ = writeln!(out, "// capability: {cap}");
    }
    if let Some(advice) = policy.advice.as_deref() {
        // Advice annotation lands BEFORE the Cedar body so it sits in the
        // location a Cedar `@advice("...")` annotation would; the operator's
        // Cedar text may already include its own annotations, in which case
        // they stack in lexical order.
        let _ = writeln!(out, "@advice(\"{}\")", escape_cedar_string(advice));
    }
    if let Some(cedar) = policy.cedar.as_deref() {
        // Operator-authored Cedar is emitted verbatim — we never reformat.
        // Trim only trailing whitespace on the entire body so the document
        // ends with a single newline regardless of operator input quirks.
        let body = cedar.trim_end();
        out.push_str(body);
        out.push('\n');
    } else {
        // No body — emit a marker so the canonical text still records the
        // policy id (it would otherwise vanish from the schema between
        // semantically-distinct manifests).
        out.push_str("// (no cedar body)\n");
    }
}

/// Escape a string for embedding inside a Cedar double-quoted literal.
/// Cedar's grammar matches JSON for `"..."` strings, so we use a minimal
/// escape that mirrors `serde_json` rules.
fn escape_cedar_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

// --------------------------------------------------------------------------
// tests
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse;
    use crate::types::{
        AclSourceDecl, AgentManifest, ApprovalBlock, CapabilityDecl, CustomerPolicyDecl,
        DeclaredTool, EntityTypeDecl, ManifestMetadata, ManifestSpec, PolicyDecl, Risk,
        RuntimeBlock,
    };

    fn minimal_manifest() -> AgentManifest {
        AgentManifest {
            api_version: "lupid.dev/v1".to_string(),
            kind: "AgentManifest".to_string(),
            metadata: ManifestMetadata {
                name: "test".to_string(),
                agent_id: None,
                tenant_id: None,
                labels: std::collections::BTreeMap::new(),
            },
            spec: ManifestSpec {
                runtime: RuntimeBlock {
                    binding_mode: "orchestrator".to_string(),
                    framework: None,
                    language: None,
                    entry: None,
                    sub_agents: Vec::new(),
                    enforcement: None,
                    printer_version: Some(1),
                },
                identity_schema: None,
                entity_types: Vec::new(),
                acl_sources: Vec::new(),
                capabilities: Vec::new(),
                declared_tools: Vec::new(),
                policies: Vec::new(),
                customer_policies: Vec::new(),
                pii: None,
                approval: None,
                enrichment: None,
                deploy: None,
            },
        }
    }

    #[test]
    fn empty_manifest_emits_minimal_canonical_text() {
        let m = minimal_manifest();
        let out = emit(&m).expect("emit");

        // Must begin with the version prefix (hash input contract).
        assert!(out.starts_with("# printer_version: 4\n"));

        // Schema baseline always present.
        assert!(out.contains("entity User in [] { capabilities: Set<String> };"));
        assert!(out.contains("entity Action in [];"));
        assert!(out.contains("entity Resource in [];"));

        // No binding-mode-specific entities for an empty orchestrator manifest.
        assert!(!out.contains("entity Subagent"));
        assert!(!out.contains("entity AclSource"));
        assert!(!out.contains("entity Channel"));
        assert!(!out.contains("entity Instance"));

        // Section dividers always present.
        assert!(out.contains("# --- schema ---"));
        assert!(out.contains("# --- policies ---"));
    }

    #[test]
    fn per_subagent_binding_mode_emits_subagent_entity() {
        let mut m = minimal_manifest();
        m.spec.runtime.binding_mode = "per_subagent".to_string();
        let out = emit(&m).expect("emit");
        assert!(
            out.contains("entity Subagent in [User] { capabilities: Set<String>, parent: User };")
        );
    }

    #[test]
    fn acl_edge_binding_mode_emits_acl_source_entity() {
        let mut m = minimal_manifest();
        m.spec.runtime.binding_mode = "acl_edge".to_string();
        let out = emit(&m).expect("emit");
        assert!(out.contains("entity AclSource = String;"));
    }

    #[test]
    fn declared_channel_entity_type_emits_channel_entity() {
        let mut m = minimal_manifest();
        m.spec.entity_types.push(EntityTypeDecl {
            name: "Channel".to_string(),
            description: None,
            attributes: serde_json::Value::Null,
        });
        let out = emit(&m).expect("emit");
        assert!(out.contains("entity Channel = String;"));
    }

    #[test]
    fn single_capability_emits_metadata_line() {
        let mut m = minimal_manifest();
        // `read_data` — read-style cap, low risk, on by default.
        m.spec.capabilities.push(CapabilityDecl {
            id: "read_data".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: vec!["list_bots".to_string()],
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: true,
            risk: Risk::Low,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        let out = emit(&m).expect("emit");
        assert!(out.contains(
            "// capability: read_data requires=[] require_hitl=false shared=false \
             default_enabled=true risk=low"
        ));
        assert!(out.contains("// tool: list_bots capability=read_data"));
    }

    #[test]
    fn capabilities_emit_in_alphabetical_order() {
        let mut m = minimal_manifest();
        // Push in reverse-alphabetical to force the sort path. Risk +
        // default_enabled are arbitrary safe-by-default values — the test
        // is about ordering, not semantics.
        m.spec.capabilities.push(CapabilityDecl {
            id: "zzz".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: Vec::new(),
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::Medium,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        m.spec.capabilities.push(CapabilityDecl {
            id: "aaa".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: Vec::new(),
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::Medium,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        let out = emit(&m).expect("emit");
        let aaa_pos = out.find("// capability: aaa").expect("aaa present");
        let zzz_pos = out.find("// capability: zzz").expect("zzz present");
        assert!(aaa_pos < zzz_pos, "aaa must precede zzz");
    }

    #[test]
    fn tools_sort_by_capability_then_name() {
        let mut m = minimal_manifest();
        m.spec.capabilities.push(CapabilityDecl {
            id: "b_cap".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: vec!["zebra".to_string(), "alpha".to_string()],
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::Medium,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        m.spec.capabilities.push(CapabilityDecl {
            id: "a_cap".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: vec!["zulu".to_string(), "apple".to_string()],
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::Medium,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        let out = emit(&m).expect("emit");
        let expected_order = [
            "// tool: apple capability=a_cap",
            "// tool: zulu capability=a_cap",
            "// tool: alpha capability=b_cap",
            "// tool: zebra capability=b_cap",
        ];
        let mut last = 0usize;
        for needle in expected_order {
            let pos = out
                .find(needle)
                .unwrap_or_else(|| panic!("missing tool line: {needle}"));
            assert!(pos >= last, "tool line out of order: {needle}");
            last = pos;
        }
    }

    #[test]
    fn capability_requires_serialize_sorted() {
        let mut m = minimal_manifest();
        // `write_data` is a write-style cap → high risk, off by default.
        m.spec.capabilities.push(CapabilityDecl {
            id: "write_data".to_string(),
            parent_id: None,
            // Reverse-order input should normalize to alphabetical output.
            requires: vec!["read_data".to_string(), "audit_log".to_string()],
            tools: Vec::new(),
            require_hitl: true,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::High,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        let out = emit(&m).expect("emit");
        assert!(out.contains("requires=[audit_log,read_data]"));
    }

    #[test]
    fn policies_sort_by_id_and_emit_verbatim_cedar() {
        let mut m = minimal_manifest();
        m.spec.policies.push(PolicyDecl {
            id: "p_z".to_string(),
            capability: None,
            cedar: Some("permit(principal, action, resource);".to_string()),
            advice: None,
        });
        m.spec.policies.push(PolicyDecl {
            id: "p_a".to_string(),
            capability: Some("read_data".to_string()),
            cedar: Some("permit(principal, action, resource) when { true };".to_string()),
            advice: None,
        });
        let out = emit(&m).expect("emit");
        let p_a = out.find("// policy: p_a").expect("p_a present");
        let p_z = out.find("// policy: p_z").expect("p_z present");
        assert!(p_a < p_z, "p_a must precede p_z (id sort)");
        // Cedar bodies are emitted verbatim — no reformatting.
        assert!(out.contains("permit(principal, action, resource);"));
        assert!(out.contains("permit(principal, action, resource) when { true };"));
    }

    #[test]
    fn policy_advice_emitted_before_body() {
        let mut m = minimal_manifest();
        m.spec.policies.push(PolicyDecl {
            id: "p_hitl".to_string(),
            capability: None,
            cedar: Some("permit(principal, action, resource);".to_string()),
            advice: Some("require_hitl:approvals=2,timeout=600".to_string()),
        });
        let out = emit(&m).expect("emit");
        let advice_pos = out
            .find("@advice(\"require_hitl:approvals=2,timeout=600\")")
            .expect("advice present");
        let body_pos = out
            .find("permit(principal, action, resource);")
            .expect("body present");
        assert!(advice_pos < body_pos, "advice must precede body");
    }

    #[test]
    fn cedar_string_escape_handles_metacharacters() {
        assert_eq!(escape_cedar_string("plain"), "plain");
        assert_eq!(escape_cedar_string("a\"b"), "a\\\"b");
        assert_eq!(escape_cedar_string("a\\b"), "a\\\\b");
        assert_eq!(escape_cedar_string("a\nb"), "a\\nb");
        assert_eq!(escape_cedar_string("a\tb"), "a\\tb");
        // Control chars below 0x20 escape as \u00XX.
        assert_eq!(escape_cedar_string("\x01"), "\\u0001");
    }

    #[test]
    fn output_is_byte_deterministic_across_1000_iterations() {
        // Build a manifest with a "wide" surface — many capabilities, tools,
        // policies, entity types, acl sources — so any HashMap-iteration leak
        // shows up as a diff. We then emit 1000 times and assert byte
        // equality of every pair.
        let mut m = minimal_manifest();
        m.spec.runtime.binding_mode = "per_subagent".to_string();
        m.spec.entity_types = vec![
            EntityTypeDecl {
                name: "Channel".to_string(),
                description: None,
                attributes: serde_json::Value::Null,
            },
            EntityTypeDecl {
                name: "Subagent".to_string(),
                description: None,
                attributes: serde_json::Value::Null,
            },
            EntityTypeDecl {
                name: "Workspace".to_string(),
                description: None,
                attributes: serde_json::Value::Null,
            },
        ];
        m.spec.acl_sources = vec![
            AclSourceDecl {
                name: "salesforce_groups".to_string(),
                mode: "pull".to_string(),
                url: None,
            },
            AclSourceDecl {
                name: "okta_groups".to_string(),
                mode: "push".to_string(),
                url: None,
            },
        ];
        m.spec.capabilities = (0..15)
            .map(|i| CapabilityDecl {
                id: format!("cap_{i:02}"),
                parent_id: None,
                requires: if i > 0 {
                    vec![format!("cap_{:02}", i - 1)]
                } else {
                    Vec::new()
                },
                tools: vec![format!("tool_{i}_a"), format!("tool_{i}_b")],
                require_hitl: i % 3 == 0,
                shared: i % 5 == 0,
                customer_visible: false,
                display: None,
                // Stable but varied values so the determinism-1000x sweep
                // exercises both Risk and default_enabled branches without
                // skewing the output toward one variant.
                default_enabled: i % 2 == 0,
                risk: match i % 3 {
                    0 => Risk::Low,
                    1 => Risk::Medium,
                    _ => Risk::High,
                },
                description: None,
                irreversible_when_disabled: false,
                display_order: 0,
            })
            .collect();
        m.spec.declared_tools = vec![DeclaredTool {
            name: "legacy_tool".to_string(),
            capability: "cap_00".to_string(),
        }];
        m.spec.policies = (0..10)
            .map(|i| PolicyDecl {
                id: format!("p_{i:02}"),
                capability: Some(format!("cap_{i:02}")),
                cedar: Some(format!(
                    "permit(principal, action, resource); // policy {i}"
                )),
                advice: if i % 2 == 0 {
                    Some(format!("require_hitl:approvals={i}"))
                } else {
                    None
                },
            })
            .collect();
        m.spec.approval = Some(ApprovalBlock {
            rules: Vec::new(),
            timeout: Some("5m".to_string()),
        });

        let baseline = emit(&m).expect("baseline emit");
        for _ in 0..1000 {
            let out = emit(&m).expect("emit");
            assert_eq!(out.as_bytes(), baseline.as_bytes());
        }
    }

    #[test]
    fn full_realistic_manifest_round_trips_through_printer() {
        // Lift the canonical pass-fixture and run it end-to-end through the
        // printer. The intent is shape coverage, not assertion on every
        // line — that's the golden-corpus job.
        let yaml = include_str!("../../tests/fixtures/pass/full_realistic_manifest.yaml");
        let m = parse(yaml).expect("parse");
        let out = emit(&m).expect("emit");

        assert!(out.starts_with("# printer_version: 4\n"));
        assert!(out.contains("entity Subagent in [User]"));
        assert!(out.contains("entity Channel = String;"));
        // Capability metadata for both declared capabilities, in id order.
        let read_pos = out.find("// capability: read_data").expect("read_data");
        let write_pos = out.find("// capability: write_data").expect("write_data");
        assert!(read_pos < write_pos);
        // Policy metadata for both policies, in id order.
        let p_default = out.find("// policy: p_default").expect("p_default");
        let p_hitl = out.find("// policy: p_hitl").expect("p_hitl");
        assert!(p_default < p_hitl);
        // Advice on p_hitl present and well-formed.
        assert!(out.contains("@advice(\"require_hitl:approvals=2,timeout=600\")"));
    }

    // ----------------------------------------------------------------------
    // S3-18 — auto-emitted capability permits
    // ----------------------------------------------------------------------

    fn cap(id: &str, tools: &[&str], requires: &[&str]) -> CapabilityDecl {
        // Generic S3-18 test helper. The test scenarios using this helper
        // care about tool emission + sort order, not risk semantics —
        // pick safe-by-default values (`Medium` + `default_enabled=false`).
        CapabilityDecl {
            id: id.to_string(),
            parent_id: None,
            requires: requires.iter().map(|s| s.to_string()).collect(),
            tools: tools.iter().map(|s| s.to_string()).collect(),
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: false,
            risk: Risk::Medium,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        }
    }

    #[test]
    fn s3_18_single_capability_single_tool_emits_one_permit() {
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("read_data", &["list_bots"], &[]));
        let out = emit(&m).expect("emit");
        assert!(out.contains("@advice(\"capability:read_data\")"));
        assert!(out.contains(
            "permit(principal, action == Agentum::Action::\"tool:list_bots\", resource)"
        ));
        assert!(out.contains("when { principal.capabilities.contains(\"read_data\") };"));
        // Exactly one permit emitted.
        assert_eq!(out.matches("permit(principal,").count(), 1);
    }

    #[test]
    fn s3_18_single_capability_three_tools_emits_three_permits() {
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("read_data", &["zebra", "alpha", "mango"], &[]));
        let out = emit(&m).expect("emit");
        assert_eq!(out.matches("@advice(\"capability:read_data\")").count(), 3);
        assert_eq!(
            out.matches("permit(principal, action == Agentum::Action::\"tool:")
                .count(),
            3
        );
        // Tools must appear in alphabetical order — alpha < mango < zebra.
        let alpha = out.find("tool:alpha\"").expect("alpha permit emitted");
        let mango = out.find("tool:mango\"").expect("mango permit emitted");
        let zebra = out.find("tool:zebra\"").expect("zebra permit emitted");
        assert!(
            alpha < mango && mango < zebra,
            "tool order must be alphabetical"
        );
    }

    #[test]
    fn s3_18_capability_with_requires_emits_and_chain() {
        let mut m = minimal_manifest();
        m.spec.capabilities.push(cap("read_data", &[], &[]));
        m.spec.capabilities.push(cap(
            "delete_data",
            &["delete_flow"],
            &["write_data", "read_data"],
        ));
        m.spec
            .capabilities
            .push(cap("write_data", &[], &["read_data"]));
        let out = emit(&m).expect("emit");
        // requires must be sorted (read_data, write_data) and ANDed in.
        assert!(out.contains(
            "when { principal.capabilities.contains(\"delete_data\") \
             && principal.capabilities.contains(\"read_data\") \
             && principal.capabilities.contains(\"write_data\") };"
        ));
    }

    #[test]
    fn s3_18_capability_with_no_tools_emits_no_permit() {
        let mut m = minimal_manifest();
        m.spec.capabilities.push(cap("metadata_only", &[], &[]));
        let out = emit(&m).expect("emit");
        // Metadata comment line is still present (existing behaviour).
        assert!(out.contains("// capability: metadata_only requires=[]"));
        // But NO permit / advice block was emitted for it.
        assert!(!out.contains("@advice(\"capability:metadata_only\")"));
        assert!(!out.contains("permit(principal,"));
    }

    #[test]
    fn s3_18_empty_capability_set_emits_no_auto_permits() {
        let m = minimal_manifest();
        let out = emit(&m).expect("emit");
        assert!(!out.contains("@advice(\"capability:"));
        assert!(!out.contains("permit(principal,"));
    }

    #[test]
    fn s3_18_emission_is_deterministic_across_iterations() {
        // Wide surface — multiple caps with overlapping requires; deliberate
        // reverse-alphabetical input to force the sort paths.
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("zzz_cap", &["zzz_tool", "aaa_tool"], &[]));
        m.spec
            .capabilities
            .push(cap("mmm_cap", &["mmm_tool"], &["zzz_cap", "aaa_cap"]));
        m.spec
            .capabilities
            .push(cap("aaa_cap", &["bbb", "aaa"], &[]));
        let baseline = emit(&m).expect("baseline emit");
        for _ in 0..200 {
            let out = emit(&m).expect("emit");
            assert_eq!(
                out.as_bytes(),
                baseline.as_bytes(),
                "non-deterministic output"
            );
        }
    }

    #[test]
    fn s3_18_capabilities_emit_in_alphabetical_order() {
        let mut m = minimal_manifest();
        m.spec.capabilities.push(cap("zzz_cap", &["zzz_tool"], &[]));
        m.spec.capabilities.push(cap("aaa_cap", &["aaa_tool"], &[]));
        let out = emit(&m).expect("emit");
        let aaa = out
            .find("@advice(\"capability:aaa_cap\")")
            .expect("aaa_cap permit emitted");
        let zzz = out
            .find("@advice(\"capability:zzz_cap\")")
            .expect("zzz_cap permit emitted");
        assert!(
            aaa < zzz,
            "capability permits must emit in alphabetical order"
        );
    }

    #[test]
    fn s3_18_emitted_text_parses_as_valid_cedar() {
        use cedar_policy::PolicySet;
        use std::str::FromStr;

        let mut m = minimal_manifest();
        m.spec.capabilities.push(cap("read_data", &[], &[]));
        m.spec
            .capabilities
            .push(cap("write_data", &["archive_bot"], &["read_data"]));
        m.spec
            .capabilities
            .push(cap("read_data_tools", &["list_bots", "show_bot"], &[]));
        let out = emit(&m).expect("emit");

        // Extract just the auto-emitted permits — the surrounding canonical
        // text contains `# printer_version:`, schema entity declarations, and
        // `//`-prefixed comment lines that Cedar tolerates inside the policy
        // section but not at top level. We pull a contiguous Cedar-only block
        // by collecting every `@advice(...)` / `permit(...)` / `when { ... }`
        // group.
        let mut cedar_only = String::new();
        let mut in_permit = false;
        for line in out.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("@advice(\"capability:") {
                in_permit = true;
            }
            if in_permit {
                cedar_only.push_str(line);
                cedar_only.push('\n');
                if trimmed.ends_with("};") {
                    in_permit = false;
                }
            }
        }
        assert!(!cedar_only.is_empty(), "auto-permits should be emitted");

        let parsed = PolicySet::from_str(&cedar_only).unwrap_or_else(|e| {
            panic!("auto-emitted Cedar text failed to parse: {e}\n---\n{cedar_only}")
        });
        // Three permits: one per (capability, tool) pair.
        assert_eq!(parsed.policies().count(), 3, "expected 3 auto-permits");
    }

    #[test]
    fn s3_18_auto_permits_coexist_with_operator_policies() {
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("read_data", &["list_bots"], &[]));
        m.spec.policies.push(PolicyDecl {
            id: "p_operator".to_string(),
            capability: None,
            cedar: Some("permit(principal, action, resource);".to_string()),
            advice: None,
        });
        let out = emit(&m).expect("emit");
        // Auto-permit appears before operator-authored policy.
        let auto = out
            .find("@advice(\"capability:read_data\")")
            .expect("auto-permit present");
        let op = out
            .find("// policy: p_operator")
            .expect("operator policy present");
        assert!(auto < op, "auto-permits should precede operator policies");
    }

    // ----------------------------------------------------------------------
    // R72 — emit_cedar_policies returns loadable policy-only Cedar
    // ----------------------------------------------------------------------

    /// A capability-bearing manifest emits policy-only text that
    /// `PolicySet::from_str` accepts, with no `#` header and no `entity`
    /// schema block. This is the text stored into `cedar_policies` / shipped
    /// in the enforcement bundle (R72).
    #[test]
    fn r72_emit_cedar_policies_capability_manifest_parses() {
        use cedar_policy::PolicySet;
        use std::str::FromStr;

        let mut m = minimal_manifest();
        m.spec.capabilities.push(cap("read_data", &[], &[]));
        m.spec
            .capabilities
            .push(cap("write_data", &["archive_bot"], &["read_data"]));
        m.spec
            .capabilities
            .push(cap("read_data_tools", &["list_bots", "show_bot"], &[]));
        m.spec.policies.push(PolicyDecl {
            id: "p_operator".to_string(),
            capability: None,
            cedar: Some("permit(principal, action, resource);".to_string()),
            advice: None,
        });

        let out = emit_cedar_policies(&m).expect("emit_cedar_policies");

        // No `#` header line and no `entity` schema declaration — both make
        // Cedar's policy grammar reject the text.
        assert!(!out.contains('#'), "policy-only text must contain no `#`");
        assert!(
            !out.contains("entity "),
            "policy-only text must contain no entity schema block"
        );

        let parsed = PolicySet::from_str(&out).unwrap_or_else(|e| {
            panic!("emit_cedar_policies output must parse as Cedar: {e}\n---\n{out}")
        });
        // Three auto-permits (one per cap/tool) + one operator policy.
        assert_eq!(
            parsed.policies().count(),
            4,
            "expected 3 auto-permits + 1 operator policy"
        );
    }

    /// A zero-capability manifest emits text that still parses (the empty /
    /// deny-all PolicySet) and carries no `#` or `entity` tokens.
    #[test]
    fn r72_emit_cedar_policies_zero_capability_parses() {
        use cedar_policy::PolicySet;
        use std::str::FromStr;

        let m = minimal_manifest();
        let out = emit_cedar_policies(&m).expect("emit_cedar_policies");

        assert!(!out.contains('#'), "policy-only text must contain no `#`");
        assert!(
            !out.contains("entity "),
            "policy-only text must contain no entity schema block"
        );
        let parsed = PolicySet::from_str(&out)
            .unwrap_or_else(|e| panic!("zero-capability output must parse: {e}\n---\n{out}"));
        assert_eq!(
            parsed.policies().count(),
            0,
            "zero-capability manifest yields the empty PolicySet"
        );
    }

    /// The combined `emit()` doc — the `manifest_hash` input — is byte-stable
    /// against a golden for a fixed manifest. R72 only changed the storage
    /// site, never `emit()`/`CANONICAL_FORM_VERSION`, so the bytes (and hence
    /// `manifest_hash`, which is `sha256(emit(...))`) must not move. If this
    /// assertion fails, the hash chain has been disrupted — recompute the
    /// golden ONLY alongside an intentional canonicalization change + a
    /// `CANONICAL_FORM_VERSION` bump (manifest.md invariant 2).
    #[test]
    fn r72_combined_emit_manifest_hash_is_unchanged() {
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("read_data", &["list_bots"], &[]));

        let combined = emit(&m).expect("emit");
        assert_eq!(
            combined, R72_COMBINED_EMIT_GOLDEN,
            "manifest_hash input (combined emit) changed; got:\n{combined}"
        );
    }

    /// Golden combined-`emit()` bytes for the fixture in
    /// [`r72_combined_emit_manifest_hash_is_unchanged`]. Pinned to prove R72
    /// did not perturb the hash chain.
    const R72_COMBINED_EMIT_GOLDEN: &str = "# printer_version: 4\n\
        # --- schema ---\n\
        entity User in [] { capabilities: Set<String> };\n\
        entity Action in [];\n\
        entity Resource in [];\n\
        \n\
        # --- policies ---\n\
        // capability: read_data requires=[] require_hitl=false shared=false default_enabled=false risk=medium\n\
        \n\
        // tool: list_bots capability=read_data\n\
        \n\
        @advice(\"capability:read_data\")\n\
        permit(principal, action == Agentum::Action::\"tool:list_bots\", resource)\n\
        when { principal.capabilities.contains(\"read_data\") };\n";

    // ----------------------------------------------------------------------
    // B3 slice 1 — customer_policies[] → per-customer / per-tier Cedar
    // ----------------------------------------------------------------------

    fn customer_policy(
        id: &str,
        customer: Option<&str>,
        tier: Option<&str>,
        cedar: &str,
    ) -> CustomerPolicyDecl {
        CustomerPolicyDecl {
            id: id.to_string(),
            match_customer_id: customer.map(|s| s.to_string()),
            match_user_tier: tier.map(|s| s.to_string()),
            cedar: cedar.to_string(),
            advice: None,
            posture: None,
        }
    }

    #[test]
    fn b3_customer_match_guards_forbid_body() {
        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_acme",
            Some("acme"),
            None,
            "forbid(principal, action, resource);",
        ));
        let out = emit(&m).expect("emit");
        assert!(out.contains("// customer_policy: cp_acme"));
        assert!(out.contains(
            "forbid(principal, action, resource) \
             when { principal has customer_id && principal.customer_id == \"acme\" };"
        ));
    }

    #[test]
    fn b3_both_matches_emit_and_chained_guard() {
        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_pro_acme",
            Some("acme"),
            Some("pro"),
            "permit(principal, action, resource);",
        ));
        let out = emit(&m).expect("emit");
        assert!(out.contains(
            "permit(principal, action, resource) \
             when { principal has customer_id && principal.customer_id == \"acme\" \
             && context has user_tier && context.user_tier == \"pro\" };"
        ));
    }

    #[test]
    fn b3_tier_only_emits_context_user_tier_guard() {
        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_free_tier",
            None,
            Some("free"),
            "forbid(principal, action, resource);",
        ));
        let out = emit(&m).expect("emit");
        assert!(out.contains(
            "forbid(principal, action, resource) \
             when { context has user_tier && context.user_tier == \"free\" };"
        ));
        assert!(!out.contains("principal.customer_id"));
    }

    #[test]
    fn b3_advice_emitted_before_body() {
        let mut m = minimal_manifest();
        let mut cp = customer_policy(
            "cp_hitl",
            Some("acme"),
            None,
            "permit(principal, action, resource);",
        );
        cp.advice = Some("require_hitl:approvals=2".to_string());
        m.spec.customer_policies.push(cp);
        let out = emit(&m).expect("emit");
        let advice_pos = out
            .find("@advice(\"require_hitl:approvals=2\")")
            .expect("advice present");
        let body_pos = out
            .find("permit(principal, action, resource) when {")
            .expect("body present");
        assert!(advice_pos < body_pos, "advice must precede body");
    }

    #[test]
    fn b3_customer_policies_sort_by_id() {
        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_z",
            Some("z"),
            None,
            "forbid(principal, action, resource);",
        ));
        m.spec.customer_policies.push(customer_policy(
            "cp_a",
            Some("a"),
            None,
            "forbid(principal, action, resource);",
        ));
        let out = emit(&m).expect("emit");
        let a = out.find("// customer_policy: cp_a").expect("cp_a present");
        let z = out.find("// customer_policy: cp_z").expect("cp_z present");
        assert!(a < z, "cp_a must precede cp_z (id sort)");
    }

    #[test]
    fn b3_customer_policy_body_with_existing_when_ands_guard() {
        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_ctx",
            Some("acme"),
            None,
            "permit(principal, action, resource) when { context.foo == \"bar\" };",
        ));
        let out = emit(&m).expect("emit");
        // The operator's own `when` is preserved; our guard is appended as a
        // second `when` (Cedar ANDs them).
        assert!(out.contains(
            "permit(principal, action, resource) when { context.foo == \"bar\" } \
             when { principal has customer_id && principal.customer_id == \"acme\" };"
        ));
    }

    #[test]
    fn b3_emitted_customer_policy_parses_as_valid_cedar() {
        use cedar_policy::PolicySet;
        use std::str::FromStr;

        let mut m = minimal_manifest();
        m.spec.customer_policies.push(customer_policy(
            "cp_pro_acme",
            Some("acme"),
            Some("pro"),
            "forbid(principal, action, resource);",
        ));
        let out = emit_cedar_policies(&m).expect("emit_cedar_policies");
        let parsed = PolicySet::from_str(&out)
            .unwrap_or_else(|e| panic!("customer_policy Cedar must parse: {e}\n---\n{out}"));
        assert_eq!(parsed.policies().count(), 1);
    }

    #[test]
    fn b3_customer_policies_coexist_with_operator_policies() {
        let mut m = minimal_manifest();
        m.spec.policies.push(PolicyDecl {
            id: "p_operator".to_string(),
            capability: None,
            cedar: Some("permit(principal, action, resource);".to_string()),
            advice: None,
        });
        m.spec.customer_policies.push(customer_policy(
            "cp_acme",
            Some("acme"),
            None,
            "forbid(principal, action, resource);",
        ));
        let out = emit(&m).expect("emit");
        let op = out
            .find("// policy: p_operator")
            .expect("operator policy present");
        let cp = out
            .find("// customer_policy: cp_acme")
            .expect("customer policy present");
        assert!(op < cp, "customer policies must follow operator policies");
    }

    #[test]
    fn b3_no_customer_policies_is_byte_identical_except_version() {
        // A manifest with no customer_policies must emit identically to the
        // pre-B3 shape except for the version string. We reconstruct the
        // pre-bump golden by swapping the version prefix and compare.
        let mut m = minimal_manifest();
        m.spec
            .capabilities
            .push(cap("read_data", &["list_bots"], &[]));
        let out = emit(&m).expect("emit");
        let pre_b3 =
            R72_COMBINED_EMIT_GOLDEN.replace("# printer_version: 4", "# printer_version: 2");
        assert_eq!(
            out.replace("# printer_version: 4", "# printer_version: 2"),
            pre_b3,
            "no-customer_policies emit must match pre-B3 bytes modulo the version line"
        );
    }

    #[test]
    fn b3_emission_is_deterministic() {
        let mut m = minimal_manifest();
        m.spec.customer_policies = vec![
            customer_policy(
                "cp_z",
                Some("z"),
                Some("pro"),
                "forbid(principal, action, resource);",
            ),
            customer_policy(
                "cp_a",
                None,
                Some("free"),
                "permit(principal, action, resource);",
            ),
            customer_policy(
                "cp_m",
                Some("mid"),
                None,
                "forbid(principal, action, resource);",
            ),
        ];
        let baseline = emit(&m).expect("baseline emit");
        for _ in 0..200 {
            assert_eq!(emit(&m).expect("emit").as_bytes(), baseline.as_bytes());
        }
    }

    #[test]
    fn unsupported_version_fails_via_dispatch() {
        use crate::error::PrinterVersion;
        use crate::printer::emit_cedar;
        let m = minimal_manifest();
        let err = emit_cedar(&m, PrinterVersion(99)).expect_err("must reject v99");
        assert!(
            matches!(err, crate::error::PrintError::UnsupportedVersion(99)),
            "expected UnsupportedVersion(99), got {err:?}"
        );
    }

    // ----------------------------------------------------------------------
    // S3-19a — canonical-form version bump + new metadata fields
    // ----------------------------------------------------------------------

    /// The prefix line records [`CANONICAL_FORM_VERSION`] verbatim. Bumping
    /// it is the load-bearing signal that `manifest_hash` is no longer
    /// comparable across the boundary. B3-FINDING bumped it from 3 to 4 when
    /// the customer-policy match guards gained the Cedar `has` existence
    /// check.
    #[test]
    fn canonical_form_version_prefix_is_4() {
        let m = minimal_manifest();
        let out = emit(&m).expect("emit");
        assert!(
            out.starts_with("# printer_version: 4\n"),
            "B3-FINDING bumped CANONICAL_FORM_VERSION from 3 to 4; \
             got prefix {:?}",
            out.lines().next().unwrap_or_default(),
        );
        assert_eq!(CANONICAL_FORM_VERSION, 4);
    }

    /// The capability metadata line surfaces `default_enabled=...` and
    /// `risk=...` after the existing fields. Order is fixed so the canonical
    /// bytes stay stable; both values appear via `Risk::as_str()` (no
    /// `Debug` shape leak).
    #[test]
    fn s3_19a_capability_metadata_includes_default_enabled_and_risk() {
        let mut m = minimal_manifest();
        m.spec.capabilities.push(CapabilityDecl {
            id: "read_data".to_string(),
            parent_id: None,
            requires: Vec::new(),
            tools: Vec::new(),
            require_hitl: false,
            shared: false,
            customer_visible: false,
            display: None,
            default_enabled: true,
            risk: Risk::Low,
            description: None,
            irreversible_when_disabled: false,
            display_order: 0,
        });
        let out = emit(&m).expect("emit");
        assert!(
            out.contains(
                "// capability: read_data requires=[] require_hitl=false shared=false \
                 default_enabled=true risk=low"
            ),
            "S3-19a metadata line shape changed; got:\n{out}"
        );
    }

    /// Each `Risk` variant maps to a stable lowercase string in the
    /// canonical text. The SQL CHECK constraint
    /// `risk IN ('low','medium','high')` (migration 164) keys off these
    /// exact bytes.
    #[test]
    fn s3_19a_risk_variants_emit_lowercase() {
        for (risk, want) in [
            (Risk::Low, "low"),
            (Risk::Medium, "medium"),
            (Risk::High, "high"),
        ] {
            let mut m = minimal_manifest();
            m.spec.capabilities.push(CapabilityDecl {
                id: "cap".to_string(),
                parent_id: None,
                requires: Vec::new(),
                tools: Vec::new(),
                require_hitl: false,
                shared: false,
                customer_visible: false,
                display: None,
                default_enabled: false,
                risk,
                description: None,
                irreversible_when_disabled: false,
                display_order: 0,
            });
            let out = emit(&m).expect("emit");
            assert!(
                out.contains(&format!("risk={want}")),
                "Risk::{risk:?} must emit `risk={want}`; got:\n{out}"
            );
            assert_eq!(risk.as_str(), want, "Risk::as_str() must match canonical");
        }
    }

    /// Parsing a manifest that uses the new fields produces a typed
    /// [`CapabilityDecl`], and round-tripping through the printer is
    /// byte-deterministic across 100 iterations.
    #[test]
    fn s3_19a_parse_and_round_trip_with_new_fields() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: delete_flow
      default_enabled: false
      risk: high
      description: "Hard-delete a flow"
      irreversible_when_disabled: true
      display_order: 10
      tools: [delete_flow]
"#;
        let m = crate::parse::parse(YAML).expect("parse");
        let cap = &m.spec.capabilities[0];
        assert!(!cap.default_enabled);
        assert_eq!(cap.risk, Risk::High);
        assert_eq!(cap.description.as_deref(), Some("Hard-delete a flow"));
        assert!(cap.irreversible_when_disabled);
        assert_eq!(cap.display_order, 10);

        let baseline = emit(&m).expect("emit");
        for _ in 0..100 {
            assert_eq!(emit(&m).expect("emit").as_bytes(), baseline.as_bytes());
        }
    }

    /// **Negative test #1.** A manifest missing the manifest-required
    /// `default_enabled` field is rejected by serde with a line+column-
    /// attributed error — no custom validation rule required (Q-Z4
    /// decision).
    #[test]
    fn s3_19a_missing_default_enabled_is_serde_error() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: cap
      risk: low
"#;
        let err = crate::parse::parse(YAML).expect_err("must reject missing field");
        let msg = err.to_string();
        assert!(
            msg.contains("default_enabled"),
            "serde error must mention the missing field; got: {msg}"
        );
        // serde_yaml attributes the failure to a line/column in the input.
        // Q-Z4 relies on this so no custom validation rule is needed; if
        // serde_yaml ever stops including location info, this assertion
        // surfaces the regression.
        assert!(
            msg.contains("line ") || msg.contains("line:"),
            "serde_yaml error must include source location; got: {msg}"
        );
    }

    /// **Negative test #2.** A manifest missing `risk` is rejected the
    /// same way.
    #[test]
    fn s3_19a_missing_risk_is_serde_error() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: cap
      default_enabled: true
"#;
        let err = crate::parse::parse(YAML).expect_err("must reject missing field");
        let msg = err.to_string();
        assert!(
            msg.contains("risk"),
            "serde error must mention the missing field; got: {msg}"
        );
    }

    /// **Negative test #3.** An invalid `risk` variant is rejected by
    /// serde with the canonical "unknown variant" message listing the
    /// three legal values.
    #[test]
    fn s3_19a_invalid_risk_variant_is_serde_error() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: cap
      default_enabled: true
      risk: extreme
"#;
        let err = crate::parse::parse(YAML).expect_err("must reject unknown variant");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown variant") && msg.contains("extreme"),
            "expected unknown-variant error mentioning `extreme`; got: {msg}"
        );
        // The error names the legal variants — important for the operator
        // UX promise we made when we chose serde over a custom validator.
        assert!(
            msg.contains("low") && msg.contains("medium") && msg.contains("high"),
            "expected error to list the three legal variants; got: {msg}"
        );
    }

    /// **Negative test #4.** Uppercase variants are rejected (we use
    /// `#[serde(rename_all = "lowercase")]`). This mirrors the SQL CHECK
    /// constraint which only accepts the lowercase forms.
    #[test]
    fn s3_19a_uppercase_risk_is_serde_error() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: cap
      default_enabled: true
      risk: LOW
"#;
        let err = crate::parse::parse(YAML).expect_err("must reject uppercase variant");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown variant"),
            "uppercase `LOW` must be rejected as unknown variant; got: {msg}"
        );
    }

    /// Optional S3-19a fields default to safe values when omitted: the
    /// manifest still parses with `description: None`,
    /// `irreversible_when_disabled: false`, `display_order: 0`.
    #[test]
    fn s3_19a_optional_fields_default_when_omitted() {
        const YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: cap
      default_enabled: true
      risk: low
"#;
        let m = crate::parse::parse(YAML).expect("parse");
        let cap = &m.spec.capabilities[0];
        assert_eq!(cap.description, None);
        assert!(!cap.irreversible_when_disabled);
        assert_eq!(cap.display_order, 0);
    }
}
