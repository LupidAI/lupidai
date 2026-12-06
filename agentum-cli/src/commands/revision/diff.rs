//! `lupid revision diff` (local manifest diff against the live baseline).
//!
//! Reads a local `*.lupid.yaml`, parses + validates it locally, then fetches
//! the baseline revision (either a caller-supplied `--against <revision-id>`
//! or the current `live` revision for the agent) and computes a
//! manifest-level diff classification.
//!
//! ## Cardinal-rule invariants
//!
//! 1. **Errors before network.** Local parse / validate runs first; any
//!    `Severity::Error` issue aborts the command before a single GET is
//!    issued. Mirrors `push::run`.
//!
//! 2. **Inconclusive ⇒ Widened on the wire.** Invariant: treat
//!    inconclusive as widened (the safe pessimistic classification).
//!    We route every `DiffClass` we surface to the user
//!    or JSON consumer through [`agentum_revisions::DiffClass::pessimistic_downstream`]
//!    so `Inconclusive` is never observable here. The pessimistic
//!    coercion is documented in `--help`.
//!
//! 3. **No baseline ⇒ everything added.** When the agent has no live
//!    revision yet (first push), the diff is computed against the empty
//!    manifest, surfacing every capability / tool / dimension as `added`.
//!    Classification still flows through the same classifier: any
//!    addition + no binding-mode lookup = `Widened`.
//!
//! ## Output modes
//!
//! - **Text (default):** `git diff`-style header + per-surface added /
//!   removed lists + a one-line diff-class summary. Respects `NO_COLOR`
//!   (no color is ever emitted today; this is a forward compatibility
//!   note).
//! - **JSON (`--format json`):** stable wire shape for tooling
//!   integration. Field set is fixed; new fields are additive.
//!
//! ## Out of scope
//!
//! - Cedar-byte diff (running both manifests through the v1 printer +
//!   diffing bytes). Tracked separately.
//! - `--against <branch>` / `--against latest-approved`. Today only an
//!   explicit revision UUID or the implicit live baseline are supported.
//! - Color theming.

use std::collections::BTreeMap;
use std::path::PathBuf;

use agentum_revisions::simulation::{classify_manifest_diff, DiffClass};
use anyhow::{anyhow, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::commands::auth::{load_session, StoredSession};

/// CLI flag for `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DiffFormat {
    /// Human-readable, `git diff`-style.
    Text,
    /// Structured `DiffReport` JSON; field set is part of the wire contract.
    Json,
}

/// Structured form of the diff report. Field shape is the wire contract
/// for `--format json` consumers; additions are allowed, renames are
/// breaking.
#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    /// Baseline revision UUID, or `null` when the agent has no live
    /// revision yet (everything appears as added).
    pub baseline_revision_id: Option<String>,
    /// SHA-256 hex of the *proposed* manifest YAML bytes (NOT the Cedar
    /// emit). Cedar-hash equality is a separate concern handled by the
    /// server-side simulator.
    pub proposed_manifest_hash: String,
    /// Always one of `widened` / `narrowed` / `noop`. `inconclusive`
    /// never reaches this surface — it is coerced via
    /// [`DiffClass::pessimistic_downstream`] before serialization.
    pub diff_class: String,
    pub changes: DiffChanges,
    /// True iff the diff class is `widened` OR a binding-mode change
    /// occurred. Mirrors the rule the approval evaluator uses
    /// downstream.
    pub would_break: bool,
}

/// Per-surface diff bag. Each list is sorted ascending so `--format json`
/// output is deterministic.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DiffChanges {
    pub capabilities_added: Vec<String>,
    pub capabilities_removed: Vec<String>,
    pub declared_tools_added: Vec<String>,
    pub declared_tools_removed: Vec<String>,
    pub identity_dimensions_added: Vec<String>,
    pub identity_dimensions_removed: Vec<String>,
    /// Present only when `binding_mode` changed between baseline and
    /// proposed. Always counts as a widening (cross-archetype
    /// invariant).
    pub binding_mode_change: Option<BindingModeChange>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BindingModeChange {
    pub from: String,
    pub to: String,
}

/// Baseline lookup response shape. Mirrors the server payload we expect
/// from `GET /api/v1/revisions?...` and `GET /api/v1/revisions/:id`.
///
/// The CLI is tolerant: missing optional fields fall back to `None`,
/// and only the `manifest_yaml` field is load-bearing for diff
/// classification. Other fields are surfaced for the JSON report only.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ServerRevision {
    pub(crate) revision_id: Option<String>,
    pub(crate) manifest_yaml: String,
}

/// List response shape from `GET /api/v1/revisions?...`.
#[derive(Debug, Clone, Deserialize)]
struct ServerRevisionList {
    #[serde(default)]
    revisions: Vec<ServerRevision>,
}

/// Entry point invoked by the CLI dispatcher. Reads the operator
/// session from disk; delegates the network-touching work to
/// [`run_with_session`] so integration tests can drive the wire path
/// without mutating `HOME` / `XDG_CONFIG_HOME` (which would race other
/// tests in the same binary).
pub async fn run(
    manifest: PathBuf,
    against: Option<String>,
    agent_id: Option<String>,
    format: DiffFormat,
) -> Result<()> {
    let sess = load_session().context("load session")?;
    run_with_session(manifest, against, agent_id, format, &sess).await
}

/// Wire-driving entry point. Takes the session by reference so tests
/// can pass a fixture session pointed at a wiremock server.
///
/// `against` is the optional `--against <revision-id>` flag; `None`
/// means "diff against the current live revision for this agent".
/// `agent_id` is required when no `--against` is supplied; the helper
/// plumbs through the cwd-discovered default first.
pub async fn run_with_session(
    manifest: PathBuf,
    against: Option<String>,
    agent_id: Option<String>,
    format: DiffFormat,
    sess: &StoredSession,
) -> Result<()> {
    // ── 1. Read the manifest body.
    let proposed_yaml = std::fs::read_to_string(&manifest)
        .with_context(|| format!("read manifest {}", manifest.display()))?;

    // ── 2. Parse + validate locally. Errors abort BEFORE the network call.
    let proposed = match agentum_manifest::parse(&proposed_yaml) {
        Ok(m) => m,
        Err(e) => {
            return Err(anyhow!(
                "manifest {} failed to parse: {e}",
                manifest.display()
            ));
        }
    };
    let issues = agentum_manifest::validate(&proposed);
    let mut had_error = false;
    for issue in &issues {
        match issue.severity {
            agentum_manifest::Severity::Error => {
                had_error = true;
                eprintln!(
                    "error  [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
            agentum_manifest::Severity::Warning => {
                eprintln!(
                    "warn   [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
            agentum_manifest::Severity::Info => {
                eprintln!(
                    "info   [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
        }
    }
    if had_error {
        return Err(anyhow!(
            "manifest failed local validation — diff aborted (no network call made)"
        ));
    }

    // ── 3. Resolve baseline.
    let client = reqwest::Client::new();
    let baseline = if let Some(rev_id) = against.as_deref() {
        fetch_revision_by_id(&client, sess, rev_id)
            .await
            .with_context(|| format!("fetch baseline revision {rev_id}"))?
    } else {
        let agent = resolve_agent_id(agent_id.as_deref())?;
        fetch_live_revision(&client, sess, &agent)
            .await
            .context("fetch current live revision")?
    };

    // ── 4. Compute the diff + classify.
    let report = build_report(baseline.as_ref(), &proposed_yaml, &proposed)?;

    // ── 5. Render.
    render(&report, format)
}

/// Resolve the agent UUID for the `--agent-id` resolution chain:
/// CLI flag → `AGENTUM_AGENT_ID` env → `.lupid-state.json` (cwd walk).
///
/// Errors only when all three tiers come up empty. The error mirrors the
/// schema-resolve error language so the customer recognises the
/// resolution chain.
fn resolve_agent_id(flag: Option<&str>) -> Result<String> {
    if let Some(v) = flag {
        if !v.is_empty() {
            return Ok(v.to_string());
        }
    }
    if let Ok(v) = std::env::var("AGENTUM_AGENT_ID") {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    if let Some(state) = crate::state::load_from_cwd() {
        if let Some(uuid) = state.agent_id {
            return Ok(uuid.to_string());
        }
    }
    Err(anyhow!(
        "no agent_id resolved — pass `--agent-id <uuid>`, set AGENTUM_AGENT_ID, or \
         run from a directory with a `.lupid-state.json`"
    ))
}

/// Fetch one revision by UUID via `GET /api/v1/revisions/<id>`.
async fn fetch_revision_by_id(
    client: &reqwest::Client,
    sess: &StoredSession,
    rev_id: &str,
) -> Result<Option<ServerRevision>> {
    let base = sess.api_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/revisions/{rev_id}");
    let resp = client
        .get(&url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .send()
        .await
        .context("GET /api/v1/revisions/:id")?;
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(anyhow!("baseline revision {} not found", rev_id));
    }
    if !status.is_success() {
        return Err(anyhow!("baseline fetch failed: {} — {}", status, raw));
    }
    let parsed: ServerRevision =
        serde_json::from_str(&raw).context("parse /api/v1/revisions/:id response")?;
    Ok(Some(parsed))
}

/// Fetch the current `state=live` revision for `agent_id` via
/// `GET /api/v1/revisions?agent_id=<id>&state=live&limit=1`.
///
/// `Ok(None)` means "the agent exists but has no live revision yet" —
/// diff against the empty manifest (everything added). 404 on the list
/// endpoint itself is treated as the same first-push case.
async fn fetch_live_revision(
    client: &reqwest::Client,
    sess: &StoredSession,
    agent_id: &str,
) -> Result<Option<ServerRevision>> {
    let base = sess.api_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/revisions?agent_id={agent_id}&state=live&limit=1",);
    let resp = client
        .get(&url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .send()
        .await
        .context("GET /api/v1/revisions?state=live")?;
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status == reqwest::StatusCode::NOT_IMPLEMENTED {
        // Server endpoint still stubbed. Surface a friendly note
        // and treat as "no baseline" so the customer can at least see
        // the proposed manifest reflected in the report.
        eprintln!("GET /api/v1/revisions → 501 (S2-43 stub). Falling back to empty baseline.");
        return Ok(None);
    }
    if !status.is_success() {
        return Err(anyhow!("list-live fetch failed: {} — {}", status, raw));
    }
    let list: ServerRevisionList =
        serde_json::from_str(&raw).context("parse /api/v1/revisions list response")?;
    Ok(list.revisions.into_iter().next())
}

/// Pure (no-network) entry point: take the optional baseline revision +
/// the proposed manifest bytes, return the typed report.
///
/// Exported for tests so they can drive classification without spinning
/// up wiremock for the trivial cases.
pub(crate) fn build_report(
    baseline: Option<&ServerRevision>,
    proposed_yaml: &str,
    proposed: &agentum_manifest::AgentManifest,
) -> Result<DiffReport> {
    use sha2::{Digest, Sha256};

    let proposed_hash_bytes = {
        let mut h = Sha256::new();
        h.update(proposed_yaml.as_bytes());
        h.finalize()
    };
    let proposed_manifest_hash = hex_of(&proposed_hash_bytes);

    // Build the change bag + classify.
    let (changes, raw_class) = match baseline {
        // A console / wizard created agent's live baseline is frequently a
        // top-level `lupid_internal:` config envelope (orchestrator.rs:509),
        // NOT a canonical manifest — the strict `deny_unknown_fields` parser
        // rejects it. There is no canonical baseline to diff against, so we
        // treat it like an empty baseline (everything in `proposed` is added,
        // conservatively `Widened`) and print a clear neutral note instead of
        // aborting with a parse error (mirrors the server-side envelope
        // guards and R70's simulate guard).
        Some(b) if b.manifest_yaml.trim_start().starts_with("lupid_internal:") => {
            eprintln!(
                "note: baseline revision {:?} is a console metadata edit \
                 (lupid_internal); no manifest diff is available — \
                 classifying as a fresh manifest.",
                b.revision_id
            );
            let changes = collect_changes(None, proposed);
            (changes, DiffClass::Widened)
        }
        Some(b) => {
            let prev = agentum_manifest::parse(&b.manifest_yaml).map_err(|e| {
                anyhow!(
                    "baseline revision {:?} manifest failed to parse: {e}",
                    b.revision_id
                )
            })?;
            let changes = collect_changes(Some(&prev), proposed);
            let class = classify_manifest_diff(&prev, proposed);
            (changes, class)
        }
        None => {
            // Empty baseline: everything in the proposed manifest is "added".
            let changes = collect_changes(None, proposed);
            // Mirror simulation.rs: first-ever revision is conservatively
            // classified as Widened (no prior policy to narrow).
            (changes, DiffClass::Widened)
        }
    };

    // Cardinal-rule coercion: Inconclusive ⇒ Widened on the wire.
    let safe_class = raw_class.pessimistic_downstream();
    let would_break =
        matches!(safe_class, DiffClass::Widened) || changes.binding_mode_change.is_some();

    Ok(DiffReport {
        baseline_revision_id: baseline.and_then(|b| b.revision_id.clone()),
        proposed_manifest_hash,
        diff_class: safe_class.as_str().to_string(),
        changes,
        would_break,
    })
}

/// Build the per-surface change bag.
///
/// `prev = None` means "diff against the empty manifest" — every
/// capability / tool / dimension is `added`, nothing is `removed`,
/// `binding_mode_change` is None (we don't synthesize a binding-mode
/// transition out of thin air).
fn collect_changes(
    prev: Option<&agentum_manifest::AgentManifest>,
    new: &agentum_manifest::AgentManifest,
) -> DiffChanges {
    let mut changes = DiffChanges::default();

    // Capability id sets.
    let prev_caps: BTreeMap<String, &agentum_manifest::types::CapabilityDecl> = prev
        .map(|p| {
            p.spec
                .capabilities
                .iter()
                .map(|c| (c.id.clone(), c))
                .collect()
        })
        .unwrap_or_default();
    let new_caps: BTreeMap<String, &agentum_manifest::types::CapabilityDecl> = new
        .spec
        .capabilities
        .iter()
        .map(|c| (c.id.clone(), c))
        .collect();

    for id in new_caps.keys() {
        if !prev_caps.contains_key(id) {
            changes.capabilities_added.push(id.clone());
        }
    }
    for id in prev_caps.keys() {
        if !new_caps.contains_key(id) {
            changes.capabilities_removed.push(id.clone());
        }
    }
    changes.capabilities_added.sort();
    changes.capabilities_removed.sort();

    // Effective tool bindings (capabilities[*].tools + declared_tools[]).
    let prev_tools = prev.map(effective_tool_set).unwrap_or_default();
    let new_tools = effective_tool_set(new);
    for t in &new_tools {
        if !prev_tools.contains(t) {
            changes.declared_tools_added.push(t.clone());
        }
    }
    for t in &prev_tools {
        if !new_tools.contains(t) {
            changes.declared_tools_removed.push(t.clone());
        }
    }
    changes.declared_tools_added.sort();
    changes.declared_tools_removed.sort();

    // Identity-schema dimensions.
    let prev_dims = prev
        .and_then(|p| p.spec.identity_schema.as_ref())
        .map(|s| {
            s.dimensions
                .iter()
                .map(|d| d.name.clone())
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    let new_dims = new
        .spec
        .identity_schema
        .as_ref()
        .map(|s| {
            s.dimensions
                .iter()
                .map(|d| d.name.clone())
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    for d in &new_dims {
        if !prev_dims.contains(d) {
            changes.identity_dimensions_added.push(d.clone());
        }
    }
    for d in &prev_dims {
        if !new_dims.contains(d) {
            changes.identity_dimensions_removed.push(d.clone());
        }
    }
    changes.identity_dimensions_added.sort();
    changes.identity_dimensions_removed.sort();

    // Binding-mode transition.
    if let Some(prev_m) = prev {
        let from = &prev_m.spec.runtime.binding_mode;
        let to = &new.spec.runtime.binding_mode;
        if from != to {
            changes.binding_mode_change = Some(BindingModeChange {
                from: from.clone(),
                to: to.clone(),
            });
        }
    }

    changes
}

/// Effective tool set: union of `capabilities[*].tools` and
/// `declared_tools[].name`, deduplicated. Mirrors the simulator's
/// classification surface so both reports agree on what counts as a
/// "tool" delta.
fn effective_tool_set(m: &agentum_manifest::AgentManifest) -> std::collections::BTreeSet<String> {
    let mut s: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for cap in &m.spec.capabilities {
        for t in &cap.tools {
            s.insert(t.clone());
        }
    }
    for dt in &m.spec.declared_tools {
        s.insert(dt.name.clone());
    }
    s
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Cheap, dependency-free lowercase hex. The hash is local-only;
        // it isn't compared against a server value.
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Render the report to stdout in the requested format. Returns
/// `Err(_)` only on JSON serialisation failure (which is unreachable
/// for the in-memory shape) or stdout write errors (which we don't
/// observe in production paths — `println!` panics on broken stdout,
/// but that's the documented exception across the CLI).
fn render(report: &DiffReport, format: DiffFormat) -> Result<()> {
    match format {
        DiffFormat::Json => {
            let pretty = serde_json::to_string_pretty(report).context("serialise DiffReport")?;
            println!("{pretty}");
        }
        DiffFormat::Text => render_text(report),
    }
    Ok(())
}

fn render_text(report: &DiffReport) {
    let baseline_label = report
        .baseline_revision_id
        .clone()
        .unwrap_or_else(|| "(none — first revision)".to_string());

    println!("--- baseline (revision {baseline_label})");
    println!(
        "+++ proposed (manifest_hash {})",
        report.proposed_manifest_hash
    );
    println!();

    let mut printed_section = false;

    if let Some(ref bm) = report.changes.binding_mode_change {
        println!("binding_mode:");
        println!("  - {}", bm.from);
        println!("  + {}", bm.to);
        println!("  (binding-mode change is always classified as widening)");
        printed_section = true;
    }

    if !report.changes.capabilities_added.is_empty()
        || !report.changes.capabilities_removed.is_empty()
    {
        println!("capabilities:");
        for c in &report.changes.capabilities_removed {
            println!("  - {c}");
        }
        for c in &report.changes.capabilities_added {
            println!("  + {c}");
        }
        printed_section = true;
    }

    if !report.changes.declared_tools_added.is_empty()
        || !report.changes.declared_tools_removed.is_empty()
    {
        println!("declared_tools:");
        for t in &report.changes.declared_tools_removed {
            println!("  - {t}");
        }
        for t in &report.changes.declared_tools_added {
            println!("  + {t}");
        }
        printed_section = true;
    }

    if !report.changes.identity_dimensions_added.is_empty()
        || !report.changes.identity_dimensions_removed.is_empty()
    {
        println!("identity_schema.dimensions:");
        for d in &report.changes.identity_dimensions_removed {
            println!("  - {d}");
        }
        for d in &report.changes.identity_dimensions_added {
            println!("  + {d}");
        }
        printed_section = true;
    }

    if !printed_section {
        println!("(no manifest-shape deltas)");
    }

    println!();
    println!(
        "diff class: {} (would_break={})",
        report.diff_class, report.would_break
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
"#;

    fn parse(yaml: &str) -> agentum_manifest::AgentManifest {
        agentum_manifest::parse(yaml).expect("fixture manifest must parse")
    }

    fn server_revision(id: &str, yaml: &str) -> ServerRevision {
        ServerRevision {
            revision_id: Some(id.to_string()),
            manifest_yaml: yaml.to_string(),
        }
    }

    #[test]
    fn diff_against_empty_baseline_marks_everything_added() {
        let proposed = parse(BASE_YAML);
        let report = build_report(None, BASE_YAML, &proposed).expect("build ok");

        assert!(report.baseline_revision_id.is_none());
        assert_eq!(report.changes.capabilities_added, vec!["web_search"]);
        assert!(report.changes.capabilities_removed.is_empty());
        assert_eq!(report.changes.declared_tools_added, vec!["tavily_search"]);
        assert!(report.changes.declared_tools_removed.is_empty());
        assert!(report.changes.binding_mode_change.is_none());
        // First-ever revision conservatively classifies as widened.
        assert_eq!(report.diff_class, "widened");
        assert!(report.would_break);
    }

    #[test]
    fn diff_added_capability_classifies_widened() {
        let prev_yaml = BASE_YAML;
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let proposed = parse(new_yaml);
        let baseline = server_revision("00000000-0000-0000-0000-000000000001", prev_yaml);

        let report = build_report(Some(&baseline), new_yaml, &proposed).expect("build ok");

        assert_eq!(report.diff_class, "widened");
        assert_eq!(report.changes.capabilities_added, vec!["code_exec"]);
        assert!(report.changes.capabilities_removed.is_empty());
        assert_eq!(report.changes.declared_tools_added, vec!["bash"]);
        assert!(report.would_break);
        assert_eq!(
            report.baseline_revision_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000001"),
        );
    }

    #[test]
    fn diff_removed_capability_classifies_narrowed() {
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let new_yaml = BASE_YAML;
        let proposed = parse(new_yaml);
        let baseline = server_revision("00000000-0000-0000-0000-000000000002", prev_yaml);

        let report = build_report(Some(&baseline), new_yaml, &proposed).expect("build ok");

        assert_eq!(report.diff_class, "narrowed");
        assert!(report.changes.capabilities_added.is_empty());
        assert_eq!(report.changes.capabilities_removed, vec!["code_exec"]);
        assert_eq!(report.changes.declared_tools_removed, vec!["bash"]);
        assert!(!report.would_break);
    }

    #[test]
    fn diff_unchanged_classifies_noop() {
        // Same manifest bytes on both sides ⇒ classifier returns NoOp.
        // (NB: simulation.rs uses Cedar-hash equality, which is stricter;
        //  the classifier function we call here returns Inconclusive
        //  when no structural delta is observable. We assert the
        //  cardinal-rule coercion still kicks in.)
        //
        // The "true" NoOp branch in simulation.rs short-circuits in the
        // caller via manifest_hash equality; the same is true here but
        // routed through build_report below.
        let proposed = parse(BASE_YAML);

        // Run classifier directly against identical manifests.
        let raw_class = classify_manifest_diff(&proposed, &proposed);
        // The classifier returns Inconclusive (no additions, no
        // removals); pessimistic_downstream coerces to Widened.
        assert_eq!(raw_class, DiffClass::Inconclusive);
        assert_eq!(raw_class.pessimistic_downstream(), DiffClass::Widened);

        // The build_report path with byte-identical YAML on both sides
        // therefore surfaces as Widened (safe pessimistic). This is the
        // expected behaviour: when the local diff classifier can't see
        // the delta, the CLI must NOT claim it's a no-op.
        let baseline = server_revision("00000000-0000-0000-0000-000000000003", BASE_YAML);
        let report = build_report(Some(&baseline), BASE_YAML, &proposed).expect("ok");
        assert_eq!(report.diff_class, "widened");
        // No actual delta in the change bag.
        assert!(report.changes.capabilities_added.is_empty());
        assert!(report.changes.capabilities_removed.is_empty());
        assert!(report.changes.declared_tools_added.is_empty());
        assert!(report.changes.declared_tools_removed.is_empty());
        assert!(report.changes.binding_mode_change.is_none());
    }

    #[test]
    fn r73_diff_against_lupid_internal_baseline_is_neutral_not_error() {
        // A console / wizard created agent's live baseline is frequently a
        // top-level `lupid_internal:` config envelope, NOT a canonical
        // manifest. Without the R73 guard, `build_report` aborted with
        // "baseline revision ... failed to parse". The guard must treat the
        // envelope baseline like an empty baseline: everything in the
        // proposed manifest is `added`, classification is conservatively
        // `Widened`, and the call returns Ok (the operator-facing neutral
        // note is printed to stderr, not part of the report).
        let envelope_yaml = "lupid_internal:\n  source: dashboard_edit\n  \
diff_class: agent_metadata\n  title: 'edit owner email'\n";
        let proposed = parse(BASE_YAML);
        let baseline = server_revision("00000000-0000-0000-0000-0000000000aa", envelope_yaml);

        let report = build_report(Some(&baseline), BASE_YAML, &proposed)
            .expect("envelope baseline must not error");

        assert_eq!(report.diff_class, "widened");
        assert_eq!(report.changes.capabilities_added, vec!["web_search"]);
        assert!(report.changes.capabilities_removed.is_empty());
        assert!(report.would_break);
        // Baseline id is still surfaced for the JSON consumer.
        assert_eq!(
            report.baseline_revision_id.as_deref(),
            Some("00000000-0000-0000-0000-0000000000aa"),
        );
    }

    #[test]
    fn diff_binding_mode_change_flagged_breaking() {
        let prev_yaml = BASE_YAML;
        let new_yaml = BASE_YAML.replace("orchestrator", "per_subagent");
        let proposed = parse(&new_yaml);
        let baseline = server_revision("00000000-0000-0000-0000-000000000004", prev_yaml);

        let report = build_report(Some(&baseline), &new_yaml, &proposed).expect("build ok");

        assert_eq!(report.diff_class, "widened");
        let bm = report
            .changes
            .binding_mode_change
            .as_ref()
            .expect("binding_mode_change set");
        assert_eq!(bm.from, "orchestrator");
        assert_eq!(bm.to, "per_subagent");
        assert!(report.would_break);
    }

    #[test]
    fn diff_inconclusive_promoted_to_widened() {
        // Pure flag flip on require_hitl — classifier returns Inconclusive.
        let prev_yaml = BASE_YAML;
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
      require_hitl: true
"#;
        let proposed = parse(new_yaml);
        let baseline = server_revision("00000000-0000-0000-0000-000000000005", prev_yaml);

        let report = build_report(Some(&baseline), new_yaml, &proposed).expect("build ok");

        // Cardinal-rule coercion: Inconclusive ⇒ Widened on the wire.
        // The string "inconclusive" must NEVER appear in the report.
        assert_eq!(report.diff_class, "widened");
        assert_ne!(report.diff_class, "inconclusive");
        assert!(report.would_break);
    }

    #[test]
    fn diff_dry_run_does_not_call_network() {
        // build_report is the pure (no-network) entry point. Calling it
        // with two local YAMLs proves the diff classification path never
        // requires a server round-trip.
        let proposed = parse(BASE_YAML);
        let baseline = server_revision("00000000-0000-0000-0000-000000000006", BASE_YAML);
        let report =
            build_report(Some(&baseline), BASE_YAML, &proposed).expect("build_report is pure");
        // Sanity check it produced something coherent.
        assert!(!report.proposed_manifest_hash.is_empty());
        assert!(
            report.diff_class == "widened"
                || report.diff_class == "narrowed"
                || report.diff_class == "noop"
        );
    }

    #[test]
    fn json_report_field_set_is_stable() {
        // The wire JSON shape is the contract for `--format json`
        // consumers. Lock the field set down.
        let proposed = parse(BASE_YAML);
        let report = build_report(None, BASE_YAML, &proposed).expect("build ok");
        let v = serde_json::to_value(&report).expect("serialise");
        let obj = v.as_object().expect("object");
        for key in [
            "baseline_revision_id",
            "proposed_manifest_hash",
            "diff_class",
            "changes",
            "would_break",
        ] {
            assert!(obj.contains_key(key), "missing top-level key {key}");
        }
        let changes = obj["changes"].as_object().expect("changes object");
        for key in [
            "capabilities_added",
            "capabilities_removed",
            "declared_tools_added",
            "declared_tools_removed",
            "identity_dimensions_added",
            "identity_dimensions_removed",
            "binding_mode_change",
        ] {
            assert!(changes.contains_key(key), "missing changes key {key}");
        }
    }

    #[test]
    fn resolve_agent_id_prefers_flag_over_env_and_state() {
        // Don't actually touch the cwd-walk path; just assert that an
        // explicit flag short-circuits.
        let got = resolve_agent_id(Some("flag-agent")).expect("flag wins");
        assert_eq!(got, "flag-agent");
    }
}
