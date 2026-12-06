//! Shared, central-free bundle-authoring logic for the open-source engine.
//!
//! Both `lupid-bundle` (ENG-2 — writes an encrypted seed bundle to the PDP
//! disk cache) and `mock-central` (ENG-3 — serves a locally-authored bundle
//! over HTTP so an operator can exercise the full pull + SSE-invalidation +
//! audit loop with no proprietary central) need to turn a customer-authored
//! `<agent>.lupid.yaml` manifest into an in-memory [`EnforcementBundle`]. This
//! module is the single home for that compile path so the two binaries never
//! drift.
//!
//! It depends only on `agentum-manifest` (the DB-free Cedar compiler) and the
//! engine's own `EnforcementBundle` type — no Postgres/Scylla/ClickHouse pull —
//! so the engine crate set stays standalone in the public lupid-engine repo.

use std::collections::{HashMap, HashSet};

use agentum_manifest::error::PrinterVersion;
use agentum_manifest::{emit_cedar_policies, parse, validate, AgentManifest, Severity};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

use crate::state::EnforcementBundle;

/// The product of compiling a manifest: the assembled [`EnforcementBundle`]
/// plus the informational counts both binaries surface to the operator.
pub struct CompiledBundle {
    /// The in-memory bundle, ready to encrypt-to-disk (ENG-2) or serve over
    /// HTTP in `BundleResponse` shape (ENG-3).
    pub bundle: EnforcementBundle,
    /// Number of distinct declared tools projected into the bundle.
    pub tool_count: usize,
    /// Number of capabilities projected into the bundle.
    pub cap_count: usize,
    /// Number of top-level Cedar statements (`permit`/`forbid`) emitted.
    pub policy_count: usize,
}

/// Parse + validate `yaml`, returning the manifest. Validation ERRORS abort
/// (each is printed to stderr first); warnings are printed but tolerated.
///
/// Factored so both binaries refuse to emit a bundle from an invalid manifest
/// with identical diagnostics.
pub fn parse_and_validate(yaml: &str) -> Result<AgentManifest> {
    let manifest: AgentManifest = parse(yaml).map_err(|e| anyhow!("manifest parse failed: {e}"))?;

    let issues = validate(&manifest);
    let errors: Vec<_> = issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .collect();
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("error: {} — {}", e.code.as_str(), e.message);
        }
        bail!(
            "manifest validation failed with {} error(s); refusing to emit a bundle",
            errors.len()
        );
    }
    for w in issues.iter().filter(|i| i.severity == Severity::Warning) {
        eprintln!("warning: {} — {}", w.code.as_str(), w.message);
    }
    Ok(manifest)
}

/// Resolve the agent id: explicit `override_id` > `metadata.agent_id` >
/// `metadata.name`. Mirrors the precedence `lupid-bundle` shipped with.
pub fn resolve_agent_id(override_id: Option<&str>, manifest: &AgentManifest) -> Result<String> {
    if let Some(id) = override_id {
        let id = id.trim();
        if id.is_empty() {
            bail!("--agent-id was empty");
        }
        return Ok(id.to_string());
    }
    if let Some(id) = manifest.metadata.agent_id.as_deref() {
        let id = id.trim();
        if !id.is_empty() {
            return Ok(id.to_string());
        }
    }
    let name = manifest.metadata.name.trim();
    if name.is_empty() {
        bail!("no agent id: pass --agent-id or set metadata.name in the manifest");
    }
    Ok(name.to_string())
}

/// Compile a validated `manifest` into an [`EnforcementBundle`] for `agent_id`.
///
/// Empty `hitl_grants` / `mcp_servers` — a local manifest declares neither
/// runtime HITL grants (post-approval state from central) nor registered MCP
/// server inventory. The MCP fence stays at its safe-by-default ON value from
/// `Default`. `agent_status` defaults to `"active"`.
pub fn compile_manifest(manifest: &AgentManifest, agent_id: &str) -> Result<CompiledBundle> {
    // Compile manifest → loadable Cedar policy text (R72 parse-input form).
    let policy = emit_cedar_policies(manifest, PrinterVersion::V1)
        .map_err(|e| anyhow!("manifest → Cedar compilation failed: {e}"))?;
    let policy_hash = sha256_hex(&policy);

    // Project capabilities + declared_tools out of the manifest. `declared_tools`
    // is the union of every capability's `tools` plus the top-level
    // `declared_tools` (manifest §4); we union both forms defensively.
    let mut declared_tools: HashSet<String> = HashSet::new();
    let mut capabilities: HashMap<String, serde_json::Value> = HashMap::new();
    for cap in &manifest.spec.capabilities {
        capabilities.insert(cap.id.clone(), serde_json::Value::Bool(true));
        for tool in &cap.tools {
            declared_tools.insert(tool.clone());
        }
    }
    for dt in &manifest.spec.declared_tools {
        declared_tools.insert(dt.name.clone());
    }

    let tool_count = declared_tools.len();
    let cap_count = capabilities.len();
    let policy_count = count_policies(&policy);

    let bundle = EnforcementBundle {
        agent_id: agent_id.to_string(),
        policy,
        policy_hash,
        capabilities,
        declared_tools,
        updated_at: Some(chrono::Utc::now().to_rfc3339()),
        ..EnforcementBundle::default()
    };

    Ok(CompiledBundle {
        bundle,
        tool_count,
        cap_count,
        policy_count,
    })
}

/// SHA-256 hex of `text` — matches the PDP's `policy_hash` convention.
pub fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Count top-level Cedar statements (`permit`/`forbid`) in the emitted policy
/// text. Purely informational for the CLI/server summaries; comment lines and
/// the empty PolicySet (zero-capability manifest) yield 0.
pub fn count_policies(policy: &str) -> usize {
    policy
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("permit") || l.starts_with("forbid"))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo-agent
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      tools: [search]
      default_enabled: true
      risk: low
  policies:
    - id: p_default
      capability: web_search
      cedar: "permit(principal, action, resource);"
"#;

    #[test]
    fn compile_manifest_projects_tools_and_caps() {
        let manifest = parse_and_validate(MANIFEST).expect("manifest parses + validates");
        let agent_id = resolve_agent_id(None, &manifest).expect("agent id resolves");
        assert_eq!(agent_id, "demo-agent");

        let compiled = compile_manifest(&manifest, &agent_id).expect("compiles");
        assert_eq!(compiled.bundle.agent_id, "demo-agent");
        assert!(compiled.bundle.declared_tools.contains("search"));
        assert!(compiled.bundle.capabilities.contains_key("web_search"));
        assert_eq!(compiled.tool_count, 1);
        assert_eq!(compiled.cap_count, 1);
        assert!(compiled.bundle.policy.contains("permit"));
        assert!(compiled.policy_count >= 1);
    }

    #[test]
    fn resolve_agent_id_prefers_override() {
        let manifest = parse_and_validate(MANIFEST).expect("parses");
        let id = resolve_agent_id(Some("override-id"), &manifest).expect("resolves");
        assert_eq!(id, "override-id");
    }

    #[test]
    fn sha256_hex_of_empty_matches_well_known_constant() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
