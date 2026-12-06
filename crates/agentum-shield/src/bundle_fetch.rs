//! Mirror of the central `/api/v1/policies/{agent_id}?bundle=true` response
//! shape, plus the conversion into the engine's [`EnforcementBundle`].
//!
//! This is a *deliberate mirror* of `agentum-pdp/src/sync.rs`'s
//! `BundleResponse` — NOT a shared type. The endpoint daemon and the PDP
//! sidecar evolve independently; the wire JSON is the contract, not a Rust
//! type (mirror the inter-process / inter-service file-contract discipline
//! used elsewhere in this crate). Every extended field is `#[serde(default)]`
//! so an older central returning the legacy `{ agent_id, policy }` shape
//! still deserialises cleanly and degrades to the empty-bundle behaviour.
//!
//! R23 §8.1: the Gate-3 `argument_blocklist` central still ships to engines
//! older than R23 is not read (serde ignores the key). R23 §4.4: the bundle's
//! policy-model version, tool descriptors, schema overlay and validation
//! mode are carried into the engine. The descriptors and the overlay are
//! kept as JSON on this wire and parsed by [`ShieldBundleResponse::into_bundle`]
//! into the engine's types; one that does not parse fails the conversion
//! (the caller keeps the last loaded state), as a body that does not parse
//! does.

use std::collections::{HashMap, HashSet};

use agentum_pdp::state::{BundleHitlGrant, EnforcementBundle};

/// Extended `/policies/{agent_id}?bundle=true` response shape (endpoint
/// mirror). See module docs for why this is mirrored rather than shared.
#[derive(Debug, serde::Deserialize)]
pub struct ShieldBundleResponse {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    /// Cedar source text. `None` / absent → engine stays deny-all.
    #[serde(default)]
    pub policy: Option<String>,
    /// 64-char lowercase hex SHA-256 of `policy`. Absent on an older central;
    /// the engine recomputes its own hash on `load`, so an empty value here is
    /// harmless.
    #[serde(default)]
    pub policy_hash: Option<String>,
    #[serde(default)]
    pub capabilities: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub declared_tools: HashSet<String>,
    #[serde(default)]
    pub mcp_servers: HashMap<String, agentum_policy_bundle::McpServerManifest>,
    #[serde(default)]
    pub tool_to_server: HashMap<String, String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default = "default_active")]
    pub agent_status: String,
    #[serde(default)]
    pub scoping_dimension: Option<String>,
    #[serde(default)]
    pub effective_capabilities_by_scope: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub enabled_addons: Vec<String>,
    #[serde(default)]
    pub identity_model_primary_key: Option<String>,
    /// HITL-9 / GR-07: active post-approval grants known to central at
    /// bundle-assembly time. Forwarded into the engine's `HitlGrantCache`
    /// (reconciled additively on `LocalEngine::load`) so a prior approval
    /// short-circuits a `require_hitl` deny on the endpoint plane. Absent on
    /// an older central → empty, preserving the degrade-to-empty contract.
    #[serde(default)]
    pub hitl_grants: Vec<BundleHitlGrant>,
    /// R23: names clients use for registered MCP servers (alias → server id
    /// or name), for resolving which registered server a call is about.
    #[serde(default)]
    pub mcp_aliases: HashMap<String, String>,
    /// R23 §4.4: the policy-model version central built the bundle for
    /// (`0` = a central older than R23).
    #[serde(default)]
    pub policy_model_version: u32,
    /// R23 §4.4: the agent's tool descriptors that are not built in (JSON).
    #[serde(default)]
    pub tool_descriptors: Vec<serde_json::Value>,
    /// R23 §6.2: the agent's schema overlay (JSON).
    #[serde(default)]
    pub schema_overlay: Option<serde_json::Value>,
    /// R23 §6.4: `off` | `warn` | `enforce`; absent = `warn`.
    #[serde(default)]
    pub policy_validation: Option<String>,
}

fn default_active() -> String {
    "active".to_string()
}

impl ShieldBundleResponse {
    /// Convert the wire response into the engine's [`EnforcementBundle`].
    ///
    /// Returns `(policy_text, bundle)`:
    /// - `policy_text` is `Some` only when a non-empty Cedar policy was
    ///   present; `None` keeps the engine deny-all (never-loaded) or retains
    ///   the previously loaded policy at the call site.
    /// - `bundle` is built field-for-field; `policy` is the text or `""`.
    ///
    /// `Err` when a tool descriptor or the schema overlay does not parse:
    /// nothing is loaded (fail closed).
    pub fn into_bundle(self) -> Result<(Option<String>, EnforcementBundle), serde_json::Error> {
        let policy_text = match self.policy {
            Some(ref t) if !t.is_empty() => Some(t.clone()),
            _ => None,
        };
        let tool_descriptors =
            serde_json::from_value(serde_json::Value::Array(self.tool_descriptors))?;
        let schema_overlay = match self.schema_overlay {
            None | Some(serde_json::Value::Null) => Default::default(),
            Some(v) => serde_json::from_value(v)?,
        };

        let bundle = EnforcementBundle {
            agent_id: self.agent_id,
            workspace_id: self.workspace_id,
            project_id: self.project_id,
            policy: policy_text.clone().unwrap_or_default(),
            // The engine recomputes its own policy hash on `load`; this is
            // metadata only. Pass through what central sent (or empty).
            policy_hash: self.policy_hash.unwrap_or_default(),
            capabilities: self.capabilities,
            declared_tools: self.declared_tools,
            mcp_servers: self.mcp_servers,
            tool_to_server: self.tool_to_server,
            updated_at: self.updated_at,
            agent_status: self.agent_status,
            scoping_dimension: self.scoping_dimension,
            effective_capabilities_by_scope: self.effective_capabilities_by_scope,
            enabled_addons: self.enabled_addons,
            identity_model_primary_key: self.identity_model_primary_key,
            // SCHEMA-DIM-PII-R22: dimension PII masking is an R22-plane concern;
            // the endpoint bundle wire shape carries no per-dimension modes, so
            // this stays empty (no masking via the bundle on this plane).
            dimension_pii: HashMap::new(),
            // HITL-9: populate grants from the bundle so a prior endpoint
            // approval short-circuits the engine's `require_hitl` deny. The
            // engine reconciles these additively into its `HitlGrantCache` on
            // `load` (SSE-delivered grants are never dropped). GR-07's SSE
            // plane stays the live-update channel; this is the catch-up poll.
            hitl_grants: self.hitl_grants,
            // MCP access is gated at the endpoint proxy, not via the bundle
            // allowlist; empty = unconstrained for the endpoint plane.
            mcp_server_access: Vec::new(),
            // MCP-REDESIGN Phase 2a/2b: the endpoint bundle wire shape carries no
            // MCP grant data (MCP is gated at the proxy, not the bundle), so these
            // stay fence-inactive. `mcp_fence_enabled` is deliberately `false`
            // here — NOT the struct's safe-default `true` — because an empty grant
            // set + fence ON would deny every MCP tool call on the endpoint plane.
            // `false` keeps the legacy posture (MCP calls fall through to Cedar),
            // matching the `mcp_server_access: empty = unconstrained` stance above.
            mcp_granted_server_ids: Vec::new(),
            mcp_granted_tools: HashMap::new(),
            mcp_fence_enabled: false,
            // R23: resolves which registered MCP server a call is about; the
            // MCP fences above stay off on this plane.
            mcp_aliases: self.mcp_aliases,
            // eP0c: the endpoint bundle wire shape carries no capture-control
            // toggles (capture is gated at the proxy, not the bundle), so these
            // stay at the always-on redacted floor / analytics-off default.
            prompt_capture_mode: "redacted".to_string(),
            behavior_analytics: false,
            // eP0e: the endpoint bundle wire shape carries no sampling toggle;
            // capture-all (1.0) floor — sampling is an R22-plane concern.
            prompt_capture_sample_rate: 1.0,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A: the endpoint bundle wire
            // shape carries no posture; default None (inherit) preserves the
            // EXACT legacy declared-tools fence behavior on the endpoint plane.
            governance_posture: None,
            // R23 §4.4: as central sent them (absent on an older central:
            // version 0, built-in descriptors only, no overlay, mode `warn`
            // unless AGENTUM_PDP_POLICY_VALIDATION says otherwise).
            policy_model_version: self.policy_model_version,
            tool_descriptors,
            schema_overlay,
            policy_validation: self.policy_validation,
            // The endpoint bundle wire shape carries no R22-plane fields
            // (identity-schema resolver: derived_templates / dimension_defaults /
            // dimension_enum_vocab / header_dimension_sources; tier_by_scope; the
            // DLP configs dlp / dlp_by_scope). They default to empty/None here —
            // the exact "no bundle-side wiring on the endpoint plane" posture.
            // `..Default::default()` keeps this literal resilient to additive
            // bundle fields (per the STATE.md follow-up) so an R22-only field can
            // never again break the endpoint build.
            ..Default::default()
        };

        Ok((policy_text, bundle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_full_bundle_shape() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "workspace_id": "ws-1",
            "project_id": "proj-1",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "abc",
            "capabilities": { "cap.x": true },
            "declared_tools": ["Bash", "Read"],
            "argument_blocklist": [
                { "tool_name": "Bash", "pattern": "rm -rf", "severity": "block" }
            ],
            "policy_model_version": 3,
            "tool_descriptors": [{
                "id": "op:run_cmd", "source": "operator",
                "match": { "names": ["run_cmd"] }, "kind": "shell",
                "args": { "script": { "type": "string" } },
                "roles": [{ "arg": "/script", "role": "shell_command" }],
                "roles_confirmed": true
            }],
            "schema_overlay": { "dimensions": [{ "attribute": "account", "type": "String" }] },
            "policy_validation": "enforce",
            "mcp_aliases": { "gh": "github" },
            "mcp_servers": {},
            "tool_to_server": {},
            "agent_status": "active",
            "scoping_dimension": "customer_id",
            "effective_capabilities_by_scope": { "cust-1": ["cap.x"] },
            "enabled_addons": ["addon.audit.core"],
            "identity_model_primary_key": "customer_id"
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (text, bundle) = resp.into_bundle().unwrap();
        assert_eq!(
            text.as_deref(),
            Some("permit(principal, action, resource);")
        );
        assert!(bundle.capabilities.contains_key("cap.x"));
        // R23: the Gate-3 rules an older central sends are not read; the
        // policy-model fields reach the engine.
        assert_eq!(bundle.policy_model_version, 3);
        assert_eq!(bundle.tool_descriptors.len(), 1);
        assert_eq!(bundle.tool_descriptors[0].id, "op:run_cmd");
        assert_eq!(bundle.schema_overlay.dimensions.len(), 1);
        assert_eq!(bundle.policy_validation.as_deref(), Some("enforce"));
        assert_eq!(
            bundle.mcp_aliases.get("gh").map(String::as_str),
            Some("github")
        );
        assert_eq!(
            bundle.effective_capabilities_by_scope.get("cust-1"),
            Some(&vec!["cap.x".to_string()])
        );
    }

    #[test]
    fn deserializes_legacy_shape() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": "permit(principal, action, resource);"
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (text, bundle) = resp.into_bundle().unwrap();
        assert_eq!(
            text.as_deref(),
            Some("permit(principal, action, resource);")
        );
        assert!(bundle.capabilities.is_empty());
        assert_eq!(bundle.agent_status, "active");
        assert_eq!(bundle.policy_model_version, 0);
        assert!(bundle.tool_descriptors.is_empty());
        assert!(bundle.policy_validation.is_none());
    }

    #[test]
    fn null_policy_yields_none_text() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": serde_json::Value::Null
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (text, _bundle) = resp.into_bundle().unwrap();
        assert!(text.is_none());
    }

    #[test]
    fn empty_policy_string_yields_none_text() {
        let json = serde_json::json!({ "agent_id": "agent-1", "policy": "" });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (text, _bundle) = resp.into_bundle().unwrap();
        assert!(text.is_none());
    }

    #[test]
    fn populates_hitl_grants_from_bundle() {
        // HITL-9: bundle-carried grants must thread into the EnforcementBundle
        // so a prior endpoint approval short-circuits the engine's deny.
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": "permit(principal, action, resource);",
            "hitl_grants": [
                {
                    "tool": "Bash",
                    "args_hash": "deadbeef",
                    "granted_by": "operator-1",
                    "request_id": "req-1",
                    "expires_at": "2026-06-14T00:00:00Z"
                }
            ]
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (_text, bundle) = resp.into_bundle().unwrap();
        assert_eq!(bundle.hitl_grants.len(), 1);
        assert_eq!(bundle.hitl_grants[0].tool, "Bash");
        assert_eq!(bundle.hitl_grants[0].args_hash, "deadbeef");
    }

    #[test]
    fn absent_hitl_grants_degrade_to_empty() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": "permit(principal, action, resource);"
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (_text, bundle) = resp.into_bundle().unwrap();
        assert!(bundle.hitl_grants.is_empty());
    }

    /// R23: a tool descriptor or a schema overlay that does not parse fails
    /// the conversion — nothing is loaded.
    #[test]
    fn unparseable_descriptor_or_overlay_fails_the_conversion() {
        for extra in [
            serde_json::json!({ "tool_descriptors": [{ "id": 7 }] }),
            serde_json::json!({ "schema_overlay": { "dimensions": "x" } }),
        ] {
            let mut json = serde_json::json!({
                "agent_id": "agent-1",
                "policy": "permit(principal, action, resource);"
            });
            if let (Some(m), Some(e)) = (json.as_object_mut(), extra.as_object()) {
                m.extend(e.clone());
            }
            let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
            assert!(resp.into_bundle().is_err(), "{extra}");
        }
    }
}
