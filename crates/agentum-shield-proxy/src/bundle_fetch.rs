//! Mirror of the central `/api/v1/policies/{agent_id}?bundle=true` response
//! shape, plus the conversion into the engine's [`EnforcementBundle`].
//!
//! This is a *deliberate mirror* of `agentum-shield/src/bundle_fetch.rs`
//! (and, transitively, `agentum-pdp/src/sync.rs`'s `BundleResponse`) — NOT a
//! shared type. shield-proxy has no compile-time dependency on the daemon
//! crate; the inter-service wire JSON is the contract. Every extended field
//! is `#[serde(default)]` so an older central returning the legacy
//! `{ agent_id, policy }` shape still deserialises cleanly and degrades to
//! the empty-bundle behaviour.
//!
//! R23 §8.1: the Gate-3 `argument_blocklist` central still ships to engines
//! older than R23 is not read (serde ignores the key). R23 §4.4: the bundle's
//! policy-model version, tool descriptors, schema overlay and validation
//! mode are carried into the engine (descriptors describe tool calls; the
//! engine validates the policy against the schema at load).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use agentum_pdp::state::{BundleHitlGrant, EnforcementBundle};

use agentum_pdp::engine::LocalEngine;

use crate::posture::{EndpointPosture, OrderingSnapshot, PostureMode, RestoredPosture};

/// R05: outcome of applying one bundle — a live poll ([`ShieldBundleResponse::load_into`])
/// or the last-known-good restore ([`ShieldBundleResponse::restore_into`]).
#[derive(Debug)]
pub struct ApplyOutcome {
    /// The policy (signed `bundle.current` text, else the bundle's own) is
    /// loaded in the engine. Only such a bundle may become the last-known-good.
    pub policy_loaded: bool,
    /// The posture in force after the apply.
    pub posture: PostureMode,
}

/// Load `signed_cedar` (wins) or the bundle's own `policy_text` plus
/// `bundle` into `engine`; `true` when the policy loaded (or was already
/// loaded unchanged). Deny-with-stale: a load error logs and retains the last
/// good policy/bundle in the engine; we never reset to default.
fn load_policy(
    engine: &LocalEngine,
    signed_cedar: Option<String>,
    policy_text: Option<String>,
    bundle: EnforcementBundle,
    from: &str,
) -> bool {
    match signed_cedar.or(policy_text) {
        Some(text) => match engine.load(&text, bundle) {
            Ok(true) => {
                tracing::info!("Cedar policy + bundle updated from {from}");
                true
            }
            Ok(false) => true,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load policy from {from}");
                false
            }
        },
        None => false,
    }
}

/// Install `mode` into `live` (as a fresh refresh, ordered by `epoch` —
/// fix round 2, R9), logging a change. Returns the posture now stored.
fn install_posture(
    live: &EndpointPosture,
    mode: PostureMode,
    epoch: Option<i64>,
    bound: &str,
) -> PostureMode {
    let previous = live.mode();
    if !live.set_ordered(mode, epoch, bound) {
        return previous;
    }
    if previous != mode {
        tracing::info!(
            binding = %bound,
            from = previous.as_str(),
            to = mode.as_str(),
            "endpoint governance posture changed (posture={})",
            mode.as_str()
        );
    }
    mode
}

/// Extended `/policies/{agent_id}?bundle=true` response shape (proxy mirror).
#[derive(Debug, serde::Deserialize)]
pub struct ShieldBundleResponse {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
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
    /// R23: names clients use for registered MCP servers (alias → server id
    /// or name). With `mcp_servers` and `tool_to_server` it is how the
    /// endpoint resolves which registered server a call is about.
    #[serde(default)]
    pub mcp_aliases: HashMap<String, String>,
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
    /// an older central → empty (no short-circuit), preserving the legacy
    /// degrade-to-empty contract.
    #[serde(default)]
    pub hitl_grants: Vec<BundleHitlGrant>,
    /// Task G: the bound agent's `governance_posture` (`"observe"` |
    /// `"enforce"` | `null`). Kept as raw JSON so an unknown future value
    /// cannot fail the whole bundle parse; mapped fail-closed by
    /// [`crate::posture::PostureMode::from_wire`] (only `"observe"` softens).
    /// Drives ONLY the proxy's Gate-2 observe softening — it is deliberately
    /// NOT copied into the engine bundle (see `into_bundle`).
    #[serde(default)]
    pub governance_posture: Option<serde_json::Value>,
    /// Task G fix round 2 (R9) + Task M #5: monotonic ordering stamp for the
    /// posture (ms since the Unix epoch of the agent row's last change,
    /// emitted by central next to `governance_posture`). A fetched Observe
    /// older than the newest applied stamp for the same bound agent — or
    /// without the stamp once any bundle carried one — is rejected. Absent
    /// from every bundle (older central) ⇒ unordered, legacy behaviour. NOTE: neither this nor `governance_posture` is
    /// covered by the signed bundle (`bundle.current` signs the Cedar text
    /// only) — a known gap.
    #[serde(default)]
    pub posture_epoch_ms: Option<i64>,
    /// R23 §4.4: the policy-model version central built the bundle for
    /// (`0` = a central older than R23).
    #[serde(default)]
    pub policy_model_version: u32,
    /// R23 §4.4: the agent's tool descriptors that are not built in. They
    /// describe tool calls (which tools are shells, which argument is a
    /// command, a path, a URL) and type `context.arguments`. Kept as JSON on
    /// the wire and parsed by [`Self::into_bundle`]: a descriptor this
    /// engine cannot parse (a newer central's role or kind) must fail the
    /// LOAD — forced Enforce, logged — not the whole poll body, which would
    /// silently skip the posture, the policy and `agent_status` (the
    /// proxy's only kill-switch channel). Same as the daemon wire.
    #[serde(default)]
    pub tool_descriptors: Vec<serde_json::Value>,
    /// R23 §6.2: the agent's schema overlay (its identity dimensions), kept
    /// as JSON here and parsed by [`Self::into_bundle`].
    #[serde(default)]
    pub schema_overlay: Option<serde_json::Value>,
    /// R23 §6.4: `off` | `warn` | `enforce` — how the engine treats a policy
    /// that fails schema validation at load. Absent = `warn`;
    /// `AGENTUM_PDP_POLICY_VALIDATION` overrides it.
    #[serde(default)]
    pub policy_validation: Option<String>,
}

fn default_active() -> String {
    "active".to_string()
}

impl ShieldBundleResponse {
    /// Task G: the endpoint posture this bundle asks for. Missing / `null` /
    /// unknown ⇒ [`PostureMode::Enforce`] (fail-closed).
    pub fn endpoint_posture(&self) -> PostureMode {
        PostureMode::from_wire(self.governance_posture.as_ref())
    }

    /// Task G: install this bundle's posture into the live handle the Gate-2
    /// closures read. Logs a change. Returns the posture now in force.
    /// Production goes through [`Self::load_into`], which calls this only
    /// AFTER the bundle's policy loaded (fix round 1, R5).
    ///
    /// `bound` is the proxy's CONFIGURED binding (Task M fix round 1): it
    /// keys the posture-epoch high-water mark. The response body's
    /// `agent_id` is never used for that (a body naming another or no agent
    /// must not reset the mark).
    pub fn apply_posture(&self, live: &EndpointPosture, bound: &str) -> PostureMode {
        install_posture(live, self.endpoint_posture(), self.posture_epoch_ms, bound)
    }

    /// Fix round 1 (R5): one successful poll's apply step. Loads the policy
    /// (`signed_cedar` wins over the fetched text) + bundle into `engine`,
    /// and installs this bundle's posture ONLY if that load succeeded; a load
    /// failure (including a policy the engine refuses at schema validation
    /// under `policy_validation = enforce`) or a bundle with no policy text
    /// installs Enforce. R05: the outcome reports whether the policy loaded
    /// (only then is the body the last-known-good).
    ///
    /// `bound`: the proxy's configured binding — see [`Self::apply_posture`].
    pub fn load_into(
        self,
        engine: &LocalEngine,
        signed_cedar: Option<String>,
        live: &EndpointPosture,
        bound: &str,
    ) -> ApplyOutcome {
        let mode = self.endpoint_posture();
        let agent_id = self.agent_id.clone();
        let posture_epoch = self.posture_epoch_ms;
        let loaded = match self.into_bundle() {
            Ok((policy_text, bundle)) => {
                load_policy(engine, signed_cedar, policy_text, bundle, "gateway")
            }
            Err(e) => {
                tracing::warn!(error = %e, "bundle from gateway does not convert — not loaded");
                false
            }
        };
        let effective = if loaded { mode } else { PostureMode::Enforce };
        if !loaded && mode == PostureMode::Observe {
            tracing::warn!(
                agent_id = %agent_id,
                "bundle asked for posture=observe but its policy did not load — \
                 keeping posture=enforce"
            );
        }
        let posture = install_posture(live, effective, posture_epoch, bound);
        ApplyOutcome {
            policy_loaded: loaded,
            posture,
        }
    }

    /// R05: apply a bundle persisted in the last-known-good record, at start,
    /// through the same rules as a live poll: `signed_cedar` (the
    /// daemon-verified `bundle.current`) wins over the persisted text, and the
    /// posture is restored only if the policy loaded — with the record's age
    /// and ordering state (see [`EndpointPosture::restore`]: Observe only
    /// while `age < ttl`). `age = None` restores Enforce: the record's
    /// `fetched_at` is too far in the future to trust, or the latest poll
    /// before the restart did not load (the running proxy was then in a
    /// forced Enforce). When the policy does not load, no posture is applied
    /// — the proxy stays as cold as before — but the ordering state is still
    /// seeded: that can only reject more Observes, as the running proxy
    /// would have.
    pub fn restore_into(
        self,
        engine: &LocalEngine,
        signed_cedar: Option<String>,
        live: &EndpointPosture,
        bound: &str,
        age: Option<Duration>,
        ordering: OrderingSnapshot,
    ) -> ApplyOutcome {
        let requested = self.endpoint_posture();
        let bundle_epoch = self.posture_epoch_ms;
        let loaded = match self.into_bundle() {
            Ok((policy_text, bundle)) => load_policy(
                engine,
                signed_cedar,
                policy_text,
                bundle,
                "the last-known-good record",
            ),
            Err(e) => {
                tracing::warn!(error = %e, "last-known-good bundle does not convert — not loaded");
                false
            }
        };
        if !loaded {
            live.seed_ordering(ordering, bound);
            return ApplyOutcome {
                policy_loaded: false,
                posture: live.mode(),
            };
        }
        let mode = match age {
            Some(_) => requested,
            None => PostureMode::Enforce,
        };
        let posture = live.restore(
            RestoredPosture {
                mode,
                bundle_epoch,
                age: age.unwrap_or_default(),
                ordering,
            },
            bound,
        );
        ApplyOutcome {
            policy_loaded: true,
            posture,
        }
    }

    /// Convert the wire response into `(policy_text, bundle)`. See
    /// `agentum-shield::bundle_fetch::ShieldBundleResponse::into_bundle` for
    /// the contract (mirrored verbatim). `Err` = a tool descriptor or the
    /// schema overlay does not parse: the bundle is not loaded (fail closed:
    /// [`Self::load_into`] then installs Enforce).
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
            // R23: resolves which registered MCP server a call is about
            // (`context.mcp`, the `tool:mcp:<server>:…` ancestry). The MCP
            // fences above stay off on this plane.
            mcp_aliases: self.mcp_aliases,
            // eP0c: the endpoint bundle wire shape carries no capture-control
            // toggles (capture is gated at the proxy, not the bundle), so these
            // stay at the always-on redacted floor / analytics-off default.
            prompt_capture_mode: "redacted".to_string(),
            behavior_analytics: false,
            // eP0e: the endpoint bundle wire shape carries no sampling toggle;
            // capture-all (1.0) floor — sampling is an R22-plane concern.
            prompt_capture_sample_rate: 1.0,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A: stays None (inherit) —
            // the EXACT legacy declared-tools fence behavior on the endpoint
            // plane. Task G: the wire DOES now carry the agent's posture, but
            // it is consumed by the proxy's Gate-2 observe softening
            // (`apply_posture`), NOT by the engine: the engine's Observe would
            // neuter the declared-tools / MCP fences wholesale (not only the
            // default deny) and its Enforce turns an empty declared set into
            // deny-all-tools.
            governance_posture: None,
            // B3 Slice 2 / B4: per-scope posture + tier overrides are R22-plane
            // (customer-scope) concerns; the endpoint bundle wire shape carries
            // none, so these stay empty (no per-scope override on this plane).
            effective_posture_by_scope: HashMap::new(),
            tier_by_scope: HashMap::new(),
            // AGN-2 / VG-02: R22 identity-resolver carrier maps (dimension
            // defaults, derived templates, enum vocab, request-header sources)
            // are consumed only by the R22 resolver — the endpoint plane has no
            // resolver, so these stay empty.
            dimension_defaults: HashMap::new(),
            derived_templates: HashMap::new(),
            dimension_enum_vocab: HashMap::new(),
            header_dimension_sources: HashMap::new(),
            // VG-09b: per-scope DLP config is delivered for the R22 plane; the
            // endpoint proxy has no bundle-side DLP wiring, so `None` / empty
            // reproduces the pre-VG-09b endpoint behavior exactly.
            dlp: None,
            // VG-09b-P2-S3b: per-customer DLP map — unused on the endpoint plane.
            dlp_by_scope: Default::default(),
            // US-2 (R4a/R1a): identity-schema dimension roles are consumed only
            // by the R22 resolver; the endpoint plane has no resolver, so these
            // stay `None` (no role projection on this plane).
            identity_key_dimension: None,
            display_dimension: None,
            // US-7b (R5): scope-generic MCP sub-control grants + fence mode are
            // R22-plane concerns (MCP is gated at the proxy on the endpoint
            // plane, not via the bundle). Empty vec + `""` (off) → the fence
            // narrowing is inert here, matching the endpoint MCP posture above.
            mcp_scope_access: Vec::new(),
            mcp_fence_mode: String::new(),
            // SESSION-1 / SPEND / SCOPE-1 / SCOPE-2: every one of
            // these is a MULTI-TENANT R22-plane concern. The endpoint proxy governs
            // ONE device's traffic, so there is no scope to narrow by and no shared
            // budget to meter: empty/`None`/`""` (off) reproduces the exact
            // pre-existing endpoint behaviour.
            //
            // This literal is deliberately EXHAUSTIVE (no `..Default::default()`) so
            // that adding a bundle field forces a conscious endpoint-plane decision
            // here rather than silently inheriting a cloud default. The trade-off is
            // that it stops compiling until someone makes that decision — which is
            // the intent, but it means bundle-field additions MUST be verified with
            // a workspace-wide `cargo check`, not just `-p agentum-pdp`.
            session_dimension: None,
            spend_budget: None,
            spend_budget_by_scope: Default::default(),
            declared_tools_by_scope: Default::default(),
            tool_fence_mode: String::new(),
            capability_fence_mode: String::new(),
            // R23 §4.4: as central sent them (all absent on an older central:
            // version 0 = lenient validation, built-in descriptors only, no
            // overlay, mode from AGENTUM_PDP_POLICY_VALIDATION or `warn`).
            policy_model_version: self.policy_model_version,
            tool_descriptors,
            schema_overlay,
            policy_validation: self.policy_validation,
        };

        Ok((policy_text, bundle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bundle from a central older than WP-Z still carries the Gate-3
    /// `argument_blocklist` (objects or strings): it parses, and the rules
    /// are not read (R23 §8.1).
    #[test]
    fn deserializes_full_bundle_shape() {
        for blocklist in [
            serde_json::json!([{ "tool_name": "Bash", "pattern": "rm -rf", "severity": "block" }]),
            serde_json::json!(["rm -rf"]),
        ] {
            let json = serde_json::json!({
                "agent_id": "agent-1",
                "policy": "permit(principal, action, resource);",
                "capabilities": { "cap.x": true },
                "argument_blocklist": blocklist
            });
            let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
            let (text, bundle) = resp.into_bundle().unwrap();
            assert_eq!(
                text.as_deref(),
                Some("permit(principal, action, resource);")
            );
            assert!(bundle.capabilities.contains_key("cap.x"));
        }
    }

    /// R23 §4.4: the policy-model version, the tool descriptors, the schema
    /// overlay, the validation mode and the MCP aliases reach the engine
    /// bundle; absent (an older central) they keep the pre-R23 values.
    #[test]
    fn r23_bundle_fields_reach_the_engine() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": "permit(principal, action, resource);",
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
            "mcp_aliases": { "gh": "github" }
        });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (_text, bundle) = resp.into_bundle().unwrap();
        assert_eq!(bundle.policy_model_version, 3);
        assert_eq!(bundle.tool_descriptors.len(), 1);
        assert_eq!(bundle.tool_descriptors[0].id, "op:run_cmd");
        assert_eq!(bundle.schema_overlay.dimensions.len(), 1);
        assert_eq!(bundle.policy_validation.as_deref(), Some("enforce"));
        assert_eq!(
            bundle.mcp_aliases.get("gh").map(String::as_str),
            Some("github")
        );

        let legacy: ShieldBundleResponse =
            serde_json::from_value(serde_json::json!({ "agent_id": "a", "policy": "x" })).unwrap();
        let (_text, bundle) = legacy.into_bundle().unwrap();
        assert_eq!(bundle.policy_model_version, 0);
        assert!(bundle.tool_descriptors.is_empty());
        assert!(bundle.schema_overlay.dimensions.is_empty());
        assert!(bundle.policy_validation.is_none());
    }

    /// R23: a descriptor or an overlay that does not parse is not loaded,
    /// and the proxy is forced to Enforce even when the bundle asked for
    /// Observe. The poll body itself still parses (review fix: a typed
    /// descriptor list made the whole body fail, so nothing was applied —
    /// no forced Enforce, no policy update, no `agent_status`).
    #[test]
    fn r23_unparseable_descriptor_or_overlay_is_not_loaded() {
        for descriptors in [
            serde_json::json!([{ "id": 7 }]),
            // A role a newer central knows and this engine does not.
            serde_json::json!([{
                "id": "op:run_cmd", "source": "operator",
                "match": { "names": ["run_cmd"] }, "kind": "shell",
                "args": { "script": { "type": "string" } },
                "roles": [{ "arg": "/script", "role": "role_from_the_future" }],
                "roles_confirmed": true
            }]),
        ] {
            let bad_descriptor: ShieldBundleResponse = serde_json::from_value(serde_json::json!({
                "agent_id": "a", "policy": "permit(principal, action, resource);",
                "governance_posture": "observe",
                "agent_status": "suspended",
                "tool_descriptors": descriptors
            }))
            .expect("the poll body parses whatever its descriptors are");
            assert_eq!(bad_descriptor.agent_status, "suspended");
            let engine = LocalEngine::new();
            // The proxy was in Observe before this poll.
            let live = EndpointPosture::new(PostureMode::Observe);
            assert_eq!(live.mode(), PostureMode::Observe);
            let out = bad_descriptor.load_into(&engine, None, &live, "agent:a");
            assert!(!out.policy_loaded, "{descriptors}");
            assert!(engine.policy_hash().is_none());
            assert_eq!(out.posture, PostureMode::Enforce);
            assert_eq!(live.mode(), PostureMode::Enforce);
        }

        let bad_overlay: ShieldBundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "a", "policy": "permit(principal, action, resource);",
            "governance_posture": "observe",
            "schema_overlay": { "dimensions": "not a list" }
        }))
        .unwrap();
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();
        let out = bad_overlay.load_into(&engine, None, &live, "agent:a");
        assert!(!out.policy_loaded);
        assert!(engine.policy_hash().is_none());
        assert_eq!(live.mode(), PostureMode::Enforce);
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
    }

    #[test]
    fn null_policy_yields_none_text() {
        let json = serde_json::json!({ "agent_id": "a", "policy": serde_json::Value::Null });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        assert!(resp.into_bundle().unwrap().0.is_none());
    }

    #[test]
    fn populates_hitl_grants_from_bundle() {
        // HITL-9: a bundle carrying active grants must thread them into the
        // EnforcementBundle so the engine can short-circuit a prior approval.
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
    fn posture_is_read_from_bundle_fail_closed() {
        let parse =
            |v: serde_json::Value| -> ShieldBundleResponse { serde_json::from_value(v).unwrap() };
        assert_eq!(
            parse(serde_json::json!({"agent_id": "a", "governance_posture": "observe"}))
                .endpoint_posture(),
            PostureMode::Observe
        );
        for v in [
            serde_json::json!({"agent_id": "a"}),
            serde_json::json!({"agent_id": "a", "governance_posture": null}),
            serde_json::json!({"agent_id": "a", "governance_posture": "enforce"}),
            serde_json::json!({"agent_id": "a", "governance_posture": "learning"}),
            serde_json::json!({"agent_id": "a", "governance_posture": 1}),
        ] {
            assert_eq!(
                parse(v.clone()).endpoint_posture(),
                PostureMode::Enforce,
                "{v}"
            );
        }
    }

    #[test]
    fn posture_is_not_copied_into_engine_bundle() {
        let resp: ShieldBundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "a", "policy": "permit(principal, action, resource);",
            "governance_posture": "observe"
        }))
        .unwrap();
        let live = EndpointPosture::enforce();
        assert_eq!(resp.apply_posture(&live, "agent:a"), PostureMode::Observe);
        assert_eq!(live.mode(), PostureMode::Observe);
        let (_t, bundle) = resp.into_bundle().unwrap();
        assert!(bundle.governance_posture.is_none());
    }

    /// R5: the posture is installed only after the bundle's policy loads.
    #[test]
    fn posture_applied_only_after_policy_loads() {
        let observe_bundle = |policy: serde_json::Value| -> ShieldBundleResponse {
            serde_json::from_value(serde_json::json!({
                "agent_id": "a", "policy": policy, "governance_posture": "observe"
            }))
            .unwrap()
        };
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();

        // Load failure ⇒ Enforce kept (R05: reported as not loaded).
        let out = observe_bundle(serde_json::json!("this is not cedar ((("))
            .load_into(&engine, None, &live, "agent:a");
        assert!(!out.policy_loaded);
        assert_eq!(live.mode(), PostureMode::Enforce);

        // Valid policy ⇒ Observe.
        let out = observe_bundle(serde_json::json!("permit(principal, action, resource);"))
            .load_into(&engine, None, &live, "agent:a");
        assert!(out.policy_loaded);
        assert_eq!(out.posture, PostureMode::Observe);
        assert_eq!(live.mode(), PostureMode::Observe);

        // R05: an unchanged re-load still counts as loaded.
        let out = observe_bundle(serde_json::json!("permit(principal, action, resource);"))
            .load_into(&engine, None, &live, "agent:a");
        assert!(
            out.policy_loaded,
            "unchanged policy is still the loaded one"
        );

        // A later failing load reverts to Enforce (the engine keeps its last
        // good policy; observe is not carried over a broken refresh).
        let out = observe_bundle(serde_json::json!("forbid((("))
            .load_into(&engine, None, &live, "agent:a");
        assert!(!out.policy_loaded);
        assert_eq!(live.mode(), PostureMode::Enforce);

        // No policy text at all ⇒ Enforce.
        observe_bundle(serde_json::json!("permit(principal, action, resource);"))
            .load_into(&engine, None, &live, "agent:a");
        assert_eq!(live.mode(), PostureMode::Observe);
        let out =
            observe_bundle(serde_json::Value::Null).load_into(&engine, None, &live, "agent:a");
        assert!(!out.policy_loaded);
        assert_eq!(live.mode(), PostureMode::Enforce);

        // A broken signed Cedar wins over valid fetched text ⇒ Enforce.
        let out = observe_bundle(serde_json::json!("permit(principal, action, resource);"))
            .load_into(&engine, Some("nope(((".into()), &live, "agent:a");
        assert!(!out.policy_loaded);
        assert_eq!(live.mode(), PostureMode::Enforce);
    }

    // ── R05: restore from the last-known-good record ────────────────────

    const PERMIT: &str = "permit(principal, action, resource);";

    fn persisted(policy: serde_json::Value, posture: &str, epoch: i64) -> ShieldBundleResponse {
        serde_json::from_value(serde_json::json!({
            "agent_id": "a", "policy": policy,
            "governance_posture": posture, "posture_epoch_ms": epoch
        }))
        .unwrap()
    }

    fn seen(high_water: i64) -> OrderingSnapshot {
        OrderingSnapshot {
            high_water: Some(high_water),
            epoch_seen: true,
        }
    }

    /// R05: a persisted Observe bundle restores its policy and its posture,
    /// with the ordering state seeded from the record.
    #[test]
    fn restore_into_applies_policy_and_observe() {
        let engine = LocalEngine::new();
        let live = EndpointPosture::with_ttl(Duration::from_secs(3_600));
        let out = persisted(serde_json::json!(PERMIT), "observe", 100).restore_into(
            &engine,
            None,
            &live,
            "device:d1",
            Some(Duration::from_secs(600)),
            seen(100),
        );
        assert!(out.policy_loaded);
        assert_eq!(out.posture, PostureMode::Observe);
        assert_eq!(live.mode(), PostureMode::Observe);
        assert!(engine.policy_hash().is_some());
        assert_eq!(live.ordering_snapshot(), seen(100));
    }

    /// R05: a `fetched_at` too far in the future (`age = None`) restores the
    /// policy under Enforce; an Observe past the TTL does too.
    #[test]
    fn restore_into_without_a_trusted_age_or_past_ttl_enforces() {
        for age in [None, Some(Duration::from_secs(3_600))] {
            let engine = LocalEngine::new();
            let live = EndpointPosture::with_ttl(Duration::from_secs(3_600));
            let out = persisted(serde_json::json!(PERMIT), "observe", 100).restore_into(
                &engine,
                None,
                &live,
                "device:d1",
                age,
                seen(100),
            );
            assert!(out.policy_loaded, "{age:?}");
            assert_eq!(out.posture, PostureMode::Enforce, "{age:?}");
            assert_eq!(live.mode(), PostureMode::Enforce, "{age:?}");
            assert!(engine.policy_hash().is_some(), "{age:?}");
        }
    }

    /// R05: a persisted bundle whose policy does not load applies no posture
    /// (a cold start, as today) — but the ordering is
    /// seeded, so a replayed older Observe is still rejected after the
    /// restart. A broken signed `bundle.current` wins over valid persisted
    /// text.
    #[test]
    fn restore_into_unloadable_policy_seeds_only_the_ordering() {
        for (policy, signed) in [
            (serde_json::json!("forbid((("), None),
            (serde_json::Value::Null, None),
            (serde_json::json!(PERMIT), Some("nope(((".to_string())),
        ] {
            let engine = LocalEngine::new();
            let live = EndpointPosture::with_ttl(Duration::from_secs(3_600));
            let out = persisted(policy.clone(), "observe", 100).restore_into(
                &engine,
                signed,
                &live,
                "device:d1",
                Some(Duration::from_secs(1)),
                seen(100),
            );
            assert!(!out.policy_loaded, "{policy}");
            assert_eq!(out.posture, PostureMode::Enforce, "{policy}");
            assert!(engine.policy_hash().is_none(), "{policy}");
            assert_eq!(live.ordering_snapshot(), seen(100), "{policy}");
            // A replayed older Observe is rejected, as in the running proxy.
            assert!(
                !live.set_ordered(PostureMode::Observe, Some(50), "device:d1"),
                "{policy}"
            );
            assert_eq!(live.mode(), PostureMode::Enforce, "{policy}");
        }
    }

    /// R05: the signed `bundle.current` Cedar wins over the persisted text.
    #[test]
    fn restore_into_prefers_signed_cedar() {
        const SIGNED: &str = "forbid(principal, action, resource);";
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();
        let out = persisted(serde_json::json!(PERMIT), "enforce", 1).restore_into(
            &engine,
            Some(SIGNED.to_string()),
            &live,
            "device:d1",
            Some(Duration::ZERO),
            seen(1),
        );
        assert!(out.policy_loaded);
        let reference = LocalEngine::new();
        reference
            .load(SIGNED, EnforcementBundle::default())
            .unwrap();
        assert_eq!(engine.policy_hash(), reference.policy_hash());
    }

    /// Fix round 2 (R9): `posture_epoch_ms` orders posture refreshes — a
    /// replayed older observe bundle cannot reinstate observe.
    #[test]
    fn older_bundle_posture_rejected() {
        let b = |posture: &str, epoch: i64| -> ShieldBundleResponse {
            serde_json::from_value(serde_json::json!({
                "agent_id": "a", "policy": "permit(principal, action, resource);",
                "governance_posture": posture, "posture_epoch_ms": epoch
            }))
            .unwrap()
        };
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();
        b("observe", 1_000).load_into(&engine, None, &live, "agent:a");
        assert_eq!(live.mode(), PostureMode::Observe);
        b("enforce", 2_000).load_into(&engine, None, &live, "agent:a");
        assert_eq!(live.mode(), PostureMode::Enforce);
        b("observe", 1_000).load_into(&engine, None, &live, "agent:a");
        assert_eq!(live.mode(), PostureMode::Enforce, "stale observe rejected");
        b("observe", 3_000).load_into(&engine, None, &live, "agent:a");
        assert_eq!(live.mode(), PostureMode::Observe);
    }

    /// Task M fix round 1: the ordering high-water mark is keyed on the
    /// proxy's CONFIGURED binding, never on the response body's `agent_id` —
    /// a body naming another (or no) agent must not reset it.
    #[test]
    fn body_agent_id_does_not_reset_high_water_mark() {
        let b = |agent: Option<&str>, posture: &str, epoch: i64| -> ShieldBundleResponse {
            let mut v = serde_json::json!({
                "policy": "permit(principal, action, resource);",
                "governance_posture": posture, "posture_epoch_ms": epoch
            });
            if let Some(a) = agent {
                v["agent_id"] = serde_json::json!(a);
            }
            serde_json::from_value(v).unwrap()
        };
        const BOUND: &str = "agent:bound-1";
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();
        b(Some("a"), "observe", 5_000).load_into(&engine, None, &live, BOUND);
        assert_eq!(live.mode(), PostureMode::Observe);
        b(Some("a"), "enforce", 6_000).load_into(&engine, None, &live, BOUND);
        assert_eq!(live.mode(), PostureMode::Enforce);
        // Older observe naming a DIFFERENT agent: still rejected.
        b(Some("other"), "observe", 1_000).load_into(&engine, None, &live, BOUND);
        assert_eq!(live.mode(), PostureMode::Enforce, "different body agent_id");
        // Older observe with NO agent_id: still rejected.
        b(None, "observe", 1_000).load_into(&engine, None, &live, BOUND);
        assert_eq!(live.mode(), PostureMode::Enforce, "missing body agent_id");
        assert_eq!(
            b(Some("x"), "observe", 2_000).apply_posture(&live, BOUND),
            PostureMode::Enforce
        );
        // A newer epoch is accepted regardless of the body's agent_id.
        b(Some("other"), "observe", 7_000).load_into(&engine, None, &live, BOUND);
        assert_eq!(live.mode(), PostureMode::Observe);
    }

    #[test]
    fn absent_hitl_grants_degrade_to_empty() {
        let json = serde_json::json!({ "agent_id": "agent-1", "policy": "permit(principal, action, resource);" });
        let resp: ShieldBundleResponse = serde_json::from_value(json).unwrap();
        let (_text, bundle) = resp.into_bundle().unwrap();
        assert!(bundle.hitl_grants.is_empty());
    }
}
