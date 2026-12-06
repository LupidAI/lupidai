//! R23 WP-Z: cross-plane acceptance of the policy foundation.
//!
//! One policy, one tool call, every plane: the endpoint (shield-proxy Gate 2
//! through the local PDP), the cloud gateway (response-side tool check), the
//! cloud MCP gateway (`tools/call`), the R22 LLM proxy (local PDP) and the
//! SDK plane (PDP `/v1/authorize` and central `/sdk/evaluate`). Every plane
//! describes the call with the same describer (`agentum_llm_filter::describe`)
//! and the same context builder (`agentum_policy_model::context`), so a rule
//! written once decides the same way everywhere.
//!
//! | Test | Spec |
//! |---|---|
//! | [`r23_same_rule_same_verdict`] | WP-Z: `Write` to `/etc/x`, `bash` running `kubectl delete`, MCP `github.delete_repo` |
//! | [`r23_context_conforms_to_schema`] | WP-Z / §7 "Conformance": every builder × plane × family against the generated schema |
//! | [`r23_no_forbid_errors_sweep`] | WP-Z: R21's sweep on v3 contexts (shipped files, console templates, `agentum-policy-dsl` output), with `examples-r23.cedar` |
//! | [`r23_examples_validate_against_schema`] / [`r23_examples_decide_as_documented`] | WP-Z: `examples-r23.cedar` is a tested fixture |
//! | [`r23_old_bundle_new_engine`] / [`r23_new_bundle_old_shape`] | WP-Z / Rollout: bundle serde compatibility both ways |
//!
//! How each plane is driven. Only the gateway and the SDK-PDP plane call the
//! plane's own entry point; the others call the shared describer and engine
//! the plane calls, and RE-IMPLEMENT the plane's glue around them, because
//! that glue is private to its crate. A wiring regression in that glue
//! (arguments no longer passed, another resource) is therefore not caught
//! here; the planes' own tests cover it.
//!
//! - **endpoint** (re-implemented): `agentum_mitm_core::endpoint_describe::
//!   endpoint_tool_call` with the loaded bundle's describe inputs, every
//!   request evaluated by the [`LocalEngine`] with full semantics and the
//!   upstream host as the resource, as shield-proxy
//!   `authorize_endpoint_tool_call_with` does. Its hard floor
//!   (`is_hard_floor_shell`) is not reproduced;
//! - **gateway**: the gateway's own [`GatewayToolAuthz`] (base request full,
//!   program requests forbid-only) on a central [`PolicyEngine`];
//! - **mcp_gateway** (re-implemented): what `agentum-mcp`'s crate-private
//!   `mcp_cedar_requests` does: `describe::tool_call(…, McpGateway, …)` with
//!   the routed server as the only directory entry and the plane's MCP hint,
//!   the gateway's own action and resource (`mcp.tool.call` on
//!   `mcp/<server id>/<tool>`), programs forbid-only. The enforcer's
//!   dual-accept fallback to the bare resource is not reproduced;
//! - **r22** (re-implemented): `describe::tool_call(…, LlmProxy, …)` with the
//!   bundle's describe inputs (the PDP proxy's crate-private
//!   `describe_r22_call`), base full, programs forbid-only
//!   (`AuthzResult::denies_in_forbid_only_mode`);
//! - **sdk_pdp**: [`LocalEngine::untrusted_requests`] (`/v1/authorize`);
//! - **sdk_central** (re-implemented): `describe::tool_call(…, Sdk, …)` on a
//!   central engine (`/sdk/evaluate`), programs forbid-only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use agentum_authz::{
    AgentCedarContext, AuthzRequest, MemoryPolicyStore, Outcome, PolicyEngine, PolicyPutRequest,
    PolicyStore,
};
use agentum_authz_core::{
    action_hierarchy_entities_for, normalize_action_scopes, validate, OverlayDim, OverlayType,
    PolicySchema, SchemaOverlay,
};
use agentum_core::models::agent::GovernancePosture;
use agentum_gateway::tool_authz::GatewayToolAuthz;
use agentum_llm_filter::{describe, ShellRequestKind};
use agentum_mitm_core::endpoint_describe::endpoint_tool_call;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::state::{
    BundleHitlGrant, DlpBundleConfig, DlpCustomRegex, EnforcementBundle, McpScopeAccessEntry,
    SpendBudgetConfig,
};
use agentum_policy_bundle::McpServerManifest;
use agentum_policy_dsl::{compile, DeclarativePolicySpec};
use agentum_policy_model::context::{self as cedar_context, CallMeta, HttpMeta, Plane};
use agentum_policy_model::descriptor::{CedarArgType, DescriptorSet, ToolDescriptor};
use agentum_policy_model::mcp::{McpDirectory, McpHint};
use agentum_policy_model::program::spec_for;
use cedar_policy::{
    AuthorizationError, Authorizer, Context, Decision, Effect, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, Schema,
};
use serde_json::{json, Map, Value};

const TENANT: &str = "00000000-0000-4000-8000-0000000000aa";
const AGENT: &str = "11111111-2222-4333-8444-555555555555";

/// The registered MCP server every plane knows.
const GITHUB: (&str, &str, &str) = ("github", "srv-github", "https://github.example/mcp");
/// A second registered server, for MCP-gateway calls of non-MCP tools.
const TOOLS: (&str, &str, &str) = ("tools", "srv-tools", "https://tools.example/mcp");

/// The resource of the endpoint plane's requests: the upstream host
/// (shield-proxy passes the SNI).
const ENDPOINT_UPSTREAM: &str = "api.anthropic.com";

const EXAMPLES_R23: &str =
    include_str!("../../../deploy/onprem-single-tenant/policies/examples-r23.cedar");

// ─── Planes ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PlaneUnderTest {
    Endpoint,
    Gateway,
    McpGateway,
    R22,
    SdkPdp,
    SdkCentral,
}

const PLANES: &[PlaneUnderTest] = &[
    PlaneUnderTest::Endpoint,
    PlaneUnderTest::Gateway,
    PlaneUnderTest::McpGateway,
    PlaneUnderTest::R22,
    PlaneUnderTest::SdkPdp,
    PlaneUnderTest::SdkCentral,
];

/// One tool call: the name the LLM (or SDK) uses, the MCP server and tool
/// name the MCP gateway sees, and the arguments.
#[derive(Debug, Clone, Copy)]
struct Call {
    label: &'static str,
    llm_name: &'static str,
    mcp: (&'static str, &'static str, &'static str),
    mcp_tool: &'static str,
    arguments: &'static str,
}

/// The bundle every PDP-side plane loads: the two registered servers, the
/// grant fence off (it is not what this test is about).
fn bundle(policy: &str) -> EnforcementBundle {
    let mut bundle = EnforcementBundle {
        agent_id: AGENT.to_string(),
        policy: policy.to_string(),
        policy_hash: "test".to_string(),
        agent_status: "active".to_string(),
        mcp_fence_enabled: false,
        ..EnforcementBundle::default()
    };
    for (name, sid, url) in [GITHUB, TOOLS] {
        bundle.mcp_servers.insert(
            name.to_string(),
            McpServerManifest {
                name: name.to_string(),
                url: url.to_string(),
                server_id: Some(sid.to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
    }
    bundle
}

fn directory() -> McpDirectory {
    let mut dir = McpDirectory::new();
    for (name, sid, url) in [GITHUB, TOOLS] {
        dir.add_server(name, sid, url);
    }
    dir
}

async fn central_engine(policy: &str) -> Arc<PolicyEngine> {
    let store = Arc::new(MemoryPolicyStore::new());
    store
        .put_policy(PolicyPutRequest {
            tenant_id: TENANT.to_string(),
            agent_id: AGENT.to_string(),
            cedar_source: policy.to_string(),
            author_mode: "operator".to_string(),
            source_version: None,
            last_editor: None,
        })
        .await
        .expect("put_policy");
    let engine = Arc::new(PolicyEngine::new(store).await.expect("engine"));
    engine.reload_tenant(TENANT).await.expect("reload_tenant");
    engine
}

struct Harness {
    pdp: LocalEngine,
    central: Arc<PolicyEngine>,
    gateway: Arc<GatewayToolAuthz>,
}

impl Harness {
    async fn new(policy: &str) -> Self {
        let pdp = LocalEngine::new();
        pdp.load(policy, bundle(policy))
            .expect("the PDP loads the policy");
        let central = central_engine(policy).await;
        let gateway = Arc::new(
            GatewayToolAuthz::new(
                Arc::clone(&central),
                AgentCedarContext::empty(),
                TENANT,
                AGENT,
                "sess-1",
                "medium",
            )
            .with_program_facts(true)
            .with_mcp_directory(Some(Arc::new(directory()))),
        );
        Self {
            pdp,
            central,
            gateway,
        }
    }

    /// A fresh central decision (no cache), as the cloud planes evaluate
    /// tool calls.
    fn central_decides(
        &self,
        action: &str,
        resource: &str,
        built: &cedar_context::BuiltContext,
    ) -> agentum_authz::AuthzDecision {
        self.central.evaluate_with_context(
            &AuthzRequest {
                tenant_id: TENANT,
                agent_id: AGENT,
                action,
                resource,
                context: built.value.clone(),
                context_hash: built.digest,
                dimensions: BTreeMap::new(),
            },
            Some(&AgentCedarContext::empty()),
        )
    }

    /// `true` = the call goes ahead on `plane`.
    fn allowed(&self, plane: PlaneUnderTest, call: &Call) -> bool {
        match plane {
            PlaneUnderTest::Endpoint => {
                let inputs = self.pdp.describe_inputs();
                let described = endpoint_tool_call(
                    &inputs.descriptors,
                    &inputs.mcp,
                    call.llm_name,
                    call.arguments,
                    &CallMeta::default(),
                    None,
                );
                !described.requests.is_empty()
                    && described.requests.iter().all(|r| {
                        self.pdp
                            .authorize_with_context(
                                AGENT,
                                &r.action,
                                ENDPOINT_UPSTREAM,
                                &r.context.value,
                            )
                            .decision
                            == "allow"
                    })
            }
            PlaneUnderTest::Gateway => self.gateway.check(call.llm_name, call.arguments).allowed,
            PlaneUnderTest::McpGateway => {
                let (name, sid, url) = call.mcp;
                let host = url
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or("");
                let hint = McpHint {
                    transport: "http",
                    host,
                    path: "/mcp",
                    server_name: name,
                    server_url: url,
                    server_id: sid,
                    method: "tools/call",
                    tool: call.mcp_tool,
                };
                let meta = CallMeta {
                    session_id: "sess-1",
                    trust_level: "medium",
                    session_active: true,
                    mcp: Some(hint),
                    ..CallMeta::default()
                };
                let mut routed = McpDirectory::new();
                routed.add_server(name, sid, url);
                let described = describe::tool_call(
                    DescriptorSet::builtin(),
                    &routed,
                    Plane::McpGateway,
                    call.mcp_tool,
                    call.arguments,
                    &meta,
                );
                let mut requests = described.requests.iter();
                let Some(base) = requests.next() else {
                    return false;
                };
                let resource = format!("mcp/{sid}/{}", call.mcp_tool);
                if self
                    .central_decides("mcp.tool.call", &resource, &base.context)
                    .outcome
                    != Outcome::Allow
                {
                    return false;
                }
                requests.all(|r| {
                    let d = self.central_decides(&r.action, &resource, &r.context);
                    !(d.outcome == Outcome::Deny && !d.is_default_deny())
                })
            }
            PlaneUnderTest::R22 => {
                let inputs = self.pdp.describe_inputs();
                let described = describe::tool_call(
                    &inputs.descriptors,
                    &inputs.mcp,
                    Plane::LlmProxy,
                    call.llm_name,
                    call.arguments,
                    &CallMeta::default(),
                );
                self.pdp_base_and_forbid_only(
                    described
                        .requests
                        .iter()
                        .map(|r| {
                            (
                                r.kind == ShellRequestKind::Base,
                                r.action.clone(),
                                r.context.value.clone(),
                            )
                        })
                        .collect(),
                )
            }
            PlaneUnderTest::SdkPdp => {
                let arguments: Value =
                    serde_json::from_str(call.arguments).expect("test arguments are JSON");
                let action = format!("tool:{}", call.llm_name);
                let requests = self.pdp.untrusted_requests(
                    Plane::Sdk,
                    &action,
                    "*",
                    json!({ "arguments": arguments, "session_id": "sess-1" }),
                );
                let mut all = vec![(true, action, requests.base)];
                all.extend(requests.programs.into_iter().map(|(a, c)| (false, a, c)));
                self.pdp_base_and_forbid_only(all)
            }
            PlaneUnderTest::SdkCentral => {
                let meta = CallMeta {
                    session_id: "sess-1",
                    ..CallMeta::default()
                };
                let described = describe::tool_call(
                    DescriptorSet::builtin(),
                    &directory(),
                    Plane::Sdk,
                    call.llm_name,
                    call.arguments,
                    &meta,
                );
                let mut requests = described.requests.iter();
                let Some(base) = requests.next() else {
                    return false;
                };
                if self
                    .central_decides(&base.action, "*", &base.context)
                    .outcome
                    != Outcome::Allow
                {
                    return false;
                }
                requests.all(|r| {
                    let d = self.central_decides(&r.action, "*", &r.context);
                    !(d.outcome == Outcome::Deny && !d.is_default_deny())
                })
            }
        }
    }

    /// The PDP planes that check program requests forbid-only (R22, SDK):
    /// `(is_base, action, context)`.
    fn pdp_base_and_forbid_only(&self, requests: Vec<(bool, String, Value)>) -> bool {
        if requests.is_empty() {
            return false;
        }
        requests.iter().all(|(is_base, action, context)| {
            let res = self.pdp.authorize_with_context(AGENT, action, "*", context);
            if *is_base {
                res.decision == "allow"
            } else {
                !res.denies_in_forbid_only_mode()
            }
        })
    }
}

// ─── r23_same_rule_same_verdict ──────────────────────────────────────────────

/// Each rule is written once, without naming a plane. The `Write` rule is
/// scoped by facts (`context.tool`, the descriptor's file facts), not by the
/// request action, because the MCP gateway's request action is its own
/// (`mcp.tool.call`); the kubectl rule is on the `program` umbrella, which
/// every shell tool's program requests are under; the MCP rule is on the
/// canonical `tool:mcp:github:*` node, which every MCP wire form is under.
const SAME_RULE_POLICY: &str = r#"
permit (principal, action, resource);

forbid (principal, action, resource)
when { context.tool == "Write" && context.files.write.contains("/etc/x") };

forbid (principal, action in Agentum::Action::"program", resource)
when { context.bin == "kubectl" && context.verb == "delete" };

forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
when { context.mcp.tool == "delete_repo" };
"#;

const DENIED: &[Call] = &[
    Call {
        label: "Write /etc/x",
        llm_name: "Write",
        mcp: TOOLS,
        mcp_tool: "Write",
        arguments: r#"{"file_path":"/etc/x","content":"x"}"#,
    },
    Call {
        label: "bash kubectl delete",
        llm_name: "bash",
        mcp: TOOLS,
        mcp_tool: "bash",
        arguments: r#"{"command":"kubectl get ns && kubectl delete ns web"}"#,
    },
    Call {
        label: "mcp github.delete_repo",
        llm_name: "mcp__github__delete_repo",
        mcp: GITHUB,
        mcp_tool: "delete_repo",
        arguments: r#"{"repo":"o/r"}"#,
    },
];

const ALLOWED: &[Call] = &[
    Call {
        label: "Write /tmp/x",
        llm_name: "Write",
        mcp: TOOLS,
        mcp_tool: "Write",
        arguments: r#"{"file_path":"/tmp/x","content":"x"}"#,
    },
    Call {
        label: "bash kubectl get",
        llm_name: "bash",
        mcp: TOOLS,
        mcp_tool: "bash",
        arguments: r#"{"command":"kubectl get ns"}"#,
    },
    Call {
        label: "mcp github.get_issue",
        llm_name: "mcp__github__get_issue",
        mcp: GITHUB,
        mcp_tool: "get_issue",
        arguments: r#"{"repo":"o/r","number":1}"#,
    },
];

#[tokio::test]
async fn r23_same_rule_same_verdict() {
    let harness = Harness::new(SAME_RULE_POLICY).await;
    let mut wrong = Vec::new();
    for (calls, expect_allowed) in [(DENIED, false), (ALLOWED, true)] {
        for call in calls {
            for plane in PLANES {
                if harness.allowed(*plane, call) != expect_allowed {
                    wrong.push(format!(
                        "{:?}: {} → {}",
                        plane,
                        call.label,
                        if expect_allowed { "denied" } else { "allowed" }
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "the same rule must give the same verdict on every plane:\n  {}",
        wrong.join("\n  ")
    );
}

/// Before R23 the cloud planes evaluated tool calls with `context: {}`, so a
/// rule on the arguments could not match there. Guard against the test
/// passing vacuously: without the forbids, every call is allowed on every
/// plane.
#[tokio::test]
async fn r23_same_rule_same_verdict_is_not_vacuous() {
    let harness = Harness::new("permit (principal, action, resource);").await;
    for call in DENIED.iter().chain(ALLOWED) {
        for plane in PLANES {
            assert!(
                harness.allowed(*plane, call),
                "{plane:?}: {} must be allowed by a bare permit",
                call.label
            );
        }
    }
}

// ─── Built contexts of every plane ───────────────────────────────────────────

/// `(plane, action, context)` of every request a plane builds, over a
/// corpus that reaches every active family.
fn built_contexts() -> Vec<(String, String, Value)> {
    let pdp = LocalEngine::new();
    pdp.load(
        "permit (principal, action, resource);",
        bundle("permit (principal, action, resource);"),
    )
    .expect("load");
    let inputs = pdp.describe_inputs();
    let dims: BTreeMap<String, String> = [("account".to_string(), "acme".to_string())].into();
    let user =
        json!({ "id": "u-1", "email": "a@corp.example", "trust": "verified", "attributes": {} });
    let mut out = Vec::new();

    let tool_calls: &[(&str, &str)] = &[
        ("Write", r#"{"file_path":"/etc/x","content":"x"}"#),
        ("Read", r#"{"file_path":"~/.aws/credentials"}"#),
        // The paths the console's lock-down templates guard.
        ("Read", r#"{"file_path":"/home/u/.ssh/id_ed25519"}"#),
        ("Read", r#"{"file_path":"/home/u/.kube/config"}"#),
        (
            "Edit",
            r#"{"file_path":"/srv/app/.env","old_string":"a","new_string":"b"}"#,
        ),
        ("bash", r#"{"command":"cat /home/u/.aws/credentials"}"#),
        (
            "Edit",
            r#"{"file_path":"/tmp/a","old_string":"a","new_string":"b"}"#,
        ),
        (
            "WebFetch",
            r#"{"url":"https://evil.example/x?k=v","prompt":"p"}"#,
        ),
        (
            "str_replace_based_edit_tool",
            r#"{"command":"view","path":"/etc/hosts"}"#,
        ),
        (
            "bash",
            r#"{"command":"kubectl --context r0 get pods -n web --since=1h"}"#,
        ),
        (
            "bash",
            r#"{"command":"journalctl -u nginx -n 50 | grep error"}"#,
        ),
        (
            "bash",
            r#"{"command":"aws --profile r0 --region us-east-1 ssm send-command --document-name AWS-RunShellScript --instance-ids i-0aaa --parameters 'commands=[\"systemctl status nginx\"]'"}"#,
        ),
        (
            "bash",
            r#"{"command":"mysql -h db1 -p hunter2 -e 'select 1'"}"#,
        ),
        ("bash", r#"{"command":"eval \"$CMD\""}"#),
        (
            "bash",
            r#"{"command":"sudo rm -rf /var/tmp/x && kubectl --context r0 delete pod api-1"}"#,
        ),
        (
            "bash",
            r#"{"command":"ssh ops@db1.internal 'df -h' && psql -h db1 -c 'DROP TABLE users'"}"#,
        ),
        (
            "Bash",
            r#"{"command":"curl -s -H 'Authorization: Bearer sk-abcdefghijklmnop' https://api.example.com"}"#,
        ),
        (
            "mcp__github__create_issue",
            r#"{"repo":"o/r","title":"t","labels":["a","b"],"meta":{"n":1,"x":null}}"#,
        ),
        ("mcp__unknown__thing", r#"{"x":1.5}"#),
        ("some_custom_tool", r#"not json"#),
        (
            "some_custom_tool",
            r#"{"deep":{"a":{"b":{"c":{"d":{"e":1}}}}}}"#,
        ),
    ];
    let meta_for = |plane: Plane| CallMeta {
        session_id: "sess-1",
        user_id: if plane == Plane::Sdk { "u-1" } else { "" },
        trust_level: "medium",
        session_active: plane != Plane::Sdk,
        user: if plane == Plane::Gateway {
            Some(&user)
        } else {
            None
        },
        dims: &dims,
        ..CallMeta::default()
    };
    for (tool, args) in tool_calls {
        // endpoint (the endpoint's own describer, with its DLP detector)
        let described = endpoint_tool_call(
            &inputs.descriptors,
            &inputs.mcp,
            tool,
            args,
            &CallMeta::default(),
            None,
        );
        for r in described.requests {
            out.push(("endpoint".to_string(), r.action, r.context.value));
        }
        for plane in [Plane::Gateway, Plane::LlmProxy, Plane::Sdk] {
            let described = describe::tool_call(
                &inputs.descriptors,
                &inputs.mcp,
                plane,
                tool,
                args,
                &meta_for(plane),
            );
            for r in described.requests {
                out.push((plane.as_str().to_string(), r.action, r.context.value));
            }
        }
        // MCP gateway: the call routed to a registered server.
        let (name, sid, url) = if tool.starts_with("mcp__github") {
            GITHUB
        } else {
            TOOLS
        };
        let hint = McpHint {
            transport: "http",
            host: "tools.example",
            path: "/mcp",
            server_name: name,
            server_url: url,
            server_id: sid,
            method: "tools/call",
            tool,
        };
        let meta = CallMeta {
            mcp: Some(hint),
            ..meta_for(Plane::McpGateway)
        };
        let mut routed = McpDirectory::new();
        routed.add_server(name, sid, url);
        let described = describe::tool_call(
            DescriptorSet::builtin(),
            &routed,
            Plane::McpGateway,
            tool,
            args,
            &meta,
        );
        for (i, r) in described.requests.into_iter().enumerate() {
            let action = if i == 0 {
                "mcp.tool.call".to_string()
            } else {
                r.action
            };
            out.push(("mcp_gateway".to_string(), action, r.context.value));
        }
        // SDK through the PDP: the caller hands the context in.
        let action = format!("tool:{tool}");
        let arguments =
            serde_json::from_str::<Value>(args).unwrap_or(Value::String((*args).to_string()));
        let requests = pdp.untrusted_requests(
            Plane::Sdk,
            &action,
            "*",
            json!({ "arguments": arguments, "session_id": "s", "account": "acme", "custom_flag": true }),
        );
        out.push(("sdk_pdp".to_string(), action, requests.base));
        for (a, c) in requests.programs {
            out.push(("sdk_pdp".to_string(), a, c));
        }
    }

    // The other families, from each plane that sends them.
    let http = HttpMeta {
        method: "post",
        host: "api.example.com",
        path: "/v1/items",
        scheme: "https",
        port: 443,
        upstream_url: "https://api.example.com/v1/items",
    };
    let gw = CallMeta {
        http: Some(http),
        ..meta_for(Plane::Gateway)
    };
    out.push((
        "gateway".into(),
        "http.post".into(),
        cedar_context::http(Plane::Gateway, &gw).value,
    ));
    let mcp_list = McpHint {
        transport: "http",
        host: "tools.example",
        path: "/mcp",
        server_name: "tools",
        server_url: TOOLS.2,
        server_id: TOOLS.1,
        method: "tools/list",
        tool: "",
    };
    let mg = CallMeta {
        mcp: Some(mcp_list),
        ..meta_for(Plane::McpGateway)
    };
    out.push((
        "mcp_gateway".into(),
        "mcp.tools.list".into(),
        cedar_context::mcp_wire(Plane::McpGateway, &mg).value,
    ));
    for plane in [Plane::LlmProxy, Plane::Gateway, Plane::Endpoint] {
        out.push((
            plane.as_str().into(),
            "llm:chat.completion".into(),
            cedar_context::llm(plane, &meta_for(plane), "gpt-4o").value,
        ));
    }
    out.push((
        "endpoint".into(),
        "ws.connect".into(),
        cedar_context::ws(Plane::Endpoint, &CallMeta::default()).value,
    ));
    for (action, caller) in [
        (
            "invoke",
            json!({ "session_id": "s", "account": "acme", "anything": "x" }),
        ),
        ("http.get", json!({ "path": "/x", "user": user.clone() })),
        (
            "mcp.tool.call",
            json!({ "mcp_server_name": "github", "arguments": { "repo": "o/r" } }),
        ),
    ] {
        out.push((
            "sdk_pdp".into(),
            action.into(),
            pdp.untrusted_context(Plane::Sdk, action, caller),
        ));
    }
    out
}

// ─── r23_context_conforms_to_schema ──────────────────────────────────────────

fn uid(ty: &str, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(
        EntityTypeName::from_str(ty).expect("static type name"),
        EntityId::new(id),
    )
}

fn set_of(element: &str) -> Value {
    json!({ "type": "Set", "element": { "type": element } })
}

fn arg_type(ty: &CedarArgType) -> Value {
    match ty {
        CedarArgType::String => json!({ "type": "String" }),
        CedarArgType::Long => json!({ "type": "Long" }),
        CedarArgType::Bool => json!({ "type": "Boolean" }),
        CedarArgType::SetString => set_of("String"),
        CedarArgType::SetLong => set_of("Long"),
        CedarArgType::Record(fields) => record_of(fields),
    }
}

/// Every attribute optional, as the validator types `context.arguments`.
fn record_of(fields: &BTreeMap<String, CedarArgType>) -> Value {
    let attributes: Map<String, Value> = fields
        .iter()
        .map(|(k, t)| {
            let mut t = arg_type(t);
            t["required"] = json!(false);
            (k.clone(), t)
        })
        .collect();
    json!({ "type": "Record", "attributes": attributes })
}

/// The schema a request of `context` is checked against: the generated base
/// schema with the agent's dimension, and the three per-action records the
/// validator types per action (§6.2 step 3): `arguments` from the call's
/// tool descriptor, `flag_values` from the program's option table.
fn schema_for(base: &Value, descriptor: Option<&ToolDescriptor>, bin: &str) -> Schema {
    let mut root = base.clone();
    let ctx = &mut root["Agentum"]["commonTypes"]["Context"]["attributes"];
    assert!(ctx.is_object(), "the base schema declares the Context type");
    if let Some(d) = descriptor {
        ctx["arguments"] = record_of(&d.cedar_args());
    }
    if let Some(spec) = spec_for(bin) {
        let attributes: Map<String, Value> = spec
            .value_flags()
            .map(|f| {
                let mut t = set_of("String");
                t["required"] = json!(false);
                (f.canonical().to_string(), t)
            })
            .collect();
        ctx["flag_values"] = json!({ "type": "Record", "attributes": attributes });
    }
    Schema::from_json_value(root).expect("the effective schema builds")
}

/// `context` minus the projected arguments of a tool no descriptor types
/// (they are untyped by design, §3: the validator declares `{}`): the rest
/// must conform; the arguments must still be Cedar values (no null, no
/// float).
fn untyped_arguments_stripped(mut context: Value) -> Value {
    if let Some(args) = context.get("arguments") {
        assert_cedar_values(args, "/arguments");
    }
    context["arguments"] = json!({});
    context
}

fn assert_cedar_values(v: &Value, at: &str) {
    match v {
        Value::Null => panic!("null at {at}"),
        Value::Number(n) => assert!(n.is_i64(), "non-integer number at {at}: {n}"),
        Value::Array(items) => items.iter().for_each(|i| assert_cedar_values(i, at)),
        Value::Object(m) => m
            .iter()
            .for_each(|(k, i)| assert_cedar_values(i, &format!("{at}/{k}"))),
        _ => {}
    }
}

#[test]
fn r23_context_conforms_to_schema() {
    let overlay = SchemaOverlay {
        dimensions: vec![OverlayDim {
            attribute: "account".to_string(),
            ty: OverlayType::String,
            enum_values: None,
        }],
        descriptors: Vec::new(),
    };
    // An agent with the identity dimension `account` (the R22 / SDK / cloud
    // contexts here carry it) and one without (the endpoint contexts).
    let schema = PolicySchema::base().expect("base schema");
    let with_dim = schema.json_for(&overlay).expect("schema json");
    let without_dim = schema
        .json_for(&SchemaOverlay::default())
        .expect("schema json");
    let descriptors = DescriptorSet::builtin();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut failures = Vec::new();
    for (plane, action, mut context) in built_contexts() {
        // Keys the SDK caller adds that the agent's schema does not declare
        // (custom keys) are not part of the generated schema.
        if let Some(m) = context.as_object_mut() {
            m.remove("custom_flag");
            m.remove("anything");
        }
        let family = context["family"].as_str().unwrap_or("").to_string();
        seen.insert((plane.clone(), family.clone()));
        let tool = context["tool"].as_str().unwrap_or("").to_string();
        let descriptor = context["descriptor"]["known"]
            .as_bool()
            .filter(|known| *known)
            .and_then(|_| descriptors.resolve(&tool, None));
        let context = match descriptor {
            Some(_) => context,
            None => untyped_arguments_stripped(context),
        };
        let bin = context["bin"].as_str().unwrap_or("").to_string();
        let base = if context.get("account").is_some() {
            &with_dim
        } else {
            &without_dim
        };
        let schema = schema_for(base, descriptor, &bin);
        let representative = uid("Agentum::Action", &format!("~{family}"));
        let result = Context::from_json_value(context.clone(), Some((&schema, &representative)))
            .map_err(|e| e.to_string())
            .and_then(|c| {
                c.validate(&schema, &representative)
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = result {
            failures.push(format!("{plane} {action} (family {family}): {e}"));
        }
    }
    assert!(
        failures.is_empty(),
        "contexts that do not conform:\n  {}",
        failures.join("\n  ")
    );
    for (plane, family) in [
        ("endpoint", "tool"),
        ("endpoint", "program"),
        ("endpoint", "unanalyzable"),
        ("endpoint", "llm"),
        ("endpoint", "ws"),
        ("gateway", "tool"),
        ("gateway", "program"),
        ("gateway", "http"),
        ("mcp_gateway", "tool"),
        ("mcp_gateway", "mcp_wire"),
        ("llm_proxy", "tool"),
        ("llm_proxy", "llm"),
        ("sdk", "tool"),
        ("sdk_pdp", "tool"),
        ("sdk_pdp", "program"),
        ("sdk_pdp", "custom"),
        ("sdk_pdp", "http"),
    ] {
        assert!(
            seen.contains(&(plane.to_string(), family.to_string())),
            "the corpus reaches {plane} × {family}; seen {seen:?}"
        );
    }
}

// ─── r23_no_forbid_errors_sweep ──────────────────────────────────────────────

/// `(name, text)` of the policies shipped as files, the agent placeholder
/// bound. The sweep adds the console templates ([`console_templates`]) and
/// the rule builder's output ([`generated_policies`]). The R21 sweep
/// (`agentum-pdp/tests/r21_shipped_policy_sweep.rs`) keeps the complete file
/// list and covers the same sources on the pre-R23 context shapes.
fn shipped() -> Vec<(&'static str, String)> {
    let bind = |t: &str| {
        t.replace("<AGENT_ID>", AGENT)
            .replace("<your-agent-id>", AGENT)
    };
    vec![
        (
            "sre-agent.cedar",
            bind(include_str!(
                "../../../deploy/onprem-single-tenant/policies/sre-agent.cedar"
            )),
        ),
        (
            "sre-agent-observe.cedar",
            bind(include_str!(
                "../../../deploy/onprem-single-tenant/policies/sre-agent-observe.cedar"
            )),
        ),
        ("examples-r23.cedar", bind(EXAMPLES_R23)),
        (
            "endpoint_default.cedar",
            bind(include_str!(
                "../../agentum-policy-bundle/src/templates/endpoint_default.cedar"
            )),
        ),
        (
            "endpoint_default_v1.cedar",
            bind(include_str!(
                "../../agentum-policy-bundle/src/templates/endpoint_default_v1.cedar"
            )),
        ),
        (
            "policies/example.cedar",
            bind(include_str!("../../../policies/example.cedar")),
        ),
        (
            "policies/endpoint-tool-deny-bash.cedar",
            bind(include_str!(
                "../../../policies/endpoint-tool-deny-bash.cedar"
            )),
        ),
        (
            "rendered endpoint default",
            agentum_policy_bundle::templates::render_endpoint_default_policy(AGENT)
                .expect("renders"),
        ),
        (
            "default permit",
            "permit(principal, action, resource);\n".to_string(),
        ),
    ]
}

/// Source of the console's raw-Cedar endpoint templates (R21 put them on
/// `context.files.joined`).
const POLICY_CANVAS: &str = include_str!("../../../frontend/components/policy-canvas.tsx");

/// Every `const <NAME>_TEMPLATE = \`…\`` of the console, as the Cedar text
/// the console applies (the JavaScript template literal with its escapes
/// undone), as R21's sweep reads them.
fn console_templates() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = POLICY_CANVAS;
    while let Some(start) = rest.find("_TEMPLATE = `") {
        let name_start = rest[..start]
            .rfind("const ")
            .map(|i| i + "const ".len())
            .unwrap_or(start);
        let name = rest[name_start..start].to_string();
        let body = &rest[start + "_TEMPLATE = `".len()..];
        let mut text = String::new();
        let mut chars = body.char_indices();
        let mut end = body.len();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    if let Some((_, n)) = chars.next() {
                        text.push(n);
                    }
                }
                '`' => {
                    end = i + 1;
                    break;
                }
                _ => text.push(c),
            }
        }
        out.push((
            format!("policy-canvas.tsx {name}_TEMPLATE"),
            text.replace("{{AGENT_ID}}", AGENT)
                .replace("<AGENT_ID>", AGENT)
                .replace("<your-agent-id>", AGENT),
        ));
        rest = &body[end.min(body.len())..];
    }
    assert!(
        out.len() >= 5,
        "expected the console's endpoint templates, found {}",
        out.len()
    );
    out
}

/// The rule shapes `agentum-policy-dsl` emits, each compiled on its own:
/// the pre-R23 kinds (`mcp_tool`, `http`, `all_actions`) with every
/// `when_user` / `when_context` condition, and the R23 `tool` / `program`
/// kinds (WP-H) with fact conditions on the v3 facts (arguments, flag
/// values, remote facts, options, files, the MCP facts). Only operators
/// that cannot error on an untyped argument are used on `arguments.*`; a
/// type-mismatching test erroring is the compiler's documented behaviour.
fn generated_policies() -> Vec<(String, String)> {
    let users = [
        json!(null),
        json!({ "kind": "email_like", "pattern": "*@corp.example" }),
        json!({ "kind": "attribute_equals", "key": "role", "value": "admin" }),
        json!({ "kind": "trust_equals", "trust": "verified" }),
    ];
    let contexts = [
        json!(null),
        json!({ "kind": "field_equals", "field": "claim_type", "value": "life" }),
        json!({ "kind": "field_not_equals", "field": "region", "value": "sanctioned" }),
        json!({ "kind": "field_greater_than", "field": "amount", "value": 10_000 }),
        json!({ "kind": "field_less_than", "field": "delta", "value": -500 }),
    ];
    let mut conds: Vec<(Value, Value)> = users.iter().map(|u| (u.clone(), json!(null))).collect();
    conds.extend(contexts.iter().skip(1).map(|c| (json!(null), c.clone())));

    let mut rules: Vec<Value> = Vec::new();
    for permit in [false, true] {
        for (when_user, when_context) in &conds {
            let mut targets = vec![
                json!({ "kind": "mcp_tool", "server": "jira", "tool": "*" }),
                json!({ "kind": "mcp_tool", "server": "jira", "tool": "create_issue" }),
                json!({ "kind": "mcp_tool", "tool": "create_issue" }),
                json!({ "kind": "mcp_tool", "tool": "*" }),
                json!({ "kind": "http", "method": "*", "host": "*", "path_like": "/v1/*" }),
                json!({ "kind": "http", "method": "GET", "host": "api.example.com", "path_like": "/v1/items" }),
                json!({ "kind": "http", "method": "POST", "host": "api.example.com" }),
                json!({ "kind": "all_actions" }),
            ];
            for t in &mut targets {
                t["permit"] = json!(permit);
                if !when_user.is_null() {
                    t["when_user"] = when_user.clone();
                }
                if !when_context.is_null() {
                    t["when_context"] = when_context.clone();
                }
            }
            rules.extend(targets);
        }
    }

    let tool_facts = [
        json!({ "fact": "arguments.file_path", "op": "eq", "value": "/etc/x" }),
        json!({ "fact": "arguments.file_path", "op": "not_in", "value": ["/tmp/a"] }),
        json!({ "fact": "arguments.repo", "op": "present" }),
        json!({ "fact": "arguments.target.env", "op": "in", "value": ["prod", "dr"] }),
        json!({ "fact": "arguments.dry-run", "op": "is_false" }),
        json!({ "fact": "arguments_text", "op": "like", "value": "*.aws/credentials*" }),
        json!({ "fact": "arguments_meta.dropped", "op": "not_empty" }),
        json!({ "fact": "files.write", "op": "contains", "value": "/etc/x" }),
        json!({ "fact": "mcp.registered", "op": "is_false" }),
        json!({ "fact": "user.attributes.role", "op": "eq", "value": "admin" }),
    ];
    let program_facts = [
        json!({ "fact": "kube.context", "op": "in", "value": ["", "r0"] }),
        json!({ "fact": "flag_values.--unit", "op": "contains", "value": "nginx" }),
        json!({ "fact": "flag_values.--since", "op": "subset_of", "value": ["5m", "1h"] }),
        json!({ "fact": "remote.profile", "op": "eq", "value": "r0" }),
        json!({ "fact": "remote.targets", "op": "subset_of", "value": ["i-0aaa"] }),
        json!({ "fact": "opts.git.dir", "op": "eq", "value": "/srv" }),
        json!({ "fact": "files.joined", "op": "like", "value": "*/.ssh/*" }),
        json!({ "fact": "user.attributes.role", "op": "ne", "value": "admin" }),
    ];
    for permit in [false, true] {
        for tool in ["*", "Write", "bash", "Read"] {
            for fact in &tool_facts {
                for slot in ["when", "unless"] {
                    rules.push(
                        json!({ "kind": "tool", "permit": permit, "tool": tool, slot: [fact] }),
                    );
                }
            }
        }
        rules.push(json!({ "kind": "tool", "permit": permit, "tool": "Write",
            "when": [ { "fact": "arguments.file_path", "op": "like", "value": "/etc/*" } ] }));
        rules.push(
            json!({ "kind": "mcp_tool", "permit": permit, "server": "github", "tool": "*",
            "when": [ { "fact": "arguments.repo", "op": "eq", "value": "o/r" } ] }),
        );
        for shell in [json!(null), json!("bash")] {
            for (bin, verbs) in [
                ("kubectl", json!([])),
                ("kubectl", json!(["delete"])),
                ("journalctl", json!([])),
                ("aws", json!(["ssm"])),
            ] {
                for fact in &program_facts {
                    for slot in ["when", "unless"] {
                        let mut r = json!({ "kind": "program", "permit": permit, "bin": bin,
                            "verbs": verbs, slot: [fact] });
                        if !shell.is_null() {
                            r["shell"] = shell.clone();
                        }
                        rules.push(r);
                    }
                }
            }
        }
    }

    rules
        .into_iter()
        .map(|rule| {
            let label = format!("agentum-policy-dsl {rule}");
            let spec: DeclarativePolicySpec =
                serde_json::from_value(json!({ "agent_id": AGENT, "rules": [rule] }))
                    .unwrap_or_else(|e| panic!("{label}: the spec reads: {e}"));
            let text = compile(&spec).unwrap_or_else(|e| panic!("{label}: compiles: {e}"));
            (label, text)
        })
        .collect()
}

#[test]
fn r23_no_forbid_errors_sweep() {
    let authorizer = Authorizer::new();
    let principal = uid("Agentum::Agent", AGENT);
    let resource = uid("Agentum::Resource", "*");
    let contexts = built_contexts();
    assert!(contexts.len() > 80, "corpus: {} requests", contexts.len());
    let mut errors = Vec::new();
    let mut evaluations = 0usize;
    let mut fired: BTreeMap<String, usize> = BTreeMap::new();
    let mut policies: Vec<(String, String)> = shipped()
        .into_iter()
        .map(|(name, text)| (name.to_string(), text))
        .collect();
    let templates = console_templates();
    let generated = generated_policies();
    assert!(
        generated.len() > 300,
        "generated rules: {}",
        generated.len()
    );
    policies.extend(templates);
    policies.extend(generated);
    // Each request and its action entities are built once, then asked of
    // every policy.
    let requests: Vec<_> = contexts
        .iter()
        .map(|(plane, action, context)| {
            let action_uid = uid("Agentum::Action", action);
            let entities = action_hierarchy_entities_for(&action_uid, context)
                .unwrap_or_else(|e| panic!("entities for {action}: {e}"));
            let cedar_ctx = Context::from_json_value(context.clone(), None).unwrap_or_else(|e| {
                panic!("{plane} {action}: a built context is a Cedar context: {e}")
            });
            let request = Request::new(
                principal.clone(),
                action_uid,
                resource.clone(),
                cedar_ctx,
                None,
            )
            .expect("request");
            (plane, action, request, entities)
        })
        .collect();
    for (name, text) in &policies {
        let name = name.as_str();
        let set = PolicySet::from_str(text).unwrap_or_else(|e| panic!("{name} parses: {e}"));
        // As both engines load it (§1.3).
        let set =
            normalize_action_scopes(&set).unwrap_or_else(|e| panic!("{name} normalizes: {e}"));
        for (plane, action, request, entities) in &requests {
            let response = authorizer.is_authorized(request, &set, entities);
            evaluations += 1;

            if response.decision() == Decision::Deny
                && response.diagnostics().reason().next().is_some()
            {
                *fired.entry(name.to_string()).or_default() += 1;
            }
            for err in response.diagnostics().errors() {
                let AuthorizationError::PolicyEvaluationError(e) = err;
                let effect = set.policy(e.policy_id()).map(cedar_policy::Policy::effect);
                if effect != Some(Effect::Permit) {
                    errors.push(format!(
                        "{name} :: {} on {plane} {action}: {}",
                        e.policy_id(),
                        e.inner()
                    ));
                }
            }
        }
    }
    errors.sort();
    errors.dedup();
    assert!(
        errors.is_empty(),
        "shipped forbids error on v3 contexts:\n  {}",
        errors.join("\n  ")
    );
    assert!(evaluations > 500, "evaluations: {evaluations}");
    // The sweep reaches the forbids it is about.
    for name in ["sre-agent.cedar", "examples-r23.cedar"] {
        assert!(
            fired.get(name).copied().unwrap_or(0) > 0,
            "{name}: no forbid fired; {fired:?}"
        );
    }
    let generated_fired: usize = fired
        .iter()
        .filter(|(name, _)| name.starts_with("agentum-policy-dsl "))
        .map(|(_, n)| n)
        .sum();
    assert!(generated_fired > 0, "agentum-policy-dsl: no forbid fired");
    // Every console template's forbid is reached (the agent placeholder is
    // bound, so the templates are not swept vacuously).
    for (name, _) in console_templates() {
        assert!(
            fired.get(&name).copied().unwrap_or(0) > 0,
            "{name}: no forbid fired; {fired:?}"
        );
    }
}

// ─── examples-r23.cedar ──────────────────────────────────────────────────────

#[test]
fn r23_examples_validate_against_schema() {
    let text = EXAMPLES_R23.replace("<AGENT_ID>", AGENT);
    let diagnostics = validate(&text, &SchemaOverlay::default()).expect("the validator runs");
    let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(
        errors.is_empty(),
        "examples-r23.cedar must validate: {errors:#?}"
    );
    // The only warning is the documented one: no descriptor types the
    // arguments of tool:mcp:github:create_issue until one is imported.
    for d in diagnostics.iter().filter(|d| !d.is_error()) {
        assert_eq!(d.code, "untyped_argument", "{d:?}");
    }
    // Every example section is there.
    for needle in [
        "Agentum::Action::\"program\"",
        "tool:bash:kubectl:*",
        "tool:mcp:*",
        "tool:mcp:github:create_issue",
        "context.arguments_text",
        "context.arguments_meta.unparsed",
        "context.flag_values[\"--unit\"]",
        "context.remote.profile",
    ] {
        assert!(text.contains(needle), "examples-r23.cedar has {needle}");
    }
}

/// The examples decide what their comments say, on the endpoint plane. The
/// examples permit program and MCP requests only; the base requests of the
/// calls (`tool:bash`, `tool:Write`, …) and the outer `aws` program request
/// of an SSM call get a permit here, as any agent's policy has one, so the
/// examples' forbids are what decides.
#[tokio::test]
async fn r23_examples_decide_as_documented() {
    let text = format!(
        "{}\npermit (principal == Agentum::Agent::\"{AGENT}\", action in [\
         Agentum::Action::\"tool:bash\", Agentum::Action::\"tool:Write\", \
         Agentum::Action::\"tool:Read\", Agentum::Action::\"tool:TodoWrite\", \
         Agentum::Action::\"tool:MultiEdit\", Agentum::Action::\"tool:Task\", \
         Agentum::Action::\"tool:bash:aws:*\"], resource);\n",
        EXAMPLES_R23.replace("<AGENT_ID>", AGENT)
    );
    let harness = Harness::new(&text).await;
    let endpoint = |tool: &str, args: &str| {
        harness.allowed(
            PlaneUnderTest::Endpoint,
            &Call {
                label: "examples",
                llm_name: String::from(tool).leak(),
                mcp: TOOLS,
                mcp_tool: String::from(tool).leak(),
                arguments: String::from(args).leak(),
            },
        )
    };
    // §5.1: journalctl --unit allow-list, every bound form.
    for cmd in [
        r#"{"command":"journalctl --unit=nginx -n 50"}"#,
        r#"{"command":"journalctl -u nginx -n 50"}"#,
        r#"{"command":"journalctl -unginx"}"#,
    ] {
        assert!(endpoint("bash", cmd), "{cmd}");
    }
    assert!(!endpoint("bash", r#"{"command":"journalctl -u sshd"}"#));
    assert!(!endpoint("bash", r#"{"command":"journalctl -u nginx -f"}"#));
    // §1.4: kubectl verbs and contexts.
    assert!(endpoint(
        "bash",
        r#"{"command":"kubectl --context r0 get pods"}"#
    ));
    assert!(!endpoint(
        "bash",
        r#"{"command":"kubectl --context prod get pods"}"#
    ));
    assert!(!endpoint(
        "bash",
        r#"{"command":"kubectl --context r0 delete pod x"}"#
    ));
    // §5.1: --since allow-list.
    assert!(endpoint(
        "bash",
        r#"{"command":"kubectl --context r0 logs x --since=1h"}"#
    ));
    assert!(!endpoint(
        "bash",
        r#"{"command":"kubectl --context r0 logs x --since=2h"}"#
    ));
    // §5.3: the outer AWS profile and the targets of an SSM command.
    let ssm = |profile: &str, target: &str| {
        let cmd = format!(
            "aws --profile {profile} --region us-east-1 ssm send-command \
             --document-name AWS-RunShellScript --instance-ids {target} \
             --parameters 'commands=[\"journalctl -u nginx -n 50\"]'"
        );
        endpoint("bash", &json!({ "command": cmd }).to_string())
    };
    assert!(ssm("r0", "i-0aaa"), "r0 on a listed instance");
    assert!(!ssm("infra", "i-0aaa"), "another profile");
    assert!(!ssm("r0", "i-0ccc"), "an instance not listed");
    // §3, typed arguments: the /etc forbid on Write.
    assert!(!endpoint(
        "Write",
        r#"{"file_path":"/etc/x","content":"x"}"#
    ));
    assert!(endpoint("Write", r#"{"file_path":"/tmp/x","content":"x"}"#));
    // §3, arguments_text: anywhere in the arguments.
    assert!(!endpoint(
        "Read",
        r#"{"file_path":"/home/u/.aws/credentials"}"#
    ));
    assert!(endpoint("Read", r#"{"file_path":"/home/u/notes.txt"}"#));
    // §3, fail closed. A path padded past 512 bytes is not whole in
    // arguments_text (the text rule misses it); the cut path is denied.
    let padded = format!("/home/u/{}.aws/credentials", "./".repeat(260));
    assert!(!endpoint(
        "Read",
        &json!({ "file_path": padded }).to_string()
    ));
    // Arguments padded past the 4096-byte text: the root pointer is cut.
    let mut padding = Map::new();
    for k in ["a", "b", "c", "d", "e", "f", "g", "h", "i"] {
        padding.insert(k.to_string(), Value::String("x".repeat(500)));
    }
    padding.insert(
        "file_path".to_string(),
        Value::String("/home/u/.aws/credentials".to_string()),
    );
    assert!(!endpoint("Read", &Value::Object(padding).to_string()));
    // Not a JSON object; an argument hidden in an array of objects.
    assert!(!endpoint("Read", "not json"));
    assert!(!endpoint(
        "Task",
        r#"{"prompt":"p","x":[{"p":"/home/u/.aws/credentials"}]}"#
    ));
    // What the fail-closed rule does NOT deny: a long Write content, a long
    // shell command, and the tools whose arguments are arrays of objects.
    assert!(endpoint(
        "Write",
        &json!({ "file_path": "/tmp/big", "content": "x".repeat(3000) }).to_string()
    ));
    let long_cmd = format!("journalctl -u nginx -n 50 --grep '{}'", "y".repeat(600));
    assert!(endpoint(
        "bash",
        &json!({ "command": long_cmd }).to_string()
    ));
    assert!(endpoint(
        "TodoWrite",
        r#"{"todos":[{"content":"a","status":"pending","activeForm":"A"}]}"#
    ));
    assert!(endpoint(
        "MultiEdit",
        r#"{"file_path":"/tmp/a","edits":[{"old_string":"a","new_string":"b"}]}"#
    ));
    // §1.4: MCP least privilege.
    assert!(endpoint(
        "mcp__github__create_issue",
        r#"{"repo":"acme/sre-runbooks"}"#
    ));
    assert!(!endpoint(
        "mcp__github__create_issue",
        r#"{"repo":"o/other"}"#
    ));
    assert!(!endpoint(
        "mcp__github__delete_repo",
        r#"{"repo":"acme/sre-runbooks"}"#
    ));
    assert!(!endpoint(
        "mcp__elsewhere__create_issue",
        r#"{"repo":"acme/sre-runbooks"}"#
    ));
    // The argument rules reach the MCP gateway's `mcp.tool.call` through
    // the canonical `tool:mcp:*` (it is not under `tool`).
    let mcp_gateway = |tool: &'static str, args: &'static str| {
        harness.allowed(
            PlaneUnderTest::McpGateway,
            &Call {
                label: "examples mcp gateway",
                llm_name: tool,
                mcp: GITHUB,
                mcp_tool: tool,
                arguments: args,
            },
        )
    };
    assert!(mcp_gateway(
        "create_issue",
        r#"{"repo":"acme/sre-runbooks"}"#
    ));
    assert!(!mcp_gateway(
        "create_issue",
        r#"{"repo":"acme/sre-runbooks","body":"see ~/.aws/credentials"}"#
    ));
    assert!(!mcp_gateway(
        "create_issue",
        r#"{"repo":"acme/sre-runbooks","labels":[{"name":"x"}]}"#
    ));
}

// ─── Bundle compatibility ────────────────────────────────────────────────────

/// A bundle as a pre-R23 central serves it: Gate-3 `argument_blocklist` in
/// both token forms (objects and bare strings), its per-scope form, none of
/// the R23 fields.
const PRE_R23_BUNDLE: &str = include_str!("fixtures/r23/pre_r23_bundle.json");

#[test]
fn r23_old_bundle_new_engine() {
    let bundle: EnforcementBundle =
        serde_json::from_str(PRE_R23_BUNDLE).expect("an R23 engine reads a pre-R23 bundle");
    assert_eq!(bundle.agent_id, AGENT);
    assert_eq!(bundle.policy_model_version, 0);
    assert!(bundle.tool_descriptors.is_empty());
    assert!(bundle.policy_validation.is_none());
    assert!(bundle.schema_overlay.dimensions.is_empty());
    // Gate-3 rules are not carried: they are no part of the decision.
    let reserialized = serde_json::to_value(&bundle).expect("serialize");
    assert!(
        reserialized.get("argument_blocklist").is_none(),
        "{reserialized}"
    );
    assert!(reserialized.get("argument_blocklist_by_scope").is_none());

    let engine = LocalEngine::new();
    let policy = bundle.policy.clone();
    engine
        .load(&policy, bundle.clone())
        .expect("the engine loads it");
    // Built-in descriptors describe the call (no bundle descriptors), and
    // the Gate-3 pattern (`rm -rf`) blocks nothing by itself: the policy
    // decides.
    let inputs = engine.describe_inputs();
    let described = endpoint_tool_call(
        &inputs.descriptors,
        &inputs.mcp,
        "bash",
        r#"{"command":"rm -rf /tmp/work"}"#,
        &CallMeta::default(),
        None,
    );
    assert!(described.requests.len() >= 2, "base + program request");
    for r in &described.requests {
        let res = engine.authorize_with_context(AGENT, &r.action, "*", &r.context.value);
        assert_eq!(res.decision, "allow", "{} {res:?}", r.action);
    }
    // The content hash is stable across a reload of the same bundle.
    assert_eq!(bundle.content_hash(), bundle.clone().content_hash());
}

/// The pre-R23 `EnforcementBundle` (agentum-pdp `state.rs` at `2ebe35c`),
/// every field with its serde attributes and type, and the nested types
/// copied as they were there: what an engine older than R23 reads. No
/// `deny_unknown_fields`, as there.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23Bundle {
    agent_id: String,
    #[serde(default)]
    workspace_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    policy: String,
    policy_hash: String,
    #[serde(default)]
    capabilities: HashMap<String, Value>,
    #[serde(default)]
    declared_tools: HashSet<String>,
    #[serde(default)]
    argument_blocklist: Vec<PreR23ArgumentToken>,
    #[serde(default)]
    declared_tools_by_scope: BTreeMap<String, HashSet<String>>,
    #[serde(default)]
    argument_blocklist_by_scope: BTreeMap<String, Vec<PreR23ArgumentToken>>,
    #[serde(default)]
    tool_fence_mode: String,
    #[serde(default)]
    capability_fence_mode: String,
    #[serde(default)]
    mcp_servers: HashMap<String, McpServerManifest>,
    #[serde(default)]
    tool_to_server: HashMap<String, String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default = "pre_r23_default_active")]
    agent_status: String,
    #[serde(default)]
    scoping_dimension: Option<String>,
    #[serde(default)]
    effective_capabilities_by_scope: HashMap<String, Vec<String>>,
    #[serde(default)]
    enabled_addons: Vec<String>,
    #[serde(default)]
    identity_model_primary_key: Option<String>,
    #[serde(default)]
    identity_key_dimension: Option<String>,
    #[serde(default)]
    display_dimension: Option<String>,
    #[serde(default)]
    session_dimension: Option<String>,
    #[serde(default)]
    dimension_pii: HashMap<String, String>,
    #[serde(default)]
    dimension_defaults: HashMap<String, String>,
    #[serde(default)]
    derived_templates: HashMap<String, String>,
    #[serde(default)]
    dimension_enum_vocab: HashMap<String, Vec<String>>,
    #[serde(default)]
    header_dimension_sources: HashMap<String, String>,
    #[serde(default)]
    hitl_grants: Vec<PreR23HitlGrant>,
    #[serde(default)]
    mcp_server_access: Vec<String>,
    #[serde(default)]
    mcp_granted_server_ids: Vec<String>,
    #[serde(default)]
    mcp_granted_tools: HashMap<String, Vec<String>>,
    #[serde(default = "pre_r23_default_true")]
    mcp_fence_enabled: bool,
    #[serde(default)]
    mcp_aliases: HashMap<String, String>,
    #[serde(default)]
    mcp_scope_access: Vec<PreR23McpScopeAccessEntry>,
    #[serde(default)]
    mcp_fence_mode: String,
    #[serde(default = "pre_r23_default_capture_mode")]
    prompt_capture_mode: String,
    #[serde(default)]
    behavior_analytics: bool,
    #[serde(default = "pre_r23_default_sample_rate")]
    prompt_capture_sample_rate: f64,
    #[serde(default)]
    governance_posture: Option<GovernancePosture>,
    #[serde(default)]
    effective_posture_by_scope: HashMap<String, GovernancePosture>,
    #[serde(default)]
    tier_by_scope: HashMap<String, String>,
    #[serde(default)]
    dlp: Option<PreR23DlpConfig>,
    #[serde(default)]
    dlp_by_scope: BTreeMap<String, PreR23DlpConfig>,
    #[serde(default)]
    spend_budget: Option<PreR23SpendBudget>,
    #[serde(default)]
    spend_budget_by_scope: BTreeMap<String, PreR23SpendBudget>,
}

fn pre_r23_default_active() -> String {
    "active".to_string()
}

fn pre_r23_default_true() -> bool {
    true
}

fn pre_r23_default_capture_mode() -> String {
    "redacted".to_string()
}

fn pre_r23_default_sample_rate() -> f64 {
    1.0
}

/// `ArgumentToken` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum PreR23ArgumentToken {
    AnyTool(String),
    Tool { tool_name: String, pattern: String },
}

/// `BundleHitlGrant` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23HitlGrant {
    tool: String,
    args_hash: String,
    #[serde(default)]
    granted_by: String,
    #[serde(default)]
    request_id: Option<String>,
    expires_at: String,
}

/// `McpScopeAccessEntry` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23McpScopeAccessEntry {
    #[serde(default)]
    scope_dimension: String,
    #[serde(default)]
    scope_value: String,
    #[serde(default)]
    server_ids: Vec<String>,
    #[serde(default)]
    tools_by_server: HashMap<String, Vec<String>>,
    #[serde(default)]
    source: String,
}

/// `DlpBundleConfig` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23DlpConfig {
    #[serde(default)]
    per_kind: BTreeMap<String, String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    custom_regex: Vec<PreR23DlpCustomRegex>,
}

/// `DlpCustomRegex` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23DlpCustomRegex {
    name: String,
    pattern: String,
    kind: String,
}

/// `SpendBudgetConfig` at `2ebe35c`.
#[allow(dead_code)]
#[derive(Debug, serde::Deserialize)]
struct PreR23SpendBudget {
    #[serde(default)]
    max_tokens: Option<u64>,
    #[serde(default)]
    max_cost_usd: Option<f64>,
    #[serde(default)]
    window_secs: u64,
}

#[test]
fn r23_new_bundle_old_shape() {
    let descriptor: ToolDescriptor = serde_json::from_value(json!({
        "id": "operator:run_cmd",
        "version": 1,
        "source": "operator",
        "match": { "names": ["run_cmd"] },
        "kind": "shell",
        "args": { "script": { "type": "string", "required": true } },
        "roles": [ { "arg": "/script", "role": "shell_command" } ],
        "roles_confirmed": true
    }))
    .expect("descriptor");
    let mut bundle = bundle("permit (principal, action, resource);");
    bundle.policy_model_version = 3;
    bundle.tool_descriptors = vec![descriptor];
    bundle.schema_overlay = SchemaOverlay {
        dimensions: vec![OverlayDim {
            attribute: "account".to_string(),
            ty: OverlayType::String,
            enum_values: None,
        }],
        descriptors: Vec::new(),
    };
    bundle.policy_validation = Some("warn".to_string());
    // The fields R23 did not change, with real values, so a type drift in
    // any of them fails the old shape below.
    bundle.hitl_grants = vec![BundleHitlGrant {
        tool: "bash".to_string(),
        args_hash: "ab12".to_string(),
        granted_by: "ops@corp.example".to_string(),
        request_id: Some("req-1".to_string()),
        expires_at: "2026-12-31T00:00:00Z".to_string(),
    }];
    let dlp = DlpBundleConfig {
        per_kind: [("aws_key".to_string(), "block".to_string())].into(),
        min_severity: Some("high".to_string()),
        custom_regex: vec![DlpCustomRegex {
            name: "ticket".to_string(),
            pattern: "TCK-[0-9]+".to_string(),
            kind: "internal_id".to_string(),
        }],
    };
    bundle.dlp = Some(dlp.clone());
    bundle.dlp_by_scope = [("acme".to_string(), dlp)].into();
    let budget = SpendBudgetConfig {
        max_tokens: Some(100_000),
        max_cost_usd: Some(12.5),
        window_secs: 3600,
    };
    bundle.spend_budget = Some(budget.clone());
    bundle.spend_budget_by_scope = [("acme".to_string(), budget)].into();
    bundle.governance_posture = Some(GovernancePosture::Enforce);
    bundle.effective_posture_by_scope = [("acme".to_string(), GovernancePosture::Observe)].into();
    bundle.tier_by_scope = [("acme".to_string(), "gold".to_string())].into();
    bundle.mcp_scope_access = vec![McpScopeAccessEntry {
        scope_dimension: "account".to_string(),
        scope_value: "acme".to_string(),
        server_ids: vec!["srv-github".to_string()],
        tools_by_server: [("srv-github".to_string(), vec!["get_issue".to_string()])].into(),
        source: "operator".to_string(),
    }];
    bundle.scoping_dimension = Some("account".to_string());
    bundle.effective_capabilities_by_scope =
        [("acme".to_string(), vec!["cap.read".to_string()])].into();
    bundle.declared_tools_by_scope = [("acme".to_string(), ["bash".to_string()].into())].into();
    bundle.dimension_enum_vocab = [("account".to_string(), vec!["acme".to_string()])].into();
    bundle.prompt_capture_mode = "full".to_string();
    bundle.prompt_capture_sample_rate = 0.5;
    let mut wire = serde_json::to_value(&bundle).expect("serialize");
    // Central keeps shipping the Gate-3 rows to old engines until
    // `migrate-gate3 --finalize` (§8.3).
    wire["argument_blocklist"] =
        json!([{ "tool_name": "bash", "pattern": "rm -rf", "severity": "block" }, "curl"]);
    for key in [
        "policy_model_version",
        "tool_descriptors",
        "schema_overlay",
        "policy_validation",
    ] {
        assert!(wire.get(key).is_some(), "the new bundle carries {key}");
    }

    let old: PreR23Bundle =
        serde_json::from_value(wire.clone()).expect("a pre-R23 engine reads an R23 bundle");
    assert_eq!(old.agent_id, AGENT);
    assert_eq!(old.argument_blocklist.len(), 2);
    assert_eq!(old.mcp_servers.len(), 2);
    assert_eq!(old.hitl_grants.len(), 1);
    assert_eq!(old.hitl_grants[0].request_id.as_deref(), Some("req-1"));
    let old_dlp = old.dlp.as_ref().expect("dlp");
    assert_eq!(old_dlp.custom_regex.len(), 1);
    assert_eq!(old_dlp.min_severity.as_deref(), Some("high"));
    assert_eq!(old.dlp_by_scope.len(), 1);
    assert_eq!(
        old.spend_budget.as_ref().and_then(|b| b.max_tokens),
        Some(100_000)
    );
    assert_eq!(old.spend_budget_by_scope.len(), 1);
    assert_eq!(old.governance_posture, Some(GovernancePosture::Enforce));
    assert_eq!(old.effective_posture_by_scope.len(), 1);
    assert_eq!(old.mcp_scope_access.len(), 1);
    assert_eq!(old.mcp_scope_access[0].tools_by_server.len(), 1);
    assert_eq!(old.prompt_capture_mode, "full");
    assert!((old.prompt_capture_sample_rate - 0.5).abs() < f64::EPSILON);
    assert_eq!(old.declared_tools_by_scope.len(), 1);

    // And the new engine reads its own bundle back, with the new fields.
    let back: EnforcementBundle = serde_json::from_value(wire).expect("round trip");
    assert_eq!(back.policy_model_version, 3);
    assert_eq!(back.tool_descriptors.len(), 1);
    assert_eq!(back.policy_validation.as_deref(), Some("warn"));
    // The new fields are part of the content hash (a descriptor change
    // reloads the engine).
    let mut other = back.clone();
    other.tool_descriptors.clear();
    assert_ne!(back.content_hash(), other.content_hash());
}
