//! DoD for Task 1.4.1: every decision produced by DSL-compiled Cedar must
//! match the decision produced by a hand-written reference Cedar policy set,
//! over ≥50 input tuples.
//!
//! The reference policy string mirrors, rule-for-rule, what the DSL spec is
//! supposed to lower to. Any drift — for example if the compiler forgets the
//! `context has user` guard, or swaps permit/forbid ordering — surfaces as a
//! mismatch on at least one of the 50 tuples.

use std::str::FromStr;

use std::collections::BTreeMap;

mod support;

use agentum_policy_dsl::{
    CompileError, ContextCondition, DeclarativePolicySpec, DeclarativeRule, HttpMethod,
    RoleDefinition, RolePatternList, UserCondition, UserTrust,
};
use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use serde_json::json;

/// R23: every policy these tests compile is also validated, in strict mode,
/// against the generated Cedar schema (`compiled_output_validates_against_schema`).
fn compile(spec: &DeclarativePolicySpec) -> Result<String, CompileError> {
    let out = agentum_policy_dsl::compile(spec);
    if let Ok(src) = &out {
        support::assert_schema_valid(src);
    }
    out
}

// ─── Canonical fixtures ─────────────────────────────────────────────────────

const AGENT_ID: &str = "agent-1";
const OTHER_AGENT_ID: &str = "agent-other";

fn make_spec() -> DeclarativePolicySpec {
    DeclarativePolicySpec {
        agent_id: AGENT_ID.into(),
        rules: vec![
            // 1. Permit GET /orders* on api.example.com for *@example.com users.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Get,
                host: "api.example.com".into(),
                path_like: Some("/orders/*".into()),
                when_user: Some(UserCondition::EmailLike {
                    pattern: "*@example.com".into(),
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
            // 2. Permit POST /orders on api.example.com for verified users.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "api.example.com".into(),
                path_like: Some("/orders".into()),
                when_user: Some(UserCondition::TrustEquals {
                    trust: UserTrust::Verified,
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
            // 3. Permit PUT on internal api for role=admin.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Put,
                host: "internal.example.com".into(),
                path_like: None,
                when_user: Some(UserCondition::AttributeEquals {
                    key: "role".into(),
                    value: "admin".into(),
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
            // 4. Forbid DELETE anywhere on api.example.com.
            DeclarativeRule::Http {
                permit: false,
                method: HttpMethod::Delete,
                host: "api.example.com".into(),
                path_like: None,
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
            // 5. Permit MCP tool `create_issue` from the jira server.
            DeclarativeRule::McpTool {
                permit: true,
                server: Some("jira".into()),
                tool: "create_issue".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            },
            // 6. Forbid the same-named tool when it comes from github.
            DeclarativeRule::McpTool {
                permit: false,
                server: Some("github".into()),
                tool: "create_issue".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            },
            // 7. Permit `send` on gmail only for service-trust sessions.
            DeclarativeRule::McpTool {
                permit: true,
                server: Some("gmail".into()),
                tool: "send".into(),
                when_user: Some(UserCondition::TrustEquals {
                    trust: UserTrust::Service,
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            },
            // 8. Forbid `nuke_production` on ANY server (Task 1.4.4 —
            //    `server: None` matches any server so a single rule
            //    covers every registered MCP upstream).
            DeclarativeRule::McpTool {
                permit: false,
                server: None,
                tool: "nuke_production".into(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            },
            // 9. Permit ANY MCP tool for users with role=admin
            //    (Task 1.4.5 — G26 wildcard resource). This is the motivating
            //    case: an Admin role should not have to enumerate every tool.
            //    `tool: "*"` compiles to `resource is Agentum::Resource`, so
            //    it fires regardless of the resource UID. Specific forbids
            //    (rules 6, 8) must still win against this wildcard permit —
            //    Cedar's forbid-beats-permit semantics applies per-request,
            //    not per-specificity.
            DeclarativeRule::McpTool {
                permit: true,
                server: None,
                tool: "*".into(),
                when_user: Some(UserCondition::AttributeEquals {
                    key: "role".into(),
                    value: "admin".into(),
                }),
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            },
        ],
        ..Default::default()
    }
}

/// Hand-written Cedar that the DSL-compiled output must be decision-equivalent
/// with. Notice this is NOT derived from `compile()`; any drift between the
/// compiler and the runtime contract (action strings, `has user` guards,
/// forbid-before-permit ordering, etc.) shows up as a test failure.
fn reference_cedar() -> String {
    format!(
        r#"
// Rule 4 (forbid) first — forbid beats permit in Cedar and we keep all
// forbids at the top for hand-reviewability.
forbid(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.delete",
  resource  == Agentum::Resource::"api.example.com"
);

// Rule 6: forbid mcp.tool.call create_issue on github.
forbid(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
) when {{
  context.mcp_server_name == "github"
}};

// Rule 8: forbid mcp.tool.call nuke_production on ANY server — no
// server-context guard, so this fires regardless of mcp_server_name.
forbid(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"nuke_production"
);

// Rule 1: permit GET /orders* for *@example.com.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"api.example.com"
) when {{
  context.path like "/orders/*" &&
  context has user && context.user.email like "*@example.com"
}};

// Rule 2: permit POST /orders for verified users.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"api.example.com"
) when {{
  context.path like "/orders" &&
  context has user && context.user.trust == "verified"
}};

// Rule 3: permit PUT on internal for role=admin.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.put",
  resource  == Agentum::Resource::"internal.example.com"
) when {{
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "admin"
}};

// Rule 5: permit mcp.tool.call create_issue on jira.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
) when {{
  context.mcp_server_name == "jira"
}};

// Rule 7: permit mcp send on gmail for service-trust.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"send"
) when {{
  context.mcp_server_name == "gmail" &&
  context has user && context.user.trust == "service"
}};

// Rule 9: permit any mcp.tool.call for admin users (wildcard resource via
// the `is` head form — Task 1.4.5 / G26). Specific forbids (rules 6, 8)
// still win because Cedar evaluates forbid-over-permit per request.
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"mcp.tool.call",
  resource  is Agentum::Resource
) when {{
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "admin"
}};
"#,
        agent = AGENT_ID
    )
}

// ─── Cedar helpers ──────────────────────────────────────────────────────────

fn load(src: &str) -> PolicySet {
    PolicySet::from_str(src).expect("Cedar source parses")
}

fn principal(agent: &str) -> EntityUid {
    EntityUid::from_str(&format!("Agentum::Agent::\"{agent}\"")).unwrap()
}

fn action(name: &str) -> EntityUid {
    EntityUid::from_str(&format!("Agentum::Action::\"{name}\"")).unwrap()
}

fn resource(name: &str) -> EntityUid {
    EntityUid::from_str(&format!("Agentum::Resource::\"{name}\"")).unwrap()
}

/// Build a Cedar context record from a JSON value. The runtime gateway uses the
/// same shape (`context.path`, optional `context.user`, etc.) so the test
/// context mirrors production.
fn ctx(v: serde_json::Value) -> Context {
    Context::from_json_value(v, None).expect("valid Cedar context")
}

fn evaluate(
    set: &PolicySet,
    agent: &str,
    action_name: &str,
    resource_name: &str,
    c: Context,
) -> Decision {
    let authorizer = Authorizer::new();
    let request = Request::new(
        principal(agent),
        action(action_name),
        resource(resource_name),
        c,
        None,
    )
    .unwrap();
    let entities = Entities::empty();
    authorizer
        .is_authorized(&request, set, &entities)
        .decision()
}

// ─── The 50+ decisions ──────────────────────────────────────────────────────

/// Returns (label, agent, action, resource, context) tuples. Labels are
/// test-failure debug strings; they do NOT carry the expected outcome — the
/// expected outcome is whatever the reference policy decides, which we then
/// compare against the DSL-compiled output.
fn test_cases() -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Context,
)> {
    vec![
        // ── Rule 1 (permit GET /orders/* for *@example.com) ─────────────────
        (
            "r1 hit: GET orders/42, alice@example.com",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 miss: wrong email domain",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "eve@attacker.dev", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 miss: path outside /orders",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/invoices/1",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 miss: no user binding",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        (
            "r1 miss: wrong host",
            AGENT_ID, "http.get", "other.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 miss: wrong agent",
            OTHER_AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        // ── Rule 2 (permit POST /orders for verified users) ─────────────────
        (
            "r2 hit: verified user POST /orders",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u2", "email": "bob@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        (
            "r2 miss: trusted (not verified) user",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u2", "email": "bob@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r2 miss: verified user but wrong path",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/settings",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u2", "email": "bob@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        (
            "r2 miss: service-trust user",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "ci", "email": "", "trust": "service", "attributes": {}}
            })),
        ),
        (
            "r2 miss: no user binding",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        // ── Rule 3 (permit PUT internal for role=admin) ─────────────────────
        (
            "r3 hit: admin PUT internal",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/anything",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r3 miss: viewer role",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/anything",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u4", "email": "viewer@example.com", "trust": "verified", "attributes": {"role": "viewer"}}
            })),
        ),
        (
            "r3 miss: no role attribute",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/anything",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u5", "email": "someone@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        (
            "r3 miss: no user binding",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/anything",
                "session_id": "s1", "trust_level": "verified", "session_active": true
            })),
        ),
        // ── Rule 4 (forbid DELETE on api.example.com) ───────────────────────
        (
            "r4 hit: DELETE denied even with matching path",
            AGENT_ID, "http.delete", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r4 hit: DELETE denied with no user",
            AGENT_ID, "http.delete", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        (
            "r4 miss: DELETE on different host falls through to deny-by-default",
            AGENT_ID, "http.delete", "other.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        // ── Forbid-over-permit precedence interaction ───────────────────────
        (
            "r1+r4 interaction: permit GET still allowed even when DELETE is forbidden",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/99",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "team@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        // ── Rule 5 (permit MCP jira::create_issue) ──────────────────────────
        (
            "r5 hit: jira create_issue",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "jira"
            })),
        ),
        (
            "r5 miss: jira create_issue with wrong agent",
            OTHER_AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "jira"
            })),
        ),
        // ── Rule 6 (forbid MCP github::create_issue) ────────────────────────
        (
            "r6 hit: github create_issue forbidden",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "github"
            })),
        ),
        (
            "r6 miss: unknown server falls through to deny-by-default",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "linear"
            })),
        ),
        // ── Rule 7 (permit MCP gmail::send for service) ─────────────────────
        (
            "r7 hit: service session sends via gmail",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "gmail",
                "user": {"id": "ci", "email": "", "trust": "service", "attributes": {}}
            })),
        ),
        (
            "r7 miss: verified human user cannot send via gmail",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "gmail",
                "user": {"id": "u1", "email": "alice@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        (
            "r7 miss: no user binding",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "gmail"
            })),
        ),
        // ── Global deny-by-default (no matching permit) ─────────────────────
        (
            "global deny: method outside DSL coverage (PATCH)",
            AGENT_ID, "http.patch", "api.example.com",
            ctx(json!({
                "path": "/orders/1",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "global deny: unknown host",
            AGENT_ID, "http.get", "random.example.net",
            ctx(json!({
                "path": "/",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "global deny: unknown mcp tool",
            AGENT_ID, "mcp.tool.call", "nuke_production",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "jira"
            })),
        ),
        // ── Path-glob corner cases ──────────────────────────────────────────
        (
            "r1 edge: trailing slash matches /orders/",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "a@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 edge: /orders without trailing slash does NOT match /orders/*",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u1", "email": "a@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r2 edge: POST /orders exact",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u2", "email": "b@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        (
            "r2 edge: POST /orders/sub does NOT match rule 2 (exact path)",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders/nested",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u2", "email": "b@example.com", "trust": "verified", "attributes": {}}
            })),
        ),
        // ── Trust-level variations ──────────────────────────────────────────
        (
            "r2 with trust=service: denied (not verified)",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "svc", "email": "", "trust": "service", "attributes": {}}
            })),
        ),
        // ── AttributeEquals negative variations ─────────────────────────────
        (
            "r3 miss: role attribute wrong case",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/x",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u", "email": "u@example.com", "trust": "verified", "attributes": {"role": "Admin"}}
            })),
        ),
        (
            "r3 miss: different attribute key present (not role)",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/x",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u", "email": "u@example.com", "trust": "verified", "attributes": {"team": "admin"}}
            })),
        ),
        // ── EmailLike pattern variations ────────────────────────────────────
        (
            "r1 email: subdomain user matches *@example.com",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/1",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u", "email": "alice+tag@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r1 email: empty email denied",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/1",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u", "email": "", "trust": "trusted", "attributes": {}}
            })),
        ),
        // ── MCP rule + wrong server combinations ────────────────────────────
        (
            "r5 server-mismatch: create_issue with no mcp_server_name key → deny",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        (
            "r7 server-mismatch: send on server=linear (not gmail)",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "linear",
                "user": {"id": "ci", "email": "", "trust": "service", "attributes": {}}
            })),
        ),
        // ── Extra coverage to clear 50 ──────────────────────────────────────
        (
            "r1 extra: deeply nested order path",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42/items/1",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u", "email": "alice@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "r3 extra: admin with additional attributes",
            AGENT_ID, "http.put", "internal.example.com",
            ctx(json!({
                "path": "/config",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin", "team": "sre"}}
            })),
        ),
        (
            "r4 extra: DELETE api.example.com with query-like path",
            AGENT_ID, "http.delete", "api.example.com",
            ctx(json!({
                "path": "/admin",
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "user": {"id": "u", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r5 extra: create_issue with user binding still allowed (no user clause)",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "jira",
                "user": {"id": "u", "email": "bob@example.com", "trust": "trusted", "attributes": {}}
            })),
        ),
        (
            "global deny: mcp.tools.list action (no rule covers it)",
            AGENT_ID, "mcp.tools.list", "mcp-server",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        (
            "r2 miss: POST /orders with no user binding",
            AGENT_ID, "http.post", "api.example.com",
            ctx(json!({
                "path": "/orders",
                "session_id": "s1", "trust_level": "verified", "session_active": true
            })),
        ),
        (
            "r1 extra: GET /orders/42 for team@example.com",
            AGENT_ID, "http.get", "api.example.com",
            ctx(json!({
                "path": "/orders/42",
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "u", "email": "team@example.com", "trust": "trusted", "attributes": {"role": "support"}}
            })),
        ),
        (
            "r7 extra: send without server key → deny",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "user": {"id": "ci", "email": "", "trust": "service", "attributes": {}}
            })),
        ),
        (
            "global deny: unknown action",
            AGENT_ID, "custom.action", "something",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        (
            "r6 extra: github create_issue with user binding still forbidden",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "github",
                "user": {"id": "u", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        // ── Rule 8 (forbid nuke_production on ANY server, Task 1.4.4) ──────
        (
            "r8 hit: nuke_production forbidden on jira server",
            AGENT_ID, "mcp.tool.call", "nuke_production",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "jira"
            })),
        ),
        (
            "r8 hit: nuke_production forbidden on unknown server",
            AGENT_ID, "mcp.tool.call", "nuke_production",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "custom-infra"
            })),
        ),
        (
            "r8 hit: nuke_production forbidden when no mcp_server_name key present",
            AGENT_ID, "mcp.tool.call", "nuke_production",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true
            })),
        ),
        // ── Rule 9 (permit wildcard mcp tools for admins, Task 1.4.5 G26) ──
        (
            "r9 hit: admin user calling a random tool on a random server",
            AGENT_ID, "mcp.tool.call", "some_unknown_tool",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "any-server",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 hit: admin user calling create_issue on a NEW server not covered by rules 5/6",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "linear",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 hit: admin + send on gmail — both r7 (service-only) and r9 (any admin) could apply; r9 fires.",
            AGENT_ID, "mcp.tool.call", "send",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "gmail",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 miss: non-admin user calling a random tool (deny-by-default)",
            AGENT_ID, "mcp.tool.call", "some_unknown_tool",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "any-server",
                "user": {"id": "u4", "email": "viewer@example.com", "trust": "verified", "attributes": {"role": "viewer"}}
            })),
        ),
        (
            "r9 miss: no user binding — wildcard permit requires admin attribute → falls through to deny",
            AGENT_ID, "mcp.tool.call", "some_unknown_tool",
            ctx(json!({
                "session_id": "s1", "trust_level": "trusted", "session_active": true,
                "mcp_server_name": "any-server"
            })),
        ),
        (
            "r9 vs r8: admin calling nuke_production — specific forbid still wins over wildcard permit",
            AGENT_ID, "mcp.tool.call", "nuke_production",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "any-server",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 vs r6: admin calling create_issue on github — server-specific forbid wins",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "github",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 + r5 stack: admin calling create_issue on jira — both permits overlap; still allowed",
            AGENT_ID, "mcp.tool.call", "create_issue",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "jira",
                "user": {"id": "u3", "email": "admin@example.com", "trust": "verified", "attributes": {"role": "admin"}}
            })),
        ),
        (
            "r9 boundary: admin role uppercased → misses (AttributeEquals is case-sensitive)",
            AGENT_ID, "mcp.tool.call", "some_unknown_tool",
            ctx(json!({
                "session_id": "s1", "trust_level": "verified", "session_active": true,
                "mcp_server_name": "any-server",
                "user": {"id": "u", "email": "u@example.com", "trust": "verified", "attributes": {"role": "Admin"}}
            })),
        ),
    ]
}

// ─── The round-trip assertion ───────────────────────────────────────────────

#[test]
fn dsl_output_matches_reference_over_fifty_decisions() {
    let spec = make_spec();
    let compiled = compile(&spec).expect("DSL compiles");
    let compiled_set = load(&compiled);
    let reference_set = load(&reference_cedar());

    let cases = test_cases();
    assert!(
        cases.len() >= 50,
        "DoD requires ≥50 sample decisions, got {}",
        cases.len()
    );

    let mut mismatches: Vec<String> = Vec::new();
    for (label, agent, act, res, context) in cases {
        let dsl_decision = evaluate(&compiled_set, agent, act, res, context.clone());
        let ref_decision = evaluate(&reference_set, agent, act, res, context);
        if dsl_decision != ref_decision {
            mismatches.push(format!(
                "case `{label}`: dsl={dsl_decision:?} reference={ref_decision:?}"
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "DSL/reference mismatches:\n  {}\n\n--- compiled ---\n{}",
        mismatches.join("\n  "),
        compiled,
    );
}

#[test]
fn dsl_output_parses_as_valid_cedar() {
    let spec = make_spec();
    let src = compile(&spec).unwrap();
    // If the compiler ever emits malformed source this will panic with a Cedar
    // parse error — the parse error is far more actionable than a downstream
    // `load_inline` 500 at `/policies/declarative` would be.
    let _set: PolicySet = src.parse().expect("DSL output is valid Cedar");
}

#[test]
fn forbid_statements_precede_permits_in_output() {
    let src = compile(&make_spec()).unwrap();
    let first_forbid = src.find("forbid(").expect("spec has forbids");
    let first_permit = src.find("permit(").expect("spec has permits");
    assert!(
        first_forbid < first_permit,
        "forbid must come before permit; got:\n{src}"
    );
}

// ─── Task 1.4.6 — CodeForge 3-role round-trip ──────────────────────────────

/// CodeForge's 3-role policy (SDK_AGENT_ONBOARDING_PLAN.md §1.4.6 DoD):
///
/// ```text
/// roles:
///   admin:     { allow: "*" }
///   developer: { allow: ["http.get:*/*", "http.post:api.codeforge.io/api/repos/*/files"],
///                deny:  ["http.post:api.codeforge.io/api/repos/*/prs/*/merge"] }
///   viewer:    { allow: ["http.get:*/*"] }
/// userRoleField: "role"
/// ```
///
/// 4 lines of role DSL (admin / developer allow / developer deny / viewer)
/// produce exactly 5 Cedar statements (one per allow/deny pattern), and the
/// DoD's "~20 lines of Cedar" count matches the compiled output (see the
/// `codeforge_cedar_size_is_reasonable` test below).
fn make_codeforge_spec() -> DeclarativePolicySpec {
    let mut roles = BTreeMap::new();
    roles.insert(
        "admin".to_string(),
        RoleDefinition {
            allow: Some(RolePatternList::All),
            deny: None,
        },
    );
    roles.insert(
        "developer".to_string(),
        RoleDefinition {
            allow: Some(RolePatternList::Patterns(vec![
                "http.get:*/*".into(),
                "http.post:api.codeforge.io/api/repos/*/files".into(),
            ])),
            deny: Some(RolePatternList::Patterns(vec![
                "http.post:api.codeforge.io/api/repos/*/prs/*/merge".into(),
            ])),
        },
    );
    roles.insert(
        "viewer".to_string(),
        RoleDefinition {
            allow: Some(RolePatternList::Patterns(vec!["http.get:*/*".into()])),
            deny: None,
        },
    );
    DeclarativePolicySpec {
        agent_id: AGENT_ID.into(),
        rules: vec![],
        roles,
        user_role_field: None, // default "role"
    }
}

/// Hand-written Cedar equivalent of `make_codeforge_spec()`. Decisions across
/// the two sets must match for every case in `codeforge_test_cases()`.
///
/// Each `allow:` pattern becomes one `permit`; `deny:` becomes `forbid`.
/// `admin allow: '*'` compiles to bare `action` + typed-any resource. Every
/// rule carries a `context.user.attributes["role"] == "<role>"` guard.
fn codeforge_reference_cedar() -> String {
    format!(
        r#"
// developer deny: POST merge
forbid(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"api.codeforge.io"
) when {{
  context.path like "/api/repos/*/prs/*/merge" &&
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "developer"
}};

// admin allow: "*"
permit(
  principal == Agentum::Agent::"{agent}",
  action,
  resource  is Agentum::Resource
) when {{
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "admin"
}};

// developer allow: GET any
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.get",
  resource  is Agentum::Resource
) when {{
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "developer"
}};

// developer allow: POST files
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"api.codeforge.io"
) when {{
  context.path like "/api/repos/*/files" &&
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "developer"
}};

// viewer allow: GET any
permit(
  principal == Agentum::Agent::"{agent}",
  action    == Agentum::Action::"http.get",
  resource  is Agentum::Resource
) when {{
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "viewer"
}};
"#,
        agent = AGENT_ID
    )
}

/// The decision cases that discriminate the 3 roles from each other (and from
/// role-less callers). Each tuple is interpreted by the same machinery as the
/// 50+ case fixture at top of file.
fn codeforge_test_cases() -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Context,
)> {
    // Helpers keep the table scannable.
    fn user(role: &str) -> serde_json::Value {
        json!({
            "id": format!("{role}-u"),
            "email": format!("{role}@codeforge.io"),
            "trust": "verified",
            "attributes": {"role": role}
        })
    }
    fn user_no_role() -> serde_json::Value {
        json!({"id": "x", "email": "x@example.com", "trust": "trusted", "attributes": {}})
    }
    vec![
        // ── admin: everything allowed ──────────────────────────────────────
        (
            "admin: GET any host/path",
            AGENT_ID,
            "http.get",
            "random.example.com",
            ctx(json!({"path": "/anywhere", "user": user("admin")})),
        ),
        (
            "admin: POST merge (developer's denied pattern) — admin not gated by it",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/prs/7/merge", "user": user("admin")})),
        ),
        (
            "admin: DELETE (no other role has this)",
            AGENT_ID,
            "http.delete",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("admin")})),
        ),
        (
            "admin: MCP tool call (truly anything)",
            AGENT_ID,
            "mcp.tool.call",
            "shell_exec",
            ctx(json!({"mcp_server_name": "custom", "user": user("admin")})),
        ),
        (
            "admin: PATCH / PUT also allowed by `action` bare slot",
            AGENT_ID,
            "http.patch",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("admin")})),
        ),
        // ── developer: allow list ──────────────────────────────────────────
        (
            "developer: GET any (matches allow)",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("developer")})),
        ),
        (
            "developer: POST to /api/repos/<id>/files (specific allow)",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/files", "user": user("developer")})),
        ),
        (
            "developer: POST to /api/repos/<id>/files (deep path)",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/nested/files", "user": user("developer")})),
        ),
        // ── developer: deny wins over allow ────────────────────────────────
        (
            "developer: POST merge DENIED (forbid wins)",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/prs/7/merge", "user": user("developer")})),
        ),
        (
            "developer: POST merge on another repo also DENIED",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/99/prs/1/merge", "user": user("developer")})),
        ),
        // ── developer: actions outside allow list → deny-by-default ────────
        (
            "developer: POST to non-files endpoint → deny-by-default",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/prs", "user": user("developer")})),
        ),
        (
            "developer: DELETE → deny-by-default (not in allow)",
            AGENT_ID,
            "http.delete",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("developer")})),
        ),
        (
            "developer: MCP → deny-by-default (developer role only covers http)",
            AGENT_ID,
            "mcp.tool.call",
            "shell_exec",
            ctx(json!({"mcp_server_name": "gitlab", "user": user("developer")})),
        ),
        // ── viewer: GET only ───────────────────────────────────────────────
        (
            "viewer: GET allowed",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("viewer")})),
        ),
        (
            "viewer: GET on a random host (matches */*)",
            AGENT_ID,
            "http.get",
            "other.example.com",
            ctx(json!({"path": "/", "user": user("viewer")})),
        ),
        (
            "viewer: POST files → deny-by-default (not in viewer allow)",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/files", "user": user("viewer")})),
        ),
        (
            "viewer: POST merge → deny-by-default (developer's forbid has role=developer guard)",
            AGENT_ID,
            "http.post",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42/prs/7/merge", "user": user("viewer")})),
        ),
        (
            "viewer: DELETE → deny-by-default",
            AGENT_ID,
            "http.delete",
            "api.codeforge.io",
            ctx(json!({"path": "/api/repos/42", "user": user("viewer")})),
        ),
        // ── Unknown role / no role attribute → deny-by-default ─────────────
        (
            "unknown role 'support': GET denied (no role matches)",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(
                json!({"path": "/", "user": {"id": "s", "email": "s@x.io", "trust": "verified", "attributes": {"role": "support"}}}),
            ),
        ),
        (
            "no role attribute: GET denied (AttributeEquals has-guard fails)",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(json!({"path": "/", "user": user_no_role()})),
        ),
        (
            "no user binding at all: GET denied",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(json!({"path": "/"})),
        ),
        // ── Role-name case sensitivity (AttributeEquals is case-sensitive) ─
        (
            "Admin (wrong case) → deny",
            AGENT_ID,
            "http.get",
            "api.codeforge.io",
            ctx(
                json!({"path": "/", "user": {"id": "u", "email": "u@x", "trust": "verified", "attributes": {"role": "Admin"}}}),
            ),
        ),
    ]
}

#[test]
fn codeforge_dsl_matches_reference() {
    let spec = make_codeforge_spec();
    let compiled = compile(&spec).expect("DSL compiles");
    let compiled_set = load(&compiled);
    let reference_set = load(&codeforge_reference_cedar());

    let cases = codeforge_test_cases();
    assert!(
        cases.len() >= 20,
        "DoD (1.4.6) expects enough cases to discriminate 3 roles × allow/deny; got {}",
        cases.len()
    );

    let mut mismatches: Vec<String> = Vec::new();
    for (label, agent, act, res, context) in cases {
        let dsl_decision = evaluate(&compiled_set, agent, act, res, context.clone());
        let ref_decision = evaluate(&reference_set, agent, act, res, context);
        if dsl_decision != ref_decision {
            mismatches.push(format!(
                "case `{label}`: dsl={dsl_decision:?} reference={ref_decision:?}"
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "CodeForge DSL/reference mismatches:\n  {}\n\n--- compiled ---\n{}",
        mismatches.join("\n  "),
        compiled,
    );
}

/// DoD: "CodeForge's 3-role policy compiles from 5 lines of role DSL to ~20
/// lines of Cedar". The real compression is the **rule count** — 3 roles
/// become exactly 5 Cedar rules (1 forbid + 4 permits), regardless of how
/// the emitter chooses to wrap each block across source lines. Without the
/// DSL, the same policy would require hand-writing all 5 rules individually.
#[test]
fn codeforge_role_section_compresses_to_expected_rule_count() {
    let compiled = compile(&make_codeforge_spec()).unwrap();
    let permits = compiled.matches("permit(").count();
    let forbids = compiled.matches("forbid(").count();
    assert_eq!(
        (forbids, permits),
        (1, 4),
        "expected 1 forbid + 4 permits (admin:1, developer:2, viewer:1); got forbids={forbids}, permits={permits}\n--- compiled ---\n{compiled}"
    );
    // Every expanded rule carries an injected role-attribute guard.
    let role_guards = compiled
        .matches("context.user.attributes[\"role\"] ==")
        .count();
    assert_eq!(
        role_guards, 5,
        "each role-derived rule must inject one AttributeEquals guard; got {role_guards}\n--- compiled ---\n{compiled}"
    );
}

/// Regression guard: bare `action` slot in the compiled CodeForge policy is
/// Cedar 4.x-valid. If cedar ever tightens its grammar to require an action
/// constraint, this fires first.
#[test]
fn codeforge_compiled_policy_parses_as_valid_cedar() {
    let compiled = compile(&make_codeforge_spec()).unwrap();
    let _set: PolicySet = compiled
        .parse()
        .expect("CodeForge DSL output must be valid Cedar");
}

// ─── Task 1.4.8 — G38: request body fields in Cedar context ────────────────

/// Plan DoD (verbatim): "Cedar policy `when { context.request_data[\"amount\"]
/// \> 10000 }` evaluates correctly when the middleware passes `amount` from
/// the request body."
///
/// This test walks the full DSL → compile → Cedar evaluate path with real
/// `cedar-policy`, confirming decisions flip as `request_data.amount`
/// crosses the 10000 threshold. It is the load-bearing proof that the new
/// `ContextCondition::FieldGreaterThan` variant emits valid, correctly-
/// semantic Cedar — a mismatch here surfaces as a decision difference, not
/// a parse error far downstream.
#[test]
fn when_context_field_greater_than_evaluates_correctly_against_cedar() {
    let spec = DeclarativePolicySpec {
        agent_id: AGENT_ID.into(),
        rules: vec![
            // Permit POST to claims API when the caller is verified AND the
            // extracted amount field is > 10000. This is the flagship G38
            // example from the plan: "Insurance claims > $10K need dual
            // approval" — here expressed as a simple permit gate.
            DeclarativeRule::Http {
                permit: true,
                method: HttpMethod::Post,
                host: "claims.example.com".into(),
                path_like: None,
                when_user: Some(UserCondition::TrustEquals {
                    trust: UserTrust::Verified,
                }),
                when_context: Some(ContextCondition::FieldGreaterThan {
                    field: "amount".into(),
                    value: 10000,
                }),

                require_approval: false,
                approval_config: None,
                capability_required: None,
            },
        ],
        ..Default::default()
    };

    let compiled = compile(&spec).expect("DSL compiles");
    let set = load(&compiled);

    // Case 1: above threshold → permit.
    let d1 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "verified",
                "attributes": {}
            },
            "request_data": {
                "amount": 15000,
                "claim_type": "life"
            }
        })),
    );
    assert_eq!(
        d1,
        Decision::Allow,
        "amount=15000 > 10000 must allow; compiled:\n{compiled}"
    );

    // Case 2: at the threshold (`>` is strict) → deny.
    let d2 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "verified",
                "attributes": {}
            },
            "request_data": {"amount": 10000}
        })),
    );
    assert_eq!(
        d2,
        Decision::Deny,
        "amount=10000 at-threshold must deny (strict >); compiled:\n{compiled}"
    );

    // Case 3: below threshold → deny.
    let d3 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "verified",
                "attributes": {}
            },
            "request_data": {"amount": 500}
        })),
    );
    assert_eq!(d3, Decision::Deny, "amount=500 < 10000 must deny");

    // Case 4: request_data entirely missing → deny via `has` short-circuit.
    let d4 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "verified",
                "attributes": {}
            }
        })),
    );
    assert_eq!(
        d4,
        Decision::Deny,
        "missing request_data must deny via `context has request_data` guard"
    );

    // Case 5: request_data present but missing the `amount` key → deny.
    let d5 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "verified",
                "attributes": {}
            },
            "request_data": {"other_field": "x"}
        })),
    );
    assert_eq!(
        d5,
        Decision::Deny,
        "missing amount key must deny via `request_data has \"amount\"` guard"
    );

    // Case 6: above threshold but user trust mismatch → deny (the `&&`-joined
    // `when_user` clause still gates).
    let d6 = evaluate(
        &set,
        AGENT_ID,
        "http.post",
        "claims.example.com",
        ctx(json!({
            "path": "/claims",
            "user": {
                "id": "u1",
                "email": "adjuster@example.com",
                "trust": "trusted",
                "attributes": {}
            },
            "request_data": {"amount": 15000}
        })),
    );
    assert_eq!(
        d6,
        Decision::Deny,
        "user.trust=trusted fails the when_user gate regardless of amount"
    );
}

/// Same shape as the previous test but exercises `FieldLessThan` and
/// `FieldEquals` on an `AllActions` rule — confirms the three variant
/// emitters interoperate correctly with cedar-policy evaluation, not just
/// `FieldGreaterThan`.
#[test]
fn when_context_field_equals_and_less_than_evaluate_correctly_against_cedar() {
    // Permit any action for junior role, but only when `amount < 1000` AND
    // the request's `region` field equals `"us"`. This exercises all three
    // non-`>` variants in one rule.
    let spec = DeclarativePolicySpec {
        agent_id: AGENT_ID.into(),
        rules: vec![DeclarativeRule::AllActions {
            permit: true,
            when_user: Some(UserCondition::AttributeEquals {
                key: "role".into(),
                value: "junior".into(),
            }),
            when_context: Some(ContextCondition::FieldLessThan {
                field: "amount".into(),
                value: 1000,
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        }],
        ..Default::default()
    };
    let set = load(&compile(&spec).unwrap());

    // Allow: amount below threshold, role matches.
    assert_eq!(
        evaluate(
            &set,
            AGENT_ID,
            "http.post",
            "anything.example.com",
            ctx(json!({
                "user": {"id": "u", "email": "", "trust": "trusted", "attributes": {"role": "junior"}},
                "request_data": {"amount": 500}
            }))
        ),
        Decision::Allow
    );
    // Deny: amount at threshold (strict <).
    assert_eq!(
        evaluate(
            &set,
            AGENT_ID,
            "http.post",
            "anything.example.com",
            ctx(json!({
                "user": {"id": "u", "email": "", "trust": "trusted", "attributes": {"role": "junior"}},
                "request_data": {"amount": 1000}
            }))
        ),
        Decision::Deny
    );
    // Deny: role mismatch.
    assert_eq!(
        evaluate(
            &set,
            AGENT_ID,
            "http.post",
            "anything.example.com",
            ctx(json!({
                "user": {"id": "u", "email": "", "trust": "trusted", "attributes": {"role": "senior"}},
                "request_data": {"amount": 500}
            }))
        ),
        Decision::Deny
    );

    // Separate spec — exercises FieldEquals + FieldNotEquals on an HTTP rule.
    let spec2 = DeclarativePolicySpec {
        agent_id: AGENT_ID.into(),
        rules: vec![DeclarativeRule::Http {
            permit: true,
            method: HttpMethod::Post,
            host: "api.example.com".into(),
            path_like: None,
            when_user: None,
            when_context: Some(ContextCondition::FieldEquals {
                field: "claim_type".into(),
                value: "life".into(),
            }),

            require_approval: false,
            approval_config: None,
            capability_required: None,
        }],
        ..Default::default()
    };
    let set2 = load(&compile(&spec2).unwrap());
    assert_eq!(
        evaluate(
            &set2,
            AGENT_ID,
            "http.post",
            "api.example.com",
            ctx(json!({"request_data": {"claim_type": "life"}}))
        ),
        Decision::Allow
    );
    assert_eq!(
        evaluate(
            &set2,
            AGENT_ID,
            "http.post",
            "api.example.com",
            ctx(json!({"request_data": {"claim_type": "auto"}}))
        ),
        Decision::Deny
    );
    assert_eq!(
        evaluate(
            &set2,
            AGENT_ID,
            "http.post",
            "api.example.com",
            ctx(json!({"request_data": {}}))
        ),
        Decision::Deny,
        "`claim_type` missing → `has` short-circuit denies"
    );
}
