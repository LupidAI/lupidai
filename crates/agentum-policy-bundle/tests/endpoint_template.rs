//! WS-MC-02 — integration coverage for the endpoint-mode default Cedar
//! template shipped alongside this crate.
//!
//! The unit tests under `src/templates.rs` exercise the string-substitution
//! contract. These integration tests pull in `cedar-policy` directly to
//! confirm the rendered output parses under the same Cedar version the
//! central API runs (`PolicyEngine::validate_policy_syntax` at
//! `crates/agentum-authz/src/policy.rs:1520`).
//!
//! Keeping this test next to the template (rather than in `agentum-api`)
//! means future template edits live in one crate boundary — the syntax gate
//! fires on `cargo test -p agentum-policy-bundle` even before the API picks
//! up the change.

use std::str::FromStr;

use cedar_policy::PolicySet;

use agentum_authz_core::validate_advice_annotations;
use agentum_policy_bundle::{
    render_endpoint_default_policy, upgrade_legacy_endpoint_default, ENDPOINT_FLOOR_CODES,
};

/// Cedar parses the rendered endpoint template into a non-empty PolicySet.
/// Pins the spec WS-MC-02 verification step 4 ("the rendered endpoint
/// template parses via `state.policy.validate_policy_syntax`").
#[test]
fn endpoint_template_renders_into_valid_cedar() {
    let agent_id = uuid::Uuid::new_v4().to_string();
    let rendered =
        render_endpoint_default_policy(&agent_id).expect("render must succeed for a valid UUID");

    let ps = PolicySet::from_str(&rendered).unwrap_or_else(|e| {
        panic!("endpoint template must parse as valid Cedar; got:\n{rendered}\nerror: {e}")
    });

    // The template contains exactly two permits (the LLM-layer permit and the
    // default shell tools' `tool:<tool>:*` opt-in, Task 2b back-compat) plus
    // the single R01 §3.4 floor forbid. The legacy `forbid process_exec` EDR
    // tripwire was removed when EDR-style controls became in-scope
    // (2026-06-12 owner decision); a default policy must not blanket-forbid a
    // now-in-scope action. Pin the shape so a future edit that re-adds a
    // stray clause is caught.
    let permits = ps
        .policies()
        .filter(|p| p.effect() == cedar_policy::Effect::Permit)
        .count();
    let forbids = ps
        .policies()
        .filter(|p| p.effect() == cedar_policy::Effect::Forbid)
        .count();
    assert_eq!(
        (permits, forbids),
        (2, 1),
        "endpoint template must contain two permits and the one floor forbid; \
         got {permits} permits / {forbids} forbids in:\n{rendered}",
    );
}

/// The rendered template substitutes the supplied agent UUID into the permit
/// clause. Belt-and-braces around the substitute-every-placeholder unit test
/// in `src/templates.rs` — confirms the parsed PolicySet's principal scope
/// matches the input id.
#[test]
fn endpoint_template_principal_is_bound_to_supplied_agent_id() {
    let agent_id = uuid::Uuid::new_v4().to_string();
    let rendered =
        render_endpoint_default_policy(&agent_id).expect("render must succeed for a valid UUID");
    let principal_uid = format!("Agentum::Agent::\"{agent_id}\"");
    assert!(
        rendered.matches(&principal_uid).count() >= 1,
        "rendered template must reference the agent UID in the permit; \
         got:\n{rendered}",
    );
}

/// OPEN-37 regression guard: the rendered endpoint template must pass
/// `validate_advice_annotations` — the exact load-time gate the central API
/// runs at every policy install boundary. A template that emits an `@advice`
/// directive whose prefix is missing from `KNOWN_ADVICE_PREFIXES` would fail
/// policy load in production; this test fails first, in this crate, without
/// needing agentum-api.
#[test]
fn endpoint_template_advice_passes_load_validation() {
    let agent_id = uuid::Uuid::new_v4().to_string();
    let rendered =
        render_endpoint_default_policy(&agent_id).expect("render must succeed for a valid UUID");
    let ps = PolicySet::from_str(&rendered)
        .unwrap_or_else(|e| panic!("endpoint template must parse as valid Cedar; error: {e}"));

    validate_advice_annotations(&ps, "test-tenant").unwrap_or_else(|e| {
        panic!(
            "endpoint template advice must pass load-time validation; \
             a directive prefix is missing from KNOWN_ADVICE_PREFIXES. error: {e}\nrendered:\n{rendered}"
        )
    });
}

// ─── R01 §3.4: the floor forbid, evaluated by real Cedar ────────────────────

/// Evaluate the rendered default template for `action_id` with the given
/// request context (JSON object, or `None` for an empty context). Returns
/// `true` when the decision is Allow.
fn default_allows(agent_id: &str, action_id: &str, context: Option<serde_json::Value>) -> bool {
    use cedar_policy::{
        Authorizer, Context, Decision, EntityId, EntityTypeName, EntityUid, Request,
    };

    let rendered = render_endpoint_default_policy(agent_id).expect("render");
    let ps = PolicySet::from_str(&rendered).expect("parse");
    let uid = |ty: &str, id: &str| {
        EntityUid::from_type_name_and_id(
            EntityTypeName::from_str(ty).expect("type name"),
            EntityId::new(id),
        )
    };
    let principal = uid("Agentum::Agent", agent_id);
    let action = uid("Agentum::Action", action_id);
    let resource = uid("Agentum::Resource", "*");
    let entities = agentum_authz_core::action_hierarchy_entities(&action).expect("hierarchy");
    let ctx = match context {
        Some(v) => Context::from_json_value(v, None).expect("context"),
        None => Context::empty(),
    };
    let req = Request::new(principal, action, resource, ctx, None).expect("request");
    Authorizer::new()
        .is_authorized(&req, &ps, &entities)
        .decision()
        == Decision::Allow
}

#[test]
fn floor_forbid_denies_every_floor_code_on_every_default_shell_tool() {
    let agent = uuid::Uuid::new_v4().to_string();
    for tool in ["bash", "Bash", "shell", "exec_command", "run_shell_command"] {
        for code in ENDPOINT_FLOOR_CODES {
            for action in [
                format!("tool:{tool}:kubectl:get"),
                format!("tool:{tool}:@ssm:cat"),
                format!("tool:{tool}:aws:ec2:describe-instances"),
            ] {
                let ctx = serde_json::json!({ "floor": ["other_code", code] });
                assert!(
                    !default_allows(&agent, &action, Some(ctx)),
                    "{action} with floor code {code} must be denied",
                );
            }
        }
    }
}

#[test]
fn floor_forbid_is_inert_without_floor_codes() {
    let agent = uuid::Uuid::new_v4().to_string();
    // Empty floor, unknown-only floor, missing key and empty context: the
    // default hatch still allows every analysable command (and nothing
    // errors).
    for ctx in [
        Some(serde_json::json!({ "floor": [] })),
        Some(serde_json::json!({ "floor": ["not_a_floor_code"] })),
        Some(serde_json::json!({ "tool": "bash" })),
        None,
    ] {
        for action in [
            "tool:bash:kubectl:get",
            "tool:bash:@ssm:cat",
            "tool:bash:aws:ssm:send-command",
            "tool:Bash:cat",
        ] {
            assert!(
                default_allows(&agent, action, ctx.clone()),
                "{action} {ctx:?}"
            );
        }
    }
    // Non-shell tool actions are never affected by the floor.
    let floor_ctx = Some(serde_json::json!({ "floor": ["sensitive_path"] }));
    assert!(default_allows(&agent, "tool:Read", floor_ctx));
}

/// Owner decision (R01): the analyzer's four advisory codes are NOT in the
/// default baseline, so a default device behaves exactly as before for
/// commands that only carry them (`ssh host`, editors, `ssh -L`, `psql -c
/// '\! id'`). Custom policies may forbid them.
#[test]
fn default_allows_advisory_only_floor_codes() {
    let agent = uuid::Uuid::new_v4().to_string();
    for code in [
        "interactive_remote",
        "interactive_program",
        "ssh_tunnel_or_exec",
        "db_client_escape",
    ] {
        for action in ["tool:bash:ssh", "tool:Bash:psql", "tool:bash:@ssm:vim"] {
            let ctx = serde_json::json!({ "floor": [code] });
            assert!(
                default_allows(&agent, action, Some(ctx)),
                "{action} with only the advisory code {code} must stay allowed"
            );
        }
    }
    // An advisory code next to a baseline code is still denied.
    let ctx = serde_json::json!({ "floor": ["interactive_program", "sensitive_path"] });
    assert!(!default_allows(&agent, "tool:bash:vim", Some(ctx)));
}

#[test]
fn default_denies_unanalyzable_even_with_empty_floor() {
    let agent = uuid::Uuid::new_v4().to_string();
    let ctx = Some(serde_json::json!({ "floor": [], "reasons": ["parse_error"] }));
    assert!(!default_allows(&agent, "tool:bash:@unanalyzable", ctx));
}

#[test]
fn floor_forbid_is_scoped_to_the_bound_agent() {
    let agent = uuid::Uuid::new_v4().to_string();
    let rendered = render_endpoint_default_policy(&agent).expect("render");
    assert!(rendered.matches(&agent).count() >= 3, "every rule is bound");
}

#[test]
fn upgrade_legacy_endpoint_default_is_exported_and_idempotent() {
    let agent = uuid::Uuid::new_v4().to_string();
    let current = render_endpoint_default_policy(&agent).expect("render");
    // The new rendering is not a legacy text; nothing to upgrade.
    assert_eq!(upgrade_legacy_endpoint_default(&current, &agent), None);
    // A v1 rendering (everything before the floor rule) upgrades to it.
    let cut = current.find("// Floor (R01").expect("floor section");
    let v1 = &current[..cut];
    assert_eq!(
        upgrade_legacy_endpoint_default(v1, &agent).as_deref(),
        Some(current.as_str())
    );
}

/// R23 §6: the endpoint default — the current rendering and the legacy v1
/// rendering an agent may still hold — validates against the generated
/// Cedar schema without an error, as central checks it on save
/// (`policy_validation_mode = enforce` refuses a policy with errors) and
/// every engine checks it on load.
#[test]
fn endpoint_template_validates_against_the_policy_schema() {
    use agentum_authz_core::{validate, SchemaOverlay};

    let agent = uuid::Uuid::new_v4().to_string();
    let current = render_endpoint_default_policy(&agent).expect("render");
    let cut = current.find("// Floor (R01").expect("floor section");
    let v1 = current[..cut].to_string();
    for (label, text) in [("current", current.as_str()), ("v1", v1.as_str())] {
        let diagnostics =
            validate(text, &SchemaOverlay::default()).expect("the validator itself runs");
        let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
        assert!(
            errors.is_empty(),
            "{label} endpoint default must validate: {errors:#?}"
        );
    }
}
