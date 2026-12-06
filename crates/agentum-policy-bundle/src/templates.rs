//! Cedar policy starter templates shipped with the bundle crate.
//!
//! Today this module owns exactly one template (plus its frozen previous
//! revision, see [`upgrade_legacy_endpoint_default`]): the endpoint-mode
//! default observe permit installed at endpoint-project create time by the
//! `apply_default_policy_profile_for_kind` writer in
//! `crates/agentum-api/src/routes/agents.rs`.
//!
//! The SDK-plane sibling (`render_default_observe_policy` in
//! `routes/agents.rs`) still lives in `agentum-api` because it reads a
//! workspace-root file (`policies/templates/default_observe_permit.cedar.tmpl`)
//! that predates this crate. Future cleanup may migrate it here for symmetry;
//! today only the endpoint template lives here.
//!
//! Substitution model: a single `<AGENT_ID>` token is replaced with the
//! caller-supplied agent UUID. The render helper validates the input is a
//! syntactically valid UUID so a malformed caller can't produce invalid
//! Cedar text. Cedar syntax is then re-validated at the install boundary
//! by `PolicyEngine::validate_policy_syntax`; this helper does not run
//! that check itself so unit tests can exercise the substitution without
//! constructing a `PolicyEngine`.

/// Embedded source of the endpoint default observe template.
///
/// Pinned at compile time via `include_str!` so the binary ships the
/// template inline; no filesystem lookup at runtime (matches how the bundle
/// puller embeds the manifest schema).
const ENDPOINT_DEFAULT_TEMPLATE: &str = include_str!("templates/endpoint_default.cedar");

/// Verbatim previous revision of the endpoint default template (before the
/// R01 §3.4 floor forbid). Frozen: only used to recognise un-edited stored
/// policies in [`upgrade_legacy_endpoint_default`]. Never edit
/// `endpoint_default_v1.cedar`.
const ENDPOINT_DEFAULT_TEMPLATE_V1: &str = include_str!("templates/endpoint_default_v1.cedar");

/// Floor codes (R01 §3.4) the endpoint default template's single `forbid`
/// matches against `context.floor`.
///
/// These reproduce the shell parser's historical hard refusals as data, so a
/// default device keeps today's protections; custom policies decide for
/// themselves. The order matches `templates/endpoint_default.cedar` (a unit
/// test pins that the two stay identical).
///
/// This is EXACTLY `agentum_llm_filter::LEGACY_FLOOR_CODES` (19 codes, same
/// order; a cross-crate test in agentum-shield-proxy pins it — this crate
/// does not depend on the analyzer). The analyzer's four advisory codes
/// (`interactive_remote`, `interactive_program`, `ssh_tunnel_or_exec`,
/// `db_client_escape`) have no counterpart in the historical refusals and are
/// NOT in the default baseline (owner decision: default devices behave
/// exactly as now).
pub const ENDPOINT_FLOOR_CODES: &[&str] = &[
    "kube_context_flag",
    "kube_credential_flag",
    "kube_file_input",
    "kube_raw",
    "kube_writes_local",
    "kube_url_arg",
    "sensitive_path",
    "output_redirect_file",
    "inline_code",
    "jq_hazard",
    "recursive_sensitive_root",
    "pager_risk",
    "git_output_or_extdiff",
    "exec_path",
    "stdin_inherited",
    "date_set_or_file_glob",
    "tail_plus",
    "grep_long_option",
    "dangerous_env",
];

/// Placeholder substituted by [`render_endpoint_default_policy`]. Kept as a
/// private const so the template file and renderer can't drift on the token
/// name.
const ENDPOINT_AGENT_ID_PLACEHOLDER: &str = "<AGENT_ID>";

/// Render the endpoint-mode default observe policy bound to `agent_id`.
///
/// Returns the Cedar source text with every `<AGENT_ID>` occurrence
/// replaced by the supplied UUID. Validates the input is a syntactically
/// valid UUID so a malformed caller can't produce invalid Cedar text.
///
/// Errors:
/// - `InvalidInput` when `agent_id` does not parse as a UUID.
///
/// Cedar syntax is re-validated by the caller via
/// `PolicyEngine::validate_policy_syntax` before the policy is persisted.
pub fn render_endpoint_default_policy(agent_id: &str) -> Result<String, std::io::Error> {
    uuid::Uuid::parse_str(agent_id).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("agent_id must be a UUID: {e}"),
        )
    })?;
    Ok(ENDPOINT_DEFAULT_TEMPLATE.replace(ENDPOINT_AGENT_ID_PLACEHOLDER, agent_id))
}

/// Normalise a policy text for the legacy comparison: CRLF becomes LF and
/// trailing whitespace at the end of the text is dropped. Nothing else is
/// tolerated, so any operator edit keeps the text from matching.
fn normalise_for_legacy_compare(text: &str) -> String {
    text.replace("\r\n", "\n").trim_end().to_string()
}

/// Central migration helper (R01 §3.4): if `policy_text` is the previous
/// (v1, pre-floor) rendering of the endpoint default template for
/// `agent_id`, return the NEW rendering to serve instead; otherwise `None`.
///
/// Only CRLF vs LF and trailing whitespace at the end of the text are
/// ignored. A policy an operator edited in any other way, a policy for a
/// different agent, or an `agent_id` that is not a UUID all yield `None`, so
/// custom policies are never rewritten.
pub fn upgrade_legacy_endpoint_default(policy_text: &str, agent_id: &str) -> Option<String> {
    uuid::Uuid::parse_str(agent_id).ok()?;
    let v1 = ENDPOINT_DEFAULT_TEMPLATE_V1.replace(ENDPOINT_AGENT_ID_PLACEHOLDER, agent_id);
    if normalise_for_legacy_compare(policy_text) != normalise_for_legacy_compare(&v1) {
        return None;
    }
    render_endpoint_default_policy(agent_id).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The template ships in source form with the placeholder intact —
    /// confirms the `include_str!` target points at the right file and the
    /// build did not pre-substitute anything.
    #[test]
    fn template_contains_placeholder_in_source_form() {
        assert!(
            ENDPOINT_DEFAULT_TEMPLATE.contains(ENDPOINT_AGENT_ID_PLACEHOLDER),
            "endpoint template must contain the <AGENT_ID> placeholder; \
             got: {ENDPOINT_DEFAULT_TEMPLATE}",
        );
    }

    /// The endpoint template must NOT carry the legacy `forbid process_exec`
    /// / `EDR_OUT_OF_SCOPE` tripwire. That clause was a vestige of the
    /// since-reversed "endpoint plane is prompt+tool+MCP only, never
    /// process_exec" cardinal rule; the 2026-06-12 owner decision made
    /// EDR-style controls (process-exec rules, device_process_rules,
    /// publish_process_rules) first-class product features, so a default
    /// policy must not blanket-forbid the now-in-scope action. The
    /// `EDR_OUT_OF_SCOPE` advice directive is also not in the central API's
    /// `KNOWN_ADVICE_PREFIXES` allowlist, so emitting it broke policy load
    /// outright (OPEN-37 regression). This test pins the removal so a future
    /// edit can't reintroduce either the obsolete forbid or the rejected
    /// advice directive.
    #[test]
    fn template_omits_legacy_edr_process_exec_tripwire() {
        assert!(
            !ENDPOINT_DEFAULT_TEMPLATE.contains("EDR_OUT_OF_SCOPE"),
            "endpoint template must not carry the obsolete EDR_OUT_OF_SCOPE advice \
             (rejected by KNOWN_ADVICE_PREFIXES; OPEN-37 regression)",
        );
        assert!(
            !ENDPOINT_DEFAULT_TEMPLATE.contains("process_exec"),
            "endpoint template must not blanket-forbid process_exec; EDR controls \
             are in-scope as of 2026-06-12 and governed by operator/capability policies",
        );
        // R01 §3.4: the single floor forbid is the only forbid allowed.
        assert_eq!(
            ENDPOINT_DEFAULT_TEMPLATE.matches("forbid (").count(),
            1,
            "endpoint default template carries exactly one forbid (the floor)",
        );
    }

    /// The LLM-layer permit must reference exactly the three canonical
    /// endpoint actions (prompt / tool / mcp). Anything else either narrows
    /// observability (missing action) or widens scope into EDR territory.
    #[test]
    fn template_permits_only_llm_layer_actions() {
        assert!(
            ENDPOINT_DEFAULT_TEMPLATE.contains("\"prompt\""),
            "endpoint template must permit the prompt action",
        );
        assert!(
            ENDPOINT_DEFAULT_TEMPLATE.contains("\"tool\""),
            "endpoint template must permit the tool action",
        );
        assert!(
            ENDPOINT_DEFAULT_TEMPLATE.contains("\"mcp\""),
            "endpoint template must permit the mcp action",
        );
    }

    /// Task 2b back-compat: every default shell tool name is opted into its
    /// `tool:<tool>:*` umbrella (shell sub-actions are not under `tool`).
    /// Keep in sync with `agentum_llm_filter::shell_parse::DEFAULT_SHELL_TOOLS`
    /// (cross-checked in shield-proxy's mitm tests).
    #[test]
    fn template_opts_default_shell_tools_into_command_hatch() {
        for tool in ["bash", "Bash", "shell", "exec_command", "run_shell_command"] {
            let action = format!("Agentum::Action::\"tool:{tool}:*\"");
            assert!(
                ENDPOINT_DEFAULT_TEMPLATE.contains(&action),
                "endpoint template must permit {action}",
            );
        }
    }

    /// Round-trip: substitution replaces every placeholder with the supplied
    /// agent UUID and leaves no `<AGENT_ID>` token behind.
    #[test]
    fn render_substitutes_every_placeholder() {
        let agent_id = uuid::Uuid::new_v4().to_string();
        let rendered = render_endpoint_default_policy(&agent_id)
            .expect("render must succeed for a valid UUID");
        assert!(
            rendered.contains(&agent_id),
            "rendered policy must contain the substituted agent id; got: {rendered}",
        );
        assert!(
            !rendered.contains(ENDPOINT_AGENT_ID_PLACEHOLDER),
            "rendered policy must not contain the raw placeholder; got: {rendered}",
        );
    }

    #[test]
    fn render_rejects_non_uuid_input() {
        let err = render_endpoint_default_policy("not-a-uuid")
            .expect_err("non-UUID input must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// The floor codes embedded in the Cedar text are exactly
    /// [`ENDPOINT_FLOOR_CODES`], in the same order.
    #[test]
    fn template_floor_list_matches_const() {
        let start = ENDPOINT_DEFAULT_TEMPLATE
            .find("containsAny([")
            .expect("floor containsAny present")
            + "containsAny([".len();
        let end = start
            + ENDPOINT_DEFAULT_TEMPLATE[start..]
                .find("])")
                .expect("floor list closed");
        let codes: Vec<&str> = ENDPOINT_DEFAULT_TEMPLATE[start..end]
            .split(',')
            .map(|c| c.trim().trim_matches('"'))
            .collect();
        assert_eq!(codes, ENDPOINT_FLOOR_CODES);
        assert_eq!(ENDPOINT_FLOOR_CODES.len(), 19);
        for advisory in [
            "interactive_remote",
            "interactive_program",
            "ssh_tunnel_or_exec",
            "db_client_escape",
        ] {
            assert!(
                !ENDPOINT_FLOOR_CODES.contains(&advisory),
                "advisory code {advisory} must not be in the default baseline"
            );
        }
    }

    #[test]
    fn template_floor_is_null_safe() {
        assert!(
            ENDPOINT_DEFAULT_TEMPLATE.contains("context has floor && context.floor.containsAny"),
            "floor rule must guard on `context has floor`",
        );
    }

    #[test]
    fn v1_template_is_the_old_text() {
        assert!(!ENDPOINT_DEFAULT_TEMPLATE_V1.contains("forbid ("));
        assert!(ENDPOINT_DEFAULT_TEMPLATE_V1.contains("tool:run_shell_command:*"));
        assert!(ENDPOINT_DEFAULT_TEMPLATE.starts_with(ENDPOINT_DEFAULT_TEMPLATE_V1));
    }

    fn v1_rendering(agent_id: &str) -> String {
        ENDPOINT_DEFAULT_TEMPLATE_V1.replace(ENDPOINT_AGENT_ID_PLACEHOLDER, agent_id)
    }

    #[test]
    fn upgrade_legacy_rewrites_exact_v1_rendering() {
        let id = uuid::Uuid::new_v4().to_string();
        let v1 = v1_rendering(&id);
        let new = upgrade_legacy_endpoint_default(&v1, &id).expect("v1 upgrades");
        assert_eq!(new, render_endpoint_default_policy(&id).unwrap());
        assert!(new.contains("floor"));
        // Idempotent: the new rendering is not itself a legacy text.
        assert_eq!(upgrade_legacy_endpoint_default(&new, &id), None);
    }

    #[test]
    fn upgrade_legacy_ignores_only_crlf_and_trailing_whitespace() {
        let id = uuid::Uuid::new_v4().to_string();
        let v1 = v1_rendering(&id);
        let want = render_endpoint_default_policy(&id).unwrap();
        let crlf = v1.replace('\n', "\r\n");
        assert_eq!(
            upgrade_legacy_endpoint_default(&crlf, &id),
            Some(want.clone())
        );
        let trailing = format!("{v1}\n\n  \t\n");
        assert_eq!(upgrade_legacy_endpoint_default(&trailing, &id), Some(want));
        // Any other edit (extra comment, leading blank, interior whitespace)
        // is a custom policy and is left alone.
        assert_eq!(
            upgrade_legacy_endpoint_default(&format!("// x\n{v1}"), &id),
            None
        );
        assert_eq!(
            upgrade_legacy_endpoint_default(&format!("\n{v1}"), &id),
            None
        );
        assert_eq!(
            upgrade_legacy_endpoint_default(&v1.replacen("action in", "action  in", 1), &id),
            None
        );
    }

    #[test]
    fn upgrade_legacy_requires_matching_agent_and_uuid() {
        let a = uuid::Uuid::new_v4().to_string();
        let b = uuid::Uuid::new_v4().to_string();
        assert_eq!(upgrade_legacy_endpoint_default(&v1_rendering(&a), &b), None);
        assert_eq!(
            upgrade_legacy_endpoint_default(&v1_rendering(&a), "nope"),
            None
        );
        assert_eq!(upgrade_legacy_endpoint_default("", &a), None);
    }
}
