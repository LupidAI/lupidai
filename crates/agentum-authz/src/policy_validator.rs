//! Schema-aware Cedar policy validation for an agent's identity schema.
//!
//! [`validate_policy_against_schema`] is a thin adapter over
//! [`agentum_authz_core::schema::validate`] (R23 §6.2): it turns the
//! agent's [`AgentSchema`] into a [`SchemaOverlay`] (its Cedar-bound
//! dimensions) and validates the policy against the generated `Agentum`
//! base schema plus that overlay.
//!
//! ## What changed with R23
//!
//! Before R23 this module built its own schema: five context keys and the
//! identity dimensions, in a `Lupid` namespace. Every shell fact
//! (`context.floor`, `context.remote`, …) was therefore an error for an
//! agent that had an identity schema, and a policy scoped to any namespace
//! validated although the engines only ever ask about `Agentum::`. Now:
//!
//! - the context is the one complete context every plane sends, so the
//!   shipped shell policies validate for every agent;
//! - an action outside `Agentum::Action` is the error `unknown_namespace`
//!   (such a rule can never match);
//! - diagnostics carry a `code` and the line and column in the submitted
//!   text;
//! - the enum dead-branch warning walks the policy's JSON form (no regex),
//!   so formatting no longer hides a comparison.
//!
//! ## Consumers
//!
//! - `lupid schema validate --agent-id <id>` — local CLI dry-run before push.
//! - `POST /api/v1/agents/:agent_id/schema/validate` — server-side dry-run.
//! - `POST /api/v1/tenants/:tid/policies/validate` — vendor-facing
//!   inline editor.
//!
//! New code should build a [`SchemaOverlay`] that also carries the agent's
//! tool descriptors and call [`agentum_authz_core::schema::validate`]
//! directly; this entry point only knows the identity dimensions.

use agentum_authz_core::schema::{self, OverlayDim, OverlayType, SchemaOverlay};
use agentum_identity_schema::{AgentSchema, CedarType};

pub use agentum_authz_core::schema::{DiagnosticSeverity, PolicyDiagnostic};

#[derive(Debug, thiserror::Error)]
pub enum ValidatorError {
    #[error("policy parse error: {0}")]
    Parse(String),
    #[error("schema construction error: {0}")]
    Schema(String),
}

/// The overlay an identity schema contributes: one entry per dimension
/// that has a Cedar binding (attribute, type, declared enum values).
/// Tool descriptors are not part of an identity schema; a caller that has
/// them adds them to the returned overlay.
pub fn overlay_from_agent_schema(schema: &AgentSchema) -> SchemaOverlay {
    let dimensions = schema
        .dimensions
        .iter()
        .filter_map(|dim| dim.cedar.as_ref())
        .map(|binding| OverlayDim {
            attribute: binding.attribute.clone(),
            ty: match binding.cedar_type {
                CedarType::String => OverlayType::String,
                CedarType::Long => OverlayType::Long,
                CedarType::Boolean => OverlayType::Bool,
            },
            enum_values: binding.enum_values.clone(),
        })
        .collect();
    SchemaOverlay {
        dimensions,
        descriptors: Vec::new(),
    }
}

/// Validate a Cedar policy text against an agent's identity schema.
///
/// Returns a (possibly empty) list of diagnostics. An empty `Ok(vec![])`
/// means the policy is well-formed, every action it names is one the
/// engines can ask about, and every `context.<X>` / `principal.<X>` it
/// reads is a fact of the request context or a schema-declared dimension,
/// with type agreement.
///
/// `Err(ValidatorError::Parse(_))` is returned only when `policy_text` is
/// not parseable Cedar at all (the message starts with `line:column`).
/// `Err(ValidatorError::Schema(_))` means the validator itself failed (the
/// generated base schema or the overlay could not be turned into a Cedar
/// schema), never that the policy is wrong.
///
/// ## Diagnostic mapping
///
/// - Each finding of Cedar's strict validator → one
///   `PolicyDiagnostic { severity: Error, code: <variant name>, … }`:
///   existence (`context.X` is not declared), type mismatch
///   (`context.tier == 5` where `tier: String`), an unguarded optional
///   attribute.
/// - `unknown_namespace` / `unknown_action` errors for the action scope.
/// - Warnings: `custom_action`, `untyped_argument`,
///   `facet_outside_family`, `enum_dead_branch`.
pub fn validate_policy_against_schema(
    policy_text: &str,
    schema: &AgentSchema,
) -> Result<Vec<PolicyDiagnostic>, ValidatorError> {
    let overlay = overlay_from_agent_schema(schema);
    let diagnostics = schema::validate(policy_text, &overlay)
        .map_err(|e| ValidatorError::Schema(e.to_string()))?;
    if let Some(syntax) = diagnostics.iter().find(|d| d.code == "syntax") {
        let at = match (syntax.line, syntax.column) {
            (Some(line), Some(column)) => format!("{line}:{column}: "),
            _ => String::new(),
        };
        return Err(ValidatorError::Parse(format!("{at}{}", syntax.message)));
    }
    Ok(diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_identity_schema::{
        AgentSchema, CedarBinding, CedarType, Dimension, PiiMode, Source, WhenMissing,
    };
    use std::collections::BTreeMap;

    // Minimal `Source` for tests — we only care that the dimension carries
    // a `cedar` binding; the resolution `Source` is irrelevant to the
    // Cedar-schema synthesis.
    fn ctx_source(path: &str) -> Source {
        Source::Context {
            path: path.to_string(),
        }
    }

    fn dim_with_cedar(
        name: &str,
        attribute: &str,
        cedar_type: CedarType,
        enum_values: Option<Vec<String>>,
    ) -> Dimension {
        Dimension {
            name: name.to_string(),
            source: ctx_source(name),
            scoping: false,
            identity_key: false,
            display: false,
            required: false,
            cedar: Some(CedarBinding {
                attribute: attribute.to_string(),
                cedar_type,
                enum_values,
            }),
            clickhouse: None,
            pii: PiiMode::None,
            when_missing: WhenMissing::Null,
        }
    }

    fn schema_with(dims: Vec<Dimension>) -> AgentSchema {
        AgentSchema {
            version: 1,
            scoping_dimension: None,
            dimensions: dims,
            enrichments: BTreeMap::new(),
            entity_types: vec![],
            acl_sources: vec![],
        }
    }

    fn permit_when(cond: &str) -> String {
        // An unscoped rule: it is checked against every action family.
        // (Before R23 this used `Lupid::Action::"invoke"`; the engines
        // only ask about `Agentum::` actions, so that scope is now the
        // error `unknown_namespace` — see `case_9`.)
        format!(
            r#"permit(
                principal,
                action,
                resource
            ) when {{ {cond} }};"#
        )
    }

    #[test]
    fn case_1_account_string_match() {
        let schema = schema_with(vec![dim_with_cedar(
            "account_id",
            "account",
            CedarType::String,
            None,
        )]);
        let policy = permit_when(r#"context.account == "acme""#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:?}");
    }

    #[test]
    fn case_2_missing_dimension_is_error() {
        let schema = schema_with(vec![]); // no `account` dimension
        let policy = permit_when(r#"context.account == "acme""#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "expected 1 error, got: {diags:?}");
        assert!(
            errors[0].message.contains("account"),
            "error message should mention context.account; got: {}",
            errors[0].message
        );
    }

    #[test]
    fn case_3_type_mismatch_is_error() {
        let schema = schema_with(vec![dim_with_cedar(
            "tier",
            "tier",
            CedarType::String,
            None,
        )]);
        // `5` is a Long literal; `context.tier` is declared String.
        let policy = permit_when("context.tier == 5");
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            !errors.is_empty(),
            "expected at least one type-mismatch error, got: {diags:?}"
        );
    }

    #[test]
    fn case_4_runtime_implicit_session_id_no_error() {
        let schema = schema_with(vec![]); // empty schema
        let policy = permit_when(r#"context.session_id == "abc""#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "session_id is runtime-implicit; expected no errors, got: {diags:?}"
        );
    }

    #[test]
    fn case_5_enum_dead_branch_warning() {
        let schema = schema_with(vec![dim_with_cedar(
            "environment",
            "environment",
            CedarType::String,
            Some(vec![
                "sandbox".to_string(),
                "dev".to_string(),
                "prod".to_string(),
            ]),
        )]);
        let policy = permit_when(r#"context.environment == "stage""#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .collect();
        assert_eq!(
            warnings.len(),
            1,
            "expected 1 dead-branch warning, got diags: {diags:?}"
        );
        assert!(
            warnings[0].message.contains("environment"),
            "warning should mention environment; got: {}",
            warnings[0].message
        );
        assert!(
            warnings[0].message.contains("stage"),
            "warning should mention literal 'stage'; got: {}",
            warnings[0].message
        );
        // And: no Cedar Errors should be raised — "stage" is type-compatible
        // (still a String), so the strict validator is silent. The enum
        // dead-branch check is the only thing that fires.
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "enum branch is type-compatible; expected no errors, got: {diags:?}"
        );
    }

    #[test]
    fn case_5b_enum_dead_branch_warning_reverse_form() {
        let schema = schema_with(vec![dim_with_cedar(
            "environment",
            "environment",
            CedarType::String,
            Some(vec![
                "sandbox".to_string(),
                "dev".to_string(),
                "prod".to_string(),
            ]),
        )]);
        let policy = permit_when(r#""stage" == context.environment"#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .collect();
        assert_eq!(
            warnings.len(),
            1,
            "expected 1 dead-branch warning from reverse form, got diags: {diags:?}"
        );
        assert!(
            warnings[0].message.contains("environment") && warnings[0].message.contains("stage"),
            "warning should mention attr + literal; got: {}",
            warnings[0].message
        );
    }

    #[test]
    fn case_7_tool_action_uid_is_accepted() {
        // A customer policy that scopes to `Agentum::Action::"tool:web_search"`
        // must validate: the action is declared for this validation.
        let schema = schema_with(vec![dim_with_cedar(
            "account_id",
            "account",
            CedarType::String,
            None,
        )]);
        let policy = r#"permit(
            principal,
            action == Agentum::Action::"tool:web_search",
            resource
        ) when { context.account == "acme" };"#;
        let diags = validate_policy_against_schema(policy, &schema).expect("should validate");
        assert!(
            diags.is_empty(),
            "policy with a tool action UID should validate clean; got: {diags:?}"
        );
    }

    #[test]
    fn case_8_action_in_list_is_accepted() {
        // `action in [Agentum::Action::"a", Agentum::Action::"b"]` — both
        // action ids are declared.
        let schema = schema_with(vec![]);
        let policy = r#"permit(
            principal,
            action in [Agentum::Action::"tool:read", Agentum::Action::"tool:write"],
            resource
        );"#;
        let diags = validate_policy_against_schema(policy, &schema).expect("should validate");
        assert!(
            diags.is_empty(),
            "policy with `action in [...]` should validate; got: {diags:?}"
        );
    }

    #[test]
    fn case_9_action_outside_agentum_namespace_is_an_error() {
        // R23: the engines build every request as `Agentum::Action::"…"`
        // (`pdp/src/engine.rs`, `authz/src/policy.rs::action_type`), so a
        // rule scoped to `Lupid::Action` or `Acme::Action` can never
        // match. Before R23 the validator accepted it silently.
        let schema = schema_with(vec![]);
        for namespace in ["Lupid", "Acme"] {
            let policy = format!(
                "permit(\n    principal,\n    action == {namespace}::Action::\"escalate\",\n    resource\n);"
            );
            let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == DiagnosticSeverity::Error)
                .collect();
            assert_eq!(errors.len(), 1, "{namespace}: {diags:?}");
            assert_eq!(errors[0].code, "unknown_namespace", "{namespace}");
            assert_eq!(errors[0].line, Some(3), "{namespace}");
        }
    }

    /// The 422 payload is a superset of the pre-R23 one: `severity`,
    /// `message` and `policy_id` are still there; `code`, `line` and
    /// `column` are new.
    #[test]
    fn diagnostic_payload_is_a_superset() {
        let schema = schema_with(vec![]);
        let policy = permit_when(r#"context.account == "acme""#);
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let json = serde_json::to_value(&diags[0]).expect("serialises");
        assert_eq!(json["severity"], "error");
        assert_eq!(json["policy_id"], "policy0");
        assert!(json["message"]
            .as_str()
            .is_some_and(|m| m.contains("account")));
        assert_eq!(json["code"], "UnsafeAttributeAccess");
        assert_eq!(json["line"], 5);
    }

    /// The enum lint no longer depends on how the comparison is laid out.
    #[test]
    fn case_5c_enum_dead_branch_survives_formatting() {
        let schema = schema_with(vec![dim_with_cedar(
            "environment",
            "environment",
            CedarType::String,
            Some(vec!["prod".to_string(), "dev".to_string()]),
        )]);
        let policy = permit_when("context\n  .environment\n  ==\n  \"stage\"");
        let diags = validate_policy_against_schema(&policy, &schema).expect("should validate");
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .collect();
        assert_eq!(warnings.len(), 1, "{diags:?}");
        assert_eq!(warnings[0].code, "enum_dead_branch");
    }

    /// R23 repro (written first): an agent WITH a live identity schema and
    /// the shipped shell policy. Before R23 the synthetic schema declared
    /// five context keys in a `Lupid` namespace, so every shell fact
    /// (`context.floor`, `context.remote`, …) was an error and the save
    /// answered 422.
    #[test]
    fn schema_agent_accepts_shell_policy() {
        let schema = schema_with(vec![dim_with_cedar(
            "account_id",
            "account",
            CedarType::String,
            None,
        )]);
        let policy = include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");
        let diags = validate_policy_against_schema(policy, &schema).expect("should validate");
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "the shipped shell policy must validate for an agent with an identity schema; got {} errors, first: {:?}",
            errors.len(),
            errors.first()
        );
    }

    #[test]
    fn case_6_malformed_cedar_is_parse_err() {
        let schema = schema_with(vec![]);
        let err = validate_policy_against_schema("this is not cedar at all <<<", &schema)
            .expect_err("malformed cedar must error");
        match err {
            ValidatorError::Parse(_) => {}
            ValidatorError::Schema(s) => panic!("expected Parse error, got Schema({s})"),
        }
    }
}
