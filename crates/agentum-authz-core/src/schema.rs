//! Schema validation of Cedar policies (R23 §6.2) and the load-time
//! rewrite of canonical action scopes (R23 §1.3).
//!
//! # What is checked
//!
//! [`validate`] type-checks a policy text against the Cedar schema that
//! `agentum-policy-model` generates from the fact model, extended for this
//! one validation with:
//!
//! - **the actions the policy names.** Every id in an action scope is
//!   classified by the action vocabulary and declared with the ancestors
//!   [`ancestor_edges`] gives a request, so `action in …` means in the
//!   check what it means in the engines.
//! - **a context type per action.** `context.arguments` is typed from the
//!   tool's descriptor, `context.flag_values` from the program's option
//!   table. Everything else is the one complete context every plane sends
//!   (R23 D3), so an unscoped rule is checked on every family.
//! - **the overlay**: the agent's identity dimensions (on `context` and,
//!   for string dimensions, on the principal) and its tool descriptors.
//!
//! A policy that passes can not hit a type error or a missing attribute at
//! run time, which is what makes R21's "an erroring forbid denies"
//! unreachable for validated policy sets.
//!
//! # Diagnostics
//!
//! Every finding is a [`PolicyDiagnostic`] with a `code`, a severity and
//! the line and column in the submitted text. Codes of Cedar's own
//! validator are its variant names (`UnsafeAttributeAccess`,
//! `UnexpectedType`, …); the codes of this module are snake_case:
//!
//! | Code | Severity | Meaning |
//! |---|---|---|
//! | `syntax` | error | the text does not parse |
//! | `unknown_namespace` | error | an action that is not `Agentum::Action::"…"`: the engines ask about `Agentum::` only, so the rule can never match |
//! | `unknown_action` | error | an action id that does not fit the grammar |
//! | `custom_action` | warning | an id outside the vocabulary (`invoke`, SDK-defined ids): accepted, not checked against a family |
//! | `untyped_argument` | warning | `context.arguments has k` / `context.flag_values has k` where no action in scope declares `k`: legal, but what follows is not type-checked |
//! | `unknown_attribute` | warning | only without an overlay: a top-level `context.<x>` / `principal.<x>` the base schema does not know (it may be an identity dimension) |
//! | `facet_outside_family` | warning | the rule reads a fact no request in its scope fills |
//! | `needs_engine` | warning or error | the rule needs an engine built with R23 and an older one is bound |
//! | `enum_dead_branch` | warning | a dimension is compared with a value outside its declared enum |
//!
//! No regex anywhere: the lints walk the policy's JSON form.
//!
//! # Empty set literals
//!
//! Cedar's strict validation refuses `[]` (it has no element type), and
//! the shipped policies compare with it (`context.env == []`). Such a
//! policy is checked a second time in a form that types the same way
//! (`x == []` as `x.isEmpty()`, `[].containsAll(x)` as `x.isEmpty()`, …),
//! and that second check is the verdict for it. An empty set in a place
//! with no such form stays an `EmptySetForbidden` error.
//!
//! # Cost
//!
//! Cedar type-checks a rule once per action its scope covers. A rule that
//! does not read `action` types the same for every action whose context
//! type is the same, so such rules are checked once per context type they
//! can tell apart, against a context type cut down to the attributes they
//! read (see `Layout`). The findings are those of the per-action check
//! (`coalesced_layout_finds_what_the_per_action_check_finds`). Validating
//! `sre-agent.cedar` takes about 60 ms in a release build, about half of it
//! Cedar parsing the text twice (once for the checked policies with their
//! source positions, once for their JSON form).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::OnceLock;

use agentum_policy_model::action::{
    ancestor_edges, classify, id_kind, is_canonical_only, parse_canonical_mcp, tool_name,
    unescape_tool_name, validate_action_id, ActionIdError, ActionInfo, Family, IdKind,
};
use agentum_policy_model::context::{is_reserved_key, CONTEXT_FIELDS};
use agentum_policy_model::descriptor::{CedarArgType, DescriptorSet, ToolDescriptor};
use agentum_policy_model::facet::{Field, Ty};
use agentum_policy_model::program::{spec_for, ProgramSpec, PROGRAM_SPECS};
use agentum_policy_model::schema_gen::{CEDARSCHEMA, NAMESPACE, SCHEMA_VERSION};
use cedar_policy::{
    ActionConstraint, EntityUid, Policy, PolicyId, PolicySet, Schema, SchemaFragment, Validator,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Entity type of every action the engines ask about.
const ACTION_TYPE: &str = "Agentum::Action";
/// Attributes of the principal the engines own; a dimension never
/// replaces them (mirrors `entities::RESERVED_PRINCIPAL_ATTRS`).
const RESERVED_PRINCIPAL_ATTRS: &[&str] = &[
    "capabilities",
    "declared_tools",
    "status",
    "customer_id",
    "governance_posture",
];
/// Prefix of the representative request action declared for a group or a
/// canonical id (`~` cannot occur in a real id).
const REPRESENTATIVE_PREFIX: &str = "~";
/// First policy-model version whose engines know the R23 vocabulary and
/// facts.
const R23_MODEL_VERSION: u32 = 3;

/// How a failed validation is treated (tenant setting
/// `policy_validation_mode`; bundle field `policy_validation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationMode {
    /// Nothing is validated.
    Off,
    /// Diagnostics are reported; the policy is saved and loaded.
    #[default]
    Warn,
    /// A policy with an error is refused at save and at load.
    Enforce,
}

impl ValidationMode {
    /// `off` | `warn` | `enforce`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ValidationMode::Off => "off",
            ValidationMode::Warn => "warn",
            ValidationMode::Enforce => "enforce",
        }
    }

    /// Parse a setting value (case-insensitive, surrounding space
    /// ignored). `None` for anything else: the caller keeps its default.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(ValidationMode::Off),
            "warn" => Some(ValidationMode::Warn),
            "enforce" => Some(ValidationMode::Enforce),
            _ => None,
        }
    }
}

/// Cedar type of an identity dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum OverlayType {
    /// String.
    #[default]
    String,
    /// Long.
    Long,
    /// Bool.
    #[serde(alias = "Boolean")]
    Bool,
}

/// One identity dimension of the agent.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OverlayDim {
    /// Cedar attribute name (`account`).
    pub attribute: String,
    /// Its type.
    #[serde(rename = "type", default)]
    pub ty: OverlayType,
    /// Declared values of an enum dimension (for `enum_dead_branch`).
    #[serde(
        rename = "enum",
        alias = "enum_values",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enum_values: Option<Vec<String>>,
}

/// What one agent adds to the base schema: its identity dimensions and its
/// tool descriptors (the bundle fields `schema_overlay` and
/// `tool_descriptors`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SchemaOverlay {
    /// Identity dimensions.
    #[serde(default)]
    pub dimensions: Vec<OverlayDim>,
    /// Tool descriptors that are not built in.
    #[serde(default)]
    pub descriptors: Vec<ToolDescriptor>,
}

/// Severity of a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    /// The policy is refused in `enforce` mode.
    Error,
    /// Reported; never refuses a policy.
    Warning,
}

/// One finding about a policy text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiagnostic {
    /// Error or warning.
    pub severity: DiagnosticSeverity,
    /// Stable machine-readable code (see the module docs).
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Cedar id of the policy (`policy0`, …), when the finding is about
    /// one policy.
    pub policy_id: Option<String>,
    /// 1-based line in the validated text.
    pub line: Option<u32>,
    /// 1-based column (in characters).
    pub column: Option<u32>,
    /// Line where the flagged text ends.
    pub end_line: Option<u32>,
    /// Column just past the flagged text.
    pub end_column: Option<u32>,
    /// What to do about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl PolicyDiagnostic {
    /// Is this an error?
    pub fn is_error(&self) -> bool {
        self.severity == DiagnosticSeverity::Error
    }
}

/// Does `diagnostics` hold at least one error?
pub fn has_errors(diagnostics: &[PolicyDiagnostic]) -> bool {
    diagnostics.iter().any(PolicyDiagnostic::is_error)
}

/// A failure of the validator itself (never of the policy).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The generated base schema did not parse (a build defect; the
    /// `schema_gate` test of `agentum-policy-model` guards it).
    #[error("policy schema: base schema: {0}")]
    Base(String),
    /// The schema for this validation could not be built.
    #[error("policy schema: effective schema: {0}")]
    Build(String),
    /// A policy could not be rewritten by [`normalize_action_scopes`].
    #[error("policy schema: action scope rewrite: {0}")]
    Normalize(String),
}

/// What the caller knows beyond the policy text and the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidateOptions {
    /// Policy-model version of the oldest engine bound to the agent
    /// (`None` = not known, or every engine is current). Below 3,
    /// `needs_engine` is reported for a policy that needs R23.
    pub oldest_engine_model: Option<u32>,
    /// `needs_engine` is an error (the caller is in `enforce` mode).
    pub needs_engine_is_error: bool,
    /// No overlay is known for the agent: a top-level `context.<x>` /
    /// `principal.<x>` the base schema does not declare may be an
    /// identity dimension, so it is the warning `unknown_attribute`
    /// instead of an error.
    pub lenient_unknown_attributes: bool,
}

/// The base schema, parsed once.
#[derive(Debug)]
pub struct PolicySchema {
    /// JSON form of `agentum.cedarschema`.
    base: Value,
}

impl PolicySchema {
    /// The base schema generated by `agentum-policy-model`.
    pub fn base() -> Result<&'static PolicySchema, SchemaError> {
        static BASE: OnceLock<Result<PolicySchema, SchemaError>> = OnceLock::new();
        BASE.get_or_init(|| {
            let (fragment, _warnings) = SchemaFragment::from_cedarschema_str(CEDARSCHEMA)
                .map_err(|e| SchemaError::Base(e.to_string()))?;
            let base = fragment
                .to_json_value()
                .map_err(|e| SchemaError::Base(e.to_string()))?;
            if base.get(NAMESPACE).and_then(Value::as_object).is_none() {
                return Err(SchemaError::Base(format!(
                    "namespace `{NAMESPACE}` is missing"
                )));
            }
            Ok(PolicySchema { base })
        })
        .as_ref()
        .map_err(Clone::clone)
    }

    /// Version of the schema (the context version it describes).
    pub const fn version() -> u32 {
        SCHEMA_VERSION
    }

    /// The JSON schema for an agent: the base plus the overlay's
    /// dimensions. (Descriptors type `context.arguments` per action, so
    /// they only show in a validation.)
    pub fn json_for(&self, overlay: &SchemaOverlay) -> Result<Value, SchemaError> {
        let mut root = self.base.clone();
        apply_dimensions(&mut root, overlay)?;
        Ok(root)
    }

    /// The Cedar schema for an agent (see [`Self::json_for`]): what a
    /// built context is checked against in the conformance tests.
    pub fn cedar_schema(&self, overlay: &SchemaOverlay) -> Result<Schema, SchemaError> {
        Schema::from_json_value(self.json_for(overlay)?)
            .map_err(|e| SchemaError::Build(e.to_string()))
    }
}

// ─── Source positions ──────────────────────────────────────────────────

/// The validated text and where each of its statements is.
struct Source<'a> {
    text: &'a str,
    /// Byte span `(start, end)` of each policy or template, in order.
    /// `PolicySet::from_str` names them `policy0`, `policy1`, … in the
    /// same order.
    statements: Vec<(usize, usize)>,
}

impl<'a> Source<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            statements: statement_spans(text),
        }
    }

    /// Span of the statement Cedar named `policy_id`.
    fn statement(&self, policy_id: &str) -> Option<(usize, usize)> {
        let index: usize = policy_id.strip_prefix("policy")?.parse().ok()?;
        self.statements.get(index).copied()
    }

    /// Span of the first of `needles` found inside the statement, else
    /// the first token of the statement.
    fn locate(&self, policy_id: &str, needles: &[String]) -> Option<(usize, usize)> {
        let (start, end) = self.statement(policy_id)?;
        let slice = self.text.get(start..end)?;
        for needle in needles {
            if needle.is_empty() {
                continue;
            }
            if let Some(at) = slice.find(needle.as_str()) {
                return Some((start + at, start + at + needle.len()));
            }
        }
        let first = slice
            .find(|c: char| c.is_whitespace() || c == '(')
            .unwrap_or(slice.len());
        Some((start, start + first))
    }
}

/// Byte span of every statement of a Cedar policy text: from its first
/// character (an annotation or `permit` / `forbid`) to just past its `;`.
/// Comments and string literals are skipped, so a `;` inside either does
/// not end a statement.
fn statement_spans(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            if start.is_none() {
                start = Some(i);
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if start.is_none() {
            start = Some(i);
        }
        if b == b';' {
            if let Some(s) = start.take() {
                spans.push((s, i + 1));
            }
        }
        i += 1;
    }
    if let Some(s) = start {
        // An unterminated last statement (the parser already refused it).
        spans.push((s, bytes.len()));
    }
    spans
}

/// 1-based line and column (in characters) of a byte offset.
fn line_col(text: &str, offset: usize) -> (u32, u32) {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    let before = &text[..at];
    let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |tail| tail.chars().count())
        + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(column).unwrap_or(u32::MAX),
    )
}

fn diagnostic(
    severity: DiagnosticSeverity,
    code: &str,
    message: String,
    policy_id: Option<&str>,
    span: Option<(usize, usize)>,
    text: &str,
    hint: Option<&str>,
) -> PolicyDiagnostic {
    let (start, end) = match span {
        Some((s, e)) => (Some(line_col(text, s)), Some(line_col(text, e.max(s)))),
        None => (None, None),
    };
    PolicyDiagnostic {
        severity,
        code: code.to_string(),
        message,
        policy_id: policy_id.map(str::to_string),
        line: start.map(|p| p.0),
        column: start.map(|p| p.1),
        end_line: end.map(|p| p.0),
        end_column: end.map(|p| p.1),
        hint: hint.map(str::to_string),
    }
}

/// First labelled span of a Cedar diagnostic, as `(start, end)` bytes.
fn first_label(d: &dyn miette::Diagnostic) -> Option<(usize, usize)> {
    let label = d.labels()?.next()?;
    let start = label.offset();
    Some((start, start + label.len()))
}

// ─── The policy as data ────────────────────────────────────────────────

/// One read of a fact in a policy condition.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Access {
    /// `true` for `x has k`, `false` for `x.k` / `x["k"]`.
    has: bool,
    /// `context` or `principal`.
    root: &'static str,
    /// Attribute path below the root.
    path: Vec<String>,
}

/// A comparison of a top-level context attribute with a string literal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StringEquality {
    attribute: String,
    literal: String,
}

/// One policy or template of the set.
struct Statement {
    id: String,
    /// Ids in the action scope that are `Agentum::Action` ids. Empty with
    /// `any = true` for an unscoped rule.
    actions: Vec<String>,
    /// The scope is `action` (every action).
    any: bool,
    /// The scope is `action == X`.
    eq: bool,
    /// The condition reads the `action` variable (`action == …` /
    /// `action in …` in a `when` or `unless`): its typing can depend on
    /// which action of the scope is asked about, so it is checked once
    /// per action (see [`Layout`]).
    reads_action: bool,
    /// The condition uses `context` other than to read an attribute of it
    /// (`context == …`): it may depend on every attribute.
    whole_context: bool,
    accesses: Vec<Access>,
    equalities: Vec<StringEquality>,
}

/// `context` / `principal` and the attribute path of an access chain.
fn access_path(node: &Value) -> Option<(&'static str, Vec<String>)> {
    let obj = node.as_object()?;
    if let Some(var) = obj.get("Var").and_then(Value::as_str) {
        return match var {
            "context" => Some(("context", Vec::new())),
            "principal" => Some(("principal", Vec::new())),
            _ => None,
        };
    }
    let get = obj.get(".")?.as_object()?;
    let (root, mut path) = access_path(get.get("left")?)?;
    path.push(get.get("attr")?.as_str()?.to_string());
    Some((root, path))
}

fn collect_accesses(
    node: &Value,
    accesses: &mut Vec<Access>,
    equalities: &mut Vec<StringEquality>,
) {
    match node {
        Value::Object(obj) => {
            for (op, has) in [(".", false), ("has", true)] {
                let Some(inner) = obj.get(op).and_then(Value::as_object) else {
                    continue;
                };
                let (Some(left), Some(attr)) =
                    (inner.get("left"), inner.get("attr").and_then(Value::as_str))
                else {
                    continue;
                };
                if let Some((root, mut path)) = access_path(left) {
                    path.push(attr.to_string());
                    accesses.push(Access { has, root, path });
                }
            }
            if let Some(eq) = obj.get("==").and_then(Value::as_object) {
                let sides = [
                    (eq.get("left"), eq.get("right")),
                    (eq.get("right"), eq.get("left")),
                ];
                for (attr_side, literal_side) in sides {
                    let (Some(a), Some(l)) = (attr_side, literal_side) else {
                        continue;
                    };
                    let literal = l.get("Value").and_then(Value::as_str);
                    if let (Some(("context", path)), Some(literal)) = (access_path(a), literal) {
                        if let [attribute] = path.as_slice() {
                            equalities.push(StringEquality {
                                attribute: attribute.clone(),
                                literal: literal.to_string(),
                            });
                        }
                    }
                }
            }
            for value in obj.values() {
                collect_accesses(value, accesses, equalities);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_accesses(item, accesses, equalities);
            }
        }
        _ => {}
    }
}

fn statement_of(
    id: &str,
    action: ActionConstraint,
    json: Option<Value>,
) -> (Statement, Vec<EntityUid>) {
    let eq = matches!(action, ActionConstraint::Eq(_));
    let uids: Vec<EntityUid> = match action {
        ActionConstraint::Any => Vec::new(),
        ActionConstraint::Eq(uid) => vec![uid],
        ActionConstraint::In(uids) => uids,
    };
    let mut accesses = Vec::new();
    let mut equalities = Vec::new();
    let conditions = json.as_ref().and_then(|j| j.get("conditions"));
    if let Some(conditions) = conditions {
        collect_accesses(conditions, &mut accesses, &mut equalities);
    }
    // No JSON form (it could not be produced): assume the worst, the
    // per-action check is always right.
    let (reads_action, whole_context) = match &json {
        Some(_) => (
            conditions.is_some_and(|c| reads_var(c, "action")),
            conditions.is_some_and(|c| reads_var_whole(c, "context")),
        ),
        None => (true, true),
    };
    (
        Statement {
            id: id.to_string(),
            actions: Vec::new(),
            any: uids.is_empty(),
            eq,
            reads_action,
            whole_context,
            accesses,
            equalities,
        },
        uids,
    )
}

/// How the rules of one validation are checked (see [`Layout`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    /// Read neither `action` nor a per-action context attribute.
    Blind,
    /// Read `context.arguments` or `context.flag_values`, not `action`.
    ByType,
    /// Read `action`.
    ByAction,
}

impl Statement {
    /// Does the rule read `context.<attribute>` (or test `context has
    /// <attribute>`)?
    fn reads_context(&self, attribute: &str) -> bool {
        self.whole_context
            || self
                .accesses
                .iter()
                .any(|a| a.root == "context" && a.path.first().is_some_and(|p| p == attribute))
    }
}

/// Does the JSON form of an expression use the variable `name` other than
/// as the record of an attribute read (`name.k`, `name has k`)?
fn reads_var_whole(node: &Value, name: &str) -> bool {
    match node {
        Value::Object(obj) => {
            if obj.get("Var").and_then(Value::as_str) == Some(name) {
                return true;
            }
            obj.iter().any(|(key, value)| {
                let access = key == "." || key == "has";
                match value.as_object() {
                    Some(inner) if access => inner.iter().any(|(k, v)| {
                        let is_record =
                            k == "left" && v.get("Var").and_then(Value::as_str) == Some(name);
                        !is_record && reads_var_whole(v, name)
                    }),
                    _ => reads_var_whole(value, name),
                }
            })
        }
        Value::Array(items) => items.iter().any(|v| reads_var_whole(v, name)),
        _ => false,
    }
}

/// Does the JSON form of an expression read the variable `name`?
fn reads_var(node: &Value, name: &str) -> bool {
    match node {
        Value::Object(obj) => {
            obj.get("Var").and_then(Value::as_str) == Some(name)
                || obj.values().any(|v| reads_var(v, name))
        }
        Value::Array(items) => items.iter().any(|v| reads_var(v, name)),
        _ => false,
    }
}

// ─── The effective schema ──────────────────────────────────────────────

/// The per-action part of a context type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Shape {
    /// Type of `context.arguments` (every attribute optional).
    arguments: BTreeMap<String, CedarArgType>,
    /// Index into [`PROGRAM_SPECS`] of the table `context.flag_values` is
    /// typed with; `None` = the union of every table.
    spec: Option<usize>,
}

impl Shape {
    fn declares_argument(&self, key: &str) -> bool {
        self.arguments.contains_key(key)
    }

    fn declares_flag(&self, key: &str) -> bool {
        match self.spec.and_then(|i| PROGRAM_SPECS.get(i)) {
            Some(spec) => spec.has_value_flag(key),
            None => PROGRAM_SPECS.iter().any(|s| s.has_value_flag(key)),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ActionDecl {
    member_of: BTreeSet<String>,
    /// Index into `Plan::shapes` of the context of a request with this
    /// action; `None` = a group that is never requested.
    applies: Option<usize>,
}

/// The actions and context types one validation adds to the base schema.
struct Plan<'d> {
    descriptors: &'d DescriptorSet,
    shapes: Vec<Shape>,
    actions: BTreeMap<String, ActionDecl>,
    /// Shape a rule scoped to each named id is checked with.
    scope_shape: BTreeMap<String, usize>,
}

impl<'d> Plan<'d> {
    fn new(descriptors: &'d DescriptorSet) -> Self {
        Self {
            descriptors,
            // Shape 0 is the base context.
            shapes: vec![Shape::default()],
            actions: BTreeMap::new(),
            scope_shape: BTreeMap::new(),
        }
    }

    fn shape_index(&mut self, shape: Shape) -> usize {
        if let Some(i) = self.shapes.iter().position(|s| *s == shape) {
            return i;
        }
        self.shapes.push(shape);
        self.shapes.len() - 1
    }

    /// Arguments of a call of the tool `name` (an exact-name descriptor).
    fn arguments_of_tool(&self, name: &str) -> BTreeMap<String, CedarArgType> {
        self.descriptors
            .resolve(name, None)
            .map(ToolDescriptor::cedar_args)
            .unwrap_or_default()
    }

    /// The context shape of a request whose action is (or is under) `id`.
    fn shape_for(&mut self, id: &str, info: &ActionInfo) -> usize {
        let shape = match info.family {
            Family::Program | Family::Unanalyzable => Shape {
                // Every request of a shell call carries the call's
                // arguments, so they are typed by the shell tool.
                arguments: info
                    .shell
                    .as_deref()
                    .map(|shell| self.arguments_of_tool(shell))
                    .unwrap_or_default(),
                spec: info.bin.as_deref().and_then(|bin| {
                    let spec: &ProgramSpec = spec_for(bin)?;
                    PROGRAM_SPECS.iter().position(|s| std::ptr::eq(s, spec))
                }),
            },
            Family::Tool | Family::McpTool => {
                let arguments = match parse_canonical_mcp(id) {
                    // A canonical id is typed by the descriptor of that
                    // very MCP tool, never by a name-matched one: a wire
                    // name is not the bare tool name.
                    Some(identity) => self
                        .descriptors
                        .resolve(&identity.tool, Some(&identity))
                        .filter(|d| d.matcher.mcp.is_some())
                        .map(ToolDescriptor::cedar_args)
                        .unwrap_or_default(),
                    None => tool_name(id)
                        .map(|name| self.arguments_of_tool(&unescape_tool_name(name)))
                        .unwrap_or_default(),
                };
                Shape {
                    arguments,
                    spec: None,
                }
            }
            _ => Shape::default(),
        };
        self.shape_index(shape)
    }

    /// Declare `id` and every ancestor a request with that action has.
    fn declare_chain(&mut self, id: &str) {
        self.actions.entry(id.to_string()).or_default();
        for (child, parent) in ancestor_edges(id, None) {
            self.actions.entry(parent.clone()).or_default();
            self.actions
                .entry(child)
                .or_default()
                .member_of
                .insert(parent);
        }
    }

    /// Declare an id a policy names in an action scope, with the context
    /// type a rule scoped to it is checked against.
    fn declare(&mut self, id: &str) {
        let info = classify(id);
        let kind = id_kind(id);
        self.declare_chain(id);
        let shape = self.shape_for(id, &info);
        self.scope_shape.insert(id.to_string(), shape);
        match kind {
            IdKind::Request | IdKind::Malformed | IdKind::Canonical => {
                // A canonical id is never requested, but `action == <it>`
                // is rewritten to `action in [<it>]` at load: typing the
                // id itself checks the rule either way.
                if let Some(decl) = self.actions.get_mut(id) {
                    decl.applies = Some(shape);
                }
            }
            IdKind::Group => {
                // A group is declared without a context, plus one
                // representative member so the rule is checked against a
                // real request shape.
                let representative = format!("{REPRESENTATIVE_PREFIX}{id}");
                let decl = self.actions.entry(representative).or_default();
                decl.member_of.insert(id.to_string());
                decl.applies = Some(shape);
            }
        }
    }
}

fn record_mut<'a>(
    value: &'a mut Value,
    path: &[&str],
) -> Result<&'a mut Map<String, Value>, SchemaError> {
    let mut at = value;
    for key in path {
        at = at
            .get_mut(*key)
            .ok_or_else(|| SchemaError::Base(format!("`{}` is missing", path.join("."))))?;
    }
    at.as_object_mut()
        .ok_or_else(|| SchemaError::Base(format!("`{}` is not an object", path.join("."))))
}

fn optional(mut ty: Value) -> Value {
    if let Some(obj) = ty.as_object_mut() {
        obj.insert("required".to_string(), Value::Bool(false));
    }
    ty
}

fn set_of(element: &str) -> Value {
    json!({ "type": "Set", "element": { "type": element } })
}

fn argument_type(ty: &CedarArgType) -> Value {
    match ty {
        CedarArgType::String => json!({ "type": "String" }),
        CedarArgType::Long => json!({ "type": "Long" }),
        CedarArgType::Bool => json!({ "type": "Boolean" }),
        CedarArgType::SetString => set_of("String"),
        CedarArgType::SetLong => set_of("Long"),
        CedarArgType::Record(fields) => arguments_record(fields),
    }
}

/// A record whose attributes are all optional: a policy must write
/// `context.arguments has k && …`.
fn arguments_record(fields: &BTreeMap<String, CedarArgType>) -> Value {
    let attributes: Map<String, Value> = fields
        .iter()
        .map(|(name, ty)| (name.clone(), optional(argument_type(ty))))
        .collect();
    json!({ "type": "Record", "attributes": attributes })
}

fn flag_values_record(spec: &ProgramSpec) -> Value {
    let attributes: Map<String, Value> = spec
        .value_flags()
        .map(|flag| (flag.canonical().to_string(), optional(set_of("String"))))
        .collect();
    json!({ "type": "Record", "attributes": attributes })
}

/// Add the overlay's dimensions to `Context` and (string ones) to `Agent`.
/// A dimension named like a key the builders own is ignored, as the
/// context builders ignore it.
fn apply_dimensions(root: &mut Value, overlay: &SchemaOverlay) -> Result<(), SchemaError> {
    if overlay.dimensions.is_empty() {
        return Ok(());
    }
    let context = record_mut(root, &[NAMESPACE, "commonTypes", "Context", "attributes"])?;
    for dim in &overlay.dimensions {
        if dim.attribute.is_empty() || is_reserved_key(&dim.attribute) {
            continue;
        }
        let ty = match dim.ty {
            OverlayType::String => "String",
            OverlayType::Long => "Long",
            OverlayType::Bool => "Boolean",
        };
        context.insert(dim.attribute.clone(), json!({ "type": ty }));
    }
    let agent = record_mut(
        root,
        &[NAMESPACE, "entityTypes", "Agent", "shape", "attributes"],
    )?;
    for dim in &overlay.dimensions {
        // Only string dimensions are projected onto the principal
        // (`principal_dims_from_context`).
        let projected = dim.ty == OverlayType::String
            && !dim.attribute.is_empty()
            && !is_reserved_key(&dim.attribute)
            && !RESERVED_PRINCIPAL_ATTRS.contains(&dim.attribute.as_str());
        if projected {
            agent.insert(dim.attribute.clone(), json!({ "type": "String" }));
        }
    }
    Ok(())
}

fn context_type_name(shape: usize) -> String {
    if shape == 0 {
        "Context".to_string()
    } else {
        format!("Context_{shape}")
    }
}

/// Which actions of one validation are request environments of Cedar's
/// validator (have an `appliesTo`), and which context types they have.
///
/// Cedar checks a rule once per environment its scope covers. With every
/// named request id an environment ([`Layout::Full`]), an unscoped rule of
/// a policy that names 250 commands is type-checked 250 times, against
/// some 25 distinct context types: the typing of a rule that does not read
/// `action` depends on the context type alone, so all but one check per
/// type repeat each other. And a context type differs from `Context` only
/// in `context.arguments` and `context.flag_values`: for a rule that reads
/// neither, every type is `Context`. [`Layout::Coalesced`] keeps one
/// environment per context type a rule can tell apart, and gives the same
/// findings for such rules.
enum Layout<'a> {
    /// Every request id the policy names, and one representative per group
    /// it names, is an environment.
    Full,
    /// For rules that do not read `action`. An id named by an
    /// `action == X` scope stays an environment (that scope covers it
    /// alone). Every other environment of [`Layout::Full`] is replaced by
    /// one representative per context type, a member of every id named in
    /// an `action in [...]` scope that covers an action of that type. Each
    /// scope therefore covers exactly the context types it covers in
    /// [`Layout::Full`], and an unscoped rule every type.
    Coalesced {
        /// Ids named by `action == X` scopes.
        eq_ids: &'a BTreeSet<String>,
        /// Ids named in `action in [...]` scopes.
        in_ids: &'a BTreeSet<String>,
        /// A rule reads `context.arguments`: context types differ by it.
        arguments: bool,
        /// A rule reads `context.flag_values`: context types differ by it.
        flags: bool,
        /// The top-level context attributes the rules read; `None` when one
        /// uses `context` as a whole. The others are left out of the
        /// context type: a rule that does not read an attribute types the
        /// same without it, and the type is far smaller to build and check
        /// (`flag_values` alone has hundreds of attributes).
        read: Option<&'a BTreeSet<String>>,
    },
}

/// The common types only an attribute of `Context` refers to, by that
/// attribute: emptied when the attribute is left out.
const CONTEXT_ONLY_TYPES: &[(&str, &str)] = &[("flag_values", "FlagValues"), ("opts", "Opts")];

/// Every ancestor of `id` in the action graph of a plan.
fn plan_ancestors(plan: &Plan<'_>, id: &str) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut todo: Vec<&str> = vec![id];
    while let Some(at) = todo.pop() {
        let Some(decl) = plan.actions.get(at) else {
            continue;
        };
        for parent in &decl.member_of {
            if out.insert(parent.clone()) {
                todo.push(parent);
            }
        }
    }
    out
}

fn build_schema(
    plan: &Plan<'_>,
    overlay: &SchemaOverlay,
    user_attributes: &BTreeSet<String>,
    layout: &Layout<'_>,
) -> Result<Schema, SchemaError> {
    let root = schema_json(plan, overlay, user_attributes, layout)?;
    Schema::from_json_value(root).map_err(|e| SchemaError::Build(e.to_string()))
}

/// The JSON form of the schema of one validation (see [`build_schema`]).
fn schema_json(
    plan: &Plan<'_>,
    overlay: &SchemaOverlay,
    user_attributes: &BTreeSet<String>,
    layout: &Layout<'_>,
) -> Result<Value, SchemaError> {
    let mut root = PolicySchema::base()?.base.clone();
    apply_dimensions(&mut root, overlay)?;

    // `context.user.attributes`: each attribute a policy names, an
    // optional String.
    if !user_attributes.is_empty() {
        let attributes: Map<String, Value> = user_attributes
            .iter()
            .map(|name| (name.clone(), optional(json!({ "type": "String" }))))
            .collect();
        record_mut(&mut root, &[NAMESPACE, "commonTypes"])?.insert(
            "UserAttributes".to_string(),
            json!({ "type": "Record", "attributes": attributes }),
        );
    }

    if let Layout::Coalesced {
        read: Some(read), ..
    } = layout
    {
        record_mut(
            &mut root,
            &[NAMESPACE, "commonTypes", "Context", "attributes"],
        )?
        .retain(|attribute, _| read.contains(attribute));
        let common = record_mut(&mut root, &[NAMESPACE, "commonTypes"])?;
        for (attribute, ty) in CONTEXT_ONLY_TYPES {
            if !read.contains(*attribute) && common.contains_key(*ty) {
                common.insert(
                    (*ty).to_string(),
                    json!({ "type": "Record", "attributes": {} }),
                );
            }
        }
    }

    // The context types this layout tells apart: `types[k]` is context
    // type `k` (`types[0]` is the base `Context`), `type_of[i]` the type of
    // the plan's shape `i`.
    let (arguments, flags) = match layout {
        Layout::Full => (true, true),
        Layout::Coalesced {
            arguments, flags, ..
        } => (*arguments, *flags),
    };
    let mut types: Vec<Shape> = vec![Shape::default()];
    let mut type_of: Vec<usize> = Vec::with_capacity(plan.shapes.len());
    for shape in &plan.shapes {
        let seen = Shape {
            arguments: if arguments {
                shape.arguments.clone()
            } else {
                BTreeMap::new()
            },
            spec: if flags { shape.spec } else { None },
        };
        let k = match types.iter().position(|t| *t == seen) {
            Some(k) => k,
            None => {
                types.push(seen);
                types.len() - 1
            }
        };
        type_of.push(k);
    }
    let type_name = |shape: usize| context_type_name(type_of.get(shape).copied().unwrap_or(0));

    let base_context = root
        .get(NAMESPACE)
        .and_then(|ns| ns.get("commonTypes"))
        .and_then(|types| types.get("Context"))
        .cloned()
        .ok_or_else(|| SchemaError::Base("type `Context` is missing".to_string()))?;
    for (k, shape) in types.iter().enumerate().skip(1) {
        let mut context = base_context.clone();
        let attributes = record_mut(&mut context, &["attributes"])?;
        if !shape.arguments.is_empty() {
            attributes.insert("arguments".to_string(), arguments_record(&shape.arguments));
        }
        if let Some(spec) = shape.spec.and_then(|i| PROGRAM_SPECS.get(i)) {
            attributes.insert("flag_values".to_string(), flag_values_record(spec));
        }
        record_mut(&mut root, &[NAMESPACE, "commonTypes"])?.insert(context_type_name(k), context);
    }

    let action_json = |member_of: Option<&BTreeSet<String>>, context: Option<String>| {
        let mut action = Map::new();
        if let Some(member_of) = member_of.filter(|m| !m.is_empty()) {
            let parents: Vec<Value> = member_of
                .iter()
                .map(|parent| json!({ "id": parent }))
                .collect();
            action.insert("memberOf".to_string(), Value::Array(parents));
        }
        if let Some(context) = context {
            action.insert(
                "appliesTo".to_string(),
                json!({
                    "principalTypes": ["Agent"],
                    "resourceTypes": ["Resource"],
                    "context": { "type": context },
                }),
            );
        }
        Value::Object(action)
    };

    let actions = record_mut(&mut root, &[NAMESPACE, "actions"])?;
    match layout {
        Layout::Full => {
            for (id, decl) in &plan.actions {
                if actions.contains_key(id) && decl.applies.is_none() {
                    // A group the base schema already declares.
                    continue;
                }
                let context = decl.applies.map(type_name);
                actions.insert(id.clone(), action_json(Some(&decl.member_of), context));
            }
        }
        Layout::Coalesced { eq_ids, in_ids, .. } => {
            // The base schema's representatives (one per family, all of
            // type `Context`) are replaced by the one of type 0, which
            // exists even when no named action has that type, so an
            // unscoped rule is still checked against `Context`.
            for action in actions.values_mut() {
                if let Some(action) = action.as_object_mut() {
                    action.remove("appliesTo");
                }
            }
            // The representative of each context type, a member of every
            // `in` id that covers an action of that type.
            let mut by_type: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
            by_type.entry(0).or_default();
            for (id, decl) in &plan.actions {
                let Some(shape) = decl.applies else {
                    continue;
                };
                let parents = by_type
                    .entry(type_of.get(shape).copied().unwrap_or(0))
                    .or_default();
                if in_ids.contains(id) {
                    parents.insert(id.clone());
                }
                for ancestor in plan_ancestors(plan, id) {
                    if in_ids.contains(&ancestor) {
                        parents.insert(ancestor);
                    }
                }
            }
            // Every named id exists (a rule may name it), but only the
            // `==` ones are environments, and none needs its ancestors:
            // which `in` scope covers which type is on the representatives.
            for (id, decl) in &plan.actions {
                let context = decl.applies.filter(|_| eq_ids.contains(id)).map(type_name);
                if actions.contains_key(id) && context.is_none() {
                    continue;
                }
                actions.insert(id.clone(), action_json(None, context));
            }
            for (k, parents) in &by_type {
                actions.insert(
                    format!("{REPRESENTATIVE_PREFIX}shape:{k}"),
                    action_json(Some(parents), Some(context_type_name(*k))),
                );
            }
        }
    }
    Ok(root)
}

// ─── Cedar's validator ─────────────────────────────────────────────────

fn error_code(error: &cedar_policy::ValidationError) -> &'static str {
    use cedar_policy::ValidationError as E;
    match error {
        E::UnrecognizedEntityType(_) => "UnrecognizedEntityType",
        E::UnrecognizedActionId(_) => "UnrecognizedActionId",
        E::InvalidActionApplication(_) => "InvalidActionApplication",
        E::UnexpectedType(_) => "UnexpectedType",
        E::IncompatibleTypes(_) => "IncompatibleTypes",
        E::UnsafeAttributeAccess(_) => "UnsafeAttributeAccess",
        E::UnsafeOptionalAttributeAccess(_) => "UnsafeOptionalAttributeAccess",
        E::UnsafeTagAccess(_) => "UnsafeTagAccess",
        E::NoTagsAllowed(_) => "NoTagsAllowed",
        E::UndefinedFunction(_) => "UndefinedFunction",
        E::WrongNumberArguments(_) => "WrongNumberArguments",
        E::FunctionArgumentValidation(_) => "FunctionArgumentValidation",
        E::EmptySetForbidden(_) => "EmptySetForbidden",
        E::NonLitExtConstructor(_) => "NonLitExtConstructor",
        E::HierarchyNotRespected(_) => "HierarchyNotRespected",
        E::InternalInvariantViolation(_) => "InternalInvariantViolation",
        E::EntityDerefLevelViolation(_) => "EntityDerefLevelViolation",
        E::InvalidEnumEntity(_) => "InvalidEnumEntity",
        _ => "ValidationError",
    }
}

fn warning_code(warning: &cedar_policy::ValidationWarning) -> &'static str {
    use cedar_policy::ValidationWarning as W;
    match warning {
        W::MixedScriptString(_) => "MixedScriptString",
        W::BidiCharsInString(_) => "BidiCharsInString",
        W::BidiCharsInIdentifier(_) => "BidiCharsInIdentifier",
        W::MixedScriptIdentifier(_) => "MixedScriptIdentifier",
        W::ConfusableIdentifier(_) => "ConfusableIdentifier",
        W::ImpossiblePolicy(_) => "ImpossiblePolicy",
        _ => "ValidationWarning",
    }
}

fn hint_for(code: &str) -> Option<&'static str> {
    match code {
        "UnsafeOptionalAttributeAccess" => {
            Some("guard the read with `has`, for example `context.arguments has k && context.arguments.k == …`")
        }
        "UnsafeAttributeAccess" => {
            Some("no request carries this attribute: check the spelling against the policy schema")
        }
        "EmptySetForbidden" => Some("compare with `.isEmpty()` instead of an empty set literal"),
        "InvalidActionApplication" => Some(
            "no request can match this scope; a group id (`tool`, `tool:bash:*`, …) is never the \
             action of a request, so write `action in …` for it",
        ),
        _ => None,
    }
}

/// A byte range of the policy text: `(start, end)`.
type Span = (usize, usize);

/// What makes two findings the same mistake: the policy, the code and the
/// place.
type FindingKey = (String, &'static str, Option<Span>);

/// An error of Cedar's validator, before it is placed in the text.
#[derive(Debug, Clone)]
struct Finding {
    code: &'static str,
    message: String,
    policy_id: String,
    span: Option<Span>,
}

/// Cedar's findings for `set`, with the second check of the policies that
/// compare with an empty set literal (see the module docs).
fn checked(schema: &Schema, set: &PolicySet) -> (Vec<Finding>, Vec<Finding>) {
    let (mut errors, warnings) = cedar_errors(schema, set);

    // Policies with an empty set literal: the rewritten form decides.
    let affected: BTreeSet<String> = errors
        .iter()
        .filter(|e| e.code == "EmptySetForbidden")
        .map(|e| e.policy_id.clone())
        .collect();
    if !affected.is_empty() {
        if let Some(rewritten) = without_empty_sets(set, &affected) {
            let (second, _) = cedar_errors(schema, &rewritten);
            let first = std::mem::take(&mut errors);
            for finding in &first {
                if !affected.contains(&finding.policy_id) {
                    errors.push(finding.clone());
                }
            }
            for mut finding in second {
                if !affected.contains(&finding.policy_id) {
                    continue;
                }
                // The rewritten policy has no source positions: take them
                // from the same finding of the first check.
                finding.span = first
                    .iter()
                    .find(|f| {
                        f.policy_id == finding.policy_id
                            && f.code == finding.code
                            && f.message == finding.message
                    })
                    .and_then(|f| f.span);
                errors.push(finding);
            }
        }
    }
    (errors, warnings)
}

/// The static policies of `set` whose id `keep` accepts. `None` when one
/// could not be added.
fn subset(set: &PolicySet, keep: impl Fn(&str) -> bool) -> Option<PolicySet> {
    let mut out = PolicySet::new();
    for policy in set.policies() {
        if keep(policy.id().as_ref()) {
            out.add(policy.clone()).ok()?;
        }
    }
    Some(out)
}

fn cedar_errors(schema: &Schema, set: &PolicySet) -> (Vec<Finding>, Vec<Finding>) {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(set, cedar_policy::ValidationMode::Strict);
    let errors = result
        .validation_errors()
        .map(|e| Finding {
            code: error_code(e),
            message: e.to_string(),
            policy_id: e.policy_id().to_string(),
            span: first_label(e),
        })
        .collect();
    let warnings = result
        .validation_warnings()
        .map(|w| Finding {
            code: warning_code(w),
            message: w.to_string(),
            policy_id: w.policy_id().to_string(),
            span: first_label(w),
        })
        .collect();
    (errors, warnings)
}

fn is_empty_set(node: &Value) -> bool {
    let Some(obj) = node.as_object() else {
        return false;
    };
    obj.len() == 1
        && ["Set", "Value"].iter().any(|key| {
            obj.get(*key)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
        })
}

fn is_empty_call(arg: Value) -> Value {
    json!({ "isEmpty": { "arg": arg } })
}

/// Rewrite the uses of an empty set literal that have a form with the
/// same typing and no literal (see the module docs). The result is used
/// for type checking only.
fn rewrite_empty_sets(node: &mut Value) {
    match node {
        Value::Array(items) => items.iter_mut().for_each(rewrite_empty_sets),
        Value::Object(obj) => {
            let mut replacement: Option<Value> = None;
            if obj.len() == 1 {
                for op in ["==", "!=", "containsAll", "containsAny", "contains"] {
                    let Some(operands) = obj.get(op).and_then(Value::as_object) else {
                        continue;
                    };
                    let (Some(left), Some(right)) = (operands.get("left"), operands.get("right"))
                    else {
                        continue;
                    };
                    let (left_empty, right_empty) = (is_empty_set(left), is_empty_set(right));
                    let rewritten = match (left_empty, right_empty) {
                        (false, false) => None,
                        (true, true) => Some(json!({ "Value": true })),
                        // `x == []`, `x.containsAll([])`, `x.contains([])`:
                        // `x` must be a set.
                        (false, true) => Some(is_empty_call(left.clone())),
                        // `[].contains(x)`: `x` may have any type.
                        (true, false) if op == "contains" => {
                            Some(json!({ "==": { "left": right.clone(), "right": right.clone() } }))
                        }
                        (true, false) => Some(is_empty_call(right.clone())),
                    };
                    replacement = match (rewritten, op) {
                        (Some(v), "!=") => Some(json!({ "!": { "arg": v } })),
                        (v, _) => v,
                    };
                }
            }
            if let Some(v) = replacement {
                *node = v;
                rewrite_empty_sets(node);
                return;
            }
            obj.values_mut().for_each(rewrite_empty_sets);
        }
        _ => {}
    }
}

/// The policies in `affected`, rewritten by [`rewrite_empty_sets`] (only
/// they are checked a second time). `None` when one of them could not be
/// rewritten (the first check then stands).
fn without_empty_sets(set: &PolicySet, affected: &BTreeSet<String>) -> Option<PolicySet> {
    let mut out = PolicySet::new();
    for policy in set.policies() {
        let id = policy.id().to_string();
        if !affected.contains(&id) {
            continue;
        }
        if !policy.is_static() {
            return None;
        }
        let mut json = policy.to_json().ok()?;
        if let Some(conditions) = json.get_mut("conditions") {
            rewrite_empty_sets(conditions);
        }
        out.add(Policy::from_json(Some(policy.id().clone()), json).ok()?)
            .ok()?;
    }
    Some(out)
}

/// A validator message without the name of a representative action
/// (` for Agentum::Action::"~program"`): that action exists only in the
/// schema of one validation and means nothing to the reader.
fn without_representative(message: &str) -> String {
    let marker = format!(" for {ACTION_TYPE}::\"{REPRESENTATIVE_PREFIX}");
    let Some(start) = message.find(&marker) else {
        return message.to_string();
    };
    let after = &message[start + marker.len()..];
    match after.find('"') {
        Some(end) => format!("{}{}", &message[..start], &after[end + 1..]),
        None => message.to_string(),
    }
}

/// Is the flagged text a read of a top-level attribute of `context` or
/// `principal` (`context.account`, `principal . tier`)? Returns the root
/// and the attribute.
fn top_level_access(text: &str) -> Option<(&'static str, &str)> {
    let text = text.trim();
    for root in ["context", "principal"] {
        let Some(rest) = text.strip_prefix(root) else {
            continue;
        };
        let Some(attribute) = rest.trim_start().strip_prefix('.') else {
            continue;
        };
        let attribute = attribute.trim();
        let is_identifier = !attribute.is_empty()
            && attribute
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if is_identifier {
            return Some((root, attribute));
        }
    }
    None
}

// ─── Validation ────────────────────────────────────────────────────────

/// Validate a policy text for an agent. Strict about unknown attributes;
/// see [`validate_with`].
pub fn validate(
    policy_text: &str,
    overlay: &SchemaOverlay,
) -> Result<Vec<PolicyDiagnostic>, SchemaError> {
    validate_with(policy_text, overlay, &ValidateOptions::default())
}

/// Validate a policy text against the effective schema of one agent.
///
/// `Ok` holds the findings (empty = clean), sorted by position. `Err`
/// only when the validator itself failed, never because of the policy.
pub fn validate_with(
    policy_text: &str,
    overlay: &SchemaOverlay,
    options: &ValidateOptions,
) -> Result<Vec<PolicyDiagnostic>, SchemaError> {
    validate_impl(policy_text, overlay, options, true)
}

/// [`validate_with`]; `coalesce = false` checks every rule once per action
/// ([`Layout::Full`]), which the tests use as the reference.
fn validate_impl(
    policy_text: &str,
    overlay: &SchemaOverlay,
    options: &ValidateOptions,
    coalesce: bool,
) -> Result<Vec<PolicyDiagnostic>, SchemaError> {
    let source = Source::new(policy_text);
    let set = match PolicySet::from_str(policy_text) {
        Ok(set) => set,
        Err(errors) => {
            let mut out: Vec<PolicyDiagnostic> = errors
                .iter()
                .map(|e| {
                    diagnostic(
                        DiagnosticSeverity::Error,
                        "syntax",
                        e.to_string(),
                        None,
                        first_label(e),
                        policy_text,
                        None,
                    )
                })
                .collect();
            sort_and_dedupe(&mut out);
            return Ok(out);
        }
    };

    let descriptors: Cow<'_, DescriptorSet> = if overlay.descriptors.is_empty() {
        Cow::Borrowed(DescriptorSet::builtin())
    } else {
        Cow::Owned(DescriptorSet::with_overrides(&overlay.descriptors))
    };
    let mut plan = Plan::new(&descriptors);
    let mut out: Vec<PolicyDiagnostic> = Vec::new();
    // Policies whose action scope this module already refused: Cedar's
    // own "unrecognized action" for them would say the same thing twice.
    let mut bad_scope: BTreeSet<String> = BTreeSet::new();

    let mut statements: Vec<Statement> = Vec::new();
    let policies = set
        .policies()
        .map(|p| (p.id().to_string(), p.action_constraint(), p.to_json().ok()));
    let templates = set
        .templates()
        .map(|t| (t.id().to_string(), t.action_constraint(), t.to_json().ok()));
    for (id, action, json) in policies.chain(templates) {
        let (mut statement, uids) = statement_of(&id, action, json);
        for uid in uids {
            let action_id = uid.id().unescaped().to_string();
            let literal = format!("\"{}\"", uid.id().escaped());
            let at = source.locate(&id, &[uid.to_string(), literal]);
            if uid.type_name().to_string() != ACTION_TYPE {
                bad_scope.insert(id.clone());
                out.push(diagnostic(
                    DiagnosticSeverity::Error,
                    "unknown_namespace",
                    format!(
                        "action `{uid}` is not an `{ACTION_TYPE}`: the engines only ask about \
                         `{ACTION_TYPE}::\"…\"`, so this rule can never match"
                    ),
                    Some(&id),
                    at,
                    policy_text,
                    Some("write the action as Agentum::Action::\"<id>\""),
                ));
                continue;
            }
            let info = classify(&action_id);
            match validate_action_id(&action_id) {
                Ok(_) if info.family == Family::Custom => out.push(diagnostic(
                    DiagnosticSeverity::Warning,
                    "custom_action",
                    format!(
                        "action `{action_id}` is outside the action vocabulary; it is accepted \
                         as a custom action and is not checked against a family"
                    ),
                    Some(&id),
                    at,
                    policy_text,
                    None,
                )),
                Ok(_) => {}
                // A plain tool name is whatever the agent's framework
                // chose: a request with that name can exist, so the rule
                // can match.
                Err(ActionIdError::BadCharacter { segment })
                    if info.family == Family::Tool && !info.is_group =>
                {
                    out.push(diagnostic(
                        DiagnosticSeverity::Warning,
                        "custom_action",
                        format!(
                            "tool name `{segment}` in action `{action_id}` has characters \
                             outside `[A-Za-z0-9._-]`; the rule matches that exact name only"
                        ),
                        Some(&id),
                        at,
                        policy_text,
                        None,
                    ));
                }
                Err(e) => out.push(diagnostic(
                    DiagnosticSeverity::Error,
                    "unknown_action",
                    format!("action `{action_id}` is not a valid action id: {e}"),
                    Some(&id),
                    at,
                    policy_text,
                    Some("see the action vocabulary: tool:<name>, tool:<shell>:<bin>[:<verb>], tool:<shell>:<bin>:*, tool:mcp:<server>:<tool>, http:<method>, …"),
                )),
            }
            plan.declare(&action_id);
            statement.actions.push(action_id);
        }
        statements.push(statement);
    }

    let user_attributes: BTreeSet<String> = statements
        .iter()
        .flat_map(|s| s.accesses.iter())
        .filter(|a| a.root == "context")
        .filter_map(|a| match a.path.as_slice() {
            [user, attributes, name] if user == "user" && attributes == "attributes" => {
                Some(name.clone())
            }
            _ => None,
        })
        .collect();

    // Rules that do not read `action` are checked once per context type
    // they can tell apart (Layout::Coalesced): the ones that read neither
    // `context.arguments` nor `context.flag_values` against `Context`
    // alone, the others against the types that differ in what they read.
    // Rules that read `action`, and every rule of a set with templates,
    // are checked once per action (Layout::Full).
    let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
    for statement in &statements {
        let group = if statement.reads_action {
            Group::ByAction
        } else {
            let (arguments, flags) = (
                statement.reads_context("arguments"),
                statement.reads_context("flag_values"),
            );
            if arguments || flags {
                Group::ByType
            } else {
                Group::Blind
            }
        };
        groups.insert(statement.id.as_str(), group);
    }
    let group_of = |id: &str| groups.get(id).copied().unwrap_or(Group::ByAction);
    let mut parts: Vec<(Group, PolicySet)> = Vec::new();
    if coalesce && set.templates().next().is_none() {
        for group in [Group::Blind, Group::ByType, Group::ByAction] {
            match subset(&set, |id| group_of(id) == group) {
                Some(part) => parts.push((group, part)),
                None => {
                    parts.clear();
                    break;
                }
            }
        }
    }
    if parts.is_empty() {
        parts.push((Group::ByAction, set.clone()));
    }
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    for (group, part) in &parts {
        if part.policies().next().is_none() && part.templates().next().is_none() {
            continue;
        }
        let in_group: Vec<&Statement> = statements
            .iter()
            .filter(|s| group_of(&s.id) == *group)
            .collect();
        let scoped = |eq: bool| -> BTreeSet<String> {
            in_group
                .iter()
                .filter(|s| !s.any && s.eq == eq)
                .flat_map(|s| s.actions.iter().cloned())
                .collect()
        };
        let (eq_ids, in_ids) = (scoped(true), scoped(false));
        let read: Option<BTreeSet<String>> = if in_group.iter().any(|s| s.whole_context) {
            None
        } else {
            Some(
                in_group
                    .iter()
                    .flat_map(|s| s.accesses.iter())
                    .filter(|a| a.root == "context")
                    .filter_map(|a| a.path.first().cloned())
                    .collect(),
            )
        };
        let layout = match group {
            Group::ByAction => Layout::Full,
            Group::Blind | Group::ByType => Layout::Coalesced {
                eq_ids: &eq_ids,
                in_ids: &in_ids,
                arguments: in_group.iter().any(|s| s.reads_context("arguments")),
                flags: in_group.iter().any(|s| s.reads_context("flag_values")),
                read: read.as_ref(),
            },
        };
        let schema = build_schema(&plan, overlay, &user_attributes, &layout)?;
        let (e, w) = checked(&schema, part);
        errors.extend(e);
        warnings.extend(w);
    }

    let known_dimension = |name: &str| overlay.dimensions.iter().any(|d| d.attribute == name);
    let mut lenient_policies: BTreeSet<String> = BTreeSet::new();
    // A rule is checked once per action it applies to, so one mistake is
    // found once per action: report it once.
    let mut reported: BTreeSet<FindingKey> = BTreeSet::new();
    errors.sort_by(|a, b| {
        (&a.policy_id, a.code, a.span, &a.message).cmp(&(&b.policy_id, b.code, b.span, &b.message))
    });
    for mut finding in errors {
        let scope_error = matches!(
            finding.code,
            "UnrecognizedActionId" | "InvalidActionApplication"
        );
        if scope_error && bad_scope.contains(&finding.policy_id) {
            continue;
        }
        if !reported.insert((finding.policy_id.clone(), finding.code, finding.span)) {
            continue;
        }
        finding.message = without_representative(&finding.message);
        let span = finding
            .span
            .or_else(|| source.locate(&finding.policy_id, &[]));
        if options.lenient_unknown_attributes && finding.code == "UnsafeAttributeAccess" {
            let flagged = finding
                .span
                .and_then(|(s, e)| policy_text.get(s..e))
                .and_then(top_level_access);
            if let Some((root, attribute)) = flagged {
                let declared = (root == "context" && is_reserved_key(attribute))
                    || (root == "principal" && RESERVED_PRINCIPAL_ATTRS.contains(&attribute))
                    || known_dimension(attribute);
                if !declared {
                    lenient_policies.insert(finding.policy_id.clone());
                    out.push(diagnostic(
                        DiagnosticSeverity::Warning,
                        "unknown_attribute",
                        format!(
                            "`{root}.{attribute}` is not in the base schema; it is accepted as a \
                             possible identity dimension because the agent's schema is not known here"
                        ),
                        Some(&finding.policy_id),
                        span,
                        policy_text,
                        None,
                    ));
                    continue;
                }
            }
        }
        out.push(diagnostic(
            DiagnosticSeverity::Error,
            finding.code,
            finding.message,
            Some(&finding.policy_id),
            span,
            policy_text,
            hint_for(finding.code),
        ));
    }

    let mut untyped_policies: BTreeSet<String> = BTreeSet::new();
    for statement in &statements {
        lint_untyped(statement, &plan, &source, &mut out, &mut untyped_policies);
        lint_facet_outside_family(statement, &source, &mut out);
        lint_needs_engine(statement, options, &source, &mut out);
        lint_enum_dead_branch(statement, overlay, &source, &mut out);
    }

    for warning in warnings {
        // "This policy can never match" is only true of the schema's
        // closed records; a rule behind an untyped guard can match.
        let unreliable = warning.code == "ImpossiblePolicy"
            && (untyped_policies.contains(&warning.policy_id)
                || lenient_policies.contains(&warning.policy_id)
                || bad_scope.contains(&warning.policy_id));
        if unreliable {
            continue;
        }
        let span = warning
            .span
            .or_else(|| source.locate(&warning.policy_id, &[]));
        out.push(diagnostic(
            DiagnosticSeverity::Warning,
            warning.code,
            warning.message,
            Some(&warning.policy_id),
            span,
            policy_text,
            None,
        ));
    }

    sort_and_dedupe(&mut out);
    Ok(out)
}

fn sort_and_dedupe(diagnostics: &mut Vec<PolicyDiagnostic>) {
    diagnostics.sort_by(|a, b| {
        (
            a.line,
            a.column,
            a.severity != DiagnosticSeverity::Error,
            &a.code,
            &a.message,
        )
            .cmp(&(
                b.line,
                b.column,
                b.severity != DiagnosticSeverity::Error,
                &b.code,
                &b.message,
            ))
    });
    diagnostics.dedup();
}

/// `has "--unit"` or `has unit`, as a policy may write the guard.
fn has_needles(record: &str, key: &str) -> Vec<String> {
    vec![
        format!("{record} has \"{key}\""),
        format!("{record} has {key}"),
        format!("has \"{key}\""),
        format!("has {key}"),
    ]
}

fn lint_untyped(
    statement: &Statement,
    plan: &Plan<'_>,
    source: &Source<'_>,
    out: &mut Vec<PolicyDiagnostic>,
    untyped: &mut BTreeSet<String>,
) {
    let shapes: Vec<&Shape> = if statement.any {
        // An unscoped rule is checked against every declared action.
        plan.shapes.iter().collect()
    } else {
        statement
            .actions
            .iter()
            .filter_map(|id| plan.scope_shape.get(id))
            .filter_map(|i| plan.shapes.get(*i))
            .collect()
    };
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for access in &statement.accesses {
        if !access.has || access.root != "context" {
            continue;
        }
        let [record, key] = access.path.as_slice() else {
            continue;
        };
        let declared = match record.as_str() {
            "arguments" => shapes.iter().any(|s| s.declares_argument(key)),
            "flag_values" => shapes.iter().any(|s| s.declares_flag(key)),
            _ => continue,
        };
        if declared || !seen.insert((record.clone(), key.clone())) {
            continue;
        }
        untyped.insert(statement.id.clone());
        let (what, hint) = if record == "arguments" {
            (
                "no tool in the rule's scope declares this argument",
                "import or edit the tool's descriptor, or scope the rule to the tool that has the argument",
            )
        } else {
            (
                "no program in the rule's scope has this option in its table",
                "scope the rule to the program (tool:<shell>:<bin>…), or check the option's canonical long name",
            )
        };
        out.push(diagnostic(
            DiagnosticSeverity::Warning,
            "untyped_argument",
            format!(
                "`context.{record} has {key}`: {what}, so the guard is legal but what it guards \
                 is not type-checked"
            ),
            Some(&statement.id),
            source.locate(
                &statement.id,
                &has_needles(&format!("context.{record}"), key),
            ),
            source.text,
            Some(hint),
        ));
    }
}

fn context_field(name: &str) -> Option<&'static Field> {
    CONTEXT_FIELDS.iter().find(|f| f.name == name)
}

fn lint_facet_outside_family(
    statement: &Statement,
    source: &Source<'_>,
    out: &mut Vec<PolicyDiagnostic>,
) {
    if statement.any || statement.actions.is_empty() {
        return;
    }
    let families: BTreeSet<Family> = statement
        .actions
        .iter()
        .map(|id| classify(id).family)
        .collect();
    // A custom id says nothing about what its requests carry.
    if families.contains(&Family::Custom) {
        return;
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for access in &statement.accesses {
        if access.root != "context" {
            continue;
        }
        let Some(field) = access.path.first().and_then(|name| context_field(name)) else {
            continue;
        };
        // Only the records of one family (`kube`, `aws`, `http`, …): a
        // flat key such as `bin` is read by unscoped-style conditions.
        if !matches!(field.ty, Ty::Record(_)) || field.families.is_empty() {
            continue;
        }
        if families.iter().any(|family| field.filled_by(*family)) || !seen.insert(field.name) {
            continue;
        }
        let scope: Vec<&str> = families.iter().map(|f| f.as_str()).collect();
        let filled: Vec<&str> = field.families.iter().map(|f| f.as_str()).collect();
        out.push(diagnostic(
            DiagnosticSeverity::Warning,
            "facet_outside_family",
            format!(
                "the rule is scoped to {} actions and reads `context.{}`, which only {} requests \
                 fill: here it always has its empty default",
                scope.join(" / "),
                field.name,
                filled.join(" / "),
            ),
            Some(&statement.id),
            source.locate(&statement.id, &[format!("context.{}", field.name)]),
            source.text,
            None,
        ));
    }
}

/// Is `id` an id engines built before R23 give no ancestors to a request
/// for (so a rule scoped to it never matches there)?
fn is_r23_action(id: &str) -> bool {
    let info = classify(id);
    match id_kind(id) {
        IdKind::Canonical => true,
        IdKind::Group => match info.family {
            // `tool:<shell>:*` and the via wildcards are older than R23;
            // `tool:<shell>:<bin>:*` is not.
            Family::Program => info.bin.is_some() || info.shell.is_none(),
            Family::Tool | Family::McpWire => false,
            Family::Llm => id != "prompt",
            _ => true,
        },
        IdKind::Request | IdKind::Malformed => false,
    }
}

fn lint_needs_engine(
    statement: &Statement,
    options: &ValidateOptions,
    source: &Source<'_>,
    out: &mut Vec<PolicyDiagnostic>,
) {
    let Some(engine) = options.oldest_engine_model else {
        return;
    };
    if engine >= R23_MODEL_VERSION {
        return;
    }
    // A fact guarded by `context has <key>` is the documented way to keep
    // a rule inert on an older engine.
    let guarded: BTreeSet<&str> = statement
        .accesses
        .iter()
        .filter(|a| a.has && a.root == "context" && a.path.len() == 1)
        .filter_map(|a| a.path.first().map(String::as_str))
        .collect();
    let mut needs: BTreeSet<String> = BTreeSet::new();
    for access in &statement.accesses {
        if access.root != "context" || (access.has && access.path.len() == 1) {
            continue;
        }
        let Some(field) = access.path.first().and_then(|name| context_field(name)) else {
            continue;
        };
        if guarded.contains(field.name) {
            continue;
        }
        if field.since >= 3 {
            needs.insert(format!("context.{}", field.name));
            continue;
        }
        if let (Ty::Record(inner), Some(name)) = (&field.ty, access.path.get(1)) {
            if inner.iter().any(|f| f.name == name && f.since >= 3) {
                needs.insert(format!("context.{}.{name}", field.name));
            }
        }
    }
    for id in &statement.actions {
        if is_r23_action(id) {
            needs.insert(format!("action \"{id}\""));
        }
    }
    let Some(first) = needs.iter().next() else {
        return;
    };
    let needle = first
        .strip_prefix("action ")
        .map_or_else(|| first.clone(), str::to_string);
    let list: Vec<&str> = needs.iter().map(String::as_str).collect();
    out.push(diagnostic(
        if options.needs_engine_is_error {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        },
        "needs_engine",
        format!(
            "the rule uses {} (policy model {R23_MODEL_VERSION}), and an engine bound to this \
             agent reports policy model {engine}: there the rule does not do what it says",
            list.join(", "),
        ),
        Some(&statement.id),
        source.locate(&statement.id, &[needle]),
        source.text,
        Some("upgrade the engine first, or guard the fact with `context has <key>`"),
    ));
}

fn lint_enum_dead_branch(
    statement: &Statement,
    overlay: &SchemaOverlay,
    source: &Source<'_>,
    out: &mut Vec<PolicyDiagnostic>,
) {
    for equality in &statement.equalities {
        let Some(values) = overlay
            .dimensions
            .iter()
            .find(|d| d.attribute == equality.attribute)
            .and_then(|d| d.enum_values.as_ref())
        else {
            continue;
        };
        if values.is_empty() || values.contains(&equality.literal) {
            continue;
        }
        let (attr, literal) = (&equality.attribute, &equality.literal);
        out.push(diagnostic(
            DiagnosticSeverity::Warning,
            "enum_dead_branch",
            format!(
                "policy compares context.{attr} to '{literal}', which is not in the declared enum {values:?} — likely dead branch"
            ),
            Some(&statement.id),
            source.locate(&statement.id, &[format!("\"{literal}\"")]),
            source.text,
            None,
        ));
    }
}

// ─── Action scope normalization ────────────────────────────────────────

/// Is the scope `action == <canonical-only id>` in the engines'
/// namespace?
fn canonical_eq(policy: &Policy) -> bool {
    match policy.action_constraint() {
        ActionConstraint::Eq(uid) => {
            uid.type_name().to_string() == ACTION_TYPE && is_canonical_only(uid.id().unescaped())
        }
        _ => false,
    }
}

/// Rewrite the action scope `== X` to `in [X]` where `X` is a
/// canonical-only id (`tool:mcp:<server>:<tool>`, `http:<method>`).
///
/// A canonical id is never the action of a request (the wire action is,
/// and the canonical id is its ancestor), so `action == <canonical id>`
/// would never match. Policy ids, annotations and every other scope are
/// kept; `action == Agentum::Action::"tool"` is NOT widened. The stored
/// text and its hash are not touched: this runs on the loaded set.
///
/// Any conversion error fails the load (the caller keeps its last good
/// set).
pub fn normalize_action_scopes(set: &PolicySet) -> Result<PolicySet, SchemaError> {
    if !set.policies().any(canonical_eq) {
        return Ok(set.clone());
    }
    let fail = |id: &PolicyId, e: &dyn std::fmt::Display| {
        SchemaError::Normalize(format!("policy `{id}`: {e}"))
    };
    let mut out = PolicySet::new();
    for template in set.templates() {
        out.add_template(template.clone())
            .map_err(|e| fail(template.id(), &e))?;
    }
    for policy in set.policies() {
        let id = policy.id();
        if !policy.is_static() {
            // A link can not be written in policy text, so the stores
            // never hold one; refuse rather than drop it.
            return Err(fail(id, &"template-linked policies are not supported"));
        }
        if !canonical_eq(policy) {
            out.add(policy.clone()).map_err(|e| fail(id, &e))?;
            continue;
        }
        let mut json = policy.to_json().map_err(|e| fail(id, &e))?;
        let scope = json
            .get_mut("action")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| fail(id, &"the policy has no action scope"))?;
        let entity = scope
            .remove("entity")
            .ok_or_else(|| fail(id, &"the action scope names no entity"))?;
        scope.insert("op".to_string(), Value::String("in".to_string()));
        scope.insert("entities".to_string(), Value::Array(vec![entity]));
        let rewritten = Policy::from_json(Some(id.clone()), json).map_err(|e| fail(id, &e))?;
        out.add(rewritten).map_err(|e| fail(id, &e))?;
    }
    Ok(out)
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;
