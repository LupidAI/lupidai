//! Fact conditions (R23 §9): one test of one typed fact of the request
//! context, lowered to one Cedar clause.
//!
//! A [`FactCondition`] names a fact by its dotted path in the context
//! (`kube.namespace`, `files.read`, `arguments.repo`, `flag_values.--unit`),
//! an operator and, for most operators, a value. The compiler checks all
//! three against the fact model of `agentum-policy-model` (the same model
//! the Cedar schema and the console meta are generated from), so a typo in
//! a fact name or an operator that does not fit the fact's type is a
//! compile error naming the fact, never a rule that silently does not
//! match.
//!
//! # Paths
//!
//! | Path | Meaning | Type |
//! |---|---|---|
//! | `bin`, `depth`, `kube.namespace`, `files.read` | a fact of the model | the model's |
//! | `arguments.<k>[.<k>…]` | a tool argument; each `.` goes one record down (at most 4 levels) | the tool descriptor's; unknown here, so every operator is accepted and the value picks the Cedar literal |
//! | | **Limit:** an argument whose own name has a `.` (`{"a.b": 1}`) cannot be addressed: `arguments.a.b` always reads `b` inside `a`. A rule about such an argument is written in Cedar (`context.arguments["a.b"]`). | |
//! | `flag_values.<flag>` | the values of one program option (`flag_values.--unit`); everything after the first `.` is the option | `Set<String>` |
//! | `opts.<key>` | one key a program model writes (`opts.git.dir`); everything after the first `.` is the key | `String` |
//! | `user.attributes.<key>` | one attribute of the bound user | `String` |
//!
//! # Guards and absent keys
//!
//! A key that may be absent is tested with `has` before it is read, so
//! reading it is never an error: every key below `arguments`,
//! `flag_values`, `opts` and `user.attributes`, and everything below `user`
//! (the one optional key of the context). A key that is not a Cedar
//! identifier is written in index syntax (`context.flag_values["--unit"]`).
//!
//! What a test says about an absent key follows from one rule: **a
//! positive test is false, and a negative test is the complement of its
//! positive one, so it is true.**
//!
//! | Positive (false when the key is absent) | Its complement (true when the key is absent) |
//! |---|---|
//! | `eq` | `ne` |
//! | `in` | `not_in` |
//! | `like` | `not_like` |
//! | `not_empty` | `is_empty` |
//! | `is_true` | `is_false` |
//! | `present` | `absent` |
//!
//! ```text
//! arguments.file_path like "/workspace/*"
//!   → context.arguments has file_path && context.arguments.file_path like "/workspace/*"
//! arguments.file_path not_like "/workspace/*"
//!   → !(context.arguments has file_path && context.arguments.file_path like "/workspace/*")
//! ```
//!
//! The caller decides which arguments, options and user attributes a
//! request carries. Were `not_like` guarded like `like`, leaving the
//! argument out (or renaming it) would make a rule written with it false,
//! exactly as a matching value does. A rule that needs the key to be there
//! says so with a `present` condition next to the negative one. The
//! comparisons (`gt`, `ge`, `lt`, `le`) and the set tests (`contains`,
//! `contains_any`, `contains_all`, `subset_of`) are positive: false on an
//! absent key.
//!
//! # Arguments of another type
//!
//! A tool argument has the type its tool descriptor gives it; without a
//! descriptor the type is not known when the rule is compiled. A test that
//! needs another type than the argument of a request has (`like` on a
//! number, a list or a record; `gt` on a string; note that a fractional
//! number reaches the context as a string, because Cedar has no float) is
//! then a Cedar **evaluation error**, not a false clause. Only `eq`, `ne`,
//! `in`, `not_in`, `is_true`, `is_false`, `present` and `absent` never
//! error (Cedar compares values of different types as unequal).
//!
//! Cedar itself skips a policy that errors. That the request is still
//! denied when the policy is a `forbid` is the engines' rule "an erroring
//! forbid denies" (R21); this compiler relies on it and adds nothing of its
//! own. The consequences for a rule author: a `forbid` with such a test
//! denies every call whose argument has another type (on `tool: "*"`,
//! where the same argument name has different types from tool to tool,
//! that can be many calls), and a `permit` with such a test does not apply
//! to them. With a descriptor the mismatch is a schema error when the
//! policy is saved.
//!
//! This module only describes how a condition reads a fact. Which facts a
//! request carries, and what a rule does with the answer, is not decided
//! here.

use agentum_policy_model::args::MAX_DEPTH;
use agentum_policy_model::context::CONTEXT_FIELDS;
use agentum_policy_model::facet::{is_cedar_escape_key, Field, PerActionKind, Ty, MAX_KEY};
use agentum_policy_model::schema_gen::{operators_for, ty_label};
use serde::{Deserialize, Serialize};

use crate::compiler::{contains_unsafe_chars, escape_cedar_string};

/// One test of one fact: `fact` `op` `value`.
///
/// Wire shape: `{ "fact": "kube.context", "op": "in", "value": ["", "r0"] }`.
/// `value` is left out for the operators that take none (`is_empty`,
/// `not_empty`, `is_true`, `is_false`, `present`, `absent`). Any other key
/// is refused when the spec is read (`values` for `value` would otherwise
/// be a condition without the value its author wrote).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactCondition {
    /// Dotted path of the fact below `context` (see the module docs).
    pub fact: String,
    /// The test.
    pub op: FactOp,
    /// What the fact is compared with.
    #[serde(default, skip_serializing_if = "FactValue::is_none")]
    pub value: FactValue,
}

/// The operators of a [`FactCondition`]. Which ones fit a fact follows
/// from its type (`agentum_policy_model::schema_gen::operators_for`).
///
/// The Cedar shown is the test itself. For a key that may be absent a
/// positive test is written `<has guards> && <test>` and a negative one
/// `!(<has guards> && <its positive test>)`; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactOp {
    /// `fact == value` (string or integer).
    Eq,
    /// `fact != value`: the complement of `eq` (true when the key is
    /// absent).
    Ne,
    /// The fact is one of the values: `[..].contains(fact)`.
    In,
    /// The fact is none of the values: the complement of `in` (true when
    /// the key is absent).
    NotIn,
    /// `fact like "pattern"`; `*` matches any run of characters. Every
    /// other character is literal text. A literal `*` cannot be written:
    /// the backslash that would escape it is refused in every value.
    Like,
    /// `!(fact like "pattern")`: the complement of `like` (true when the
    /// key is absent).
    NotLike,
    /// `fact > value` (integer).
    Gt,
    /// `fact >= value`.
    Ge,
    /// `fact < value`.
    Lt,
    /// `fact <= value`.
    Le,
    /// The set has the value: `fact.contains(value)`.
    Contains,
    /// The set has at least one of the values: `fact.containsAny([..])`.
    ContainsAny,
    /// The set has every one of the values: `fact.containsAll([..])`.
    ContainsAll,
    /// Every element of the set is one of the values:
    /// `[..].containsAll(fact)`.
    SubsetOf,
    /// The set is empty: `fact.isEmpty()`. The complement of `not_empty`:
    /// a set that is not there (an option that was not given) is empty.
    IsEmpty,
    /// The set is not empty.
    NotEmpty,
    /// The boolean is true.
    IsTrue,
    /// The boolean is not true: the complement of `is_true` (true when the
    /// key is absent, and for an argument that is not a boolean).
    IsFalse,
    /// The key is there (`has`).
    Present,
    /// The key is not there.
    Absent,
}

impl FactOp {
    /// Every operator, in the order of the schema meta.
    pub const ALL: &'static [FactOp] = &[
        FactOp::Eq,
        FactOp::Ne,
        FactOp::In,
        FactOp::NotIn,
        FactOp::Like,
        FactOp::NotLike,
        FactOp::Gt,
        FactOp::Ge,
        FactOp::Lt,
        FactOp::Le,
        FactOp::Contains,
        FactOp::ContainsAny,
        FactOp::ContainsAll,
        FactOp::SubsetOf,
        FactOp::IsEmpty,
        FactOp::NotEmpty,
        FactOp::IsTrue,
        FactOp::IsFalse,
        FactOp::Present,
        FactOp::Absent,
    ];

    /// The wire name (`contains_any`), as the schema meta lists it.
    pub const fn as_str(self) -> &'static str {
        match self {
            FactOp::Eq => "eq",
            FactOp::Ne => "ne",
            FactOp::In => "in",
            FactOp::NotIn => "not_in",
            FactOp::Like => "like",
            FactOp::NotLike => "not_like",
            FactOp::Gt => "gt",
            FactOp::Ge => "ge",
            FactOp::Lt => "lt",
            FactOp::Le => "le",
            FactOp::Contains => "contains",
            FactOp::ContainsAny => "contains_any",
            FactOp::ContainsAll => "contains_all",
            FactOp::SubsetOf => "subset_of",
            FactOp::IsEmpty => "is_empty",
            FactOp::NotEmpty => "not_empty",
            FactOp::IsTrue => "is_true",
            FactOp::IsFalse => "is_false",
            FactOp::Present => "present",
            FactOp::Absent => "absent",
        }
    }

    /// Does the operator stand alone, without a value?
    const fn takes_no_value(self) -> bool {
        matches!(
            self,
            FactOp::IsEmpty
                | FactOp::NotEmpty
                | FactOp::IsTrue
                | FactOp::IsFalse
                | FactOp::Present
                | FactOp::Absent
        )
    }
}

/// The value of a [`FactCondition`]: absent, a scalar, or a list of
/// strings or of integers. Untagged on the wire (`"x"`, `5`, `true`,
/// `["a", "b"]`, `[1, 2]`). Cedar has no floating-point type, so a
/// fractional number is refused when the spec is read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FactValue {
    /// No value (absent or `null`).
    #[default]
    None,
    /// A string.
    Str(String),
    /// A 64-bit integer.
    Long(i64),
    /// A boolean.
    Bool(bool),
    /// A list of strings.
    Strs(Vec<String>),
    /// A list of integers.
    Longs(Vec<i64>),
}

impl FactValue {
    /// Is there no value?
    pub fn is_none(&self) -> bool {
        matches!(self, FactValue::None)
    }
}

// ─── Resolving a path ───────────────────────────────────────────────────────

/// What kind of value a resolved path reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A fact the model declares.
    Typed(Ty),
    /// One key of a per-action record whose values have one type
    /// (`flag_values.<flag>`, `opts.<key>`, `user.attributes.<key>`). The
    /// key may be absent, so `present` / `absent` fit as well.
    Keyed(Ty),
    /// A tool argument: its type is the tool descriptor's, unknown here.
    Argument,
}

/// The Cedar types a value is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Str,
    Long,
    Bool,
    SetStr,
    SetLong,
    Record,
    /// A tool argument: the value decides.
    Any,
}

impl Kind {
    fn shape(self) -> Shape {
        match self {
            Kind::Argument => Shape::Any,
            Kind::Typed(ty) | Kind::Keyed(ty) => match ty {
                Ty::Str { .. } => Shape::Str,
                Ty::Long => Shape::Long,
                Ty::Bool => Shape::Bool,
                Ty::SetStr { .. } => Shape::SetStr,
                Ty::SetLong { .. } => Shape::SetLong,
                Ty::Record(_) | Ty::PerAction(_) => Shape::Record,
            },
        }
    }

    /// The operators that fit, by wire name.
    fn operators(self) -> Vec<&'static str> {
        match self {
            Kind::Typed(ty) => operators_for(&ty).to_vec(),
            Kind::Keyed(ty) => {
                let mut ops = operators_for(&ty).to_vec();
                for extra in [FactOp::Present.as_str(), FactOp::Absent.as_str()] {
                    if !ops.contains(&extra) {
                        ops.push(extra);
                    }
                }
                ops
            }
            Kind::Argument => FactOp::ALL.iter().map(|op| op.as_str()).collect(),
        }
    }

    /// The type, for an error message.
    fn label(self) -> &'static str {
        match self {
            Kind::Typed(ty) | Kind::Keyed(ty) => ty_label(&ty),
            Kind::Argument => "tool argument",
        }
    }
}

/// A fact path resolved against the model.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Resolved {
    /// The Cedar expression that reads the fact.
    expr: String,
    /// `has` tests that must hold before `expr` may be read, outermost
    /// first. Empty for a fact every request carries.
    guards: Vec<String>,
    /// `has` tests whose conjunction says "the fact is there".
    presence: Vec<String>,
    kind: Kind,
}

/// Words Cedar's grammar reserves: a key spelled like one of them is read
/// with index syntax, which is valid for every key. (`context`, `action`
/// and the like are ordinary attribute names: `context.kube.context`.)
const CEDAR_WORDS: &[&str] = &[
    "true", "false", "if", "then", "else", "in", "is", "like", "has",
];

/// Can `key` be written as a Cedar identifier (`record.key`)?
fn is_plain_ident(key: &str) -> bool {
    let mut chars = key.chars();
    let starts = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_');
    starts
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !key.starts_with("__")
        && !CEDAR_WORDS.contains(&key)
}

/// `record has key`.
fn has_test(record: &str, key: &str) -> String {
    if is_plain_ident(key) {
        format!("{record} has {key}")
    } else {
        format!("{record} has \"{}\"", escape_cedar_string(key))
    }
}

/// `record.key` (or `record["key"]`).
fn access(record: &str, key: &str) -> String {
    if is_plain_ident(key) {
        format!("{record}.{key}")
    } else {
        format!("{record}[\"{}\"]", escape_cedar_string(key))
    }
}

/// The path walked so far.
struct Walk {
    expr: String,
    guards: Vec<String>,
    presence: Vec<String>,
}

impl Walk {
    fn new() -> Self {
        Self {
            expr: "context".to_string(),
            guards: Vec::new(),
            presence: Vec::new(),
        }
    }

    /// Step into a field the model declares. Only an optional field needs
    /// a guard.
    fn field(&mut self, field: &Field) {
        let has = has_test(&self.expr, field.name);
        if !field.required {
            self.guards.push(has.clone());
        }
        self.presence = self.guards.clone();
        if field.required {
            self.presence.push(has);
        }
        self.expr = access(&self.expr, field.name);
    }

    /// Step into a key of a per-action record: it may always be absent.
    fn key(&mut self, key: &str) {
        self.guards.push(has_test(&self.expr, key));
        self.presence = self.guards.clone();
        self.expr = access(&self.expr, key);
    }

    fn done(self, kind: Kind) -> Resolved {
        Resolved {
            expr: self.expr,
            guards: self.guards,
            presence: self.presence,
            kind,
        }
    }
}

fn split_first(path: &str) -> (&str, Option<&str>) {
    match path.split_once('.') {
        Some((head, rest)) => (head, Some(rest)),
        None => (path, None),
    }
}

/// Check one key of a per-action record.
fn check_key(fact: &str, key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err(format!("fact `{fact}`: a key is empty"));
    }
    if key.len() > MAX_KEY {
        return Err(format!(
            "fact `{fact}`: a key is longer than {MAX_KEY} bytes (no request carries one)"
        ));
    }
    if contains_unsafe_chars(key) {
        return Err(format!(
            "fact `{fact}`: a key contains invalid characters (quote, backslash, or control char)"
        ));
    }
    if is_cedar_escape_key(key) {
        return Err(format!(
            "fact `{fact}`: `{key}` is a key Cedar reserves; no request carries it"
        ));
    }
    Ok(())
}

/// Resolve what follows a per-action record.
fn per_action(
    fact: &str,
    mut walk: Walk,
    kind: PerActionKind,
    rest: &str,
) -> Result<Resolved, String> {
    match kind {
        PerActionKind::Arguments => {
            let keys: Vec<&str> = rest.split('.').collect();
            if keys.len() > MAX_DEPTH {
                return Err(format!(
                    "fact `{fact}`: arguments are described {MAX_DEPTH} levels deep, this path has {}",
                    keys.len()
                ));
            }
            for key in keys {
                check_key(fact, key)?;
                walk.key(key);
            }
            Ok(walk.done(Kind::Argument))
        }
        PerActionKind::FlagValues => {
            check_key(fact, rest)?;
            walk.key(rest);
            Ok(walk.done(Kind::Keyed(Ty::SetStr { max: 0 })))
        }
        PerActionKind::Opts | PerActionKind::UserAttributes => {
            check_key(fact, rest)?;
            walk.key(rest);
            Ok(walk.done(Kind::Keyed(Ty::Str { max: 0 })))
        }
    }
}

fn resolve_in(
    fact: &str,
    mut walk: Walk,
    fields: &'static [Field],
    path: &str,
) -> Result<Resolved, String> {
    let (name, rest) = split_first(path);
    let Some(field) = fields.iter().find(|f| f.name == name) else {
        return Err(format!(
            "unknown fact `{fact}` (the policy schema lists the facts of a request)"
        ));
    };
    walk.field(field);
    match (&field.ty, rest) {
        (ty, None) => Ok(walk.done(Kind::Typed(*ty))),
        (Ty::PerAction(kind), Some(rest)) => per_action(fact, walk, *kind, rest),
        (Ty::Record(inner), Some(rest)) => resolve_in(fact, walk, inner, rest),
        (ty, Some(_)) => Err(format!(
            "fact `{fact}`: `{name}` is a {} and has nothing below it",
            ty_label(ty)
        )),
    }
}

fn resolve(fact: &str) -> Result<Resolved, String> {
    if fact.is_empty() {
        return Err("a condition has an empty fact".to_string());
    }
    resolve_in(fact, Walk::new(), CONTEXT_FIELDS, fact)
}

// ─── Values ─────────────────────────────────────────────────────────────────

fn string_literal(fact: &str, s: &str) -> Result<String, String> {
    if contains_unsafe_chars(s) {
        return Err(format!(
            "fact `{fact}`: the value contains invalid characters (quote, backslash, or control char)"
        ));
    }
    Ok(format!("\"{}\"", escape_cedar_string(s)))
}

fn needs(fact: &str, op: FactOp, what: &str) -> String {
    format!("fact `{fact}` with `{}` needs {what}", op.as_str())
}

/// A scalar literal of the element type `elem`.
fn scalar(fact: &str, op: FactOp, elem: Shape, value: &FactValue) -> Result<String, String> {
    match (elem, value) {
        (Shape::Str | Shape::Any, FactValue::Str(s)) => string_literal(fact, s),
        (Shape::Long | Shape::Any, FactValue::Long(n)) => Ok(n.to_string()),
        (Shape::Any, FactValue::Bool(b)) => Ok(b.to_string()),
        (Shape::Str, _) => Err(needs(fact, op, "a string value")),
        (Shape::Long, _) => Err(needs(fact, op, "an integer value")),
        _ => Err(needs(fact, op, "a string, integer or boolean value")),
    }
}

/// A set literal whose elements have the type `elem`.
fn list(fact: &str, op: FactOp, elem: Shape, value: &FactValue) -> Result<String, String> {
    let empty = || {
        format!(
            "fact `{fact}` with `{}`: an empty list has no element type in Cedar and never \
             matches; give at least one value (or use `is_empty` / `not_empty`)",
            op.as_str()
        )
    };
    let items: Vec<String> = match (elem, value) {
        (Shape::Str | Shape::Any, FactValue::Strs(v)) => {
            if v.is_empty() {
                return Err(empty());
            }
            v.iter()
                .map(|s| string_literal(fact, s))
                .collect::<Result<_, _>>()?
        }
        (Shape::Long | Shape::Any, FactValue::Longs(v)) => {
            if v.is_empty() {
                return Err(empty());
            }
            v.iter().map(i64::to_string).collect()
        }
        // `[]` deserializes as an empty list of strings whatever was meant.
        (Shape::Long, FactValue::Strs(v)) if v.is_empty() => return Err(empty()),
        (Shape::Str, _) => return Err(needs(fact, op, "a list of strings")),
        (Shape::Long, _) => return Err(needs(fact, op, "a list of integers")),
        _ => return Err(needs(fact, op, "a list of strings or of integers")),
    };
    Ok(format!("[{}]", items.join(", ")))
}

/// The element type of a set shape; a scalar shape is its own.
fn element(shape: Shape) -> Shape {
    match shape {
        Shape::SetStr => Shape::Str,
        Shape::SetLong => Shape::Long,
        other => other,
    }
}

// ─── Lowering ───────────────────────────────────────────────────────────────

/// Lower one condition to one Cedar clause (guards included). The error is
/// the message of the `InvalidRule` the caller raises.
pub(crate) fn compile_fact_condition(cond: &FactCondition) -> Result<String, String> {
    let fact = cond.fact.trim();
    let resolved = resolve(fact)?;
    let op = cond.op;
    let allowed = resolved.kind.operators();
    if !allowed.contains(&op.as_str()) {
        return Err(format!(
            "fact `{fact}` is a {}: operator `{}` does not fit; allowed: {}",
            resolved.kind.label(),
            op.as_str(),
            allowed.join(", ")
        ));
    }
    if op.takes_no_value() && !cond.value.is_none() {
        return Err(format!(
            "fact `{fact}`: operator `{}` takes no value",
            op.as_str()
        ));
    }
    if !op.takes_no_value() && cond.value.is_none() {
        return Err(format!(
            "fact `{fact}`: operator `{}` needs a value",
            op.as_str()
        ));
    }

    let expr = resolved.expr.as_str();
    let shape = resolved.kind.shape();
    let elem = element(shape);
    let value = &cond.value;
    let test = match op {
        FactOp::Present => return Ok(resolved.presence.join(" && ")),
        FactOp::Absent => return Ok(format!("!({})", resolved.presence.join(" && "))),
        FactOp::Eq | FactOp::Ne => {
            let literal = scalar(fact, op, shape, value)?;
            if op == FactOp::Eq {
                Test::Holds(format!("{expr} == {literal}"))
            } else {
                Test::Complement {
                    of: format!("{expr} == {literal}"),
                    plain: format!("{expr} != {literal}"),
                }
            }
        }
        FactOp::In | FactOp::NotIn => {
            let contains = format!("{}.contains({expr})", list(fact, op, shape, value)?);
            if op == FactOp::In {
                Test::Holds(contains)
            } else {
                Test::Complement {
                    plain: format!("!{contains}"),
                    of: contains,
                }
            }
        }
        FactOp::Like | FactOp::NotLike => {
            let FactValue::Str(pattern) = value else {
                return Err(needs(fact, op, "a string value (the pattern)"));
            };
            let like = format!("{expr} like {}", string_literal(fact, pattern)?);
            if op == FactOp::Like {
                Test::Holds(like)
            } else {
                Test::Complement {
                    plain: format!("!({like})"),
                    of: like,
                }
            }
        }
        FactOp::Gt | FactOp::Ge | FactOp::Lt | FactOp::Le => {
            let FactValue::Long(n) = value else {
                return Err(needs(fact, op, "an integer value"));
            };
            let sign = match op {
                FactOp::Gt => ">",
                FactOp::Ge => ">=",
                FactOp::Lt => "<",
                _ => "<=",
            };
            Test::Holds(format!("{expr} {sign} {n}"))
        }
        FactOp::Contains => {
            let literal = match (shape, value) {
                // An untyped argument: a set of strings or of integers.
                (Shape::Any, FactValue::Str(_) | FactValue::Long(_)) => {
                    scalar(fact, op, Shape::Any, value)?
                }
                (Shape::Any, _) => return Err(needs(fact, op, "a string or integer value")),
                _ => scalar(fact, op, elem, value)?,
            };
            Test::Holds(format!("{expr}.contains({literal})"))
        }
        FactOp::ContainsAny => Test::Holds(format!(
            "{expr}.containsAny({})",
            list(fact, op, elem, value)?
        )),
        FactOp::ContainsAll => Test::Holds(format!(
            "{expr}.containsAll({})",
            list(fact, op, elem, value)?
        )),
        FactOp::SubsetOf => Test::Holds(format!(
            "{}.containsAll({expr})",
            list(fact, op, elem, value)?
        )),
        FactOp::NotEmpty => Test::Holds(format!("!{expr}.isEmpty()")),
        FactOp::IsEmpty => Test::Complement {
            of: format!("!{expr}.isEmpty()"),
            plain: format!("{expr}.isEmpty()"),
        },
        // A typed boolean is used as it is. An argument of unknown type is
        // compared: `==` between different types is false, a non-boolean
        // used bare would be an evaluation error.
        FactOp::IsTrue if shape == Shape::Any => Test::Holds(format!("{expr} == true")),
        FactOp::IsTrue => Test::Holds(expr.to_string()),
        FactOp::IsFalse if shape == Shape::Any => Test::Complement {
            of: format!("{expr} == true"),
            plain: format!("{expr} != true"),
        },
        FactOp::IsFalse => Test::Complement {
            of: expr.to_string(),
            plain: format!("!{expr}"),
        },
    };
    Ok(test.guarded(&resolved.guards))
}

/// The test of one condition, before the `has` guards of its fact are put
/// around it.
enum Test {
    /// A positive test: it holds only when the fact is there.
    /// `<guards> && <test>`.
    Holds(String),
    /// A negative test, the complement of the positive test `of`: it holds
    /// when `of` does not, so also when the fact is not there.
    /// `!(<guards> && <of>)`. `plain` is the same test for a fact every
    /// request carries (no guard), in the form a person would write.
    Complement { of: String, plain: String },
}

impl Test {
    fn guarded(self, guards: &[String]) -> String {
        match self {
            Test::Holds(test) => {
                let mut parts = guards.to_vec();
                parts.push(test);
                parts.join(" && ")
            }
            Test::Complement { plain, .. } if guards.is_empty() => plain,
            Test::Complement { of, .. } => format!("!({} && {of})", guards.join(" && ")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(fact: &str, op: FactOp, value: FactValue) -> FactCondition {
        FactCondition {
            fact: fact.to_string(),
            op,
            value,
        }
    }

    /// The operator names here are the ones the generated schema meta
    /// lists per type: one vocabulary for the console and the compiler.
    #[test]
    fn operator_names_are_the_schema_meta_names() {
        let mut from_model: Vec<&str> = Vec::new();
        for ty in [
            Ty::Str { max: 0 },
            Ty::Bool,
            Ty::Long,
            Ty::SetStr { max: 0 },
            Ty::SetLong { max: 0 },
            Ty::Record(&[]),
        ] {
            for name in operators_for(&ty) {
                if !from_model.contains(name) {
                    from_model.push(name);
                }
            }
        }
        let mut ours: Vec<&str> = FactOp::ALL.iter().map(|op| op.as_str()).collect();
        from_model.sort_unstable();
        ours.sort_unstable();
        assert_eq!(ours, from_model);
        for op in FactOp::ALL {
            let wire = serde_json::to_value(op).expect("serializes");
            assert_eq!(wire, serde_json::Value::String(op.as_str().to_string()));
        }
    }

    /// Every fact of the model resolves, with an operator of its type, and
    /// no fact of the model needs index syntax.
    #[test]
    fn every_model_fact_resolves() {
        fn walk(prefix: &str, fields: &'static [Field], seen: &mut usize) {
            for f in fields {
                let path = if prefix.is_empty() {
                    f.name.to_string()
                } else {
                    format!("{prefix}.{}", f.name)
                };
                let resolved = resolve(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
                assert_eq!(resolved.kind, Kind::Typed(f.ty), "{path}");
                assert!(!resolved.expr.contains('['), "{path}: {}", resolved.expr);
                assert!(!resolved.kind.operators().is_empty(), "{path}");
                *seen += 1;
                if let Ty::Record(inner) = &f.ty {
                    walk(&path, inner, seen);
                }
            }
        }
        let mut seen = 0;
        walk("", CONTEXT_FIELDS, &mut seen);
        assert!(seen > 100, "the model has more than {seen} facts");
    }

    /// The generated schema meta (what the console builds its pickers from)
    /// and this compiler agree on every fact: each path of the meta
    /// resolves, and the operators the compiler accepts for it are the
    /// ones the meta lists.
    #[test]
    fn facts_and_operators_match_the_schema_meta() {
        let meta = agentum_policy_model::schema_gen::meta();
        let fields = meta["fields"].as_array().expect("meta.fields");
        assert!(fields.len() > 100);
        for field in fields {
            let path = field["path"].as_str().expect("path");
            let listed: Vec<&str> = field["operators"]
                .as_array()
                .expect("operators")
                .iter()
                .map(|v| v.as_str().expect("operator name"))
                .collect();
            let resolved = resolve(path).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(resolved.kind.operators(), listed, "{path}");
        }
        // The checked-in meta file is that same meta.
        let checked_in: serde_json::Value =
            serde_json::from_str(agentum_policy_model::schema_gen::META_JSON).expect("meta JSON");
        assert_eq!(checked_in["fields"], meta["fields"]);
    }

    #[test]
    fn value_wire_forms() {
        let parse = |v: serde_json::Value| -> FactCondition {
            serde_json::from_value(v).expect("deserializes")
        };
        let c = parse(serde_json::json!({ "fact": "bin", "op": "eq", "value": "ls" }));
        assert_eq!(c.value, FactValue::Str("ls".into()));
        let c = parse(serde_json::json!({ "fact": "depth", "op": "gt", "value": 3 }));
        assert_eq!(c.value, FactValue::Long(3));
        let c = parse(serde_json::json!({ "fact": "arguments.x", "op": "eq", "value": true }));
        assert_eq!(c.value, FactValue::Bool(true));
        let c = parse(serde_json::json!({ "fact": "bin", "op": "in", "value": ["a", "b"] }));
        assert_eq!(c.value, FactValue::Strs(vec!["a".into(), "b".into()]));
        let c = parse(serde_json::json!({ "fact": "depth", "op": "in", "value": [1, 2] }));
        assert_eq!(c.value, FactValue::Longs(vec![1, 2]));
        for none in [
            serde_json::json!({ "fact": "flags", "op": "is_empty" }),
            serde_json::json!({ "fact": "flags", "op": "is_empty", "value": null }),
        ] {
            let c = parse(none);
            assert_eq!(c.value, FactValue::None);
            // A condition without a value is written without one.
            assert_eq!(
                serde_json::to_value(&c).expect("serializes"),
                serde_json::json!({ "fact": "flags", "op": "is_empty" })
            );
        }
        // Cedar has no float, and a set has one element type.
        for bad in [
            serde_json::json!({ "fact": "depth", "op": "gt", "value": 1.5 }),
            serde_json::json!({ "fact": "bin", "op": "in", "value": ["a", 1] }),
            serde_json::json!({ "fact": "bin", "op": "eq", "value": { "a": 1 } }),
        ] {
            assert!(serde_json::from_value::<FactCondition>(bad).is_err());
        }
    }

    #[test]
    fn keys_that_are_cedar_words_use_index_syntax() {
        for key in [
            "if", "then", "else", "in", "is", "has", "like", "true", "false", "__cedar", "9lives",
            "a-b", "a b",
        ] {
            let c = cond(
                &format!("arguments.{key}"),
                FactOp::Eq,
                FactValue::Str("x".into()),
            );
            let clause = compile_fact_condition(&c).expect("compiles");
            assert_eq!(
                clause,
                format!("context.arguments has \"{key}\" && context.arguments[\"{key}\"] == \"x\"")
            );
        }
        // The names of Cedar's variables are ordinary attribute names.
        for key in ["_ok1", "context", "action", "resource", "principal", "when"] {
            let c = cond(
                &format!("arguments.{key}"),
                FactOp::Present,
                FactValue::None,
            );
            assert_eq!(
                compile_fact_condition(&c).expect("compiles"),
                format!("context.arguments has {key}")
            );
        }
    }

    /// A negative operator is the complement of its positive one: around
    /// the guards for a key that may be absent, in its plain form for a
    /// fact every request carries.
    #[test]
    fn negative_operators_are_complements() {
        let clause = |fact: &str, op: FactOp, value: FactValue| {
            compile_fact_condition(&cond(fact, op, value)).expect("compiles")
        };
        let s = |v: &str| FactValue::Str(v.to_string());
        let list = |v: &[&str]| FactValue::Strs(v.iter().map(|x| (*x).to_string()).collect());
        for (fact, op, value, expected) in [
            // Keys that may be absent.
            (
                "arguments.env",
                FactOp::Ne,
                s("dev"),
                "!(context.arguments has env && context.arguments.env == \"dev\")",
            ),
            (
                "arguments.t.env",
                FactOp::NotIn,
                list(&["a", "b"]),
                "!(context.arguments has t && context.arguments.t has env && \
                 [\"a\", \"b\"].contains(context.arguments.t.env))",
            ),
            (
                "opts.git.dir",
                FactOp::NotLike,
                s("/srv/*"),
                "!(context.opts has \"git.dir\" && context.opts[\"git.dir\"] like \"/srv/*\")",
            ),
            (
                "flag_values.-n",
                FactOp::IsEmpty,
                FactValue::None,
                "!(context.flag_values has \"-n\" && !context.flag_values[\"-n\"].isEmpty())",
            ),
            (
                "arguments.force",
                FactOp::IsFalse,
                FactValue::None,
                "!(context.arguments has force && context.arguments.force == true)",
            ),
            (
                "user.trust",
                FactOp::Ne,
                s("trusted"),
                "!(context has user && context.user.trust == \"trusted\")",
            ),
            (
                "user.attributes.team",
                FactOp::NotIn,
                list(&["sre"]),
                "!(context has user && context.user.attributes has team && \
                 [\"sre\"].contains(context.user.attributes.team))",
            ),
            // Their positive forms: guards, then the test.
            (
                "arguments.env",
                FactOp::Eq,
                s("dev"),
                "context.arguments has env && context.arguments.env == \"dev\"",
            ),
            (
                "flag_values.-n",
                FactOp::NotEmpty,
                FactValue::None,
                "context.flag_values has \"-n\" && !context.flag_values[\"-n\"].isEmpty()",
            ),
            (
                "arguments.force",
                FactOp::IsTrue,
                FactValue::None,
                "context.arguments has force && context.arguments.force == true",
            ),
            // Facts every request carries: no guard, the plain form.
            ("bin", FactOp::Ne, s("ls"), "context.bin != \"ls\""),
            (
                "bin",
                FactOp::NotIn,
                list(&["ls"]),
                "![\"ls\"].contains(context.bin)",
            ),
            (
                "command",
                FactOp::NotLike,
                s("*x*"),
                "!(context.command like \"*x*\")",
            ),
            (
                "flags",
                FactOp::IsEmpty,
                FactValue::None,
                "context.flags.isEmpty()",
            ),
            (
                "dynamic_args",
                FactOp::IsFalse,
                FactValue::None,
                "!context.dynamic_args",
            ),
        ] {
            assert_eq!(clause(fact, op, value), expected, "{fact} {}", op.as_str());
        }
    }

    #[test]
    fn presence_of_records_and_optional_keys() {
        let clause = |fact: &str, op: FactOp| {
            compile_fact_condition(&cond(fact, op, FactValue::None)).expect("compiles")
        };
        assert_eq!(clause("kube", FactOp::Present), "context has kube");
        assert_eq!(clause("user", FactOp::Present), "context has user");
        assert_eq!(clause("user", FactOp::Absent), "!(context has user)");
        assert_eq!(
            clause("arguments", FactOp::Present),
            "context has arguments"
        );
        assert_eq!(
            clause("user.attributes", FactOp::Present),
            "context has user && context.user has attributes"
        );
        assert_eq!(
            clause("user.attributes.cost-center", FactOp::Absent),
            "!(context has user && context.user.attributes has \"cost-center\")"
        );
        assert_eq!(
            clause("arguments.a.b", FactOp::Absent),
            "!(context.arguments has a && context.arguments.a has b)"
        );
    }
}
