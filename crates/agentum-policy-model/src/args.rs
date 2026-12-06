//! Tool-call arguments as typed Cedar facts (R23 §3).
//!
//! [`project`] turns the raw JSON arguments of a tool call into
//! `context.arguments` (a record Cedar can read), `context.arguments_meta`
//! (what was cut, masked or left out) and `context.arguments_text` (the
//! masked record as canonical JSON, for `like`).
//!
//! | Raw value | In `context.arguments` |
//! |---|---|
//! | not a JSON object | `{}`; `meta.unparsed = true` |
//! | string | String, cut at [`MAX_STRING`] bytes; pointer in `meta.truncated` |
//! | integer that fits i64 | Long |
//! | any other number | String (as JSON writes it) |
//! | bool | Bool |
//! | `null` | left out |
//! | array of strings | Set<String> (sorted) |
//! | array of integers | Set<Long> (sorted) |
//! | array of mixed scalars | Set<String>, each scalar rendered |
//! | array with more than [`MAX_SET`] elements | the first [`MAX_SET`] in sorted order; pointer in `meta.truncated` |
//! | array that holds an object or an array | left out; pointer in `meta.dropped` |
//! | object | Record, to [`MAX_DEPTH`] levels (the arguments object is level 1); deeper is left out, pointer in `meta.dropped` |
//! | more than [`MAX_KEYS`] keys in one object | the arguments the descriptor declares first, then the rest, each in byte order, up to [`MAX_KEYS`]; the others in `meta.dropped` |
//! | key longer than [`MAX_KEY`] bytes or with a control character | left out; pointer in `meta.dropped` |
//! | key `__entity`, `__extn` or `__expr` (Cedar's JSON escapes) | left out; pointer in `meta.dropped`. Arguments are data: they never become an entity or an extension value |
//! | canonical text longer than [`MAX_TEXT`] bytes | `text` is cut; the root pointer `""` is the first element of `meta.truncated` |
//!
//! Nothing is cut or left out without a trace in the meta, so a policy
//! can fail closed on what it was not shown:
//!
//! ```cedar
//! forbid (principal, action in Agentum::Action::"tool", resource)
//! when { context.arguments_meta.unparsed || !context.arguments_meta.dropped.isEmpty() ||
//!        !context.arguments_meta.truncated.isEmpty() };
//! ```
//!
//! A rule on `context.arguments_text` needs the `truncated` part: padding
//! arguments can push a value past the end of the text.
//!
//! With a descriptor, a declared argument whose value has another type
//! than declared is left out and its pointer goes to `meta.type_mismatch`,
//! so a policy that passed schema validation never meets a value of the
//! wrong type. A number for an argument declared `string` is rendered, and
//! scalars for one declared `set_string` are rendered, because that loses
//! nothing.
//!
//! # Masking
//!
//! In this order: the descriptor marks the argument secret (`secret: true`
//! or a `secret` role); the argument NAME looks like a credential
//! ([`crate::mask::looks_secret_arg`], unless the descriptor says
//! `secret: false`); the [`SecretDetector`] finds a credential in a string
//! VALUE. A masked value is the string `<redacted>` and its pointer is in
//! `meta.masked`. Cedar, the audit trail and the console never see it.
//!
//! # The hash
//!
//! `context.arguments_hash` is over the RAW arguments ([`hash_args`]), not
//! the projection, so a HITL grant the SDK computed over the raw arguments
//! keeps matching after the arguments were cut or masked.

use serde_json::{Map, Value};

use crate::descriptor::{masked_by_declaration, pointer_escape, ArgSpec, ArgType, ToolDescriptor};
use crate::facet::{cap_str, is_cedar_escape_key, MAX_KEY, MAX_SET, MAX_STRING, MAX_TEXT};
use crate::facets::ArgumentsMeta;
pub use crate::hash::{canonical_json, hash_args};
use crate::mask::{SecretDetector, REDACTED};

/// Deepest record level kept (the arguments object is level 1).
pub const MAX_DEPTH: usize = 4;
/// Most keys kept in one object.
pub const MAX_KEYS: usize = 64;

/// The arguments of one tool call, as Cedar sees them.
#[derive(Debug, Clone, PartialEq)]
pub struct Projection {
    /// `context.arguments`: always a JSON object.
    pub arguments: Value,
    /// `context.arguments_meta`.
    pub meta: ArgumentsMeta,
    /// `context.arguments_text`: canonical JSON of `arguments`, at most
    /// [`MAX_TEXT`] bytes. When it was cut, `meta.truncated` starts with
    /// the root pointer `""`.
    pub text: String,
}

impl Default for Projection {
    fn default() -> Self {
        Self {
            arguments: Value::Object(Map::new()),
            meta: ArgumentsMeta::default(),
            text: String::new(),
        }
    }
}

/// A projection together with the hash of the raw arguments.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProjectedCall {
    /// The projection.
    pub projection: Projection,
    /// `context.arguments_hash`: [`hash_args`] of the raw arguments, `""`
    /// when the call has none.
    pub hash: String,
}

struct Walk<'a> {
    det: &'a dyn SecretDetector,
    secret_pointers: Vec<&'a str>,
    meta: ArgumentsMeta,
}

fn valid_key(k: &str) -> bool {
    k.len() <= MAX_KEY && !k.chars().any(char::is_control) && !is_cedar_escape_key(k)
}

fn render_scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn type_matches(v: &Value, ty: ArgType) -> bool {
    match ty {
        ArgType::String => v.is_string(),
        ArgType::Long => v.is_i64(),
        ArgType::Bool => v.is_boolean(),
        ArgType::SetString => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        ArgType::SetLong => v.as_array().is_some_and(|a| a.iter().all(Value::is_i64)),
        ArgType::Record => v.is_object(),
    }
}

impl Walk<'_> {
    fn string(&mut self, s: &str, pointer: &str) -> Value {
        if self.det.is_secret(s) {
            self.meta.masked.push(pointer.to_string());
            return Value::String(REDACTED.to_string());
        }
        if s.len() > usize::from(MAX_STRING) {
            self.meta.truncated.push(pointer.to_string());
        }
        Value::String(cap_str(s, usize::from(MAX_STRING)))
    }

    fn string_set(&mut self, items: Vec<String>, pointer: &str) -> Value {
        let mut out: Vec<String> = Vec::with_capacity(items.len());
        let mut cut = false;
        for (i, s) in items.iter().enumerate() {
            if self.det.is_secret(s) {
                self.meta.masked.push(format!("{pointer}/{i}"));
                out.push(REDACTED.to_string());
                continue;
            }
            cut |= s.len() > usize::from(MAX_STRING);
            out.push(cap_str(s, usize::from(MAX_STRING)));
        }
        out.sort();
        out.dedup();
        if out.len() > usize::from(MAX_SET) {
            out.truncate(usize::from(MAX_SET));
            cut = true;
        }
        if cut {
            self.meta.truncated.push(pointer.to_string());
        }
        Value::Array(out.into_iter().map(Value::String).collect())
    }

    fn array(&mut self, a: &[Value], spec: Option<&ArgSpec>, pointer: &str) -> Option<Value> {
        if a.iter().any(|x| x.is_object() || x.is_array()) {
            self.meta.dropped.push(pointer.to_string());
            return None;
        }
        let scalars: Vec<&Value> = a.iter().filter(|x| !x.is_null()).collect();
        let declared_strings = spec.is_some_and(|s| s.ty == ArgType::SetString);
        let all_longs = !scalars.is_empty() && scalars.iter().all(|x| x.is_i64());
        if all_longs && !declared_strings {
            let mut longs: Vec<i64> = scalars.iter().filter_map(|x| x.as_i64()).collect();
            longs.sort_unstable();
            longs.dedup();
            if longs.len() > usize::from(MAX_SET) {
                longs.truncate(usize::from(MAX_SET));
                self.meta.truncated.push(pointer.to_string());
            }
            return Some(Value::Array(longs.into_iter().map(Value::from).collect()));
        }
        let strings: Vec<String> = scalars.iter().filter_map(|x| render_scalar(x)).collect();
        Some(self.string_set(strings, pointer))
    }

    fn value(
        &mut self,
        v: &Value,
        spec: Option<&ArgSpec>,
        pointer: &str,
        level: usize,
    ) -> Option<Value> {
        match v {
            Value::Null => None,
            Value::String(s) => Some(self.string(s, pointer)),
            Value::Bool(b) => Some(Value::Bool(*b)),
            Value::Number(n) => {
                let declared_string = spec.is_some_and(|s| s.ty == ArgType::String);
                match n.as_i64() {
                    Some(i) if !declared_string => Some(Value::from(i)),
                    _ => Some(Value::String(n.to_string())),
                }
            }
            Value::Array(a) => self.array(a, spec, pointer),
            Value::Object(o) => {
                if level >= MAX_DEPTH {
                    self.meta.dropped.push(pointer.to_string());
                    return None;
                }
                let props = spec
                    .filter(|s| s.ty == ArgType::Record)
                    .map(|s| &s.properties);
                Some(Value::Object(self.object(o, props, pointer, level + 1)))
            }
        }
    }

    fn object(
        &mut self,
        o: &Map<String, Value>,
        specs: Option<&std::collections::BTreeMap<String, ArgSpec>>,
        at: &str,
        level: usize,
    ) -> Map<String, Value> {
        // Byte order, whatever order the map iterates in; the arguments
        // the descriptor declares come first, so undeclared ones can not
        // use up the key budget.
        let mut keys: Vec<&String> = o.keys().collect();
        keys.sort();
        if o.len() > MAX_KEYS {
            if let Some(specs) = specs {
                keys.sort_by_key(|k| !specs.contains_key(k.as_str()));
            }
        }
        let mut kept: Vec<(&String, Value)> = Vec::new();
        for k in keys {
            let Some(v) = o.get(k) else { continue };
            let pointer = format!("{at}/{}", pointer_escape(&cap_str(k, MAX_KEY)));
            if !valid_key(k) {
                self.meta.dropped.push(pointer);
                continue;
            }
            if v.is_null() {
                continue;
            }
            if kept.len() >= MAX_KEYS {
                self.meta.dropped.push(pointer);
                continue;
            }
            let spec = specs.and_then(|s| s.get(k));
            if masked_by_declaration(k, spec, &pointer, &self.secret_pointers) {
                self.meta.masked.push(pointer);
                kept.push((k, Value::String(REDACTED.to_string())));
                continue;
            }
            let Some(projected) = self.value(v, spec, &pointer, level) else {
                continue;
            };
            if let Some(spec) = spec {
                if !type_matches(&projected, spec.ty) {
                    self.meta.type_mismatch.push(pointer);
                    continue;
                }
            }
            kept.push((k, projected));
        }
        // The record itself is in byte order again.
        kept.sort_by(|a, b| a.0.cmp(b.0));
        kept.into_iter().map(|(k, v)| (k.clone(), v)).collect()
    }
}

fn project_inner(
    raw: &Value,
    raw_bytes: usize,
    desc: Option<&ToolDescriptor>,
    det: &dyn SecretDetector,
) -> Projection {
    let mut walk = Walk {
        det,
        secret_pointers: desc
            .map(ToolDescriptor::secret_pointers)
            .unwrap_or_default(),
        meta: ArgumentsMeta::default(),
    };
    let i64_len = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let Value::Object(o) = raw else {
        walk.meta.present = !raw.is_null();
        walk.meta.unparsed = !raw.is_null();
        walk.meta.bytes = if raw.is_null() { 0 } else { i64_len(raw_bytes) };
        return Projection {
            arguments: Value::Object(Map::new()),
            meta: walk.meta,
            text: String::new(),
        };
    };
    walk.meta.present = true;
    walk.meta.bytes = i64_len(raw_bytes);
    let mut keys: Vec<&String> = o
        .iter()
        .filter(|(k, v)| valid_key(k) && !v.is_null())
        .map(|(k, _)| k)
        .collect();
    keys.sort();
    walk.meta.keys = keys.into_iter().cloned().collect();
    let arguments = Value::Object(walk.object(o, desc.map(|d| &d.args), "", 1));
    let canonical = crate::hash::canonical_json_string(&arguments);
    if canonical.len() > usize::from(MAX_TEXT) {
        // First, so the element cap of the set can not push it out.
        walk.meta.truncated.insert(0, String::new());
    }
    let text = cap_str(&canonical, usize::from(MAX_TEXT));
    Projection {
        arguments,
        meta: walk.meta,
        text,
    }
}

/// Project the raw arguments of a tool call (see the module table).
/// `Value::Null` means "no arguments" (`meta.present = false`); any other
/// value that is not an object is `meta.unparsed`.
pub fn project(raw: &Value, desc: Option<&ToolDescriptor>, det: &dyn SecretDetector) -> Projection {
    let bytes = serde_json::to_vec(raw).map_or(0, |b| b.len());
    project_inner(raw, bytes, desc, det)
}

/// Project the arguments of a call that may have none, and hash the raw
/// value. `None` = the call carries no `arguments` at all (hash `""`);
/// `Some(Null)` = it carries `null` (hash of `null`, as the SDK computes
/// it).
pub fn project_call(
    raw: Option<&Value>,
    desc: Option<&ToolDescriptor>,
    det: &dyn SecretDetector,
) -> ProjectedCall {
    match raw {
        None => ProjectedCall::default(),
        Some(v) => {
            let canonical = crate::hash::canonical_json_string(v);
            ProjectedCall {
                projection: project_inner(v, canonical.len(), desc, det),
                hash: crate::hash::sha256_hex(canonical.as_bytes()),
            }
        }
    }
}

/// Project arguments that arrive as JSON text (an LLM tool call). Returns
/// the projection, the hash, and the parsed value for the describers that
/// read roles from the raw arguments.
///
/// Empty or blank text is "no arguments". Text that is not JSON is
/// `meta.unparsed`; its hash is the hash of the text as a JSON string.
pub fn project_json(
    arguments_json: &str,
    desc: Option<&ToolDescriptor>,
    det: &dyn SecretDetector,
) -> (ProjectedCall, Option<Value>) {
    if arguments_json.trim().is_empty() {
        return (ProjectedCall::default(), None);
    }
    match serde_json::from_str::<Value>(arguments_json) {
        Ok(v) => {
            let mut call = project_call(Some(&v), desc, det);
            call.projection.meta.bytes = i64::try_from(arguments_json.len()).unwrap_or(i64::MAX);
            (call, Some(v))
        }
        Err(_) => {
            let mut projection = Projection::default();
            projection.meta.present = true;
            projection.meta.unparsed = true;
            projection.meta.bytes = i64::try_from(arguments_json.len()).unwrap_or(i64::MAX);
            let hash = hash_args(&Value::String(arguments_json.to_string()));
            (ProjectedCall { projection, hash }, None)
        }
    }
}
