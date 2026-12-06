//! The fact model's type description (R23 §2.1): one source of truth.
//!
//! A facet is a record of the Cedar context (`context.kube`,
//! `context.files`, …). The [`facet!`](crate::facet!) macro turns one
//! declaration into the Rust struct, its default (empty string / `false` /
//! `0` / empty set), its capped JSON value and its [`Field`] list. The
//! schema generator, the context builder and the conformance checker all
//! read [`Facet::FIELDS`]; there is no second list.
//!
//! # Caps
//!
//! | Declared as | Cedar type | Cap |
//! |---|---|---|
//! | `Str` | String | [`MAX_STRING`] bytes, cut on a character boundary |
//! | `Text` | String | [`MAX_TEXT`] bytes |
//! | `Segment` | String | [`MAX_SEGMENT`] bytes |
//! | `Joined` | String | [`MAX_JOINED`] bytes |
//! | `Url` | String | [`MAX_URL`] bytes |
//! | `Bool` | Bool | |
//! | `Long` | Long | |
//! | `StrSet` | Set<String> | [`MAX_SET`] distinct elements, then the [`TRUNCATED`] marker |
//!
//! JSON `null` and floats are never written.
//!
//! # A cut is never silent
//!
//! A value a rule may match by pattern must not lose its end unseen: a
//! `forbid … like "*/admin/*"` that stops matching because someone padded
//! the value is a hole. So every cut leaves a fact. A string set carries
//! the [`TRUNCATED`] marker, which fails every allow-list. A cut argument
//! is in `context.arguments_meta.truncated`. And `context.truncated` names
//! every other key the builder cut (`path`, `flag_values`,
//! `arguments_text`, …; see [`crate::context`]).

use serde_json::Value;

use crate::action::Family;

/// Maximum length (bytes) of a string fact.
pub const MAX_STRING: u16 = 512;
/// Maximum length (bytes) of a text fact (`command`, `arguments_text`).
pub const MAX_TEXT: u16 = 4096;
/// Maximum length (bytes) of `segment`.
pub const MAX_SEGMENT: u16 = 1024;
/// Maximum length (bytes) of `files.joined` / `files.write_joined` (the
/// facts layer already cuts at a path boundary with a `…truncated` line).
pub const MAX_JOINED: u16 = 4096 + 64;
/// Maximum length (bytes) of a path or URL fact (`path`, `http.path`,
/// `upstream_url`, `mcp_server_url`) and of a `user.attributes` value. The
/// planes sent these whole before R23, so the cap is far above any real
/// request line; a value that still exceeds it is named in
/// `context.truncated`.
pub const MAX_URL: u16 = 8192;
/// Maximum number of elements of a set fact (a marker element is appended
/// beyond).
pub const MAX_SET: u16 = 64;
/// Marker appended to a truncated string set.
pub const TRUNCATED: &str = "…truncated";
/// Maximum length (bytes) of a record key built from data (`opts`,
/// `flag_values`, `arguments`).
pub const MAX_KEY: usize = 128;
/// Maximum number of values of one flag in `flag_values` (the
/// [`TRUNCATED`] marker is appended beyond).
pub const MAX_FLAG_VALUES: usize = 16;
/// Keys Cedar's JSON format reads as an escape, not as data: an object
/// `{"__entity": …}` becomes an entity reference, `{"__extn": …}` an
/// extension value, and `__expr` is refused. A record built from data
/// (arguments, custom keys, user attributes) never carries them.
pub const CEDAR_ESCAPE_KEYS: &[&str] = &["__entity", "__extn", "__expr"];

/// Is `key` one of [`CEDAR_ESCAPE_KEYS`]?
pub fn is_cedar_escape_key(key: &str) -> bool {
    CEDAR_ESCAPE_KEYS.contains(&key)
}

/// Type of a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// String of at most `max` bytes.
    Str {
        /// Byte cap.
        max: u16,
    },
    /// Boolean.
    Bool,
    /// 64-bit integer.
    Long,
    /// Set of strings with at most `max` elements (plus the marker).
    SetStr {
        /// Element cap.
        max: u16,
    },
    /// Set of integers with at most `max` elements.
    SetLong {
        /// Element cap.
        max: u16,
    },
    /// Record with these fields.
    Record(&'static [Field]),
    /// Record whose attributes the base schema can not list: they depend
    /// on the action or on the policy, and the schema validator types the
    /// record for each validation.
    PerAction(PerActionKind),
}

/// The records of the context whose attributes the schema validator
/// supplies. The base schema declares each as an empty (or union) common
/// type with a fixed name; the validator replaces that type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerActionKind {
    /// `context.arguments`: typed by the tool's descriptor.
    Arguments,
    /// `context.flag_values`: typed by the program's flag table.
    FlagValues,
    /// `context.opts`: typed by the program tables' `opts` keys.
    Opts,
    /// `context.user.attributes`: whatever the identity provider sent,
    /// every value a string. Cedar has no map type, so the validator
    /// declares each attribute a policy names (or the identity overlay
    /// lists) as an optional `String`.
    UserAttributes,
}

/// One fact of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// Attribute name.
    pub name: &'static str,
    /// Type.
    pub ty: Ty,
    /// Present on every request. `false` only for `context.user`.
    pub required: bool,
    /// Context version that introduced the fact (2 = before R23, 3 = R23).
    pub since: u8,
    /// Families whose requests fill the fact with something other than
    /// its default. Empty = every family.
    pub families: &'static [Family],
    /// One-line description for the console.
    pub doc: &'static str,
}

impl Field {
    /// Does a request of `family` fill this fact?
    pub fn filled_by(&self, family: Family) -> bool {
        self.families.is_empty() || self.families.contains(&family)
    }
}

/// A record of the context declared with [`facet!`](crate::facet!).
pub trait Facet: Default {
    /// Key of the record in the context (`"kube"`).
    const NAME: &'static str;
    /// Description of the record.
    const DOC: &'static str;
    /// Families whose requests fill the record.
    const FAMILIES: &'static [Family];
    /// The record's facts, in declaration order.
    const FIELDS: &'static [Field];
    /// The record as a JSON object, caps applied.
    fn to_value(&self) -> Value;
}

/// `s` cut to at most `max` bytes on a character boundary.
pub fn cap_str(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_string()
}

/// A capped string value.
pub fn str_value(s: &str, max: u16) -> Value {
    Value::String(cap_str(s, usize::from(max)))
}

/// A capped Cedar set of strings: elements cut to [`MAX_STRING`] bytes,
/// duplicates dropped, at most [`MAX_SET`] elements followed by the
/// [`TRUNCATED`] marker.
pub fn set_value<I, S>(items: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for it in items {
        let v = cap_str(it.as_ref(), usize::from(MAX_STRING));
        if seen.contains(&v) {
            continue;
        }
        if out.len() >= usize::from(MAX_SET) {
            out.push(Value::String(TRUNCATED.to_string()));
            break;
        }
        seen.push(v.clone());
        out.push(Value::String(v));
    }
    Value::Array(out)
}

/// A capped Cedar set of integers (at most [`MAX_SET`] distinct elements).
pub fn long_set_value<I>(items: I) -> Value
where
    I: IntoIterator<Item = i64>,
{
    let mut seen: Vec<i64> = Vec::new();
    for it in items {
        if seen.contains(&it) {
            continue;
        }
        if seen.len() >= usize::from(MAX_SET) {
            break;
        }
        seen.push(it);
    }
    Value::Array(seen.into_iter().map(Value::from).collect())
}

fn check_no_null_or_float(v: &Value, path: &str, out: &mut Vec<String>) {
    match v {
        Value::Null => out.push(format!("{path}: null")),
        Value::Number(n) if !n.is_i64() => out.push(format!("{path}: number is not a Long")),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                check_no_null_or_float(x, &format!("{path}[{i}]"), out);
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                check_no_null_or_float(x, &format!("{path}.{k}"), out);
            }
        }
        _ => {}
    }
}

fn check_ty(v: &Value, ty: &Ty, path: &str, out: &mut Vec<String>) {
    match ty {
        Ty::Str { max } => match v.as_str() {
            Some(s) if s.len() <= usize::from(*max) => {}
            Some(_) => out.push(format!("{path}: string longer than {max} bytes")),
            None => out.push(format!("{path}: not a string")),
        },
        Ty::Bool => {
            if !v.is_boolean() {
                out.push(format!("{path}: not a bool"));
            }
        }
        Ty::Long => {
            if !v.is_i64() {
                out.push(format!("{path}: not a long"));
            }
        }
        Ty::SetStr { max } => match v.as_array() {
            Some(a) => {
                if a.len() > usize::from(*max) + 1 {
                    out.push(format!("{path}: set larger than {max}"));
                }
                if a.iter().any(|x| !x.is_string()) {
                    out.push(format!("{path}: set element is not a string"));
                }
            }
            None => out.push(format!("{path}: not a set")),
        },
        Ty::SetLong { max } => match v.as_array() {
            Some(a) => {
                if a.len() > usize::from(*max) {
                    out.push(format!("{path}: set larger than {max}"));
                }
                if a.iter().any(|x| !x.is_i64()) {
                    out.push(format!("{path}: set element is not a long"));
                }
            }
            None => out.push(format!("{path}: not a set")),
        },
        Ty::Record(fields) => check_record(v, fields, path, false, out),
        Ty::PerAction(kind) => {
            let Some(m) = v.as_object() else {
                out.push(format!("{path}: not a record"));
                return;
            };
            match kind {
                PerActionKind::Arguments => check_no_null_or_float(v, path, out),
                PerActionKind::Opts | PerActionKind::UserAttributes => {
                    if m.values().any(|x| !x.is_string()) {
                        out.push(format!("{path}: value is not a string"));
                    }
                }
                PerActionKind::FlagValues => {
                    let set_of_strings =
                        |x: &Value| x.as_array().is_some_and(|a| a.iter().all(Value::is_string));
                    if m.values().any(|x| !set_of_strings(x)) {
                        out.push(format!("{path}: value is not a set of strings"));
                    }
                }
            }
        }
    }
}

fn check_record(
    v: &Value,
    fields: &[Field],
    path: &str,
    allow_unknown: bool,
    out: &mut Vec<String>,
) {
    let Some(m) = v.as_object() else {
        out.push(format!("{path}: not a record"));
        return;
    };
    for f in fields {
        let p = format!("{path}.{}", f.name);
        match m.get(f.name) {
            Some(x) => check_ty(x, &f.ty, &p, out),
            None if f.required => out.push(format!("{p}: missing")),
            None => {}
        }
    }
    for (k, x) in m {
        if fields.iter().any(|f| f.name == k) {
            continue;
        }
        if allow_unknown {
            check_no_null_or_float(x, &format!("{path}.{k}"), out);
        } else {
            out.push(format!("{path}.{k}: not a declared attribute"));
        }
    }
}

/// Check a JSON value against a field list: every required fact present,
/// every fact of its declared type and within its cap, no `null`, no
/// float. Unknown keys are allowed at the top level only (identity
/// dimensions and custom keys live there). Returns one line per finding;
/// empty means the value conforms.
pub fn conformance_errors(value: &Value, fields: &[Field]) -> Vec<String> {
    let mut out = Vec::new();
    check_record(value, fields, "context", true, &mut out);
    out
}

#[doc(hidden)]
#[macro_export]
macro_rules! facet_rust_ty {
    (Str) => { ::std::string::String };
    (Text) => { ::std::string::String };
    (Segment) => { ::std::string::String };
    (Joined) => { ::std::string::String };
    (Url) => { ::std::string::String };
    (Bool) => { bool };
    (Long) => { i64 };
    (StrSet) => { ::std::vec::Vec<::std::string::String> };
}

#[doc(hidden)]
#[macro_export]
macro_rules! facet_ty {
    (Str) => {
        $crate::facet::Ty::Str {
            max: $crate::facet::MAX_STRING,
        }
    };
    (Text) => {
        $crate::facet::Ty::Str {
            max: $crate::facet::MAX_TEXT,
        }
    };
    (Segment) => {
        $crate::facet::Ty::Str {
            max: $crate::facet::MAX_SEGMENT,
        }
    };
    (Joined) => {
        $crate::facet::Ty::Str {
            max: $crate::facet::MAX_JOINED,
        }
    };
    (Url) => {
        $crate::facet::Ty::Str {
            max: $crate::facet::MAX_URL,
        }
    };
    (Bool) => {
        $crate::facet::Ty::Bool
    };
    (Long) => {
        $crate::facet::Ty::Long
    };
    (StrSet) => {
        $crate::facet::Ty::SetStr {
            max: $crate::facet::MAX_SET,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! facet_to_value {
    (Str, $e:expr) => {
        $crate::facet::str_value(&$e, $crate::facet::MAX_STRING)
    };
    (Text, $e:expr) => {
        $crate::facet::str_value(&$e, $crate::facet::MAX_TEXT)
    };
    (Segment, $e:expr) => {
        $crate::facet::str_value(&$e, $crate::facet::MAX_SEGMENT)
    };
    (Joined, $e:expr) => {
        $crate::facet::str_value(&$e, $crate::facet::MAX_JOINED)
    };
    (Url, $e:expr) => {
        $crate::facet::str_value(&$e, $crate::facet::MAX_URL)
    };
    (Bool, $e:expr) => {
        $crate::__serde_json::Value::Bool($e)
    };
    (Long, $e:expr) => {
        $crate::__serde_json::Value::from($e)
    };
    (StrSet, $e:expr) => {
        $crate::facet::set_value(&$e)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! facet_since {
    ($default:literal) => {
        $default
    };
    ($default:literal, $own:literal) => {
        $own
    };
}

/// Declare a record of the context.
///
/// ```
/// agentum_policy_model::facet! {
///     /// Example facts.
///     pub struct Example ("example", since = 3, families = [Program]) {
///         /// A name.
///         name: Str,
///         /// Some names.
///         names: StrSet,
///         /// A switch added later.
///         on: Bool @4,
///     }
/// }
/// use agentum_policy_model::facet::Facet;
/// assert_eq!(Example::NAME, "example");
/// assert_eq!(Example::FIELDS.len(), 3);
/// assert_eq!(Example::default().to_value()["names"], serde_json::json!([]));
/// ```
///
/// Field types: `Str`, `Text`, `Segment`, `Joined`, `Url`, `Bool`, `Long`,
/// `StrSet` (see the module table). `@N` after a type overrides the
/// record's `since`. `families = []` means every family.
#[macro_export]
macro_rules! facet {
    (
        $(#[doc = $sdoc:literal])*
        pub struct $name:ident ($key:literal, since = $since:literal, families = [$($fam:ident),* $(,)?]) {
            $(
                $(#[doc = $fdoc:literal])*
                $fname:ident : $fty:ident $(@ $fsince:literal)?
            ),* $(,)?
        }
    ) => {
        $(#[doc = $sdoc])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $name {
            $(
                $(#[doc = $fdoc])*
                pub $fname: $crate::facet_rust_ty!($fty),
            )*
        }

        impl $crate::facet::Facet for $name {
            const NAME: &'static str = $key;
            const DOC: &'static str = concat!($($sdoc),*);
            const FAMILIES: &'static [$crate::action::Family] =
                &[$($crate::action::Family::$fam),*];
            const FIELDS: &'static [$crate::facet::Field] = &[
                $(
                    $crate::facet::Field {
                        name: stringify!($fname),
                        ty: $crate::facet_ty!($fty),
                        required: true,
                        since: $crate::facet_since!($since $(, $fsince)?),
                        families: Self::FAMILIES,
                        doc: concat!($($fdoc),*),
                    },
                )*
            ];

            fn to_value(&self) -> $crate::__serde_json::Value {
                let mut m = $crate::__serde_json::Map::new();
                $(
                    m.insert(
                        stringify!($fname).to_string(),
                        $crate::facet_to_value!($fty, self.$fname),
                    );
                )*
                $crate::__serde_json::Value::Object(m)
            }
        }
    };
}
