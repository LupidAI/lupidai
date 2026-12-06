//! Derived-template AST + hand-rolled parser.
//!
//! Grammar (normative; the parallel TypeScript implementation in
//! `sdk/typescript/src/manifest/derived-template.ts` must
//! match this byte-for-byte — see README.md "Derived template grammar"):
//!
//! ```text
//! template       := ( literal | placeholder )*
//! placeholder    := "${" sp? name (sp? "|" sp? op)* sp? "}"
//! op             := "regex_extract" sp string_literal
//!                 | "lowercase"
//!                 | "map" sp string_literal
//!                 | "default" sp string_literal
//! string_literal := '"' [^"]* '"'
//! name           := [a-z][a-z0-9_]*
//! sp             := one or more space/tab characters
//! ```
//!
//! Operators are intentionally hardcoded.
//! There is no expression language and no support for nested placeholders.

use crate::error::SchemaError;

/// One operator in a placeholder pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedOp {
    /// `regex_extract "pattern"` — extract group 1 of the regex, fall through if no match.
    RegexExtract(String),
    /// `lowercase` — lower-case the current string.
    Lowercase,
    /// key=value lookup. `map "k1=v1,k2=v2"`. On HIT → the mapped value; on MISS
    /// → empty string (so a following `default` fills it). Keys/values are the
    /// literal (already lower-cased by an upstream `lowercase` op if desired).
    /// First-match wins on duplicate keys; author order is preserved.
    Map(Vec<(String, String)>),
    /// `default "value"` — substitute the literal value when the upstream is empty.
    Default(String),
}

/// A `${name | op | op ...}` placeholder inside a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placeholder {
    pub name: String,
    pub ops: Vec<DerivedOp>,
}

/// One segment of a parsed template — either literal text or a placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Literal(String),
    Placeholder(Placeholder),
}

/// The full parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedTemplate {
    pub segments: Vec<Segment>,
}

impl DerivedTemplate {
    /// Parse a template string into a [`DerivedTemplate`].
    ///
    /// Errors:
    /// - Unclosed `${...}`.
    /// - Unknown operator (anything not in {`regex_extract`, `lowercase`, `map`, `default`}).
    /// - Missing or unquoted argument on `regex_extract` / `default`.
    /// - `regex_extract` pattern that fails `regex::Regex::new`.
    pub fn parse(s: &str) -> Result<Self, SchemaError> {
        let mut segments = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        let mut literal_start = 0;

        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                // Flush pending literal.
                if literal_start < i {
                    segments.push(Segment::Literal(s[literal_start..i].to_string()));
                }
                // Skip "${".
                i += 2;
                let (placeholder, consumed) = parse_placeholder(&s[i..])?;
                i += consumed;
                segments.push(Segment::Placeholder(placeholder));
                literal_start = i;
            } else {
                i += 1;
            }
        }

        if literal_start < bytes.len() {
            segments.push(Segment::Literal(s[literal_start..].to_string()));
        }

        Ok(DerivedTemplate { segments })
    }

    /// Evaluate this template against the already-resolved dimension map.
    /// Concatenates literal segments with resolved placeholders; each placeholder
    /// starts from `resolved.get(name)` (empty string if absent) and applies its
    /// ops in order. Op semantics (must match the parse-time docs + the TS
    /// `evaluateTemplate`): `RegexExtract(p)` → capture group 1 of `p` on the
    /// current value, unchanged on no-match/invalid; `Lowercase` → ASCII/Unicode
    /// lowercase; `Default(v)` → substitute `v` when the current value is empty;
    /// `Map(pairs)` → the value whose key equals the current value (first match
    /// wins), or empty string on miss (so a following `Default` fills it).
    /// Pure + sync; never panics.
    pub fn eval(&self, resolved: &std::collections::BTreeMap<String, String>) -> String {
        let mut out = String::new();
        for seg in &self.segments {
            match seg {
                Segment::Literal(s) => out.push_str(s),
                Segment::Placeholder(ph) => {
                    let mut cur = resolved.get(&ph.name).cloned().unwrap_or_default();
                    for op in &ph.ops {
                        cur = match op {
                            DerivedOp::Lowercase => cur.to_lowercase(),
                            DerivedOp::Default(v) => {
                                if cur.is_empty() {
                                    v.clone()
                                } else {
                                    cur
                                }
                            }
                            DerivedOp::Map(pairs) => pairs
                                .iter()
                                .find(|(k, _)| k == &cur)
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default(), // MISS → "" so a following `default` fills it
                            DerivedOp::RegexExtract(pat) => match regex::Regex::new(pat) {
                                Ok(re) => re
                                    .captures(&cur)
                                    .and_then(|c| c.get(1))
                                    .map(|m| m.as_str().to_string())
                                    .unwrap_or(cur),
                                Err(_) => cur, // pattern was validated at parse; be safe
                            },
                        };
                    }
                    out.push_str(&cur);
                }
            }
        }
        out
    }

    /// Names of dimensions this template references (one per placeholder, in order).
    pub fn referenced_dimensions(&self) -> Vec<&str> {
        self.segments
            .iter()
            .filter_map(|seg| match seg {
                Segment::Placeholder(p) => Some(p.name.as_str()),
                Segment::Literal(_) => None,
            })
            .collect()
    }
}

/// Parse the inside of a `${...}` block. The input starts AFTER `${`.
/// Returns the parsed placeholder and the number of bytes consumed (up to and
/// including the closing `}`).
fn parse_placeholder(input: &str) -> Result<(Placeholder, usize), SchemaError> {
    let mut idx = 0;
    let bytes = input.as_bytes();

    idx += skip_ws(&bytes[idx..]);

    // Parse name.
    let name_start = idx;
    while idx < bytes.len() {
        let c = bytes[idx];
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' {
            idx += 1;
        } else {
            break;
        }
    }
    if idx == name_start {
        return Err(SchemaError::DerivedTemplate(
            "expected dimension name after '${'".to_string(),
        ));
    }
    let name = input[name_start..idx].to_string();

    let mut ops = Vec::new();

    loop {
        idx += skip_ws(&bytes[idx..]);
        if idx >= bytes.len() {
            return Err(SchemaError::DerivedTemplate(
                "unclosed placeholder: missing '}'".to_string(),
            ));
        }
        match bytes[idx] {
            b'}' => {
                idx += 1; // consume '}'
                return Ok((Placeholder { name, ops }, idx));
            }
            b'|' => {
                idx += 1;
                idx += skip_ws(&bytes[idx..]);
                let (op, consumed) = parse_op(&input[idx..])?;
                idx += consumed;
                ops.push(op);
            }
            other => {
                return Err(SchemaError::DerivedTemplate(format!(
                    "expected '|' or '}}' in placeholder, found '{}'",
                    other as char
                )));
            }
        }
    }
}

fn parse_op(input: &str) -> Result<(DerivedOp, usize), SchemaError> {
    let bytes = input.as_bytes();
    // Op identifier: lowercase letters / underscores.
    let mut idx = 0;
    while idx < bytes.len() {
        let c = bytes[idx];
        if c.is_ascii_lowercase() || c == b'_' {
            idx += 1;
        } else {
            break;
        }
    }
    if idx == 0 {
        return Err(SchemaError::DerivedTemplate(
            "expected operator name after '|'".to_string(),
        ));
    }
    let name = &input[..idx];

    match name {
        "lowercase" => Ok((DerivedOp::Lowercase, idx)),
        "regex_extract" => {
            idx += skip_ws(&bytes[idx..]);
            let (lit, consumed) = parse_string_literal(&input[idx..])?;
            idx += consumed;
            // Validate the regex pattern compiles.
            regex::Regex::new(&lit)
                .map_err(|e| SchemaError::DerivedTemplate(format!("regex_extract pattern: {e}")))?;
            Ok((DerivedOp::RegexExtract(lit), idx))
        }
        "map" => {
            idx += skip_ws(&bytes[idx..]);
            let (lit, consumed) = parse_string_literal(&input[idx..])?;
            idx += consumed;
            // Split on ',' then each pair on the FIRST '='. Trim whitespace
            // around keys/values. Skip malformed pairs (no '=') rather than
            // erroring the whole parse (lenient, like the rest of the parser).
            let pairs = lit
                .split(',')
                .filter_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    Some((k.trim().to_string(), v.trim().to_string()))
                })
                .collect::<Vec<(String, String)>>();
            Ok((DerivedOp::Map(pairs), idx))
        }
        "default" => {
            idx += skip_ws(&bytes[idx..]);
            let (lit, consumed) = parse_string_literal(&input[idx..])?;
            idx += consumed;
            Ok((DerivedOp::Default(lit), idx))
        }
        other => Err(SchemaError::DerivedTemplate(format!(
            "unknown operator: {other}"
        ))),
    }
}

fn parse_string_literal(input: &str) -> Result<(String, usize), SchemaError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes[0] != b'"' {
        return Err(SchemaError::DerivedTemplate(
            "expected '\"' starting string literal".to_string(),
        ));
    }
    let mut idx = 1;
    while idx < bytes.len() && bytes[idx] != b'"' {
        idx += 1;
    }
    if idx >= bytes.len() {
        return Err(SchemaError::DerivedTemplate(
            "unclosed string literal".to_string(),
        ));
    }
    let lit = input[1..idx].to_string();
    Ok((lit, idx + 1)) // +1 to consume closing '"'
}

fn skip_ws(bytes: &[u8]) -> usize {
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pure_literal() {
        let t = DerivedTemplate::parse("hello world").unwrap();
        assert_eq!(
            t.segments,
            vec![Segment::Literal("hello world".to_string())]
        );
        assert!(t.referenced_dimensions().is_empty());
    }

    #[test]
    fn parses_single_placeholder_no_ops() {
        let t = DerivedTemplate::parse("${bot_id}").unwrap();
        assert_eq!(
            t.segments,
            vec![Segment::Placeholder(Placeholder {
                name: "bot_id".to_string(),
                ops: vec![],
            })]
        );
        assert_eq!(t.referenced_dimensions(), vec!["bot_id"]);
    }

    #[test]
    fn parses_regex_extract_then_default() {
        let t = DerivedTemplate::parse(
            r#"${end_user_id | regex_extract "^([a-z]+)_" | default "guest"}"#,
        )
        .unwrap();
        assert_eq!(t.segments.len(), 1);
        let Segment::Placeholder(ph) = &t.segments[0] else {
            panic!("expected placeholder");
        };
        assert_eq!(ph.name, "end_user_id");
        assert_eq!(
            ph.ops,
            vec![
                DerivedOp::RegexExtract("^([a-z]+)_".to_string()),
                DerivedOp::Default("guest".to_string()),
            ]
        );
        assert_eq!(t.referenced_dimensions(), vec!["end_user_id"]);
    }

    #[test]
    fn parses_lowercase_op() {
        let t = DerivedTemplate::parse("${x | lowercase}").unwrap();
        let Segment::Placeholder(ph) = &t.segments[0] else {
            panic!("expected placeholder");
        };
        assert_eq!(ph.ops, vec![DerivedOp::Lowercase]);
    }

    #[test]
    fn parses_literal_around_placeholder() {
        let t = DerivedTemplate::parse("prefix-${x}-suffix").unwrap();
        assert_eq!(
            t.segments,
            vec![
                Segment::Literal("prefix-".to_string()),
                Segment::Placeholder(Placeholder {
                    name: "x".to_string(),
                    ops: vec![],
                }),
                Segment::Literal("-suffix".to_string()),
            ]
        );
    }

    #[test]
    fn unknown_operator_errors() {
        let err = DerivedTemplate::parse("${x | shout}").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown operator: shout"), "got: {msg}");
    }

    #[test]
    fn bad_regex_errors() {
        let err = DerivedTemplate::parse(r#"${x | regex_extract "(unclosed"}"#).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("derived template parse error: regex_extract pattern:"),
            "got: {msg}"
        );
    }

    #[test]
    fn unclosed_placeholder_errors() {
        let err = DerivedTemplate::parse("${x").unwrap_err();
        assert!(err.to_string().contains("unclosed placeholder"));
    }

    #[test]
    fn unquoted_default_arg_errors() {
        let err = DerivedTemplate::parse("${x | default foo}").unwrap_err();
        assert!(err.to_string().contains("expected '\"'"));
    }

    #[test]
    fn eval_regex_extract_then_lowercase() {
        use std::collections::BTreeMap;
        let t = DerivedTemplate::parse(r#"${end_user_email | regex_extract "@(.+)$" | lowercase}"#)
            .unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("end_user_email".to_string(), "Alice@Acme.COM".to_string());
        assert_eq!(t.eval(&dims), "acme.com");
    }

    #[test]
    fn eval_map_hit() {
        use std::collections::BTreeMap;
        let t =
            DerivedTemplate::parse(r#"${d | map "acme.com=enterprise,globex.com=pro"}"#).unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("d".to_string(), "acme.com".to_string());
        assert_eq!(t.eval(&dims), "enterprise");
    }

    #[test]
    fn eval_map_miss_falls_through_to_default() {
        use std::collections::BTreeMap;
        let t =
            DerivedTemplate::parse(r#"${d | map "acme.com=enterprise" | default "free"}"#).unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("d".to_string(), "unknown.io".to_string());
        assert_eq!(t.eval(&dims), "free");
    }

    #[test]
    fn eval_map_miss_no_default_is_empty() {
        use std::collections::BTreeMap;
        let t = DerivedTemplate::parse(r#"${d | map "acme.com=enterprise"}"#).unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("d".to_string(), "x.io".to_string());
        assert_eq!(t.eval(&dims), "");
    }

    #[test]
    fn eval_full_email_to_tier_chain() {
        use std::collections::BTreeMap;
        let t = DerivedTemplate::parse(
            r#"${email | regex_extract "@(.+)$" | lowercase | map "acme.com=enterprise,globex.com=pro,gmail.com=free" | default "free"}"#,
        )
        .unwrap();

        let mut dims = BTreeMap::new();
        dims.insert("email".to_string(), "Bob@Acme.COM".to_string());
        assert_eq!(t.eval(&dims), "enterprise");

        let mut dims = BTreeMap::new();
        dims.insert("email".to_string(), "a@gmail.com".to_string());
        assert_eq!(t.eval(&dims), "free");

        // Absent email → regex no-match on "" → map miss → default "free".
        let dims = BTreeMap::new();
        assert_eq!(t.eval(&dims), "free");
    }

    #[test]
    fn parse_map_is_lenient_on_malformed_pairs() {
        // "acme.com" has no '=' and is skipped; the valid pair still parses.
        let t = DerivedTemplate::parse(r#"${d | map "acme.com,globex.com=pro"}"#).unwrap();
        let Segment::Placeholder(ph) = &t.segments[0] else {
            panic!("expected placeholder");
        };
        assert_eq!(
            ph.ops,
            vec![DerivedOp::Map(vec![(
                "globex.com".to_string(),
                "pro".to_string()
            )])]
        );
    }
}
