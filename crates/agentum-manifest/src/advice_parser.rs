//! Duplicated `@advice("require_hitl…")` parser.
//!
//! The authoritative parser lives at
//! `crates/agentum-authz/src/policy.rs::parse_require_hitl`. Importing
//! `agentum-authz` from `agentum-manifest` would pull `cedar-policy` and
//! the entire authz transitive graph into a crate that only needs ~40
//! lines of string parsing.
//!
//! This duplicates the advice parser logic deliberately; the natural home
//! for a shared implementation is `agentum-core`.
//!
//! **Contract parity:** unknown keys, non-integer values, empty pairs, and
//! trailing commas must all reject the same way as the upstream parser so
//! the manifest-side validator and the live engine agree.

use thiserror::Error;

/// Parsed `require_hitl` directive — minimal mirror of
/// `agentum_authz::policy::HitlAdvice`. We don't depend on `agentum-authz`
/// for typing; the validator only needs to know whether parsing *succeeds*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlAdvice {
    pub required_approvals: Option<u32>,
    pub timeout_seconds: Option<u32>,
}

/// Parse error — variants match `agentum_authz::policy::AdviceParseError`.
#[derive(Debug, Error)]
pub enum AdviceParseError {
    #[error("malformed advice {raw:?}: {reason}")]
    Malformed { raw: String, reason: &'static str },
    #[error("unknown advice key {key:?} in {raw:?}")]
    UnknownKey { raw: String, key: String },
    #[error("bad integer for {key:?} in {raw:?}: {value:?}")]
    BadInt {
        raw: String,
        key: String,
        value: String,
    },
}

/// Parse a single advice string. Accepts both the bare directive
/// (`"require_hitl"`) and the param-suffix form
/// (`"require_hitl:approvals=2,timeout=600"`).
pub fn parse_require_hitl(raw: &str) -> Result<HitlAdvice, AdviceParseError> {
    let rest = if raw == "require_hitl" {
        ""
    } else {
        raw.strip_prefix("require_hitl:")
            .ok_or_else(|| AdviceParseError::Malformed {
                raw: raw.to_string(),
                reason: "expected `require_hitl` or `require_hitl:`",
            })?
    };
    let mut required_approvals = None;
    let mut timeout_seconds = None;
    if !rest.is_empty() {
        for pair in rest.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                return Err(AdviceParseError::Malformed {
                    raw: raw.to_string(),
                    reason: "empty key=value pair (trailing or doubled comma)",
                });
            }
            let (key, val) = pair
                .split_once('=')
                .ok_or_else(|| AdviceParseError::Malformed {
                    raw: raw.to_string(),
                    reason: "expected `key=value`",
                })?;
            let key = key.trim();
            let val = val.trim();
            if key.is_empty() {
                return Err(AdviceParseError::Malformed {
                    raw: raw.to_string(),
                    reason: "empty key in key=value pair",
                });
            }
            match key {
                "approvals" => {
                    required_approvals =
                        Some(val.parse::<u32>().map_err(|_| AdviceParseError::BadInt {
                            raw: raw.to_string(),
                            key: key.to_string(),
                            value: val.to_string(),
                        })?);
                }
                "timeout" => {
                    timeout_seconds =
                        Some(val.parse::<u32>().map_err(|_| AdviceParseError::BadInt {
                            raw: raw.to_string(),
                            key: key.to_string(),
                            value: val.to_string(),
                        })?);
                }
                other => {
                    return Err(AdviceParseError::UnknownKey {
                        raw: raw.to_string(),
                        key: other.to_string(),
                    });
                }
            }
        }
    }
    Ok(HitlAdvice {
        required_approvals,
        timeout_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_form() {
        let parsed = parse_require_hitl("require_hitl").expect("bare form must parse");
        assert_eq!(parsed.required_approvals, None);
        assert_eq!(parsed.timeout_seconds, None);
    }

    #[test]
    fn full_form() {
        let parsed = parse_require_hitl("require_hitl:approvals=2,timeout=600")
            .expect("full form must parse");
        assert_eq!(parsed.required_approvals, Some(2));
        assert_eq!(parsed.timeout_seconds, Some(600));
    }

    #[test]
    fn rejects_unknown_key() {
        let err = parse_require_hitl("require_hitl:aprovals=2").expect_err("unknown key must err");
        match err {
            AdviceParseError::UnknownKey { key, .. } => assert_eq!(key, "aprovals"),
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    #[test]
    fn rejects_non_integer() {
        let err =
            parse_require_hitl("require_hitl:approvals=two").expect_err("non-integer must err");
        assert!(matches!(err, AdviceParseError::BadInt { .. }));
    }

    #[test]
    fn rejects_trailing_comma() {
        let err =
            parse_require_hitl("require_hitl:approvals=2,").expect_err("trailing comma must err");
        assert!(matches!(err, AdviceParseError::Malformed { .. }));
    }

    #[test]
    fn rejects_wrong_prefix() {
        let err = parse_require_hitl("not_require_hitl").expect_err("wrong prefix must err");
        assert!(matches!(err, AdviceParseError::Malformed { .. }));
    }
}
