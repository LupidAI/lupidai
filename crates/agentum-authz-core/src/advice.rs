//! sqlx-free Cedar `@advice` parsing + categorical deny codes (ENG-4).
//!
//! Extracted verbatim from `agentum-authz::policy` so the OSS engine binaries
//! (PDP / shield) can parse `@advice("require_hitl[:...]")` annotations and
//! emit categorical [`DenyCode`]s without linking the Postgres-backed
//! `PolicyEngine` (and therefore `sqlx`). `agentum-authz` re-exports every
//! symbol here at the same paths it exposed before, so platform crates compile
//! unchanged.
//!
//! The contract is unchanged from B3 (`ad76517`): `@advice` is validated at
//! policy LOAD (`validate_advice_annotations`), loud at load and silent at eval
//! (`HitlAdvice::from_advice` uses `.ok()`).

use agentum_core::AgentumError;
use cedar_policy::PolicySet;

/// Machine-readable categorical code attached to every deny decision so
/// SDK consumers and operator dashboards can branch on the *category* of
/// denial instead of regex-matching `reason`. Allow decisions never carry
/// a code.
///
/// Wire format is `snake_case` (`"deny_cedar_policy"`, etc.) to keep
/// cross-language ergonomics — Python/Go/TS SDKs use the strings
/// directly. The set is **append-only**: removing a variant or renaming
/// its wire form breaks deployed SDKs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyCode {
    /// A `forbid(...)` rule in the active Cedar `PolicySet` matched.
    CedarPolicy,
    /// No policy was loaded yet; the engine fails CLOSED.
    NoPolicy,
    /// The supplied `context` was not valid JSON-as-Cedar (fail-CLOSED at
    /// `run_cedar`).
    InvalidContext,
    /// `cedar_policy::Request::new` rejected the principal/action/resource
    /// triple (fail-CLOSED).
    InvalidRequest,
    /// Policy advice requires Human-in-the-Loop approval but the SDK
    /// caller has not surfaced an approval yet.
    HitlPending,
    /// The advertised tool was not in the agent's `declared_tools` list.
    DeclaredToolsMismatch,
    /// SDK-side fail-closed: the policy round-trip timed out or the
    /// transport failed; the SDK chose deny per its configured `failMode`.
    FailClosed,
    /// The agent is not in the `"active"` lifecycle state. Emitted by
    /// the PDP's early-deny short-circuit when the enforcement bundle's
    /// `agent_status` is anything other than `"active"` (suspended,
    /// quarantined, killed, decommissioned, or any future inactive value
    /// — fail-CLOSED).
    DenyAgentInactive,
    /// The MCP tool call resolves to a server the agent has not been granted
    /// access to. Emitted by the PDP's pre-Cedar MCP-access fence
    /// (PASS2-MCP-01) when the bundle's `mcp_server_access` allowlist is
    /// active and excludes the tool's owning server — mirroring the cloud MCP
    /// gateway's `AccessCheck::AgentNotAuthorized` so both planes agree.
    DenyMcpServerNotGranted,
    /// VG-01: the local enforcement bundle is older than the operator-configured
    /// `max_staleness_secs` window (or no bundle was ever loaded while the gate
    /// is enabled). The engine refuses to serve off a frozen bundle when central
    /// has been unreachable past the window — fail CLOSED at the request
    /// boundary (engine gap G1). Emitted at both PDP decision surfaces
    /// (`/v1/authorize{,/batch}`) and the R22 proxy pre-flight. Default-OFF: an
    /// unset / zero window never produces this code.
    StaleBundle,
}

impl DenyCode {
    /// Wire string used in the JSON envelope and the SDK contract.
    pub fn as_str(&self) -> &'static str {
        match self {
            DenyCode::CedarPolicy => "deny_cedar_policy",
            DenyCode::NoPolicy => "deny_no_policy",
            DenyCode::InvalidContext => "deny_invalid_context",
            DenyCode::InvalidRequest => "deny_invalid_request",
            DenyCode::HitlPending => "deny_hitl_pending",
            DenyCode::DeclaredToolsMismatch => "deny_declared_tools_mismatch",
            DenyCode::FailClosed => "deny_fail_closed",
            DenyCode::DenyAgentInactive => "deny_agent_inactive",
            DenyCode::DenyMcpServerNotGranted => "deny_mcp_server_not_granted",
            DenyCode::StaleBundle => "deny_stale_bundle",
        }
    }
}

/// Extract the `advice` annotation from every policy that contributed to the
/// decision. Annotations without an explicit value (e.g. bare `@advice`) and
/// empty strings are filtered out — only meaningful advice values are
/// surfaced to the SDK.
pub fn collect_advice(response: &cedar_policy::Response, policy_set: &PolicySet) -> Vec<String> {
    response
        .diagnostics()
        .reason()
        .filter_map(|id| {
            policy_set
                .annotation(id, "advice")
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        })
        .collect()
}

/// Parsed representation of an `@advice("require_hitl[:params]")` value.
///
/// The SDK uses this to decide whether a `Deny` outcome should escalate to
/// `session.requestApproval(...)`. `params` is a `k=v[,k=v]` string after the
/// `:` separator — currently `approvals=<u32>` and `timeout=<secs>`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HitlAdvice {
    pub required_approvals: Option<u32>,
    pub timeout_seconds: Option<u32>,
}

impl HitlAdvice {
    /// Scan a list of advice values and return the first `require_hitl`
    /// directive. Returns `None` when no value starts with `require_hitl`
    /// (case-sensitive — Cedar annotations are case-sensitive) or when the
    /// params after `:` fail to parse as `k=v` pairs.
    ///
    /// This is the EVAL-time consumer. It uses `parse_require_hitl(...).ok()`
    /// so already-installed advice never crashes evaluation. Malformed advice
    /// is rejected at LOAD via `validate_advice_annotations` (called from the
    /// install boundary in `PolicyEngine::new` / `reload` / `reload_tenant` /
    /// `load_inline`), so we should never see a malformed advice value here in
    /// production unless someone bypassed the install boundary. Silent at
    /// eval, loud at load.
    pub fn from_advice(advice: &[String]) -> Option<Self> {
        for raw in advice {
            if let Ok(parsed) = parse_require_hitl(raw) {
                return Some(parsed);
            }
        }
        None
    }
}

/// Strongly-typed parse failure for `@advice("require_hitl[:...]")` values.
///
/// Surfaced at LOAD via `validate_advice_annotations` so a typo in a Cedar
/// `@advice` annotation (`aprovals=2`, `timeout=ten`, trailing comma) becomes
/// a loud reload failure instead of silently downgrading "require human
/// approval" to "no gate".
#[derive(Debug, thiserror::Error)]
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
///
/// Returns `Result` instead of `Option` so the install-boundary validator
/// can distinguish "this isn't a `require_hitl` directive at all" (caller
/// shouldn't have called us) from "this IS a `require_hitl` directive but is
/// malformed". Unknown keys, non-integer values, and empty pairs are now
/// rejected. Eval-time callers preserve previous semantics with `.ok()`.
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

/// Walk every policy in `ps`, read its `advice` annotation, and run
/// `parse_require_hitl` when the value starts with `require_hitl`. On the
/// first malformed advice value, bumps
/// `agentum_policy_advice_parse_failed_total{tenant=...}` and returns
/// `Err(AgentumError::PolicyParse(...))`.
///
/// `tenant_label` is the value emitted to the counter's `tenant` label —
/// the tenant id for per-tenant boundaries, or `SYSTEM_TENANT_ID_STR` for
/// global / inline / non-tenant install paths (matches the existing
/// system-tenant convention used by the rest of the engine).
///
/// Called from every install boundary (`PolicyEngine::new`,
/// `PolicyEngine::reload`, `PolicyEngine::reload_tenant`,
/// `PolicyEngine::load_inline`). NOT called from the eval-time consumer
/// (`HitlAdvice::from_advice`) — see the "silent at eval, loud at load"
/// note on `from_advice`.
/// Known `@advice(...)` directive prefixes. Any non-empty annotation value
/// whose prefix is NOT in this list is rejected at policy-load time so a typo
/// or a future directive that lacks a parser implementation fails loudly
/// instead of silently passing through to eval-time consumers (the silent-drop
/// bug B3 was designed to prevent).
///
/// **Append-only.** Add a new entry here at the same time you add the matching
/// parser and `validate_advice_annotations` dispatch branch. The test suite
/// enforces that unknown prefixes reject.
///
/// Registered prefixes:
/// - `require_hitl` — HITL escalation directive, parsed by `parse_require_hitl`.
/// - `capability` — capability-scoped policy marker emitted by the manifest
///   printer (`agentum-manifest/src/printer/v1.rs`) as `@advice("capability:<cap_id>")`.
///   It is an eval-time passthrough (no structured parse beyond the prefix), so it
///   has no dedicated parser branch below; it is validated by prefix membership
///   only. Adding it here is what lets capability-gated bundles load.
const KNOWN_ADVICE_PREFIXES: &[&str] = &["require_hitl", "capability"];

pub fn validate_advice_annotations(ps: &PolicySet, tenant_label: &str) -> Result<(), AgentumError> {
    for p in ps.policies() {
        if let Some(adv) = p.annotation("advice") {
            if adv.is_empty() {
                // `collect_advice` already filters empties at eval; skip here too.
                continue;
            }
            if adv.starts_with("require_hitl") {
                if let Err(e) = parse_require_hitl(adv) {
                    metrics::counter!(
                        "agentum_policy_advice_parse_failed_total",
                        "tenant" => tenant_label.to_string(),
                    )
                    .increment(1);
                    return Err(AgentumError::PolicyParse(format!(
                        "invalid @advice annotation: {e}"
                    )));
                }
            } else if !KNOWN_ADVICE_PREFIXES
                .iter()
                .any(|prefix| adv.starts_with(prefix))
            {
                // Unknown directive — reject at load so a future directive
                // can't bypass validation by using an unregistered prefix.
                metrics::counter!(
                    "agentum_policy_advice_parse_failed_total",
                    "tenant" => tenant_label.to_string(),
                )
                .increment(1);
                return Err(AgentumError::PolicyParse(format!(
                    "unknown @advice directive {adv:?}: add prefix to KNOWN_ADVICE_PREFIXES or use a registered directive"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::SYSTEM_TENANT_ID_STR;
    use std::str::FromStr;

    #[test]
    fn deny_code_wire_strings_are_stable() {
        assert_eq!(DenyCode::CedarPolicy.as_str(), "deny_cedar_policy");
        assert_eq!(DenyCode::NoPolicy.as_str(), "deny_no_policy");
        assert_eq!(DenyCode::InvalidContext.as_str(), "deny_invalid_context");
        assert_eq!(DenyCode::InvalidRequest.as_str(), "deny_invalid_request");
        assert_eq!(DenyCode::HitlPending.as_str(), "deny_hitl_pending");
        assert_eq!(
            DenyCode::DeclaredToolsMismatch.as_str(),
            "deny_declared_tools_mismatch"
        );
        assert_eq!(DenyCode::FailClosed.as_str(), "deny_fail_closed");
        assert_eq!(DenyCode::DenyAgentInactive.as_str(), "deny_agent_inactive");
        assert_eq!(
            DenyCode::DenyMcpServerNotGranted.as_str(),
            "deny_mcp_server_not_granted"
        );
        assert_eq!(DenyCode::StaleBundle.as_str(), "deny_stale_bundle");
    }

    #[test]
    fn parse_require_hitl_accepts_bare_form() {
        let parsed = parse_require_hitl("require_hitl").expect("bare form must parse");
        assert_eq!(
            parsed,
            HitlAdvice {
                required_approvals: None,
                timeout_seconds: None,
            }
        );
    }

    #[test]
    fn parse_require_hitl_accepts_full_form() {
        let parsed = parse_require_hitl("require_hitl:approvals=2,timeout=600")
            .expect("well-formed advice must parse");
        assert_eq!(
            parsed,
            HitlAdvice {
                required_approvals: Some(2),
                timeout_seconds: Some(600),
            }
        );
    }

    #[test]
    fn parse_require_hitl_rejects_unknown_key() {
        // The classic typo: `aprovals` instead of `approvals`. Previously this
        // silently parsed to HitlAdvice { None, None } — the gate vanished.
        let err = parse_require_hitl("require_hitl:aprovals=2").expect_err("unknown key must err");
        match err {
            AdviceParseError::UnknownKey { key, .. } => assert_eq!(key, "aprovals"),
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_require_hitl_rejects_non_integer_approvals() {
        let err = parse_require_hitl("require_hitl:approvals=two")
            .expect_err("non-integer approvals must err");
        match err {
            AdviceParseError::BadInt { key, value, .. } => {
                assert_eq!(key, "approvals");
                assert_eq!(value, "two");
            }
            other => panic!("expected BadInt, got {other:?}"),
        }
    }

    #[test]
    fn parse_require_hitl_rejects_trailing_comma() {
        let err =
            parse_require_hitl("require_hitl:approvals=2,").expect_err("trailing comma must err");
        assert!(
            matches!(err, AdviceParseError::Malformed { .. }),
            "expected Malformed, got {err:?}"
        );
    }

    #[test]
    fn validate_advice_annotations_passes_for_well_formed_policies() {
        let src = r#"
            @advice("require_hitl:approvals=1,timeout=300")
            permit(
              principal,
              action == Agentum::Action::"tool:write",
              resource is Agentum::Resource
            );
        "#;
        let ps = PolicySet::from_str(src).expect("cedar parses");
        validate_advice_annotations(&ps, SYSTEM_TENANT_ID_STR)
            .expect("well-formed @advice must pass validation");
    }

    #[test]
    fn unknown_advice_directive_rejected_at_load() {
        // OPEN-37: a directive whose prefix is not in KNOWN_ADVICE_PREFIXES
        // must be rejected at LOAD so a typo or an unregistered future
        // directive can't silently pass through to eval-time consumers.
        let src = r#"
            @advice("unknown_directive")
            permit(
              principal,
              action == Agentum::Action::"tool:read",
              resource is Agentum::Resource
            );
        "#;
        let ps = PolicySet::from_str(src).expect("cedar parses");
        let result = validate_advice_annotations(&ps, SYSTEM_TENANT_ID_STR);
        assert!(
            matches!(result, Err(AgentumError::PolicyParse(_))),
            "unknown @advice directive must reject at load, got {result:?}"
        );
    }
}
