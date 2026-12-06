//! Shared `declared_tools` fence helper.
//!
//! The `declared_tools` registration contract says: "an agent may only invoke
//! tools it declared at register time." The simulate endpoint
//! (`routes/policies.rs::simulate_policy`) enforces this as a pre-Cedar fence;
//! this helper lifts the inline check out so the hot SDK evaluate path
//! (`/sdk/evaluate-tool-call`) and the local PDP's `authorize_with_context`
//! can share the exact same gate.
//!
//! Design notes:
//! - The two callers store `declared_tools` in different shapes — the central
//!   `Agent` row uses `Vec<String>` (`agentum-core::models::Agent`); the PDP's
//!   `EnforcementBundle` uses `HashSet<String>`. The helper accepts
//!   `IntoIterator<Item = &String>` so both call sites pass a borrow without
//!   reshaping.
//! - **Empty iterator = no fence.** An agent with `declared_tools = []` is
//!   treated as "unconstrained" (the legacy contract). This preserves
//!   backward compat for agents registered before this fence landed and for
//!   the permit-all default policy seeded by
//!   `routes/sdk.rs::DEFAULT_PERMIT_POLICY`.
//! - The helper takes the **bare** tool name. The PDP receives `action` as
//!   `"tool:<name>"`; the central SDK route wraps `body.tool_name` the same
//!   way at the call site. Callers strip the `"tool:"` prefix before calling
//!   the helper — keeping the helper protocol-agnostic.
//! - The simulate-side `"tool:"` prefix alias (deprecated; matched at
//!   `routes/policies.rs:265-266`) is preserved by the simulate call site: it
//!   tries the bare name first, then re-calls with the prefix re-applied if
//!   the input was prefixed. The helper itself is single-form.

use thiserror::Error;

pub use agentum_core::models::agent::GovernancePosture;

/// Returned by [`check_declared_tools`] when the requested tool name does not
/// appear in the agent's `declared_tools` list. Callers translate this into
/// the wire deny shape — `deny_code: "deny_declared_tools_mismatch"` —
/// surfaced by [`crate::DenyCode::DeclaredToolsMismatch`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("tool '{tool_name}' is not in agent's declared_tools")]
pub struct DeclaredToolsMismatch {
    pub tool_name: String,
}

/// Enforce the `declared_tools` boundary.
///
/// - Returns `Ok(())` when `declared_tools` is empty (legacy / unconstrained)
///   or when `tool_name` appears in the iterator.
/// - Returns `Err(DeclaredToolsMismatch { tool_name })` otherwise.
///
/// Callers must pass the **bare** tool name. The deprecated `"tool:<name>"`
/// prefix form used by some legacy callers is the call site's responsibility
/// to strip; see the simulate path in `routes/policies.rs` for the prefix
/// alias logic that re-tries with both forms.
pub fn check_declared_tools<'a, I>(
    declared_tools: I,
    tool_name: &str,
) -> Result<(), DeclaredToolsMismatch>
where
    I: IntoIterator<Item = &'a String>,
{
    let mut iter = declared_tools.into_iter().peekable();
    if iter.peek().is_none() {
        // Empty iterator = legacy unconstrained agent. No fence.
        return Ok(());
    }
    if iter.any(|t| t == tool_name) {
        return Ok(());
    }
    Err(DeclaredToolsMismatch {
        tool_name: tool_name.to_string(),
    })
}

/// Outcome of the posture-aware declared-tools fence
/// ([`check_declared_tools_with_posture`]).
///
/// Distinguishes a hard block (the caller returns a deny) from an
/// observe-mode "would-deny" (the caller ALLOWS but emits a `would_block` /
/// observed audit). The `Allow` variant carries no signal — the call passed
/// the fence cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostureDecision {
    /// The tool passed the fence — proceed (no audit signal).
    Allow,
    /// Observe mode: the tool would be denied under `Enforce`, but the posture
    /// is learning-only — the caller ALLOWS the call and emits a would-deny
    /// audit. Carries the mismatch so the caller can attribute it.
    WouldDeny(DeclaredToolsMismatch),
    /// Enforce (or inherit-with-fence): the tool is undeclared and must be
    /// blocked. Carries the mismatch for the deny shape / `deny_code`.
    Deny(DeclaredToolsMismatch),
}

/// Posture-aware declared-tools fence (GOVERNED-CAPABILITY-LIFECYCLE Phase A).
///
/// Branches on the agent's `governance_posture`:
///
/// * **`None` (inherit)** — EXACT legacy behavior: delegates to
///   [`check_declared_tools`]. Empty `declared_tools` is unconstrained (no
///   fence → `Allow`); a non-empty set blocks undeclared tools (`Deny`). This
///   path is byte-for-byte the pre-posture logic — no existing agent changes.
/// * **`Some(Observe)`** — learning mode: NEVER returns `Deny`. An undeclared
///   tool returns [`PostureDecision::WouldDeny`] so the caller can emit a
///   would-block audit, even when `declared_tools` is non-empty. Declared
///   tools (and the empty-unconstrained case) return `Allow`.
/// * **`Some(Enforce)`** — default-deny: undeclared tools return `Deny`, AND an
///   EMPTY `declared_tools` set means deny-ALL-tools (NOT unconstrained) — the
///   first undeclared tool against an empty set is denied.
///
/// Tool-name-agnostic: works for plain tool names and MCP wire-form names
/// alike (the caller passes the bare tool name, as with
/// [`check_declared_tools`]).
pub fn check_declared_tools_with_posture<'a, I>(
    declared_tools: I,
    tool_name: &str,
    posture: Option<GovernancePosture>,
) -> PostureDecision
where
    I: IntoIterator<Item = &'a String>,
{
    match posture {
        // Inherit / NULL → byte-for-byte the legacy fence. Empty = no fence.
        None => match check_declared_tools(declared_tools, tool_name) {
            Ok(()) => PostureDecision::Allow,
            Err(mismatch) => PostureDecision::Deny(mismatch),
        },
        // Observe → evaluate but never block. Membership is checked against the
        // full set (empty = unconstrained, so always Allow); a non-empty set
        // with the tool absent yields WouldDeny instead of Deny.
        Some(GovernancePosture::Observe) => match check_declared_tools(declared_tools, tool_name) {
            Ok(()) => PostureDecision::Allow,
            Err(mismatch) => PostureDecision::WouldDeny(mismatch),
        },
        // Enforce → default-deny. The declared set is the allowlist, and an
        // EMPTY set means deny-ALL-tools — so we do NOT short-circuit on empty.
        // A tool is allowed ONLY if it appears in the set.
        Some(GovernancePosture::Enforce) => {
            if declared_tools.into_iter().any(|t| t == tool_name) {
                PostureDecision::Allow
            } else {
                PostureDecision::Deny(DeclaredToolsMismatch {
                    tool_name: tool_name.to_string(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn empty_vec_is_unconstrained() {
        let tools: Vec<String> = vec![];
        assert!(check_declared_tools(&tools, "anything").is_ok());
    }

    #[test]
    fn empty_set_is_unconstrained() {
        let tools: HashSet<String> = HashSet::new();
        assert!(check_declared_tools(&tools, "anything").is_ok());
    }

    #[test]
    fn allows_when_tool_present_vec() {
        let tools = vec!["read_file".to_string(), "list_dir".to_string()];
        assert!(check_declared_tools(&tools, "read_file").is_ok());
    }

    #[test]
    fn allows_when_tool_present_set() {
        let mut tools = HashSet::new();
        tools.insert("read_file".to_string());
        tools.insert("list_dir".to_string());
        assert!(check_declared_tools(&tools, "list_dir").is_ok());
    }

    #[test]
    fn denies_when_tool_absent_vec() {
        let tools = vec!["read_file".to_string()];
        let err = check_declared_tools(&tools, "write_file").expect_err("must deny");
        assert_eq!(err.tool_name, "write_file");
    }

    #[test]
    fn denies_when_tool_absent_set() {
        let mut tools = HashSet::new();
        tools.insert("read_file".to_string());
        let err = check_declared_tools(&tools, "write_file").expect_err("must deny");
        assert_eq!(err.tool_name, "write_file");
    }

    #[test]
    fn exact_match_required_no_prefix_handling() {
        // The helper is protocol-agnostic: callers strip any `"tool:"` prefix
        // before invoking. A prefixed input against a bare-name list must
        // deny.
        let tools = vec!["read_file".to_string()];
        let err = check_declared_tools(&tools, "tool:read_file").expect_err("must deny");
        assert_eq!(err.tool_name, "tool:read_file");
    }

    // ─── posture-aware fence (GOVERNED-CAPABILITY-LIFECYCLE Phase A) ───────
    //
    // The absolute requirement: posture=None (inherit) must be IDENTICAL to
    // `check_declared_tools` — empty=allow-through, non-empty=fence blocks
    // undeclared. These tests pin that, plus the Observe / Enforce semantics.

    #[test]
    fn posture_none_empty_is_unconstrained_identical_to_legacy() {
        // Empty declared + inherit → Allow (no fence), byte-for-byte legacy.
        let tools: Vec<String> = vec![];
        assert_eq!(
            check_declared_tools_with_posture(&tools, "anything", None),
            PostureDecision::Allow
        );
    }

    #[test]
    fn posture_none_nonempty_blocks_undeclared_identical_to_legacy() {
        let tools = vec!["read_file".to_string()];
        // Declared tool passes.
        assert_eq!(
            check_declared_tools_with_posture(&tools, "read_file", None),
            PostureDecision::Allow
        );
        // Undeclared tool is a hard Deny — same as `check_declared_tools`.
        match check_declared_tools_with_posture(&tools, "write_file", None) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn posture_none_matches_legacy_helper_exactly() {
        // Cross-check: for every (declared, tool) the inherit path mirrors
        // `check_declared_tools` Ok→Allow / Err→Deny.
        let cases: &[(&[&str], &str)] =
            &[(&[], "x"), (&["a"], "a"), (&["a"], "b"), (&["a", "b"], "b")];
        for (declared, tool) in cases {
            let tools: Vec<String> = declared.iter().map(|s| s.to_string()).collect();
            let legacy = check_declared_tools(&tools, tool);
            let posture = check_declared_tools_with_posture(&tools, tool, None);
            match (legacy, posture) {
                (Ok(()), PostureDecision::Allow) => {}
                (Err(a), PostureDecision::Deny(b)) => assert_eq!(a, b),
                (l, p) => panic!("inherit diverged from legacy: {l:?} vs {p:?}"),
            }
        }
    }

    #[test]
    fn posture_observe_undeclared_is_would_deny_never_block() {
        // Non-empty declared + observe + undeclared → WouldDeny (NOT Deny).
        let tools = vec!["read_file".to_string()];
        match check_declared_tools_with_posture(
            &tools,
            "write_file",
            Some(GovernancePosture::Observe),
        ) {
            PostureDecision::WouldDeny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("observe must yield WouldDeny, got {other:?}"),
        }
        // A declared tool under observe still Allows cleanly.
        assert_eq!(
            check_declared_tools_with_posture(
                &tools,
                "read_file",
                Some(GovernancePosture::Observe)
            ),
            PostureDecision::Allow
        );
    }

    #[test]
    fn posture_observe_never_returns_deny() {
        // Even empty declared (would be unconstrained) — observe never Deny.
        let empty: Vec<String> = vec![];
        assert_eq!(
            check_declared_tools_with_posture(&empty, "x", Some(GovernancePosture::Observe)),
            PostureDecision::Allow
        );
    }

    #[test]
    fn posture_enforce_blocks_undeclared() {
        let tools = vec!["read_file".to_string()];
        assert_eq!(
            check_declared_tools_with_posture(
                &tools,
                "read_file",
                Some(GovernancePosture::Enforce)
            ),
            PostureDecision::Allow
        );
        match check_declared_tools_with_posture(
            &tools,
            "write_file",
            Some(GovernancePosture::Enforce),
        ) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "write_file"),
            other => panic!("enforce must Deny undeclared, got {other:?}"),
        }
    }

    #[test]
    fn posture_enforce_empty_declared_is_deny_all() {
        // The default-deny core: empty declared + enforce = deny EVERY tool
        // (NOT unconstrained — this is the key difference from inherit).
        let empty: Vec<String> = vec![];
        match check_declared_tools_with_posture(
            &empty,
            "anything",
            Some(GovernancePosture::Enforce),
        ) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "anything"),
            other => panic!("enforce + empty must deny-all, got {other:?}"),
        }
    }

    #[test]
    fn posture_is_tool_name_agnostic_mcp_wire_form() {
        // MCP wire-form names work identically (no framework specifics).
        let tools = vec!["agentum-fs____read_file____mcp".to_string()];
        assert_eq!(
            check_declared_tools_with_posture(
                &tools,
                "agentum-fs____read_file____mcp",
                Some(GovernancePosture::Enforce)
            ),
            PostureDecision::Allow
        );
        match check_declared_tools_with_posture(
            &tools,
            "agentum-fs____delete____mcp",
            Some(GovernancePosture::Enforce),
        ) {
            PostureDecision::Deny(m) => assert_eq!(m.tool_name, "agentum-fs____delete____mcp"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn deny_code_wire_string() {
        // Cross-reference for callers — `DenyCode::DeclaredToolsMismatch`
        // serialises as the wire string the helper deny path emits.
        assert_eq!(
            crate::DenyCode::DeclaredToolsMismatch.as_str(),
            "deny_declared_tools_mismatch"
        );
    }
}
