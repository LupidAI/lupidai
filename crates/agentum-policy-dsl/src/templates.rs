//! RBAC role-shortcut expander (Task 1.4.6 — G31).
//!
//! Translates the high-level `roles:` section of a [`DeclarativePolicySpec`]
//! into the same [`DeclarativeRule`] shape the bottom-half compiler already
//! knows how to emit. Keeping the expansion here (instead of smearing it
//! through `compiler.rs`) means `compiler::compile_rule` stays a pure
//! string-builder and the role layer is swappable if a future sprint wants a
//! different role-definition surface.
//!
//! ## Pattern grammar
//!
//! Each string in a role's `allow` / `deny` list is one of:
//!
//! | Pattern                                            | Compiles to                           |
//! |----------------------------------------------------|---------------------------------------|
//! | `"*"`                                              | [`DeclarativeRule::AllActions`]       |
//! | `"http.<verb>:<host>[/<path>]"` (verb is specific) | [`DeclarativeRule::Http`] (method)    |
//! | `"http.*:<host>[/<path>]"`                         | [`DeclarativeRule::Http`] (method=*)  |
//! | `"mcp.tool.call:<server>::<tool>"`                 | [`DeclarativeRule::McpTool`] (server+)|
//! | `"mcp.tool.call:<tool>"` (no `::`)                 | [`DeclarativeRule::McpTool`] (server=None) |
//! | `"mcp.*:..."` (synonym for `mcp.tool.call:...`)    | same as `mcp.tool.call` — only one MCP action today |
//!
//! ### Host / path split
//! The `<target>` portion is split on the **first** `/`. The prefix is the
//! host; everything after (including the leading `/`) is the `path_like`
//! glob. `host == "*"` selects the resource-wildcard head; `path == "*"`
//! leaves `path_like` unset (a bare wildcard path carries no additional
//! constraint so emitting it would just add a `like "*"` clause that always
//! matches). A target with no `/` is host-only.
//!
//! ### MCP server / tool split
//! The `<target>` portion is split on `::`. With `::`, the left half is the
//! server name (or `*` → any server) and the right half is the tool name (or
//! `*` → any tool). Without `::`, the entire target is the tool and the
//! server is unset (matches any server).
//!
//! ### Why `::` instead of `/`?
//! MCP tool names commonly contain `/` (e.g. `linear/create_issue`). Using
//! `::` keeps the server/tool split unambiguous without needing to escape.
//!
//! ## Injected user guard
//!
//! Every expanded rule gets an injected `when_user = AttributeEquals { key:
//! user_role_field, value: role_name }` clause so Cedar only evaluates role
//! rules against callers whose `context.user.attributes["<field>"]` matches
//! the role literal. A missing user attribute falls through to the guard's
//! `has` short-circuit and fails the rule closed — same semantics as
//! hand-written `AttributeEquals` conditions.

use crate::compiler::{
    contains_unsafe_chars, CompileError, DeclarativeRule, HttpMethod, RoleDefinition,
    RolePatternList, UserCondition,
};

/// Expand a single `(role_name, RoleDefinition)` pair into the list of
/// `DeclarativeRule`s that implements its allow/deny lists.
///
/// `user_role_field` is the attribute key to inject into the `when_user`
/// clause (the caller has already validated / defaulted it).
pub(crate) fn expand_role(
    role_name: &str,
    def: &RoleDefinition,
    user_role_field: &str,
) -> Result<Vec<DeclarativeRule>, CompileError> {
    let name_trim = role_name.trim();
    if name_trim.is_empty() {
        return Err(CompileError::InvalidRole {
            role: role_name.to_string(),
            msg: "role name is empty or whitespace-only".to_string(),
        });
    }
    if contains_unsafe_chars(name_trim) {
        return Err(CompileError::InvalidRole {
            role: role_name.to_string(),
            msg: "role name contains invalid characters (quote, backslash, or control char)"
                .to_string(),
        });
    }

    let when_user = UserCondition::AttributeEquals {
        key: user_role_field.to_string(),
        value: name_trim.to_string(),
    };

    let mut out: Vec<DeclarativeRule> = Vec::new();

    if let Some(allow) = &def.allow {
        expand_list(name_trim, allow, true, &when_user, &mut out)?;
    }
    if let Some(deny) = &def.deny {
        expand_list(name_trim, deny, false, &when_user, &mut out)?;
    }
    Ok(out)
}

fn expand_list(
    role_name: &str,
    list: &RolePatternList,
    permit: bool,
    when_user: &UserCondition,
    out: &mut Vec<DeclarativeRule>,
) -> Result<(), CompileError> {
    match list {
        RolePatternList::All => {
            out.push(DeclarativeRule::AllActions {
                permit,
                when_user: Some(when_user.clone()),
                when_context: None,
                require_approval: false,
                approval_config: None,
                capability_required: None,
            });
        }
        RolePatternList::Patterns(patterns) => {
            if patterns.is_empty() {
                return Err(CompileError::InvalidRole {
                    role: role_name.to_string(),
                    msg: "pattern list is empty — use \"*\" to mean \"all actions\", or omit the field"
                        .to_string(),
                });
            }
            for pat in patterns {
                let rule = parse_role_pattern(role_name, pat, permit, when_user)?;
                out.push(rule);
            }
        }
    }
    Ok(())
}

/// Parse a single pattern string into a `DeclarativeRule` with the supplied
/// permit/forbid polarity and injected `when_user`.
///
/// Unknown action prefixes (anything outside `http.*` / `mcp.*` / the bare
/// `"*"`) surface a targeted error rather than silently compiling to
/// something that won't match any traffic.
pub(crate) fn parse_role_pattern(
    role_name: &str,
    pattern: &str,
    permit: bool,
    when_user: &UserCondition,
) -> Result<DeclarativeRule, CompileError> {
    let pat = pattern.trim();
    if pat.is_empty() {
        return Err(invalid(
            role_name,
            pattern,
            "pattern is empty or whitespace-only",
        ));
    }

    // Bare wildcard: all actions, all resources.
    if pat == "*" {
        return Ok(DeclarativeRule::AllActions {
            permit,
            when_user: Some(when_user.clone()),
            when_context: None,
            require_approval: false,
            approval_config: None,
            capability_required: None,
        });
    }

    // `<action>:<target>` split. First `:` — colons are already rejected by
    // the unsafe-char check when they appear inside hosts/paths/tools, so
    // this split is unambiguous for well-formed inputs.
    let Some((action_part, target_part)) = pat.split_once(':') else {
        return Err(invalid(
            role_name,
            pattern,
            "missing ':' — expected '<action>:<target>' (e.g. 'http.get:api.example.com/orders/*')",
        ));
    };
    let action = action_part.trim();
    let target = target_part.trim();
    if action.is_empty() {
        return Err(invalid(role_name, pattern, "action prefix is empty"));
    }
    if target.is_empty() {
        return Err(invalid(
            role_name,
            pattern,
            "target is empty — expected '<action>:<host>[/<path>]' for HTTP or '<action>:<server>::<tool>' for MCP",
        ));
    }

    if let Some(verb) = action.strip_prefix("http.") {
        return parse_http_pattern(role_name, pattern, verb, target, permit, when_user);
    }
    // Accept both the canonical `mcp.tool.call` and the family wildcard
    // `mcp.*`. Today only one MCP action exists, so the wildcard is a
    // synonym — future MCP actions would fan `mcp.*` into an `action in
    // [...]` list here.
    if action == "mcp.tool.call" || action == "mcp.*" {
        return parse_mcp_pattern(role_name, pattern, target, permit, when_user);
    }

    Err(invalid(
        role_name,
        pattern,
        "unknown action prefix — expected 'http.<verb>', 'http.*', 'mcp.tool.call', 'mcp.*', or '*'",
    ))
}

fn parse_http_pattern(
    role_name: &str,
    pattern: &str,
    verb: &str,
    target: &str,
    permit: bool,
    when_user: &UserCondition,
) -> Result<DeclarativeRule, CompileError> {
    let method = match verb {
        "get" | "GET" => HttpMethod::Get,
        "post" | "POST" => HttpMethod::Post,
        "put" | "PUT" => HttpMethod::Put,
        "delete" | "DELETE" => HttpMethod::Delete,
        "patch" | "PATCH" => HttpMethod::Patch,
        "*" => HttpMethod::Any,
        other => {
            return Err(invalid(
                role_name,
                pattern,
                &format!("unknown HTTP verb '{other}' — expected GET/POST/PUT/DELETE/PATCH/*"),
            ))
        }
    };

    // Target is `<host>[/<path>]`. Host grabs everything before the first
    // `/`; the path (if any) is what follows including the leading slash.
    let (host, path_like) = match target.find('/') {
        Some(slash) => {
            let host = &target[..slash];
            let path = &target[slash..]; // keeps the leading '/'
            (host, Some(path))
        }
        None => (target, None),
    };
    if host.is_empty() {
        return Err(invalid(
            role_name,
            pattern,
            "host is empty — for 'any host' use '*'",
        ));
    }

    let path_like = match path_like {
        // A bare `/*` path means "any path" — skip emitting a constraint so
        // the rule matches traffic regardless of path.
        Some("/") | Some("/*") => None,
        Some(p) => {
            if contains_unsafe_chars(p) {
                return Err(invalid(
                    role_name,
                    pattern,
                    "path_like contains invalid characters",
                ));
            }
            Some(p.to_string())
        }
        None => None,
    };

    Ok(DeclarativeRule::Http {
        permit,
        method,
        host: host.to_string(),
        path_like,
        when_user: Some(when_user.clone()),
        when_context: None,
        require_approval: false,
        approval_config: None,
        capability_required: None,
    })
}

fn parse_mcp_pattern(
    role_name: &str,
    pattern: &str,
    target: &str,
    permit: bool,
    when_user: &UserCondition,
) -> Result<DeclarativeRule, CompileError> {
    // `<server>::<tool>` (server may be `*` → any) OR plain `<tool>` (implies
    // any server). Split on `::` only — single `:` inside a server/tool is
    // rejected by the unsafe-char check anyway.
    let (server_opt, tool) = match target.split_once("::") {
        Some((s, t)) => {
            let server = s.trim();
            let tool = t.trim();
            if tool.is_empty() {
                return Err(invalid(
                    role_name,
                    pattern,
                    "mcp tool is empty after '::' — use '*' for any tool",
                ));
            }
            let server_out = if server == "*" || server.is_empty() {
                None
            } else {
                Some(server.to_string())
            };
            (server_out, tool.to_string())
        }
        None => (None, target.to_string()),
    };

    Ok(DeclarativeRule::McpTool {
        permit,
        server: server_opt,
        tool,
        when_user: Some(when_user.clone()),
        when_context: None,
        require_approval: false,
        approval_config: None,
        when: vec![],
        unless: vec![],
        canonical: false,
        capability_required: None,
    })
}

#[inline]
fn invalid(role: &str, pattern: &str, msg: &str) -> CompileError {
    CompileError::InvalidRole {
        role: role.to_string(),
        msg: format!("pattern {pattern:?}: {msg}"),
    }
}

// ─── Unit tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn when() -> UserCondition {
        UserCondition::AttributeEquals {
            key: "role".to_string(),
            value: "admin".to_string(),
        }
    }

    #[test]
    fn bare_star_compiles_to_all_actions() {
        let r = parse_role_pattern("admin", "*", true, &when()).unwrap();
        assert!(matches!(
            r,
            DeclarativeRule::AllActions { permit: true, .. }
        ));
    }

    #[test]
    fn http_specific_verb_with_host_and_path() {
        let r = parse_role_pattern(
            "developer",
            "http.post:api.codeforge.io/api/repos/*/files",
            true,
            &when(),
        )
        .unwrap();
        match r {
            DeclarativeRule::Http {
                method,
                host,
                path_like,
                permit,
                ..
            } => {
                assert_eq!(method, HttpMethod::Post);
                assert_eq!(host, "api.codeforge.io");
                assert_eq!(path_like.as_deref(), Some("/api/repos/*/files"));
                assert!(permit);
            }
            other => panic!("expected Http rule, got {other:?}"),
        }
    }

    #[test]
    fn http_wildcard_verb_and_host() {
        let r = parse_role_pattern("any", "http.*:*/*", true, &when()).unwrap();
        match r {
            DeclarativeRule::Http {
                method,
                host,
                path_like,
                ..
            } => {
                assert_eq!(method, HttpMethod::Any);
                assert_eq!(host, "*");
                // `/*` is stripped — wildcard path contributes no clause.
                assert_eq!(path_like, None);
            }
            other => panic!("expected Http rule, got {other:?}"),
        }
    }

    #[test]
    fn http_host_only_no_path() {
        let r = parse_role_pattern("viewer", "http.get:api.example.com", true, &when()).unwrap();
        match r {
            DeclarativeRule::Http {
                host, path_like, ..
            } => {
                assert_eq!(host, "api.example.com");
                assert_eq!(path_like, None);
            }
            other => panic!("expected Http rule, got {other:?}"),
        }
    }

    #[test]
    fn http_wildcard_host_with_specific_path() {
        let r = parse_role_pattern("viewer", "http.get:*/health", true, &when()).unwrap();
        match r {
            DeclarativeRule::Http {
                host, path_like, ..
            } => {
                assert_eq!(host, "*");
                assert_eq!(path_like.as_deref(), Some("/health"));
            }
            other => panic!("expected Http rule, got {other:?}"),
        }
    }

    #[test]
    fn mcp_server_scoped_tool() {
        let r = parse_role_pattern(
            "developer",
            "mcp.tool.call:jira::create_issue",
            true,
            &when(),
        )
        .unwrap();
        match r {
            DeclarativeRule::McpTool { server, tool, .. } => {
                assert_eq!(server.as_deref(), Some("jira"));
                assert_eq!(tool, "create_issue");
            }
            other => panic!("expected McpTool rule, got {other:?}"),
        }
    }

    #[test]
    fn mcp_any_server_specific_tool() {
        let r = parse_role_pattern("any", "mcp.tool.call:*::send", true, &when()).unwrap();
        match r {
            DeclarativeRule::McpTool { server, tool, .. } => {
                assert_eq!(server, None);
                assert_eq!(tool, "send");
            }
            other => panic!("expected McpTool rule, got {other:?}"),
        }
    }

    #[test]
    fn mcp_bare_tool_means_any_server() {
        let r = parse_role_pattern("any", "mcp.tool.call:send", true, &when()).unwrap();
        match r {
            DeclarativeRule::McpTool { server, tool, .. } => {
                assert_eq!(server, None);
                assert_eq!(tool, "send");
            }
            other => panic!("expected McpTool rule, got {other:?}"),
        }
    }

    #[test]
    fn mcp_family_wildcard_is_synonym_for_tool_call() {
        let r = parse_role_pattern("any", "mcp.*:jira::create_issue", true, &when()).unwrap();
        assert!(matches!(r, DeclarativeRule::McpTool { .. }));
    }

    #[test]
    fn missing_colon_is_rejected() {
        let err = parse_role_pattern("any", "http.get", true, &when()).unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn unknown_action_prefix_rejected() {
        let err = parse_role_pattern("any", "ftp.upload:*", true, &when()).unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn unknown_http_verb_rejected() {
        let err =
            parse_role_pattern("any", "http.head:api.example.com", true, &when()).unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn empty_pattern_rejected() {
        let err = parse_role_pattern("any", "   ", true, &when()).unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn unsafe_pattern_rejected_end_to_end() {
        // Host-level unsafe chars are rejected by the rule compiler (not the
        // pattern parser), which is what callers actually hit — `compile()`
        // returns `CompileError::InvalidRule` for the expanded rule.
        let mut roles = BTreeMap::new();
        roles.insert(
            "any".to_string(),
            RoleDefinition {
                allow: Some(RolePatternList::Patterns(vec!["http.get:a\"b.com".into()])),
                deny: None,
            },
        );
        let spec = crate::compiler::DeclarativePolicySpec {
            agent_id: "agent-1".into(),
            rules: vec![],
            roles,
            user_role_field: None,
        };
        let err = crate::compiler::compile(&spec).unwrap_err();
        assert!(
            matches!(err, CompileError::InvalidRule { .. }),
            "expected InvalidRule on unsafe host, got {err:?}"
        );
    }

    #[test]
    fn empty_role_name_rejected() {
        let def = RoleDefinition {
            allow: Some(RolePatternList::All),
            deny: None,
        };
        let err = expand_role("   ", &def, "role").unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn empty_pattern_list_rejected() {
        let def = RoleDefinition {
            allow: Some(RolePatternList::Patterns(vec![])),
            deny: None,
        };
        let err = expand_role("viewer", &def, "role").unwrap_err();
        assert!(matches!(err, CompileError::InvalidRole { .. }));
    }

    #[test]
    fn expand_role_injects_attribute_equals_guard() {
        let def = RoleDefinition {
            allow: Some(RolePatternList::Patterns(vec![
                "http.get:api.example.com/orders/*".into(),
            ])),
            deny: None,
        };
        let rules = expand_role("viewer", &def, "role").unwrap();
        assert_eq!(rules.len(), 1);
        match &rules[0] {
            DeclarativeRule::Http { when_user, .. } => match when_user {
                Some(UserCondition::AttributeEquals { key, value }) => {
                    assert_eq!(key, "role");
                    assert_eq!(value, "viewer");
                }
                other => panic!("expected AttributeEquals, got {other:?}"),
            },
            other => panic!("expected Http rule, got {other:?}"),
        }
    }

    #[test]
    fn expand_role_honours_custom_user_role_field() {
        let def = RoleDefinition {
            allow: Some(RolePatternList::All),
            deny: None,
        };
        let rules = expand_role("admin", &def, "group").unwrap();
        assert_eq!(rules.len(), 1);
        match &rules[0] {
            DeclarativeRule::AllActions {
                when_user: Some(UserCondition::AttributeEquals { key, value }),
                ..
            } => {
                assert_eq!(key, "group");
                assert_eq!(value, "admin");
            }
            other => panic!("expected AllActions with AttributeEquals guard, got {other:?}"),
        }
    }

    #[test]
    fn expand_role_emits_allow_then_deny() {
        let def = RoleDefinition {
            allow: Some(RolePatternList::Patterns(vec!["http.get:*/*".into()])),
            deny: Some(RolePatternList::Patterns(vec![
                "http.post:api.example.com/merge".into(),
            ])),
        };
        let rules = expand_role("developer", &def, "role").unwrap();
        assert_eq!(rules.len(), 2);
        assert!(matches!(
            rules[0],
            DeclarativeRule::Http { permit: true, .. }
        ));
        assert!(matches!(
            rules[1],
            DeclarativeRule::Http { permit: false, .. }
        ));
    }
}
