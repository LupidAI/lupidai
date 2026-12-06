//! Gate-2 v2 evaluation API (R01 §3.1 / §3.2): one Cedar request per
//! distinct execution, each carrying the structured facts as context.

use serde_json::Value;

use super::{ShellEvaluation, ShellSubAction, ShellToolConfig, SubActionCheck, SubActionDecision};

/// Maximum execution requests per tool call (R01 §3.2).
pub const MAX_EXEC_REQUESTS: usize = 128;

/// What a [`ShellRequest`] stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellRequestKind {
    /// The base `tool:<tool>` request.
    #[default]
    Base,
    /// One execution (`tool:<tool>:<bin>[:<verb>]`, remote `@via` forms).
    Exec,
    /// The single `tool:<tool>:@unanalyzable` request.
    Unanalyzable,
}

impl ShellRequestKind {
    /// `base` / `exec` / `unanalyzable`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Exec => "exec",
            Self::Unanalyzable => "unanalyzable",
        }
    }
}

/// One Cedar request of a shell tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRequest {
    /// Cedar action id.
    pub action: String,
    /// Complete-shape context (R01 §3.3). In-memory only: it carries the
    /// raw command / segment and must never be logged as-is.
    pub context: Value,
    /// Request kind.
    pub kind: ShellRequestKind,
}

/// v2 facts of one evaluated sub-action, aligned by index with
/// [`ShellEvaluation::sub_actions`].
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SubActionFacts {
    /// Request kind.
    pub kind: ShellRequestKind,
    /// Execution origin (`top`, `cmdsubst`, …); empty for base / v1.
    pub origin: String,
    /// Wrapper / executor chain.
    pub via: Vec<String>,
    /// Remote via chain (`ssm`, `ssm:ssh`); empty when local.
    pub remote_via: String,
    /// Audit projection of the context (no `segment` / `command`), ≤ 4 KiB.
    /// NOT yet DLP-redacted: the caller must mask it before auditing.
    pub facts: Value,
    /// Source text of the simple command, UNREDACTED (≤ 1 KiB).
    pub segment: String,
}

impl std::fmt::Debug for SubActionFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubActionFacts")
            .field("kind", &self.kind)
            .field("origin", &self.origin)
            .field("via", &self.via)
            .field("remote_via", &self.remote_via)
            .field("segment", &format!("<{} bytes>", self.segment.len()))
            .finish()
    }
}

/// One request of [`shell_requests`] with its facts and its local-equivalent
/// action (the hard-floor / tier key).
type RequestEntry = (ShellRequest, SubActionFacts, String);

/// Build every request of one shell tool call, in evaluation order (base,
/// `@unanalyzable`, executions in source order), with their v2 facts and
/// the unanalyzable reason codes.
///
/// R23: a thin wrapper over [`crate::describe`] for callers that have no
/// descriptor set and no session facts — built-in descriptors, the
/// endpoint plane, empty call meta, and the R21 `mcp` record read from the
/// tool name. `tool_name` is taken for a shell tool whatever it is called,
/// its command in `command` or `cmd`, as before. New code calls
/// [`crate::describe::tool_call`].
pub fn shell_requests(
    tool_name: &str,
    arguments_json: &str,
) -> (Vec<RequestEntry>, Vec<String>, Option<String>) {
    let described = crate::describe::legacy_shell_call(tool_name, arguments_json);
    let entries = described
        .requests
        .into_iter()
        .map(|r| {
            (
                ShellRequest {
                    action: r.action,
                    context: r.context.value,
                    kind: r.kind,
                },
                r.facts,
                r.local_equivalent,
            )
        })
        .collect();
    (entries, described.reasons, described.raw_command)
}

/// R01 §3.2: evaluate a shell tool call with v2 requests. EVERY request is
/// checked (no short-circuit) so the audit records each one; the verdict
/// ([`ShellEvaluation::verdict`]) is the first deny in order: base, then
/// `@unanalyzable`, then executions in source order. The `@unanalyzable`
/// request is a normal sub-action (it needs an explicit permit; it is NOT
/// under `tool:<tool>:*`), so [`ShellEvaluation::unanalyzable_reason`] stays
/// `None` and the reason codes are in [`ShellEvaluation::reasons`].
pub fn evaluate_shell_call_v2<F: FnMut(&ShellRequest) -> SubActionCheck>(
    cfg: &ShellToolConfig,
    tool_name: &str,
    arguments_json: &str,
    check: F,
) -> ShellEvaluation {
    let mut check = check;
    let (requests, reasons, raw) = shell_requests(tool_name, arguments_json);
    let mut sub_actions = Vec::with_capacity(requests.len());
    let mut facts = Vec::with_capacity(requests.len());
    for (req, sf, local) in requests {
        let c = check(&req);
        let hard_floor =
            !local.is_empty() && crate::shell_catalog::is_hard_floor_shell(cfg, &local);
        sub_actions.push(ShellSubAction {
            decision: if c.allowed {
                SubActionDecision::Allow
            } else {
                SubActionDecision::Deny
            },
            forbid: !c.allowed && (c.forbid || hard_floor),
            action: req.action,
        });
        facts.push(sf);
    }
    ShellEvaluation {
        sub_actions,
        unanalyzable_reason: None,
        raw_command: raw,
        facts,
        reasons,
    }
}

/// R01 §3.3 / §5: complete-shape `kind="base"` context for a NON-shell tool
/// call, with the `files` / `net` facets filled from its arguments. Unknown
/// tools / unparseable arguments give the default facets.
///
/// R21: like every endpoint tool-call context it carries the `mcp` record,
/// filled from the tool name when that is an MCP wire name
/// (`mcp__<server>__<tool>`, `<id>____<tool>____mcp`, `<tool>_mcp_<server>`;
/// see [`crate::mcp::split_mcp_tool_name`]) and all-empty otherwise. The
/// action id stays `tool:<name>`. An MCP `tools/call` seen on the wire uses
/// [`crate::mcp::mcp_request_context`], which builds on this.
///
/// R23: a thin wrapper over [`crate::describe`] (built-in descriptors, the
/// endpoint plane, empty call meta). Which arguments are paths or URLs
/// comes from the tool's built-in descriptor, not from a list of names
/// here; the context is v3 and also carries the projected `arguments`. The
/// call is never analyzed as a command, whatever the tool is. New code
/// calls [`crate::describe::tool_call`].
pub fn tool_call_context(tool_name: &str, arguments_json: &str) -> Value {
    crate::describe::legacy_tool_context(tool_name, arguments_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell_parse::ShellVerdict;

    fn args(cmd: &str) -> String {
        serde_json::json!({ "command": cmd }).to_string()
    }

    fn actions(cmd: &str) -> Vec<String> {
        shell_requests("bash", &args(cmd))
            .0
            .into_iter()
            .map(|(r, _, _)| r.action)
            .collect()
    }

    #[test]
    fn action_ids_per_kind() {
        assert_eq!(actions("ls -l"), vec!["tool:bash", "tool:bash:ls"]);
        assert_eq!(
            actions("kubectl --context r1 get pods"),
            vec!["tool:bash", "tool:bash:kubectl:get"]
        );
        assert_eq!(
            actions("aws ec2 describe-instances"),
            vec!["tool:bash", "tool:bash:aws:ec2:describe-instances"]
        );
        assert_eq!(actions("aws s3"), vec!["tool:bash", "tool:bash:aws:s3"]);
        assert_eq!(
            actions("aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters 'commands=[\"df -h\",\"ssh h df\",\"aws sts get-caller-identity\"]'"),
            vec![
                "tool:bash",
                "tool:bash:aws:ssm:send-command",
                "tool:bash:@ssm:df",
                "tool:bash:@ssm:ssh",
                "tool:bash:@ssm:@ssh:df",
                "tool:bash:@ssm:aws:sts:get-caller-identity",
            ]
        );
        assert_eq!(
            actions("kubectl exec p -- cat /x"),
            vec![
                "tool:bash",
                "tool:bash:kubectl:exec",
                "tool:bash:@kexec:cat"
            ]
        );
        assert_eq!(
            actions("docker exec c ls"),
            vec![
                "tool:bash",
                "tool:bash:docker:exec",
                "tool:bash:@container:ls"
            ]
        );
        assert_eq!(
            actions("ssh h uptime"),
            vec!["tool:bash", "tool:bash:ssh", "tool:bash:@ssh:uptime"]
        );
        assert_eq!(
            actions("ls; eval $X"),
            vec!["tool:bash", "tool:bash:@unanalyzable", "tool:bash:ls"]
        );
    }

    #[test]
    fn unanalyzable_request_carries_reasons() {
        let (reqs, reasons, _) = shell_requests("Bash", &args("sh -c \"$X\"; alias a=b"));
        assert_eq!(
            reasons,
            vec![
                "dynamic_shell_string".to_string(),
                "alias_definition".to_string()
            ]
        );
        let u = &reqs[1].0;
        assert_eq!(u.action, "tool:Bash:@unanalyzable");
        assert_eq!(u.kind, ShellRequestKind::Unanalyzable);
        assert_eq!(
            u.context["reasons"],
            serde_json::json!(["dynamic_shell_string", "alias_definition"])
        );
        assert_eq!(u.context["kind"], "unanalyzable");
        let (reqs, reasons, raw) = shell_requests("bash", "{\"nope\":1}");
        assert_eq!(reasons, vec!["invalid_arguments".to_string()]);
        assert_eq!(reqs.len(), 2);
        assert!(raw.is_none());
        let (_, reasons, _) = shell_requests("bash", &args("git --bogus log"));
        assert_eq!(reasons, vec!["unknown_global_flag".to_string()]);
    }

    #[test]
    fn every_request_is_checked_and_first_deny_wins() {
        let cfg = ShellToolConfig::default();
        let mut seen = Vec::new();
        let ev = evaluate_shell_call_v2(&cfg, "bash", &args("ls; cat /etc/hosts; eval $X"), |r| {
            seen.push((r.action.clone(), r.kind));
            if r.action == "tool:bash:cat" {
                SubActionCheck::forbidden()
            } else {
                SubActionCheck::allow()
            }
        });
        assert_eq!(
            seen.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>(),
            vec![
                "tool:bash",
                "tool:bash:@unanalyzable",
                "tool:bash:ls",
                "tool:bash:cat"
            ]
        );
        assert_eq!(ev.sub_actions.len(), ev.facts.len());
        assert_eq!(ev.reasons, vec!["dynamic_eval".to_string()]);
        assert_eq!(ev.unanalyzable_reason, None);
        match ev.verdict() {
            ShellVerdict::Deny { action, .. } => {
                assert_eq!(action.as_deref(), Some("tool:bash:cat"))
            }
            ShellVerdict::Allow => panic!("expected deny"),
        }
        // @unanalyzable denies before executions.
        let ev = evaluate_shell_call_v2(&cfg, "bash", &args("ls; eval $X"), |r| {
            if r.kind == ShellRequestKind::Unanalyzable || r.action == "tool:bash:ls" {
                SubActionCheck::default_deny()
            } else {
                SubActionCheck::allow()
            }
        });
        match ev.verdict() {
            ShellVerdict::Deny { action, .. } => {
                assert_eq!(action.as_deref(), Some("tool:bash:@unanalyzable"))
            }
            ShellVerdict::Allow => panic!("expected deny"),
        }
        // Base denies first.
        let ev = evaluate_shell_call_v2(&cfg, "bash", &args("ls"), |_| {
            SubActionCheck::default_deny()
        });
        match ev.verdict() {
            ShellVerdict::Deny { action, .. } => assert_eq!(action.as_deref(), Some("tool:bash")),
            ShellVerdict::Allow => panic!("expected deny"),
        }
        let ev = evaluate_shell_call_v2(&cfg, "bash", &args("ls | wc -l"), |_| {
            SubActionCheck::allow()
        });
        assert!(ev.verdict().is_allow());
        assert_eq!(ev.raw_command(), Some("ls | wc -l"));
    }

    #[test]
    fn facts_and_hard_floor_marking() {
        let cfg = ShellToolConfig::default();
        let ev = evaluate_shell_call_v2(
            &cfg,
            "bash",
            &args("aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=[\"docker ps\"]'"),
            |r| {
                if r.action.contains("@ssm") {
                    SubActionCheck::default_deny()
                } else {
                    SubActionCheck::allow()
                }
            },
        );
        let i = ev
            .sub_actions
            .iter()
            .position(|s| s.action == "tool:bash:@ssm:docker:ps")
            .unwrap_or(usize::MAX);
        assert!(i < ev.sub_actions.len(), "{:?}", ev.sub_actions);
        assert!(ev.sub_actions[i].forbid, "docker is hard floor");
        let f = &ev.facts[i];
        assert_eq!(f.kind, ShellRequestKind::Exec);
        assert_eq!(f.remote_via, "ssm");
        assert_eq!(f.via, vec!["ssm".to_string()]);
        assert!(f.facts.get("command").is_none() && f.facts.get("segment").is_none());
        assert_eq!(f.segment, "docker ps");
        assert_eq!(f.facts["remote"]["document"], "AWS-RunShellScript");
        let dbg = format!("{ev:?}");
        assert!(
            !dbg.contains("docker ps"),
            "Debug must not print segments: {dbg}"
        );
    }

    #[test]
    fn dedupe_and_cap() {
        // Same action + same context (segment ignored) ⇒ one request.
        assert_eq!(actions("ls; ls"), vec!["tool:bash", "tool:bash:ls"]);
        assert_eq!(actions("ls a; ls b").len(), 3);
        let cmd = (0..200)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let (reqs, reasons, _) = shell_requests("bash", &args(&cmd));
        assert!(reasons.contains(&"too_many_commands".to_string()));
        assert_eq!(reqs.len(), 2 + MAX_EXEC_REQUESTS);
    }

    #[test]
    fn contexts_have_identical_shape() {
        let (reqs, _, _) = shell_requests("bash", &args("cat /etc/hosts; eval $X"));
        let keys = |v: &Value| -> Vec<String> {
            v.as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        };
        let k0 = keys(&reqs[0].0.context);
        for (r, _, _) in &reqs {
            assert_eq!(keys(&r.context), k0, "{}", r.action);
        }
        let nt = tool_call_context("Read", "{\"file_path\":\"/root/.ssh/id_rsa\"}");
        assert_eq!(keys(&nt), k0);
        assert_eq!(nt["kind"], "base");
        assert_eq!(
            nt["files"]["read"],
            serde_json::json!(["/root/.ssh/id_rsa"])
        );
        assert!(nt["files"]["ancestors"]
            .as_array()
            .is_some_and(|a| a.contains(&serde_json::json!("/root/.ssh"))));
        let w = tool_call_context("Write", "{\"file_path\":\"/etc/x.pem\",\"content\":\"k\"}");
        assert_eq!(w["files"]["write"], serde_json::json!(["/etc/x.pem"]));
        assert_eq!(w["files"]["exts"], serde_json::json!([".pem"]));
        let e = tool_call_context("MultiEdit", "{\"file_path\":\"a/b.rs\"}");
        assert_eq!(e["files"]["write"], serde_json::json!(["rel:a/b.rs"]));
        let g = tool_call_context("Grep", "{\"pattern\":\"x\",\"path\":\"/var/log\"}");
        assert_eq!(
            g["files"]["recursive_roots"],
            serde_json::json!(["/var/log"])
        );
        let f = tool_call_context("WebFetch", "{\"url\":\"https://API.github.com/x?y=1\"}");
        assert_eq!(f["net"]["hosts"], serde_json::json!(["api.github.com"]));
        assert_eq!(f["net"]["methods"], serde_json::json!(["GET"]));
        let n = tool_call_context("Read", "not json");
        assert_eq!(keys(&n), k0);
    }

    /// R21: every request of a tool call (shell base / `@unanalyzable` /
    /// execution, non-shell tool) carries the five-key `mcp` record, empty
    /// for an ordinary tool and filled from an MCP wire name.
    #[test]
    fn every_context_carries_the_mcp_record() {
        let empty = serde_json::json!({
            "server": "", "tool": "", "transport": "", "host": "", "path": "",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false
        });
        let (reqs, _, _) = shell_requests("bash", &args("cat /etc/hosts; eval $X"));
        let kinds: Vec<ShellRequestKind> = reqs.iter().map(|(r, _, _)| r.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ShellRequestKind::Base,
                ShellRequestKind::Unanalyzable,
                ShellRequestKind::Exec
            ]
        );
        for (r, facts, _) in &reqs {
            assert_eq!(r.context["mcp"], empty, "{}", r.action);
            // The audit projection keeps it.
            assert_eq!(facts.facts["mcp"], empty, "{}", r.action);
        }
        for (tool, a) in [
            ("Read", "{\"file_path\":\"/etc/hosts\"}"),
            ("WebSearch", "{}"),
            ("Read", "not json"),
            ("", ""),
        ] {
            assert_eq!(tool_call_context(tool, a)["mcp"], empty, "{tool}");
        }

        let mcp = |server: &str, tool: &str| {
            serde_json::json!({
                "server": server, "tool": tool, "transport": "", "host": "", "path": "",
                // R23: the v3 facts, at their defaults for a record that was not
                // resolved through the MCP directory.
                "server_id": "", "client_name": "", "registered": false
            })
        };
        for (name, server, tool) in [
            ("mcp__github__create_issue", "github", "create_issue"),
            ("agentum-fs____read_file____mcp", "agentum-fs", "read_file"),
            ("read_file_mcp_fs", "fs", "read_file"),
        ] {
            let c = tool_call_context(name, "{}");
            assert_eq!(c["mcp"], mcp(server, tool), "{name}");
            // The tool name (and so the action id `tool:<name>`) is unchanged.
            assert_eq!(c["tool"], name);
        }
        // A shell tool exposed over MCP: every request names the server.
        let (reqs, _, _) = shell_requests("mcp__ops__bash", &args("ls; eval $X"));
        assert_eq!(reqs.len(), 3);
        for (r, _, _) in &reqs {
            assert_eq!(r.context["mcp"], mcp("ops", "bash"), "{}", r.action);
            assert!(r.action.starts_with("tool:mcp__ops__bash"), "{}", r.action);
        }
    }

    #[test]
    fn v1_evaluation_carries_default_facts() {
        let cfg = ShellToolConfig::default();
        let ev = crate::shell_parse::evaluate_shell_call(&cfg, "bash", &args("ls | wc"), |_| {
            SubActionCheck::allow()
        });
        assert_eq!(ev.sub_actions.len(), 3);
        assert_eq!(ev.facts.len(), 3);
        assert!(ev.reasons.is_empty());
        assert_eq!(ev.facts[1], SubActionFacts::default());
    }
}
