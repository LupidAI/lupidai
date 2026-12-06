//! R23 §8.2–8.3 — convert Gate-3 device rows to Cedar.
//!
//! Gate-3 was a second rule language: regexes over the serialised JSON of
//! tool arguments (`device_tool_policies.argument_blocklist`), plus the
//! device tool lists `allowed_tools` / `blocked_tools` /
//! `allowed_mcp_servers`. R23 retires it; this module turns each row into
//! Cedar for the agents the device runs, or reports why it cannot.
//!
//! | Source | Cedar | Else |
//! |---|---|---|
//! | `blocked_tools` | `forbid (principal == A, action in [tool:X, …], resource);` (each spelling of X the agent declares, case-insensitively) | a name the agent never declared is emitted as written and reported |
//! | `allowed_tools` ≠ `["*"]` | `forbid (principal == A, action in Action::"tool", resource) when { context has arguments_text && !([..].contains(context.tool)) };` | — |
//! | `allowed_mcp_servers` | never applied (it was never enforced; applying it would start denying) | reported with the suggested rule |
//! | `argument_blocklist` literal / top-level alternation of literals, optionally wrapped in `.*` | `forbid (principal == A, action in [tool:T, …], resource) when { context has arguments_text && context has arguments_meta && (context.arguments_text like "*lit*" \|\| … \|\| context.arguments_meta.unparsed) };` (each spelling of T the agent knows, case-insensitively; + the same test on `context.command` for a shell tool) | any other regex construct, or a literal the argument masking would hide, is reported, not converted |
//! | severity `warn` | emitted commented out with `// TODO(R25): @mode("report")` | reported |
//! | severity `block_and_alert` | converted as `block` | the lost alert label is reported |
//!
//! The pattern classifier is a small hand-written scanner — no `regex`.
//! `context has arguments_text` keeps every converted rule (the argument
//! rules and the `allowed_tools` rule) inert on engines older than R23:
//! there Gate-3 still enforces the row, and their contexts lack the R23
//! keys (an unguarded rule would error, and an erroring forbid denies).
//!
//! Gate-3 matched tool names case-insensitively (`ArgumentRule::applies_to`
//! used `eq_ignore_ascii_case`); Cedar action ids are case-sensitive, so a
//! rule lists every spelling of the tool the agent declares or its
//! descriptors know, plus the name as written.
//!
//! Gate-3 searched the raw serialised arguments; a converted rule searches
//! `context.arguments_text`, the canonical JSON of the masked, capped
//! projection. Each converted argument rule therefore denies arguments
//! that are not a JSON object (`arguments_meta.unparsed`), and carries
//! `caveats` for what the projection hides (cut strings, masked values).
//! A literal that only ever occurs inside a value the default secret
//! detector masks (`AKIA…`, `ghp_…`, `-----BEGIN`, `Bearer …`, a JWT) can
//! never match and is reported as not expressible.
//!
//! The converted rules of one row for one agent form a block that starts
//! with the marker `// lupid:migrated-gate3 <policy_id>`; a policy that
//! already carries the marker is not converted again (idempotent).
//!
//! Flow (§8.3): dry run (default) → `propose` (one revision per agent,
//! through the tenant's normal approval rules; never a direct write) →
//! engines upgraded → `finalize` (refused while any device of the tenant
//! runs an engine older than the given minimum, any converted block is
//! not yet live, or — unless `accept_unconverted` — a rule could not be
//! converted or a row has no agent; then `migrated_to_cedar_at` is set and
//! central ships `argument_blocklist: []`).
//!
//! A row is converted for exactly the agents Gate-3 served it to
//! (`gate3_source`, the resolution of `load_argument_blocklist_for_agent`):
//! an agent bound to a device but not in its `installed_agents` got the
//! `'gateway'` row, and is reported in `agents_not_served`, not converted.
//!
//! The global `'gateway'` row is served to every agent of every tenant
//! that has no device row of its own, so a tenant-scoped finalize never
//! marks it. `finalize_gateway` (SuperAdmin only) marks it once no engine
//! of any tenant is older than the minimum and every agent that falls
//! back to it carries its converted block.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use agentum_core::AgentumError;

use crate::state::AppState;

/// Marker line that opens a converted block.
pub const MARKER: &str = "// lupid:migrated-gate3";

/// The marker line of one device-policy row.
pub fn marker_for(policy_id: &str) -> String {
    format!("{MARKER} {policy_id}")
}

// ─── Pattern classification (no regex) ─────────────────────────────────

/// What a Gate-3 pattern is, for Cedar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternClass {
    /// Literal alternatives: the pattern matches iff the text contains
    /// one of them.
    Literals(Vec<String>),
    /// A regex construct `like` cannot express.
    NotExpressible(String),
}

/// Characters with a meaning in a regex.
const META: &[char] = &[
    '.', '^', '$', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '\\',
];

/// Classify a Gate-3 pattern (see the module docs).
pub fn classify_pattern(pattern: &str) -> PatternClass {
    let mut p = pattern;
    // Optional `.*` wrapping: Gate-3 searched (unanchored), so a leading or
    // trailing `.*` changes nothing.
    while let Some(rest) = p.strip_prefix(".*") {
        p = rest;
    }
    while p.ends_with(".*") && !p.ends_with("\\.*") {
        p = &p[..p.len() - 2];
    }
    if p.is_empty() {
        return PatternClass::NotExpressible("the pattern matches every argument text".into());
    }
    let mut alternatives = Vec::new();
    let mut current = String::new();
    let mut chars = p.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(e) if META.contains(&e) || e == '/' || e == '-' || e == '"' => current.push(e),
                Some('d' | 'D' | 'w' | 'W' | 's' | 'S') => {
                    return PatternClass::NotExpressible(
                        "character class escape (\\d, \\w, \\s)".into(),
                    )
                }
                Some('b' | 'B' | 'A' | 'z' | 'Z') => {
                    return PatternClass::NotExpressible("anchor escape (\\b, \\A, \\z)".into())
                }
                Some(other) => {
                    return PatternClass::NotExpressible(format!("escape \\{other}"));
                }
                None => return PatternClass::NotExpressible("trailing backslash".into()),
            },
            '|' => {
                if current.is_empty() {
                    return PatternClass::NotExpressible("empty alternative".into());
                }
                alternatives.push(std::mem::take(&mut current));
            }
            '^' | '$' => return PatternClass::NotExpressible("anchor (^, $)".into()),
            '[' | ']' => return PatternClass::NotExpressible("character class ([...])".into()),
            '(' | ')' => return PatternClass::NotExpressible("group ((...))".into()),
            '*' | '+' | '?' | '{' | '}' => {
                return PatternClass::NotExpressible("quantifier (*, +, ?, {n})".into())
            }
            '.' => return PatternClass::NotExpressible("wildcard (.)".into()),
            other => current.push(other),
        }
    }
    if current.is_empty() {
        return PatternClass::NotExpressible("empty alternative".into());
    }
    alternatives.push(current);
    PatternClass::Literals(alternatives)
}

/// Escape a literal for a Cedar `like` pattern inside a string literal:
/// `*` is the wildcard (→ `\*`), and `\`, `"` and control characters are
/// string escapes.
pub fn like_escape(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for c in literal.chars() {
        match c {
            '*' => out.push_str("\\*"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Escape a value for a Cedar string literal.
pub fn str_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ─── Row conversion (pure) ─────────────────────────────────────────────

/// One Gate-3 argument rule as stored (an object, or a bare string which
/// R22 read as `*` + block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgRule {
    pub tool_name: String,
    pub pattern: String,
    pub severity: String,
}

/// Parse the stored `argument_blocklist` JSON (objects, bare strings, or
/// the legacy double-encoded strings).
pub fn parse_arg_rules(json_text: &str) -> Vec<ArgRule> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let obj = match &item {
            Value::String(s) => match serde_json::from_str::<Value>(s) {
                Ok(v @ Value::Object(_)) => v,
                _ => {
                    out.push(ArgRule {
                        tool_name: "*".into(),
                        pattern: s.clone(),
                        severity: "block".into(),
                    });
                    continue;
                }
            },
            v => v.clone(),
        };
        let text = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let pattern = text("pattern");
        if pattern.is_empty() {
            continue;
        }
        let tool = text("tool_name");
        let severity = text("severity");
        out.push(ArgRule {
            tool_name: if tool.is_empty() { "*".into() } else { tool },
            pattern,
            severity: if severity.is_empty() {
                "block".into()
            } else {
                severity
            },
        });
    }
    out
}

/// One device-policy row to convert.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gate3Row {
    pub policy_id: String,
    pub device_id: String,
    pub allowed_tools: Vec<String>,
    pub blocked_tools: Vec<String>,
    pub allowed_mcp_servers: Vec<String>,
    pub argument_rules: Vec<ArgRule>,
}

impl Gate3Row {
    /// Nothing in the row differs from the defaults.
    pub fn is_default(&self) -> bool {
        self.allowed_tools == ["*"]
            && self.blocked_tools.is_empty()
            && self.allowed_mcp_servers.is_empty()
            && self.argument_rules.is_empty()
    }
}

/// What the converter knows about one target agent.
#[derive(Debug, Clone, Default)]
pub struct TargetAgent {
    pub agent_id: String,
    /// Tool names the agent declares (for case variants of `blocked_tools`).
    pub known_tools: Vec<String>,
    /// Tool names its descriptors make shells.
    pub shell_tools: BTreeSet<String>,
}

/// One converted rule.
#[derive(Debug, Clone, Serialize)]
pub struct Converted {
    pub source: String,
    pub cedar: String,
    /// The rule is emitted commented out (severity `warn`).
    pub commented: bool,
    /// Where the converted rule sees less than Gate-3 did.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<String>,
}

/// One rule that could not be converted.
#[derive(Debug, Clone, Serialize)]
pub struct NotExpressible {
    pub source: String,
    pub tool: String,
    pub pattern: String,
    pub severity: String,
    pub reason: String,
}

/// One rule deliberately not applied.
#[derive(Debug, Clone, Serialize)]
pub struct NotApplied {
    pub source: String,
    pub reason: String,
    pub suggested_cedar: String,
}

/// The conversion of one row for one agent.
#[derive(Debug, Clone, Serialize)]
pub struct AgentConversion {
    pub agent_id: String,
    pub converted: Vec<Converted>,
    pub not_expressible: Vec<NotExpressible>,
    pub not_applied: Vec<NotApplied>,
    /// Notes the operator should read (unmatched tool names, lost alert
    /// labels, warn rules left commented).
    pub notes: Vec<String>,
    /// The marked block to append to the agent's policy; empty when
    /// nothing converted.
    pub cedar_block: String,
}

fn principal(agent_id: &str) -> String {
    format!("principal == Agentum::Agent::\"{}\"", str_escape(agent_id))
}

fn tool_action(name: &str) -> String {
    format!("Agentum::Action::\"tool:{}\"", str_escape(name))
}

/// Every spelling of `name` the agent knows (case-insensitively, as
/// Gate-3 compared tool names), plus `name` as written; and whether the
/// agent knows any spelling.
fn spellings(name: &str, agent: &TargetAgent) -> (Vec<String>, bool) {
    let mut out: BTreeSet<String> = agent
        .known_tools
        .iter()
        .filter(|t| t.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    let known = !out.is_empty();
    out.insert(name.to_string());
    (out.into_iter().collect(), known)
}

/// The token characters of the default secret detector.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Why a Gate-3 literal can never match `context.arguments_text`: it only
/// occurs inside a value the default secret detector replaces with
/// `<redacted>` (a token prefix at the start of a token, a PEM marker, a
/// `Bearer` token, a JWT header). `None` when it can match.
pub fn masked_literal(literal: &str) -> Option<String> {
    use agentum_policy_model::mask::{SecretDetector as _, PEM_MARKER, SECRET_PREFIXES};
    if literal.contains(PEM_MARKER) {
        return Some(format!(
            "the literal contains `{PEM_MARKER}`: a value with a PEM block is masked"
        ));
    }
    for (prefix, _) in SECRET_PREFIXES {
        let at_token_start = literal.match_indices(prefix).any(|(i, _)| {
            literal[..i]
                .chars()
                .next_back()
                .is_none_or(|c| !is_token_char(c))
        });
        if at_token_start {
            return Some(format!(
                "the literal starts a `{prefix}` token: a value with such a credential is masked"
            ));
        }
    }
    if literal.to_ascii_lowercase().contains("bearer") {
        return Some("the literal contains `Bearer`: a value with a bearer token is masked".into());
    }
    if literal.contains("eyJ") {
        return Some("the literal contains `eyJ`: a value with a JWT is masked".into());
    }
    if agentum_policy_model::mask::PrefixSecretDetector.is_secret(literal) {
        return Some("the literal is itself a credential: such a value is masked".into());
    }
    None
}

/// What a converted argument rule sees less of than Gate-3 did.
fn argument_caveats(shell: bool) -> Vec<String> {
    let mut out = vec![
        "only the first 512 bytes of each string argument and the first 4096 bytes of the argument text are searched (Gate-3 searched all of it); add `|| !context.arguments_meta.truncated.isEmpty()` to deny cut arguments".to_string(),
        "a string value that looks like a credential, or whose argument name does, is `<redacted>` in the text and a literal inside it is not seen; add `|| !context.arguments_meta.masked.isEmpty()` to deny masked arguments".to_string(),
        "arguments that are not a JSON object deny the call (`context.arguments_meta.unparsed`): Gate-3 searched their raw text".to_string(),
    ];
    if !shell {
        out.push(
            "the tool is not a shell: there is no `context.command` test to fall back on"
                .to_string(),
        );
    }
    out
}

/// Convert one row for one agent (pure; see the module docs).
pub fn convert_row(row: &Gate3Row, agent: &TargetAgent) -> AgentConversion {
    let p = principal(&agent.agent_id);
    let mut converted = Vec::new();
    let mut not_expressible = Vec::new();
    let mut not_applied = Vec::new();
    let mut notes = Vec::new();

    // blocked_tools
    if !row.blocked_tools.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for blocked in &row.blocked_tools {
            let (spelled, known) = spellings(blocked, agent);
            if !known {
                notes.push(format!(
                    "blocked tool `{blocked}` is not declared by the agent; emitted as written"
                ));
            }
            names.extend(spelled);
        }
        names.sort();
        names.dedup();
        let actions: Vec<String> = names.iter().map(|n| tool_action(n)).collect();
        converted.push(Converted {
            source: format!("blocked_tools: {:?}", row.blocked_tools),
            cedar: format!(
                "forbid ({p}, action in [{}], resource);",
                actions.join(", ")
            ),
            commented: false,
            caveats: Vec::new(),
        });
    }

    // allowed_tools
    if row.allowed_tools != ["*"] {
        let list: Vec<String> = row
            .allowed_tools
            .iter()
            .map(|t| format!("\"{}\"", str_escape(t)))
            .collect();
        converted.push(Converted {
            source: format!("allowed_tools: {:?}", row.allowed_tools),
            cedar: format!(
                "forbid ({p}, action in Agentum::Action::\"tool\", resource)\nwhen {{ context has arguments_text && !([{}].contains(context.tool)) }};",
                list.join(", ")
            ),
            commented: false,
            caveats: Vec::new(),
        });
    }

    // allowed_mcp_servers: reported, never applied.
    if !row.allowed_mcp_servers.is_empty() {
        let list: Vec<String> = row
            .allowed_mcp_servers
            .iter()
            .map(|t| format!("\"{}\"", str_escape(&t.to_ascii_lowercase())))
            .collect();
        not_applied.push(NotApplied {
            source: format!("allowed_mcp_servers: {:?}", row.allowed_mcp_servers),
            reason: "allowed_mcp_servers was never enforced; applying it would start denying"
                .into(),
            suggested_cedar: format!(
                "forbid ({p}, action in Agentum::Action::\"tool:mcp:*\", resource)\nunless {{ [{}].contains(context.mcp.server) }};",
                list.join(", ")
            ),
        });
    }

    // argument_blocklist
    for rule in &row.argument_rules {
        let source = format!(
            "argument_blocklist: {{tool_name: {:?}, pattern: {:?}, severity: {:?}}}",
            rule.tool_name, rule.pattern, rule.severity
        );
        let literals = match classify_pattern(&rule.pattern) {
            PatternClass::Literals(l) => l,
            PatternClass::NotExpressible(reason) => {
                not_expressible.push(NotExpressible {
                    source,
                    tool: rule.tool_name.clone(),
                    pattern: rule.pattern.clone(),
                    severity: rule.severity.clone(),
                    reason,
                });
                continue;
            }
        };
        if let Some(reason) = literals.iter().find_map(|l| masked_literal(l)) {
            not_expressible.push(NotExpressible {
                source,
                tool: rule.tool_name.clone(),
                pattern: rule.pattern.clone(),
                severity: rule.severity.clone(),
                reason,
            });
            continue;
        }
        let scope = if rule.tool_name == "*" {
            "action in Agentum::Action::\"tool\"".to_string()
        } else {
            let (spelled, known) = spellings(&rule.tool_name, agent);
            if !known {
                notes.push(format!(
                    "argument rule tool `{}` is not declared by the agent; the rule applies to that spelling only",
                    rule.tool_name
                ));
            }
            let actions: Vec<String> = spelled.iter().map(|n| tool_action(n)).collect();
            format!("action in [{}]", actions.join(", "))
        };
        let shell = rule.tool_name == "*"
            || agent
                .shell_tools
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&rule.tool_name));
        let mut tests: Vec<String> = literals
            .iter()
            .map(|l| format!("context.arguments_text like \"*{}*\"", like_escape(l)))
            .collect();
        if shell {
            tests.extend(
                literals
                    .iter()
                    .map(|l| format!("context.command like \"*{}*\"", like_escape(l))),
            );
        }
        tests.push("context.arguments_meta.unparsed".to_string());
        let cedar = format!(
            // Both v3 keys the rule reads are guarded, so it is inert on a pre-R23 engine
            // (where Gate-3 still enforces) and `needs_engine` lets the proposal through
            // before the engines are upgraded (§8.3 order).
            "forbid ({p}, {scope}, resource)\nwhen {{ context has arguments_text && context has arguments_meta && ({}) }};",
            tests.join(" || ")
        );
        let caveats = argument_caveats(shell);
        match rule.severity.as_str() {
            "warn" => {
                notes.push(format!(
                    "warn rule `{}` emitted commented out (report-only mode is R25)",
                    rule.pattern
                ));
                converted.push(Converted {
                    source,
                    cedar,
                    commented: true,
                    caveats,
                });
            }
            "block_and_alert" => {
                notes.push(format!(
                    "rule `{}` was block_and_alert: converted as a block; the alert label is lost",
                    rule.pattern
                ));
                converted.push(Converted {
                    source,
                    cedar,
                    commented: false,
                    caveats,
                });
            }
            _ => converted.push(Converted {
                source,
                cedar,
                commented: false,
                caveats,
            }),
        }
    }

    let cedar_block = if converted.is_empty() {
        String::new()
    } else {
        let mut b = marker_for(&row.policy_id);
        b.push('\n');
        for c in &converted {
            if c.commented {
                b.push_str("// TODO(R25): @mode(\"report\")\n");
                for line in c.cedar.lines() {
                    b.push_str("// ");
                    b.push_str(line);
                    b.push('\n');
                }
            } else {
                b.push_str(&c.cedar);
                b.push('\n');
            }
        }
        b
    };
    AgentConversion {
        agent_id: agent.agent_id.clone(),
        converted,
        not_expressible,
        not_applied,
        notes,
        cedar_block,
    }
}

/// `live` with `block` appended (or `None` when `live` already carries the
/// row's marker — the row was converted before).
pub fn append_block(live: &str, policy_id: &str, block: &str) -> Option<String> {
    if live.lines().any(|l| l.trim() == marker_for(policy_id)) {
        return None;
    }
    let mut out = live.trim_end().to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(block);
    Some(out)
}

// ─── Database side ─────────────────────────────────────────────────────

/// Options of one run.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MigrateOptions {
    /// Tenant to migrate (defaults to the operator's).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Convert the global `'gateway'` row for every agent of this tenant.
    #[serde(default)]
    pub gateway_tenant: Option<String>,
    /// Propose one revision per agent.
    #[serde(default)]
    pub propose: bool,
    /// Finalize (§8.3 step 4).
    #[serde(default)]
    pub finalize: bool,
    /// Minimum engine version that understands R23 Cedar (required to
    /// finalize; falls back to `AGENTUM_R23_MIN_ENGINE_VERSION`).
    #[serde(default)]
    pub min_engine_version: Option<String>,
    /// Finalize even though some rules could not be converted (or a row
    /// has no agent): the operator has read the report and accepts that
    /// those rules stop being enforced.
    #[serde(default)]
    pub accept_unconverted: bool,
    /// Finalize the deployment-wide `'gateway'` row (SuperAdmin only; see
    /// the module docs). Runs instead of the tenant conversion.
    #[serde(default)]
    pub finalize_gateway: bool,
}

fn json_list(text: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(text).unwrap_or_default()
}

/// The newest unfinalized row per device of a tenant (the `'gateway'` row
/// excluded), and the `'gateway'` row.
pub async fn load_rows(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<(Vec<Gate3Row>, Option<Gate3Row>), AgentumError> {
    let rows = sqlx::query(
        "SELECT dtp.policy_id, dtp.device_id, dtp.allowed_tools, dtp.blocked_tools, \
                dtp.allowed_mcp_servers, dtp.argument_blocklist \
         FROM device_tool_policies dtp \
         JOIN devices d ON d.device_id = dtp.device_id \
         WHERE d.tenant_id = $1 AND dtp.device_id <> 'gateway' \
           AND dtp.migrated_to_cedar_at IS NULL \
         ORDER BY dtp.device_id, dtp.created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    let mut out: Vec<Gate3Row> = Vec::new();
    for r in &rows {
        let row = row_from(r);
        if out.last().is_some_and(|l| l.device_id == row.device_id) {
            continue; // an older version of the same device
        }
        out.push(row);
    }
    let gw = sqlx::query(
        "SELECT policy_id, device_id, allowed_tools, blocked_tools, allowed_mcp_servers, \
                argument_blocklist \
         FROM device_tool_policies \
         WHERE device_id = 'gateway' AND migrated_to_cedar_at IS NULL \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?
    .map(|r| row_from(&r));
    Ok((out, gw))
}

fn row_from(r: &sqlx::any::AnyRow) -> Gate3Row {
    let text = |k: &str| r.try_get::<String, _>(k).unwrap_or_default();
    Gate3Row {
        policy_id: text("policy_id"),
        device_id: text("device_id"),
        allowed_tools: {
            let v = json_list(&text("allowed_tools"));
            if v.is_empty() && text("allowed_tools").trim().is_empty() {
                vec!["*".into()]
            } else {
                v
            }
        },
        blocked_tools: json_list(&text("blocked_tools")),
        allowed_mcp_servers: json_list(&text("allowed_mcp_servers")),
        argument_rules: parse_arg_rules(&text("argument_blocklist")),
    }
}

/// The device whose Gate-3 row central serves to `agent_id`, resolved the
/// way `routes::policies::load_argument_blocklist_for_agent` resolves it:
/// a row whose device id is the agent id, else the newest row of a device
/// that lists the agent in `installed_agents`, else `'gateway'`. Being
/// bound to a device (`agents.device_id`) is not enough: Gate-3 never
/// served that device's row to such an agent, so converting it for the
/// agent would start denying calls Gate-3 allowed.
async fn gate3_source(pool: &sqlx::AnyPool, agent_id: &str) -> Result<String, AgentumError> {
    let direct: Option<String> = sqlx::query_scalar(
        "SELECT device_id FROM device_tool_policies WHERE device_id = $1 LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    if let Some(device) = direct {
        return Ok(device);
    }
    let installed: Option<String> = sqlx::query_scalar(
        "SELECT dtp.device_id FROM device_tool_policies dtp \
         JOIN devices d ON d.device_id = dtp.device_id \
         WHERE d.installed_agents LIKE $1 \
         ORDER BY dtp.created_at DESC LIMIT 1",
    )
    .bind(format!("%{agent_id}%"))
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(installed.unwrap_or_else(|| "gateway".to_string()))
}

/// The agents a row reaches, split by whether Gate-3 actually served the
/// row to them ([`gate3_source`]). Candidates: an agent whose id is the
/// device id, agents bound to the device, agents in its `installed_agents`
/// (for `'gateway'`: every agent of the tenant). The second list is the
/// candidates the row never reached, reported and not converted for.
async fn row_agents(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<(Vec<String>, Vec<String>), AgentumError> {
    let candidates = if device_id == "gateway" {
        sqlx::query_scalar("SELECT agent_id FROM agents WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(AgentumError::Database)?
    } else {
        candidate_agent_ids(pool, tenant_id, device_id).await?
    };
    let (mut served, mut not_served) = (Vec::new(), Vec::new());
    for agent in candidates {
        if gate3_source(pool, &agent).await? == device_id {
            served.push(agent);
        } else {
            not_served.push(agent);
        }
    }
    Ok((served, not_served))
}

/// The agents that may be meant by a device row: an agent whose id is the
/// device id, agents bound to the device, agents in its `installed_agents`.
async fn candidate_agent_ids(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<Vec<String>, AgentumError> {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let rows = sqlx::query(
        "SELECT agent_id FROM agents WHERE tenant_id = $1 AND (agent_id = $2 OR device_id = $2)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    for r in rows {
        if let Ok(id) = r.try_get::<String, _>("agent_id") {
            ids.insert(id);
        }
    }
    let installed: Option<String> = sqlx::query_scalar(
        "SELECT installed_agents FROM devices WHERE device_id = $1 AND tenant_id = $2",
    )
    .bind(device_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    for id in installed.as_deref().map(json_list).unwrap_or_default() {
        let exists: Option<String> = sqlx::query_scalar(
            "SELECT agent_id FROM agents WHERE agent_id = $1 AND tenant_id = $2",
        )
        .bind(&id)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(AgentumError::Database)?;
        if exists.is_some() {
            ids.insert(id);
        }
    }
    Ok(ids.into_iter().collect())
}

async fn target_agent(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<TargetAgent, AgentumError> {
    let declared: Option<String> =
        sqlx::query_scalar("SELECT declared_tools FROM agents WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_optional(pool)
            .await
            .map_err(AgentumError::Database)?;
    let descriptors =
        crate::policy_validation::try_effective_descriptor_set(pool, tenant_id, agent_id).await?;
    let mut known_tools = declared.as_deref().map(json_list).unwrap_or_default();
    known_tools.extend(
        descriptors
            .iter()
            .flat_map(|d| d.matcher.names.iter().cloned()),
    );
    known_tools.sort();
    known_tools.dedup();
    Ok(TargetAgent {
        agent_id: agent_id.to_string(),
        known_tools,
        shell_tools: descriptors
            .shell_tool_names()
            .into_iter()
            .map(str::to_string)
            .collect(),
    })
}

/// The `devices` whose engine is older than `min` (or unknown): of one
/// tenant, or of every tenant when `tenant_id` is `None`.
async fn old_engines(
    pool: &sqlx::AnyPool,
    tenant_id: Option<&str>,
    min: &agentum_core::engine_version::EngineVersion,
) -> Result<Vec<Value>, AgentumError> {
    let rows = match tenant_id {
        Some(t) => {
            sqlx::query(
                "SELECT device_id, tenant_id, COALESCE(engine_version, '') AS engine_version \
             FROM devices WHERE tenant_id = $1 AND device_id <> 'gateway'",
            )
            .bind(t)
            .fetch_all(pool)
            .await
        }
        None => {
            sqlx::query(
                "SELECT device_id, tenant_id, COALESCE(engine_version, '') AS engine_version \
             FROM devices WHERE device_id <> 'gateway'",
            )
            .fetch_all(pool)
            .await
        }
    }
    .map_err(AgentumError::Database)?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let device: String = r.try_get("device_id").unwrap_or_default();
            let tenant: String = r.try_get("tenant_id").unwrap_or_default();
            let version: String = r.try_get("engine_version").unwrap_or_default();
            let current = agentum_core::engine_version::EngineVersion::parse(&version)
                .is_some_and(|v| v >= *min);
            (!current).then(
                || json!({ "device_id": device, "tenant_id": tenant, "engine_version": version }),
            )
        })
        .collect())
}

/// The minimum engine version of a finalize (the option, else
/// `AGENTUM_R23_MIN_ENGINE_VERSION`).
fn min_engine_version(
    opts: &MigrateOptions,
) -> Option<agentum_core::engine_version::EngineVersion> {
    let raw = opts
        .min_engine_version
        .clone()
        .or_else(|| std::env::var("AGENTUM_R23_MIN_ENGINE_VERSION").ok())
        .unwrap_or_default();
    agentum_core::engine_version::EngineVersion::parse(&raw)
}

/// The agent has a device row of its own, so `load_argument_blocklist_for_agent`
/// (steps 1–2) never falls back to the `'gateway'` row for it.
async fn has_own_device_row(pool: &sqlx::AnyPool, agent_id: &str) -> Result<bool, AgentumError> {
    let direct: Option<String> = sqlx::query_scalar(
        "SELECT policy_id FROM device_tool_policies WHERE device_id = $1 LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    if direct.is_some() {
        return Ok(true);
    }
    let installed: Option<String> = sqlx::query_scalar(
        "SELECT dtp.policy_id FROM device_tool_policies dtp \
         JOIN devices d ON d.device_id = dtp.device_id \
         WHERE d.installed_agents LIKE $1 LIMIT 1",
    )
    .bind(format!("%{agent_id}%"))
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(installed.is_some())
}

/// Finalize the deployment-wide `'gateway'` row (SuperAdmin; checked by
/// the caller). Refused while any engine of any tenant is older than the
/// minimum, while an agent of any tenant that falls back to the row lacks
/// its converted block, or (unless `accept_unconverted`) while a rule of
/// the row cannot be converted.
async fn finalize_gateway(
    state: &Arc<AppState>,
    opts: &MigrateOptions,
) -> Result<Value, AgentumError> {
    let pool = &state.pool;
    let gw = sqlx::query(
        "SELECT policy_id, device_id, allowed_tools, blocked_tools, allowed_mcp_servers, \
                argument_blocklist \
         FROM device_tool_policies \
         WHERE device_id = 'gateway' AND migrated_to_cedar_at IS NULL \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?
    .map(|r| row_from(&r));
    let Some(gw) = gw else {
        return Ok(json!({ "finalized": false, "reason": "no unfinalized 'gateway' row" }));
    };
    let Some(min) = min_engine_version(opts) else {
        return Ok(json!({
            "finalized": false,
            "reason": "min_engine_version is required (the first engine version built with R23)",
        }));
    };
    let old = old_engines(pool, None, &min).await?;
    if !old.is_empty() {
        return Ok(json!({
            "finalized": false,
            "reason": "devices of some tenant run an engine older than min_engine_version",
            "devices": old,
        }));
    }
    // Whether the row converts to a block at all does not depend on the
    // agent (only the spellings inside it do).
    let probe = convert_row(&gw, &TargetAgent::default());
    if !probe.not_expressible.is_empty() && !opts.accept_unconverted {
        return Ok(json!({
            "finalized": false,
            "reason": "rules of the 'gateway' row could not be converted; pass accept_unconverted to drop them",
            "not_expressible": probe.not_expressible,
        }));
    }
    let mut tenants: BTreeSet<String> = BTreeSet::new();
    let mut missing: Vec<Value> = Vec::new();
    let agents = sqlx::query("SELECT agent_id, tenant_id FROM agents")
        .fetch_all(pool)
        .await
        .map_err(AgentumError::Database)?;
    for r in &agents {
        let agent_id: String = r.try_get("agent_id").unwrap_or_default();
        let tenant_id: String = r.try_get("tenant_id").unwrap_or_default();
        if agent_id.is_empty() || has_own_device_row(pool, &agent_id).await? {
            continue;
        }
        tenants.insert(tenant_id.clone());
        if probe.cedar_block.is_empty() {
            continue;
        }
        let live = state
            .policy
            .store()
            .get_policy(&tenant_id, &agent_id)
            .await
            .map_err(|e| AgentumError::Gateway(format!("cedar policy store read: {e}")))?
            .map(|p| p.cedar_source)
            .unwrap_or_default();
        if !live.lines().any(|l| l.trim() == marker_for(&gw.policy_id)) {
            missing.push(json!({ "tenant_id": tenant_id, "agent_id": agent_id }));
        }
    }
    if !missing.is_empty() {
        return Ok(json!({
            "finalized": false,
            "reason": "agents that fall back to the 'gateway' row do not carry its converted block yet (convert it with gateway_tenant for each of their tenants, then approve)",
            "pending_agents": missing,
        }));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let res = sqlx::query(
        "UPDATE device_tool_policies SET migrated_to_cedar_at = $1 \
         WHERE device_id = 'gateway' AND migrated_to_cedar_at IS NULL",
    )
    .bind(&now)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;
    for tenant_id in &tenants {
        crate::routes::policies::run_post_write_reload(state, tenant_id).await?;
    }
    Ok(json!({
        "finalized": true,
        "policy_id": gw.policy_id,
        "rows": res.rows_affected(),
        "tenants_reloaded": tenants,
    }))
}

/// Run the converter (see the module docs). The operator's role and
/// tenant have been checked by the caller.
pub async fn run(
    state: &Arc<AppState>,
    op: &crate::middleware::OperatorIdentity,
    opts: &MigrateOptions,
) -> Result<Value, AgentumError> {
    let tenant_id = opts
        .tenant_id
        .clone()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| op.tenant_id.clone());
    let pool = &state.pool;
    if opts.finalize_gateway {
        return Ok(json!({
            "tenant_id": Value::Null,
            "dry_run": false,
            "finalize_gateway": finalize_gateway(state, opts).await?,
        }));
    }
    let (rows, gateway) = load_rows(pool, &tenant_id).await?;

    let mut work: Vec<(Gate3Row, Vec<String>)> = Vec::new();
    // Per row: candidate agents the row was never served to (reported).
    let mut not_served: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for row in rows {
        let (agents, skipped) = row_agents(pool, &tenant_id, &row.device_id).await?;
        not_served.insert(row.policy_id.clone(), skipped);
        work.push((row, agents));
    }
    let mut gateway_report = Value::Null;
    if let Some(gw) = gateway {
        if gw.is_default() {
            gateway_report = json!({ "policy_id": gw.policy_id, "status": "default" });
        } else if opts.gateway_tenant.as_deref() == Some(tenant_id.as_str()) {
            let (agents, skipped) = row_agents(pool, &tenant_id, "gateway").await?;
            gateway_report = json!({
                "policy_id": gw.policy_id, "status": "converted_for_tenant",
                "agents_with_own_row": skipped,
            });
            work.push((gw, agents));
        } else {
            gateway_report = json!({
                "policy_id": gw.policy_id,
                "status": "needs_gateway_tenant",
                "reason": "the global 'gateway' row has no single owner; pass --gateway-tenant <id> to convert it for every agent of that tenant",
            });
        }
    }

    let mut devices = Vec::new();
    let mut pending_blocks = 0usize;
    // Rows whose rules finalize would stop enforcing without a Cedar
    // replacement (a rule not expressible, or no agent to convert for).
    let mut unconverted: Vec<Value> = Vec::new();
    for (row, agent_ids) in &work {
        let mut agents_out = Vec::new();
        if row.is_default() {
            devices.push(json!({
                "device_id": row.device_id, "policy_id": row.policy_id,
                "status": "default", "agents": [],
            }));
            continue;
        }
        if agent_ids.is_empty() && row.device_id != "gateway" {
            unconverted.push(json!({
                "device_id": row.device_id, "policy_id": row.policy_id,
                "reason": "no_bound_agent",
            }));
        }
        let skipped = not_served.get(&row.policy_id).cloned().unwrap_or_default();
        if agent_ids.is_empty() {
            devices.push(json!({
                "device_id": row.device_id, "policy_id": row.policy_id,
                "status": "no_bound_agent", "agents": [],
                "agents_not_served": skipped,
            }));
            continue;
        }
        for agent_id in agent_ids {
            let agent = target_agent(pool, &tenant_id, agent_id).await?;
            let conversion = convert_row(row, &agent);
            // (The 'gateway' row's own finalize checks its rules.)
            if !conversion.not_expressible.is_empty() && row.device_id != "gateway" {
                unconverted.push(json!({
                    "device_id": row.device_id, "policy_id": row.policy_id,
                    "agent_id": agent_id, "reason": "not_expressible",
                    "rules": conversion.not_expressible.len(),
                }));
            }
            let live = state
                .policy
                .store()
                .get_policy(&tenant_id, agent_id)
                .await
                .map_err(|e| AgentumError::Gateway(format!("cedar policy store read: {e}")))?
                .map(|p| p.cedar_source);
            let live_text = live.clone().unwrap_or_default();
            let proposed = if conversion.cedar_block.is_empty() {
                None
            } else {
                append_block(&live_text, &row.policy_id, &conversion.cedar_block)
            };
            let already = !conversion.cedar_block.is_empty() && proposed.is_none();
            if proposed.is_some() {
                pending_blocks += 1;
            }
            let diagnostics = if conversion.cedar_block.is_empty() {
                Vec::new()
            } else {
                let overlay =
                    crate::policy_validation::agent_overlay(pool, &tenant_id, agent_id).await?;
                crate::policy_validation::diagnostics_for(&conversion.cedar_block, &overlay, false)?
            };
            let mut entry = json!({
                "agent_id": agent_id,
                "converted": conversion.converted,
                "not_expressible": conversion.not_expressible,
                "not_applied": conversion.not_applied,
                "notes": conversion.notes,
                "cedar": conversion.cedar_block,
                "already_migrated": already,
                "diagnostics": diagnostics,
            });
            if opts.propose && !opts.finalize {
                if let Some(text) = proposed {
                    entry["revision"] = propose(state, op, agent_id, live.as_deref(), text).await;
                }
            }
            agents_out.push(entry);
        }
        devices.push(json!({
            "device_id": row.device_id,
            "policy_id": row.policy_id,
            "status": "converted",
            "agents": agents_out,
            // Bound to the device but served another row by Gate-3 (their
            // own row, or 'gateway'): not converted for, so nothing they
            // were allowed starts being denied.
            "agents_not_served": skipped,
        }));
    }

    let mut report = json!({
        "tenant_id": tenant_id,
        "dry_run": !opts.propose && !opts.finalize,
        "devices": devices,
        "gateway": gateway_report,
    });

    if opts.finalize {
        report["finalize"] =
            finalize(state, &tenant_id, opts, &work, pending_blocks, &unconverted).await?;
    }
    Ok(report)
}

/// Propose `text` as the agent's new policy through the normal revision
/// path (CAS on the live text the block was appended to).
async fn propose(
    state: &Arc<AppState>,
    op: &crate::middleware::OperatorIdentity,
    agent_id: &str,
    live: Option<&str>,
    text: String,
) -> Value {
    let scope = match state.agent_resolver.resolve(agent_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return json!({ "status": "not_proposed", "reason": "agent_has_no_project" }),
        Err(e) => return json!({ "status": "error", "reason": e.to_string() }),
    };
    let (workspace_id, project_id) = (scope.workspace_id, scope.project_id);
    let base = crate::self_approval::policy_fingerprint(live);
    match crate::routes::policies::propose_scoped_policy_update(
        state,
        op,
        workspace_id,
        project_id,
        agent_id,
        text,
        Some(&base),
    )
    .await
    {
        Ok(p) => {
            json!({ "status": "proposed", "http_status": p.status.as_u16(), "outcome": p.body })
        }
        Err(crate::routes::policies::ScopedProposeError::StaleBase { .. }) => {
            json!({ "status": "stale_base", "reason": "the live policy changed; run again" })
        }
        Err(crate::routes::policies::ScopedProposeError::Api(e)) => {
            json!({ "status": "error", "reason": e.0.to_string() })
        }
    }
}

/// §8.3 step 4.
async fn finalize(
    state: &Arc<AppState>,
    tenant_id: &str,
    opts: &MigrateOptions,
    work: &[(Gate3Row, Vec<String>)],
    pending_blocks: usize,
    unconverted: &[Value],
) -> Result<Value, AgentumError> {
    let Some(min) = min_engine_version(opts) else {
        return Ok(json!({
            "finalized": false,
            "reason": "min_engine_version is required (the first engine version built with R23)",
        }));
    };
    let old = old_engines(&state.pool, Some(tenant_id), &min).await?;
    if !old.is_empty() {
        return Ok(json!({
            "finalized": false,
            "reason": "devices run an engine older than min_engine_version",
            "devices": old,
        }));
    }
    if pending_blocks > 0 {
        return Ok(json!({
            "finalized": false,
            "reason": "converted rules are not live for every agent yet (propose and approve first)",
            "pending_agents": pending_blocks,
        }));
    }
    if !unconverted.is_empty() && !opts.accept_unconverted {
        return Ok(json!({
            "finalized": false,
            "reason": "some rules could not be converted or have no agent; read the report and pass accept_unconverted to stop enforcing them",
            "unconverted": unconverted,
        }));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let mut marked = 0u64;
    for (row, _) in work {
        // The 'gateway' row is served to agents of every tenant: a tenant's
        // finalize never marks it (see `finalize_gateway`).
        if row.device_id == "gateway" {
            continue;
        }
        let res = sqlx::query(
            "UPDATE device_tool_policies SET migrated_to_cedar_at = $1 \
             WHERE policy_id = $2 AND migrated_to_cedar_at IS NULL",
        )
        .bind(&now)
        .bind(&row.policy_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        marked += res.rows_affected();
    }
    // Older versions of the same devices are never served again either.
    sqlx::query(
        "UPDATE device_tool_policies SET migrated_to_cedar_at = $1 \
         WHERE migrated_to_cedar_at IS NULL AND device_id IN \
               (SELECT device_id FROM devices WHERE tenant_id = $2 AND device_id <> 'gateway')",
    )
    .bind(&now)
    .bind(tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    // Bundles re-sync (they now carry `argument_blocklist: []`).
    crate::routes::policies::run_post_write_reload(state, tenant_id).await?;
    let gateway_converted = work.iter().any(|(row, _)| row.device_id == "gateway");
    let mut out = json!({ "finalized": true, "rows": marked });
    if gateway_converted {
        out["gateway"] = json!({
            "finalized": false,
            "reason": "the 'gateway' row is deployment-wide; a SuperAdmin finalizes it with finalize_gateway once every tenant that falls back to it has converted",
        });
    }
    Ok(out)
}

/// `POST /admin/policy/migrate-gate3` — Admin of the tenant (SuperAdmin
/// for any tenant). Body: [`MigrateOptions`]. A dry run (the default)
/// changes nothing; `propose` creates revisions; `finalize` marks rows.
async fn migrate_gate3_handler(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    axum::Extension(op): axum::Extension<crate::middleware::OperatorIdentity>,
    axum::Json(opts): axum::Json<MigrateOptions>,
) -> Result<axum::Json<Value>, crate::error::ApiError> {
    crate::middleware::require_role(&op, crate::middleware::OperatorRole::Admin)?;
    if let Some(t) = opts.tenant_id.as_deref().filter(|t| !t.is_empty()) {
        if t != op.tenant_id && !op.role.is_super_admin() {
            return Err(crate::error::ApiError(AgentumError::PermissionDenied(
                format!("operator tenant {} cannot migrate tenant {t}", op.tenant_id),
            )));
        }
    }
    if opts.gateway_tenant.is_some() && !op.role.is_super_admin() {
        // The 'gateway' row is deployment-wide.
        if opts.gateway_tenant.as_deref() != Some(op.tenant_id.as_str()) {
            return Err(crate::error::ApiError(AgentumError::PermissionDenied(
                "gateway_tenant must be the operator's tenant".into(),
            )));
        }
    }
    if opts.finalize_gateway && !op.role.is_super_admin() {
        // The 'gateway' row is served to every tenant's agents.
        return Err(crate::error::ApiError(AgentumError::PermissionDenied(
            "finalize_gateway is SuperAdmin only (the 'gateway' row is deployment-wide)".into(),
        )));
    }
    if opts.propose || opts.finalize || opts.finalize_gateway {
        crate::middleware::auth::reject_read_only_for_mutation(&op)?;
    }
    Ok(axum::Json(run(&state, &op, &opts).await?))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new().route(
        "/admin/policy/migrate-gate3",
        axum::routing::post(migrate_gate3_handler),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    fn lits(p: &str) -> Vec<String> {
        match classify_pattern(p) {
            PatternClass::Literals(l) => l,
            PatternClass::NotExpressible(r) => panic!("{p:?} not expressible: {r}"),
        }
    }

    #[test]
    fn gate3_literal_to_like() {
        assert_eq!(lits("rm -rf /"), ["rm -rf /"]);
        assert_eq!(lits(".*\\.aws/credentials.*"), [".aws/credentials"]);
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "Write".into(),
                pattern: "/etc/passwd".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert_eq!(c.converted.len(), 1);
        assert_eq!(
            c.converted[0].cedar,
            "forbid (principal == Agentum::Agent::\"A\", action in [Agentum::Action::\"tool:Write\"], resource)\nwhen { context has arguments_text && context has arguments_meta && (context.arguments_text like \"*/etc/passwd*\" || context.arguments_meta.unparsed) };"
        );
        // The gaps of the masked, capped projection are named.
        assert!(c.converted[0]
            .caveats
            .iter()
            .any(|n| n.contains("512 bytes")));
        assert!(c.converted[0]
            .caveats
            .iter()
            .any(|n| n.contains("<redacted>")));
        assert!(c.cedar_block.starts_with("// lupid:migrated-gate3 p1\n"));
    }

    /// A converted block is proposed before the engines are upgraded
    /// (§8.3), so `needs_engine` (an error in `enforce`) must let it through
    /// against a pre-R23 engine: every v3 key it reads is guarded. (Rig,
    /// 4 Dec: the unguarded `arguments_meta` read was refused.)
    #[test]
    fn converted_block_passes_needs_engine_on_old_engines() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["Read".into(), "Bash".into()],
            blocked_tools: vec!["Write".into()],
            argument_rules: vec![
                ArgRule {
                    tool_name: "*".into(),
                    pattern: "curl|wget".into(),
                    severity: "block".into(),
                },
                ArgRule {
                    tool_name: "Bash".into(),
                    pattern: "rm -rf".into(),
                    severity: "block".into(),
                },
            ],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                shell_tools: ["Bash".to_string()].into_iter().collect(),
                ..TargetAgent::default()
            },
        );
        assert!(!c.cedar_block.is_empty());
        let old = agentum_authz::schema::ValidateOptions {
            oldest_engine_model: Some(2),
            needs_engine_is_error: true,
            ..Default::default()
        };
        let diags = agentum_authz::schema::validate_with(
            &c.cedar_block,
            &agentum_authz::schema::SchemaOverlay::default(),
            &old,
        )
        .expect("validator");
        assert!(diags.is_empty(), "{diags:#?}\n{}", c.cedar_block);
    }

    #[test]
    fn gate3_alternation_of_literals() {
        assert_eq!(lits("curl|wget|nc -e"), ["curl", "wget", "nc -e"]);
        assert_eq!(lits(".*token|password.*"), ["token", "password"]);
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "fetch".into(),
                pattern: "evil\\.example|bad\\.host".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert!(
            c.converted[0].cedar.contains(
                "(context.arguments_text like \"*evil.example*\" || context.arguments_text like \"*bad.host*\" || context.arguments_meta.unparsed)"
            ),
            "{}",
            c.converted[0].cedar
        );
        // `fetch` is not a shell tool: no command test.
        assert!(!c.converted[0].cedar.contains("context.command"));
    }

    #[test]
    fn gate3_regex_reported_not_converted() {
        for p in [
            "\\d+", "^rm", "[a-z]", "(a|b)+", "a.b", "x{2}", "a?", "|a", "a||b",
        ] {
            assert!(
                matches!(classify_pattern(p), PatternClass::NotExpressible(_)),
                "{p:?}"
            );
        }
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "*".into(),
                pattern: "^rm".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert!(c.converted.is_empty());
        assert!(c.cedar_block.is_empty());
        assert_eq!(c.not_expressible.len(), 1);
        assert_eq!(c.not_expressible[0].pattern, "^rm");
        assert_eq!(c.not_expressible[0].severity, "block");
        assert!(c.not_expressible[0].reason.contains("anchor"));
    }

    #[test]
    fn gate3_like_metachar_escaped() {
        assert_eq!(lits("a\\*b"), ["a*b"]);
        assert_eq!(like_escape("a*b\\c\"d"), "a\\*b\\\\c\\\"d");
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "*".into(),
                pattern: "a\\*b".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        // `*` scope ⇒ the command is tested too.
        assert!(
            c.converted[0]
                .cedar
                .contains("context.arguments_text like \"*a\\*b*\""),
            "{}",
            c.converted[0].cedar
        );
        assert!(c.converted[0]
            .cedar
            .contains("context.command like \"*a\\*b*\""));
        cedar_policy::PolicySet::from_str(&c.cedar_block).expect("parses");
    }

    #[test]
    fn gate3_warn_commented() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![
                ArgRule {
                    tool_name: "*".into(),
                    pattern: "secret".into(),
                    severity: "warn".into(),
                },
                ArgRule {
                    tool_name: "*".into(),
                    pattern: "token".into(),
                    severity: "block_and_alert".into(),
                },
            ],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert!(c
            .cedar_block
            .contains("// TODO(R25): @mode(\"report\")\n// forbid"));
        assert!(c.notes.iter().any(|n| n.contains("alert label is lost")));
        let set = cedar_policy::PolicySet::from_str(&c.cedar_block).expect("parses");
        assert_eq!(set.policies().count(), 1, "only the block rule is active");
    }

    #[test]
    fn blocked_tools_case_variants() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            blocked_tools: vec!["bash".into(), "deploy".into()],
            ..Gate3Row::default()
        };
        let agent = TargetAgent {
            agent_id: "A".into(),
            known_tools: vec!["Bash".into(), "bash".into(), "Read".into()],
            ..TargetAgent::default()
        };
        let c = convert_row(&row, &agent);
        assert_eq!(
            c.converted[0].cedar,
            "forbid (principal == Agentum::Agent::\"A\", action in [Agentum::Action::\"tool:Bash\", Agentum::Action::\"tool:bash\", Agentum::Action::\"tool:deploy\"], resource);"
        );
        assert!(c.notes.iter().any(|n| n.contains("`deploy`")));
    }

    #[test]
    fn allowed_tools_to_unless_rule() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["Read".into(), "Grep".into()],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert_eq!(
            c.converted[0].cedar,
            "forbid (principal == Agentum::Agent::\"A\", action in Agentum::Action::\"tool\", resource)\nwhen { context has arguments_text && !([\"Read\", \"Grep\"].contains(context.tool)) };"
        );
    }

    /// Evaluate `policies` (after a blanket permit) for agent `A` calling
    /// `tool:<tool>` with `context`; the decision and whether a policy
    /// errored (an erroring forbid denies on R21 engines).
    fn decide(policies: &str, tool: &str, context: Value) -> (cedar_policy::Decision, bool) {
        use cedar_policy::{Authorizer, Context, Entities, EntityUid, PolicySet, Request};
        let set = PolicySet::from_str(&format!(
            "permit (principal, action, resource);\n{policies}"
        ))
        .expect("parses");
        let entities = Entities::from_json_value(
            json!([
                { "uid": { "type": "Agentum::Action", "id": format!("tool:{tool}") }, "attrs": {},
                  "parents": [{ "type": "Agentum::Action", "id": "tool" }] },
                { "uid": { "type": "Agentum::Action", "id": "tool" }, "attrs": {}, "parents": [] }
            ]),
            None,
        )
        .expect("entities");
        let uid = |s: &str| EntityUid::from_str(s).expect("uid");
        let request = Request::new(
            uid("Agentum::Agent::\"A\""),
            uid(&format!("Agentum::Action::\"tool:{tool}\"")),
            uid("Agentum::Resource::\"r\""),
            Context::from_json_value(context, None).expect("context"),
            None,
        )
        .expect("request");
        let response = Authorizer::new().is_authorized(&request, &set, &entities);
        let errored = response.diagnostics().errors().next().is_some();
        (response.decision(), errored)
    }

    /// The `allowed_tools` rule is inert where the R23 keys are missing
    /// (pre-R23 R22 proxy: dimensions only; pre-R23 gateway: `{}`), so
    /// applying it before the engines are upgraded denies nothing; with the
    /// R23 context it denies exactly the tools not listed.
    #[test]
    fn allowed_tools_rule_inert_on_pre_r23_context() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["Read".into()],
            ..Gate3Row::default()
        };
        let agent = TargetAgent {
            agent_id: "A".into(),
            ..TargetAgent::default()
        };
        let c = convert_row(&row, &agent);
        for old in [json!({}), json!({ "account": "acme" })] {
            assert_eq!(
                decide(&c.cedar_block, "Bash", old.clone()),
                (cedar_policy::Decision::Allow, false),
                "{old}"
            );
        }
        let v3 = |tool: &str| json!({ "tool": tool, "arguments_text": "{}" });
        assert_eq!(
            decide(&c.cedar_block, "Bash", v3("Bash")).0,
            cedar_policy::Decision::Deny
        );
        assert_eq!(
            decide(&c.cedar_block, "Read", v3("Read")),
            (cedar_policy::Decision::Allow, false)
        );
    }

    /// Gate-3 matched the tool of an argument rule case-insensitively: a
    /// rule for `bash` blocks Claude Code's `Bash` too, and `Bash` being a
    /// shell adds the command test.
    #[test]
    fn argument_rule_tool_case_variants() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![
                ArgRule {
                    tool_name: "bash".into(),
                    pattern: "rm -rf /".into(),
                    severity: "block".into(),
                },
                ArgRule {
                    tool_name: "deploy".into(),
                    pattern: "prod".into(),
                    severity: "block".into(),
                },
            ],
            ..Gate3Row::default()
        };
        let agent = TargetAgent {
            agent_id: "A".into(),
            known_tools: vec!["Bash".into(), "Read".into()],
            shell_tools: ["Bash".to_string()].into_iter().collect(),
        };
        let c = convert_row(&row, &agent);
        let bash = &c.converted[0].cedar;
        assert!(
            bash.contains(
                "action in [Agentum::Action::\"tool:Bash\", Agentum::Action::\"tool:bash\"]"
            ),
            "{bash}"
        );
        assert!(
            bash.contains("context.command like \"*rm -rf /*\""),
            "{bash}"
        );
        let ctx = json!({
            "tool": "Bash",
            "arguments_text": "{\"command\":\"rm -rf /\"}",
            "arguments_meta": { "unparsed": false },
            "command": "rm -rf /",
        });
        assert_eq!(
            decide(&c.cedar_block, "Bash", ctx).0,
            cedar_policy::Decision::Deny,
            "a rule for `bash` blocks `tool:Bash`"
        );
        assert!(
            c.notes.iter().any(|n| n.contains("`deploy`")),
            "{:?}",
            c.notes
        );
    }

    /// A converted argument rule denies arguments that are not a JSON
    /// object (Gate-3 searched their raw text; the projection is `{}`).
    #[test]
    fn argument_rule_denies_unparsed_arguments() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "Write".into(),
                pattern: "/etc/passwd".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        let ctx = |unparsed: bool| json!({ "tool": "Write", "arguments_text": "{}", "arguments_meta": { "unparsed": unparsed } });
        assert_eq!(
            decide(&c.cedar_block, "Write", ctx(true)).0,
            cedar_policy::Decision::Deny
        );
        assert_eq!(
            decide(&c.cedar_block, "Write", ctx(false)),
            (cedar_policy::Decision::Allow, false)
        );
    }

    /// A literal that only occurs inside a value the secret detector masks
    /// can never match the masked text: reported, not converted.
    #[test]
    fn masked_literals_not_expressible() {
        for lit in [
            "AKIA",
            "ghp_",
            "-----BEGIN RSA",
            "Bearer ",
            "eyJhbGci",
            "key=sk-proj",
        ] {
            assert!(masked_literal(lit).is_some(), "{lit:?}");
        }
        for lit in ["rm -rf /", "task-runner", "/etc/passwd", "curl"] {
            assert!(masked_literal(lit).is_none(), "{lit:?}");
        }
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            argument_rules: vec![ArgRule {
                tool_name: "*".into(),
                pattern: "curl|AKIA".into(),
                severity: "block".into(),
            }],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert!(c.converted.is_empty());
        assert_eq!(c.not_expressible.len(), 1);
        assert!(
            c.not_expressible[0].reason.contains("AKIA"),
            "{:?}",
            c.not_expressible
        );
    }

    #[test]
    fn allowed_mcp_servers_reported_never_applied() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["*".into()],
            allowed_mcp_servers: vec!["GitHub".into()],
            ..Gate3Row::default()
        };
        let c = convert_row(
            &row,
            &TargetAgent {
                agent_id: "A".into(),
                ..TargetAgent::default()
            },
        );
        assert!(c.converted.is_empty());
        assert!(c.cedar_block.is_empty(), "never applied");
        assert_eq!(c.not_applied.len(), 1);
        assert!(c.not_applied[0].suggested_cedar.contains("tool:mcp:*"));
        assert!(c.not_applied[0].suggested_cedar.contains("\"github\""));
    }

    #[test]
    fn migrate_is_idempotent() {
        let block = "// lupid:migrated-gate3 p1\nforbid (principal, action, resource);\n";
        let once =
            append_block("permit (principal, action, resource);", "p1", block).expect("first");
        assert!(once.contains(block));
        assert!(
            append_block(&once, "p1", block).is_none(),
            "a second run appends nothing"
        );
        // Another row's marker does not count.
        assert!(append_block(&once, "p2", block).is_some());
    }

    #[test]
    fn converted_rules_validate_against_schema() {
        let row = Gate3Row {
            policy_id: "p1".into(),
            allowed_tools: vec!["Read".into()],
            blocked_tools: vec!["Bash".into()],
            allowed_mcp_servers: vec!["github".into()],
            argument_rules: vec![
                ArgRule {
                    tool_name: "*".into(),
                    pattern: ".*\\.aws/credentials.*".into(),
                    severity: "block".into(),
                },
                ArgRule {
                    tool_name: "Bash".into(),
                    pattern: "rm -rf|mkfs".into(),
                    severity: "block".into(),
                },
                ArgRule {
                    tool_name: "Write".into(),
                    pattern: "/etc/".into(),
                    severity: "block_and_alert".into(),
                },
            ],
            ..Gate3Row::default()
        };
        let agent = TargetAgent {
            agent_id: "00000000-0000-0000-0000-0000000000aa".into(),
            known_tools: vec!["Bash".into()],
            shell_tools: ["Bash".to_string()].into_iter().collect(),
        };
        let c = convert_row(&row, &agent);
        let diagnostics = crate::policy_validation::diagnostics_for(
            &c.cedar_block,
            &agentum_authz::SchemaOverlay::default(),
            false,
        )
        .expect("validator runs");
        let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
        assert!(errors.is_empty(), "{errors:#?}\n{}", c.cedar_block);
        // The suggestion for the MCP list validates too.
        let suggested = &c.not_applied[0].suggested_cedar;
        let diagnostics = crate::policy_validation::diagnostics_for(
            suggested,
            &agentum_authz::SchemaOverlay::default(),
            false,
        )
        .expect("validator runs");
        assert!(
            diagnostics.iter().all(|d| !d.is_error()),
            "{diagnostics:#?}"
        );
    }

    #[test]
    fn arg_rules_parse_objects_strings_and_legacy() {
        let rules = parse_arg_rules(
            r#"[{"tool_name":"Bash","pattern":"rm","severity":"warn"}, "curl", "{\"tool_name\":\"Write\",\"pattern\":\"/etc\",\"severity\":\"block\"}"]"#,
        );
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[1],
            ArgRule {
                tool_name: "*".into(),
                pattern: "curl".into(),
                severity: "block".into()
            }
        );
        assert_eq!(rules[2].tool_name, "Write");
    }
}
