//! V.2b — operator-configured process-exec rules.
//!
//! A [`ProcessRule`] matches an `execve(2)` event (exe path + flattened
//! argv) and attaches an action (`warn` or `block`). The
//! [`ExecConsumer`](crate::exec_consumer) consults the compiled rule
//! set for every captured [`ProcessExecEvent`]; on `Block` outcome the
//! consumer calls `nix::sys::signal::kill(pid, SIGKILL)` to terminate
//! the offending process, provided the gateway mode is `Enforce`.
//!
//! **Endpoint-only.** No cloud-gateway imports. Memory
//! `feedback_endpoint_gateway_zero_overlap`.
//!
//! # Action vocabulary
//!
//! We reuse [`RuleSeverity`](agentum_llm_filter::RuleSeverity) — the
//! same Warn / Block / BlockAndAlert enum M.2 + D.4 use for
//! argument-blocklist rules. Keeping one naming for enforcement
//! severity across the product avoids the "third enum" trap memory
//! `feedback_enforcement_is_operator_configurable` warns against.
//!
//! # Rule shape
//!
//! Each rule carries three pieces:
//!
//! - `exe_pattern` — a glob matched against the tracepoint's resolved
//!   `exe_path`. `*` matches any run of characters (including slashes)
//!   and every other character matches literally. `/bin/bash`,
//!   `*/bash`, `/usr/*/curl` are all well-formed.
//! - `argv_pattern` — an optional `regex::Regex` matched against the
//!   NUL-separated argv blob (same layout as `/proc/<pid>/cmdline`).
//!   `None` means "match any argv for this exe".
//! - `mode` — [`RuleSeverity`] (`warn` / `block` / `block_and_alert`).
//!
//! Patterns compile once at rule-set load time via
//! [`ProcessRule::compile`]. Runtime evaluation is a regex
//! `is_match` + glob traversal; pre-computed state stays immutable.
//!
//! # Regex over NUL-separated argv
//!
//! The Linux `/proc/<pid>/cmdline` format joins argv on `\0`. Rather
//! than reconstructing a shell-style "argv[0] argv[1] ..." string that
//! would alias on spaces in individual args, we preserve the NUL
//! separator and let operators' regex patterns decide how strict to
//! be. A pattern like `pwd` matches a literal "pwd" substring
//! anywhere in the blob (including as an argument); `^sh\0-c\0pwd`
//! anchors to the exact shape. This keeps operator-written patterns
//! expressive without tangling with shell quoting.

use std::fmt;

use agentum_llm_filter::RuleSeverity;
use regex::Regex;

/// One compiled process-exec rule. Build via [`ProcessRule::compile`].
///
/// The struct is neither `Clone` nor `Serialize` because it wraps a
/// compiled `regex::Regex`. Callers assemble a `Vec<ProcessRule>` at
/// startup (via [`crate::process_rule_loader`]) + hand it to the
/// [`ExecConsumer`] for the daemon's lifetime.
pub struct ProcessRule {
    /// Glob pattern over the exe path. Only `*` is special; every
    /// other character matches literally. Stored as the compiled
    /// [`GlobMatcher`] plus the original string for diagnostics /
    /// audit reasons.
    pub exe_pattern: String,
    pub exe_matcher: GlobMatcher,
    /// Optional regex over the NUL-separated argv blob.
    pub argv_pattern: Option<Regex>,
    /// Action to take on match.
    pub mode: RuleSeverity,
    /// Operator-authored label. Shows up in the block audit event's
    /// `reason` so dashboards can group by rule without correlating
    /// back to the rule-set YAML.
    pub alert_label: Option<String>,
}

impl fmt::Debug for ProcessRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessRule")
            .field("exe_pattern", &self.exe_pattern)
            .field(
                "argv_pattern",
                &self.argv_pattern.as_ref().map(|r| r.as_str()),
            )
            .field("mode", &self.mode)
            .field("alert_label", &self.alert_label)
            .finish()
    }
}

/// Glob matcher with a single metacharacter (`*`). Compiles the
/// pattern into a sequence of literal segments separated by "any-run"
/// wildcards; evaluation walks the segments greedily. Runs in O(N)
/// where N is the length of the input — no regex-engine overhead for
/// a surface this simple.
///
/// Why not `regex`? We want `*` to be the only special character;
/// escaping regex metacharacters in an operator-authored exe path
/// (e.g. a literal `+` in a test binary name) would surprise
/// operators. A bespoke matcher is ~30 LOC and 100% predictable.
#[derive(Debug, Clone)]
pub struct GlobMatcher {
    segments: Vec<GlobSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobSegment {
    Literal(String),
    Wildcard,
}

impl GlobMatcher {
    /// Compile a glob pattern. Collapses repeated `*` into one.
    pub fn compile(pattern: &str) -> Self {
        let mut segments: Vec<GlobSegment> = Vec::new();
        let mut current_literal = String::new();
        for c in pattern.chars() {
            if c == '*' {
                if !current_literal.is_empty() {
                    segments.push(GlobSegment::Literal(std::mem::take(&mut current_literal)));
                }
                // Collapse adjacent wildcards.
                if !matches!(segments.last(), Some(GlobSegment::Wildcard)) {
                    segments.push(GlobSegment::Wildcard);
                }
            } else {
                current_literal.push(c);
            }
        }
        if !current_literal.is_empty() {
            segments.push(GlobSegment::Literal(current_literal));
        }
        Self { segments }
    }

    /// Match the glob against `input`. Walks the segment list from
    /// left to right; `Wildcard` segments consume as few characters
    /// as possible while still allowing the remaining pattern to
    /// match the remaining input.
    pub fn is_match(&self, input: &str) -> bool {
        Self::match_segments(&self.segments, input)
    }

    fn match_segments(segments: &[GlobSegment], input: &str) -> bool {
        match segments.first() {
            None => input.is_empty(),
            Some(GlobSegment::Literal(lit)) => {
                if segments.len() == 1 {
                    // Last segment — input must end with this literal
                    // AND the preceding segments must have consumed
                    // everything up to the tail. Because the recursive
                    // call above passed the remaining input, the only
                    // way to satisfy this branch is exact equality.
                    input == lit
                } else {
                    input
                        .strip_prefix(lit.as_str())
                        .map(|rest| Self::match_segments(&segments[1..], rest))
                        .unwrap_or(false)
                }
            }
            Some(GlobSegment::Wildcard) => {
                // Find the next literal (or end of pattern). The
                // wildcard must consume enough characters that the
                // next literal starts at a valid position.
                let rest_segments = &segments[1..];
                if rest_segments.is_empty() {
                    return true; // trailing `*` matches anything.
                }
                // Try every split-point; prefer the leftmost match so
                // `*/bash` matches `/usr/local/bin/bash` by consuming
                // up to the trailing `/bash`.
                if let GlobSegment::Literal(next_lit) = &rest_segments[0] {
                    // For the common "*literal" suffix case, short-
                    // circuit: find `next_lit` in input; for each
                    // match-start, recurse. We iterate leftmost-first.
                    let mut start = 0usize;
                    while start <= input.len() {
                        if let Some(pos) = input[start..].find(next_lit.as_str()) {
                            let abs = start + pos;
                            let rest = &input[abs..];
                            if Self::match_segments(rest_segments, rest) {
                                return true;
                            }
                            start = abs + 1;
                        } else {
                            break;
                        }
                    }
                    false
                } else {
                    // Two consecutive wildcards shouldn't happen
                    // (`compile` collapses them) — but be defensive.
                    Self::match_segments(rest_segments, input)
                }
            }
        }
    }
}

/// Outcome of evaluating a process against a rule-set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessRuleOutcome {
    /// No rule matched — process is allowed to run.
    Pass,
    /// A `warn`-severity rule matched. Audit-only; caller does NOT
    /// call `kill(2)`. Carries the triggering pattern + optional
    /// alert label for the audit event.
    Warn {
        exe_pattern: String,
        argv_pattern: Option<String>,
        alert_label: Option<String>,
    },
    /// A `block` or `block_and_alert` rule matched. Under
    /// `GatewayMode::Enforce` the caller must `kill(pid, SIGKILL)`;
    /// under `Observe` the signal is advisory and the process runs.
    /// `alert` mirrors the `RuleSeverity::BlockAndAlert` flag so the
    /// audit layer can decide whether to additionally route to SIEM.
    Block {
        exe_pattern: String,
        argv_pattern: Option<String>,
        alert_label: Option<String>,
        alert: bool,
    },
}

impl ProcessRuleOutcome {
    /// True iff the caller should kill the process (subject to the
    /// gateway mode gate at the call site).
    pub fn should_block(&self) -> bool {
        matches!(self, ProcessRuleOutcome::Block { .. })
    }
}

impl ProcessRule {
    /// Compile one rule. Returns an error when the argv regex is
    /// malformed — operators uploading bad rules get synchronous
    /// feedback instead of a silent skip at evaluation time (same
    /// pattern as [`agentum_llm_filter::ArgumentRule::compile`]).
    pub fn compile(
        exe_pattern: impl Into<String>,
        argv_pattern: Option<&str>,
        mode: RuleSeverity,
        alert_label: Option<String>,
    ) -> Result<Self, regex::Error> {
        let exe_pattern = exe_pattern.into();
        let exe_matcher = GlobMatcher::compile(&exe_pattern);
        let argv_pattern = match argv_pattern {
            Some(p) if !p.is_empty() => Some(Regex::new(p)?),
            _ => None,
        };
        Ok(Self {
            exe_pattern,
            exe_matcher,
            argv_pattern,
            mode,
            alert_label,
        })
    }

    /// True when this rule's `exe_pattern` matches the given exe path.
    pub fn applies_to(&self, exe_path: &str) -> bool {
        self.exe_matcher.is_match(exe_path)
    }
}

/// V.2c — compile a `ProcessRuleWire` from the policy-distribution
/// manifest into a runtime [`ProcessRule`].
///
/// Mode-string parsing follows the same graceful-degrade discipline
/// the YAML loader uses: unknown values fall back to [`RuleSeverity::Warn`]
/// with a log-warn. This keeps the endpoint from rejecting a manifest
/// just because central shipped a newer tier the endpoint doesn't yet
/// recognize (forward compatibility).
///
/// Empty / malformed `argv_pattern` regex returns an error. The
/// caller (see [`compile_many`]) skips failing rules + keeps the rest
/// — same policy as the YAML loader's per-rule compile.
pub fn compile_wire(w: &agentum_core::ProcessRuleWire) -> Result<ProcessRule, regex::Error> {
    let mode = parse_mode_string(&w.mode);
    ProcessRule::compile(
        w.exe_pattern.clone(),
        w.argv_pattern.as_deref(),
        mode,
        w.alert_label.clone(),
    )
}

/// V.2c — batch-compile a slice of `ProcessRuleWire` into runtime
/// [`ProcessRule`]s. Malformed individual rules are SKIPPED with a
/// log-warn (never fatal — one bad rule must not break the whole
/// ruleset). Mirrors the YAML loader's `compile_specs`.
pub fn compile_many(wires: &[agentum_core::ProcessRuleWire]) -> Vec<ProcessRule> {
    let mut compiled = Vec::with_capacity(wires.len());
    for (idx, w) in wires.iter().enumerate() {
        match compile_wire(w) {
            Ok(r) => compiled.push(r),
            Err(e) => tracing::warn!(
                rule_index = idx,
                exe_pattern = %w.exe_pattern,
                error = %e,
                "V.2c process-rule manifest: skipping malformed rule"
            ),
        }
    }
    compiled
}

/// Map a mode string onto [`RuleSeverity`]. Unknown strings log a
/// warn + fall back to `Warn` so a newer central can ship a future
/// mode variant without breaking older endpoints. See
/// `agentum-core::ProcessRuleWire` module doc for the canonical
/// vocabulary.
fn parse_mode_string(raw: &str) -> RuleSeverity {
    match raw {
        "warn" => RuleSeverity::Warn,
        "block" => RuleSeverity::Block,
        "block_and_alert" => RuleSeverity::BlockAndAlert,
        other => {
            tracing::warn!(
                mode = %other,
                "V.2c process-rule manifest: unknown mode string; falling back to 'warn'"
            );
            RuleSeverity::Warn
        }
    }
}

/// Evaluate a process (exe path + NUL-separated argv bytes) against
/// the rule set. First `Block`/`BlockAndAlert` hit short-circuits
/// (deny-by-first-match semantics, same as Gate 3's argument rules).
/// `Warn` matches are remembered + returned only if no block fires.
///
/// `argv` is expected to be the `/proc/<pid>/cmdline` layout (NUL-
/// separated). Empty `argv` is fine — patterns that don't depend on
/// argv (`argv_pattern: None`) still match.
pub fn evaluate_process_rule(
    exe_path: &str,
    argv: &[u8],
    rules: &[ProcessRule],
) -> ProcessRuleOutcome {
    // Regex crate operates on &str; convert argv lossily since
    // operator-authored patterns are Unicode strings and NUL bytes
    // survive the conversion (lossy replaces only invalid UTF-8).
    let argv_str = std::str::from_utf8(argv)
        .map(std::borrow::Cow::Borrowed)
        .unwrap_or_else(|_| std::borrow::Cow::Owned(String::from_utf8_lossy(argv).into_owned()));

    let mut first_warn: Option<&ProcessRule> = None;
    for r in rules {
        if !r.applies_to(exe_path) {
            continue;
        }
        if let Some(pat) = &r.argv_pattern {
            if !pat.is_match(&argv_str) {
                continue;
            }
        }
        match r.mode {
            RuleSeverity::Block | RuleSeverity::BlockAndAlert => {
                return ProcessRuleOutcome::Block {
                    exe_pattern: r.exe_pattern.clone(),
                    argv_pattern: r.argv_pattern.as_ref().map(|p| p.as_str().to_string()),
                    alert_label: r.alert_label.clone(),
                    alert: matches!(r.mode, RuleSeverity::BlockAndAlert),
                };
            }
            RuleSeverity::Warn => {
                if first_warn.is_none() {
                    first_warn = Some(r);
                }
            }
        }
    }
    match first_warn {
        Some(r) => ProcessRuleOutcome::Warn {
            exe_pattern: r.exe_pattern.clone(),
            argv_pattern: r.argv_pattern.as_ref().map(|p| p.as_str().to_string()),
            alert_label: r.alert_label.clone(),
        },
        None => ProcessRuleOutcome::Pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── GlobMatcher ───────────────────────────────────────────────────

    #[test]
    fn glob_exact_match() {
        let g = GlobMatcher::compile("/bin/bash");
        assert!(g.is_match("/bin/bash"));
        assert!(!g.is_match("/bin/sh"));
        assert!(!g.is_match("/bin/bash-5.2"));
    }

    #[test]
    fn glob_star_prefix_matches_any_run() {
        let g = GlobMatcher::compile("*/bash");
        assert!(g.is_match("/bin/bash"));
        assert!(g.is_match("/usr/local/bin/bash"));
        assert!(g.is_match("/bash"));
        assert!(!g.is_match("/bin/sh"));
        assert!(!g.is_match("/bin/bash-5"));
    }

    #[test]
    fn glob_star_suffix_matches_any_run() {
        let g = GlobMatcher::compile("/bin/*");
        assert!(g.is_match("/bin/"));
        assert!(g.is_match("/bin/bash"));
        assert!(g.is_match("/bin/echo"));
        assert!(!g.is_match("/usr/bin/bash"));
    }

    #[test]
    fn glob_star_middle_matches() {
        let g = GlobMatcher::compile("/usr/*/curl");
        assert!(g.is_match("/usr/bin/curl"));
        assert!(g.is_match("/usr/local/bin/curl"));
        assert!(!g.is_match("/usr/curl"));
        assert!(!g.is_match("/bin/curl"));
    }

    #[test]
    fn glob_lone_star_matches_everything() {
        let g = GlobMatcher::compile("*");
        assert!(g.is_match(""));
        assert!(g.is_match("/bin/bash"));
        assert!(g.is_match("/some/very/long/path"));
    }

    #[test]
    fn glob_collapses_adjacent_wildcards() {
        let g = GlobMatcher::compile("**/bash");
        assert!(g.is_match("/bin/bash"));
        assert!(g.is_match("/usr/bin/bash"));
    }

    // ── ProcessRule + evaluate_process_rule ──────────────────────────

    fn rule_block(exe: &str, argv: Option<&str>) -> ProcessRule {
        ProcessRule::compile(exe, argv, RuleSeverity::Block, None).expect("compile rule")
    }

    fn rule_warn(exe: &str, argv: Option<&str>) -> ProcessRule {
        ProcessRule::compile(exe, argv, RuleSeverity::Warn, None).expect("compile rule")
    }

    fn rule_block_and_alert(exe: &str, argv: Option<&str>, label: &str) -> ProcessRule {
        ProcessRule::compile(
            exe,
            argv,
            RuleSeverity::BlockAndAlert,
            Some(label.to_string()),
        )
        .expect("compile rule")
    }

    #[test]
    fn empty_rules_always_pass() {
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0pwd\0", &[]);
        assert_eq!(out, ProcessRuleOutcome::Pass);
    }

    #[test]
    fn block_rule_matches_exe_and_argv() {
        let rules = vec![rule_block("*/bash", Some("pwd"))];
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0pwd\0", &rules);
        assert!(matches!(out, ProcessRuleOutcome::Block { .. }));
    }

    #[test]
    fn block_rule_skips_when_exe_mismatch() {
        let rules = vec![rule_block("*/bash", Some("pwd"))];
        let out = evaluate_process_rule("/bin/sh", b"sh\0-c\0pwd\0", &rules);
        assert_eq!(out, ProcessRuleOutcome::Pass);
    }

    #[test]
    fn block_rule_skips_when_argv_mismatch() {
        let rules = vec![rule_block("*/bash", Some("rm -rf"))];
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0pwd\0", &rules);
        assert_eq!(out, ProcessRuleOutcome::Pass);
    }

    #[test]
    fn rule_without_argv_pattern_matches_any_argv() {
        let rules = vec![rule_block("*/bash", None)];
        let out = evaluate_process_rule("/bin/bash", b"bash\0--login\0", &rules);
        assert!(matches!(out, ProcessRuleOutcome::Block { .. }));
    }

    #[test]
    fn warn_rule_is_audit_only() {
        let rules = vec![rule_warn("*/curl", Some(".*"))];
        let out = evaluate_process_rule("/usr/bin/curl", b"curl\0https://e.com\0", &rules);
        match out {
            ProcessRuleOutcome::Warn { exe_pattern, .. } => assert_eq!(exe_pattern, "*/curl"),
            other => panic!("expected Warn, got {other:?}"),
        }
    }

    #[test]
    fn block_and_alert_sets_alert_flag_and_label() {
        let rules = vec![rule_block_and_alert("*/bash", Some("pwd"), "codex_pwd")];
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0pwd\0", &rules);
        match out {
            ProcessRuleOutcome::Block {
                alert, alert_label, ..
            } => {
                assert!(alert);
                assert_eq!(alert_label.as_deref(), Some("codex_pwd"));
            }
            other => panic!("expected Block with alert=true, got {other:?}"),
        }
    }

    #[test]
    fn block_wins_over_warn_on_same_exe() {
        // Two rules apply — first Warn, then Block. Block short-
        // circuits and is returned.
        let rules = vec![
            rule_warn("*/bash", Some("pwd")),
            rule_block("*/bash", Some("pwd")),
        ];
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0pwd\0", &rules);
        assert!(matches!(out, ProcessRuleOutcome::Block { .. }));
    }

    #[test]
    fn first_warn_wins_when_no_block() {
        let rules = vec![
            rule_warn("*/bash", Some("ls")),
            rule_warn("*/bash", Some("l")),
        ];
        let out = evaluate_process_rule("/bin/bash", b"bash\0-c\0ls\0", &rules);
        match out {
            ProcessRuleOutcome::Warn { argv_pattern, .. } => {
                assert_eq!(argv_pattern.as_deref(), Some("ls"));
            }
            other => panic!("expected Warn, got {other:?}"),
        }
    }

    #[test]
    fn compile_rejects_bad_argv_regex() {
        let err = ProcessRule::compile("*/bash", Some("(unclosed"), RuleSeverity::Block, None)
            .unwrap_err();
        assert!(
            format!("{err}").to_lowercase().contains("parse")
                || format!("{err}").to_lowercase().contains("regex")
                || format!("{err}").to_lowercase().contains("unclosed")
        );
    }

    #[test]
    fn empty_argv_pattern_treated_as_none() {
        // Operators who leave the field blank in YAML shouldn't have
        // their rule rejected; the empty string is treated as
        // "match any argv".
        let rule = ProcessRule::compile("*/bash", Some(""), RuleSeverity::Block, None).unwrap();
        assert!(rule.argv_pattern.is_none());
    }

    #[test]
    fn non_utf8_argv_still_evaluated_lossy() {
        // A process might have a non-UTF-8 byte in argv (e.g. locale-
        // encoded filename). The evaluator must not panic; the regex
        // runs against the lossy-decoded form.
        let rules = vec![rule_block("*/bash", Some("pwd"))];
        let mut argv = b"bash\0-c\0".to_vec();
        argv.push(0xFF);
        argv.extend_from_slice(b"pwd\0");
        let out = evaluate_process_rule("/bin/bash", &argv, &rules);
        assert!(matches!(out, ProcessRuleOutcome::Block { .. }));
    }

    #[test]
    fn codex_bash_pwd_scenario() {
        // The exact canonical user story from the V.2b brief: block
        // Codex running `bash pwd`. The rule is "*/bash" + argv
        // regex "pwd" + mode block.
        let rules = vec![ProcessRule::compile(
            "*/bash",
            Some("pwd"),
            RuleSeverity::Block,
            Some("codex_shell_pwd".into()),
        )
        .unwrap()];
        // Shape matches /proc/<pid>/cmdline for `bash -c "pwd"`.
        let out = evaluate_process_rule("/usr/bin/bash", b"bash\0-c\0pwd\0", &rules);
        match out {
            ProcessRuleOutcome::Block { alert_label, .. } => {
                assert_eq!(alert_label.as_deref(), Some("codex_shell_pwd"));
            }
            other => panic!("expected Block, got {other:?}"),
        }
    }

    // ── V.2c — compile_wire + compile_many ────────────────────────

    #[test]
    fn compile_wire_roundtrips_block_rule() {
        let w = agentum_core::ProcessRuleWire::new(
            "*/bash",
            Some("pwd".into()),
            "block",
            Some("codex_shell_pwd".into()),
        );
        let r = compile_wire(&w).expect("compile");
        assert_eq!(r.exe_pattern, "*/bash");
        assert!(matches!(r.mode, RuleSeverity::Block));
        assert_eq!(r.alert_label.as_deref(), Some("codex_shell_pwd"));
        assert!(r.argv_pattern.is_some());
    }

    #[test]
    fn compile_wire_unknown_mode_falls_back_to_warn() {
        let w = agentum_core::ProcessRuleWire::new(
            "*/bash",
            None,
            "observe_only", // not in the recognized set
            None,
        );
        let r = compile_wire(&w).expect("compile");
        // Graceful-degrade: unknown mode string -> Warn severity.
        assert!(matches!(r.mode, RuleSeverity::Warn));
    }

    #[test]
    fn compile_wire_all_recognized_modes() {
        for (raw, expected) in [
            ("warn", RuleSeverity::Warn),
            ("block", RuleSeverity::Block),
            ("block_and_alert", RuleSeverity::BlockAndAlert),
        ] {
            let w = agentum_core::ProcessRuleWire::new("*/bash", None, raw, None);
            let r = compile_wire(&w).expect("compile");
            // Compare the discriminants directly — PartialEq isn't
            // derived on RuleSeverity.
            assert!(
                std::mem::discriminant(&r.mode) == std::mem::discriminant(&expected),
                "mode {raw} did not map to {expected:?}"
            );
        }
    }

    #[test]
    fn compile_many_skips_bad_rules_but_keeps_good_ones() {
        let wires = vec![
            agentum_core::ProcessRuleWire::new("*/bash", Some("(unclosed".into()), "block", None),
            agentum_core::ProcessRuleWire::new("*/sh", Some("pwd".into()), "warn", None),
            agentum_core::ProcessRuleWire::new("*/nc", None, "block_and_alert", None),
        ];
        let compiled = compile_many(&wires);
        // Bad rule skipped; two remain.
        assert_eq!(compiled.len(), 2);
        assert_eq!(compiled[0].exe_pattern, "*/sh");
        assert_eq!(compiled[1].exe_pattern, "*/nc");
    }

    #[test]
    fn compile_many_on_empty_wires_returns_empty() {
        let compiled = compile_many(&[]);
        assert!(compiled.is_empty());
    }

    #[test]
    fn compile_wire_then_evaluate_matches_codex_bash_pwd() {
        // Full manifest-to-runtime path: wire shape -> compiled rule
        // -> evaluator -> Block outcome on the canonical bash-pwd
        // scenario. This is the integration seam V.2c proves end-to-
        // end.
        let w = agentum_core::ProcessRuleWire::new(
            "*/bash",
            Some("pwd".into()),
            "block",
            Some("codex_shell_pwd".into()),
        );
        let rules = vec![compile_wire(&w).unwrap()];
        let out = evaluate_process_rule("/usr/bin/bash", b"bash\0-c\0pwd\0", &rules);
        match out {
            ProcessRuleOutcome::Block { alert_label, .. } => {
                assert_eq!(alert_label.as_deref(), Some("codex_shell_pwd"));
            }
            other => panic!("expected Block, got {other:?}"),
        }
    }

    #[test]
    fn should_block_only_on_block_outcome() {
        assert!(!ProcessRuleOutcome::Pass.should_block());
        assert!(!ProcessRuleOutcome::Warn {
            exe_pattern: "x".into(),
            argv_pattern: None,
            alert_label: None,
        }
        .should_block());
        assert!(ProcessRuleOutcome::Block {
            exe_pattern: "x".into(),
            argv_pattern: None,
            alert_label: None,
            alert: false,
        }
        .should_block());
    }
}
