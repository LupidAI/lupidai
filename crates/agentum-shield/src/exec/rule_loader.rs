//! V.2b — YAML-file loader for process-exec rule sets.
//!
//! Operators author rules in a YAML file + point the daemon at it via
//! the `AGENTUM_PROCESS_RULES_FILE` environment variable. Example:
//!
//! ```yaml
//! # /etc/agentum/process-rules.yaml
//! rules:
//!   - exe_pattern: "*/bash"
//!     argv_pattern: "pwd"
//!     mode: block
//!     alert_label: "codex_shell_pwd"
//!   - exe_pattern: "*/curl"
//!     argv_pattern: ".*https?://.*:443.*"
//!     mode: warn
//! ```
//!
//! Failure modes are aligned with the rest of the P.2a / V.2a
//! bootstrap: missing file → empty ruleset (log-info), malformed
//! YAML → empty ruleset (log-warn), malformed individual rule →
//! skip that rule + keep the others (log-warn per skipped rule). The
//! daemon never refuses to start over a bad rules file — this matches
//! the "graceful degradation" discipline memory
//! `feedback_enforcement_is_operator_configurable` frames.
//!
//! Hot-reload on SIGHUP is a deferred follow-up; today rules are read
//! once at startup. The `load_from_path` signature is cheap to call
//! repeatedly, so the SIGHUP wire-up is a trivial addition when
//! operator demand materializes.

use std::path::Path;

use agentum_llm_filter::RuleSeverity;
use serde::Deserialize;

use crate::exec::rule::ProcessRule;

/// On-disk schema — intermediate shape between YAML and the compiled
/// [`ProcessRule`]. Fields mirror the YAML example at the top of this
/// module. Deserialize-only; we never write this back out.
#[derive(Debug, Deserialize)]
struct RuleFile {
    #[serde(default)]
    rules: Vec<RuleSpec>,
}

#[derive(Debug, Deserialize)]
struct RuleSpec {
    exe_pattern: String,
    #[serde(default)]
    argv_pattern: Option<String>,
    #[serde(default = "default_mode")]
    mode: ModeSpec,
    #[serde(default)]
    alert_label: Option<String>,
}

fn default_mode() -> ModeSpec {
    ModeSpec::Warn
}

/// YAML-side enum. Separate from [`RuleSeverity`] so the on-disk
/// schema stays owned by this module — a future renaming of the
/// enforcement vocabulary can land without a YAML migration.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum ModeSpec {
    Warn,
    Block,
    BlockAndAlert,
}

impl From<ModeSpec> for RuleSeverity {
    fn from(m: ModeSpec) -> Self {
        match m {
            ModeSpec::Warn => RuleSeverity::Warn,
            ModeSpec::Block => RuleSeverity::Block,
            ModeSpec::BlockAndAlert => RuleSeverity::BlockAndAlert,
        }
    }
}

/// Environment variable the daemon reads at startup.
pub const RULES_FILE_ENV: &str = "AGENTUM_PROCESS_RULES_FILE";

/// Load + compile rules from the path pointed at by
/// [`RULES_FILE_ENV`]. Returns an empty `Vec` when the env var is
/// unset OR the file is missing OR the file is empty OR parsing
/// fails. Malformed individual rules are skipped with a log-warn.
///
/// This signature intentionally accepts no arguments and returns no
/// errors — the daemon bootstrap calls it unconditionally and carries
/// on whatever result it gets. Detailed failure signals are logged,
/// not returned, per the "never refuse to start" discipline.
pub fn load_from_env() -> Vec<ProcessRule> {
    let path_str = match std::env::var(RULES_FILE_ENV) {
        Ok(p) if !p.is_empty() => p,
        _ => {
            tracing::info!(
                "V.2b process-rule loader: {RULES_FILE_ENV} not set; no process rules loaded"
            );
            return Vec::new();
        }
    };
    load_from_path(Path::new(&path_str))
}

/// Load + compile rules from a specific file path. Exposed for tests
/// + operator tools. Same fail-soft contract as [`load_from_env`].
pub fn load_from_path(path: &Path) -> Vec<ProcessRule> {
    let yaml_text = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "V.2b process-rule loader: failed to read rules file; continuing with no rules"
            );
            return Vec::new();
        }
    };
    let parsed: RuleFile = match serde_yaml::from_str(&yaml_text) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "V.2b process-rule loader: failed to parse YAML; continuing with no rules"
            );
            return Vec::new();
        }
    };
    compile_specs(parsed.rules, path)
}

fn compile_specs(specs: Vec<RuleSpec>, origin: &Path) -> Vec<ProcessRule> {
    let mut compiled: Vec<ProcessRule> = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.into_iter().enumerate() {
        let argv = spec.argv_pattern.as_deref();
        match ProcessRule::compile(
            spec.exe_pattern.clone(),
            argv,
            spec.mode.into(),
            spec.alert_label.clone(),
        ) {
            Ok(rule) => compiled.push(rule),
            Err(e) => {
                tracing::warn!(
                    path = %origin.display(),
                    rule_index = idx,
                    exe_pattern = %spec.exe_pattern,
                    error = %e,
                    "V.2b process-rule loader: skipping malformed rule"
                );
            }
        }
    }
    tracing::info!(
        path = %origin.display(),
        count = compiled.len(),
        "V.2b process-rule loader: compiled rules"
    );
    compiled
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::rule::{evaluate_process_rule, ProcessRuleOutcome};
    use std::io::Write;

    fn write_yaml(contents: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        f.write_all(contents.as_bytes()).expect("write yaml");
        f.flush().expect("flush yaml");
        f
    }

    #[test]
    fn missing_env_var_returns_empty() {
        let _env_lock = crate::test_env::lock();
        // Unset just in case a prior test set it. The env var is
        // process-global; tests within the same binary share it.
        std::env::remove_var(RULES_FILE_ENV);
        let rules = load_from_env();
        assert!(rules.is_empty());
    }

    #[test]
    fn missing_file_returns_empty() {
        let rules = load_from_path(Path::new("/no/such/file/definitely.yaml"));
        assert!(rules.is_empty());
    }

    #[test]
    fn empty_yaml_returns_empty() {
        let f = write_yaml("");
        let rules = load_from_path(f.path());
        assert!(rules.is_empty());
    }

    #[test]
    fn empty_rules_list_returns_empty() {
        let f = write_yaml("rules: []\n");
        let rules = load_from_path(f.path());
        assert!(rules.is_empty());
    }

    #[test]
    fn parses_canonical_example() {
        // The exact YAML from the V.2b brief. Must compile + match
        // `bash -c pwd`.
        let yaml = r#"rules:
  - exe_pattern: "*/bash"
    argv_pattern: "pwd"
    mode: block
    alert_label: "codex_shell_pwd"
  - exe_pattern: "*/curl"
    argv_pattern: ".*https?://.*:443.*"
    mode: warn
"#;
        let f = write_yaml(yaml);
        let rules = load_from_path(f.path());
        assert_eq!(rules.len(), 2);
        let out = evaluate_process_rule("/usr/bin/bash", b"bash\0-c\0pwd\0", &rules);
        assert!(matches!(out, ProcessRuleOutcome::Block { .. }));
    }

    #[test]
    fn malformed_yaml_returns_empty() {
        // Intentionally busted YAML — unbalanced brackets.
        let f = write_yaml("rules: [\n  - bogus: true\n");
        let rules = load_from_path(f.path());
        assert!(rules.is_empty());
    }

    #[test]
    fn malformed_rule_is_skipped_rest_kept() {
        // Two rules; first has a bad argv regex, second is fine.
        let yaml = r#"rules:
  - exe_pattern: "*/bash"
    argv_pattern: "(unclosed"
    mode: block
  - exe_pattern: "*/sh"
    mode: warn
"#;
        let f = write_yaml(yaml);
        let rules = load_from_path(f.path());
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].exe_pattern, "*/sh");
    }

    #[test]
    fn defaults_mode_to_warn() {
        let yaml = r#"rules:
  - exe_pattern: "*/bash"
"#;
        let f = write_yaml(yaml);
        let rules = load_from_path(f.path());
        assert_eq!(rules.len(), 1);
        assert!(matches!(rules[0].mode, RuleSeverity::Warn));
    }

    #[test]
    fn block_and_alert_mode_parses() {
        let yaml = r#"rules:
  - exe_pattern: "*/nc"
    mode: block_and_alert
    alert_label: "exfil_nc"
"#;
        let f = write_yaml(yaml);
        let rules = load_from_path(f.path());
        assert_eq!(rules.len(), 1);
        assert!(matches!(rules[0].mode, RuleSeverity::BlockAndAlert));
        assert_eq!(rules[0].alert_label.as_deref(), Some("exfil_nc"));
    }

    #[test]
    fn env_var_driven_loader_end_to_end() {
        let _env_lock = crate::test_env::lock();
        let yaml = r#"rules:
  - exe_pattern: "*/echo"
    mode: block
"#;
        let f = write_yaml(yaml);
        // Scope the env var — remove after the load.
        std::env::set_var(RULES_FILE_ENV, f.path());
        let rules = load_from_env();
        std::env::remove_var(RULES_FILE_ENV);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].exe_pattern, "*/echo");
    }
}
