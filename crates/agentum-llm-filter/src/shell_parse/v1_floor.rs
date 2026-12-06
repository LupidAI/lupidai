//! R01 §3.4: today's (v1) per-command refusals, re-expressed as floor
//! codes over a v2 execution. Every check below calls the SAME helper the
//! v1 parser uses in `analyze_simple_command` / `check_redirect`, so a
//! command the v1 parser refuses for a security reason yields a non-empty
//! floor set here. Refusals that existed only because the v1 parser could
//! not model a construct (`$`, `cd`, `VAR=x`, compounds, heredocs, pre-verb
//! flags, `env CMD`, …) are intentionally NOT reproduced (R01 Risk §).

use std::collections::BTreeSet;

use super::{
    argv0_bin, check_jq_filter, check_positional, check_required, check_rule_flags,
    dynamic_reaches_device, file_option_value_expands, grep_long_options_allowed,
    has_dotdot_component, has_inline_code_flag, is_fd_device_path, names_dev_path, names_proc_path,
    reads_inherited_stdin, reads_stdin_dash, recursive_reaches_proc, simple_operands, Word,
    GREP_FAMILY, KUBECTL_DENIED_FLAGS,
};
use crate::shell_catalog::{flag_rules_for, FlagRule};

/// A v1-style redirect operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum V1Redir {
    /// `<`
    In,
    /// `<&`
    InDup,
    /// `>`, `>>`, `>|`, `&>` (and the write half of `<>`)
    Write,
    /// `>&`
    OutDup,
}

/// One execution seen the way the v1 parser saw a simple command.
#[derive(Debug, Clone)]
pub(crate) struct V1View {
    pub bin: String,
    pub verb: Option<String>,
    pub argv0: String,
    pub args: Vec<Word>,
    pub piped_in: bool,
    pub stdin_redirected: bool,
    pub redirects: Vec<(V1Redir, Word)>,
    /// stdout is a pipe / redirect: a pager cannot start (R01 §2.8 relaxes
    /// the `--no-pager` requirement then).
    pub stdout_free: bool,
}

/// Build a v1 word.
pub(crate) fn v1_word(value: String, raw: String, dynamic: bool) -> Word {
    Word {
        value,
        raw,
        dynamic,
    }
}

fn redirect_floor(op: V1Redir, target: &Word) -> Option<&'static str> {
    let t = target.value.as_str();
    if t.starts_with("/dev/tcp") || t.starts_with("/dev/udp") {
        return Some("sensitive_path");
    }
    if dynamic_reaches_device(target) {
        return Some("sensitive_path");
    }
    let is_fd = !t.is_empty() && (t == "-" || t.chars().all(|c| c.is_ascii_digit()));
    match op {
        V1Redir::In
            if is_fd_device_path(t)
                || names_proc_path(t)
                || names_dev_path(t)
                || has_dotdot_component(t) =>
        {
            Some("sensitive_path")
        }
        V1Redir::In => None,
        V1Redir::InDup => Some("stdin_inherited"),
        V1Redir::Write if t == "/dev/null" => None,
        V1Redir::OutDup if is_fd || t == "/dev/null" => None,
        V1Redir::Write | V1Redir::OutDup => Some("output_redirect_file"),
    }
}

/// The floor code a violated catalog [`FlagRule`] maps to.
fn rule_code(rule: &FlagRule) -> &'static str {
    match rule.bin {
        "kubectl" => "kube_credential_flag",
        "journalctl" | "ss" => "output_redirect_file",
        "date" | "hostname" => "date_set_or_file_glob",
        "systemctl" => "ssh_tunnel_or_exec",
        "git" => "git_output_or_extdiff",
        "ps" => "sensitive_path",
        _ => "exec_path",
    }
}

/// The specific kubectl floor codes for `args` (R01 §3.4).
fn kubectl_codes(args: &[Word], out: &mut BTreeSet<&'static str>) {
    for w in args {
        let a = w.value.as_str();
        if w.dynamic {
            out.insert("kube_credential_flag");
        }
        if a.contains("://") {
            out.insert("kube_url_arg");
        }
        if let Some(long) = a.strip_prefix("--") {
            let name = format!(
                "--{}",
                long.split_once('=')
                    .map_or(long, |(n, _)| n)
                    .replace('_', "-")
            );
            match name.as_str() {
                "--context" | "--cluster" | "--user" => {
                    out.insert("kube_context_flag");
                }
                "--filename" | "--recursive" | "--kustomize" => {
                    out.insert("kube_file_input");
                }
                "--raw" => {
                    out.insert("kube_raw");
                }
                "--cache-dir" | "--profile" | "--profile-output" | "--log-file" | "--log-dir" => {
                    out.insert("kube_writes_local");
                }
                n if KUBECTL_DENIED_FLAGS.contains(&n) => {
                    out.insert("kube_credential_flag");
                }
                _ => {}
            }
        } else if let Some(short) = a.strip_prefix('-') {
            for ch in short.chars() {
                match ch {
                    's' => {
                        out.insert("kube_credential_flag");
                    }
                    'k' | 'f' | 'R' => {
                        out.insert("kube_file_input");
                    }
                    'n' | 'o' | 'l' | 'c' | 'L' | 'v' | '=' => break,
                    _ => {}
                }
            }
        }
    }
}

/// Today's `sensitive_path` check of one argument.
fn sensitive_arg(w: &Word) -> bool {
    dynamic_reaches_device(w)
        || names_proc_path(&w.value)
        || has_dotdot_component(&w.value)
        || names_dev_path(&w.value)
        || is_fd_device_path(&w.value)
}

/// Today's `sensitive_path` check of the arguments and redirect targets
/// of `v` (for a view whose relative paths were resolved against the
/// tracked working directory).
pub(crate) fn v1_sensitive_paths(v: &V1View) -> bool {
    v.redirects
        .iter()
        .any(|(op, t)| redirect_floor(*op, t) == Some("sensitive_path"))
        || v.args.iter().any(sensitive_arg)
}

/// Today's `recursive_sensitive_root` check of `v` (grep family, `ls -R`).
/// Its operands are judged as paths rooted at `/`; a caller that resolved
/// them against the working directory passes them without the leading
/// `/`.
pub(crate) fn v1_recursive_root(v: &V1View) -> bool {
    recursive_reaches_proc(&v.bin, &v.args)
}

/// Today's refusals of `v`, as floor codes.
pub(crate) fn v1_floor_codes(v: &V1View) -> BTreeSet<&'static str> {
    let mut f: BTreeSet<&'static str> = BTreeSet::new();
    let bin = v.bin.as_str();
    let args = v.args.as_slice();
    for (op, t) in &v.redirects {
        if let Some(c) = redirect_floor(*op, t) {
            f.insert(c);
        }
    }
    if v.argv0.contains('/') && argv0_bin(&v.argv0).is_err() {
        f.insert("exec_path");
    }
    if has_inline_code_flag(bin, args) {
        f.insert("inline_code");
    }
    if bin == "jq" && check_jq_filter(args).is_err() {
        f.insert("jq_hazard");
    }
    if args.iter().any(sensitive_arg) {
        f.insert("sensitive_path");
    }
    if GREP_FAMILY.contains(&bin) && !grep_long_options_allowed(args) {
        f.insert("grep_long_option");
    }
    if bin == "tail"
        && simple_operands(args, &['c', 'n', 's'])
            .iter()
            .any(|w| w.value.starts_with('+'))
    {
        f.insert("tail_plus");
    }
    if !v.piped_in && !v.stdin_redirected && reads_inherited_stdin(bin, args) {
        f.insert("stdin_inherited");
    }
    if file_option_value_expands(bin, args) {
        f.insert("date_set_or_file_glob");
    }
    if reads_stdin_dash(bin, args) {
        f.insert("stdin_inherited");
    }
    if recursive_reaches_proc(bin, args) {
        f.insert("recursive_sensitive_root");
    }
    for rule in flag_rules_for(bin, v.verb.as_deref()) {
        // `env CMD` is unwrapped by the v2 analyzer (relaxation).
        if rule.bin == "env" {
            continue;
        }
        let flags_bad = check_rule_flags(bin, rule, args).is_err();
        let pos_bad = check_positional(bin, rule, args).is_err();
        if flags_bad || pos_bad {
            if rule.bin == "kubectl" {
                let before = f.len();
                kubectl_codes(args, &mut f);
                if f.len() == before {
                    f.insert("kube_credential_flag");
                }
            } else {
                f.insert(rule_code(rule));
            }
        }
        if check_required(rule, args).is_err() && !v.stdout_free {
            f.insert("pager_risk");
        }
    }
    f
}
