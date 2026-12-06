//! Floor codes (R01 §3.4): today's Gate-2 protections as data.
//!
//! The endpoint default template forbids every shell sub-action whose
//! `context.floor` contains any of [`FLOOR_CODES`]. Codes are computed per
//! execution from (a) the v1 parser's own refusal checks run over a v1 view
//! of the execution (`shell_parse::v1_floor`) and (b) the v2 models for the
//! new codes (ssh tunnels, interactive remotes / programs, DB client
//! escapes, dangerous environment variables).

use std::collections::BTreeSet;

use crate::shell_parse::v1_floor::{
    v1_floor_codes, v1_recursive_root, v1_sensitive_paths, v1_word, V1Redir, V1View,
};
use crate::shell_parse::{is_fd_device_path, names_dev_path, names_proc_path, normalize_rooted};
use crate::shell_v2::{Analysis, Execution, Part, RedirOp, Stdin, Stdout, Word};

use super::{ExecFacts, FileFacts};

/// Every floor code (exact list; R01 §3.4).
pub const FLOOR_CODES: &[&str] = &[
    "kube_context_flag",
    "kube_credential_flag",
    "kube_file_input",
    "kube_raw",
    "kube_writes_local",
    "kube_url_arg",
    "sensitive_path",
    "output_redirect_file",
    "inline_code",
    "jq_hazard",
    "recursive_sensitive_root",
    "pager_risk",
    "git_output_or_extdiff",
    "exec_path",
    "stdin_inherited",
    "date_set_or_file_glob",
    "tail_plus",
    "grep_long_option",
    "interactive_remote",
    "interactive_program",
    "ssh_tunnel_or_exec",
    "db_client_escape",
    "dangerous_env",
];

/// [`FLOOR_CODES`] minus the codes WITHOUT a counterpart in today's (v1)
/// refusals (`interactive_remote`, `interactive_program`,
/// `ssh_tunnel_or_exec`, `db_client_escape`): a template forbidding exactly
/// these reproduces today's Gate-2 behaviour (`dangerous_env` stays: today
/// refuses every environment prefix).
pub const LEGACY_FLOOR_CODES: &[&str] = &[
    "kube_context_flag",
    "kube_credential_flag",
    "kube_file_input",
    "kube_raw",
    "kube_writes_local",
    "kube_url_arg",
    "sensitive_path",
    "output_redirect_file",
    "inline_code",
    "jq_hazard",
    "recursive_sensitive_root",
    "pager_risk",
    "git_output_or_extdiff",
    "exec_path",
    "stdin_inherited",
    "date_set_or_file_glob",
    "tail_plus",
    "grep_long_option",
    "dangerous_env",
];

const DANGEROUS_EXACT: &[&str] = &[
    "PATH",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERLLIB",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "PROMPT_COMMAND",
    "IFS",
    "PS4",
    "SHELLOPTS",
    "BASHOPTS",
    "CDPATH",
    "GLOBIGNORE",
    "KUBECONFIG",
    "HOME",
    "XDG_CONFIG_HOME",
    "LESSOPEN",
    "LESSCLOSE",
    "MANPAGER",
    "SYSTEMD_PAGER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    // Trust / transport overrides (MITM the governed egress, or skip TLS
    // verification): proxies are matched case-insensitively below.
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "AWS_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_NO_VERIFY",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    // botocore searches it before its bundled models, `endpoints.json` and
    // endpoint rule sets: a staged file redirects signed AWS calls.
    "AWS_DATA_PATH",
];

/// Proxy variables (`http_proxy` and `HTTP_PROXY` alike).
const DANGEROUS_PROXY: &[&str] = &["http_proxy", "https_proxy", "all_proxy", "no_proxy"];

const DANGEROUS_PREFIX: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PERL5",
    "GIT_",
    "BASH_FUNC_",
    "LESSKEY",
    "AWS_ENDPOINT_URL",
];

/// Is `name` an environment variable that changes which program runs or
/// what it executes? Superset of R01 §3.4 (`LD_*`, `PATH`, `BASH_ENV`,
/// `ENV`, `PYTHON*`, `NODE_OPTIONS`, `PERL5*`, `RUBYOPT`, `GIT_*SSH*`,
/// `PAGER`, `EDITOR`, `VISUAL`, `PROMPT_COMMAND`, `IFS`) — see NOTES.md.
pub fn is_dangerous_env(name: &str) -> bool {
    DANGEROUS_EXACT.contains(&name)
        || DANGEROUS_PREFIX.iter().any(|p| name.starts_with(p))
        || name.ends_with("PAGER")
        || DANGEROUS_PROXY.iter().any(|p| name.eq_ignore_ascii_case(p))
}

const EDITORS: &[&str] = &[
    "vi", "vim", "nvim", "view", "vimdiff", "rvim", "nano", "pico", "emacs", "ed", "ex", "sudoedit",
];

const PAGERS: &[&str] = &["man", "less", "more", "most"];

/// `top -b` (batch mode) is not interactive.
fn top_batch(exec: &Execution) -> bool {
    exec.args.iter().any(|w| {
        w.literal().is_some_and(|l| {
            l == "--batch"
                || (l.starts_with('-') && !l.starts_with("--") && {
                    // `-b`, `-bn1`, `-n1b` — `b` is a flag, `n`/`d`/`p`/… take
                    // a value that may follow attached.
                    let mut ok = false;
                    for c in l.chars().skip(1) {
                        if c == 'b' {
                            ok = true;
                            break;
                        }
                        if "ndpouUwsEe".contains(c) {
                            break;
                        }
                    }
                    ok
                })
        })
    })
}

/// v1 inline-code interpreters (heredoc / here-string code counts too).
fn v1_inline_lang(bin: &str) -> bool {
    bin.starts_with("python") || matches!(bin, "perl" | "node" | "nodejs" | "ruby")
}

fn v1_words(w: &Word) -> Vec<crate::shell_parse::Word> {
    w.v1_values()
        .into_iter()
        .map(|(v, d)| v1_word(v, w.raw.clone(), d))
        .collect()
}

/// The v1 view of `exec`.
pub(crate) fn v1_view(exec: &Execution, facts: &ExecFacts) -> V1View {
    let mut redirects = Vec::new();
    for r in &exec.redirects {
        let Some(t) = &r.target else { continue };
        let ops: &[V1Redir] = match r.op {
            RedirOp::In => &[V1Redir::In],
            RedirOp::InOut => &[V1Redir::In, V1Redir::Write],
            RedirOp::Out | RedirOp::Append | RedirOp::OutErr => &[V1Redir::Write],
            RedirOp::DupOut => &[V1Redir::OutDup],
            RedirOp::DupIn => &[V1Redir::InDup],
            RedirOp::HereDoc | RedirOp::HereStr => &[],
        };
        for op in ops {
            for v in v1_words(t) {
                redirects.push((*op, v));
            }
        }
    }
    V1View {
        bin: exec.bin.clone(),
        verb: facts.verb.clone(),
        argv0: exec.argv0.clone(),
        args: exec.args.iter().flat_map(v1_words).collect(),
        piped_in: matches!(exec.stdin, Stdin::Pipe { .. }),
        stdin_redirected: matches!(
            exec.stdin,
            Stdin::File(_) | Stdin::HereDoc { .. } | Stdin::HereStr { .. } | Stdin::Null
        ),
        redirects,
        stdout_free: exec.stdout != Stdout::Inherited,
    }
}

/// Does `w` hold a named tilde (`~user`, `~+`, `~-`; leading or after an
/// unquoted `=` / `:`)? Its directory is only known at run time (`~sys`
/// is `/dev` on Debian / Ubuntu); today refused every tilde.
fn has_named_tilde(w: &Word) -> bool {
    w.parts.iter().any(|p| matches!(p, Part::Tilde(Some(_))))
}

/// The directory relative paths of `exec` resolve against for the path
/// floors: the tracked absolute directory, or a `rel:<p>` directory rooted
/// at `/` (today's checks root every relative path at `/`). `None` for the
/// default directory (`""`: today's rooting applies as is) and for `*`.
fn floor_base(cwd: &str) -> Option<String> {
    if cwd.starts_with('/') {
        return Some(cwd.to_string());
    }
    cwd.strip_prefix("rel:").map(|r| format!("/{r}"))
}

/// `v` resolved against the absolute directory `base` (absolute, `~…` and
/// empty values are kept; the floor predicates normalize lexically).
fn floor_resolve(v: &str, base: &str) -> String {
    if v.is_empty() || v.starts_with('/') || v.starts_with('~') {
        return v.to_string();
    }
    format!("{}/{v}", base.trim_end_matches('/'))
}

/// `view` with its relative operands, `--opt=VALUE` values and redirect
/// targets resolved against `base`; plus, as separate words, every
/// attached-value suffix of a short-option cluster (`-fself/environ`)
/// resolved the same way (for the `sensitive_path` check).
fn resolved_view(view: &V1View, base: &str) -> (V1View, Vec<crate::shell_parse::Word>) {
    let rw = |w: &crate::shell_parse::Word, value: String| v1_word(value, w.raw.clone(), w.dynamic);
    let mut extra = Vec::new();
    let mut args = Vec::new();
    for w in &view.args {
        let v = w.value.as_str();
        let mapped = if let Some(long) = v.strip_prefix("--") {
            match long.split_once('=') {
                Some((n, val)) => format!("--{n}={}", floor_resolve(val, base)),
                None => v.to_string(),
            }
        } else if v.len() > 1 && v.starts_with('-') {
            for (i, _) in v.char_indices().skip(1) {
                if let Some(sfx) = v.get(i..) {
                    extra.push(rw(w, floor_resolve(sfx, base)));
                }
            }
            v.to_string()
        } else {
            floor_resolve(v, base)
        };
        args.push(rw(w, mapped));
    }
    let redirects = view
        .redirects
        .iter()
        .map(|(op, t)| (*op, rw(t, floor_resolve(&t.value, base))))
        .collect();
    let mut out = view.clone();
    out.args = args;
    out.redirects = redirects;
    (out, extra)
}

/// `view` for the recursion check: each RELATIVE operand resolved against
/// `base`, normalized, and written without its leading `/` (the check roots
/// operands at `/`; `/` itself becomes the empty, unconfined root).
fn recursive_view(view: &V1View, base: &str) -> V1View {
    let mut out = view.clone();
    for w in &mut out.args {
        let v = w.value.as_str();
        if v.is_empty() || v.starts_with(['/', '~', '-']) || v.split('/').any(|s| s == "..") {
            continue;
        }
        let n = normalize_rooted(&floor_resolve(v, base));
        w.value = n.trim_start_matches('/').to_string();
    }
    out
}

/// Every resolved path of the `files` facets (after classification).
fn file_paths(files: &FileFacts) -> impl Iterator<Item = &String> {
    files
        .read
        .iter()
        .chain(files.write.iter())
        .chain(files.delete.iter())
        .chain(files.exec.iter())
        .chain(files.touched.iter())
        .chain(files.recursive_roots.iter())
}

/// The path floors on the cwd-resolved paths (R01 gap 2): today rooted
/// every relative path at `/` and refused every `cd`, so a tracked
/// directory must not turn `cd /proc && cat self/environ` into an allowed
/// `cat`. Under an unknown directory (`*`) any relative path operand may
/// name anything.
fn resolved_path_floor(
    exec: &Execution,
    view: &V1View,
    files: &FileFacts,
    floor: &mut BTreeSet<&'static str>,
) {
    let cwd = exec.cwd_state.as_str();
    if cwd == "*" {
        // `*/p`: a relative path from the unknown directory (or a path
        // that starts at run time).
        if file_paths(files).any(|p| p.starts_with("*/")) {
            floor.insert("sensitive_path");
        }
        return;
    }
    let Some(base) = floor_base(cwd) else { return };
    let (rv, extra) = resolved_view(view, &base);
    let mut ev = view.clone();
    ev.args = extra;
    ev.redirects = Vec::new();
    if v1_sensitive_paths(&rv) || v1_sensitive_paths(&ev) {
        floor.insert("sensitive_path");
    }
    if v1_recursive_root(&recursive_view(view, &base)) {
        floor.insert("recursive_sensitive_root");
    }
    // The model-resolved paths (implicit `.` roots of `find` / `du`, …).
    for p in file_paths(files) {
        let rooted = match p.strip_prefix("rel:") {
            Some(r) => format!("/{r}"),
            None => p.clone(),
        };
        if names_proc_path(&rooted) || names_dev_path(&rooted) || is_fd_device_path(&rooted) {
            floor.insert("sensitive_path");
        }
    }
}

/// Compute `facts.floor` for `exec`.
pub(crate) fn compute(exec: &Execution, analysis: &Analysis, f: &mut ExecFacts) {
    let view = v1_view(exec, f);
    let mut floor = v1_floor_codes(&view);
    resolved_path_floor(exec, &view, &f.files, &mut floor);
    let targets = exec.redirects.iter().filter_map(|r| r.target.as_ref());
    if exec.args.iter().chain(targets).any(has_named_tilde)
        || exec.env.iter().any(|(_, v)| has_named_tilde(v))
    {
        floor.insert("sensitive_path");
    }
    // `git -C dir --no-pager log`: the v1 check only looks before the first
    // non-flag word; the v2 global-flag parse saw the --no-pager.
    if f.opts.contains_key("git.no_pager") || f.opts.contains_key("systemctl.no_pager") {
        floor.remove("pager_risk");
    }
    if exec.env.iter().any(|(k, _)| is_dangerous_env(k)) || !analysis.dangerous_env_names.is_empty()
    {
        floor.insert("dangerous_env");
    }
    if exec.env.iter().any(|(k, _)| k == "KUBECONFIG")
        && matches!(exec.bin.as_str(), "kubectl" | "oc" | "helm")
    {
        floor.insert("kube_credential_flag");
    }
    if exec.bin == "oc" {
        let k = &f.kube;
        if k.flags
            .iter()
            .any(|x| matches!(x.as_str(), "--context" | "--cluster" | "--user"))
        {
            floor.insert("kube_context_flag");
        }
        if k.credential_override {
            floor.insert("kube_credential_flag");
        }
        if k.file_input {
            floor.insert("kube_file_input");
        }
        if k.raw {
            floor.insert("kube_raw");
        }
        if k.writes_local {
            floor.insert("kube_writes_local");
        }
    }
    if f.remote.interactive {
        floor.insert("interactive_remote");
    }
    if EDITORS.contains(&exec.bin.as_str())
        || f.db.interactive
        || f.opts.contains_key("sudo.edit")
        || (PAGERS.contains(&exec.bin.as_str()) && exec.stdout == Stdout::Inherited)
        || (exec.bin == "top" && !top_batch(exec))
    {
        // Pagers / editors / full-screen programs: v1 had no rule for them
        // (`pager_risk` stays exactly today's journalctl / systemctl / git
        // rule).
        floor.insert("interactive_program");
    }
    if f.ssh.tunnel || f.ssh.local_exec || f.ssh.alt_config {
        floor.insert("ssh_tunnel_or_exec");
    }
    if f.db.client_escape {
        floor.insert("db_client_escape");
    }
    if v1_inline_lang(&exec.bin)
        && f.code.inline
        && f.code.script.is_empty()
        && matches!(exec.stdin, Stdin::HereDoc { .. } | Stdin::HereStr { .. })
    {
        floor.insert("inline_code");
    }
    f.floor.extend(floor);
}
