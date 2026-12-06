//! Verb-bearing programs (R01 §2.8): `git gh helm docker podman nerdctl
//! gcloud systemctl service` keep today's verb logic, but global flags
//! BEFORE the verb are parsed (unknown ones ⇒ `unknown_global_flag`).
//!
//! # Scope / payload options (R21)
//!
//! The recorded flags (`opts`) are the ones that choose where the program
//! acts. A flag given more than once with different values (aliases
//! count as one flag) is `repeated_option`; `opts` then holds the last
//! value. helm, gh and gcloud also read these flags AFTER the sub-command
//! (cobra persistent flags / argparse), so they are looked for there too,
//! by name.
//!
//! | Program | Flag | `opts` key | Given more than once |
//! |---|---|---|---|
//! | git | `-C` | `git.dir` | by design (each is relative to the one before): joined with `,` |
//! | git | `-c` | `git.config` | by design (one setting each): joined with `,` |
//! | git | `--git-dir`, `--work-tree` | `git.git_dir`, `git.work_tree` | `repeated_option` |
//! | gh | `-R`, `--repo` (anywhere) | `gh.repo` | `repeated_option` |
//! | helm | `--kube-context`, `-n` / `--namespace`, `--kubeconfig` (anywhere) | `helm.kube_context`, `helm.namespace`, `helm.kubeconfig` | `repeated_option` |
//! | docker / podman / nerdctl | `-H` / `--host`, `--context` / `-c` (before the sub-command) | `docker.host`, `docker.context` | `repeated_option` |
//! | gcloud | `--project`, `--configuration`, `--account` (anywhere) | `gcloud.project`, `gcloud.configuration`, `gcloud.account` | `repeated_option`; an abbreviation (`--proj`) is `ambiguous_option` |
//! | systemctl | `-H` / `--host`, `-M` | `systemctl.host`, `systemctl.machine` | always `remote_host_flag` (see `systemd.rs`) |
//!
//! After the sub-command the model has no arity table (every sub-command
//! has its own flags), so two spellings cannot be read with certainty and
//! are `ambiguous_option` (helm and gh parse with pflag):
//!
//! - a recorded shorthand inside a cluster after other letters (`helm list
//!   -an prod`: `-a` then `-n prod`), unless the first letter is a
//!   shorthand known to take the rest as its value (helm `-o`);
//! - a recorded flag after a `--` that directly follows a flag word
//!   (`helm list --filter -- --kube-context=prod`: the `--` is the value
//!   of `--filter`, and the words after it are still flags).

use crate::shell_v2::{codes, Execution, Unanalyzable, Word};

use super::{abbreviates, lc, valid_segment, ExecFacts, OptionLedger};

/// Global flag grammar of one program: value-taking and boolean flags
/// (exact spellings; `--x=v` is accepted for value flags).
struct Globals {
    value: &'static [&'static str],
    boolean: &'static [&'static str],
    /// `(flag, opts key)` recorded into `facts.opts`.
    record: &'static [(&'static str, &'static str)],
    /// Recorded flags that are meant to be given several times (their
    /// values are joined with `,`); every other one is a single setting.
    cumulative: &'static [&'static str],
    /// The recorded flags are also read after the sub-command.
    anywhere: bool,
    /// Long flags may be abbreviated (argparse).
    abbreviations: bool,
    /// Shorthand letters that take a value in EVERY sub-command that has
    /// them: after the sub-command, the rest of such a cluster is that
    /// value (`-ojson`), never further shorthands.
    value_short: &'static str,
}

const GIT: Globals = Globals {
    value: &[
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--config-env",
        "--super-prefix",
        "--list-cmds",
    ],
    boolean: &[
        "-P",
        "--no-pager",
        "-p",
        "--paginate",
        "--bare",
        "--no-replace-objects",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-optional-locks",
        "--no-advice",
        "--html-path",
        "--man-path",
        "--info-path",
        "--version",
        "--help",
        "--exec-path",
    ],
    record: &[
        ("-C", "git.dir"),
        ("--git-dir", "git.git_dir"),
        ("--work-tree", "git.work_tree"),
        ("-c", "git.config"),
    ],
    cumulative: &["-C", "-c"],
    anywhere: false,
    abbreviations: false,
    value_short: "",
};

const GH: Globals = Globals {
    value: &["-R", "--repo", "--hostname"],
    boolean: &["--help", "--version"],
    record: &[("-R", "gh.repo"), ("--repo", "gh.repo")],
    cumulative: &[],
    anywhere: true,
    abbreviations: false,
    value_short: "",
};

const HELM: Globals = Globals {
    value: &[
        "--kube-context",
        "-n",
        "--namespace",
        "--kubeconfig",
        "--kube-apiserver",
        "--kube-token",
        "--kube-as-user",
        "--kube-as-group",
        "--kube-ca-file",
        "--kube-tls-server-name",
        "--registry-config",
        "--repository-cache",
        "--repository-config",
        "--burst-limit",
        "--qps",
    ],
    boolean: &["--debug", "--kube-insecure-skip-tls-verify", "-h", "--help"],
    record: &[
        ("--kube-context", "helm.kube_context"),
        ("-n", "helm.namespace"),
        ("--namespace", "helm.namespace"),
        ("--kubeconfig", "helm.kubeconfig"),
    ],
    cumulative: &[],
    anywhere: true,
    abbreviations: false,
    value_short: "o",
};

const DOCKER: Globals = Globals {
    value: &[
        "-H",
        "--host",
        "--context",
        "-c",
        "--config",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
        "--url",
        "--connection",
        "--identity",
        "--root",
        "--runroot",
        "--storage-driver",
        "--cgroup-manager",
        "--namespace",
        "-n",
        "--address",
        "-a",
    ],
    boolean: &[
        "-D",
        "--debug",
        "--tls",
        "--tlsverify",
        "-v",
        "--version",
        "--help",
        "--remote",
        "-r",
    ],
    record: &[
        ("-H", "docker.host"),
        ("--host", "docker.host"),
        ("--context", "docker.context"),
        ("-c", "docker.context"),
    ],
    cumulative: &[],
    anywhere: false,
    abbreviations: false,
    value_short: "",
};

const GCLOUD: Globals = Globals {
    value: &[
        "--project",
        "--configuration",
        "--account",
        "--impersonate-service-account",
        "--verbosity",
        "--format",
        "--billing-project",
        "--flags-file",
        "--flatten",
        "--trace-token",
        "--access-token-file",
        "--filter",
        "--limit",
        "--page-size",
        "--sort-by",
    ],
    boolean: &[
        "--quiet",
        "-q",
        "--log-http",
        "--user-output-enabled",
        "--no-user-output-enabled",
        "--help",
        "-h",
        "--version",
    ],
    record: &[
        ("--project", "gcloud.project"),
        ("--configuration", "gcloud.configuration"),
        ("--account", "gcloud.account"),
    ],
    cumulative: &[],
    anywhere: true,
    abbreviations: true,
    value_short: "",
};

const SYSTEMCTL: Globals = Globals {
    value: &[
        "-H",
        "--host",
        "-M",
        "--machine",
        "-t",
        "--type",
        "--state",
        "-p",
        "--property",
        "-n",
        "--lines",
        "-o",
        "--output",
        "--signal",
        "-s",
        "--kill-whom",
        "--root",
        "--job-mode",
    ],
    boolean: &[
        "--no-pager",
        "-q",
        "--quiet",
        "--user",
        "--system",
        "--global",
        "--no-legend",
        "--plain",
        "--full",
        "-l",
        "--all",
        "-a",
        "--value",
        "--no-ask-password",
        "--now",
        "--runtime",
        "-r",
        "--recursive",
        "-i",
        "--ignore-inhibitors",
        "-f",
        "--force",
        "--no-block",
        "--no-wall",
        "--failed",
        "--show-types",
        "--reverse",
        "--after",
        "--before",
        "-h",
        "--help",
        "--version",
    ],
    record: &[
        ("-H", "systemctl.host"),
        ("--host", "systemctl.host"),
        ("-M", "systemctl.machine"),
    ],
    cumulative: &[],
    anywhere: false,
    abbreviations: false,
    value_short: "",
};

fn globals_for(bin: &str) -> Option<&'static Globals> {
    match bin {
        "git" => Some(&GIT),
        "gh" => Some(&GH),
        "helm" => Some(&HELM),
        "docker" | "podman" | "nerdctl" => Some(&DOCKER),
        "gcloud" => Some(&GCLOUD),
        "systemctl" => Some(&SYSTEMCTL),
        _ => None,
    }
}

/// One occurrence of a recorded flag: `(flag, value)`; `None` is a value
/// only known at run time.
type Recorded = (&'static str, Option<String>);

/// The recorded flag `name` names, if any.
fn recorded(g: &Globals, name: &str) -> Option<&'static str> {
    g.record.iter().map(|(fl, _)| *fl).find(|fl| *fl == name)
}

/// Index of the verb in `args` after global flags, collecting the
/// recorded flags into `found`. `Err` ⇒ unanalyzable (unknown global flag
/// / dynamic pre-verb word).
fn verb_index(
    bin: &str,
    args: &[Word],
    g: &Globals,
    found: &mut Vec<Recorded>,
) -> Result<Option<usize>, Unanalyzable> {
    let mut i = 0;
    while i < args.len() {
        let Some(a) = args[i].literal() else {
            return Err(Unanalyzable::new(
                codes::DYNAMIC_COMMAND_NAME,
                format!("{bin} verb or global flag is dynamic"),
            ));
        };
        if !a.starts_with('-') {
            return Ok(Some(i));
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        // `-Cdir` / `-cK=V` attached short values.
        let (name, inline) = if inline.is_none() && !name.starts_with("--") && name.len() > 2 {
            let short = name.get(..2).unwrap_or("").to_string();
            if g.value.contains(&short.as_str()) {
                (short, Some(name.get(2..).unwrap_or("").to_string()))
            } else {
                (name, None)
            }
        } else {
            (name, inline)
        };
        if g.value.contains(&name.as_str()) {
            let v = match inline {
                Some(v) => Some(Some(v)),
                None => {
                    i += 1;
                    args.get(i).map(Word::literal)
                }
            };
            if let (Some(flag), Some(v)) = (recorded(g, &name), v) {
                found.push((flag, v));
            }
            i += 1;
            continue;
        }
        if g.boolean.contains(&name.as_str()) {
            i += 1;
            continue;
        }
        return Err(Unanalyzable::new(
            codes::UNKNOWN_GLOBAL_FLAG,
            format!("{bin} global flag {name}"),
        ));
    }
    Ok(None)
}

/// The recorded flags written AFTER the sub-command (`helm list
/// --kube-context prod`, `gh pr list -R o/r`, `gcloud … --project p`),
/// found by name up to `--`. A word that is really another flag's value
/// still counts: that can only add a value (two different ones are
/// `repeated_option`). Spellings that cannot be read without the
/// sub-command's own flag table are `ambiguous_option` (module docs).
fn recorded_after(
    args: &[Word],
    g: &Globals,
    found: &mut Vec<Recorded>,
    ledger: &mut OptionLedger,
) {
    let longs: Vec<&str> = g
        .record
        .iter()
        .map(|(fl, _)| *fl)
        .filter(|fl| fl.starts_with("--"))
        .collect();
    // The recorded shorthand letters (`n`, `R`).
    let shorts: Vec<char> = g
        .record
        .iter()
        .filter(|(fl, _)| !fl.starts_with("--"))
        .filter_map(|(fl, _)| fl.chars().nth(1))
        .collect();
    // The previous word is a flag that may take the next word as its
    // value (no `=`, not a known boolean, not read by this function).
    let mut open_flag = false;
    // A `--` that may have been a flag's value was passed: the words after
    // it are flags or operands, the model cannot tell which.
    let mut unsure = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let lit = w.literal();
        if lit.as_deref() == Some("--") {
            if !open_flag || unsure {
                break;
            }
            unsure = true;
            open_flag = false;
            i += 1;
            continue;
        }
        let text = lit.clone().unwrap_or_else(|| w.literal_prefix());
        i += 1;
        let (name, inline) = match text.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v)),
            _ => (text.as_str(), None),
        };
        let is_flag = text.starts_with('-') && text.len() > 1;
        // What the next word may be to this one, unless set below.
        open_flag = is_flag && inline.is_none() && lit.is_some() && !g.boolean.contains(&name);
        if g.abbreviations && abbreviates(name, &longs) {
            ledger.ambiguous(name);
            continue;
        }
        let short_word = is_flag && !name.starts_with("--");
        let cluster = short_word && name.len() > 2;
        // `-nprod`, `-Rowner/repo`: a shorthand with its value attached.
        let attached = cluster
            .then(|| name.split_at_checked(2))
            .flatten()
            .and_then(|(short, rest)| recorded(g, short).map(|flag| (flag, rest)));
        if let Some((flag, rest)) = attached {
            open_flag = false;
            if unsure {
                ledger.ambiguous(flag);
                continue;
            }
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            found.push((flag, lit.as_ref().map(|_| rest.to_string())));
            continue;
        }
        if cluster || (short_word && lit.is_none()) {
            // `-an prod`: pflag reads `-a`, then `-n prod`. Without the
            // sub-command's flag table the cluster cannot be split. One
            // that ends at run time (`-a$X`) may end in a recorded
            // shorthand too.
            let mut letters = name.chars().skip(1);
            let first_takes_rest = letters.next().is_some_and(|c| g.value_short.contains(c));
            let holds_recorded = letters.any(|c| shorts.contains(&c));
            // `-ojson` holds its own value: the next word is not one.
            open_flag &= !first_takes_rest;
            if !first_takes_rest && (holds_recorded || (lit.is_none() && !shorts.is_empty())) {
                ledger.ambiguous(name);
            }
            continue;
        }
        let Some(flag) = recorded(g, name) else {
            continue;
        };
        open_flag = false;
        if unsure {
            // After a `--` that may be a flag's value: a flag or an operand.
            ledger.ambiguous(flag);
            continue;
        }
        match inline {
            // `--project=$P`: the value is only known at run time.
            Some(v) => found.push((flag, lit.as_ref().map(|_| v.to_string()))),
            None if lit.is_some() => {
                if let Some(v) = args.get(i) {
                    found.push((flag, v.literal()));
                    i += 1;
                }
            }
            // `--project$X`: not a flag name the model can read.
            None => ledger.ambiguous(name),
        }
    }
}

/// Write the recorded flags into `opts`: a cumulative flag joins its
/// values, a single-valued one keeps the last and is `repeated_option`
/// when the values differ.
fn record_opts(g: &Globals, found: &[Recorded], ledger: &mut OptionLedger, f: &mut ExecFacts) {
    for (flag, value) in found {
        let Some((first, key)) = g
            .record
            .iter()
            .find(|(fl, _)| fl == flag)
            .and_then(|(_, key)| g.record.iter().find(|(_, k)| k == key))
        else {
            continue;
        };
        let shown = super::generic::scrub(value.as_deref().unwrap_or("*"));
        if g.cumulative.contains(flag) {
            let entry = f.opts.entry((*key).to_string()).or_default();
            if !entry.is_empty() {
                entry.push(',');
            }
            entry.push_str(&shown);
        } else {
            // Aliases (`-n` / `--namespace`) are one setting.
            ledger.note(first, value.clone());
            f.opts.insert((*key).to_string(), shown);
        }
    }
}

/// Fill `facts.verb` for verb-bearing programs other than kubectl / aws.
pub(crate) fn verbs(exec: &Execution, f: &mut ExecFacts) {
    let bin = exec.bin.as_str();
    if bin == "service" {
        // `service NAME VERB`.
        if let Some(v) = exec.args.get(1).and_then(Word::literal) {
            set_verb(f, &v, bin);
        }
        return;
    }
    let Some(g) = globals_for(bin) else { return };
    let mut found: Vec<Recorded> = Vec::new();
    let mut ledger = OptionLedger::default();
    let verb = verb_index(bin, &exec.args, g, &mut found);
    if let (Ok(Some(i)), true) = (&verb, g.anywhere) {
        recorded_after(
            exec.args.get(i + 1..).unwrap_or(&[]),
            g,
            &mut found,
            &mut ledger,
        );
    }
    record_opts(g, &found, &mut ledger, f);
    f.unanalyzable.extend(ledger.issues());
    match verb {
        Ok(Some(i)) => {
            if let Some(v) = exec.args.get(i).and_then(Word::literal) {
                set_verb(f, &v, bin);
                if exec.args[..i]
                    .iter()
                    .any(|w| matches!(w.literal().as_deref(), Some("--no-pager") | Some("-P")))
                {
                    f.opts.insert(format!("{bin}.no_pager"), "true".to_string());
                }
                if let Some(sv) = exec.args.get(i + 1).and_then(Word::literal) {
                    if !sv.starts_with('-') && bin != "systemctl" {
                        f.subverb = lc(&sv);
                    }
                }
            }
            if bin == "git"
                && exec.args[..i]
                    .iter()
                    .any(|w| w.literal().is_some_and(|l| l.starts_with("--exec-path=")))
            {
                f.floor.insert("exec_path");
            }
            if bin == "git" && f.opts.contains_key("git.config") {
                // `git -c core.pager=… / alias.x=!cmd / core.sshCommand=…`
                // can run programs.
                f.floor.insert("git_output_or_extdiff");
            }
        }
        Ok(None) => {}
        Err(u) => f.unanalyzable.push(u),
    }
}

/// Validate and set the verb.
pub(crate) fn set_verb(f: &mut ExecFacts, v: &str, bin: &str) {
    if valid_segment(v) {
        f.verb = Some(v.to_string());
    } else {
        f.unanalyzable.push(Unanalyzable::new(
            codes::INVALID_COMMAND_NAME,
            format!("{bin} sub-command outside [a-z0-9._-]"),
        ));
    }
}

/// R23: the option lists of this model (see [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    let of = |what, bins, g: &Globals| ModelOptions::new(what, bins, g.value, g.boolean);
    vec![
        of("git global", &["git"], &GIT),
        of("gh global", &["gh"], &GH),
        of("helm global", &["helm"], &HELM),
        of(
            "container global (verbs)",
            &["docker", "podman", "nerdctl"],
            &DOCKER,
        ),
        of("gcloud global", &["gcloud"], &GCLOUD),
        of("systemctl", &["systemctl"], &SYSTEMCTL),
    ]
}
