//! kubectl / oc (R01 §2.1): global flags anywhere, verb = first positional,
//! sub-verb, resources / names, credential / file / raw / local-write
//! overrides, `exec … -- CMD` remote unwrapping.
//!
//! # Scope / payload options (R21)
//!
//! kubectl parses with cobra + pflag: a repeated scalar flag keeps the
//! LAST value, long flags are never abbreviated, `-abc` is a cluster of
//! shorthands (a value shorthand takes the rest of the cluster, else the
//! next word), and a flag's value word is taken even when it starts with
//! `-`. The sub-command is found the cobra way: before it, every flag
//! without `=` that is not a global boolean skips the next word.
//!
//! | Option | Fact | Given more than once |
//! |---|---|---|
//! | `--context` | `kube.context` | last value (what kubectl uses) |
//! | `-n`, `--namespace` | `kube.namespace` | last value |
//! | `--kubeconfig` (else `KUBECONFIG=`) | `kube.kubeconfig` | last value |
//! | `-o`, `--output` | `kube.output` | last value |
//! | `--cluster`, `--user`, `-s` / `--server`, `--token`, `--as*`, TLS files, `--username`, `--password`, `--kuberc` | `kube.credential_override` (any occurrence), name in `flags` | any occurrence counts |
//! | `-A`, `--raw`, `-f` / `-k` / `-R` | `kube.all_namespaces`, `kube.raw`, `kube.file_input` | any occurrence counts |
//!
//! A scope flag the program may read differently from the model is
//! `ambiguous_option`: one placed directly after a flag the model does not
//! know (it may be that flag's value), one that is the separate value word
//! of a value flag (`-l --context=prod`), and a flag word whose name is
//! only complete at run time (`--context$X`, `-A$X`, a brace word such as
//! `--context={r0,prod}`).
//!
//! `--` ends the flags only where pflag reads a flag: as the value word of
//! a value flag (`-L -- --context=prod`) it is that value, and the words
//! after it are still flags. After a flag the model does not know, `--`
//! may be either: `ambiguous_option`.
//!
//! A run-time word in flag position that may be a flag
//! ([`super::may_be_option`]: `"$X"`, an unquoted `$POD`) may be
//! `--context=…`, `--server=…` or `--`: `kube.context` and
//! `kube.namespace` are `*` and `kube.credential_override` is true.

use crate::shell_catalog::{
    kubectl_operand_names_secrets, kubectl_secret_base_verb, KUBECTL_SECRET_VERBS,
};
use crate::shell_v2::{codes, Execution, Nested, Remote, Unanalyzable, Word};

use super::verbs::set_verb;
use super::{lc, may_be_option, option_like_text, ExecFacts};

/// Global (persistent) kubectl flags that take a value.
const GLOBAL_VALUE: &[&str] = &[
    "--context",
    "--cluster",
    "--user",
    "-n",
    "--namespace",
    "-s",
    "--server",
    "--token",
    "--kubeconfig",
    "--as",
    "--as-group",
    "--as-uid",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--tls-server-name",
    "--request-timeout",
    "--profile",
    "--profile-output",
    "--cache-dir",
    "--log-file",
    "--log-dir",
    "-v",
    "--v",
    "--kuberc",
    "--username",
    "--password",
    "--vmodule",
    "--log-file-max-size",
    "--log-backtrace-at",
    "--log-flush-frequency",
    "--stderrthreshold",
    "--as-user-extra",
];

/// Global (persistent) kubectl flags WITHOUT a value: cobra does not skip
/// the next word after them when it looks for the sub-command.
const GLOBAL_BOOL: &[&str] = &[
    "--insecure-skip-tls-verify",
    "--match-server-version",
    "--warnings-as-errors",
    "--disable-compression",
    "-h",
    "--help",
];

/// Common per-verb flags that take a value.
const VERB_VALUE: &[&str] = &[
    "-l",
    "--selector",
    "--field-selector",
    "-o",
    "--output",
    "--sort-by",
    "--template",
    "-L",
    "--label-columns",
    "-c",
    "--container",
    "--since",
    "--since-time",
    "--tail",
    "--image",
    "--replicas",
    "--type",
    "-p",
    "--patch",
    "--timeout",
    "--from-literal",
    "--from-file",
    "--from-env-file",
    "--port",
    "--target-port",
    "--name",
    "--overrides",
    "--field-manager",
    "--grace-period",
    "--to-revision",
    "--revision",
    "--chunk-size",
    "--max-log-requests",
    "--pod-running-timeout",
    "--limit-bytes",
    "--address",
    "--env",
    "-e",
    "--serviceaccount",
    "--restart",
    "--labels",
    "--subresource",
    "--for",
    "--current-replicas",
    "--min",
    "--max",
    "--cpu-percent",
    "--protocol",
    "--filename",
    "-f",
    "--kustomize",
    "-k",
    "--prune-allowlist",
    "--resource-version",
    "--profile-name",
    "--raw",
    "--api-group",
    "--api-version",
    "--categories",
    "--verbs",
    "--types",
    "--copy-to",
    "--target",
    "--set-image",
    "--retries",
    "--duration",
    "--audience",
    "--schedule",
    "--from",
    "--requests",
    "--limits",
    "--annotations",
    "--pod-selector",
    "--skip-wait-for-delete-timeout",
];

/// Per-verb flags WITHOUT a value (booleans, and optional-value flags
/// such as `--cascade` / `--dry-run` that only take a value after `=`).
/// A flag in neither table is "unknown": it is read as a boolean, and a
/// scope flag directly after it is `ambiguous_option`.
const VERB_BOOL: &[&str] = &[
    "-A",
    "--all-namespaces",
    "-w",
    "--watch",
    "--watch-only",
    "--output-watch-events",
    "--no-headers",
    "--show-labels",
    "--show-kind",
    "--show-managed-fields",
    "--show-events",
    "--ignore-not-found",
    "--server-print",
    "--allow-missing-template-keys",
    "-R",
    "--recursive",
    "--all",
    "--force",
    "--now",
    "--wait",
    "--dry-run",
    "--cascade",
    "--validate",
    "--previous",
    "--timestamps",
    "--all-containers",
    "--all-pods",
    "--follow",
    "--prefix",
    "--ignore-errors",
    "--insecure-skip-tls-verify-backend",
    "-i",
    "--stdin",
    "-t",
    "--tty",
    "-q",
    "--quiet",
    "--containers",
    "--sum",
    "--use-protocol-buffers",
    "--server-side",
    "--force-conflicts",
    "--overwrite",
    "--local",
    "--list",
    "--record",
    "--prune",
    "--save-config",
    "--edit",
    "--windows-line-endings",
    "--current",
    "--minify",
    "--flatten",
    "--merge",
    "--client",
    "--short",
    "--namespaced",
    "--cached",
    "--attach",
    "--rm",
    "--leave-stdin-open",
    "--privileged",
    "--expose",
    "--command",
    "--share-processes",
    "--replace",
    "--delete-emptydir-data",
    "--ignore-daemonsets",
    "--disable-eviction",
    "--no-preserve",
];

/// Flags that choose the cluster, the namespace, the identity or the
/// endpoint (with [`CREDENTIAL`]).
const SCOPE: &[&str] = &[
    "--context",
    "--cluster",
    "--user",
    "-n",
    "--namespace",
    "-A",
    "--all-namespaces",
];

/// Flags that override the config / credential / endpoint source.
const CREDENTIAL: &[&str] = &[
    "--kubeconfig",
    "--server",
    "-s",
    "--token",
    "--as",
    "--as-group",
    "--as-uid",
    "--client-certificate",
    "--client-key",
    "--certificate-authority",
    "--insecure-skip-tls-verify",
    "--username",
    "--password",
    "--tls-server-name",
    "--kuberc",
];

const WRITES_LOCAL: &[&str] = &["--cache-dir", "--log-file", "--log-dir", "--profile-output"];

/// Verbs whose second positional is a sub-verb.
const GROUPED: &[&str] = &[
    "rollout",
    "config",
    "auth",
    "top",
    "set",
    "create",
    "certificate",
    "plugin",
    "apply",
];

/// Verbs whose positionals name resources.
const RESOURCE_VERBS: &[&str] = &[
    "get",
    "describe",
    "delete",
    "edit",
    "patch",
    "label",
    "annotate",
    "scale",
    "explain",
    "rollout",
    "logs",
    "exec",
    "attach",
    "port-forward",
    "top",
    "set",
    "wait",
    "expose",
    "autoscale",
    "cordon",
    "uncordon",
    "drain",
    "taint",
    "debug",
    "events",
];

/// Verbs whose `-f` reads a manifest file (vs `logs -f` follow).
const FILE_VERBS: &[&str] = &[
    "apply",
    "create",
    "replace",
    "delete",
    "diff",
    "patch",
    "edit",
    "get",
    "describe",
    "label",
    "annotate",
    "scale",
    "set",
    "wait",
    "rollout",
    "expose",
    "autoscale",
    "kustomize",
];

const ALIASES: &[(&str, &str)] = &[
    ("po", "pods"),
    ("pod", "pods"),
    ("svc", "services"),
    ("service", "services"),
    ("deploy", "deployments"),
    ("deployment", "deployments"),
    ("ns", "namespaces"),
    ("namespace", "namespaces"),
    ("no", "nodes"),
    ("node", "nodes"),
    ("cm", "configmaps"),
    ("configmap", "configmaps"),
    ("ds", "daemonsets"),
    ("daemonset", "daemonsets"),
    ("sts", "statefulsets"),
    ("statefulset", "statefulsets"),
    ("rs", "replicasets"),
    ("replicaset", "replicasets"),
    ("ing", "ingresses"),
    ("ingress", "ingresses"),
    ("pv", "persistentvolumes"),
    ("persistentvolume", "persistentvolumes"),
    ("pvc", "persistentvolumeclaims"),
    ("persistentvolumeclaim", "persistentvolumeclaims"),
    ("sa", "serviceaccounts"),
    ("serviceaccount", "serviceaccounts"),
    ("ep", "endpoints"),
    ("ev", "events"),
    ("event", "events"),
    ("cj", "cronjobs"),
    ("cronjob", "cronjobs"),
    ("job", "jobs"),
    ("hpa", "horizontalpodautoscalers"),
    ("crd", "customresourcedefinitions"),
    ("crds", "customresourcedefinitions"),
    ("netpol", "networkpolicies"),
    ("pdb", "poddisruptionbudgets"),
    ("secret", "secrets"),
    ("role", "roles"),
    ("rolebinding", "rolebindings"),
    ("clusterrole", "clusterroles"),
    ("clusterrolebinding", "clusterrolebindings"),
    ("quota", "resourcequotas"),
    ("limits", "limitranges"),
    ("sc", "storageclasses"),
];

/// Normalize a resource kind: `pod` / `po` / `Pods.v1` → `pods`.
pub(crate) fn normalize_resource(r: &str) -> String {
    let base = lc(r.split('.').next().unwrap_or(r));
    if let Some((_, p)) = ALIASES.iter().find(|(a, _)| *a == base) {
        return (*p).to_string();
    }
    if base.ends_with('s') || base.is_empty() || base == "all" {
        base
    } else if let Some(stem) = base.strip_suffix('y') {
        format!("{stem}ies")
    } else {
        format!("{base}s")
    }
}

/// One flag occurrence.
struct Flag {
    /// `--long` (with `_` → `-`) or `-x`.
    name: String,
    /// `None`: no value; `Some(None)`: a run-time value;
    /// `Some(Some(v))`: a literal one.
    value: Option<Option<String>>,
}

impl Flag {
    /// The value as a fact: `""` without one, `*` at run time.
    fn fact(&self) -> String {
        match &self.value {
            None => String::new(),
            Some(None) => "*".to_string(),
            Some(Some(v)) => v.clone(),
        }
    }
}

/// Parsed kubectl argv.
struct Kube {
    verb_idx: Option<usize>,
    /// Every flag before `--`, in order.
    flags: Vec<Flag>,
    /// `(index, literal)` of the positionals other than the verb.
    after: Vec<(usize, Option<String>)>,
    dash_dash: Option<usize>,
    /// Flags, as written, whose meaning cannot be pinned (R21).
    ambiguous: Vec<String>,
    /// A run-time word in flag position may be a flag (R21).
    runtime_flag: bool,
}

/// Does a flag take a value?
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arity {
    Value,
    Bool,
    Unknown,
}

fn arity(flag: &str, verb: Option<&str>) -> Arity {
    // `logs -f` (follow) and `logs -p` (previous) are booleans.
    if verb == Some("logs") && (flag == "-f" || flag == "-p") {
        return Arity::Bool;
    }
    if GLOBAL_VALUE.contains(&flag) || VERB_VALUE.contains(&flag) {
        Arity::Value
    } else if GLOBAL_BOOL.contains(&flag) || VERB_BOOL.contains(&flag) {
        Arity::Bool
    } else {
        Arity::Unknown
    }
}

fn is_scope(flag: &str) -> bool {
    SCOPE.contains(&flag) || CREDENTIAL.contains(&flag)
}

/// Does `w` (its literal text, or the literal start of a run-time word)
/// spell a scope flag?
fn starts_scope_flag(w: &Word) -> bool {
    let text = w.literal().unwrap_or_else(|| w.literal_prefix());
    if let Some(long) = text.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or("");
        return is_scope(&format!("--{}", name.replace('_', "-")));
    }
    // A shorthand cluster holding `-n` / `-s` / `-A`.
    text.strip_prefix('-')
        .is_some_and(|c| c.chars().any(|ch| matches!(ch, 'n' | 's' | 'A')))
}

/// Index of the sub-command, found the way cobra finds it
/// (`stripFlags`): a `--` in flag position ends the search; a flag
/// written with `=`, a shorthand cluster and a global boolean stand
/// alone; a value flag skips the next word, whatever it is (`--`
/// included). cobra also skips the word after a flag the root command
/// does not know, which turns `kubectl --all pods delete` into a `delete`:
/// such a flag before the sub-command is `unknown_global_flag`.
fn find_verb(args: &[Word]) -> Result<Option<usize>, Unanalyzable> {
    let dynamic = || Unanalyzable::new(codes::DYNAMIC_COMMAND_NAME, "kubectl verb is dynamic");
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            // `--flag=$X` stays one flag word whatever `$X` is; any other
            // run-time word here may be the verb (or decide what is).
            let pre = w.literal_prefix();
            if pre.starts_with('-') && pre.contains('=') {
                i += 1;
                continue;
            }
            return Err(dynamic());
        };
        if a == "--" {
            return Ok(None);
        }
        if a.is_empty() || a == "-" {
            i += 1;
            continue;
        }
        if !a.starts_with('-') {
            return Ok(Some(i));
        }
        let name = a.replace('_', "-");
        let stands_alone = a.contains('=') || (!a.starts_with("--") && a.len() > 2);
        if stands_alone || GLOBAL_BOOL.contains(&name.as_str()) {
            i += 1;
        } else if arity(&name, None) == Arity::Value {
            i += 2;
        } else {
            return Err(Unanalyzable::new(
                codes::UNKNOWN_GLOBAL_FLAG,
                format!("kubectl flag {name} before the sub-command"),
            ));
        }
    }
    Ok(None)
}

/// Split argv into verb / flags / positionals the way kubectl does.
fn scan(args: &[Word]) -> Result<Kube, Unanalyzable> {
    let verb_idx = find_verb(args)?;
    let verb = verb_idx.and_then(|i| args.get(i)).and_then(Word::literal);
    let verb = verb.as_deref();
    let mut k = Kube {
        verb_idx,
        flags: Vec::new(),
        after: Vec::new(),
        dash_dash: None,
        ambiguous: Vec::new(),
        runtime_flag: false,
    };
    // pflag parses every word but the sub-command, flags and positionals
    // interleaved, up to a `--` it meets where it reads a flag.
    let words: Vec<usize> = (0..args.len()).filter(|i| Some(*i) != verb_idx).collect();
    // The value of a value flag written as a separate word: the next
    // word, even `--`.
    let take_next = |k: &mut Kube, flag: &str, n: &mut usize| -> Option<Option<String>> {
        let next = words.get(*n).map(|j| &args[*j])?;
        *n += 1;
        if starts_scope_flag(next) {
            // `-l --context=prod`: kubectl reads the scope flag as the
            // value; a wrong arity in the tables would hide it.
            k.ambiguous.push(flag.to_string());
        }
        // Unquoted, a run-time value may bring further words (flags).
        k.runtime_flag |= next.literal().is_none() && super::may_add_words(next);
        Some(next.literal())
    };
    // After a flag the model does not know: the next word may be its
    // value, which matters when that word is a scope flag or `--`.
    let next_matters = |n: usize| -> bool {
        words.get(n).is_some_and(|j| {
            starts_scope_flag(&args[*j]) || args[*j].literal().as_deref() == Some("--")
        })
    };
    let mut n = 0;
    while n < words.len() {
        let i = words[n];
        let w = &args[i];
        n += 1;
        let lit = w.literal();
        if lit.as_deref() == Some("--") {
            k.dash_dash = Some(i);
            break;
        }
        let text = lit.clone().unwrap_or_else(|| w.literal_prefix());
        if !text.starts_with('-') || lit.as_deref() == Some("-") {
            if lit.is_none() {
                match option_like_text(w) {
                    // `--context={r0,prod}`: bash makes two flag words of it.
                    Some(flag) => k.ambiguous.push(flag),
                    None => k.runtime_flag |= may_be_option(w),
                }
            }
            k.after.push((i, lit));
            continue;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((nm, v)) => (nm, Some(v.to_string())),
                None => (long, None),
            };
            let name = format!("--{}", name.replace('_', "-"));
            let value = match inline {
                // `--flag=$X`: the flag is known, its value only at run time.
                Some(v) => {
                    // Unquoted, `$X` may bring further words (flags).
                    k.runtime_flag |= lit.is_none() && super::may_add_words(w);
                    Some(lit.as_ref().map(|_| v))
                }
                None if lit.is_none() => {
                    // `--context$X`: the name is only complete at run time.
                    k.ambiguous.push(text.clone());
                    continue;
                }
                None => match arity(&name, verb) {
                    Arity::Value => take_next(&mut k, &name, &mut n),
                    Arity::Bool => None,
                    Arity::Unknown => {
                        if next_matters(n) {
                            // An unknown flag may take the next word.
                            k.ambiguous.push(name.clone());
                        }
                        None
                    }
                },
            };
            k.flags.push(Flag { name, value });
            continue;
        }
        // A shorthand cluster: booleans up to the first value shorthand.
        let letters: Vec<char> = text.chars().skip(1).collect();
        let mut ended = false;
        for (pos, c) in letters.iter().enumerate() {
            let name = format!("-{c}");
            match arity(&name, verb) {
                Arity::Value => {
                    let rest: String = letters[pos + 1..].iter().collect();
                    let value = if lit.is_none() {
                        // `-n$X`, `-n"$X"`: the value ends at run time.
                        k.runtime_flag |= super::may_add_words(w);
                        Some(None)
                    } else if rest.is_empty() {
                        take_next(&mut k, &name, &mut n)
                    } else {
                        Some(Some(rest.strip_prefix('=').unwrap_or(&rest).to_string()))
                    };
                    k.flags.push(Flag { name, value });
                    ended = true;
                    break;
                }
                a => {
                    let last = pos + 1 == letters.len();
                    if a == Arity::Unknown && last && lit.is_some() && next_matters(n) {
                        k.ambiguous.push(name.clone());
                    }
                    k.flags.push(Flag { name, value: None });
                }
            }
        }
        if !ended && lit.is_none() {
            // `-$X`, `-A$X`: more shorthands may follow at run time. Only
            // the first shorthand is named (the rest may be a value).
            k.ambiguous.push(text.chars().take(2).collect());
        }
    }
    Ok(k)
}

/// Facts for kubectl / oc.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    let args = &exec.args;
    let k = match scan(args) {
        Ok(k) => k,
        Err(u) => {
            f.unanalyzable.push(u);
            return;
        }
    };
    for a in &k.ambiguous {
        f.unanalyzable
            .push(Unanalyzable::new(codes::AMBIGUOUS_OPTION, a.clone()));
    }
    let verb = k.verb_idx.and_then(|i| args.get(i)).and_then(Word::literal);
    let end = k.dash_dash.unwrap_or(args.len());
    if args
        .iter()
        .take(end)
        .filter_map(Word::literal)
        .any(|a| a.contains("://"))
    {
        f.kube.credential_override = true;
    }
    let f_is_value = verb.as_deref() != Some("logs");
    // In order: a later occurrence replaces an earlier one, as in pflag.
    for flag in &k.flags {
        let short = flag.name.as_str();
        let val = flag.fact();
        f.kube.flags.insert(flag.name.clone());
        match short {
            "--context" => f.kube.context = val.clone(),
            "--kubeconfig" => f.kube.kubeconfig = val.clone(),
            "-n" | "--namespace" => f.kube.namespace = val.clone(),
            "-A" | "--all-namespaces" => f.kube.all_namespaces = true,
            "-o" | "--output" => f.kube.output = val.clone(),
            "--raw" => f.kube.raw = true,
            "-f" | "--filename" | "-k" | "--kustomize" | "-R" | "--recursive"
                if short != "-f"
                    || (f_is_value && verb.as_deref().is_none_or(|v| FILE_VERBS.contains(&v))) =>
            {
                f.kube.file_input = true;
                if !val.is_empty() && val != "-" && short != "-R" && short != "--recursive" {
                    f.files.read.insert(if val == "*" {
                        super::files::dynamic_path()
                    } else {
                        val.clone()
                    });
                }
            }
            _ => {}
        }
        if CREDENTIAL.contains(&short) {
            f.kube.credential_override = true;
        }
        if WRITES_LOCAL.contains(&short) || (short == "--profile" && val != "none") {
            f.kube.writes_local = true;
        }
    }
    if k.runtime_flag {
        // The word may be `--context=…`, `-n…`, `--server=…`,
        // `--kubeconfig=…` or `--` (which turns the flags after it into
        // operands): which cluster and namespace are used is unknown.
        f.kube.context = "*".to_string();
        f.kube.namespace = "*".to_string();
        f.kube.credential_override = true;
    }
    for (name, w) in &exec.env {
        if name == "KUBECONFIG" {
            f.kube.credential_override = true;
            // The flag wins over the environment.
            if !f.kube.flags.contains("--kubeconfig") {
                f.kube.kubeconfig = w.literal().unwrap_or_else(|| "*".to_string());
            }
        }
    }
    let Some(verb) = verb else { return };
    if kubectl_secret_base_verb(&verb).is_some() {
        f.unanalyzable.push(Unanalyzable::new(
            codes::RESERVED_VERB,
            format!("kubectl {verb} collides with a reserved Secrets action name"),
        ));
        return;
    }
    let positionals: Vec<String> = k.after.iter().filter_map(|(_, l)| l.clone()).collect();
    let mut rest: &[String] = &positionals;
    if GROUPED.contains(&verb.as_str()) {
        if let Some((sv, r)) = positionals.split_first() {
            f.kube.subverb = lc(sv);
            f.subverb = lc(sv);
            rest = r;
        }
    }
    if RESOURCE_VERBS.contains(&verb.as_str()) {
        collect_resources(&verb, rest, f);
    }
    // R96: Secrets reads report the synthetic verb (every non-flag arg).
    let mut action_verb = verb.clone();
    if let Some((_, synthetic)) = KUBECTL_SECRET_VERBS.iter().find(|(base, _)| *base == verb) {
        let reads = args
            .iter()
            .filter_map(Word::literal)
            .filter(|a| !a.starts_with('-'))
            .any(|a| kubectl_operand_names_secrets(&a));
        if reads || f.kube.resources.contains("secrets") {
            action_verb = (*synthetic).to_string();
        }
    }
    set_verb(f, &action_verb, "kubectl");
    if verb == "exec" || verb == "attach" {
        if let Some(pod) = f.kube.names.iter().next().cloned() {
            f.remote.targets = vec![pod];
        }
    }
}

fn collect_resources(verb: &str, rest: &[String], f: &mut ExecFacts) {
    let pod_verbs = ["logs", "exec", "attach", "port-forward", "debug"];
    let node_verbs = ["cordon", "uncordon", "drain", "taint"];
    for (n, p) in rest.iter().enumerate() {
        if let Some((kind, name)) = p.split_once('/') {
            for k in kind.split(',') {
                f.kube.resources.insert(normalize_resource(k));
            }
            f.kube.names.insert(name.to_string());
            continue;
        }
        if pod_verbs.contains(&verb) {
            if n == 0 {
                f.kube.resources.insert("pods".to_string());
                f.kube.names.insert(p.clone());
            }
            continue;
        }
        if node_verbs.contains(&verb) {
            f.kube.resources.insert("nodes".to_string());
            f.kube.names.insert(p.clone());
            continue;
        }
        if n == 0 {
            for k in p.split(',') {
                f.kube.resources.insert(normalize_resource(k));
            }
        } else {
            f.kube.names.insert(p.clone());
        }
    }
}

/// `kubectl exec [flags] POD [--] CMD…`.
pub(crate) fn remote_unwrap(exec: &Execution) -> Vec<Nested> {
    let args = &exec.args;
    let Ok(k) = scan(args) else {
        return Vec::new();
    };
    let Some(vi) = k.verb_idx else {
        return Vec::new();
    };
    if args.get(vi).and_then(Word::literal).as_deref() != Some("exec") {
        return Vec::new();
    }
    let interactive = k
        .flags
        .iter()
        .any(|f| matches!(f.name.as_str(), "-i" | "--stdin" | "-t" | "--tty"));
    // The last `-c` / `--container` (pflag keeps the last value).
    let container = k
        .flags
        .iter()
        .rev()
        .find(|f| f.name == "-c" || f.name == "--container")
        .and_then(|f| f.value.clone().flatten())
        .unwrap_or_default();
    let pod = k
        .after
        .first()
        .map(|(_, l)| l.clone().unwrap_or_else(|| "*".to_string()))
        .unwrap_or_default();
    let cmd: Vec<Word> = match k.dash_dash {
        Some(dd) => args.get(dd + 1..).unwrap_or(&[]).to_vec(),
        None => k
            .after
            .iter()
            .skip(1)
            .filter_map(|(i, _)| args.get(*i).cloned())
            .collect(),
    };
    let remote = Remote {
        via: "kexec".to_string(),
        targets: vec![pod],
        container,
        ..Remote::default()
    };
    if cmd.is_empty() {
        if interactive {
            return vec![Nested::Code {
                code: codes::INTERACTIVE_SHELL,
                detail: "kubectl exec -it without a command".to_string(),
            }];
        }
        return Vec::new();
    }
    vec![Nested::Argv {
        argv: cmd,
        env: Vec::new(),
        via: "kexec".to_string(),
        remote: Some(remote),
    }]
}

/// R23: the option lists of this model (see [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    const BINS: &[&str] = &["kubectl", "oc"];
    vec![
        ModelOptions::new("kubectl global", BINS, GLOBAL_VALUE, GLOBAL_BOOL),
        ModelOptions::new("kubectl sub-command", BINS, VERB_VALUE, VERB_BOOL),
    ]
}
