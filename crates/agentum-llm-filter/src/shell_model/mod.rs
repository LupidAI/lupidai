//! Per-program fact extractors and remote unwrappers (R01 §2).
//!
//! [`exec_facts`] turns one analyzer [`Execution`] into structured
//! [`ExecFacts`] (kubectl context / namespace / resources, aws service +
//! operation, curl method + hosts, file read / write / delete paths, DB
//! operation classes, inline code, floor codes …). [`remote_unwrap`] finds
//! the commands an execution runs elsewhere (ssm, ssh, kubectl exec, docker
//! exec) so the analyzer can recurse into them.
//!
//! Models extract STRUCTURE only — hosts, paths, operations and flag
//! names — never header values, passwords, URI userinfo or `-p` values.
//!
//! # Scope / payload options given more than once (R21)
//!
//! A model that keeps the first value of a repeated option (or merges the
//! values) while the program uses the last one can be shown a safe scope
//! (`--profile r0 --profile prod`). Every model either records the value
//! the program really uses, records every value (sets), or reports
//! `repeated_option`; an option spelling it cannot pin to one meaning is
//! `ambiguous_option`. The table at the top of each module has the detail.
//!
//! | Model | Program semantics | Repeated scope / payload option |
//! |---|---|---|
//! | `aws` | argparse: last value, unique prefixes accepted | `repeated_option`; a prefix is `ambiguous_option` |
//! | `kubectl` (kubectl, oc) | pflag: last value, no abbreviations, `--` after a value flag is its value | the last value is the fact |
//! | `verbs` (git, gh, helm, docker, gcloud, systemctl) | mixed | `repeated_option` (git `-C` / `-c` are cumulative by design); after the sub-command a recorded shorthand inside a cluster, or a recorded flag after a `--` that may be a flag's value, is `ambiguous_option` |
//! | `ssh` (ssh, scp, sftp, rsync) | OpenSSH: first value for `-o` / `-l` | `repeated_option`; two spellings of one setting are `ambiguous_option` |
//! | `http` (curl, wget, httpie, xh) | last value; sets for URLs / headers / data | method: last value, all of them with `curl --next`; a prefix, or a long option in neither arity table followed by an option, is `ambiguous_option` |
//! | `db` (psql, mysql, redis-cli, mongosh, sqlite3) | getopt: last value (mongosh: yargs, a `-…` word is never a value) | every value recorded, plus `repeated_option`; a prefix, or a value word spelled like an option, is `ambiguous_option` |
//! | `systemd` | any `-H` / `-M` | always `remote_host_flag` |
//! | `generic` | unknown program | names only (sets): nothing to replace |
//!
//! # Option words that are not fully literal (R21)
//!
//! To the program, `"--profile=prod$Z"`, `--profile={r0,prod}` and a bare
//! `"$X"` are option words like any other. A model reads the literal
//! start of such a word ([`Word::literal_prefix`]):
//!
//! | Word | Reading |
//! |---|---|
//! | `--name=<run-time>`, a value shorthand with a run-time rest (`-n$X`) | the option, with a value only known at run time (`*`) |
//! | `--nam<run-time>`, `-<run-time>`, a brace word with a `-…` alternative | `ambiguous_option` |
//! | any other run-time word where the program reads options (it starts at run time, or it is an unquoted expansion that may split into several words): see [`may_be_option`] | aws: profile / region `*`, `endpoint_override`, `input_file` (SSM: `ambiguous_option`); DB clients: class `unknown`; kubectl: context / namespace `*`, `credential_override`; curl / wget / httpie (a word that may split): method `*`, `flags` holds `*`, `net.dynamic_host` |
//!
//! A quoted run-time word directly after an option the model knows to
//! take a value is that option's value and nothing else.

pub mod context;
pub mod db;
pub mod floor;

mod aws;
mod code;
mod files;
mod generic;
mod http;
mod inline_code;
mod kubectl;
mod read_query;
mod ssh;
mod systemd;
mod verbs;

use std::collections::{BTreeMap, BTreeSet};

use crate::shell_v2::{Analysis, Execution, Nested, Remote, Unanalyzable, Word};

pub use context::{
    audit_projection, base_context, exec_context, unanalyzable_context, ContextInput,
};

/// Record a URL into `f.net` (used for non-shell `WebFetch`).
pub(crate) fn http_add_url(w: &Word, f: &mut ExecFacts) {
    http::add_url(w, f, "https");
}

/// Resolve / classify the literal paths of a non-shell tool call.
pub(crate) fn classify_paths(files: &mut FileFacts, words: &[Word]) {
    files::classify_into(files, words, "");
}
pub use floor::{is_dangerous_env, FLOOR_CODES, LEGACY_FLOOR_CODES};

/// `files.*` facets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileFacts {
    /// Paths read.
    pub read: BTreeSet<String>,
    /// Paths written (created / truncated / modified).
    pub write: BTreeSet<String>,
    /// Paths deleted.
    pub delete: BTreeSet<String>,
    /// Script files executed (interpreter / `sh FILE` / `--file`).
    pub exec: BTreeSet<String>,
    /// Path-like arguments of any program (generic model).
    pub touched: BTreeSet<String>,
    /// Every ancestor of every literal / literal-prefix path.
    pub ancestors: BTreeSet<String>,
    /// Basenames of literal paths.
    pub basenames: BTreeSet<String>,
    /// Lower-case extensions of literal paths (`.pem`).
    pub exts: BTreeSet<String>,
    /// Roots of recursive traversals.
    pub recursive_roots: BTreeSet<String>,
    /// Classification codes (`proc_path`, `dev_path`, `sys_path`,
    /// `fd_path`, `environ`, `dotdot`, `net_device`).
    pub sensitive: BTreeSet<String>,
    /// A path argument with a run-time expansion.
    pub dynamic: bool,
    /// A permission change (chmod / chown / …).
    pub perm: bool,
    /// For every path that is only known at run time (after constant
    /// propagation): the literal directory before its first run-time part
    /// — `""` when it starts dynamic (`$f`, a `find` / `xargs` `{}`), `/`
    /// for `/$X`, `/etc` for `/etc/$X`, `/etc/s*`, `/etc/$(…)`; `rel:<dir>`
    /// for a relative one from the default directory.
    pub dynamic_roots: BTreeSet<String>,
    /// Number of distinct write + delete targets (each dynamic target
    /// counts on its own).
    pub write_count: usize,
    /// Ancestors of the write + delete targets only (a dynamic target
    /// contributes the ancestors of its dynamic root).
    pub write_ancestors: BTreeSet<String>,
    /// `"\n" + every literal resolved path (read, write, delete, exec,
    /// touched) joined by "\n" + "\n"` (`""` when there is none), for
    /// `like "*\n/etc/shadow*"` patterns; capped at 4 KiB with a
    /// `…truncated` last line.
    pub joined: String,
    /// The same over the write + delete targets only.
    pub write_joined: String,
}

/// `net.*` facets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetFacts {
    pub hosts: BTreeSet<String>,
    pub schemes: BTreeSet<String>,
    pub methods: BTreeSet<String>,
    pub ports: BTreeSet<String>,
    pub paths: BTreeSet<String>,
    /// Header NAMES only.
    pub headers: BTreeSet<String>,
    pub sends_data: bool,
    pub uploads: bool,
    pub insecure: bool,
    pub redirected: bool,
    pub dynamic_host: bool,
    pub auth: bool,
    /// Options are read from a file (`curl -K FILE`, `wget --config`).
    pub config_file: bool,
    /// Data goes into the query string (`curl -G -d …`), not a body.
    pub query_data: bool,
    /// A request body / form part / query is read from a file (`-d @FILE`,
    /// `-F x=@FILE`, `--data-binary @FILE`; or a data word that starts at
    /// run time, which may be `@…`).
    pub sends_file: bool,
    /// Every request of the execution is a known READ endpoint of an
    /// observability API for its method (Prometheus, Alertmanager,
    /// Elasticsearch / OpenSearch, Grafana; a Grafana datasource-proxy
    /// prefix stripped). See `read_query.rs` for the endpoint table.
    pub read_query: bool,
    /// The API family of those read endpoints (`prometheus`,
    /// `alertmanager`, `elasticsearch`, `grafana`); `""` when not a read
    /// query or when the requests span families.
    pub api: String,
    /// A URL has a run-time part before the end of its path (in the
    /// authority, or an index segment): the value may contain `/`, `?` or
    /// `#` and so move the endpoint.
    pub dynamic_path: bool,
}

/// `kube.*` facets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KubeFacts {
    pub context: String,
    pub namespace: String,
    pub all_namespaces: bool,
    pub resources: BTreeSet<String>,
    pub names: BTreeSet<String>,
    pub subverb: String,
    pub output: String,
    pub flags: BTreeSet<String>,
    pub credential_override: bool,
    pub file_input: bool,
    pub raw: bool,
    pub writes_local: bool,
    /// The kubeconfig in use: the `--kubeconfig` value, else a `KUBECONFIG=`
    /// env prefix (resolved like a path; `""` absent, `*` dynamic).
    pub kubeconfig: String,
}

/// `aws.*` facets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsFacts {
    pub service: String,
    pub operation: String,
    pub profile: String,
    pub region: String,
    pub endpoint_override: bool,
    pub read_only: bool,
    pub input_file: bool,
    /// The operation returns secret material or mints credentials
    /// (`secretsmanager get-secret-value`, `ssm get-parameter
    /// --with-decryption`, `kms decrypt`, `sts assume-role`, …), even when
    /// it is `read_only` by its prefix.
    pub secret_access: bool,
}

/// `code.*` facets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeFacts {
    pub lang: String,
    pub inline: bool,
    pub script: String,
    pub module: String,
    pub features: BTreeSet<String>,
}

/// ssh option facets (`ssh.*`, folded into `opts` + floor).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshFacts {
    pub tunnel: bool,
    pub local_exec: bool,
    pub alt_config: bool,
}

/// Everything the models know about one execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecFacts {
    /// Action verb (`get`, `get-secrets`, `log`, …), `None` for verb-less.
    pub verb: Option<String>,
    /// Extra action segments after the verb (aws operation).
    pub action_tail: Vec<String>,
    /// Second positional of grouped verbs (`rollout status`).
    pub subverb: String,
    /// Option names (`--x`, `-a`).
    pub flags: BTreeSet<String>,
    /// Literal positionals.
    pub args: Vec<String>,
    /// Some argument has a run-time expansion.
    pub dynamic_args: bool,
    pub files: FileFacts,
    pub net: NetFacts,
    pub kube: KubeFacts,
    pub aws: AwsFacts,
    pub db: db::DbFacts,
    pub code: CodeFacts,
    pub ssh: SshFacts,
    /// Request-level remote facts (ssm send-command / ssh / kubectl exec
    /// target), merged with the execution's own remote context.
    pub remote: Remote,
    /// Program-specific options (`git.dir`, `helm.kube_context`, …).
    pub opts: BTreeMap<String, String>,
    /// R23 §5.1: option values, by the option's canonical name
    /// (`--unit` → `["nginx"]`). One value for an option the program reads
    /// once (the one it honours), every value for a cumulative one; `*` is
    /// a value only known at run time; a masked value is `<redacted>`.
    pub flag_values: BTreeMap<String, Vec<String>>,
    /// R23 §5.2: the options (canonical names) whose value was masked.
    pub masked_flags: BTreeSet<String>,
    /// Floor codes (R01 §3.4).
    pub floor: BTreeSet<&'static str>,
    /// Model-level reasons the execution is not analyzable
    /// (`unknown_global_flag`, `reserved_verb`, dynamic verb, …).
    pub unanalyzable: Vec<Unanalyzable>,
}

/// Facts for `exec` (within `analysis`, for script-level facts such as a
/// dangerous variable set by a bare assignment).
pub fn exec_facts(exec: &Execution, analysis: &Analysis) -> ExecFacts {
    let mut f = ExecFacts::default();
    generic::generic(exec, &mut f);
    verbs::verbs(exec, &mut f);
    match exec.bin.as_str() {
        "kubectl" | "oc" => {
            kubectl::facts(exec, &mut f);
            // `KUBECONFIG` set by the script itself (exported or already in
            // the environment): which file is used is unknown.
            if f.kube.kubeconfig.is_empty()
                && analysis.env_assigned.iter().any(|n| n == "KUBECONFIG")
            {
                f.kube.kubeconfig = "*".to_string();
            }
        }
        "aws" => {
            aws::facts(exec, &mut f);
            aws::script_env(exec, &analysis.env_assigned, &mut f);
            // R23: the request that opens an SSM channel names the profile
            // and region it opens it with.
            if f.remote.via == "ssm" {
                f.remote.profile = f.aws.profile.clone();
                f.remote.region = f.aws.region.clone();
            }
        }
        "ssh" | "scp" | "sftp" | "rsync" | "sshpass" => ssh::facts(exec, &mut f),
        "curl" | "wget" | "http" | "https" | "xh" | "xhs" => http::facts(exec, &mut f),
        _ => {}
    }
    systemd::facts(exec, &mut f);
    code::facts(exec, &mut f);
    if db::is_db_client(&exec.bin) {
        db_facts(exec, &mut f);
    }
    files::facts(exec, &mut f);
    // Relative script / kubeconfig paths resolve like every file fact.
    if !f.code.script.is_empty() {
        f.code.script = files::display_path(&files::resolve(&f.code.script, &exec.cwd_state));
    }
    if !f.kube.kubeconfig.is_empty() && f.kube.kubeconfig != "*" && !f.kube.kubeconfig.contains(':')
    {
        f.kube.kubeconfig =
            files::display_path(&files::resolve(&f.kube.kubeconfig, &exec.cwd_state));
    }
    if let Some(r) = &exec.remote {
        // Where this execution runs wins; the model's own "opens an
        // interactive remote" bit is kept.
        let interactive = f.remote.interactive;
        f.remote = r.clone();
        f.remote.interactive |= interactive;
        aws::script_env_remote(&analysis.env_assigned, &mut f.remote);
    }
    floor::compute(exec, analysis, &mut f);
    f
}

fn db_facts(exec: &Execution, f: &mut ExecFacts) {
    let args: Vec<db::ArgLit> = exec.args.iter().map(Word::literal).collect();
    let stdin_code = exec.stdin.literal().map(str::to_string);
    let stdin_opaque =
        stdin_code.is_none() && !matches!(exec.stdin, crate::shell_v2::Stdin::Inherited);
    // The literal start of every word (R21: `"--command=DROP …$Z"` is an
    // option to the client). A tilde path starts with a directory, never
    // with `-`.
    let runtime_prefixes: Vec<String> = exec
        .args
        .iter()
        .map(|w| match w.parts.first() {
            Some(crate::shell_v2::Part::Tilde(_)) => "~".to_string(),
            _ => w.literal_prefix(),
        })
        .collect();
    let input = db::DbInput {
        bin: &exec.bin,
        args: &args,
        stdin_code: stdin_code.as_deref(),
        stdin_opaque,
        runtime_prefixes: &runtime_prefixes,
    };
    let mut d = db::classify(&input);
    // `ArgLit` carries no quoting: an UNQUOTED expansion / glob may split
    // into several words, options included (`psql $ARGS`), which the
    // classifier cannot see; a brace word (`--command={a,b}`) is several
    // words too. Never let such an invocation look read-only.
    let brace_option = |w: &Word| {
        w.literal().is_none()
            && w.alternatives()
                .is_some_and(|alts| alts.iter().any(|a| a.starts_with('-')))
    };
    if exec
        .args
        .iter()
        .any(|w| word_may_split(w) || may_add_words(w) || brace_option(w))
    {
        d.classes.insert("unknown".to_string());
    }
    f.files.read.extend(d.files_read.iter().cloned());
    f.files.write.extend(d.files_write.iter().cloned());
    f.files.exec.extend(d.files_exec.iter().cloned());
    // `*` is the DB models' marker for a host only known at run time.
    f.net
        .hosts
        .extend(d.hosts.iter().filter(|h| h.as_str() != "*").cloned());
    if d.hosts.contains("*") {
        f.net.dynamic_host = true;
    }
    // R21: scope options given twice with different values, and option
    // spellings the model cannot pin.
    let repeated = crate::shell_v2::codes::REPEATED_OPTION;
    f.unanalyzable.extend(
        d.repeated_options
            .iter()
            .map(|o| Unanalyzable::new(repeated, o.clone())),
    );
    let ambiguous = crate::shell_v2::codes::AMBIGUOUS_OPTION;
    f.unanalyzable.extend(
        d.ambiguous_options
            .iter()
            .map(|o| Unanalyzable::new(ambiguous, o.clone())),
    );
    f.db = d;
}

/// Could field splitting / pathname expansion turn this word into several
/// words (an unquoted `$X`, `$(…)`, backtick or glob)?
pub(crate) fn word_may_split(w: &Word) -> bool {
    if w.literal().is_some() {
        return false;
    }
    let b = w.raw.as_bytes();
    let (mut sq, mut dq) = (false, false);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\\' if !sq => {
                i += 2;
                continue;
            }
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'$' | b'`' if !sq && !dq => return true,
            b'*' | b'?' | b'[' if !sq && !dq => return true,
            _ => {}
        }
        i += 1;
    }
    // Parts expanded at run time without a visible unquoted marker
    // (brace / choice alternatives are literal and do not split further).
    w.parts
        .iter()
        .any(|p| matches!(p, crate::shell_v2::Part::Other))
        && !w.quoted
}

/// The Cedar action segments after `tool:<tool>:` for `exec`
/// (`["@ssm", "aws", "ec2", "describe-instances"]`). `None` when the bin or
/// verb is outside the action charset (the caller treats that as
/// unanalyzable).
pub fn action_segments(exec: &Execution, facts: &ExecFacts) -> Option<Vec<String>> {
    let mut segs: Vec<String> = exec
        .remote_chain()
        .iter()
        .map(|v| format!("@{v}"))
        .collect();
    let bin = exec.bin.as_str();
    if !valid_segment(bin) {
        return None;
    }
    segs.push(bin.to_string());
    if let Some(v) = &facts.verb {
        if !valid_segment(v) {
            return None;
        }
        segs.push(v.clone());
        for t in &facts.action_tail {
            if !valid_segment(t) {
                return None;
            }
            segs.push(t.clone());
        }
    }
    Some(segs)
}

/// `[a-z0-9._-]+`.
pub fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Commands nested in `exec` that run remotely (ssm / ssh / kubectl exec /
/// docker exec), for the analyzer's recursion.
pub(crate) fn remote_unwrap(exec: &Execution) -> Vec<Nested> {
    match exec.bin.as_str() {
        "aws" => aws::remote_unwrap(exec),
        "ssh" => ssh::remote_unwrap(exec),
        "kubectl" | "oc" => kubectl::remote_unwrap(exec),
        "docker" | "podman" | "nerdctl" => ssh::container_unwrap(exec),
        _ => Vec::new(),
    }
}

// --------------------------------------------------------------------
// Shared helpers for the models.
// --------------------------------------------------------------------

/// Option grammar for `parse_opts`.
pub(crate) struct OptGrammar<'a> {
    /// Short letters that take a value.
    pub value_short: &'a str,
    /// Long names (with `--`) that take a value.
    pub value_long: &'a [&'a str],
}

/// A parsed argument list: options (name → values) and positionals.
#[derive(Debug, Clone, Default)]
pub(crate) struct Parsed {
    /// `(name, value)` in order; name is `-x` or `--long`.
    pub opts: Vec<(String, Option<Word>)>,
    /// Positionals with their argv index.
    pub positionals: Vec<(usize, Word)>,
}

impl Parsed {
    pub fn has(&self, names: &[&str]) -> bool {
        self.opts.iter().any(|(n, _)| names.contains(&n.as_str()))
    }

    pub fn values(&self, names: &[&str]) -> Vec<&Word> {
        self.opts
            .iter()
            .filter(|(n, _)| names.contains(&n.as_str()))
            .filter_map(|(_, v)| v.as_ref())
            .collect()
    }
}

/// getopt-style scan of `args`: options may appear anywhere (GNU
/// permutation), `--` ends options. A run-time word is a positional.
pub(crate) fn parse_opts(args: &[Word], g: &OptGrammar<'_>) -> Parsed {
    let mut p = Parsed::default();
    let mut i = 0;
    let mut only_pos = false;
    while i < args.len() {
        let w = &args[i];
        let lit = w.literal();
        let a = match (&lit, only_pos) {
            (Some(a), false) => a.clone(),
            _ => {
                p.positionals.push((i, w.clone()));
                i += 1;
                continue;
            }
        };
        if a == "--" {
            only_pos = true;
            i += 1;
            continue;
        }
        if a == "-" || !a.starts_with('-') || a.len() == 1 {
            p.positionals.push((i, w.clone()));
            i += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(Word::lit(v))),
                None => (format!("--{long}"), None),
            };
            if inline.is_none() && g.value_long.contains(&name.as_str()) {
                p.opts.push((name, args.get(i + 1).cloned()));
                i += 2;
            } else {
                p.opts.push((name, inline));
                i += 1;
            }
            continue;
        }
        let chars: Vec<char> = a.chars().skip(1).collect();
        let mut consumed = false;
        for (k, c) in chars.iter().enumerate() {
            if g.value_short.contains(*c) {
                let rest: String = chars[k + 1..].iter().collect();
                if rest.is_empty() {
                    p.opts.push((format!("-{c}"), args.get(i + 1).cloned()));
                    consumed = true;
                } else {
                    let rest = rest.strip_prefix('=').map(str::to_string).unwrap_or(rest);
                    p.opts.push((format!("-{c}"), Some(Word::lit(&rest))));
                }
                break;
            }
            p.opts.push((format!("-{c}"), None));
        }
        i += if consumed { 2 } else { 1 };
    }
    p
}

/// Lower-case `s` and cap it.
pub(crate) fn lc(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// The scope / payload options of one invocation (R21).
///
/// A model that keeps the first value of a repeated option, or merges the
/// values, can be shown a safe scope while the program uses another one
/// (`--profile r0 --profile prod`). Every model notes the options that set
/// scope or payload here; an option given more than once with different
/// values becomes `repeated_option`, an option whose meaning cannot be
/// pinned becomes `ambiguous_option`.
#[derive(Debug, Default)]
pub(crate) struct OptionLedger {
    /// `(option, value)`; `None` is a value only known at run time.
    seen: Vec<(String, Option<String>)>,
    repeated: Vec<String>,
    ambiguous: Vec<String>,
}

impl OptionLedger {
    /// Note one occurrence of `option` (its canonical name: aliases such
    /// as `-n` / `--namespace` share one) with `value`. Two run-time
    /// values are never known to be equal.
    pub(crate) fn note(&mut self, option: &str, value: Option<String>) {
        match self.seen.iter().find(|(o, _)| o == option) {
            Some((_, first)) => {
                let same = value.is_some() && *first == value;
                if !same && !self.repeated.iter().any(|o| o == option) {
                    self.repeated.push(option.to_string());
                }
            }
            None => self.seen.push((option.to_string(), value)),
        }
    }

    /// Was `option` noted at least once?
    pub(crate) fn noted(&self, option: &str) -> bool {
        self.seen.iter().any(|(o, _)| o == option)
    }

    /// Note an option, as written, whose meaning cannot be pinned.
    pub(crate) fn ambiguous(&mut self, as_written: &str) {
        if !self.ambiguous.iter().any(|o| o == as_written) {
            self.ambiguous.push(as_written.to_string());
        }
    }

    /// The findings, as unanalyzable entries (the detail is the option
    /// name only, never a value).
    pub(crate) fn issues(&self) -> Vec<Unanalyzable> {
        let rep = self
            .repeated
            .iter()
            .map(|o| Unanalyzable::new(crate::shell_v2::codes::REPEATED_OPTION, o.clone()));
        let amb = self
            .ambiguous
            .iter()
            .map(|o| Unanalyzable::new(crate::shell_v2::codes::AMBIGUOUS_OPTION, o.clone()));
        rep.chain(amb).collect()
    }
}

/// Is the long option `name` (`--prof`) an abbreviation of one of `known`
/// — a strict prefix of a known name that is not itself a known name?
/// argparse (aws) and getopt_long (psql, mysql, wget, …) accept any
/// unique prefix of a long option, so `--prof prod` sets the profile.
pub(crate) fn abbreviates(name: &str, known: &[&str]) -> bool {
    name.len() > 2
        && name.starts_with("--")
        && !known.contains(&name)
        && known.iter().any(|k| k.starts_with(name))
}

/// May `w` bring words whose start the analyzer cannot see: an unquoted
/// `$X` / `$(…)` / backtick (field splitting: `a=$X` may be `a=1 --opt`),
/// or an array / a brace expansion with a run-time part (`"${a[@]}"`,
/// `{-x,-y}"$Z"`), quoted or not? A glob does not count: it expands to
/// file names that all start with the word's own literal start.
pub(crate) fn may_add_words(w: &Word) -> bool {
    if w.literal().is_some() {
        return false;
    }
    if w.parts
        .iter()
        .any(|p| matches!(p, crate::shell_v2::Part::Other))
    {
        return true;
    }
    let b = w.raw.as_bytes();
    let (mut sq, mut dq) = (false, false);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if !sq => {
                i += 2;
                continue;
            }
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'$' | b'`' if !sq && !dq => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Can `w`, standing where the program reads options, turn out to be an
/// option — or several words, options among them (R21)?
///
/// A literal word is what it says. A brace / `$'…'` word is one of its
/// alternatives. Any other run-time word may be an option when it starts
/// at run time (`"$X"`, `*.txt` may be `--profile=prod`) or when it may
/// bring further words (`s3://b/$K` may be `s3://b/k --profile prod`; see
/// [`may_add_words`]). A quoted word with a literal start that is not `-`
/// cannot (`"s3://b/$K"`, `"i-$N"`), nor can a tilde path or a glob with
/// such a start (`s3://b/k?x`).
pub(crate) fn may_be_option(w: &Word) -> bool {
    if w.literal().is_some() {
        return false;
    }
    if let Some(alts) = w.alternatives() {
        return alts.iter().any(|a| a.starts_with('-'));
    }
    let starts_as_operand = match w.parts.first() {
        Some(crate::shell_v2::Part::Lit(s)) => !s.is_empty() && !s.starts_with('-'),
        Some(crate::shell_v2::Part::Tilde(_)) => true,
        _ => false,
    };
    !starts_as_operand || may_add_words(w)
}

/// `w` without the first `skip` bytes of its literal prefix (`--name=` of
/// `"--name=$X"`): the value part of an option word. `skip` must not be
/// longer than [`Word::literal_prefix`].
pub(crate) fn word_after(w: &Word, skip: usize) -> Word {
    let mut left = skip;
    let mut parts = Vec::with_capacity(w.parts.len());
    let mut literal_start = true;
    for p in &w.parts {
        match p {
            crate::shell_v2::Part::Lit(s) if literal_start && left > 0 => {
                if s.len() <= left {
                    left -= s.len();
                } else {
                    parts.push(crate::shell_v2::Part::Lit(
                        s.get(left..).unwrap_or("").to_string(),
                    ));
                    left = 0;
                }
            }
            other => {
                literal_start &= matches!(other, crate::shell_v2::Part::Lit(_));
                parts.push(other.clone());
            }
        }
    }
    Word {
        parts,
        // The source text is kept whole: it only tells quoted from
        // unquoted expansions (`word_may_split`).
        raw: w.raw.clone(),
        quoted: w.quoted,
    }
}

/// The option-like text of a word that is not a readable option: its
/// literal prefix when that starts with `-`, else the name part of its
/// first `-…` alternative (a brace word). For `ambiguous_option` details:
/// a name, never a value.
pub(crate) fn option_like_text(w: &Word) -> Option<String> {
    let name_of = |s: &str| s.split('=').next().unwrap_or(s).to_string();
    let pre = w.literal_prefix();
    if pre.starts_with('-') {
        return Some(name_of(&pre));
    }
    w.alternatives()?
        .iter()
        .find(|a| a.starts_with('-'))
        .map(|a| name_of(a))
}

/// R23 §5.1: the option arities one program model reads its command line
/// with, for the test that holds them against the program's option table
/// (`agentum_policy_model::program::PROGRAM_SPECS`): the table binds
/// `context.flag_values`, the model fills the program's own facts, and the
/// two must read the same word as the same thing.
#[cfg(test)]
pub(crate) struct ModelOptions {
    /// Which private list this is.
    pub what: &'static str,
    /// The programs it is for.
    pub bins: &'static [&'static str],
    /// The sub-command it is for, when it is for one.
    pub verb: Option<&'static str>,
    /// Spellings the model reads as taking a value.
    pub value: Vec<String>,
    /// Spellings the model reads as taking none.
    pub boolean: Vec<String>,
}

#[cfg(test)]
impl ModelOptions {
    pub(crate) fn new(
        what: &'static str,
        bins: &'static [&'static str],
        value: &[&str],
        boolean: &[&str],
    ) -> Self {
        Self {
            what,
            bins,
            verb: None,
            value: value.iter().map(|s| (*s).to_string()).collect(),
            boolean: boolean.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    /// `-x` for every letter of `letters`.
    pub(crate) fn letters(letters: &str) -> Vec<String> {
        letters.chars().map(|c| format!("-{c}")).collect()
    }
}

/// Every option list of every program model (see [`ModelOptions`]).
#[cfg(test)]
pub(crate) fn model_option_tables() -> Vec<ModelOptions> {
    let mut all = kubectl::option_tables();
    all.extend(aws::option_tables());
    all.extend(ssh::option_tables());
    all.extend(http::option_tables());
    all.extend(verbs::option_tables());
    all.extend(db::option_tables());
    all
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_facts;
#[cfg(test)]
mod tests_gaps;
#[cfg(test)]
mod tests_r21;
