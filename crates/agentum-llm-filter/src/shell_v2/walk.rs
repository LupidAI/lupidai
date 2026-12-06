//! Semantic walk (R01 §1.3): every reachable simple command in every
//! branch, body, condition, substitution and nested shell string becomes an
//! [`Execution`]; everything not modelled fails closed.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::front;
use super::limits::{MAX_SEGMENT_BYTES, MAX_SYNTAX_DEPTH};
use super::word::{build_value_word, build_word, build_word_with, Consts, Part, Word};
use super::wrappers::{self, Inner};
use super::{
    codes, Analysis, AnalyzeOptions, Execution, Nested, Origin, RedirOp, Redirect, Remote, Stdin,
    Stdout, Unanalyzable,
};

/// Per-shell analysis context (one per parsed script).
#[derive(Debug, Clone)]
pub(crate) struct Ctx {
    depth: u8,
    via: Vec<String>,
    remote: Option<Remote>,
    origin: Option<Origin>,
    stdin: Stdin,
    stdout: Stdout,
    /// Rounds of dash `&>` re-readings above this script (bounded).
    amp_rounds: u8,
    /// Working directory the script starts in (the parent shell's for a
    /// local nested script, the default one for a remote script).
    cwd: Cwd,
}

/// Tracked working directory of the shell walking a script.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Cwd {
    /// The tool's default working directory (no `cd` yet).
    Default,
    /// A literal absolute directory.
    Abs(String),
    /// A literal directory relative to the (unknown) default one.
    Rel(String),
    /// Changed to a directory only known at run time.
    Unknown,
    /// Unreachable (after `exit`): joins as the identity.
    Never,
    /// One of 2..=4 known directories (`cd X && a; b`: `b` runs in X or,
    /// when the `cd` failed, where the shell was). Members are `Default` /
    /// `Abs` / `Rel`, sorted; an execution is recorded once per member.
    Any(Vec<Cwd>),
}

/// Maximum distinct directories tracked for one statement.
const MAX_CWDS: usize = 4;

impl Cwd {
    /// The directory after one of two paths ran (`Never` = that path
    /// cannot continue).
    fn join(a: &Cwd, b: &Cwd) -> Cwd {
        let (Some(mut x), Some(y)) = (a.members(), b.members()) else {
            return Cwd::Unknown;
        };
        x.extend(y);
        Cwd::of(x)
    }

    /// The known directories this stands for (`None` = unknown).
    fn members(&self) -> Option<Vec<Cwd>> {
        match self {
            Cwd::Unknown => None,
            Cwd::Never => Some(Vec::new()),
            Cwd::Any(v) => Some(v.clone()),
            c => Some(vec![c.clone()]),
        }
    }

    fn of(mut v: Vec<Cwd>) -> Cwd {
        v.sort();
        v.dedup();
        match v.len() {
            0 => Cwd::Never,
            1 => v.pop().unwrap_or(Cwd::Unknown),
            n if n > MAX_CWDS => Cwd::Unknown,
            _ => Cwd::Any(v),
        }
    }

    /// `context.cwd`: `""` default, the literal path, `rel:<p>`, or `*`.
    pub(crate) fn fact(&self) -> String {
        match self {
            Cwd::Default => String::new(),
            Cwd::Abs(p) => p.clone(),
            Cwd::Rel(p) => format!("rel:{p}"),
            Cwd::Unknown | Cwd::Never | Cwd::Any(_) => "*".to_string(),
        }
    }

    fn abs(&self) -> Option<String> {
        match self {
            Cwd::Abs(p) => Some(p.clone()),
            _ => None,
        }
    }

    /// For a nested script / recorded execution (`Never` is not a place).
    fn live(&self) -> Cwd {
        match self {
            Cwd::Never => Cwd::Unknown,
            c => c.clone(),
        }
    }
}

/// Saved (current, failure-path) working directory.
type CwdSave = (Cwd, Option<Cwd>);

/// Maximum nested dash `&>` re-readings of one script.
const MAX_AMP_ROUNDS: u8 = 4;

impl Ctx {
    fn top() -> Self {
        Self {
            depth: 0,
            via: Vec::new(),
            remote: None,
            origin: None,
            stdin: Stdin::Inherited,
            stdout: Stdout::Inherited,
            amp_rounds: 0,
            cwd: Cwd::Default,
        }
    }
}

/// Analyze the top-level command `cmd` into `out`.
pub(crate) fn analyze_into(cmd: &str, opts: &AnalyzeOptions, out: &mut Analysis) {
    analyze_script(cmd, opts, out, &Ctx::top());
}

/// R23: analyze `cmd` as a script that runs through `remote` — the
/// command of a tool whose descriptor says it runs somewhere else. Every
/// execution gets the remote context an unwrapped `aws ssm send-command`
/// script gets.
pub(crate) fn analyze_remote_into(
    cmd: &str,
    opts: &AnalyzeOptions,
    remote: Remote,
    out: &mut Analysis,
) {
    let mut ctx = Ctx::top();
    ctx.via = vec![remote.via.clone()];
    ctx.remote = Some(remote);
    analyze_script(cmd, opts, out, &ctx);
}

fn analyze_script(text: &str, opts: &AnalyzeOptions, out: &mut Analysis, ctx: &Ctx) {
    if ctx.depth > opts.max_depth {
        out.unanalyzable.push(Unanalyzable::new(
            codes::NESTING_TOO_DEEP,
            format!("shell strings nested deeper than {}", opts.max_depth),
        ));
        return;
    }
    let parsed = match front::parse(text, opts) {
        Ok(p) => p,
        Err(u) => {
            out.unanalyzable.push(u);
            return;
        }
    };
    let root = parsed.tree.root_node();
    if ctx.depth == 0 {
        let mut c = root.walk();
        let any = root.named_children(&mut c).any(|n| n.kind() != "comment");
        if !any {
            out.unanalyzable
                .push(Unanalyzable::new(codes::EMPTY_COMMAND, "no statement"));
            return;
        }
    }
    let mut w = Walker::new(&parsed.src, opts, out, ctx.clone());
    w.prescan(root);
    w.walk_seq(root, true);
    w.check_unvisited(root);
    // Union with dash's reading of `&>` (background + new command).
    match super::validate::dash_amp_reading(&parsed.src, &parsed.tree) {
        Ok(Some(_)) if ctx.amp_rounds >= MAX_AMP_ROUNDS => out.unanalyzable.push(
            Unanalyzable::new(codes::UNSUPPORTED_SYNTAX, "too many `&>` in one statement"),
        ),
        Ok(Some(alt)) if out.executions.len() < opts.max_executions => {
            let mut c = ctx.clone();
            c.amp_rounds += 1;
            analyze_script(&alt, opts, out, &c);
        }
        Ok(_) => {}
        Err(m) => out
            .unanalyzable
            .push(Unanalyzable::new(codes::UNSUPPORTED_SYNTAX, m)),
    }
}

/// I/O context inherited by the statements of a compound / pipeline stage.
#[derive(Debug, Clone)]
struct Io {
    stdin: Stdin,
    stdout: Stdout,
    redirects: Vec<Redirect>,
}

/// How a name is dispatched.
#[derive(Debug, Clone, Copy)]
struct Mode {
    functions: bool,
    builtins: bool,
}

const NORMAL: Mode = Mode {
    functions: true,
    builtins: true,
};
const PROGRAM: Mode = Mode {
    functions: false,
    builtins: false,
};
const NO_FUNCTIONS: Mode = Mode {
    functions: false,
    builtins: true,
};

/// A simple command ready for dispatch.
#[derive(Debug, Clone)]
struct Cmd {
    argv0: Word,
    args: Vec<Word>,
    env: Vec<(String, Word)>,
    redirects: Vec<Redirect>,
    stdin: Stdin,
    stdout: Stdout,
    segment: String,
}

/// Result of parsing one redirect node.
struct RedirInfo<'t> {
    redirect: Option<Redirect>,
    extra_args: Vec<Node<'t>>,
    trailing_pipeline: Option<Node<'t>>,
    trailing_stmts: Vec<Node<'t>>,
}

struct Walker<'s, 'o> {
    src: &'s str,
    opts: &'o AnalyzeOptions,
    out: &'o mut Analysis,
    ctx: Ctx,
    consts: HashMap<String, String>,
    eligible: HashSet<String>,
    /// `for` variables whose only writes are `for` statements: a literal
    /// list is enumerated with the variable bound to each item.
    enumerable: HashSet<String>,
    consts_disabled: bool,
    functions: HashSet<String>,
    shadow_ok: bool,
    /// Working directory on the success path of the current statement.
    cwd: Cwd,
    /// Working directory when the current statement FAILED (`None` = the
    /// same as `cwd`): `cd X` that fails leaves the old directory.
    cwd_fail: Option<Cwd>,
    /// Some function body may change the directory (`cd` / `pushd` /
    /// `popd` / `eval` / `trap` in its text): a call makes it unknown.
    functions_cd: bool,
    /// Every name a function is defined for anywhere (also in a branch or
    /// a list, where the definition may or may not run).
    any_function: HashSet<String>,
    /// `exit` ends the script (no function named `exit` is defined).
    exit_never: bool,
    /// A top-level `set -e` is in effect (and no `set +e` exists).
    errexit: bool,
    errexit_off: bool,
    /// Executions recorded since this index (a literal `for` list being
    /// enumerated) are deduplicated.
    dedupe_from: Option<usize>,
    /// Per enclosing `if` / `case` walked branch by branch: the directories
    /// its branches may exit with (`None` for other compounds).
    branch_exits: Vec<Option<Vec<Cwd>>>,
    origins: Vec<Origin>,
    io: Vec<Io>,
    via: Vec<String>,
    remote: Vec<Remote>,
    visited: HashSet<usize>,
    /// Redirects + trailing words tree-sitter hung on a whole pipeline /
    /// list (`a && b >f x`) that the shell binds to its LAST simple
    /// command, keyed by that command's node id.
    attach: HashMap<usize, (Vec<Redirect>, Vec<Word>)>,
    depth: usize,
    stopped: bool,
}

fn node_text<'s>(n: Node<'_>, src: &'s str) -> &'s str {
    src.get(n.start_byte()..n.end_byte()).unwrap_or("")
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_string()
}

/// Basename charset (R01 §1.3 rule 1).
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// Builtins / keywords that never execute a program and never change
/// command lookup (their argument words are still scanned).
const HARMLESS_BUILTINS: &[&str] = &[
    ":", "true", "false", "pwd", "wait", "exit", "return", "shift", "break", "continue", "times",
    "disown", "fg", "bg", "jobs", "type", "getopts", "caller", "help", "logout", "suspend",
    "shopt", "unset", "let", "ulimit",
];

/// bash builtins that dash does NOT have: under dash the same command
/// runs a PROGRAM of that name (union semantics: recorded as one too).
const BASH_ONLY_BUILTINS: &[&str] = &[
    "declare",
    "typeset",
    "shopt",
    "let",
    "mapfile",
    "readarray",
    "pushd",
    "popd",
    "dirs",
    "disown",
    "caller",
    "help",
    "logout",
    "suspend",
    "source",
    "builtin",
    "enable",
    "bind",
    "compgen",
    "complete",
    "compopt",
    "history",
];

/// POSIX special builtins (looked up before functions by dash).
const SPECIAL_BUILTINS: &[&str] = &[
    "break", ":", ".", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set",
    "shift", "times", "trap", "unset", "source",
];

/// Statement node kinds the safety net requires to be walked.
const STATEMENT_KINDS: &[&str] = &[
    "command",
    "declaration_command",
    "unset_command",
    "test_command",
    "negated_command",
    "redirected_statement",
    "pipeline",
    "list",
    "subshell",
    "compound_statement",
    "if_statement",
    "while_statement",
    "for_statement",
    "c_style_for_statement",
    "case_statement",
    "function_definition",
];

/// Maximum items of an enumerated literal `for` list.
const MAX_FOR_ITEMS: usize = 16;

/// May `text` change the working directory of the shell running it?
fn cwd_risky(text: &str) -> bool {
    ["cd", "pushd", "popd", "eval", "trap"]
        .iter()
        .any(|k| text.contains(k))
}

/// A simple command statement (its failure ends the script under `set -e`).
fn is_simple_stmt(n: Node<'_>) -> bool {
    match n.kind() {
        "command" => true,
        "redirected_statement" => n
            .child_by_field_name("body")
            .is_some_and(|b| b.kind() == "command"),
        _ => false,
    }
}

/// `cd T` (relative) from `prev`.
fn cd_relative(prev: &Cwd, t: &str) -> Cwd {
    match prev {
        Cwd::Default => rel_cwd(t),
        Cwd::Abs(c) => Cwd::Abs(normalize(&format!("{c}/{t}"))),
        Cwd::Rel(p) => rel_cwd(&format!("{p}/{t}")),
        Cwd::Any(v) => Cwd::of(v.iter().map(|c| cd_relative(c, t)).collect()),
        Cwd::Unknown | Cwd::Never => Cwd::Unknown,
    }
}

/// A directory relative to the default one, normalized lexically (`..`
/// above it kept).
fn rel_cwd(p: &str) -> Cwd {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.last().is_some_and(|l| *l != "..") {
                    stack.pop();
                } else {
                    stack.push("..");
                }
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        Cwd::Default
    } else {
        Cwd::Rel(stack.join("/"))
    }
}

/// Builtins that assign variables named by their arguments.
const WRITE_BUILTINS: &[&str] = &[
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "printf",
    "let",
    "export",
    "declare",
    "typeset",
    "local",
    "readonly",
    "unset",
    "wait",
];

/// Variables the shell itself sets or gives special behaviour (an
/// assignment does not make them constant): never propagated.
fn shell_managed(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "PWD",
        "OLDPWD",
        "RANDOM",
        "SRANDOM",
        "SECONDS",
        "LINENO",
        "PPID",
        "UID",
        "EUID",
        "GROUPS",
        "HOSTNAME",
        "HOSTTYPE",
        "MACHTYPE",
        "OSTYPE",
        "OPTIND",
        "OPTARG",
        "OPTERR",
        "REPLY",
        "PIPESTATUS",
        "HISTCMD",
        "EPOCHSECONDS",
        "EPOCHREALTIME",
        "FUNCNAME",
        "DIRSTACK",
        "COLUMNS",
        "LINES",
        "SHLVL",
        "MAPFILE",
        "COPROC",
        "SHELLOPTS",
        "IFS",
        "CDPATH",
        "HISTFILE",
        "TMOUT",
        "_",
    ];
    NAMES.contains(&name)
        || name.starts_with("BASH")
        || name.starts_with("COMP_")
        || name.starts_with("READLINE_")
}

/// Builtins that are refused (`unsupported_builtin`).
const UNSUPPORTED_BUILTINS: &[&str] = &["enable", "bind", "fc", "compgen", "complete", "compopt"];

impl<'s, 'o> Walker<'s, 'o> {
    fn new(src: &'s str, opts: &'o AnalyzeOptions, out: &'o mut Analysis, ctx: Ctx) -> Self {
        let io = Io {
            stdin: ctx.stdin.clone(),
            stdout: ctx.stdout,
            redirects: Vec::new(),
        };
        let start_cwd = ctx.cwd.clone();
        Self {
            src,
            opts,
            out,
            ctx,
            consts: HashMap::new(),
            eligible: HashSet::new(),
            enumerable: HashSet::new(),
            consts_disabled: false,
            functions: HashSet::new(),
            shadow_ok: true,
            cwd: start_cwd,
            cwd_fail: None,
            functions_cd: false,
            any_function: HashSet::new(),
            exit_never: true,
            errexit: false,
            errexit_off: false,
            dedupe_from: None,
            branch_exits: Vec::new(),
            origins: Vec::new(),
            io: vec![io],
            via: Vec::new(),
            remote: Vec::new(),
            visited: HashSet::new(),
            attach: HashMap::new(),
            depth: 0,
            stopped: false,
        }
    }

    fn fail(&mut self, code: &'static str, detail: impl Into<String>) {
        self.out.unanalyzable.push(Unanalyzable::new(code, detail));
    }

    fn text(&self, n: Node<'_>) -> &'s str {
        node_text(n, self.src)
    }

    fn cur_io(&self) -> Io {
        self.io.last().cloned().unwrap_or(Io {
            stdin: Stdin::Inherited,
            stdout: Stdout::Inherited,
            redirects: Vec::new(),
        })
    }

    /// Constant-propagation context for building words (`None` when
    /// propagation is disabled for this script).
    fn cx(&self, no_split: bool) -> Option<Consts<'_>> {
        if self.consts_disabled {
            return None;
        }
        Some(Consts {
            map: &self.consts,
            no_split,
        })
    }

    fn word(&self, nodes: &[Node<'_>]) -> Word {
        build_word_with(nodes, self.src, self.cx(false))
    }

    fn words(&self, nodes: &[Node<'_>]) -> Vec<Word> {
        group_words(nodes, self.src, self.cx(false))
    }

    fn save_cwd(&self) -> CwdSave {
        (self.cwd.clone(), self.cwd_fail.clone())
    }

    fn restore_cwd(&mut self, s: CwdSave) {
        self.cwd = s.0;
        self.cwd_fail = s.1;
    }

    /// The directory after the statement just walked, whatever its status.
    fn cwd_after(&self) -> Cwd {
        match &self.cwd_fail {
            Some(f) => Cwd::join(&self.cwd, f),
            None => self.cwd.clone(),
        }
    }

    fn origin(&self) -> Origin {
        self.origins
            .last()
            .cloned()
            .or_else(|| self.ctx.origin.clone())
            .unwrap_or(Origin::Top)
    }

    // ----------------------------------------------------------------
    // Prescan: constant eligibility, shadowing, arithmetic injection.
    // ----------------------------------------------------------------

    fn prescan(&mut self, root: Node<'_>) {
        let mut counts: HashMap<String, usize> = HashMap::new();
        // Names written anywhere other than a candidate top-level literal
        // assignment or a `for` variable.
        let mut unstable: HashSet<String> = HashSet::new();
        let mut top_literal: HashSet<String> = HashSet::new();
        let mut for_vars: HashSet<String> = HashSet::new();
        // Commands with an `IFS=…` env prefix (`while IFS= read -r l`): the
        // prefix only reaches that command unless it is a special builtin
        // or a function.
        let mut ifs_prefixed: Vec<String> = Vec::new();
        let mut has_arith = false;
        let mut suspicious = false;
        let mut cursor = root.walk();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "variable_assignment" => {
                    let name_node = n.child_by_field_name("name");
                    let name = name_node
                        .map(|x| {
                            if x.kind() == "subscript" {
                                x.child_by_field_name("name")
                                    .map(|y| self.text(y))
                                    .unwrap_or("")
                            } else {
                                self.text(x)
                            }
                        })
                        .unwrap_or("")
                        .to_string();
                    if name == "IFS" {
                        let cmd = n
                            .parent()
                            .filter(|p| p.kind() == "command")
                            .and_then(|p| p.child_by_field_name("name"))
                            .map(|x| self.text(x).to_string());
                        if let Some(c) = cmd.filter(|c| !SPECIAL_BUILTINS.contains(&c.as_str())) {
                            ifs_prefixed.push(c);
                            stack.extend(n.children(&mut cursor));
                            continue;
                        }
                    }
                    *counts.entry(name.clone()).or_insert(0) += 1;
                    let is_plus = self
                        .text(n)
                        .get(name.len()..)
                        .is_some_and(|r| r.starts_with("+="));
                    let top = n.parent().is_some_and(|p| {
                        p.kind() == "program"
                            || (p.kind() == "variable_assignments"
                                && p.parent().is_some_and(|g| g.kind() == "program"))
                    });
                    // Literal, or literal text plus `$NAME` expansions that
                    // the walk may resolve (it re-checks at that point).
                    let literal = match n.child_by_field_name("value") {
                        Some(v) => {
                            let w = build_word(&[v], self.src);
                            if let Some(l) = w.literal() {
                                if literal_suspicious(&l) {
                                    suspicious = true;
                                }
                            }
                            // bash / dash expand `~` after `:` in an
                            // assignment value.
                            !w.raw.contains(":~")
                                && w.parts
                                    .iter()
                                    .all(|p| matches!(p, Part::Lit(_) | Part::Var(_)))
                        }
                        None => true,
                    };
                    if top
                        && literal
                        && !is_plus
                        && name_node.is_some_and(|x| x.kind() == "variable_name")
                    {
                        top_literal.insert(name.clone());
                    } else {
                        unstable.insert(name);
                    }
                }
                "variable_name" => {
                    let parent = n.parent();
                    let parent_kind = parent.map(|p| p.kind()).unwrap_or("");
                    let is_for_var = parent.is_some_and(|p| {
                        p.kind() == "for_statement"
                            && p.child_by_field_name("variable").map(|v| v.id()) == Some(n.id())
                            && p.child(0).is_some_and(|k| k.kind() == "for")
                    });
                    if is_for_var {
                        for_vars.insert(self.text(n).to_string());
                    } else if !matches!(
                        parent_kind,
                        "simple_expansion" | "expansion" | "variable_assignment" | "subscript"
                    ) {
                        unstable.insert(self.text(n).to_string());
                    }
                }
                "expansion" => {
                    let t = self.text(n);
                    if t.contains(":=") || t.contains("=") {
                        let mut c2 = n.walk();
                        for k in n.named_children(&mut c2) {
                            if k.kind() == "variable_name" {
                                unstable.insert(self.text(k).to_string());
                            }
                        }
                    }
                }
                "raw_string" | "string_content" | "heredoc_content" | "heredoc_body" => {
                    if literal_suspicious(self.text(n)) {
                        suspicious = true;
                    }
                }
                "word" => {
                    let w = build_word(&[n], self.src);
                    if w.literal().is_some_and(|l| literal_suspicious(&l)) {
                        suspicious = true;
                    }
                }
                "arithmetic_expansion" | "c_style_for_statement" | "subscript" | "test_command" => {
                    has_arith = true;
                }
                "compound_statement" => {
                    if n.child(0).is_some_and(|c| c.kind() == "((") {
                        has_arith = true;
                    }
                }
                "function_definition" => {
                    let name = n
                        .child_by_field_name("name")
                        .map(|x| self.text(x))
                        .unwrap_or("");
                    if name == "exit" {
                        self.exit_never = false;
                    }
                    self.any_function.insert(name.to_string());
                    let t = self.text(n);
                    if ["cd", "pushd", "popd", "eval", "trap"]
                        .iter()
                        .any(|k| t.contains(k))
                    {
                        self.functions_cd = true;
                    }
                }
                "declaration_command" | "unset_command" => {
                    // A name written through a run-time word (`export
                    // "$n=x"`, `unset "$n"`) may be ANY variable.
                    let mut c2 = n.walk();
                    for (i, k) in n.children(&mut c2).enumerate() {
                        if i == 0 || !k.is_named() {
                            continue;
                        }
                        let ok = match k.kind() {
                            "variable_assignment" | "variable_name" | "comment" => true,
                            "word" => build_word(&[k], self.src).literal().is_some(),
                            _ => false,
                        };
                        if !ok {
                            self.consts_disabled = true;
                        }
                    }
                    if n.kind() == "unset_command" {
                        self.shadow_ok = false;
                    }
                }
                "command" => {
                    if let Some(name) = n.child_by_field_name("name") {
                        let nm = self.text(name);
                        match nm {
                            "eval" | "trap" | "source" | "." => self.consts_disabled = true,
                            "unset" => self.shadow_ok = false,
                            "let" | "declare" | "typeset" | "local" | "read" | "printf"
                            | "test" | "[" | "mapfile" | "readarray" => has_arith = true,
                            _ => {}
                        }
                        let mut c2 = n.walk();
                        let argn: Vec<Node<'_>> =
                            n.children_by_field_name("argument", &mut c2).collect();
                        let words = group_words(&argn, self.src, None);
                        // The builtin may also be reached through
                        // `command` / `builtin`.
                        let lits: Vec<Option<String>> = std::iter::once(nm.to_string())
                            .map(Some)
                            .chain(words.iter().map(Word::literal))
                            .collect();
                        let writer = lits.iter().position(|l| {
                            l.as_deref().is_some_and(|x| WRITE_BUILTINS.contains(&x))
                        });
                        let via_ok = writer.is_some_and(|k| {
                            lits[..k].iter().all(|l| {
                                l.as_deref().is_some_and(|x| {
                                    matches!(x, "command" | "builtin" | "--" | "-p")
                                })
                            })
                        });
                        if let (Some(k), true) = (writer, via_ok) {
                            let which = lits[k].clone().unwrap_or_default();
                            let rest = words.get(k..).unwrap_or(&[]);
                            for t in rest {
                                let t = t.literal().unwrap_or_default();
                                let name = t.split(['=', '[', '+']).next().unwrap_or("");
                                unstable.insert(name.to_string());
                            }
                            let dynamic_name = if which == "printf" || which == "wait" {
                                // Only the `-v NAME` / `-p NAME` operand names
                                // a variable.
                                let opt = if which == "printf" { "-v" } else { "-p" };
                                rest.iter().enumerate().any(|(i, w)| match w.literal() {
                                    Some(l) => {
                                        l == opt && rest.get(i + 1).is_some_and(|v| v.is_dynamic())
                                    }
                                    None => w.literal_prefix().starts_with(opt),
                                })
                            } else {
                                rest.iter().any(Word::is_dynamic)
                            };
                            if dynamic_name {
                                self.consts_disabled = true;
                            }
                        }
                    }
                }
                _ => {}
            }
            stack.extend(n.children(&mut cursor));
        }
        if counts.contains_key("IFS")
            || unstable.contains("IFS")
            || for_vars.contains("IFS")
            || ifs_prefixed.iter().any(|c| self.any_function.contains(c))
        {
            self.consts_disabled = true;
        }
        for name in top_literal {
            if !unstable.contains(&name) && !for_vars.contains(&name) && !shell_managed(&name) {
                self.eligible.insert(name);
            }
        }
        for name in for_vars {
            if !unstable.contains(&name) && !shell_managed(&name) {
                self.enumerable.insert(name);
            }
        }
        if has_arith && suspicious {
            self.fail(
                codes::ARITH_INJECTION,
                "a literal holding `[` + a command substitution may be evaluated as an \
                 arithmetic subscript",
            );
        }
    }

    // ----------------------------------------------------------------
    // Statements.
    // ----------------------------------------------------------------

    fn enter(&mut self) -> bool {
        if self.stopped {
            return false;
        }
        self.depth += 1;
        if self.depth > MAX_SYNTAX_DEPTH {
            self.depth -= 1;
            self.fail(codes::NESTING_TOO_DEEP, "syntax nested too deeply");
            self.stopped = true;
            return false;
        }
        true
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Walk the statements that are children of `n`.
    fn walk_seq(&mut self, n: Node<'_>, top: bool) {
        if !self.enter() {
            return;
        }
        self.visited.insert(n.id());
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        let mut prev_simple: Option<bool> = None;
        for (i, k) in kids.iter().enumerate() {
            if !k.is_named() || k.kind() == "comment" {
                continue;
            }
            if let Some(simple) = prev_simple {
                // The next statement runs whatever the previous one's
                // status, except that `set -e` ends the script when a
                // top-level simple command fails.
                self.cwd = if top && simple && self.errexit && !self.errexit_off {
                    self.cwd.clone()
                } else {
                    self.cwd_after()
                };
                self.cwd_fail = None;
            }
            let bg = kids.get(i + 1).is_some_and(|x| x.kind() == "&");
            self.walk_stmt(*k, top, bg);
            prev_simple = Some(is_simple_stmt(*k) && !bg);
        }
        self.leave();
    }

    fn walk_stmt(&mut self, n: Node<'_>, top: bool, bg: bool) {
        if !self.enter() {
            return;
        }
        self.visited.insert(n.id());
        let start = self.save_cwd();
        self.cwd_fail = None;
        if bg {
            self.origins.push(Origin::Background);
            let mut io = self.cur_io();
            io.stdin = Stdin::Null;
            self.io.push(io);
        }
        let top = top && !bg;
        match n.kind() {
            "command" => self.walk_command(n, Vec::new(), Vec::new()),
            "redirected_statement" => self.walk_redirected(n),
            "pipeline" => {
                if self.walk_pipeline(n) {
                    // The last stage may run in this shell (`lastpipe`).
                    self.cwd = Cwd::Unknown;
                }
                self.cwd_fail = None;
            }
            "list" => self.walk_list(n, top),
            "subshell" => {
                self.with_origin(Origin::Subshell, |w| w.walk_seq(n, false));
                self.restore_cwd(start.clone());
                self.cwd_fail = None;
            }
            "compound_statement" => {
                if n.child(0).is_some_and(|c| c.kind() == "((") {
                    self.scan_subst(n);
                    // dash parses `(( EXPR ))` as two nested subshells
                    // running EXPR as a command.
                    let t = self.text(n);
                    let inner = t
                        .strip_prefix("((")
                        .and_then(|x| x.strip_suffix("))"))
                        .unwrap_or("")
                        .to_string();
                    let io = self.cur_io();
                    let parent = Cmd {
                        argv0: Word::lit(""),
                        args: Vec::new(),
                        env: Vec::new(),
                        redirects: io.redirects.clone(),
                        stdin: io.stdin.clone(),
                        stdout: io.stdout,
                        segment: String::new(),
                    };
                    self.origins.push(Origin::Subshell);
                    self.run_nested(
                        Nested::Script {
                            text: inner,
                            via: "dash ((".to_string(),
                            remote: None,
                        },
                        &parent,
                    );
                    self.origins.pop();
                    self.cwd_fail = None;
                } else {
                    // `{ …; }`: the status (and directory) of its last
                    // statement.
                    self.with_origin(Origin::Group, |w| w.walk_seq(n, false));
                }
            }
            "negated_command" => {
                self.walk_seq(n, false);
                let ok = self.cwd.clone();
                let fail = self.cwd_fail.take().unwrap_or_else(|| ok.clone());
                self.cwd = fail;
                self.cwd_fail = Some(ok);
            }
            "if_statement" => self.walk_branchy(n, Origin::Cond),
            "while_statement" | "for_statement" | "c_style_for_statement" => {
                self.walk_branchy(n, Origin::Loop)
            }
            "case_statement" => self.walk_branchy(n, Origin::Cond),
            "function_definition" => self.walk_function(n, top),
            "variable_assignment" => self.walk_assignment(n, top),
            "variable_assignments" => {
                let mut c = n.walk();
                let kids: Vec<Node<'_>> = n.named_children(&mut c).collect();
                for k in kids {
                    self.walk_assignment(k, top);
                }
            }
            "declaration_command" => self.walk_declaration(n),
            "unset_command" => self.scan_subst(n),
            "test_command" => self.walk_test(n),
            "comment" => {}
            other => {
                let k = other.to_string();
                self.fail(codes::UNSUPPORTED_SYNTAX, format!("construct `{k}`"));
            }
        }
        if !matches!(
            n.kind(),
            "command" | "redirected_statement" | "list" | "negated_command" | "compound_statement"
        ) {
            self.cwd_fail = None;
        }
        if bg {
            // A background job is a subshell.
            self.restore_cwd(start);
            self.cwd_fail = None;
            self.origins.pop();
            self.io.pop();
        }
        self.leave();
    }

    /// `L && R` / `L || R`: R runs on L's success / failure path; the
    /// list's own success / failure directories follow.
    fn walk_list(&mut self, n: Node<'_>, top: bool) {
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        let stmts: Vec<Node<'_>> = kids
            .iter()
            .filter(|k| k.is_named() && k.kind() != "comment")
            .copied()
            .collect();
        let ops: Vec<&str> = kids
            .iter()
            .filter(|k| !k.is_named())
            .map(|k| k.kind())
            .filter(|k| matches!(*k, "&&" | "||"))
            .collect();
        if let ([l, r], [op]) = (stmts.as_slice(), ops.as_slice()) {
            self.walk_stmt(*l, top, false);
            let lo = self.cwd.clone();
            let lf = self.cwd_fail.take().unwrap_or_else(|| lo.clone());
            self.cwd = if *op == "&&" { lo.clone() } else { lf.clone() };
            self.walk_stmt(*r, false, false);
            let ro = self.cwd.clone();
            let rf = self.cwd_fail.take().unwrap_or_else(|| ro.clone());
            if *op == "&&" {
                self.cwd = ro;
                self.cwd_fail = Some(Cwd::join(&lf, &rf));
            } else {
                self.cwd = Cwd::join(&lo, &ro);
                self.cwd_fail = Some(rf);
            }
            return;
        }
        // Defensive (not produced by the grammar): sequential, unknown
        // directory if any statement changed it.
        let start = self.cwd.clone();
        for (i, k) in stmts.iter().enumerate() {
            self.walk_stmt(*k, top && i == 0, false);
            self.cwd = self.cwd_after();
            self.cwd_fail = None;
        }
        if self.cwd != start {
            self.cwd = Cwd::Unknown;
        }
    }

    fn with_origin<F: FnOnce(&mut Self)>(&mut self, o: Origin, f: F) {
        self.origins.push(o);
        f(self);
        self.origins.pop();
    }

    /// if / while / until / for / select / c-for / case: scan every
    /// non-statement child for substitutions, walk every statement.
    fn walk_branchy(&mut self, n: Node<'_>, origin: Origin) {
        // Branches / iterations all start from `base`: the entry directory
        // when nothing inside can change it, unknown otherwise.
        let start = self.cwd.clone();
        let risky = self.functions_cd || cwd_risky(self.text(n));
        // `if` / `case` whose conditions cannot move the shell: every branch
        // starts where the statement does and the exits are joined.
        let structured = risky
            && !self.functions_cd
            && matches!(n.kind(), "if_statement" | "case_statement")
            && !self.cond_risky(n);
        let base = if risky && !structured {
            Cwd::Unknown
        } else {
            start.clone()
        };
        self.branch_exits
            .push(structured.then(|| vec![start.clone()]));
        self.cwd = base.clone();
        self.cwd_fail = None;
        self.origins.push(origin);
        let is_for = n.kind() == "for_statement";
        let var = if is_for {
            n.child_by_field_name("variable")
                .map(|v| self.text(v).to_string())
        } else {
            None
        };
        let is_select = is_for && n.child(0).is_some_and(|k| k.kind() == "select");
        match var {
            Some(v) => {
                self.note_assigned(&v);
                let items = if is_select {
                    None
                } else {
                    self.for_items(n, &v)
                };
                if crate::shell_model::floor::is_dangerous_env(&v) {
                    let shown = match items.as_ref().and_then(|i| i.first()) {
                        Some(first) => Word::lit(first),
                        None => Word::runtime("?"),
                    };
                    self.dangerous(&v, &shown);
                }
                match items {
                    Some(items) => self.enumerate_for(n, &v, &items, &base),
                    None => {
                        self.consts.remove(&v);
                        self.walk_branchy_inner(n, &base);
                    }
                }
                // After the loop the variable holds the last item (or is
                // unchanged): unknown.
                self.consts.remove(&v);
            }
            None => self.walk_branchy_inner(n, &base),
        }
        self.origins.pop();
        let after = self.cwd_after();
        self.cwd = match self.branch_exits.pop().flatten() {
            Some(mut exits) => {
                exits.push(after);
                exits.iter().fold(Cwd::Never, |acc, c| Cwd::join(&acc, c))
            }
            None => match after {
                // Every way out of the loop / branch that continues left
                // the directory as it was.
                Cwd::Never => base.clone(),
                c if c == base => c,
                _ => Cwd::Unknown,
            },
        };
        self.cwd_fail = None;
    }

    /// Could a condition of this `if` (or a `case` fall-through) move the
    /// shell? Then a later branch cannot assume the entry directory.
    fn cond_risky(&self, n: Node<'_>) -> bool {
        if n.kind() == "case_statement" {
            return self.text(n).contains(";&");
        }
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            let mut c = x.walk();
            let mut in_cond = false;
            for k in x.children(&mut c) {
                match k.kind() {
                    "if" | "elif" => in_cond = true,
                    "then" => in_cond = false,
                    "elif_clause" => stack.push(k),
                    _ if in_cond && k.is_named() && cwd_risky(self.text(k)) => return true,
                    _ => {}
                }
            }
        }
        false
    }

    /// The literal items of `for v in w1 w2 …` (≤ 16, every word fully
    /// literal after propagation, or a lone unquoted constant split on
    /// blanks), when `v` may be bound to each of them.
    fn for_items(&self, n: Node<'_>, var: &str) -> Option<Vec<String>> {
        if !self.enumerable.contains(var) || self.consts_disabled {
            return None;
        }
        let mut c = n.walk();
        let mut nodes: Vec<Node<'_>> = Vec::new();
        let mut has_in = false;
        for (i, k) in n.children(&mut c).enumerate() {
            if k.kind() == "in" {
                has_in = true;
            }
            if n.field_name_for_child(i as u32) == Some("value") {
                nodes.push(k);
            }
        }
        if !has_in {
            return None; // `for v; do` iterates the positional parameters.
        }
        let mut items: Vec<String> = Vec::new();
        for w in self.words(&nodes) {
            if let Some(l) = w.literal() {
                items.push(l);
            } else if let ([Part::Var(name)], false) = (w.parts.as_slice(), w.quoted) {
                // Field splitting of a known constant (no glob characters).
                let v = self.const_value(name)?;
                if v.contains(['*', '?', '[', '\\', '(']) {
                    return None;
                }
                items.extend(
                    v.split([' ', '\t', '\n'])
                        .filter(|p| !p.is_empty())
                        .map(str::to_string),
                );
            } else {
                return None;
            }
            if items.len() > MAX_FOR_ITEMS {
                return None;
            }
        }
        if items.is_empty() {
            return None;
        }
        Some(items)
    }

    /// Walk the body of a literal `for` list once per item with the loop
    /// variable bound to it; identical executions are recorded once.
    fn enumerate_for(&mut self, n: Node<'_>, var: &str, items: &[String], base: &Cwd) {
        let outer = self.dedupe_from;
        if outer.is_none() {
            self.dedupe_from = Some(self.out.executions.len());
        }
        let unan_from = self.out.unanalyzable.len();
        let mut seen: Vec<&String> = Vec::new();
        for item in items {
            if seen.contains(&item) {
                continue;
            }
            seen.push(item);
            if self.stopped {
                break;
            }
            self.cwd = base.clone();
            self.cwd_fail = None;
            self.consts.insert(var.to_string(), item.clone());
            self.walk_branchy_inner(n, base);
            let after = self.cwd_after();
            self.cwd = after;
            self.cwd_fail = None;
        }
        self.dedupe_from = outer;
        // The same reason found in several iterations is reported once.
        let mut kept: Vec<Unanalyzable> = Vec::new();
        for u in self.out.unanalyzable.drain(unan_from..) {
            if !kept.contains(&u) {
                kept.push(u);
            }
        }
        self.out.unanalyzable.extend(kept);
        // Merge the iterations' exits: any iteration may be the last.
        if self.cwd != *base && self.cwd != Cwd::Never {
            self.cwd = Cwd::Unknown;
        }
    }

    fn walk_branchy_inner(&mut self, n: Node<'_>, base: &Cwd) {
        if !self.enter() {
            return;
        }
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        let mut prev_stmt = false;
        for (i, k) in kids.iter().enumerate() {
            if !k.is_named() {
                // `then` / `do` / `else`: the next statement runs on the
                // previous one's success path.
                if matches!(k.kind(), "then" | "do" | "else" | "elif" | "in" | ";;") {
                    prev_stmt = false;
                }
                continue;
            }
            if k.kind() == "comment" {
                continue;
            }
            let field = n.field_name_for_child(i as u32);
            match (k.kind(), field) {
                (_, Some("variable")) => {}
                (_, Some("value")) | (_, Some("initializer")) | (_, Some("update")) => {
                    self.scan_subst(*k)
                }
                (_, Some("condition")) if n.kind() == "c_style_for_statement" => {
                    self.scan_subst(*k)
                }
                ("elif_clause" | "else_clause" | "case_item", _) => {
                    let end = self.cwd_after();
                    if let Some(Some(exits)) = self.branch_exits.last_mut() {
                        exits.push(end);
                    }
                    self.cwd = base.clone();
                    self.cwd_fail = None;
                    self.walk_branchy_inner(*k, base);
                    prev_stmt = false;
                }
                ("do_group", _) => {
                    self.walk_branchy_inner(*k, base);
                    prev_stmt = false;
                }
                (
                    "word"
                    | "string"
                    | "raw_string"
                    | "concatenation"
                    | "simple_expansion"
                    | "expansion"
                    | "number"
                    | "extglob_pattern"
                    | "command_substitution"
                    | "arithmetic_expansion",
                    _,
                ) => self.scan_subst(*k),
                _ => {
                    if prev_stmt {
                        self.cwd = self.cwd_after();
                        self.cwd_fail = None;
                    }
                    let bg = kids.get(i + 1).is_some_and(|x| x.kind() == "&");
                    self.walk_stmt(*k, false, bg);
                    prev_stmt = true;
                }
            }
        }
        self.leave();
    }

    fn walk_function(&mut self, n: Node<'_>, top: bool) {
        let name = n
            .child_by_field_name("name")
            .map(|x| self.text(x).to_string())
            .unwrap_or_default();
        // The body runs at call time: in this script's directory when the
        // script never changes it, else in an unknown one.
        let saved_cwd = self.save_cwd();
        self.cwd = if cwd_risky(self.src) {
            Cwd::Unknown
        } else {
            self.ctx.cwd.clone()
        };
        self.cwd_fail = None;
        let saved_consts = std::mem::take(&mut self.consts);
        if let Some(body) = n.child_by_field_name("body") {
            self.origins.push(Origin::Function(name.clone()));
            if body.kind() == "compound_statement" {
                self.walk_seq(body, false);
            } else {
                self.walk_stmt(body, false, false);
            }
            self.origins.pop();
        }
        // Redirects on the definition (`f() { …; } > file`) apply at call.
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        for k in kids {
            if k.kind().ends_with("_redirect") {
                self.scan_subst(k);
            }
        }
        self.consts = saved_consts;
        self.restore_cwd(saved_cwd);
        if top && valid_name(&name) {
            self.functions.insert(name);
        }
    }

    fn walk_assignment(&mut self, n: Node<'_>, top: bool) {
        if n.kind() != "variable_assignment" {
            self.scan_subst(n);
            return;
        }
        self.scan_subst(n);
        let name = n
            .child_by_field_name("name")
            .map(|x| self.text(x).to_string())
            .unwrap_or_default();
        let value = n
            .child_by_field_name("value")
            .map(|v| build_value_word(&[v], self.src, self.cx(true)))
            .unwrap_or_else(|| Word::lit(""));
        self.assign(&name, &value, top);
    }

    /// A shell-variable assignment (not a prefix env).
    fn assign(&mut self, name: &str, value: &Word, top: bool) {
        let base = name.split(['[', '+']).next().unwrap_or(name);
        self.note_assigned(base);
        if crate::shell_model::floor::is_dangerous_env(base) {
            self.dangerous(base, value);
        }
        match value.literal() {
            Some(l) if top && self.eligible.contains(base) && !self.consts_disabled => {
                self.consts.insert(base.to_string(), l);
            }
            _ => {
                self.consts.remove(base);
            }
        }
    }

    /// Remember a variable the script assigns (`Analysis::env_assigned`).
    fn note_assigned(&mut self, name: &str) {
        if !name.is_empty() && self.out.env_assigned.len() < 256 {
            self.out.env_assigned.push(name.to_string());
        }
    }

    /// A dangerous variable (`PATH`, `LD_PRELOAD`, …) is set: remember it
    /// and record a synthetic `export` execution carrying the assignment,
    /// so the `dangerous_env` floor applies even when no program follows
    /// (a persistent shell keeps the variable for later tool calls).
    fn dangerous(&mut self, name: &str, value: &Word) {
        if self.out.dangerous_env_names.iter().any(|n| n == name) {
            return;
        }
        self.out.dangerous_env_names.push(name.to_string());
        let io = self.cur_io();
        let cmd = Cmd {
            argv0: Word::lit("export"),
            args: Vec::new(),
            env: vec![(name.to_string(), value.clone())],
            redirects: Vec::new(),
            stdin: io.stdin.clone(),
            stdout: io.stdout,
            segment: format!("{name}=…"),
        };
        self.record("export", "export", &cmd);
    }

    fn walk_declaration(&mut self, n: Node<'_>) {
        self.scan_subst(n);
        let keyword = n.child(0).map(|c| self.text(c)).unwrap_or("");
        if keyword == "declare" || keyword == "typeset" {
            // dash has no declare / typeset: it runs a program.
            let mut c0 = n.walk();
            let kids: Vec<Node<'_>> = n.named_children(&mut c0).collect();
            let args = self.words(&kids);
            let io = self.cur_io();
            let cmd = Cmd {
                argv0: Word::lit(keyword),
                args,
                env: Vec::new(),
                redirects: io.redirects.clone(),
                stdin: io.stdin.clone(),
                stdout: io.stdout,
                segment: truncate(self.text(n), MAX_SEGMENT_BYTES),
            };
            let kw = keyword.to_string();
            self.record(&kw, &kw, &cmd);
        }
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        for k in kids {
            match k.kind() {
                "word" => {
                    let t = self.text(k);
                    if t.starts_with('-') && t.contains('n') {
                        self.fail(codes::UNSUPPORTED_BUILTIN, "declare -n (nameref)");
                    }
                }
                "variable_assignment" => {
                    let name = k
                        .child_by_field_name("name")
                        .map(|x| self.text(x).to_string())
                        .unwrap_or_default();
                    let value = k
                        .child_by_field_name("value")
                        .map(|v| build_value_word(&[v], self.src, self.cx(true)))
                        .unwrap_or_else(|| Word::lit(""));
                    self.assign(&name, &value, false);
                }
                "variable_name" => {
                    let name = self.text(k).to_string();
                    if crate::shell_model::floor::is_dangerous_env(&name) {
                        self.dangerous(&name, &Word::runtime("?"));
                    }
                    self.note_assigned(&name);
                    self.consts.remove(&name);
                }
                _ => {}
            }
        }
    }

    fn walk_test(&mut self, n: Node<'_>) {
        self.scan_subst(n);
        let first = n.child(0).map(|c| c.kind()).unwrap_or("");
        if first != "[" {
            return; // `[[ ]]` is a keyword: nothing runs but substitutions.
        }
        let args = self.leaf_words(n);
        let io = self.cur_io();
        let cmd = Cmd {
            argv0: Word::lit("["),
            args,
            env: Vec::new(),
            redirects: io.redirects.clone(),
            stdin: io.stdin.clone(),
            stdout: io.stdout,
            segment: truncate(self.text(n), MAX_SEGMENT_BYTES),
        };
        self.record("test", "[", &cmd);
    }

    /// Word-like descendants of a test expression, as words.
    fn leaf_words(&self, n: Node<'_>) -> Vec<Word> {
        let mut out = Vec::new();
        let mut stack = vec![n];
        let mut c = n.walk();
        while let Some(x) = stack.pop() {
            match x.kind() {
                "word"
                | "string"
                | "raw_string"
                | "concatenation"
                | "simple_expansion"
                | "expansion"
                | "number"
                | "command_substitution"
                | "test_operator" => {
                    out.push(self.word(&[x]));
                }
                _ => {
                    let kids: Vec<Node<'_>> = x.named_children(&mut c).collect();
                    stack.extend(kids.into_iter().rev());
                }
            }
        }
        out
    }

    /// `true` when the last stage changed the directory.
    fn walk_pipeline(&mut self, n: Node<'_>) -> bool {
        let mut c = n.walk();
        let stages: Vec<Node<'_>> = n
            .named_children(&mut c)
            .filter(|k| k.kind() != "comment")
            .collect();
        self.walk_stages(&stages, None)
    }

    /// Walk pipeline stages; `first_stdin` overrides stage 0's stdin.
    /// Every stage is a subshell (bash `lastpipe` may run the last one in
    /// this shell: `true` when it changed the directory).
    fn walk_stages(&mut self, stages: &[Node<'_>], first_stdin: Option<Stdin>) -> bool {
        let base = self.cur_io();
        let last = stages.len().saturating_sub(1);
        let mut prev_literal: Option<String> = None;
        let mut last_changed = false;
        for (i, s) in stages.iter().enumerate() {
            let stdin = if i == 0 {
                first_stdin.clone().unwrap_or_else(|| base.stdin.clone())
            } else {
                Stdin::Pipe {
                    literal: prev_literal.take(),
                }
            };
            let stdout = if i == last { base.stdout } else { Stdout::Pipe };
            self.io.push(Io {
                stdin,
                stdout,
                redirects: base.redirects.clone(),
            });
            let saved = self.save_cwd();
            self.walk_stmt(*s, false, false);
            if i == last
                && (self.cwd != saved.0 || self.cwd_fail.as_ref().is_some_and(|f| *f != saved.0))
            {
                last_changed = true;
            }
            self.restore_cwd(saved);
            self.io.pop();
            prev_literal = self.producer_literal(*s);
        }
        last_changed
    }

    /// The output of `echo LIT…` / `printf LIT` as a pipeline producer.
    fn producer_literal(&self, n: Node<'_>) -> Option<String> {
        if n.kind() != "command" {
            return None;
        }
        let (_, argv, _) = self.collect_words(n);
        let mut words: Vec<String> = Vec::new();
        for w in &argv {
            words.push(w.literal()?);
        }
        let (name, rest) = words.split_first()?;
        match name.as_str() {
            "echo" => {
                let mut newline = true;
                let mut i = 0;
                while let Some(f) = rest.get(i) {
                    match f.as_str() {
                        "-n" => newline = false,
                        "-e" | "-E" | "-ne" | "-en" => {}
                        _ => break,
                    }
                    i += 1;
                }
                let mut s = rest.get(i..).unwrap_or(&[]).join(" ");
                if newline {
                    s.push('\n');
                }
                Some(s)
            }
            "printf" if rest.len() == 1 && !rest[0].contains('%') => Some(
                rest[0]
                    .replace("\\n", "\n")
                    .replace("\\t", "\t")
                    .replace("\\\\", "\\"),
            ),
            _ => None,
        }
    }

    // ----------------------------------------------------------------
    // Redirects.
    // ----------------------------------------------------------------

    fn parse_redirect<'t>(&mut self, r: Node<'t>) -> RedirInfo<'t> {
        let mut info = RedirInfo {
            redirect: None,
            extra_args: Vec::new(),
            trailing_pipeline: None,
            trailing_stmts: Vec::new(),
        };
        if r.kind() == "heredoc_redirect" {
            // Only the body expands; trailing pipeline / list / nested
            // redirects are walked (and scanned) by the caller.
            let mut c0 = r.walk();
            let bodies: Vec<Node<'t>> = r
                .children(&mut c0)
                .filter(|k| k.kind() == "heredoc_body")
                .collect();
            for b in bodies {
                self.scan_subst(b);
            }
        } else {
            self.scan_subst(r);
        }
        let fd = r
            .child_by_field_name("descriptor")
            .map(|d| self.text(d).parse::<u32>().ok());
        let fd = match fd {
            Some(Some(v)) => Some(v),
            Some(None) => {
                self.fail(codes::NAMED_FD_REDIRECT, "non-numeric descriptor");
                None
            }
            None => None,
        };
        let mut c = r.walk();
        let kids: Vec<Node<'t>> = r.children(&mut c).collect();
        match r.kind() {
            "file_redirect" => {
                let op_text = kids
                    .iter()
                    .find(|k| !k.is_named())
                    .map(|k| self.text(*k))
                    .unwrap_or("");
                let mut c2 = r.walk();
                let dests: Vec<Node<'t>> =
                    r.children_by_field_name("destination", &mut c2).collect();
                let closes = matches!(op_text, ">&-" | "<&-");
                let (target, extra) = if closes {
                    (Some(Word::lit("-")), dests)
                } else {
                    // Destination nodes with no blank between them are ONE
                    // word (tree-sitter splits `$O/m_$i.json` after a bare
                    // `$`); later ones are arguments.
                    let mut it = dests.into_iter().peekable();
                    let t = it.next().map(|d| {
                        let mut group = vec![d];
                        while let Some(nx) = it.next_if(|nx| {
                            group
                                .last()
                                .is_some_and(|l| l.end_byte() == nx.start_byte())
                        }) {
                            group.push(nx);
                        }
                        self.word(&group)
                    });
                    (t, it.collect())
                };
                info.extra_args = extra;
                let lit = target.as_ref().and_then(Word::literal).unwrap_or_default();
                let fd_like =
                    !lit.is_empty() && (lit == "-" || lit.chars().all(|ch| ch.is_ascii_digit()));
                let op = match op_text {
                    "<" => RedirOp::In,
                    ">" | ">|" => RedirOp::Out,
                    ">>" => RedirOp::Append,
                    "&>" | "&>>" => RedirOp::OutErr,
                    ">&" if fd_like => RedirOp::DupOut,
                    ">&" => RedirOp::OutErr,
                    ">&-" => RedirOp::DupOut,
                    "<&" | "<&-" => RedirOp::DupIn,
                    "<>" => RedirOp::InOut,
                    other => {
                        let o = other.to_string();
                        self.fail(codes::UNSUPPORTED_SYNTAX, format!("redirect `{o}`"));
                        RedirOp::Out
                    }
                };
                info.redirect = Some(Redirect {
                    fd,
                    op,
                    target,
                    body: None,
                    inherited: false,
                });
            }
            "heredoc_redirect" => {
                let strip_tabs = kids.iter().any(|k| k.kind() == "<<-");
                let start = kids
                    .iter()
                    .find(|k| k.kind() == "heredoc_start")
                    .map(|k| self.text(*k))
                    .unwrap_or("");
                let quoted = start.contains(['\'', '"', '\\']);
                let body_node = kids.iter().find(|k| k.kind() == "heredoc_body").copied();
                let end_node = kids.iter().find(|k| k.kind() == "heredoc_end").copied();
                // tree-sitter-bash: a body whose first line starts with `\`
                // (`psql <<EOF⏎\dt⏎EOF`) comes out as a `word` holding
                // "⏎\dt" plus a short / empty body. The real body runs from
                // after that newline to the terminator.
                let bogus = heredoc_bogus_start(r, self.src);
                let (from, to) = match (bogus, end_node) {
                    (Some(b), Some(e)) => (b + 1, e.start_byte()),
                    _ => body_node.map_or((0, 0), |b| (b.start_byte(), b.end_byte())),
                };
                if let Some(b) = bogus {
                    // The mis-parsed region is body text: its substitutions
                    // are found lexically below (`$(…)` there fails closed).
                    let mut c3 = r.walk();
                    let mut stack: Vec<Node<'t>> = r
                        .children(&mut c3)
                        .filter(|k| k.start_byte() >= b)
                        .collect();
                    while let Some(x) = stack.pop() {
                        self.visited.insert(x.id());
                        let mut c4 = x.walk();
                        stack.extend(x.children(&mut c4));
                    }
                }
                let raw_body = self.src.get(from..to).unwrap_or("");
                let raw_body = raw_body.to_string();
                let mut body = raw_body.clone();
                if strip_tabs {
                    body = body
                        .split('\n')
                        .map(|l| l.trim_start_matches('\t'))
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                if !quoted && to > from {
                    self.check_heredoc_substitutions(body_node, from, to);
                }
                let body = if quoted {
                    Some(body)
                } else {
                    unquoted_heredoc_literal(&body)
                };
                info.redirect = Some(Redirect {
                    fd,
                    op: RedirOp::HereDoc,
                    target: None,
                    body,
                    inherited: false,
                });
                let mut c2 = r.walk();
                for (i, k) in r.children(&mut c2).enumerate() {
                    let field = r.field_name_for_child(i as u32);
                    match (k.kind(), field) {
                        ("pipeline", _) => info.trailing_pipeline = Some(k),
                        (_, Some("right")) => info.trailing_stmts.push(k),
                        // `cmd <<E arg "x" ${y:-…}`: words after the delimiter
                        // on the same line are arguments of the command.
                        (
                            "word"
                            | "string"
                            | "raw_string"
                            | "concatenation"
                            | "simple_expansion"
                            | "expansion"
                            | "command_substitution"
                            | "number"
                            | "ansi_c_string"
                            | "translated_string"
                            | "arithmetic_expansion"
                            | "process_substitution"
                            | "brace_expression",
                            _,
                        ) if bogus.is_none_or(|b| k.start_byte() < b) => {
                            self.scan_subst(k);
                            info.extra_args.push(k);
                        }
                        ("file_redirect" | "herestring_redirect" | "heredoc_redirect", _) => {
                            // Nested additional redirect: handled by the caller
                            // through `nested_redirects`.
                        }
                        _ => {}
                    }
                }
            }
            "herestring_redirect" => {
                let words: Vec<Node<'t>> = kids
                    .iter()
                    .filter(|k| k.is_named() && k.kind() != "file_descriptor")
                    .copied()
                    .collect();
                let w = self.word(&words);
                let body = w.literal().map(|l| format!("{l}\n"));
                info.redirect = Some(Redirect {
                    fd,
                    op: RedirOp::HereStr,
                    target: Some(w),
                    body,
                    inherited: false,
                });
            }
            other => {
                let o = other.to_string();
                self.fail(codes::UNSUPPORTED_SYNTAX, format!("redirect node `{o}`"));
            }
        }
        info
    }

    /// tree-sitter does not parse backticks (and may miss a `$(`) in an
    /// unquoted heredoc body, but the shell runs them: every unescaped
    /// backtick pair is analyzed as a command substitution (one holding a
    /// backslash fails closed), every unescaped `$(` must be a parsed
    /// command substitution.
    fn check_heredoc_substitutions(&mut self, body: Option<Node<'_>>, from: usize, to: usize) {
        let mut starts: Vec<usize> = Vec::new();
        if let Some(body) = body {
            let mut c = body.walk();
            let mut stack = vec![body];
            while let Some(n) = stack.pop() {
                if n.kind() == "command_substitution" {
                    let off = self.text(n).find('$').unwrap_or(0);
                    starts.push(n.start_byte() + off);
                }
                stack.extend(n.children(&mut c));
            }
        }
        let text = self.src.get(from..to).unwrap_or("");
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'`' => match backtick_body(text, i) {
                    Ok((inner, next)) => {
                        let inner = inner.to_string();
                        self.lexical_subst(&inner);
                        i = next;
                    }
                    Err(why) => {
                        self.fail(codes::BACKTICK_ESCAPE, why);
                        return;
                    }
                },
                b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) != Some(&b'(') => {
                    if !starts.contains(&(from + i)) {
                        self.fail(
                            codes::UNSUPPORTED_SYNTAX,
                            "unparsed substitution in a heredoc",
                        );
                        return;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
    }

    /// Redirect nodes nested inside a heredoc redirect (`cat <<X >f`).
    fn nested_redirects<'t>(&self, r: Node<'t>) -> Vec<Node<'t>> {
        if r.kind() != "heredoc_redirect" {
            return Vec::new();
        }
        let mut c = r.walk();
        r.children(&mut c)
            .filter(|k| {
                matches!(
                    k.kind(),
                    "file_redirect" | "herestring_redirect" | "heredoc_redirect"
                )
            })
            .collect()
    }

    fn walk_redirected(&mut self, n: Node<'_>) {
        let body = n.child_by_field_name("body");
        let (attached_r, attached_w) = self.attach.remove(&n.id()).unwrap_or_default();
        let mut c = n.walk();
        let mut rnodes: Vec<Node<'_>> = n.children_by_field_name("redirect", &mut c).collect();
        let mut i = 0;
        while i < rnodes.len() {
            let extra = self.nested_redirects(rnodes[i]);
            rnodes.extend(extra);
            i += 1;
            if rnodes.len() > 256 {
                break;
            }
        }
        let mut redirects: Vec<Redirect> = Vec::new();
        let mut extra_args = Vec::new();
        let mut pipeline = None;
        let mut trailing = Vec::new();
        for r in rnodes {
            let info = self.parse_redirect(r);
            if let Some(rd) = info.redirect {
                redirects.push(rd);
            }
            extra_args.extend(info.extra_args);
            if info.trailing_pipeline.is_some() {
                pipeline = info.trailing_pipeline;
            }
            trailing.extend(info.trailing_stmts);
        }
        redirects.extend(attached_r);
        let stdout_override = pipeline.map(|_| Stdout::Pipe);
        if let Some(so) = stdout_override {
            let mut io = self.cur_io();
            io.stdout = so;
            self.io.push(io);
        }
        // `a | b >f x` / `a && b >f x`: tree-sitter hangs the redirect (and
        // any words after it) on the whole pipeline / list; the shell binds
        // them to the last simple command.
        let rightmost = body.and_then(|b| {
            if matches!(b.kind(), "pipeline" | "list") {
                rightmost_simple(b)
            } else {
                None
            }
        });
        match body {
            Some(b) if b.kind() == "command" => {
                if !attached_w.is_empty() {
                    self.attach.insert(b.id(), (Vec::new(), attached_w));
                }
                self.walk_command(b, redirects, extra_args)
            }
            Some(b) if rightmost.is_some() => {
                let mut words = self.words(&extra_args);
                words.extend(attached_w);
                if let Some(t) = rightmost {
                    let entry = self.attach.entry(t.id()).or_default();
                    entry.0.extend(redirects);
                    entry.1.extend(words);
                }
                self.walk_stmt(b, false, false);
            }
            Some(b) => {
                if !attached_w.is_empty() {
                    self.fail(codes::UNSUPPORTED_SYNTAX, "words after a compound redirect");
                }
                if !extra_args.is_empty() {
                    self.fail(codes::UNSUPPORTED_SYNTAX, "words after a compound redirect");
                }
                let mut io = self.cur_io();
                apply_redirects(&mut io.stdin, &mut io.stdout, &redirects);
                for mut r in redirects {
                    r.inherited = true;
                    io.redirects.push(r);
                }
                self.io.push(io);
                self.walk_stmt(b, false, false);
                self.io.pop();
            }
            None => self.redirect_only(redirects, String::new()),
        }
        if stdout_override.is_some() {
            self.io.pop();
        }
        self.walk_trailing(pipeline, trailing);
    }

    /// The pipeline / statements tree-sitter hangs on a heredoc redirect
    /// (`cat <<E | grep x`, `cat <<E && next`). The directory is unknown
    /// afterwards when any of it changed it.
    fn walk_trailing(&mut self, pipeline: Option<Node<'_>>, trailing: Vec<Node<'_>>) {
        if pipeline.is_none() && trailing.is_empty() {
            return;
        }
        let before = self.save_cwd();
        if let Some(p) = pipeline {
            self.visited.insert(p.id());
            let mut c2 = p.walk();
            let stages: Vec<Node<'_>> = p
                .named_children(&mut c2)
                .filter(|k| k.kind() != "comment")
                .collect();
            if self.walk_stages(&stages, Some(Stdin::Pipe { literal: None })) {
                self.cwd = Cwd::Unknown;
            }
        }
        for t in trailing {
            self.walk_stmt(t, false, false);
        }
        if self.cwd != before.0 || before.1.is_some() || self.cwd_fail.is_some() {
            self.cwd = Cwd::Unknown;
        }
        self.cwd_fail = None;
    }

    /// A command with only redirects / assignments: record a synthetic
    /// `true` execution when it touches a file (`> /etc/x` truncates it).
    fn redirect_only(&mut self, redirects: Vec<Redirect>, segment: String) {
        if !redirects.iter().any(touches_file) {
            return;
        }
        let io = self.cur_io();
        let mut stdin = io.stdin.clone();
        let mut stdout = io.stdout;
        apply_redirects(&mut stdin, &mut stdout, &redirects);
        let mut all = io.redirects.clone();
        all.extend(redirects);
        let cmd = Cmd {
            argv0: Word::lit(""),
            args: Vec::new(),
            env: Vec::new(),
            redirects: all,
            stdin,
            stdout,
            segment,
        };
        self.record("true", "", &cmd);
    }

    // ----------------------------------------------------------------
    // Simple commands.
    // ----------------------------------------------------------------

    /// (env assignments, argv words incl. argv0, redirect nodes).
    fn collect_words<'t>(&self, n: Node<'t>) -> (Vec<(String, Word)>, Vec<Word>, Vec<Node<'t>>) {
        let mut env = Vec::new();
        let mut argish: Vec<Node<'t>> = Vec::new();
        let mut redirects = Vec::new();
        let mut c = n.walk();
        let kids: Vec<Node<'t>> = n.children(&mut c).collect();
        for (i, k) in kids.iter().enumerate() {
            let field = n.field_name_for_child(i as u32);
            match (k.kind(), field) {
                ("variable_assignment", _) => {
                    let name = k
                        .child_by_field_name("name")
                        .map(|x| node_text(x, self.src).to_string())
                        .unwrap_or_default();
                    let value = k
                        .child_by_field_name("value")
                        .map(|v| build_value_word(&[v], self.src, self.cx(true)))
                        .unwrap_or_else(|| Word::lit(""));
                    env.push((name, value));
                }
                ("file_redirect" | "heredoc_redirect" | "herestring_redirect", _) => {
                    redirects.push(*k)
                }
                (_, Some("name")) | (_, Some("argument")) => argish.push(*k),
                _ => {}
            }
        }
        (env, self.words(&argish), redirects)
    }

    fn walk_command(
        &mut self,
        n: Node<'_>,
        outer_redirects: Vec<Redirect>,
        outer_extra: Vec<Node<'_>>,
    ) {
        if self.stopped {
            return;
        }
        self.visited.insert(n.id());
        let mut c = n.walk();
        let kids: Vec<Node<'_>> = n.children(&mut c).collect();
        // Substitutions in every word / assignment / redirect.
        for k in &kids {
            if k.is_named() && !k.kind().ends_with("_redirect") {
                self.scan_subst(*k);
            }
        }
        let (env, _, rnodes) = self.collect_words(n);
        // argv: name + arguments + extra redirect destinations, by position.
        let mut argish: Vec<Node<'_>> = Vec::new();
        for (i, k) in kids.iter().enumerate() {
            if matches!(
                n.field_name_for_child(i as u32),
                Some("name") | Some("argument")
            ) {
                argish.push(*k);
            }
        }
        let mut redirects = Vec::new();
        let mut all_r = rnodes;
        let mut i = 0;
        while i < all_r.len() && all_r.len() < 256 {
            let extra = self.nested_redirects(all_r[i]);
            all_r.extend(extra);
            i += 1;
        }
        let mut pipeline = None;
        let mut trailing = Vec::new();
        for r in all_r {
            let info = self.parse_redirect(r);
            if let Some(rd) = info.redirect {
                redirects.push(rd);
            }
            argish.extend(info.extra_args);
            if info.trailing_pipeline.is_some() {
                pipeline = info.trailing_pipeline;
            }
            trailing.extend(info.trailing_stmts);
        }
        argish.extend(outer_extra);
        argish.sort_by_key(|k| k.start_byte());
        // Named-fd redirect: `{name}` immediately followed by `<` / `>`.
        for k in &argish {
            let t = self.text(*k);
            let after = self.src.get(k.end_byte()..k.end_byte() + 1).unwrap_or("");
            if is_brace_name(t) && (after == "<" || after == ">") {
                self.fail(codes::NAMED_FD_REDIRECT, format!("{t} redirect"));
                return;
            }
        }
        let mut words = self.words(&argish);
        redirects.extend(outer_redirects);
        if let Some((r, w)) = self.attach.remove(&n.id()) {
            redirects.extend(r);
            words.extend(w);
        }
        let io = self.cur_io();
        let mut stdin = io.stdin.clone();
        let mut stdout = if pipeline.is_some() {
            Stdout::Pipe
        } else {
            io.stdout
        };
        apply_redirects(&mut stdin, &mut stdout, &redirects);
        let mut all_redirects = io.redirects.clone();
        all_redirects.extend(redirects);
        let segment = truncate(self.text(n), MAX_SEGMENT_BYTES);
        let mut it = words.into_iter();
        match it.next() {
            None => {
                for (name, value) in &env {
                    self.assign(name, value, false);
                }
                let own: Vec<Redirect> =
                    all_redirects.into_iter().filter(|r| !r.inherited).collect();
                self.redirect_only(own, segment);
            }
            Some(argv0) => {
                let cmd = Cmd {
                    argv0,
                    args: it.collect(),
                    env,
                    redirects: all_redirects,
                    stdin,
                    stdout,
                    segment,
                };
                self.dispatch(cmd, NORMAL);
            }
        }
        self.walk_trailing(pipeline, trailing);
    }

    /// Resolve argv0 to candidate names (constant propagation, dash/bash
    /// alternatives). Each candidate carries extra leading args (field
    /// splitting of an unquoted constant).
    fn resolve_argv0(&self, w: &Word) -> Result<Vec<(String, Vec<Word>)>, String> {
        if let Some(l) = w.literal() {
            return Ok(vec![(l, Vec::new())]);
        }
        if let [Part::Var(name)] = w.parts.as_slice() {
            if let Some(v) = self.const_value(name) {
                if w.quoted {
                    return Ok(vec![(v, Vec::new())]);
                }
                let pieces: Vec<&str> = v
                    .split([' ', '\t', '\n'])
                    .filter(|p| !p.is_empty())
                    .collect();
                if pieces.is_empty() || pieces.iter().any(|p| p.contains(['*', '?', '['])) {
                    return Err(w.raw.clone());
                }
                let rest = pieces[1..].iter().map(|p| Word::lit(p)).collect();
                return Ok(vec![(pieces[0].to_string(), rest)]);
            }
        }
        if w.parts
            .iter()
            .all(|p| matches!(p, Part::Lit(_) | Part::Choice(_)))
        {
            if let Some(alts) = w.alternatives() {
                return Ok(alts.into_iter().map(|a| (a, Vec::new())).collect());
            }
        }
        Err(w.raw.clone())
    }

    fn const_value(&self, name: &str) -> Option<String> {
        if self.consts_disabled {
            return None;
        }
        self.consts.get(name).cloned()
    }

    /// Literal value of a word, with constant propagation for a lone
    /// variable (`sh -c "$CMD"`).
    fn resolve_str(&self, w: &Word) -> Option<String> {
        if let Some(l) = w.literal() {
            return Some(l);
        }
        if let [Part::Var(name)] = w.parts.as_slice() {
            let v = self.const_value(name)?;
            if w.quoted || !v.contains([' ', '\t', '\n', '*', '?', '[']) {
                return Some(v);
            }
        }
        None
    }

    fn dispatch(&mut self, cmd: Cmd, mode: Mode) {
        if self.stopped {
            return;
        }
        let names = match self.resolve_argv0(&cmd.argv0) {
            Ok(n) => n,
            Err(raw) => {
                self.fail(
                    codes::DYNAMIC_COMMAND_NAME,
                    format!("command name `{}`", truncate(&raw, 80)),
                );
                return;
            }
        };
        for (name, lead) in names {
            let mut c = cmd.clone();
            if !lead.is_empty() {
                let mut args = lead;
                args.extend(c.args);
                c.args = args;
            }
            self.dispatch_name(&name, c, mode);
        }
    }

    fn dispatch_name(&mut self, argv0: &str, cmd: Cmd, mode: Mode) {
        let has_path = argv0.contains('/');
        let base = argv0.rsplit('/').next().unwrap_or("");
        if !has_path && (base == "[[" || base == "]]") {
            return;
        }
        if !has_path && base == "[" {
            self.record("test", argv0, &cmd);
            return;
        }
        // POSIX special builtins are found before functions in dash / POSIX
        // mode (bash prefers the function): never let a function shadow them.
        let special = SPECIAL_BUILTINS.contains(&base);
        if mode.functions && !has_path && self.functions_cd && self.any_function.contains(base) {
            // A function of this name may run (and `cd`).
            self.cwd = Cwd::Unknown;
            self.cwd_fail = None;
        }
        if mode.functions
            && !has_path
            && !special
            && self.shadow_ok
            && self.functions.contains(base)
        {
            if self.functions_cd {
                self.cwd = Cwd::Unknown;
                self.cwd_fail = None;
            }
            return;
        }
        if mode.builtins && !has_path && BASH_ONLY_BUILTINS.contains(&base) {
            // dash: a program of this name.
            self.record(base, argv0, &cmd);
            if base == "builtin" {
                // ... which may well run its first argument as a program.
                let mut it = cmd.args.iter().cloned();
                if let Some(first) = it.next() {
                    if first.literal().is_some() {
                        let c = Cmd {
                            argv0: first,
                            args: it.collect(),
                            ..cmd.clone()
                        };
                        self.dispatch(c, PROGRAM);
                    }
                }
            }
        }
        if mode.builtins && !has_path && self.builtin(base, &cmd) {
            return;
        }
        if !valid_name(base) {
            self.fail(
                codes::INVALID_COMMAND_NAME,
                format!("command name `{}`", truncate(argv0, 80)),
            );
            return;
        }
        let bin = base.to_ascii_lowercase();
        let Some(exec) = self.record(&bin, argv0, &cmd) else {
            return;
        };
        // (nested command, the wrapper runs it in another directory)
        let mut nested: Vec<(Nested, bool)> = Vec::new();
        if wrappers::is_wrapper(&bin) {
            let inners = {
                let resolve = |w: &Word| self.resolve_str(w);
                wrappers::unwrap(&bin, &cmd.args, &cmd.stdin, &resolve)
            };
            for inner in inners {
                nested.push(match inner {
                    Inner::Argv { argv, env, via } => {
                        let own = cmd.args.len().saturating_sub(argv.len());
                        let chdir = wrappers::changes_cwd(
                            &bin,
                            cmd.args.get(..own).unwrap_or(&[]),
                            &cmd.args,
                        );
                        (
                            Nested::Argv {
                                argv,
                                env,
                                via,
                                remote: None,
                            },
                            chdir,
                        )
                    }
                    Inner::Script { text, via } => (
                        Nested::Script {
                            text,
                            via,
                            remote: None,
                        },
                        wrappers::changes_cwd(&bin, &cmd.args, &cmd.args),
                    ),
                    Inner::Code { code, detail } => (Nested::Code { code, detail }, false),
                });
            }
        }
        nested.extend(
            crate::shell_model::remote_unwrap(&exec)
                .into_iter()
                .map(|n| (n, false)),
        );
        for (n, chdir) in nested {
            if chdir {
                let saved = self.save_cwd();
                self.cwd = Cwd::Unknown;
                self.run_nested(n, &cmd);
                self.restore_cwd(saved);
            } else {
                self.run_nested(n, &cmd);
            }
        }
    }

    fn run_nested(&mut self, n: Nested, parent: &Cmd) {
        if self.stopped {
            return;
        }
        match n {
            Nested::Code { code, detail } => self.fail(code, detail),
            Nested::Argv {
                argv,
                env,
                via,
                remote,
            } => {
                let mut it = argv.into_iter();
                let Some(argv0) = it.next() else { return };
                let mut all_env = parent.env.clone();
                all_env.extend(env);
                let (stdin, stdout, redirects) = if remote.is_some() {
                    (Stdin::Pipe { literal: None }, Stdout::Pipe, Vec::new())
                } else {
                    let rs = parent
                        .redirects
                        .iter()
                        .cloned()
                        .map(|mut r| {
                            r.inherited = true;
                            r
                        })
                        .collect();
                    (parent.stdin.clone(), parent.stdout, rs)
                };
                let cmd = Cmd {
                    argv0,
                    args: it.collect(),
                    env: if remote.is_some() {
                        Vec::new()
                    } else {
                        all_env
                    },
                    redirects,
                    stdin,
                    stdout,
                    segment: parent.segment.clone(),
                };
                if remote.is_some()
                    && usize::from(self.ctx.depth) + self.remote.len()
                        >= usize::from(self.opts.max_depth)
                {
                    self.fail(codes::NESTING_TOO_DEEP, "remote commands nested too deeply");
                    return;
                }
                // bash's `time` is a keyword: `time cd X` runs the builtin
                // in this shell.
                let keyword_cd = remote.is_none()
                    && via == "time"
                    && cmd
                        .argv0
                        .literal()
                        .is_some_and(|a| matches!(a.as_str(), "cd" | "pushd" | "popd"));
                self.via.push(via);
                let pushed = remote.is_some();
                if let Some(r) = remote {
                    let merged = self.merge_remote(r);
                    self.remote.push(merged);
                }
                if self.via.len() > 32 {
                    self.fail(codes::NESTING_TOO_DEEP, "wrappers nested too deeply");
                } else {
                    self.dispatch(cmd, PROGRAM);
                }
                if pushed {
                    self.remote.pop();
                }
                self.via.pop();
                if keyword_cd {
                    self.cwd = Cwd::Unknown;
                    self.cwd_fail = None;
                }
            }
            Nested::Script { text, via, remote } => {
                let mut v = self.ctx.via.clone();
                v.extend(self.via.iter().cloned());
                v.push(via);
                let remote = match remote {
                    Some(r) => Some(self.merge_remote(r)),
                    None => self.current_remote(),
                };
                let local = remote.is_none() || remote == self.current_remote();
                let ctx = Ctx {
                    depth: self.ctx.depth.saturating_add(1),
                    via: v,
                    remote,
                    origin: Some(self.origin()),
                    stdin: if local {
                        parent.stdin.clone()
                    } else {
                        Stdin::Pipe { literal: None }
                    },
                    stdout: if local { parent.stdout } else { Stdout::Pipe },
                    amp_rounds: 0,
                    // A local child shell / eval / trap starts here; a
                    // remote one in its default directory.
                    cwd: if !local || !self.remote.is_empty() {
                        Cwd::Default
                    } else {
                        self.cwd.live()
                    },
                };
                analyze_script(&text, self.opts, self.out, &ctx);
                if self.out.executions.len() >= self.opts.max_executions {
                    self.stopped = true;
                }
            }
        }
    }

    fn current_remote(&self) -> Option<Remote> {
        self.remote
            .last()
            .cloned()
            .or_else(|| self.ctx.remote.clone())
    }

    fn merge_remote(&self, r: Remote) -> Remote {
        match self.current_remote() {
            Some(outer) if !outer.via.is_empty() => {
                // R23: `profile` / `region` are those of the OUTERMOST aws
                // command that opened an SSM channel (the one that used the
                // agent's own credentials). A channel nested inside an SSM
                // channel keeps them; an SSM channel opened from inside a
                // channel that is not SSM (ssh, kubectl exec) brings its own.
                let outer_is_ssm = outer.via.split(':').any(|v| v == "ssm");
                let (profile, region) = if outer_is_ssm {
                    (outer.profile, outer.region)
                } else {
                    (r.profile.clone(), r.region.clone())
                };
                Remote {
                    via: format!("{}:{}", outer.via, r.via),
                    profile,
                    region,
                    ..r
                }
            }
            _ => r,
        }
    }

    /// Record one execution. `None` when a limit stops the walk.
    fn record(&mut self, bin: &str, argv0: &str, cmd: &Cmd) -> Option<Execution> {
        if self.stopped {
            return None;
        }
        let mut via = self.ctx.via.clone();
        via.extend(self.via.iter().cloned());
        // A command run remotely from this shell (`ssh h cmd`) starts in the
        // remote default directory.
        let cwd = if self.remote.is_empty() {
            self.cwd.live()
        } else {
            Cwd::Default
        };
        // One execution per directory it may run in.
        let cwds = match cwd {
            Cwd::Any(v) => v,
            c => vec![c],
        };
        let mut first: Option<Execution> = None;
        for cwd in cwds {
            let e = self.record_in(bin, argv0, cmd, &via, &cwd)?;
            first.get_or_insert(e);
        }
        first
    }

    fn record_in(
        &mut self,
        bin: &str,
        argv0: &str,
        cmd: &Cmd,
        via: &[String],
        cwd: &Cwd,
    ) -> Option<Execution> {
        let via = via.to_vec();
        let exec = Execution {
            bin: bin.to_string(),
            argv0: argv0.to_string(),
            args: cmd.args.clone(),
            env: cmd.env.clone(),
            redirects: cmd.redirects.clone(),
            stdin: cmd.stdin.clone(),
            stdout: cmd.stdout,
            origin: self.origin(),
            via,
            remote: self.current_remote(),
            depth: self.ctx.depth,
            cwd: if self.current_remote().is_some() {
                None
            } else {
                cwd.abs()
            },
            cwd_state: cwd.fact(),
            segment: cmd.segment.clone(),
            argv0_has_path: argv0.contains('/'),
        };
        if let Some(from) = self.dedupe_from {
            if self
                .out
                .executions
                .get(from..)
                .is_some_and(|v| v.contains(&exec))
            {
                return Some(exec);
            }
        }
        if self.out.executions.len() >= self.opts.max_executions {
            self.fail(
                codes::TOO_MANY_COMMANDS,
                format!("more than {} executions", self.opts.max_executions),
            );
            self.stopped = true;
            return None;
        }
        self.out.executions.push(exec.clone());
        Some(exec)
    }

    // ----------------------------------------------------------------
    // Builtins (R01 §1.3 rules 4 and 5).
    // ----------------------------------------------------------------

    /// Handle `name` as a builtin. `true` = handled (nothing more to record).
    fn builtin(&mut self, name: &str, cmd: &Cmd) -> bool {
        let lits: Vec<Option<String>> = cmd.args.iter().map(Word::literal).collect();
        if name == "exit" && self.exit_never {
            self.cwd = Cwd::Never;
            self.cwd_fail = Some(Cwd::Never);
        }
        if name == "wait" {
            // bash 5.1 `wait -p NAME` assigns NAME.
            for l in lits.iter().flatten() {
                self.consts.remove(l.as_str());
            }
        }
        if HARMLESS_BUILTINS.contains(&name) {
            if name == "let" {
                for l in lits.iter().flatten() {
                    let n = l.split(['=', '[', '+', '-', '*', '/']).next().unwrap_or("");
                    if crate::shell_model::floor::is_dangerous_env(n) {
                        let n = n.to_string();
                        self.dangerous(&n, &Word::runtime("?"));
                    }
                    let n = n.to_string();
                    self.note_assigned(&n);
                    self.consts.remove(&n);
                }
            }
            if cmd
                .redirects
                .iter()
                .any(|r| !r.inherited && touches_file(r))
            {
                let bin = if name == ":" { "true" } else { name };
                self.record(bin, name, cmd);
            }
            return true;
        }
        if UNSUPPORTED_BUILTINS.contains(&name) {
            self.fail(codes::UNSUPPORTED_BUILTIN, format!("builtin `{name}`"));
            return true;
        }
        match name {
            "cd" | "pushd" | "popd" => {
                self.change_dir(name, &cmd.args);
                true
            }
            "set" => {
                if !set_args_ok(&lits) {
                    self.fail(codes::UNSUPPORTED_BUILTIN, "set with unsupported options");
                }
                self.track_errexit(&lits);
                true
            }
            "umask" | "hash" => {
                let ok =
                    cmd.args.is_empty() || (name == "hash" && lits == [Some("-r".to_string())]);
                if !ok {
                    self.fail(codes::UNSUPPORTED_BUILTIN, format!("{name} with arguments"));
                }
                true
            }
            "read" | "mapfile" | "readarray" => {
                if name != "read"
                    && lits
                        .iter()
                        .flatten()
                        .any(|l| l.starts_with("-C") || l == "-C")
                {
                    self.fail(codes::UNSUPPORTED_BUILTIN, format!("{name} -C callback"));
                }
                for l in lits.iter().flatten().filter(|l| !l.starts_with('-')) {
                    let n = l.split('[').next().unwrap_or("").to_string();
                    if crate::shell_model::floor::is_dangerous_env(&n) {
                        self.dangerous(&n, &Word::runtime("?"));
                    }
                    self.note_assigned(&n);
                    self.consts.remove(&n);
                }
                true
            }
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                for (w, l) in cmd.args.iter().zip(&lits) {
                    match l {
                        Some(l) if l.starts_with('-') || l.starts_with('+') => {
                            if l.contains('n') {
                                self.fail(
                                    codes::UNSUPPORTED_BUILTIN,
                                    format!("{name} -n (nameref)"),
                                );
                            }
                        }
                        Some(l) => {
                            let (n, v) = l.split_once('=').unwrap_or((l.as_str(), ""));
                            self.assign(n, &Word::lit(v), false);
                        }
                        None => {
                            let n = w.literal_prefix();
                            let n = n.split('=').next().unwrap_or("").to_string();
                            if crate::shell_model::floor::is_dangerous_env(&n) || n.is_empty() {
                                let shown = if n.is_empty() {
                                    "?".to_string()
                                } else {
                                    n.clone()
                                };
                                self.dangerous(&shown, w);
                            }
                            self.note_assigned(&n);
                            self.consts.remove(&n);
                        }
                    }
                }
                true
            }
            "eval" => {
                let mut parts = Vec::new();
                for w in &cmd.args {
                    match self.resolve_str(w) {
                        Some(l) => parts.push(l),
                        None => {
                            self.fail(codes::DYNAMIC_EVAL, "eval of a run-time string");
                            return true;
                        }
                    }
                }
                if !parts.is_empty() {
                    let text = parts.join(" ");
                    // eval runs in THIS shell: a `cd` in it moves us.
                    let moves = self.functions_cd || cwd_risky(&text);
                    self.run_nested(
                        Nested::Script {
                            text,
                            via: "eval".to_string(),
                            remote: None,
                        },
                        cmd,
                    );
                    if moves {
                        self.cwd = Cwd::Unknown;
                        self.cwd_fail = None;
                    }
                }
                true
            }
            "source" | "." => {
                let f = cmd.args.first().map(Word::display).unwrap_or_default();
                self.fail(codes::SOURCES_FILE, format!("{name} {}", truncate(&f, 120)));
                true
            }
            "exec" => {
                // dash's `exec` takes no options: `exec -a x cmd` runs a
                // program named `-a` there (union with bash's reading).
                if let Some(Some(first)) = lits.first() {
                    if first.starts_with('-') && first != "--" && first.len() > 1 {
                        let mut it = cmd.args.iter().cloned();
                        if let Some(argv0) = it.next() {
                            let c = Cmd {
                                argv0,
                                args: it.collect(),
                                ..cmd.clone()
                            };
                            self.dispatch(c, PROGRAM);
                        }
                    }
                }
                let mut i = 0;
                let mut login = false;
                while let Some(Some(l)) = lits.get(i) {
                    match l.as_str() {
                        "-c" => i += 1,
                        "-l" | "-cl" | "-lc" => {
                            login = true;
                            i += 1;
                        }
                        "-a" => {
                            // `exec -a -sh sh`: a leading `-` in argv0 makes a
                            // login shell.
                            login |= lits
                                .get(i + 1)
                                .is_some_and(|v| v.as_ref().is_none_or(|v| v.starts_with('-')));
                            i += 2;
                        }
                        "--" => {
                            i += 1;
                            break;
                        }
                        _ => break,
                    }
                }
                if login {
                    let target = lits.get(i).cloned().flatten().unwrap_or_default();
                    let base = target.rsplit('/').next().unwrap_or("").to_string();
                    if wrappers::SHELLS.contains(&base.as_str()) || target.is_empty() {
                        self.fail(codes::LOGIN_SHELL, format!("exec -l {base}"));
                        return true;
                    }
                }
                match cmd.args.get(i..) {
                    Some(rest) if !rest.is_empty() => {
                        let mut it = rest.iter().cloned();
                        if let Some(argv0) = it.next() {
                            let c = Cmd {
                                argv0,
                                args: it.collect(),
                                ..cmd.clone()
                            };
                            self.dispatch(c, PROGRAM);
                        }
                    }
                    _ => {
                        if cmd
                            .redirects
                            .iter()
                            .any(|r| !r.inherited && touches_file(r))
                        {
                            self.record("exec", "exec", cmd);
                        }
                    }
                }
                true
            }
            "command" | "builtin" => {
                let mut i = 0;
                while let Some(Some(l)) = lits.get(i) {
                    match l.as_str() {
                        "-v" | "-V" | "-pv" | "-vp" | "-pV" | "-Vp" if name == "command" => {
                            return true
                        }
                        "-p" if name == "command" => i += 1,
                        "--" => {
                            i += 1;
                            break;
                        }
                        _ => break,
                    }
                }
                let mut it = cmd.args.iter().skip(i).cloned();
                if let Some(argv0) = it.next() {
                    let c = Cmd {
                        argv0,
                        args: it.collect(),
                        ..cmd.clone()
                    };
                    self.dispatch(c, NO_FUNCTIONS);
                }
                true
            }
            "trap" => {
                self.trap(cmd, &lits);
                true
            }
            "alias" => {
                if lits
                    .iter()
                    .any(|l| l.as_ref().is_none_or(|s| s.contains('=')))
                {
                    self.fail(codes::ALIAS_DEFINITION, "alias definition");
                }
                true
            }
            "unalias" => true,
            "printf" => {
                // `printf -v NAME`: the assignment counts; printf is recorded.
                if let Some(pos) = lits.iter().position(|l| l.as_deref() == Some("-v")) {
                    match lits.get(pos + 1) {
                        Some(Some(n)) => {
                            let n = n.split('[').next().unwrap_or("").to_string();
                            if crate::shell_model::floor::is_dangerous_env(&n) {
                                self.dangerous(&n, &Word::runtime("?"));
                            }
                            self.note_assigned(&n);
                            self.consts.remove(&n);
                        }
                        _ => self.dangerous("?", &Word::runtime("?")),
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn trap(&mut self, cmd: &Cmd, lits: &[Option<String>]) {
        let Some(first) = cmd.args.first() else {
            return;
        };
        if let Some(Some(l)) = lits.first() {
            if l == "-" || l == "-p" || l == "-l" || (l == "--" && cmd.args.len() == 1) {
                return;
            }
        }
        if cmd.args.len() == 1 && lits.first().is_some_and(Option::is_some) {
            // `trap SIG` resets the handler.
            return;
        }
        let (handler, start) = if lits.first().is_some_and(|l| l.as_deref() == Some("--")) {
            (cmd.args.get(1), 1)
        } else {
            (Some(first), 0)
        };
        let _ = start;
        let Some(h) = handler else { return };
        match self.resolve_str(h) {
            Some(t) if t.is_empty() || t == "-" => {}
            Some(t) => {
                // A handler (DEBUG / RETURN / ERR / EXIT …) runs in this
                // shell later, possibly before every later command: in an
                // unknown directory unless the script never changes it.
                let moves = self.functions_cd || cwd_risky(&t);
                let saved = self.save_cwd();
                if cwd_risky(self.src) || moves {
                    self.cwd = Cwd::Unknown;
                }
                self.origins.push(Origin::Trap);
                self.run_nested(
                    Nested::Script {
                        text: t,
                        via: "trap".to_string(),
                        remote: None,
                    },
                    cmd,
                );
                self.origins.pop();
                self.restore_cwd(saved);
                if moves {
                    self.cwd = Cwd::Unknown;
                    self.cwd_fail = None;
                }
            }
            None => self.fail(codes::DYNAMIC_SHELL_STRING, "trap with a run-time handler"),
        }
    }

    /// `cd` / `pushd` / `popd`: the success path moves to the target, the
    /// failure path stays where it was.
    fn change_dir(&mut self, name: &str, args: &[Word]) {
        let prev = self.cwd.clone();
        let mut physical = false;
        let target: Vec<&Word> = args
            .iter()
            .filter(|w| match w.literal() {
                Some(l) if l.starts_with('-') && l.len() > 1 => {
                    physical |= l != "--" && l.contains('P');
                    false
                }
                _ => true,
            })
            .collect();
        let new = match (name, target.as_slice()) {
            ("cd", [t]) => match t.literal() {
                // `cd -P a/..` follows symlinks before `..`.
                Some(t) if physical && t.contains("..") => Cwd::Unknown,
                Some(t) if t.starts_with('/') => Cwd::Abs(normalize(&t)),
                Some(t) if t == "-" || t.is_empty() => Cwd::Unknown,
                Some(t) => cd_relative(&prev, &t),
                None => Cwd::Unknown,
            },
            _ => Cwd::Unknown,
        };
        self.cwd = new;
        self.cwd_fail = Some(prev);
    }

    /// Follow `set -e` / `set +e` (top level only; any `+e` turns the
    /// assumption off for good).
    fn track_errexit(&mut self, lits: &[Option<String>]) {
        let top = self.origins.is_empty() && self.ctx.origin.is_none();
        let mut i = 0;
        while let Some(Some(a)) = lits.get(i) {
            // `set -- ARGS` / `set - ARGS` / `set ARGS`: positional parameters.
            if a == "--" || a == "-" || !(a.starts_with('-') || a.starts_with('+')) {
                break;
            }
            let on = a.starts_with('-');
            if a == "-o" || a == "+o" {
                if lits
                    .get(i + 1)
                    .is_some_and(|o| o.as_deref() == Some("errexit"))
                {
                    if on && top {
                        self.errexit = true;
                    } else if !on {
                        self.errexit_off = true;
                    }
                }
                i += 2;
                continue;
            }
            if (a.starts_with('-') || a.starts_with('+'))
                && a.len() > 1
                && a != "--"
                && a.get(1..).is_some_and(|f| f.contains('e'))
            {
                if on && top {
                    self.errexit = true;
                } else if !on {
                    self.errexit_off = true;
                }
            }
            i += 1;
        }
    }

    // ----------------------------------------------------------------
    // Substitution scan + safety net.
    // ----------------------------------------------------------------

    /// Analyze every command / process substitution in `n` (including `n`
    /// itself).
    fn scan_subst(&mut self, n: Node<'_>) {
        if !self.enter() {
            return;
        }
        match n.kind() {
            "command_substitution" => {
                let t = self.text(n);
                if t.trim_start().starts_with('`') && t.contains('\\') {
                    self.fail(
                        codes::BACKTICK_ESCAPE,
                        "backtick substitution with a backslash",
                    );
                }
                let mut io = self.cur_io();
                io.stdout = Stdout::Pipe;
                io.redirects.clear();
                self.io.push(io);
                let saved = self.save_cwd();
                self.with_origin(Origin::CmdSubst, |w| w.walk_seq(n, false));
                self.restore_cwd(saved);
                self.io.pop();
            }
            "process_substitution" => {
                let input = self.text(n).starts_with('>');
                let mut io = self.cur_io();
                if input {
                    io.stdin = Stdin::Pipe { literal: None };
                } else {
                    io.stdout = Stdout::Pipe;
                }
                io.redirects.clear();
                self.io.push(io);
                let saved = self.save_cwd();
                self.with_origin(Origin::ProcSubst, |w| w.walk_seq(n, false));
                self.restore_cwd(saved);
                self.io.pop();
            }
            "word" | "string_content" | "extglob_pattern" if n.child_count() == 0 => {
                if !has_ancestor(n, "heredoc_body") {
                    self.leaf_substs(n);
                }
            }
            _ => {
                let mut c = n.walk();
                let kids: Vec<Node<'_>> = n.children(&mut c).collect();
                for k in kids {
                    self.scan_subst(k);
                }
            }
        }
        self.leave();
    }

    /// Backtick substitutions tree-sitter left unparsed inside word text
    /// (`${x:-`cmd`}`): analyze each one; an unparsed `$(` fails closed.
    fn leaf_substs(&mut self, n: Node<'_>) {
        let t = self.text(n);
        if !t.contains('`') && !t.contains("$(") {
            return;
        }
        let b = t.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 2,
                b'`' => match backtick_body(t, i) {
                    Ok((inner, next)) => {
                        let inner = inner.to_string();
                        self.lexical_subst(&inner);
                        i = next;
                    }
                    Err(why) => {
                        self.fail(codes::BACKTICK_ESCAPE, why);
                        return;
                    }
                },
                b'$' if b.get(i + 1) == Some(&b'(') => {
                    self.fail(codes::UNSUPPORTED_SYNTAX, "unparsed `$(` substitution");
                    return;
                }
                _ => i += 1,
            }
        }
    }

    /// Analyze the text of a lexically found command substitution as a
    /// script (origin `cmdsubst`, stdout captured).
    fn lexical_subst(&mut self, inner: &str) {
        if self.stopped {
            return;
        }
        let mut via = self.ctx.via.clone();
        via.extend(self.via.iter().cloned());
        let io = self.cur_io();
        let ctx = Ctx {
            depth: self.ctx.depth.saturating_add(1),
            via,
            remote: self.current_remote(),
            origin: Some(Origin::CmdSubst),
            stdin: io.stdin,
            stdout: Stdout::Pipe,
            amp_rounds: 0,
            cwd: if self.remote.is_empty() {
                self.cwd.live()
            } else {
                Cwd::Default
            },
        };
        analyze_script(inner, self.opts, self.out, &ctx);
        if self.out.executions.len() >= self.opts.max_executions {
            self.stopped = true;
        }
    }

    /// Safety net: every statement node tree-sitter produced (simple
    /// command, declaration, test, compound, list, pipeline, …) must have
    /// been walked; anything else fails the analysis closed. (A walk that
    /// stopped at a limit has already failed closed.)
    fn check_unvisited(&mut self, root: Node<'_>) {
        if self.stopped {
            return;
        }
        let mut c = root.walk();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if STATEMENT_KINDS.contains(&n.kind()) && !self.visited.contains(&n.id()) {
                let t = truncate(self.text(n), 60);
                self.fail(
                    codes::INTERNAL_UNVISITED_COMMAND,
                    format!("unvisited `{t}`"),
                );
                return;
            }
            stack.extend(n.children(&mut c));
        }
    }
}

/// Where tree-sitter's mis-parse of a heredoc body starts: a body whose
/// first line starts with a backslash comes out as `word` children (the
/// first one holding the newline that ends the redirect line) plus a short
/// / empty `heredoc_body`. Returns the byte offset of that newline.
pub(crate) fn heredoc_bogus_start(r: Node<'_>, src: &str) -> Option<usize> {
    let mut c = r.walk();
    let kids: Vec<Node<'_>> = r.children(&mut c).collect();
    let body_at = kids.iter().position(|k| k.kind() == "heredoc_body")?;
    kids[..body_at]
        .iter()
        .find(|k| k.kind() == "word" && node_text(**k, src).starts_with('\n'))
        .map(|k| k.start_byte())
}

/// The last simple statement of a pipeline / list (`a && b | c` → `c`).
fn rightmost_simple(n: Node<'_>) -> Option<Node<'_>> {
    let mut cur = n;
    loop {
        match cur.kind() {
            "pipeline" | "list" => {
                let mut c = cur.walk();
                let last = cur
                    .named_children(&mut c)
                    .filter(|k| k.kind() != "comment")
                    .last()?;
                cur = last;
            }
            "command" | "redirected_statement" => return Some(cur),
            _ => return None,
        }
    }
}

fn has_ancestor(n: Node<'_>, kind: &str) -> bool {
    let mut p = n.parent();
    while let Some(x) = p {
        if x.kind() == kind {
            return true;
        }
        p = x.parent();
    }
    false
}

/// The body of the backtick substitution opening at `t[open]`, and the
/// index after its closing backtick. A backslash inside (bash re-parses
/// the body after escape removal) or a missing close fails closed.
fn backtick_body(t: &str, open: usize) -> Result<(&str, usize), &'static str> {
    let b = t.as_bytes();
    let mut j = open + 1;
    while j < b.len() {
        match b[j] {
            b'`' => {
                return t
                    .get(open + 1..j)
                    .map(|inner| (inner, j + 1))
                    .ok_or("backtick substitution");
            }
            b'\\' => return Err("backtick substitution with a backslash"),
            _ => j += 1,
        }
    }
    Err("unterminated backtick substitution")
}

/// Group adjacent nodes (no blank between) into words.
fn group_words(nodes: &[Node<'_>], src: &str, cx: Option<Consts<'_>>) -> Vec<Word> {
    let mut out = Vec::new();
    let mut group: Vec<Node<'_>> = Vec::new();
    for n in nodes {
        if let Some(prev) = group.last() {
            if prev.end_byte() != n.start_byte() {
                out.push(build_word_with(&group, src, cx));
                group.clear();
            }
        }
        group.push(*n);
    }
    if !group.is_empty() {
        out.push(build_word_with(&group, src, cx));
    }
    out
}

fn is_brace_name(t: &str) -> bool {
    let Some(inner) = t.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let mut it = inner.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A literal that bash could evaluate as `name[$(cmd)]` in arithmetic.
fn literal_suspicious(s: &str) -> bool {
    match s.find('[') {
        Some(i) => {
            let rest = s.get(i..).unwrap_or("");
            rest.contains("$(") || rest.contains('`')
        }
        None => false,
    }
}

/// Literal body of an unquoted heredoc, `None` when it expands.
fn unquoted_heredoc_literal(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.peek().copied() {
                Some('\n') => {
                    it.next();
                }
                Some(x @ ('$' | '`' | '\\')) => {
                    it.next();
                    out.push(x);
                }
                _ => out.push('\\'),
            },
            '$' | '`' => return None,
            other => out.push(other),
        }
    }
    Some(out)
}

/// Does this redirect open a real file (not a dup / close / /dev/null)?
fn touches_file(r: &Redirect) -> bool {
    match r.op {
        RedirOp::DupIn | RedirOp::DupOut | RedirOp::HereDoc | RedirOp::HereStr => false,
        _ => r
            .target
            .as_ref()
            .and_then(Word::literal)
            .is_none_or(|t| t != "/dev/null"),
    }
}

fn apply_redirects(stdin: &mut Stdin, stdout: &mut Stdout, redirects: &[Redirect]) {
    for r in redirects {
        let fd = r.fd;
        let target_lit = r.target.as_ref().and_then(Word::literal);
        match r.op {
            RedirOp::In | RedirOp::InOut if fd.is_none() || fd == Some(0) => {
                *stdin = match (&target_lit, &r.target) {
                    (Some(t), _) if t == "/dev/null" => Stdin::Null,
                    (_, Some(w)) => Stdin::File(w.clone()),
                    _ => Stdin::Inherited,
                };
            }
            RedirOp::HereDoc if fd.is_none() || fd == Some(0) => {
                *stdin = Stdin::HereDoc {
                    quoted: r.body.is_some(),
                    body: r.body.clone(),
                };
            }
            RedirOp::HereStr if fd.is_none() || fd == Some(0) => {
                *stdin = Stdin::HereStr {
                    body: r.body.clone(),
                };
            }
            RedirOp::DupIn if fd.is_none() || fd == Some(0) => {
                *stdin = if target_lit.as_deref() == Some("-") {
                    Stdin::Null
                } else {
                    Stdin::Inherited
                };
            }
            RedirOp::Out | RedirOp::Append | RedirOp::InOut if fd.is_none() || fd == Some(1) => {
                *stdout = Stdout::Redirected;
            }
            RedirOp::OutErr => *stdout = Stdout::Redirected,
            RedirOp::DupOut if fd.is_none() || fd == Some(1) => match target_lit.as_deref() {
                Some("1") => {}
                Some("2") => *stdout = Stdout::Inherited,
                _ => *stdout = Stdout::Redirected,
            },
            _ => {}
        }
    }
}

fn set_args_ok(lits: &[Option<String>]) -> bool {
    let mut i = 0;
    while i < lits.len() {
        let Some(a) = &lits[i] else { return false };
        if a == "--" || a == "-" {
            return true;
        }
        if a == "-o" || a == "+o" {
            match lits.get(i + 1) {
                Some(Some(o))
                    if matches!(
                        o.as_str(),
                        "pipefail"
                            | "errexit"
                            | "nounset"
                            | "xtrace"
                            | "verbose"
                            | "noglob"
                            | "noclobber"
                            | "allexport"
                            | "noexec"
                            | "errtrace"
                            | "functrace"
                    ) =>
                {
                    i += 2;
                    continue;
                }
                None => return true,
                _ => return false,
            }
        }
        let Some(flags) = a.strip_prefix('-').or_else(|| a.strip_prefix('+')) else {
            return false;
        };
        // `-euo pipefail`: a trailing `o` takes the next word.
        let (flags, takes_opt) = match flags.strip_suffix('o') {
            Some(f) => (f, true),
            None => (flags, false),
        };
        if !flags.chars().all(|c| "euxvfCabhnBET".contains(c)) || (flags.is_empty() && !takes_opt) {
            return false;
        }
        if takes_opt {
            match lits.get(i + 1) {
                Some(Some(o))
                    if matches!(
                        o.as_str(),
                        "pipefail"
                            | "errexit"
                            | "nounset"
                            | "xtrace"
                            | "verbose"
                            | "noglob"
                            | "noclobber"
                            | "allexport"
                            | "noexec"
                            | "errtrace"
                            | "functrace"
                    ) => {}
                None => return true,
                _ => return false,
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    true
}

/// Lexically normalize an absolute path.
pub(crate) fn normalize(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    format!("/{}", stack.join("/"))
}
