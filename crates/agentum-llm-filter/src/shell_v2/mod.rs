//! Gate-2 v2 shell analyzer (R01 §1).
//!
//! [`analyze`] turns a shell command string into every program it would
//! execute ([`Execution`]) plus every reason it could not be analyzed with
//! certainty ([`Unanalyzable`]). It is a pure function (tree-sitter-bash
//! front-end + a conservative semantic walk) and never panics.
//!
//! Soundness contract: for a command with an empty
//! [`Analysis::unanalyzable`], every program basename that `dash` or `bash`
//! could execute is the `bin` of some [`Execution`] (over-approximation is
//! fine; a miss is a bypass). Anything the walk does not model fails closed
//! with a stable code from [`UNANALYZABLE_CODES`].
//!
//! The model is the UNION of the `dash` and `bash` interpretations: a
//! bash-only expansion (brace expansion, `$'…'`, `$"…"`, `<(…)`, `[[ ]]`) is
//! treated the bash way AND the literal way.

mod front;
pub mod limits;
mod validate;
mod walk;
mod word;
mod wrappers;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_consts;
#[cfg(test)]
mod tests_soundness;

use serde::Serialize;

pub use word::{Part, Word};

/// Every [`Unanalyzable::code`] the analyzer (and the program models it
/// drives) can emit. Stable snake_case identifiers: policies and audit
/// queries key on them.
pub const UNANALYZABLE_CODES: &[&str] = &[
    codes::SYNTAX_ERROR,
    codes::TOO_LARGE,
    codes::NESTING_TOO_DEEP,
    codes::TOO_MANY_COMMANDS,
    codes::PARSE_TIMEOUT,
    codes::EMPTY_COMMAND,
    codes::DYNAMIC_COMMAND_NAME,
    codes::INVALID_COMMAND_NAME,
    codes::DYNAMIC_EVAL,
    codes::SOURCES_FILE,
    codes::ALIAS_DEFINITION,
    codes::UNSUPPORTED_BUILTIN,
    codes::NAMED_FD_REDIRECT,
    codes::UNKNOWN_WRAPPER_FLAG,
    codes::DYNAMIC_SHELL_STRING,
    codes::INTERACTIVE_SHELL,
    codes::SSM_PARAMETERS_UNPARSED,
    codes::SSM_POWERSHELL_UNSUPPORTED,
    codes::UNKNOWN_GLOBAL_FLAG,
    codes::UNSUPPORTED_SYNTAX,
    codes::BACKTICK_ESCAPE,
    codes::ARITH_INJECTION,
    codes::INTERNAL_UNVISITED_COMMAND,
    codes::RESERVED_VERB,
    codes::DYNAMIC_REMOTE_COMMAND,
    codes::INVALID_ARGUMENTS,
    codes::LOGIN_SHELL,
    codes::REMOTE_HOST_FLAG,
    codes::AWS_CLI_INPUT_CONFLICT,
    codes::AWS_CLI_INPUT,
    codes::REPEATED_OPTION,
    codes::AMBIGUOUS_OPTION,
    codes::SSM_PARAMETER_REFERENCE,
];

/// The unanalyzable codes as constants (see [`UNANALYZABLE_CODES`]).
pub mod codes {
    /// tree-sitter reported an `ERROR` / `MISSING` node.
    pub const SYNTAX_ERROR: &str = "syntax_error";
    /// Command larger than 64 KiB or more than 50,000 syntax nodes.
    pub const TOO_LARGE: &str = "too_large";
    /// Shell strings nested deeper than 6, or syntax nested too deep.
    pub const NESTING_TOO_DEEP: &str = "nesting_too_deep";
    /// More than 512 executions (or more than 128 Cedar requests).
    pub const TOO_MANY_COMMANDS: &str = "too_many_commands";
    /// The parse exceeded its time budget.
    pub const PARSE_TIMEOUT: &str = "parse_timeout";
    /// The command contains no statement at all.
    pub const EMPTY_COMMAND: &str = "empty_command";
    /// argv0 has a run-time expansion (variable, substitution, glob, brace).
    pub const DYNAMIC_COMMAND_NAME: &str = "dynamic_command_name";
    /// argv0 basename outside `[A-Za-z0-9._+-]+` (or not an action segment).
    pub const INVALID_COMMAND_NAME: &str = "invalid_command_name";
    /// `eval` of a non-literal string.
    pub const DYNAMIC_EVAL: &str = "dynamic_eval";
    /// `source F` / `. F` / a shell running a script file.
    pub const SOURCES_FILE: &str = "sources_file";
    /// `alias` / `unalias` with definitions (dash expands aliases).
    pub const ALIAS_DEFINITION: &str = "alias_definition";
    /// `enable`, `bind`, `fc`, `compgen`, `complete`, `hash PATH`, … .
    pub const UNSUPPORTED_BUILTIN: &str = "unsupported_builtin";
    /// `{var}<file` named-fd redirection.
    pub const NAMED_FD_REDIRECT: &str = "named_fd_redirect";
    /// A wrapper flag the analyzer does not model (where CMD starts is unknown).
    pub const UNKNOWN_WRAPPER_FLAG: &str = "unknown_wrapper_flag";
    /// `sh -c "$X"` / heredoc-to-shell with expansions / dynamic `trap`.
    pub const DYNAMIC_SHELL_STRING: &str = "dynamic_shell_string";
    /// A shell (or `su`, `kubectl exec -it`) reading commands interactively.
    pub const INTERACTIVE_SHELL: &str = "interactive_shell";
    /// `aws ssm send-command` parameters that could not be parsed.
    pub const SSM_PARAMETERS_UNPARSED: &str = "ssm_parameters_unparsed";
    /// `AWS-RunPowerShellScript` payloads are not analyzed.
    pub const SSM_POWERSHELL_UNSUPPORTED: &str = "ssm_powershell_unsupported";
    /// An unknown flag before the verb of a verb-bearing program.
    pub const UNKNOWN_GLOBAL_FLAG: &str = "unknown_global_flag";
    /// A syntax construct the walk does not model (`coproc`, …).
    pub const UNSUPPORTED_SYNTAX: &str = "unsupported_syntax";
    /// A backtick substitution containing a backslash (bash re-parses it
    /// after escape removal; tree-sitter does not).
    pub const BACKTICK_ESCAPE: &str = "backtick_escape";
    /// A literal that bash may evaluate as an arithmetic array subscript
    /// containing a command substitution (`x='a[$(id)]'; ((x))`).
    pub const ARITH_INJECTION: &str = "arith_injection";
    /// Defensive: a `command` node the semantic walk never visited.
    pub const INTERNAL_UNVISITED_COMMAND: &str = "internal_unvisited_command";
    /// `kubectl get-secrets` / `describe-secrets` written literally.
    pub const RESERVED_VERB: &str = "reserved_verb";
    /// ssh / kubectl exec / docker exec / ssm remote command with run-time
    /// expansions.
    pub const DYNAMIC_REMOTE_COMMAND: &str = "dynamic_remote_command";
    /// The tool-call arguments carry no usable command string.
    pub const INVALID_ARGUMENTS: &str = "invalid_arguments";
    /// A login / interactive shell (`bash -l`, `sh -i`, `--rcfile`,
    /// `su -`, `sudo -i`, `exec -l sh`, `zsh` without `-f`): it sources
    /// profile / rc files the agent may have written (persistence).
    pub const LOGIN_SHELL: &str = "login_shell";
    /// A systemd tool (`systemctl`, `journalctl`, `*ctl`, `systemd-run`)
    /// with `-H` / `--host` or `-M` / `--machine` (or an option word only
    /// known at run time): the operation runs on another host over ssh, or
    /// in a container through machined.
    pub const REMOTE_HOST_FLAG: &str = "remote_host_flag";
    /// `aws … --cli-input-json` / `--cli-input-yaml` together with a
    /// command-line option that sets the same request (`--document-name`,
    /// `--parameters`, `--instance-ids`, `--targets`, `--target`,
    /// `--document-version`): which one the CLI uses is not modelled (R21).
    pub const AWS_CLI_INPUT_CONFLICT: &str = "aws_cli_input_conflict";
    /// `aws … --cli-input-json` / `--cli-input-yaml` whose content the
    /// model does not fully read (a file, a run-time value, YAML, a key
    /// without a fact, or an operation whose input is not modelled): the
    /// input can set any parameter of the request (R21).
    pub const AWS_CLI_INPUT: &str = "aws_cli_input";
    /// An option that sets scope or payload (context, profile, region,
    /// host, port, database, document, parameters, …) is given more than
    /// once with different values; the detail is the option name (R21).
    pub const REPEATED_OPTION: &str = "repeated_option";
    /// An option the model cannot pin to one meaning: an abbreviated long
    /// option (argparse / getopt_long accept a unique prefix), an option
    /// prefix the program rewrites (`mysql --loose-…`), a scope option
    /// placed where the program may read it as another option's value, or
    /// two spellings of the same setting (`ssh -l` + `-o User=`); the
    /// detail is the option as written (R21).
    pub const AMBIGUOUS_OPTION: &str = "ambiguous_option";
    /// An SSM parameter value holds `{{ssm:…}}`, `{{ssm-secure:…}}` or
    /// `{{resolve:…}}`: Systems Manager replaces it with stored text before
    /// the remote shell parses the script (R21).
    pub const SSM_PARAMETER_REFERENCE: &str = "ssm_parameter_reference";
}

/// Why (part of) a command could not be analyzed with certainty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unanalyzable {
    /// One of [`UNANALYZABLE_CODES`].
    pub code: &'static str,
    /// Human-readable detail, ≤ 200 chars. Never carries argument values
    /// beyond a program / path name.
    pub detail: String,
}

impl Unanalyzable {
    /// Build an entry, capping `detail` at
    /// [`limits::MAX_DETAIL_CHARS`] characters.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        let detail: String = detail.into();
        Self {
            code,
            detail: detail.chars().take(limits::MAX_DETAIL_CHARS).collect(),
        }
    }
}

/// Result of [`analyze`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Analysis {
    /// Every program execution found, in source order (over-approximated).
    pub executions: Vec<Execution>,
    /// Every reason the command is not fully analyzable. Executions found
    /// before a failure point are still listed.
    pub unanalyzable: Vec<Unanalyzable>,
    /// A dangerous environment variable (`PATH`, `LD_PRELOAD`, …) is set by
    /// a bare assignment / `export` / `read` / … somewhere in the script
    /// (R01 §3.4 `dangerous_env`, applied to every execution).
    pub dangerous_env_names: Vec<String>,
    /// Every shell variable the script assigns other than through a
    /// command's env prefix (bare / `export` / `read` / `for` / `printf -v`
    /// …), sorted and deduplicated. An already-exported variable keeps the
    /// new value for later programs (`AWS_PROFILE=x; aws …`).
    pub env_assigned: Vec<String>,
}

impl Analysis {
    /// True when the command was fully analyzed.
    pub fn is_analyzable(&self) -> bool {
        self.unanalyzable.is_empty()
    }

    /// The distinct unanalyzable codes, in first-occurrence order.
    pub fn codes(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for u in &self.unanalyzable {
            if !out.contains(&u.code) {
                out.push(u.code);
            }
        }
        out
    }
}

/// Redirection operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirOp {
    /// `<`
    In,
    /// `>` / `>|`
    Out,
    /// `>>`
    Append,
    /// `<>`
    InOut,
    /// `<&N` / `<&-`
    DupIn,
    /// `>&N` / `>&-` / `>&FILE` (bash: FILE gets both streams)
    DupOut,
    /// `&>` / `&>>` (stdout + stderr to a file)
    OutErr,
    /// `<<` / `<<-`
    HereDoc,
    /// `<<<`
    HereStr,
}

/// One redirection attached to an execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Explicit descriptor number (`2>`), if written.
    pub fd: Option<u32>,
    /// The operator.
    pub op: RedirOp,
    /// The target word (file / descriptor); `None` for heredocs.
    pub target: Option<Word>,
    /// The heredoc / here-string body when it is literal.
    pub body: Option<String>,
    /// The redirect was inherited from an enclosing compound command
    /// (`{ a; b; } > f`, `while …; done < f`).
    pub inherited: bool,
}

/// Where an execution's stdin comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stdin {
    /// The agent's inherited stdin.
    Inherited,
    /// A pipeline stage. `literal` is the producer's output when the
    /// producer is `echo` / `printf` with literal arguments only.
    Pipe {
        /// Literal producer output, if known.
        literal: Option<String>,
    },
    /// `< FILE`.
    File(Word),
    /// `<<DELIM`; `body` is the literal body (quoted delimiter, or an
    /// unquoted body without expansions).
    HereDoc {
        /// The delimiter was quoted (no expansion in the body).
        quoted: bool,
        /// Literal body, if known.
        body: Option<String>,
    },
    /// `<<< WORD`; `body` is the literal word (plus the trailing newline).
    HereStr {
        /// Literal body, if known.
        body: Option<String>,
    },
    /// `< /dev/null`, `<&-`, or a background job.
    Null,
}

impl Stdin {
    /// Short name used in the Cedar context (`inherit|pipe|file|heredoc|herestring|null`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Stdin::Inherited => "inherit",
            Stdin::Pipe { .. } => "pipe",
            Stdin::File(_) => "file",
            Stdin::HereDoc { .. } => "heredoc",
            Stdin::HereStr { .. } => "herestring",
            Stdin::Null => "null",
        }
    }

    /// The literal code fed on stdin (heredoc / here-string / literal pipe
    /// producer), if any.
    pub fn literal(&self) -> Option<&str> {
        match self {
            Stdin::Pipe { literal } => literal.as_deref(),
            Stdin::HereDoc { body, .. } | Stdin::HereStr { body } => body.as_deref(),
            _ => None,
        }
    }
}

/// Where an execution's stdout goes (deviation from R01 §1.3: needed for
/// the `pager_risk` floor rule "stdout is not piped or redirected").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stdout {
    /// The agent's inherited stdout (a pager may start on a TTY).
    Inherited,
    /// Into a pipeline stage or a command substitution.
    Pipe,
    /// Redirected to a file / descriptor.
    Redirected,
}

/// The syntactic context an execution was found in (innermost wins).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Top-level statement.
    Top,
    /// Inside `$( )` / backticks.
    CmdSubst,
    /// Inside `<( )` / `>( )`.
    ProcSubst,
    /// Inside the body of function `name`.
    Function(String),
    /// Inside a loop body / condition.
    Loop,
    /// Inside `if` / `case` branches or conditions.
    Cond,
    /// Inside `( )`.
    Subshell,
    /// Inside `{ }`.
    Group,
    /// A `trap` handler string.
    Trap,
    /// A background job (`cmd &`).
    Background,
}

impl Origin {
    /// Short name used in the Cedar context.
    pub fn as_str(&self) -> &'static str {
        match self {
            Origin::Top => "top",
            Origin::CmdSubst => "cmdsubst",
            Origin::ProcSubst => "procsubst",
            Origin::Function(_) => "function",
            Origin::Loop => "loop",
            Origin::Cond => "cond",
            Origin::Subshell => "subshell",
            Origin::Group => "group",
            Origin::Trap => "trap",
            Origin::Background => "background",
        }
    }
}

/// Remote execution context of a command unwrapped from ssm / ssh /
/// kubectl exec / docker exec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Remote {
    /// `ssm`, `ssh`, `kexec` or `container`; nested remotes are joined with
    /// `:` outermost first (`ssm:ssh`).
    pub via: String,
    /// Target hosts / instance ids / pods / containers (`key=value` for ssm
    /// `--targets`).
    pub targets: Vec<String>,
    /// SSM document name.
    pub document: String,
    /// Remote user, when known (`root` for SSM RunShellScript).
    pub user: String,
    /// The remote side is an interactive shell / tunnel.
    pub interactive: bool,
    /// SSM document parameter KEYS (never values).
    pub parameters: Vec<String>,
    /// kubectl exec container (`-c`).
    pub container: String,
    /// R23: AWS profile of the outer `aws` command that opened an SSM
    /// channel (`""` not given, `*` set at run time). Empty for ssh /
    /// kubectl exec / container channels.
    pub profile: String,
    /// R23: AWS region of that command, same conventions.
    pub region: String,
}

/// One program the command would execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    /// Lower-cased basename of argv0 (validated `[a-z0-9._+-]+`).
    pub bin: String,
    /// argv0 as written (after quote removal / constant propagation).
    pub argv0: String,
    /// argv[1..].
    pub args: Vec<Word>,
    /// `VAR=x` prefix assignments (plus wrapper `env NAME=VAL`).
    pub env: Vec<(String, Word)>,
    /// Redirections (own + inherited from enclosing compounds).
    pub redirects: Vec<Redirect>,
    /// stdin source.
    pub stdin: Stdin,
    /// stdout destination.
    pub stdout: Stdout,
    /// Syntactic origin.
    pub origin: Origin,
    /// Wrapper / executor chain, outermost first (`["sudo","xargs"]`,
    /// `["sh -c"]`, `["ssm"]`).
    pub via: Vec<String>,
    /// Set for commands unwrapped from ssm / ssh / kubectl exec / docker exec.
    pub remote: Option<Remote>,
    /// Shell-string nesting depth.
    pub depth: u8,
    /// Literal absolute working directory, when tracked through `cd LIT`
    /// (local executions only).
    pub cwd: Option<String>,
    /// The working directory as the `context.cwd` fact: `""` while no `cd`
    /// happened (the tool's default directory, also the start of a remote
    /// script), the normalized literal path after `cd LIT`, `rel:<p>` for a
    /// relative `cd` from the unknown default, `*` once it is only known at
    /// run time (dynamic `cd`, a `cd` that may have failed, `pushd`, a
    /// function that may `cd`, …).
    pub cwd_state: String,
    /// Source text of this simple command (≤ 1 KiB).
    pub segment: String,
    /// argv0 contained a `/` (an explicit path).
    pub argv0_has_path: bool,
}

impl Execution {
    /// The literal values of the args, `None` for dynamic ones.
    pub fn literal_args(&self) -> Vec<Option<String>> {
        self.args.iter().map(Word::literal).collect()
    }

    /// The remote via chain segments (`["ssm","ssh"]`), empty when local.
    pub fn remote_chain(&self) -> Vec<&str> {
        match &self.remote {
            Some(r) if !r.via.is_empty() => r.via.split(':').collect(),
            _ => Vec::new(),
        }
    }
}

/// A command nested inside another one (wrapper, shell string, remote
/// executor), produced by the wrapper table and the program models.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Nested {
    /// Re-parse and analyze `text` as a shell script.
    Script {
        text: String,
        via: String,
        remote: Option<Remote>,
    },
    /// Run `argv` directly (no shell).
    Argv {
        argv: Vec<Word>,
        env: Vec<(String, Word)>,
        via: String,
        remote: Option<Remote>,
    },
    /// Fail closed.
    Code { code: &'static str, detail: String },
}

/// Analyzer options (defaults = R01 §1.1 limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnalyzeOptions {
    /// Maximum command size in bytes.
    pub max_bytes: usize,
    /// Maximum tree-sitter node count.
    pub max_nodes: usize,
    /// Maximum shell-string nesting depth.
    pub max_depth: u8,
    /// Maximum executions.
    pub max_executions: usize,
    /// Parse time budget in milliseconds.
    pub timeout_ms: u64,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            max_bytes: limits::MAX_COMMAND_BYTES,
            max_nodes: limits::MAX_NODES,
            max_depth: limits::MAX_SHELL_DEPTH,
            max_executions: limits::MAX_EXECUTIONS,
            timeout_ms: limits::PARSE_TIMEOUT_MS,
        }
    }
}

/// Analyze `cmd` with the default limits.
pub fn analyze(cmd: &str) -> Analysis {
    analyze_with(cmd, &AnalyzeOptions::default())
}

/// R23: analyze `cmd` as a script that runs through `remote` (a tool whose
/// descriptor has a `remote` block). `remote.via` must be one channel
/// (`ssm`, `ssh`, `kexec`, `container`).
pub(crate) fn analyze_remote(cmd: &str, remote: Remote) -> Analysis {
    let mut out = Analysis::default();
    walk::analyze_remote_into(cmd, &AnalyzeOptions::default(), remote, &mut out);
    out.dangerous_env_names.sort();
    out.dangerous_env_names.dedup();
    out.env_assigned.sort();
    out.env_assigned.dedup();
    out
}

/// Analyze `cmd` with explicit limits.
pub fn analyze_with(cmd: &str, opts: &AnalyzeOptions) -> Analysis {
    let mut out = Analysis::default();
    walk::analyze_into(cmd, opts, &mut out);
    out.dangerous_env_names.sort();
    out.dangerous_env_names.dedup();
    out.env_assigned.sort();
    out.env_assigned.dedup();
    out
}
