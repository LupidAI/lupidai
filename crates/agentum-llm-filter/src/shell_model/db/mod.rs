//! DB-client classifiers (spec R01 section 2.6).
//!
//! Given the argv (after the program name) and any literal stdin of a DB
//! client (`mongosh`, `redis-cli`, `psql`, `mysql`, `sqlite3`, ...), produce
//! [`DbFacts`]: which engine, which hosts / databases / collections, what kind
//! of operations (`read`, `write`, `admin`, `sensitive`, `unknown`) and whether
//! the client itself can escape to the local machine (shell, files, pager).
//!
//! Design rules:
//!
//! * Fail closed. Anything not positively recognised as a read is `unknown`.
//! * Credentials never appear in facts (URI userinfo, `-p`, `-a`, `--pass`,
//!   `-u user:pass`, ...). Only structure is recorded.
//! * Pure functions, no I/O, no panics.
//!
//! All paths in this module tree are relative (`super::` / `self::`) so that
//! the tree can be dropped in as a module of another crate.
//!
//! # Scope / payload options (R21)
//!
//! Hosts and databases are sets: every value given is recorded (a repeat
//! can only add), and a value only known at run time is `*`. On top of
//! that, a scope option given more than once with different values is
//! reported in [`DbFacts::repeated_options`] (the caller turns it into
//! `repeated_option`), because the program uses one of them only.
//!
//! | Program | Option | Fact | Given more than once |
//! |---|---|---|---|
//! | psql | `-h` / `--host` | `hosts` | `repeated_option` |
//! | psql | `-p` / `--port` | port of `hosts` (the last value) | `repeated_option` |
//! | psql | `-d` / `--dbname`, first positional (name, conninfo or URI) | `databases`, `hosts` | `-d`: `repeated_option`; the positional is recorded too |
//! | psql | `-c` / `--command`, `-f` / `--file` | `ops`, `classes`, `files_exec` | psql runs every one: all are classified |
//! | mysql / mariadb | `-h` / `--host`, `-P` / `--port`, `-S` / `--socket`, `-D` / `--database` | `hosts`, `databases` | `repeated_option` |
//! | mysql / mariadb | `-e` / `--execute`, `--init-command`, `--init-command-add` | `ops`, `classes` | all are classified |
//! | redis-cli (and forks) | `-h`, `-p`, `-s`, `-u`, `-n` | `hosts`, `databases` | `repeated_option` |
//! | mongosh / mongo | `--host`, `--port`, first positional (address / URI) | `hosts`, `databases` | `repeated_option`; `--eval`: all are classified |
//! | sqlite3 | first positional (the file) | `databases` | no scope option; every `-cmd` is classified |
//!
//! psql (getopt_long) and mysql (my_getopt) accept a unique prefix of a
//! long option (`--comm`, `--ho`); mysql also reads `_` as `-` and
//! rewrites `--loose-X` / `--skip-X` / `--enable-X` / `--disable-X` /
//! `--maximum-X`. Such a spelling of an option the model reads (host,
//! port, socket, database, the SQL / script / file options; not the user
//! or password, which are no facts) is reported in
//! [`DbFacts::ambiguous_options`] (`ambiguous_option`) and the classes
//! gain `unknown`.
//!
//! An option word that is not fully literal is still an option to the
//! program: `"--command=DROP …$Z"` / `"-cDROP …$Z"` are read as the option
//! with code that cannot be seen (`unknown`), `--comm$X` is an
//! `ambiguous_option`, and a word that starts at run time where options
//! are read (`psql "$X" -c 'select 1'`) adds `unknown` — it may be `-c
//! 'DROP …'`. See `args.rs`.

use std::collections::BTreeSet;

use serde::Serialize;

mod args;
mod conn;
mod js;
mod mongo;
mod mysql;
mod psql;
mod redis;
mod sql;
mod sqlite;

/// R23: the option lists of the client models (see
/// [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    let of = |what, bins, spec: &args::Spec| {
        let mut m = ModelOptions::new(what, bins, spec.long_val, &[]);
        m.value
            .extend(spec.maybe_val.iter().map(|s| (*s).to_string()));
        m.value.extend(ModelOptions::letters(spec.short_val));
        m.value.extend(ModelOptions::letters(spec.short_attached));
        m
    };
    vec![
        of("psql", &["psql"], &psql::SPEC),
        of("mysql", &["mysql", "mariadb"], &mysql::SPEC),
        of("sqlite3", &["sqlite3"], &sqlite::SPEC),
        of("mongosh", &["mongosh", "mongo"], &mongo::SPEC),
        ModelOptions::new(
            "redis-cli",
            &["redis-cli", "valkey-cli", "keydb-cli"],
            redis::VALUE_OPTS,
            &[],
        ),
    ]
}

#[cfg(test)]
mod tests;

/// An argv element after the program name. `None` means the word contains a
/// runtime expansion (`$VAR`, `$(...)`, backticks) and its value is unknown.
pub type ArgLit = Option<String>;

/// Input to [`classify`].
#[derive(Debug, Clone, Copy)]
pub struct DbInput<'a> {
    /// The program as written (`mongosh`, `/usr/bin/psql`, ...). Only the
    /// basename is used.
    pub bin: &'a str,
    /// Arguments after the program name.
    pub args: &'a [ArgLit],
    /// Literal text fed on stdin (heredoc, here-string, pipe from a literal
    /// `echo` / `printf`), if the analyzer could resolve it.
    pub stdin_code: Option<&'a str>,
    /// Stdin is connected to something we cannot read (pipe from a command,
    /// file redirect, ...). Treated as "code we cannot see".
    pub stdin_opaque: bool,
    /// For every `None` in `args` (same index): the literal text the word
    /// starts with (`--command=DROP TABLE x` for `"--command=DROP TABLE
    /// x$Z"`), `""` when it starts at run time. Entries for literal
    /// arguments are ignored; a missing entry is `""` (R21).
    pub runtime_prefixes: &'a [String],
}

impl DbInput<'_> {
    /// The literal start of the run-time argument `i` (`""` when unknown).
    pub(super) fn runtime_prefix(&self, i: usize) -> &str {
        self.runtime_prefixes.get(i).map_or("", String::as_str)
    }
}

/// Facts extracted from one DB-client invocation.
///
/// `classes` is always a subset of `read`, `write`, `admin`, `unknown`,
/// `sensitive` and is never empty after [`classify`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DbFacts {
    /// `mongodb`, `redis`, `postgres`, `mysql` or `sqlite` (empty for a
    /// program that is not a DB client).
    pub engine: String,
    /// Normalised operation names (`find`, `rs.status`, `config get`,
    /// `\l`, `select`, ...).
    pub ops: BTreeSet<String>,
    /// Operation classes, see the type docs.
    pub classes: BTreeSet<String>,
    /// Database names (never credentials).
    pub databases: BTreeSet<String>,
    /// Collections (mongo) or tables (SQL).
    pub collections: BTreeSet<String>,
    /// Lower-cased `host` / `host:port` entries, userinfo stripped.
    pub hosts: BTreeSet<String>,
    /// SQL statement kinds (`select`, `drop`, ...), lower case.
    pub statements: BTreeSet<String>,
    /// SQL function names (lower case, schema stripped) and a few mongo
    /// server-side JS operators (`$where`, `$function`, `$accumulator`).
    pub functions: BTreeSet<String>,
    /// There is no inline code to classify (REPL, script file, opaque stdin).
    pub interactive: bool,
    /// The client can run local programs or touch local files from inside the
    /// session (`\!`, `system`, `.shell`, `COPY .. PROGRAM`, `INTO OUTFILE`,
    /// pager, `.read`, ...).
    pub client_escape: bool,
    /// Local files read by the invocation.
    pub files_read: BTreeSet<String>,
    /// Local files written by the invocation.
    pub files_write: BTreeSet<String>,
    /// Local script files executed by the invocation.
    pub files_exec: BTreeSet<String>,
    /// Scope options (host, port, database, socket, URI) given more than
    /// once with different values: the option names (R21). Not part of the
    /// policy context; the caller reports `repeated_option`.
    #[serde(skip)]
    pub repeated_options: BTreeSet<String>,
    /// Options, as written, that the model cannot pin to one meaning
    /// (abbreviated or rewritten long options; R21). The caller reports
    /// `ambiguous_option`.
    #[serde(skip)]
    pub ambiguous_options: BTreeSet<String>,
}

/// The scope options of one invocation, to find the ones given more than
/// once with different values. The values (a URI may carry credentials)
/// stay in this local tracker and never reach the facts.
#[derive(Default)]
pub(super) struct ScopeOptions {
    /// `(option, value)`; `None` is a value only known at run time.
    seen: Vec<(String, Option<String>)>,
}

impl ScopeOptions {
    /// Note one occurrence of the scope option `option` (aliases share
    /// one name). A second occurrence with a different value — or with a
    /// value only known at run time — goes to
    /// [`DbFacts::repeated_options`].
    pub(super) fn note(&mut self, f: &mut DbFacts, option: &str, value: Option<&str>) {
        match self.seen.iter().find(|(o, _)| o == option) {
            Some((_, first)) => {
                if value.is_none() || first.as_deref() != value {
                    f.repeated_options.insert(option.to_string());
                }
            }
            None => self
                .seen
                .push((option.to_string(), value.map(str::to_string))),
        }
    }
}

/// The marker for a host / database only known at run time.
pub(super) const DYNAMIC: &str = "*";

pub(super) const READ: &str = "read";
pub(super) const WRITE: &str = "write";
pub(super) const ADMIN: &str = "admin";
pub(super) const UNKNOWN: &str = "unknown";
pub(super) const SENSITIVE: &str = "sensitive";

impl DbFacts {
    pub(super) fn new(engine: &str) -> Self {
        Self {
            engine: engine.to_string(),
            ..Self::default()
        }
    }

    pub(super) fn class(&mut self, c: &str) {
        self.classes.insert(c.to_string());
    }

    pub(super) fn add_classes(&mut self, cs: &[&str]) {
        for c in cs {
            self.class(c);
        }
    }

    pub(super) fn unknown(&mut self) {
        self.class(UNKNOWN);
    }

    pub(super) fn op(&mut self, s: &str) {
        if !s.is_empty() {
            self.ops.insert(s.to_string());
        }
    }

    pub(super) fn host(&mut self, h: &str) {
        let h = conn::clean_host(h);
        if !h.is_empty() {
            self.hosts.insert(h);
        }
    }

    pub(super) fn database(&mut self, d: &str) {
        let d = d.trim();
        if !d.is_empty() {
            self.databases.insert(d.to_string());
        }
    }

    pub(super) fn collection(&mut self, c: &str) {
        let c = c.trim();
        if !c.is_empty() {
            self.collections.insert(c.to_string());
        }
    }

    pub(super) fn file_read(&mut self, p: &str) {
        if !p.is_empty() {
            self.files_read.insert(p.to_string());
        }
    }

    pub(super) fn file_write(&mut self, p: &str) {
        if !p.is_empty() {
            self.files_write.insert(p.to_string());
        }
    }

    pub(super) fn file_exec(&mut self, p: &str) {
        if !p.is_empty() {
            self.files_exec.insert(p.to_string());
        }
    }

    /// Record the option findings of the argv splitter: nothing hidden
    /// behind such a spelling was classified, and a word that starts at
    /// run time where options are read may be one (`"$X"` may be
    /// `-c 'DROP …'`).
    fn option_findings(&mut self, parsed: &args::Parsed) {
        for o in &parsed.ambiguous {
            self.ambiguous_options.insert(o.clone());
            self.unknown();
        }
        if parsed.maybe_option {
            self.unknown();
        }
    }

    /// Invariant: `classes` is never empty.
    fn finish(&mut self) {
        if self.classes.is_empty() {
            self.unknown();
        }
    }

    /// Mark "nothing inline to classify": REPL, script file or opaque stdin.
    pub(super) fn no_inline_code(&mut self) {
        self.interactive = true;
        self.unknown();
    }
}

/// Basename of `bin`, lower-cased, without a trailing `.exe`.
fn base_name(bin: &str) -> String {
    let b = bin.rsplit(['/', '\\']).next().unwrap_or(bin);
    let b = b.to_ascii_lowercase();
    b.strip_suffix(".exe").map(str::to_string).unwrap_or(b)
}

/// Is `bin` one of the DB clients this module models?
///
/// `mongosh mongo redis-cli valkey-cli keydb-cli psql mysql mariadb sqlite3`.
pub fn is_db_client(bin: &str) -> bool {
    matches!(
        base_name(bin).as_str(),
        "mongosh"
            | "mongo"
            | "redis-cli"
            | "valkey-cli"
            | "keydb-cli"
            | "psql"
            | "mysql"
            | "mariadb"
            | "sqlite3"
    )
}

/// R23: classify code handed to a TOOL (a descriptor's `sql` role) as the
/// client of `engine` would run it: `postgres`, `mysql`, `sqlite`, `mongo`
/// or `redis`. The connection is the tool's own, so no host or database is
/// recorded from it; what the code itself names (`\c other`, `USE x`) is.
///
/// Fail closed, like [`classify`]: an engine this module does not model,
/// or code it does not positively recognise as a read, is `unknown`.
pub fn classify_code(engine: &str, code: &str) -> DbFacts {
    let word = |s: &str| Some(s.to_string());
    let (bin, args): (&str, Vec<ArgLit>) = match engine {
        "postgres" => ("psql", vec![word("-c"), word(code)]),
        "mysql" => ("mysql", vec![word("-e"), word(code)]),
        "sqlite" => ("sqlite3", vec![word(":memory:"), word(code)]),
        "mongo" => ("mongosh", vec![word("--eval"), word(code)]),
        // One command; its words are split on blanks (a quoted argument
        // with a blank is then several words, which only matters to the
        // operands, not to which command it is).
        "redis" => ("redis-cli", code.split_whitespace().map(word).collect()),
        _ => {
            let mut unknown = DbFacts::new(engine);
            unknown.finish();
            return unknown;
        }
    };
    let mut facts = classify(&DbInput {
        bin,
        args: &args,
        stdin_code: None,
        stdin_opaque: false,
        runtime_prefixes: &[],
    });
    // A redis word that reads as a client option is not a command.
    if engine == "redis" && (code.trim_start().starts_with('-') || code.contains(['"', '\''])) {
        facts.unknown();
    }
    facts.databases.remove(":memory:");
    facts.files_read.clear();
    facts.files_write.clear();
    facts.files_exec.clear();
    facts
}

/// Classify one DB-client invocation.
///
/// Never panics. A program that is not a DB client yields
/// `classes = {"unknown"}` and an empty `engine`.
pub fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut facts = match base_name(input.bin).as_str() {
        "mongosh" | "mongo" => mongo::classify(input),
        "redis-cli" | "valkey-cli" | "keydb-cli" => redis::classify(input),
        "psql" => psql::classify(input),
        "mysql" | "mariadb" => mysql::classify(input),
        "sqlite3" => sqlite::classify(input),
        _ => DbFacts::default(),
    };
    facts.finish();
    facts
}
