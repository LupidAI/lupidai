//! Generic model (R01 §2.8, R23 §5.1 / §5.2): option names, option
//! values, literal positionals, dynamic flag. Path-like arguments are
//! recorded by `files`.
//!
//! # What is recorded
//!
//! | Fact | Content |
//! |---|---|
//! | `flags` | the option NAMES, as written (`--unit`, `-u`); a set |
//! | `flag_values` | option VALUES by the option's canonical name (`--unit` → `["nginx"]`) |
//! | `args` | the literal positionals: every word that is neither an option nor an option's value |
//! | `masked_flags` | the options whose value was replaced by [`REDACTED`] |
//!
//! # Binding a value to its option (R23 §5.1)
//!
//! Whether a word after an option is that option's value depends on the
//! program, so the binding follows the program's option table
//! ([`agentum_policy_model::program::PROGRAM_SPECS`]):
//!
//! - **A program with a table.** `--unit=nginx`, `--unit nginx`,
//!   `-u nginx` and `-unginx` all give `flag_values["--unit"] = ["nginx"]`,
//!   and the value is no longer in `args`. An option the program reads once
//!   keeps the LAST value (the one the program honours); a cumulative
//!   option keeps every value. A value only known at run time is `*`.
//!   An option the table does not list is handled as for a program
//!   without a table.
//! - **A program without a table.** Only the attached long form binds
//!   (`--k=v` → `flag_values["--k"] = ["v"]`): nothing else is
//!   unambiguous. A separate word after an option stays in `args`, as
//!   before R23.
//!
//! Two programs read their options differently from getopt and are
//! handled as they read them: the aws CLI collects every word up to the
//! next `--option` into a list option (`--instance-ids i-1 i-2`), and the
//! cobra programs (kubectl, oc, helm, docker, podman, nerdctl, gh) accept
//! `-n=value`; kubectl also reads `_` as `-` in a long name.
//!
//! # Secrets (R01 §1.4, R23 §5.2)
//!
//! Secrets never enter the facts.
//!
//! - A program WITH a table masks exactly the options its table marks
//!   secret (mysql `-p`, redis-cli `-a`, curl `-u`), and of a header option
//!   only a credential header's value. `journalctl -u nginx` is visible.
//! - A program WITHOUT a table, and every option a table does not list,
//!   keeps the conservative generic lists
//!   ([`GENERIC_SECRET_FLAGS`], [`GENERIC_SECRET_SHORT`]): the word after
//!   such an option is recorded as [`REDACTED`]. An unlisted long option
//!   whose NAME reads as a credential (the list, a secret-looking name, a
//!   name ending in `key`, a word like `pw` / `pin` / `auth`), or that
//!   abbreviates a listed credential option (`mysql --passw`), is masked
//!   in both forms: `--name=v` and `--name v`.
//! - Every recorded value still goes through the value scrub: URI
//!   userinfo and query are removed, `NAME=value` with a secret-looking
//!   name keeps the name only, a word that reads as a credential is
//!   masked whole.

use agentum_policy_model::mask;
use agentum_policy_model::program::{mask_flag_value, spec_for, FlagSpec, ProgramSpec, Repeat};

use crate::shell_v2::{Execution, Word};

use super::ExecFacts;

/// Placeholder for a scrubbed value.
pub const REDACTED: &str = mask::REDACTED;

/// The value of an option that is only known at run time.
pub const RUNTIME_VALUE: &str = "*";

/// Flags whose (separate) value is treated as a credential for a program
/// without an option table (R23 §5.2: the pre-R23 list, unchanged).
pub use agentum_policy_model::mask::GENERIC_SECRET_FLAGS;
/// Short letters whose ATTACHED value is treated as a credential
/// (`-pSECRET`) for a program without an option table.
pub use agentum_policy_model::mask::GENERIC_SECRET_SHORT;

/// Does `s` look like it carries a credential?
pub(crate) fn looks_secret(s: &str) -> bool {
    mask::looks_secret(s)
}

/// Scrub one literal for the facts.
pub(crate) fn scrub(s: &str) -> String {
    if let Some((scheme, rest)) = s.split_once("://") {
        let (auth, tail) = match rest.find(['/', '?', '#']) {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        if let Some((_, host)) = auth.rsplit_once('@') {
            return format!("{scheme}://{host}{}", tail.split('?').next().unwrap_or(""));
        }
        return format!("{scheme}://{auth}{}", tail.split('?').next().unwrap_or(""));
    }
    if let Some((k, _)) = s.split_once('=') {
        if looks_secret(k) || k.to_ascii_uppercase().ends_with("KEY") {
            return format!("{k}={REDACTED}");
        }
    }
    if looks_secret(s) {
        return REDACTED.to_string();
    }
    s.to_string()
}

/// How a program reads its options, where that differs from getopt.
#[derive(Clone, Copy, Default)]
struct Syntax {
    /// A list option takes every word up to the next `--option` (argparse
    /// `nargs`: the aws CLI).
    multi_word: bool,
    /// `-n=value` is the value `value` (pflag: the cobra programs).
    short_eq: bool,
    /// `_` in a long option name reads as `-` (kubectl).
    underscores: bool,
}

fn syntax(bin: &str) -> Syntax {
    match bin {
        "aws" => Syntax {
            multi_word: true,
            ..Syntax::default()
        },
        "kubectl" | "oc" => Syntax {
            short_eq: true,
            underscores: true,
            ..Syntax::default()
        },
        "helm" | "docker" | "podman" | "nerdctl" | "gh" => Syntax {
            short_eq: true,
            ..Syntax::default()
        },
        _ => Syntax::default(),
    }
}

/// What the program's table says about one option spelling.
#[derive(Clone, Copy)]
enum Lookup {
    /// The option takes a value.
    Value(&'static FlagSpec),
    /// The option takes a value only when one is attached (`-pSECRET`,
    /// `--password=SECRET`); alone it takes none, and the next word is not
    /// its value.
    Optional(&'static FlagSpec),
    /// The option takes no value.
    Bool(Option<&'static FlagSpec>),
    /// The table does not list it (or the program has no table).
    Unknown,
}

/// One program's option table, as the binder reads it.
struct Table<'a> {
    spec: Option<&'static ProgramSpec>,
    bin: &'a str,
    verb: Option<String>,
    syntax: Syntax,
}

impl Table<'_> {
    fn look(&self, name: &str) -> Lookup {
        let Some(spec) = self.spec else {
            return Lookup::Unknown;
        };
        let verb = self.verb.as_deref();
        // `kubectl logs -f` (follow) and `logs -p` (previous) take no
        // value; the program-wide table reads `-f` as `--filename` and
        // `-p` as `--patch` (the kubectl model has the same exception).
        if matches!(self.bin, "kubectl" | "oc")
            && verb == Some("logs")
            && matches!(name, "-f" | "-p")
        {
            return Lookup::Bool(None);
        }
        match spec.flag_in(verb, name) {
            // mysql reads `-p` / `--password` WITHOUT an attached value as
            // "prompt for it": the next word is the database, as the
            // mysql model records it.
            Some(flag)
                if matches!(self.bin, "mysql" | "mariadb")
                    && matches!(name, "-p" | "--password") =>
            {
                Lookup::Optional(flag)
            }
            Some(flag) if flag.takes_value => Lookup::Value(flag),
            Some(flag) => Lookup::Bool(Some(flag)),
            None => Lookup::Unknown,
        }
    }

    /// The name a long option is looked up by.
    fn long_key(&self, written: &str) -> String {
        if self.syntax.underscores {
            written.replace('_', "-")
        } else {
            written.to_string()
        }
    }

    /// The long option `key` the table does not list, read the way
    /// getopt_long / my_getopt read an abbreviation: is it the start of
    /// exactly one listed option, and is that a credential (or header)
    /// option (`mysql --passw=x`)? An ambiguous abbreviation
    /// (`curl --prox`: `--proxy`, `--proxy-user`) is an error to the
    /// program, not an option value.
    fn abbreviates_secret(&self, key: &str) -> bool {
        let Some(spec) = self.spec else {
            return false;
        };
        if key.len() <= 2 || !key.starts_with("--") {
            return false;
        }
        let mut matched: Vec<&FlagSpec> = Vec::new();
        for flag in spec
            .flags
            .iter()
            .chain(spec.verb_flags.iter().flat_map(|vf| vf.flags.iter()))
        {
            let abbreviates = flag
                .names
                .iter()
                .any(|n| n.starts_with("--") && n.len() > key.len() && n.starts_with(key));
            if abbreviates && !matched.iter().any(|m| m.canonical() == flag.canonical()) {
                matched.push(flag);
            }
        }
        match matched.as_slice() {
            [only] => only.takes_value && (only.secret || only.header),
            _ => false,
        }
    }

    /// Does an unlisted long option name (or abbreviate) a credential?
    /// `attached`: the value was written as `--k=v`.
    fn unlisted_secret(&self, key: &str, attached: bool) -> bool {
        let named = if attached {
            generic_secret_attached(key)
        } else {
            generic_secret_long(key)
        };
        named || self.abbreviates_secret(key)
    }

    /// Does a value option collect several words?
    fn collects(&self, flag: &FlagSpec) -> bool {
        self.syntax.multi_word && (flag.secret || flag.repeat == Repeat::All)
    }
}

/// What one single-dash word says (`-u`, `-unginx`, `-xzf`, `-maxdepth`).
#[derive(Default)]
struct ShortWord {
    /// Names for `flags`.
    names: Vec<String>,
    /// An option with its attached value.
    bound: Option<(&'static FlagSpec, String)>,
    /// An option whose value is the next word.
    pending: Option<&'static FlagSpec>,
    /// A generic secret letter stands last: the next word is its value.
    redact_next: Option<String>,
}

/// The option letters the pre-R23 model read from a cluster: every
/// letter up to a non-letter, stopping after a generic secret letter.
fn legacy_letters(a: &str, names: &mut Vec<String>) {
    for c in a.chars().skip(1) {
        if !c.is_ascii_alphabetic() {
            break;
        }
        names.push(format!("-{c}"));
        if GENERIC_SECRET_SHORT.contains(&c) {
            break;
        }
    }
}

/// Read one literal single-dash word (`a.len() > 1`, not a number).
fn short_word(a: &str, t: &Table<'_>) -> ShortWord {
    let mut out = ShortWord::default();
    // A single-dash option that is a word of its own (`find -name`,
    // `sqlite3 -cmd`).
    if a.chars().count() > 2 {
        match t.look(a) {
            Lookup::Value(flag) => {
                legacy_letters(a, &mut out.names);
                out.names.push(a.to_string());
                out.pending = Some(flag);
                return out;
            }
            Lookup::Bool(_) | Lookup::Optional(_) => {
                legacy_letters(a, &mut out.names);
                out.names.push(a.to_string());
                return out;
            }
            Lookup::Unknown => {}
        }
    }
    // A cluster `-abc`: letters up to a non-letter; a letter that takes a
    // value takes the rest of the word, or the next word.
    let chars: Vec<char> = a.chars().skip(1).collect();
    for (k, c) in chars.iter().enumerate() {
        if !c.is_ascii_alphabetic() {
            break;
        }
        let short = format!("-{c}");
        out.names.push(short.clone());
        let looked = t.look(&short);
        match looked {
            Lookup::Value(flag) | Lookup::Optional(flag) => {
                let rest: String = chars.iter().skip(k + 1).collect();
                if rest.is_empty() {
                    if matches!(looked, Lookup::Value(_)) {
                        out.pending = Some(flag);
                    }
                } else {
                    let value = match rest.strip_prefix('=') {
                        Some(v) if t.syntax.short_eq => v.to_string(),
                        _ => rest,
                    };
                    out.bound = Some((flag, value));
                }
                break;
            }
            Lookup::Bool(_) => {}
            Lookup::Unknown => {
                if GENERIC_SECRET_SHORT.contains(c) {
                    if k + 1 == chars.len() {
                        out.redact_next = Some(short);
                    }
                    break;
                }
            }
        }
    }
    out
}

fn is_short_option(a: &str) -> bool {
    a.len() > 1
        && a.starts_with('-')
        && !a.starts_with("--")
        && !a
            .get(1..)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The first positional of `args` by the program-wide table: the
/// sub-command of a program that has one. `None` when a run-time word
/// stands before it.
fn first_positional(args: &[Word], t: &Table<'_>) -> Option<String> {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let a = w.literal()?;
        if a == "--" {
            return args.get(i + 1).and_then(Word::literal);
        }
        if let Some(long) = a.strip_prefix("--") {
            if !long.contains('=') {
                if let Lookup::Value(_) = t.look(&t.long_key(&a)) {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if is_short_option(&a) {
            if short_word(&a, t).pending.is_some() {
                i += 1;
            }
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

/// Words of an option name that make its value a credential, beyond
/// [`looks_secret`] / [`mask::looks_secret_arg`]: `--pw`, `--pin`,
/// `--authkey`, `--jwt`. Both forms (`--pw=x`, `--pw x`) are masked.
const SECRET_OPTION_WORDS: &[&str] = &[
    "pw",
    "pin",
    "passcode",
    "passphrase",
    "otp",
    "totp",
    "authkey",
    "cred",
    "creds",
    "credentials",
    "jwt",
];

/// Words that make the ATTACHED value (`--k=v`) of an unlisted option a
/// credential. Before R23 that value was never recorded, so masking it
/// costs no visibility; the separate word after the option was always in
/// `args` and stays there unless [`SECRET_OPTION_WORDS`] says otherwise
/// (`aws ... --key-id k`, `--auth-type NONE` are no credentials).
const SECRET_ATTACHED_WORDS: &[&str] = &["auth", "key", "sig", "signature", "sas"];

fn option_name(written: &str) -> String {
    written.trim_start_matches('-').to_ascii_lowercase()
}

fn option_words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
}

/// Does the unlisted long option `written` name a credential? Facts never
/// contain secrets (R01 §1.4): an option no table lists is read
/// conservatively, with at least the rules `NAME=value` scrubbing uses (a
/// name ending in `key` is a credential, as `AUTH_KEY=` is).
fn generic_secret_long(written: &str) -> bool {
    let name = option_name(written);
    GENERIC_SECRET_FLAGS.contains(&written)
        || looks_secret(written)
        || mask::looks_secret_arg(&name)
        || (name.ends_with("key") && name != "key")
        || option_words(&name).any(|w| SECRET_OPTION_WORDS.contains(&w))
}

/// [`generic_secret_long`] for the attached form `--k=v`, whose value was
/// not recorded before R23: also any name with a word like `auth`, `key`
/// or `sig` (`--basic-auth=u:p`, `--key=…`, `--sig=…`).
fn generic_secret_attached(written: &str) -> bool {
    let name = option_name(written);
    generic_secret_long(written) || option_words(&name).any(|w| SECRET_ATTACHED_WORDS.contains(&w))
}

/// Record one value of the option `key`. `value` `None` is a value only
/// known at run time. `flag` `None` is an option the table does not list
/// as taking a value (`--k=v` of an unknown program, or of an unlisted or
/// optional-value option).
/// `secret` is the caller's reading of an unlisted option's name
/// ([`Table::unlisted_secret`]); it is ignored when `flag` is listed.
fn bind(f: &mut ExecFacts, key: &str, flag: Option<&FlagSpec>, value: Option<&str>, secret: bool) {
    let (shown, masked) = match (value, flag) {
        (None, _) => (RUNTIME_VALUE.to_string(), false),
        (Some(v), Some(flag)) => mask_flag_value(flag, v),
        (Some(_), None) if secret => (REDACTED.to_string(), true),
        (Some(v), None) => mask::scrub_value(v),
    };
    let once = flag.is_some_and(|fl| fl.repeat == Repeat::Last);
    let values = f.flag_values.entry(key.to_string()).or_default();
    if once {
        values.clear();
        f.masked_flags.remove(key);
    }
    if !values.contains(&shown) {
        values.push(shown);
    }
    if masked {
        f.masked_flags.insert(key.to_string());
    }
}

/// Name in `flags` what the word `a` would be as an option (`--x[=v]`, a
/// short cluster), read the pre-R23 way.
fn note_option_spelling(a: &str, f: &mut ExecFacts) {
    if let Some(long) = a.strip_prefix("--") {
        if !long.is_empty() {
            let name = long.split_once('=').map_or(long, |(n, _)| n);
            f.flags.insert(format!("--{name}"));
        }
    } else if is_short_option(a) {
        let mut names = Vec::new();
        legacy_letters(a, &mut names);
        f.flags.extend(names);
    }
}

/// A value option waiting for its value word(s).
struct Pending {
    flag: &'static FlagSpec,
    /// It collects every word up to the next `--option`.
    collects: bool,
}

/// Does a run-time word spell an option (`"--x=$V"`, `--x$V`, a brace
/// word with a `-…` alternative)? A list option ends there.
fn spells_option(w: &Word) -> bool {
    super::option_like_text(w).is_some()
}

/// Fill `flags`, `flag_values`, `masked_flags`, `args`, `dynamic_args`.
pub(crate) fn generic(exec: &Execution, f: &mut ExecFacts) {
    let mut table = Table {
        spec: spec_for(&exec.bin),
        bin: &exec.bin,
        verb: None,
        syntax: syntax(&exec.bin),
    };
    if table.spec.is_some() {
        table.verb = first_positional(&exec.args, &table);
    }
    let t = &table;
    let mut only_pos = false;
    // The word after a generic secret option: recorded as REDACTED.
    let mut redact_next: Option<String> = None;
    let mut pending: Option<Pending> = None;
    for w in &exec.args {
        let lit = w.literal();
        // The value of the option before this word.
        if let Some(p) = pending.take() {
            let ends_list = p.collects
                && match &lit {
                    Some(a) => a.starts_with("--"),
                    None => spells_option(w),
                };
            if !ends_list {
                match &lit {
                    None => f.dynamic_args = true,
                    // `flags` stays an over-approximation, as before R23:
                    // a value that is spelled like an option is still
                    // named there. If the table were wrong about this
                    // option, a rule on an option NAME would otherwise
                    // stop seeing an option the program does read.
                    Some(a) => note_option_spelling(a, f),
                }
                bind(f, p.flag.canonical(), Some(p.flag), lit.as_deref(), false);
                if p.collects {
                    pending = Some(p);
                }
                continue;
            }
        }
        let Some(a) = lit else {
            f.dynamic_args = true;
            redact_next = None;
            if only_pos {
                continue;
            }
            let pre = w.literal_prefix();
            // `"--name=…$X"` is still the option `--name` (R21), with a
            // value only known at run time.
            let named = pre.strip_prefix("--").and_then(|l| l.split_once('='));
            if let Some((name, _)) = named {
                let written = format!("--{name}");
                f.flags.insert(written.clone());
                let key = t.long_key(&written);
                match t.look(&key) {
                    Lookup::Value(flag) | Lookup::Optional(flag) | Lookup::Bool(Some(flag)) => {
                        bind(f, flag.canonical(), Some(flag), None, false);
                    }
                    _ => bind(f, &key, None, None, false),
                }
                continue;
            }
            // `-n"$X"`, `-n$X`: a value shorthand with a run-time rest.
            if is_short_option(&pre) {
                let read = short_word(&pre, t);
                if let Some(flag) = read.pending.or(read.bound.map(|(flag, _)| flag)) {
                    bind(f, flag.canonical(), Some(flag), None, false);
                }
            }
            continue;
        };
        if let Some(flag) = redact_next.take() {
            f.args.push(REDACTED.to_string());
            f.masked_flags.insert(flag);
            continue;
        }
        if only_pos {
            f.args.push(scrub(&a));
            continue;
        }
        if a == "--" {
            only_pos = true;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            let written = format!("--{name}");
            f.flags.insert(written.clone());
            let key = t.long_key(&written);
            match (t.look(&key), inline) {
                (Lookup::Value(flag) | Lookup::Optional(flag), Some(v)) => {
                    bind(f, flag.canonical(), Some(flag), Some(v), false);
                }
                (Lookup::Value(flag), None) => {
                    pending = Some(Pending {
                        flag,
                        collects: t.collects(flag),
                    });
                }
                // An option listed without a value, given one
                // (`--color=auto`, an optional value): the table says it
                // is no credential.
                (Lookup::Bool(Some(flag)), Some(v)) => {
                    bind(f, flag.canonical(), Some(flag), Some(v), false);
                }
                (Lookup::Bool(None) | Lookup::Unknown, Some(v)) => {
                    bind(f, &key, None, Some(v), t.unlisted_secret(&key, true));
                }
                (Lookup::Bool(_) | Lookup::Optional(_), None) => {}
                // The next word may be this option's value: masked when
                // the name reads as a credential, as the attached form is.
                (Lookup::Unknown, None) => {
                    if t.unlisted_secret(&key, false) {
                        redact_next = Some(written);
                    }
                }
            }
        } else if is_short_option(&a) {
            let read = short_word(&a, t);
            f.flags.extend(read.names);
            if let Some((flag, value)) = read.bound {
                bind(f, flag.canonical(), Some(flag), Some(&value), false);
            }
            if let Some(flag) = read.pending {
                pending = Some(Pending {
                    flag,
                    collects: t.collects(flag),
                });
            }
            redact_next = read.redact_next;
        } else {
            f.args.push(scrub(&a));
        }
    }
    for v in f.opts.values_mut() {
        *v = scrub(v);
    }
}
