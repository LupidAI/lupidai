//! Minimal getopt-style argv splitter shared by the DB-client models.
//!
//! # Words that are not fully literal (R21)
//!
//! The program sees the expanded word, so `"--command=DROP …$Z"` and
//! `"-cDROP …$Z"` are options to it. The splitter reads the literal start
//! of such a word ([`super::DbInput::runtime_prefixes`]):
//!
//! | Word | Reading |
//! |---|---|
//! | `--name=<run-time>`, a value letter with a run-time rest (`-c…$X`) | the option, with a value that cannot be seen (`Some(None)`) |
//! | `--nam<run-time>`, `-<run-time>` | [`Parsed::ambiguous`] |
//! | a word that starts at run time (`"$X"`), before `--` and not the value of a value option | a positional, and [`Parsed::maybe_option`] (it may be `-c…`, `--file=…` or `--`) |
//! | a word with a literal start that is not `-` | a positional |
//!
//! A literal word taken as the VALUE of an option but spelled like an
//! option (`--host --eval …`) is reported too: if the arity table were
//! wrong for that option, an option the model reads would be hidden.

use super::{ArgLit, DbInput};

/// Describes which options take values for one program.
#[derive(Debug, Default)]
pub(super) struct Spec {
    /// Single-dash letters that take a value (attached or next word).
    /// Only meaningful when `cluster` is true.
    pub short_val: &'static str,
    /// Single-dash letters whose value is only ever attached (`-pSECRET`).
    pub short_attached: &'static str,
    /// Option names that take a value (`--host`, or `-u` when not clustering).
    pub long_val: &'static [&'static str],
    /// Option names that take the next word as value only if it does not
    /// start with `-` (`mongosh -p [password]`).
    pub maybe_val: &'static [&'static str],
    /// Allow `-abc` clusters of single-letter flags.
    pub cluster: bool,
    /// The long options the model reads, for a program that accepts a
    /// unique prefix of a long option (getopt_long, my_getopt); empty for
    /// a program that does not.
    pub abbrev: &'static [&'static str],
    /// The program reads `_` in a long option name as `-` (my_getopt).
    pub underscore: bool,
    /// Prefixes the program strips from a long option name before looking
    /// it up (`--loose-`, `--skip-`, …; my_getopt).
    pub rewrites: &'static [&'static str],
}

/// Is `v` (a word taken as an option's value) spelled like an option:
/// `-x…` / `--x…` with a letter after the dashes?
fn spelled_like_option(v: &str) -> bool {
    let rest = v.strip_prefix("--").or_else(|| v.strip_prefix('-'));
    rest.and_then(|r| r.chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

/// The option-name part of the literal start of a run-time word
/// (`--comm` of `--comm$X`), for a finding: never a value.
fn name_part(pre: &str) -> String {
    pre.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

/// One parsed option occurrence.
#[derive(Debug, Clone)]
pub(super) struct Opt {
    /// As written: `-c`, `--command`.
    pub name: String,
    /// `None`: no value. `Some(None)`: a value we cannot see.
    pub value: Option<ArgLit>,
}

impl Opt {
    /// The literal value, if there is one.
    pub fn lit(&self) -> Option<&str> {
        match &self.value {
            Some(Some(s)) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Result of [`parse`].
#[derive(Debug, Default)]
pub(super) struct Parsed {
    pub opts: Vec<Opt>,
    pub positionals: Vec<ArgLit>,
    /// Options, as written, the model cannot pin to one meaning (R21): an
    /// abbreviated or rewritten spelling of an option it reads, an option
    /// whose name is only complete at run time, and an option whose value
    /// word is spelled like an option.
    pub ambiguous: Vec<String>,
    /// A word that starts at run time stands where the program reads
    /// options: it may be one (R21).
    pub maybe_option: bool,
}

/// Is `name` (`--ho`, already `_`-normalised) another spelling of one of
/// the options in `spec.abbrev`: a strict prefix of one, or one behind a
/// rewrite prefix (`--loose-host`, `--skip-pager`)?
fn other_spelling(name: &str, spec: &Spec) -> bool {
    if spec.abbrev.is_empty() || name.len() <= 2 {
        return false;
    }
    let exact = |n: &str| {
        spec.abbrev.contains(&n) || spec.long_val.contains(&n) || spec.maybe_val.contains(&n)
    };
    let prefix_of_known = |n: &str| spec.abbrev.iter().any(|k| k.starts_with(n));
    if !exact(name) && prefix_of_known(name) {
        return true;
    }
    spec.rewrites.iter().any(|r| {
        name.strip_prefix(r)
            .is_some_and(|rest| !rest.is_empty() && prefix_of_known(&format!("--{rest}")))
    })
}

/// A word that is not fully literal, where the program reads options;
/// `pre` is its literal start.
fn run_time_word(pre: &str, spec: &Spec, out: &mut Parsed) {
    if pre.is_empty() {
        out.maybe_option = true;
        out.positionals.push(None);
        return;
    }
    if !pre.starts_with('-') {
        out.positionals.push(None);
        return;
    }
    if let Some(long) = pre.strip_prefix("--") {
        match long.split_once('=') {
            Some((n, _)) => {
                let name = format!("--{n}");
                let name = if spec.underscore {
                    name.replace('_', "-")
                } else {
                    name
                };
                if other_spelling(&name, spec) {
                    out.ambiguous.push(name.clone());
                }
                out.opts.push(Opt {
                    name,
                    value: Some(None),
                });
            }
            // `--comm$X`: the name is only complete at run time.
            None => out.ambiguous.push(name_part(pre)),
        }
        return;
    }
    if spec.cluster {
        for c in pre.chars().skip(1) {
            let name = format!("-{c}");
            if spec.short_val.contains(c) || spec.short_attached.contains(c) {
                // `-cDROP …$X`: the rest of the word is the value.
                out.opts.push(Opt {
                    name,
                    value: Some(None),
                });
                return;
            }
            out.opts.push(Opt { name, value: None });
        }
    }
    // `-$X`, `-A$X`, `-cmd$X`: more of the option follows at run time.
    out.ambiguous.push(name_part(pre));
}

/// The value word of the value option `name`: the next word, whatever it
/// is (getopt). A literal one spelled like an option is reported.
fn take_value(args: &[ArgLit], i: &mut usize, name: &str, out: &mut Parsed) -> ArgLit {
    let value = args.get(*i).cloned().unwrap_or(None);
    *i += 1;
    if value.as_deref().is_some_and(spelled_like_option) {
        out.ambiguous.push(name.to_string());
    }
    value
}

/// The value word of an option that takes the next word only when it is
/// not an option (`mongosh --host [arg]`): `None` when it is not taken.
fn take_optional_value(input: &DbInput<'_>, i: &mut usize, out: &mut Parsed) -> Option<ArgLit> {
    let take = match input.args.get(*i)? {
        Some(next) => !next.starts_with('-'),
        None => {
            let pre = input.runtime_prefix(*i);
            if pre.is_empty() {
                // It may be the value or an option.
                out.maybe_option = true;
            }
            !pre.starts_with('-')
        }
    };
    if !take {
        return None;
    }
    let value = input.args.get(*i).cloned().unwrap_or(None);
    *i += 1;
    Some(value)
}

pub(super) fn parse(input: &DbInput<'_>, spec: &Spec) -> Parsed {
    let args = input.args;
    let mut out = Parsed::default();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let cur = &args[i];
        i += 1;
        let Some(a) = cur else {
            if only_positional {
                out.positionals.push(None);
            } else {
                run_time_word(input.runtime_prefix(i - 1), spec, &mut out);
            }
            continue;
        };
        if only_positional || a == "-" || !a.starts_with('-') {
            out.positionals.push(Some(a.clone()));
            continue;
        }
        if a == "--" {
            only_positional = true;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (a.clone(), None),
            };
            let name = if spec.underscore {
                name.replace('_', "-")
            } else {
                name
            };
            if other_spelling(&name, spec) {
                out.ambiguous.push(name.clone());
            }
            if let Some(v) = attached {
                out.opts.push(Opt {
                    name,
                    value: Some(Some(v)),
                });
            } else if spec.long_val.contains(&name.as_str()) {
                let value = take_value(args, &mut i, &name, &mut out);
                out.opts.push(Opt {
                    name,
                    value: Some(value),
                });
            } else if spec.maybe_val.contains(&name.as_str()) {
                let value = take_optional_value(input, &mut i, &mut out);
                out.opts.push(Opt { name, value });
            } else {
                out.opts.push(Opt { name, value: None });
            }
            continue;
        }
        // Single dash.
        if !spec.cluster {
            if spec.long_val.contains(&a.as_str()) {
                let value = take_value(args, &mut i, a, &mut out);
                out.opts.push(Opt {
                    name: a.clone(),
                    value: Some(value),
                });
            } else if spec.maybe_val.contains(&a.as_str()) {
                let value = take_optional_value(input, &mut i, &mut out);
                out.opts.push(Opt {
                    name: a.clone(),
                    value,
                });
            } else {
                out.opts.push(Opt {
                    name: a.clone(),
                    value: None,
                });
            }
            continue;
        }
        let chars: Vec<char> = a.chars().skip(1).collect();
        let mut k = 0;
        while k < chars.len() {
            let c = chars[k];
            let name = format!("-{c}");
            let rest: String = chars[k + 1..].iter().collect();
            if spec.short_val.contains(c) {
                if rest.is_empty() {
                    let value = take_value(args, &mut i, &name, &mut out);
                    out.opts.push(Opt {
                        name,
                        value: Some(value),
                    });
                } else {
                    out.opts.push(Opt {
                        name,
                        value: Some(Some(rest)),
                    });
                }
                break;
            } else if spec.short_attached.contains(c) {
                let value = if rest.is_empty() {
                    None
                } else {
                    Some(Some(rest))
                };
                out.opts.push(Opt { name, value });
                break;
            }
            out.opts.push(Opt { name, value: None });
            k += 1;
        }
    }
    out
}
