//! Table-driven tests for the DB-client classifiers.

use super::*;

mod misc;
mod mongo;
mod mysql;
mod postgres;
mod psql_meta;
mod redis;
mod sqlite;

/// Run `classify` with literal args and no stdin.
pub(super) fn run(bin: &str, args: &[&str]) -> DbFacts {
    let a: Vec<ArgLit> = args.iter().map(|s| Some((*s).to_string())).collect();
    classify(&DbInput {
        bin,
        args: &a,
        stdin_code: None,
        stdin_opaque: false,
        runtime_prefixes: &[],
    })
}

/// Run with possibly dynamic args (`None` = runtime expansion).
pub(super) fn run_dyn(bin: &str, args: &[Option<&str>]) -> DbFacts {
    let a: Vec<ArgLit> = args.iter().map(|s| s.map(str::to_string)).collect();
    classify(&DbInput {
        bin,
        args: &a,
        stdin_code: None,
        stdin_opaque: false,
        runtime_prefixes: &[],
    })
}

/// Run with words that are not fully literal given by their literal
/// start: `Err("--command=DROP")` is `"--command=DROP$Z"`, `Err("")` is
/// `"$X"`.
pub(super) fn run_words(bin: &str, args: &[Result<&str, &str>]) -> DbFacts {
    let a: Vec<ArgLit> = args.iter().map(|s| s.ok().map(str::to_string)).collect();
    let pre: Vec<String> = args
        .iter()
        .map(|s| s.err().unwrap_or("").to_string())
        .collect();
    classify(&DbInput {
        bin,
        args: &a,
        stdin_code: None,
        stdin_opaque: false,
        runtime_prefixes: &pre,
    })
}

/// Run with literal stdin (heredoc / echo pipe).
pub(super) fn run_stdin(bin: &str, args: &[&str], stdin: &str) -> DbFacts {
    let a: Vec<ArgLit> = args.iter().map(|s| Some((*s).to_string())).collect();
    classify(&DbInput {
        bin,
        args: &a,
        stdin_code: Some(stdin),
        stdin_opaque: false,
        runtime_prefixes: &[],
    })
}

/// Run with opaque stdin (pipe from a command / file redirect).
pub(super) fn run_opaque(bin: &str, args: &[&str]) -> DbFacts {
    let a: Vec<ArgLit> = args.iter().map(|s| Some((*s).to_string())).collect();
    classify(&DbInput {
        bin,
        args: &a,
        stdin_code: None,
        stdin_opaque: true,
        runtime_prefixes: &[],
    })
}

/// Sorted class list.
pub(super) fn cls(f: &DbFacts) -> Vec<&str> {
    f.classes.iter().map(String::as_str).collect()
}

/// Assert `classes` equals `expected` exactly (order independent).
#[track_caller]
pub(super) fn assert_classes(f: &DbFacts, expected: &[&str], ctx: &str) {
    let mut e: Vec<&str> = expected.to_vec();
    e.sort_unstable();
    assert_eq!(cls(f), e, "{ctx}\nfacts: {f:#?}");
}

/// Facts serialised as JSON (to prove no secret leaks anywhere).
pub(super) fn json(f: &DbFacts) -> String {
    format!("{f:?}")
}

/// Every class must be in the contract's vocabulary and the set non-empty.
#[track_caller]
pub(super) fn assert_vocab(f: &DbFacts) {
    assert!(!f.classes.is_empty(), "empty classes: {f:#?}");
    for c in &f.classes {
        assert!(
            matches!(
                c.as_str(),
                "read" | "write" | "admin" | "unknown" | "sensitive"
            ),
            "bad class {c}"
        );
    }
}

/// Collect a mismatch instead of panicking so a table reports every failure.
pub(super) fn expect(f: &DbFacts, want: &[&str], ctx: &str, fails: &mut Vec<String>) {
    let mut e: Vec<&str> = want.to_vec();
    e.sort_unstable();
    if cls(f) != e {
        fails.push(format!("{ctx}\n    want {e:?}\n    got  {:?}", cls(f)));
    }
    if f.classes.is_empty() {
        fails.push(format!("{ctx}: empty classes"));
    }
}

/// Panic with every collected mismatch.
#[track_caller]
pub(super) fn done(fails: Vec<String>) {
    assert!(
        fails.is_empty(),
        "{} failures:\n{}",
        fails.len(),
        fails.join("\n")
    );
}
