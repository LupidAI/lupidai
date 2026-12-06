//! sqlite3 model (spec R01 section 2.6).

use super::args::{self, Spec};
use super::sql::{self, Dialect};
use super::{DbFacts, DbInput, READ, WRITE};

pub(super) const SPEC: Spec = Spec {
    short_val: "",
    short_attached: "",
    long_val: &[
        "-cmd",
        "--cmd",
        "-init",
        "--init",
        "-separator",
        "--separator",
        "-nullvalue",
        "--nullvalue",
        "-newline",
        "--newline",
        "-mmap",
        "--mmap",
        "-pagecache",
        "--pagecache",
        "-lookaside",
        "--lookaside",
        "-vfs",
        "--vfs",
        "-maxsize",
        "--maxsize",
        "-heap",
        "--heap",
        "-nonce",
        "--nonce",
    ],
    maybe_val: &[],
    cluster: false,
    abbrev: &[],
    underscore: false,
    rewrites: &[],
};

pub(super) fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut f = DbFacts::new("sqlite");
    let parsed = args::parse(input, &SPEC);
    f.option_findings(&parsed);
    let mut inline = false;

    for o in &parsed.opts {
        match o.name.as_str() {
            "-cmd" | "--cmd" => {
                inline = true;
                match o.lit() {
                    Some(s) => sql::analyze_text(Dialect::Sqlite, s, &mut f, ";"),
                    None => f.unknown(),
                }
            }
            "-init" | "--init" => {
                if let Some(p) = o.lit() {
                    f.file_exec(p);
                }
                f.unknown();
            }
            "-A" | "--archive" => {
                f.client_escape = true;
                f.unknown();
            }
            "-interactive" | "--interactive" => f.interactive = true,
            _ => {}
        }
    }
    for (idx, p) in parsed.positionals.iter().enumerate() {
        match (idx, p) {
            (0, Some(path)) => f.database(path),
            (0, None) => {}
            (_, Some(s)) => {
                inline = true;
                sql::analyze_text(Dialect::Sqlite, s, &mut f, ";");
            }
            (_, None) => {
                inline = true;
                f.unknown();
            }
        }
    }
    let sql_args = parsed.positionals.len() > 1;
    if !sql_args {
        match input.stdin_code {
            Some(code) => sql::analyze_text(Dialect::Sqlite, code, &mut f, ";"),
            None => f.no_inline_code(),
        }
    }
    let _ = inline;
    f
}

/// First non-flag token with quotes removed.
fn file_arg(args: &str) -> String {
    for tok in args.split_whitespace() {
        if tok.starts_with('-') {
            continue;
        }
        return tok.trim_matches(|c| c == '\'' || c == '"').to_string();
    }
    String::new()
}

/// Last non-flag token (for `.backup ?DB? FILE`).
fn last_file_arg(args: &str) -> String {
    args.split_whitespace()
        .rfind(|t| !t.starts_with('-'))
        .unwrap_or("")
        .trim_matches(|c| c == '\'' || c == '"')
        .to_string()
}

/// Classify one sqlite3 dot-command (`raw` starts with `.`).
pub(super) fn dot_cmd(raw: &str, f: &mut DbFacts) {
    let t = raw.trim();
    let body = t.strip_prefix('.').unwrap_or(t);
    let end = body.find(char::is_whitespace).unwrap_or(body.len());
    let name = body[..end].to_ascii_lowercase();
    let args = body[end..].trim();
    f.op(&format!(".{name}"));
    match name.as_str() {
        "shell" | "system" | "cd" | "excel" => {
            f.client_escape = true;
            f.unknown();
        }
        "output" | "once" | "log" => {
            let a = file_arg(args);
            let off = args.trim().is_empty()
                || (name != "once" && matches!(a.as_str(), "off" | "stdout" | "stderr"))
                || (name == "output" && a == "stdout");
            if off {
                f.class(READ);
            } else if args.trim_start().starts_with('|') {
                f.client_escape = true;
                f.unknown();
            } else {
                f.client_escape = true;
                f.class(WRITE);
                f.file_write(&a);
            }
        }
        "import" => {
            f.client_escape = true;
            f.class(WRITE);
            f.file_read(&file_arg(args));
        }
        "load" => {
            f.client_escape = true;
            f.unknown();
            f.file_exec(&file_arg(args));
        }
        "save" | "backup" => {
            f.client_escape = true;
            f.class(WRITE);
            f.file_write(&last_file_arg(args));
        }
        "restore" => {
            f.client_escape = true;
            f.class(WRITE);
            f.file_read(&last_file_arg(args));
        }
        "read" => {
            f.client_escape = true;
            f.unknown();
            if !args.starts_with('|') {
                f.file_exec(&file_arg(args));
            }
        }
        "tables" | "indexes" | "indices" | "schema" | "fullschema" | "dump" | "databases"
        | "headers" | "header" | "mode" | "width" | "timer" | "help" | "show" | "stats"
        | "dbinfo" | "lint" | "print" | "echo" | "bail" | "nullvalue" | "separator" | "prompt"
        | "quit" | "exit" | "eqp" | "explain" | "changes" | "limit" | "timeout" | "parameter"
        | "param" | "scanstats" | "binary" | "connection" => f.class(READ),
        _ => f.unknown(),
    }
}
