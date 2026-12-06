//! psql model (spec R01 section 2.6).

use super::args::{self, Spec};
use super::conn;
use super::sql::{self, Dialect};
use super::{DbFacts, DbInput, ADMIN, READ, UNKNOWN, WRITE};

pub(super) const SPEC: Spec = Spec {
    short_val: "hpUdcfvPoLTFR",
    short_attached: "",
    long_val: &[
        "--host",
        "--port",
        "--username",
        "--dbname",
        "--command",
        "--file",
        "--variable",
        "--set",
        "--pset",
        "--output",
        "--log-file",
        "--field-separator",
        "--record-separator",
        "--table-attr",
    ],
    maybe_val: &[],
    cluster: true,
    abbrev: &[
        "--host",
        "--port",
        "--dbname",
        "--command",
        "--file",
        "--output",
        "--log-file",
        "--list",
    ],
    underscore: false,
    rewrites: &[],
};

pub(super) fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut f = DbFacts::new("postgres");
    let parsed = args::parse(input, &SPEC);
    f.option_findings(&parsed);
    let mut scope = super::ScopeOptions::default();

    let mut hosts: Vec<String> = Vec::new();
    // A host / connection string only known at run time.
    let mut dynamic_target = false;
    let mut port: Option<String> = None;
    let mut inline = false;
    let mut list = false;
    let mut script = false;
    let mut stdin_file = false;
    let mut codes: Vec<Option<String>> = Vec::new();

    let target = |s: &str, hosts: &mut Vec<String>, f: &mut DbFacts| {
        let c = conn::parse_pg_target(s);
        hosts.extend(c.hosts);
        if let Some(db) = c.database {
            f.database(&db);
        }
    };

    for o in &parsed.opts {
        match o.name.as_str() {
            "-h" | "--host" => {
                scope.note(&mut f, "--host", o.lit());
                match o.lit() {
                    Some(h) => hosts.extend(conn::host_list(h)),
                    None => dynamic_target = true,
                }
            }
            "-p" | "--port" => {
                scope.note(&mut f, "--port", o.lit());
                port = o.lit().map(str::to_string);
            }
            "-d" | "--dbname" => {
                scope.note(&mut f, "--dbname", o.lit());
                match o.lit() {
                    Some(s) => target(s, &mut hosts, &mut f),
                    None => {
                        // A name, a conninfo string or a URI.
                        dynamic_target = true;
                        f.database(super::DYNAMIC);
                    }
                }
            }
            "-c" | "--command" => {
                inline = true;
                codes.push(o.lit().map(str::to_string));
            }
            "-f" | "--file" => match o.lit() {
                Some("-") => stdin_file = true,
                Some(p) => {
                    script = true;
                    f.file_exec(p);
                    f.unknown();
                }
                None => {
                    script = true;
                    f.unknown();
                }
            },
            "-o" | "--output" | "-L" | "--log-file" => {
                if let Some(p) = o.lit() {
                    f.file_write(p);
                }
            }
            "-l" | "--list" => {
                list = true;
                f.op("\\l");
                f.class(READ);
            }
            _ => {}
        }
    }
    for (idx, p) in parsed.positionals.iter().enumerate() {
        match p {
            Some(s) if idx == 0 => target(s, &mut hosts, &mut f),
            Some(_) => {}
            None if idx == 0 => {
                dynamic_target = true;
                f.database(super::DYNAMIC);
            }
            None if idx < 2 => {}
            None => f.unknown(),
        }
    }
    for h in conn::apply_port(hosts, port.as_deref()) {
        f.host(&h);
    }
    if dynamic_target {
        f.host(super::DYNAMIC);
    }

    for code in codes {
        match code {
            Some(s) => sql::analyze_text(Dialect::Postgres, &s, &mut f, ";"),
            None => f.unknown(),
        }
    }

    let need_stdin = stdin_file || (!inline && !script && !list);
    if need_stdin {
        match input.stdin_code {
            Some(code) => sql::analyze_text(Dialect::Postgres, code, &mut f, ";"),
            None => f.no_inline_code(),
        }
    } else if script && !inline && !list {
        f.interactive = true;
    }
    f
}

/// Split `\name args`.
fn split_name(body: &str) -> (&str, &str) {
    let mut it = body.char_indices();
    let Some((_, first)) = it.next() else {
        return ("", "");
    };
    if !(first.is_alphanumeric() || first == '_') {
        let end = first.len_utf8();
        return (&body[..end], body[end..].trim());
    }
    let mut end = body.len();
    for (i, ch) in body.char_indices() {
        if !(ch.is_alphanumeric() || ch == '_' || ch == '+') {
            end = i;
            break;
        }
    }
    (&body[..end], body[end..].trim())
}

/// Is there a backquote outside single quotes (psql runs it in a shell)?
fn has_backtick(args: &str) -> bool {
    let mut in_single = false;
    for ch in args.chars() {
        match ch {
            '\'' => in_single = !in_single,
            '`' if !in_single => return true,
            _ => {}
        }
    }
    false
}

/// First whitespace-separated token with surrounding quotes removed.
fn first_token(args: &str) -> String {
    let t = args.trim();
    let mut chars = t.chars();
    match chars.next() {
        Some(q) if q == '\'' || q == '"' => {
            let mut out = String::new();
            for ch in chars {
                if ch == q {
                    break;
                }
                out.push(ch);
            }
            out
        }
        _ => t.split_whitespace().next().unwrap_or("").to_string(),
    }
}

fn escape_unknown(f: &mut DbFacts) {
    f.client_escape = true;
    f.unknown();
}

/// Classify one psql backslash meta command (`raw` starts with `\`).
pub(super) fn meta(raw: &str, f: &mut DbFacts) {
    let body = raw.strip_prefix('\\').unwrap_or(raw);
    let (name, args) = split_name(body);
    let base = name.trim_end_matches('+');
    f.op(&format!("\\{base}"));
    if has_backtick(args) {
        // The argument is run in a shell: nothing else matters.
        escape_unknown(f);
        return;
    }
    match base {
        "!" => escape_unknown(f),
        "copy" => copy_meta(args, f),
        "o" | "out" => {
            if args.is_empty() {
                f.class(READ);
            } else if args.starts_with('|') {
                escape_unknown(f);
            } else {
                f.client_escape = true;
                f.class(WRITE);
                f.file_write(&first_token(args));
            }
        }
        "w" | "write" => {
            f.client_escape = true;
            f.class(WRITE);
            if args.starts_with('|') {
                f.unknown();
            } else {
                f.file_write(&first_token(args));
            }
        }
        "i" | "ir" | "include" | "include_relative" => {
            escape_unknown(f);
            f.file_exec(&first_token(args));
        }
        "gexec" => escape_unknown(f),
        "g" | "gx" => {
            if args.is_empty() {
                f.class(READ);
            } else if args.starts_with('|') || args.starts_with('(') {
                escape_unknown(f);
            } else {
                f.client_escape = true;
                f.class(WRITE);
                f.file_write(&first_token(args));
            }
        }
        "gset" | "gdesc" | "crosstabview" | "watch" => f.class(READ),
        "lo_import" => {
            f.client_escape = true;
            f.class(WRITE);
            f.file_read(&first_token(args));
        }
        "lo_export" => {
            f.client_escape = true;
            f.class(WRITE);
            let mut it = args.split_whitespace();
            let _oid = it.next();
            if let Some(p) = it.next() {
                f.file_write(p.trim_matches(|c| c == '\'' || c == '"'));
            }
        }
        "lo_unlink" => {
            f.client_escape = true;
            f.class(WRITE);
        }
        "lo_list" | "lo_list+" => f.class(READ),
        b if b.starts_with("lo_") => escape_unknown(f),
        "setenv" | "cd" | "e" | "edit" | "ef" | "ev" => escape_unknown(f),
        "password" => {
            f.client_escape = true;
            f.class(ADMIN);
        }
        "c" | "connect" => {
            escape_unknown(f);
            let toks: Vec<&str> = args
                .split_whitespace()
                .filter(|t| !t.starts_with("-reuse-previous"))
                .collect();
            if let Some(first) = toks.first() {
                let c = conn::parse_pg_target(first.trim_matches(|c| c == '\'' || c == '"'));
                for h in c.hosts {
                    f.host(&h);
                }
                if let Some(db) = c.database {
                    f.database(&db);
                }
            }
            if let Some(h) = toks.get(2) {
                match toks.get(3) {
                    Some(p) => f.host(&format!("{h}:{p}")),
                    None => f.host(h),
                }
            }
        }
        "set" => {
            if args.contains(':') {
                escape_unknown(f);
            } else {
                f.class(READ);
            }
        }
        "s" => {
            if args.is_empty() {
                f.class(READ);
            } else {
                f.client_escape = true;
                f.class(WRITE);
                f.file_write(&first_token(args));
            }
        }
        "pset" => {
            let key = args.split_whitespace().next().unwrap_or("");
            if matches!(
                key,
                "" | "format"
                    | "border"
                    | "linestyle"
                    | "expanded"
                    | "x"
                    | "null"
                    | "numericlocale"
                    | "recordsep"
                    | "recordsep_zero"
                    | "fieldsep"
                    | "fieldsep_zero"
                    | "tuples_only"
                    | "t"
                    | "title"
                    | "footer"
                    | "columns"
                    | "unicode_border_linestyle"
                    | "unicode_column_linestyle"
                    | "unicode_header_linestyle"
                    | "xheader_width"
                    | "pager"
                    | "pager_min_lines"
                    | "csv_fieldsep"
                    | "display_true"
                    | "display_false"
                    | "tableattr"
                    | "T"
            ) {
                f.class(READ);
            } else {
                f.unknown();
            }
        }
        "l" | "list" | "conninfo" | "timing" | "x" | "encoding" | "unset" | "echo" | "qecho"
        | "warn" | "if" | "elif" | "else" | "endif" | "q" | "quit" | "?" | "h" | "help"
        | "copyright" | "a" | "t" | "T" | "C" | "f" | "H" | "errverbose" | "sf" | "sv"
        | "prompt" | "r" | "p" | ";" | "z" | "restrict" | "unrestrict" => {
            f.class(READ);
        }
        b if b.starts_with('d') && b.chars().all(|c| c.is_ascii_alphabetic()) => {
            f.class(READ);
        }
        _ => f.class(UNKNOWN),
    }
}

/// `\copy table|(query) FROM|TO 'file' | PROGRAM 'cmd' | STDIN | STDOUT ...`.
fn copy_meta(args: &str, f: &mut DbFacts) {
    f.client_escape = true;
    let ws = sql::words(Dialect::Postgres, args);
    let dir = ws.iter().rev().find(|(w, _)| w == "FROM" || w == "TO");
    let Some((dir_word, pos)) = dir else {
        f.unknown();
        return;
    };
    let rest = args[pos + dir_word.len()..].trim_start();
    let next_word = sql::words(Dialect::Postgres, rest)
        .first()
        .map(|(w, _)| w.clone())
        .unwrap_or_default();
    let quoted = rest.starts_with('\'') || rest.starts_with('"');
    let file = if quoted {
        Some(first_token(rest))
    } else {
        None
    };
    if !quoted && next_word == "PROGRAM" {
        f.add_classes(&[WRITE, UNKNOWN]);
        return;
    }
    if dir_word == "FROM" {
        f.class(WRITE);
        if let Some(p) = file {
            f.file_read(&p);
        }
    } else if let Some(p) = file {
        f.class(WRITE);
        f.file_write(&p);
    } else {
        // TO STDOUT / PSTDOUT: prints to the terminal.
        f.class(READ);
    }
}
