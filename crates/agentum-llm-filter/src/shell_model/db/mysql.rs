//! mysql / mariadb model (spec R01 section 2.6).

use super::args::{self, Spec};
use super::conn;
use super::sql::{self, Dialect};
use super::{DbFacts, DbInput, READ, WRITE};

pub(super) const SPEC: Spec = Spec {
    short_val: "hPuDSe",
    short_attached: "p",
    long_val: &[
        "--host",
        "--port",
        "--user",
        "--database",
        "--socket",
        "--execute",
        "--defaults-file",
        "--defaults-extra-file",
        "--defaults-group-suffix",
        "--login-path",
        "--tee",
        "--prompt",
        "--delimiter",
        "--init-command",
        "--init-command-add",
        "--default-character-set",
        "--character-sets-dir",
        "--ssl-ca",
        "--ssl-capath",
        "--ssl-cert",
        "--ssl-cipher",
        "--ssl-key",
        "--ssl-crl",
        "--ssl-crlpath",
        "--ssl-mode",
        "--tls-version",
        "--tls-ciphersuites",
        "--protocol",
        "--connect-timeout",
        "--max-allowed-packet",
        "--net-buffer-length",
        "--select-limit",
        "--max-join-size",
        "--histignore",
        "--plugin-dir",
        "--default-auth",
        "--bind-address",
        "--server-public-key-path",
        "--compression-algorithms",
        "--zstd-compression-level",
    ],
    maybe_val: &[],
    cluster: true,
    abbrev: &[
        "--host",
        "--port",
        "--socket",
        "--database",
        "--protocol",
        "--execute",
        "--init-command",
        "--init-command-add",
        "--defaults-file",
        "--defaults-extra-file",
        "--defaults-group-suffix",
        "--login-path",
        "--tee",
        "--pager",
        "--delimiter",
    ],
    underscore: true,
    rewrites: &[
        "--loose-",
        "--skip-",
        "--enable-",
        "--disable-",
        "--maximum-",
    ],
};

pub(super) fn classify(input: &DbInput<'_>) -> DbFacts {
    let mut f = DbFacts::new("mysql");
    let parsed = args::parse(input, &SPEC);
    f.option_findings(&parsed);
    let mut scope = super::ScopeOptions::default();

    let mut hosts: Vec<String> = Vec::new();
    // A host only known at run time.
    let mut dynamic_host = false;
    let mut port: Option<String> = None;
    let mut delimiter = String::from(";");
    let mut codes: Vec<Option<String>> = Vec::new();
    let mut execute = false;

    for o in &parsed.opts {
        match o.name.as_str() {
            "-e" | "--execute" => {
                execute = true;
                codes.push(o.lit().map(str::to_string));
            }
            "--init-command" | "--init-command-add" => codes.push(o.lit().map(str::to_string)),
            "-h" | "--host" => {
                scope.note(&mut f, "--host", o.lit());
                match o.lit() {
                    Some(h) => hosts.extend(conn::host_list(h)),
                    None => dynamic_host = true,
                }
            }
            "-P" | "--port" => {
                scope.note(&mut f, "--port", o.lit());
                port = o.lit().map(str::to_string);
            }
            "-S" | "--socket" => {
                scope.note(&mut f, "--socket", o.lit());
                match o.lit() {
                    Some(p) => hosts.push(format!("unix:{p}")),
                    None => dynamic_host = true,
                }
            }
            "-D" | "--database" => {
                scope.note(&mut f, "--database", o.lit());
                f.database(o.lit().unwrap_or(super::DYNAMIC));
            }
            "--defaults-file" | "--defaults-extra-file" => {
                if let Some(p) = o.lit() {
                    f.file_read(p);
                }
            }
            "--tee" => {
                if let Some(p) = o.lit() {
                    f.file_write(p);
                }
            }
            "--pager" => {
                // The pager is a local command line.
                f.client_escape = true;
                f.unknown();
            }
            "--delimiter" => {
                if let Some(d) = o.lit() {
                    if !d.is_empty() {
                        delimiter = d.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    for (idx, p) in parsed.positionals.iter().enumerate() {
        match p {
            Some(db) if idx == 0 => f.database(db),
            Some(_) => {}
            None if idx == 0 => f.database(super::DYNAMIC),
            None => f.unknown(),
        }
    }
    for h in conn::apply_port(hosts, port.as_deref()) {
        f.host(&h);
    }
    if dynamic_host {
        f.host(super::DYNAMIC);
    }

    for code in &codes {
        match code {
            Some(s) => sql::analyze_text(Dialect::MySql, s, &mut f, &delimiter),
            None => f.unknown(),
        }
    }
    if !execute {
        match input.stdin_code {
            Some(code) => sql::analyze_text(Dialect::MySql, code, &mut f, &delimiter),
            None => f.no_inline_code(),
        }
    }
    f
}

fn first_arg(args: &str) -> String {
    let t = args.trim().trim_end_matches(';').trim();
    let mut chars = t.chars();
    match chars.next() {
        Some(q) if q == '\'' || q == '"' || q == '`' => {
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

/// Classify one mysql client command (`raw` is the rest of the line,
/// starting at the command word or at `\x`).
pub(super) fn client_cmd(raw: &str, f: &mut DbFacts) {
    let t = raw.trim();
    let (name, args): (String, &str) = if let Some(rest) = t.strip_prefix('\\') {
        let mut it = rest.chars();
        match it.next() {
            Some(c) => (format!("\\{c}"), it.as_str().trim()),
            None => (String::from("\\"), ""),
        }
    } else {
        let end = t
            .find(|c: char| c.is_whitespace() || c == ';')
            .unwrap_or(t.len());
        (t[..end].to_ascii_lowercase(), t[end..].trim())
    };
    f.op(&name);
    match name.as_str() {
        "system" | "\\!" | "edit" | "\\e" | "pager" | "\\P" => {
            f.client_escape = true;
            f.unknown();
        }
        "source" | "\\." => {
            f.client_escape = true;
            f.unknown();
            f.file_exec(&first_arg(args));
        }
        "tee" | "\\T" => {
            f.client_escape = true;
            f.class(WRITE);
            f.file_write(&first_arg(args));
        }
        "connect" | "\\r" => {
            f.client_escape = true;
            f.unknown();
            let mut it = args.trim_end_matches(';').split_whitespace();
            if let Some(db) = it.next() {
                f.database(db);
            }
            if let Some(h) = it.next() {
                f.host(h);
            }
        }
        "\\u" => {
            f.class(READ);
            f.database(&first_arg(args));
        }
        "nopager" | "\\n" | "notee" | "\\t" | "charset" | "\\C" | "delimiter" | "\\d" | "go"
        | "ego" | "help" | "\\h" | "\\?" | "?" | "print" | "\\p" | "prompt" | "\\R" | "quit"
        | "exit" | "\\q" | "rehash" | "\\#" | "resetconnection" | "status" | "\\s" | "warnings"
        | "\\W" | "nowarning" | "\\w" | "clear" | "\\c" | "query_attributes" => {
            f.class(READ);
        }
        _ => f.unknown(),
    }
}
