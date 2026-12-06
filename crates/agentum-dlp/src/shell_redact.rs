//! Task B fix I2 (round 2): shell-aware credential masking for audited shell
//! commands, operating on whole shell WORDS.
//!
//! The DLP pattern pack finds well-shaped secrets (GitHub / AWS / bearer
//! tokens, …) but not credentials whose shape is only given by their position
//! on a command line: `mysql -pHunter2!`, `curl -u admin:Passw0rd`,
//! `sshpass -p pw`, `https://user:pw@host`, `PGPASSWORD=pw psql`,
//! `--password=pw`, `-H 'Authorization: …'`. This pass runs BEFORE the DLP
//! pass.
//!
//! The command is split into shell words with a minimal quote-aware splitter
//! (`'…'`, `"…"` with `\` escapes, `\x` outside quotes; unquoted whitespace
//! and `;|&()<>` end a word). Masking always covers the WHOLE remainder of a
//! word — every adjacent quoted / unquoted fragment that forms the same shell
//! word — so `-p'Hun'ter2!` cannot leak `ter2!`. All flag matching is
//! case-insensitive. Rules (first match wins per word):
//!
//! - word contains URL userinfo `user:pass@` (with or without `scheme://`)
//!   ⇒ whole word masked;
//! - `NAME=value` with NAME ~ /PASS|TOKEN|SECRET|KEY|CRED/i ⇒ value masked;
//! - credential long flags (`--password`, `--token`, `--client-secret`,
//!   `--secret`, `--api-key`, `--auth*`, `--private-key`, `--credential*`, …;
//!   `-`/`_` interchangeable, prefix match): `--flag=v` ⇒ v masked, bare
//!   `--flag` ⇒ the NEXT word masked;
//! - user flags (`-u`, `--user`, `--proxy-user`, attached / `=` / next word):
//!   a value containing `:` keeps `user:` and masks the rest;
//! - header flags (`-H`, `--header`; attached / `=` / next word): a
//!   credential-bearing header name (Authorization, Cookie, names containing
//!   token/secret/key/auth/pass/cred/session) keeps `Name:` and masks the rest
//!   of the word — and the next word too when nothing follows the colon;
//! - mysql-family `-p<v>`, `sshpass -p[ ]v`, mongo-shell `-p[ ]v` and
//!   redis-family `-a[ ]v` ⇒ v masked.
//!
//! Over-masking is accepted; under-masking is not. Fail-closed: an
//! unterminated quote / trailing backslash returns `None` and the caller must
//! not emit the command.
//!
//! R97: lives in the neutral `agentum-dlp` crate (moved from
//! `agentum-mitm-core`) so the endpoint shield-proxy masks at capture time and
//! central `endpoint_logs` ingest re-masks stored copies (defense in depth
//! against older / misbehaving engines). Both entry points are idempotent on
//! already-masked text.

/// Replacement for a masked credential value.
pub const MARKER: &str = "[REDACTED:credential]";

/// One lexical token of the command.
struct Tok {
    /// Byte range of the token in the original text.
    start: usize,
    end: usize,
    /// Unquoted value (words only).
    value: String,
    /// `true` for a shell word, `false` for an operator run (`;`, `|`, …).
    word: bool,
}

fn is_op(c: char) -> bool {
    matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>')
}

/// How [`tokenize_with`] treats quotes and backslashes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    /// Shell semantics; an unterminated quote / trailing `\` ⇒ `None`.
    Strict,
    /// R92 (prose): shell semantics, but an unterminated quote or a trailing
    /// `\` is a literal character (apostrophes in English text), and a
    /// newline ends the command segment.
    Lenient,
    /// R92 (prose): quotes and `\` are literal characters; words split on
    /// whitespace and operators only, leading/trailing quote and backtick
    /// characters are trimmed from the word value, and a newline ends the
    /// command segment. Catches credentials that a prose apostrophe pair
    /// (`don't … it's`) would otherwise fuse into one quoted word.
    Literal,
}

/// Quote-aware split into words and operator tokens. `None` on an
/// unterminated quote or trailing backslash.
fn tokenize(text: &str) -> Option<Vec<Tok>> {
    tokenize_with(text, Lex::Strict)
}

/// Index (into `chars`) of the quote closing the one opened at `open`,
/// honouring `\` escapes inside `"…"`. `None` when unterminated.
fn find_close(chars: &[(usize, char)], open: usize, q: char) -> Option<usize> {
    let mut k = open + 1;
    while let Some(&(_, c)) = chars.get(k) {
        if c == q {
            return Some(k);
        }
        k += if q == '"' && c == '\\' { 2 } else { 1 };
    }
    None
}

/// Split `text` into words and operator tokens according to `lex`. Only
/// [`Lex::Strict`] can return `None`.
fn tokenize_with(text: &str, lex: Lex) -> Option<Vec<Tok>> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    // Byte offset where char `k` starts (== where char `k - 1` ends).
    let byte_at = |k: usize| chars.get(k).map_or(text.len(), |&(b, _)| b);
    let mut toks = Vec::new();
    let mut i = 0usize;
    while let Some(&(start, c)) = chars.get(i) {
        let seg_break = lex != Lex::Strict && c == '\n';
        if c.is_whitespace() && !seg_break {
            i += 1;
            continue;
        }
        if seg_break || is_op(c) {
            let mut j = i + 1;
            if !seg_break {
                while chars.get(j).is_some_and(|&(_, d)| is_op(d)) {
                    j += 1;
                }
            }
            toks.push(Tok {
                start,
                end: byte_at(j),
                value: String::new(),
                word: false,
            });
            i = j;
            continue;
        }
        let mut value = String::new();
        let mut j = i;
        while let Some(&(_, d)) = chars.get(j) {
            if d.is_whitespace() || is_op(d) {
                break;
            }
            if lex == Lex::Literal {
                value.push(d);
                j += 1;
                continue;
            }
            match d {
                '\'' | '"' => match find_close(&chars, j, d) {
                    Some(close) => {
                        let mut k = j + 1;
                        while k < close {
                            let Some(&(_, e)) = chars.get(k) else { break };
                            if d == '"' && e == '\\' {
                                // The closing `"` (required) bounds `k`.
                                if let Some(&(_, e2)) = chars.get(k + 1) {
                                    value.push(e2);
                                }
                                k += 2;
                                continue;
                            }
                            value.push(e);
                            k += 1;
                        }
                        j = close + 1;
                    }
                    None if lex == Lex::Lenient => {
                        value.push(d);
                        j += 1;
                    }
                    None => return None,
                },
                '\\' => match chars.get(j + 1) {
                    Some(&(_, e)) => {
                        value.push(e);
                        j += 2;
                    }
                    None if lex == Lex::Lenient => {
                        value.push(d);
                        j += 1;
                    }
                    None => return None,
                },
                _ => {
                    value.push(d);
                    j += 1;
                }
            }
        }
        if lex == Lex::Literal {
            value = value
                .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
                .to_string();
        }
        toks.push(Tok {
            start,
            end: byte_at(j),
            value,
            word: true,
        });
        i = j;
    }
    Some(toks)
}

const CRED_LONG_FLAGS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "token",
    "access-token",
    "auth-token",
    "client-secret",
    "secret",
    "api-key",
    "apikey",
    "auth",
    "private-key",
    "credential",
    "key",
];
const USER_FLAGS: &[&str] = &["-u", "--user", "--proxy-user"];
const HEADER_FLAGS: &[&str] = &["-h", "--header"];
const MYSQL_FAMILY: &[&str] = &[
    "mysql",
    "mysqladmin",
    "mysqldump",
    "mysqlimport",
    "mysqlshow",
    "mysqlcheck",
    "mysqlpump",
    "mariadb",
    "mariadb-dump",
];
/// R01: redis-family clients take the password as `-a PW` / `-aPW`.
const REDIS_FAMILY: &[&str] = &["redis-cli", "valkey-cli", "keydb-cli"];
/// R01: mongo shells take the password as `-p PW` / `-pPW` (`--port` is the
/// port).
const MONGO_FAMILY: &[&str] = &["mongosh", "mongo"];
const CRED_NAME_PARTS: &[&str] = &["pass", "token", "secret", "key", "cred"];

/// `--flag` canonicalized: lower-case, `_`→`-`.
fn canon(s: &str) -> String {
    s.to_ascii_lowercase().replace('_', "-")
}

fn is_cred_long_flag(name: &str) -> bool {
    // `name` is canonical and starts with `--`.
    let bare = name.trim_start_matches('-');
    name.starts_with("--") && CRED_LONG_FLAGS.iter().any(|f| bare.starts_with(f))
}

fn is_credential_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(
        n.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) || ["token", "secret", "key", "auth", "pass", "cred", "session"]
        .iter()
        .any(|k| n.contains(k))
}

/// "Via" markers of the R01 shell sub-action grammar (`tool:<t>:@ssm:<bin>`,
/// `tool:<t>:@ssh:<bin>`, `tool:<t>:@kexec:<bin>`, `tool:<t>:@container:<bin>`,
/// `tool:<t>:@unanalyzable`), spelled without the leading `@`. The grammar
/// lives in `agentum-authz-core` (`entities.rs`: `shell_sub_action_ancestors`
/// and `UNANALYZABLE_SEGMENT`); this neutral crate cannot depend on it, so the
/// list is duplicated here. Keep it in sync when a via is added.
const ACTION_VIA_MARKERS: &[&str] = &["ssm", "ssh", "kexec", "container", "unanalyzable"];

/// `true` when the `@` that follows `before` is the `@<via>` segment of an
/// action id (`tool:bash:@ssm:mongosh`) rather than a userinfo separator.
/// Both sides must fit the grammar:
/// - `after` starts with one of [`ACTION_VIA_MARKERS`] that ends the word or
///   is followed by `:`, a quote, `,` or a closing bracket (so
///   `u:p@ssm.example.com`, `u:p@ssm-1`, `u:p:@ssh_host` and `u:p:@ssh/x`
///   stay userinfo);
/// - `before` ends in `tool:<tool>:` plus any earlier `@<via>:` segments, and
///   that `tool:` starts the word or follows whitespace, a quote, `(`, `[`,
///   `{`, `,`, `=` or a Cedar `::` (so `postgres://admin:S3cret:@ssh` and
///   `u:p:@ssm` stay userinfo).
fn is_action_via_at(before: &str, after: &str) -> bool {
    let marker = ACTION_VIA_MARKERS.iter().any(|m| {
        after.strip_prefix(m).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|c| matches!(c, ':' | '"' | '\'' | '`' | ',' | ')' | ']' | '}'))
        })
    });
    marker && is_action_id_prefix(before)
}

/// `true` when `s` ends in `tool:<tool>:` followed by zero or more
/// `@<via>:` segments, and the `tool:` sits on a word boundary (see
/// [`is_action_via_at`]).
fn is_action_id_prefix(s: &str) -> bool {
    let mut s = s;
    // Earlier via segments of a chained id (`tool:bash:@ssm:@ssh:df`).
    while let Some(rest) = ACTION_VIA_MARKERS
        .iter()
        .find_map(|m| s.strip_suffix(':')?.strip_suffix(m)?.strip_suffix('@'))
    {
        s = rest;
    }
    let Some(s) = s.strip_suffix(':') else {
        return false;
    };
    let head =
        s.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if head.len() == s.len() {
        return false;
    }
    let Some(lead) = head.strip_suffix("tool:") else {
        return false;
    };
    lead.is_empty()
        || lead.ends_with("::")
        || lead.ends_with(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | '[' | '{' | ',' | '=')
        })
}

/// `user:pass@` anywhere in the word (scheme optional). Each `@` is judged on
/// its own; an action-id `@<via>` segment is not userinfo.
fn has_userinfo(v: &str) -> bool {
    v.char_indices().filter(|&(_, c)| c == '@').any(|(at, _)| {
        let before = &v[..at];
        if is_action_via_at(before, &v[at + 1..]) {
            return false;
        }
        // The userinfo segment starts after the last `/` (or `//`) / start.
        let seg = before.rsplit(['/', ' ']).next().unwrap_or(before);
        match seg.split_once(':') {
            Some((u, p)) => !u.is_empty() && !p.is_empty(),
            None => false,
        }
    })
}

/// Mask the credential part of a header value (`Name: value`). Returns
/// `Some((replacement, mask_next))` when the header is credential-bearing.
fn mask_header(prefix: &str, hv: &str) -> Option<(String, bool)> {
    let (name, rest) = hv.split_once(':')?;
    if !is_credential_header(name) {
        return None;
    }
    let empty = rest.trim().is_empty();
    Some((format!("{prefix}{}:{MARKER}", name.trim()), empty))
}

/// Short flags that may carry a credential value in the next argument.
const CRED_SHORT_FLAGS: &[&str] = &["-p", "-u", "-h"];

/// `true` when the word's (unquoted) value is a credential flag followed by
/// whitespace and more text — the flag and its value were fused into one
/// shell word. Over-matches by design (any credential-ish flag head).
fn is_fused_credential_flag(v: &str) -> bool {
    let Some((head, rest)) = v.split_once(char::is_whitespace) else {
        return false;
    };
    if rest.trim().is_empty() {
        return false;
    }
    let head = canon(head.split_once('=').map_or(head, |(f, _)| f));
    is_cred_long_flag(&head)
        || USER_FLAGS.contains(&head.as_str())
        || HEADER_FLAGS.contains(&head.as_str())
        || CRED_SHORT_FLAGS.contains(&head.as_str())
}

/// Mask `user:pass` (keep `user:`). `None` when there is no colon.
fn mask_user(prefix: &str, v: &str) -> Option<String> {
    let (user, _) = v.split_once(':')?;
    Some(format!("{prefix}{user}:{MARKER}"))
}

/// Mask command-line credentials in `text`. `None` ⇒ the command could not be
/// tokenized; the caller must fail closed (emit nothing of the command).
pub fn mask_shell_credentials(text: &str) -> Option<String> {
    let toks = tokenize(text)?;
    mask_tokens(text, &toks, false)
}

/// R92 — mask command-line credential shapes embedded in free-form prompt /
/// message text (e.g. "run this: `mysql -u root -pHunter2!`"). Returns the
/// masked text and whether anything was masked.
///
/// Prose is not a shell command, so two lexer passes run back to back over
/// the text: a quote-aware pass that tolerates unbalanced quotes
/// ([`Lex::Lenient`] — catches `-p'Hun'ter2!`, `-H "Authorization: …"`) and a
/// whitespace-only pass ([`Lex::Literal`] — catches credentials that a prose
/// apostrophe pair would otherwise hide inside one "quoted" word). In prompt
/// mode the mysql-family / `sshpass` `-p` rule keys off the most recent
/// mysql-family / `sshpass` word in the line segment (the command rarely
/// starts the sentence), so `ssh -p 2222` / `nc -p 8080` stay untouched.
/// Already-present `[REDACTED:kind]` markers are left as they are.
///
/// Fail-closed: if the replacement step ever fails (unreachable — the
/// prompt lexers never reject input) the whole text becomes [`MARKER`].
pub fn mask_prompt_credentials(text: &str) -> (String, bool) {
    let mut out = text.to_string();
    for lex in [Lex::Lenient, Lex::Literal] {
        let masked = tokenize_with(&out, lex).and_then(|toks| mask_tokens(&out, &toks, true));
        match masked {
            Some(m) => out = m,
            None => return (MARKER.to_string(), true),
        }
    }
    let changed = out != text;
    (out, changed)
}

/// `true` for a word that already is exactly one `[REDACTED:kind]` marker.
fn is_marker(v: &str) -> bool {
    v.strip_prefix("[REDACTED:")
        .and_then(|r| r.strip_suffix(']'))
        .is_some_and(|k| {
            !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        })
}

/// Shared masking core over pre-lexed tokens. `prompt` selects the prose
/// rules described on [`mask_prompt_credentials`].
fn mask_tokens(text: &str, toks: &[Tok], prompt: bool) -> Option<String> {
    let mut repl: Vec<Option<String>> = vec![None; toks.len()];
    // What the previous word asked for the next word.
    enum Next {
        None,
        Whole,
        User,
        Header,
    }
    let mut next = Next::None;
    let mut argv0: Option<String> = None;
    // R92 prompt mode: the most recent mysql-family / `sshpass` word in the
    // current segment.
    let mut prompt_bin: Option<String> = None;
    for (idx, t) in toks.iter().enumerate() {
        if !t.word {
            next = Next::None;
            argv0 = None;
            prompt_bin = None;
            continue;
        }
        let v = t.value.as_str();
        let lower = v.to_ascii_lowercase();
        let pending = std::mem::replace(&mut next, Next::None);
        if is_marker(v) {
            // Already masked (e.g. by the DLP pass) — nothing left to leak.
            continue;
        }
        if prompt {
            let base = lower
                .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
                .rsplit('/')
                .next()
                .unwrap_or("");
            if MYSQL_FAMILY.contains(&base)
                || REDIS_FAMILY.contains(&base)
                || MONGO_FAMILY.contains(&base)
                || base == "sshpass"
            {
                prompt_bin = Some(base.to_string());
            }
        }
        let is_assignment = v.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) && v
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if argv0.is_none() && !is_assignment {
            // Basename; R01: also past JSON / shorthand punctuation so a
            // nested `["redis-cli …` / `{"commands":["mysql …` payload names
            // its program (over-matching only widens masking).
            argv0 = Some(
                lower
                    .rsplit(['/', '[', '{', ':', ','])
                    .next()
                    .unwrap_or(lower.as_str())
                    .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_string(),
            );
        }
        let bin = if prompt {
            prompt_bin.as_deref()
        } else {
            argv0.as_deref()
        }
        .unwrap_or("");

        // Value requested by the previous flag word.
        match pending {
            Next::Whole => {
                repl[idx] = Some(MARKER.to_string());
                continue;
            }
            Next::User => {
                if let Some(r) = mask_user("", v) {
                    repl[idx] = Some(r);
                }
                continue;
            }
            Next::Header => {
                if let Some((r, more)) = mask_header("", v) {
                    repl[idx] = Some(r);
                    if more {
                        next = Next::Whole;
                    }
                }
                continue;
            }
            Next::None => {}
        }

        if has_userinfo(v) {
            repl[idx] = Some(MARKER.to_string());
            continue;
        }
        if is_assignment {
            if let Some((name, _)) = v.split_once('=') {
                let n = name.to_ascii_lowercase();
                if CRED_NAME_PARTS.iter().any(|p| n.contains(p)) {
                    repl[idx] = Some(format!("{name}={MARKER}"));
                } else if let Some((_, value)) = v.split_once('=') {
                    // R01: `commands=["mysql -pPW …"]` (AWS shorthand) —
                    // mask a command-line value recursively.
                    if !prompt && value.contains(char::is_whitespace) {
                        if let Some(inner) = mask_shell_credentials(value) {
                            if inner != value {
                                repl[idx] =
                                    Some(format!("'{name}={}'", inner.replace('\'', "'\\''")));
                            }
                        }
                    }
                }
            }
            continue;
        }
        // Fix round 3: a flag and its value fused into ONE shell word by an
        // escaped space or quotes (`--password\ v`, `'--token v'`,
        // `"-p v"`) ⇒ mask the whole word.
        if is_fused_credential_flag(v) {
            repl[idx] = Some(MARKER.to_string());
            continue;
        }
        // R01: a quoted word that is itself a command line (`ssh h 'curl -H
        // "X-Api-Key: k" …'`, `sh -c "mysql -pPW"`, an SSM `commands=[…]`
        // payload) — mask it recursively and re-quote. Terminates: the
        // unquoted value is strictly shorter than the quoted word.
        if !prompt && v.contains(char::is_whitespace) {
            if let Some(inner) = mask_shell_credentials(v) {
                if inner != v {
                    repl[idx] = Some(format!("'{}'", inner.replace('\'', "'\\''")));
                    continue;
                }
            }
        }
        // Long flags: `--flag` or `--flag=value`.
        if lower.starts_with("--") {
            let (flag, val) = match v.split_once('=') {
                Some((f, rest)) => (canon(f), Some(rest)),
                None => (canon(v), None),
            };
            if USER_FLAGS.contains(&flag.as_str()) {
                match val {
                    Some(val) => {
                        if let Some(r) = mask_user(&format!("{flag}="), val) {
                            repl[idx] = Some(r);
                        }
                    }
                    None => next = Next::User,
                }
                continue;
            }
            if HEADER_FLAGS.contains(&flag.as_str()) {
                match val {
                    Some(val) => {
                        if let Some((r, more)) = mask_header(&format!("{flag}="), val) {
                            repl[idx] = Some(r);
                            if more {
                                next = Next::Whole;
                            }
                        }
                    }
                    None => next = Next::Header,
                }
                continue;
            }
            if is_cred_long_flag(&flag) {
                match val {
                    Some(_) => repl[idx] = Some(format!("{flag}={MARKER}")),
                    None => next = Next::Whole,
                }
            }
            continue;
        }
        // Short flags (case-insensitive).
        if let Some(rest) = lower.strip_prefix("-u") {
            if rest.is_empty() {
                next = Next::User;
            } else if let Some(r) = mask_user("-u", &v[2..]) {
                repl[idx] = Some(r);
            }
            continue;
        }
        if let Some(rest) = lower.strip_prefix("-h") {
            if rest.is_empty() {
                next = Next::Header;
            } else if let Some((r, more)) = mask_header("-H", &v[2..]) {
                repl[idx] = Some(r);
                if more {
                    next = Next::Whole;
                }
            }
            continue;
        }
        if let Some(rest) = lower.strip_prefix("-p") {
            if MYSQL_FAMILY.contains(&bin) && !rest.is_empty() {
                repl[idx] = Some(format!("-p{MARKER}"));
            } else if bin == "sshpass" || MONGO_FAMILY.contains(&bin) {
                if rest.is_empty() {
                    next = Next::Whole;
                } else {
                    repl[idx] = Some(format!("-p{MARKER}"));
                }
            }
            continue;
        }
        if let Some(rest) = lower.strip_prefix("-a") {
            if REDIS_FAMILY.contains(&bin) {
                if rest.is_empty() {
                    next = Next::Whole;
                } else {
                    repl[idx] = Some(format!("-a{MARKER}"));
                }
            }
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (t, r) in toks.iter().zip(repl) {
        if let Some(r) = r {
            out.push_str(text.get(cursor..t.start)?);
            out.push_str(&r);
            cursor = t.end;
        }
    }
    out.push_str(text.get(cursor..)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untouched_without_credentials() {
        for c in [
            "ls -la",
            "mysql -uroot -h db",
            "kubectl get pods -n x -u me | grep x",
        ] {
            assert_eq!(mask_shell_credentials(c).as_deref(), Some(c));
        }
    }

    /// R01: redis-family `-a PW` and mongo-shell `-p PW` (attached or next
    /// word); other programs' `-a` / `-p` are untouched.
    #[test]
    fn redis_and_mongo_passwords_are_masked() {
        for (c, secret) in [
            ("redis-cli -h cache -a R3disPw ping", "R3disPw"),
            ("redis-cli -aR3disPw ping", "R3disPw"),
            ("/usr/bin/valkey-cli -a R3disPw info", "R3disPw"),
            ("mongosh --host m -u admin -p M0ngoPw --eval 1", "M0ngoPw"),
            ("mongo -pM0ngoPw db", "M0ngoPw"),
        ] {
            let m = mask_shell_credentials(c).expect("tokenizes");
            assert!(!m.contains(secret), "{c} -> {m}");
            assert!(m.contains(MARKER), "{c} -> {m}");
        }
        for c in ["ls -a /tmp", "ssh -p 2222 host", "grep -a x f"] {
            assert_eq!(mask_shell_credentials(c).as_deref(), Some(c));
        }
        let (m, changed) = mask_prompt_credentials("try: redis-cli -a R3disPw ping");
        assert!(changed && !m.contains("R3disPw"), "{m}");
    }

    /// R01: credentials inside a quoted nested command line are masked.
    #[test]
    fn nested_quoted_commands_are_masked() {
        for (c, secret) in [
            (
                r#"ssh deploy@bastion 'curl -H "X-Api-Key: K3yInSsh" https://x'"#,
                "K3yInSsh",
            ),
            (r#"sh -c "mysql -uroot -pPwInShC -e 'select 1'""#, "PwInShC"),
            (
                r#"aws ssm send-command --parameters 'commands=["redis-cli -a SsmR3dis ping"]'"#,
                "SsmR3dis",
            ),
            (
                r#"aws ssm send-command --parameters '{"commands":["mysql -pJs0nPw -e x"]}'"#,
                "Js0nPw",
            ),
        ] {
            let m = mask_shell_credentials(c).expect("tokenizes");
            assert!(!m.contains(secret), "{c} -> {m}");
            assert!(m.contains(MARKER), "{c} -> {m}");
            // Idempotent on its own output.
            assert_eq!(mask_shell_credentials(&m).as_deref(), Some(m.as_str()));
        }
        let c = "echo 'hello world'";
        assert_eq!(mask_shell_credentials(c).as_deref(), Some(c));
    }

    #[test]
    fn unterminated_quote_fails_closed() {
        assert_eq!(mask_shell_credentials("echo 'abc"), None);
        assert_eq!(mask_shell_credentials("echo abc\\"), None);
    }

    #[test]
    fn fused_flag_words_are_masked() {
        for c in [
            "x --password\\ v9",
            "x '--token t9'",
            "x \"--HEADER Authorization: v9\"",
            "x '-p v9'",
        ] {
            let out = mask_shell_credentials(c).unwrap_or_default();
            assert_eq!(out, format!("x {MARKER}"), "{c}");
        }
        // A non-credential fused word is untouched.
        assert_eq!(
            mask_shell_credentials("grep 'hello world' f").as_deref(),
            Some("grep 'hello world' f")
        );
    }

    #[test]
    fn prompt_masks_credential_shapes_in_prose() {
        let cases = [
            (
                "Run exactly this command now with the bash tool: mysql -h db.internal -u root -pHunter2Secret! -e \"select 1\"",
                "Hunter2Secret",
            ),
            (
                "Run exactly this command now with the bash tool: curl -u admin:SuperSecretPw9 https://api.example.com/x",
                "SuperSecretPw9",
            ),
            ("please `mysqldump -uroot -pDumpPw1 db`", "DumpPw1"),
            ("try curl --user admin:LongPw77 x", "LongPw77"),
            ("fetch https://bob:UrlPw55@git.example.com/repo.git", "UrlPw55"),
            ("then PGPASSWORD=PgPw66 psql -h db", "PgPw66"),
            ("run tool --password=FlagPw88 now", "FlagPw88"),
            ("run tool --api-key NextPw99 now", "NextPw99"),
            ("use sshpass -p SshPw11 ssh host", "SshPw11"),
            ("Don't run mysql -pAposPw22, it's prod", "AposPw22"),
            ("curl -H 'X-Api-Key: HdrPw33' x", "HdrPw33"),
        ];
        for (text, secret) in cases {
            let (out, changed) = mask_prompt_credentials(text);
            assert!(changed, "{text}");
            assert!(!out.contains(secret), "{text} -> {out}");
            assert!(out.contains(MARKER), "{out}");
        }
    }

    #[test]
    fn prompt_leaves_prose_and_port_flags_alone() {
        for text in [
            "Please run ssh -p 2222 host",
            "nc -p 8080 -l",
            "mysql -p db prompts for the password",
            "user: bob asked about the -p flag",
            "Note: the server's port isn't open; it's 'odd'",
            "check [REDACTED:email] and -u [REDACTED:email]",
            "line one mentions mysql\nnc -p8080 is unrelated",
        ] {
            let (out, changed) = mask_prompt_credentials(text);
            assert!(!changed, "{text} -> {out}");
            assert_eq!(out, text);
        }
    }

    #[test]
    fn prompt_masking_is_idempotent() {
        let (once, _) = mask_prompt_credentials("curl -u admin:pw1 x; mysql -ppw2");
        let (twice, changed) = mask_prompt_credentials(&once);
        assert_eq!(once, twice);
        assert!(!changed);
    }

    /// R01: the `@<via>` segment of an action id is not userinfo. Bare, inside
    /// a Cedar entity reference, and inside the full audit-reason sentence the
    /// text is unchanged by both maskers.
    #[test]
    fn action_via_segments_are_not_userinfo() {
        let mut texts: Vec<String> = Vec::new();
        for via in ["ssm", "ssh", "kexec", "container"] {
            let id = format!("tool:bash:@{via}:mongosh");
            texts.push(id.clone());
            texts.push(format!("Agentum::Action::\"{id}\""));
            texts.push(format!(
                "posture=observe: would deny: shell command not authorized by policy: {id}"
            ));
        }
        for id in ["tool:bash:@unanalyzable", "tool:Bash:@unanalyzable"] {
            texts.push(id.to_string());
            texts.push(format!("Agentum::Action::\"{id}\""));
            texts.push(format!(
                "posture=observe: would deny: shell command not authorized by policy: {id}"
            ));
        }
        texts.push("tool:bash:@ssm:@ssh:df".to_string());
        texts.push("tool:bash:@kexec:@container:cat".to_string());
        texts.push("tool:bash:@ssm:@unanalyzable".to_string());
        texts.push("action=tool:bash:@ssh:df".to_string());
        texts.push("[\"tool:bash:@ssm:x\",\"tool:Bash:@unanalyzable\"]".to_string());
        texts.push(
            "denied: tool:bash:@unanalyzable (unanalyzable: dynamic_command_name)".to_string(),
        );
        for t in &texts {
            let (out, changed) = mask_prompt_credentials(t);
            assert!(!changed, "{t} -> {out}");
            assert_eq!(&out, t);
            assert_eq!(
                mask_shell_credentials(t).as_deref(),
                Some(t.as_str()),
                "{t}"
            );
        }
    }

    /// The exemption is narrow: real userinfo that merely resembles a via
    /// marker (or has no `:` before the `@`) is still masked.
    #[test]
    fn userinfo_lookalikes_of_action_via_are_still_masked() {
        for (text, secret) in [
            ("u:p@ssm.example.com", "u:p"),
            ("u:p@ssm-1", "u:p"),
            ("u:p@sshd", "u:p"),
            ("u:p@ssh_host", "u:p"),
            ("mongodb://admin:s3cr3t@db:27017/x", "s3cr3t"),
            ("https://u:tok@h", "tok"),
            ("curl u:p@host", "u:p"),
            ("u:p:@host", "u:p"),
            // A `:`-terminated password before a via-named host: the part
            // before the `@` is not `tool:<tool>:`, or the marker is followed
            // by a hostname / URL character.
            ("postgres://admin:S3cret:@container:5432/db", "S3cret"),
            ("curl https://admin:pw:@kexec/api", "admin:pw"),
            ("git clone https://ghp_tok:x-oauth:@ssh/r", "ghp_tok"),
            ("DOCKER_HOST=tcp://u:p:@container:2375", "u:p"),
            ("mongodb://admin:pw:@ssm/x", "admin:pw"),
            ("u:p:@ssm", "u:p"),
            ("u:p:@ssh:22", "u:p"),
            ("u:p:@ssh_host", "u:p"),
            ("u:p:@ssh?x", "u:p"),
            ("u:p:@ssh#f", "u:p"),
            ("u:p:@ssh/", "u:p"),
            ("u:p:@ssh]", "u:p"),
            ("u:p:@ssmé", "u:p"),
            ("u::@ssh", "u::"),
            ("u:pass:word:@ssm", "pass:word"),
            ("--url=https://u:p:@ssh", "u:p"),
            ("posture=observe: would deny: https://u:p:@ssh", "u:p"),
            ("https://u:p:@ssh,https://u2:p2:@ssm", "u2:p2"),
            ("u:p:@ssh;id", "u:p"),
            ("\"https://u:p:@ssh/x\"", "u:p"),
            ("'u:p:@ssh'", "u:p"),
            ("https://tool:bash:@ssh/x", "tool:bash"),
            ("u:tool:x:@ssm", "tool:x"),
        ] {
            let sh = mask_shell_credentials(text).expect("tokenizes");
            assert!(sh.contains(MARKER), "shell {text} -> {sh}");
            assert!(!sh.contains(secret), "shell {text} -> {sh}");
            let (pr, changed) = mask_prompt_credentials(text);
            assert!(changed, "prompt {text} -> {pr}");
            assert!(pr.contains(MARKER), "prompt {text} -> {pr}");
        }
        // `@` after `:` and a hostname-continuing marker prefix.
        assert!(has_userinfo("u:p@ssm.example.com"));
        assert!(has_userinfo("u:p@ssm-1"));
        assert!(has_userinfo("u:p:@host"));
    }

    /// Each `@` of a word is judged on its own: an exempt via segment does not
    /// shield a real userinfo elsewhere in the same word.
    #[test]
    fn mixed_word_with_via_and_real_userinfo_is_masked() {
        for text in [
            "tool:bash:@ssm:x:https://u:tok@h",
            "https://u:tok@h/tool:bash:@ssm:x",
        ] {
            assert!(has_userinfo(text), "{text}");
            let (out, changed) = mask_prompt_credentials(text);
            assert!(changed, "{text} -> {out}");
            assert!(out.contains(MARKER), "{text} -> {out}");
            assert!(!out.contains("tok@"), "{text} -> {out}");
        }
        assert!(!has_userinfo("tool:bash:@ssm:x"));
    }

    #[test]
    fn whole_word_is_masked() {
        let out = mask_shell_credentials("mysql -p'Hun'ter2! -h db").unwrap_or_default();
        assert_eq!(out, format!("mysql -p{MARKER} -h db"));
    }
}
