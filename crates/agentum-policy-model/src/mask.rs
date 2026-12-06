//! What counts as a secret (R23 §3 and §5.2). No regex anywhere: word
//! lists, prefix tables and a hand-written token scan.
//!
//! Three sources, used in this order by the argument projection:
//!
//! 1. the tool descriptor says so (`secret: true`, role `secret`);
//! 2. the NAME looks like a credential ([`looks_secret_arg`]);
//! 3. the VALUE looks like a credential ([`SecretDetector`]).
//!
//! For program flags, a program with a flag table masks the flags its
//! table marks secret; a program without one keeps the conservative
//! generic lists ([`GENERIC_SECRET_FLAGS`], [`GENERIC_SECRET_SHORT`]).
//! Either way every recorded word goes through [`scrub_value`], which
//! takes credentials out of the VALUE (URL userinfo, `NAME=value` with a
//! secret-looking name, a token the detector knows), as it did for every
//! word before R23.
//!
//! Two name lists, on purpose: [`looks_secret`] is the pre-R23 list for
//! shell words and flag names and is unchanged; [`looks_secret_arg`] is
//! for tool ARGUMENT names, which are identifiers (`max_tokens`,
//! `privateKey`, `secret_name`) rather than flags.

/// Placeholder for a masked value.
pub const REDACTED: &str = "<redacted>";

/// Words that make a name look like a credential (lower-case, matched as
/// substrings of the lower-cased name).
pub const SECRET_WORDS: &[&str] = &[
    "authorization",
    "bearer",
    "token",
    "password",
    "passwd",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "private-key",
    "cookie",
    "credential",
];

/// Does the name `s` look like it carries a credential?
pub fn looks_secret(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| l.contains(w))
}

/// Terms that make a tool argument name a credential, matched anywhere in
/// the name after it was split into lower-case words joined with `_`
/// (`privateKey`, `private-key` and `PRIVATE_KEY` are all `private_key`).
pub const ARG_SECRET_TERMS: &[&str] = &[
    "authorization",
    "bearer",
    "password",
    "passwd",
    "passphrase",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "access_key",
    "accesskey",
    "cookie",
    "credential",
];

/// Words that make a tool argument name a credential only as a WHOLE word
/// of the name: `token`, `access_token` and `tokens`, but not
/// `tokenizer`; `db_pass`, but not `bypass`.
pub const ARG_SECRET_WORDS: &[&str] = &["token", "tokens", "pwd", "pass"];

/// Last words that make a name ABOUT a credential rather than the
/// credential: `secret_name`, `token_count`, `password_file`,
/// `session_cookie_name`, `api_key_id`.
pub const ARG_ABOUT_SUFFIXES: &[&str] = &[
    "name", "names", "id", "ids", "count", "type", "types", "url", "uri", "endpoint", "path",
    "file", "arn", "ttl", "expiry", "expires", "limit", "budget", "usage", "length", "len", "size",
    "version", "enabled", "required",
];

/// First words that make a name a quantity: `max_tokens`, `num_tokens`.
pub const ARG_COUNT_PREFIXES: &[&str] = &["max", "min", "num", "total", "count", "limit"];

/// The lower-case words of an identifier: split at every character that
/// is not a letter or a digit, and at camel-case boundaries
/// (`privateKey` → `private`, `key`; `APIKey` → `api`, `key`).
fn name_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for (i, c) in chars.iter().copied().enumerate() {
        if !c.is_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            continue;
        }
        let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(i + 1).copied();
        let after_lower = prev.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit());
        let acronym_end =
            prev.is_some_and(char::is_uppercase) && next.is_some_and(char::is_lowercase);
        if c.is_uppercase() && (after_lower || acronym_end) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        word.extend(c.to_lowercase());
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Does the tool ARGUMENT name `name` say its value is a credential?
///
/// True when the name has one of [`ARG_SECRET_TERMS`] or a whole word of
/// [`ARG_SECRET_WORDS`], unless it is a name ABOUT a credential (it ends
/// in one of [`ARG_ABOUT_SUFFIXES`] or starts with one of
/// [`ARG_COUNT_PREFIXES`]). A descriptor overrides this either way
/// (`secret: true` / `secret: false`), and the value detector still runs
/// on a value whose name is not masked.
pub fn looks_secret_arg(name: &str) -> bool {
    let words = name_words(name);
    let joined = words.join("_");
    let named = ARG_SECRET_TERMS.iter().any(|t| joined.contains(t))
        || words.iter().any(|w| ARG_SECRET_WORDS.contains(&w.as_str()));
    if !named {
        return false;
    }
    let about = words
        .last()
        .is_some_and(|w| ARG_ABOUT_SUFFIXES.contains(&w.as_str()))
        || words
            .first()
            .is_some_and(|w| ARG_COUNT_PREFIXES.contains(&w.as_str()));
    !about
}

/// Take credentials out of one recorded word (a positional, an option
/// value, an `opts` value). The pre-R23 generic scrub, plus the default
/// value detector:
///
/// - a URL loses its userinfo and its query
///   (`redis://u:pw@host:6379/0?x=1` → `redis://host:6379/0`);
/// - `NAME=value` whose name [`looks_secret`] or ends in `KEY` keeps the
///   name only (`DB_PASSWORD=<redacted>`);
/// - a word that [`looks_secret`] as a whole, or in which
///   [`PrefixSecretDetector`] finds a token, is [`REDACTED`].
///
/// Returns the word to record and whether it was changed.
pub fn scrub_value(s: &str) -> (String, bool) {
    let out = scrub_word(s);
    let changed = out != s;
    (out, changed)
}

fn scrub_word(s: &str) -> String {
    if let Some((scheme, rest)) = s.split_once("://") {
        let (authority, tail) = match rest.find(['/', '?', '#']) {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let path = tail.split(['?', '#']).next().unwrap_or("");
        let url = format!("{scheme}://{host}{path}");
        // A token in the scheme, host or path is still a token.
        return if PrefixSecretDetector.is_secret(&url) {
            REDACTED.to_string()
        } else {
            url
        };
    }
    if let Some((name, _)) = s.split_once('=') {
        if looks_secret(name) || name.to_ascii_uppercase().ends_with("KEY") {
            return format!("{name}={REDACTED}");
        }
    }
    if looks_secret(s) || PrefixSecretDetector.is_secret(s) {
        return REDACTED.to_string();
    }
    s.to_string()
}

/// Flags whose (separate) value is treated as a credential for a program
/// WITHOUT a flag table. Conservative on purpose: "facts never contain
/// secrets" outranks visibility for an unknown program.
pub const GENERIC_SECRET_FLAGS: &[&str] = &[
    "-p",
    "--password",
    "--pass",
    "--passwd",
    "-a",
    "--auth",
    "--token",
    "-H",
    "--header",
    "-u",
    "--user",
    "--oauth2-bearer",
    "--proxy-user",
    "-U",
    "--http-password",
    "--http-user",
    "--secret",
    "--api-key",
    "--apikey",
    "--access-token",
    "--bearer",
    "-P",
];

/// Short letters whose ATTACHED value is treated as a credential
/// (`-pSECRET`) for a program without a flag table.
pub const GENERIC_SECRET_SHORT: &[char] = &['p', 'a', 'u', 'U', 'P', 'H'];

/// Header names (lower-case) whose value is a credential.
pub const SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-amz-security-token",
];

/// Mask one `Name: value` header line: the value of a credential header
/// ([`SECRET_HEADER_NAMES`], or a name that [`looks_secret`]) becomes
/// [`REDACTED`], the name stays. Returns the line to record and whether it
/// was masked. A line without a `:` is masked whole when it looks secret.
pub fn mask_header_line(line: &str) -> (String, bool) {
    match line.split_once(':') {
        Some((name, _)) => {
            let n = name.trim().to_ascii_lowercase();
            if SECRET_HEADER_NAMES.contains(&n.as_str()) || looks_secret(&n) {
                (format!("{}: {REDACTED}", name.trim()), true)
            } else {
                (line.to_string(), false)
            }
        }
        None if looks_secret(line) => (REDACTED.to_string(), true),
        None => (line.to_string(), false),
    }
}

/// Decides whether a string VALUE is a credential. A trait so a plane can
/// pass its DLP credential detector; [`PrefixSecretDetector`] is the
/// default.
pub trait SecretDetector {
    /// Is `value` (or a token inside it) a credential?
    fn is_secret(&self, value: &str) -> bool;
}

/// Finds nothing. For callers that must not mask by value.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSecretDetector;

impl SecretDetector for NoSecretDetector {
    fn is_secret(&self, _value: &str) -> bool {
        false
    }
}

/// Token prefixes of well-known credential formats, with the shortest
/// length (bytes) a real token of that format has.
pub const SECRET_PREFIXES: &[(&str, usize)] = &[
    ("sk-", 20),
    ("ghp_", 20),
    ("github_pat_", 30),
    ("AKIA", 20),
    ("ASIA", 20),
    ("xoxb-", 20),
    ("xoxp-", 20),
    ("glpat-", 26),
    ("AIza", 39),
];

/// Shortest run of letters and digits an `sk-` key has in it. A key is
/// random text; a slug such as `sk-learn-tutorial-notebook-v2` is short
/// words between hyphens.
const SK_MIN_RUN: usize = 16;
/// Shortest token after `Bearer ` that is taken for a credential.
const BEARER_MIN: usize = 16;
/// Shortest header and payload segment of a JWT.
const JWT_MIN_SEGMENT: usize = 10;

/// Marker of a PEM block (private keys, certificates).
pub const PEM_MARKER: &str = "-----BEGIN";

/// The default detector: a prefix table and two shapes, no regex. A value
/// is a secret when it contains
///
/// - a PEM block marker;
/// - a token (a run of `[A-Za-z0-9_-]`) that starts with one of
///   [`SECRET_PREFIXES`] and is at least as long as that format's tokens.
///   `AKIA…` / `ASIA…` tokens must also be all upper-case letters and
///   digits, as AWS key ids are; an `sk-` token must have a run of 16
///   letters and digits, as a random key has and a hyphenated slug has
///   not;
/// - a JWT: two base64url segments that each start with `eyJ` (a JSON
///   object), joined by a `.` and followed by a `.`;
/// - `Bearer <token>` with a token of at least 16 characters.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrefixSecretDetector;

fn longest_alnum_run(token: &str) -> usize {
    token
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::len)
        .max()
        .unwrap_or(0)
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Length (bytes) of the run of token characters `s` starts with.
fn token_run(s: &str) -> usize {
    s.find(|c: char| !is_token_char(c)).unwrap_or(s.len())
}

fn has_jwt(value: &str) -> bool {
    let mut from = 0;
    while let Some(i) = value.get(from..).and_then(|rest| rest.find("eyJ")) {
        let start = from + i;
        let head = value.get(start..).unwrap_or("");
        let header = token_run(head);
        let payload = head
            .get(header..)
            .and_then(|rest| rest.strip_prefix('.'))
            .filter(|rest| rest.starts_with("eyJ"));
        if let Some(rest) = payload {
            let len = token_run(rest);
            let signed = rest.get(len..).is_some_and(|tail| tail.starts_with('.'));
            if header >= JWT_MIN_SEGMENT && len >= JWT_MIN_SEGMENT && signed {
                return true;
            }
        }
        from = start + 3;
    }
    false
}

fn has_bearer_token(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower.get(from..).and_then(|rest| rest.find("bearer")) {
        let after = from + i + "bearer".len();
        let rest = lower.get(after..).unwrap_or("");
        let token = rest.trim_start_matches([' ', '\t']);
        let spaced = token.len() < rest.len();
        let len = token
            .find(|c: char| !(is_token_char(c) || matches!(c, '.' | '~' | '+' | '/' | '=')))
            .unwrap_or(token.len());
        if spaced && len >= BEARER_MIN {
            return true;
        }
        from = after;
    }
    false
}

fn token_is_secret(token: &str) -> bool {
    SECRET_PREFIXES.iter().any(|(prefix, min_len)| {
        if !token.starts_with(prefix) || token.len() < *min_len {
            return false;
        }
        if matches!(*prefix, "AKIA" | "ASIA") {
            return token
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        }
        if *prefix == "sk-" {
            return longest_alnum_run(token) >= SK_MIN_RUN;
        }
        true
    })
}

impl SecretDetector for PrefixSecretDetector {
    fn is_secret(&self, value: &str) -> bool {
        if value.contains(PEM_MARKER) || has_jwt(value) || has_bearer_token(value) {
            return true;
        }
        value
            .split(|c: char| !is_token_char(c))
            .any(token_is_secret)
    }
}
