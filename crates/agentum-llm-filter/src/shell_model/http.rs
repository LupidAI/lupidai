//! curl / wget / httpie / xh (R01 §2.4): method, hosts, paths, data /
//! upload / output files. Header NAMES only; never values or userinfo.
//!
//! # Scope / payload options (R21)
//!
//! Every URL, header name, data option and file option of an invocation
//! is recorded (sets and flags: a repeat can only add). The method is the
//! one single-valued fact.
//!
//! | Program | Option | Fact | Given more than once |
//! |---|---|---|---|
//! | curl | URL words, `--url` | `net.hosts` / `schemes` / `ports` / `paths` | every URL is recorded |
//! | curl | `-X`, `--request` | `net.methods` | the last value (curl documents it); with `--next` / `-:` each request has its own options, so every `-X` value is recorded, plus the implied methods |
//! | curl | `-d` / `--data*` / `--json` / `-F` / `-T` | `net.sends_data`, `net.uploads`, `net.sends_file`, `files.read` | any occurrence counts |
//! | curl | `-x`, `--resolve`, `--connect-to`, `-K`, `-k`, `-H`, `-u`, `-o` | `net.redirected`, `net.config_file`, `net.insecure`, `net.headers`, `net.auth`, `files.write` | any occurrence counts |
//! | wget | `--method`, `--post-data`, `--post-file`, `--body-*` | `net.methods` | the last one (getopt) |
//! | wget | URL words, `-i`, `-O`, `--header` | `net.*`, `files.*` | every value is recorded |
//! | httpie / xh | METHOD and URL words | `net.methods`, `net.hosts` | positional: only the first of each |
//!
//! curl, wget (getopt_long) and httpie (argparse) accept a unique prefix
//! of a long option (`--req DELETE`, `--meth=DELETE`, `--verif=no`): an
//! abbreviation of an option the model reads is `ambiguous_option`.
//!
//! Which word is an option's value decides which later words are options
//! (`curl -X DELETE URL --login-options -X GET` sends a DELETE: `-X` is
//! the value of `--login-options`). The curl and wget tables list every
//! long option of the program with its arity. A long option in neither
//! table (a newer one) is read as a boolean, and is `ambiguous_option`
//! when the word after it is an option or only known at run time — that
//! word may be its value. wget short options are a getopt cluster
//! (`-qO-` is `-q -O -`).
//!
//! An option word that ends at run time is read by its literal start:
//! `"--method=DELETE$Z"` is `--method` with a run-time value (method
//! `*`); `--meth$X` / `-$X` is `ambiguous_option` (wget, httpie) or "any
//! option" (curl: `flags` holds `*`, `net.dynamic_host`).
//!
//! A word that may expand to SEVERAL words (an unquoted `$Q`, an array)
//! may bring any option with it — `curl https://h/api?q=$Q` may be `curl
//! https://h/api?q=x -X DELETE https://h/admin` — so the method is `*`,
//! `flags` holds `*` and `net.dynamic_host` / `net.config_file` are set.
//! Quoted (`"https://h/api?q=$Q"`) it is one word and stays a URL.

use crate::shell_v2::{Execution, Part, Word};

use super::files::{add_path, strip_lit_prefix};
use super::read_query::{self, ReadOpts};
use super::{abbreviates, lc, may_add_words, word_after, ExecFacts, OptionLedger};

const CURL_VALUE_SHORT: &str = "dFHXoTuxKAebcDmwrzYyCEUQPtt";

/// Every curl long option that takes a value (curl 8 `tool_getparam.c`
/// alias table: `ARG_STRG` / `ARG_FILE`). `--expand-NAME` takes what
/// `--NAME` takes.
const CURL_VALUE_LONG: &[&str] = &[
    "--abstract-unix-socket",
    "--alt-svc",
    "--aws-sigv4",
    "--cacert",
    "--capath",
    "--cert",
    "--cert-type",
    "--ciphers",
    "--config",
    "--connect-timeout",
    "--connect-to",
    "--continue-at",
    "--cookie",
    "--cookie-jar",
    "--create-file-mode",
    "--crlfile",
    "--curves",
    "--data",
    "--data-ascii",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--delegation",
    "--dns-interface",
    "--dns-ipv4-addr",
    "--dns-ipv6-addr",
    "--dns-servers",
    "--doh-url",
    "--dump-header",
    "--ech",
    "--egd-file",
    "--engine",
    "--etag-compare",
    "--etag-save",
    "--expect100-timeout",
    "--form",
    "--form-string",
    "--ftp-account",
    "--ftp-alternative-to-user",
    "--ftp-method",
    "--ftp-port",
    "--ftp-ssl-ccc-mode",
    "--happy-eyeballs-timeout-ms",
    "--haproxy-clientip",
    "--header",
    "--hostpubmd5",
    "--hostpubsha256",
    "--hsts",
    "--interface",
    "--ip-tos",
    "--ipfs-gateway",
    "--json",
    "--keepalive-cnt",
    "--keepalive-time",
    "--key",
    "--key-type",
    "--knownhosts",
    "--krb",
    "--krb4",
    "--libcurl",
    "--limit-rate",
    "--local-port",
    "--login-options",
    "--mail-auth",
    "--mail-from",
    "--mail-rcpt",
    "--max-filesize",
    "--max-redirs",
    "--max-time",
    "--netrc-file",
    "--noproxy",
    "--oauth2-bearer",
    "--output",
    "--output-dir",
    "--parallel-max",
    "--parallel-max-host",
    "--pass",
    "--pinnedpubkey",
    "--preproxy",
    "--proto",
    "--proto-default",
    "--proto-redir",
    "--proxy",
    "--proxy-cacert",
    "--proxy-capath",
    "--proxy-cert",
    "--proxy-cert-type",
    "--proxy-ciphers",
    "--proxy-crlfile",
    "--proxy-header",
    "--proxy-key",
    "--proxy-key-type",
    "--proxy-pass",
    "--proxy-pinnedpubkey",
    "--proxy-service-name",
    "--proxy-tls13-ciphers",
    "--proxy-tlsauthtype",
    "--proxy-tlspassword",
    "--proxy-tlsuser",
    "--proxy-user",
    "--proxy1.0",
    "--pubkey",
    "--quote",
    "--random-file",
    "--range",
    "--rate",
    "--referer",
    "--request",
    "--request-target",
    "--resolve",
    "--retry",
    "--retry-delay",
    "--retry-max-time",
    "--sasl-authzid",
    "--service-name",
    "--sigalgs",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-gssapi-service",
    "--socks5-hostname",
    "--speed-limit",
    "--speed-time",
    "--ssl-sessions",
    "--stderr",
    "--telnet-option",
    "--tftp-blksize",
    "--time-cond",
    "--tls-max",
    "--tls13-ciphers",
    "--tlsauthtype",
    "--tlspassword",
    "--tlsuser",
    "--trace",
    "--trace-ascii",
    "--trace-config",
    "--unix-socket",
    "--upload-file",
    "--upload-flags",
    "--url",
    "--url-query",
    "--user",
    "--user-agent",
    "--variable",
    "--vlan-priority",
    "--write-out",
];

/// Every curl long option WITHOUT a value (`ARG_BOOL` / `ARG_NONE`); each
/// also has a `--no-NAME` form.
const CURL_BOOL_LONG: &[&str] = &[
    "--alpn",
    "--anyauth",
    "--append",
    "--basic",
    "--buffer",
    "--ca-native",
    "--cert-status",
    "--clobber",
    "--compressed",
    "--compressed-ssh",
    "--create-dirs",
    "--crlf",
    "--digest",
    "--disable",
    "--disable-eprt",
    "--disable-epsv",
    "--disallow-username-in-url",
    "--doh-cert-status",
    "--doh-insecure",
    "--dump-ca-embed",
    "--eprt",
    "--epsv",
    "--fail",
    "--fail-early",
    "--fail-with-body",
    "--false-start",
    "--follow",
    "--form-escape",
    "--ftp-create-dirs",
    "--ftp-pasv",
    "--ftp-pret",
    "--ftp-skip-pasv-ip",
    "--ftp-ssl",
    "--ftp-ssl-ccc",
    "--ftp-ssl-control",
    "--ftp-ssl-reqd",
    "--get",
    "--globoff",
    "--haproxy-protocol",
    "--head",
    "--help",
    "--http0.9",
    "--http1.0",
    "--http1.1",
    "--http2",
    "--http2-prior-knowledge",
    "--http3",
    "--http3-only",
    "--ignore-content-length",
    "--include",
    "--insecure",
    "--ipv4",
    "--ipv6",
    "--junk-session-cookies",
    "--keepalive",
    "--list-only",
    "--location",
    "--location-trusted",
    "--mail-rcpt-allowfails",
    "--manual",
    "--metalink",
    "--mptcp",
    "--negotiate",
    "--netrc",
    "--netrc-optional",
    "--next",
    "--npn",
    "--ntlm",
    "--ntlm-wb",
    "--out-null",
    "--parallel",
    "--parallel-immediate",
    "--path-as-is",
    "--post301",
    "--post302",
    "--post303",
    "--progress-bar",
    "--progress-meter",
    "--proxy-anyauth",
    "--proxy-basic",
    "--proxy-ca-native",
    "--proxy-digest",
    "--proxy-http2",
    "--proxy-insecure",
    "--proxy-negotiate",
    "--proxy-ntlm",
    "--proxy-ssl-allow-beast",
    "--proxy-ssl-auto-client-cert",
    "--proxy-tlsv1",
    "--proxytunnel",
    "--raw",
    "--remote-header-name",
    "--remote-name",
    "--remote-name-all",
    "--remote-time",
    "--remove-on-error",
    "--retry-all-errors",
    "--retry-connrefused",
    "--sasl-ir",
    "--sessionid",
    "--show-error",
    "--show-headers",
    "--silent",
    "--skip-existing",
    "--socks5-basic",
    "--socks5-gssapi",
    "--socks5-gssapi-nec",
    "--ssl",
    "--ssl-allow-beast",
    "--ssl-auto-client-cert",
    "--ssl-no-revoke",
    "--ssl-reqd",
    "--ssl-revoke-best-effort",
    "--sslv2",
    "--sslv3",
    "--styled-output",
    "--suppress-connect-headers",
    "--tcp-fastopen",
    "--tcp-nodelay",
    "--tftp-no-options",
    "--tls-earlydata",
    "--tlsv1",
    "--tlsv1.0",
    "--tlsv1.1",
    "--tlsv1.2",
    "--tlsv1.3",
    "--tr-encoding",
    "--trace-ids",
    "--trace-time",
    "--use-ascii",
    "--verbose",
    "--version",
    "--xattr",
];

/// How a long option reads the word after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LongArity {
    Value,
    Bool,
    /// In neither table: read as a boolean, but the next word may be its
    /// value.
    Unknown,
}

/// The arity of the curl long option `name` (`--request`).
fn curl_long_arity(name: &str) -> LongArity {
    // `--expand-data '{{var}}'` takes what `--data` takes.
    let expanded = name.strip_prefix("--expand-").map(|n| format!("--{n}"));
    let name = expanded.as_deref().unwrap_or(name);
    let negated = name.strip_prefix("--no-").map(|n| format!("--{n}"));
    if CURL_VALUE_LONG.contains(&name) {
        LongArity::Value
    } else if CURL_BOOL_LONG.contains(&name)
        || negated
            .as_deref()
            .is_some_and(|n| CURL_BOOL_LONG.contains(&n))
    {
        LongArity::Bool
    } else {
        LongArity::Unknown
    }
}

/// Is the long option `name` an abbreviation of an option in `known`, or
/// `--no-` plus an abbreviation of a boolean in `bools` (`--no-check` for
/// `--no-check-certificate`)?
fn abbreviated_long(name: &str, known: &[&str], bools: &[&str]) -> bool {
    abbreviates(name, known)
        || name
            .strip_prefix("--no-")
            .is_some_and(|rest| abbreviates(&format!("--{rest}"), bools))
}

/// May `next` be the value of an option of unknown arity in a way that
/// changes the reading: an option word, or a word only known at run time?
/// (A plain literal word is read as a URL, which can only add a host.)
fn hides_an_option(next: Option<&Word>) -> bool {
    next.is_some_and(|w| match w.literal() {
        Some(l) => l.starts_with('-') && l.len() > 1,
        None => true,
    })
}

/// wget options that take a value (a separate word when no `=`): the
/// short letters (getopt; `-n` takes the letters of `-nv` / `-nc` / …)
/// and every long option with a required argument.
const WGET_VALUE: &[&str] = &[
    "-a",
    "-A",
    "-B",
    "-D",
    "-e",
    "-i",
    "-I",
    "-l",
    "-n",
    "-o",
    "-O",
    "-P",
    "-Q",
    "-R",
    "-t",
    "-T",
    "-U",
    "-w",
    "-X",
    "--accept",
    "--accept-regex",
    "--append-output",
    "--backups",
    "--base",
    "--bind-address",
    "--bind-dns-address",
    "--body-data",
    "--body-file",
    "--ca-certificate",
    "--ca-directory",
    "--certificate",
    "--certificate-type",
    "--ciphers",
    "--compression",
    "--config",
    "--connect-timeout",
    "--crl-file",
    "--cut-dirs",
    "--default-page",
    "--directory-prefix",
    "--dns-servers",
    "--dns-timeout",
    "--domains",
    "--dot-style",
    "--egd-file",
    "--exclude-directories",
    "--exclude-domains",
    "--execute",
    "--follow-tags",
    "--ftp-password",
    "--ftp-user",
    "--header",
    "--hsts-file",
    "--http-password",
    "--http-user",
    "--ignore-tags",
    "--include-directories",
    "--input-file",
    "--input-metalink",
    "--level",
    "--limit-rate",
    "--load-cookies",
    "--local-encoding",
    "--max-redirect",
    "--metalink-index",
    "--method",
    "--output-document",
    "--output-file",
    "--password",
    "--pinnedpubkey",
    "--post-data",
    "--post-file",
    "--prefer-family",
    "--preferred-location",
    "--private-key",
    "--private-key-type",
    "--progress",
    "--proxy-password",
    "--proxy-user",
    "--quota",
    "--random-file",
    "--read-timeout",
    "--referer",
    "--regex-type",
    "--reject",
    "--reject-regex",
    "--rejected-log",
    "--remote-encoding",
    "--report-speed",
    "--restrict-file-names",
    "--retry-on-http-error",
    "--save-cookies",
    "--secure-protocol",
    "--start-pos",
    "--timeout",
    "--tries",
    "--use-askpass",
    "--user",
    "--user-agent",
    "--wait",
    "--waitretry",
    "--warc-cdx-dedup",
    "--warc-dedup",
    "--warc-file",
    "--warc-header",
    "--warc-max-size",
    "--warc-tempdir",
];

/// wget long options WITHOUT a separate value word (booleans; each also
/// has a `--no-NAME` form and takes a value only after `=`).
const WGET_BOOL_LONG: &[&str] = &[
    "--adjust-extension",
    "--ask-password",
    "--auth-no-challenge",
    "--background",
    "--backup-converted",
    "--cache",
    "--check-certificate",
    "--clobber",
    "--content-disposition",
    "--content-on-error",
    "--continue",
    "--convert-file-only",
    "--convert-links",
    "--cookies",
    "--debug",
    "--delete-after",
    "--directories",
    "--dns-cache",
    "--follow-ftp",
    "--force-directories",
    "--force-html",
    "--ftps-clear-data-connection",
    "--ftps-fallback-to-ftp",
    "--ftps-implicit",
    "--ftps-resume-ssl",
    "--glob",
    "--help",
    "--host-directories",
    "--hsts",
    "--html-extension",
    "--http-keep-alive",
    "--https-only",
    "--if-modified-since",
    "--ignore-case",
    "--ignore-length",
    "--inet4-only",
    "--inet6-only",
    "--iri",
    "--keep-badhash",
    "--keep-session-cookies",
    "--metalink-over-http",
    "--mirror",
    "--netrc",
    "--no-config",
    "--non-verbose",
    "--page-requisites",
    "--parent",
    "--passive-ftp",
    "--preserve-permissions",
    "--protocol-directories",
    "--proxy",
    "--quiet",
    "--random-wait",
    "--recursive",
    "--relative",
    "--remove-listing",
    "--retr-symlinks",
    "--retry-connrefused",
    "--retry-on-host-error",
    "--save-headers",
    "--server-response",
    "--show-progress",
    "--span-hosts",
    "--spider",
    "--strict-comments",
    "--timestamping",
    "--trust-server-names",
    "--unlink",
    "--use-server-timestamps",
    "--verbose",
    "--version",
    "--warc-cdx",
    "--warc-compression",
    "--warc-digests",
    "--warc-keep-log",
    "--xattr",
];

/// The arity of the wget long option `name`.
fn wget_long_arity(name: &str) -> LongArity {
    let negated = name.strip_prefix("--no-").map(|n| format!("--{n}"));
    if WGET_VALUE.contains(&name) {
        LongArity::Value
    } else if WGET_BOOL_LONG.contains(&name)
        || negated
            .as_deref()
            .is_some_and(|n| WGET_BOOL_LONG.contains(&n))
    {
        LongArity::Bool
    } else {
        LongArity::Unknown
    }
}

/// httpie / xh options that take a value.
const HTTPIE_VALUE: &[&str] = &[
    "-a",
    "--auth",
    "-o",
    "--output",
    "--proxy",
    "--verify",
    "--cert",
    "--cert-key",
    "--session",
    "--session-read-only",
    "-A",
    "--auth-type",
    "--timeout",
    "--pretty",
    "-s",
    "--style",
    "-p",
    "--print",
];

/// httpie / xh long options without a value that the model reads.
const HTTPIE_BOOL_LONG: &[&str] = &["--form", "--multipart", "--download", "--offline", "--json"];

/// Record a URL (literal or literal-prefix) into `net`.
pub(crate) fn add_url(w: &Word, f: &mut ExecFacts, default_scheme: &str) {
    let lit = w.literal();
    let prefix = match &lit {
        Some(l) => l.clone(),
        None => {
            // Only literal leading text is trustworthy.
            match w.parts.first() {
                Some(Part::Lit(s)) => s.clone(),
                _ => String::new(),
            }
        }
    };
    let (scheme, rest) = match prefix.split_once("://") {
        Some((s, r)) => (lc(s), r.to_string()),
        None => (default_scheme.to_string(), prefix.clone()),
    };
    // Host part ends at '/', '?', '#'. If the literal prefix ends inside
    // the host, the host is dynamic.
    let host_end = rest.find(['/', '?', '#']);
    let authority = match host_end {
        Some(e) => rest.get(..e).unwrap_or(""),
        None => rest.as_str(),
    };
    let host_complete = lit.is_some() || host_end.is_some();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if authority.contains('@') {
        f.net.auth = true;
    }
    let (host, port) = if host_port.starts_with('[') {
        match host_port.split_once(']') {
            Some((h, p)) => (
                format!("{h}]"),
                p.strip_prefix(':').unwrap_or("").to_string(),
            ),
            None => (host_port.to_string(), String::new()),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.to_string()),
            _ => (host_port.to_string(), String::new()),
        }
    };
    if host.is_empty() || !host_complete {
        f.net.dynamic_host = true;
    } else {
        f.net.hosts.insert(lc(&host));
    }
    if !port.is_empty() {
        f.net.ports.insert(port);
    }
    f.net.schemes.insert(scheme);
    if let Some(e) = host_end {
        let path = rest.get(e..).unwrap_or("");
        let path = path.split(['?', '#']).next().unwrap_or("");
        if !path.is_empty() {
            f.net.paths.insert(path.to_string());
        }
    }
}

/// How curl reads a data option's value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DataKind {
    /// `-d` / `--data` / `--data-ascii` / `--data-binary` / `--json`:
    /// `@FILE` reads a file.
    Data,
    /// `--data-raw` / `--form-string`: never a file.
    Raw,
    /// `--data-urlencode`: `@FILE` / `name@FILE` read a file.
    Urlencode,
    /// `-F` / `--form`: `name=@FILE` / `name=<FILE` read a file.
    Form,
}

/// A value that is only partly literal: a run-time part sitting where a
/// file reference could start is assumed to be one (`*`, dynamic root "").
fn data_value(v: &Word, f: &mut ExecFacts, kind: DataKind) {
    f.net.sends_data = true;
    if kind == DataKind::Raw {
        return;
    }
    let prefix = v.literal_prefix();
    let file: Option<Word> = match kind {
        DataKind::Data => strip_lit_prefix(v, "@"),
        DataKind::Urlencode => {
            let eq = prefix.find('=');
            match prefix.find('@') {
                Some(i) if eq.is_none_or(|e| i < e) => {
                    prefix.get(..=i).and_then(|pre| strip_lit_prefix(v, pre))
                }
                _ => None,
            }
        }
        DataKind::Form => {
            let i = prefix.find("=@").or_else(|| prefix.find("=<"));
            i.and_then(|i| prefix.get(..i + 2))
                .and_then(|pre| strip_lit_prefix(v, pre))
        }
        DataKind::Raw => None,
    };
    if let Some(fw) = file {
        let fw = match fw.literal() {
            // `name=@file;type=x`
            Some(l) => Word::lit(l.split(';').next().unwrap_or(&l)),
            None => fw,
        };
        if fw.literal().as_deref() != Some("-") {
            add_path(&mut f.files.read, &fw);
        }
        f.net.sends_file = true;
        return;
    }
    if v.literal().is_none() {
        let possible = match kind {
            DataKind::Data => prefix.is_empty(),
            DataKind::Urlencode => !prefix.contains('='),
            DataKind::Form => !prefix.contains('=') || prefix.ends_with('='),
            DataKind::Raw => false,
        };
        if possible {
            f.net.sends_file = true;
            f.files.read.insert(super::files::dynamic_path());
        }
    }
}

/// Record a header NAME (lower-case, no quotes); a name only known at run
/// time is `*` (and may be `@FILE`).
fn header_name(v: &Word, f: &mut ExecFacts) {
    let lit = v.literal();
    let text = lit.clone().unwrap_or_else(|| v.literal_prefix());
    if text.starts_with('@') {
        if let Some(file) = strip_lit_prefix(v, "@") {
            add_path(&mut f.files.read, &file);
        }
        f.net.headers.insert("*".to_string());
        f.net.auth = true;
        return;
    }
    let name = match (&lit, text.split_once(':')) {
        (_, Some((n, _))) => lc(n.trim()),
        (Some(l), None) => lc(l.trim()),
        (None, None) => {
            if text.is_empty() {
                // The whole header may be `@FILE`.
                f.files.read.insert(super::files::dynamic_path());
            }
            "*".to_string()
        }
    };
    if !name.is_empty() {
        if name == "authorization"
            || name == "cookie"
            || name == "*"
            || name.contains("token")
            || name.contains("api-key")
        {
            f.net.auth = true;
        }
        f.net.headers.insert(name);
    }
}

/// A file-valued option (`-o FILE`): `-` and `/dev/null` are not files.
fn file_opt(v: &Word, write: bool, f: &mut ExecFacts) {
    if matches!(v.literal().as_deref(), Some("-") | Some("/dev/null")) {
        return;
    }
    if write {
        add_path(&mut f.files.write, v);
    } else {
        add_path(&mut f.files.read, v);
    }
}

fn url_basename(f: &ExecFacts) -> Option<String> {
    f.net
        .paths
        .iter()
        .next()
        .and_then(|p| p.rsplit('/').next())
        .filter(|b| !b.is_empty())
        .map(|b| format!("rel:{b}"))
}

/// `(name, value)` of a curl option word with a run-time part: `--name=…`
/// or a short cluster of boolean letters up to a value letter.
fn dynamic_option(w: &Word, pre: &str) -> Option<(String, Option<Word>)> {
    if let Some(long) = pre.strip_prefix("--") {
        let (n, _) = long.split_once('=')?;
        let name = format!("--{n}");
        let value = strip_lit_prefix(w, &format!("{name}="));
        return Some((name, value));
    }
    for (k, c) in pre.char_indices().skip(1) {
        if CURL_VALUE_SHORT.contains(c) {
            let value = strip_lit_prefix(w, pre.get(..k + c.len_utf8()).unwrap_or(pre));
            return Some((format!("-{c}"), value));
        }
    }
    None
}

/// Some word may be any option of the program (`-K FILE`, `-x PROXY`,
/// `-X DELETE`, another URL): the hosts, the files read and the option set
/// are unknown (`flags` holds `*`).
fn any_option(f: &mut ExecFacts) {
    f.net.dynamic_host = true;
    f.net.config_file = true;
    f.files.read.insert(super::files::dynamic_path());
    f.flags.insert("*".to_string());
}

/// Does a word of `args` expand to several words at run time — an
/// unquoted `$Q` in `https://h/api?q=$Q` may be `x -X DELETE https://h/…`?
fn splits_into_words(args: &[Word]) -> bool {
    args.iter()
        .any(|w| w.literal().is_none() && may_add_words(w))
}

fn curl(exec: &Execution, f: &mut ExecFacts) {
    // The generic model splits every short cluster into letters (`-XGET`
    // gave `-X -G -E -T`, a false `-G`); curl's own option table decides.
    f.flags.clear();
    let args = &exec.args;
    let mut method: Option<String> = None;
    // Every `-X` value, for `--next` (each request has its own options).
    let mut methods: Vec<String> = Vec::new();
    let mut ledger = OptionLedger::default();
    let known_long: Vec<&str> = [CURL_VALUE_LONG, CURL_BOOL_LONG].concat();
    let mut implied: Option<&str> = None;
    let mut head = false;
    let mut get = false;
    let mut remote_name = false;
    let mut i = 0;
    let mut only_urls = false;
    let mut urls: Vec<Word> = Vec::new();
    while i < args.len() {
        let w = &args[i];
        let lit = w.literal();
        // An option whose value is only known at run time (`--config="$C"`,
        // `-H"$H"`): the literal prefix names it, the value is the rest.
        let pre = w.literal_prefix();
        let dyn_opt = lit.is_none() && !only_urls && pre.starts_with('-') && pre.len() > 1;
        let a = match (&lit, only_urls) {
            (Some(a), false) => a.clone(),
            _ if dyn_opt => pre.clone(),
            _ => {
                add_url(w, f, "http");
                urls.push(w.clone());
                i += 1;
                continue;
            }
        };
        if a == "--" && !dyn_opt {
            only_urls = true;
            i += 1;
            continue;
        }
        let (name, value): (String, Option<Word>) = if dyn_opt {
            if !a.starts_with("--") {
                // Boolean letters before the value letter still apply.
                for c in a
                    .chars()
                    .skip(1)
                    .take_while(|c| !CURL_VALUE_SHORT.contains(*c))
                {
                    match c {
                        'k' => f.net.insecure = true,
                        'I' => head = true,
                        'G' => get = true,
                        'O' => remote_name = true,
                        _ => {}
                    }
                    f.flags.insert(format!("-{c}"));
                }
            }
            match dynamic_option(w, &a) {
                Some(nv) => nv,
                None => {
                    // Unknown option (`-$X`, `--$X`): it may be anything,
                    // `-K FILE` / `-x PROXY` / `-o FILE` included.
                    any_option(f);
                    i += 1;
                    continue;
                }
            }
        } else if let Some(long) = a.strip_prefix("--") {
            let (n, inline) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(Word::lit(v))),
                None => (format!("--{long}"), None),
            };
            let abbreviated = abbreviated_long(&n, &known_long, CURL_BOOL_LONG);
            if abbreviated {
                // `--req DELETE`: curl takes a unique prefix.
                ledger.ambiguous(&n);
            }
            match curl_long_arity(&n) {
                LongArity::Value if inline.is_none() => {
                    i += 1;
                    (n, args.get(i).cloned())
                }
                LongArity::Unknown
                    if inline.is_none() && !abbreviated && hides_an_option(args.get(i + 1)) =>
                {
                    // A newer option: the next word may be its value
                    // (`--new-opt -X GET`).
                    ledger.ambiguous(&n);
                    (n, None)
                }
                _ => (n, inline),
            }
        } else if a.starts_with('-') && a.len() > 1 {
            // Short cluster: bools until a value letter.
            let chars: Vec<char> = a.chars().skip(1).collect();
            let mut res = (String::new(), None);
            for (k, c) in chars.iter().enumerate() {
                if CURL_VALUE_SHORT.contains(*c) {
                    let rest: String = chars[k + 1..].iter().collect();
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).cloned()
                    } else {
                        Some(Word::lit(&rest))
                    };
                    res = (format!("-{c}"), v);
                    break;
                }
                match c {
                    'k' => f.net.insecure = true,
                    'I' => head = true,
                    'G' => get = true,
                    'O' => remote_name = true,
                    'J' | 'L' | 's' | 'S' | 'f' | 'v' | 'i' | 'N' | 'g' | 'q' | 'n' | '#' | '0'
                    | '1' | '2' | '3' | '4' | '6' | 'l' | 'j' | 'R' | 'B' | 'a' | 'p' | 'Z'
                    | 'M' | 'V' | 'h' => {}
                    _ => {}
                }
                f.flags.insert(format!("-{c}"));
            }
            res
        } else {
            add_url(w, f, "http");
            urls.push(w.clone());
            i += 1;
            continue;
        };
        i += 1;
        if name.is_empty() {
            continue;
        }
        f.flags.insert(name.clone());
        let v = value.unwrap_or_else(|| Word::lit(""));
        match name.as_str() {
            "-X" | "--request" => {
                // The last one wins within a request (curl documents it).
                let m = v
                    .literal()
                    .map_or_else(|| "*".to_string(), |m| m.to_ascii_uppercase());
                methods.push(m.clone());
                method = Some(m);
            }
            "-d" | "--data" | "--data-binary" | "--data-ascii" | "--json" => {
                implied.get_or_insert("POST");
                data_value(&v, f, DataKind::Data);
            }
            "--data-raw" => {
                implied.get_or_insert("POST");
                data_value(&v, f, DataKind::Raw);
            }
            "--data-urlencode" => {
                implied.get_or_insert("POST");
                data_value(&v, f, DataKind::Urlencode);
            }
            "-F" | "--form" => {
                implied.get_or_insert("POST");
                data_value(&v, f, DataKind::Form);
            }
            "--form-string" => {
                implied.get_or_insert("POST");
                data_value(&v, f, DataKind::Raw);
            }
            "-T" | "--upload-file" => {
                implied = Some("PUT");
                f.net.uploads = true;
                if v.literal().as_deref() != Some("-") {
                    add_path(&mut f.files.read, &v);
                }
            }
            "-o" | "--output" | "--output-dir" | "-D" | "--dump-header" | "-c" | "--cookie-jar"
            | "--trace" | "--trace-ascii" | "--stderr" | "--etag-save" => file_opt(&v, true, f),
            "-K" | "--config" => {
                f.net.config_file = true;
                if v.literal().as_deref() != Some("-") {
                    add_path(&mut f.files.read, &v);
                }
            }
            "-b" | "--cookie" => {
                // `NAME=VALUE` is a cookie, anything else a cookie file.
                let text = v.literal().unwrap_or_else(|| v.literal_prefix());
                if !text.contains('=') {
                    add_path(&mut f.files.read, &v);
                }
            }
            "--cacert" | "--cert" | "-E" | "--key" | "--etag-compare" => file_opt(&v, false, f),
            "-H" | "--header" | "--proxy-header" => header_name(&v, f),
            "-u" | "--user" | "--oauth2-bearer" | "--aws-sigv4" | "-U" | "--proxy-user" => {
                f.net.auth = true
            }
            "-x"
            | "--proxy"
            | "--resolve"
            | "--connect-to"
            | "--preproxy"
            | "--socks5"
            | "--socks5-hostname"
            | "--socks4"
            | "--socks4a"
            | "--unix-socket"
            | "--abstract-unix-socket" => f.net.redirected = true,
            "-k" | "--insecure" | "--proxy-insecure" => f.net.insecure = true,
            "-I" | "--head" => head = true,
            "-G" | "--get" => get = true,
            "-O" | "--remote-name" | "--remote-name-all" => remote_name = true,
            "--url" => {
                add_url(&v, f, "http");
                urls.push(v.clone());
            }
            _ => {}
        }
    }
    if splits_into_words(args) {
        any_option(f);
    }
    let m = match (method, head, get) {
        // Any option may be `-X …`.
        _ if f.flags.contains("*") => "*".to_string(),
        (Some(m), _, _) => m,
        (None, true, _) => "HEAD".to_string(),
        (None, _, true) => "GET".to_string(),
        (None, _, _) => implied.unwrap_or("GET").to_string(),
    };
    // `-G`: the data goes into the URL query of a GET / HEAD.
    if get && f.net.sends_data {
        f.net.query_data = true;
    }
    // Options that change which requests are made, or how.
    let blocked = f.flags.iter().any(|x| {
        matches!(
            x.as_str(),
            "--next" | "-:" | "--request-target" | "--variable" | "--proto-default" | "*"
        ) || x.starts_with("--expand-")
    });
    let opts = ReadOpts {
        globoff: f.flags.contains("-g") || f.flags.contains("--globoff"),
        blocked,
    };
    read_query::fill(&mut f.net, &urls, &m, opts);
    f.net.methods.insert(m);
    if f.flags.contains("--next") || f.flags.contains("-:") {
        // Several requests, each with its own method: an earlier `-X
        // DELETE` is not replaced by a later `-X GET`. Which options
        // belong to which request is not tracked, so every method any of
        // them may use is recorded.
        f.net.methods.extend(methods);
        f.net.methods.insert("GET".to_string());
        if f.net.sends_data {
            f.net.methods.insert("POST".to_string());
        }
        if f.net.uploads {
            f.net.methods.insert("PUT".to_string());
        }
        if head {
            f.net.methods.insert("HEAD".to_string());
        }
    }
    f.unanalyzable.extend(ledger.issues());
    if remote_name {
        if let Some(b) = url_basename(f) {
            f.files.write.insert(b);
        }
    }
}

fn wget(exec: &Execution, f: &mut ExecFacts) {
    f.flags.clear();
    let args = &exec.args;
    let mut method = "GET".to_string();
    let mut output_set = false;
    let mut urls: Vec<Word> = Vec::new();
    let mut ledger = OptionLedger::default();
    let known_long: Vec<&str> = [WGET_VALUE, WGET_BOOL_LONG].concat();
    let mut only_urls = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        i += 1;
        let lit = w.literal();
        // An option word that ends at run time (`"--method=DELETE$Z"`,
        // `-O"$F"`) is read by its literal start.
        let pre = w.literal_prefix();
        let dyn_opt = lit.is_none() && pre.starts_with('-') && pre.len() > 1;
        let a = match &lit {
            Some(a) => a.clone(),
            None if dyn_opt => pre,
            None => String::new(),
        };
        if only_urls || !a.starts_with('-') || a.len() < 2 {
            add_url(w, f, "http");
            urls.push(w.clone());
            continue;
        }
        if a == "--" && !dyn_opt {
            only_urls = true;
            continue;
        }
        // The options this word holds: `(name, value)`.
        let mut opts: Vec<(String, Option<Word>)> = Vec::new();
        if let Some(long) = a.strip_prefix("--") {
            let (name, has_inline) = match long.split_once('=') {
                Some((n, _)) => (format!("--{n}"), true),
                None => (a.clone(), false),
            };
            if dyn_opt && !has_inline {
                // `--meth$X`: the name is only complete at run time.
                ledger.ambiguous(&name);
                continue;
            }
            let abbreviated = abbreviated_long(&name, &known_long, WGET_BOOL_LONG);
            if abbreviated {
                // `--meth=DELETE`: getopt_long takes a unique prefix.
                ledger.ambiguous(&name);
            }
            let value = if has_inline {
                Some(word_after(w, name.len() + 1))
            } else {
                match wget_long_arity(&name) {
                    LongArity::Value => {
                        i += 1;
                        args.get(i - 1).cloned()
                    }
                    LongArity::Unknown if !abbreviated && hides_an_option(args.get(i)) => {
                        // The next word may be its value.
                        ledger.ambiguous(&name);
                        None
                    }
                    _ => None,
                }
            };
            opts.push((name, value));
        } else {
            // A getopt cluster: booleans up to the first value letter.
            let mut ended = false;
            for (at, c) in a.char_indices().skip(1) {
                let name = format!("-{c}");
                if WGET_VALUE.contains(&name.as_str()) {
                    let rest_at = at + c.len_utf8();
                    let value = if rest_at < a.len() || dyn_opt {
                        // Attached (`-O-`), possibly ending at run time.
                        Some(word_after(w, rest_at))
                    } else {
                        i += 1;
                        args.get(i - 1).cloned()
                    };
                    opts.push((name, value));
                    ended = true;
                    break;
                }
                opts.push((name, None));
            }
            if dyn_opt && !ended {
                // `-$X`, `-q$X`: more letters may follow at run time.
                ledger.ambiguous(&a.chars().take(2).collect::<String>());
            }
        }
        for (short, value) in opts {
            f.flags.insert(short.clone());
            let v = value.unwrap_or_else(|| Word::lit(""));
            match short.as_str() {
                "-O" | "--output-document" => {
                    output_set = true;
                    file_opt(&v, true, f);
                }
                "-P" | "--directory-prefix" | "-o" | "--output-file" | "-a" | "--append-output"
                | "--save-cookies" => file_opt(&v, true, f),
                "--post-data" | "--body-data" => {
                    method = "POST".to_string();
                    f.net.sends_data = true;
                }
                "--post-file" | "--body-file" => {
                    method = "POST".to_string();
                    f.net.sends_data = true;
                    f.net.sends_file = true;
                    file_opt(&v, false, f);
                }
                "--method" => {
                    method = v
                        .literal()
                        .map_or_else(|| "*".to_string(), |m| m.to_ascii_uppercase())
                }
                "-i" | "--input-file" => {
                    f.net.dynamic_host = true;
                    add_path(&mut f.files.read, &v);
                }
                "--config" => {
                    f.net.config_file = true;
                    add_path(&mut f.files.read, &v);
                }
                "-e" | "--execute" => {
                    f.net.config_file = true;
                    // `-e use_proxy=…` / `-e http_proxy=…`; a command only
                    // known at run time may be one.
                    let text = v.literal().unwrap_or_else(|| v.literal_prefix());
                    if text.contains("proxy") || v.literal().is_none() {
                        f.net.redirected = true;
                    }
                }
                "--header" => header_name(&v, f),
                "--user" | "--password" | "--http-user" | "--http-password" => f.net.auth = true,
                "--no-check-certificate" => f.net.insecure = true,
                "--spider" => output_set = true,
                "--load-cookies" | "--ca-certificate" | "--certificate" | "--private-key" => {
                    file_opt(&v, false, f)
                }
                _ => {}
            }
        }
    }
    if splits_into_words(args) {
        // The extra words may be `--method=…`, `-i FILE`, `-e …`.
        any_option(f);
        method = "*".to_string();
    }
    // Recursion / input files / config: the request set is unknown.
    let blocked = f.flags.iter().any(|x| {
        matches!(
            x.as_str(),
            "*" | "-r"
                | "--recursive"
                | "-m"
                | "--mirror"
                | "-p"
                | "--page-requisites"
                | "-i"
                | "--input-file"
                | "-e"
                | "--execute"
                | "--config"
                | "-B"
                | "--base"
        )
    });
    read_query::fill(
        &mut f.net,
        &urls,
        &method,
        ReadOpts {
            globoff: true,
            blocked,
        },
    );
    f.net.methods.insert(method);
    f.unanalyzable.extend(ledger.issues());
    if !output_set {
        if let Some(b) = url_basename(f) {
            f.files.write.insert(b);
        } else {
            f.files.write.insert("rel:index.html".to_string());
        }
    }
}

fn httpie(exec: &Execution, f: &mut ExecFacts) {
    let mut method: Option<String> = None;
    let mut url_seen = false;
    let mut data = false;
    let mut urls: Vec<Word> = Vec::new();
    let mut ledger = OptionLedger::default();
    let known_long: Vec<&str> = [HTTPIE_VALUE, HTTPIE_BOOL_LONG].concat();
    let mut i = 0;
    let args = &exec.args;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            let pre = w.literal_prefix();
            if pre.starts_with('-') && pre.len() > 1 {
                // An option word that ends at run time.
                match pre.split_once('=') {
                    Some((n, _)) if n.starts_with("--") => {
                        // `"--verify=$V"`: the option, with a run-time value.
                        if abbreviates(n, &known_long) {
                            ledger.ambiguous(n);
                        }
                        f.flags.insert(n.to_string());
                        match n {
                            "--auth" => f.net.auth = true,
                            "--output" | "--download" => {
                                f.files.write.insert(super::files::dynamic_path());
                            }
                            "--proxy" => f.net.redirected = true,
                            // It may be `no`.
                            "--verify" => f.net.insecure = true,
                            _ => {}
                        }
                    }
                    // `--verif$X`, `-$X`: the name ends at run time.
                    _ => ledger.ambiguous(pre.split('=').next().unwrap_or(&pre)),
                }
                i += 1;
                continue;
            }
            if url_seen {
                // A run-time REQUEST_ITEM: a header when its literal prefix
                // says so, else data that may be `field@FILE`.
                match pre.find([':', '=', '@']) {
                    Some(k) if pre.as_bytes().get(k) == Some(&b':') => {
                        f.net.headers.insert(lc(pre.get(..k).unwrap_or("")));
                    }
                    Some(k)
                        if pre.as_bytes().get(k) == Some(&b'=')
                            && !pre.get(k..).unwrap_or("").starts_with("=@") =>
                    {
                        data = true;
                    }
                    _ => {
                        data = true;
                        f.net.sends_file = true;
                        f.files.read.insert(super::files::dynamic_path());
                    }
                }
            } else {
                add_url(w, f, "http");
                urls.push(w.clone());
                url_seen = true;
            }
            i += 1;
            continue;
        };
        if a.starts_with('-') {
            let (name, inline) = match a.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (a.clone(), None),
            };
            let takes = HTTPIE_VALUE.contains(&name.as_str());
            if abbreviates(&name, &known_long) {
                // `--verif=no`: argparse takes a unique prefix.
                ledger.ambiguous(&name);
            }
            let v = if takes && inline.is_none() {
                i += 1;
                args.get(i)
                    .map(|w| w.literal().unwrap_or_else(|| "*".to_string()))
                    .unwrap_or_default()
            } else {
                inline.unwrap_or_default()
            };
            f.flags.insert(name.clone());
            match name.as_str() {
                "-a" | "--auth" => f.net.auth = true,
                "-o" | "--output" | "-d" | "--download" => {
                    if !v.is_empty() {
                        f.files.write.insert(v);
                    }
                }
                "--proxy" => f.net.redirected = true,
                "--verify" if v == "no" || v == "false" => f.net.insecure = true,
                "-f" | "--form" | "--multipart" => data = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if !url_seen
            && method.is_none()
            && a.chars().all(|c| c.is_ascii_uppercase())
            && a.len() >= 3
        {
            method = Some(a);
        } else if !url_seen {
            add_url(w, f, "http");
            urls.push(w.clone());
            url_seen = true;
        } else {
            // REQUEST_ITEM: `h:v` header, `k=v` / `k:=v` data, `k@file` /
            // `k=@file` file, `==` query.
            if let Some((_, file)) = a.split_once('@') {
                f.files.read.insert(file.to_string());
                f.net.uploads = true;
                f.net.sends_file = true;
                data = true;
            } else if a.contains("==") {
            } else if a.contains(":=") || a.contains('=') {
                data = true;
            } else if let Some((h, _)) = a.split_once(':') {
                f.net.headers.insert(lc(h));
            }
        }
        i += 1;
    }
    if data {
        f.net.sends_data = true;
    }
    let splits = splits_into_words(args);
    if splits {
        // The extra words may be a method, options or request items.
        any_option(f);
    }
    let m = method.filter(|_| !splits).unwrap_or_else(|| {
        if splits {
            "*".to_string()
        } else if data {
            "POST".to_string()
        } else {
            "GET".to_string()
        }
    });
    // httpie / xh do not glob URLs; sessions and `--offline` aside, one
    // request per call.
    let blocked = f.flags.iter().any(|x| {
        matches!(
            x.as_str(),
            "*" | "--session" | "--session-read-only" | "--offline"
        )
    });
    read_query::fill(
        &mut f.net,
        &urls,
        &m,
        ReadOpts {
            globoff: true,
            blocked,
        },
    );
    f.net.methods.insert(m);
    f.unanalyzable.extend(ledger.issues());
}

/// Facts for the HTTP clients.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    match exec.bin.as_str() {
        "curl" => curl(exec, f),
        "wget" => wget(exec, f),
        _ => httpie(exec, f),
    }
}

/// R23: the option lists of this model (see [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    let mut curl_short = ModelOptions::new("curl short", &["curl"], &[], &[]);
    curl_short.value = ModelOptions::letters(CURL_VALUE_SHORT);
    vec![
        curl_short,
        ModelOptions::new("curl long", &["curl"], CURL_VALUE_LONG, CURL_BOOL_LONG),
        ModelOptions::new("wget", &["wget"], WGET_VALUE, WGET_BOOL_LONG),
        ModelOptions::new(
            "httpie",
            &["http", "https", "xh", "xhs"],
            HTTPIE_VALUE,
            HTTPIE_BOOL_LONG,
        ),
    ]
}
