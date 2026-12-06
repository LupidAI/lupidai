//! Program flag tables (R23 §5.1): which options a program has, which
//! take a value, which values are secrets.
//!
//! One table per program, used for three things:
//!
//! - **binding**: `--unit=nginx`, `--unit nginx`, `-u nginx` and `-unginx`
//!   all become `context.flag_values["--unit"] = ["nginx"]`. The key is the
//!   flag's CANONICAL name (the first of [`FlagSpec::names`]; the long
//!   name when the flag has one);
//! - **masking**: a program with a table masks the flags its table marks
//!   secret. `journalctl -u nginx` is visible, `mysql -pSECRET` is not. A
//!   program WITHOUT a table keeps the conservative generic lists
//!   ([`crate::mask::GENERIC_SECRET_FLAGS`]). The value of every other
//!   option still goes through [`crate::mask::scrub_value`]
//!   ([`mask_flag_value`] does all of it), so a credential INSIDE a value
//!   (`-e DB_PASSWORD=…`, `--proxy http://user:pw@host`) never reaches
//!   the facts;
//! - **typing**: the schema declares `context.flag_values` per program
//!   from the value flags of its table.
//!
//! # Limits of one table per program
//!
//! [`ProgramSpec::flags`] is one namespace for the whole program, so a
//! letter that means different things in different sub-commands can be
//! listed there once only. Where the readings differ, that table takes
//! the one the program model already used before R23 (kubectl `-f` is
//! `--filename`, `-p` is `--patch`) or, when one reading is a credential,
//! the secret one (docker `-p` is `--password`).
//!
//! Where the other reading matters to policy, the sub-command gets its
//! own entries in [`ProgramSpec::verb_flags`], and
//! [`ProgramSpec::flag_in`] reads them first: under `docker run` and
//! `docker create`, `-v` is `--volume` and `-p` is `--publish`, so
//! `docker run -v /:/host -p 0.0.0.0:22:22` binds
//! `flag_values["--volume"]` and `flag_values["--publish"]`. With any
//! other sub-command, or none, `-p` stays the secret `--password`.
//!
//! Options with an optional value (`journalctl -n`, `sed -i`) are listed
//! without a value: a following word is never consumed, exactly as the
//! program reads it.
//!
//! A wrong table can put a secret into the audit trail, so every `secret`
//! mark here follows the program's manual, and the generic lists stay in
//! force for every program that has no table.

use crate::mask::{mask_header_line, scrub_value, REDACTED};

/// What a program does with an option that is given more than once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    /// One value is used (the one the program honours).
    Last,
    /// Every value is used.
    All,
}

/// One option of a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagSpec {
    /// Every spelling, canonical first (`["--unit", "-u"]`).
    pub names: &'static [&'static str],
    /// The option takes a value.
    pub takes_value: bool,
    /// The value is a credential: always masked.
    pub secret: bool,
    /// What a repeated option means.
    pub repeat: Repeat,
    /// The value is an HTTP header line (`Name: value`): masked only when
    /// the header carries a credential ([`crate::mask::mask_header_line`]).
    pub header: bool,
}

impl FlagSpec {
    /// The canonical name: the key of `context.flag_values`.
    pub fn canonical(&self) -> &'static str {
        self.names.first().copied().unwrap_or("")
    }

    /// Is `name` one of this option's spellings?
    pub fn has_name(&self, name: &str) -> bool {
        self.names.contains(&name)
    }
}

/// The value of `flag` as the facts record it, and whether it was masked
/// (the caller then adds the flag to `context.masked_flags`).
///
/// A secret flag is masked whole. A header flag keeps the header name and
/// masks a credential header's value. Every other value, and a header
/// line that names no credential header, goes through
/// [`crate::mask::scrub_value`]: URL userinfo and query are removed, a
/// `NAME=value` with a secret-looking name keeps the name only, and a
/// value that reads as a credential is masked whole.
pub fn mask_flag_value(flag: &FlagSpec, value: &str) -> (String, bool) {
    if flag.secret {
        return (REDACTED.to_string(), true);
    }
    if flag.header {
        let (line, masked) = mask_header_line(value);
        if masked {
            return (line, true);
        }
    }
    scrub_value(value)
}

/// The options of some sub-commands of a program, where they differ from
/// the program-wide table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerbFlags {
    /// The sub-commands (`context.verb` values) these entries are for.
    pub verbs: &'static [&'static str],
    /// The options, read before [`ProgramSpec::flags`].
    pub flags: &'static [FlagSpec],
}

/// The option table of one program (and its aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramSpec {
    /// Program names this table is for.
    pub bins: &'static [&'static str],
    /// The options.
    pub flags: &'static [FlagSpec],
    /// Keys this program's model writes to `context.opts`.
    pub opts: &'static [&'static str],
    /// Sub-command entries that override [`Self::flags`] (see the module
    /// docs). Empty for most programs.
    pub verb_flags: &'static [VerbFlags],
}

impl ProgramSpec {
    /// The option with this spelling in the program-wide table. Use
    /// [`Self::flag_in`] when the sub-command is known.
    pub fn flag(&self, name: &str) -> Option<&'static FlagSpec> {
        self.flags.iter().find(|f| f.has_name(name))
    }

    /// The option with this spelling under sub-command `verb`: that
    /// sub-command's own entry when it has one, else the program-wide
    /// one. `None` or an unknown verb reads the program-wide table only.
    pub fn flag_in(&self, verb: Option<&str>, name: &str) -> Option<&'static FlagSpec> {
        verb.and_then(|v| {
            self.verb_flags
                .iter()
                .filter(|vf| vf.verbs.contains(&v))
                .flat_map(|vf| vf.flags.iter())
                .find(|f| f.has_name(name))
        })
        .or_else(|| self.flag(name))
    }

    /// The options that take a value, the sub-command ones included.
    pub fn value_flags(&self) -> impl Iterator<Item = &'static FlagSpec> {
        self.flags
            .iter()
            .chain(self.verb_flags.iter().flat_map(|vf| vf.flags.iter()))
            .filter(|f| f.takes_value)
    }

    /// Is `canonical` the canonical name of an option of this program
    /// that takes a value (a key `context.flag_values` is typed with)?
    pub fn has_value_flag(&self, canonical: &str) -> bool {
        self.value_flags().any(|f| f.canonical() == canonical)
    }
}

#[derive(Clone, Copy)]
enum K {
    /// Takes a value; one value is used.
    V,
    /// Takes a value; every value is used.
    A,
    /// Takes a secret value.
    S,
    /// Takes a header line; every value is used.
    H,
    /// Takes no value.
    B,
}

const fn fs(names: &'static [&'static str], kind: K) -> FlagSpec {
    FlagSpec {
        names,
        takes_value: !matches!(kind, K::B),
        secret: matches!(kind, K::S),
        repeat: match kind {
            K::A | K::H => Repeat::All,
            _ => Repeat::Last,
        },
        header: matches!(kind, K::H),
    }
}

/// `KIND: "--long"|"-s", "--other";` groups; canonical name first.
macro_rules! flags {
    ( $( $kind:ident : $( $($name:literal)|+ ),+ ; )* ) => {
        &[ $( $( fs(&[$($name),+], K::$kind) ),+ ),* ]
    };
}

const KUBECTL: &[FlagSpec] = flags! {
    V: "--context", "--cluster", "--user", "--namespace"|"-n", "--server"|"-s", "--kubeconfig",
       "--as", "--as-uid", "--certificate-authority", "--client-certificate", "--client-key",
       "--tls-server-name", "--request-timeout", "--profile", "--profile-output", "--cache-dir",
       "--log-file", "--log-dir", "--v"|"-v", "--kuberc", "--username", "--vmodule",
       "--log-file-max-size", "--log-backtrace-at", "--log-flush-frequency", "--stderrthreshold";
    A: "--as-group", "--as-user-extra";
    S: "--token", "--password", "--from-literal";
    V: "--selector"|"-l", "--field-selector", "--output"|"-o", "--sort-by", "--template",
       "--container"|"-c", "--since", "--since-time", "--tail", "--image", "--replicas", "--type",
       "--patch"|"-p", "--timeout", "--port", "--target-port", "--name", "--overrides",
       "--field-manager", "--grace-period", "--to-revision", "--revision", "--chunk-size",
       "--max-log-requests", "--pod-running-timeout", "--limit-bytes", "--serviceaccount",
       "--restart", "--labels", "--subresource", "--for", "--current-replicas", "--min", "--max",
       "--cpu-percent", "--protocol", "--kustomize"|"-k", "--resource-version", "--profile-name",
       "--raw", "--api-group", "--api-version", "--types", "--copy-to", "--target", "--retries",
       "--duration", "--schedule", "--from", "--requests", "--limits", "--annotations",
       "--pod-selector", "--skip-wait-for-delete-timeout";
    A: "--label-columns"|"-L", "--from-file", "--from-env-file", "--address", "--env"|"-e",
       "--filename"|"-f", "--prune-allowlist", "--categories", "--verbs", "--set-image",
       "--audience";
    B: "--insecure-skip-tls-verify", "--match-server-version", "--warnings-as-errors",
       "--disable-compression", "--help"|"-h", "--all-namespaces"|"-A", "--watch"|"-w",
       "--watch-only", "--output-watch-events", "--no-headers", "--show-labels", "--show-kind",
       "--show-managed-fields", "--show-events", "--ignore-not-found", "--server-print",
       "--allow-missing-template-keys", "--recursive"|"-R", "--all", "--force", "--now", "--wait",
       "--dry-run", "--cascade", "--validate", "--previous", "--timestamps", "--all-containers",
       "--all-pods", "--follow", "--prefix", "--ignore-errors",
       "--insecure-skip-tls-verify-backend", "--stdin"|"-i", "--tty"|"-t", "--quiet"|"-q",
       "--containers", "--sum", "--use-protocol-buffers", "--server-side", "--force-conflicts",
       "--overwrite", "--local", "--list", "--record", "--prune", "--save-config", "--edit",
       "--windows-line-endings", "--current", "--minify", "--flatten", "--merge", "--client",
       "--short", "--namespaced", "--cached", "--attach", "--rm", "--leave-stdin-open",
       "--privileged", "--expose", "--command", "--share-processes", "--replace",
       "--delete-emptydir-data", "--ignore-daemonsets", "--disable-eviction", "--no-preserve";
};

const AWS: &[FlagSpec] = flags! {
    V: "--profile", "--region", "--endpoint-url", "--output", "--query", "--ca-bundle",
       "--cli-read-timeout", "--cli-connect-timeout", "--color", "--cli-binary-format",
       "--cli-input-json", "--cli-input-yaml", "--document-name", "--document-version",
       "--document-hash", "--document-hash-type", "--timeout-seconds", "--comment",
       "--output-s3-region", "--output-s3-bucket-name", "--output-s3-key-prefix",
       "--max-concurrency", "--max-errors", "--service-role-arn", "--notification-config",
       "--cloud-watch-output-config", "--alarm-configuration", "--target", "--reason";
    A: "--include", "--exclude", "--instance-ids", "--targets";
    // SSM document parameters carry the commands and may carry secrets:
    // the facts record their KEYS only (`remote.parameters`).
    S: "--parameters", "--secret-string", "--secret-binary", "--password",
       "--master-user-password", "--auth-token", "--client-secret", "--new-password",
       "--old-password";
    B: "--no-verify-ssl", "--no-paginate", "--debug", "--no-sign-request", "--no-cli-pager",
       "--cli-auto-prompt", "--no-cli-auto-prompt", "--version", "--recursive", "--dryrun",
       "--dry-run", "--quiet", "--no-progress", "--follow-symlinks", "--no-follow-symlinks",
       "--only-show-errors", "--no-guess-mime-type", "--force", "--delete", "--exact-timestamps",
       "--size-only", "--human-readable", "--summarize", "--generate-cli-skeleton",
       "--with-decryption";
};

const SSH: &[FlagSpec] = flags! {
    V: "-b", "-c", "-E", "-e", "-F", "-I", "-J", "-l", "-m", "-O", "-p", "-Q", "-S", "-W", "-w",
       "-B", "-P";
    A: "-D", "-i", "-L", "-o", "-R";
    B: "-4", "-6", "-A", "-a", "-C", "-f", "-G", "-g", "-K", "-k", "-M", "-N", "-n", "-q", "-s",
       "-T", "-t", "-V", "-v", "-X", "-x", "-Y", "-y";
};

const SCP: &[FlagSpec] = flags! {
    V: "-c", "-D", "-F", "-J", "-l", "-P", "-S";
    A: "-i", "-o", "-X";
    B: "-3", "-4", "-6", "-A", "-B", "-C", "-O", "-p", "-q", "-R", "-r", "-s", "-T", "-v";
};

const SFTP: &[FlagSpec] = flags! {
    V: "-B", "-b", "-c", "-D", "-F", "-J", "-l", "-P", "-R", "-S", "-s";
    A: "-i", "-o", "-X";
    B: "-4", "-6", "-A", "-a", "-C", "-f", "-N", "-p", "-q", "-r", "-v";
};

const RSYNC: &[FlagSpec] = flags! {
    V: "--rsh"|"-e", "--block-size"|"-B", "--temp-dir"|"-T", "--rsync-path", "--files-from",
       "--password-file", "--log-file", "--backup-dir", "--partial-dir", "--chmod", "--chown",
       "--port", "--timeout", "--bwlimit", "--max-size", "--min-size";
    A: "--filter"|"-f", "--exclude", "--include", "--exclude-from", "--include-from";
    B: "--archive"|"-a", "--verbose"|"-v", "--recursive"|"-r", "--compress"|"-z", "--delete",
       "--dry-run"|"-n", "--quiet"|"-q", "--progress", "--partial", "--human-readable"|"-h",
       "--update"|"-u", "--links"|"-l", "--perms"|"-p", "--times"|"-t", "--owner"|"-o",
       "--group"|"-g", "--checksum"|"-c", "--remove-source-files", "--inplace", "--stats",
       "--itemize-changes"|"-i", "--one-file-system"|"-x", "--hard-links"|"-H", "--acls"|"-A",
       "--xattrs"|"-X", "--sparse"|"-S", "--whole-file"|"-W", "--relative"|"-R",
       "--copy-links"|"-L", "--existing", "--ignore-existing", "--delete-after",
       "--delete-before", "--delete-excluded", "--force", "--numeric-ids", "--size-only",
       "--list-only", "--mkpath", "--backup"|"-b", "--devices", "--specials", "-D", "-P";
};

const CURL: &[FlagSpec] = flags! {
    V: "--request"|"-X", "--proxy"|"-x", "--user-agent"|"-A", "--referer"|"-e",
       "--cookie-jar"|"-c", "--dump-header"|"-D", "--max-time"|"-m", "--write-out"|"-w",
       "--range"|"-r", "--time-cond"|"-z", "--speed-limit"|"-Y", "--speed-time"|"-y",
       "--continue-at"|"-C", "--ftp-port"|"-P";
    A: "--data"|"-d", "--form"|"-F", "--output"|"-o", "--upload-file"|"-T", "--config"|"-K",
       "--quote"|"-Q", "--telnet-option"|"-t", "--url", "--data-ascii", "--data-binary",
       "--data-raw", "--data-urlencode", "--form-string", "--json", "--resolve", "--connect-to",
       "--mail-rcpt", "--url-query", "--variable";
    H: "--header"|"-H", "--proxy-header";
    // `--cert` and `--proxy-cert` may carry `:password`; cookies are
    // session credentials.
    S: "--user"|"-u", "--proxy-user"|"-U", "--oauth2-bearer", "--pass", "--proxy-pass",
       "--tlspassword", "--proxy-tlspassword", "--cookie"|"-b", "--cert"|"-E", "--proxy-cert";
    V: "--abstract-unix-socket", "--alt-svc", "--aws-sigv4", "--cacert", "--capath",
       "--cert-type", "--ciphers", "--connect-timeout", "--create-file-mode", "--crlfile",
       "--curves", "--delegation", "--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr",
       "--dns-servers", "--doh-url", "--ech", "--egd-file", "--engine", "--etag-compare",
       "--etag-save", "--expect100-timeout", "--ftp-account", "--ftp-alternative-to-user",
       "--ftp-method", "--ftp-ssl-ccc-mode", "--happy-eyeballs-timeout-ms",
       "--haproxy-clientip", "--hostpubmd5", "--hostpubsha256", "--hsts", "--interface",
       "--ip-tos", "--ipfs-gateway", "--keepalive-cnt", "--keepalive-time", "--key",
       "--key-type", "--knownhosts", "--krb", "--krb4", "--libcurl", "--limit-rate",
       "--local-port", "--login-options", "--mail-auth", "--mail-from", "--max-filesize",
       "--max-redirs", "--netrc-file", "--noproxy", "--output-dir", "--parallel-max",
       "--parallel-max-host", "--pinnedpubkey", "--preproxy", "--proto", "--proto-default",
       "--proto-redir", "--proxy-cacert", "--proxy-capath", "--proxy-cert-type",
       "--proxy-ciphers", "--proxy-crlfile", "--proxy-key", "--proxy-key-type",
       "--proxy-pinnedpubkey", "--proxy-service-name", "--proxy-tls13-ciphers",
       "--proxy-tlsauthtype", "--proxy-tlsuser", "--proxy1.0", "--pubkey", "--random-file",
       "--rate", "--request-target", "--retry", "--retry-delay", "--retry-max-time",
       "--sasl-authzid", "--service-name", "--sigalgs", "--socks4", "--socks4a", "--socks5",
       "--socks5-gssapi-service", "--socks5-hostname", "--ssl-sessions", "--stderr",
       "--tftp-blksize", "--tls-max", "--tls13-ciphers", "--tlsauthtype", "--tlsuser", "--trace",
       "--trace-ascii", "--trace-config", "--unix-socket", "--upload-flags", "--vlan-priority";
    B: "--silent"|"-s", "--show-error"|"-S", "--location"|"-L", "--insecure"|"-k", "--head"|"-I",
       "--include"|"-i", "--verbose"|"-v", "--fail"|"-f", "--get"|"-G", "--remote-name"|"-O",
       "--remote-header-name"|"-J", "--no-buffer"|"-N", "--globoff"|"-g", "--append"|"-a",
       "--list-only"|"-l", "--netrc"|"-n", "--disable"|"-q", "--remote-time"|"-R",
       "--parallel"|"-Z", "--junk-session-cookies"|"-j", "--proxytunnel"|"-p",
       "--use-ascii"|"-B", "--http1.0"|"-0", "--tlsv1"|"-1", "--sslv2"|"-2", "--sslv3"|"-3",
       "--ipv4"|"-4", "--ipv6"|"-6", "--progress-bar"|"-#", "--help"|"-h", "--version"|"-V",
       "--manual"|"-M", "--next"|"-:";
    B: "--alpn", "--anyauth", "--basic", "--buffer", "--ca-native", "--cert-status", "--clobber",
       "--compressed", "--compressed-ssh", "--create-dirs", "--crlf", "--digest",
       "--disable-eprt", "--disable-epsv", "--disallow-username-in-url", "--doh-cert-status",
       "--doh-insecure", "--dump-ca-embed", "--eprt", "--epsv", "--fail-early",
       "--fail-with-body", "--false-start", "--follow", "--form-escape", "--ftp-create-dirs",
       "--ftp-pasv", "--ftp-pret", "--ftp-skip-pasv-ip", "--ftp-ssl", "--ftp-ssl-ccc",
       "--ftp-ssl-control", "--ftp-ssl-reqd", "--haproxy-protocol", "--http0.9", "--http1.1",
       "--http2", "--http2-prior-knowledge", "--http3", "--http3-only",
       "--ignore-content-length", "--keepalive", "--location-trusted", "--mail-rcpt-allowfails",
       "--metalink", "--mptcp", "--negotiate", "--netrc-optional", "--npn", "--ntlm",
       "--ntlm-wb", "--out-null", "--parallel-immediate", "--path-as-is", "--post301",
       "--post302", "--post303", "--progress-meter", "--proxy-anyauth", "--proxy-basic",
       "--proxy-ca-native", "--proxy-digest", "--proxy-http2", "--proxy-insecure",
       "--proxy-negotiate", "--proxy-ntlm", "--proxy-ssl-allow-beast",
       "--proxy-ssl-auto-client-cert", "--proxy-tlsv1", "--raw", "--remote-name-all",
       "--remove-on-error", "--retry-all-errors", "--retry-connrefused", "--sasl-ir",
       "--sessionid", "--show-headers", "--skip-existing", "--socks5-basic", "--socks5-gssapi",
       "--socks5-gssapi-nec", "--ssl", "--ssl-allow-beast", "--ssl-auto-client-cert",
       "--ssl-no-revoke", "--ssl-reqd", "--ssl-revoke-best-effort", "--styled-output",
       "--suppress-connect-headers", "--tcp-fastopen", "--tcp-nodelay", "--tftp-no-options",
       "--tls-earlydata", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3", "--tr-encoding",
       "--trace-ids", "--trace-time", "--xattr";
};

const WGET: &[FlagSpec] = flags! {
    V: "--append-output"|"-a", "--accept"|"-A", "--base"|"-B", "--domains"|"-D",
       "--input-file"|"-i", "--include-directories"|"-I", "--level"|"-l", "--output-file"|"-o",
       "--output-document"|"-O", "--directory-prefix"|"-P", "--quota"|"-Q", "--reject"|"-R",
       "--tries"|"-t", "--timeout"|"-T", "--user-agent"|"-U", "--wait"|"-w",
       "--exclude-directories"|"-X", "-n";
    A: "--execute"|"-e";
    H: "--header";
    S: "--password", "--http-password", "--ftp-password", "--proxy-password";
    V: "--accept-regex", "--backups", "--bind-address", "--bind-dns-address", "--body-data",
       "--body-file", "--ca-certificate", "--ca-directory", "--certificate",
       "--certificate-type", "--ciphers", "--compression", "--config", "--connect-timeout",
       "--crl-file", "--cut-dirs", "--default-page", "--dns-servers", "--dns-timeout",
       "--dot-style", "--egd-file", "--exclude-domains", "--follow-tags", "--ftp-user",
       "--hsts-file", "--http-user", "--ignore-tags", "--input-metalink", "--limit-rate",
       "--load-cookies", "--local-encoding", "--max-redirect", "--metalink-index", "--method",
       "--pinnedpubkey", "--post-data", "--post-file", "--prefer-family",
       "--preferred-location", "--private-key", "--private-key-type", "--progress",
       "--proxy-user", "--random-file", "--read-timeout", "--referer", "--regex-type",
       "--reject-regex", "--rejected-log", "--remote-encoding", "--report-speed",
       "--restrict-file-names", "--retry-on-http-error", "--save-cookies", "--secure-protocol",
       "--start-pos", "--use-askpass", "--user", "--waitretry", "--warc-cdx-dedup",
       "--warc-dedup", "--warc-file", "--warc-header", "--warc-max-size", "--warc-tempdir";
    B: "--background"|"-b", "--continue"|"-c", "--debug"|"-d", "--force-html"|"-F",
       "--help"|"-h", "--convert-links"|"-k", "--backup-converted"|"-K", "--relative"|"-L",
       "--mirror"|"-m", "--timestamping"|"-N", "--page-requisites"|"-p", "--quiet"|"-q",
       "--recursive"|"-r", "--server-response"|"-S", "--span-hosts"|"-H", "--verbose"|"-v",
       "--version"|"-V", "--force-directories"|"-x", "--inet4-only"|"-4", "--inet6-only"|"-6",
       "--adjust-extension"|"-E";
    B: "--ask-password", "--auth-no-challenge", "--cache", "--check-certificate", "--clobber",
       "--content-disposition", "--content-on-error", "--convert-file-only", "--cookies",
       "--delete-after", "--directories", "--dns-cache", "--follow-ftp",
       "--ftps-clear-data-connection", "--ftps-fallback-to-ftp", "--ftps-implicit",
       "--ftps-resume-ssl", "--glob", "--host-directories", "--hsts", "--html-extension",
       "--http-keep-alive", "--https-only", "--if-modified-since", "--ignore-case",
       "--ignore-length", "--iri", "--keep-badhash", "--keep-session-cookies",
       "--metalink-over-http", "--netrc", "--no-config", "--non-verbose", "--parent",
       "--passive-ftp", "--preserve-permissions", "--protocol-directories", "--proxy",
       "--random-wait", "--remove-listing", "--retr-symlinks", "--retry-connrefused",
       "--retry-on-host-error", "--save-headers", "--show-progress", "--spider",
       "--strict-comments", "--trust-server-names", "--unlink", "--use-server-timestamps",
       "--warc-cdx", "--warc-compression", "--warc-digests", "--warc-keep-log", "--xattr";
};

const HTTPIE: &[FlagSpec] = flags! {
    V: "--output"|"-o", "--verify", "--cert", "--cert-key", "--session", "--session-read-only",
       "--auth-type"|"-A", "--timeout", "--pretty", "--style"|"-s", "--print"|"-p";
    A: "--proxy";
    S: "--auth"|"-a";
    B: "--form"|"-f", "--multipart", "--download"|"-d", "--offline", "--json"|"-j",
       "--verbose"|"-v", "--headers"|"-h", "--body"|"-b", "--follow"|"-F", "--check-status",
       "--ignore-stdin"|"-I", "--stream"|"-S", "--continue"|"-c", "--quiet"|"-q", "--all",
       "--help", "--version";
};

const GIT: &[FlagSpec] = flags! {
    V: "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--list-cmds";
    A: "-C", "-c", "--config-env";
    B: "--no-pager"|"-P", "--paginate"|"-p", "--bare", "--no-replace-objects",
       "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
       "--no-optional-locks", "--no-advice", "--html-path", "--man-path", "--info-path",
       "--version", "--help", "--exec-path";
};

const GH: &[FlagSpec] = flags! {
    V: "--repo"|"-R", "--hostname", "--jq", "--template", "--method", "--input";
    A: "--raw-field", "--field";
    H: "--header";
    B: "--help", "--version", "--paginate", "--with-token", "--web";
};

const HELM: &[FlagSpec] = flags! {
    V: "--kube-context", "--namespace"|"-n", "--kubeconfig", "--kube-apiserver", "--kube-as-user",
       "--kube-ca-file", "--kube-tls-server-name", "--registry-config", "--repository-cache",
       "--repository-config", "--burst-limit", "--qps", "--output"|"-o", "--version", "--repo",
       "--timeout", "--username", "--description", "--revision", "--max-history",
       "--history-max";
    A: "--kube-as-group", "--values"|"-f", "--set", "--set-string", "--set-file", "--set-json";
    S: "--kube-token", "--password";
    B: "--debug", "--kube-insecure-skip-tls-verify", "--help"|"-h", "--install"|"-i",
       "--atomic", "--wait", "--dry-run", "--force", "--create-namespace",
       "--all-namespaces"|"-A", "--all"|"-a", "--devel", "--reuse-values", "--reset-values",
       "--cleanup-on-fail", "--no-hooks", "--skip-crds", "--insecure-skip-tls-verify",
       "--wait-for-jobs", "--dependency-update", "--generate-name"|"-g", "--keep-history";
};

const DOCKER: &[FlagSpec] = flags! {
    V: "--context"|"-c", "--config", "--log-level"|"-l", "--tlscacert", "--tlscert", "--tlskey",
       "--url", "--connection", "--identity", "--root", "--runroot", "--storage-driver",
       "--cgroup-manager", "--namespace"|"-n", "--address"|"-a", "--user"|"-u",
       "--workdir"|"-w", "--detach-keys", "--name", "--network", "--entrypoint", "--hostname",
       "--platform", "--restart", "--cpus", "--format", "--username", "--pid", "--ipc",
       "--since", "--until", "--tail";
    A: "--host"|"-H", "--env"|"-e", "--env-file", "--publish", "--volume", "--mount", "--label",
       "--tag", "--build-arg", "--filter", "--cap-add", "--cap-drop", "--device",
       "--security-opt", "--add-host", "--dns";
    // `-p` is `--publish` for run and `--password` for login: this table
    // takes the secret reading; DOCKER_RUN has the other (module docs).
    S: "--password"|"-p";
    B: "--debug"|"-D", "--tls", "--tlsverify", "--version"|"-v", "--help", "--remote"|"-r",
       "--interactive"|"-i", "--tty"|"-t", "--detach"|"-d", "--rm", "--privileged",
       "--password-stdin", "--all", "--quiet"|"-q", "--no-cache", "--pull", "--init",
       "--read-only", "--follow", "--timestamps", "--force", "--no-trunc";
};

/// `docker run` / `docker create` (and `docker container run|create`,
/// whose verb is `container`): the short spellings people use for the two
/// options a rule most often needs.
const DOCKER_RUN: &[FlagSpec] = flags! {
    A: "--volume"|"-v", "--publish"|"-p";
};

const DOCKER_VERBS: &[VerbFlags] = &[VerbFlags {
    verbs: &["run", "create", "container"],
    flags: DOCKER_RUN,
}];

const GCLOUD: &[FlagSpec] = flags! {
    V: "--project", "--configuration", "--account", "--impersonate-service-account",
       "--verbosity", "--format", "--billing-project", "--flags-file", "--flatten",
       "--trace-token", "--access-token-file", "--filter", "--limit", "--page-size", "--sort-by",
       "--zone", "--region", "--cluster", "--location", "--instance", "--command", "--container",
       "--namespace";
    B: "--quiet"|"-q", "--log-http", "--user-output-enabled", "--no-user-output-enabled",
       "--help"|"-h", "--version", "--internal-ip", "--tunnel-through-iap", "--dry-run";
};

const SYSTEMCTL: &[FlagSpec] = flags! {
    V: "--signal"|"-s", "--lines"|"-n", "--output"|"-o", "--host"|"-H", "--machine"|"-M",
       "--capsule"|"-C", "--root", "--image", "--job-mode", "--kill-whom", "--kill-value",
       "--what", "--timestamp", "--message", "--preset-mode", "--boot-loader-menu",
       "--boot-loader-entry", "--reboot-argument", "--drop-in", "--when";
    A: "--type"|"-t", "--property"|"-p", "-P", "--state";
    B: "--no-pager", "--quiet"|"-q", "--user", "--system", "--global", "--no-legend", "--plain",
       "--full"|"-l", "--all"|"-a", "--now", "--force"|"-f", "--no-block", "--wait", "--no-wall",
       "--no-reload", "--no-ask-password", "--failed", "--reverse", "--recursive"|"-r",
       "--runtime", "--show-types", "--value", "--dry-run", "--help"|"-h", "--version",
       "--with-dependencies", "--show-transaction"|"-T", "--check-inhibitors",
       "--firmware-setup", "--mkdir", "--marked", "--read-only", "--stdin", "-i";
};

const JOURNALCTL: &[FlagSpec] = flags! {
    V: "--output"|"-o", "--priority"|"-p", "--grep"|"-g", "--cursor"|"-c", "--since"|"-S",
       "--until"|"-U", "--directory"|"-D", "--field"|"-F", "--host"|"-H", "--machine"|"-M",
       "--output-fields", "--after-cursor", "--cursor-file", "--root", "--image", "--namespace",
       "--vacuum-size", "--vacuum-time", "--vacuum-files", "--interval";
    A: "--unit"|"-u", "--identifier"|"-t", "--exclude-identifier"|"-T", "--user-unit",
       "--facility", "--file";
    S: "--verify-key";
    // `--lines` / `-n` and `--boot` / `-b` take an OPTIONAL value: listed
    // without one, so a following word is never consumed.
    B: "--follow"|"-f", "--reverse"|"-r", "--no-pager", "--all"|"-a", "--full"|"-l", "--no-full",
       "--quiet"|"-q", "--merge"|"-m", "--boot"|"-b", "--lines"|"-n", "--kernel"|"-k", "--dmesg",
       "--utc", "--no-tail", "--catalog"|"-x", "--pager-end"|"-e", "--system", "--user",
       "--no-hostname", "--list-boots", "--disk-usage", "--flush", "--rotate", "--sync",
       "--header", "--verify", "--show-cursor", "--case-sensitive", "--truncate-newline",
       "--help"|"-h", "--version", "--fields"|"-N", "--list-catalog", "--update-catalog",
       "--setup-keys", "--force", "--relinquish-var", "--smart-relinquish-var",
       "--synchronize-on-exit";
};

const SERVICE: &[FlagSpec] = flags! {
    B: "--status-all", "--full-restart", "--help"|"-h", "--version";
};

const PSQL: &[FlagSpec] = flags! {
    V: "--host"|"-h", "--port"|"-p", "--username"|"-U", "--dbname"|"-d", "--output"|"-o",
       "--log-file"|"-L", "--table-attr"|"-T", "--field-separator"|"-F",
       "--record-separator"|"-R";
    A: "--command"|"-c", "--file"|"-f", "--variable"|"--set"|"-v", "--pset"|"-P";
    // `-W` / `--password` only forces a prompt: it takes no value.
    B: "--list"|"-l", "--no-psqlrc"|"-X", "--single-transaction"|"-1", "--no-password"|"-w",
       "--password"|"-W", "--echo-all"|"-a", "--echo-errors"|"-b", "--echo-queries"|"-e",
       "--echo-hidden"|"-E", "--quiet"|"-q", "--tuples-only"|"-t", "--no-align"|"-A",
       "--expanded"|"-x", "--html"|"-H", "--csv", "--single-step"|"-s", "--single-line"|"-S",
       "--no-readline"|"-n", "--field-separator-zero"|"-z", "--record-separator-zero"|"-0",
       "--help"|"-?", "--version"|"-V";
};

const MYSQL: &[FlagSpec] = flags! {
    V: "--host"|"-h", "--port"|"-P", "--user"|"-u", "--database"|"-D", "--socket"|"-S",
       "--defaults-file", "--defaults-extra-file", "--defaults-group-suffix", "--login-path",
       "--tee", "--prompt", "--delimiter", "--default-character-set", "--character-sets-dir",
       "--ssl-ca", "--ssl-capath", "--ssl-cert", "--ssl-cipher", "--ssl-key", "--ssl-crl",
       "--ssl-crlpath", "--ssl-mode", "--tls-version", "--tls-ciphersuites", "--protocol",
       "--connect-timeout", "--max-allowed-packet", "--net-buffer-length", "--select-limit",
       "--max-join-size", "--histignore", "--plugin-dir", "--default-auth", "--bind-address",
       "--server-public-key-path", "--compression-algorithms", "--zstd-compression-level";
    A: "--execute"|"-e", "--init-command", "--init-command-add";
    S: "--password"|"-p";
    B: "--batch"|"-B", "--skip-column-names"|"-N", "--silent"|"-s", "--table"|"-t",
       "--verbose"|"-v", "--force"|"-f", "--vertical"|"-E", "--raw"|"-r", "--compress"|"-C",
       "--no-auto-rehash"|"-A", "--html"|"-H", "--xml"|"-X", "--quick"|"-q",
       "--unbuffered"|"-n", "--wait"|"-w", "--version"|"-V", "--help"|"-?", "--ssl",
       "--skip-ssl", "--no-defaults", "--print-defaults", "--safe-updates"|"-U",
       "--one-database"|"-o", "--comments"|"-c", "--binary-mode", "--line-numbers",
       "--no-beep"|"-b", "--column-type-info", "--show-warnings", "--reconnect",
       "--local-infile", "--pager";
};

const SQLITE3: &[FlagSpec] = flags! {
    V: "--init"|"-init", "--separator"|"-separator", "--nullvalue"|"-nullvalue",
       "--newline"|"-newline", "--mmap"|"-mmap", "--pagecache"|"-pagecache",
       "--lookaside"|"-lookaside", "--vfs"|"-vfs", "--maxsize"|"-maxsize", "--heap"|"-heap",
       "--nonce"|"-nonce";
    A: "--cmd"|"-cmd";
    B: "--readonly"|"-readonly", "--batch"|"-batch", "--csv"|"-csv", "--json"|"-json",
       "--header"|"-header", "--noheader"|"-noheader", "--line"|"-line", "--list"|"-list",
       "--html"|"-html", "--column"|"-column", "--table"|"-table", "--box"|"-box",
       "--markdown"|"-markdown", "--tabs"|"-tabs", "--ascii"|"-ascii", "--bail"|"-bail",
       "--echo"|"-echo", "--interactive"|"-interactive", "--safe"|"-safe",
       "--memtrace"|"-memtrace", "--stats"|"-stats", "--version"|"-version", "--help"|"-help",
       "--quote"|"-quote", "--deserialize"|"-deserialize", "--append"|"-append", "--zip"|"-zip",
       "--nofollow"|"-nofollow", "--unsafe-testing"|"-unsafe-testing";
};

const MONGOSH: &[FlagSpec] = flags! {
    V: "--host", "--port", "--username"|"-u", "--authenticationDatabase",
       "--authenticationMechanism", "--gssapiServiceName", "--gssapiHostName",
       "--sspiHostnameCanonicalization", "--sspiRealmOverride", "--tlsCAFile",
       "--tlsCertificateKeyFile", "--tlsCertificateSelector", "--tlsCRLFile",
       "--tlsDisabledProtocols", "--sslCAFile", "--sslPEMKeyFile", "--sslCRLFile",
       "--sslCertificateSelector", "--sslDisabledProtocols", "--apiVersion",
       "--keyVaultNamespace", "--kmsURL", "--awsAccessKeyId", "--csfleLibraryPath",
       "--cryptSharedLibPath", "--oidcFlows", "--oidcRedirectUri";
    A: "--eval", "--file"|"-f";
    S: "--password"|"-p", "--tlsCertificateKeyFilePassword", "--sslPEMKeyPassword",
       "--awsIamSessionToken", "--awsSecretAccessKey", "--awsSessionToken";
    B: "--quiet", "--norc", "--nodb", "--shell", "--tls", "--ssl", "--tlsAllowInvalidHostnames",
       "--tlsAllowInvalidCertificates", "--tlsUseSystemCA", "--retryWrites", "--json",
       "--help"|"-h", "--version", "--verbose", "--apiStrict", "--apiDeprecationErrors",
       "--tlsFIPSMode", "--ipv6";
};

const REDIS_CLI: &[FlagSpec] = flags! {
    V: "-h", "-p", "-s", "--user", "-u", "-n", "-r", "-i", "-d", "-D", "-t", "--cacert",
       "--cacertdir", "--cert", "--key", "--sni", "--tls-ciphers", "--tls-ciphersuites",
       "--pattern", "--count", "--memkeys-samples", "--keystats-samples", "--top", "--rdb",
       "--functions-rdb", "--eval", "--intrinsic-latency", "--cluster", "--lru-test",
       "--pipe-timeout", "--cursor", "--show-pushes", "-X";
    S: "--pass"|"-a";
    B: "--tls", "--insecure", "--raw", "--no-raw", "--csv", "--json", "--quoted-json", "--stat",
       "--latency", "--latency-history", "--latency-dist", "--scan", "--bigkeys", "--memkeys",
       "--keystats", "--hotkeys", "--pipe", "--replica", "--slave", "--ldb", "--ldb-sync-mode",
       "--no-auth-warning", "--askpass", "--verbose", "--help", "--version", "-c", "-e", "-x",
       "-2", "-3", "-4", "-6";
};

const GREP: &[FlagSpec] = flags! {
    V: "--max-count"|"-m", "--after-context"|"-A", "--before-context"|"-B", "--context"|"-C",
       "--label", "--binary-files", "--devices"|"-D", "--directories"|"-d", "--group-separator";
    A: "--regexp"|"-e", "--file"|"-f", "--include", "--exclude", "--exclude-dir",
       "--exclude-from";
    B: "--ignore-case"|"-i", "--invert-match"|"-v", "--word-regexp"|"-w", "--line-regexp"|"-x",
       "--count"|"-c", "--files-with-matches"|"-l", "--files-without-match"|"-L",
       "--only-matching"|"-o", "--quiet"|"-q", "--no-messages"|"-s", "--line-number"|"-n",
       "--with-filename"|"-H", "--no-filename"|"-h", "--recursive"|"-r",
       "--dereference-recursive"|"-R", "--extended-regexp"|"-E", "--fixed-strings"|"-F",
       "--basic-regexp"|"-G", "--perl-regexp"|"-P", "--text"|"-a", "--null-data"|"-z",
       "--null"|"-Z", "--byte-offset"|"-b", "--initial-tab"|"-T", "--no-ignore-case",
       "--line-buffered", "--color", "--colour", "--binary"|"-U", "--help", "--version"|"-V",
       "-I";
};

const TAIL: &[FlagSpec] = flags! {
    V: "--lines"|"-n", "--bytes"|"-c", "--pid", "--sleep-interval"|"-s", "--max-unchanged-stats";
    B: "--follow"|"-f", "-F", "--retry", "--quiet"|"-q", "--silent", "--verbose"|"-v",
       "--zero-terminated"|"-z", "--help", "--version";
};

const HEAD: &[FlagSpec] = flags! {
    V: "--lines"|"-n", "--bytes"|"-c";
    B: "--quiet"|"-q", "--silent", "--verbose"|"-v", "--zero-terminated"|"-z", "--help",
       "--version";
};

const FIND: &[FlagSpec] = flags! {
    V: "-xtype", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-atime", "-amin", "-ctime",
       "-cmin", "-newer", "-size", "-user", "-group", "-uid", "-gid", "-perm", "-links", "-inum",
       "-samefile", "-lname", "-ilname", "-fstype", "-printf", "-fprint", "-fls", "-fprint0",
       "-regextype", "-newermt", "-used", "-context";
    A: "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type";
    B: "-delete", "-print", "-print0", "-ls", "-prune", "-quit", "-empty", "-depth", "-mount",
       "-xdev", "-follow", "-daystart", "-noleaf", "-readable", "-writable", "-executable",
       "-nouser", "-nogroup", "-true", "-false", "-not", "-a", "-and", "-o", "-or", "-L", "-H",
       "-P", "-d";
};

const SED: &[FlagSpec] = flags! {
    V: "--line-length"|"-l";
    A: "--expression"|"-e", "--file"|"-f";
    // `-i` / `--in-place` takes an OPTIONAL attached suffix.
    B: "--quiet"|"--silent"|"-n", "--regexp-extended"|"-E"|"-r", "--in-place"|"-i",
       "--separate"|"-s", "--null-data"|"-z", "--unbuffered"|"-u", "--posix", "--debug",
       "--sandbox", "--follow-symlinks", "--help", "--version";
};

const AWK: &[FlagSpec] = flags! {
    V: "--field-separator"|"-F", "--exec"|"-E";
    A: "--assign"|"-v", "--file"|"-f", "--source"|"-e", "--include"|"-i", "--load"|"-l";
    B: "--posix"|"-P", "--traditional"|"-c", "--sandbox"|"-S", "--lint"|"-L", "--version"|"-V",
       "--help"|"-h", "--characters-as-bytes"|"-b", "--csv"|"-k", "--non-decimal-data"|"-n",
       "--re-interval"|"-r", "--optimize"|"-O", "--no-optimize"|"-s", "--bignum"|"-M",
       "--use-lc-numeric"|"-N";
};

// `--arg NAME VALUE` and its relatives take two words: they are not in
// the table, so their words stay in `args`.
const JQ: &[FlagSpec] = flags! {
    V: "--from-file"|"-f", "--indent";
    A: "-L";
    B: "--raw-output"|"-r", "--compact-output"|"-c", "--slurp"|"-s", "--null-input"|"-n",
       "--raw-input"|"-R", "--exit-status"|"-e", "--join-output"|"-j", "--ascii-output"|"-a",
       "--sort-keys"|"-S", "--color-output"|"-C", "--monochrome-output"|"-M", "--tab",
       "--unbuffered", "--seq", "--stream", "--raw-output0", "--help"|"-h", "--version"|"-V";
};

const YQ: &[FlagSpec] = flags! {
    V: "--input-format"|"-p", "--output-format"|"-o", "--indent"|"-I", "--from-file",
       "--front-matter"|"-f", "--split-exp"|"-s";
    B: "--inplace"|"-i", "--null-input"|"-n", "--exit-status"|"-e", "--prettyPrint"|"-P",
       "--colors"|"-C", "--no-colors"|"-M", "--no-doc"|"-N", "--unwrapScalar"|"-r",
       "--verbose"|"-v", "--help"|"-h", "--version"|"-V", "--nul-output"|"-0";
};

const TAR: &[FlagSpec] = flags! {
    V: "--file"|"-f", "--strip-components", "--use-compress-program"|"-I", "--to-command",
       "--rsh-command", "--owner", "--group", "--mode", "--mtime", "--newer"|"-N",
       "--blocking-factor"|"-b", "--tape-length"|"-L", "--label"|"-V";
    A: "--directory"|"-C", "--exclude", "--exclude-from"|"-X", "--files-from"|"-T",
       "--transform"|"--xform", "--checkpoint-action";
    B: "--create"|"-c", "--extract"|"--get"|"-x", "--list"|"-t", "--append"|"-r",
       "--update"|"-u", "--gzip"|"-z", "--bzip2"|"-j", "--xz"|"-J", "--zstd", "--verbose"|"-v",
       "--preserve-permissions"|"-p", "--keep-old-files"|"-k", "--to-stdout"|"-O",
       "--absolute-names"|"-P", "--dereference"|"-h", "--remove-files", "--overwrite",
       "--wildcards", "--no-same-owner", "--same-owner", "--numeric-owner", "--delete",
       "--diff"|"-d", "--totals", "--auto-compress"|"-a", "--checkpoint", "--help"|"-?",
       "--version", "--touch"|"-m", "--sparse"|"-S", "--unlink-first"|"-U", "--verify"|"-W",
       "--interactive"|"-w", "--compress"|"-Z", "--lzma", "--lzip", "--lzop",
       "--ignore-failed-read", "--no-recursion", "--one-file-system", "--keep-newer-files",
       "--skip-old-files", "--one-top-level";
};

const TIMEOUT: &[FlagSpec] = flags! {
    V: "--signal"|"-s", "--kill-after"|"-k";
    B: "--foreground", "--preserve-status", "--verbose"|"-v", "--help", "--version";
};

const SUDO: &[FlagSpec] = flags! {
    V: "--user"|"-u", "--group"|"-g", "--host"|"-h", "--prompt"|"-p", "--close-from"|"-C",
       "--chdir"|"-D", "--chroot"|"-R", "--command-timeout"|"-T", "--other-user"|"-U",
       "--role"|"-r", "--type"|"-t";
    B: "--askpass"|"-A", "--background"|"-b", "--bell"|"-B", "--preserve-env"|"-E",
       "--edit"|"-e", "--set-home"|"-H", "--login"|"-i", "--remove-timestamp"|"-K",
       "--reset-timestamp"|"-k", "--list"|"-l", "--non-interactive"|"-n", "--no-update"|"-N",
       "--preserve-groups"|"-P", "--stdin"|"-S", "--shell"|"-s", "--version"|"-V",
       "--validate"|"-v", "--help";
};

const fn spec(
    bins: &'static [&'static str],
    flags: &'static [FlagSpec],
    opts: &'static [&'static str],
) -> ProgramSpec {
    ProgramSpec {
        bins,
        flags,
        opts,
        verb_flags: &[],
    }
}

const fn spec_with_verbs(
    bins: &'static [&'static str],
    flags: &'static [FlagSpec],
    opts: &'static [&'static str],
    verb_flags: &'static [VerbFlags],
) -> ProgramSpec {
    ProgramSpec {
        bins,
        flags,
        opts,
        verb_flags,
    }
}

/// Every program that has an option table.
pub static PROGRAM_SPECS: &[ProgramSpec] = &[
    spec(&["kubectl", "oc"], KUBECTL, &[]),
    spec(&["aws"], AWS, &[]),
    spec(&["ssh"], SSH, &[]),
    spec(&["scp"], SCP, &[]),
    spec(&["sftp"], SFTP, &[]),
    spec(&["rsync"], RSYNC, &[]),
    spec(&["curl"], CURL, &[]),
    spec(&["wget"], WGET, &[]),
    spec(&["http", "https", "xh", "xhs"], HTTPIE, &[]),
    spec(
        &["git"],
        GIT,
        &[
            "git.dir",
            "git.git_dir",
            "git.work_tree",
            "git.config",
            "git.no_pager",
        ],
    ),
    spec(&["gh"], GH, &["gh.repo", "gh.no_pager"]),
    spec(
        &["helm"],
        HELM,
        &[
            "helm.kube_context",
            "helm.namespace",
            "helm.kubeconfig",
            "helm.no_pager",
        ],
    ),
    spec_with_verbs(
        &["docker", "podman", "nerdctl"],
        DOCKER,
        &[
            "docker.host",
            "docker.context",
            "docker.no_pager",
            "podman.no_pager",
            "nerdctl.no_pager",
        ],
        DOCKER_VERBS,
    ),
    spec(
        &["gcloud"],
        GCLOUD,
        &[
            "gcloud.project",
            "gcloud.configuration",
            "gcloud.account",
            "gcloud.no_pager",
        ],
    ),
    spec(&["systemctl"], SYSTEMCTL, &["systemctl.no_pager"]),
    spec(&["journalctl"], JOURNALCTL, &[]),
    spec(&["service"], SERVICE, &[]),
    spec(&["psql"], PSQL, &[]),
    spec(&["mysql", "mariadb"], MYSQL, &[]),
    spec(&["sqlite3"], SQLITE3, &[]),
    spec(&["mongosh", "mongo"], MONGOSH, &[]),
    spec(&["redis-cli", "valkey-cli", "keydb-cli"], REDIS_CLI, &[]),
    spec(&["grep", "egrep", "fgrep"], GREP, &[]),
    spec(&["tail"], TAIL, &[]),
    spec(&["head"], HEAD, &[]),
    spec(&["find"], FIND, &[]),
    spec(&["sed"], SED, &[]),
    spec(&["awk", "gawk", "mawk", "nawk"], AWK, &[]),
    spec(&["jq"], JQ, &[]),
    spec(&["yq"], YQ, &[]),
    spec(&["tar"], TAR, &[]),
    spec(&["timeout"], TIMEOUT, &[]),
    spec(&["sudo"], SUDO, &["sudo.edit"]),
];

/// The option table of a program (by its lower-case base name).
pub fn spec_for(bin: &str) -> Option<&'static ProgramSpec> {
    PROGRAM_SPECS.iter().find(|s| s.bins.contains(&bin))
}

/// Every `context.opts` key any program model writes, sorted.
pub fn all_opts_keys() -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = PROGRAM_SPECS
        .iter()
        .flat_map(|s| s.opts.iter().copied())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// The canonical name of every value option of every table, sorted: the
/// attributes `context.flag_values` may have when the program is not
/// known.
pub fn all_value_flag_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = PROGRAM_SPECS
        .iter()
        .flat_map(|s| s.value_flags().map(FlagSpec::canonical))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}
