//! aws CLI v2 (R01 §2.2): global options anywhere, `service` + `operation`
//! action, profile / region / endpoint facts, s3 paths, and SSM
//! send-command / start-session remote unwrapping.
//!
//! # Scope / payload options (R21)
//!
//! The aws CLI parses with Python argparse: a repeated option keeps the
//! LAST value (a repeated list option replaces the earlier list), and a
//! unique prefix of a long option is accepted (`--prof`, `--param`); the
//! global parser runs first over the whole argv.
//!
//! | Option | Fact | Given more than once / abbreviated |
//! |---|---|---|
//! | `--profile`, `--region` | `aws.profile`, `aws.region` (last value) | different values: `repeated_option` |
//! | `--endpoint-url`, `--no-verify-ssl`, `--ca-bundle` | `aws.endpoint_override` (any occurrence) | different values: `repeated_option` |
//! | every other `--option` | name in `flags` | different values: `repeated_option` (not `--include` / `--exclude`, which the CLI collects) |
//! | a strict prefix of a global option, of `--cli-input-json|yaml`, or of a modelled operation option (`ssm send-command` / `start-session` option table, `ssm get-parameter* --with-decryption`, `s3 --recursive`) | none | `ambiguous_option` |
//! | `--cli-input-json`, `--cli-input-yaml` | parsed for `ssm send-command` / `start-session` only (literal JSON, known keys) | any other use: `aws_cli_input`; with `--document-name`, `--parameters`, `--instance-ids`, `--targets`, `--target` or `--document-version`: `aws_cli_input_conflict` |
//! | ssm `--document-name` | `remote.document` (as written; an ARN is analysed by the name after `document/`) | different values: `repeated_option` |
//! | ssm `--instance-ids`, `--targets`, `--target` | `remote.targets` (a run-time value is `*`) | different values: `repeated_option` |
//! | ssm `--parameters` | `remote.parameters` (keys), inner commands | different values: `repeated_option`; a `{{ssm:…}}` / `{{ssm-secure:…}}` / `{{resolve:…}}` value: `ssm_parameter_reference` |
//!
//! "Same value twice" is never flagged. A finding makes the call
//! unanalyzable; SSM inner commands are then NOT analysed (the payload is
//! not known).
//!
//! # Option words that are not fully literal (R21)
//!
//! The CLI sees the expanded words, so a word the analyzer cannot read in
//! full may still be an option, anywhere in the argv (the global parser
//! takes `--profile=…` wherever it stands):
//!
//! | Word | Reading |
//! |---|---|
//! | `"--name=…$X"` | option `name` with a run-time value: the fact is `*`, a second occurrence is `repeated_option`, SSM targets are `*`, SSM parameters are unparsed |
//! | `"--nam$X"`, `--profile={a,b}` (a brace word with a `-…` alternative) | `ambiguous_option` |
//! | a quoted run-time word directly after an option known to take a value (the global value options, `--cli-input-*`, the SSM option tables) | that option's value |
//! | any other word that may be an option ([`super::may_be_option`]: it starts at run time, or it is unquoted and may split) | `aws.profile` and `aws.region` are `*`, `aws.endpoint_override`, `aws.input_file` and (for `ssm get-parameter*`) `aws.secret_access` are true; for `ssm send-command` / `start-session` the request is not pinned: `ambiguous_option`, no inner analysis |

use serde_json::Value;

use crate::shell_v2::{codes, Execution, Nested, Remote, Unanalyzable, Word};

use super::{
    abbreviates, lc, may_add_words, may_be_option, option_like_text, valid_segment, word_after,
    ExecFacts, OptionLedger,
};

const GLOBAL_VALUE: &[&str] = &[
    "--profile",
    "--region",
    "--endpoint-url",
    "--output",
    "--query",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--color",
    "--cli-binary-format",
];

const GLOBAL_BOOL: &[&str] = &[
    "--no-verify-ssl",
    "--no-paginate",
    "--debug",
    "--no-sign-request",
    "--no-cli-pager",
    "--cli-auto-prompt",
    "--no-cli-auto-prompt",
];

/// Global options the model matches by name but lists in neither table
/// above (for the abbreviation check).
const GLOBAL_OTHER: &[&str] = &["--version"];

/// Options the CLI collects instead of replacing (`aws s3 cp --exclude '*'
/// --include '*.log' --include '*.txt'`): several different values are
/// their normal use.
const CUMULATIVE: &[&str] = &["--include", "--exclude"];

/// `--cli-input-*`: the request comes from a document, not from options.
const CLI_INPUT: &[&str] = &["--cli-input-json", "--cli-input-yaml"];

/// Every option of `aws ssm send-command` (AWS CLI v2 reference).
const SSM_SEND_COMMAND_OPTS: &[&str] = &[
    "--document-name",
    "--document-version",
    "--document-hash",
    "--document-hash-type",
    "--instance-ids",
    "--targets",
    "--timeout-seconds",
    "--comment",
    "--parameters",
    "--output-s3-region",
    "--output-s3-bucket-name",
    "--output-s3-key-prefix",
    "--max-concurrency",
    "--max-errors",
    "--service-role-arn",
    "--notification-config",
    "--cloud-watch-output-config",
    "--alarm-configuration",
    "--generate-cli-skeleton",
];

/// Every option of `aws ssm start-session`.
const SSM_START_SESSION_OPTS: &[&str] = &[
    "--target",
    "--document-name",
    "--reason",
    "--parameters",
    "--generate-cli-skeleton",
];

/// Options that set the same request fields as `--cli-input-json|yaml`.
const SSM_CLI_INPUT_CONFLICT: &[&str] = &[
    "--document-name",
    "--parameters",
    "--instance-ids",
    "--targets",
    "--target",
    "--document-version",
];

/// `--cli-input-json` keys of `ssm send-command` the facts represent (or
/// that change neither what runs nor where its output goes).
const SSM_SEND_COMMAND_KEYS: &[&str] = &[
    "DocumentName",
    "DocumentVersion",
    "DocumentHash",
    "DocumentHashType",
    "InstanceIds",
    "Targets",
    "Parameters",
    "Comment",
    "TimeoutSeconds",
    "MaxConcurrency",
    "MaxErrors",
];

/// `--cli-input-json` keys of `ssm start-session`.
const SSM_START_SESSION_KEYS: &[&str] = &["Target", "DocumentName", "Reason", "Parameters"];

/// Operation flags without a value (so the next word is not consumed).
const OP_BOOL: &[&str] = &[
    "--recursive",
    "--dryrun",
    "--dry-run",
    "--quiet",
    "--no-progress",
    "--follow-symlinks",
    "--no-follow-symlinks",
    "--only-show-errors",
    "--no-guess-mime-type",
    "--force",
    "--delete",
    "--exact-timestamps",
    "--size-only",
    "--human-readable",
    "--summarize",
    "--generate-cli-skeleton",
    "--with-decryption",
];

const READ_PREFIXES: &[&str] = &[
    "describe-",
    "get-",
    "list-",
    "batch-get-",
    "search-",
    "lookup-",
    "head-",
    "scan",
    "query",
    "wait",
    "filter-",
    "select",
    "test-",
    "validate-",
];

/// One parsed aws argv.
#[derive(Debug, Default)]
struct AwsArgv {
    service: Option<String>,
    operation: Option<String>,
    dynamic_svc_op: bool,
    /// `--opt` → value words (lists span several words).
    opts: Vec<(String, Vec<Word>)>,
    /// Operation operands (s3 paths).
    operands: Vec<Word>,
    /// Option words, as far as written, whose name is only complete at
    /// run time (`--prof$X`, a brace word with a `-…` alternative).
    ambiguous: Vec<String>,
    /// A run-time word stands where the CLI reads options: it may be any
    /// option, a global one included (R21).
    runtime_option: bool,
}

impl AwsArgv {
    /// The value words of the LAST `name` (argparse keeps the last
    /// occurrence; a difference between occurrences is `repeated_option`).
    fn values(&self, name: &str) -> &[Word] {
        self.opts
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[])
    }

    fn has(&self, name: &str) -> bool {
        self.opts.iter().any(|(n, _)| n == name)
    }

    fn is_ssm(&self, op: &str) -> bool {
        self.service.as_deref() == Some("ssm") && self.operation.as_deref() == Some(op)
    }

    /// Is `name` an option the model KNOWS to take a value (so that the
    /// next word is its value even when that word is only known at run
    /// time)? Any other operation option may be a boolean.
    fn takes_value(&self, name: &str) -> bool {
        if GLOBAL_VALUE.contains(&name) || CLI_INPUT.contains(&name) {
            return true;
        }
        let table = if self.is_ssm("send-command") {
            SSM_SEND_COMMAND_OPTS
        } else if self.is_ssm("start-session") {
            SSM_START_SESSION_OPTS
        } else {
            &[]
        };
        name != "--generate-cli-skeleton" && table.contains(&name)
    }

    /// Every long option name the model reads for this service /
    /// operation (the abbreviation check runs against these).
    fn modelled(&self) -> Vec<&'static str> {
        let mut m: Vec<&'static str> =
            [GLOBAL_VALUE, GLOBAL_BOOL, GLOBAL_OTHER, CLI_INPUT].concat();
        let op = self.operation.as_deref().unwrap_or("");
        match self.service.as_deref() {
            Some("ssm") if op == "send-command" => m.extend(SSM_SEND_COMMAND_OPTS),
            Some("ssm") if op == "start-session" => m.extend(SSM_START_SESSION_OPTS),
            Some("ssm") if op.starts_with("get-parameter") => {
                m.extend(["--with-decryption", "--no-with-decryption"]);
            }
            Some("s3") => m.push("--recursive"),
            _ => {}
        }
        m
    }
}

/// The option findings of one aws argv (R21): options given more than
/// once with different values, abbreviated options, and a
/// `--cli-input-json|yaml` the model does not read.
fn argv_issues(p: &AwsArgv) -> Vec<Unanalyzable> {
    let mut ledger = OptionLedger::default();
    let modelled = p.modelled();
    for (name, vals) in &p.opts {
        if abbreviates(name, &modelled) {
            ledger.ambiguous(name);
        }
        if CUMULATIVE.contains(&name.as_str()) {
            continue;
        }
        // One value: the words joined by NUL (never part of a word).
        let value: Option<String> = vals
            .iter()
            .map(Word::literal)
            .collect::<Option<Vec<String>>>()
            .map(|v| v.join("\0"));
        ledger.note(name, value);
    }
    for a in &p.ambiguous {
        ledger.ambiguous(a);
    }
    let mut out = ledger.issues();
    let ssm_modelled = p.is_ssm("send-command") || p.is_ssm("start-session");
    if ssm_modelled && p.runtime_option {
        // The word may be `--parameters …`, `--document-name …`,
        // `--cli-input-json …`: what runs, and where, is not pinned.
        out.push(Unanalyzable::new(
            codes::AMBIGUOUS_OPTION,
            "a run-time word that may be an option",
        ));
    }
    if !ssm_modelled {
        if let Some(c) = CLI_INPUT.iter().find(|c| p.has(c)) {
            out.push(Unanalyzable::new(
                codes::AWS_CLI_INPUT,
                format!("{c}: the request is not read from it"),
            ));
        }
    }
    out
}

/// A word of the argv that is not fully literal, standing where the CLI
/// reads options (R21).
fn run_time_word(w: &Word, p: &mut AwsArgv) {
    let pre = w.literal_prefix();
    let named = pre
        .strip_prefix("--")
        .and_then(|long| long.split_once('='))
        .map(|(n, _)| format!("--{n}"));
    if let Some(name) = named {
        // `"--name=…$X"`: the option is known, its value is not. Unquoted,
        // the value may also bring further words.
        let value = word_after(w, name.len() + 1);
        p.runtime_option |= may_add_words(w);
        p.opts.push((name, vec![value]));
        return;
    }
    if may_be_option(w) {
        p.runtime_option = true;
        if let Some(text) = option_like_text(w) {
            // `--prof$X`, `--profile={a,b}`: an option whose name (or
            // number) is only known at run time, never a positional.
            p.ambiguous.push(text);
            return;
        }
    }
    if p.service.is_none() || p.operation.is_none() {
        p.dynamic_svc_op = true;
    } else {
        p.operands.push(w.clone());
    }
}

fn parse(args: &[Word]) -> AwsArgv {
    let mut p = AwsArgv::default();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            run_time_word(w, &mut p);
            i += 1;
            continue;
        };
        if let Some(stripped) = a.strip_prefix("--") {
            let (name, inline) = match stripped.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (a.clone(), None),
            };
            if let Some(v) = inline {
                p.opts.push((name, vec![Word::lit(&v)]));
                i += 1;
                continue;
            }
            if GLOBAL_BOOL.contains(&name.as_str())
                || OP_BOOL.contains(&name.as_str())
                || name.starts_with("--no-")
            {
                p.opts.push((name, Vec::new()));
                i += 1;
                continue;
            }
            // Value(s): every following word up to the next `--opt`.
            let mut vals = Vec::new();
            let mut j = i + 1;
            let single = GLOBAL_VALUE.contains(&name.as_str());
            let takes_value = p.takes_value(&name);
            while j < args.len() {
                let v = &args[j];
                match v.literal() {
                    Some(s) if s.starts_with("--") => break,
                    Some(_) => {}
                    // A run-time word that spells an option (`"--x=$V"`,
                    // `--x$V`, a brace word) is read as one, not as a value.
                    None if option_like_text(v).is_some() => break,
                    // The first word after an option known to take a value
                    // is that value; quoted, it is nothing else.
                    None if vals.is_empty() && takes_value => {
                        p.runtime_option |= may_add_words(v);
                    }
                    // Any other run-time word here may be an option: the
                    // option before it may be a boolean, and a list ends
                    // where an option starts.
                    None => p.runtime_option |= may_be_option(v),
                }
                vals.push(v.clone());
                j += 1;
                if single {
                    break;
                }
            }
            p.opts.push((name, vals));
            i = j;
            continue;
        }
        if p.service.is_none() {
            p.service = Some(lc(&a));
        } else if p.operation.is_none() {
            p.operation = Some(lc(&a));
        } else {
            p.operands.push(w.clone());
        }
        i += 1;
    }
    p
}

fn flag_or_env(p: &AwsArgv, flag: &str, exec: &Execution, env: &[&str]) -> String {
    if p.runtime_option {
        // A run-time word may be `--profile=…` / `--region=…`, and the
        // last one wins wherever it stands.
        return "*".to_string();
    }
    if p.has(flag) {
        // The last occurrence (argparse); a different earlier value is a
        // `repeated_option`.
        return match p.values(flag).first() {
            Some(w) => w.literal().unwrap_or_else(|| "*".to_string()),
            None => String::new(),
        };
    }
    for name in env {
        if let Some((_, w)) = exec.env.iter().rev().find(|(k, _)| k == name) {
            return w.literal().unwrap_or_else(|| "*".to_string());
        }
    }
    String::new()
}

/// A profile / region / endpoint variable assigned by the script itself
/// (`AWS_PROFILE=x; aws …`, `export AWS_PROFILE=x`): an exported variable
/// keeps that value for every later `aws`, so the fact is unknown (`*`)
/// unless the flag or an env prefix of this execution sets it.
pub(crate) fn script_env(exec: &Execution, assigned: &[String], f: &mut ExecFacts) {
    let set = |names: &[&str]| assigned.iter().any(|a| names.contains(&a.as_str()));
    let prefixed = |names: &[&str]| exec.env.iter().any(|(k, _)| names.contains(&k.as_str()));
    let profile = ["AWS_PROFILE", "AWS_DEFAULT_PROFILE"];
    let region = ["AWS_REGION", "AWS_DEFAULT_REGION"];
    let p = parse(&exec.args);
    if set(&profile) && !p.has("--profile") && !prefixed(&profile) {
        f.aws.profile = "*".to_string();
    }
    if set(&region) && !p.has("--region") && !prefixed(&region) {
        f.aws.region = "*".to_string();
    }
    if assigned.iter().any(|a| a.starts_with("AWS_ENDPOINT_URL")) {
        f.aws.endpoint_override = true;
    }
}

/// R23: `remote.profile` / `remote.region` of a command that runs through
/// an SSM channel, when the script itself assigned the variable
/// (`export AWS_PROFILE=prod; aws ssm send-command …`): the channel was
/// opened with a profile only known at run time, exactly as
/// [`script_env`] says for `aws.profile`. A value from the flag or from an
/// env prefix (not empty) is kept.
pub(crate) fn script_env_remote(assigned: &[String], remote: &mut Remote) {
    if !remote.via.split(':').any(|v| v == "ssm") {
        return;
    }
    let set = |names: &[&str]| assigned.iter().any(|a| names.contains(&a.as_str()));
    if remote.profile.is_empty() && set(&["AWS_PROFILE", "AWS_DEFAULT_PROFILE"]) {
        remote.profile = "*".to_string();
    }
    if remote.region.is_empty() && set(&["AWS_REGION", "AWS_DEFAULT_REGION"]) {
        remote.region = "*".to_string();
    }
}

/// Facts for `aws`.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    let p = parse(&exec.args);
    if p.dynamic_svc_op {
        f.unanalyzable.push(crate::shell_v2::Unanalyzable::new(
            codes::DYNAMIC_COMMAND_NAME,
            "aws service / operation is dynamic",
        ));
    }
    f.unanalyzable.extend(argv_issues(&p));
    f.aws.service = p.service.clone().unwrap_or_default();
    f.aws.operation = p.operation.clone().unwrap_or_default();
    // The flag wins over the environment; `AWS_PROFILE` over the legacy
    // `AWS_DEFAULT_PROFILE`, `AWS_REGION` over `AWS_DEFAULT_REGION`. A value
    // only known at run time is `*`.
    f.aws.profile = flag_or_env(
        &p,
        "--profile",
        exec,
        &["AWS_PROFILE", "AWS_DEFAULT_PROFILE"],
    );
    f.aws.region = flag_or_env(&p, "--region", exec, &["AWS_REGION", "AWS_DEFAULT_REGION"]);
    f.aws.endpoint_override = p.has("--endpoint-url")
        || exec
            .env
            .iter()
            .any(|(k, _)| k.starts_with("AWS_ENDPOINT_URL"))
        || p.has("--no-verify-ssl")
        || p.has("--ca-bundle")
        || p.runtime_option;
    // Options read from a word that is not fully literal are options too
    // (the generic model names literal words only).
    f.flags.extend(p.opts.iter().map(|(name, _)| name.clone()));
    let op = f.aws.operation.clone();
    f.aws.read_only = !op.is_empty()
        && (READ_PREFIXES.iter().any(|pre| op.starts_with(pre))
            || (f.aws.service == "s3" && op == "ls")
            || (f.aws.service == "sts" && op == "get-caller-identity"));
    f.aws.secret_access = secret_access(&f.aws.service, &op, &p);
    // A run-time word may be `--cli-input-json file://…` or any
    // `--option file://…`.
    f.aws.input_file |= p.runtime_option;
    for (name, vals) in &p.opts {
        for v in vals {
            let file = super::files::strip_lit_prefix(v, "file://")
                .or_else(|| super::files::strip_lit_prefix(v, "fileb://"));
            if let Some(path) = file {
                f.aws.input_file = true;
                super::files::add_path(&mut f.files.read, &path);
            } else if v.literal().is_none()
                && v.literal_prefix().is_empty()
                && !GLOBAL_VALUE.contains(&name.as_str())
            {
                // A run-time parameter value may be `file://…` (the CLI
                // loads it).
                f.aws.input_file = true;
            }
        }
        if name == "--cli-input-json" || name == "--cli-input-yaml" {
            f.aws.input_file |= vals
                .iter()
                .any(|v| v.literal().is_none_or(|l| l.starts_with("file")));
        }
    }
    if let Some(s) = &p.service {
        if let Some(o) = &p.operation {
            if valid_segment(s) && valid_segment(o) {
                f.verb = Some(s.clone());
                f.action_tail = vec![o.clone()];
            }
        } else if valid_segment(s) {
            f.verb = Some(s.clone());
        }
    }
    if f.aws.service == "s3" {
        s3_paths(&p, f);
    }
    if f.aws.service == "ssm" {
        ssm_facts(&p, f);
    }
}

/// Does `service operation` read secret material or mint credentials?
fn secret_access(service: &str, op: &str, p: &AwsArgv) -> bool {
    match service {
        "secretsmanager" => matches!(op, "get-secret-value" | "batch-get-secret-value"),
        "ssm" => {
            matches!(
                op,
                "get-parameter"
                    | "get-parameters"
                    | "get-parameters-by-path"
                    | "get-parameter-history"
            ) && (p.runtime_option
                || (p.has("--with-decryption") && !p.has("--no-with-decryption")))
        }
        "kms" => op == "decrypt" || op.starts_with("generate-data-key"),
        "sts" => {
            op.starts_with("assume-role")
                || op == "assume-root"
                || op == "get-session-token"
                || op == "get-federation-token"
        }
        "ecr" | "ecr-public" => matches!(
            op,
            "get-login-password" | "get-authorization-token" | "get-login"
        ),
        "eks" => op == "get-token",
        "rds" => op == "generate-db-auth-token",
        "codeartifact" => op == "get-authorization-token",
        "sso" => op == "get-role-credentials",
        "iam" => matches!(
            op,
            "create-access-key" | "create-login-profile" | "create-service-specific-credential"
        ),
        "cognito-idp" => op == "admin-initiate-auth",
        _ => false,
    }
}

fn s3_paths(p: &AwsArgv, f: &mut ExecFacts) {
    let op = p.operation.as_deref().unwrap_or("");
    let n = p.operands.len();
    for (i, w) in p.operands.iter().enumerate() {
        let pre = w.literal().unwrap_or_else(|| w.literal_prefix());
        if let Some(rest) = pre.strip_prefix("s3://") {
            f.net.schemes.insert("s3".to_string());
            match rest.split_once('/') {
                Some((b, _)) => {
                    f.net.hosts.insert(b.to_string());
                }
                None if w.literal().is_some() => {
                    f.net.hosts.insert(rest.to_string());
                }
                None => f.net.dynamic_host = true,
            }
            continue;
        }
        let last = i + 1 == n && n > 1;
        match op {
            "cp" | "sync" | "mv" if last => {
                super::files::add_path(&mut f.files.write, w);
            }
            "cp" | "sync" | "mv" => {
                super::files::add_path(&mut f.files.read, w);
                if op == "mv" {
                    super::files::add_path(&mut f.files.delete, w);
                }
            }
            _ => {
                super::files::add_path(&mut f.files.touched, w);
            }
        }
    }
    if p.has("--recursive") || p.runtime_option {
        f.opts
            .insert("aws.recursive".to_string(), "true".to_string());
    }
}

fn ssm_facts(p: &AwsArgv, f: &mut ExecFacts) {
    let op = p.operation.as_deref().unwrap_or("");
    if op != "send-command" && op != "start-session" {
        return;
    }
    let spec = ssm_spec(p);
    f.unanalyzable.extend(
        spec.issues
            .iter()
            .map(|&(code, ref detail)| Unanalyzable::new(code, detail.clone())),
    );
    f.remote.via = "ssm".to_string();
    f.remote.document = spec.document.clone();
    f.remote.targets = spec.targets.clone();
    f.remote.parameters = spec.parameter_keys.clone();
    f.remote.user = "root".to_string();
    f.remote.interactive =
        op == "start-session" && spec.document_name() != "AWS-StartNonInteractiveCommand";
}

/// The parsed SSM request.
#[derive(Debug, Default)]
struct SsmSpec {
    /// The document as written (`remote.document`): a name or an ARN;
    /// `*` when only known at run time, `""` when not given.
    document: String,
    targets: Vec<String>,
    parameter_keys: Vec<String>,
    /// The `commands` / `command` parameter; `Err` = could not be parsed.
    commands: Option<Result<Vec<String>, String>>,
    /// Reasons the request is not what the options show (R21): the inner
    /// commands are not analysed when there is one.
    issues: Vec<(&'static str, String)>,
}

impl SsmSpec {
    /// The document NAME: an ARN (`arn:aws:ssm:us-east-1::document/NAME`)
    /// names the same document as the bare name.
    fn document_name(&self) -> &str {
        if self.document.starts_with("arn:") {
            if let Some((_, name)) = self.document.split_once(":document/") {
                return name;
            }
        }
        &self.document
    }

    /// The whole request is unknown (it comes from an input document the
    /// model did not read): nothing may look like a narrow, known request.
    fn unknown(&mut self, code: &'static str, detail: impl Into<String>) {
        let detail: String = detail.into();
        self.document = "*".to_string();
        self.targets = vec!["*".to_string()];
        self.parameter_keys = Vec::new();
        self.commands = Some(Err(detail.clone()));
        self.issues.push((code, detail));
    }
}

/// One target word: its literal value, `*` when only known at run time
/// (never dropped, never the raw `$VAR` text).
fn target_word(w: &Word) -> String {
    w.literal().unwrap_or_else(|| "*".to_string())
}

fn ssm_spec(p: &AwsArgv) -> SsmSpec {
    let mut s = SsmSpec::default();
    let send = p.is_ssm("send-command");
    // The request comes from `--cli-input-json|yaml`.
    if let Some(input) = CLI_INPUT.iter().find(|c| p.has(c)) {
        if let Some(c) = SSM_CLI_INPUT_CONFLICT.iter().find(|c| p.has(c)) {
            s.unknown(
                codes::AWS_CLI_INPUT_CONFLICT,
                format!("{input} together with {c}"),
            );
        } else if p.has("--cli-input-yaml") {
            s.unknown(codes::AWS_CLI_INPUT, "--cli-input-yaml is not read");
        } else {
            ssm_cli_input_json(p, send, &mut s);
        }
        return s;
    }
    if p.has("--document-name") {
        s.document = p
            .values("--document-name")
            .first()
            .map(target_word)
            .unwrap_or_default();
    }
    for w in p.values("--instance-ids") {
        s.targets.push(target_word(w));
    }
    if let Some(w) = p.values("--target").first() {
        s.targets.push(target_word(w));
    }
    for w in p.values("--targets") {
        match w.literal() {
            Some(t) => s.targets.extend(parse_targets(&t)),
            None => s.targets.push("*".to_string()),
        }
    }
    let pvals = p.values("--parameters");
    if !pvals.is_empty() {
        let joined: Option<Vec<String>> = pvals.iter().map(Word::literal).collect();
        match joined {
            Some(parts) => match parse_parameters(&parts.join(" ")) {
                Ok(m) => ssm_parameters(&m, &mut s),
                Err(e) => s.commands = Some(Err(e)),
            },
            None => s.commands = Some(Err("dynamic --parameters".to_string())),
        }
    }
    s
}

/// `--cli-input-json` alone: literal JSON with keys the facts represent.
fn ssm_cli_input_json(p: &AwsArgv, send: bool, s: &mut SsmSpec) {
    let lit = match p.values("--cli-input-json") {
        [w] => w.literal(),
        _ => None,
    };
    // A file / URL / run-time value / broken JSON (today's code, kept, plus
    // the general "input not read" one).
    let unread = |s: &mut SsmSpec, detail: &str| {
        s.unknown(codes::SSM_PARAMETERS_UNPARSED, detail);
        s.issues.push((codes::AWS_CLI_INPUT, detail.to_string()));
    };
    let Some(text) = lit.filter(|t| t.trim_start().starts_with('{')) else {
        unread(s, "--cli-input-json from a file or dynamic");
        return;
    };
    let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&text) else {
        unread(s, "unparseable --cli-input-json");
        return;
    };
    let known = if send {
        SSM_SEND_COMMAND_KEYS
    } else {
        SSM_START_SESSION_KEYS
    };
    if o.keys().any(|k| !known.contains(&k.as_str())) {
        // `OutputS3BucketName`, `ServiceRoleArn`, `NotificationConfig`, …:
        // policies see those as flags, which an input document hides.
        s.unknown(
            codes::AWS_CLI_INPUT,
            "--cli-input-json has a key without a fact",
        );
        return;
    }
    let strings = |v: &Value| -> Option<Vec<String>> {
        v.as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_string))
            .collect()
    };
    let mut bad = false;
    match o.get("DocumentName") {
        None => {}
        Some(Value::String(d)) => s.document = d.clone(),
        Some(_) => bad = true,
    }
    match o.get("InstanceIds").map(strings) {
        None => {}
        Some(Some(ids)) => s.targets.extend(ids),
        Some(None) => bad = true,
    }
    match o.get("Target") {
        None => {}
        Some(Value::String(t)) => s.targets.push(t.clone()),
        Some(_) => bad = true,
    }
    match o.get("Targets") {
        None => {}
        Some(Value::Array(ts)) => match json_targets(ts) {
            Some(t) => s.targets.extend(t),
            None => bad = true,
        },
        Some(_) => bad = true,
    }
    match o.get("Parameters") {
        None => {}
        Some(Value::Object(pm)) => ssm_parameters(pm, s),
        Some(_) => bad = true,
    }
    if bad {
        s.unknown(
            codes::AWS_CLI_INPUT,
            "--cli-input-json has a value of the wrong type",
        );
    }
}

/// Record the document parameters: keys, the `commands` / `command` list,
/// and any Parameter Store reference in a value.
fn ssm_parameters(m: &serde_json::Map<String, Value>, s: &mut SsmSpec) {
    s.parameter_keys = m.keys().cloned().collect();
    let key = if m.contains_key("commands") {
        "commands"
    } else {
        "command"
    };
    s.commands = match m.get(key) {
        None => None,
        Some(Value::String(c)) => Some(Ok(vec![c.clone()])),
        Some(Value::Array(a)) => {
            let v: Option<Vec<String>> = a.iter().map(|x| x.as_str().map(str::to_string)).collect();
            Some(v.ok_or_else(|| "non-string command".to_string()))
        }
        Some(_) => Some(Err("commands parameter is not a list".to_string())),
    };
    if m.values().any(value_has_ssm_reference) {
        s.issues.push((
            codes::SSM_PARAMETER_REFERENCE,
            "a parameter value references a stored parameter ({{ssm:…}} / {{resolve:…}})"
                .to_string(),
        ));
    }
}

/// Does a parameter value (a string, or strings nested in lists / maps)
/// hold a reference Systems Manager substitutes before the remote shell
/// sees the script?
fn value_has_ssm_reference(v: &Value) -> bool {
    match v {
        Value::String(t) => has_ssm_reference(t),
        Value::Array(a) => a.iter().any(value_has_ssm_reference),
        Value::Object(o) => o.values().any(value_has_ssm_reference),
        _ => false,
    }
}

/// `{{ssm:NAME}}`, `{{ssm-secure:NAME}}`, `{{resolve:ssm:NAME}}` (spaces
/// after `{{` and any letter case are accepted, to fail closed).
fn has_ssm_reference(text: &str) -> bool {
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        rest = rest.get(i + 2..).unwrap_or("");
        let head: String = rest
            .trim_start()
            .chars()
            .take(12)
            .collect::<String>()
            .to_ascii_lowercase();
        if ["ssm:", "ssm-secure:", "resolve:"]
            .iter()
            .any(|p| head.starts_with(p))
        {
            return true;
        }
    }
    false
}

/// `[{"Key":"tag:Env","Values":["prod"]}]` as `tag:Env=prod`; `None` when
/// an entry is not a `Key` + `Values` record of strings.
fn json_targets(ts: &[Value]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for t in ts {
        let key = t.get("Key").and_then(Value::as_str)?;
        let vs = t.get("Values").and_then(Value::as_array)?;
        for v in vs {
            out.push(format!("{key}={}", v.as_str()?));
        }
    }
    Some(out)
}

/// `Key=tag:Env,Values=prod,stage` (shorthand) or a JSON list.
fn parse_targets(t: &str) -> Vec<String> {
    if t.trim_start().starts_with('[') {
        if let Ok(Value::Array(a)) = serde_json::from_str::<Value>(t) {
            if let Some(v) = json_targets(&a) {
                return v;
            }
        }
        return vec!["*".to_string()];
    }
    let mut key = String::from("?");
    let mut out = Vec::new();
    let mut in_values = false;
    for part in t.split(',') {
        if let Some(k) = part.strip_prefix("Key=") {
            key = k.to_string();
            in_values = false;
        } else if let Some(v) = part.strip_prefix("Values=") {
            in_values = true;
            out.push(format!("{key}={v}"));
        } else if in_values {
            out.push(format!("{key}={part}"));
        }
    }
    if out.is_empty() {
        out.push(t.to_string());
    }
    out
}

/// `--parameters`: JSON object or AWS shorthand.
fn parse_parameters(s: &str) -> Result<serde_json::Map<String, Value>, String> {
    let t = s.trim();
    if t.starts_with("file://") || t.starts_with("fileb://") || t.starts_with("http") {
        return Err("parameters from a file / URL".to_string());
    }
    if t.starts_with('{') {
        return match serde_json::from_str::<Value>(t) {
            Ok(Value::Object(o)) => Ok(o),
            _ => Err("unparseable JSON parameters".to_string()),
        };
    }
    parse_shorthand(t)
}

/// AWS CLI shorthand for a map of string lists:
/// `commands=["a","b"],executionTimeout=["10"]`, `commands=a,b`,
/// `commands="a b"`.
fn parse_shorthand(s: &str) -> Result<serde_json::Map<String, Value>, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = serde_json::Map::new();
    let mut i = 0;
    let mut cur_key: Option<String> = None;
    let mut cur: Vec<String> = Vec::new();
    let flush =
        |out: &mut serde_json::Map<String, Value>, k: &Option<String>, v: &mut Vec<String>| {
            if let Some(k) = k {
                out.insert(
                    k.clone(),
                    Value::Array(std::mem::take(v).into_iter().map(Value::String).collect()),
                );
            }
        };
    while i < chars.len() {
        // A key starts a token: ident '='.
        let start = i;
        let mut j = i;
        while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
            j += 1;
        }
        let is_key = j > start && chars.get(j) == Some(&'=') && chars[start].is_ascii_alphabetic();
        if is_key {
            flush(&mut out, &cur_key, &mut cur);
            cur_key = Some(chars[start..j].iter().collect());
            i = j + 1;
        } else if cur_key.is_none() {
            return Err("shorthand without a key".to_string());
        }
        // Value: [list] | "quoted" | bare up to ','.
        match chars.get(i) {
            Some('[') => {
                let mut k = i + 1;
                let mut item = String::new();
                let mut in_q: Option<char> = None;
                let mut closed = false;
                while k < chars.len() {
                    let c = chars[k];
                    match in_q {
                        Some(q) if c == q => in_q = None,
                        Some(_) if c == '\\' => {
                            if let Some(n) = chars.get(k + 1) {
                                item.push(*n);
                                k += 1;
                            }
                        }
                        Some(_) => item.push(c),
                        None if c == '"' || c == '\'' => in_q = Some(c),
                        None if c == ',' => cur.push(std::mem::take(&mut item).trim().to_string()),
                        None if c == ']' => {
                            if !item.trim().is_empty() {
                                cur.push(std::mem::take(&mut item).trim().to_string());
                            }
                            closed = true;
                            k += 1;
                            break;
                        }
                        None => item.push(c),
                    }
                    k += 1;
                }
                if !closed {
                    return Err("unterminated shorthand list".to_string());
                }
                i = k;
            }
            Some(q @ ('"' | '\'')) => {
                let q = *q;
                let mut k = i + 1;
                let mut item = String::new();
                let mut closed = false;
                while k < chars.len() {
                    if chars[k] == q {
                        closed = true;
                        k += 1;
                        break;
                    }
                    if chars[k] == '\\' {
                        if let Some(n) = chars.get(k + 1) {
                            item.push(*n);
                            k += 2;
                            continue;
                        }
                    }
                    item.push(chars[k]);
                    k += 1;
                }
                if !closed {
                    return Err("unterminated shorthand string".to_string());
                }
                cur.push(item);
                i = k;
            }
            _ => {
                let mut k = i;
                let mut item = String::new();
                while k < chars.len() && chars[k] != ',' {
                    item.push(chars[k]);
                    k += 1;
                }
                cur.push(item);
                i = k;
            }
        }
        match chars.get(i) {
            Some(',') => i += 1,
            None => {}
            Some(_) => return Err("unexpected text after a shorthand value".to_string()),
        }
    }
    flush(&mut out, &cur_key, &mut cur);
    Ok(out)
}

/// SSM send-command / start-session remote scripts.
pub(crate) fn remote_unwrap(exec: &Execution) -> Vec<Nested> {
    let p = parse(&exec.args);
    if p.service.as_deref() != Some("ssm") {
        return Vec::new();
    }
    let op = p.operation.clone().unwrap_or_default();
    if op != "send-command" && op != "start-session" {
        return Vec::new();
    }
    let s = ssm_spec(&p);
    // R21: when the options do not pin the request (a repeated or
    // abbreviated option, an input document, a stored-parameter
    // reference) the payload is unknown — fail closed instead of
    // analysing a script that may not be the one that runs.
    let mut blocked: Vec<Nested> = argv_issues(&p)
        .into_iter()
        .map(|u| Nested::Code {
            code: u.code,
            detail: u.detail,
        })
        .collect();
    blocked.extend(s.issues.iter().map(|&(code, ref detail)| Nested::Code {
        code,
        detail: detail.clone(),
    }));
    if !blocked.is_empty() {
        return blocked;
    }
    let remote = Remote {
        via: "ssm".to_string(),
        targets: s.targets.clone(),
        document: s.document.clone(),
        user: "root".to_string(),
        interactive: false,
        parameters: s.parameter_keys.clone(),
        container: String::new(),
        // R23: the profile / region of THIS aws command, as `aws.profile`
        // and `aws.region` have them (the flag, else an env prefix; `*`
        // when only known at run time). A variable the script itself
        // assigned is added by `exec_facts` (`script_env_remote`).
        profile: flag_or_env(
            &p,
            "--profile",
            exec,
            &["AWS_PROFILE", "AWS_DEFAULT_PROFILE"],
        ),
        region: flag_or_env(&p, "--region", exec, &["AWS_REGION", "AWS_DEFAULT_REGION"]),
    };
    let run = |cmds: Vec<String>| -> Vec<Nested> {
        vec![Nested::Script {
            text: cmds.join("\n"),
            via: "ssm".to_string(),
            remote: Some(remote.clone()),
        }]
    };
    let code = |c: &'static str, d: String| vec![Nested::Code { code: c, detail: d }];
    let document = s.document_name().to_string();
    if op == "send-command" {
        match document.as_str() {
            "AWS-RunShellScript" => match s.commands {
                Some(Ok(c)) => run(c),
                Some(Err(e)) => code(codes::SSM_PARAMETERS_UNPARSED, e),
                None => code(
                    codes::SSM_PARAMETERS_UNPARSED,
                    "AWS-RunShellScript without a commands parameter".to_string(),
                ),
            },
            "AWS-RunPowerShellScript" => code(
                codes::SSM_POWERSHELL_UNSUPPORTED,
                "AWS-RunPowerShellScript".to_string(),
            ),
            "" | "*" => code(
                codes::SSM_PARAMETERS_UNPARSED,
                "send-command without a literal document".to_string(),
            ),
            _ => match s.commands {
                Some(Err(e)) => code(codes::SSM_PARAMETERS_UNPARSED, e),
                _ => Vec::new(),
            },
        }
    } else if document == "AWS-StartNonInteractiveCommand" {
        match s.commands {
            Some(Ok(c)) => run(c),
            Some(Err(e)) => code(codes::SSM_PARAMETERS_UNPARSED, e),
            None => code(
                codes::SSM_PARAMETERS_UNPARSED,
                "AWS-StartNonInteractiveCommand without a command".to_string(),
            ),
        }
    } else {
        Vec::new()
    }
}

/// R23: the option lists of this model (see [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    const BINS: &[&str] = &["aws"];
    vec![
        ModelOptions::new("aws global", BINS, GLOBAL_VALUE, GLOBAL_BOOL),
        ModelOptions::new("aws --cli-input-*", BINS, CLI_INPUT, GLOBAL_OTHER),
        ModelOptions::new("aws operation", BINS, &[], OP_BOOL),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorthand_forms() {
        let m = parse_shorthand(r#"commands=["df -h","free -m"]"#).unwrap_or_default();
        assert_eq!(
            m.get("commands"),
            Some(&serde_json::json!(["df -h", "free -m"]))
        );
        let m = parse_shorthand("commands=df,uptime").unwrap_or_default();
        assert_eq!(
            m.get("commands"),
            Some(&serde_json::json!(["df", "uptime"]))
        );
        let m = parse_shorthand("commands=df -h").unwrap_or_default();
        assert_eq!(m.get("commands"), Some(&serde_json::json!(["df -h"])));
        let m = parse_shorthand(r#"commands="a, b",executionTimeout=10"#).unwrap_or_default();
        assert_eq!(m.get("commands"), Some(&serde_json::json!(["a, b"])));
        assert_eq!(m.get("executionTimeout"), Some(&serde_json::json!(["10"])));
        assert!(parse_shorthand("[oops").is_err());
    }

    #[test]
    fn targets_forms() {
        assert_eq!(
            parse_targets("Key=tag:Env,Values=prod,stage"),
            vec!["tag:Env=prod".to_string(), "tag:Env=stage".to_string()]
        );
        assert_eq!(
            parse_targets(r#"[{"Key":"InstanceIds","Values":["i-1"]}]"#),
            vec!["InstanceIds=i-1".to_string()]
        );
        // A malformed JSON list is an unknown target, never an empty list.
        assert_eq!(parse_targets(r#"[{"Key":"x"}]"#), vec!["*".to_string()]);
    }
}
