//! ssh / scp / sftp / rsync / sshpass (R01 §2.3) and docker / podman /
//! nerdctl `exec` remote unwrapping.
//!
//! # Scope / payload options (R21)
//!
//! OpenSSH keeps the FIRST value of a setting (`-l`, and every `-o
//! Key=value`; the command line comes before the config files), while
//! `-p` is plain getopt. Rather than model each rule, a setting given
//! more than once with different values is `repeated_option`, and the two
//! spellings of one setting together (`-l` with `-o User=`, `-p` with `-o
//! Port=`) are `ambiguous_option`.
//!
//! | Program | Option | Fact | Given more than once |
//! |---|---|---|---|
//! | ssh | destination word | `net.hosts`, `remote.targets`, `remote.user` | only the first word is the destination |
//! | ssh | `-o HostName=H` | the real destination: `remote.targets` is `[H]`, `net.hosts` holds `H` and the alias (run-time value: `*` / `net.dynamic_host`) | `repeated_option` |
//! | ssh | `-l`, `-o User=` | `remote.user` | `repeated_option`; both spellings: `ambiguous_option` |
//! | ssh | `-p`, `-o Port=` | `net.ports` (every value) | `repeated_option`; both spellings: `ambiguous_option` |
//! | ssh | `-o` with a setting name only known at run time | none | `ambiguous_option` |
//! | ssh | `-i` | `files.read` (every value) | every value is recorded |
//! | ssh | `-L -R -D -W -w -J`, `-F`, dangerous `-o` keys | `ssh.tunnel`, `ssh.alt_config`, `ssh.local_exec` (any occurrence) | any occurrence counts |
//! | scp / sftp | `-o HostName=H` | `net.hosts` (also `H`; run-time: `net.dynamic_host`) | every value is recorded |
//! | scp / sftp / rsync | operands | `net.hosts`, `files.read` / `files.write` (every operand) | every operand is recorded |
//! | docker / podman / nerdctl exec | container word | `remote.targets` | the first word after the exec options |
//!
//! Option values are read from the word AFTER quote removal, never from
//! its source text: `-o "HostName=prod$Z"` and `-o Host"Name=prod"$Z` are
//! the `HostName` setting with a run-time value (`*`). An option word that
//! ends at run time is read by its literal start: `"-oProxyCommand=$X"` is
//! `-o ProxyCommand=…`, `-l "$U"` is user `*`; a setting or option whose
//! NAME ends at run time (`-o "Proxy$X"`, `-$X`) is `ambiguous_option`.

use crate::shell_v2::{codes, Execution, Nested, Remote, Word};

use super::{lc, ExecFacts, OptionLedger};

const SSH_VALUE: &str = "bcDEeFIiJLlmOopQRSWwBP";

const DANGEROUS_O: &[&str] = &[
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "proxyusefdpass",
    "knownhostscommand",
    "remotecommand",
    "include",
    "setenv",
    "sendenv",
];

/// Parsed ssh argv.
#[derive(Debug, Default)]
struct SshArgv {
    host: Option<Word>,
    user: String,
    command: Vec<Word>,
    tunnel: bool,
    local_exec: bool,
    alt_config: bool,
    no_command: bool,
    subsystem: bool,
    identity: Vec<String>,
    /// Every port given (`-p`, `-o Port=`).
    ports: Vec<String>,
    /// `-o HostName=`: the host really contacted (`*` at run time).
    hostname: Option<String>,
    /// Repeated / ambiguous scope options (R21).
    ledger: OptionLedger,
}

/// Split one `-o` word into its lower-cased setting name and value
/// (`Key=value`, `Key value`, `Key = value`).
fn ssh_setting(val: &str) -> (String, String) {
    let cut = val.find(['=', ' ']).unwrap_or(val.len());
    let key = lc(val.get(..cut).unwrap_or(""));
    let value = val
        .get(cut..)
        .unwrap_or("")
        .trim_start_matches([' ', '='])
        .trim()
        .to_string();
    (key, value)
}

fn parse_ssh(args: &[Word]) -> SshArgv {
    let mut s = SshArgv::default();
    let mut i = 0;
    // OpenSSH parses options both before AND after the host; `--` ends
    // them, the first non-option after the host starts the command.
    loop {
        let (next, stop) = ssh_options(args, i, &mut s);
        i = next;
        if stop || s.host.is_some() {
            break;
        }
        match args.get(i) {
            Some(h) => {
                s.host = Some(h.clone());
                i += 1;
            }
            None => break,
        }
    }
    if s.host.is_none() {
        if let Some(h) = args.get(i) {
            s.host = Some(h.clone());
            i += 1;
        }
    }
    s.command = args.get(i..).unwrap_or(&[]).to_vec();
    // Two spellings of one setting: which one OpenSSH keeps depends on
    // their order.
    for (flag, setting) in [("-l", "-o User"), ("-p", "-o Port")] {
        if s.ledger.noted(flag) && s.ledger.noted(setting) {
            s.ledger.ambiguous(setting);
        }
    }
    s
}

/// The host ssh really contacts: `-o HostName=` when given, else the
/// destination word (`*` when only known at run time).
fn ssh_target(s: &SshArgv, host: &Word) -> (String, String) {
    let (u, alias) = match host.literal() {
        Some(l) => split_host(&l),
        // Only a literal `user@` start names the user of a run-time word.
        None => match host.literal_prefix().rsplit_once('@') {
            Some((u, _)) => (
                u.strip_prefix("ssh://").unwrap_or(u).to_string(),
                String::new(),
            ),
            None => ("*".to_string(), String::new()),
        },
    };
    let target = match &s.hostname {
        Some(h) => lc(h),
        None if host.is_dynamic() => "*".to_string(),
        None => alias,
    };
    (u, target)
}

/// A value word as far as it can be read: `(text, run-time)` — the
/// literal value, or the literal start of a word that ends at run time.
fn value_text(w: &Word) -> (String, bool) {
    match w.literal() {
        Some(l) => (l, false),
        None => (w.literal_prefix(), true),
    }
}

/// An option word as far as it can be read: its literal text, or — for a
/// word that ends at run time — its literal start when that spells an
/// option (`-o…`, `--rsh=…`). `None`: not an option word.
fn option_text(w: &Word) -> Option<(String, bool)> {
    let (text, dynamic) = value_text(w);
    // A lone literal `-` is an operand; `-$X` is an option.
    (text.starts_with('-') && (text.len() >= 2 || dynamic)).then_some((text, dynamic))
}

/// Parse options from `i`; returns (index after them, `--` seen).
fn ssh_options(args: &[Word], mut i: usize, s: &mut SshArgv) -> (usize, bool) {
    while i < args.len() {
        let w = &args[i];
        if w.literal().as_deref() == Some("--") {
            return (i + 1, true);
        }
        // `word_dynamic`: the option word itself ends at run time
        // (`"-oHostName=$H"`, `-p$P`).
        let Some((a, word_dynamic)) = option_text(w) else {
            return (i, false);
        };
        let chars: Vec<char> = a.chars().skip(1).collect();
        let mut consumed_next = false;
        let mut ended = false;
        for (k, c) in chars.iter().enumerate() {
            if SSH_VALUE.contains(*c) {
                ended = true;
                let rest: String = chars[k + 1..].iter().collect();
                // The value as far as it can be read, and whether it is
                // only complete at run time.
                let (val, dynamic) = if word_dynamic {
                    (rest, true)
                } else if rest.is_empty() {
                    consumed_next = true;
                    args.get(i + 1).map(value_text).unwrap_or_default()
                } else {
                    (rest, false)
                };
                let noted = |v: &str| (!dynamic).then(|| v.to_string());
                let fact = |v: &str| noted(v).unwrap_or_else(|| "*".to_string());
                match c {
                    'L' | 'R' | 'D' | 'W' | 'w' | 'J' => s.tunnel = true,
                    'F' => s.alt_config = true,
                    'l' => {
                        s.ledger.note("-l", noted(&val));
                        s.user = fact(&val);
                    }
                    'i' => s.identity.push(if dynamic {
                        super::files::dynamic_path()
                    } else {
                        val.clone()
                    }),
                    'p' => {
                        s.ledger.note("-p", noted(&val));
                        s.ports.push(fact(&val));
                    }
                    'o' => {
                        let (key, setting) = ssh_setting(&val);
                        // The setting name itself ends at run time (`-o
                        // "$OPT"`, `-o "Proxy$X"`): it may be `HostName=…`
                        // or `ProxyCommand=…`.
                        if dynamic && !val.contains(['=', ' ']) {
                            s.ledger.ambiguous("-o");
                        }
                        // The value part is run-time when the word is.
                        let value = noted(&setting);
                        match key.as_str() {
                            "hostname" => {
                                s.ledger.note("-o HostName", value.clone());
                                s.hostname = Some(value.unwrap_or_else(|| "*".to_string()));
                            }
                            "user" => {
                                s.ledger.note("-o User", value.clone());
                                if s.user.is_empty() {
                                    s.user = value.unwrap_or_else(|| "*".to_string());
                                }
                            }
                            "port" => {
                                s.ledger.note("-o Port", value.clone());
                                s.ports.push(value.unwrap_or_else(|| "*".to_string()));
                            }
                            _ => {}
                        }
                        if DANGEROUS_O.contains(&key.as_str()) {
                            s.local_exec = true;
                        }
                        if matches!(
                            key.as_str(),
                            "localforward"
                                | "remoteforward"
                                | "dynamicforward"
                                | "tunnel"
                                | "proxyjump"
                        ) {
                            s.tunnel = true;
                        }
                    }
                    _ => {}
                }
                break;
            }
            match c {
                'N' => s.no_command = true,
                's' => s.subsystem = true,
                _ => {}
            }
        }
        if word_dynamic && !ended {
            // `-$X`, `-N$X`: more option letters may follow at run time.
            s.ledger.ambiguous(&a.chars().take(2).collect::<String>());
        }
        i += if consumed_next { 2 } else { 1 };
    }
    (i, false)
}

/// `user@host` → (user, host).
fn split_host(h: &str) -> (String, String) {
    let h = h.strip_prefix("ssh://").unwrap_or(h);
    match h.rsplit_once('@') {
        Some((u, host)) => (u.to_string(), lc(host.split(':').next().unwrap_or(host))),
        None => (String::new(), lc(h.split(':').next().unwrap_or(h))),
    }
}

/// Facts for the ssh family.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    match exec.bin.as_str() {
        "ssh" => {
            let s = parse_ssh(&exec.args);
            f.ssh.tunnel = s.tunnel;
            f.ssh.local_exec = s.local_exec;
            f.ssh.alt_config = s.alt_config;
            f.files.read.extend(s.identity.iter().cloned());
            f.unanalyzable.extend(s.ledger.issues());
            for port in s.ports.iter().filter(|p| !p.is_empty()) {
                f.net.ports.insert(port.clone());
            }
            if let Some(h) = &s.host {
                match h.literal() {
                    Some(l) => {
                        let (u, alias) = split_host(&l);
                        let (_, target) = ssh_target(&s, h);
                        f.net.hosts.insert(alias);
                        if target == "*" {
                            f.net.dynamic_host = true;
                        } else {
                            f.net.hosts.insert(target.clone());
                        }
                        f.remote.via = "ssh".to_string();
                        f.remote.targets = vec![target];
                        f.remote.user = if s.user.is_empty() { u } else { s.user.clone() };
                    }
                    None => f.net.dynamic_host = true,
                }
            }
            f.net.schemes.insert("ssh".to_string());
            if s.host.is_some()
                && s.command.is_empty()
                && !s.no_command
                && !s.subsystem
                && !s.tunnel
            {
                f.remote.interactive = true;
            }
        }
        "scp" | "sftp" | "rsync" => transfer(exec, f),
        "sshpass" => {
            f.flags.retain(|x| x != "-p");
        }
        _ => {}
    }
}

fn transfer(exec: &Execution, f: &mut ExecFacts) {
    let bin = exec.bin.as_str();
    let mut operands: Vec<&Word> = Vec::new();
    let mut i = 0;
    let value_short: &str = match bin {
        "scp" => "cFiJloPSX",
        "sftp" => "BbcDFiJloPRSs",
        _ => "eBfT",
    };
    let ambiguous = |f: &mut ExecFacts, option: &str| {
        f.unanalyzable.push(crate::shell_v2::Unanalyzable::new(
            codes::AMBIGUOUS_OPTION,
            option,
        ));
    };
    while i < exec.args.len() {
        let w = &exec.args[i];
        // An option word that ends at run time (`"-oHostName=$H"`,
        // `"--rsh=$X"`) is read by its literal start.
        let (a, word_dynamic) = match (w.literal(), option_text(w)) {
            (Some(a), _) => (a, false),
            (None, Some((pre, _))) => (pre, true),
            (None, None) => {
                operands.push(w);
                i += 1;
                continue;
            }
        };
        if let Some(long) = a.strip_prefix("--") {
            if word_dynamic && !long.contains('=') {
                // `--rs$X`: the name is only complete at run time.
                ambiguous(f, &a);
                i += 1;
                continue;
            }
            let (name, val) = match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            };
            if bin == "rsync" && matches!(name.as_str(), "rsh" | "rsync-path") {
                f.ssh.local_exec = true;
            }
            let takes = bin == "rsync"
                && matches!(
                    name.as_str(),
                    "rsh"
                        | "rsync-path"
                        | "exclude"
                        | "include"
                        | "exclude-from"
                        | "include-from"
                        | "files-from"
                        | "password-file"
                        | "log-file"
                        | "backup-dir"
                        | "temp-dir"
                        | "partial-dir"
                        | "chmod"
                        | "chown"
                        | "filter"
                        | "port"
                        | "timeout"
                        | "bwlimit"
                        | "max-size"
                        | "min-size"
                );
            i += if takes && val.is_none() { 2 } else { 1 };
            continue;
        }
        if a.starts_with('-') && (a.len() > 1 || word_dynamic) {
            let chars: Vec<char> = a.chars().skip(1).collect();
            let mut consumed = false;
            let mut ended = false;
            for (k, c) in chars.iter().enumerate() {
                if value_short.contains(*c) {
                    ended = true;
                    if bin == "rsync" && *c == 'e' {
                        f.ssh.local_exec = true;
                    }
                    if bin != "rsync" && *c == 'F' {
                        f.ssh.alt_config = true;
                    }
                    if bin != "rsync" && (*c == 'S' || *c == 'J') {
                        f.ssh.local_exec |= *c == 'S';
                        f.ssh.tunnel |= *c == 'J';
                    }
                    if bin != "rsync" && *c == 'o' {
                        let attached = k + 1 < chars.len() || word_dynamic;
                        // The setting as far as it can be read (after
                        // quote removal), and whether it ends at run time.
                        let (v, dynamic) = if attached {
                            (chars[k + 1..].iter().collect::<String>(), word_dynamic)
                        } else {
                            exec.args.get(i + 1).map(value_text).unwrap_or_default()
                        };
                        let (key, value) = ssh_setting(&v);
                        if DANGEROUS_O.contains(&key.as_str()) {
                            f.ssh.local_exec = true;
                        }
                        let name_dynamic = dynamic && !v.contains(['=', ' ']);
                        if name_dynamic {
                            // It may be `HostName=…` or `ProxyCommand=…`.
                            ambiguous(f, "-o");
                        }
                        // `-o HostName=H`: the host really contacted. A
                        // setting only known at run time may be one.
                        if dynamic && (key == "hostname" || name_dynamic) {
                            f.net.dynamic_host = true;
                        } else if key == "hostname" && !value.is_empty() {
                            f.net.hosts.insert(lc(&value));
                        }
                    }
                    consumed = k + 1 == chars.len() && !word_dynamic;
                    break;
                }
            }
            if word_dynamic && !ended {
                // `-$X`, `-r$X`: more option letters may follow at run time.
                ambiguous(f, &a.chars().take(2).collect::<String>());
            }
            i += if consumed { 2 } else { 1 };
            continue;
        }
        operands.push(w);
        i += 1;
    }
    let n = operands.len();
    for (k, w) in operands.iter().enumerate() {
        let v = w.literal().unwrap_or_else(|| w.literal_prefix());
        let remote = if w.literal().is_some() || v.contains(':') {
            remote_spec(&v)
        } else {
            None
        };
        let last = k + 1 == n && n > 1;
        match remote {
            Some(host) => {
                f.net.hosts.insert(host);
            }
            None if bin == "sftp" => {
                let (_, host) = split_host(&v);
                f.net.hosts.insert(host);
            }
            None if last => super::files::add_path(&mut f.files.write, w),
            None => super::files::add_path(&mut f.files.read, w),
        }
    }
    f.net.schemes.insert("ssh".to_string());
}

/// `[user@]host:path` (not a local path containing `:` after a `/`).
fn remote_spec(v: &str) -> Option<String> {
    let colon = v.find(':')?;
    let slash = v.find('/');
    if slash.is_some_and(|s| s < colon) || v.starts_with("./") {
        return None;
    }
    let (_, host) = split_host(v.get(..colon).unwrap_or(""));
    Some(host)
}

/// `ssh [opts] HOST CMD…`: the remote shell re-parses the joined words.
pub(crate) fn remote_unwrap(exec: &Execution) -> Vec<Nested> {
    let s = parse_ssh(&exec.args);
    let Some(host) = &s.host else {
        return Vec::new();
    };
    if s.command.is_empty() || s.subsystem {
        return Vec::new();
    }
    let mut parts = Vec::new();
    for w in &s.command {
        match w.literal() {
            Some(l) => parts.push(l),
            None => {
                return vec![Nested::Code {
                    code: codes::DYNAMIC_REMOTE_COMMAND,
                    detail: "ssh remote command with run-time expansions".to_string(),
                }]
            }
        }
    }
    let (u, target) = ssh_target(&s, host);
    let remote = Remote {
        via: "ssh".to_string(),
        targets: vec![target],
        user: if s.user.is_empty() { u } else { s.user.clone() },
        ..Remote::default()
    };
    vec![Nested::Script {
        text: parts.join(" "),
        via: "ssh".to_string(),
        remote: Some(remote),
    }]
}

const DOCKER_GLOBAL_VALUE: &[&str] = &[
    "-H",
    "--host",
    "--context",
    "-c",
    "--config",
    "-l",
    "--log-level",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
    "--url",
    "--connection",
    "--identity",
    "--root",
    "--runroot",
    "--namespace",
    "-n",
    "--address",
    "-a",
];

const EXEC_VALUE: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--detach-keys",
];

/// `docker|podman|nerdctl [globals] exec [opts] CTR CMD…`.
pub(crate) fn container_unwrap(exec: &Execution) -> Vec<Nested> {
    let args = &exec.args;
    let mut i = 0;
    // Globals, then the verb.
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if !a.starts_with('-') {
            break;
        }
        i += if DOCKER_GLOBAL_VALUE.contains(&a.as_str()) {
            2
        } else {
            1
        };
    }
    if args.get(i).and_then(Word::literal).as_deref() != Some("exec") {
        return Vec::new();
    }
    i += 1;
    let mut interactive = false;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') {
            break;
        }
        let name = a.split('=').next().unwrap_or("").to_string();
        if a == "--interactive"
            || a == "--tty"
            || (!a.starts_with("--") && (a.contains('i') || a.contains('t')))
        {
            interactive = true;
        }
        let takes = EXEC_VALUE.contains(&name.as_str()) && !a.contains('=');
        i += if takes { 2 } else { 1 };
    }
    let Some(ctr) = args.get(i) else {
        return Vec::new();
    };
    let cmd = args.get(i + 1..).unwrap_or(&[]).to_vec();
    if cmd.is_empty() {
        if interactive {
            return vec![Nested::Code {
                code: codes::INTERACTIVE_SHELL,
                detail: format!("{} exec -it without a command", exec.bin),
            }];
        }
        return Vec::new();
    }
    let remote = Remote {
        via: "container".to_string(),
        targets: vec![ctr.display()],
        ..Remote::default()
    };
    vec![Nested::Argv {
        argv: cmd,
        env: Vec::new(),
        via: "container".to_string(),
        remote: Some(remote),
    }]
}

/// R23: the option lists of this model (see [`super::ModelOptions`]).
#[cfg(test)]
pub(crate) fn option_tables() -> Vec<super::ModelOptions> {
    use super::ModelOptions;
    const CONTAINER: &[&str] = &["docker", "podman", "nerdctl"];
    let mut ssh = ModelOptions::new("ssh", &["ssh"], &[], &[]);
    ssh.value = ModelOptions::letters(SSH_VALUE);
    let mut exec = ModelOptions::new("container exec", CONTAINER, EXEC_VALUE, &[]);
    exec.verb = Some("exec");
    vec![
        ssh,
        ModelOptions::new("container global", CONTAINER, DOCKER_GLOBAL_VALUE, &[]),
        exec,
    ]
}
