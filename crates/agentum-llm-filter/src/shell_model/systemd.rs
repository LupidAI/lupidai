//! systemd tools on another host or container (`remote_host_flag`).
//!
//! `-H` / `--host=[USER@]HOST` runs the operation on another machine over
//! ssh, and `-M` / `--machine=CONTAINER` inside a local container through
//! machined. Today (v1) refused both; the v2 analyzer cannot see what runs
//! there, so the execution is unanalyzable.
//!
//! # Scope / payload options (R21)
//!
//! The only scope options are `-H` / `--host` and `-M` / `--machine`. ANY
//! occurrence (repeated or not, abbreviated as getopt_long allows, or an
//! option word only known at run time) is `remote_host_flag`, so there is
//! no value to keep and no first / last rule.

use crate::shell_v2::{codes, Execution, Part, Unanalyzable, Word};

use super::ExecFacts;

/// systemd tools that take `-H` / `-M` (the R01 list, plus the other
/// systemd programs with the same bus-transport options).
pub(crate) const REMOTE_CAPABLE: &[&str] = &[
    "systemctl",
    "journalctl",
    "timedatectl",
    "hostnamectl",
    "loginctl",
    "localectl",
    "busctl",
    "machinectl",
    "networkctl",
    "resolvectl",
    "coredumpctl",
    "systemd-run",
    "systemd-analyze",
    "systemd-mount",
    "systemd-umount",
    "systemd-cgls",
    "systemd-cgtop",
    "systemd-stdio-bridge",
    "portablectl",
    "homectl",
];

/// Short options that take a REQUIRED value in a separate or attached
/// word (getopt `x:`). Optional-value options (`journalctl -b` / `-n`)
/// are left out on purpose: a value is never skipped for them, so a later
/// `-H` is still seen. A missing letter only costs precision.
fn value_short(bin: &str) -> &'static str {
    match bin {
        "systemctl" => "tpPsnoHMC",
        "journalctl" => "ouptTgcSUDFHM",
        "systemd-run" => "upEHM",
        "busctl" | "loginctl" | "machinectl" => "pHM",
        _ => "HM",
    }
}

/// Long options that take a required value (a separate word when no `=`).
fn value_long(bin: &str) -> &'static [&'static str] {
    match bin {
        "systemctl" => &[
            "type",
            "property",
            "signal",
            "lines",
            "output",
            "host",
            "machine",
            "capsule",
            "root",
            "image",
            "state",
            "job-mode",
            "kill-whom",
            "kill-value",
            "what",
            "timestamp",
            "message",
            "preset-mode",
            "boot-loader-menu",
            "boot-loader-entry",
            "reboot-argument",
            "drop-in",
            "when",
        ],
        "journalctl" => &[
            "output",
            "output-fields",
            "unit",
            "user-unit",
            "identifier",
            "exclude-identifier",
            "priority",
            "facility",
            "grep",
            "cursor",
            "after-cursor",
            "cursor-file",
            "since",
            "until",
            "directory",
            "file",
            "root",
            "image",
            "namespace",
            "field",
            "host",
            "machine",
            "vacuum-size",
            "vacuum-time",
            "vacuum-files",
            "interval",
            "verify-key",
        ],
        "systemd-run" => &[
            "unit",
            "property",
            "description",
            "slice",
            "uid",
            "gid",
            "nice",
            "setenv",
            "working-directory",
            "service-type",
            "host",
            "machine",
        ],
        _ => &["host", "machine"],
    }
}

/// `--NAME` (no `=`) abbreviates `--host` or `--machine` (getopt_long
/// accepts any unambiguous prefix; an ambiguous one fails, which is
/// harmless to flag).
fn remote_long(name: &str) -> bool {
    !name.is_empty() && ("host".starts_with(name) || "machine".starts_with(name))
}

/// Could the run-time word `w` start with `-` (and so be an option)? A
/// leading tilde expands to an absolute directory; a leading glob may
/// match a file named `-H…`.
fn may_be_option(w: &Word) -> bool {
    let p = w.literal_prefix();
    if p.is_empty() {
        return !matches!(w.parts.first(), Some(Part::Tilde(_)));
    }
    p.starts_with('-')
}

/// Does `w` hold an UNQUOTED parameter / command substitution, whose value
/// field-splits into several words (`-u $U` with `U='x -Hhost'`)?
fn expansion_may_split(w: &Word) -> bool {
    let b = w.raw.as_bytes();
    let (mut sq, mut dq) = (false, false);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if !sq => {
                i += 2;
                continue;
            }
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'$' | b'`' if !sq && !dq => return true,
            _ => {}
        }
        i += 1;
    }
    !w.quoted && w.parts.iter().any(|p| matches!(p, Part::Other))
}

/// Brace alternatives become several words in bash: may one of them be an
/// option?
fn brace_option(w: &Word) -> bool {
    w.alternatives()
        .is_some_and(|alts| alts.len() > 1 && alts.iter().any(|a| a.starts_with('-')))
}

/// May the non-literal argument `w` be (or split into) an option word?
fn dynamic_option(w: &Word) -> bool {
    if let Some(alts) = w.alternatives() {
        return alts.iter().any(|a| a.starts_with('-'));
    }
    expansion_may_split(w) || may_be_option(w)
}

/// May the option VALUE `w` split into extra words, one an option?
fn value_spills(w: &Word) -> bool {
    w.literal().is_none() && (expansion_may_split(w) || brace_option(w))
}

/// Why `exec` (a [`REMOTE_CAPABLE`] tool) may run on another host, if it
/// may.
fn remote_reason(exec: &Execution) -> Option<String> {
    let bin = exec.bin.as_str();
    let shorts = value_short(bin);
    let longs = value_long(bin);
    let args = &exec.args;
    // `systemd-run` options end at the command.
    let stops_at_positional = bin == "systemd-run";
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            if dynamic_option(w) {
                return Some(format!("{bin} option word only known at run time"));
            }
            if stops_at_positional {
                return None;
            }
            i += 1;
            continue;
        };
        if a == "--" {
            return None;
        }
        let mut takes_next = false;
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, _)) => (n, true),
                None => (long, false),
            };
            if remote_long(name) {
                return Some(format!("{bin} --{name}"));
            }
            takes_next = !inline && longs.contains(&name);
        } else if a.len() > 1 && a.starts_with('-') {
            for (k, c) in a.char_indices().skip(1) {
                if c == 'H' || c == 'M' {
                    return Some(format!("{bin} -{c}"));
                }
                if shorts.contains(c) {
                    takes_next = a.len() == k + c.len_utf8();
                    break;
                }
            }
        } else if stops_at_positional {
            return None;
        }
        if takes_next {
            if args.get(i + 1).is_some_and(value_spills) {
                return Some(format!("{bin} option value may split at run time"));
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

/// Record `remote_host_flag` for a systemd tool aimed at another host or
/// container.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    if !REMOTE_CAPABLE.contains(&exec.bin.as_str()) {
        return;
    }
    if let Some(detail) = remote_reason(exec) {
        f.unanalyzable
            .push(Unanalyzable::new(codes::REMOTE_HOST_FLAG, detail));
    }
}
