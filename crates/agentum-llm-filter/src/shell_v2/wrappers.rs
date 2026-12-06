//! Wrapper / executor table (R01 §1.3 rules 8 and 9): programs that run
//! another program. The wrapper itself is ALSO an execution (the walker
//! records it); this module only extracts the inner command.

use super::word::{Part, Word};
use super::{codes, Stdin};

/// The inner command(s) of a wrapper invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Inner {
    /// Run this argv (argv\[0\] = inner command).
    Argv {
        argv: Vec<Word>,
        env: Vec<(String, Word)>,
        via: String,
    },
    /// Run this literal shell string.
    Script { text: String, via: String },
    /// Fail closed with this code.
    Code { code: &'static str, detail: String },
}

/// Shells whose `-c STR` is analyzed recursively.
pub(crate) const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "rbash"];

/// Is `bin` a wrapper / executor this module unwraps?
pub(crate) fn is_wrapper(bin: &str) -> bool {
    SHELLS.contains(&bin)
        || matches!(
            bin,
            "sudo"
                | "doas"
                | "env"
                | "nice"
                | "ionice"
                | "chrt"
                | "taskset"
                | "nohup"
                | "setsid"
                | "stdbuf"
                | "unbuffer"
                | "time"
                | "timeout"
                | "flock"
                | "watch"
                | "xargs"
                | "find"
                | "parallel"
                | "strace"
                | "ltrace"
                | "gdb"
                | "valgrind"
                | "su"
                | "runuser"
                | "sg"
                | "chroot"
                | "script"
                | "busybox"
                | "sshpass"
                | "coproc"
                | "nsenter"
                | "unshare"
                | "setpriv"
                | "systemd-run"
                | "firejail"
                | "bwrap"
                | "cgexec"
                | "numactl"
                | "chpst"
                | "pkexec"
                | "ip"
                | "proxychains"
                | "proxychains4"
                | "torsocks"
                | "xvfb-run"
                | "dbus-run-session"
                | "ssh-agent"
                | "catchsegv"
                | "run-parts"
                | "expect"
                | "eatmydata"
                | "chronic"
                | "ifne"
                | "setarch"
                | "linux32"
                | "linux64"
                | "gosu"
                | "su-exec"
                | "systemd-inhibit"
                | "prlimit"
                | "runcon"
                | "tini"
                | "dumb-init"
        )
}

/// Does wrapper `bin` run its command in another working directory (or
/// root)? `own` = the wrapper's own words before the command, `all` = every
/// argument. Over-approximates (a short cluster containing the letter).
pub(crate) fn changes_cwd(bin: &str, own: &[Word], all: &[Word]) -> bool {
    let flag = |shorts: &str, longs: &[&str]| {
        own.iter().any(|w| {
            let Some(l) = w.literal() else {
                return false;
            };
            if let Some(long) = l.strip_prefix("--") {
                let name = long.split('=').next().unwrap_or("");
                return longs.contains(&name);
            }
            l.starts_with('-') && l.chars().skip(1).any(|c| shorts.contains(c))
        })
    };
    match bin {
        "chroot" => true,
        "env" => flag("C", &["chdir"]),
        "sudo" => flag("DR", &["chdir", "chroot"]),
        "nsenter" => flag("wr", &["wd", "root"]),
        "unshare" => flag("wR", &["wd", "root"]),
        "systemd-run" => flag("", &["working-directory"]),
        "bwrap" => flag("", &["chdir"]),
        "firejail" => flag("", &["private-cwd", "chroot"]),
        // `-execdir` / `-okdir` run in the directory of each match.
        "find" => all
            .iter()
            .any(|w| matches!(w.literal().as_deref(), Some("-execdir") | Some("-okdir"))),
        _ => false,
    }
}

fn code(code: &'static str, detail: impl Into<String>) -> Inner {
    Inner::Code {
        code,
        detail: detail.into(),
    }
}

fn argv(argv: &[Word], via: &str) -> Inner {
    Inner::Argv {
        argv: argv.to_vec(),
        env: Vec::new(),
        via: via.to_string(),
    }
}

/// Option grammar of one wrapper.
struct Spec {
    /// Short options that take a value (attached or next word).
    value_short: &'static str,
    /// Short options without a value.
    bool_short: &'static str,
    /// Short options whose value is optional and attached only.
    opt_short: &'static str,
    /// Long options (no `--`) that take a value (`=v` or next word).
    value_long: &'static [&'static str],
    /// Long options without a value (`=v` also accepted for optional ones).
    bool_long: &'static [&'static str],
}

/// Scanned options: `(name, value)` where name is `-x` / `--long`.
type Opts = Vec<(String, Option<Word>)>;

/// Scan leading options. Returns (index of the first operand, options as
/// `(name, value)` where name is `-x` / `--long`).
fn scan(args: &[Word], spec: &Spec, bin: &str) -> Result<(usize, Opts), Inner> {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let Some(a) = args[i].literal() else {
            // A run-time word: it is the command (or could be anything —
            // the caller's argv0 check fails closed on it).
            return Ok((i, opts));
        };
        if a == "--" {
            return Ok((i + 1, opts));
        }
        if a == "-" || !a.starts_with('-') {
            return Ok((i, opts));
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(Word::lit(v))),
                None => (long, None),
            };
            if spec.value_long.contains(&name) {
                let v = match inline {
                    Some(v) => Some(v),
                    None => {
                        i += 1;
                        Some(args.get(i).cloned().ok_or_else(|| {
                            code(
                                codes::UNKNOWN_WRAPPER_FLAG,
                                format!("{bin} --{name} without a value"),
                            )
                        })?)
                    }
                };
                opts.push((format!("--{name}"), v));
            } else if spec.bool_long.contains(&name) {
                opts.push((format!("--{name}"), inline));
            } else {
                return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} --{name}")));
            }
            i += 1;
            continue;
        }
        let chars: Vec<char> = a.chars().skip(1).collect();
        let mut k = 0;
        while k < chars.len() {
            let c = chars[k];
            if spec.bool_short.contains(c) {
                opts.push((format!("-{c}"), None));
                k += 1;
                continue;
            }
            if spec.opt_short.contains(c) {
                let rest: String = chars[k + 1..].iter().collect();
                opts.push((format!("-{c}"), Some(Word::lit(&rest))));
                break;
            }
            if spec.value_short.contains(c) {
                let rest: String = chars[k + 1..].iter().collect();
                if rest.is_empty() {
                    i += 1;
                    let v = args.get(i).cloned().ok_or_else(|| {
                        code(
                            codes::UNKNOWN_WRAPPER_FLAG,
                            format!("{bin} -{c} without a value"),
                        )
                    })?;
                    opts.push((format!("-{c}"), Some(v)));
                } else {
                    opts.push((format!("-{c}"), Some(Word::lit(&rest))));
                }
                break;
            }
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} -{c}")));
        }
        i += 1;
    }
    Ok((i, opts))
}

fn has(opts: &[(String, Option<Word>)], names: &[&str]) -> bool {
    opts.iter().any(|(n, _)| names.contains(&n.as_str()))
}

fn value<'a>(opts: &'a [(String, Option<Word>)], names: &[&str]) -> Option<&'a Word> {
    opts.iter()
        .rev()
        .find(|(n, _)| names.contains(&n.as_str()))
        .and_then(|(_, v)| v.as_ref())
}

/// `NAME=VALUE` prefix words (env / sudo).
fn split_assignment(w: &Word) -> Option<(String, Word)> {
    let first = match w.parts.first() {
        Some(Part::Lit(s)) => s.clone(),
        _ => return None,
    };
    let (name, rest) = first.split_once('=')?;
    let mut it = name.chars();
    let valid = matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return None;
    }
    let mut parts = vec![Part::Lit(rest.to_string())];
    parts.extend(w.parts.iter().skip(1).cloned());
    Some((
        name.to_string(),
        Word {
            parts,
            raw: w.raw.clone(),
            quoted: w.quoted,
        },
    ))
}

/// The inner command(s) of `bin args`. `resolve` returns the literal value
/// of a word (including constant-propagated variables) or `None`. An empty
/// result means "no inner command" (the wrapper runs nothing else).
pub(crate) fn unwrap(
    bin: &str,
    args: &[Word],
    stdin: &Stdin,
    resolve: &dyn Fn(&Word) -> Option<String>,
) -> Vec<Inner> {
    let r = match bin {
        b if SHELLS.contains(&b) => shell(b, args, stdin, resolve, "sh -c"),
        "sudo" => sudo(args),
        "doas" => doas(args),
        "env" => env(args, resolve),
        "nice" => nice(args),
        "ionice" => simple_then(
            args,
            &Spec {
                value_short: "cnpPu",
                bool_short: "t",
                opt_short: "",
                value_long: &["class", "classdata", "pid", "pgid", "uid"],
                bool_long: &["ignore"],
            },
            bin,
            0,
            &["-p", "-P", "-u", "--pid", "--pgid", "--uid"],
        ),
        "chrt" => simple_then(
            args,
            &Spec {
                value_short: "TPD",
                bool_short: "bdfiormRaev",
                opt_short: "",
                value_long: &["sched-runtime", "sched-period", "sched-deadline"],
                bool_long: &[
                    "batch",
                    "deadline",
                    "fifo",
                    "idle",
                    "other",
                    "rr",
                    "reset-on-fork",
                    "all-tasks",
                    "verbose",
                ],
            },
            bin,
            1,
            &["-p", "--pid", "-m", "--max"],
        ),
        "taskset" => simple_then(
            args,
            &Spec {
                value_short: "",
                bool_short: "ac",
                opt_short: "",
                value_long: &[],
                bool_long: &["all-tasks", "cpu-list"],
            },
            bin,
            1,
            &["-p", "--pid"],
        ),
        "nohup" | "unbuffer" | "setsid" => simple_then(
            args,
            &Spec {
                value_short: "",
                bool_short: if bin == "setsid" {
                    "cfw"
                } else if bin == "unbuffer" {
                    "p"
                } else {
                    ""
                },
                opt_short: "",
                value_long: &[],
                bool_long: &["ctty", "fork", "wait"],
            },
            bin,
            0,
            &[],
        ),
        "stdbuf" => simple_then(
            args,
            &Spec {
                value_short: "ioe",
                bool_short: "",
                opt_short: "",
                value_long: &["input", "output", "error"],
                bool_long: &[],
            },
            bin,
            0,
            &[],
        ),
        "time" => simple_then(
            args,
            &Spec {
                value_short: "fo",
                bool_short: "pavq",
                opt_short: "",
                value_long: &["format", "output"],
                bool_long: &["append", "verbose", "quiet", "portability"],
            },
            bin,
            0,
            &[],
        ),
        "timeout" => simple_then(
            args,
            &Spec {
                value_short: "sk",
                bool_short: "v",
                opt_short: "",
                value_long: &["signal", "kill-after"],
                bool_long: &["preserve-status", "foreground", "verbose"],
            },
            bin,
            1,
            &[],
        ),
        "flock" => flock(args, resolve),
        "watch" => watch(args, resolve),
        "xargs" => xargs(args),
        "find" => find(args),
        "parallel" => Ok(vec![code(
            codes::DYNAMIC_COMMAND_NAME,
            "parallel builds commands at run time",
        )]),
        "strace" | "ltrace" => trace(bin, args),
        "gdb" => gdb(args),
        "valgrind" => valgrind(args),
        "su" | "runuser" => su(bin, args, resolve),
        "sg" => sg(args, resolve),
        "chroot" => chroot(args),
        "script" => script(args, resolve),
        "busybox" => Ok(busybox(args)),
        "sshpass" => simple_then(
            args,
            &Spec {
                value_short: "pfdP",
                bool_short: "ev",
                opt_short: "",
                value_long: &[],
                bool_long: &[],
            },
            bin,
            0,
            &[],
        ),
        "coproc" => coproc(args),
        "nsenter" => nsenter(args),
        "unshare" => unshare(args),
        "setpriv" => setpriv(args),
        "systemd-run" => systemd_run(args),
        "firejail" => firejail(args),
        "bwrap" => bwrap(args),
        "cgexec" => simple_then(
            args,
            &Spec {
                value_short: "g",
                bool_short: "bh",
                opt_short: "",
                value_long: &[],
                bool_long: &["sticky"],
            },
            bin,
            0,
            &["-h"],
        ),
        "numactl" => simple_then(
            args,
            &Spec {
                value_short: "ipPCNmw",
                bool_short: "alsHbV",
                opt_short: "",
                value_long: &[
                    "interleave",
                    "preferred",
                    "preferred-many",
                    "physcpubind",
                    "cpunodebind",
                    "membind",
                    "weighted-interleave",
                    "offset",
                    "length",
                    "shm",
                    "file",
                    "shmid",
                    "shmmode",
                ],
                bool_long: &[
                    "all",
                    "localalloc",
                    "balancing",
                    "show",
                    "hardware",
                    "huge",
                    "strict",
                    "touch",
                    "dump",
                    "dump-nodes",
                    "help",
                    "version",
                ],
            },
            bin,
            0,
            &["-s", "--show", "-H", "--hardware", "-V"],
        ),
        "chpst" => chpst(args),
        "pkexec" => pkexec(args),
        "ip" => ip(args),
        "proxychains" | "proxychains4" => simple_then(
            args,
            &Spec {
                value_short: "f",
                bool_short: "q",
                opt_short: "",
                value_long: &[],
                bool_long: &[],
            },
            bin,
            0,
            &[],
        ),
        "torsocks" => torsocks(args),
        "xvfb-run" => simple_then(
            args,
            &Spec {
                value_short: "efnpsw",
                bool_short: "alh",
                opt_short: "",
                value_long: &[
                    "error-file",
                    "auth-file",
                    "server-num",
                    "xauth-protocol",
                    "server-args",
                    "wait",
                ],
                bool_long: &["auto-servernum", "listen-tcp", "help"],
            },
            bin,
            0,
            &["-h", "--help"],
        ),
        "dbus-run-session" => dbus_run_session(args),
        "ssh-agent" => simple_then(
            args,
            &Spec {
                value_short: "aEOPt",
                bool_short: "cskdD",
                opt_short: "",
                value_long: &[],
                bool_long: &[],
            },
            bin,
            0,
            &["-k"],
        ),
        "catchsegv" | "eatmydata" | "chronic" | "linux32" | "linux64" | "tini" | "dumb-init" => {
            plain_wrapper(bin, args)
        }
        "ifne" => simple_then(
            args,
            &Spec {
                value_short: "",
                bool_short: "n",
                opt_short: "",
                value_long: &[],
                bool_long: &[],
            },
            bin,
            0,
            &[],
        ),
        "setarch" => setarch(args),
        "gosu" | "su-exec" => match args.get(1..) {
            // `gosu USER CMD…`
            Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, bin)]),
            _ => Ok(Vec::new()),
        },
        "systemd-inhibit" => simple_then(
            args,
            &Spec {
                value_short: "",
                bool_short: "h",
                opt_short: "",
                value_long: &["what", "who", "why", "mode"],
                bool_long: &[
                    "list",
                    "no-pager",
                    "no-legend",
                    "help",
                    "version",
                    "no-ask-password",
                ],
            },
            bin,
            0,
            &["--list", "-h", "--help", "--version"],
        ),
        "prlimit" => prlimit(args),
        "runcon" => runcon(args),
        "run-parts" => run_parts(args),
        "expect" => Ok(vec![code(
            codes::DYNAMIC_COMMAND_NAME,
            "expect scripts spawn programs at run time",
        )]),
        _ => Ok(Vec::new()),
    };
    match r {
        Ok(v) => v,
        Err(e) => vec![e],
    }
}

/// Options, then `skip` positional operands (duration, priority, mask),
/// then CMD. `no_cmd` options switch to a mode without a command (`-p PID`).
fn simple_then(
    args: &[Word],
    spec: &Spec,
    bin: &str,
    skip: usize,
    no_cmd: &[&str],
) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(args, spec, bin)?;
    if has(&opts, no_cmd) || has(&opts, &["--help", "--version"]) {
        return Ok(Vec::new());
    }
    let start = i + skip;
    match args.get(start..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, bin)]),
        _ => Ok(Vec::new()),
    }
}

fn nice(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    // `nice -10 cmd` / `nice --10` (obsolete numeric adjustment).
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        let numeric = a
            .trim_start_matches('-')
            .chars()
            .all(|c| c.is_ascii_digit())
            && a.starts_with('-')
            && a.len() > 1;
        if !numeric {
            break;
        }
        i += 1;
    }
    let rest = args.get(i..).unwrap_or(&[]);
    simple_then(
        rest,
        &Spec {
            value_short: "n",
            bool_short: "",
            opt_short: "",
            value_long: &["adjustment"],
            bool_long: &[],
        },
        "nice",
        0,
        &[],
    )
}

fn sudo(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (mut i, opts) = scan(
        args,
        &Spec {
            value_short: "ughpCTDrtUR",
            bool_short: "AbEeHiKklnPSsVvBN",
            opt_short: "",
            value_long: &[
                "user",
                "group",
                "host",
                "prompt",
                "close-from",
                "command-timeout",
                "chdir",
                "role",
                "type",
                "other-user",
                "chroot",
            ],
            bool_long: &[
                "askpass",
                "background",
                "preserve-env",
                "edit",
                "set-home",
                "login",
                "remove-timestamp",
                "reset-timestamp",
                "list",
                "non-interactive",
                "preserve-groups",
                "stdin",
                "shell",
                "version",
                "validate",
                "bell",
                "help",
            ],
        },
        "sudo",
    )?;
    if has(
        &opts,
        &[
            "-V",
            "-v",
            "-k",
            "-K",
            "-l",
            "--version",
            "--validate",
            "--help",
            "--list",
        ],
    ) && args.get(i).is_none()
    {
        return Ok(Vec::new());
    }
    if has(&opts, &["-e", "--edit"]) {
        // sudoedit: edits files with $EDITOR (floor interactive_program).
        return Ok(Vec::new());
    }
    if has(&opts, &["-i", "--login"]) {
        return Ok(vec![code(
            codes::LOGIN_SHELL,
            "sudo -i runs a login shell (profile files)",
        )]);
    }
    let mut env = Vec::new();
    while let Some(w) = args.get(i) {
        match split_assignment(w) {
            Some(a) => {
                env.push(a);
                i += 1;
            }
            None => break,
        }
    }
    let rest = args.get(i..).unwrap_or(&[]);
    if rest.is_empty() {
        if has(&opts, &["-s", "-i", "--shell", "--login"]) {
            return Ok(vec![code(
                codes::INTERACTIVE_SHELL,
                "sudo -s/-i without a command",
            )]);
        }
        return Ok(Vec::new());
    }
    Ok(vec![Inner::Argv {
        argv: rest.to_vec(),
        env,
        via: "sudo".to_string(),
    }])
}

fn doas(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "uC",
            bool_short: "nsL",
            opt_short: "",
            value_long: &[],
            bool_long: &[],
        },
        "doas",
    )?;
    if has(&opts, &["-C", "-L"]) {
        return Ok(Vec::new());
    }
    let rest = args.get(i..).unwrap_or(&[]);
    if rest.is_empty() {
        if has(&opts, &["-s"]) {
            return Ok(vec![code(codes::INTERACTIVE_SHELL, "doas -s")]);
        }
        return Ok(Vec::new());
    }
    Ok(vec![argv(rest, "doas")])
}

fn env(args: &[Word], resolve: &dyn Fn(&Word) -> Option<String>) -> Result<Vec<Inner>, Inner> {
    let (mut i, opts) = scan(
        args,
        &Spec {
            value_short: "uCSPa",
            bool_short: "i0v",
            opt_short: "",
            value_long: &["unset", "chdir", "split-string", "argv0"],
            bool_long: &[
                "ignore-environment",
                "null",
                "debug",
                "block-signal",
                "default-signal",
                "ignore-signal",
                "list-signal-handling",
                "help",
                "version",
            ],
        },
        "env",
    )?;
    if has(&opts, &["--help", "--version"]) {
        return Ok(Vec::new());
    }
    let mut env = Vec::new();
    if let Some(p) = value(&opts, &["-P"]) {
        env.push(("PATH".to_string(), p.clone()));
    }
    while let Some(w) = args.get(i) {
        match split_assignment(w) {
            Some(a) => {
                env.push(a);
                i += 1;
            }
            None => break,
        }
    }
    let rest = args.get(i..).unwrap_or(&[]);
    if let Some(s) = value(&opts, &["-S", "--split-string"]) {
        let Some(text) = resolve(s) else {
            return Ok(vec![code(
                codes::DYNAMIC_SHELL_STRING,
                "env -S with a run-time string",
            )]);
        };
        let mut full = text;
        for w in rest {
            match resolve(w) {
                Some(l) => {
                    full.push(' ');
                    full.push_str(&shell_quote(&l));
                }
                None => {
                    return Ok(vec![code(
                        codes::DYNAMIC_SHELL_STRING,
                        "env -S with run-time arguments",
                    )])
                }
            }
        }
        return Ok(vec![Inner::Script {
            text: full,
            via: "env -S".to_string(),
        }]);
    }
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![Inner::Argv {
        argv: rest.to_vec(),
        env,
        via: "env".to_string(),
    }])
}

/// Single-quote `s` for re-parsing.
pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn flock(args: &[Word], resolve: &dyn Fn(&Word) -> Option<String>) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "wE",
            bool_short: "sexnoFuhV",
            opt_short: "",
            value_long: &["timeout", "conflict-exit-code"],
            bool_long: &[
                "shared",
                "exclusive",
                "unlock",
                "nonblock",
                "close",
                "no-fork",
                "verbose",
                "help",
                "version",
            ],
        },
        "flock",
    )?;
    let _ = opts;
    // args[i] = lock file / fd; then CMD or `-c STR`.
    let after = i + 1;
    match args.get(after).and_then(Word::literal).as_deref() {
        Some("-c") | Some("--command") => match args.get(after + 1) {
            Some(w) => match resolve(w) {
                Some(t) => Ok(vec![Inner::Script {
                    text: t,
                    via: "flock".to_string(),
                }]),
                None => Ok(vec![code(
                    codes::DYNAMIC_SHELL_STRING,
                    "flock -c with a run-time string",
                )]),
            },
            None => Ok(Vec::new()),
        },
        _ => match args.get(after..) {
            Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "flock")]),
            _ => Ok(Vec::new()),
        },
    }
}

fn watch(args: &[Word], resolve: &dyn Fn(&Word) -> Option<String>) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "nq",
            bool_short: "tbegcxpwhv",
            opt_short: "d",
            value_long: &["interval", "equexit"],
            bool_long: &[
                "differences",
                "no-title",
                "beep",
                "errexit",
                "chgexit",
                "color",
                "no-color",
                "exec",
                "precise",
                "no-wrap",
                "no-linewrap",
                "help",
                "version",
            ],
        },
        "watch",
    )?;
    let rest = args.get(i..).unwrap_or(&[]);
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    if has(&opts, &["-x", "--exec"]) {
        return Ok(vec![argv(rest, "watch")]);
    }
    let mut parts = Vec::new();
    for w in rest {
        match resolve(w) {
            Some(l) => parts.push(l),
            None => {
                return Ok(vec![code(
                    codes::DYNAMIC_SHELL_STRING,
                    "watch with run-time arguments",
                )])
            }
        }
    }
    Ok(vec![Inner::Script {
        text: parts.join(" "),
        via: "watch".to_string(),
    }])
}

fn xargs(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "InPdaLsE",
            bool_short: "0rtpxo",
            opt_short: "ile",
            value_long: &[
                "arg-file",
                "delimiter",
                "max-args",
                "max-procs",
                "max-lines",
                "max-chars",
                "process-slot-var",
            ],
            bool_long: &[
                "null",
                "no-run-if-empty",
                "verbose",
                "interactive",
                "exit",
                "open-tty",
                "show-limits",
                "replace",
                "eof",
                "help",
                "version",
            ],
        },
        "xargs",
    )?;
    let replace: Option<String> = value(&opts, &["-I", "-i", "--replace"])
        .and_then(Word::literal)
        .map(|r| if r.is_empty() { "{}".to_string() } else { r })
        .or_else(|| has(&opts, &["-i", "--replace"]).then(|| "{}".to_string()));
    let rest = args.get(i..).unwrap_or(&[]);
    let mut inner: Vec<Word> = if rest.is_empty() {
        vec![Word::lit("echo")]
    } else {
        rest.to_vec()
    };
    match &replace {
        Some(r) => {
            for w in inner.iter_mut() {
                if w.raw.contains(r.as_str()) {
                    *w = Word::runtime(&w.raw);
                }
            }
        }
        None => inner.push(Word::runtime("<xargs input>")),
    }
    Ok(vec![argv(&inner, "xargs")])
}

/// `find … -exec CMD … ;|+` (also -execdir / -ok / -okdir).
fn find(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].literal();
        if matches!(
            a.as_deref(),
            Some("-exec") | Some("-execdir") | Some("-ok") | Some("-okdir")
        ) {
            let mut j = i + 1;
            let mut cmd: Vec<Word> = Vec::new();
            while j < args.len() {
                let t = args[j].literal();
                if matches!(t.as_deref(), Some(";") | Some("+")) {
                    break;
                }
                if args[j].raw.contains("{}") {
                    cmd.push(Word::runtime(&args[j].raw));
                } else {
                    cmd.push(args[j].clone());
                }
                j += 1;
            }
            if !cmd.is_empty() {
                out.push(argv(&cmd, "find"));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    Ok(out)
}

fn trace(bin: &str, args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let spec = if bin == "strace" {
        Spec {
            value_short: "eopsuEabIOSPXU",
            bool_short: "cCdDfFhiknqrtTvVwxyzZ",
            opt_short: "",
            value_long: &[
                "output",
                "trace",
                "signal",
                "status",
                "expression",
                "string-limit",
                "user",
                "env",
                "attach",
                "trace-path",
            ],
            bool_long: &[
                "follow-forks",
                "summary-only",
                "help",
                "version",
                "quiet",
                "no-abbrev",
            ],
        }
    } else {
        Spec {
            value_short: "eopsunaADFlLxwu",
            bool_short: "bcCfhiStTrV",
            opt_short: "",
            value_long: &["output", "library", "align", "indent"],
            bool_long: &["demangle", "help", "version"],
        }
    };
    simple_then(args, &spec, bin, 0, &["-p", "--attach"])
}

fn gdb(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        match a.as_str() {
            "-q" | "-quiet" | "--quiet" | "-silent" | "--silent" | "-nx" | "--nx" | "-n" => i += 1,
            "--args" | "-args" => {
                let rest = args.get(i + 1..).unwrap_or(&[]);
                if rest.is_empty() {
                    return Ok(Vec::new());
                }
                return Ok(vec![argv(rest, "gdb")]);
            }
            _ => break,
        }
    }
    Ok(vec![code(
        codes::UNKNOWN_WRAPPER_FLAG,
        "gdb without --args (commands / attach / interactive)",
    )])
}

fn valgrind(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with("--") && a.contains('=')
            || matches!(a.as_str(), "-q" | "-v" | "--quiet" | "--verbose")
        {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("valgrind {a}")));
        }
        break;
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "valgrind")]),
        _ => Ok(Vec::new()),
    }
}

const STD_SHELL_PATHS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/dash",
    "sh",
    "bash",
];

fn su(
    bin: &str,
    args: &[Word],
    resolve: &dyn Fn(&Word) -> Option<String>,
) -> Result<Vec<Inner>, Inner> {
    // util-linux su / runuser permute options: scan every argument.
    let mut cmd: Option<Word> = None;
    let mut user_mode = false;
    let mut login = false;
    let mut i = 0;
    let mut operands: Vec<&Word> = Vec::new();
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            operands.push(w);
            i += 1;
            continue;
        };
        if a == "--" {
            operands.extend(args.get(i + 1..).unwrap_or(&[]).iter());
            break;
        }
        if a == "-" && operands.is_empty() {
            login = true;
            i += 1;
            continue;
        }
        if a == "-" || !a.starts_with('-') {
            operands.push(w);
            i += 1;
            if user_mode {
                // runuser -u USER CMD…: the rest is the command.
                operands.extend(args.get(i..).unwrap_or(&[]).iter());
                break;
            }
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(Word::lit(v))),
            None => (a.clone(), None),
        };
        let takes = matches!(
            name.as_str(),
            "-c" | "--command"
                | "--session-command"
                | "-s"
                | "--shell"
                | "-g"
                | "--group"
                | "-G"
                | "--supp-group"
                | "-w"
                | "--whitelist-environment"
                | "-u"
                | "--user"
        );
        let bools = matches!(
            name.as_str(),
            "-l" | "--login"
                | "-m"
                | "-p"
                | "--preserve-environment"
                | "-f"
                | "--fast"
                | "-P"
                | "--pty"
        );
        if takes {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) => v.clone(),
                        None => {
                            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} {name}")))
                        }
                    }
                }
            };
            match name.as_str() {
                "-c" | "--command" | "--session-command" => cmd = Some(v.clone()),
                "-s" | "--shell" => {
                    let ok = v
                        .literal()
                        .is_some_and(|s| STD_SHELL_PATHS.contains(&s.as_str()));
                    if !ok {
                        return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} --shell")));
                    }
                }
                "-u" | "--user" if bin == "runuser" => user_mode = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if bools {
            if matches!(name.as_str(), "-l" | "--login") {
                login = true;
            }
            i += 1;
            continue;
        }
        return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} {name}")));
    }
    if login {
        return Err(code(
            codes::LOGIN_SHELL,
            format!("{bin} - / -l runs a login shell (profile files)"),
        ));
    }
    if let Some(c) = cmd {
        return match resolve(&c) {
            Some(t) => Ok(vec![Inner::Script {
                text: t,
                via: bin.to_string(),
            }]),
            None => Ok(vec![code(
                codes::DYNAMIC_SHELL_STRING,
                format!("{bin} -c with a run-time string"),
            )]),
        };
    }
    if user_mode {
        let rest: Vec<Word> = operands.iter().map(|w| (*w).clone()).collect();
        if rest.is_empty() {
            return Ok(vec![code(
                codes::INTERACTIVE_SHELL,
                format!("{bin} without a command"),
            )]);
        }
        return Ok(vec![argv(&rest, bin)]);
    }
    Ok(vec![code(
        codes::INTERACTIVE_SHELL,
        format!("{bin} without -c"),
    )])
}

fn sg(args: &[Word], resolve: &dyn Fn(&Word) -> Option<String>) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    if args.first().and_then(Word::literal).as_deref() == Some("-") {
        i += 1;
    }
    // group
    i += 1;
    if args.get(i).and_then(Word::literal).as_deref() == Some("-c") {
        i += 1;
    }
    let rest = args.get(i..).unwrap_or(&[]);
    if rest.is_empty() {
        return Ok(vec![code(codes::INTERACTIVE_SHELL, "sg without a command")]);
    }
    let mut parts = Vec::new();
    for w in rest {
        match resolve(w) {
            Some(l) => parts.push(l),
            None => {
                return Ok(vec![code(
                    codes::DYNAMIC_SHELL_STRING,
                    "sg with a run-time command",
                )])
            }
        }
    }
    Ok(vec![Inner::Script {
        text: parts.join(" "),
        via: "sg".to_string(),
    }])
}

fn chroot(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, _) = scan(
        args,
        &Spec {
            value_short: "",
            bool_short: "",
            opt_short: "",
            value_long: &["userspec", "groups"],
            bool_long: &["skip-chdir", "help", "version"],
        },
        "chroot",
    )?;
    match args.get(i + 1..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "chroot")]),
        _ if args.get(i).is_some() => Ok(vec![code(
            codes::INTERACTIVE_SHELL,
            "chroot without a command",
        )]),
        _ => Ok(Vec::new()),
    }
}

fn script(args: &[Word], resolve: &dyn Fn(&Word) -> Option<String>) -> Result<Vec<Inner>, Inner> {
    let (_, opts) = scan(
        args,
        &Spec {
            value_short: "cEIOBTm",
            bool_short: "aefqhV",
            opt_short: "t",
            value_long: &[
                "command",
                "echo",
                "log-in",
                "log-out",
                "log-io",
                "log-timing",
                "logging-format",
            ],
            bool_long: &[
                "append", "return", "flush", "force", "quiet", "timing", "help", "version",
            ],
        },
        "script",
    )?;
    match value(&opts, &["-c", "--command"]) {
        Some(w) => match resolve(w) {
            Some(t) => Ok(vec![Inner::Script {
                text: t,
                via: "script".to_string(),
            }]),
            None => Ok(vec![code(
                codes::DYNAMIC_SHELL_STRING,
                "script -c with a run-time string",
            )]),
        },
        None if has(&opts, &["-h", "-V", "--help", "--version"]) => Ok(Vec::new()),
        None => Ok(vec![code(codes::INTERACTIVE_SHELL, "script without -c")]),
    }
}

fn busybox(args: &[Word]) -> Vec<Inner> {
    match args.first().and_then(Word::literal) {
        Some(a) if a.starts_with('-') => Vec::new(),
        Some(_) => vec![argv(args, "busybox")],
        None if args.is_empty() => Vec::new(),
        None => vec![code(
            codes::DYNAMIC_COMMAND_NAME,
            "busybox applet is dynamic",
        )],
    }
}

fn coproc(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    if args.iter().any(|w| {
        matches!(
            w.literal().as_deref(),
            Some("{") | Some("}") | Some("(") | Some(")")
        )
    }) {
        return Err(code(
            codes::UNSUPPORTED_SYNTAX,
            "coproc with a compound command",
        ));
    }
    if args.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![argv(args, "coproc")])
}

/// Small wrappers: a few boolean flags (tini: `-p/-e/-l` values), then CMD.
fn plain_wrapper(bin: &str, args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (value_short, bool_short, value_long, bool_long): (
        &str,
        &str,
        &'static [&'static str],
        &'static [&'static str],
    ) = match bin {
        "chronic" => ("", "ve", &[], &[]),
        "tini" => ("pel", "svgwh", &[], &[]),
        "dumb-init" => (
            "r",
            "cvVh",
            &["rewrite"],
            &["single-child", "verbose", "version", "help"],
        ),
        "linux32" | "linux64" => ("", "vRFZLXBIST3", &[], &[]),
        _ => ("", "", &[], &[]),
    };
    simple_then(
        args,
        &Spec {
            value_short,
            bool_short,
            opt_short: "",
            value_long,
            bool_long,
        },
        bin,
        0,
        &["-h", "--help", "--version", "-V"],
    )
}

/// Options, then CMD; no CMD runs `$SHELL` interactively.
fn shell_default(args: &[Word], i: usize, bin: &str) -> Result<Vec<Inner>, Inner> {
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, bin)]),
        _ => Ok(vec![code(
            codes::INTERACTIVE_SHELL,
            format!("{bin} without a command runs $SHELL"),
        )]),
    }
}

fn nsenter(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    const BOOL_LONG: &[&str] = &[
        "mount",
        "uts",
        "ipc",
        "net",
        "pid",
        "cgroup",
        "user",
        "time",
        "all",
        "root",
        "wd",
        "preserve-credentials",
        "no-fork",
        "follow-context",
        "join-cgroup",
        "env",
        "user-parent",
        "keep-caps",
        "help",
        "version",
    ];
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "tSGW",
            bool_short: "aFZcehV",
            opt_short: "muinpCUTrw",
            value_long: &["target", "setuid", "setgid", "wdns"],
            bool_long: BOOL_LONG,
        },
        "nsenter",
    )?;
    if has(&opts, &["-h", "-V", "--help", "--version"]) {
        return Ok(Vec::new());
    }
    shell_default(args, i, "nsenter")
}

fn unshare(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    const BOOL_LONG: &[&str] = &[
        "mount",
        "uts",
        "ipc",
        "net",
        "pid",
        "cgroup",
        "user",
        "time",
        "fork",
        "map-root-user",
        "map-current-user",
        "map-auto",
        "mount-proc",
        "mount-binfmt",
        "kill-child",
        "keep-caps",
        "help",
        "version",
    ];
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "RwSGl",
            bool_short: "frcVh",
            opt_short: "muinpUCT",
            value_long: &[
                "root",
                "wd",
                "setuid",
                "setgid",
                "propagation",
                "setgroups",
                "map-user",
                "map-group",
                "map-users",
                "map-groups",
                "monotonic",
                "boottime",
                "load-interp",
            ],
            bool_long: BOOL_LONG,
        },
        "unshare",
    )?;
    if has(&opts, &["-h", "-V", "--help", "--version"]) {
        return Ok(Vec::new());
    }
    shell_default(args, i, "unshare")
}

fn setpriv(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "",
            bool_short: "dhV",
            opt_short: "",
            value_long: &[
                "ruid",
                "euid",
                "rgid",
                "egid",
                "reuid",
                "regid",
                "groups",
                "inh-caps",
                "ambient-caps",
                "bounding-set",
                "securebits",
                "pdeathsig",
                "selinux-label",
                "apparmor-profile",
                "landlock-access",
                "landlock-rule",
                "ptracer",
            ],
            bool_long: &[
                "dump",
                "nnp",
                "no-new-privs",
                "clear-groups",
                "keep-groups",
                "init-groups",
                "reset-env",
                "seccomp-filter",
                "help",
                "version",
            ],
        },
        "setpriv",
    )?;
    if has(&opts, &["-d", "--dump", "-h", "-V", "--help", "--version"]) {
        return Ok(Vec::new());
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "setpriv")]),
        _ => Ok(Vec::new()),
    }
}

fn systemd_run(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "upEHM",
            bool_short: "rdPWtSGqh",
            opt_short: "",
            value_long: &[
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
                "on-active",
                "on-boot",
                "on-startup",
                "on-unit-active",
                "on-unit-inactive",
                "on-calendar",
                "on-timezone-change",
                "on-clock-change",
                "timer-property",
                "path-property",
                "socket-property",
                "background",
                "capsule",
                "json",
            ],
            bool_long: &[
                "user",
                "system",
                "scope",
                "remain-after-exit",
                "same-dir",
                "pipe",
                "wait",
                "pty",
                "pty-late",
                "shell",
                "collect",
                "quiet",
                "no-block",
                "no-ask-password",
                "send-sighup",
                "expand-environment",
                "ignore-failure",
                "help",
                "version",
            ],
        },
        "systemd-run",
    )?;
    if has(&opts, &["-h", "--help", "--version"]) {
        return Ok(Vec::new());
    }
    let mut env = Vec::new();
    for (n, v) in &opts {
        if n == "-E" || n == "--setenv" {
            if let Some(v) = v {
                match split_assignment(v) {
                    Some(a) => env.push(a),
                    None => env.push((v.literal().unwrap_or_default(), Word::runtime("?"))),
                }
            }
        }
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![Inner::Argv {
            argv: rest.to_vec(),
            env,
            via: "systemd-run".to_string(),
        }]),
        _ if has(&opts, &["-S", "--shell"]) => {
            Ok(vec![code(codes::INTERACTIVE_SHELL, "systemd-run --shell")])
        }
        _ => Ok(Vec::new()),
    }
}

/// firejail options are `--name` / `--name=value` (values never take a
/// separate word); CMD follows. No CMD runs the user's shell.
fn firejail(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(
            a.as_str(),
            "--help" | "--version" | "-?" | "--list" | "--tree" | "--top"
        ) {
            return Ok(Vec::new());
        }
        if a == "-c" {
            i += 1;
            continue;
        }
        if a.starts_with("--join") {
            // Runs a shell / command inside an existing sandbox.
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, "firejail --join"));
        }
        if a.starts_with("--") && a.len() > 2 {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("firejail {a}")));
        }
        break;
    }
    shell_default(args, i, "firejail")
}

/// bwrap: options with 0..3 values, then CMD.
fn bwrap(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let arity = |o: &str| -> Option<usize> {
        Some(match o {
            "--unshare-all"
            | "--share-net"
            | "--unshare-user"
            | "--unshare-user-try"
            | "--unshare-ipc"
            | "--unshare-pid"
            | "--unshare-net"
            | "--unshare-uts"
            | "--unshare-cgroup"
            | "--unshare-cgroup-try"
            | "--clearenv"
            | "--new-session"
            | "--die-with-parent"
            | "--as-pid-1"
            | "--disable-userns"
            | "--assert-userns-disabled"
            | "--level-prefix" => 0,
            "--uid" | "--gid" | "--hostname" | "--chdir" | "--unsetenv" | "--lock-file"
            | "--sync-fd" | "--remount-ro" | "--exec-label" | "--file-label" | "--proc"
            | "--dev" | "--tmpfs" | "--mqueue" | "--dir" | "--seccomp" | "--add-seccomp-fd"
            | "--block-fd" | "--userns-block-fd" | "--info-fd" | "--json-status-fd"
            | "--cap-add" | "--cap-drop" | "--perms" | "--size" | "--userns" | "--userns2"
            | "--pidns" | "--overlay-src" | "--tmp-overlay" | "--ro-overlay" | "--argv0" => 1,
            "--setenv" | "--bind" | "--bind-try" | "--dev-bind" | "--dev-bind-try"
            | "--ro-bind" | "--ro-bind-try" | "--bind-fd" | "--ro-bind-fd" | "--file"
            | "--bind-data" | "--ro-bind-data" | "--symlink" | "--chmod" => 2,
            "--overlay" => 3,
            _ => return None,
        })
    };
    let mut env = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(a.as_str(), "--help" | "--version") {
            return Ok(Vec::new());
        }
        if a == "--args" {
            return Err(code(
                codes::UNKNOWN_WRAPPER_FLAG,
                "bwrap --args reads arguments from a descriptor",
            ));
        }
        if !a.starts_with('-') {
            break;
        }
        let Some(n) = arity(&a) else {
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("bwrap {a}")));
        };
        if a == "--setenv" {
            let name = args.get(i + 1).and_then(Word::literal).unwrap_or_default();
            let value = args.get(i + 2).cloned().unwrap_or_else(|| Word::lit(""));
            env.push((name, value));
        }
        if i + n >= args.len() {
            return Err(code(
                codes::UNKNOWN_WRAPPER_FLAG,
                format!("bwrap {a} without values"),
            ));
        }
        i += 1 + n;
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![Inner::Argv {
            argv: rest.to_vec(),
            env,
            via: "bwrap".to_string(),
        }]),
        _ => Ok(Vec::new()),
    }
}

fn chpst(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if !a.starts_with('-') || a == "-" {
            break;
        }
        let chars: Vec<char> = a.chars().skip(1).collect();
        let mut k = 0;
        let mut consumed_next = false;
        while k < chars.len() {
            let c = chars[k];
            if "vP012".contains(c) {
                k += 1;
                continue;
            }
            if c == 'e' {
                return Err(code(
                    codes::UNKNOWN_WRAPPER_FLAG,
                    "chpst -e loads the environment from files",
                ));
            }
            if "uUb/nlLmdopfcrCt".contains(c) {
                if k + 1 == chars.len() {
                    consumed_next = true;
                }
                break;
            }
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("chpst -{c}")));
        }
        i += if consumed_next { 2 } else { 1 };
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "chpst")]),
        _ => Ok(Vec::new()),
    }
}

fn pkexec(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "",
            bool_short: "",
            opt_short: "",
            value_long: &["user"],
            bool_long: &["keep-cwd", "disable-internal-agent", "help", "version"],
        },
        "pkexec",
    )?;
    if has(&opts, &["--help", "--version"]) {
        return Ok(Vec::new());
    }
    shell_default(args, i, "pkexec")
}

/// Does `w` abbreviate `full` (iproute2 prefix matching, at least `min`
/// characters)?
fn abbrev(w: &str, full: &str, min: usize) -> bool {
    w.len() >= min && full.starts_with(w)
}

/// `ip [OPTS] netns exec NAME CMD…` / `ip -all netns exec CMD…` /
/// `ip vrf exec NAME CMD…`; `ip -batch FILE` runs ip commands from a file.
fn ip(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut i = 0;
    let mut all = false;
    while let Some(w) = args.get(i) {
        let Some(a) = w.literal() else {
            return Err(code(
                codes::DYNAMIC_COMMAND_NAME,
                "ip with a run-time option",
            ));
        };
        if !a.starts_with('-') {
            break;
        }
        let o = a.trim_start_matches('-');
        if o.is_empty() {
            i += 1;
            continue;
        }
        if abbrev(o, "batch", 1) && !abbrev(o, "brief", 2) {
            return Err(code(
                codes::SOURCES_FILE,
                "ip -batch runs commands from a file",
            ));
        }
        if abbrev(o, "all", 1) {
            all = true;
        }
        let takes = abbrev(o, "netns", 1) || abbrev(o, "loops", 1) || abbrev(o, "rcvbuf", 2);
        i += if takes { 2 } else { 1 };
    }
    let Some(obj) = args.get(i) else {
        return Ok(Vec::new());
    };
    let Some(obj) = obj.literal() else {
        return Err(code(
            codes::DYNAMIC_COMMAND_NAME,
            "ip with a run-time object",
        ));
    };
    let netns = abbrev(&obj, "netns", 3);
    let vrf = abbrev(&obj, "vrf", 1);
    if !netns && !vrf {
        return Ok(Vec::new());
    }
    let Some(sub) = args.get(i + 1) else {
        return Ok(Vec::new());
    };
    let Some(sub) = sub.literal() else {
        return Err(code(
            codes::DYNAMIC_COMMAND_NAME,
            "ip netns with a run-time verb",
        ));
    };
    if !abbrev(&sub, "exec", 1) {
        return Ok(Vec::new());
    }
    let start = if netns && all { i + 2 } else { i + 3 };
    match args.get(start..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "ip")]),
        _ => Ok(Vec::new()),
    }
}

fn torsocks(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "upaP",
            bool_short: "iqd6h",
            opt_short: "",
            value_long: &["user", "pass", "address", "port"],
            bool_long: &[
                "isolate", "quiet", "debug", "ipv6", "help", "version", "shell",
            ],
        },
        "torsocks",
    )?;
    if has(&opts, &["-h", "--help", "--version"]) {
        return Ok(Vec::new());
    }
    if has(&opts, &["--shell"]) {
        return Ok(vec![code(codes::INTERACTIVE_SHELL, "torsocks --shell")]);
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => {
            if matches!(
                rest[0].literal().as_deref(),
                Some("on") | Some("off") | Some("show")
            ) {
                return Ok(Vec::new());
            }
            Ok(vec![argv(rest, "torsocks")])
        }
        _ => Ok(Vec::new()),
    }
}

fn dbus_run_session(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(a.as_str(), "--help" | "--version") {
            return Ok(Vec::new());
        }
        if let Some(v) = a.strip_prefix("--dbus-daemon=") {
            out.push(argv(
                &[Word::lit(v), Word::runtime("<dbus-daemon args>")],
                "dbus-run-session",
            ));
            i += 1;
            continue;
        }
        if a == "--dbus-daemon" {
            if let Some(v) = args.get(i + 1) {
                out.push(argv(
                    &[v.clone(), Word::runtime("<dbus-daemon args>")],
                    "dbus-run-session",
                ));
            }
            i += 2;
            continue;
        }
        if a.starts_with("--config-file=") {
            i += 1;
            continue;
        }
        if a == "--config-file" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            return Err(code(
                codes::UNKNOWN_WRAPPER_FLAG,
                format!("dbus-run-session {a}"),
            ));
        }
        break;
    }
    if let Some(rest) = args.get(i..) {
        if !rest.is_empty() {
            out.push(argv(rest, "dbus-run-session"));
        }
    }
    Ok(out)
}

fn setarch(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    // `setarch ARCH [opts] [CMD…]`; `--list` / `-h` / `-V` alone.
    match args.first().and_then(Word::literal).as_deref() {
        Some("--list") | Some("-h") | Some("--help") | Some("-V") | Some("--version") => {
            return Ok(Vec::new())
        }
        None if args.is_empty() => return Ok(Vec::new()),
        _ => {}
    }
    let rest = args.get(1..).unwrap_or(&[]);
    let (i, _) = scan(
        rest,
        &Spec {
            value_short: "",
            bool_short: "vRFZLXBIST3",
            opt_short: "",
            value_long: &[],
            bool_long: &[
                "verbose",
                "addr-no-randomize",
                "fdpic-funcptrs",
                "mmap-page-zero",
                "addr-compat-layout",
                "read-implies-exec",
                "32bit",
                "short-inode",
                "whole-seconds",
                "sticky-timeouts",
                "3gb",
                "4gb",
                "uname-2.6",
            ],
        },
        "setarch",
    )?;
    shell_default(rest, i, "setarch")
}

fn prlimit(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    // Resource options are `--name[=limits]` / `-X[limits]` (attached).
    let mut i = 0;
    let mut pid = false;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a == "-" {
            break;
        }
        if a == "-p" || a == "--pid" || a == "-o" || a == "--output" {
            pid |= a == "-p" || a == "--pid";
            i += 2;
            continue;
        }
        if a.starts_with("--pid=") {
            pid = true;
        }
        let ok = a.starts_with("--")
            || a.chars()
                .nth(1)
                .is_some_and(|c| "cdefilmnqrstuvxyhV".contains(c));
        if !ok {
            return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("prlimit {a}")));
        }
        i += 1;
    }
    if pid {
        return Ok(Vec::new());
    }
    match args.get(i..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "prlimit")]),
        _ => Ok(Vec::new()),
    }
}

fn runcon(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let (i, opts) = scan(
        args,
        &Spec {
            value_short: "utrl",
            bool_short: "c",
            opt_short: "",
            value_long: &["user", "role", "type", "range"],
            bool_long: &["compute", "help", "version"],
        },
        "runcon",
    )?;
    if has(&opts, &["--help", "--version"]) {
        return Ok(Vec::new());
    }
    // Without -u/-r/-t/-l the first operand is the CONTEXT.
    let skip = usize::from(opts.iter().all(|(n, _)| n == "-c" || n == "--compute"));
    match args.get(i + skip..) {
        Some(rest) if !rest.is_empty() => Ok(vec![argv(rest, "runcon")]),
        _ => Ok(Vec::new()),
    }
}

/// `run-parts DIR` runs every executable in DIR (unknown code).
fn run_parts(args: &[Word]) -> Result<Vec<Inner>, Inner> {
    let lits: Vec<Option<String>> = args.iter().map(Word::literal).collect();
    if lits.iter().any(|l| {
        matches!(
            l.as_deref(),
            Some("--test") | Some("--list") | Some("--help") | Some("--version") | Some("-h")
        )
    }) {
        return Ok(Vec::new());
    }
    let dir = args
        .iter()
        .rev()
        .find(|w| !w.literal().is_some_and(|l| l.starts_with('-')))
        .map(Word::display)
        .unwrap_or_default();
    Err(code(codes::SOURCES_FILE, format!("run-parts {dir}")))
}

/// `sh|bash|… [opts] -c STR [argv0 args…]`, `sh FILE`, `sh` reading stdin.
pub(crate) fn shell(
    bin: &str,
    args: &[Word],
    stdin: &Stdin,
    resolve: &dyn Fn(&Word) -> Option<String>,
    via: &str,
) -> Result<Vec<Inner>, Inner> {
    let mut has_c = false;
    let mut reads_stdin = false;
    let mut interactive = false;
    let mut login = false;
    let mut no_rcs = false;
    let mut i = 0;
    while i < args.len() {
        let Some(a) = args[i].literal() else { break };
        if a == "--" || a == "-" {
            i += 1;
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            match long {
                "norc" | "noprofile" | "posix" | "noediting" | "restricted" | "verbose"
                | "version" | "help" => {}
                "no-rcs" | "norcs" if bin == "zsh" => no_rcs = true,
                "login" | "rcfile" | "init-file" => {
                    return Err(code(
                        codes::LOGIN_SHELL,
                        format!("{bin} --{long} sources profile / rc files"),
                    ));
                }
                _ => return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} --{long}"))),
            }
            i += 1;
            continue;
        }
        let Some(cluster) = a.strip_prefix('-').or_else(|| a.strip_prefix('+')) else {
            break;
        };
        let mut takes_value = false;
        for c in cluster.chars() {
            match c {
                'c' => has_c = true,
                's' => reads_stdin = true,
                'i' => interactive = true,
                'l' => login = true,
                'f' => no_rcs = true,
                'o' | 'O' => takes_value = true,
                'a' | 'b' | 'e' | 'h' | 'k' | 'm' | 'n' | 'p' | 't' | 'u' | 'v' | 'x' | 'B'
                | 'C' | 'E' | 'H' | 'P' | 'T' | 'r' => {}
                _ => return Err(code(codes::UNKNOWN_WRAPPER_FLAG, format!("{bin} -{c}"))),
            }
        }
        i += if takes_value { 2 } else { 1 };
    }
    if interactive || login {
        return Err(code(
            codes::LOGIN_SHELL,
            format!("{bin} -i/-l sources profile / rc files"),
        ));
    }
    if bin == "zsh" && !no_rcs {
        // zsh always sources /etc/zshenv and $ZDOTDIR/.zshenv unless -f.
        return Err(code(codes::LOGIN_SHELL, "zsh without -f sources ~/.zshenv"));
    }
    if has_c {
        let Some(s) = args.get(i) else {
            return Err(code(
                codes::SYNTAX_ERROR,
                format!("{bin} -c without a string"),
            ));
        };
        return match resolve(s) {
            Some(t) => Ok(vec![Inner::Script {
                text: t,
                via: via.to_string(),
            }]),
            None => Ok(vec![code(
                codes::DYNAMIC_SHELL_STRING,
                format!("{bin} -c with a run-time string"),
            )]),
        };
    }
    if !reads_stdin {
        if let Some(f) = args.get(i) {
            return Err(code(
                codes::SOURCES_FILE,
                format!("{bin} runs script {}", f.display()),
            ));
        }
    }
    match stdin {
        Stdin::HereDoc { body: Some(b), .. } | Stdin::HereStr { body: Some(b) } => {
            Ok(vec![Inner::Script {
                text: b.clone(),
                via: format!("{bin} <<"),
            }])
        }
        Stdin::HereDoc { body: None, .. } | Stdin::HereStr { body: None } => Err(code(
            codes::DYNAMIC_SHELL_STRING,
            format!("{bin} reads a heredoc with expansions"),
        )),
        Stdin::Null => Ok(Vec::new()),
        Stdin::File(w) => Err(code(
            codes::SOURCES_FILE,
            format!("{bin} < {}", w.display()),
        )),
        _ => Err(code(
            codes::INTERACTIVE_SHELL,
            format!("{bin} reads commands from stdin"),
        )),
    }
}
