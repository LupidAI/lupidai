//! File I/O semantics (R01 §2.5): redirects plus the reader / writer /
//! deleter / permission / editor table, then path classification
//! (ancestors, basenames, extensions, sensitive codes).

use std::collections::BTreeSet;

use crate::shell_parse::{
    has_dotdot_component, is_fd_device_path, names_dev_path, names_proc_path, normalize_rooted,
};
use crate::shell_v2::{Execution, Part, RedirOp, Word};

use super::{parse_opts, ExecFacts, OptGrammar};

const READERS: &[&str] = &[
    "cat",
    "tac",
    "head",
    "tail",
    "less",
    "more",
    "wc",
    "cut",
    "sort",
    "uniq",
    "nl",
    "od",
    "hexdump",
    "strings",
    "file",
    "stat",
    "du",
    "ls",
    "tree",
    "diff",
    "cmp",
    "comm",
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "b2sum",
    "cksum",
    "base64",
    "xxd",
    "column",
    "paste",
    "join",
    "zcat",
    "bzcat",
    "xzcat",
    "zless",
    "readlink",
    "realpath",
    "lsattr",
    "getfacl",
    "split",
    "csplit",
    "iconv",
    "fold",
    "fmt",
    "expand",
    "unexpand",
    "rev",
    "shuf",
    "look",
    "zgrep",
    "zdiff",
    "dos2unix",
];

/// Readers whose first operand is a pattern / program, not a file.
const PATTERN_FIRST: &[&str] = &[
    "grep", "egrep", "fgrep", "rgrep", "rg", "ag", "ack", "zgrep",
];

/// Short options taking a value, per bin (for operand detection).
fn value_short(bin: &str) -> &'static str {
    match bin {
        "head" => "cn",
        "tail" => "cns",
        "cut" => "bcdf",
        "sort" => "kotST",
        "uniq" => "fsw",
        "du" => "dBt",
        "ls" => "IwT",
        "tree" => "LPIoH",
        "diff" => "CUxXLFI",
        "split" => "lbnCa",
        "join" => "12jteo",
        "paste" => "d",
        "column" => "tscoNRHWd",
        "xxd" => "cglosS",
        "od" => "AjNtw",
        "grep" | "egrep" | "fgrep" | "rgrep" | "zgrep" => "efmABCdD",
        "rg" => "egtTmABCjMrE",
        "ag" => "ABCGgm",
        "cp" | "mv" | "ln" | "install" => "tSgmo",
        "touch" => "dtr",
        "mkdir" => "m",
        "truncate" => "sr",
        "chmod" | "chown" | "chgrp" => "",
        "tar" => "fCbTXKgLNV",
        "unzip" => "dxP",
        "patch" => "pidoBrzDFVY",
        "rm" | "rmdir" | "unlink" | "shred" => "ns",
        "tee" => "",
        "find" => "",
        _ => "",
    }
}

fn value_long(bin: &str) -> &'static [&'static str] {
    match bin {
        "grep" | "egrep" | "fgrep" | "rgrep" | "zgrep" => &[
            "--regexp",
            "--file",
            "--max-count",
            "--after-context",
            "--before-context",
            "--context",
            "--directories",
            "--devices",
            "--label",
            "--binary-files",
            "--group-separator",
        ],
        "sort" => &[
            "--key",
            "--output",
            "--field-separator",
            "--buffer-size",
            "--temporary-directory",
        ],
        "cp" | "mv" | "ln" | "install" => &["--target-directory", "--suffix", "--backup"],
        "du" => &["--max-depth", "--block-size", "--threshold", "--exclude"],
        "tar" => &[
            "--file",
            "--directory",
            "--exclude",
            "--transform",
            "--owner",
            "--group",
        ],
        _ => &[],
    }
}

fn operands(exec: &Execution) -> (super::Parsed, Vec<Word>) {
    let g = OptGrammar {
        value_short: value_short(&exec.bin),
        value_long: value_long(&exec.bin),
    };
    let p = parse_opts(&exec.args, &g);
    let ops = p.positionals.iter().map(|(_, w)| w.clone()).collect();
    (p, ops)
}

/// Marks the start of a run-time part (or an unquoted glob) in a rendered
/// path while the facts are collected, so a QUOTED literal `*` / `?` / `[`
/// is not taken for one. Commands never contain U+0001 (the analyzer
/// rejects control characters); [`classify_into`] removes the marks, so
/// the facts show `*`.
pub(crate) const DYN: char = '\u{1}';

/// A path known only at run time (`*`), for models that insert strings.
pub(crate) fn dynamic_path() -> String {
    format!("{DYN}*")
}

fn add(set: &mut BTreeSet<String>, w: &Word) {
    set.extend(path_texts(w));
}

/// Record `w` into a write / delete set; a dynamic target is one more
/// target even when its rendering is already there (`tee /tmp/$A /tmp/$B`).
fn add_target(f: &mut super::FileFacts, delete: bool, w: &Word) {
    let texts = path_texts(w);
    let dynamic = w.literal().is_none() && w.alternatives().is_none();
    let set = if delete { &mut f.delete } else { &mut f.write };
    for t in texts {
        if dynamic && set.contains(&t) {
            f.write_count += 1;
        }
        set.insert(t);
    }
}

fn add_write(f: &mut ExecFacts, w: &Word) {
    add_target(&mut f.files, false, w);
}

fn add_delete(f: &mut ExecFacts, w: &Word) {
    add_target(&mut f.files, true, w);
}

/// Record the path(s) `w` stands for into `set` (for the other models).
pub(crate) fn add_path(set: &mut BTreeSet<String>, w: &Word) {
    add(set, w);
}

/// `w` without a literal prefix `pre` (`@file` → `file`), when it has one.
pub(crate) fn strip_lit_prefix(w: &Word, pre: &str) -> Option<Word> {
    let mut parts = w.parts.clone();
    match parts.first_mut() {
        Some(Part::Lit(s)) if s.starts_with(pre) => {
            *s = s.get(pre.len()..).unwrap_or("").to_string();
            if s.is_empty() && parts.len() > 1 {
                parts.remove(0);
            }
        }
        _ => return None,
    }
    Some(Word {
        parts,
        raw: w.raw.get(pre.len()..).unwrap_or("").to_string(),
        quoted: w.quoted,
    })
}

/// The path strings a word stands for: literal alternatives; a tilde path
/// with a literal rest (`~/.ssh/id_rsa`); otherwise the literal prefix
/// followed by `*` (dynamic). A word that STARTS with a run-time part
/// renders as `*…` and is never resolved against the working directory
/// (it may be absolute); one that starts with a glob is relative
/// (`./*.log`).
pub(crate) fn path_texts(w: &Word) -> Vec<String> {
    if let Some(alts) = w.alternatives() {
        return alts;
    }
    let tilde_only = matches!(w.parts.first(), Some(Part::Tilde(_)))
        && w.parts.iter().skip(1).all(|p| matches!(p, Part::Lit(_)));
    if tilde_only {
        // `~user/x`: the user's home is an unknown location (`~sys` is
        // `/dev` on Debian / Ubuntu), so the path is dynamic with root
        // `""`; the plain `~/x` is the home directory (relaxation).
        let named = matches!(w.parts.first(), Some(Part::Tilde(Some(_))));
        let text = prefix_text(w);
        return vec![if named { format!("{DYN}{text}") } else { text }];
    }
    let glob_first = matches!(w.parts.first(), Some(Part::Glob(_)));
    // Run-time parts become `*`; literal text (incl. a literal suffix such
    // as `/key.pem`) is kept. Every run-time part / glob carries the DYN
    // mark.
    let mut s = String::new();
    if glob_first {
        s.push_str("./");
    }
    s.push_str(&render_parts(&w.parts));
    vec![s]
}

/// The text from the first named tilde inside `w` on (`--opt=~user/x` →
/// `~user/x`, `a:~user` → `~user`), marked dynamic: bash tilde-expands it
/// in an assignment-like word, to a directory only known at run time.
fn inner_named_tilde_path(w: &Word) -> Option<String> {
    let i = w
        .parts
        .iter()
        .skip(1)
        .position(|p| matches!(p, Part::Tilde(Some(_))))?;
    Some(render_parts(w.parts.get(i + 1..)?))
}

/// Render parts as a path: run-time parts / globs carry the DYN mark.
fn render_parts(parts: &[Part]) -> String {
    let mut s = String::new();
    for p in parts {
        match p {
            Part::Lit(l) => s.push_str(l),
            Part::Glob(g) => {
                s.push(DYN);
                s.push_str(g);
            }
            Part::Tilde(None) => s.push('~'),
            Part::Tilde(Some(u)) => {
                s.push(DYN);
                s.push('~');
                s.push_str(u);
            }
            Part::Brace(_)
            | Part::Choice(_)
            | Part::Var(_)
            | Part::CmdSubst
            | Part::Arith
            | Part::Other => {
                s.push(DYN);
                s.push('*');
            }
        }
    }
    s
}

/// A rendered path for display (DYN marks removed).
pub(crate) fn display_path(p: &str) -> String {
    p.replace(DYN, "")
}

/// Literal text before the first run-time part (tilde rendered as `~user`).
fn prefix_text(w: &Word) -> String {
    match w.parts.first() {
        Some(Part::Tilde(None)) => format!("~{}", lit_after_first(w)),
        Some(Part::Tilde(Some(u))) => format!("~{u}{}", lit_after_first(w)),
        _ => w.literal_prefix(),
    }
}

/// Is `w` path-like (`/`, `./`, `../`, `~`, or containing `/`)? URLs,
/// `key=value` options and text with blanks / shell metacharacters are
/// not paths.
fn path_like(w: &Word) -> bool {
    let p = w.literal_prefix();
    if p.starts_with('-')
        || p.starts_with('@')
        || p.contains("://")
        || p.contains([
            '\n', ' ', '\t', '|', ';', '"', '\'', '(', ')', '{', '}', '[', ']', '<', '>', '=', ',',
        ])
    {
        return false;
    }
    p.starts_with('/')
        || p.starts_with("./")
        || p.starts_with("../")
        || matches!(w.parts.first(), Some(Part::Tilde(_)))
        || p.contains('/')
}

/// Fill `files.*` for `exec`.
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    // Redirects.
    for r in &exec.redirects {
        let Some(t) = &r.target else { continue };
        let lit = t.literal().unwrap_or_default();
        let special = matches!(lit.as_str(), "/dev/null" | "/dev/stdout" | "/dev/stderr");
        let fd_like = !lit.is_empty() && (lit == "-" || lit.chars().all(|c| c.is_ascii_digit()));
        match r.op {
            RedirOp::In => add(&mut f.files.read, t),
            RedirOp::InOut => {
                add(&mut f.files.read, t);
                add_write(f, t);
            }
            RedirOp::Out | RedirOp::Append | RedirOp::OutErr if !special => add_write(f, t),
            RedirOp::DupOut if !fd_like && !special => add_write(f, t),
            _ => continue,
        }
    }
    let bin = exec.bin.as_str();
    let (p, ops) = operands(exec);
    let recursive = p.has(&["-r", "-R", "--recursive", "--dereference-recursive"]);
    match bin {
        b if READERS.contains(&b) => {
            let skip_out = match b {
                "uniq" => ops.get(1).cloned(),
                _ => None,
            };
            for (i, w) in ops.iter().enumerate() {
                if b == "uniq" && i == 1 {
                    continue;
                }
                if b == "split" || b == "csplit" {
                    if i == 0 {
                        add(&mut f.files.read, w);
                    } else if b == "split" {
                        add_write(f, w);
                    }
                    continue;
                }
                add(&mut f.files.read, w);
            }
            if let Some(o) = skip_out {
                add_write(f, &o);
            }
            if b == "sort" {
                for v in p.values(&["-o", "--output"]) {
                    add_write(f, v);
                }
            }
            if b == "tree" {
                for v in p.values(&["-o"]) {
                    add_write(f, v);
                }
            }
            let recursive_reader =
                (b == "ls" && p.has(&["-R", "--recursive"])) || b == "du" || b == "tree";
            if recursive_reader {
                roots(&ops, f);
            }
        }
        b if PATTERN_FIRST.contains(&b) => {
            let pattern_opt = p.has(&["-e", "-f", "--regexp", "--file"]);
            let files: Vec<&Word> = ops.iter().skip(usize::from(!pattern_opt)).collect();
            for w in &files {
                add(&mut f.files.read, w);
            }
            for v in p.values(&["-f", "--file"]) {
                add(&mut f.files.read, v);
            }
            if recursive || b == "rgrep" || b == "rg" || b == "ag" || b == "ack" {
                let owned: Vec<Word> = files.into_iter().cloned().collect();
                roots(&owned, f);
            }
        }
        "tee" => ops.iter().for_each(|w| add_write(f, w)),
        "touch" | "mkdir" | "truncate" => ops.iter().for_each(|w| add_write(f, w)),
        "dd" => {
            for w in &exec.args {
                if let Some(x) = strip_lit_prefix(w, "if=") {
                    add(&mut f.files.read, &x);
                } else if let Some(x) = strip_lit_prefix(w, "of=") {
                    add_write(f, &x);
                }
            }
        }
        "cp" | "install" | "ln" | "mv" => {
            let target = p
                .values(&["-t", "--target-directory"])
                .first()
                .map(|w| (*w).clone());
            let (srcs, dst): (Vec<Word>, Option<Word>) = match target {
                Some(t) => (ops.clone(), Some(t)),
                None => match ops.split_last() {
                    Some((last, rest)) if !rest.is_empty() => (rest.to_vec(), Some(last.clone())),
                    _ => (ops.clone(), None),
                },
            };
            for s in &srcs {
                if bin != "ln" {
                    add(&mut f.files.read, s);
                }
                if bin == "mv" {
                    add_delete(f, s);
                }
            }
            if let Some(d) = dst {
                add_write(f, &d);
            }
            if bin == "cp" && recursive {
                roots(&srcs, f);
            }
        }
        "rm" | "rmdir" | "unlink" => {
            ops.iter().for_each(|w| add_delete(f, w));
            if recursive || p.has(&["-rf", "-fr"]) {
                roots(&ops, f);
            }
        }
        "shred" => ops.iter().for_each(|w| {
            add_write(f, w);
            if p.has(&["-u", "--remove"]) {
                add_delete(f, w);
            }
        }),
        "chmod" | "chown" | "chgrp" | "chattr" | "setfacl" => {
            f.files.perm = true;
            let reference = exec
                .args
                .iter()
                .any(|w| w.literal().is_some_and(|l| l.starts_with("--reference")));
            let skip = usize::from(!reference && bin != "setfacl");
            for w in ops.iter().skip(skip) {
                add_write(f, w);
            }
            if recursive {
                roots(&ops.iter().skip(skip).cloned().collect::<Vec<_>>(), f);
            }
        }
        "vi" | "vim" | "nvim" | "nano" | "emacs" | "ed" | "ex" | "pico" | "view" => {
            ops.iter().for_each(|w| add_write(f, w))
        }
        "patch" => {
            for v in p.values(&["-i"]) {
                add(&mut f.files.read, v);
            }
            for v in p.values(&["-o"]) {
                add_write(f, v);
            }
            ops.iter().take(1).for_each(|w| add_write(f, w));
        }
        "tar" => tar(exec, f),
        "unzip" => {
            ops.iter().take(1).for_each(|w| add(&mut f.files.read, w));
            match p.values(&["-d"]).first() {
                Some(d) => add_write(f, d),
                None => {
                    f.files.write.insert("rel:.".to_string());
                }
            }
        }
        "gzip" | "gunzip" | "bzip2" | "bunzip2" | "xz" | "unxz" | "zstd" | "unzstd" => {
            let to_stdout = p.has(&["-c", "--stdout", "-l", "--list", "-t", "--test"]);
            for w in &ops {
                add(&mut f.files.read, w);
                if !to_stdout {
                    add_write(f, w);
                    add_delete(f, w);
                }
            }
        }
        "find" => find(exec, f),
        "xargs" => {
            for v in p.values(&["-a", "--arg-file"]) {
                add(&mut f.files.read, v);
            }
        }
        "flock" => {
            if let Some(w) = ops.first() {
                add_write(f, w);
            }
        }
        "script" => {
            if let Some(w) = ops.first() {
                add_write(f, w);
            }
        }
        "sh" | "bash" | "dash" | "zsh" | "ksh" if !p.has(&["-c", "-s"]) => {
            if let Some(w) = ops.first() {
                add(&mut f.files.exec, w);
            }
        }
        _ => {}
    }
    // argv0 path is executed.
    if exec.argv0_has_path {
        f.files.exec.insert(exec.argv0.clone());
    }
    // Generic: path-like arguments are "touched".
    if !matches!(bin, "kubectl" | "oc") {
        for w in &exec.args {
            if path_like(w) {
                add(&mut f.files.touched, w);
            }
        }
    }
    let targets = exec.redirects.iter().filter_map(|r| r.target.as_ref());
    for w in exec.args.iter().chain(targets) {
        if let Some(t) = inner_named_tilde_path(w) {
            f.files.touched.insert(t);
        }
    }
    let _ = ops;
    classify_into(&mut f.files, &[], &exec.cwd_state);
}

fn roots(ops: &[Word], f: &mut ExecFacts) {
    if ops.is_empty() {
        f.files.recursive_roots.insert("rel:.".to_string());
    }
    for w in ops {
        add(&mut f.files.recursive_roots, w);
    }
}

fn tar(exec: &Execution, f: &mut ExecFacts) {
    let mut args: Vec<Word> = exec.args.clone();
    // Old-style bundled first argument (`tar czf out.tgz dir`).
    if let Some(first) = args.first().and_then(Word::literal) {
        if !first.starts_with('-') && first.chars().all(|c| c.is_ascii_alphabetic()) {
            args[0] = Word::lit(&format!("-{first}"));
        }
    }
    let p = parse_opts(
        &args,
        &OptGrammar {
            value_short: "fCbTXKgLNV",
            value_long: &[
                "--file",
                "--directory",
                "--exclude",
                "--transform",
                "--owner",
                "--group",
            ],
        },
    );
    let create = p.has(&["-c", "--create", "-r", "--append", "-u", "--update"]);
    let extract = p.has(&["-x", "--extract", "--get"]);
    let archive = p.values(&["-f", "--file"]).first().map(|w| (*w).clone());
    if let Some(a) = &archive {
        if create {
            add_write(f, a);
        } else {
            add(&mut f.files.read, a);
        }
    }
    for (_, w) in &p.positionals {
        if create {
            add(&mut f.files.read, w);
        }
    }
    if extract {
        match p.values(&["-C", "--directory"]).first() {
            Some(d) => add_write(f, d),
            None => {
                f.files.write.insert("rel:.".to_string());
            }
        }
    }
}

fn find(exec: &Execution, f: &mut ExecFacts) {
    let args = &exec.args;
    let mut i = 0;
    while let Some(a) = args.get(i).and_then(Word::literal) {
        if matches!(a.as_str(), "-H" | "-L" | "-P") || a.starts_with("-O") {
            i += 1;
        } else if a == "-D" {
            i += 2;
        } else {
            break;
        }
    }
    let mut roots_v: Vec<Word> = Vec::new();
    while let Some(w) = args.get(i) {
        let l = w.literal();
        if l.as_deref()
            .is_some_and(|x| x.starts_with('-') || x == "(" || x == "!" || x == ",")
        {
            break;
        }
        roots_v.push(w.clone());
        i += 1;
    }
    if roots_v.is_empty() {
        roots_v.push(Word::lit("."));
    }
    let mut delete = false;
    while i < args.len() {
        match args[i].literal().as_deref() {
            Some("-delete") => delete = true,
            Some("-fprint") | Some("-fprint0") | Some("-fls") | Some("-fprintf") => {
                if let Some(w) = args.get(i + 1) {
                    add_write(f, w);
                }
            }
            _ => {}
        }
        i += 1;
    }
    for r in &roots_v {
        add(&mut f.files.read, r);
        add(&mut f.files.recursive_roots, r);
        if delete {
            add_delete(f, r);
        }
    }
}

/// Resolve a displayed path against the working directory `cwd` (the
/// `context.cwd` fact: `""` default, an absolute path, `rel:<p>`, `*`):
/// absolute → normalized; `~…` and paths that start with a run-time part
/// (`*…`) kept; relative → joined with `cwd` (`rel:<path>` from the
/// default directory, `*/<path>` from an unknown one).
pub(crate) fn resolve(p: &str, cwd: &str) -> String {
    if let Some(rest) = p.strip_prefix("rel:") {
        return format!("rel:{rest}");
    }
    if p.starts_with('/') {
        return normalize_keep(p);
    }
    if p.starts_with('~') || p.starts_with(DYN) || p.is_empty() {
        return p.to_string();
    }
    let rel = p.strip_prefix("./").unwrap_or(p);
    if cwd.is_empty() {
        return format!("rel:{rel}");
    }
    if cwd.starts_with('/') {
        return normalize_keep(&format!("{cwd}/{rel}"));
    }
    if let Some(base) = cwd.strip_prefix("rel:") {
        return format!("rel:{}", normalize_rel(&format!("{base}/{rel}")));
    }
    format!("{DYN}*/{rel}")
}

/// Lexical normalization of a relative path (`..` above the start kept,
/// a trailing `/` kept).
fn normalize_rel(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.last().is_some_and(|l| *l != "..") {
                    stack.pop();
                } else {
                    stack.push("..");
                }
            }
            s => stack.push(s),
        }
    }
    let mut out = stack.join("/");
    if out.is_empty() {
        out.push('.');
    }
    if p.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Lexical normalization that keeps a trailing glob / partial segment.
fn normalize_keep(p: &str) -> String {
    let n = normalize_rooted(p);
    if p.ends_with('/') && n != "/" {
        format!("{n}/")
    } else {
        n
    }
}

/// Ancestors of a resolved path (`/a/b/c` → `/`, `/a`, `/a/b`, `/a/b/c`).
fn ancestors(p: &str, out: &mut BTreeSet<String>) {
    let (root, rest) = if let Some(r) = p.strip_prefix("rel:") {
        ("rel:", r)
    } else if p.starts_with('/') {
        out.insert("/".to_string());
        ("/", p.trim_start_matches('/'))
    } else {
        ("", p)
    };
    let mut acc = String::from(root);
    for seg in rest.split('/').filter(|s| !s.is_empty()) {
        if !(acc.is_empty() || acc.ends_with('/') || acc == "rel:") {
            acc.push('/');
        }
        acc.push_str(seg);
        out.insert(acc.clone());
    }
}

/// Is a resolved path only known at run time (a DYN-marked run-time part /
/// glob; or a newline, which would forge an entry of `files.joined`)?
fn is_dynamic_path(p: &str) -> bool {
    p.contains([DYN, '\n'])
}

/// The literal directory before the first run-time part of a resolved
/// dynamic path (`files.dynamic_roots`): `""` when it starts dynamic,
/// `/` for `/*`, `/etc` for `/etc/*` and `/etc/s*`, `rel:<dir>` (`rel:.`)
/// for a relative one from the default directory.
fn dynamic_root(p: &str) -> String {
    let cut = p.find([DYN, '\n']).unwrap_or(p.len());
    let pre = p.get(..cut).unwrap_or("");
    let (scope, bare) = match pre.strip_prefix("rel:") {
        Some(b) => ("rel:", b),
        None => ("", pre),
    };
    if bare.is_empty() {
        return if scope.is_empty() {
            String::new()
        } else {
            "rel:.".to_string()
        };
    }
    let dir = match bare.rfind('/') {
        Some(0) => "/",
        Some(i) => bare.get(..i).unwrap_or(""),
        None => "",
    };
    if scope == "rel:" {
        let d = if dir.is_empty() { "." } else { dir };
        return format!("rel:{}", normalize_rel(d).trim_end_matches('/'));
    }
    if bare.starts_with('/') {
        return normalize_rooted(dir);
    }
    if bare.starts_with('~') {
        return if dir.is_empty() {
            bare.to_string()
        } else {
            dir.to_string()
        };
    }
    String::new()
}

/// Maximum bytes of `files.joined` / `files.write_joined` (a cut list ends
/// with the `…truncated` marker line).
const MAX_JOINED: usize = 4096;

fn joined<'a, I: IntoIterator<Item = &'a String>>(paths: I) -> String {
    let mut out = String::new();
    for p in paths {
        if out.len() + p.len() + 1 > MAX_JOINED {
            out.push_str(super::context::TRUNCATED);
            out.push('\n');
            return out;
        }
        if out.is_empty() {
            out.push('\n');
        }
        out.push_str(p);
        out.push('\n');
    }
    out
}

/// Resolve the recorded path sets of `files` against the working directory
/// `cwd` (`context.cwd` form) and derive ancestors / basenames / extensions
/// / sensitive codes / dynamic roots / the write facets / the joined lists
/// from them (plus `words`, for callers that only have words). Called once
/// per facts object.
pub(crate) fn classify_into(files: &mut super::FileFacts, words: &[Word], cwd: &str) {
    let f = files;
    for w in words {
        f.touched.extend(path_texts(w));
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for set in [
        &mut f.read,
        &mut f.write,
        &mut f.delete,
        &mut f.exec,
        &mut f.touched,
        &mut f.recursive_roots,
    ] {
        let mut resolved: BTreeSet<String> = BTreeSet::new();
        for p in set.iter() {
            let r = resolve(p, cwd);
            pairs.push((p.clone(), r.clone()));
            resolved.insert(r);
        }
        *set = resolved;
    }
    pairs.sort();
    pairs.dedup();
    for (raw, p) in &pairs {
        let dynamic = is_dynamic_path(p) || is_dynamic_path(raw);
        if dynamic {
            f.dynamic = true;
            f.dynamic_roots.insert(dynamic_root(p));
        }
        sensitive_codes(&display_path(raw), &mut f.sensitive);
        sensitive_codes(&display_path(p), &mut f.sensitive);
        if dynamic {
            let root = dynamic_root(p);
            if !root.is_empty() {
                ancestors(&root, &mut f.ancestors);
            }
        } else {
            ancestors(p, &mut f.ancestors);
        }
        for v in [raw.as_str(), p.as_str()] {
            let bare = v.strip_prefix("rel:").unwrap_or(v);
            let base = bare.rsplit('/').next().unwrap_or(bare);
            if !base.is_empty() && base != "." && base != ".." && !base.contains([DYN, '\n']) {
                f.basenames.insert(base.to_string());
            }
            if let Some(e) = ext_of(base) {
                f.exts.insert(e);
            }
        }
    }
    // Write + delete targets.
    let targets: BTreeSet<&String> = f.write.iter().chain(f.delete.iter()).collect();
    f.write_count += targets.len();
    for p in &targets {
        if is_dynamic_path(p) {
            let root = dynamic_root(p);
            if !root.is_empty() {
                ancestors(&root, &mut f.write_ancestors);
            }
        } else {
            ancestors(p, &mut f.write_ancestors);
        }
    }
    let literal = |p: &&String| !is_dynamic_path(p);
    let all: BTreeSet<&String> = f
        .read
        .iter()
        .chain(f.write.iter())
        .chain(f.delete.iter())
        .chain(f.exec.iter())
        .chain(f.touched.iter())
        .filter(literal)
        .collect();
    f.joined = joined(all);
    f.write_joined = joined(targets.into_iter().filter(literal));
    for set in [
        &mut f.read,
        &mut f.write,
        &mut f.delete,
        &mut f.exec,
        &mut f.touched,
        &mut f.recursive_roots,
        &mut f.ancestors,
        &mut f.write_ancestors,
        &mut f.dynamic_roots,
    ] {
        if set.iter().any(|p| p.contains(DYN)) {
            *set = set.iter().map(|p| display_path(p)).collect();
        }
    }
}

fn lit_after_first(w: &Word) -> String {
    let mut s = String::new();
    for p in w.parts.iter().skip(1) {
        match p {
            Part::Lit(l) => s.push_str(l),
            _ => break,
        }
    }
    s
}

fn ext_of(base: &str) -> Option<String> {
    let (stem, e) = base.rsplit_once('.')?;
    if stem.is_empty() || e.is_empty() || e.contains(['*', '?', '[', DYN]) {
        return None;
    }
    Some(format!(".{}", e.to_ascii_lowercase()))
}

fn sensitive_codes(v: &str, out: &mut BTreeSet<String>) {
    if names_proc_path(v) {
        out.insert("proc_path".to_string());
    }
    if names_dev_path(v) {
        out.insert("dev_path".to_string());
    }
    let n = normalize_rooted(v);
    if v.starts_with('/') && (n == "/sys" || n.starts_with("/sys/")) {
        out.insert("sys_path".to_string());
    }
    if is_fd_device_path(v) || matches!(n.as_str(), "/dev/stdin" | "/dev/stdout" | "/dev/stderr") {
        out.insert("fd_path".to_string());
    }
    if v.contains("environ") {
        out.insert("environ".to_string());
    }
    if has_dotdot_component(v) {
        out.insert("dotdot".to_string());
    }
    if v.contains("/dev/tcp") || v.contains("/dev/udp") {
        out.insert("net_device".to_string());
    }
}
