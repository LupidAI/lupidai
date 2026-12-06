//! Interpreters and filters (R01 §2.7): `code.lang / inline / script /
//! module / features`. Never recursively analyzed.

use crate::shell_v2::{Execution, Stdin, Word};

use super::{lc, ExecFacts};

fn lang_of(bin: &str) -> Option<&'static str> {
    if bin.starts_with("python") || bin == "pypy" || bin == "pypy3" {
        return Some("python");
    }
    Some(match bin {
        "node" | "nodejs" => "node",
        "perl" => "perl",
        "ruby" => "ruby",
        "php" => "php",
        "lua" | "luajit" => "lua",
        "rscript" => "r",
        "deno" => "deno",
        "bun" => "bun",
        "osascript" => "applescript",
        "awk" | "gawk" | "mawk" | "nawk" => "awk",
        "sed" | "gsed" => "sed",
        "jq" | "gojq" | "yq" => "jq",
        _ => return None,
    })
}

/// Fill `code.*` (and `files.exec` for scripts).
pub(crate) fn facts(exec: &Execution, f: &mut ExecFacts) {
    let Some(lang) = lang_of(&exec.bin) else {
        return;
    };
    f.code.lang = lang.to_string();
    match lang {
        "awk" => awk(exec, f),
        "sed" => sed(exec, f),
        "jq" => jq(exec, f),
        _ => interpreter(exec, lang, f),
    }
}

fn stdin_code(exec: &Execution) -> bool {
    matches!(
        exec.stdin,
        Stdin::HereDoc { .. } | Stdin::HereStr { .. } | Stdin::Pipe { .. } | Stdin::File(_)
    )
}

/// (inline flags (exact), value flags, module flag).
fn grammar(
    lang: &str,
) -> (
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
) {
    match lang {
        "python" => (&["-c"], &["-c", "-m", "-W", "-X", "-Q"], "-m"),
        "node" => (
            &["-e", "--eval", "-p", "--print"],
            &[
                "-e",
                "--eval",
                "-p",
                "--print",
                "-r",
                "--require",
                "--import",
                "--loader",
                "--input-type",
                "-C",
                "--conditions",
            ],
            "-r",
        ),
        "perl" => (
            &["-e", "-E"],
            &[
                "-e", "-E", "-I", "-M", "-m", "-x", "-F", "-i", "-0", "-l", "-d", "-D", "-C",
            ],
            "-M",
        ),
        "ruby" => (
            &["-e"],
            &["-e", "-I", "-r", "-C", "-E", "-F", "-x", "-T", "-K", "-W"],
            "-r",
        ),
        "php" => (
            &["-r", "-R", "-B", "-E", "-F"],
            &[
                "-r", "-R", "-B", "-E", "-F", "-c", "-d", "-z", "-t", "-S", "-f",
            ],
            "",
        ),
        "lua" => (&["-e"], &["-e", "-l"], "-l"),
        "r" => (&["-e"], &["-e"], ""),
        "applescript" => (&["-e"], &["-e", "-l", "-s"], ""),
        "bun" => (
            &["-e", "--eval", "-p", "--print"],
            &["-e", "--eval", "-p", "--print", "-r", "--preload"],
            "-r",
        ),
        _ => (&[], &[], ""),
    }
}

fn interpreter(exec: &Execution, lang: &str, f: &mut ExecFacts) {
    interpreter_flags(exec, lang, f);
    inline_features(exec, lang, f);
}

/// `code.features` of interpreter code: a lexical scan of literal python /
/// node code (see `inline_code`); `{"unknown"}` for code the analyzer
/// cannot read (run-time code, a script file, a module, a non-literal
/// stdin) and for inline code of the other interpreters.
fn inline_features(exec: &Execution, lang: &str, f: &mut ExecFacts) {
    if !f.code.script.is_empty() || !f.code.module.is_empty() {
        f.code.features.insert("unknown".to_string());
        return;
    }
    if !f.code.inline {
        return;
    }
    if lang != "python" && lang != "node" {
        f.code.features.insert("unknown".to_string());
        return;
    }
    let text = match inline_arg(exec, lang) {
        Some(w) => w.literal(),
        None => exec.stdin.literal().map(str::to_string),
    };
    match text {
        Some(code) => f
            .code
            .features
            .extend(super::inline_code::features(lang, &code)),
        None => {
            f.code.features.insert("unknown".to_string());
        }
    }
}

/// The word holding python `-c CODE` / node `-e|-p|--eval|--print CODE`
/// (an attached `-cCODE` / `--eval=CODE` becomes a literal word).
fn inline_arg(exec: &Execution, lang: &str) -> Option<Word> {
    let args = &exec.args;
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let Some(a) = w.literal() else {
            // A run-time word among the options: the code is unknowable.
            return Some(Word::runtime(&w.raw));
        };
        if a == "-" || a == "--" || !a.starts_with('-') {
            return None;
        }
        if lang == "node" {
            if let Some(v) = a
                .strip_prefix("--eval=")
                .or_else(|| a.strip_prefix("--print="))
            {
                return Some(Word::lit(v));
            }
            if a == "--eval" || a == "--print" {
                return args.get(i + 1).cloned();
            }
            if !a.starts_with("--") {
                match short_cluster(&a, "ep", "rC") {
                    // node never takes attached code (`-pe CODE`).
                    Cluster::Code(_) => return args.get(i + 1).cloned(),
                    Cluster::Value(next) => i += if next { 2 } else { 1 },
                    Cluster::Flags => i += 1,
                }
                continue;
            }
            let takes = matches!(
                a.as_str(),
                "--require" | "--import" | "--loader" | "--input-type" | "--conditions"
            );
            i += if takes { 2 } else { 1 };
            continue;
        }
        // python: `-c` / `-Ic` / `-cCODE`; `-W` / `-X` take a value; `-m`
        // ends the options (module, not inline code).
        if !a.starts_with("--") {
            match short_cluster(&a, "c", "WXQ") {
                Cluster::Code(Some(v)) => return Some(Word::lit(&v)),
                Cluster::Code(None) => return args.get(i + 1).cloned(),
                Cluster::Value(next) => i += if next { 2 } else { 1 },
                Cluster::Flags if a.contains('m') => return None,
                Cluster::Flags => i += 1,
            }
            continue;
        }
        i += 1;
    }
    None
}

enum Cluster {
    /// A code flag: attached code, or `None` = the next word.
    Code(Option<String>),
    /// A value flag; `true` = the value is the next word.
    Value(bool),
    /// Boolean flags only.
    Flags,
}

/// Walk a short option cluster `-abc…`: `code` letters introduce the
/// code, `value` letters take the rest (or the next word) as a value.
fn short_cluster(a: &str, code: &str, value: &str) -> Cluster {
    let chars: Vec<char> = a.chars().skip(1).collect();
    for (k, c) in chars.iter().enumerate() {
        let rest: String = chars[k + 1..].iter().collect();
        if code.contains(*c) {
            return Cluster::Code(if rest.is_empty() { None } else { Some(rest) });
        }
        if value.contains(*c) {
            return Cluster::Value(rest.is_empty());
        }
    }
    Cluster::Flags
}

fn interpreter_flags(exec: &Execution, lang: &str, f: &mut ExecFacts) {
    let (inline_flags, value_flags, module_flag) = grammar(lang);
    let args = &exec.args;
    if lang == "deno" {
        match args.first().and_then(Word::literal).as_deref() {
            Some("eval") | Some("repl") => f.code.inline = true,
            Some("run") => {
                if let Some(s) = args
                    .iter()
                    .skip(1)
                    .find(|w| !w.literal().is_some_and(|l| l.starts_with('-')))
                {
                    script(s, f);
                }
            }
            _ => {}
        }
        return;
    }
    let mut i = 0;
    let mut saw_script = false;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            if !saw_script {
                script(w, f);
                saw_script = true;
            }
            break;
        };
        if a == "-" {
            f.code.inline = true;
            break;
        }
        if a == "--" {
            if let Some(s) = args.get(i + 1) {
                script(s, f);
                saw_script = true;
            }
            break;
        }
        if a.starts_with("--") {
            let name = a.split('=').next().unwrap_or("");
            if inline_flags.contains(&name) {
                f.code.inline = true;
            }
            i += if value_flags.contains(&name) && !a.contains('=') {
                2
            } else {
                1
            };
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            // Short cluster: `-ne`, `-pie`, `-c`, `-m`, `-Wignore`.
            let chars: Vec<char> = a.chars().skip(1).collect();
            let mut consumed = false;
            for (k, c) in chars.iter().enumerate() {
                let flag = format!("-{c}");
                if inline_flags.contains(&flag.as_str()) {
                    f.code.inline = true;
                }
                if lang == "php" && flag == "-f" {
                    if let Some(s) = args.get(i + 1) {
                        script(s, f);
                        saw_script = true;
                    }
                }
                if value_flags.contains(&flag.as_str()) {
                    let rest: String = chars[k + 1..].iter().collect();
                    let val = if rest.is_empty() {
                        consumed = true;
                        args.get(i + 1).map(Word::display).unwrap_or_default()
                    } else {
                        rest
                    };
                    if !module_flag.is_empty() && flag == module_flag && lang == "python" {
                        f.code.module = val;
                    }
                    break;
                }
            }
            if f.code.inline || (lang == "python" && !f.code.module.is_empty()) {
                // `-c CODE args…` / `-m MOD args…`: the rest is argv.
                break;
            }
            i += if consumed { 2 } else { 1 };
            continue;
        }
        script(w, f);
        saw_script = true;
        break;
    }
    if !saw_script && !f.code.inline && f.code.module.is_empty() && stdin_code(exec) {
        f.code.inline = true;
    }
}

fn script(w: &Word, f: &mut ExecFacts) {
    // Rendered like every path fact (run-time parts as `*`); resolved
    // against the working directory by `exec_facts`.
    let texts = super::files::path_texts(w);
    f.code.script = texts.first().cloned().unwrap_or_default();
    f.files.exec.extend(texts);
}

fn awk(exec: &Execution, f: &mut ExecFacts) {
    let args = &exec.args;
    let mut i = 0;
    let mut program: Option<&Word> = None;
    let mut prog_idx = args.len();
    let mut from_file = false;
    while i < args.len() {
        let Some(a) = args[i].literal() else {
            if program.is_none() {
                program = Some(&args[i]);
                prog_idx = i;
            }
            break;
        };
        if a == "--" {
            program = args.get(i + 1);
            prog_idx = i + 1;
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a == "-f"
                || a.starts_with("-f")
                || a == "--file"
                || a.starts_with("--file=")
                || a == "-E"
            {
                from_file = true;
                if a == "-f" || a == "--file" || a == "-E" {
                    i += 1;
                    if let Some(w) = args.get(i) {
                        super::files::add_path(&mut f.files.exec, w);
                    }
                } else if let Some(p) = a
                    .split_once('=')
                    .map(|(_, v)| v.to_string())
                    .or_else(|| a.get(2..).map(str::to_string))
                {
                    f.files.exec.insert(p);
                }
                i += 1;
                continue;
            }
            let takes = a == "-v"
                || a == "-F"
                || a == "--assign"
                || a == "--field-separator"
                || a == "-i"
                || a == "-l";
            i += if takes { 2 } else { 1 };
            continue;
        }
        program = Some(&args[i]);
        prog_idx = i;
        break;
    }
    // File operands (`var=value` operands are assignments).
    let first_file = if from_file { prog_idx } else { prog_idx + 1 };
    for w in args.get(first_file..).unwrap_or(&[]) {
        let assignment = w.literal_prefix().split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !assignment && w.literal().as_deref() != Some("-") {
            super::files::add_path(&mut f.files.read, w);
        }
    }
    if from_file {
        f.code.features.insert("unknown".to_string());
        f.code.script = f.files.exec.iter().next().cloned().unwrap_or_default();
        return;
    }
    let Some(p) = program else { return };
    let Some(text) = p.literal() else {
        f.code.features.insert("unknown".to_string());
        return;
    };
    f.code.inline = true;
    awk_features(&text, f);
}

fn awk_features(text: &str, f: &mut ExecFacts) {
    let t = text;
    let mut add = |x: &str| {
        f.code.features.insert(x.to_string());
    };
    if t.contains("system") {
        add("system");
    }
    if t.contains("| getline") || t.contains("|getline") {
        add("getline_cmd");
        add("pipe");
    }
    if t.contains("getline <") || t.contains("getline<") {
        add("getline_file");
    }
    if t.contains("ENVIRON") {
        add("environ");
    }
    // print … | "cmd"  /  print … > "file"
    for stmt in t.split([';', '{', '}', '\n']) {
        let s = stmt.trim();
        if s.starts_with("print") || s.starts_with("printf") {
            if s.contains('|') {
                add("pipe");
            }
            if s.contains('>') {
                add("file_write");
            }
        }
        if s.contains("close(") && s.contains('|') {
            add("pipe");
        }
    }
}

fn sed(exec: &Execution, f: &mut ExecFacts) {
    let args = &exec.args;
    let mut scripts: Vec<Option<String>> = Vec::new();
    let mut operands: Vec<&Word> = Vec::new();
    let mut in_place = false;
    let mut explicit = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        let Some(a) = w.literal() else {
            if explicit || !scripts.is_empty() {
                operands.push(w);
            } else {
                scripts.push(None);
            }
            i += 1;
            continue;
        };
        if a == "-e" || a == "--expression" {
            explicit = true;
            scripts.push(args.get(i + 1).and_then(Word::literal));
            i += 2;
            continue;
        }
        if let Some(e) = a.strip_prefix("--expression=") {
            explicit = true;
            scripts.push(Some(e.to_string()));
            i += 1;
            continue;
        }
        if a == "-f" || a == "--file" || a.starts_with("--file=") {
            explicit = true;
            f.code.features.insert("unknown".to_string());
            if a.contains('=') {
                if let Some((_, v)) = a.split_once('=') {
                    f.files.exec.insert(v.to_string());
                }
            } else {
                i += 1;
                if let Some(w) = args.get(i) {
                    super::files::add_path(&mut f.files.exec, w);
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with("-i") || a == "--in-place" || a.starts_with("--in-place=") {
            in_place = true;
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            let chars: Vec<char> = a.chars().skip(1).collect();
            if chars.contains(&'i') {
                in_place = true;
            }
            if let Some(pos) = chars.iter().position(|c| *c == 'e') {
                explicit = true;
                let rest: String = chars[pos + 1..].iter().collect();
                if rest.is_empty() {
                    scripts.push(args.get(i + 1).and_then(Word::literal));
                    i += 2;
                } else {
                    scripts.push(Some(rest));
                    i += 1;
                }
                continue;
            }
            i += if chars.last() == Some(&'l') { 2 } else { 1 };
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        if !explicit && scripts.is_empty() {
            scripts.push(Some(a));
        } else {
            operands.push(w);
        }
        i += 1;
    }
    f.code.inline = !scripts.is_empty();
    for s in &scripts {
        match s {
            Some(t) => sed_features(t, f),
            None => {
                f.code.features.insert("unknown".to_string());
            }
        }
    }
    for w in operands {
        if in_place {
            super::files::add_path(&mut f.files.write, w);
        }
        super::files::add_path(&mut f.files.read, w);
    }
    if in_place {
        f.opts
            .insert("sed.in_place".to_string(), "true".to_string());
    }
}

/// Conservative scan of a sed script for `e`, `w FILE`, `r/R FILE` and the
/// `s///e` / `s///w` flags.
fn sed_features(t: &str, f: &mut ExecFacts) {
    let mut add = |x: &str| {
        f.code.features.insert(x.to_string());
    };
    let chars: Vec<char> = t.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            's' | 'y' => {
                // s<delim>re<delim>repl<delim>flags
                let Some(&d) = chars.get(i + 1) else { break };
                if d.is_alphanumeric() || d == '\n' || d == ' ' {
                    i += 1;
                    continue;
                }
                let mut k = i + 2;
                let mut seen = 0;
                while k < chars.len() && seen < 2 {
                    if chars[k] == '\\' {
                        k += 2;
                        continue;
                    }
                    if chars[k] == d {
                        seen += 1;
                    }
                    k += 1;
                }
                let mut flags = String::new();
                while k < chars.len() && !matches!(chars[k], ';' | '\n' | '}') {
                    flags.push(chars[k]);
                    k += 1;
                }
                if c == 's' {
                    let fl: String = flags.split_whitespace().next().unwrap_or("").to_string();
                    if fl.contains('e') {
                        add("exec");
                    }
                    if fl.contains('w') {
                        add("file_write");
                    }
                }
                i = k;
            }
            '/' => {
                // Address regex: skip to the closing unescaped `/`.
                let mut k = i + 1;
                while k < chars.len() && chars[k] != '/' {
                    k += if chars[k] == '\\' { 2 } else { 1 };
                }
                i = k + 1;
            }
            ':' | 'b' | 't' | 'T' | 'a' | 'i' | 'c' | '#' => {
                // Label / text argument up to the end of the command.
                let mut k = i + 1;
                while k < chars.len() && !matches!(chars[k], ';' | '\n') {
                    k += 1;
                }
                i = k;
            }
            'e' => {
                add("exec");
                i += 1;
            }
            'w' | 'W' => {
                add("file_write");
                i += 1;
            }
            'r' | 'R' => {
                add("file_read");
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn jq(exec: &Execution, f: &mut ExecFacts) {
    let args = &exec.args;
    let mut filter_seen = false;
    let mut i = 0;
    while i < args.len() {
        let Some(a) = args[i].literal() else {
            if !filter_seen {
                f.code.features.insert("unknown".to_string());
                filter_seen = true;
            } else {
                // A file operand known only at run time.
                super::files::add_path(&mut f.files.read, &args[i]);
            }
            i += 1;
            continue;
        };
        match a.as_str() {
            "-f" | "--from-file" => {
                f.code.features.insert("file".to_string());
                if let Some(p) = args.get(i + 1) {
                    super::files::add_path(&mut f.files.exec, p);
                }
                filter_seen = true;
                i += 2;
                continue;
            }
            "--rawfile" | "--slurpfile" => {
                if let Some(p) = args.get(i + 2) {
                    super::files::add_path(&mut f.files.read, p);
                }
                f.code.features.insert("input".to_string());
                i += 3;
                continue;
            }
            "--arg" | "--argjson" => {
                i += 3;
                continue;
            }
            "--indent" | "-L" | "--library-path" => {
                i += 2;
                continue;
            }
            _ => {}
        }
        if a.starts_with('-') && a.len() > 1 {
            if a.starts_with("--debug") {
                f.code.features.insert("debug".to_string());
            }
            i += 1;
            continue;
        }
        if !filter_seen {
            filter_seen = true;
            f.code.inline = true;
            jq_features(&a, f);
        } else {
            f.files.read.insert(a.clone());
        }
        i += 1;
    }
}

fn jq_features(filter: &str, f: &mut ExecFacts) {
    if let Some(why) = crate::shell_parse::jq_filter_hazard(filter) {
        let w = lc(why);
        if w.contains("environment") {
            f.code.features.insert("env".to_string());
        } else if w.contains("import") {
            f.code.features.insert("import".to_string());
        } else {
            f.code.features.insert("unknown".to_string());
        }
    }
    if filter.contains("input") {
        f.code.features.insert("input".to_string());
    }
    if filter.contains("debug") || filter.contains("stderr") {
        f.code.features.insert("debug".to_string());
    }
    if filter.contains("$__loc__") || filter.contains("input_filename") {
        f.code.features.insert("input".to_string());
    }
}
