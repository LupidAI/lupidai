//! Scan of LITERAL python / node inline code (`python3 -c CODE`,
//! `node -e CODE`, a literal heredoc on stdin) into `code.features`
//! (R01 §2.7).
//!
//! An empty feature set means "data transform only". The code is
//! TOKENISED: string literals and comments are skipped (their text is not
//! code), but every part of the code that runs is seen:
//!
//! - python f-strings / t-strings: the replacement fields are lexed as code
//!   (PEP 701 rules: nested strings of any quote, nested fields in format
//!   specs, `\{` still opens a field);
//! - node template literals: every `${…}` is lexed as code;
//! - node `/`: a regex literal or a division, decided from the previous
//!   token; where JavaScript's grammar cannot be read off the previous token
//!   (`)`, `}`, `++`, `of`, …) BOTH readings are lexed and their features
//!   united;
//! - anything the lexer does not model exactly (non-ASCII outside a string,
//!   a backslash outside a string, a python coding cookie, `<!--`, U+2028,
//!   an unterminated literal) gives `unknown`.
//!
//! Features (a policy only needs "empty or not"):
//! `unsafe_import`, `exec_eval`, `file_open`, `getattr`, `network`,
//! `process`, `dunder`, `unknown` (existing) and `unsafe_attr`, `debugger`,
//! `dynamic_member` (new).

use std::collections::BTreeSet;

/// Python modules whose import keeps the code a data transform.
const PY_SAFE_MODULES: &[&str] = &[
    "json",
    "sys",
    "re",
    "datetime",
    "time",
    "collections",
    "math",
    "statistics",
    "itertools",
    "functools",
    "csv",
    "decimal",
    "fractions",
    "string",
    "textwrap",
    "pprint",
    "operator",
    "typing",
    "dataclasses",
    "enum",
    "uuid",
    "hashlib",
    "base64",
    "copy",
    "heapq",
    "bisect",
    "calendar",
    "zoneinfo",
];

/// `sys.<member>` uses that only read the standard streams / constants.
const PY_SYS_OK: &[&str] = &[
    "stdin",
    "stdout",
    "stderr",
    "argv",
    "exit",
    "version",
    "version_info",
    "hexversion",
    "maxsize",
    "maxunicode",
    "getsizeof",
    "float_info",
    "int_info",
    "byteorder",
    "platform",
    "getrecursionlimit",
    "getdefaultencoding",
    "getfilesystemencoding",
];

/// Python names (identifier or attribute) that reach the OS, the
/// interpreter's internals or a module object -> `unsafe_attr`.
const PY_UNSAFE_NAMES: &[&str] = &[
    // OS modules and their file / process / env API.
    "os",
    "posix",
    "nt",
    "builtins",
    "environ",
    "environb",
    "getenv",
    "putenv",
    "unsetenv",
    "system",
    "popen",
    "subprocess",
    "startfile",
    "remove",
    "unlink",
    "rmdir",
    "removedirs",
    "rmtree",
    "rename",
    "renames",
    "chmod",
    "lchmod",
    "chown",
    "lchown",
    "symlink",
    "link",
    "truncate",
    "ftruncate",
    "mkfifo",
    "mknod",
    "setuid",
    "setgid",
    "seteuid",
    "setegid",
    "setreuid",
    "setregid",
    "chroot",
    "create_subprocess_exec",
    "create_subprocess_shell",
    // Interpreter internals.
    "modules",
    "path",
    "meta_path",
    "path_hooks",
    "path_importer_cache",
    "settrace",
    "setprofile",
    "addaudithook",
    "breakpointhook",
    "remote_exec",
    "monitoring",
    "call_tracing",
    "gi_frame",
    "gi_code",
    "cr_frame",
    "ag_frame",
    "f_globals",
    "f_locals",
    "f_builtins",
    "f_back",
    "f_code",
    "tb_frame",
    "func_globals",
    "func_code",
    // Module objects that run code, load code or reach everything.
    "ctypes",
    "cffi",
    "importlib",
    "imp",
    "zipimport",
    "runpy",
    "run_module",
    "run_path",
    "pickle",
    "cPickle",
    "marshal",
    "shelve",
    "pty",
    "socket",
    "inspect",
    "gc",
    "pdb",
    "site",
    "interact",
    "InteractiveConsole",
    "InteractiveInterpreter",
    "compile_command",
];

/// Python name prefixes -> `unsafe_attr` (`spawnv`, `forkpty`, `killpg`).
const PY_UNSAFE_PREFIXES: &[&str] = &["spawn", "fork", "kill"];

/// Python modules / names that read or write files -> `file_open`.
const PY_FILE_NAMES: &[&str] = &[
    "open",
    "pathlib",
    "shutil",
    "tempfile",
    "glob",
    "io",
    "codecs",
    "linecache",
    "fileinput",
    "mmap",
    "tarfile",
    "zipfile",
    "gzip",
    "bz2",
    "lzma",
];

/// Reflective attribute access -> `getattr`.
const PY_GETATTR_NAMES: &[&str] = &[
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "attrgetter",
    "methodcaller",
    "Formatter",
    "get_field",
    "vformat",
];

/// Evaluation of code held in strings -> `exec_eval`.
const PY_EVAL_NAMES: &[&str] = &["eval", "get_type_hints", "ForwardRef", "make_dataclass"];

/// Network modules / APIs (both languages) -> `network`.
const NETWORK_NAMES: &[&str] = &[
    "socket",
    "urllib",
    "urllib2",
    "urllib3",
    "http",
    "https",
    "requests",
    "httpx",
    "aiohttp",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "dgram",
    "tls",
    "http2",
    "ftplib",
    "smtplib",
    "telnetlib",
];

/// Process APIs (both languages) -> `process`.
const PROCESS_NAMES: &[&str] = &[
    "subprocess",
    "pty",
    "child_process",
    "spawn",
    "spawnSync",
    "execSync",
    "execFile",
    "execFileSync",
    "popen",
    "posix_spawn",
    "fork",
    "execv",
    "execve",
    "execvp",
    "execl",
    "execlp",
    "exec",
    "multiprocessing",
];

/// `process.<member>` uses that only touch the standard streams / argv.
const NODE_PROCESS_OK: &[&str] = &["stdin", "stdout", "stderr", "argv", "exitCode"];

/// Node modules / loaders -> `unsafe_import`.
const NODE_IMPORT_NAMES: &[&str] = &[
    "require",
    "import",
    "module",
    "exports",
    "child_process",
    "fs",
    "net",
    "http",
    "https",
    "http2",
    "dgram",
    "tls",
    "worker_threads",
    "vm",
    "cluster",
    "inspector",
    "repl",
    "v8",
    "wasi",
    "async_hooks",
];

/// Node evaluation -> `exec_eval`.
const NODE_EVAL_NAMES: &[&str] = &[
    "eval",
    "Function",
    "constructor",
    "AsyncFunction",
    "GeneratorFunction",
];

/// Node reflective / global-object access -> `unsafe_attr`.
const NODE_UNSAFE_NAMES: &[&str] = &[
    "globalThis",
    "global",
    "Reflect",
    "Proxy",
    "prototype",
    "__proto__",
    "this",
    "arguments",
    "caller",
    "callee",
    "getOwnPropertyDescriptor",
    "getOwnPropertyDescriptors",
    "getOwnPropertyNames",
    "getOwnPropertySymbols",
    "getPrototypeOf",
    "setPrototypeOf",
    "defineProperty",
    "defineProperties",
    "prepareStackTrace",
    "captureStackTrace",
    "mainModule",
    "binding",
    "dlopen",
    "Bun",
    "Deno",
];

/// Node file APIs -> `file_open`.
const NODE_FILE_NAMES: &[&str] = &[
    "fs",
    "readFileSync",
    "writeFileSync",
    "createReadStream",
    "createWriteStream",
];

// ------------------------------------------------------------------
// Tokens.
// ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Id(String),
    Num,
    /// A plain string literal (raw text between the quotes).
    Str(String),
    /// A python f-/t-string or a node template literal (its fields are
    /// emitted as tokens between `P("{")` / `P("}")`).
    Fmt,
    Regex,
    /// Punctuation (`.`, `?.`, `++`, `(`, `;` — also a python newline at
    /// bracket depth 0).
    P(String),
}

fn p(s: &str) -> Tok {
    Tok::P(s.to_string())
}

/// Why lexing stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexErr {
    /// A lexical error in this reading (unterminated literal, newline in a
    /// string): the program does not run in this reading.
    Hard,
    /// Something the lexer does not model: the result is `unknown`.
    Unsupported,
}

fn is_id_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_id_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

// ------------------------------------------------------------------
// Python lexer.
// ------------------------------------------------------------------

/// How a python f-string replacement field ended.
enum FieldEnd {
    Close,
    Colon,
    Bang,
    Eof,
}

struct Py {
    c: Vec<char>,
    i: usize,
    out: Vec<Tok>,
}

impl Py {
    fn at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    fn starts(&self, s: &str) -> bool {
        s.chars().enumerate().all(|(k, ch)| self.at(k) == Some(ch))
    }

    /// Code until EOF (`field` false) or the end of a replacement field.
    fn code(&mut self, field: bool) -> Result<FieldEnd, LexErr> {
        let mut depth: i32 = 0;
        loop {
            let Some(c) = self.at(0) else {
                return if field || depth > 0 {
                    Err(LexErr::Hard)
                } else {
                    Ok(FieldEnd::Eof)
                };
            };
            match c {
                ' ' | '\t' | '\x0c' => self.i += 1,
                '\n' | '\r' => {
                    self.i += 1;
                    if depth == 0 && !field {
                        self.out.push(p(";"));
                    }
                }
                '\\' => match self.at(1) {
                    Some('\n') => self.i += 2,
                    Some('\r') => self.i += if self.at(2) == Some('\n') { 3 } else { 2 },
                    _ => return Err(LexErr::Unsupported),
                },
                '#' => {
                    while let Some(ch) = self.at(0) {
                        if ch == '\n' || ch == '\r' {
                            break;
                        }
                        self.i += 1;
                    }
                }
                '\'' | '"' => self.string("")?,
                c if is_id_start(c) => {
                    let s = self.i;
                    while self.at(0).is_some_and(is_id_cont) {
                        self.i += 1;
                    }
                    let id: String = self.c.get(s..self.i).unwrap_or(&[]).iter().collect();
                    if matches!(self.at(0), Some('\'' | '"')) {
                        let lc = id.to_ascii_lowercase();
                        if matches!(
                            lc.as_str(),
                            "r" | "u" | "b" | "br" | "rb" | "f" | "fr" | "rf" | "t" | "tr" | "rt"
                        ) {
                            self.string(&lc)?;
                            continue;
                        }
                        return Err(LexErr::Unsupported);
                    }
                    self.out.push(Tok::Id(id));
                }
                c if c.is_ascii_digit()
                    || c == '.' && self.at(1).is_some_and(|d| d.is_ascii_digit()) =>
                {
                    self.number();
                    self.out.push(Tok::Num);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    self.i += 1;
                    self.out.push(Tok::P(c.to_string()));
                }
                ')' | ']' | '}' => {
                    if c == '}' && field && depth == 0 {
                        self.i += 1;
                        return Ok(FieldEnd::Close);
                    }
                    depth -= 1;
                    self.i += 1;
                    self.out.push(Tok::P(c.to_string()));
                }
                ':' if field && depth == 0 => {
                    self.i += 1;
                    return Ok(FieldEnd::Colon);
                }
                '!' if field && depth == 0 && self.at(1) != Some('=') => {
                    self.i += 1;
                    return Ok(FieldEnd::Bang);
                }
                c if c.is_ascii() => {
                    self.i += 1;
                    self.out.push(Tok::P(c.to_string()));
                }
                _ => return Err(LexErr::Unsupported),
            }
        }
    }

    fn number(&mut self) {
        let hex = self.at(0) == Some('0')
            && matches!(self.at(1), Some('x' | 'X' | 'o' | 'O' | 'b' | 'B'));
        if hex {
            self.i += 2;
            while self
                .at(0)
                .is_some_and(|c| c.is_ascii_hexdigit() || c == '_')
            {
                self.i += 1;
            }
            return;
        }
        let digits = |me: &mut Self| {
            while me.at(0).is_some_and(|c| c.is_ascii_digit() || c == '_') {
                me.i += 1;
            }
        };
        digits(self);
        if self.at(0) == Some('.') {
            self.i += 1;
            digits(self);
        }
        if matches!(self.at(0), Some('e' | 'E'))
            && (self.at(1).is_some_and(|c| c.is_ascii_digit())
                || matches!(self.at(1), Some('+' | '-'))
                    && self.at(2).is_some_and(|c| c.is_ascii_digit()))
        {
            self.i += 2;
            digits(self);
        }
        if matches!(self.at(0), Some('j' | 'J')) {
            self.i += 1;
        }
    }

    /// A string literal at `self.i` (after its prefix).
    fn string(&mut self, prefix: &str) -> Result<(), LexErr> {
        let q = self.at(0).ok_or(LexErr::Hard)?;
        let triple = self.at(1) == Some(q) && self.at(2) == Some(q);
        self.i += if triple { 3 } else { 1 };
        let close: String = if triple {
            [q, q, q].iter().collect()
        } else {
            q.to_string()
        };
        if prefix.contains('f') || prefix.contains('t') {
            self.out.push(Tok::Fmt);
            return self.fbody(&close, triple);
        }
        let s = self.i;
        loop {
            let c = self.at(0).ok_or(LexErr::Hard)?;
            if c == '\\' {
                self.i += if self.at(1) == Some('\r') && self.at(2) == Some('\n') {
                    3
                } else {
                    2
                };
                continue;
            }
            if self.starts(&close) {
                let text: String = self.c.get(s..self.i).unwrap_or(&[]).iter().collect();
                self.i += close.chars().count();
                self.out.push(Tok::Str(text));
                return Ok(());
            }
            if !triple && (c == '\n' || c == '\r') {
                return Err(LexErr::Hard);
            }
            self.i += 1;
        }
    }

    /// The literal part of an f-string, up to and including its close.
    fn fbody(&mut self, close: &str, triple: bool) -> Result<(), LexErr> {
        loop {
            let c = self.at(0).ok_or(LexErr::Hard)?;
            if c == '\\' {
                // `\{` does not escape the brace: the field still opens.
                self.i += match self.at(1) {
                    Some('{' | '}') => 1,
                    Some('\r') if self.at(2) == Some('\n') => 3,
                    _ => 2,
                };
                continue;
            }
            if self.starts(close) {
                self.i += close.chars().count();
                return Ok(());
            }
            if !triple && (c == '\n' || c == '\r') {
                return Err(LexErr::Hard);
            }
            if c == '{' {
                if self.at(1) == Some('{') {
                    self.i += 2;
                } else {
                    self.i += 1;
                    self.field(close, triple)?;
                }
                continue;
            }
            self.i += if c == '}' && self.at(1) == Some('}') {
                2
            } else {
                1
            };
        }
    }

    /// One replacement field after its `{`, through its `}`.
    fn field(&mut self, close: &str, triple: bool) -> Result<(), LexErr> {
        self.out.push(p("{"));
        loop {
            match self.code(true)? {
                FieldEnd::Close => break,
                FieldEnd::Bang => {
                    while self.at(0).is_some_and(is_id_cont) {
                        self.i += 1;
                    }
                }
                FieldEnd::Colon => {
                    self.spec(close, triple)?;
                    break;
                }
                FieldEnd::Eof => return Err(LexErr::Hard),
            }
        }
        self.out.push(p("}"));
        Ok(())
    }

    /// A format spec (literal text with nested fields) through its `}`.
    fn spec(&mut self, close: &str, triple: bool) -> Result<(), LexErr> {
        loop {
            let c = self.at(0).ok_or(LexErr::Hard)?;
            if self.starts(close) {
                // The string would end inside the field: a syntax error.
                return Err(LexErr::Hard);
            }
            match c {
                '}' => {
                    self.i += 1;
                    return Ok(());
                }
                '{' => {
                    self.i += 1;
                    self.field(close, triple)?;
                }
                '\\' => {
                    self.i += if matches!(self.at(1), Some('{' | '}')) {
                        1
                    } else {
                        2
                    }
                }
                '\n' | '\r' if !triple => return Err(LexErr::Hard),
                _ => self.i += 1,
            }
        }
    }
}

fn lex_python(code: &str) -> Result<Vec<Tok>, LexErr> {
    // A coding cookie other than UTF-8 re-decodes the source (`unicode_escape`
    // turns `\u000a` inside a comment into a newline).
    for line in code.lines().take(2) {
        let t = line.trim_start_matches([' ', '\t', '\x0c']);
        if let Some(rest) = t.strip_prefix('#') {
            if let Some(k) = rest.find("coding") {
                let after = rest.get(k + 6..).unwrap_or("");
                if let Some(v) = after.strip_prefix([':', '=']) {
                    let enc: String = v
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        .collect::<String>()
                        .to_ascii_lowercase();
                    if !matches!(enc.as_str(), "utf-8" | "utf8" | "utf_8") {
                        return Err(LexErr::Unsupported);
                    }
                }
            }
        }
    }
    let mut lx = Py {
        c: code.chars().collect(),
        i: 0,
        out: Vec::new(),
    };
    lx.code(false)?;
    Ok(lx.out)
}

// ------------------------------------------------------------------
// JavaScript lexer.
// ------------------------------------------------------------------

/// Maximum number of readings of one node program (each ambiguous `/`
/// doubles them; beyond this the code is `unknown`).
const MAX_JS_READINGS: usize = 32;

const JS_REGEX_AFTER: &[&str] = &[
    "return",
    "typeof",
    "instanceof",
    "in",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "extends",
    "default",
];

/// Contextual words: an identifier or a keyword depending on context.
const JS_AMBIGUOUS: &[&str] = &["of", "yield", "await"];

const JS_KEYWORDS: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "return",
    "switch",
    "throw",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
];

#[derive(Clone)]
struct Js {
    i: usize,
    /// Brace depth of each open `${` (innermost last); top-level code is
    /// not on the stack.
    tmpl: Vec<i32>,
    /// Brace depth of top-level code.
    depth: i32,
    out: Vec<Tok>,
    /// Lex the `/` at this position as a regex (a forked reading).
    force_regex_at: Option<usize>,
}

/// How the token before a `/` decides between regex and division.
enum SlashCtx {
    Regex,
    Division,
    Ambiguous,
}

fn js_slash_ctx(prev: Option<&Tok>) -> SlashCtx {
    match prev {
        None => SlashCtx::Regex,
        Some(Tok::Num | Tok::Str(_) | Tok::Fmt | Tok::Regex) => SlashCtx::Division,
        Some(Tok::Id(x)) => {
            if JS_REGEX_AFTER.contains(&x.as_str()) {
                SlashCtx::Regex
            } else if JS_AMBIGUOUS.contains(&x.as_str()) {
                SlashCtx::Ambiguous
            } else {
                SlashCtx::Division
            }
        }
        Some(Tok::P(s)) => match s.as_str() {
            "]" => SlashCtx::Division,
            ")" | "}" | "++" | "--" => SlashCtx::Ambiguous,
            _ => SlashCtx::Regex,
        },
    }
}

struct JsLexer<'a> {
    c: &'a [char],
}

impl JsLexer<'_> {
    fn at(&self, st: &Js, k: usize) -> Option<char> {
        self.c.get(st.i + k).copied()
    }

    /// Run one reading to its end; forks are pushed to `forks`.
    fn run(&self, st: &mut Js, forks: &mut Vec<Js>) -> Result<(), LexErr> {
        // A hashbang line is a comment.
        if st.i == 0 && self.at(st, 0) == Some('#') && self.at(st, 1) == Some('!') {
            self.skip_line(st);
        }
        let mut line_start = true;
        loop {
            let Some(c) = self.at(st, 0) else {
                return if st.tmpl.is_empty() && st.depth <= 0 {
                    Ok(())
                } else {
                    Err(LexErr::Hard)
                };
            };
            let was_line_start = line_start;
            line_start = false;
            match c {
                ' ' | '\t' | '\x0b' | '\x0c' => {
                    st.i += 1;
                    line_start = was_line_start;
                }
                '\n' | '\r' => {
                    st.i += 1;
                    line_start = true;
                }
                '/' if self.at(st, 1) == Some('/') => self.skip_line(st),
                '/' if self.at(st, 1) == Some('*') => {
                    st.i += 2;
                    loop {
                        match self.at(st, 0) {
                            None => return Err(LexErr::Hard),
                            Some('*') if self.at(st, 1) == Some('/') => {
                                st.i += 2;
                                break;
                            }
                            Some('\n' | '\r') => {
                                st.i += 1;
                                line_start = true;
                            }
                            Some(_) => st.i += 1,
                        }
                    }
                    line_start = line_start || was_line_start;
                }
                '/' => {
                    let regex = if st.force_regex_at == Some(st.i) {
                        true
                    } else {
                        match js_slash_ctx(st.out.last()) {
                            SlashCtx::Regex => true,
                            SlashCtx::Division => false,
                            SlashCtx::Ambiguous => {
                                if forks.len() >= MAX_JS_READINGS {
                                    return Err(LexErr::Unsupported);
                                }
                                let mut alt = st.clone();
                                alt.force_regex_at = Some(st.i);
                                forks.push(alt);
                                false
                            }
                        }
                    };
                    if regex {
                        self.regex(st)?;
                    } else {
                        st.i += 1;
                        st.out.push(p("/"));
                    }
                }
                '<' if self.starts(st, "<!--") => return Err(LexErr::Unsupported),
                '-' if was_line_start && self.starts(st, "-->") => return Err(LexErr::Unsupported),
                '\'' | '"' => self.string(st, c)?,
                '`' => {
                    st.i += 1;
                    st.out.push(Tok::Fmt);
                    self.template(st)?;
                }
                '{' => {
                    st.i += 1;
                    match st.tmpl.last_mut() {
                        Some(d) => *d += 1,
                        None => st.depth += 1,
                    }
                    st.out.push(p("{"));
                }
                '}' => {
                    st.i += 1;
                    match st.tmpl.last_mut() {
                        Some(d) if *d == 0 => {
                            st.tmpl.pop();
                            st.out.push(p("}"));
                            self.template(st)?;
                        }
                        Some(d) => {
                            *d -= 1;
                            st.out.push(p("}"));
                        }
                        None => {
                            st.depth -= 1;
                            st.out.push(p("}"));
                        }
                    }
                }
                c if is_id_start(c) || c == '$' => {
                    let s = st.i;
                    while self.at(st, 0).is_some_and(|c| is_id_cont(c) || c == '$') {
                        st.i += 1;
                    }
                    let id: String = self.c.get(s..st.i).unwrap_or(&[]).iter().collect();
                    st.out.push(Tok::Id(id));
                }
                c if c.is_ascii_digit()
                    || c == '.' && self.at(st, 1).is_some_and(|d| d.is_ascii_digit()) =>
                {
                    self.number(st);
                    st.out.push(Tok::Num);
                }
                '?' if self.at(st, 1) == Some('.')
                    && !self.at(st, 2).is_some_and(|d| d.is_ascii_digit()) =>
                {
                    st.i += 2;
                    st.out.push(p("?."));
                }
                '+' | '-' if self.at(st, 1) == Some(c) => {
                    st.i += 2;
                    st.out.push(Tok::P(format!("{c}{c}")));
                }
                c if c.is_ascii() && c != '\\' => {
                    st.i += 1;
                    st.out.push(Tok::P(c.to_string()));
                }
                // A backslash outside a literal (a `eval` identifier
                // escape) or a non-ASCII character.
                _ => return Err(LexErr::Unsupported),
            }
        }
    }

    fn starts(&self, st: &Js, s: &str) -> bool {
        s.chars()
            .enumerate()
            .all(|(k, ch)| self.at(st, k) == Some(ch))
    }

    fn skip_line(&self, st: &mut Js) {
        while let Some(ch) = self.at(st, 0) {
            if ch == '\n' || ch == '\r' {
                break;
            }
            st.i += 1;
        }
    }

    fn number(&self, st: &mut Js) {
        let radix = self.at(st, 0) == Some('0')
            && matches!(self.at(st, 1), Some('x' | 'X' | 'o' | 'O' | 'b' | 'B'));
        if radix {
            st.i += 2;
            while self
                .at(st, 0)
                .is_some_and(|c| c.is_ascii_hexdigit() || c == '_')
            {
                st.i += 1;
            }
        } else {
            let digits = |st: &mut Js| {
                while self
                    .at(st, 0)
                    .is_some_and(|c| c.is_ascii_digit() || c == '_')
                {
                    st.i += 1;
                }
            };
            digits(st);
            if self.at(st, 0) == Some('.') {
                st.i += 1;
                digits(st);
            }
            if matches!(self.at(st, 0), Some('e' | 'E'))
                && (self.at(st, 1).is_some_and(|c| c.is_ascii_digit())
                    || matches!(self.at(st, 1), Some('+' | '-'))
                        && self.at(st, 2).is_some_and(|c| c.is_ascii_digit()))
            {
                st.i += 2;
                digits(st);
            }
        }
        if self.at(st, 0) == Some('n') {
            st.i += 1;
        }
    }

    fn string(&self, st: &mut Js, q: char) -> Result<(), LexErr> {
        st.i += 1;
        let s = st.i;
        loop {
            let c = self.at(st, 0).ok_or(LexErr::Hard)?;
            match c {
                '\\' => {
                    st.i += if self.at(st, 1) == Some('\r') && self.at(st, 2) == Some('\n') {
                        3
                    } else {
                        2
                    }
                }
                '\n' | '\r' => return Err(LexErr::Hard),
                c if c == q => {
                    let text: String = self.c.get(s..st.i).unwrap_or(&[]).iter().collect();
                    st.i += 1;
                    st.out.push(Tok::Str(text));
                    return Ok(());
                }
                _ => st.i += 1,
            }
        }
    }

    /// Template text up to the closing backtick or a `${` (which pushes a
    /// code level).
    fn template(&self, st: &mut Js) -> Result<(), LexErr> {
        loop {
            let c = self.at(st, 0).ok_or(LexErr::Hard)?;
            match c {
                '\\' => st.i += 2,
                '`' => {
                    st.i += 1;
                    return Ok(());
                }
                '$' if self.at(st, 1) == Some('{') => {
                    st.i += 2;
                    st.tmpl.push(0);
                    st.out.push(p("{"));
                    return Ok(());
                }
                _ => st.i += 1,
            }
        }
    }

    fn regex(&self, st: &mut Js) -> Result<(), LexErr> {
        st.i += 1;
        let mut class = false;
        loop {
            let c = self.at(st, 0).ok_or(LexErr::Hard)?;
            match c {
                '\\' => {
                    if matches!(self.at(st, 1), Some('\n' | '\r') | None) {
                        return Err(LexErr::Hard);
                    }
                    st.i += 2;
                }
                '\n' | '\r' => return Err(LexErr::Hard),
                '[' => {
                    class = true;
                    st.i += 1;
                }
                ']' => {
                    class = false;
                    st.i += 1;
                }
                '/' if !class => {
                    st.i += 1;
                    while self.at(st, 0).is_some_and(is_id_cont) {
                        st.i += 1;
                    }
                    st.out.push(Tok::Regex);
                    return Ok(());
                }
                _ => st.i += 1,
            }
        }
    }
}

/// Every reading of a node program, or `Unsupported` / `Hard` (no reading
/// lexes).
fn lex_node(code: &str) -> Result<Vec<Vec<Tok>>, LexErr> {
    if code.contains(['\u{2028}', '\u{2029}']) {
        return Err(LexErr::Unsupported);
    }
    let chars: Vec<char> = code.chars().collect();
    let lx = JsLexer { c: &chars };
    let mut forks = vec![Js {
        i: 0,
        tmpl: Vec::new(),
        depth: 0,
        out: Vec::new(),
        force_regex_at: None,
    }];
    let mut done = Vec::new();
    let mut runs = 0usize;
    while let Some(mut st) = forks.pop() {
        runs += 1;
        if runs > MAX_JS_READINGS {
            return Err(LexErr::Unsupported);
        }
        match lx.run(&mut st, &mut forks) {
            Ok(()) => done.push(st.out),
            Err(LexErr::Unsupported) => return Err(LexErr::Unsupported),
            Err(LexErr::Hard) => {}
        }
    }
    if done.is_empty() {
        return Err(LexErr::Hard);
    }
    Ok(done)
}

// ------------------------------------------------------------------
// Features.
// ------------------------------------------------------------------

fn id_at(t: &[Tok], k: usize) -> Option<&str> {
    match t.get(k) {
        Some(Tok::Id(x)) => Some(x.as_str()),
        _ => None,
    }
}

fn punct_at(t: &[Tok], k: usize, s: &str) -> bool {
    matches!(t.get(k), Some(Tok::P(x)) if x == s)
}

/// Indices of python tokens inside `import …` / `from … import …`
/// statements, and the root modules they import (`"."` relative).
fn python_imports(t: &[Tok]) -> (Vec<bool>, Vec<String>) {
    let mut in_import = vec![false; t.len()];
    let mut mods = Vec::new();
    let mut k = 0;
    while k < t.len() {
        let kw = id_at(t, k);
        let starts = matches!(kw, Some("import" | "from"))
            && (k == 0 || punct_at(t, k - 1, ";") || punct_at(t, k - 1, ":"));
        if !starts {
            k += 1;
            continue;
        }
        let is_from = kw == Some("from");
        let mut j = k;
        let mut expect_module = true;
        let mut after_import = !is_from;
        let mut paren = 0;
        while j < t.len() {
            if paren == 0 && punct_at(t, j, ";") {
                break;
            }
            if let Some(x) = in_import.get_mut(j) {
                *x = true;
            }
            match t.get(j) {
                Some(Tok::P(x)) if x == "(" => paren += 1,
                Some(Tok::P(x)) if x == ")" => paren -= 1,
                Some(Tok::P(x)) if x == "," && after_import && !is_from => expect_module = true,
                Some(Tok::P(x)) if x == "." && is_from && !after_import && expect_module => {
                    mods.push(".".to_string());
                    expect_module = false;
                }
                Some(Tok::Id(x)) if j > k => {
                    if x == "import" {
                        after_import = true;
                        expect_module = false;
                    } else if x == "as" {
                        expect_module = false;
                    } else if expect_module && !punct_at(t, j - 1, ".") {
                        mods.push(x.clone());
                        expect_module = false;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        k = j;
    }
    (in_import, mods)
}

/// `str.format` fields of a plain string that walk attributes / items
/// (`'{0.__globals__}'`, `'{x[os]}'`); `unterminated` for a `{` field
/// cut by the string end (`'{0.' + '__globals__}'`).
fn format_fields(s: &str) -> (bool, bool) {
    let b: Vec<char> = s.chars().collect();
    let (mut walk, mut unterminated) = (false, false);
    let mut k = 0;
    while k < b.len() {
        if b.get(k) == Some(&'{') {
            if b.get(k + 1) == Some(&'{') {
                k += 2;
                continue;
            }
            let mut j = k + 1;
            while j < b.len() && !matches!(b.get(j), Some('}' | ':' | '!')) {
                if matches!(b.get(j), Some('.' | '[')) {
                    walk = true;
                }
                j += 1;
            }
            if j >= b.len() {
                unterminated = true;
            }
            k = j;
        }
        k += 1;
    }
    (walk, unterminated)
}

fn python_features(t: &[Tok], f: &mut BTreeSet<String>) {
    let mut add = |x: &str| {
        f.insert(x.to_string());
    };
    let (in_import, mods) = python_imports(t);
    if mods.iter().any(|m| !PY_SAFE_MODULES.contains(&m.as_str())) {
        add("unsafe_import");
    }
    let format_used = t.iter().any(
        |x| matches!(x, Tok::Id(s) if matches!(s.as_str(), "format" | "format_map" | "vformat")),
    );
    for (k, tok) in t.iter().enumerate() {
        if let Tok::Str(s) = tok {
            let (walk, unterminated) = format_fields(s);
            if walk || unterminated && format_used {
                add("getattr");
            }
            continue;
        }
        let Tok::Id(x) = tok else { continue };
        let x = x.as_str();
        let member = k > 0 && punct_at(t, k - 1, ".");
        let call = punct_at(t, k + 1, "(");
        let next_dot = punct_at(t, k + 1, ".");
        // Names starting with `_` (private / dunder), but not the bare `_`
        // and the `if __name__ ==` idiom.
        if x.starts_with('_') && x != "_" {
            let idiom = x == "__name__"
                && k > 0
                && id_at(t, k - 1) == Some("if")
                && punct_at(t, k + 1, "=")
                && punct_at(t, k + 2, "=");
            if !idiom {
                add("dunder");
            }
            if x == "__import__" {
                add("unsafe_import");
            }
        }
        if PY_UNSAFE_NAMES.contains(&x)
            || PY_UNSAFE_PREFIXES.iter().any(|p| x.starts_with(p))
            || member && x.starts_with("exec")
            || x == "code" && next_dot
            || x == "platform" && !(member && k >= 2 && id_at(t, k - 2) == Some("sys"))
        {
            add("unsafe_attr");
        }
        if x == "sys" && !in_import.get(k).copied().unwrap_or(false) {
            let ok = next_dot && id_at(t, k + 2).is_some_and(|m| PY_SYS_OK.contains(&m));
            if !ok {
                add("unsafe_attr");
            }
        }
        if x == "importlib" {
            add("unsafe_import");
        }
        if x == "breakpoint"
            || x == "help"
            || call && matches!(x, "license" | "credits" | "copyright")
        {
            add("debugger");
        }
        if PY_EVAL_NAMES.contains(&x)
            || !member && matches!(x, "exec" | "compile")
            || call && x == "breakpoint"
        {
            add("exec_eval");
        }
        if PY_FILE_NAMES.contains(&x) || call && matches!(x, "Path" | "file") {
            add("file_open");
        }
        if PY_GETATTR_NAMES.contains(&x) {
            add("getattr");
        }
        if NETWORK_NAMES.contains(&x) {
            add("network");
        }
        if PROCESS_NAMES.contains(&x) || call && x == "system" {
            add("process");
        }
        if x == "os" && next_dot {
            if let Some(m) = id_at(t, k + 2) {
                if matches!(m, "system" | "popen" | "fork" | "posix_spawn")
                    || m.starts_with("exec")
                    || m.starts_with("spawn")
                {
                    add("process");
                }
                if matches!(
                    m,
                    "open" | "remove" | "unlink" | "rmdir" | "rename" | "chmod"
                ) {
                    add("file_open");
                }
            }
        }
    }
}

/// Tokens that end an expression (a following `[` is a member access).
fn js_ends_expr(t: Option<&Tok>) -> bool {
    match t {
        Some(Tok::Id(x)) => !JS_KEYWORDS.contains(&x.as_str()),
        Some(Tok::Num | Tok::Str(_) | Tok::Fmt | Tok::Regex) => true,
        Some(Tok::P(x)) => matches!(x.as_str(), ")" | "]" | "}" | "?."),
        None => false,
    }
}

/// Is a computed key (the tokens between `[` and `]`) unable to name a
/// property such as `constructor`? A number, or arithmetic that yields a
/// number or a string holding a number's digits / `NaN` / `Infinity`
/// (no dangerous name contains those).
fn js_numeric_key(key: &[Tok]) -> bool {
    let allowed = key.iter().all(|t| match t {
        Tok::Id(x) => !JS_KEYWORDS.contains(&x.as_str()) || matches!(x.as_str(), "this"),
        Tok::Num => true,
        Tok::P(x) => matches!(
            x.as_str(),
            "." | "?."
                | "+"
                | "-"
                | "*"
                | "/"
                | "%"
                | "&"
                | "|"
                | "^"
                | "~"
                | "<"
                | ">"
                | "++"
                | "--"
        ),
        _ => false,
    });
    if !allowed {
        return false;
    }
    key.iter().enumerate().any(|(k, t)| match t {
        Tok::Num => true,
        Tok::P(x) if x == "+" => {
            // A unary `+` makes a number.
            k == 0 || matches!(key.get(k - 1), Some(Tok::P(y)) if y != ")" && y != "]")
        }
        Tok::P(x) => !matches!(x.as_str(), "." | "?."),
        _ => false,
    })
}

/// Features of one node name (an identifier, a member or a string key).
fn node_name(x: &str, member: bool, next_member: Option<&str>, f: &mut BTreeSet<String>) {
    let mut add = |s: &str| {
        f.insert(s.to_string());
    };
    if x.starts_with("__") {
        add("dunder");
    }
    if x == "process" {
        let ok = !member && next_member.is_some_and(|m| NODE_PROCESS_OK.contains(&m));
        if !ok {
            add("process");
        }
    }
    if NODE_IMPORT_NAMES.contains(&x) {
        add("unsafe_import");
    }
    if NODE_EVAL_NAMES.contains(&x) {
        add("exec_eval");
    }
    if NODE_UNSAFE_NAMES.contains(&x) {
        add("unsafe_attr");
    }
    if matches!(x, "Reflect" | "globalThis" | "global" | "Proxy") {
        add("getattr");
    }
    if NODE_FILE_NAMES.contains(&x) {
        add("file_open");
    }
    if NETWORK_NAMES.contains(&x) {
        add("network");
    }
    if PROCESS_NAMES.contains(&x) || x == "Bun" || x == "Deno" {
        add("process");
    }
}

fn node_features(t: &[Tok], f: &mut BTreeSet<String>) {
    for (k, tok) in t.iter().enumerate() {
        match tok {
            Tok::Id(x) => {
                let member = k > 0 && (punct_at(t, k - 1, ".") || punct_at(t, k - 1, "?."));
                let next_member = if punct_at(t, k + 1, ".") {
                    id_at(t, k + 2)
                } else {
                    None
                };
                node_name(x, member, next_member, f);
            }
            Tok::P(x) if x == "[" => {
                let prev = if k > 0 { t.get(k - 1) } else { None };
                let is_member = js_ends_expr(prev)
                    || matches!(prev, Some(Tok::Id(y)) if JS_AMBIGUOUS.contains(&y.as_str()));
                // The matching `]`.
                let mut depth = 0i32;
                let mut end = None;
                for (j, u) in t.iter().enumerate().skip(k) {
                    match u {
                        Tok::P(y) if matches!(y.as_str(), "[" | "(" | "{") => depth += 1,
                        Tok::P(y) if matches!(y.as_str(), "]" | ")" | "}") => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(j);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(end) = end else {
                    f.insert("dynamic_member".to_string());
                    continue;
                };
                // `{[k]: v}` / `{[k]() {}}`: a computed property name.
                let computed_prop = matches!(prev, Some(Tok::P(y)) if y == "{" || y == ",")
                    && (punct_at(t, end + 1, ":") || punct_at(t, end + 1, "("));
                if !(is_member || computed_prop) {
                    continue;
                }
                let key = t.get(k + 1..end).unwrap_or(&[]);
                match key {
                    [Tok::Str(s)] if !s.contains('\\') => {
                        let next_member = if punct_at(t, end + 1, ".") {
                            id_at(t, end + 2)
                        } else {
                            None
                        };
                        node_name(s, true, next_member, f);
                    }
                    _ if js_numeric_key(key) => {}
                    _ => {
                        f.insert("dynamic_member".to_string());
                    }
                }
            }
            _ => {}
        }
    }
}

/// Features of literal `lang` (`python` / `node`) code.
pub(crate) fn features(lang: &str, code: &str) -> BTreeSet<String> {
    let mut f: BTreeSet<String> = BTreeSet::new();
    if lang == "python" {
        match lex_python(code) {
            Ok(t) => python_features(&t, &mut f),
            Err(_) => {
                f.insert("unknown".to_string());
            }
        }
    } else {
        match lex_node(code) {
            Ok(readings) => {
                for t in readings {
                    node_features(&t, &mut f);
                }
            }
            Err(_) => {
                f.insert("unknown".to_string());
            }
        }
    }
    f
}

#[cfg(test)]
#[path = "tests_inline_code.rs"]
mod tests;
