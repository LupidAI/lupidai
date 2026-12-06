//! Cross-check the tree-sitter-bash tree against the shell's own lexing
//! rules (R01 §1.1 fail-closed front-end).
//!
//! tree-sitter-bash 0.25 accepts several inputs WITHOUT reporting an
//! `ERROR` node while building a tree that disagrees with `dash` / `bash`.
//! Seen in real agent traffic and in the differential harness:
//!
//! * a newline inside a pipeline sometimes does not end the simple command:
//!   `a | b |⏎echo x⏎jq 2>/dev/null | c` parses `echo x jq` as ONE command,
//!   so `jq` is silently an argument (a hidden program);
//! * a bare `-` before a heredoc vanishes from the tree (`python3 - <<PY`);
//! * the IO number `0` (and `00`, `01`, …) is not a file descriptor:
//!   `cat 0</etc/x` gives an argument `0`, `0</dev/null rm -rf /` even gives
//!   a command NAMED `0` whose arguments are the real command;
//! * the `<` of `<>` is dropped (`cat 0<>f`).
//!
//! [`audit`] finds such trees. Where a semantics-preserving source rewrite
//! exists (insert `;` before a newline that the shell treats as a command
//! terminator, single-quote a plain word the parser dropped, drop a
//! redundant `0` before `<`), it returns the edits and the caller re-parses;
//! otherwise the analysis fails closed (`syntax_error`).

use std::collections::HashSet;

use tree_sitter::{Node, Tree};

/// One source edit: replace `src[start..end]` with `text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edit {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Outcome of [`audit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Audit {
    /// The tree agrees with the shell's lexing (as far as checked).
    Ok,
    /// Apply these edits (non-overlapping, ascending) and re-parse.
    Repair(Vec<Edit>),
    /// The tree is wrong and cannot be repaired: fail closed.
    Fatal(String),
}

/// Nodes whose children must never be separated by a newline: the shell
/// ends the simple command / redirection / assignment there.
const NO_NEWLINE_GAP: &[&str] = &[
    "command",
    "redirected_statement",
    "file_redirect",
    "herestring_redirect",
    "variable_assignment",
    "variable_assignments",
    "declaration_command",
    "unset_command",
];

/// Nodes whose text is data as a whole (bytes inside count as covered).
const OPAQUE: &[&str] = &[
    "string_content",
    "raw_string",
    "ansi_c_string",
    "heredoc_body",
    "heredoc_content",
    "comment",
    "regex",
    "extglob_pattern",
    "heredoc_start",
    "heredoc_end",
];

/// Zero-width nodes tree-sitter legitimately produces.
const ZERO_WIDTH_OK: &[&str] = &[
    "program",
    "heredoc_body",
    "heredoc_content",
    "string_content",
];

/// Ancestors under which an IO-number lookalike is not a redirection.
const NOT_REDIRECT_CONTEXT: &[&str] = &[
    "string",
    "raw_string",
    "ansi_c_string",
    "translated_string",
    "heredoc_body",
    "comment",
    "arithmetic_expansion",
    "test_command",
    "expansion",
    "subscript",
    "c_style_for_statement",
    "regex",
    "extglob_pattern",
];

/// Reserved words that are never a program name in command position
/// (`time` / `coproc` are modelled as wrappers).
const RESERVED_NAMES: &[&str] = &[
    "if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do",
    "done", "in", "function", "{", "}", "!",
];

const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do",
    "done", "in", "function", "time", "coproc",
];

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

/// Audit `tree` (parsed from `src`).
pub(crate) fn audit(src: &str, tree: &Tree) -> Audit {
    let bytes = src.as_bytes();
    let root = tree.root_node();
    let mut covered = vec![false; bytes.len()];
    let mut fds: HashSet<(usize, usize)> = HashSet::new();
    let mut edits: Vec<Edit> = Vec::new();
    let mut fatal: Option<String> = None;
    let set_fatal = |f: &mut Option<String>, msg: String| {
        if f.is_none() {
            *f = Some(msg);
        }
    };

    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let (s, e) = (n.start_byte(), n.end_byte());
        let kind = n.kind();
        if s == e && !ZERO_WIDTH_OK.contains(&kind) {
            set_fatal(
                &mut fatal,
                format!("parser produced an empty `{kind}` at byte {s}"),
            );
        }
        if n.child_count() == 0 || OPAQUE.contains(&kind) {
            for c in covered.iter_mut().take(e.min(bytes.len())).skip(s) {
                *c = true;
            }
        }
        if kind == "file_descriptor" {
            fds.insert((s, e));
        }
        if kind == "comment" && s > 0 {
            let prev = bytes.get(s - 1).copied().unwrap_or(b' ');
            if !is_blank(prev) && !matches!(prev, b';' | b'&' | b'|' | b'(' | b')') {
                set_fatal(&mut fatal, format!("`#` inside a word at byte {s}"));
            }
        }
        let bogus_body_line = n.parent().is_some_and(|p| {
            p.kind() == "heredoc_redirect"
                && super::walk::heredoc_bogus_start(p, src).is_some_and(|b| s >= b)
        });
        if kind == "word"
            && n.child_count() == 0
            && !bogus_body_line
            && !has_ancestor(n, &["expansion", "regex", "heredoc_body"])
        {
            if let Some(off) = unescaped_meta(node_text(n, src)) {
                set_fatal(
                    &mut fatal,
                    format!("unquoted metacharacter inside a word at byte {}", s + off),
                );
            }
        }
        if kind == "command_name" && RESERVED_NAMES.contains(&node_text(n, src)) {
            // `! if …; fi` / `! for …`: tree-sitter turns the keyword into a
            // program and the body into its arguments.
            set_fatal(
                &mut fatal,
                format!("reserved word parsed as a command name at byte {s}"),
            );
        }
        if let Some(edit) = bare_dollar_repair(n, src) {
            edits.push(edit);
        }
        if kind == "heredoc_redirect" {
            match check_heredoc(n, src) {
                Err(m) => set_fatal(&mut fatal, m),
                Ok(mut v) => edits.append(&mut v),
            }
        }
        let kids: Vec<Node<'_>> = n.children(&mut cursor).collect();
        check_gaps(n, &kids, src, &mut edits, &mut fatal);
        stack.extend(kids);
    }

    // Uncovered (dropped) source text.
    let mut i = 0;
    while i < bytes.len() {
        if covered[i] || is_blank(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !covered[i] && !is_blank(bytes[i]) {
            // `\␠` / `\⇥` is an escaped blank, part of the word.
            i += if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                2
            } else {
                1
            };
        }
        let i_end = i.min(bytes.len());
        i = i_end;
        match dropped_word_repair(root, src, start, i, &covered) {
            Some(edit) => edits.push(edit),
            None => {
                // An IO number the IO scan below rewrites is not fatal.
                let run = src.get(start..i).unwrap_or("");
                let io = run.bytes().all(|b| b.is_ascii_digit())
                    && matches!(bytes.get(i), Some(b'<') | Some(b'>'));
                if !io {
                    set_fatal(
                        &mut fatal,
                        format!("parser dropped source text at byte {start}"),
                    );
                }
            }
        }
    }

    // IO numbers (`N<`, `N>`): every one must be a parsed file descriptor.
    match io_numbers(root, src, &fds) {
        Ok(mut v) => edits.append(&mut v),
        Err(m) => set_fatal(&mut fatal, m),
    }

    if !edits.is_empty() {
        edits.sort_by_key(|x| (x.start, x.end));
        let mut out: Vec<Edit> = Vec::new();
        for ed in edits {
            if let Some(last) = out.last() {
                if ed.start < last.end || (ed.start == last.start && ed.end == last.end) {
                    continue;
                }
            }
            out.push(ed);
        }
        return Audit::Repair(out);
    }
    match fatal {
        Some(m) => Audit::Fatal(m),
        None => Audit::Ok,
    }
}

/// tree-sitter sometimes ends a word at a `$` that starts a parameter
/// expansion and glues the name on as the next node (`m_$i.json` →
/// `m_$` + `i.json`; `X=$O/m_$i.json cmd` even makes `i.json` the command
/// name). `$NAME` → `${NAME}` (and `$N` / `$?` / `$#` / … → `${N}`, …)
/// is the same expansion and parses: rewrite it. Heredoc bodies are left alone (a quoted
/// delimiter makes them data).
fn bare_dollar_repair(n: Node<'_>, src: &str) -> Option<Edit> {
    if n.kind() != "$" || n.is_named() || node_text(n, src) != "$" {
        return None;
    }
    // The `$` of a parsed `$X` / `${X}` / `$(…)` is fine.
    if n.parent().is_some_and(|p| {
        matches!(
            p.kind(),
            "simple_expansion" | "expansion" | "command_substitution" | "arithmetic_expansion"
        )
    }) {
        return None;
    }
    if has_ancestor(n, &["heredoc_body", "heredoc_redirect"]) {
        return None;
    }
    let rest = src.get(n.end_byte()..)?;
    let first = rest.chars().next()?;
    let len = if first.is_ascii_digit() || "@*#?!-$".contains(first) {
        1
    } else if first.is_ascii_alphabetic() || first == '_' {
        rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len())
    } else {
        return None;
    };
    let name = rest.get(..len)?;
    Some(Edit {
        start: n.start_byte(),
        end: n.end_byte() + len,
        text: format!("${{{name}}}"),
    })
}

fn node_text<'s>(n: Node<'_>, src: &'s str) -> &'s str {
    src.get(n.start_byte()..n.end_byte()).unwrap_or("")
}

fn has_ancestor(n: Node<'_>, kinds: &[&str]) -> bool {
    let mut p = n.parent();
    while let Some(x) = p {
        if kinds.contains(&x.kind()) {
            return true;
        }
        p = x.parent();
    }
    false
}

/// Offset of an unescaped blank / operator character in unquoted word
/// text (a sign two shell words or an operator were merged).
fn unescaped_meta(t: &str) -> Option<usize> {
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b' ' | b'\t' | b'\n' | b'<' | b'>' | b'|' | b';' | b'&' | b'(' | b')' => {
                return Some(i)
            }
            _ => i += 1,
        }
    }
    None
}

/// Newline gaps between the children of `n` that the shell would treat
/// as a command terminator.
fn check_gaps(
    n: Node<'_>,
    kids: &[Node<'_>],
    src: &str,
    edits: &mut Vec<Edit>,
    fatal: &mut Option<String>,
) {
    let kind = n.kind();
    let strict = NO_NEWLINE_GAP.contains(&kind);
    let operator = matches!(kind, "pipeline" | "list");
    let heredoc = kind == "heredoc_redirect";
    let concat = kind == "concatenation";
    if !(strict || operator || heredoc || concat) {
        return;
    }
    // An assignment ends at a blank: anything glued to its end, or to the
    // start of the command name, is the same shell word that tree-sitter
    // split (`X=a'b'$Y/x ls` ends the value at a bare `$` and makes `Y/x`
    // the command name, hiding `ls`). Adjacent ARGUMENT nodes are joined
    // into one word by the walk; redirects may be glued (`ls>f`).
    let words = matches!(
        kind,
        "command" | "declaration_command" | "variable_assignments"
    );
    for w in 0..kids.len().saturating_sub(1) {
        let (a, b) = (kids[w], kids[w + 1]);
        let gap = src.get(a.end_byte()..b.start_byte()).unwrap_or("");
        if words
            && gap.is_empty()
            && (a.kind() == "variable_assignment" || b.kind() == "command_name")
            && a.is_named()
            && b.is_named()
            && !a.kind().ends_with("_redirect")
            && !b.kind().ends_with("_redirect")
        {
            if fatal.is_none() {
                *fatal = Some(format!("words glued together at byte {}", a.end_byte()));
            }
            return;
        }
        if concat && !gap.is_empty() {
            if fatal.is_none() {
                *fatal = Some(format!("split word at byte {}", a.end_byte()));
            }
            return;
        }
        if !gap.contains('\n') {
            continue;
        }
        // The last non-comment child before the gap.
        let prev = kids[..=w].iter().rev().find(|k| k.kind() != "comment");
        if heredoc
            && (b.kind() == "heredoc_body"
                || super::walk::heredoc_bogus_start(n, src).is_some_and(|x| a.end_byte() >= x))
        {
            continue;
        }
        if operator && prev.is_some_and(|p| matches!(p.kind(), "|" | "|&" | "&&" | "||")) {
            continue;
        }
        match prev {
            Some(p) if !ends_with_heredoc(*p) && !heredoc => {
                let at = p.end_byte();
                let before = src.as_bytes().get(at.wrapping_sub(1)).copied();
                if matches!(before, Some(b';') | Some(b'&') | Some(b'|')) {
                    if fatal.is_none() {
                        *fatal = Some(format!("newline inside `{kind}` at byte {at}"));
                    }
                } else {
                    edits.push(Edit {
                        start: at,
                        end: at,
                        text: ";".to_string(),
                    });
                }
            }
            _ => {
                if fatal.is_none() {
                    *fatal = Some(format!("newline inside `{kind}` at byte {}", a.end_byte()));
                }
            }
        }
    }
}

/// Does `n` end with a heredoc (inserting text after it would land on the
/// delimiter line)?
fn ends_with_heredoc(n: Node<'_>) -> bool {
    let mut cur = Some(n);
    while let Some(x) = cur {
        if matches!(
            x.kind(),
            "heredoc_redirect" | "heredoc_end" | "heredoc_body"
        ) {
            return true;
        }
        cur = x.child(x.child_count().saturating_sub(1));
        if cur.is_some_and(|c| c.id() == x.id()) {
            break;
        }
    }
    false
}

/// The delimiter word must be sane and the terminator must match it.
/// An UNQUOTED `<<-` heredoc is rewritten to `<<` with the leading tabs
/// removed (tree-sitter does not parse substitutions in `<<-` bodies).
fn check_heredoc(n: Node<'_>, src: &str) -> Result<Vec<Edit>, String> {
    let mut c = n.walk();
    let kids: Vec<Node<'_>> = n.children(&mut c).collect();
    let start = kids.iter().find(|k| k.kind() == "heredoc_start");
    let end = kids.iter().find(|k| k.kind() == "heredoc_end");
    let strip_tabs = kids.iter().any(|k| k.kind() == "<<-");
    let Some(start) = start else {
        return Err(format!(
            "heredoc without a delimiter at byte {}",
            n.start_byte()
        ));
    };
    let raw = node_text(*start, src);
    let delim = unquote_delimiter(raw).ok_or_else(|| {
        format!(
            "unsupported heredoc delimiter at byte {}",
            start.start_byte()
        )
    })?;
    let Some(end) = end else {
        return Err(format!("unterminated heredoc at byte {}", n.start_byte()));
    };
    let mut et = node_text(*end, src);
    if strip_tabs {
        et = et.trim_start_matches('\t');
    }
    if et != delim {
        return Err(format!(
            "heredoc terminator does not match at byte {}",
            end.start_byte()
        ));
    }
    let quoted = raw.contains(['\'', '"', '\\']);
    let dash_op = kids.iter().find(|k| k.kind() == "<<-");
    let (Some(op), false) = (dash_op, quoted) else {
        return Ok(Vec::new());
    };
    let bytes = src.as_bytes();
    let mut edits = vec![Edit {
        start: op.start_byte(),
        end: op.end_byte(),
        text: "<<".to_string(),
    }];
    let body_start = kids
        .iter()
        .find(|k| k.kind() == "heredoc_body")
        .map_or(end.start_byte(), |b| b.start_byte());
    let mut pos = body_start;
    while pos > 0 && bytes.get(pos - 1) == Some(&b'\t') {
        pos -= 1;
    }
    let stop = end.start_byte();
    while pos < stop {
        let mut t = pos;
        while t < stop && bytes.get(t) == Some(&b'\t') {
            t += 1;
        }
        if t > pos {
            edits.push(Edit {
                start: pos,
                end: t,
                text: String::new(),
            });
        }
        match src.get(t..stop).and_then(|r| r.find('\n')) {
            Some(off) => pos = t + off + 1,
            None => break,
        }
    }
    Ok(edits)
}

/// Remove quotes / backslashes from a heredoc delimiter word; `None` for a
/// word holding shell metacharacters or expansions.
fn unquote_delimiter(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = raw.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                for x in it.by_ref() {
                    if x == '\'' {
                        break;
                    }
                    out.push(x);
                }
            }
            '"' => {
                while let Some(x) = it.next() {
                    match x {
                        '"' => break,
                        '\\' => {
                            if let Some(y) = it.next() {
                                out.push(y);
                            }
                        }
                        '$' | '`' => return None,
                        _ => out.push(x),
                    }
                }
            }
            '\\' => {
                if let Some(y) = it.next() {
                    out.push(y);
                }
            }
            ' ' | '\t' | '\n' | '<' | '>' | '|' | ';' | '&' | '(' | ')' | '$' | '`' => return None,
            other => out.push(other),
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// A dropped plain word between blanks inside a simple command: quote it
/// (a quoted plain literal is the same shell word).
fn dropped_word_repair(
    root: Node<'_>,
    src: &str,
    start: usize,
    end: usize,
    covered: &[bool],
) -> Option<Edit> {
    let run = src.get(start..end)?;
    // Plain characters and `\X` escapes (an escaped character is literal);
    // the value is re-quoted with single quotes.
    let mut value = String::new();
    let mut escaped = false;
    let mut it = run.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            let x = it.next()?;
            if x == '\n' {
                return None;
            }
            value.push(x);
            escaped = true;
            continue;
        }
        let plain = c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '/' | ':' | ',' | '@' | '%' | '+' | '-' | '=');
        if !plain {
            return None;
        }
        value.push(c);
    }
    if !escaped && RESERVED.contains(&run) {
        return None;
    }
    if run.contains('=') && !run.starts_with('-') {
        return None; // could be an assignment word
    }
    if run.bytes().all(|b| b.is_ascii_digit()) {
        return None; // an IO number lookalike: handled by the IO scan
    }
    let bytes = src.as_bytes();
    // Between blanks, or glued to a neighbouring parsed word piece (the
    // quoted replacement stays part of the same shell word). Never right
    // after a `$` (`$'…'` would turn into ANSI-C quoting).
    let before_ok = start == 0
        || bytes
            .get(start - 1)
            .is_some_and(|b| is_blank(*b) || (covered[start - 1] && *b != b'$'));
    let after_ok = bytes.get(end).is_none_or(|b| {
        is_blank(*b) || matches!(b, b'<' | b'>') || covered.get(end).copied().unwrap_or(false)
    });
    if !before_ok || !after_ok {
        return None;
    }
    let host = root.descendant_for_byte_range(start, end)?;
    if !matches!(
        host.kind(),
        "command" | "redirected_statement" | "heredoc_redirect" | "file_redirect"
    ) {
        return None;
    }
    Some(Edit {
        start,
        end,
        text: format!("'{}'", value.replace('\'', "'\\''")),
    })
}

/// The IO-number rewrites alone (used on a tree with syntax errors).
pub(crate) fn io_repairs(src: &str, tree: &Tree) -> Vec<Edit> {
    let root = tree.root_node();
    let mut fds: HashSet<(usize, usize)> = HashSet::new();
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "file_descriptor" && n.start_byte() < n.end_byte() {
            fds.insert((n.start_byte(), n.end_byte()));
        }
        stack.extend(n.children(&mut cursor));
    }
    io_numbers(root, src, &fds).unwrap_or_default()
}

/// Every `N<…` / `N>…` (N = digits starting a word) outside quotes /
/// arithmetic must be a parsed single-digit `file_descriptor`. Otherwise:
/// `0<…` loses its redundant `0`, `0>&` becomes `<&`, anything else
/// (including every multi-digit descriptor, which dash reads as a word)
/// fails closed.
fn io_numbers(
    root: Node<'_>,
    src: &str,
    fds: &HashSet<(usize, usize)>,
) -> Result<Vec<Edit>, String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let end = i;
        let Some(&op) = b.get(end) else { break };
        if op != b'<' && op != b'>' {
            continue;
        }
        let word_start = start == 0
            || b.get(start - 1)
                .is_some_and(|p| is_blank(*p) || matches!(p, b';' | b'&' | b'|' | b'(' | b')'));
        if !word_start || !in_code(root, start) {
            continue;
        }
        let digits = src.get(start..end).unwrap_or("");
        if digits.len() > 1 {
            // bash: descriptor N; dash (single-digit IO numbers only): a
            // word `NN` then the redirection. No single reading.
            return Err(format!("multi-digit file descriptor at byte {start}"));
        }
        if fds.contains(&(start, end)) {
            continue;
        }
        if digits == "0" {
            if op == b'<' {
                out.push(Edit {
                    start,
                    end,
                    text: String::new(),
                });
                continue;
            }
            // `0>&N` / `0>&-` duplicate / close exactly like `<&N` / `<&-`.
            if b.get(end + 1) == Some(&b'&') {
                out.push(Edit {
                    start,
                    end: end + 2,
                    text: "<&".to_string(),
                });
                continue;
            }
            return Err(format!("output redirection of fd 0 at byte {start}"));
        }
        return Err(format!("file descriptor not parsed at byte {start}"));
    }
    Ok(out)
}

/// Is byte `at` shell code (not inside quotes, a heredoc body, a comment,
/// arithmetic, `[[ ]]`, `${…}`)?
fn in_code(root: Node<'_>, at: usize) -> bool {
    let mut n = root.descendant_for_byte_range(at, at + 1);
    while let Some(x) = n {
        let k = x.kind();
        if NOT_REDIRECT_CONTEXT.contains(&k) {
            return false;
        }
        if k == "compound_statement" && x.child(0).is_some_and(|c| c.kind() == "((") {
            return false;
        }
        n = x.parent();
    }
    true
}

/// dash has no `&>`: it reads `cmd &>f rest` as `cmd &` followed by the
/// simple command `>f rest` (so `id &>/dev/null rm -rf /` RUNS `rm` under
/// dash). Returns that reading (`cmd & rest >f`; a redirection may move to
/// the end of its simple command) for the first `&>` / `&>>` of every
/// statement, `Ok(None)` when there is none. The caller analyzes the
/// reading too and recurses for any `&>` left in it.
pub(crate) fn dash_amp_reading(src: &str, tree: &Tree) -> Result<Option<String>, String> {
    let root = tree.root_node();
    let mut edits: Vec<Edit> = Vec::new();
    let mut done: HashSet<usize> = HashSet::new();
    let mut cursor = root.walk();
    let mut stack = vec![root];
    let mut ops: Vec<Node<'_>> = Vec::new();
    while let Some(n) = stack.pop() {
        if !n.is_named() && matches!(n.kind(), "&>" | "&>>") {
            ops.push(n);
        }
        stack.extend(n.children(&mut cursor));
    }
    ops.sort_by_key(|n| n.start_byte());
    for op in ops {
        let Some(redirect) = op.parent().filter(|p| p.kind() == "file_redirect") else {
            continue;
        };
        let mut stmt = None;
        let mut p = redirect.parent();
        while let Some(x) = p {
            if x.kind() == "redirected_statement" || x.kind() == "command" {
                stmt = Some(x);
                if x.kind() == "redirected_statement" {
                    break;
                }
            }
            p = x.parent();
        }
        let Some(stmt) = stmt else { continue };
        if !done.insert(stmt.id()) {
            continue; // the next `&>` of this statement: next round
        }
        let mut c = redirect.walk();
        let target = redirect
            .children(&mut c)
            .find(|k| k.is_named() && k.start_byte() >= op.end_byte());
        let Some(target) = target else {
            return Err(format!("`&>` without a target at byte {}", op.start_byte()));
        };
        let rest = src.get(target.end_byte()..stmt.end_byte()).unwrap_or("");
        if rest.contains("<<") || node_text(stmt, src).contains("<<") {
            return Err(format!(
                "`&>` next to a heredoc at byte {} (dash reads it differently)",
                op.start_byte()
            ));
        }
        let plain = if op.kind() == "&>>" { ">>" } else { ">" };
        let rest = rest.trim();
        // Only assignments (or nothing) after the target: no command runs;
        // keep the file effect through `:` (tree-sitter cannot parse an
        // assignment + redirection without a command word).
        let no_command = rest.split_whitespace().all(|w| {
            w.split_once('=').is_some_and(|(n, _)| {
                let mut it = n.chars();
                it.next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        });
        let target_text = node_text(target, src);
        let text = if no_command {
            let sep = if rest.is_empty() { "" } else { ";" };
            format!("& {rest}{sep} : {plain}{target_text}")
        } else {
            format!("& {rest} {plain}{target_text}")
        };
        edits.push(Edit {
            start: op.start_byte(),
            end: stmt.end_byte(),
            text,
        });
    }
    if edits.is_empty() {
        return Ok(None);
    }
    edits.sort_by_key(|e| e.start);
    let mut out = String::with_capacity(src.len() + 16);
    let mut last = 0;
    for e in edits {
        if e.start < last {
            continue;
        }
        out.push_str(src.get(last..e.start).unwrap_or(""));
        out.push_str(&e.text);
        last = e.end;
    }
    out.push_str(src.get(last..).unwrap_or(""));
    Ok(Some(out))
}
