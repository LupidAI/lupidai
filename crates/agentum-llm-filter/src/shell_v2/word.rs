//! Shell words after quote / escape processing (R01 §1.2).
//!
//! A [`Word`] is built from one or more ADJACENT tree-sitter nodes (no
//! whitespace between them = one shell word). Quote processing follows
//! bash and dash; where they disagree (`$'…'`, `$"…"`, brace expansion) the
//! word carries BOTH readings as alternatives.

use std::collections::HashMap;

use tree_sitter::Node;

use super::limits::MAX_ALTERNATIVES;

/// Known literal values of shell variables at the point a word is built
/// (argument constant propagation, R01 1.2). Only `$NAME` / `${NAME}` are
/// substituted; a quoted expansion always, an unquoted one only when the
/// value is non-empty and holds no IFS, glob, extglob or backslash
/// character (it then expands to exactly one field, never globbed).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Consts<'a> {
    /// Name -> literal value.
    pub map: &'a HashMap<String, String>,
    /// Assignment value / env-prefix context: no field splitting and no
    /// pathname expansion, so any value is substituted.
    pub no_split: bool,
}

/// Can an UNQUOTED expansion with value `v` be replaced by the literal `v`?
fn unquoted_safe(v: &str) -> bool {
    !v.is_empty() && !v.contains([' ', '\t', '\n', '*', '?', '[', '\\', '('])
}

/// The value of `n` when it is exactly `$NAME` / `${NAME}` with a known
/// literal NAME that may be substituted in this quoting context.
fn resolve_simple(n: Node<'_>, src: &str, cx: Option<Consts<'_>>, quoted: bool) -> Option<String> {
    let cx = cx?;
    if !matches!(n.kind(), "simple_expansion" | "expansion") {
        return None;
    }
    let mut c = n.walk();
    let name_node = n
        .named_children(&mut c)
        .find(|k| k.kind() == "variable_name")?;
    let name = text(name_node, src);
    let t = text(n, src);
    if t != format!("${name}") && t != format!("${{{name}}}") {
        return None;
    }
    let v = cx.map.get(name)?;
    if quoted || cx.no_split || unquoted_safe(v) {
        Some(v.clone())
    } else {
        None
    }
}

/// One piece of a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Literal text (quotes and escapes removed).
    Lit(String),
    /// `$X` / `${X…}` (name; `@`, `1`, … for special / positional).
    Var(String),
    /// `$( )` / backticks (the inner command is analyzed separately).
    CmdSubst,
    /// `$(( ))` / `$[ ]`.
    Arith,
    /// Unquoted glob text (`*`, `?`, `[..]`).
    Glob(String),
    /// Unquoted tilde prefix: a leading `~` / `~user` (`~+`, `~-`), or a
    /// `~user` directly after an unquoted `=` / `:` (`a=~root/x`). A named
    /// one (`Some`) is a directory only known at run time (`~sys` is
    /// `/dev` on Debian / Ubuntu); `None` is the home directory.
    Tilde(Option<String>),
    /// Brace expansion: the whole word's literal alternatives (bash
    /// expansions plus the literal dash reading).
    Brace(Vec<String>),
    /// A literal whose value differs between dash and bash (`$'…'`,
    /// `$"…"`): every reading (deviation from R01 §1.2, which folds this
    /// into `Brace`).
    Choice(Vec<String>),
    /// Anything else expanded at run time (process substitution, arrays, …).
    Other,
}

/// A shell word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The pieces, in order.
    pub parts: Vec<Part>,
    /// Source text of the word.
    pub raw: String,
    /// Any part of the word was quoted or escaped.
    pub quoted: bool,
}

impl Word {
    /// A fully literal word.
    pub fn lit(s: &str) -> Self {
        Self {
            parts: vec![Part::Lit(s.to_string())],
            raw: s.to_string(),
            quoted: false,
        }
    }

    /// A word whose value is only known at run time (e.g. an `xargs` item).
    pub fn runtime(raw: &str) -> Self {
        Self {
            parts: vec![Part::Other],
            raw: raw.to_string(),
            quoted: false,
        }
    }

    /// The literal value when every part is literal.
    pub fn literal(&self) -> Option<String> {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                _ => return None,
            }
        }
        Some(out)
    }

    /// True when the value is not a single known literal.
    pub fn is_dynamic(&self) -> bool {
        self.literal().is_none()
    }

    /// The literal text before the first non-literal part.
    pub fn literal_prefix(&self) -> String {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                _ => break,
            }
        }
        out
    }

    /// Every literal value the word can take (brace / dash-vs-bash
    /// alternatives), capped at 64. `None` when a part is only known at
    /// run time (variable, substitution, glob, tilde).
    pub fn alternatives(&self) -> Option<Vec<String>> {
        let mut acc: Vec<String> = vec![String::new()];
        for p in &self.parts {
            let opts: Vec<String> = match p {
                Part::Lit(s) => vec![s.clone()],
                Part::Brace(v) | Part::Choice(v) => v.clone(),
                _ => return None,
            };
            let mut next = Vec::new();
            for a in &acc {
                for o in &opts {
                    if next.len() >= MAX_ALTERNATIVES {
                        return None;
                    }
                    next.push(format!("{a}{o}"));
                }
            }
            acc = next;
        }
        acc.dedup();
        Some(acc)
    }

    /// True when a part expands at run time to an unknown value (variable,
    /// substitution, arithmetic, tilde, other) — globs / braces excluded.
    pub fn has_runtime_part(&self) -> bool {
        self.parts.iter().any(|p| {
            matches!(
                p,
                Part::Var(_) | Part::CmdSubst | Part::Arith | Part::Tilde(_) | Part::Other
            )
        })
    }

    /// True when an unquoted glob part is present.
    pub fn has_glob(&self) -> bool {
        self.parts.iter().any(|p| matches!(p, Part::Glob(_)))
    }

    /// Every string the word may stand for, in the form today's (v1)
    /// checks expect: literal alternatives as-is; otherwise one rendering
    /// where every run-time part is `*` (it may match anything) and globs /
    /// tildes keep their text. Each value is paired with "dynamic".
    pub fn v1_values(&self) -> Vec<(String, bool)> {
        if let Some(l) = self.literal() {
            return vec![(l, false)];
        }
        if let Some(alts) = self.alternatives() {
            return alts.into_iter().map(|a| (a, true)).collect();
        }
        let mut s = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(l) => s.push_str(l),
                Part::Glob(g) => s.push_str(g),
                Part::Tilde(None) => s.push('~'),
                Part::Tilde(Some(u)) => {
                    s.push('~');
                    s.push_str(u);
                }
                Part::Brace(v) | Part::Choice(v) => s.push_str(v.first().map_or("*", |x| x)),
                Part::Var(_) | Part::CmdSubst | Part::Arith | Part::Other => s.push('*'),
            }
        }
        vec![(s, true)]
    }

    /// Display form for facts: the literal value, else the raw text.
    pub fn display(&self) -> String {
        self.literal().unwrap_or_else(|| self.raw.clone())
    }
}

/// One character of a word before part assembly.
#[derive(Debug, Clone)]
enum Ch {
    /// Unquoted, still special (glob / brace / tilde may apply).
    U(char),
    /// Quoted or escaped literal.
    Q(char),
    /// A run-time / alternative part.
    P(Part),
}

/// Build one word from adjacent nodes `nodes` of `src`.
pub(crate) fn build_word(nodes: &[Node<'_>], src: &str) -> Word {
    build_word_with(nodes, src, None)
}

/// [`build_word`] with constant propagation (`cx`).
pub(crate) fn build_word_with(nodes: &[Node<'_>], src: &str, cx: Option<Consts<'_>>) -> Word {
    build(nodes, src, cx, false)
}

/// The VALUE of an assignment (`X=VALUE`, an env prefix, `export X=…`):
/// like [`build_word_with`], but a `~` after an unquoted `:` is
/// tilde-expanded too (dash and bash: `PATH=/x:~/bin`).
pub(crate) fn build_value_word(nodes: &[Node<'_>], src: &str, cx: Option<Consts<'_>>) -> Word {
    build(nodes, src, cx, true)
}

fn build(nodes: &[Node<'_>], src: &str, cx: Option<Consts<'_>>, value: bool) -> Word {
    let raw = match (nodes.first(), nodes.last()) {
        (Some(a), Some(b)) => src.get(a.start_byte()..b.end_byte()).unwrap_or(""),
        _ => "",
    };
    let mut chs: Vec<Ch> = Vec::new();
    let mut quoted = false;
    push_seq(nodes, src, &mut chs, &mut quoted, 0, cx);
    assemble(chs, raw, quoted, value)
}

/// Push adjacent nodes. tree-sitter splits bash's `$"…"` (a translated
/// string; dash: a literal `$` then a quoted string) into an anonymous `$`
/// plus a `string`: both readings are kept.
fn push_seq(
    nodes: &[Node<'_>],
    src: &str,
    out: &mut Vec<Ch>,
    quoted: &mut bool,
    depth: usize,
    cx: Option<Consts<'_>>,
) {
    let mut i = 0;
    while i < nodes.len() {
        let n = nodes[i];
        if n.kind() == "$" && text(n, src) == "$" {
            if let Some(next) = nodes.get(i + 1).filter(|x| x.start_byte() == n.end_byte()) {
                // The string may also open the next concatenation.
                let (string, rest): (Option<Node<'_>>, Vec<Node<'_>>) = match next.kind() {
                    "string" => (Some(*next), Vec::new()),
                    "concatenation" => {
                        let mut c = next.walk();
                        let kids: Vec<Node<'_>> = next.children(&mut c).collect();
                        match kids.split_first() {
                            Some((f, r)) if f.kind() == "string" => (Some(*f), r.to_vec()),
                            _ => (None, Vec::new()),
                        }
                    }
                    _ => (None, Vec::new()),
                };
                if let Some(st) = string {
                    *quoted = true;
                    let mut inner: Vec<Ch> = Vec::new();
                    push_string(st, src, &mut inner, cx);
                    match chs_literal(&inner) {
                        Some(l) => out.push(Ch::P(Part::Choice(vec![l.clone(), format!("${l}")]))),
                        None => out.push(Ch::P(Part::Other)),
                    }
                    push_seq(&rest, src, out, quoted, depth + 1, cx);
                    i += 2;
                    continue;
                }
            }
        }
        push_node(n, src, out, quoted, depth, cx);
        i += 1;
    }
}

fn text<'s>(n: Node<'_>, src: &'s str) -> &'s str {
    src.get(n.start_byte()..n.end_byte()).unwrap_or("")
}

/// Lex unquoted word text: `\x` escapes, `\<newline>` removal.
///
/// tree-sitter leaves some substitutions unparsed inside word text
/// (`${x:-`cmd`}`): an unescaped backtick pair is a command substitution,
/// and an unescaped `$` that starts an expansion is a run-time part.
fn push_unquoted(t: &str, out: &mut Vec<Ch>, quoted: &mut bool) {
    let chars: Vec<char> = t.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            match chars.get(i + 1).copied() {
                Some('\n') => {}
                Some(x) => {
                    *quoted = true;
                    out.push(Ch::Q(x));
                }
                None => out.push(Ch::Q('\\')),
            }
            i += 2;
            continue;
        }
        if let Some(next) = lexical_expansion(&chars, i, out) {
            i = next;
            continue;
        }
        out.push(Ch::U(c));
        i += 1;
    }
}

/// An unparsed backtick substitution or `$`-expansion starting at
/// `chars[i]`: push the run-time part, return the index after it.
fn lexical_expansion(chars: &[char], i: usize, out: &mut Vec<Ch>) -> Option<usize> {
    match chars.get(i).copied()? {
        '`' => {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '`' {
                j += if chars[j] == '\\' { 2 } else { 1 };
            }
            out.push(Ch::P(Part::CmdSubst));
            Some((j + 1).min(chars.len()))
        }
        '$' => {
            let n = chars.get(i + 1).copied()?;
            if n.is_ascii_alphanumeric() || "_@*#?$!-{(".contains(n) {
                // Treat the rest of the text as run-time (conservative).
                out.push(Ch::P(if n == '(' {
                    Part::CmdSubst
                } else {
                    Part::Other
                }));
                Some(chars.len())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Lex double-quoted text: only `\$ \` \" \\ \<newline>` are escapes.
/// Unparsed backticks / `$`-expansions become run-time parts (see
/// [`push_unquoted`]).
fn push_dquoted(t: &str, out: &mut Vec<Ch>) {
    let chars: Vec<char> = t.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            match chars.get(i + 1).copied() {
                Some('\n') => i += 2,
                Some(x @ ('$' | '`' | '"' | '\\')) => {
                    out.push(Ch::Q(x));
                    i += 2;
                }
                _ => {
                    out.push(Ch::Q('\\'));
                    i += 1;
                }
            }
            continue;
        }
        if let Some(next) = lexical_expansion(&chars, i, out) {
            i = next;
            continue;
        }
        out.push(Ch::Q(c));
        i += 1;
    }
}

const EXPANSION_KINDS: &[&str] = &[
    "simple_expansion",
    "expansion",
    "command_substitution",
    "arithmetic_expansion",
    "process_substitution",
];

fn expansion_part(n: Node<'_>, src: &str) -> Part {
    match n.kind() {
        "simple_expansion" | "expansion" => {
            let mut name = String::from("?");
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                if matches!(ch.kind(), "variable_name" | "special_variable_name") {
                    name = text(ch, src).to_string();
                    break;
                }
            }
            Part::Var(name)
        }
        "command_substitution" => Part::CmdSubst,
        "arithmetic_expansion" => Part::Arith,
        _ => Part::Other,
    }
}

fn push_node(
    n: Node<'_>,
    src: &str,
    out: &mut Vec<Ch>,
    quoted: &mut bool,
    depth: usize,
    cx: Option<Consts<'_>>,
) {
    if depth > 64 {
        out.push(Ch::P(Part::Other));
        return;
    }
    match n.kind() {
        "word"
        | "number"
        | "extglob_pattern"
        | "brace_expression"
        | "special_variable_name"
        | "variable_name" => push_unquoted(text(n, src), out, quoted),
        "command_name" | "concatenation" => {
            let mut c = n.walk();
            let kids: Vec<Node<'_>> = n.children(&mut c).collect();
            push_seq(&kids, src, out, quoted, depth + 1, cx);
        }
        "raw_string" => {
            *quoted = true;
            let t = text(n, src);
            let inner = t
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(t);
            out.extend(inner.chars().map(Ch::Q));
        }
        "string" => {
            *quoted = true;
            push_string(n, src, out, cx);
        }
        "ansi_c_string" => {
            *quoted = true;
            let t = text(n, src);
            let inner = t
                .strip_prefix("$'")
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(t);
            let bash = decode_ansi_c(inner);
            let dash = format!("${inner}");
            out.push(Ch::P(Part::Choice(vec![bash, dash])));
        }
        "translated_string" => {
            *quoted = true;
            let mut inner: Vec<Ch> = Vec::new();
            let mut c = n.walk();
            for k in n.named_children(&mut c) {
                push_node(k, src, &mut inner, quoted, depth + 1, cx);
            }
            match chs_literal(&inner) {
                Some(l) => out.push(Ch::P(Part::Choice(vec![l.clone(), format!("${l}")]))),
                None => out.push(Ch::P(Part::Other)),
            }
        }
        k if EXPANSION_KINDS.contains(&k) => match resolve_simple(n, src, cx, false) {
            // The value is final text: no brace / tilde / glob applies.
            Some(v) => out.extend(v.chars().map(Ch::Q)),
            None => out.push(Ch::P(expansion_part(n, src))),
        },
        // A lone `$` is literal; tree-sitter folds `$$` (the PID) into one
        // anonymous `$` token. A `$` that the source continues with a name
        // or special character (tree-sitter sometimes ends a concatenation
        // there and glues `X/x` on as the next node) is an expansion.
        "$" => match text(n, src) {
            "$" if src
                .get(n.end_byte()..)
                .and_then(|r| r.chars().next())
                .is_some_and(|c| c.is_ascii_alphanumeric() || "_@*#?$!-{(".contains(c)) =>
            {
                out.push(Ch::P(Part::Other));
            }
            "$" => out.push(Ch::Q('$')),
            "$$" => out.push(Ch::P(Part::Var("$".to_string()))),
            _ => out.push(Ch::P(Part::Other)),
        },
        _ => out.push(Ch::P(Part::Other)),
    }
}

/// Double-quoted string: literal gaps between expansion children are
/// lexed with double-quote escape rules; each expansion child is a part.
fn push_string(n: Node<'_>, src: &str, out: &mut Vec<Ch>, cx: Option<Consts<'_>>) {
    let start = n.start_byte() + 1;
    let end = n.end_byte().saturating_sub(1).max(start);
    let mut cursor = start;
    let mut c = n.walk();
    let kids: Vec<Node<'_>> = n.named_children(&mut c).collect();
    for k in kids {
        if !EXPANSION_KINDS.contains(&k.kind()) {
            continue;
        }
        // tree-sitter sometimes folds preceding blanks into the `$(` token:
        // the expansion really starts at its first `$` / backtick.
        let kt = text(k, src);
        let off = kt.find(['$', '`']).unwrap_or(0);
        let real = k.start_byte() + off;
        if real > cursor {
            push_dquoted(src.get(cursor..real).unwrap_or(""), out);
        }
        match resolve_simple(k, src, cx, true) {
            Some(v) => out.extend(v.chars().map(Ch::Q)),
            None => out.push(Ch::P(expansion_part(k, src))),
        }
        cursor = k.end_byte().max(cursor);
    }
    if end > cursor {
        push_dquoted(src.get(cursor..end).unwrap_or(""), out);
    }
}

fn chs_literal(chs: &[Ch]) -> Option<String> {
    let mut s = String::new();
    for c in chs {
        match c {
            Ch::U(x) | Ch::Q(x) => s.push(*x),
            Ch::P(_) => return None,
        }
    }
    Some(s)
}

/// Decode a bash ANSI-C `$'…'` body.
pub(crate) fn decode_ansi_c(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' || i + 1 >= chars.len() {
            out.push(c);
            i += 1;
            continue;
        }
        let e = chars[i + 1];
        i += 2;
        match e {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'e' | 'E' => out.push('\x1b'),
            'f' => out.push('\x0c'),
            'v' => out.push('\x0b'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            '?' => out.push('?'),
            'x' | 'u' | 'U' => {
                let max = match e {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut v: u32 = 0;
                let mut n = 0;
                while n < max && i < chars.len() && chars[i].is_ascii_hexdigit() {
                    v = v * 16 + chars[i].to_digit(16).unwrap_or(0);
                    i += 1;
                    n += 1;
                }
                if n == 0 {
                    out.push('\\');
                    out.push(e);
                } else if let Some(ch) = char::from_u32(v) {
                    out.push(ch);
                }
            }
            '0'..='7' => {
                let mut v: u32 = e.to_digit(8).unwrap_or(0);
                let mut n = 1;
                while n < 3 && i < chars.len() && chars[i].is_digit(8) {
                    v = v * 8 + chars[i].to_digit(8).unwrap_or(0);
                    i += 1;
                    n += 1;
                }
                if let Some(ch) = char::from_u32(v) {
                    out.push(ch);
                }
            }
            'c' => {
                if i < chars.len() {
                    let x = chars[i] as u32 & 0x1f;
                    if let Some(ch) = char::from_u32(x) {
                        out.push(ch);
                    }
                    i += 1;
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// Assemble characters into parts: tilde, brace expansion, globs.
fn assemble(chs: Vec<Ch>, raw: &str, quoted: bool, value: bool) -> Word {
    let mut chs = chs;
    let mut parts: Vec<Part> = Vec::new();
    // Tilde prefix: unquoted `~` then unquoted name chars up to `/`.
    if matches!(chs.first(), Some(Ch::U('~'))) {
        let mut j = 1;
        let mut name = String::new();
        let mut ok = true;
        while j < chs.len() {
            match &chs[j] {
                Ch::U('/') => break,
                Ch::U(c) if tilde_name_char(*c) => {
                    name.push(*c);
                }
                _ => {
                    ok = false;
                    break;
                }
            }
            j += 1;
        }
        if ok {
            parts.push(Part::Tilde(if name.is_empty() { None } else { Some(name) }));
            chs.drain(..j);
        } else if !name.is_empty() {
            // `~sys:x`, `~root"x"`: bash may end the name at the `:`; the
            // home directory of a named user is never a known location.
            parts.push(Part::Tilde(Some(name)));
            chs.drain(..j);
        } else {
            // `~:x`, `~$y`, … : bash may still expand the `~` (observed:
            // `~:%` → `$HOME:%`); never a known literal.
            parts.push(Part::Tilde(None));
            chs.drain(..1);
        }
    }
    mark_inner_named_tildes(&mut chs);
    mark_assignment_tildes(&mut chs, value);
    if let Some(expansions) = brace_expand(&chs) {
        match expansions {
            Some(list) => {
                let literal = chs_render(&chs);
                let mut alts: Vec<String> = Vec::new();
                let mut all_static = literal.is_some();
                for e in &list {
                    match chs_render(e) {
                        Some(s) => {
                            if !alts.contains(&s) {
                                alts.push(s);
                            }
                        }
                        None => all_static = false,
                    }
                }
                if let (true, Some(l)) = (all_static, literal) {
                    if !alts.contains(&l) {
                        alts.push(l);
                    }
                    parts.push(Part::Brace(alts));
                } else {
                    parts.extend(to_parts(&chs));
                    parts.push(Part::Other);
                }
            }
            None => {
                parts.extend(to_parts(&chs));
                parts.push(Part::Other);
            }
        }
    } else {
        parts.extend(to_parts(&chs));
    }
    if parts.is_empty() {
        parts.push(Part::Lit(String::new()));
    }
    Word {
        parts: merge_lits(parts),
        raw: raw.to_string(),
        quoted,
    }
}

/// A tilde-prefix name character (`~user`, `~+`, `~-`).
fn tilde_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+')
}

/// Replace every unquoted `~NAME` (non-empty NAME) that directly follows
/// an unquoted `=` or `:` with a run-time [`Part::Tilde`]. bash
/// tilde-expands such a tilde in an assignment-like word (`a=~root/x`,
/// `a=/x:~root`); `--opt=~u` and `x:~u` are taken the same way, which over-
/// approximates (and matches today's refusal of every tilde). A plain `~`
/// there is [`mark_assignment_tildes`]' business.
fn mark_inner_named_tildes(chs: &mut Vec<Ch>) {
    let mut k = 1;
    while k < chs.len() {
        let after_sep = matches!(chs.get(k - 1), Some(Ch::U('=' | ':')));
        if !(after_sep && matches!(chs.get(k), Some(Ch::U('~')))) {
            k += 1;
            continue;
        }
        let mut j = k + 1;
        let mut name = String::new();
        while let Some(Ch::U(c)) = chs.get(j) {
            if !tilde_name_char(*c) {
                break;
            }
            name.push(*c);
            j += 1;
        }
        if name.is_empty() {
            k += 1;
            continue;
        }
        chs.splice(k..j, [Ch::P(Part::Tilde(Some(name)))]);
        k += 1;
    }
}

/// A plain `~` that bash expands to `$HOME` inside a word: in an
/// assignment-like ARGUMENT (`NAME=…`, unquoted name and `=`) directly
/// after that first `=` or after a later unquoted `:` (`a=~/x`,
/// `a=x:~/y`; dash leaves arguments alone), and in an assignment VALUE
/// after an unquoted `:` (both shells; a leading one is handled by the
/// caller). Such a `~` becomes a run-time [`Part::Tilde`] `None`: the word
/// is no longer a known literal (its path facts still read `~`, the
/// home-directory relaxation). A `~` followed by anything but `/`, `:` or
/// the end of the word is not expanded.
fn mark_assignment_tildes(chs: &mut [Ch], value: bool) {
    let start = if value {
        0
    } else {
        let mut i = 0;
        while let Some(Ch::U(c)) = chs.get(i) {
            let ok = c.is_ascii_alphabetic() || *c == '_' || (i > 0 && c.is_ascii_digit());
            if !ok {
                break;
            }
            i += 1;
        }
        if i == 0 || !matches!(chs.get(i), Some(Ch::U('='))) {
            return;
        }
        i + 1
    };
    for k in start..chs.len() {
        let lead = !value && k == start;
        let after_colon = k > 0 && matches!(chs.get(k - 1), Some(Ch::U(':')));
        if !(lead || after_colon) || !matches!(chs.get(k), Some(Ch::U('~'))) {
            continue;
        }
        if matches!(chs.get(k + 1), None | Some(Ch::U('/' | ':'))) {
            chs[k] = Ch::P(Part::Tilde(None));
        }
    }
}

fn merge_lits(parts: Vec<Part>) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    for p in parts {
        if let (Some(Part::Lit(prev)), Part::Lit(s)) = (out.last_mut(), &p) {
            prev.push_str(s);
            continue;
        }
        out.push(p);
    }
    out
}

/// Render a char sequence as text (no run-time parts allowed).
fn chs_render(chs: &[Ch]) -> Option<String> {
    chs_literal(chs)
}

/// Convert chars to parts (globs split out).
fn to_parts(chs: &[Ch]) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    while i < chs.len() {
        match &chs[i] {
            Ch::U(c @ ('*' | '?')) => {
                if !lit.is_empty() {
                    out.push(Part::Lit(std::mem::take(&mut lit)));
                }
                out.push(Part::Glob(c.to_string()));
            }
            Ch::U('[') => {
                if !lit.is_empty() {
                    out.push(Part::Lit(std::mem::take(&mut lit)));
                }
                let mut g = String::from("[");
                let mut j = i + 1;
                while j < chs.len() {
                    match &chs[j] {
                        Ch::U(']') => {
                            g.push(']');
                            break;
                        }
                        Ch::U(c) | Ch::Q(c) => g.push(*c),
                        Ch::P(_) => g.push('*'),
                    }
                    j += 1;
                }
                if j < chs.len() {
                    i = j;
                }
                out.push(Part::Glob(g));
            }
            Ch::U(c) | Ch::Q(c) => lit.push(*c),
            Ch::P(p) => {
                if !lit.is_empty() {
                    out.push(Part::Lit(std::mem::take(&mut lit)));
                }
                out.push(p.clone());
            }
        }
        i += 1;
    }
    if !lit.is_empty() {
        out.push(Part::Lit(lit));
    }
    out
}

/// Bash brace expansion over `chs`. `None` = no brace expression present;
/// `Some(None)` = present but not expandable within the cap (caller marks
/// the word dynamic); `Some(Some(list))` = the expansions.
fn brace_expand(chs: &[Ch]) -> Option<Option<Vec<Vec<Ch>>>> {
    let (open, close, items) = find_brace(chs)?;
    let pre = &chs[..open];
    let post = &chs[close + 1..];
    let mut out: Vec<Vec<Ch>> = Vec::new();
    for item in items {
        let mut v: Vec<Ch> = pre.to_vec();
        v.extend(item);
        v.extend(post.iter().cloned());
        match brace_expand(&v) {
            None => out.push(v),
            Some(Some(more)) => out.extend(more),
            Some(None) => return Some(None),
        }
        if out.len() > MAX_ALTERNATIVES {
            return Some(None);
        }
    }
    Some(Some(out))
}

/// Find the first expandable `{…}`: returns (open, close, alternatives).
fn find_brace(chs: &[Ch]) -> Option<(usize, usize, Vec<Vec<Ch>>)> {
    for open in 0..chs.len() {
        if !matches!(chs[open], Ch::U('{')) {
            continue;
        }
        // `${` is a parameter expansion, not a brace.
        if open > 0 && matches!(chs[open - 1], Ch::U('$')) {
            continue;
        }
        let mut depth = 0usize;
        let mut commas: Vec<usize> = Vec::new();
        let mut close = None;
        for (j, c) in chs.iter().enumerate().skip(open + 1) {
            match c {
                Ch::U('{') => depth += 1,
                Ch::U('}') if depth == 0 => {
                    close = Some(j);
                    break;
                }
                Ch::U('}') => depth -= 1,
                Ch::U(',') if depth == 0 => commas.push(j),
                _ => {}
            }
        }
        let Some(close) = close else { continue };
        if !commas.is_empty() {
            let mut items = Vec::new();
            let mut s = open + 1;
            for c in commas.iter().copied().chain(std::iter::once(close)) {
                items.push(chs[s..c].to_vec());
                s = c + 1;
            }
            return Some((open, close, items));
        }
        if let Some(items) = sequence(&chs[open + 1..close]) {
            return Some((open, close, items));
        }
    }
    None
}

/// `{a..b[..step]}` sequence expansion (ints or single chars). All
/// arithmetic is done in `i128` (no overflow for any `i64` endpoints).
fn sequence(inner: &[Ch]) -> Option<Vec<Vec<Ch>>> {
    let s = chs_literal(inner)?;
    let parts: Vec<&str> = s.split("..").collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let step: i128 = match parts.get(2) {
        Some(x) => i128::from(x.parse::<i64>().ok()?).abs().max(1),
        None => 1,
    };
    let numeric = match (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
        (Ok(a), Ok(b)) => Some((i128::from(a), i128::from(b))),
        _ => None,
    };
    let (a, b, is_char) = match numeric {
        Some((a, b)) => (a, b, false),
        None => {
            let (ca, cb) = (single_char(parts[0])?, single_char(parts[1])?);
            (i128::from(u32::from(ca)), i128::from(u32::from(cb)), true)
        }
    };
    let n = ((a - b).abs() / step) + 1;
    if n > MAX_ALTERNATIVES as i128 {
        // Present but too long: report as an expansion that overflows.
        return Some(vec![Vec::new(); MAX_ALTERNATIVES + 1]);
    }
    let dir = if b >= a { step } else { -step };
    let mut v = Vec::new();
    let mut x = a;
    for _ in 0..n {
        if is_char {
            let c = char::from_u32(u32::try_from(x).ok()?)?;
            v.push(vec![Ch::Q(c)]);
        } else {
            v.push(x.to_string().chars().map(Ch::Q).collect());
        }
        x += dir;
    }
    Some(v)
}

fn single_char(s: &str) -> Option<char> {
    let mut it = s.chars();
    let c = it.next()?;
    if it.next().is_none() && c.is_ascii_alphabetic() {
        Some(c)
    } else {
        None
    }
}
