//! tree-sitter front-end (R01 §1.1): parse with limits, fail closed on any
//! `ERROR` / `MISSING` node.

use std::time::Instant;

use tree_sitter::{Node, ParseOptions, Parser, Tree};

use super::validate::{self, Audit, Edit};
use super::{codes, AnalyzeOptions, Unanalyzable};

/// A successfully parsed script. `src` may differ from the input: unquoted
/// backslash-newline line continuations are removed first (tree-sitter
/// treats them as blanks, bash joins the words: `r\⏎m` is `rm`).
pub(crate) struct Parsed {
    pub src: String,
    pub tree: Tree,
}

/// Parse `cmd` under `opts`.
pub(crate) fn parse(cmd: &str, opts: &AnalyzeOptions) -> Result<Parsed, Unanalyzable> {
    if cmd.len() > opts.max_bytes {
        return Err(Unanalyzable::new(
            codes::TOO_LARGE,
            format!("command is {} bytes (max {})", cmd.len(), opts.max_bytes),
        ));
    }
    // C0 controls other than tab / newline (and DEL): tree-sitter treats
    // \v \f \r as blanks while bash keeps them inside words, so the two
    // would disagree on word boundaries.
    if cmd
        .chars()
        .any(|c| (c.is_control() && c != '\t' && c != '\n') || c == '\u{feff}')
    {
        return Err(Unanalyzable::new(
            codes::SYNTAX_ERROR,
            "control character in command",
        ));
    }
    let mut src = cmd.to_string();
    // One time budget for all passes together.
    let started = Instant::now();
    for _ in 0..MAX_PASSES {
        let tree = parse_once(&src, opts, started)?;
        let cuts = continuation_cuts(&src, &tree);
        if !cuts.is_empty() {
            let mut out = String::with_capacity(src.len());
            let mut last = 0;
            for c in cuts {
                out.push_str(src.get(last..c).unwrap_or(""));
                last = c + 2;
            }
            out.push_str(src.get(last..).unwrap_or(""));
            src = out;
            continue;
        }
        let root = tree.root_node();
        if root.has_error() {
            // `00<f` / `0<<E` confuse the grammar into an ERROR node; the IO
            // number rewrite may still produce a parseable script.
            let edits = validate::io_repairs(&src, &tree);
            if !edits.is_empty() {
                src = apply_edits(&src, &edits);
                continue;
            }
            return Err(Unanalyzable::new(
                codes::SYNTAX_ERROR,
                first_error(root).unwrap_or_else(|| "parse error".to_string()),
            ));
        }
        if root.descendant_count() > opts.max_nodes {
            return Err(Unanalyzable::new(
                codes::TOO_LARGE,
                format!("more than {} syntax nodes", opts.max_nodes),
            ));
        }
        match validate::audit(&src, &tree) {
            Audit::Ok => return Ok(Parsed { src, tree }),
            Audit::Repair(edits) => src = apply_edits(&src, &edits),
            Audit::Fatal(m) => return Err(Unanalyzable::new(codes::SYNTAX_ERROR, m)),
        }
    }
    Err(Unanalyzable::new(
        codes::SYNTAX_ERROR,
        "the parse could not be stabilised",
    ))
}

/// Re-parse passes (line continuations and [`validate`] repairs).
const MAX_PASSES: usize = 8;

fn apply_edits(src: &str, edits: &[Edit]) -> String {
    let mut out = String::with_capacity(src.len() + edits.len() * 2);
    let mut last = 0;
    for e in edits {
        if e.start < last || e.end < e.start {
            continue;
        }
        out.push_str(src.get(last..e.start).unwrap_or(""));
        out.push_str(&e.text);
        last = e.end;
    }
    out.push_str(src.get(last..).unwrap_or(""));
    out
}

fn parse_once(src: &str, opts: &AnalyzeOptions, started: Instant) -> Result<Tree, Unanalyzable> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|e| Unanalyzable::new(codes::SYNTAX_ERROR, format!("grammar: {e}")))?;
    let budget = opts.timeout_ms;
    // `>=`: a zero budget is spent before the first parse (fails closed).
    if started.elapsed().as_millis() >= u128::from(budget) {
        return Err(Unanalyzable::new(
            codes::PARSE_TIMEOUT,
            format!("parse exceeded {budget} ms"),
        ));
    }
    let mut timed_out = false;
    // tree-sitter 0.25: returning `true` cancels the parse.
    let mut progress = |_: &tree_sitter::ParseState| -> bool {
        if started.elapsed().as_millis() >= u128::from(budget) {
            timed_out = true;
            true
        } else {
            false
        }
    };
    let bytes = src.as_bytes();
    let mut input =
        |offset: usize, _: tree_sitter::Point| -> &[u8] { bytes.get(offset..).unwrap_or(&[]) };
    let tree = parser.parse_with_options(
        &mut input,
        None,
        Some(ParseOptions::new().progress_callback(&mut progress)),
    );
    match tree {
        Some(t) => Ok(t),
        None if timed_out => Err(Unanalyzable::new(
            codes::PARSE_TIMEOUT,
            format!("parse exceeded {budget} ms"),
        )),
        None => Err(Unanalyzable::new(codes::SYNTAX_ERROR, "parser failed")),
    }
}

/// Byte offsets of `\` in removable `\⏎` pairs: an odd run of backslashes
/// before a newline, not inside single quotes / comments / heredoc bodies /
/// `$'…'` (kept literally there) nor inside double quotes (the word lexer
/// removes those itself).
fn continuation_cuts(src: &str, tree: &Tree) -> Vec<usize> {
    let bytes = src.as_bytes();
    let root = tree.root_node();
    let mut cuts = Vec::new();
    let mut run = 0usize;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\\' {
            run += 1;
            continue;
        }
        if *b == b'\n' && run % 2 == 1 {
            let at = i - 1;
            if removable(root, at) {
                cuts.push(at);
            }
        }
        run = 0;
    }
    cuts
}

const KEEP_KINDS: &[&str] = &[
    "raw_string",
    "comment",
    "heredoc_body",
    "heredoc_content",
    "ansi_c_string",
    "string",
    "string_content",
    "translated_string",
];

fn removable(root: Node<'_>, at: usize) -> bool {
    let mut n = root.descendant_for_byte_range(at, at + 1);
    while let Some(node) = n {
        if KEEP_KINDS.contains(&node.kind()) {
            return false;
        }
        // A heredoc body is the tail of its heredoc_redirect.
        if node.kind() == "heredoc_redirect" {
            let mut c = node.walk();
            let body_start = node
                .children(&mut c)
                .find(|k| k.kind() == "heredoc_body" || k.kind() == "heredoc_end")
                .map(|k| k.start_byte());
            if body_start.is_some_and(|s| at >= s) {
                return false;
            }
        }
        n = node.parent();
    }
    true
}

fn first_error(root: Node<'_>) -> Option<String> {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() {
            return Some(format!("syntax error at byte {}", n.start_byte()));
        }
        if n.is_missing() {
            return Some(format!("missing `{}` at byte {}", n.kind(), n.start_byte()));
        }
        if n.has_error() {
            stack.extend(n.children(&mut cursor));
        }
    }
    None
}
