//! R23 Verification 4: grep gates, as a test (no database, no network).
//!
//! 1. No regex in decision logic: no `regex::` / `Regex` in the shell
//!    analyzer, the describer, `agentum-policy-model`, `agentum-authz-core`
//!    and the policy validator; `agentum-llm-filter` has no `regex`
//!    dependency at all (Gate 3 was its last use).
//! 2. Gate 3 is gone: the identifiers of the retired argument rules
//!    (`ArgumentRule`, `ArgumentBlockRule`, `arg_rules`,
//!    `argument_blocklist`) appear in code only where the spec keeps them —
//!    the Gate-3 converter, the central bundle loader that ships the rows to
//!    pre-R23 engines until finalize, the device route that refuses them,
//!    and the readers that REPORT a row still setting them.
//! 3. No empty authorization context: no `json!({})` in the non-test code of
//!    the cloud gateway, the MCP gateway and the R22 proxy.
//!
//! Comments and `#[cfg(test)]` items are not code here: a comment may name a
//! retired thing to say it is retired, and a test may feed an old key to
//! prove it is ignored.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.rs` file under `rel` (a file or a directory), repo-relative.
fn rust_files(rel: &str) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    let root = repo();
    let start = root.join(rel);
    let mut out = Vec::new();
    if start.is_file() {
        out.push(rel.to_string());
    } else {
        assert!(start.is_dir(), "{rel} must exist");
        walk(&root, &start, &mut out);
    }
    out.sort();
    out
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Two views of a Rust source, char for char (newlines kept): `code` with
/// every comment blanked, and `shape` with comments AND string / char
/// literal contents blanked (for brace counting and attribute detection).
fn lex(src: &str) -> (String, String) {
    let chars: Vec<char> = src.chars().collect();
    let mut code = String::with_capacity(src.len());
    let mut shape = String::with_capacity(src.len());
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let prev_ident = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                code.push(' ');
                shape.push(' ');
                i += 1;
            }
            continue;
        }
        if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    code.push_str("  ");
                    shape.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    code.push_str("  ");
                    shape.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    code.push(blank(chars[i]));
                    shape.push(blank(chars[i]));
                    i += 1;
                }
            }
            continue;
        }
        // Raw string: r"…", r#"…"#, br#"…"#.
        let is_ident = |ch: char| ch.is_alphanumeric() || ch == '_';
        let raw_prefix = !prev_ident || (chars[i - 1] == 'b' && (i < 2 || !is_ident(chars[i - 2])));
        if c == 'r' && raw_prefix {
            let mut k = i + 1;
            while chars.get(k) == Some(&'#') {
                k += 1;
            }
            if chars.get(k) == Some(&'"') {
                let hashes = k - i - 1;
                for &ch in &chars[i..=k] {
                    code.push(ch);
                    shape.push(ch);
                }
                i = k + 1;
                while i < chars.len() {
                    let closes =
                        chars[i] == '"' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#'));
                    if closes {
                        for &ch in &chars[i..=i + hashes] {
                            code.push(ch);
                            shape.push(ch);
                        }
                        i += hashes + 1;
                        break;
                    }
                    code.push(chars[i]);
                    shape.push(blank(chars[i]));
                    i += 1;
                }
                continue;
            }
        }
        if c == '"' {
            code.push(c);
            shape.push(c);
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' {
                    code.push(ch);
                    shape.push(' ');
                    if let Some(&esc) = chars.get(i + 1) {
                        code.push(esc);
                        shape.push(blank(esc));
                    }
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    code.push(ch);
                    shape.push(ch);
                    i += 1;
                    break;
                }
                code.push(ch);
                shape.push(blank(ch));
                i += 1;
            }
            continue;
        }
        // Char literal ('x', '\n', '\''); a lifetime ('a) is code.
        if c == '\'' {
            let len = if next == Some('\\') {
                (i + 3..chars.len().min(i + 12))
                    .find(|&k| chars[k] == '\'')
                    .map(|k| k - i + 1)
            } else if chars.get(i + 2) == Some(&'\'') {
                Some(3)
            } else {
                None
            };
            if let Some(len) = len {
                for (k, &ch) in chars[i..i + len].iter().enumerate() {
                    code.push(ch);
                    shape.push(if k == 0 || k == len - 1 { '\'' } else { ' ' });
                }
                i += len;
                continue;
            }
        }
        code.push(c);
        shape.push(c);
        i += 1;
    }
    (code, shape)
}

/// `#[cfg(test)]`, `#[cfg(all(test, unix))]`, … — not `#[cfg(not(test))]`.
fn is_test_cfg(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with("#[cfg(")
        && !compact.contains("not(test")
        && (compact.contains("(test)") || compact.contains("(test,") || compact.contains(",test"))
}

/// The code lines of a Rust source, 1-based: comments removed, and every
/// item under a test-only `#[cfg(…)]` (a test module or function) skipped
/// by brace depth (braces inside literals do not count).
fn code_lines(src: &str) -> Vec<(usize, String)> {
    let (code, shape) = lex(src);
    let mut out = Vec::new();
    let mut skip_next_item = false;
    let mut skipping = false;
    let mut depth: i64 = 0;
    for (i, (line, sline)) in code.lines().zip(shape.lines()).enumerate() {
        let trimmed = sline.trim();
        if !skipping && is_test_cfg(trimmed) {
            skip_next_item = true;
            continue;
        }
        if skip_next_item && !trimmed.is_empty() && !trimmed.starts_with("#[") {
            skip_next_item = false;
            skipping = true;
            depth = 0;
        }
        if skipping {
            depth += sline.matches('{').count() as i64 - sline.matches('}').count() as i64;
            if depth <= 0 && (sline.contains('}') || trimmed.ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        if !line.trim().is_empty() {
            out.push((i + 1, line.to_string()));
        }
    }
    out
}

/// `file:line: text` of every code line of `files` containing any needle.
fn hits(files: &[String], needles: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for file in files {
        for (n, line) in code_lines(&read(file)) {
            if needles.iter().any(|needle| line.contains(needle)) {
                out.push(format!("{file}:{n}: {}", line.trim()));
            }
        }
    }
    out
}

#[test]
fn code_lines_skips_comments_and_test_items() {
    let src = "fn a() { x(); } // ArgumentRule\n\
               /* ArgumentRule\n   still comment */ fn b() {}\n\
               #[cfg(test)]\nmod tests {\n    fn t() { ArgumentRule::compile(\"}\"); let c = '{'; }\n}\n\
               fn c() { ArgumentRule }\n\
               fn g<'a>(p: &'a str) { let s = \"/etc/*\"; let u = \"https://x\"; }\n\
               #[cfg(test)]\nfn only_in_tests() {\n    ArgumentRule\n}\n\
               #[cfg(all(test, unix))]\nmod unix_tests {\n    ArgumentRule\n}\n\
               #[cfg(not(test))]\nfn not_in_tests() { ArgumentRule }\n\
               fn d() { r#\"{ ArgumentRule\"# }\n";
    let lines: Vec<String> = code_lines(src).into_iter().map(|(_, l)| l).collect();
    let joined = lines.join("\n");
    // `fn c`, `not_in_tests` and the raw string in `fn d` (string contents
    // are code here).
    assert_eq!(joined.matches("ArgumentRule").count(), 3, "{joined}");
    for f in [
        "fn b()",
        "fn c()",
        "fn g<'a>",
        "fn d()",
        "\"/etc/*\"",
        "\"https://x\"",
    ] {
        assert!(joined.contains(f), "{f} missing from {joined}");
    }
    assert!(!joined.contains("only_in_tests") && !joined.contains("fn t()"));
    assert!(!joined.contains("unix_tests") && joined.contains("not_in_tests"));
}

// ─── 1. No regex in decision logic ───────────────────────────────────────────

#[test]
fn no_regex_in_decision_logic() {
    let mut files = Vec::new();
    for rel in [
        "crates/agentum-llm-filter/src/shell_model",
        "crates/agentum-llm-filter/src/shell_parse",
        "crates/agentum-llm-filter/src/shell_parse.rs",
        "crates/agentum-llm-filter/src/shell_v2",
        "crates/agentum-llm-filter/src/describe.rs",
        "crates/agentum-policy-model/src",
        "crates/agentum-authz-core/src",
        "crates/agentum-authz/src/policy_validator.rs",
    ] {
        files.extend(rust_files(rel));
    }
    assert!(files.len() > 40, "scanned {} files", files.len());
    let found = hits(&files, &["regex::", "Regex::", "RegexSet", "use regex"]);
    assert!(
        found.is_empty(),
        "regex in decision logic:\n  {}",
        found.join("\n  ")
    );
}

#[test]
fn llm_filter_and_policy_crates_do_not_depend_on_regex() {
    for manifest in [
        "crates/agentum-llm-filter/Cargo.toml",
        "crates/agentum-policy-model/Cargo.toml",
        "crates/agentum-authz-core/Cargo.toml",
    ] {
        let text = read(manifest);
        let deps: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter(|l| {
                l.starts_with("regex ") || l.starts_with("regex=") || l.starts_with("regex.")
            })
            .collect();
        assert!(deps.is_empty(), "{manifest} depends on regex: {deps:?}");
    }
    let llm_filter: Vec<String> = rust_files("crates/agentum-llm-filter/src");
    let found = hits(
        &llm_filter,
        &["regex::", "Regex::new", "RegexSet", "use regex"],
    );
    assert!(
        found.is_empty(),
        "regex in agentum-llm-filter:\n  {}",
        found.join("\n  ")
    );
    assert!(
        !repo()
            .join("crates/agentum-llm-filter/src/arg_filter.rs")
            .exists(),
        "the Gate-3 module is deleted"
    );
}

// ─── 2. Gate 3 is gone ───────────────────────────────────────────────────────

/// Files whose CODE may still name the retired argument rules, and why.
const GATE3_ALLOWED: &[(&str, &str)] = &[
    (
        "crates/agentum-api/src/gate3_migration.rs",
        "the converter reads the rows it converts (§8.2)",
    ),
    (
        "crates/agentum-api/src/routes/policies.rs",
        "ships the unconverted rows to pre-R23 engines until finalize (§8.1, §8.3)",
    ),
    (
        "crates/agentum-api/src/routes/device.rs",
        "the device route refuses the retired fields and reports them (§8.1)",
    ),
    (
        "crates/agentum-gateway/src/device_policy_loader.rs",
        "reports a gateway row that still sets a retired column (§8.1)",
    ),
];

#[test]
fn gate3_identifiers_only_where_the_spec_keeps_them() {
    let mut files = Vec::new();
    for rel in ["crates", "agentum-cli/src"] {
        files.extend(
            rust_files(rel)
                .into_iter()
                .filter(|f| !f.contains("/tests/") && !f.contains("/benches/"))
                .filter(|f| !f.starts_with("crates/agentum-ebpf"))
                .filter(|f| !f.starts_with("crates/agentum-integration-tests/")),
        );
    }
    let allowed: Vec<&str> = GATE3_ALLOWED.iter().map(|(f, _)| *f).collect();
    let scanned: Vec<String> = files
        .into_iter()
        .filter(|f| !allowed.contains(&f.as_str()))
        .collect();
    assert!(scanned.len() > 500, "scanned {} files", scanned.len());
    let found = hits(
        &scanned,
        &[
            "ArgumentRule",
            "ArgumentBlockRule",
            "arg_rules",
            "argument_blocklist",
            "ArgRedactionEvent",
            "emit_arg_redaction",
            "with_arg_rules",
            "StreamArgBlock",
            "is_tool_allowed",
            "agentum_llm_filter::arg_filter",
        ],
    );
    assert!(
        found.is_empty(),
        "retired Gate-3 code outside the files that keep it:\n  {}",
        found.join("\n  ")
    );
    // The allow-list is not stale: each file still exists.
    for (file, why) in GATE3_ALLOWED {
        assert!(
            repo().join(file).is_file(),
            "{file} ({why}) is gone: drop it from the list"
        );
    }
}

#[test]
fn device_tool_policy_has_no_gate3_fields() {
    let code: Vec<String> = code_lines(&read("crates/agentum-core/src/models/device_policy.rs"))
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    assert!(
        code.len() > 20,
        "device_policy.rs code lines: {}",
        code.len()
    );
    for gone in [
        "ArgumentBlockRule",
        "BlockSeverity",
        "argument_blocklist",
        "fn is_tool_allowed",
    ] {
        assert!(
            !code.iter().any(|l| l.contains(gone)),
            "device_policy.rs still has {gone}"
        );
    }
}

// ─── 3. No empty authorization context on the cloud planes ───────────────────

/// Non-test `json!({})` that is not an authorization context.
const EMPTY_JSON_ALLOWED: &[(&str, &str)] = &[(
    "crates/agentum-mcp/src/stdio_wrapper.rs",
    "JSON-RPC params of `notifications/initialized` and `tools/list`",
)];

#[test]
fn no_empty_authorization_context_on_cloud_planes() {
    let mut files = Vec::new();
    for rel in [
        "crates/agentum-gateway/src",
        "crates/agentum-mcp/src",
        "crates/agentum-pdp/src/proxy.rs",
    ] {
        files.extend(rust_files(rel));
    }
    let allowed: Vec<&str> = EMPTY_JSON_ALLOWED.iter().map(|(f, _)| *f).collect();
    let scanned: Vec<String> = files
        .into_iter()
        .filter(|f| !allowed.contains(&f.as_str()))
        .collect();
    let found = hits(&scanned, &["json!({})"]);
    assert!(
        found.is_empty(),
        "an empty context on a cloud plane (build it with agentum_policy_model::context):\n  {}",
        found.join("\n  ")
    );
}
