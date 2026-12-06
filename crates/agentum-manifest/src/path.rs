//! JSON-pointer (RFC 6901) construction helper for [`ValidationIssue::path`].
//!
//! Centralised so the 25-rule dispatch table doesn't reproduce escaping
//! logic per call site. Rule 27 (`JsonPointerEscapingInconsistent`) is the
//! eventual sanity check for the printer (Layer F); this helper at least
//! does the *write* side correctly.
//!
//! [`ValidationIssue::path`]: crate::ValidationIssue::path

/// Token for the manifest `spec` root. Spelled out to keep call sites
/// readable.
pub fn root_spec() -> &'static str {
    "spec"
}

/// Build a JSON-pointer from path tokens.
///
/// Each token is escaped per RFC 6901:
/// - `~` → `~0`
/// - `/` → `~1`
///
/// Tokens are joined with `/` and prefixed with `/`. An empty input returns
/// `""` (the document root).
pub fn ptr(tokens: &[&str]) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(tokens.iter().map(|s| s.len() + 1).sum());
    for tok in tokens {
        out.push('/');
        for c in tok.chars() {
            match c {
                '~' => out.push_str("~0"),
                '/' => out.push_str("~1"),
                _ => out.push(c),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_root() {
        assert_eq!(ptr(&[]), "");
    }

    #[test]
    fn simple_join() {
        assert_eq!(
            ptr(&["spec", "runtime", "binding_mode"]),
            "/spec/runtime/binding_mode"
        );
    }

    #[test]
    fn escapes_tilde_and_slash() {
        assert_eq!(ptr(&["a/b", "c~d"]), "/a~1b/c~0d");
    }
}
