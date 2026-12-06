//! YAML → [`crate::types::AgentManifest`] parser.
//!
//! Two surfaces:
//! - [`parse`] — pure `Result`, raising [`ParseError`] on syntax or
//!   envelope failures.
//!
//! Envelope checks (rules 1, 2) live here; the rich 27-rule semantic pass
//! is [`crate::validate::validate`]. The split mirrors `serde_yaml`'s own
//! shape — anything that would prevent us from producing a typed
//! [`AgentManifest`] at all is a hard fail, anything that's a semantic
//! issue over the typed manifest collects into `Vec<ValidationIssue>`.

use crate::error::ParseError;
use crate::types::AgentManifest;

/// Supported manifest schema versions. Currently `lupid.dev/v1`; minting a
/// new version is a deliberate breaking-change ritual (see
/// `.claude/plan/AGENT_MANIFEST_AND_REVISIONS.md` §Schema versioning).
pub const SUPPORTED_API_VERSIONS: &[&str] = &["lupid.dev/v1"];

/// Required `kind` value.
pub const REQUIRED_KIND: &str = "AgentManifest";

/// Parse a manifest YAML document into a typed [`AgentManifest`].
///
/// Envelope checks (rules 1, 2 from S2-D01):
/// - `apiVersion` must be in [`SUPPORTED_API_VERSIONS`].
/// - `kind` must equal [`REQUIRED_KIND`].
///
/// Syntax errors and unknown top-level fields surface as
/// [`ParseError::YamlSyntax`] from `serde_yaml`. The
/// `#[serde(deny_unknown_fields)]` attributes on the type tree mean a typo
/// like `spc:` is a parse-time error rather than a silent no-op.
pub fn parse(yaml: &str) -> Result<AgentManifest, ParseError> {
    let manifest: AgentManifest = serde_yaml::from_str(yaml)?;
    if !SUPPORTED_API_VERSIONS.contains(&manifest.api_version.as_str()) {
        return Err(ParseError::UnsupportedApiVersion(
            manifest.api_version.clone(),
        ));
    }
    if manifest.kind != REQUIRED_KIND {
        return Err(ParseError::UnsupportedKind(manifest.kind.clone()));
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN_MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
"#;

    #[test]
    fn parses_minimum_manifest() {
        let m = parse(MIN_MANIFEST).expect("min manifest must parse");
        assert_eq!(m.api_version, "lupid.dev/v1");
        assert_eq!(m.kind, "AgentManifest");
        assert_eq!(m.metadata.name, "demo");
        assert_eq!(m.spec.runtime.binding_mode, "orchestrator");
    }

    #[test]
    fn rejects_unknown_api_version() {
        let bad = MIN_MANIFEST.replace("lupid.dev/v1", "lupid.dev/v2");
        let err = parse(&bad).expect_err("unknown apiVersion must err");
        assert!(matches!(err, ParseError::UnsupportedApiVersion(_)));
    }

    #[test]
    fn rejects_wrong_kind() {
        let bad = MIN_MANIFEST.replace("AgentManifest", "PolicyBundle");
        let err = parse(&bad).expect_err("wrong kind must err");
        assert!(matches!(err, ParseError::UnsupportedKind(_)));
    }

    #[test]
    fn rejects_unknown_top_level_field() {
        let bad = format!("{MIN_MANIFEST}unexpected_field: true\n");
        let err = parse(&bad).expect_err("unknown field must err");
        assert!(matches!(err, ParseError::YamlSyntax(_)));
    }

    #[test]
    fn rejects_syntax_garbage() {
        let err = parse("not: valid: yaml: at: all:").expect_err("garbage must err");
        assert!(matches!(err, ParseError::YamlSyntax(_)));
    }
}
