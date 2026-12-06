//! GitOps-style policy bundle puller.
//!
//! Fetches a compressed tarball from an HTTPS URL, verifies an optional
//! SHA-256 digest, decompresses it in memory, and exposes the bundle's
//! contents as in-memory [`BundleContents`].
//!
//! The bundle format is intentionally minimal:
//!
//! ```text
//! bundle.yaml          — required manifest (commit_sha, format_version)
//! policies/<uuid>.cedar  — one file per agent
//! mcp/<name>.yaml        — one file per MCP server (metadata only; no secrets)
//! ```
//!
//! Applying a bundle is the callers' responsibility; this crate only
//! pulls + parses.  See [`BundleContents::applier_inputs`] for the
//! bookkeeping surface a downstream applier needs.

pub mod manifest;
pub mod puller;
pub mod templates;

pub use manifest::{BundleManifest, McpCredentialManifest, McpServerManifest};
pub use puller::{
    parse_bundle, BundleContents, BundlePuller, BundleSource, HttpsBundlePuller, PullError,
};
pub use templates::{
    render_endpoint_default_policy, upgrade_legacy_endpoint_default, ENDPOINT_FLOOR_CODES,
};

/// Test-facing alias — integration tests in `tests/` import this rather
/// than re-declaring the helper locally so the round-trip crosses the
/// public API surface exactly like a real consumer.
pub use puller::parse_bundle as parse_bundle_for_tests;
