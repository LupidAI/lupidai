//! Canonical Cedar printer.
//!
//! Takes a typed [`crate::types::AgentManifest`] + a [`PrinterVersion`] pin
//! and emits the canonical Cedar policy text for that manifest. Future
//! printer versions add new sibling modules (`v2`, `v3`, …) without
//! disturbing v1.

pub mod v1;

use crate::error::{PrintError, PrinterVersion};
use crate::types::AgentManifest;

/// Emit canonical Cedar text for the supplied manifest at the given printer
/// version.
///
/// Dispatches on `version`:
/// - [`PrinterVersion::V1`] → [`v1::emit`].
/// - anything else → [`PrintError::UnsupportedVersion`].
///
/// The output is byte-deterministic: same `manifest` + same `version` → same
/// byte output across processes, hosts, locales, and `RUST_HASH_SEED`.
pub fn emit_cedar(manifest: &AgentManifest, version: PrinterVersion) -> Result<String, PrintError> {
    match version {
        PrinterVersion::V1 => v1::emit(manifest),
        PrinterVersion(v) => Err(PrintError::UnsupportedVersion(v)),
    }
}

/// Emit ONLY the loadable Cedar **policy** text for the supplied manifest at
/// the given printer version (R72).
///
/// This is the parse-input counterpart to [`emit_cedar`]: the returned text
/// contains the `@advice`/`permit`/`forbid`/`when` statements with no
/// `#` header, no section separators, and no `entity ... {}` schema block, so
/// it satisfies `cedar_policy::PolicySet::from_str(&out).is_ok()` for any
/// valid manifest (a zero-capability manifest yields the empty PolicySet).
///
/// Use this for what gets stored in `cedar_policies` / shipped in the
/// enforcement bundle. Use [`emit_cedar`] (the combined doc) for
/// `manifest_hash` + the human-readable `/schema` preview — its byte shape is
/// the hash-chain contract and must stay stable.
///
/// Dispatches on `version`:
/// - [`PrinterVersion::V1`] → [`v1::emit_cedar_policies`].
/// - anything else → [`PrintError::UnsupportedVersion`].
pub fn emit_cedar_policies(
    manifest: &AgentManifest,
    version: PrinterVersion,
) -> Result<String, PrintError> {
    match version {
        PrinterVersion::V1 => v1::emit_cedar_policies(manifest),
        PrinterVersion(v) => Err(PrintError::UnsupportedVersion(v)),
    }
}
