//! ENG-1: the public, versioned JSON Schema for [`EnforcementBundle`].
//!
//! `EnforcementBundle` is the contract the open-source Lupid/Agentum engine
//! enforces from — the central plane pushes it, the PDP evaluates from it.
//! OSS users and third-party tooling need a documented, versioned schema for
//! it; this module is the single generator and the committed
//! `schemas/enforcement-bundle.v2.schema.json` file is the deliverable.
//!
//! v2 (R23): the Gate-3 `argument_blocklist` / `argument_blocklist_by_scope`
//! fields are gone (a central may still send them; they are ignored) and the
//! policy-model fields `policy_model_version`, `tool_descriptors`,
//! `schema_overlay` and `policy_validation` are new. The v1 file is kept,
//! frozen, for tooling that still reads it.
//!
//! The whole module is gated behind the `schema` feature so neither the hot
//! PDP build nor its foundational deps pull `schemars` in normally. Generate
//! / refresh the committed file via the drift-gate test:
//!
//! ```text
//! UPDATE_SCHEMA=1 cargo test -p agentum-pdp --features schema schema_gate
//! ```

use crate::state::EnforcementBundle;

/// Schema contract version. Bump when the public `EnforcementBundle` shape
/// changes in a way third-party tooling must notice; the committed file name
/// (`enforcement-bundle.v2.schema.json`) and the `$id` carry this.
pub const SCHEMA_VERSION: &str = "2";

/// Stable `$id` URL for the v2 contract (informational; need not resolve).
pub const SCHEMA_ID: &str = "https://schemas.lupid.dev/enforcement-bundle.v2.schema.json";

/// Human-readable schema title.
pub const SCHEMA_TITLE: &str = "Agentum EnforcementBundle (v2)";

/// Generate the public `EnforcementBundle` JSON Schema as a pretty-printed
/// string, post-processed to carry a stable top-level `$id` / `title` and a
/// `x-lupid-schema-version` note (schemars does not emit `$id` itself).
///
/// Returns an error string instead of panicking so the caller (test or future
/// CLI) decides how to surface a failure.
pub fn enforcement_bundle_schema_json() -> Result<String, String> {
    let schema = schemars::schema_for!(EnforcementBundle);
    let mut value = serde_json::to_value(&schema).map_err(|e| format!("serialize schema: {e}"))?;

    let obj = value
        .as_object_mut()
        .ok_or_else(|| "schema root is not a JSON object".to_string())?;
    // schemars emits `$schema` + `title` (from the type name) but no `$id`.
    // Stamp the stable public identifiers + a version note so the committed
    // file is self-describing for OSS consumers.
    obj.insert(
        "$id".to_string(),
        serde_json::Value::String(SCHEMA_ID.to_string()),
    );
    obj.insert(
        "title".to_string(),
        serde_json::Value::String(SCHEMA_TITLE.to_string()),
    );
    obj.insert(
        "x-lupid-schema-version".to_string(),
        serde_json::Value::String(SCHEMA_VERSION.to_string()),
    );

    let mut out = serde_json::to_string_pretty(&value).map_err(|e| format!("pretty-print: {e}"))?;
    // Trailing newline so the committed file is POSIX-clean and stable under
    // `git diff` / most editors.
    out.push('\n');
    Ok(out)
}
