//! ENG-1: drift gate for the public `EnforcementBundle` JSON Schema.
//!
//! The committed `schemas/enforcement-bundle.v2.schema.json` is the public
//! contract for the OSS engine. This test regenerates the schema from the live
//! `EnforcementBundle` type and compares it to the committed file:
//!
//! * On a match → pass.
//! * On a mismatch → fail with instructions to refresh with `UPDATE_SCHEMA=1`.
//! * With `UPDATE_SCHEMA=1` → write the freshly generated schema to disk so a
//!   deliberate shape change updates the contract in the same commit.
//!
//! Whole file is gated on `feature = "schema"` (the only configuration where
//! `schemars` and the derives exist). Without the feature the test crate is
//! empty and compiles to nothing.

#![cfg(feature = "schema")]

use std::path::PathBuf;

fn schema_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("enforcement-bundle.v2.schema.json")
}

#[test]
fn schema_gate_enforcement_bundle_matches_committed_file() {
    let generated = agentum_pdp::schema::enforcement_bundle_schema_json()
        .expect("generate EnforcementBundle JSON Schema");
    let path = schema_path();

    if std::env::var("UPDATE_SCHEMA").is_ok() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create schemas/ dir");
        }
        std::fs::write(&path, generated.as_bytes()).expect("write schema file");
        eprintln!("UPDATE_SCHEMA set — refreshed {}", path.display());
        return;
    }

    let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "could not read committed schema at {} ({e}). Run \
             `UPDATE_SCHEMA=1 cargo test -p agentum-pdp --features schema schema_gate` to create it.",
            path.display()
        )
    });

    assert_eq!(
        generated,
        committed,
        "EnforcementBundle JSON Schema drifted from the committed contract at {}. \
         If this change is intentional, refresh the public contract with \
         `UPDATE_SCHEMA=1 cargo test -p agentum-pdp --features schema schema_gate` \
         and commit the updated file.",
        path.display()
    );
}
