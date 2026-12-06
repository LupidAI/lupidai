//! `agentum-manifest` — Spec 2 manifest types, parser, validator, canonical printer.
//!
//! This crate is the canonical home for everything that reads or writes a
//! customer's `<agent>.lupid.yaml` file. It is consumed by:
//!
//! - [`agentum-revisions`] — for the lifecycle state machine (parsed manifest
//!   → stored revision)
//! - [`agentum-cli`] — for `lupid revision push` validation
//! - [`agentum-api`] — for the revision install route
//!
//! ## Stability surface
//!
//! - [`parse()`] — YAML in, typed manifest out, errors with location.
//! - [`validate()`] — typed manifest in, list of [`ValidationIssue`] out
//!   (errors + warnings).
//! - [`emit_cedar`] — typed manifest + version pin in, canonical Cedar text
//!   out.
//! - [`AgentManifest`] — the typed root.
//!
//! ## Status
//!
//! S2-B01 ships pure scaffolding: the module structure and the public
//! surface. Real parsing logic lands in S2-D01; the canonical printer lands
//! in S2-C01.
//!
//! [`agentum-revisions`]: ../agentum_revisions/index.html
//! [`agentum-cli`]: ../agentum_cli/index.html
//! [`agentum-api`]: ../agentum_api/index.html

pub mod advice_parser;
pub mod error;
pub mod parse;
pub mod path;
pub mod printer;
pub mod types;
pub mod validate;

pub use error::{
    ParseError, PrintError, PrinterVersion, Severity, ValidationIssue, ValidationIssueCode,
};
pub use parse::parse;
pub use printer::{emit_cedar, emit_cedar_policies};
pub use types::AgentManifest;
pub use validate::validate;
