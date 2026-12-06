//! The neutral policy model (R23): what an agent's action looks like to
//! Cedar, on every plane.
//!
//! **Code describes, policy decides.** This crate only describes: it names
//! actions, types facts and turns tool arguments into facts. It never
//! allows or denies anything.
//!
//! | Module | What it holds |
//! |---|---|
//! | [`action`] | The action vocabulary: families, canonical MCP ids, per-program group nodes, the ancestor graph |
//! | [`facet`], [`facets`] | The typed fact model: one declaration per context record, from which the struct, its caps and the schema follow |
//! | [`context`] | Context v3: the one complete request context, and the builders every plane uses |
//! | [`args`], [`mask`] | Tool-call arguments as typed, capped, masked Cedar facts |
//! | [`descriptor`] | Tool descriptors: which argument is a shell command, a path, a URL, SQL, a secret |
//! | [`mcp`] | Which MCP server a call is really about (registered name or `~client`) |
//! | [`program`] | Program option tables: flag values and per-program secret masking |
//! | [`schema_gen`] | The Cedar schema and its console meta, generated from the model and checked in |
//! | [`hash`] | The argument hash HITL grants are bound to; the context digest |
//!
//! A leaf crate: no `agentum-*` crate, no cedar, no regex. Endpoint
//! crates reach it through `agentum-llm-filter`, cloud crates through
//! `agentum-authz-core`, `agentum-policy-dsl` and `agentum-api`.

#![forbid(unsafe_code)]

pub mod action;
pub mod args;
pub mod context;
pub mod descriptor;
pub mod facet;
pub mod facets;
pub mod hash;
pub mod mask;
pub mod mcp;
pub mod program;
pub mod schema_gen;

pub use schema_gen::{schema_sha256, SCHEMA_VERSION};

#[doc(hidden)]
pub use serde_json as __serde_json;

#[cfg(test)]
mod tests;
