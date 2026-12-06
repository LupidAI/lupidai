//! Thin re-export shim — the implementation lives in `agentum-local-ca`.
//!
//! Sprint P.1a extracted the local MITM CA to its own crate so the
//! endpoint `agentum-shield-proxy` can use it without pulling in the
//! whole `agentum-gateway` tree. This module re-exports the public
//! surface so every existing caller in the gateway compiles unchanged.
//!
//! See `crates/agentum-local-ca/src/lib.rs` for the implementation and
//! `docs/sprints/P.1a.md` for the refactor rationale.

pub use agentum_local_ca::{HostCert, LocalCa};
