//! Lean endpoint-side audit shipper for the Agentum engine binaries.
//!
//! ENG-5 — this crate holds the endpoint audit pipeline (`endpoint::*`) and the
//! KEK `key_sealing` helper, both moved out of `agentum-audit` so the OSS engine
//! binaries (shield / shield-proxy / mitm-core) no longer pull `clickhouse` /
//! `sqlx` or ship the platform's ClickHouse/Postgres audit-store source.
//!
//! Dependencies are intentionally lean: `agentum-core` + the crypto / transport
//! primitives the shipper actually needs. No `sqlx`, no `clickhouse`, no
//! `scylla`.
//!
//! The platform crate `agentum-audit` depends on this crate and re-exports both
//! modules at their original paths (`agentum_audit::endpoint`,
//! `agentum_audit::key_sealing`), so every existing platform dependent compiles
//! unchanged.

pub mod endpoint;
pub mod key_sealing;
