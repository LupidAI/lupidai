//! `key_sealing` moved to `agentum_audit_endpoint::key_sealing` so the shield
//! daemon and the shield-proxy can share the same module without
//! `agentum-shield-proxy` depending on `agentum-shield`. This file is a
//! transparent re-export shim — existing call sites that say
//! `use agentum_shield::key_sealing` keep compiling.

pub use agentum_audit_endpoint::key_sealing::*;
