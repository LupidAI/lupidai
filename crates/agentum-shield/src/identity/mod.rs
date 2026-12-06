//! Endpoint identity primitives.
//!
//! Two layers live behind this module:
//!
//! 1. **Device identity** (`device` submodule): the persisted
//!    `(device_id, tenant_id)` pair the daemon writes to
//!    `/var/lib/agentum/.agentum/identity.json` on enrollment. The
//!    `Identity`, `IdentityError`, `load_or_env`, `default_identity_path`,
//!    and `DEFAULT_IDENTITY_PATH` items are re-exported here so all
//!    callers (`shield::audit`, `shield::run`) keep compiling
//!    against `agentum_shield::identity::*`.
//!
//! 2. **Process identity**: the
//!    `(exec_path, exec_hash, parent_launcher, process_lineage)` tuple
//!    that central uses to resolve a real `agent_id` from each
//!    audit event.
//!
//!    The process-identity surface (`ProcessIdentity`, `Resolver`) now lives in
//!    `agentum_audit_endpoint::endpoint::identity` so the generic body-filter in
//!    `agentum-mitm-core` can reach it without depending on
//!    `agentum-shield`. The earlier call paths (`exec/consumer.rs`,
//!    `uprobe/reassembler.rs`) keep working through the re-export
//!    below.

pub mod device;

// Back-compat re-exports of the device-identity surface so existing
// callers (`use agentum_shield::identity::{Identity, IdentityError, ...}`)
// continue to resolve without touching their import paths.
pub use device::{
    default_identity_path, load_or_env, resolve_tenant_id, Identity, IdentityError,
    DEFAULT_IDENTITY_PATH,
};

// The process-identity surface is now owned by
// `agentum-audit` so `agentum-mitm-core::body_filter` can reach it
// without inverting the crate dep direction. These re-exports keep the
// earlier call sites in `exec/consumer.rs` and `uprobe/reassembler.rs`
// compiling unchanged against `agentum_shield::identity::*`.
pub use agentum_audit_endpoint::endpoint::identity::{ProcessIdentity, Resolver};

// Re-export of `ProcessAncestor` — kept for downstream
// consumers that read a resolver result without depending on
// `agentum-audit` directly.
pub use agentum_audit_endpoint::endpoint::event::ProcessAncestor;
