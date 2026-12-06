//! Shield endpoint data plane.
//!
//! Lives here so `agentum-gateway` (cloud/SDK role) stays untouched.
//! Public surface is small on purpose: `InspectionPolicy` + the two
//! per-connection primitives (`peek_tls_sni`, `transparent_passthrough`),
//! plus the MITM interception path (`endpoint_ctx`, `mitm`).
//! The `main.rs` binary wires them into a listener loop; integration
//! tests exercise them directly against loopback sockets.

/// Mirror of the central `/policies/{id}?bundle=true` response shape +
/// conversion into the engine's `EnforcementBundle`. Mirrored (NOT shared)
/// from the daemon's `agentum-shield::bundle_fetch` — the wire JSON is the
/// contract, the proxy has no compile-time dep on the daemon crate.
pub mod bundle_fetch;
pub mod conn_owner;
pub mod endpoint_ctx;
pub mod h1_relay;
pub mod inspection_mode;
/// R05 — last-known-good bundle: kept in line with what the proxy enforces
/// after every parsed poll, restored at start so a restart is invisible to
/// governance.
pub mod last_good;
pub mod listen;
pub mod mitm;
pub mod mitm_h2;
pub mod orig_dst_ebpf;
pub mod passthrough;
pub mod posture;
pub mod proc_identity;
#[cfg(test)]
mod r01_baseline_acceptance;
#[cfg(test)]
mod sre_agent_policies;
pub mod sni;
/// R23 — what the endpoint describes a tool call with: the loaded bundle's
/// tool descriptors and MCP servers, plus the deprecated
/// `AGENTUM_SHELL_TOOLS` fallback.
pub mod tool_describe;
pub mod upstream;
// P.2a.1 — scaffolded `UprobeMitmContext`. Public so the downstream
// uprobe sprints (P.2a.2 attach, .3 reassembler, .4 DLP wire-up) can
// fill in the inner state without re-touching every consumer.
pub mod uprobe_ctx;

pub use conn_owner::{ConnTuple, ConnectionOwnerResolver, ProcNetTcpResolver};
pub use endpoint_ctx::EndpointMitmContext;
pub use inspection_mode::{InspectionMode, InspectionPolicy};
pub use mitm::handle_mitm_connection;
pub use mitm_h2::handle_mitm_h2_connection;
pub use passthrough::{relay_plain_http_once, transparent_passthrough};
pub use sni::peek_tls_sni;
pub use uprobe_ctx::UprobeMitmContext;
