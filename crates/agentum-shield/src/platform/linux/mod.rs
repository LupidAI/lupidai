//! Linux platform implementation — thin facade over section submodules.
//!
//! Callers in the launcher should go through `crate::platform::<fn>`
//! rather than invoking these directly — that way there is exactly one
//! compile-time gate for platform selection (in `platform/mod.rs`), not
//! one per call-site. The glob re-export in `platform/mod.rs` picks up
//! whichever item names are `pub` below.
//!
//! Section submodules (split from the single-file `linux.rs` during the
//! Option-A module-hygiene refactor):
//!
//! | module | role |
//! |---|---|
//! | [`ca`]      | CA trust-store install (anchor dirs + refresh tools) + `/etc/environment` env-var trust path |
//! | [`proxy`]   | system `HTTPS_PROXY` configure / remove + upstream-proxy auto-detect |
//! | [`machine`] | deployment-mode label + machine-id + system CA bundle discovery |
//! | [`cgroup`]  | cgroup-v2 path selection (systemd-delegated + fallbacks) |

pub mod ca;
pub mod cgroup;
pub mod machine;
pub mod proxy;

// ── Public surface — what the platform/mod.rs `pub use linux::*;` picks up ──

pub use ca::{install_ca_cert_system, set_ca_env_vars_system, InstalledCa};
pub use cgroup::shield_cgroup_path;
pub use machine::{
    detect_deployment_mode, detect_machine_id, export_system_ca_bundle, system_ca_bundle_paths,
};
// `detect_upstream_proxy` is exposed to match the macOS/Windows stub
// API surface even though the current launcher code path doesn't call
// it directly on Linux. Keep the re-export behind an `allow` so the
// cross-platform abstraction stays consistent.
#[allow(unused_imports)]
pub use proxy::detect_upstream_proxy;
pub use proxy::{
    configure_system_proxy, configure_system_proxy_with_bypass, remove_stale_agentum_proxy,
    remove_system_proxy,
};
