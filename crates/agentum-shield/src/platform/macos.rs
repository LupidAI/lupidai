//! macOS platform stub.
//!
//! Every function here returns `Err(unsupported("…"))` with a pointer to
//! the tracking issue. This keeps the crate compiling on Darwin targets so
//! CI doesn't diverge by platform, while making it impossible to ship an
//! incomplete macOS build that silently no-ops critical enforcement.
//!
//! Tracked: REVIEW.md ISS-039 (NETransparentProxy system-extension path).
//! Resuming work here means filling these functions in with the launchd +
//! `security` + NetworkExtension equivalents of the Linux impls in
//! `platform/linux.rs` — the signatures are intentionally identical so
//! callers do not change.

#![allow(dead_code, unused_variables)]

use std::path::Path;

use anyhow::Result;

use super::unsupported;

pub fn install_ca_cert_system(_ca_path: &Path) -> Result<Vec<InstalledCa>> {
    Err(unsupported("install_ca_cert_system"))
}

/// Receipt shape mirroring the Linux impl so callers are identical.
pub struct InstalledCa {
    pub path: std::path::PathBuf,
    pub distro_tool: String,
}

pub fn set_ca_env_vars_system(_ca_only_str: &str, _ca_bundle_str: &str) -> Result<()> {
    Err(unsupported("set_ca_env_vars_system"))
}

pub fn configure_system_proxy(_proxy_port: u16) -> Result<()> {
    Err(unsupported("configure_system_proxy"))
}

pub fn remove_system_proxy() -> Result<()> {
    Err(unsupported("remove_system_proxy"))
}

pub fn detect_deployment_mode() -> &'static str {
    "launcher-macos-stub"
}

pub async fn detect_machine_id() -> Option<String> {
    None
}

pub fn system_ca_bundle_paths() -> &'static [&'static str] {
    &["/etc/ssl/cert.pem"]
}

pub fn export_system_ca_bundle() -> Option<String> {
    None
}

pub fn shield_cgroup_path() -> std::path::PathBuf {
    // No cgroups on macOS. Return a path that cannot be confused with
    // a valid Linux cgroup so any accidental use fails loudly.
    std::path::PathBuf::from("/nonexistent/macos-no-cgroups")
}

pub fn detect_upstream_proxy(_own_proxy_port: u16) -> Option<String> {
    // Shield itself doesn't run on macOS; the stub exists only to
    // satisfy cross-compilation of the launcher binary. Callers on
    // macOS would hit `unsupported(...)` in shield::run_shield before
    // reaching this.
    None
}
