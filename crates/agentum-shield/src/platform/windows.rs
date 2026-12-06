//! Windows platform stub. See `platform/macos.rs` for rationale.
//!
//! Tracked: REVIEW.md ISS-039 (WinDivert / WFP kernel-callout path).

#![allow(dead_code, unused_variables)]

use std::path::Path;

use anyhow::Result;

use super::unsupported;

pub fn install_ca_cert_system(_ca_path: &Path) -> Result<Vec<InstalledCa>> {
    Err(unsupported("install_ca_cert_system"))
}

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
    "launcher-windows-stub"
}

pub async fn detect_machine_id() -> Option<String> {
    None
}

pub fn system_ca_bundle_paths() -> &'static [&'static str] {
    &[]
}

pub fn export_system_ca_bundle() -> Option<String> {
    None
}

pub fn shield_cgroup_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/nonexistent/windows-no-cgroups")
}

pub fn detect_upstream_proxy(_own_proxy_port: u16) -> Option<String> {
    None
}
