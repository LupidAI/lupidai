//! [`ShieldConfig`] — knobs the daemon bootstrap consumes.
//!
//! Split from `shield.rs` during the Option-A module-hygiene refactor.
//! No behavior change.

/// Shield daemon configuration.
pub struct ShieldConfig {
    pub gateway: String,
    pub api_key: String,
    pub proxy_port: u16,
    pub mcp_port: u16,
    pub auto_proxy: bool,
    /// If true and the OS supports it (currently Linux only), Shield spawns
    /// `scripts/intercept.sh start` as a child to actually listen on
    /// `proxy_port`. Closes ISS-026. On macOS/Windows this flag is honored
    /// but `start()` returns `Unsupported` and Shield logs an actionable
    /// instruction (see REVIEW.md ISS-039 for the Phase 7.3 cross-OS path).
    pub supervise_intercept: bool,
    /// Explicit override for the intercept.sh path. None = auto-detect.
    pub intercept_script: Option<std::path::PathBuf>,
    /// Enforcement tier requested from intercept.sh: "auto" | "ebpf" | "iptables".
    pub intercept_tier: String,
    /// How Shield handles detected peer security products (EDR, DLP, VPN,
    /// peer BPF attaches, corporate proxies). See `CoexistenceMode` docs.
    pub coexistence: crate::platform::coexistence::CoexistenceMode,
    /// Project this device enrols into (`--project-id`). When set, the
    /// device-enroll request binds the device to the project so it surfaces
    /// under the project's Devices view. `None` = legacy unattached device.
    pub project_id: Option<String>,
    /// Owning workspace (`--workspace-id`). Optional — central resolves it
    /// from `project_id` when `None`.
    pub workspace_id: Option<String>,
}
