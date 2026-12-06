//! Linux machine identity + system CA bundle discovery.
//!
//! Split from `platform/linux.rs` during the Option-A module-hygiene
//! refactor. Behavior unchanged.

/// Deployment mode label sent in enrollment. `linux-netns` is the strong
/// path (network namespace isolation); without it we're in the per-process
/// env-var mode which is bypassable — the gateway surfaces both so audit
/// dashboards can tell them apart.
pub fn detect_deployment_mode() -> &'static str {
    #[cfg(feature = "linux-netns")]
    {
        "launcher-linux-netns"
    }
    #[cfg(not(feature = "linux-netns"))]
    {
        "launcher-linux-envvar"
    }
}

/// Stable machine identifier from `/etc/machine-id`. Present on every
/// systemd-based distro (Debian ≥ 8, Ubuntu ≥ 14.04, RHEL ≥ 7, Fedora ≥ 20,
/// Arch, Alpine). Returns `None` on non-systemd hosts.
pub async fn detect_machine_id() -> Option<String> {
    std::fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Well-known locations for the system CA bundle, tried in order. First hit
/// that contains `-----BEGIN CERTIFICATE-----` wins.
pub fn system_ca_bundle_paths() -> &'static [&'static str] {
    &[
        "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL/Fedora/CentOS
        "/etc/ssl/ca-bundle.pem",             // openSUSE
        "/etc/pki/tls/cacert.pem",            // OpenELEC
    ]
}

/// Linux does not need a system-keychain export fallback — the file-based
/// paths above always work on any reachable distro. Returned `None` means
/// "try the file paths".
pub fn export_system_ca_bundle() -> Option<String> {
    None
}
