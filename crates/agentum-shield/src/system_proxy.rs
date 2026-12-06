//! System proxy configuration facade.
//!
//! Dispatches to platform-specific implementations under `crate::platform`.
//! See `platform/linux.rs` for the Linux path (which is the only enforced
//! target today).

use anyhow::Result;

use crate::platform;

/// Configure the device-wide HTTPS proxy to route through the Agentum
/// gateway on the given port. Safe to call system-wide because the gateway
/// uses selective MITM: only LLM API domains are intercepted, everything
/// else is blind-tunneled at zero cost.
// reason: legacy entry-point superseded by `configure_system_proxy_with_bypass`;
// retained for API stability.
#[allow(dead_code)]
pub fn configure_system_proxy(proxy_port: u16) -> Result<()> {
    platform::configure_system_proxy(proxy_port)
}

/// Same as `configure_system_proxy` but injects the central URL's
/// host into NO_PROXY so the endpoint's own heartbeat / audit-batch /
/// enroll traffic bypasses the local proxy instead of looping through it.
pub fn configure_system_proxy_with_bypass(
    proxy_port: u16,
    central_url: Option<&str>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::configure_system_proxy_with_bypass(proxy_port, central_url)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = central_url;
        platform::configure_system_proxy(proxy_port)
    }
}

/// C2: strip system-proxy entries a previous Agentum daemon run wrote
/// (loopback proxies on one of `ports`), leaving operator-owned proxy
/// settings intact. Returns the number of removed entries. Linux-only —
/// other platforms have no stale-entry problem today and return `Ok(0)`.
pub fn remove_stale_system_proxy(ports: &[u16]) -> Result<usize> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::remove_stale_agentum_proxy(ports)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ports;
        Ok(0)
    }
}

/// Revert what `configure_system_proxy` wrote (all proxy lines + GNOME
/// mode). The daemon now uses the targeted [`remove_stale_system_proxy`];
// reason: retained as the platform facade's full-revert entry point.
#[allow(dead_code)]
pub fn remove_system_proxy() -> Result<()> {
    platform::remove_system_proxy()
}

#[cfg(test)]
mod tests {
    use crate::platform::NO_PROXY_VALUE;

    #[test]
    fn no_proxy_excludes_localhost() {
        assert!(NO_PROXY_VALUE.contains("localhost"));
        assert!(NO_PROXY_VALUE.contains("127.0.0.1"));
    }
}
