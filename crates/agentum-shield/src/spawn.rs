use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::Result;

pub struct SpawnConfig {
    pub proxy_token: String,
    pub gateway_host: String,
    pub gateway_port: u16,
    /// Agentum CA only — used for `NODE_EXTRA_CA_CERTS` (which appends to
    /// Node.js built-in roots, so only the Agentum CA is needed).
    pub ca_only_path: PathBuf,
    /// Agentum CA + system root CAs — used for `SSL_CERT_FILE`,
    /// `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `HTTPX_CA_BUNDLE` (which
    /// replace the system trust store when set, so the bundle must include
    /// system roots for non-LLM HTTPS connections to succeed).
    pub ca_bundle_path: PathBuf,
    pub command: Vec<String>,
    pub extra_env: HashMap<String, String>,
}

/// Handle returned by `launch_child` that holds resources to clean up on drop.
/// On Linux with netns, this owns the network namespace handle.
pub struct ChildHandle {
    pub child: tokio::process::Child,
    #[cfg(all(target_os = "linux", feature = "linux-netns"))]
    _netns: Option<NetnsCleanup>,
}

#[cfg(all(target_os = "linux", feature = "linux-netns"))]
struct NetnsCleanup {
    handle: crate::netns::NetnsHandle,
    config: crate::netns::NetnsConfig,
}

#[cfg(all(target_os = "linux", feature = "linux-netns"))]
impl Drop for NetnsCleanup {
    fn drop(&mut self) {
        crate::netns::cleanup_firewall(&self.handle, &self.config);
        // NetnsHandle::drop handles veth + namespace deletion.
    }
}

pub fn launch_child(config: &SpawnConfig) -> Result<ChildHandle> {
    if config.command.is_empty() {
        anyhow::bail!("No command specified");
    }

    // Proxy-Authorization: Basic base64(token:x)
    // The "x" password is a placeholder — the gateway extracts the username (token).
    let proxy_url = format!(
        "http://{}:x@{}:{}",
        config.proxy_token, config.gateway_host, config.gateway_port
    );

    let mut cmd = tokio::process::Command::new(&config.command[0]);
    cmd.args(&config.command[1..]);

    // Proxy environment variables — covers all major HTTP libraries
    cmd.env("HTTPS_PROXY", &proxy_url);
    cmd.env("HTTP_PROXY", &proxy_url);
    cmd.env("https_proxy", &proxy_url);
    cmd.env("http_proxy", &proxy_url);

    // Certificate trust for TLS interception.
    //
    // SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, HTTPX_CA_BUNDLE all
    // REPLACE the system trust store when set. The bundle must include both
    // the Agentum CA (for MITM'd LLM connections) and system root CAs (for
    // blind-tunneled non-LLM connections like npm, git, etc.).
    //
    // NODE_EXTRA_CA_CERTS APPENDS to Node.js's built-in trust store, so it
    // only needs the Agentum CA certificate.
    let bundle_str = config.ca_bundle_path.to_string_lossy().to_string();
    let ca_only_str = config.ca_only_path.to_string_lossy().to_string();
    cmd.env("SSL_CERT_FILE", &bundle_str);
    cmd.env("REQUESTS_CA_BUNDLE", &bundle_str);
    cmd.env("CURL_CA_BUNDLE", &bundle_str);
    cmd.env("HTTPX_CA_BUNDLE", &bundle_str);
    cmd.env("NODE_EXTRA_CA_CERTS", &ca_only_str);

    // Phase 5: vault secret placeholders
    for (k, v) in &config.extra_env {
        cmd.env(k, v);
    }

    // Inherit stdio so the user sees child output
    cmd.stdin(Stdio::inherit());
    cmd.stdout(Stdio::inherit());
    cmd.stderr(Stdio::inherit());

    // ── Linux network namespace isolation ────────────────────────────────────
    #[cfg(all(target_os = "linux", feature = "linux-netns"))]
    {
        let netns_config = crate::netns::NetnsConfig {
            proxy_port: config.gateway_port,
            ..Default::default()
        };
        let netns_handle = crate::netns::create_netns(&netns_config)?;
        crate::netns::configure_firewall(&netns_handle, &netns_config)?;
        tracing::info!(
            ns = %netns_handle.ns_name,
            "Network namespace created — proxy bypass structurally impossible"
        );

        let ns_path = format!("/var/run/netns/{}", netns_handle.ns_name);
        unsafe {
            cmd.pre_exec(move || {
                // Enter the network namespace.
                let ns_fd = std::fs::File::open(&ns_path)?;
                use std::os::unix::io::AsRawFd;
                let ret = libc::setns(ns_fd.as_raw_fd(), libc::CLONE_NEWNET);
                if ret != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // Drop capabilities — prevent privilege escalation.
                crate::netns::drop_capabilities()?;
                Ok(())
            });
        }

        let child = cmd.spawn()?;
        return Ok(ChildHandle {
            child,
            _netns: Some(NetnsCleanup {
                handle: netns_handle,
                config: netns_config,
            }),
        });
    }

    // ── Non-Linux or no netns feature: env-var proxy only ────────────────────
    // Check if Shield is running for network-level enforcement.
    // Without netns, env-var proxy is the only mechanism from the Launcher.
    // Shield provides pf (macOS) / netsh+firewall (Windows) enforcement.
    #[allow(unreachable_code)]
    {
        match crate::shield::detect_running_shield() {
            Some(info) => {
                tracing::info!(
                    proxy_port = info.proxy_port,
                    "Agentum Shield detected — network-level enforcement active"
                );
            }
            None => {
                tracing::warn!(
                    "Agentum Shield is NOT running. Proxy enforcement relies on \
                     HTTPS_PROXY env vars only, which agents can bypass. \
                     Start Shield with `agentum-shield shield` for network-level enforcement."
                );
            }
        }

        let child = cmd.spawn()?;
        Ok(ChildHandle {
            child,
            #[cfg(all(target_os = "linux", feature = "linux-netns"))]
            _netns: None,
        })
    }
}
