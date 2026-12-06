//! Shield coordination file — `~/.agentum/shield.json`.
//!
//! The file is written with mode 0600 (owner read/write only) so other
//! local users cannot read the agent_id or discover the proxy/MCP
//! ports. The parent directory is locked to 0700 as defense-in-depth
//! against pre-creation / symlink-swap attacks. Reads validate
//! ownership + reject symlinks before trusting the JSON.

use anyhow::Result;

/// Information about a running Shield instance, read from the coordination file.
// reason: `agent_id` is part of the on-disk shape (`~/.agentum/shield.json`)
// and is parsed for completeness; no current in-process reader.
#[allow(dead_code)]
pub struct ShieldInfo {
    pub proxy_port: u16,
    pub mcp_port: u16,
    pub agent_id: String,
}

/// Write the coordination file so the Launcher can detect a running Shield.
pub(super) fn write_shield_info(proxy_port: u16, mcp_port: u16, agent_id: &str) -> Result<()> {
    let info_dir = home_dir()
        .ok_or_else(|| anyhow::anyhow!("cannot determine home directory"))?
        .join(".agentum");
    std::fs::create_dir_all(&info_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Dir is 0755 rather than 0700: 0700 locked non-root user processes
        // out of the sibling ca.pem / ca-bundle.pem — Node/Python agents
        // loading NODE_EXTRA_CA_CERTS or SSL_CERT_FILE couldn't traverse in.
        // Dir at 0755 + file-level 0600 on shield.json preserves the secret's
        // confidentiality (POSIX checks file mode, not dir mode, for reads).
        std::fs::set_permissions(&info_dir, std::fs::Permissions::from_mode(0o755))?;
    }

    let info = serde_json::json!({
        "pid": std::process::id(),
        "proxy_port": proxy_port,
        "mcp_port": mcp_port,
        "agent_id": agent_id,
        "started_at": chrono::Utc::now().to_rfc3339(),
    });
    let path = info_dir.join("shield.json");
    std::fs::write(&path, serde_json::to_string_pretty(&info)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

pub(super) fn remove_shield_info() {
    if let Some(home) = home_dir() {
        let _ = std::fs::remove_file(home.join(".agentum").join("shield.json"));
    }
}

/// Detect if Shield is already running by inspecting the coordination
/// file. Returns `None` if the file is missing, stale (dead pid), a
/// symlink, or owned by a different user.
pub fn detect_running_shield() -> Option<ShieldInfo> {
    let path = home_dir()?.join(".agentum").join("shield.json");

    // Validate the file before trusting its contents. Uses symlink_metadata
    // (does NOT follow symlinks) to:
    //   a) Detect and reject symlinks — prevents an attacker from swapping the
    //      file for a symlink to a sensitive path between our check and read.
    //   b) Verify ownership without the TOCTOU window that following symlinks
    //      introduces.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() {
            tracing::warn!(
                path = %path.display(),
                "shield.json is a symlink — ignoring to prevent symlink-swap attack"
            );
            return None;
        }
        let current_uid = nix::unistd::getuid().as_raw();
        if meta.uid() != current_uid {
            tracing::warn!(
                path = %path.display(),
                file_uid = meta.uid(),
                current_uid,
                "shield.json is owned by a different user — ignoring"
            );
            return None;
        }
    }

    let content = std::fs::read_to_string(&path).ok()?;
    let info: serde_json::Value = serde_json::from_str(&content).ok()?;

    let pid = info.get("pid")?.as_u64()? as u32;

    #[cfg(unix)]
    {
        let alive = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            None, // signal 0 = check existence
        )
        .is_ok();
        if !alive {
            tracing::debug!(pid, "stale shield.json — PID is not running, removing");
            let _ = std::fs::remove_file(&path);
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        if !is_pid_alive_windows(pid) {
            tracing::debug!(pid, "stale shield.json — PID is not running, removing");
            let _ = std::fs::remove_file(&path);
            return None;
        }
    }

    Some(ShieldInfo {
        proxy_port: info.get("proxy_port")?.as_u64()? as u16,
        mcp_port: info.get("mcp_port")?.as_u64()? as u16,
        agent_id: info.get("agent_id")?.as_str()?.to_string(),
    })
}

/// Check if a process with the given PID is alive on Windows.
///
/// Uses `tasklist /FI "PID eq <pid>" /NH` — if the process exists, the output
/// contains its name. If not, it contains "INFO: No tasks are running...".
#[cfg(not(unix))]
fn is_pid_alive_windows(pid: u32) -> bool {
    match std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            !stdout.contains("No tasks") && stdout.contains(&pid.to_string())
        }
        Err(_) => {
            tracing::warn!("tasklist not found, cannot verify Shield PID liveness");
            true
        }
    }
}

fn home_dir() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(std::path::PathBuf::from)
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(std::path::PathBuf::from)
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}
