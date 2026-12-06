//! Linux system-proxy wiring (`HTTPS_PROXY` etc. via `/etc/environment`
//! + GNOME `gsettings`) plus upstream-proxy detection.

use std::path::Path;
use std::process::Command;

use anyhow::Result;

use super::super::NO_PROXY_VALUE;

/// Configure system-wide `HTTPS_PROXY` and related env vars via
/// `/etc/environment` (requires root), plus GNOME `gsettings` for the
/// desktop environment (unprivileged).
pub fn configure_system_proxy(proxy_port: u16) -> Result<()> {
    configure_system_proxy_with_bypass(proxy_port, None)
}

/// Same as `configure_system_proxy` but lets the caller inject extra
/// hostnames/IPs that must bypass the local proxy. Used by shield to add
/// the central URL to NO_PROXY so the endpoint's own heartbeat / enroll /
/// audit-batch traffic goes direct instead of being captured and looped
/// back through its own shield-proxy.
pub fn configure_system_proxy_with_bypass(
    proxy_port: u16,
    central_url: Option<&str>,
) -> Result<()> {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");

    let mut no_proxy = NO_PROXY_VALUE.to_string();
    // Fall back to the env var when the caller didn't pass one, so other
    // call sites don't regress.
    let central = central_url
        .map(str::to_string)
        .or_else(|| std::env::var("AGENTUM_CENTRAL_URL").ok());
    if let Some(url) = central {
        if let Some(host) = url
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split(['/', ':'])
            .next()
            .filter(|h| !h.is_empty() && !no_proxy.split(',').any(|x| x == *h))
        {
            no_proxy.push(',');
            no_proxy.push_str(host);
        }
    }

    let env_lines = format!(
        "HTTPS_PROXY=\"{proxy_url}\"\n\
         HTTP_PROXY=\"{proxy_url}\"\n\
         https_proxy=\"{proxy_url}\"\n\
         http_proxy=\"{proxy_url}\"\n\
         NO_PROXY=\"{no_proxy}\"\n\
         no_proxy=\"{no_proxy}\"\n"
    );

    match append_to_etc_environment(&env_lines) {
        Ok(()) => tracing::info!("Linux /etc/environment updated with proxy vars"),
        Err(e) => tracing::warn!(
            error = %e,
            "Could not write /etc/environment (try sudo). Falling back to gsettings."
        ),
    }

    let _ = Command::new("gsettings")
        .args(["set", "org.gnome.system.proxy", "mode", "manual"])
        .output();
    let _ = Command::new("gsettings")
        .args(["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"])
        .output();
    let _ = Command::new("gsettings")
        .args(["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"])
        .output();

    tracing::info!(proxy_url, "Linux system proxy configured");
    Ok(())
}

/// Atomic append via write-to-tmp + rename(2). TOCTOU-safe so concurrent
/// writers (systemd, package manager) cannot lose lines.
fn append_to_etc_environment(lines: &str) -> Result<()> {
    use std::io::Write;
    let path = Path::new("/etc/environment");
    // systemd unit's ProtectSystem=strict makes /etc read-only except for
    // paths in ReadWritePaths. /etc/environment is carved out, but creating a
    // sibling tmp file (/etc/environment.agentum.tmp) in /etc is blocked
    // (EROFS). Stage the tmp file in /var/lib/agentum (writable) then rename
    // onto the bind-mounted target — rename across bind mounts on the same fs
    // succeeds, and if it doesn't we fall through to fs::copy.
    let staging_dir = Path::new("/var/lib/agentum");
    let tmp_buf = if staging_dir.is_dir() {
        staging_dir.join("etc-environment.agentum.tmp")
    } else {
        std::path::PathBuf::from("/tmp/etc-environment.agentum.tmp")
    };
    let tmp_path = tmp_buf.as_path();

    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let filtered: Vec<&str> = existing
        .lines()
        .filter(|l| {
            let trimmed = l.trim().to_uppercase();
            !trimmed.starts_with("HTTPS_PROXY")
                && !trimmed.starts_with("HTTP_PROXY")
                && !trimmed.starts_with("NO_PROXY")
        })
        .collect();

    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp_path)?;
        for line in &filtered {
            writeln!(file, "{line}")?;
        }
        write!(file, "{lines}")?;
        file.flush()?;
    }
    // rename(2) fails with EXDEV across bind-mount boundaries (our staging
    // dir is /var/lib/agentum, target is a bind-mounted /etc/environment).
    // Fall back to fs::copy + remove — slower but sandbox-compatible.
    if std::fs::rename(tmp_path, path).is_err() {
        std::fs::copy(tmp_path, path)?;
        let _ = std::fs::remove_file(tmp_path);
    }
    Ok(())
}

/// Strip only the `/etc/environment` proxy lines an Agentum daemon wrote:
/// `HTTPS_PROXY` / `HTTP_PROXY` (either case) whose value is
/// `http://127.0.0.1:<port>` for one of `ports`, plus the matching
/// `NO_PROXY` / `no_proxy` lines that start with [`NO_PROXY_VALUE`] (only
/// when at least one of our proxy lines was present). Operator-owned proxy
/// lines (corporate SIG, a local cntlm on another port) are preserved.
///
/// Returns the rewritten content and the number of removed lines. Pure —
/// the C2 stale-cleanup logic is unit-tested against it.
pub fn strip_agentum_proxy_lines(existing: &str, ports: &[u16]) -> (String, usize) {
    fn split_kv(line: &str) -> Option<(String, String)> {
        let l = line.trim();
        let l = l.strip_prefix("export ").unwrap_or(l);
        let (k, v) = l.split_once('=')?;
        let v = v.trim().trim_matches('"').trim_matches('\'');
        Some((k.trim().to_ascii_uppercase(), v.to_string()))
    }
    let ours: Vec<String> = ports
        .iter()
        .flat_map(|p| {
            [
                format!("http://127.0.0.1:{p}"),
                format!("http://127.0.0.1:{p}/"),
            ]
        })
        .collect();
    let is_our_proxy = |line: &str| {
        split_kv(line)
            .is_some_and(|(k, v)| (k == "HTTPS_PROXY" || k == "HTTP_PROXY") && ours.contains(&v))
    };
    let had_ours = existing.lines().any(is_our_proxy);
    let is_our_no_proxy = |line: &str| {
        had_ours
            && split_kv(line).is_some_and(|(k, v)| k == "NO_PROXY" && v.starts_with(NO_PROXY_VALUE))
    };

    let mut removed = 0usize;
    let mut kept: Vec<&str> = Vec::new();
    for line in existing.lines() {
        if is_our_proxy(line) || is_our_no_proxy(line) {
            removed += 1;
        } else {
            kept.push(line);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, removed)
}

/// C2: remove proxy entries a previous daemon run wrote to
/// `/etc/environment` (e.g. `HTTPS_PROXY=http://127.0.0.1:7070`, where
/// nothing listens) without touching operator-owned lines. Returns the
/// number of lines removed; a missing file is `Ok(0)`.
pub fn remove_stale_agentum_proxy(ports: &[u16]) -> Result<usize> {
    let path = Path::new("/etc/environment");
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let (rewritten, removed) = strip_agentum_proxy_lines(&existing, ports);
    if removed == 0 {
        return Ok(0);
    }
    write_etc_environment(path, &rewritten, "etc-environment.agentum.stale.tmp")?;
    Ok(removed)
}

/// Stage in /var/lib/agentum (writable under ProtectSystem=strict), then
/// rename onto the bind-mounted target, falling back to copy on EXDEV.
fn write_etc_environment(path: &Path, content: &str, tmp_name: &str) -> Result<()> {
    let staging_dir = Path::new("/var/lib/agentum");
    let tmp_buf = if staging_dir.is_dir() {
        staging_dir.join(tmp_name)
    } else {
        std::env::temp_dir().join(tmp_name)
    };
    std::fs::write(&tmp_buf, content)?;
    if std::fs::rename(&tmp_buf, path).is_err() {
        std::fs::copy(&tmp_buf, path)?;
        let _ = std::fs::remove_file(&tmp_buf);
    }
    Ok(())
}

/// Remove the `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` lines from
/// `/etc/environment` and reset GNOME proxy mode.
pub fn remove_system_proxy() -> Result<()> {
    let path = Path::new("/etc/environment");
    let staging_dir = Path::new("/var/lib/agentum");
    let tmp_buf = if staging_dir.is_dir() {
        staging_dir.join("etc-environment.agentum.rm.tmp")
    } else {
        std::path::PathBuf::from("/tmp/etc-environment.agentum.rm.tmp")
    };
    let tmp_path = tmp_buf.as_path();

    if let Ok(existing) = std::fs::read_to_string(path) {
        let filtered: String = existing
            .lines()
            .filter(|l| {
                let trimmed = l.trim().to_uppercase();
                !trimmed.starts_with("HTTPS_PROXY")
                    && !trimmed.starts_with("HTTP_PROXY")
                    && !trimmed.starts_with("NO_PROXY")
            })
            .collect::<Vec<_>>()
            .join("\n");
        if std::fs::write(tmp_path, filtered + "\n").is_ok()
            && std::fs::rename(tmp_path, path).is_err()
        {
            let _ = std::fs::copy(tmp_path, path);
            let _ = std::fs::remove_file(tmp_path);
        }
    }

    let _ = Command::new("gsettings")
        .args(["set", "org.gnome.system.proxy", "mode", "none"])
        .output();

    tracing::info!("Linux system proxy removed");
    Ok(())
}

/// Detect an upstream corporate proxy that Shield's embedded gateway
/// should chain through rather than overwrite. Returns `Some(url)`
/// only when the value is a real third-party proxy — loopback values
/// that would cause a self-routing loop are filtered out.
///
/// Precedence matches scripts/intercept.sh:
///   1. AGENTUM__UPSTREAM_PROXY — explicit operator override
///   2. HTTPS_PROXY / https_proxy — de-facto corporate steering (Zscaler
///      Client Connector, Netskope, Forcepoint, corporate VPNs)
///   3. HTTP_PROXY / http_proxy — plain-HTTP variants, same origin
///
/// Values pointing at 127.0.0.1, localhost, or our own proxy port are
/// ignored because they'd cause Shield to try to chain through
/// itself.
pub fn detect_upstream_proxy(own_proxy_port: u16) -> Option<String> {
    let own_port_suffix = format!(":{own_proxy_port}");
    for var in &[
        "AGENTUM__UPSTREAM_PROXY",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Ok(v) = std::env::var(var) {
            if v.is_empty()
                || v.contains("127.0.0.1")
                || v.contains("localhost")
                || v.contains(&own_port_suffix)
            {
                continue;
            }
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_removes_only_our_loopback_proxy_lines() {
        let env = "PATH=\"/usr/bin:/bin\"\n\
                   HTTPS_PROXY=\"http://127.0.0.1:7070\"\n\
                   HTTP_PROXY=\"http://127.0.0.1:7070\"\n\
                   https_proxy=\"http://127.0.0.1:7070\"\n\
                   http_proxy=\"http://127.0.0.1:7070\"\n\
                   NO_PROXY=\"localhost,127.0.0.1,::1,.local,central.corp\"\n\
                   no_proxy=\"localhost,127.0.0.1,::1,.local,central.corp\"\n";
        let (out, removed) = strip_agentum_proxy_lines(env, &[7070, 7073]);
        assert_eq!(removed, 6, "out: {out}");
        assert_eq!(out, "PATH=\"/usr/bin:/bin\"\n");
    }

    #[test]
    fn strip_preserves_operator_proxies() {
        let env = "HTTPS_PROXY=\"http://corp-sig:3128\"\n\
                   http_proxy=http://127.0.0.1:3128\n\
                   NO_PROXY=\"localhost,127.0.0.1,::1,.local\"\n";
        let (out, removed) = strip_agentum_proxy_lines(env, &[7070, 7073]);
        assert_eq!(removed, 0);
        assert_eq!(out, env);
    }

    #[test]
    fn strip_handles_empty_input() {
        let (out, removed) = strip_agentum_proxy_lines("", &[7070]);
        assert_eq!((out.as_str(), removed), ("", 0));
    }

    /// Serialize env-mutating assertions under one test so cargo's
    /// parallel runner can't interleave them.
    #[test]
    fn upstream_proxy_detection_cases() {
        let _env_lock = crate::test_env::lock();
        const VARS: &[&str] = &[
            "AGENTUM__UPSTREAM_PROXY",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ];
        let clear = || {
            for v in VARS {
                std::env::remove_var(v);
            }
        };

        clear();
        std::env::set_var("AGENTUM__UPSTREAM_PROXY", "http://corp-sig:3128");
        std::env::set_var("HTTPS_PROXY", "http://would-be-ignored:3128");
        assert_eq!(
            detect_upstream_proxy(7070).as_deref(),
            Some("http://corp-sig:3128"),
            "case 1: explicit override must win"
        );

        clear();
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:7070");
        assert_eq!(
            detect_upstream_proxy(7070),
            None,
            "case 2a: 127.0.0.1 ignored"
        );
        std::env::set_var("HTTPS_PROXY", "http://localhost:3128");
        assert_eq!(
            detect_upstream_proxy(7070),
            None,
            "case 2b: localhost ignored"
        );
        std::env::set_var("HTTPS_PROXY", "http://other-host:7070");
        assert_eq!(
            detect_upstream_proxy(7070),
            None,
            "case 2c: own port matched anywhere ignored"
        );

        clear();
        std::env::set_var("HTTP_PROXY", "http://only-http:3128");
        assert_eq!(
            detect_upstream_proxy(7070).as_deref(),
            Some("http://only-http:3128"),
            "case 3: HTTP_PROXY is a valid fallback"
        );

        clear();
        std::env::set_var("HTTP_PROXY", "http://older-fallback:3128");
        std::env::set_var("HTTPS_PROXY", "http://corp-https:3128");
        assert_eq!(
            detect_upstream_proxy(7070).as_deref(),
            Some("http://corp-https:3128"),
            "case 4: HTTPS_PROXY wins over HTTP_PROXY"
        );

        clear();
    }
}
