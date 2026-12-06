//! Linux CA trust-store + env-var integration.
//!
//! Universal-interception discipline: probe for the host's native trust
//! toolchain (`update-ca-trust` / `update-ca-certificates` / `trust`), copy
//! the CA into that tool's anchor source dir, and run it. No
//! `match distro { … }` string branching — selection is by tool presence.

use std::path::Path;
use std::process::Command;

use anyhow::Result;

/// Filename the Agentum CA is written as inside whichever anchor dir the
/// active toolchain owns.
const CA_ANCHOR_FILENAME: &str = "agentum-ca.crt";

/// A single (anchor-dir, refresh-tool) trust-publish strategy. Each maps a
/// distro-family toolchain to the *input* anchor directory it reads from —
/// never the read-only `extracted/` tree the tool rebuilds. The strategy is
/// selected by probing for the tool binary on `PATH`, not by matching a
/// distro string (CLAUDE.md: "endpoint fixes must be universal — no
/// per-distro branches").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrustStrategy {
    /// Refresh tool binary name (probed on `PATH`).
    tool: &'static str,
    /// Extra args passed to the tool (e.g. `update-ca-trust extract`).
    tool_args: &'static [&'static str],
    /// Anchor *source* directory the tool extracts FROM. The cert is copied
    /// here; the tool then writes the rebuilt bundle elsewhere (e.g.
    /// `/etc/pki/ca-trust/extracted/`).
    anchor_dir: &'static str,
}

/// Ordered list of known trust-publish strategies. The first whose `tool`
/// exists on `PATH` AND whose `anchor_dir` is present is selected.
///
/// - RHEL / Fedora / CentOS / Amazon-Linux: `update-ca-trust extract`
///   reading from `/etc/pki/ca-trust/source/anchors`.
/// - Debian / Ubuntu: `update-ca-certificates` reading from
///   `/usr/local/share/ca-certificates`.
/// - Arch / p11-kit: `trust extract-compat` reading from the p11-kit
///   anchors dir.
const TRUST_STRATEGIES: &[TrustStrategy] = &[
    TrustStrategy {
        tool: "update-ca-trust",
        tool_args: &["extract"],
        anchor_dir: "/etc/pki/ca-trust/source/anchors",
    },
    TrustStrategy {
        tool: "update-ca-certificates",
        tool_args: &[],
        anchor_dir: "/usr/local/share/ca-certificates",
    },
    TrustStrategy {
        tool: "trust",
        tool_args: &["extract-compat"],
        anchor_dir: "/etc/ca-certificates/trust-source/anchors",
    },
];

/// Pure selector: given a predicate that answers "does this tool exist on
/// PATH?" and one that answers "does this anchor dir exist?", pick the first
/// applicable strategy from `TRUST_STRATEGIES`. Returns `None` when no
/// toolchain is present (env-var fallback then covers the host).
///
/// Factored out of `install_ca_cert_system` so the probe-to-strategy logic
/// is unit-testable without touching the real filesystem or `PATH`.
fn select_trust_strategy(
    tool_exists: impl Fn(&str) -> bool,
    anchor_dir_exists: impl Fn(&str) -> bool,
) -> Option<TrustStrategy> {
    TRUST_STRATEGIES
        .iter()
        .copied()
        .find(|s| tool_exists(s.tool) && anchor_dir_exists(s.anchor_dir))
}

/// Probe whether `tool` resolves on `PATH` by attempting to spawn it and
/// treating only `ENOENT` as "absent". A spawn that fails for any other
/// reason (e.g. permission) is treated as present so we still attempt the
/// real refresh and surface its error rather than silently falling through.
fn tool_on_path(tool: &str) -> bool {
    match Command::new(tool).arg("--version").output() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Install the Agentum CA certificate into the OS trust store using the
/// host's native toolchain. Probes for the correct refresh tool
/// (`update-ca-trust` on RHEL-family, `update-ca-certificates` on Debian,
/// `trust` on Arch) — no distro-string branching — copies the cert into
/// that tool's *anchor source* dir (never the read-only `extracted/` tree),
/// then runs the tool to rebuild the system bundle. When no toolchain is
/// present the env-var trust path (`set_ca_env_vars_system`) still covers
/// the host, so this is a no-op returning empty receipts (not an error).
///
/// Requires root to write into the anchor dir.
///
/// safety: the `ca_path` consumed here is shield-proxy's `LocalCa`
/// (`/var/lib/agentum/certs/ca.crt`) — the *only* MITM CA on the host.
/// Do not extend this function to mint a second CA or fetch one from a
/// remote source.
pub fn install_ca_cert_system(ca_path: &Path) -> Result<Vec<InstalledCa>> {
    let ca_str = ca_path.to_string_lossy();

    let strategy = match select_trust_strategy(tool_on_path, |dir| Path::new(dir).is_dir()) {
        Some(s) => s,
        None => {
            tracing::warn!(
                "No OS trust toolchain found on this host (update-ca-trust / \
                 update-ca-certificates / trust all absent or no matching anchor \
                 dir). OS-wide trust of the Agentum CA is not installed — but the \
                 env-var trust path (set_ca_env_vars_system) still covers every \
                 Node / OpenSSL / Python / requests / httpx / libcurl client via \
                 /etc/environment, so interception continues. Install the \
                 distro's `ca-certificates` package to enable OS-wide trust."
            );
            return Ok(Vec::new());
        }
    };

    let dest = format!("{}/{}", strategy.anchor_dir, CA_ANCHOR_FILENAME);
    if let Err(e) = std::fs::copy(ca_path, &dest) {
        tracing::warn!(
            dest = %dest,
            error = %e,
            "failed to copy CA cert into anchor dir (try: sudo cp {} {} manually)",
            ca_str,
            dest
        );
        return Ok(Vec::new());
    }
    tracing::info!(dest = %dest, "Agentum CA installed to anchor dir");

    // Run the selected refresh tool. The cert file is already in place, so a
    // non-zero exit warns (and the operator can re-run) but does not fail the
    // install — the receipt is still returned so uninstall can reverse it.
    let mut cmd = Command::new(strategy.tool);
    cmd.args(strategy.tool_args);
    match cmd.output() {
        Ok(out) if out.status.success() => {
            tracing::info!(tool = strategy.tool, "trust-store refresh succeeded");
        }
        Ok(out) => {
            tracing::warn!(
                tool = strategy.tool,
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "trust-store refresh returned non-zero (CA file is in place; \
                 re-run the refresh tool manually if OS-wide trust is required)"
            );
        }
        Err(e) => {
            tracing::warn!(
                tool = strategy.tool,
                error = %e,
                "failed to invoke refresh tool (CA file is in place; re-run manually)"
            );
        }
    }

    Ok(vec![InstalledCa {
        path: std::path::PathBuf::from(&dest),
        distro_tool: strategy.tool.to_string(),
    }])
}

/// Receipt from `install_ca_cert_system` — consumed by the Shield state
/// file to record a reversible action. One receipt per anchor directory
/// the cert was copied to.
pub struct InstalledCa {
    pub path: std::path::PathBuf,
    pub distro_tool: String,
}

/// Every TLS CA env var Shield writes into `/etc/environment`.
const CA_ENV_VARS: &[(&str, CaTarget)] = &[
    ("NODE_EXTRA_CA_CERTS", CaTarget::Agentum),
    ("SSL_CERT_FILE", CaTarget::Bundle),
    ("REQUESTS_CA_BUNDLE", CaTarget::Bundle),
    ("CURL_CA_BUNDLE", CaTarget::Bundle),
    ("HTTPX_CA_BUNDLE", CaTarget::Bundle),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaTarget {
    Agentum,
    Bundle,
}

fn ssl_cert_dir_candidate() -> Option<&'static str> {
    const CANDIDATE: &str = "/etc/ssl/certs";
    if Path::new(CANDIDATE).is_dir() {
        Some(CANDIDATE)
    } else {
        None
    }
}

/// Write every universal TLS-CA env var into `/etc/environment` so Node,
/// OpenSSL, `requests`, `httpx`, and libcurl clients all trust the Agentum
/// CA at next login / systemd user-service start.
pub fn set_ca_env_vars_system(ca_only_str: &str, ca_bundle_str: &str) -> Result<()> {
    set_ca_env_vars_at(
        Path::new("/etc/environment"),
        ca_only_str,
        ca_bundle_str,
        ssl_cert_dir_candidate(),
    )?;
    tracing::info!(
        ca_only = ca_only_str,
        ca_bundle = ca_bundle_str,
        ssl_cert_dir = ?ssl_cert_dir_candidate(),
        "TLS CA env vars set in /etc/environment (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, \
         SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, HTTPX_CA_BUNDLE)"
    );
    Ok(())
}

/// Testable core: upsert every TLS CA env var into an
/// `/etc/environment`-format file at `path`, preserving every unrelated
/// line, replacing (not duplicating) existing entries for any of the
/// managed variables, and committing via `write-to-tmp + rename(2)` so
/// concurrent readers never see torn content.
pub(crate) fn set_ca_env_vars_at(
    path: &Path,
    ca_only_str: &str,
    ca_bundle_str: &str,
    ssl_cert_dir: Option<&str>,
) -> Result<()> {
    use std::io::Write;

    for (label, value) in [
        ("Agentum CA path", ca_only_str),
        ("CA bundle path", ca_bundle_str),
        ("SSL_CERT_DIR", ssl_cert_dir.unwrap_or("")),
    ] {
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            anyhow::bail!("refusing to write CA env vars: {label} contains control characters");
        }
        if value.contains('"') {
            anyhow::bail!("refusing to write CA env vars: {label} contains double-quote");
        }
    }

    let mut managed: Vec<(String, String)> = Vec::with_capacity(CA_ENV_VARS.len() + 1);
    for (name, target) in CA_ENV_VARS {
        let value = match target {
            CaTarget::Agentum => ca_only_str,
            CaTarget::Bundle => ca_bundle_str,
        };
        managed.push(((*name).to_string(), value.to_string()));
    }
    if let Some(dir) = ssl_cert_dir {
        managed.push(("SSL_CERT_DIR".to_string(), dir.to_string()));
    }

    let managed_keys: Vec<&str> = managed.iter().map(|(k, _)| k.as_str()).collect();

    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(anyhow::anyhow!(
                "failed to read {}: {e} (need sudo?)",
                path.display()
            ));
        }
    };

    let mut out_lines: Vec<String> = Vec::with_capacity(existing.lines().count() + managed.len());
    for line in existing.lines() {
        let probe = line.trim_start().trim_start_matches("export ").trim_start();
        let is_managed = managed_keys
            .iter()
            .any(|k| probe.starts_with(&format!("{k}=")));
        if is_managed {
            continue;
        }
        out_lines.push(line.to_string());
    }
    for (name, value) in &managed {
        out_lines.push(format!("{name}=\"{value}\""));
    }
    let mut body = out_lines.join("\n");
    body.push('\n');

    // Under the systemd unit's ProtectSystem=strict sandbox, /etc is
    // read-only except for the specific file /etc/environment (via
    // ReadWritePaths=-/etc/environment). Creating a sibling tmp file next
    // to `path` in /etc fails with EROFS. Stage the tmp in /var/lib/agentum
    // (always writable under the unit) then copy-or-rename onto target.
    let tmp_path = {
        let staging = std::path::Path::new("/var/lib/agentum");
        if staging.is_dir() {
            staging.join(format!(
                "{}.agentum.tmp.{}",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
                std::process::id()
            ))
        } else {
            path.with_extension(format!("agentum.tmp.{}", std::process::id()))
        }
    };

    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to open {} for write: {e} (need sudo?)",
                    tmp_path.display()
                )
            })?;
        file.write_all(body.as_bytes())
            .map_err(|e| anyhow::anyhow!("failed to write {}: {e}", tmp_path.display()))?;
        file.flush()
            .map_err(|e| anyhow::anyhow!("failed to flush {}: {e}", tmp_path.display()))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o644);
        let _ = std::fs::set_permissions(&tmp_path, perms);
    }

    // rename(2) across bind-mount boundaries fails with EXDEV. Fallback:
    // fs::copy + remove — works anywhere the target is a ReadWritePaths
    // entry, even when the containing directory is RO.
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        if let Err(copy_err) = std::fs::copy(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            anyhow::bail!(
                "failed to update {}: rename: {e}; copy: {copy_err}",
                path.display()
            );
        }
        let _ = std::fs::remove_file(&tmp_path);
    }
    Ok(())
}

/// Compat shim for callers that only need the Node variable pinned.
/// Test-only.
#[cfg(test)]
pub(crate) fn set_node_extra_ca_certs_at(path: &Path, ca_str: &str) -> Result<()> {
    set_ca_env_vars_at(path, ca_str, ca_str, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s1_write_creates_file_with_single_line_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");

        set_node_extra_ca_certs_at(&path, "/home/alice/.agentum/ca-bundle.pem").unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            body.contains("NODE_EXTRA_CA_CERTS=\"/home/alice/.agentum/ca-bundle.pem\""),
            "fresh write includes the canonical NODE_EXTRA_CA_CERTS line: {body}"
        );
        assert!(
            body.ends_with('\n'),
            "file must end with newline for pam_env parse: {body:?}"
        );
        let first = body.lines().next().unwrap();
        let probe = first
            .trim_start()
            .trim_start_matches("export ")
            .trim_start();
        assert!(
            probe.starts_with("NODE_EXTRA_CA_CERTS=")
                || probe.starts_with("SSL_CERT_FILE=")
                || probe.starts_with("REQUESTS_CA_BUNDLE=")
                || probe.starts_with("CURL_CA_BUNDLE=")
                || probe.starts_with("HTTPX_CA_BUNDLE="),
            "first line is a managed CA env var, not a surprise preamble: {first:?}"
        );
    }

    #[test]
    fn s1_write_preserves_unrelated_lines_on_first_install() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        let existing = "# /etc/environment\n\
                        LANG=en_US.UTF-8\n\
                        PATH=\"/usr/local/sbin:/usr/local/bin:/usr/bin\"\n";
        std::fs::write(&path, existing).unwrap();

        set_node_extra_ca_certs_at(&path, "/var/lib/agentum/ca.crt").unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("# /etc/environment"));
        assert!(body.contains("LANG=en_US.UTF-8"));
        assert!(body.contains("PATH=\"/usr/local/sbin:/usr/local/bin:/usr/bin\""));
        assert!(body.contains("NODE_EXTRA_CA_CERTS=\"/var/lib/agentum/ca.crt\""));
    }

    #[test]
    fn s1_write_is_idempotent_across_repeated_calls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(&path, "LANG=en_US.UTF-8\n").unwrap();

        for _ in 0..3 {
            set_node_extra_ca_certs_at(&path, "/home/bob/ca.pem").unwrap();
        }

        let body = std::fs::read_to_string(&path).unwrap();
        let count = body
            .lines()
            .filter(|l| l.trim_start().starts_with("NODE_EXTRA_CA_CERTS="))
            .count();
        assert_eq!(
            count, 1,
            "exactly one NODE_EXTRA_CA_CERTS line after 3 installs: {body}"
        );
        assert!(body.contains("LANG=en_US.UTF-8"));
    }

    #[test]
    fn s1_write_replaces_outdated_ca_path_on_reinstall() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(
            &path,
            "LANG=en_US.UTF-8\nNODE_EXTRA_CA_CERTS=\"/old/path/ca.pem\"\nOTHER=1\n",
        )
        .unwrap();

        set_node_extra_ca_certs_at(&path, "/new/path/ca.pem").unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("/old/path/ca.pem"));
        assert!(body.contains("NODE_EXTRA_CA_CERTS=\"/new/path/ca.pem\""));
        assert_eq!(
            body.lines()
                .filter(|l| l.trim_start().starts_with("NODE_EXTRA_CA_CERTS="))
                .count(),
            1
        );
        assert!(body.contains("LANG=en_US.UTF-8"));
        assert!(body.contains("OTHER=1"));
    }

    #[test]
    fn s1_write_replaces_export_form_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(&path, "export NODE_EXTRA_CA_CERTS=\"/stale/path\"\n").unwrap();

        set_node_extra_ca_certs_at(&path, "/fresh/path").unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("/stale/path"));
        assert_eq!(
            body.lines()
                .filter(|l| {
                    let t = l.trim_start().trim_start_matches("export ").trim_start();
                    t.starts_with("NODE_EXTRA_CA_CERTS=")
                })
                .count(),
            1
        );
    }

    #[test]
    fn s1_write_returns_err_on_unwritable_target() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"i am a file not a dir").unwrap();
        let unwritable = blocker.join("environment");

        let result = set_node_extra_ca_certs_at(&unwritable, "/var/lib/agentum/ca.crt");
        assert!(result.is_err(), "got: {result:?}");
    }

    #[test]
    fn s1_write_rejects_control_chars_and_quotes_in_ca_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");

        assert!(set_node_extra_ca_certs_at(&path, "/ok\nMALICIOUS=1").is_err());
        assert!(set_node_extra_ca_certs_at(&path, "/ok\rMALICIOUS=1").is_err());
        assert!(set_node_extra_ca_certs_at(&path, "/ok\0trailing").is_err());
        assert!(set_node_extra_ca_certs_at(&path, "/ok\";MALICIOUS=1;x=\"").is_err());

        let exists_nonempty = std::fs::metadata(&path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        assert!(!exists_nonempty);
    }

    #[test]
    fn s1_write_format_is_universal_across_distros() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        set_node_extra_ca_certs_at(&path, "/var/lib/agentum/ca.crt").unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.ends_with('\n'));
        assert!(body.contains("NODE_EXTRA_CA_CERTS=\"/var/lib/agentum/ca.crt\""));
        assert!(!body.contains("export "));
    }

    #[test]
    fn s2_write_sets_every_universal_env_var() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        let ca_only = "/home/alice/.agentum/ca.pem";
        let bundle = "/home/alice/.agentum/ca-bundle.pem";
        let ssl_dir = "/tmp/fake-ssl-dir";

        set_ca_env_vars_at(&path, ca_only, bundle, Some(ssl_dir)).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains(&format!("NODE_EXTRA_CA_CERTS=\"{ca_only}\"")));
        for v in &[
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "HTTPX_CA_BUNDLE",
        ] {
            assert!(body.contains(&format!("{v}=\"{bundle}\"")));
        }
        assert!(body.contains(&format!("SSL_CERT_DIR=\"{ssl_dir}\"")));
    }

    #[test]
    fn s2_write_omits_ssl_cert_dir_when_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");

        set_ca_env_vars_at(&path, "/a/ca.pem", "/a/bundle.pem", None).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("SSL_CERT_DIR="));
        assert!(body.contains("NODE_EXTRA_CA_CERTS="));
        assert!(body.contains("SSL_CERT_FILE="));
    }

    #[test]
    fn s2_node_extra_ca_certs_points_at_ca_only_not_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        let ca_only = "/var/lib/agentum/ca.pem";
        let bundle = "/var/lib/agentum/ca-bundle.pem";

        set_ca_env_vars_at(&path, ca_only, bundle, None).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains(&format!("NODE_EXTRA_CA_CERTS=\"{ca_only}\"")));
        assert!(!body.contains(&format!("NODE_EXTRA_CA_CERTS=\"{bundle}\"")));
    }

    #[test]
    fn s2_write_is_idempotent_across_repeated_calls_for_every_var() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(&path, "LANG=en_US.UTF-8\n").unwrap();

        for _ in 0..3 {
            set_ca_env_vars_at(&path, "/a/ca.pem", "/a/bundle.pem", Some("/etc/ssl/certs"))
                .unwrap();
        }

        let body = std::fs::read_to_string(&path).unwrap();
        for v in &[
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "HTTPX_CA_BUNDLE",
            "SSL_CERT_DIR",
        ] {
            let count = body
                .lines()
                .filter(|l| {
                    let probe = l.trim_start().trim_start_matches("export ").trim_start();
                    probe.starts_with(&format!("{v}="))
                })
                .count();
            assert_eq!(count, 1, "exactly one {v} line after 3 installs: {body}");
        }
        assert!(body.contains("LANG=en_US.UTF-8"));
    }

    #[test]
    fn s2_write_replaces_every_var_on_reinstall() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(
            &path,
            "LANG=en_US.UTF-8\n\
             NODE_EXTRA_CA_CERTS=\"/old/ca.pem\"\n\
             SSL_CERT_FILE=\"/old/bundle.pem\"\n\
             REQUESTS_CA_BUNDLE=\"/old/bundle.pem\"\n\
             OTHER=1\n",
        )
        .unwrap();

        set_ca_env_vars_at(&path, "/new/ca.pem", "/new/bundle.pem", None).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("/old/ca.pem"));
        assert!(!body.contains("/old/bundle.pem"));
        assert!(body.contains("NODE_EXTRA_CA_CERTS=\"/new/ca.pem\""));
        assert!(body.contains("SSL_CERT_FILE=\"/new/bundle.pem\""));
        assert!(body.contains("REQUESTS_CA_BUNDLE=\"/new/bundle.pem\""));
        assert!(body.contains("LANG=en_US.UTF-8"));
        assert!(body.contains("OTHER=1"));
    }

    #[test]
    fn s2_write_replaces_export_form_for_every_var() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");
        std::fs::write(
            &path,
            "export NODE_EXTRA_CA_CERTS=\"/stale\"\n\
             export SSL_CERT_FILE=\"/stale-bundle\"\n\
             export CURL_CA_BUNDLE=\"/stale-bundle\"\n",
        )
        .unwrap();

        set_ca_env_vars_at(&path, "/fresh/ca.pem", "/fresh/bundle.pem", None).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("/stale"));
        assert!(!body.contains("export "));
        assert!(body.contains("NODE_EXTRA_CA_CERTS=\"/fresh/ca.pem\""));
        assert!(body.contains("SSL_CERT_FILE=\"/fresh/bundle.pem\""));
        assert!(body.contains("CURL_CA_BUNDLE=\"/fresh/bundle.pem\""));
    }

    #[test]
    fn s2_write_rejects_injection_in_any_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("environment");

        assert!(set_ca_env_vars_at(&path, "/ok\nMAL=1", "/ok/bundle", None).is_err());
        assert!(set_ca_env_vars_at(&path, "/ok/ca", "/ok\nMAL=1", None).is_err());
        assert!(set_ca_env_vars_at(&path, "/ok/ca", "/ok/bundle", Some("/ok\nMAL=1")).is_err());
        assert!(set_ca_env_vars_at(&path, "/ok\rMAL=1", "/ok/bundle", None).is_err());
        assert!(set_ca_env_vars_at(&path, "/ok\0tail", "/ok/bundle", None).is_err());
        assert!(set_ca_env_vars_at(&path, "/ok\"x", "/ok/bundle", None).is_err());
    }

    #[test]
    fn s2_install_ca_cert_system_tolerates_no_anchor_dirs() {
        let any_dir_present = TRUST_STRATEGIES
            .iter()
            .any(|s| Path::new(s.anchor_dir).is_dir());
        if any_dir_present {
            eprintln!(
                "s2_install_ca_cert_system_tolerates_no_anchor_dirs: at least one anchor \
                 dir exists on this host; skipping no-anchors assertion"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("agentum-ca.crt");
        std::fs::write(
            &ca_path,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let receipts = install_ca_cert_system(&ca_path)
            .expect("universal install must not Err when no anchor dirs exist");
        assert!(
            receipts.is_empty(),
            "no anchor dirs present → empty receipts (not Err): {receipts:?}",
            receipts = receipts
                .iter()
                .map(|r| r.path.display().to_string())
                .collect::<Vec<_>>()
        );
    }

    // ── Probe-to-strategy selection (pure, no real FS / PATH) ────────────

    /// RHEL-family: only `update-ca-trust` present → pick the pki anchors
    /// dir + `update-ca-trust extract`. This is the EROFS-fixing path
    /// proven broken live on Amazon Linux 2023.
    #[test]
    fn select_rhel_picks_update_ca_trust_with_extract() {
        let s = select_trust_strategy(
            |t| t == "update-ca-trust",
            |d| d == "/etc/pki/ca-trust/source/anchors",
        )
        .expect("update-ca-trust present → a strategy must be selected");
        assert_eq!(s.tool, "update-ca-trust");
        assert_eq!(s.tool_args, ["extract"].as_slice());
        assert_eq!(s.anchor_dir, "/etc/pki/ca-trust/source/anchors");
        // Never the read-only extracted/ tree.
        assert!(!s.anchor_dir.contains("/extracted"));
    }

    /// Debian/Ubuntu: only `update-ca-certificates` present → pick the
    /// /usr/local/share/ca-certificates dir + bare `update-ca-certificates`.
    #[test]
    fn select_debian_picks_update_ca_certificates() {
        let s = select_trust_strategy(
            |t| t == "update-ca-certificates",
            |d| d == "/usr/local/share/ca-certificates",
        )
        .expect("update-ca-certificates present → a strategy must be selected");
        assert_eq!(s.tool, "update-ca-certificates");
        assert!(s.tool_args.is_empty());
        assert_eq!(s.anchor_dir, "/usr/local/share/ca-certificates");
    }

    /// Arch / p11-kit: only `trust` present → `trust extract-compat`.
    #[test]
    fn select_arch_picks_trust_extract_compat() {
        let s = select_trust_strategy(
            |t| t == "trust",
            |d| d == "/etc/ca-certificates/trust-source/anchors",
        )
        .expect("trust present → a strategy must be selected");
        assert_eq!(s.tool, "trust");
        assert_eq!(s.tool_args, ["extract-compat"].as_slice());
    }

    /// Order precedence: when BOTH update-ca-trust and update-ca-certificates
    /// exist (some hybrid hosts ship both), prefer the RHEL native tool —
    /// it's first in TRUST_STRATEGIES and owns the pki anchors dir.
    #[test]
    fn select_prefers_update_ca_trust_when_both_present() {
        let s = select_trust_strategy(
            |t| t == "update-ca-trust" || t == "update-ca-certificates",
            |_| true,
        )
        .expect("both tools present → a strategy must be selected");
        assert_eq!(s.tool, "update-ca-trust");
    }

    /// No toolchain → None → caller falls back to env-var trust only.
    #[test]
    fn select_returns_none_when_no_tool_present() {
        let s = select_trust_strategy(|_| false, |_| true);
        assert!(s.is_none(), "no tool on PATH → no strategy: {s:?}");
    }

    /// Tool present but its anchor dir absent → that strategy is skipped.
    /// (e.g. update-ca-trust installed but /etc/pki/ca-trust never created.)
    #[test]
    fn select_skips_strategy_when_anchor_dir_missing() {
        let s = select_trust_strategy(|t| t == "update-ca-trust", |_| false);
        assert!(
            s.is_none(),
            "tool present but anchor dir absent → no strategy: {s:?}"
        );
    }
}
