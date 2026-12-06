//! Endpoint CA acquisition.
//!
//! **Single source of truth.** The shield-proxy owns the endpoint MITM
//! CA at `/var/lib/agentum/certs/ca.crt`. The shield daemon does NOT mint a
//! second CA, and does NOT fetch one from the cloud gateway. Its only job is
//! to *publish* the proxy-owned CA into the OS trust store and the universal
//! TLS env vars (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, etc.).
//!
//! `wait_for_proxy_ca` polls until shield-proxy has written its self-signed
//! root and returns the paths the publisher (`ca_install::install_ca_cert`)
//! consumes. The wait loop is the correctness backstop for cases where the
//! daemon's systemd unit started before the proxy's; under
//! `scripts/intercept.sh` (which starts the proxy first) it resolves
//! immediately.

use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

/// Where shield-proxy's `LocalCa::load_or_generate` writes the root cert.
/// The path mirrors `agentum-shield-proxy/src/main.rs:275-279`
/// (`AGENTUM__CERTS_DIR`, defaulting to `/var/lib/agentum/certs`).
const PROXY_CA_DIR: &str = "/var/lib/agentum/certs";
const PROXY_CA_FILENAME: &str = "ca.crt";

/// Paths to the CA cert files the daemon publishes.
///
/// The daemon publishes the proxy-owned CA into:
/// - `ca_only`  — the cert verbatim, written to `~/.agentum/ca.pem` (the path
///   `NODE_EXTRA_CA_CERTS` consumes — Node *appends* to its built-in roots).
/// - `bundle`   — `~/.agentum/ca-bundle.pem` = proxy CA concatenated with the
///   system root bundle (the path `SSL_CERT_FILE` and friends consume —
///   OpenSSL/curl/Python *replace* the system store).
#[derive(Debug)]
pub struct CaCertPaths {
    pub ca_only: PathBuf,
    pub bundle: PathBuf,
}

#[derive(Debug, Error)]
pub enum CaError {
    #[error("timed out after {0:?} waiting for shield-proxy to write {PROXY_CA_DIR}/{PROXY_CA_FILENAME}")]
    Timeout(Duration),
    #[error("shield-proxy CA at {0} is not a PEM certificate")]
    NotPem(PathBuf),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Block until shield-proxy has written its CA, then publish it under
/// `~/.agentum/`.
///
/// **Why poll instead of `inotify`?** The wait is short (typically <1s when
/// systemd ordering is set up; bounded by `timeout` otherwise). A polling
/// loop has zero kernel dependencies, works inside containers without
/// `CAP_SYS_ADMIN` for fanotify, and is correct on every Linux. The
/// granularity (250ms) is well below human-noticeable.
pub async fn wait_for_proxy_ca(timeout: Duration) -> Result<CaCertPaths, CaError> {
    let publish_dir = home_dir()
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "cannot determine home dir")
        })?
        .join(".agentum");
    wait_for_proxy_ca_at(Path::new(PROXY_CA_DIR), &publish_dir, timeout).await
}

/// Test-friendly variant — accepts explicit proxy-cert dir + publish dir,
/// so tests do not race on the process-global `$HOME`.
async fn wait_for_proxy_ca_at(
    proxy_ca_dir: &Path,
    publish_dir: &Path,
    timeout: Duration,
) -> Result<CaCertPaths, CaError> {
    let proxy_ca = proxy_ca_dir.join(PROXY_CA_FILENAME);
    let start = std::time::Instant::now();
    let interval = Duration::from_millis(250);
    let mut next_note = Duration::from_secs(10);
    loop {
        if proxy_ca.is_file() {
            break;
        }
        if start.elapsed() >= timeout {
            return Err(CaError::Timeout(timeout));
        }
        if start.elapsed() >= next_note {
            tracing::info!(
                waited_secs = start.elapsed().as_secs(),
                timeout_secs = timeout.as_secs(),
                path = %proxy_ca.display(),
                "still waiting for shield-proxy to publish its CA"
            );
            next_note += Duration::from_secs(10);
        }
        tokio::time::sleep(interval).await;
    }

    let pem = std::fs::read_to_string(&proxy_ca)?;
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(CaError::NotPem(proxy_ca));
    }

    let ca_dir = publish_dir.to_path_buf();
    std::fs::create_dir_all(&ca_dir)?;

    // Dir 0755 so agents running as different UIDs can read the CA files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_dir, std::fs::Permissions::from_mode(0o755))?;
    }

    let ca_only_path = ca_dir.join("ca.pem");
    std::fs::write(&ca_only_path, &pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_only_path, std::fs::Permissions::from_mode(0o644))?;
    }

    let bundle_path = ca_dir.join("ca-bundle.pem");
    let mut bundle = pem.clone();
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    match read_system_ca_bundle() {
        Ok(roots) => {
            bundle.push_str(&roots);
            tracing::debug!(
                bytes = bundle.len(),
                "built combined CA bundle: proxy CA + system roots"
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not read system CA bundle — SSL_CERT_FILE will contain only the \
                 proxy CA; non-LLM HTTPS connections (blind-tunneled) may reject."
            );
        }
    }
    std::fs::write(&bundle_path, &bundle)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bundle_path, std::fs::Permissions::from_mode(0o644))?;
    }

    Ok(CaCertPaths {
        ca_only: ca_only_path,
        bundle: bundle_path,
    })
}

/// Read the platform's system CA root bundle as PEM. Used to build the
/// `ca-bundle.pem` that `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` /
/// `CURL_CA_BUNDLE` / `HTTPX_CA_BUNDLE` point at — these env vars *replace*
/// the system trust store, so non-intercepted (blind-tunneled) hosts need
/// the system roots concatenated with the Agentum CA to verify.
fn read_system_ca_bundle() -> Result<String, std::io::Error> {
    let candidates = crate::platform::system_ca_bundle_paths();
    for path in candidates {
        match std::fs::read_to_string(path) {
            Ok(content) if content.contains("-----BEGIN CERTIFICATE-----") => {
                tracing::debug!(path, "read system CA bundle");
                return Ok(content);
            }
            Ok(_) => tracing::debug!(path, "file exists but contains no PEM certificates"),
            Err(_) => continue,
        }
    }
    if let Some(pem) = crate::platform::export_system_ca_bundle() {
        if pem.contains("-----BEGIN CERTIFICATE-----") {
            return Ok(pem);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("no system CA bundle at any of: {:?}", candidates),
    ))
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    const PEM_FIXTURE: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBfixture\n-----END CERTIFICATE-----\n";

    #[tokio::test]
    async fn returns_immediately_when_file_present() {
        let src = tempfile::tempdir().expect("src");
        let dst = tempfile::tempdir().expect("dst");
        std::fs::write(src.path().join(PROXY_CA_FILENAME), PEM_FIXTURE).expect("write");

        let start = Instant::now();
        let paths = wait_for_proxy_ca_at(src.path(), dst.path(), Duration::from_secs(5))
            .await
            .expect("wait");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "should be instant"
        );
        assert!(paths.ca_only.exists());
        assert!(paths.bundle.exists());
        assert_eq!(
            std::fs::read_to_string(&paths.ca_only).unwrap(),
            PEM_FIXTURE
        );
    }

    #[tokio::test]
    async fn returns_after_file_appears() {
        let src = tempfile::tempdir().expect("src");
        let dst = tempfile::tempdir().expect("dst");
        let target = src.path().join(PROXY_CA_FILENAME);

        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            std::fs::write(&target, PEM_FIXTURE).expect("write");
        });

        let paths = wait_for_proxy_ca_at(src.path(), dst.path(), Duration::from_secs(5))
            .await
            .expect("wait");
        writer.await.expect("join");
        assert!(paths.ca_only.exists());
    }

    #[tokio::test]
    async fn times_out_when_file_absent() {
        let src = tempfile::tempdir().expect("src");
        let dst = tempfile::tempdir().expect("dst");
        let err = wait_for_proxy_ca_at(src.path(), dst.path(), Duration::from_millis(150))
            .await
            .expect_err("should time out");
        match err {
            CaError::Timeout(_) => {}
            other => panic!("expected Timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_non_pem_file() {
        let src = tempfile::tempdir().expect("src");
        let dst = tempfile::tempdir().expect("dst");
        std::fs::write(src.path().join(PROXY_CA_FILENAME), b"garbage").expect("write");

        let err = wait_for_proxy_ca_at(src.path(), dst.path(), Duration::from_secs(1))
            .await
            .expect_err("not PEM");
        match err {
            CaError::NotPem(_) => {}
            other => panic!("expected NotPem, got {other:?}"),
        }
    }
}
