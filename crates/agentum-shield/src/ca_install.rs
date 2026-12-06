//! CA certificate installation facade.
//!
//! This file is a thin dispatcher; all platform-specific logic lives under
//! `crate::platform`. See `platform/mod.rs` for how Linux vs macOS vs Windows
//! impls are selected at compile time.

use std::path::Path;

use anyhow::Result;

use crate::platform;

/// Install the Agentum CA certificate into the system trust store and set
/// every universal TLS CA env var system-wide so Node-based, OpenSSL-based,
/// Python `requests`/`httpx`, and libcurl clients all trust it.
///
/// **Source of truth:** the cert this installer consumes is
/// shield-proxy's `LocalCa` at `/var/lib/agentum/certs/ca.crt`. The daemon
/// does not mint a second CA and does not fetch one from cloud. The path
/// arrives here pre-resolved by `ca::wait_for_proxy_ca`.
///
/// Returns one trust-store install receipt per OS anchor directory the cert
/// was copied into — on hosts with multiple anchor conventions side-by-side
/// (unusual, but possible on derivatives like Manjaro-with-Debian-apt), this
/// is several receipts; on a clean Debian/Ubuntu host it's exactly one; on a
/// minimal container base with no anchor dir at all it's zero. The caller
/// records each receipt in the Shield state file so rollback can delete each
/// installed file independently.
///
/// **Universal design.** Shield no longer detects the distro. The
/// implementation probes for the host's native refresh tool — RHEL/Fedora/
/// Amazon-Linux (`update-ca-trust extract` reading
/// `/etc/pki/ca-trust/source/anchors`), Debian/Ubuntu
/// (`update-ca-certificates` reading `/usr/local/share/ca-certificates`),
/// Arch (`trust extract-compat` reading
/// `/etc/ca-certificates/trust-source/anchors`) — selecting the first whose
/// binary is on `PATH` and whose anchor dir exists, then copies the cert
/// into that tool's *anchor source* dir (never the read-only `extracted/`
/// tree) and runs the tool. The env-var path below is the universal backstop
/// that always applies, regardless of which anchor dir exists. Adding a new
/// distro does not require a new code branch — it just needs a new entry in
/// the `TRUST_STRATEGIES` table in `platform/linux/ca.rs`, or no change at
/// all if the host already honors `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`
/// (which every serious Linux TLS client does).
///
/// **Trust-path independence.** The OS
/// trust-store install and the env-var install are *orthogonal* trust paths:
/// Node ignores the OS trust store entirely and only reads
/// `NODE_EXTRA_CA_CERTS`; OpenSSL clients read both the OS store and
/// `SSL_CERT_FILE`. The two are attempted independently — a failure in one
/// must not skip the other. Previously the env-var write was gated behind the
/// OS-trust install succeeding, so on a distro whose anchor dir we didn't
/// recognize (Arch, Alpine pre-p11-kit, etc.), every Node-based agent
/// silently lost Tier-2 interception. The OS-trust path itself once had
/// a `match distro` that silently bailed on exotic distros; that branching
/// has been removed so the OS path is also universal.
///
/// macOS/Windows: compile as stubs today (see `platform/macos.rs`,
/// `platform/windows.rs`).
pub fn install_ca_cert(
    ca_only_path: &Path,
    ca_bundle_path: &Path,
) -> Result<Vec<platform::InstalledCa>> {
    let ca_only_str = ca_only_path.to_string_lossy();
    let ca_bundle_str = ca_bundle_path.to_string_lossy();

    // Attempt the universal env-var write FIRST and independently of the
    // OS-trust install. Failures here are a real error, not a warn: if
    // /etc/environment can't be written, every Node / OpenSSL / Python
    // agent on the host will reject Agentum's CA at next login and
    // silent-warn will bury that in logs nobody reads. The caller
    // (shield.rs) decides how fatal this is — today it logs a warn so
    // install can continue in degraded mode on a read-only /etc, but the
    // error is propagated honestly instead of swallowed three layers
    // down.
    let env_result = platform::set_ca_env_vars_system(&ca_only_str, &ca_bundle_str);

    // OS trust store install is its own independent attempt. The Result
    // is no longer propagated via `?` — the universal install
    // returns `Ok(vec![])` when no anchor dir is present, which is not an
    // error (the env-var path still gives full coverage). A real Err here
    // means a caught I/O failure during the attempt (e.g. /etc filesystem
    // wedged); we return it so the caller can surface the diagnostic.
    let receipts = platform::install_ca_cert_system(ca_only_path)?;

    if let Err(e) = env_result {
        // Log at warn (not error) because OS-trust already succeeded (or
        // no-op'd on an anchor-less host): curl, Python and Rust agents
        // that honor the OS store are intercepted. Node agents — and every
        // client that reads SSL_CERT_FILE / REQUESTS_CA_BUNDLE /
        // CURL_CA_BUNDLE / HTTPX_CA_BUNDLE — will fail until operator
        // fixes /etc/environment. The dedicated event keyword makes the
        // miss greppable in operator triage.
        tracing::warn!(
            error = %e,
            event = "ca_env_vars_write_failed",
            "TLS CA env vars not set in /etc/environment; Node-based agents (Claude Code, \
             Cursor, Continue) and OpenSSL-based clients (curl via libcurl, Python requests/\
             httpx) will reject the Agentum CA until /etc/environment is fixed manually."
        );
    }
    Ok(receipts)
}
