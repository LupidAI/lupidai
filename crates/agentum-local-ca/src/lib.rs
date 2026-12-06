//! Agentum local MITM CA — issue and cache per-host TLS leaf certificates.
//!
//! Extracted in sprint P.1a (ref: `docs/sprints/P.1a.md`) from
//! `agentum-gateway/src/local_ca.rs` so both the cloud gateway and the
//! endpoint `agentum-shield-proxy` can share the same CA issuance
//! machinery without the endpoint having to depend on the full
//! `agentum-gateway` crate.
//!
//! Behaviour is byte-for-byte identical to the pre-extraction module.

use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use ahash::RandomState;
use dashmap::DashMap;
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};

use agentum_core::AgentumError;

/// A PEM certificate + PEM private key pair for a specific host.
///
/// Wrapped in `Arc` so it is cloned out of the cache without copying the PEM strings.
#[derive(Clone)]
pub struct HostCert {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Local CA for issuing per-host TLS certificates used by the MITM proxy.
///
/// # Cert caching
///
/// The MITM proxy issues a unique leaf cert for every upstream hostname it
/// intercepts (e.g. `api.openai.com`, `api.stripe.com`). Without caching,
/// `issue_for_host` calls `rcgen::KeyPair::generate()` — a real ECDSA key
/// generation — on *every* CONNECT tunnel, adding 2–8 ms of pure crypto
/// overhead per request.
///
/// The `cert_cache` map (shard-locked via DashMap) stores generated certs
/// keyed by hostname.  Lookup is O(1) with a single shard lock, costing
/// ~200 ns instead of 2–8 ms for a cache hit.  Certs are stable until the
/// CA itself rotates, which is rare and operator-controlled via
/// `clear_cert_cache`.
///
/// # `canonical_cert_pem` vs `ca_cert`
///
/// `canonical_cert_pem` is the PEM that is served to clients and operators —
/// the one that must be imported into trust stores.  On the first `generate()`
/// it equals `ca_cert.pem()`.  On a `load_or_generate()` reload it is read
/// straight from disk (unchanged across restarts).
///
/// `ca_cert` + `ca_key` are used internally to sign leaf certs.  On reload
/// `ca_cert` is re-generated from fixed CA params + the loaded private key.
/// The issuer DN and AKI in leaf certs are derived from these and will match
/// the canonical cert's subject DN and SKI (same key → same public key → same
/// AKI/SKI hash), so TLS clients that have already trusted the canonical cert
/// continue to validate leaf certs correctly.
pub struct LocalCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    /// Authoritative CA cert PEM — served to clients, stable across restarts.
    canonical_cert_pem: String,
    cert_cache: DashMap<String, Arc<HostCert>, RandomState>,
}

// ─── CA parameter factory ─────────────────────────────────────────────────

/// Build the fixed CA certificate params used by both `generate()` and the
/// reload path in `load_or_generate()`.  Keeping params identical ensures the
/// issuer DN embedded in every leaf cert is consistent regardless of whether
/// we used a freshly generated CA cert or a reloaded one.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Agentum Local CA");
        dn.push(DnType::OrganizationName, "Agentum");
        dn
    };
    params
}

// ─── file helpers (H7) ────────────────────────────────────────────────────

/// Write `data` to `path` atomically: create a sibling temp file with
/// `mode` (unix; `create_new`, so the mode applies at creation — no
/// chmod-after window), fsync it, then rename over `path`.
fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), AgentumError> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ca-file");
    let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));
    // Stale temp from a crashed earlier run with the same pid — ignore errors.
    let _ = std::fs::remove_file(&tmp);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let result = (|| {
        let mut f = opts.open(&tmp)?;
        // The process umask can only clear bits, never add them, so the file
        // is at most `mode`. Pin it exactly (e.g. 0644 for the cert under a
        // restrictive umask) — this never loosens the key beyond 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(AgentumError::Io)
}

/// Ensure an existing CA key file is owner-only (0600). No-op off unix.
fn tighten_key_permissions(key_path: &Path) -> Result<(), AgentumError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_path)
            .map_err(AgentumError::Io)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %key_path.display(),
                mode = format!("{:o}", mode & 0o777),
                "CA private key had group/world permissions — tightening to 0600"
            );
            std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(AgentumError::Io)?;
        }
    }
    #[cfg(not(unix))]
    let _ = key_path;
    Ok(())
}

// ─── impl ─────────────────────────────────────────────────────────────────

impl LocalCa {
    /// Generate a new self-signed CA and initialise an empty cert cache.
    pub fn generate() -> Result<Self, AgentumError> {
        let key = KeyPair::generate().map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let ca_cert = ca_params()
            .self_signed(&key)
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let canonical_cert_pem = ca_cert.pem();
        Ok(Self {
            ca_cert,
            ca_key: key,
            canonical_cert_pem,
            cert_cache: DashMap::with_hasher(RandomState::new()),
        })
    }

    /// Load a persisted CA from `<certs_dir>/ca.crt` + `<certs_dir>/ca.key`,
    /// or generate a fresh one and persist those files if they do not yet exist.
    ///
    /// # Stability guarantee
    ///
    /// Reusing the same CA private key across restarts means operators only
    /// need to import `ca.crt` into their trust stores once.  Leaf certs issued
    /// after a reload still chain to the canonical CA cert because the issuer DN
    /// and Authority Key Identifier (AKI) are derived from the same key.
    ///
    /// # File format
    ///
    /// `ca.crt` — PEM-encoded X.509 certificate (served to clients)
    /// `ca.key` — PEM-encoded PKCS#8 private key (used to sign leaf certs)
    pub fn load_or_generate(certs_dir: &Path) -> Result<Self, AgentumError> {
        let cert_path = certs_dir.join("ca.crt");
        let key_path = certs_dir.join("ca.key");

        if cert_path.exists() && key_path.exists() {
            let canonical_cert_pem =
                std::fs::read_to_string(&cert_path).map_err(AgentumError::Io)?;
            // H7: an older build wrote ca.key 0644 — tighten before use.
            tighten_key_permissions(&key_path)?;
            let key_pem = std::fs::read_to_string(&key_path).map_err(AgentumError::Io)?;

            // Reconstruct the key from stored PEM.
            let key = KeyPair::from_pem(&key_pem)
                .map_err(|e| AgentumError::InvalidKey(format!("CA key reload: {e}")))?;

            // Re-generate an in-memory Certificate from the same fixed params + loaded key.
            // This Certificate is ONLY used to sign leaf certs; we never call .pem() on it
            // (canonical_cert_pem is served to clients instead).  The leaf certs' issuer DN
            // and AKI are derived from `ca_params()` DN and the key's public component —
            // both identical to what the original canonical cert contains.
            let ca_cert = ca_params()
                .self_signed(&key)
                .map_err(|e| AgentumError::InvalidKey(format!("CA cert reconstruct: {e}")))?;

            tracing::info!(path = %cert_path.display(), "reloaded CA certificate from disk");
            return Ok(Self {
                ca_cert,
                ca_key: key,
                canonical_cert_pem,
                cert_cache: DashMap::with_hasher(RandomState::new()),
            });
        }

        // No persisted CA yet — generate a fresh one and persist it.
        let ca = Self::generate()?;
        std::fs::create_dir_all(certs_dir).map_err(AgentumError::Io)?;
        // H7: the private key is created 0600 from the start (never briefly
        // world-readable) and renamed into place atomically; key first so a
        // crash can't leave a cert without its key. The cert is public (0644).
        write_atomic(&key_path, ca.ca_key.serialize_pem().as_bytes(), 0o600)?;
        write_atomic(&cert_path, ca.canonical_cert_pem.as_bytes(), 0o644)?;
        tracing::info!(path = %cert_path.display(), "generated and persisted new CA certificate");
        Ok(ca)
    }

    /// Return the CA certificate as PEM.  This is the canonical cert that agents
    /// and operators must import into their trust stores.  Stable across restarts
    /// when using `load_or_generate`.
    pub fn ca_cert_pem(&self) -> &str {
        &self.canonical_cert_pem
    }

    /// Return a leaf certificate for `hostname`, generating and caching it on
    /// the first call.
    ///
    /// Subsequent calls for the same hostname return an `Arc` clone of the
    /// cached value — no crypto, no allocation beyond the pointer copy.
    pub fn issue_for_host(&self, hostname: &str) -> Result<Arc<HostCert>, AgentumError> {
        // Fast path — ~200 ns DashMap shard lookup.
        if let Some(cert) = self.cert_cache.get(hostname) {
            return Ok(Arc::clone(&cert));
        }

        // Slow path — only runs once per unique hostname (~2–8 ms).
        let key = KeyPair::generate().map_err(|e| AgentumError::InvalidKey(e.to_string()))?;

        let mut params = CertificateParams::default();
        // If the SNI is a bare IP address (e.g. Claude Code resolves
        // api.anthropic.com before tunnelling), use an IP SAN so the client
        // TLS stack accepts the cert. Otherwise use a DNS SAN.
        let san = if let Ok(ip) = IpAddr::from_str(hostname) {
            SanType::IpAddress(ip)
        } else {
            SanType::DnsName(
                hostname
                    .to_string()
                    .try_into()
                    .map_err(|e: rcgen::Error| AgentumError::InvalidKey(e.to_string()))?,
            )
        };
        params.subject_alt_names = vec![san];
        params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, hostname);
            dn
        };
        // Authority Key Identifier links the leaf cert back to the CA cert.
        // Required by RFC 5280 §4.2.1.1 for non-self-issued certs. Without it,
        // Python's OpenSSL rejects the cert with "Missing Authority Key Identifier".
        params.use_authority_key_identifier_extension = true;
        // Extended Key Usage: mark this cert as valid for TLS server authentication.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;

        let host_cert = Arc::new(HostCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        });

        // Race-free: DashMap.insert overwrites if two threads generate for the
        // same host simultaneously — both certs are valid, and the last writer
        // wins.  This is safe because every generated cert is independently
        // signed by the same CA.
        self.cert_cache
            .insert(hostname.to_string(), Arc::clone(&host_cert));

        Ok(host_cert)
    }

    /// Evict all cached certs.  Call after a CA rotation so the next
    /// `issue_for_host` generates fresh certs signed by the new CA.
    pub fn clear_cert_cache(&self) {
        self.cert_cache.clear();
    }

    /// Number of hostnames currently cached (useful for metrics / tests).
    pub fn cached_host_count(&self) -> usize {
        self.cert_cache.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_ca_and_issue_cert() {
        let ca = LocalCa::generate().unwrap();
        let ca_pem = ca.ca_cert_pem();
        assert!(ca_pem.contains("BEGIN CERTIFICATE"));

        let host_cert = ca.issue_for_host("api.openai.com").unwrap();
        assert!(host_cert.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(host_cert.key_pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn different_hosts_get_different_certs() {
        let ca = LocalCa::generate().unwrap();
        let c1 = ca.issue_for_host("api.openai.com").unwrap();
        let c2 = ca.issue_for_host("api.stripe.com").unwrap();
        assert_ne!(c1.cert_pem, c2.cert_pem);
    }

    #[test]
    fn same_host_returns_cached_cert() {
        let ca = LocalCa::generate().unwrap();

        let c1 = ca.issue_for_host("api.openai.com").unwrap();
        let c2 = ca.issue_for_host("api.openai.com").unwrap();

        // Same PEM — came from the cache, not regenerated.
        assert_eq!(c1.cert_pem, c2.cert_pem);
        assert_eq!(c1.key_pem, c2.key_pem);
        assert_eq!(ca.cached_host_count(), 1);
    }

    #[test]
    fn cache_accumulates_distinct_hosts() {
        let ca = LocalCa::generate().unwrap();
        ca.issue_for_host("api.openai.com").unwrap();
        ca.issue_for_host("api.stripe.com").unwrap();
        ca.issue_for_host("api.anthropic.com").unwrap();
        assert_eq!(ca.cached_host_count(), 3);
    }

    #[test]
    fn clear_cert_cache_evicts_all_entries() {
        let ca = LocalCa::generate().unwrap();
        ca.issue_for_host("api.openai.com").unwrap();
        ca.issue_for_host("api.stripe.com").unwrap();
        assert_eq!(ca.cached_host_count(), 2);

        ca.clear_cert_cache();
        assert_eq!(ca.cached_host_count(), 0);

        // After clearing, a new cert is generated (different from pre-clear).
        // We can't easily compare PEMs here since the original is no longer
        // cached, but generation must not error.
        let after = ca.issue_for_host("api.openai.com");
        assert!(after.is_ok());
        assert_eq!(ca.cached_host_count(), 1);
    }

    #[test]
    fn arc_clones_share_identity_before_cache_clear() {
        let ca = LocalCa::generate().unwrap();
        let c1 = ca.issue_for_host("api.openai.com").unwrap();
        let c2 = ca.issue_for_host("api.openai.com").unwrap();
        // Arc::ptr_eq confirms both point to the exact same allocation.
        assert!(Arc::ptr_eq(&c1, &c2));
    }

    #[test]
    fn load_or_generate_creates_files_on_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let ca = LocalCa::load_or_generate(dir.path()).unwrap();
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(dir.path().join("ca.crt").exists());
        assert!(dir.path().join("ca.key").exists());
    }

    #[test]
    fn load_or_generate_reuses_same_ca_pem_across_restarts() {
        let dir = tempfile::tempdir().unwrap();

        // First call — generates and persists.
        let ca1 = LocalCa::load_or_generate(dir.path()).unwrap();
        let pem1 = ca1.ca_cert_pem().to_string();

        // Second call — reloads from disk.
        let ca2 = LocalCa::load_or_generate(dir.path()).unwrap();
        let pem2 = ca2.ca_cert_pem().to_string();

        // The canonical CA cert PEM served to clients must be identical across
        // restarts so operators only need to import it once.
        assert_eq!(pem1, pem2, "CA cert PEM must be stable across restarts");
    }

    #[test]
    fn reload_can_still_issue_leaf_certs() {
        let dir = tempfile::tempdir().unwrap();
        LocalCa::load_or_generate(dir.path()).unwrap();

        // Simulate a restart.
        let ca = LocalCa::load_or_generate(dir.path()).unwrap();
        let result = ca.issue_for_host("api.stripe.com");
        assert!(
            result.is_ok(),
            "leaf cert issuance must succeed after reload"
        );
    }

    /// H7 — the CA private key must never be group/world readable.
    #[cfg(unix)]
    #[test]
    fn generated_key_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        LocalCa::load_or_generate(dir.path()).unwrap();
        let mode = std::fs::metadata(dir.path().join("ca.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "ca.key mode was {:o}", mode & 0o777);
        // No temp files left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(
            names.iter().all(|n| n == "ca.key" || n == "ca.crt"),
            "{names:?}"
        );
    }

    /// H7 — an existing key written by an older build with 0644 is
    /// tightened to 0600 on load.
    #[cfg(unix)]
    #[test]
    fn loose_existing_key_is_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        LocalCa::load_or_generate(dir.path()).unwrap();
        let key = dir.path().join("ca.key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        LocalCa::load_or_generate(dir.path()).unwrap();
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "ca.key mode was {:o}", mode & 0o777);
    }
}
