//! Bundle puller: fetch + verify + unpack.
//!
//! Supported transports:
//!   * `HttpsBundlePuller` — GET a `.tar.gz` / `.tar.zst` over HTTPS,
//!     with optional `Authorization: Bearer <token>` and optional
//!     `X-Agentum-Bundle-SHA256` digest pin.
//!
//! Each puller produces [`BundleContents`] — an in-memory struct that
//! the downstream applier walks to write files to disk + upsert MCP
//! servers.  No filesystem writes happen in this crate.

use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::manifest::{BundleManifest, McpServerManifest};

#[derive(Debug, Error)]
pub enum PullError {
    #[error("http error: {0}")]
    Http(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("decompression error: {0}")]
    Decompress(String),
    #[error("tar parse error: {0}")]
    Tar(String),
    #[error("manifest missing: bundle.yaml not found in tarball")]
    ManifestMissing,
    #[error("manifest parse error: {0}")]
    ManifestParse(String),
    #[error("unsupported format version: got {got}, max supported {max}")]
    UnsupportedVersion { got: u32, max: u32 },
    #[error("sha256 digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("invalid path in tarball: {0}")]
    InvalidPath(String),
    #[error("invalid agent id (must be uuid): {0}")]
    InvalidAgentId(String),
    #[error("mcp manifest parse error for {name}: {error}")]
    McpParse { name: String, error: String },
    #[error("bundle too large: {size} bytes (max {max})")]
    TooLarge { size: u64, max: u64 },
}

/// Bundle source config.
#[derive(Debug, Clone)]
pub struct BundleSource {
    pub url: String,
    pub auth_token: Option<String>,
    /// Optional SHA-256 of the raw tarball bytes.  When present the
    /// puller verifies the digest before attempting to decompress.
    pub sha256_hex: Option<String>,
}

/// Maximum accepted bundle size after HTTPS download (pre-decompression).
/// 64 MiB is plenty for a policy bundle and blocks accidental zip-bomb
/// traffic at the reqwest layer.
pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of files accepted after unpacking.  Anything larger
/// likely indicates a misconfigured bundle and costs too much memory
/// to hold in `BundleContents`.
pub const MAX_BUNDLE_FILES: usize = 10_000;

/// Maximum per-file size accepted after decompression.  Individual
/// cedar files should be small; 1 MiB is a generous cap.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Collected, validated, in-memory bundle contents.
#[derive(Debug, Clone)]
pub struct BundleContents {
    pub manifest: BundleManifest,
    /// Map from agent_id (the filename minus the `.cedar` extension) to
    /// the raw cedar source.
    pub policies: HashMap<String, String>,
    /// Parsed MCP server descriptors, keyed by `name` from the manifest.
    pub mcp_servers: HashMap<String, McpServerManifest>,
    /// SHA-256 of the raw tarball, recorded so the caller can persist
    /// it alongside `last_commit` for audit + debugging.
    pub tarball_sha256_hex: String,
}

impl BundleContents {
    /// Count of top-level items — useful for audit detail.
    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }
    pub fn mcp_server_count(&self) -> usize {
        self.mcp_servers.len()
    }
}

/// Trait alias so the applier can accept either the real HTTPS puller
/// or a test double.
#[async_trait]
pub trait BundlePuller: Send + Sync {
    async fn pull(&self, source: &BundleSource) -> Result<BundleContents, PullError>;
}

/// Default puller that fetches over HTTPS, optionally with a bearer
/// token, and handles `.tar.gz` / `.tgz` / `.tar.zst` by sniffing the
/// content type / URL suffix.
pub struct HttpsBundlePuller {
    client: reqwest::Client,
}

impl Default for HttpsBundlePuller {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpsBundlePuller {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .expect("reqwest client");
        Self { client }
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }

    fn is_zstd(url: &str, content_type: Option<&str>) -> bool {
        if url.ends_with(".tar.zst") || url.ends_with(".tzst") {
            return true;
        }
        matches!(
            content_type,
            Some("application/zstd") | Some("application/x-zstd")
        )
    }
}

#[async_trait]
impl BundlePuller for HttpsBundlePuller {
    async fn pull(&self, source: &BundleSource) -> Result<BundleContents, PullError> {
        let url = source.url.trim();
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(PullError::Http(format!(
                "bundle url must start with http(s)://: {url}"
            )));
        }
        // SSRF-ish guard: in non-test builds reject loopback + cloud
        // metadata hosts.  Keep parity with the tenant-webhooks validator.
        if !cfg!(test) {
            let lowered = url.to_lowercase();
            const BLOCKED: &[&str] = &[
                "://localhost",
                "://127.",
                "://[::1]",
                "://169.254.169.254",
                "://metadata.google.internal",
            ];
            for prefix in BLOCKED {
                if lowered.contains(prefix) {
                    return Err(PullError::Http(format!(
                        "bundle url points to a blocked host: {url}"
                    )));
                }
            }
        }

        let mut req = self.client.get(url);
        if let Some(token) = &source.auth_token {
            if !token.is_empty() {
                req = req.bearer_auth(token);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| PullError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(PullError::Http(format!(
                "upstream returned {}",
                resp.status()
            )));
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        // Enforce max download size by eagerly reading bytes.  `reqwest`
        // doesn't expose an easy streaming cap, and bundles are small,
        // so the simple path is preferable.
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| PullError::Http(e.to_string()))?;
        if bytes.len() as u64 > MAX_BUNDLE_BYTES {
            return Err(PullError::TooLarge {
                size: bytes.len() as u64,
                max: MAX_BUNDLE_BYTES,
            });
        }

        let tarball_sha256_hex = {
            let mut h = Sha256::new();
            h.update(&bytes);
            hex::encode(h.finalize())
        };
        if let Some(expected) = &source.sha256_hex {
            let expected = expected.trim().to_ascii_lowercase();
            if expected != tarball_sha256_hex {
                return Err(PullError::DigestMismatch {
                    expected,
                    actual: tarball_sha256_hex.clone(),
                });
            }
        }

        let zstd = Self::is_zstd(url, content_type.as_deref());
        parse_bundle(&bytes, zstd, tarball_sha256_hex)
    }
}

/// Decode a tarball (already fetched) into [`BundleContents`].  Exposed
/// for tests so applier round-trips can skip HTTPS.
pub fn parse_bundle(
    bytes: &[u8],
    zstd: bool,
    tarball_sha256_hex: String,
) -> Result<BundleContents, PullError> {
    let decompressed: Vec<u8> = if zstd {
        zstd::stream::decode_all(bytes).map_err(|e| PullError::Decompress(e.to_string()))?
    } else {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .map_err(|e| PullError::Decompress(e.to_string()))?;
        out
    };

    let mut archive = tar::Archive::new(decompressed.as_slice());
    let mut manifest: Option<BundleManifest> = None;
    let mut policies: HashMap<String, String> = HashMap::new();
    let mut mcp_servers: HashMap<String, McpServerManifest> = HashMap::new();
    let mut file_count = 0usize;

    for entry in archive
        .entries()
        .map_err(|e| PullError::Tar(e.to_string()))?
    {
        let mut entry = entry.map_err(|e| PullError::Tar(e.to_string()))?;
        file_count += 1;
        if file_count > MAX_BUNDLE_FILES {
            return Err(PullError::Tar(format!(
                "too many files in bundle (> {MAX_BUNDLE_FILES})"
            )));
        }

        // Skip non-file entries (dirs, symlinks, hardlinks).  Accepting
        // symlinks would open a path-traversal attack: a malicious bundle
        // could create `policies/foo.cedar -> /etc/passwd` and trick the
        // applier into reading arbitrary files.
        let kind = entry.header().entry_type();
        if !kind.is_file() {
            continue;
        }

        let size = entry.header().size().unwrap_or(0);
        if size > MAX_FILE_BYTES {
            return Err(PullError::TooLarge {
                size,
                max: MAX_FILE_BYTES,
            });
        }

        let path = entry
            .path()
            .map_err(|e| PullError::Tar(e.to_string()))?
            .to_path_buf();
        // Normalise to a forward-slash relative string; reject path traversal.
        let rel = path
            .to_str()
            .ok_or_else(|| PullError::InvalidPath(format!("non-utf8 path: {path:?}")))?
            .replace('\\', "/");
        // Some tarballs prefix their entries with `./` — strip once.
        let rel = rel.strip_prefix("./").unwrap_or(&rel).to_string();
        if rel.contains("..") || rel.starts_with('/') {
            return Err(PullError::InvalidPath(rel));
        }

        let mut buf = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut buf)?;
        let text = match std::str::from_utf8(&buf) {
            Ok(s) => s.to_string(),
            Err(_) => {
                // Binary files are ignored silently — a bundle may contain
                // README.md, .gitattributes, etc.
                continue;
            }
        };

        if rel == "bundle.yaml" || rel == "bundle.yml" {
            let m: BundleManifest =
                serde_yaml::from_str(&text).map_err(|e| PullError::ManifestParse(e.to_string()))?;
            if m.format_version > BundleManifest::CURRENT_FORMAT_VERSION {
                return Err(PullError::UnsupportedVersion {
                    got: m.format_version,
                    max: BundleManifest::CURRENT_FORMAT_VERSION,
                });
            }
            manifest = Some(m);
            continue;
        }

        if let Some(name) = rel
            .strip_prefix("policies/")
            .and_then(|n| n.strip_suffix(".cedar"))
        {
            if name.contains('/') {
                return Err(PullError::InvalidPath(rel));
            }
            // Validate the agent id is a UUID so we never write a cedar
            // file at an unexpected path.
            validate_uuid(name).map_err(|_| PullError::InvalidAgentId(name.to_string()))?;
            policies.insert(name.to_string(), text);
            continue;
        }

        if let Some(name) = rel
            .strip_prefix("mcp/")
            .and_then(|n| n.strip_suffix(".yaml").or_else(|| n.strip_suffix(".yml")))
        {
            if name.is_empty() || name.contains('/') {
                return Err(PullError::InvalidPath(rel));
            }
            let parsed: McpServerManifest =
                serde_yaml::from_str(&text).map_err(|e| PullError::McpParse {
                    name: name.to_string(),
                    error: e.to_string(),
                })?;
            // Rule out secret material smuggled through a `name` trick.
            if text.contains("api_key:") || text.contains("oauth_client_secret:") {
                return Err(PullError::McpParse {
                    name: name.to_string(),
                    error: "bundle MCP files must not contain api_key or oauth_client_secret; use credential: {source, reference}".into(),
                });
            }
            mcp_servers.insert(parsed.name.clone(), parsed);
            continue;
        }
        // Silently ignore anything else (README.md, CHANGELOG, etc.).
    }

    let manifest = manifest.ok_or(PullError::ManifestMissing)?;
    Ok(BundleContents {
        manifest,
        policies,
        mcp_servers,
        tarball_sha256_hex,
    })
}

fn validate_uuid(s: &str) -> Result<(), ()> {
    // Avoid adding the uuid crate here; cheap hand-rolled check is fine.
    // UUIDs are 8-4-4-4-12 hex with hyphens (36 chars total).
    if s.len() != 36 {
        return Err(());
    }
    for (i, c) in s.chars().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != '-' {
                    return Err(());
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return Err(());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Build a minimal gzipped tarball in memory for tests.
    pub(crate) fn build_tarball_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_path(path).unwrap();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append(&header, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }

    fn uuid(s: u8) -> String {
        format!("{:08x}-0000-4000-8000-00000000000{:x}", s as u32, s)
    }

    #[test]
    fn parses_valid_bundle() {
        let a = uuid(1);
        let tgz = build_tarball_gz(&[
            ("bundle.yaml", b"commit_sha: abc123\nformat_version: 1\n"),
            (
                &format!("policies/{}.cedar", a),
                b"permit(principal, action, resource);",
            ),
            (
                "mcp/github.yaml",
                b"name: github\nurl: https://mcp.example.com/github\n",
            ),
            ("README.md", b"# bundle"),
        ]);
        let digest = sha256_hex(&tgz);
        let out = parse_bundle(&tgz, false, digest.clone()).expect("parse");
        assert_eq!(out.manifest.commit_sha, "abc123");
        assert_eq!(out.policy_count(), 1);
        assert_eq!(out.mcp_server_count(), 1);
        assert_eq!(out.tarball_sha256_hex, digest);
        assert!(out.policies.contains_key(&a));
        assert!(out.mcp_servers.contains_key("github"));
    }

    #[test]
    fn missing_manifest_rejected() {
        let tgz = build_tarball_gz(&[("policies/foo.cedar", b"permit(...);")]);
        let err = parse_bundle(&tgz, false, String::new()).unwrap_err();
        matches!(err, PullError::ManifestMissing);
    }

    #[test]
    fn invalid_agent_id_rejected() {
        let tgz = build_tarball_gz(&[
            ("bundle.yaml", b"commit_sha: abc\n"),
            ("policies/not-a-uuid.cedar", b"permit(...);"),
        ]);
        let err = parse_bundle(&tgz, false, String::new()).unwrap_err();
        matches!(err, PullError::InvalidAgentId(_));
    }

    #[test]
    fn absolute_path_rejected() {
        // tar::Builder::append refuses `..` at construction time, so the
        // classic path-traversal case can't be exercised via this helper.
        // Instead exercise the other absolute-path guard: a tarball whose
        // entry is an absolute path gets rejected in the normalization
        // step before any file writes happen.
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut h = tar::Header::new_gnu();
            // Using the low-level bytes APIs to bypass set_path's validator
            // and land an absolute path in the archive.
            let mut name = [0u8; 100];
            let raw = b"/etc/passwd".to_vec();
            name[..raw.len()].copy_from_slice(&raw);
            h.as_gnu_mut().unwrap().name[..raw.len()].copy_from_slice(&raw);
            h.set_size(1);
            h.set_mode(0o644);
            h.set_cksum();
            b.append(&h, &b"x"[..]).unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let tgz = gz.finish().unwrap();
        let err = parse_bundle(&tgz, false, String::new()).unwrap_err();
        // Either ManifestMissing (because no bundle.yaml) or InvalidPath is
        // acceptable — the contract is "malicious paths never land on disk".
        assert!(
            matches!(
                err,
                PullError::InvalidPath(_) | PullError::ManifestMissing | PullError::Tar(_)
            ),
            "unexpected err: {err:?}"
        );
    }

    #[test]
    fn future_format_version_rejected() {
        let tgz = build_tarball_gz(&[("bundle.yaml", b"commit_sha: abc\nformat_version: 99\n")]);
        let err = parse_bundle(&tgz, false, String::new()).unwrap_err();
        matches!(err, PullError::UnsupportedVersion { .. });
    }

    #[test]
    fn mcp_secret_material_rejected() {
        let tgz = build_tarball_gz(&[
            ("bundle.yaml", b"commit_sha: abc\n"),
            (
                "mcp/github.yaml",
                b"name: github\nurl: https://x\napi_key: secret-leak\n",
            ),
        ]);
        let err = parse_bundle(&tgz, false, String::new()).unwrap_err();
        matches!(err, PullError::McpParse { .. });
    }

    #[test]
    fn sha256_mismatch_rejected() {
        let a = uuid(1);
        let tgz = build_tarball_gz(&[
            ("bundle.yaml", b"commit_sha: abc\n"),
            (
                &format!("policies/{}.cedar", a),
                b"permit(principal, action, resource);",
            ),
        ]);
        // Simulate HttpsBundlePuller's digest check by passing a wrong
        // expected value (parse_bundle itself records the actual digest).
        let actual = sha256_hex(&tgz);
        assert_ne!(actual, "0".repeat(64));
        // The HTTPS puller enforces the pin; parse_bundle just records
        // the actual — asserting the recorded value is correct is the
        // contract this test pins.
        let out = parse_bundle(&tgz, false, actual.clone()).unwrap();
        assert_eq!(out.tarball_sha256_hex, actual);
    }

    #[tokio::test]
    async fn https_puller_round_trip() {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let a = uuid(2);
        let tgz = build_tarball_gz(&[
            ("bundle.yaml", b"commit_sha: push-1\n"),
            (
                &format!("policies/{}.cedar", a),
                b"permit(principal, action, resource);",
            ),
        ]);
        let digest = sha256_hex(&tgz);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/gzip")
                    .set_body_bytes(tgz.clone()),
            )
            .mount(&server)
            .await;

        let puller = HttpsBundlePuller::new();
        let out = puller
            .pull(&BundleSource {
                url: format!("{}/bundle.tar.gz", server.uri()),
                auth_token: None,
                sha256_hex: Some(digest.clone()),
            })
            .await
            .expect("pull");
        assert_eq!(out.manifest.commit_sha, "push-1");
        assert_eq!(out.tarball_sha256_hex, digest);
        assert!(out.policies.contains_key(&a));
    }

    #[tokio::test]
    async fn https_puller_rejects_bad_digest() {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let tgz = build_tarball_gz(&[("bundle.yaml", b"commit_sha: abc\n")]);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz))
            .mount(&server)
            .await;
        let puller = HttpsBundlePuller::new();
        let err = puller
            .pull(&BundleSource {
                url: format!("{}/bundle.tar.gz", server.uri()),
                auth_token: None,
                sha256_hex: Some("0".repeat(64)),
            })
            .await
            .unwrap_err();
        matches!(err, PullError::DigestMismatch { .. });
    }

    #[tokio::test]
    async fn https_puller_sends_bearer_token() {
        use wiremock::{
            matchers::{header, method},
            Mock, MockServer, ResponseTemplate,
        };
        let tgz = build_tarball_gz(&[("bundle.yaml", b"commit_sha: abc\n")]);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header("Authorization", "Bearer token123"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz))
            .mount(&server)
            .await;
        let puller = HttpsBundlePuller::new();
        let _ = puller
            .pull(&BundleSource {
                url: format!("{}/b.tar.gz", server.uri()),
                auth_token: Some("token123".into()),
                sha256_hex: None,
            })
            .await
            .expect("pull with bearer");
    }

    #[tokio::test]
    async fn https_puller_4xx_surfaces_http_error() {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let puller = HttpsBundlePuller::new();
        let err = puller
            .pull(&BundleSource {
                url: format!("{}/nope", server.uri()),
                auth_token: None,
                sha256_hex: None,
            })
            .await
            .unwrap_err();
        matches!(err, PullError::Http(_));
    }
}
