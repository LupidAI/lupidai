/// External anchor backends for tamper-evident audit batches.
///
/// Supports Rekor (Sigstore transparency log) and S3 Object Lock as
/// external anchoring backends. The backend is selected per-tenant via
/// `tenant_settings.external_anchor_backend`.
use agentum_core::error::AgentumError;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use std::str::FromStr;
use uuid::Uuid;

// ── Backend selector ─────────────────────────────────────────────────────────

/// Which external anchor backend to use for a given tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorBackend {
    None,
    Rekor,
    S3,
}

impl FromStr for AnchorBackend {
    type Err = AgentumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "rekor" => Ok(AnchorBackend::Rekor),
            "s3" | "s3_object_lock" => Ok(AnchorBackend::S3),
            "none" | "" => Ok(AnchorBackend::None),
            other => Err(AgentumError::Gateway(format!(
                "unknown anchor backend: {other}"
            ))),
        }
    }
}

// ── Entry submitted to anchor ─────────────────────────────────────────────────

/// The payload submitted to an external anchor backend.
///
/// `Serialize` is required by the S3 backend (OPEN-33), which writes the
/// JSON-encoded entry as the WORM object body.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnchorEntry {
    pub tenant_id: String,
    pub batch_id: i64,
    pub merkle_root: String,
    pub signature: String,
    pub signing_key_id: String,
    pub signed_at: DateTime<Utc>,
}

// ── Receipt returned from anchor ──────────────────────────────────────────────

/// Proof returned by the anchor backend after a successful submission.
#[derive(Debug, Clone)]
pub struct AnchorReceipt {
    pub anchor_id: String,
    pub batch_id: i64,
    pub tenant_id: Option<String>,
    pub anchor_backend: String,
    /// Rekor: UUID of the transparency-log entry.
    pub rekor_uuid: Option<String>,
    /// Rekor: monotonically increasing log index.
    pub rekor_log_index: Option<i64>,
    /// Rekor: URL to the log entry.
    pub rekor_entry_url: Option<String>,
    /// S3: bucket name.
    pub s3_bucket: Option<String>,
    /// S3: object key.
    pub s3_key: Option<String>,
    /// S3: version ID (proves Object Lock).
    pub s3_version_id: Option<String>,
    pub anchored_at: DateTime<Utc>,
}

// ── Read side: external-root-witness (M1-E) ──────────────────────────────────

/// Fail-closed errors from FETCHING an externally-witnessed root at verify time
/// (M1-E). Distinct from the write-path `AgentumError` so the verify handler can
/// treat every variant as **"unavailable"** — a fetch/parse failure must NEVER be
/// read as a mismatch and must NEVER fail the whole verify (the external witness
/// is an additive layer over the internal chain + key-anchor). No
/// `unwrap`/`expect`/`panic` on any path here.
#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    /// Network/transport failure reaching the external store (Rekor/S3 down,
    /// timeout, TLS error, DNS).
    #[error("anchor witness transport: {0}")]
    Transport(String),
    /// The store returned a non-success HTTP status or a missing object.
    #[error("anchor witness not found or bad status: {0}")]
    NotFound(String),
    /// The response was reachable but its body could not be parsed / did not
    /// contain the anchored root in the expected shape.
    #[error("anchor witness parse: {0}")]
    Parse(String),
    /// The backend string on the anchor row is not one this build can fetch
    /// (e.g. S3 without the `s3-object-lock` feature).
    #[error("anchor witness backend unsupported: {0}")]
    Unsupported(String),
}

/// The subset of an `audit_integrity_anchors` row the verify-time witness fetch
/// needs. Populated by the caller (agentum-api) from the joined anchor row.
#[derive(Debug, Clone, Default)]
pub struct AnchorRow {
    pub anchor_backend: String,
    pub rekor_uuid: Option<String>,
    pub rekor_entry_url: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_key: Option<String>,
    pub s3_version_id: Option<String>,
    /// AWS region for the S3 GET. The write path stores bucket/key/version but not
    /// region in `audit_integrity_anchors`; the caller supplies it from
    /// `tenant_settings.anchor_s3_region` (else the default).
    pub s3_region: Option<String>,
}

/// Extract the anchored root/hash from a Rekor GET-entry JSON response.
///
/// The write path (`RekorAnchor::submit`) commits the batch `merkle_root` into a
/// `hashedrekord` entry at `spec.data.hash.value`. On GET, Rekor returns a map of
/// `uuid -> entry`, where each entry carries a base64-encoded `body` (the
/// canonical hashedrekord JSON). We decode `body` and read
/// `spec.data.hash.value`. As a fallback (and to keep tests simple), a
/// non-encoded inline `spec.data.hash.value` on the entry is also accepted.
///
/// Pure + fail-closed: any missing field → `AnchorError::Parse` (caller treats as
/// "unavailable", never a mismatch). No `unwrap`/`expect`.
fn extract_rekor_root(resp: &serde_json::Value) -> Result<String, AnchorError> {
    // Response is `{ "<uuid>": { ...entry... } }` — take the first entry.
    let entry = resp
        .as_object()
        .and_then(|m| m.values().next())
        .ok_or_else(|| AnchorError::Parse("Rekor response has no log entry".to_string()))?;

    // Preferred: base64-decode `body` → hashedrekord JSON → spec.data.hash.value.
    if let Some(body_b64) = entry.get("body").and_then(|v| v.as_str()) {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body_b64)
            .map_err(|e| AnchorError::Parse(format!("Rekor body base64: {e}")))?;
        let body_json: serde_json::Value = serde_json::from_slice(&decoded)
            .map_err(|e| AnchorError::Parse(format!("Rekor body json: {e}")))?;
        if let Some(v) = body_json
            .pointer("/spec/data/hash/value")
            .and_then(|v| v.as_str())
        {
            return Ok(v.to_string());
        }
    }

    // Fallback: inline (un-encoded) spec on the entry itself.
    if let Some(v) = entry
        .pointer("/spec/data/hash/value")
        .and_then(|v| v.as_str())
    {
        return Ok(v.to_string());
    }

    Err(AnchorError::Parse(
        "Rekor entry has no spec.data.hash.value".to_string(),
    ))
}

/// Extract the anchored `merkle_root` from an S3 object body.
///
/// The write path (`S3ObjectLockAnchor::submit`) stores the JSON-serialised
/// [`AnchorEntry`] as the object body, so the root is `merkle_root`. Pure +
/// fail-closed. No `unwrap`/`expect`.
// Only invoked from the `s3-object-lock` fetch path (or unit tests); allow it to
// be dead when that feature is off so a default build stays warning-clean.
#[cfg_attr(not(feature = "s3-object-lock"), allow(dead_code))]
fn extract_s3_root(body: &[u8]) -> Result<String, AnchorError> {
    let json: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| AnchorError::Parse(format!("S3 object json: {e}")))?;
    json.get("merkle_root")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| AnchorError::Parse("S3 object has no merkle_root".to_string()))
}

/// Timeout for a single verify-time witness GET (Rekor or S3). Verify is a
/// Viewer-gated, rate-limited operator action — not a hot path — but a hung
/// external store must not stall the whole verify, so bound it tightly.
const WITNESS_FETCH_TIMEOUT_SECS: u64 = 5;

/// Fetch the externally-witnessed root for an anchored batch (M1-E).
///
/// * **Rekor:** GET the log entry (`rekor_entry_url`) and extract the anchored
///   hash from the entry body.
/// * **S3:** GET the object (`s3_bucket`/`s3_key`/`s3_version_id`) and read the
///   anchored `merkle_root` from its JSON body.
///
/// Returns:
/// * `Ok(Some(root))` — fetch + parse OK; caller compares against the DB
///   `merkle_root` (equal → `verified`, differ → `mismatch` = STRONG tamper).
/// * `Ok(None)` — the row carries a backend but no locator to fetch by (e.g. a
///   Rekor row with no `rekor_entry_url`); nothing to cross-check.
/// * `Err(_)` — network/parse/unsupported failure; the caller treats this as
///   `"unavailable"` and does NOT fail the whole verify.
///
/// No `unwrap`/`expect`/`panic` on any path.
pub async fn fetch_anchored_root(row: &AnchorRow) -> Result<Option<String>, AnchorError> {
    match row.anchor_backend.parse::<AnchorBackend>() {
        Ok(AnchorBackend::Rekor) => fetch_rekor_root(row).await,
        Ok(AnchorBackend::S3) => fetch_s3_root(row).await,
        Ok(AnchorBackend::None) => Ok(None),
        Err(_) => Err(AnchorError::Unsupported(row.anchor_backend.clone())),
    }
}

async fn fetch_rekor_root(row: &AnchorRow) -> Result<Option<String>, AnchorError> {
    let Some(url) = row.rekor_entry_url.as_deref() else {
        // No locator to fetch by — nothing to cross-check.
        return Ok(None);
    };
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(WITNESS_FETCH_TIMEOUT_SECS))
        .build()
        .map_err(|e| AnchorError::Transport(format!("client build: {e}")))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AnchorError::Transport(format!("Rekor GET: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        return Err(AnchorError::NotFound(format!("Rekor GET status {status}")));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AnchorError::Parse(format!("Rekor GET json: {e}")))?;
    extract_rekor_root(&json).map(Some)
}

#[cfg(feature = "s3-object-lock")]
async fn fetch_s3_root(row: &AnchorRow) -> Result<Option<String>, AnchorError> {
    let (Some(bucket), Some(key)) = (row.s3_bucket.as_deref(), row.s3_key.as_deref()) else {
        return Ok(None);
    };
    let region = row
        .s3_region
        .clone()
        .unwrap_or_else(|| "us-east-1".to_string());
    let aws_region = aws_sdk_s3::config::Region::new(region);
    let config = aws_config::from_env()
        .region(aws_config::meta::region::RegionProviderChain::first_try(
            aws_region,
        ))
        .load()
        .await;
    let client = aws_sdk_s3::Client::new(&config);
    let mut req = client.get_object().bucket(bucket).key(key);
    if let Some(vid) = row.s3_version_id.as_deref() {
        req = req.version_id(vid);
    }
    let out = req
        .send()
        .await
        .map_err(|e| AnchorError::Transport(format!("S3 GetObject: {e}")))?;
    let bytes = out
        .body
        .collect()
        .await
        .map_err(|e| AnchorError::Transport(format!("S3 body: {e}")))?
        .into_bytes();
    extract_s3_root(&bytes).map(Some)
}

#[cfg(not(feature = "s3-object-lock"))]
async fn fetch_s3_root(_row: &AnchorRow) -> Result<Option<String>, AnchorError> {
    // Without the s3-object-lock feature this build cannot GET the object; treat
    // as unavailable (never a mismatch) so verify still completes.
    Err(AnchorError::Unsupported(
        "S3 witness fetch requires the 's3-object-lock' Cargo feature".to_string(),
    ))
}

// ── ExternalAnchor trait ──────────────────────────────────────────────────────

/// Implemented by each backend.
#[async_trait::async_trait]
pub trait ExternalAnchor: Send + Sync {
    async fn submit(&self, entry: &AnchorEntry) -> Result<AnchorReceipt, AgentumError>;
}

// ── Rekor backend ─────────────────────────────────────────────────────────────

/// Total timeout for a single Rekor submit (connect + transfer). OPEN-12 (B):
/// the transparency-log call previously had no timeout, so a slow or
/// unreachable Rekor instance could stall the caller (the flight recorder /
/// anchor worker) indefinitely. 5s is generous for a single small POST while
/// bounding the worst-case stall.
const REKOR_TIMEOUT_SECS: u64 = 5;

/// Sigstore Rekor public transparency log anchor.
pub struct RekorAnchor {
    base_url: String,
}

impl RekorAnchor {
    /// Use the public Sigstore Rekor instance.
    pub fn public() -> Self {
        Self {
            base_url: "https://rekor.sigstore.dev".to_string(),
        }
    }
}

#[async_trait::async_trait]
impl ExternalAnchor for RekorAnchor {
    async fn submit(&self, entry: &AnchorEntry) -> Result<AnchorReceipt, AgentumError> {
        // Build a hashedrekord entry for Rekor.
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(REKOR_TIMEOUT_SECS))
            .build()
            .map_err(|e| AgentumError::Gateway(format!("Rekor client build failed: {e}")))?;
        let body = serde_json::json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": {
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": entry.merkle_root,
                    }
                },
                "signature": {
                    "content": entry.signature,
                    "publicKey": {
                        "content": entry.signing_key_id,
                    }
                }
            }
        });

        let resp = client
            .post(format!("{}/api/v1/log/entries", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("Rekor submit failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "Rekor returned {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("Rekor parse failed: {e}")))?;

        // The response is a map of uuid → entry.
        let (uuid, entry_val) = json
            .as_object()
            .and_then(|m| m.iter().next())
            .ok_or_else(|| AgentumError::Gateway("Rekor response empty".to_string()))?;

        let log_index = entry_val
            .pointer("/verification/inclusionProof/logIndex")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);

        Ok(AnchorReceipt {
            anchor_id: Uuid::new_v4().to_string(),
            batch_id: entry.batch_id,
            tenant_id: Some(entry.tenant_id.clone()),
            anchor_backend: "rekor".to_string(),
            rekor_uuid: Some(uuid.clone()),
            rekor_log_index: Some(log_index),
            rekor_entry_url: Some(format!("{}/api/v1/log/entries/{uuid}", self.base_url)),
            s3_bucket: None,
            s3_key: None,
            s3_version_id: None,
            anchored_at: Utc::now(),
        })
    }
}

// ── S3 Object Lock backend ────────────────────────────────────────────────────

/// Amazon S3 Object Lock anchor (WORM compliance storage).
///
/// Requires:
/// - `s3-object-lock` Cargo feature enabled at compile time.
/// - `anchor_s3_bucket` populated in `tenant_settings`.
/// - AWS credentials reachable from the environment (IAM role, env vars, or AWS profile).
///
/// WARNING: Object Lock mode is set to COMPLIANCE — objects cannot be deleted or
/// overwritten until the retention date. Use GOVERNANCE mode or a non-Object-Lock bucket
/// for dev/staging. The retention period is hardcoded to 7 years (2562 days).
pub struct S3ObjectLockAnchor {
    pub bucket: String,
    pub prefix: String,
    pub region: String,
}

#[cfg(feature = "s3-object-lock")]
#[async_trait::async_trait]
impl ExternalAnchor for S3ObjectLockAnchor {
    async fn submit(&self, entry: &AnchorEntry) -> Result<AnchorReceipt, AgentumError> {
        use aws_sdk_s3::primitives::ByteStream;
        use aws_sdk_s3::types::{ObjectLockMode, ObjectLockRetainUntilDate};

        let region = aws_sdk_s3::config::Region::new(self.region.clone());
        let config = aws_config::from_env()
            .region(aws_config::meta::region::RegionProviderChain::first_try(
                region,
            ))
            .load()
            .await;
        let client = aws_sdk_s3::Client::new(&config);

        let key = format!(
            "{}/{}/{}.json",
            self.prefix.trim_end_matches('/'),
            entry.signed_at.format("%Y/%m/%d"),
            entry.batch_id,
        );

        let payload = serde_json::to_vec(entry)
            .map_err(|e| AgentumError::Gateway(format!("S3 anchor serialise: {e}")))?;

        // COMPLIANCE-mode retention is IRREVERSIBLE: the object cannot be
        // deleted or overwritten by anyone (including the root account) until
        // the retain-until date. 7 years (2562 days) is the typical
        // financial/SOX evidence horizon. Dev/staging MUST point at a
        // GOVERNANCE-mode or non-Object-Lock bucket or these objects pin
        // storage for 7 years.
        let retain_until = entry.signed_at + chrono::Duration::days(2562);
        let retain_s3 = aws_sdk_s3::primitives::DateTime::from_secs(retain_until.timestamp());

        let out = client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .body(ByteStream::from(payload))
            .object_lock_mode(ObjectLockMode::Compliance)
            .object_lock_retain_until_date(retain_s3)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("S3 PutObject failed: {e}")))?;

        let version_id = out.version_id().map(|s| s.to_string());

        Ok(AnchorReceipt {
            anchor_id: Uuid::new_v4().to_string(),
            batch_id: entry.batch_id,
            tenant_id: Some(entry.tenant_id.clone()),
            anchor_backend: "s3".to_string(),
            rekor_uuid: None,
            rekor_log_index: None,
            rekor_entry_url: None,
            s3_bucket: Some(self.bucket.clone()),
            s3_key: Some(key),
            s3_version_id: version_id,
            anchored_at: Utc::now(),
        })
    }
}

/// Compile-time stub when the `s3-object-lock` feature is disabled.
/// Returns `AgentumError::Config` (not `NotImplemented`) so DLQ entries are actionable.
#[cfg(not(feature = "s3-object-lock"))]
#[async_trait::async_trait]
impl ExternalAnchor for S3ObjectLockAnchor {
    async fn submit(&self, _entry: &AnchorEntry) -> Result<AnchorReceipt, AgentumError> {
        Err(AgentumError::Config(
            "S3ObjectLockAnchor requires the 's3-object-lock' Cargo feature. \
             Recompile agentum-audit with --features s3-object-lock, or change \
             this tenant's external_anchor_backend to 'rekor'."
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_rekor_root_from_base64_body() {
        // Rekor GET returns { uuid: { body: <base64 hashedrekord> } }.
        let hashedrekord = serde_json::json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": { "data": { "hash": { "algorithm": "sha256", "value": "abc123root" } } }
        });
        let body_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&hashedrekord).unwrap());
        let resp = serde_json::json!({ "some-uuid": { "body": body_b64 } });
        assert_eq!(extract_rekor_root(&resp).unwrap(), "abc123root");
    }

    #[test]
    fn extract_rekor_root_inline_fallback() {
        let resp = serde_json::json!({
            "u": { "spec": { "data": { "hash": { "value": "inlineroot" } } } }
        });
        assert_eq!(extract_rekor_root(&resp).unwrap(), "inlineroot");
    }

    #[test]
    fn extract_rekor_root_missing_is_parse_err() {
        let resp = serde_json::json!({ "u": { "verification": {} } });
        assert!(matches!(
            extract_rekor_root(&resp),
            Err(AnchorError::Parse(_))
        ));
        let empty = serde_json::json!({});
        assert!(matches!(
            extract_rekor_root(&empty),
            Err(AnchorError::Parse(_))
        ));
    }

    #[test]
    fn extract_s3_root_reads_merkle_root() {
        let entry = serde_json::json!({
            "tenant_id": "t1",
            "batch_id": 7,
            "merkle_root": "s3root99",
            "signature": "sig",
            "signing_key_id": "k",
            "signed_at": "2026-07-12T00:00:00Z"
        });
        let bytes = serde_json::to_vec(&entry).unwrap();
        assert_eq!(extract_s3_root(&bytes).unwrap(), "s3root99");
    }

    #[test]
    fn extract_s3_root_missing_is_parse_err() {
        assert!(matches!(extract_s3_root(b"{}"), Err(AnchorError::Parse(_))));
        assert!(matches!(
            extract_s3_root(b"not json"),
            Err(AnchorError::Parse(_))
        ));
    }

    #[tokio::test]
    async fn fetch_rekor_no_url_returns_none() {
        let row = AnchorRow {
            anchor_backend: "rekor".to_string(),
            ..Default::default()
        };
        // No rekor_entry_url → nothing to cross-check.
        assert_eq!(fetch_anchored_root(&row).await.unwrap(), None);
    }

    #[tokio::test]
    async fn fetch_unknown_backend_is_unsupported() {
        let row = AnchorRow {
            anchor_backend: "quantum".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            fetch_anchored_root(&row).await,
            Err(AnchorError::Unsupported(_))
        ));
    }

    // ── Verify-time witness fetch (wiremock over the Rekor HTTP GET) ──────────

    /// Build a Rekor GET-entry response whose committed hash is `root`, exactly
    /// as the write path (`RekorAnchor::submit`) commits it.
    fn rekor_get_response(root: &str) -> serde_json::Value {
        let hashedrekord = serde_json::json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": { "data": { "hash": { "algorithm": "sha256", "value": root } } }
        });
        let body_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&hashedrekord).unwrap());
        serde_json::json!({ "entry-uuid": { "body": body_b64 } })
    }

    /// Scenario (a) + (b) primitive: the fetched external root equals what was
    /// anchored. The caller (verify) compares this to the DB root: equal =>
    /// `verified`, differ => `mismatch`.
    #[tokio::test]
    async fn fetch_rekor_returns_anchored_root() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(rekor_get_response("ROOT_A")))
            .mount(&server)
            .await;

        let row = AnchorRow {
            anchor_backend: "rekor".to_string(),
            rekor_entry_url: Some(format!("{}/api/v1/log/entries/entry-uuid", server.uri())),
            ..Default::default()
        };
        let fetched = fetch_anchored_root(&row).await.unwrap();
        assert_eq!(fetched.as_deref(), Some("ROOT_A"));

        // Verified-match: fetched == DB root.
        assert_eq!(fetched.as_deref(), Some("ROOT_A"));
        // Mismatch: fetched != a tampered DB root.
        assert_ne!(fetched.as_deref(), Some("TAMPERED_ROOT"));
    }

    /// Scenario (c): the external store is unreachable / errors. Fetch returns
    /// `Err` — the caller maps this to `unavailable` and NEVER fails the verify.
    #[tokio::test]
    async fn fetch_rekor_server_error_is_err_not_mismatch() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let row = AnchorRow {
            anchor_backend: "rekor".to_string(),
            rekor_entry_url: Some(format!("{}/api/v1/log/entries/gone", server.uri())),
            ..Default::default()
        };
        // Err(NotFound) — the caller treats this as "unavailable", never a mismatch.
        assert!(matches!(
            fetch_anchored_root(&row).await,
            Err(AnchorError::NotFound(_))
        ));
    }

    /// Unreachable host (no server) → transport error (unavailable), not a panic
    /// and not a mismatch.
    #[tokio::test]
    async fn fetch_rekor_unreachable_is_transport_err() {
        let row = AnchorRow {
            anchor_backend: "rekor".to_string(),
            // A port nothing is listening on.
            rekor_entry_url: Some("http://127.0.0.1:1/api/v1/log/entries/x".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            fetch_anchored_root(&row).await,
            Err(AnchorError::Transport(_))
        ));
    }
}
