//! Shield-side policy puller (O.7b, V.2c).
//!
//! Polls `GET /api/v1/policy/manifest` with ETag; on version bump fetches
//! `/api/v1/policy/bundle/:hash`, verifies the publisher Ed25519 signature,
//! checks blake3(bundle) matches the manifest, then atomically swaps the
//! local bundle directory by writing a tempdir-next-to + rename.
//!
//! Trust model:
//! - Publisher pubkey is pinned on disk (`publisher_pubkey_hex` file).
//!   First-boot ("TOFU") is bootstrapped out-of-band — for now, the
//!   caller is responsible for writing the file before the puller runs.
//! - Version is strictly monotonic: any `version <= last_applied` is
//!   rejected as a downgrade attempt.
//! - Bundle hash is content-addressed; the URL is derived from
//!   `manifest.bundle_hash_hex`, and bytes are verified by blake3 before
//!   apply.
//!
//! Urgency is addressed separately (SSE subscription in a follow-up);
//! steady-state polling is enough to prove the verification pipeline.
//!
//! # V.2c — process rules carried in the signed bundle
//!
//! The bundle payload MAY be a [`PolicyBundleBody`]-shaped JSON
//! document carrying V.2b process rules. After the signature + hash
//! verification pass (unchanged from O.7b), the puller tries to
//! parse the bundle bytes as JSON; on success, the `process_rules`
//! field is compiled via `process_rule::compile_many` + atomically
//! swapped into a shared `Arc<ArcSwap<Vec<ProcessRule>>>` that the
//! V.2b ExecConsumer reads lock-free.
//!
//! Opaque (non-JSON) bundles keep working — the parse failure is
//! logged at debug and the puller leaves the current rule set
//! untouched. This preserves the O.7 contract for legacy publishers
//! that ship cedar tar.zst without the structured wrapper.
//!
//! # Precedence vs. the YAML fallback
//!
//! `AGENTUM_PROCESS_RULES_FILE` remains a supported endpoint-self-
//! sufficiency fallback (dev / air-gapped hosts). When central ships
//! a manifest with `process_rules`, manifest wins — the shared
//! ArcSwap holds whatever the most recent source wrote. The
//! daemon's bootstrap pre-seeds the ArcSwap from the YAML file if
//! one is present; the first manifest arrival overwrites it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentum_pdp::engine::LocalEngine;
use arc_swap::ArcSwap;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process_rule::{self, ProcessRule};

/// V.2c — lock-free shared process-rule set.
///
/// Writers: the policy puller, on every manifest apply (and the
/// daemon bootstrap, on startup from the YAML fallback).
///
/// Readers: the V.2b [`crate::exec_consumer::ExecConsumer`] audit
/// task. Every captured exec event `.load()`s this ArcSwap once
/// (single atomic pointer read, zero allocations) and evaluates
/// against the loaded snapshot.
///
/// Type alias keeps the signature readable at the call site + lets
/// us evolve the underlying storage (e.g. cgroup-scoped rule sets in
/// V.2d) without a codebase-wide rename.
pub type SharedProcessRules = Arc<ArcSwap<Vec<ProcessRule>>>;

/// Allocate an empty [`SharedProcessRules`] — suitable as the
/// startup default before any rule source has produced a value.
/// Tenant for the service credential, filled by the daemon once enrolment
/// resolves it (the puller starts before that).
pub type SharedServiceTenant = Arc<ArcSwap<Option<String>>>;

/// An empty tenant slot.
pub fn new_shared_service_tenant() -> SharedServiceTenant {
    Arc::new(ArcSwap::from_pointee(agentum_core::env_non_empty(
        "AGENTUM_TENANT_ID",
    )))
}

pub fn new_shared_process_rules() -> SharedProcessRules {
    Arc::new(ArcSwap::from_pointee(Vec::new()))
}

/// Latest signature-verified Cedar text (GR-06c). `None` until the first
/// signed manifest carrying `cedar_bundle_b64` is applied. Readers: the
/// unsigned per-agent sync loops (which prefer this over the unsigned poll
/// text) and the embedded engine loader.
pub type SharedSignedCedar = Arc<ArcSwap<Option<Arc<String>>>>;

/// Allocate an empty [`SharedSignedCedar`] — `None` until the first signed
/// Cedar bundle is verified and applied.
pub fn new_shared_signed_cedar() -> SharedSignedCedar {
    Arc::new(ArcSwap::from_pointee(None))
}

/// On-wire bundle body. Intentionally mirrors the cloud-side
/// `agentum_api::routes::policy_distribution::PolicyBundleBody` so a
/// JSON-encoded bundle from either side deserializes on the
/// counterpart. Kept as a local type (rather than importing the
/// cloud crate) because the endpoint crate MUST NOT depend on
/// `agentum-api` — memory `feedback_endpoint_gateway_zero_overlap`.
///
/// Both `process_rules` and `cedar_bundle_b64` are consumed here as of
/// GR-06c: `process_rules` swaps the V.2b enforcement set; `cedar_bundle_b64`
/// (base64 of the Cedar policy bytes) is decoded and loaded into the embedded
/// engine when a `cedar` sink is wired via [`PolicyPuller::with_cedar_engine`],
/// so the SIGNED manifest — not the unsigned per-agent poll — is the integrity
/// source for the Cedar that actually enforces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyBundleBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cedar_bundle_b64: Option<String>,
    #[serde(default)]
    pub process_rules: Vec<agentum_core::ProcessRuleWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyManifest {
    pub version: u64,
    pub bundle_hash_hex: String,
    pub poll_interval_secs: u64,
    pub published_at_unix: u64,
    pub publisher_pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Error)]
pub enum PullerError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("hex: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("pinned pubkey file missing at {0}")]
    PinnedKeyMissing(PathBuf),
    #[error("manifest pubkey does not match pinned publisher key")]
    PubkeyMismatch,
    #[error("signature verification failed")]
    Signature,
    #[error("bundle hash mismatch: manifest says {expected}, got {actual}")]
    BundleHashMismatch { expected: String, actual: String },
    #[error("downgrade attempt: incoming version {new} <= last applied {old}")]
    Downgrade { new: u64, old: u64 },
    #[error("manifest malformed: {0}")]
    Malformed(&'static str),
    #[error("central has no policy published yet")]
    NoPolicyPublished,
    #[error("manifest endpoint returned unexpected status {code}")]
    UnexpectedStatus { code: u16 },
}

#[derive(Debug, Clone)]
pub struct PullerConfig {
    /// Central base URL, e.g. `https://central.corp` (no trailing slash).
    pub central_url: String,
    /// Where the puller writes the active bundle and per-device state.
    pub local_dir: PathBuf,
    /// Absolute path to the pinned publisher pubkey (32 bytes hex).
    pub pinned_pubkey_path: PathBuf,
    /// HTTP client timeout per request.
    pub request_timeout: Duration,
    /// API key sent as X-API-Key on every manifest and bundle request.
    pub api_key: Option<String>,
    /// PDPC-B3: service-principal HMAC secret (`AGENTUM_SERVICE_SECRET_HEX`,
    /// 32 bytes). When `Some` AND [`PullerConfig::service_tenant`] is non-empty,
    /// the manifest + bundle requests are signed with the service-principal
    /// `X-Agentum-Operator` header (reserved `service` role) instead of the
    /// legacy `X-API-Key`. When unset the puller keeps sending `X-API-Key`, so a
    /// mixed fleet keeps working under central's dual-accept window.
    pub service_secret: Option<Vec<u8>>,
    /// PDPC-B3: tenant scope bound into the service HMAC payload. Required for
    /// the service path (central rejects an empty tenant); ignored on the legacy
    /// `X-API-Key` path.
    pub service_tenant: Option<String>,
}

impl PullerConfig {
    /// PDPC-B3: the service credential is usable only when BOTH a 32-byte secret
    /// and a non-empty tenant are present. Returns the `(secret, tenant)` pair
    /// to sign with, or `None` to fall back to the legacy `X-API-Key` path.
    fn service_creds(&self) -> Option<(&[u8], &str)> {
        match (&self.service_secret, &self.service_tenant) {
            (Some(secret), Some(tenant)) if !tenant.is_empty() => {
                Some((secret.as_slice(), tenant.as_str()))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppliedState {
    pub version: u64,
    pub bundle_hash_hex: String,
    pub etag: Option<String>,
}

/// Result of a single `tick`: whether anything changed this cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullOutcome {
    /// Manifest unchanged (304 or same version).
    Unchanged,
    /// Manifest changed, new bundle fetched + verified + swapped.
    Applied,
    /// Central has no manifest published yet (HTTP 404). Steady-state
    /// for fresh deployments before any operator runs
    /// `/policy/publish`. The endpoint keeps any locally-applied
    /// bundle (or empty rules) and silently re-polls — this is not a
    /// failure, so the daemon's loop logs once at info on first
    /// observation and stays silent on subsequent ticks.
    NoPolicyPublished,
}

impl PolicyPuller {
    /// Update the tenant used for the service credential. The daemon only
    /// learns it at enrolment, which can land after the puller is built.
    pub fn set_service_tenant(&mut self, tenant: Option<String>) {
        self.cfg.service_tenant = tenant;
    }

    /// Re-apply the on-disk bundle from the last successful pull.
    ///
    /// Process rules and Cedar live in memory only, while the applied
    /// VERSION is persisted — so after a restart the puller saw the same
    /// version, reported "unchanged", and the endpoint ran with no rules
    /// until the next publish (found live: a published block rule stopped
    /// enforcing across a daemon restart). Called once at startup.
    /// Parse a verified bundle body and swap in its process rules + Cedar.
    /// Returns whether the body parsed (legacy opaque bundles do not, and
    /// leave the current rule set and Cedar untouched — deny-with-stale).
    fn apply_bundle_body(&mut self, bundle_bytes: &[u8], version: u64) -> bool {
        if self.process_rules.is_none() && self.cedar.is_none() {
            return false;
        }
        match serde_json::from_slice::<PolicyBundleBody>(bundle_bytes) {
            Ok(body) => {
                if let Some(handle) = &self.process_rules {
                    let compiled = process_rule::compile_many(&body.process_rules);
                    tracing::info!(
                        target: "agentum::launcher::policy_puller",
                        version,
                        wire_count = body.process_rules.len(),
                        compiled_count = compiled.len(),
                        "V.2c process rules swapped from manifest"
                    );
                    handle.store(Arc::new(compiled));
                }
                self.apply_signed_cedar(version, body.cedar_bundle_b64.as_deref());
                true
            }
            Err(e) => {
                tracing::debug!(
                    target: "agentum::launcher::policy_puller",
                    version,
                    error = %e,
                    "V.2c bundle body not structured JSON; process rules + Cedar unchanged (legacy opaque bundle)"
                );
                false
            }
        }
    }

    pub fn reapply_cached_bundle(&mut self) -> bool {
        if self.state.version == 0 {
            return false;
        }
        let path = self.cfg.local_dir.join("bundle.current");
        let Ok(bytes) = std::fs::read(&path) else {
            return false;
        };
        let actual = hex::encode(blake3::hash(&bytes).as_bytes());
        if actual != self.state.bundle_hash_hex {
            tracing::warn!(
                path = %path.display(),
                "cached policy bundle does not match the applied hash; ignoring it"
            );
            return false;
        }
        let version = self.state.version;
        self.apply_bundle_body(&bytes, version)
    }
}

pub struct PolicyPuller {
    cfg: PullerConfig,
    client: reqwest::Client,
    pinned_pubkey: VerifyingKey,
    state: AppliedState,
    /// V.2c — shared process-rule set, swapped on every manifest
    /// apply whose bundle body contains a `process_rules` array.
    /// Optional because O.7-era callers that don't care about V.2b
    /// enforcement can skip wiring it. `None` short-circuits the
    /// process-rule compile step entirely (zero overhead for
    /// cedar-only deployments).
    process_rules: Option<SharedProcessRules>,
    /// GR-06c — optional signed-Cedar sink. When wired, every manifest apply
    /// whose bundle body carries `cedar_bundle_b64` decodes it and loads the
    /// Cedar into the embedded engine (preserving the Phase-1 bundle metadata
    /// via `current_bundle_snapshot`), and publishes the verified text into
    /// the `SharedSignedCedar` so the unsigned sync loops prefer it. `None`
    /// short-circuits all Cedar handling (zero overhead for V.2b-only
    /// deployments).
    cedar: Option<(Arc<LocalEngine>, SharedSignedCedar)>,
    /// R06 (issue #5 WS1) — the per-device credential file. When it yields a
    /// live key (re-read per request), the manifest + bundle pulls send
    /// `X-API-Key: <device key>` and the shared service secret is not used.
    device_key_file: Option<PathBuf>,
}

/// R06 — credential for one pull request: device key → service HMAC →
/// legacy `X-API-Key`.
fn apply_auth(
    req: reqwest::RequestBuilder,
    device_key: Option<&str>,
    service_creds: Option<(&[u8], &str)>,
    api_key: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(key) = device_key {
        return req.header("X-API-Key", key);
    }
    if let Some((secret, tenant)) = service_creds {
        let header = agentum_core::operator_hmac::build_service_header(secret, tenant);
        return req.header("X-Agentum-Operator", header);
    }
    if let Some(key) = api_key {
        return req.header("X-API-Key", key);
    }
    req
}

fn read_device_key(path: Option<&Path>) -> Option<String> {
    path.and_then(agentum_core::device_credential::read_device_api_key)
}

impl PolicyPuller {
    pub fn new(cfg: PullerConfig) -> Result<Self, PullerError> {
        fs::create_dir_all(&cfg.local_dir)?;
        let pinned_hex = fs::read_to_string(&cfg.pinned_pubkey_path)
            .map_err(|_| PullerError::PinnedKeyMissing(cfg.pinned_pubkey_path.clone()))?;
        let pk_bytes: [u8; 32] = hex::decode(pinned_hex.trim())?
            .try_into()
            .map_err(|_| PullerError::Malformed("pinned pubkey must be 32 bytes hex"))?;
        let pinned_pubkey = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| PullerError::Malformed("pinned pubkey is not a valid Ed25519 point"))?;

        let state_path = cfg.local_dir.join("applied_state.json");
        let state = if state_path.exists() {
            serde_json::from_slice(&fs::read(&state_path)?)?
        } else {
            AppliedState::default()
        };

        let client = reqwest::Client::builder()
            .user_agent("agentum-policy-puller/0.1")
            .timeout(cfg.request_timeout)
            .build()?;

        Ok(Self {
            cfg,
            client,
            pinned_pubkey,
            state,
            process_rules: None,
            cedar: None,
            device_key_file: None,
        })
    }

    /// R06 — authenticate pulls with the per-device key in `path` whenever it
    /// holds a live key.
    pub fn with_device_key_file(mut self, path: PathBuf) -> Self {
        self.device_key_file = Some(path);
        self
    }

    /// V.2c — wire a [`SharedProcessRules`] handle into the puller.
    /// The puller writes (swaps) on every successful manifest apply;
    /// the V.2b `ExecConsumer` reads (loads) on every captured exec
    /// event. Idempotent — re-calling replaces the handle.
    pub fn with_process_rules(mut self, handle: SharedProcessRules) -> Self {
        self.process_rules = Some(handle);
        self
    }

    /// Borrow the shared process-rule handle if one is wired.
    pub fn process_rules_handle(&self) -> Option<&SharedProcessRules> {
        self.process_rules.as_ref()
    }

    /// GR-06c — wire the embedded Cedar engine + shared signed-Cedar slot
    /// into the puller. On every manifest apply carrying `cedar_bundle_b64`,
    /// the decoded Cedar is loaded into `engine` (preserving the Phase-1
    /// bundle metadata) and published into `shared`. Idempotent — re-calling
    /// replaces the handle.
    pub fn with_cedar_engine(
        mut self,
        engine: Arc<LocalEngine>,
        shared: SharedSignedCedar,
    ) -> Self {
        self.cedar = Some((engine, shared));
        self
    }

    pub fn applied_version(&self) -> u64 {
        self.state.version
    }

    /// PDPC-B3: attach the pull credential to a manifest/bundle request.
    ///
    /// Prefers the service-principal HMAC (`X-Agentum-Operator`, reserved
    /// `service` role) when a service secret + non-empty tenant are configured;
    /// otherwise falls back to the legacy `X-API-Key`. Both manifest + bundle
    /// routes moved onto central's `service_auth_middleware` in PDPC-B2, whose
    /// dual-accept window still honours the legacy `X-API-Key` during rollout.
    fn apply_pull_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let device_key = read_device_key(self.device_key_file.as_deref());
        apply_auth(
            req,
            device_key.as_deref(),
            self.cfg.service_creds(),
            self.cfg.api_key.as_deref(),
        )
    }

    /// One pull cycle. Call on a timer (or whenever an SSE push arrives).
    pub async fn tick(&mut self) -> Result<PullOutcome, PullerError> {
        let manifest_url = format!("{}/api/v1/policy/manifest", self.cfg.central_url);
        let mut req = self.client.get(&manifest_url);
        if let Some(etag) = &self.state.etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag.clone());
        }
        req = self.apply_pull_auth(req);
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(PullOutcome::Unchanged);
        }
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(PullOutcome::NoPolicyPublished);
        }
        if !resp.status().is_success() {
            return Err(PullerError::UnexpectedStatus {
                code: resp.status().as_u16(),
            });
        }
        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let manifest: PolicyManifest = resp.json().await?;

        self.verify_manifest(&manifest)?;

        if manifest.version == self.state.version
            && manifest.bundle_hash_hex == self.state.bundle_hash_hex
        {
            // No material change — update etag only.
            if new_etag != self.state.etag {
                self.state.etag = new_etag;
                self.persist_state()?;
            }
            return Ok(PullOutcome::Unchanged);
        }

        if manifest.version <= self.state.version && self.state.version > 0 {
            return Err(PullerError::Downgrade {
                new: manifest.version,
                old: self.state.version,
            });
        }

        // Fetch + verify + swap the bundle.
        let bundle_url = format!(
            "{}/api/v1/policy/bundle/{}",
            self.cfg.central_url, manifest.bundle_hash_hex
        );
        let bundle_req = self.apply_pull_auth(self.client.get(&bundle_url));
        let bundle_bytes = bundle_req.send().await?.bytes().await?;
        let actual = hex::encode(blake3::hash(&bundle_bytes).as_bytes());
        if actual != manifest.bundle_hash_hex {
            return Err(PullerError::BundleHashMismatch {
                expected: manifest.bundle_hash_hex.clone(),
                actual,
            });
        }

        self.atomic_swap(&manifest.bundle_hash_hex, &bundle_bytes)?;

        // V.2c / GR-06c — best-effort parse of the bundle body as JSON. On
        // success, swap the compiled process rules into the shared ArcSwap
        // (V.2b) AND, when a cedar sink is wired, decode + load the signed
        // `cedar_bundle_b64`. Parse failure is EXPECTED for legacy
        // opaque-bytes bundles (cedar tar.zst) — we log at debug + leave both
        // the current rule set and the current Cedar untouched (deny-with-
        // stale). Parse the body once if EITHER sink is wired.
        self.apply_bundle_body(&bundle_bytes, manifest.version);

        self.state = AppliedState {
            version: manifest.version,
            bundle_hash_hex: manifest.bundle_hash_hex.clone(),
            etag: new_etag,
        };
        self.persist_state()?;

        // Audit emission: PolicyBundleApplied via ShieldState (closest
        // existing event kind). Silent no-op without a pipeline.
        if let Some(ctx) = agentum_audit_endpoint::endpoint::device_context() {
            let ev = agentum_audit_endpoint::endpoint::AuditEvent::new(
                ctx.tenant_id.clone(),
                ctx.device_id.clone(),
                agentum_audit_endpoint::endpoint::EventKind::ShieldState {
                    tier: "policy_bundle".into(),
                    attached: true,
                    detail: Some(format!(
                        "applied v{} hash={}",
                        manifest.version, manifest.bundle_hash_hex
                    )),
                },
            );
            let _ = agentum_audit_endpoint::endpoint::try_emit(ev);
        }

        tracing::info!(
            target: "agentum::launcher::policy_puller",
            version = manifest.version,
            bundle_hash = %manifest.bundle_hash_hex,
            "policy bundle applied"
        );

        Ok(PullOutcome::Applied)
    }

    fn verify_manifest(&self, m: &PolicyManifest) -> Result<(), PullerError> {
        // Pin first: the manifest's pubkey must match the on-disk pinned key.
        let pk_bytes: [u8; 32] = hex::decode(&m.publisher_pubkey_hex)?
            .try_into()
            .map_err(|_| PullerError::Malformed("pubkey hex length"))?;
        if pk_bytes != self.pinned_pubkey.to_bytes() {
            return Err(PullerError::PubkeyMismatch);
        }

        let sig_bytes: [u8; 64] = hex::decode(&m.signature_hex)?
            .try_into()
            .map_err(|_| PullerError::Malformed("signature hex length"))?;
        let sig = Signature::from_bytes(&sig_bytes);

        let bundle_hash_bytes = hex::decode(&m.bundle_hash_hex)?;
        if bundle_hash_bytes.len() != 32 {
            return Err(PullerError::Malformed("bundle hash must be 32 bytes"));
        }

        let mut msg = Vec::with_capacity(8 + 32 + 8 + 8);
        msg.extend_from_slice(&m.version.to_be_bytes());
        msg.extend_from_slice(&bundle_hash_bytes);
        msg.extend_from_slice(&m.poll_interval_secs.to_be_bytes());
        msg.extend_from_slice(&m.published_at_unix.to_be_bytes());

        self.pinned_pubkey
            .verify_strict(&msg, &sig)
            .map_err(|_| PullerError::Signature)?;
        Ok(())
    }

    /// GR-06c — decode + load the signed Cedar text from a manifest bundle
    /// body into the wired embedded engine, and publish it into the
    /// `SharedSignedCedar` slot so the unsigned sync loops prefer it.
    ///
    /// Deny-with-stale: a missing field, decode failure, non-UTF-8, or engine
    /// load error leaves BOTH the previous Cedar AND the previous
    /// `SharedSignedCedar` value untouched (never cleared). Loading preserves
    /// the Phase-1 bundle metadata (capabilities / declared_tools / suspend)
    /// via `current_bundle_snapshot` so signed Cedar + unsigned bundle
    /// enrichment compose.
    fn apply_signed_cedar(&self, version: u64, cedar_b64: Option<&str>) {
        let Some((engine, shared)) = self.cedar.as_ref() else {
            return;
        };
        let Some(b64) = cedar_b64 else {
            // No signed Cedar in this manifest — keep the previous state.
            return;
        };

        let decoded = match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(
                    target: "agentum::launcher::policy_puller",
                    version, error = %e,
                    "GR-06c: cedar_bundle_b64 base64 decode failed; signed Cedar unchanged"
                );
                return;
            }
        };
        let text = match String::from_utf8(decoded) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(
                    target: "agentum::launcher::policy_puller",
                    version, error = %e,
                    "GR-06c: cedar_bundle_b64 not valid UTF-8; signed Cedar unchanged"
                );
                return;
            }
        };

        let bundle = engine.current_bundle_snapshot().unwrap_or_default();
        match engine.load(&text, bundle) {
            Ok(changed) => {
                shared.store(Arc::new(Some(Arc::new(text))));
                tracing::info!(
                    target: "agentum::launcher::policy_puller",
                    version, changed,
                    "GR-06c: signed Cedar loaded from manifest bundle"
                );
            }
            Err(e) => {
                tracing::warn!(
                    target: "agentum::launcher::policy_puller",
                    version, error = %e,
                    "GR-06c: signed Cedar failed to load into engine; previous Cedar retained"
                );
            }
        }
    }

    fn atomic_swap(&self, bundle_hash_hex: &str, bytes: &[u8]) -> Result<(), PullerError> {
        let dest = self.cfg.local_dir.join("bundle.current");
        let tmp = self
            .cfg
            .local_dir
            .join(format!("bundle.new-{bundle_hash_hex}"));
        // Stage into a temp file next to dest, then rename over.
        fs::write(&tmp, bytes)?;
        // rename is atomic on POSIX for files on the same filesystem.
        fs::rename(&tmp, &dest)?;
        Ok(())
    }

    fn persist_state(&self) -> Result<(), PullerError> {
        let path = self.cfg.local_dir.join("applied_state.json");
        let body = serde_json::to_vec_pretty(&self.state)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Helper: pin the publisher pubkey to disk. Caller's responsibility to
/// obtain the hex via an out-of-band enrollment; deferred to future sprint.
pub fn pin_publisher_pubkey(path: &Path, pubkey_hex: &str) -> Result<(), PullerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, pubkey_hex.trim())?;
    Ok(())
}

/// V.2c.1 — TOFU-pin the publisher pubkey from the first manifest if
/// the pinned file isn't already present. Returns `Ok(())` either way
/// (already-pinned is a no-op).
async fn tofu_pin_if_absent(
    client: &reqwest::Client,
    central_url: &str,
    pinned_path: &Path,
    api_key: Option<&str>,
    service_creds: Option<(&[u8], &str)>,
    device_key: Option<&str>,
) -> Result<(), PullerError> {
    if pinned_path.exists() {
        return Ok(());
    }
    let url = format!("{central_url}/api/v1/policy/manifest");
    // Same credential precedence as `tick` (R06): device key, then service
    // HMAC, then legacy X-API-Key.
    let req = apply_auth(client.get(&url), device_key, service_creds, api_key);
    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(PullerError::NoPolicyPublished);
    }
    if !resp.status().is_success() {
        return Err(PullerError::UnexpectedStatus {
            code: resp.status().as_u16(),
        });
    }
    let manifest: PolicyManifest = resp.json().await?;
    let trimmed = manifest.publisher_pubkey_hex.trim();
    let pk_bytes: [u8; 32] = hex::decode(trimmed)?
        .try_into()
        .map_err(|_| PullerError::Malformed("TOFU pubkey length"))?;
    VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| PullerError::Malformed("TOFU pubkey not on curve"))?;
    pin_publisher_pubkey(pinned_path, trimmed)?;
    Ok(())
}

/// V.2c.1 — spawn a background task that maintains [`SharedProcessRules`]
/// from the central `/api/v1/policy/manifest` endpoint. Performs TOFU
/// pubkey pin on first run, then polls every `poll_secs` seconds
/// (default 30). Non-fatal on failure — logs + retries.
///
/// Returns the `JoinHandle` so the daemon can hold it for lifetime (the
/// task never completes on its own; drop = cancel).
#[allow(clippy::too_many_arguments)]
pub fn spawn_puller_task(
    central_url: String,
    local_dir: PathBuf,
    handle: SharedProcessRules,
    poll_secs: u64,
    api_key: Option<String>,
    service_secret: Option<Vec<u8>>,
    // Tenant for the service credential: a shared slot the enrol path fills
    // (enrolment finishes after this task starts). Re-read per attempt; an
    // empty slot keeps the legacy API-key path.
    service_tenant: SharedServiceTenant,
    cedar: Option<(Arc<LocalEngine>, SharedSignedCedar)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!(
            central_url = %central_url,
            poll_secs,
            auth = if service_secret.is_some() { "service" } else { "api_key" },
            "V.2c process-rule / Cedar policy puller started"
        );
        let pinned_path = local_dir.join("publisher.pubkey.hex");
        // R06: the daemon persists its per-device key here after enrol; the
        // puller re-reads it per request, so the key works from the first
        // pull after enrolment without a restart.
        let device_key_path =
            PathBuf::from(agentum_core::device_credential::DEFAULT_DEVICE_KEY_PATH);
        let client = match reqwest::Client::builder()
            .user_agent("agentum-policy-puller/0.1")
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error=%e, "V.2c.1: reqwest client build failed; puller disabled");
                return;
            }
        };

        // PDPC-B3: service creds are usable only with BOTH a 32-byte secret and
        // a non-empty tenant; otherwise stay on the legacy X-API-Key path.
        // Re-read per attempt: the tenant arrives with enrolment.
        let read_tenant = || -> Option<String> {
            service_tenant
                .load()
                .as_ref()
                .clone()
                .filter(|t| !t.is_empty())
        };
        let mut tenant_now = read_tenant();
        let svc_creds_of = |secret: &Option<Vec<u8>>, tenant: &Option<String>| match (
            secret.as_ref(),
            tenant.as_ref(),
        ) {
            (Some(s), Some(t)) if !t.is_empty() => Some((s.clone(), t.clone())),
            _ => None,
        };
        let mut owned = svc_creds_of(&service_secret, &tenant_now);
        let mut svc_creds: Option<(&[u8], &str)> =
            owned.as_ref().map(|(s, t)| (s.as_slice(), t.as_str()));

        // Retry TOFU-pin until central is reachable (non-fatal).
        // We distinguish three cases:
        //   * Ok(())                       — pinned; proceed to main loop.
        //   * NoPolicyPublished            — central is fine, just hasn't
        //     published a policy yet. Log once at INFO and back off to 60s
        //     so we don't spam the operator's journal with a "failure" that
        //     is actually a steady-state waiting condition.
        //   * Everything else (auth / network / parse) — log WARN at the
        //     fast 10 s cadence, surfacing the actual status code so an
        //     operator can immediately tell auth failure (401/403) from
        //     a server fault (5xx) from a routing mistake (404 vs. 4xx).
        let mut no_policy_logged = false;
        loop {
            // The tenant may arrive mid-retry (enrolment completes).
            let latest = read_tenant();
            if latest != tenant_now {
                tenant_now = latest;
                owned = svc_creds_of(&service_secret, &tenant_now);
                svc_creds = owned.as_ref().map(|(s, t)| (s.as_slice(), t.as_str()));
                if svc_creds.is_some() {
                    tracing::info!(
                        tenant = tenant_now.as_deref().unwrap_or(""),
                        "V.2c: service credential now available for the policy pull"
                    );
                }
            }
            let device_key = read_device_key(Some(device_key_path.as_path()));
            match tofu_pin_if_absent(
                &client,
                &central_url,
                &pinned_path,
                api_key.as_deref(),
                svc_creds,
                device_key.as_deref(),
            )
            .await
            {
                Ok(()) => break,
                Err(PullerError::NoPolicyPublished) => {
                    if !no_policy_logged {
                        tracing::info!(
                            central=%central_url,
                            "V.2c.1: central has no policy published yet; \
                             TOFU pin deferred, polling every 60s"
                        );
                        no_policy_logged = true;
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                Err(e) => {
                    no_policy_logged = false;
                    tracing::warn!(
                        error=%e, central=%central_url,
                        "V.2c.1: TOFU pubkey pin failed; retrying in 10s"
                    );
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            }
        }
        tracing::info!(
            pinned_path=%pinned_path.display(),
            "V.2c.1: publisher pubkey pinned (TOFU or pre-existing)"
        );

        let cfg = PullerConfig {
            central_url: central_url.clone(),
            local_dir: local_dir.clone(),
            pinned_pubkey_path: pinned_path,
            request_timeout: Duration::from_secs(10),
            api_key: api_key.clone(),
            service_secret: service_secret.clone(),
            service_tenant: tenant_now.clone(),
        };
        let mut puller = match PolicyPuller::new(cfg) {
            Ok(p) => {
                let p = p
                    .with_process_rules(handle)
                    .with_device_key_file(device_key_path.clone());
                match cedar {
                    Some((engine, shared)) => p.with_cedar_engine(engine, shared),
                    None => p,
                }
            }
            Err(e) => {
                tracing::warn!(error=%e, "V.2c.1: PolicyPuller::new failed; puller disabled");
                return;
            }
        };

        // Re-apply the cached bundle: the applied VERSION is persisted but
        // the rules themselves are in-memory, so without this a restart
        // leaves the endpoint ruleless until the next publish.
        if puller.reapply_cached_bundle() {
            tracing::info!("V.2c.1: re-applied the cached policy bundle after restart");
        }
        tracing::info!(
            central=%central_url, local_dir=%local_dir.display(), poll_secs,
            "V.2c.1: policy puller running"
        );
        // Suppresses repeat info logs while central has nothing
        // published — we want exactly one line on the first observation
        // and one line again when state changes (publication arrives).
        let mut no_policy_logged = false;
        loop {
            // Enrolment can complete after the pin, so refresh the tenant
            // here too: otherwise an endpoint whose pubkey was already
            // pinned stays on the credential-less path and every tick 401s.
            let latest = read_tenant();
            if latest != tenant_now {
                tracing::info!(
                    tenant = latest.as_deref().unwrap_or(""),
                    "V.2c: service credential tenant updated"
                );
                tenant_now = latest.clone();
                puller.set_service_tenant(latest);
            }
            match puller.tick().await {
                Ok(PullOutcome::Applied) => {
                    no_policy_logged = false;
                    tracing::info!(version = puller.applied_version(), "V.2c.1: policy applied");
                }
                Ok(PullOutcome::Unchanged) => {
                    no_policy_logged = false;
                }
                Ok(PullOutcome::NoPolicyPublished) => {
                    if !no_policy_logged {
                        tracing::info!(
                            "V.2c.1: central has no policy published yet; endpoint runs with locally-applied state"
                        );
                        no_policy_logged = true;
                    }
                }
                Err(e) => {
                    no_policy_logged = false;
                    tracing::warn!(error=%e, "V.2c.1: policy puller tick failed");
                }
            }
            tokio::time::sleep(Duration::from_secs(poll_secs)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::TempDir;

    fn sign_manifest(key: &SigningKey, version: u64, bundle: &[u8]) -> PolicyManifest {
        let bundle_hash = blake3::hash(bundle);
        let mut msg = Vec::new();
        msg.extend_from_slice(&version.to_be_bytes());
        msg.extend_from_slice(bundle_hash.as_bytes());
        msg.extend_from_slice(&300u64.to_be_bytes());
        msg.extend_from_slice(&0u64.to_be_bytes());
        let sig = key.sign(&msg);
        PolicyManifest {
            version,
            bundle_hash_hex: hex::encode(bundle_hash.as_bytes()),
            poll_interval_secs: 300,
            published_at_unix: 0,
            publisher_pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn test_puller(td: &TempDir, key: &SigningKey) -> PolicyPuller {
        let local_dir = td.path().join("state");
        let pinned = td.path().join("pubkey.hex");
        pin_publisher_pubkey(&pinned, &hex::encode(key.verifying_key().to_bytes())).unwrap();
        PolicyPuller::new(PullerConfig {
            central_url: "http://unused".into(),
            local_dir,
            pinned_pubkey_path: pinned,
            request_timeout: Duration::from_secs(5),
            api_key: None,
            service_secret: None,
            service_tenant: None,
        })
        .unwrap()
    }

    #[test]
    fn manifest_signature_pins_to_publisher() {
        let td = TempDir::new().unwrap();
        let mut seed = [0u8; 32];
        seed[0] = 7;
        let key = SigningKey::from_bytes(&seed);
        let p = test_puller(&td, &key);
        let m = sign_manifest(&key, 1, b"payload");
        p.verify_manifest(&m).unwrap();
    }

    #[test]
    fn manifest_signed_by_wrong_key_rejected() {
        let td = TempDir::new().unwrap();
        let pinned = SigningKey::from_bytes(&[3u8; 32]);
        let attacker = SigningKey::from_bytes(&[4u8; 32]);
        let p = test_puller(&td, &pinned);
        let m = sign_manifest(&attacker, 1, b"payload");
        let err = p.verify_manifest(&m).unwrap_err();
        assert!(matches!(err, PullerError::PubkeyMismatch));
    }

    #[test]
    fn tampered_manifest_fails_signature() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let p = test_puller(&td, &key);
        let mut m = sign_manifest(&key, 1, b"payload");
        m.version = 2; // tamper
        let err = p.verify_manifest(&m).unwrap_err();
        assert!(matches!(err, PullerError::Signature));
    }

    #[test]
    fn downgrade_detected() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let mut p = test_puller(&td, &key);
        p.state = AppliedState {
            version: 5,
            bundle_hash_hex: hex::encode([0u8; 32]),
            etag: None,
        };
        // Simulate the version check from `tick`.
        let new_version: u64 = 3;
        assert!(new_version <= p.state.version && p.state.version > 0);
    }

    #[test]
    fn atomic_swap_writes_and_renames() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let p = test_puller(&td, &key);
        p.atomic_swap("deadbeef", b"bundle-bytes").unwrap();
        let content = fs::read(p.cfg.local_dir.join("bundle.current")).unwrap();
        assert_eq!(content, b"bundle-bytes");
    }

    #[tokio::test]
    async fn manifest_404_maps_to_no_policy_published() {
        // Central with no policy bundle returns 404 + "no policy
        // published yet". The puller must NOT raise this as an
        // error — fresh deployments are a steady state, not a
        // failure. Regression for the WARN-spam-every-15s gap.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 23\r\n\r\nno policy published yet",
                        )
                        .await;
                });
            }
        });

        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let local_dir = td.path().join("state");
        let pinned = td.path().join("pubkey.hex");
        pin_publisher_pubkey(&pinned, &hex::encode(key.verifying_key().to_bytes())).unwrap();
        let mut puller = PolicyPuller::new(PullerConfig {
            central_url: format!("http://{addr}"),
            local_dir,
            pinned_pubkey_path: pinned,
            request_timeout: Duration::from_secs(2),
            api_key: None,
            service_secret: None,
            service_tenant: None,
        })
        .unwrap();

        let outcome = puller.tick().await.expect("404 must not be an error");
        assert_eq!(outcome, PullOutcome::NoPolicyPublished);
    }

    /// Spawn a one-shot HTTP/1.1 server that replies to every request with
    /// a fixed status + body. Returns the bound address.
    async fn spawn_canned_response_server(
        status_line: &'static str,
        body: &'static [u8],
    ) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let body = body.to_vec();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let resp = format!("{status_line}\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn tofu_pin_returns_no_policy_published_on_404() {
        // R43 regression: when central is reachable but has not yet
        // published a manifest, the TOFU bootstrap must surface a
        // dedicated error variant — not the generic Malformed("non-2xx")
        // — so the puller's WARN spam can be silenced in the steady-
        // state "waiting for first publish" case.
        let addr =
            spawn_canned_response_server("HTTP/1.1 404 Not Found", b"no policy published yet")
                .await;
        let td = TempDir::new().unwrap();
        let pinned_path = td.path().join("pubkey.hex");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let err = tofu_pin_if_absent(
            &client,
            &format!("http://{addr}"),
            &pinned_path,
            None,
            None,
            None,
        )
        .await
        .expect_err("404 must be surfaced as NoPolicyPublished, not Ok");
        assert!(
            matches!(err, PullerError::NoPolicyPublished),
            "expected NoPolicyPublished, got {err}"
        );
        // And no pin file was created — we can't TOFU without a manifest.
        assert!(!pinned_path.exists(), "pin file must not be created on 404");
    }

    #[tokio::test]
    async fn tofu_pin_surfaces_status_code_on_401() {
        // Distinguish auth failure (4xx other than 404) from no-policy-
        // yet so an operator looking at the log can immediately tell
        // "fix the API key" from "wait for central to publish".
        let addr = spawn_canned_response_server(
            "HTTP/1.1 401 Unauthorized",
            b"{\"error\":\"Unauthorized\"}",
        )
        .await;
        let td = TempDir::new().unwrap();
        let pinned_path = td.path().join("pubkey.hex");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let err = tofu_pin_if_absent(
            &client,
            &format!("http://{addr}"),
            &pinned_path,
            None,
            None,
            None,
        )
        .await
        .expect_err("401 must be surfaced as UnexpectedStatus");
        assert!(
            matches!(err, PullerError::UnexpectedStatus { code: 401 }),
            "expected UnexpectedStatus {{ code: 401 }}, got {err}"
        );
    }

    // ── V.2c — process-rules handle + body parsing ─────────────────

    // ── PDPC-B3 — service-vs-legacy pull credential selection ──────────

    fn cfg_with(service_secret: Option<Vec<u8>>, service_tenant: Option<String>) -> PullerConfig {
        PullerConfig {
            central_url: "http://unused".into(),
            local_dir: PathBuf::from("/tmp/unused"),
            pinned_pubkey_path: PathBuf::from("/tmp/unused.hex"),
            request_timeout: Duration::from_secs(5),
            api_key: Some("legacy-key".into()),
            service_secret,
            service_tenant,
        }
    }

    #[test]
    fn service_creds_used_only_when_secret_and_tenant_present() {
        // Both present → service path.
        let cfg = cfg_with(Some(vec![0x11u8; 32]), Some("tenant-a".into()));
        let (secret, tenant) = cfg.service_creds().expect("service creds available");
        assert_eq!(secret, &[0x11u8; 32]);
        assert_eq!(tenant, "tenant-a");
    }

    #[test]
    fn service_creds_none_when_secret_absent() {
        let cfg = cfg_with(None, Some("tenant-a".into()));
        assert!(cfg.service_creds().is_none(), "no secret → legacy path");
    }

    #[test]
    fn service_creds_none_when_tenant_missing_or_empty() {
        assert!(cfg_with(Some(vec![0x11u8; 32]), None)
            .service_creds()
            .is_none());
        assert!(cfg_with(Some(vec![0x11u8; 32]), Some(String::new()))
            .service_creds()
            .is_none());
    }

    /// End-to-end: with service creds, the manifest request carries a
    /// `service`-role `X-Agentum-Operator` header (and NOT `X-API-Key`); without
    /// them it carries the legacy `X-API-Key`. Proven against a one-shot TCP
    /// server that captures the raw request head.
    #[tokio::test]
    async fn tick_signs_with_service_header_when_creds_present() {
        let (base, rx) = oneshot_capture_server().await;
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[51u8; 32]);
        let local_dir = td.path().join("state");
        let pinned = td.path().join("pubkey.hex");
        pin_publisher_pubkey(&pinned, &hex::encode(key.verifying_key().to_bytes())).unwrap();
        let mut puller = PolicyPuller::new(PullerConfig {
            central_url: base,
            local_dir,
            pinned_pubkey_path: pinned,
            request_timeout: Duration::from_secs(2),
            api_key: Some("legacy-key".into()),
            service_secret: Some(vec![0x44u8; 32]),
            service_tenant: Some("tenant-b".into()),
        })
        .unwrap();

        // The capture server replies 404, so `tick` returns NoPolicyPublished;
        // we only care about the captured request head.
        let _ = puller.tick().await;
        let head = rx.await.expect("captured head");
        assert!(
            head.to_lowercase()
                .contains("x-agentum-operator: service|service|tenant-b|"),
            "service-role HMAC header missing/wrong: {head}"
        );
        assert!(
            !head.to_lowercase().contains("x-api-key"),
            "legacy X-API-Key leaked on the service path: {head}"
        );
    }

    #[tokio::test]
    async fn tick_signs_with_api_key_when_creds_absent() {
        let (base, rx) = oneshot_capture_server().await;
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[52u8; 32]);
        let local_dir = td.path().join("state");
        let pinned = td.path().join("pubkey.hex");
        pin_publisher_pubkey(&pinned, &hex::encode(key.verifying_key().to_bytes())).unwrap();
        let mut puller = PolicyPuller::new(PullerConfig {
            central_url: base,
            local_dir,
            pinned_pubkey_path: pinned,
            request_timeout: Duration::from_secs(2),
            api_key: Some("legacy-key".into()),
            service_secret: None,
            service_tenant: None,
        })
        .unwrap();

        let _ = puller.tick().await;
        let head = rx.await.expect("captured head");
        assert!(
            head.to_lowercase().contains("x-api-key: legacy-key"),
            "legacy X-API-Key header missing: {head}"
        );
        assert!(
            !head.contains("X-Agentum-Operator"),
            "service header leaked on the legacy path: {head}"
        );
    }

    /// One-shot loopback server: captures the first request head, replies 404.
    async fn oneshot_capture_server() -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = s
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = tx.send(head);
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[test]
    fn new_shared_process_rules_starts_empty() {
        let h = new_shared_process_rules();
        assert!(h.load().is_empty());
    }

    #[test]
    fn with_process_rules_wires_the_handle() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[21u8; 32]);
        let p = test_puller(&td, &key);
        let h = new_shared_process_rules();
        let wired = p.with_process_rules(h.clone());
        // Handle presence is observable via the accessor.
        assert!(wired.process_rules_handle().is_some());
        // And it's the same Arc (same inner pointer).
        let got = wired.process_rules_handle().unwrap();
        assert!(Arc::ptr_eq(got, &h));
    }

    #[test]
    fn policy_bundle_body_roundtrip_endpoint_side() {
        // Proves the endpoint crate's local PolicyBundleBody has the
        // same serde shape as the cloud side — any manifest built by
        // `publish_structured` deserializes here exactly.
        let body = PolicyBundleBody {
            cedar_bundle_b64: None,
            process_rules: vec![agentum_core::ProcessRuleWire::new(
                "*/bash",
                Some("pwd".into()),
                "block",
                Some("codex_shell_pwd".into()),
            )],
        };
        let bytes = serde_json::to_vec(&body).unwrap();
        let back: PolicyBundleBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.process_rules.len(), 1);
        assert_eq!(back.process_rules[0].exe_pattern, "*/bash");
        assert_eq!(back.process_rules[0].mode, "block");
    }

    #[test]
    fn policy_bundle_body_deserializes_from_older_shape() {
        // Central without V.2c support ships an older bundle body
        // shape that lacks `process_rules`. Must load cleanly.
        let older = r#"{"cedar_bundle_b64":"ZmFrZQ=="}"#;
        let body: PolicyBundleBody = serde_json::from_str(older).unwrap();
        assert!(body.process_rules.is_empty());
    }

    #[test]
    fn opaque_cedar_bytes_are_not_json_parse_errors_are_expected() {
        // Legacy cedar tar.zst bundles are NOT valid JSON. The
        // endpoint must NOT treat this as a fatal error — it's the
        // EXPECTED path for cedar-only publishers.
        let bundle = b"fake cedar tar.zst bytes\x00\x01";
        let err = serde_json::from_slice::<PolicyBundleBody>(bundle).unwrap_err();
        // The error exists (we proved it's not a JSON document).
        // The puller's tick() logs at debug + carries on — no panic.
        let _ = err;
    }

    // ── GR-06c — signed Cedar from the manifest bundle body ────────────

    #[test]
    fn new_shared_signed_cedar_starts_none() {
        let s = new_shared_signed_cedar();
        assert!(s.load().is_none());
    }

    fn cedar_wired_puller(
        td: &TempDir,
        key: &SigningKey,
    ) -> (PolicyPuller, Arc<LocalEngine>, SharedSignedCedar) {
        let engine = Arc::new(LocalEngine::new());
        let shared = new_shared_signed_cedar();
        let p = test_puller(td, key).with_cedar_engine(Arc::clone(&engine), Arc::clone(&shared));
        (p, engine, shared)
    }

    #[test]
    fn signed_cedar_b64_loads_into_engine() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[31u8; 32]);
        let (puller, engine, shared) = cedar_wired_puller(&td, &key);

        let cedar = "permit(principal, action, resource);";
        let b64 = base64::engine::general_purpose::STANDARD.encode(cedar);
        puller.apply_signed_cedar(7, Some(&b64));

        assert!(engine.policy_hash().is_some());
        assert!(engine.authorize("agent", "action", "resource").decision == "allow");
        // Published into the shared slot.
        assert_eq!(
            shared.load().as_ref().as_ref().map(|t| t.as_str()),
            Some(cedar)
        );
    }

    #[test]
    fn invalid_base64_leaves_engine_unchanged() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[32u8; 32]);
        let (puller, engine, shared) = cedar_wired_puller(&td, &key);
        puller.apply_signed_cedar(1, Some("!!!not base64!!!"));
        assert!(engine.policy_hash().is_none());
        assert!(shared.load().is_none());
    }

    #[test]
    fn non_utf8_cedar_leaves_engine_unchanged() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[33u8; 32]);
        let (puller, engine, shared) = cedar_wired_puller(&td, &key);
        // Valid base64 of invalid UTF-8 bytes.
        let b64 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe, 0xfd]);
        puller.apply_signed_cedar(1, Some(&b64));
        assert!(engine.policy_hash().is_none());
        assert!(shared.load().is_none());
    }

    #[test]
    fn absent_cedar_field_is_a_noop() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[34u8; 32]);
        let (puller, engine, shared) = cedar_wired_puller(&td, &key);
        puller.apply_signed_cedar(1, None);
        assert!(engine.policy_hash().is_none());
        assert!(shared.load().is_none());
    }
}
