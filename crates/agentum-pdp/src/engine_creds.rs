//! P1a — engine-side credential store + enroll/refresh client.
//!
//! This is where the agentum-engine consumes the P0 central additions: it
//! enrolls (or refreshes) to obtain a durable rotating `refresh_token` + a
//! server-minted `audit_api_key`, persists them (plus the last-seen SSE event
//! id) in an AES-256-GCM `config.enc` beside the bundle cache, and reloads them
//! on boot. Fully ADDITIVE: when no `config.enc` exists the engine keeps using
//! its env vars, so nothing becomes required (back-compat invariant).
//!
//! Wiring into `main.rs` (read the audit key from here, refresh on persistent
//! 401, send `Last-Event-ID`, and the `lupid engine install/run` CLI) is P1b–P1d;
//! this module delivers + tests the primitives.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Mirror of `agentum-api::routes::launcher::EnrollResponse`. Only `agent_id` is
/// required; every other field is optional so a future schema addition on central
/// never breaks the engine's deserialization.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_jwt: Option<String>,
    #[serde(default)]
    pub proxy_token: Option<String>,
    #[serde(default)]
    pub proxy_token_expires_at: Option<String>,
    /// P0-S2: server-minted agent-scoped audit ingest key.
    #[serde(default)]
    pub audit_api_key: Option<String>,
    /// P0-S4: rotating refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// VG-15-S2 (Full P2): the server-minted, Ed25519-signed [`EngineConfig`]
    /// for an Agent-kind enroll. `None` for Endpoint-kind / headless enroll and
    /// on a mint/sign error (fail-soft). Back-compat: engines that don't read it
    /// keep working (no signed config → env behavior unchanged).
    #[serde(default)]
    pub engine_config: Option<EngineConfig>,
    /// VG-15-S2: hex-encoded Ed25519 signature over `serde_json::to_vec(&engine_config)`.
    /// Present iff `engine_config` is.
    #[serde(default)]
    pub signature: Option<String>,
}

/// Mirror of `agentum-api::routes::launcher::EngineConfig` (VG-15-S2). The field
/// DECLARATION ORDER MUST match central verbatim — the Ed25519 signature is over
/// the canonical `serde_json::to_vec(&EngineConfig)` bytes (serde serializes
/// fields in declaration order), so a re-ordering here would silently break
/// verification. `audit_api_key` is `skip_serializing_if = "Option::is_none"`
/// exactly as on central so the None case omits the key from the signed bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Config-format version so the engine can reject a shape it can't parse.
    pub config_version: u32,
    /// The tenant this engine governs.
    pub tenant_id: String,
    /// The agent id this engine is bound to.
    pub agent_id: String,
    /// Where the engine talks to central.
    pub gateway_url: String,
    /// Per-agent operator-HMAC secret (hex). Replaces the shared
    /// `AGENTUM_OPERATOR_SECRET` for THIS engine's operator-plane signing.
    pub operator_secret_hex: String,
    /// Per-agent service-HMAC secret (hex). Replaces the shared
    /// `AGENTUM_SERVICE_SECRET_HEX` for THIS engine's service-plane signing.
    pub service_secret_hex: String,
    /// Server-minted, agent-scoped audit ingest key. `None` if the mint failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_api_key: Option<String>,
    /// Unix seconds at issue time (freshness / replay reasoning on the engine).
    pub issued_at: i64,
}

/// Verify the detached Ed25519 `signature_hex` over `serde_json::to_vec(&config)`
/// using the distributed policy-publisher public key (`publisher_pubkey_hex`).
///
/// Fail-CLOSED: any decode / length / parse / verify failure returns `Err` so a
/// forged or tampered config is NEVER installed (VG-15-S5 test (b)). The signed
/// bytes are re-derived from the received `config` via `serde_json::to_vec`, so
/// tampering with ANY field changes the bytes and breaks verification.
pub fn verify_engine_config(
    config: &EngineConfig,
    signature_hex: &str,
    publisher_pubkey_hex: &str,
) -> Result<(), EngineCredsError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let msg = serde_json::to_vec(config)
        .map_err(|e| EngineCredsError::Decode(format!("engine_config serialize: {e}")))?;

    let pk_bytes: [u8; 32] = hex::decode(publisher_pubkey_hex.trim())
        .map_err(|e| EngineCredsError::SigVerify(format!("publisher pubkey not hex: {e}")))?
        .try_into()
        .map_err(|_| EngineCredsError::SigVerify("publisher pubkey must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| EngineCredsError::SigVerify(format!("invalid publisher pubkey: {e}")))?;

    let sig_bytes: [u8; 64] = hex::decode(signature_hex.trim())
        .map_err(|e| EngineCredsError::SigVerify(format!("signature not hex: {e}")))?
        .try_into()
        .map_err(|_| EngineCredsError::SigVerify("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    vk.verify(&msg, &sig)
        .map_err(|e| EngineCredsError::SigVerify(format!("signature verification failed: {e}")))
}

/// Errors from the enroll/refresh client + credential store.
#[derive(Debug, thiserror::Error)]
pub enum EngineCredsError {
    #[error("http transport: {0}")]
    Transport(String),
    #[error("central returned {status}: {body}")]
    Status { status: u16, body: String },
    #[error("decode: {0}")]
    Decode(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("no refresh_token available")]
    NoRefreshToken,
    /// VG-15-S5: the signed `EngineConfig` failed Ed25519 verification (forged /
    /// tampered / wrong key). Fail-closed — the config is NOT installed.
    #[error("engine_config signature verify: {0}")]
    SigVerify(String),
}

/// `POST {gateway}/api/v1/launcher/enroll` — operator-authed. Used by
/// `lupid engine install` (P1d) to obtain the first credential set.
pub async fn enroll(
    client: &reqwest::Client,
    gateway_url: &str,
    operator_header: &str,
    tenant_id: &str,
    name: &str,
    purpose: &str,
) -> Result<EnrollResponse, EngineCredsError> {
    let url = format!(
        "{}/api/v1/launcher/enroll",
        gateway_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .header("x-agentum-operator", operator_header)
        .header("x-tenant-id", tenant_id)
        .json(&serde_json::json!({ "api_key": "", "name": name, "purpose": purpose }))
        .send()
        .await
        .map_err(|e| EngineCredsError::Transport(e.to_string()))?;
    parse_enroll(resp).await
}

/// `POST {gateway}/api/v1/launcher/enroll` — enrol-token-authed. Used by
/// `lupid engine install` (P1d). The token is presented as `X-API-Key`
/// (central's `api_key_middleware` accepts DB-minted keys, including
/// `launcher_enrol`-purpose enrol tokens); NO `X-Agentum-Operator` and NO
/// `x-tenant-id` are sent — the tenant comes from the token's identity
/// server-side. The body carries `api_key: ""` (no auth weight, retained for
/// request-shape compat), `name`, `purpose`, plus optional `project_id` /
/// `workspace_id` when the operator supplies them.
#[allow(clippy::too_many_arguments)]
pub async fn enroll_with_token(
    client: &reqwest::Client,
    gateway_url: &str,
    token: &str,
    name: &str,
    purpose: &str,
    project_id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<EnrollResponse, EngineCredsError> {
    let url = format!(
        "{}/api/v1/launcher/enroll",
        gateway_url.trim_end_matches('/')
    );
    let mut body = serde_json::json!({ "api_key": "", "name": name, "purpose": purpose });
    // Only attach the scoping fields when present. Central requires
    // `workspace_id` whenever `project_id` is set; the CLI validates that
    // pairing before calling here.
    if let Some(p) = project_id {
        body["project_id"] = serde_json::Value::String(p.to_string());
    }
    if let Some(w) = workspace_id {
        body["workspace_id"] = serde_json::Value::String(w.to_string());
    }
    let resp = client
        .post(&url)
        .header("x-api-key", token)
        .json(&body)
        .send()
        .await
        .map_err(|e| EngineCredsError::Transport(e.to_string()))?;
    parse_enroll(resp).await
}

/// `POST {gateway}/api/v1/engine/enroll/refresh` — the rotating refresh token IS
/// the credential (no operator header). ROTATES: the returned `refresh_token`
/// REPLACES the presented one, which central revokes. Used by the sync loop's
/// 401→re-enroll path (P1b).
pub async fn refresh(
    client: &reqwest::Client,
    gateway_url: &str,
    refresh_token: &str,
) -> Result<EnrollResponse, EngineCredsError> {
    if refresh_token.is_empty() {
        return Err(EngineCredsError::NoRefreshToken);
    }
    let url = format!(
        "{}/api/v1/engine/enroll/refresh",
        gateway_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .json(&serde_json::json!({ "refresh_token": refresh_token }))
        .send()
        .await
        .map_err(|e| EngineCredsError::Transport(e.to_string()))?;
    parse_enroll(resp).await
}

async fn parse_enroll(resp: reqwest::Response) -> Result<EnrollResponse, EngineCredsError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(EngineCredsError::Status {
            status: status.as_u16(),
            body,
        });
    }
    resp.json::<EnrollResponse>()
        .await
        .map_err(|e| EngineCredsError::Decode(e.to_string()))
}

/// Durable engine credentials, persisted AES-256-GCM in `<dir>/<agent_id>.enc`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCredentials {
    /// P0-S4 rotating refresh token — presented to `/engine/enroll/refresh`.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// P0-S2 server-minted audit ingest key — the shipper's `X-API-Key`.
    #[serde(default)]
    pub audit_api_key: Option<String>,
    /// P0-S3 last-seen SSE event id — sent as `Last-Event-ID` on reconnect.
    #[serde(default)]
    pub last_event_id: Option<u64>,
    /// P1d — gateway base URL captured at `engine install` time. `run` prefers
    /// this over `AGENTUM_URL` (store > env) so a repointed install survives a
    /// restart without re-exporting the env var. `#[serde(default)]` keeps
    /// old-format `.enc` files (written by P1a–P1c) loadable — they simply
    /// deserialize this as `None`.
    #[serde(default)]
    pub gateway_url: Option<String>,
    /// P1d — the enrolled `agent_id` returned by central. `run` prefers this
    /// over `AGENTUM_AGENT_ID`. `#[serde(default)]` for old-format compat.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// P1d — the tenant the enrol token belongs to (server-resolved). Left
    /// `None` when central's enroll response carries no tenant (the current
    /// shape); the operator's env `AGENTUM_OPERATOR_TENANT` then wins.
    /// `#[serde(default)]` for old-format compat.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// VG-15-S5 — per-agent operator-HMAC secret (hex) extracted from a
    /// signed `EngineConfig`. When present, `run` uses it for the operator plane
    /// INSTEAD of the shared `AGENTUM_OPERATOR_SECRET` env var (store > env), so
    /// the shared secret can be dropped entirely for a signed-config install.
    /// `None` for an env-only / Endpoint-kind install (back-compat).
    #[serde(default)]
    pub operator_secret_hex: Option<String>,
    /// VG-15-S5 — per-agent service-HMAC secret (hex) from a signed
    /// `EngineConfig`. When present, the sync bundle-fetch signs with it (central
    /// verifies the per-agent service secret — VG-15-S3) instead of the shared
    /// `AGENTUM_SERVICE_SECRET_HEX`. `None` for an env-only install.
    #[serde(default)]
    pub service_secret_hex: Option<String>,
}

impl EngineCredentials {
    /// Adopt the credential-bearing fields from an enroll/refresh response.
    /// `last_event_id` is preserved by the caller across refreshes; a fresh
    /// enroll starts it at `None`.
    pub fn from_enroll(resp: &EnrollResponse) -> Self {
        Self {
            refresh_token: resp.refresh_token.clone(),
            audit_api_key: resp.audit_api_key.clone(),
            last_event_id: None,
            // The identity/routing fields are populated by the install path
            // (`gateway_url` from the operator's flag, `agent_id` from the
            // response) rather than from the credential-bearing fields here.
            gateway_url: None,
            agent_id: Some(resp.agent_id.clone()),
            tenant_id: None,
            // The signed-config secrets are extracted + verified by the install
            // path (`engine install`), not here — this helper only adopts the
            // credential-bearing fields common to every enroll shape.
            operator_secret_hex: None,
            service_secret_hex: None,
        }
    }

    /// On-disk path: `<dir>/<agent_id>.enc`.
    pub fn path(dir: &Path, agent_id: &str) -> PathBuf {
        dir.join(format!("{agent_id}.enc"))
    }

    /// Persist AES-256-GCM (nonce-prepended, atomic tmp→rename) under the
    /// machine-KEK (VG-15-S4). The at-rest key is derived from a stable per-host
    /// machine identity (NOT the operator secret) so that Full-P2 per-agent
    /// server-minted secrets can live in `config.enc` without the operator
    /// secret gating decryption. `dir` doubles as the fallback-KEK home.
    pub fn persist(&self, dir: &Path, agent_id: &str) -> Result<(), EngineCredsError> {
        self.persist_with_kek(dir, agent_id, &derive_machine_kek(dir))
    }

    /// Test/seam hook: persist under an explicit KEK. Prod goes through
    /// [`Self::persist`] (machine-KEK).
    fn persist_with_kek(
        &self,
        dir: &Path,
        agent_id: &str,
        kek: &[u8; 32],
    ) -> Result<(), EngineCredsError> {
        let json = serde_json::to_vec(self).map_err(|e| EngineCredsError::Decode(e.to_string()))?;
        let encrypted = encrypt(kek, &json);
        let path = Self::path(dir, agent_id);
        let tmp = path.with_extension("enc.tmp");
        std::fs::write(&tmp, &encrypted)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Load + decrypt under the machine-KEK (VG-15-S4). Returns `None` when the
    /// file is absent/empty (fresh install → env fallback) OR when it exists but
    /// cannot be decrypted on THIS host (machine changed / VM-clone / KEK
    /// rotated / pre-S4 operator-keyed file). The undecryptable case emits a
    /// one-line WARN and returns `None` — it MUST NOT panic and MUST NOT return
    /// stale creds, so the caller degrades to the env/re-enroll path (G10
    /// autoscale-safety contract).
    pub fn load(dir: &Path, agent_id: &str) -> Option<Self> {
        Self::load_with_kek(dir, agent_id, &derive_machine_kek(dir))
    }

    /// Test/seam hook: load under an explicit KEK. Prod goes through
    /// [`Self::load`] (machine-KEK).
    fn load_with_kek(dir: &Path, agent_id: &str, kek: &[u8; 32]) -> Option<Self> {
        // Absent/unreadable file → None with no warning (fresh install / env-only).
        let data = std::fs::read(Self::path(dir, agent_id)).ok()?;
        if data.is_empty() {
            return None;
        }
        // The file EXISTS but won't decrypt on this host → G10 re-enroll path.
        let Some(plaintext) = decrypt(kek, &data) else {
            tracing::warn!(
                agent_id = %agent_id,
                "config.enc undecryptable on this host — re-enroll required (VM-clone?)"
            );
            return None;
        };
        serde_json::from_slice::<Self>(&plaintext).ok()
    }
}

/// P1c — the ONE shared, mutable [`EngineCredentials`] store.
///
/// Both engine-side writers hold a clone of this handle over the SAME inner
/// `Arc<Mutex<EngineCredentials>>`:
/// - the audit-shipper drain loop (P1b), which rotates `refresh_token` +
///   `audit_api_key` on a self-heal refresh via [`Self::apply_rotation`], and
/// - the SSE subscriber (P1c), which records the last-seen `id:` via
///   [`Self::set_last_event_id`].
///
/// Without a single store, each writer would hold a by-value copy and persist
/// only its own stale fields, so one writer's persist would silently clobber
/// the other's field in `config.enc` (lost update). Routing every mutation +
/// persist through one lock closes that.
///
/// The persist target (`cache_dir`, `agent_id`) is stored here so there is
/// exactly one persist path; the at-rest key is the machine-KEK derived from
/// `cache_dir` (VG-15-S4), so no secret is held here.
/// [`EngineCredentials::persist`] is synchronous file IO, so it runs UNDER the
/// `std::sync::Mutex` guard without ever crossing an `.await` (workspace
/// lock-across-await rule).
#[derive(Clone)]
pub struct SharedEngineCreds {
    inner: Arc<Mutex<EngineCredentials>>,
    cache_dir: PathBuf,
    agent_id: String,
}

impl SharedEngineCreds {
    /// Wrap an initial credential set with its persist target. `creds` is
    /// typically `EngineCredentials::load(...).unwrap_or_default()` at boot, so
    /// an env-only deployment starts from `default()` (all-`None`).
    pub fn new(creds: EngineCredentials, cache_dir: PathBuf, agent_id: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(creds)),
            cache_dir,
            agent_id,
        }
    }

    /// Take an owned snapshot of the current credentials. Used by the refresh
    /// path to read the `refresh_token` to present, and by boot code (SSE) to
    /// read the persisted `last_event_id`. The guard is dropped before the
    /// clone returns — never held across `.await`.
    pub fn snapshot(&self) -> EngineCredentials {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.clone()
    }

    /// P1c — record the last-seen SSE event id and persist under the lock.
    /// PRESERVES `refresh_token` / `audit_api_key` (only `last_event_id`
    /// changes), so it never clobbers a concurrently-rotated credential.
    ///
    /// `persist` is synchronous, so it runs while the guard is held — no
    /// `.await` inside the critical section.
    pub fn set_last_event_id(&self, id: u64) -> Result<(), EngineCredsError> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut guard = guard;
        guard.last_event_id = Some(id);
        guard.persist(&self.cache_dir, &self.agent_id)
    }

    /// P1b/P1c — apply a rotated credential pair (from `refresh()`), PRESERVING
    /// the current in-store `last_event_id`, then persist under the lock. This
    /// is the persist-before-swap primitive the drain loop uses: it completes
    /// (mutate + persist) before the caller hot-swaps the audit key.
    pub fn apply_rotation(
        &self,
        refresh_token: Option<String>,
        audit_api_key: Option<String>,
    ) -> Result<(), EngineCredsError> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut guard = guard;
        // PRESERVE last_event_id — only the credential-bearing fields rotate.
        guard.refresh_token = refresh_token;
        guard.audit_api_key = audit_api_key;
        guard.persist(&self.cache_dir, &self.agent_id)
    }
}

/// HKDF-SHA256 domain for the machine-KEK (VG-15-S4). Distinct from the old
/// operator-secret config domain (`"agentum-engine-config-v1"`) and the
/// bundle-cache domain — a pre-S4, operator-keyed `config.enc` therefore won't
/// decrypt under this KEK and falls into the re-enroll path (acceptable; it's a
/// dev cache, no migration).
const MACHINE_KEK_DOMAIN: &[u8] = b"agentum-engine-kek-v1";

/// Derive the 32-byte machine-KEK from a stable per-host machine identity via
/// HKDF-SHA256. The at-rest key does NOT depend on the operator secret, so
/// server-minted per-agent secrets can live in `config.enc` (VG-15 Full P2).
/// `dir` is the engine's `policy_cache_dir`, used only as the home for the
/// persisted `.engine-kek` fallback seed when no system machine id exists.
fn derive_machine_kek(dir: &Path) -> [u8; 32] {
    let ikm = read_machine_id(dir);
    hkdf_sha256_32(&ikm, MACHINE_KEK_DOMAIN)
}

/// Read a stable per-host machine identity. First available of:
/// `/etc/machine-id`, `/var/lib/dbus/machine-id` (Linux), the macOS
/// `IOPlatformUUID` (via `ioreg`), else a persisted 0600 random seed at
/// `<dir>/.engine-kek` created on first run (works on any host / container).
fn read_machine_id(dir: &Path) -> Vec<u8> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return trimmed.as_bytes().to_vec();
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(uuid) = macos_platform_uuid() {
        return uuid.into_bytes();
    }
    persisted_kek_seed(dir)
}

/// macOS `IOPlatformUUID` via `ioreg -rd1 -c IOPlatformExpertDevice`. Returns
/// `None` on any failure so the caller falls through to the persisted seed.
#[cfg(target_os = "macos")]
fn macos_platform_uuid() -> Option<String> {
    let out = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.split_once("\"IOPlatformUUID\"") {
            // Format: "IOPlatformUUID" = "XXXXXXXX-....".
            if let Some(start) = rest.1.find('"') {
                let after = &rest.1[start + 1..];
                if let Some(end) = after.find('"') {
                    let uuid = &after[..end];
                    if !uuid.is_empty() {
                        return Some(uuid.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Read (or create-on-first-run) a persisted 32-byte random seed at
/// `<dir>/.engine-kek` with 0600 perms. Deterministic across calls on the same
/// host once created. On any IO failure it degrades to a per-boot random seed —
/// which yields a KEK that won't decrypt the prior file, i.e. the re-enroll
/// path (fail-safe, never panic).
fn persisted_kek_seed(dir: &Path) -> Vec<u8> {
    use aes_gcm::aead::rand_core::RngCore;
    use aes_gcm::aead::OsRng;

    let path = dir.join(".engine-kek");
    if let Ok(existing) = std::fs::read(&path) {
        if existing.len() == 32 {
            return existing;
        }
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    // Best-effort atomic create with 0600. If any step fails we still return the
    // in-memory random seed (re-enroll on next boot rather than panic).
    let tmp = dir.join(".engine-kek.tmp");
    if std::fs::write(&tmp, seed).is_ok() {
        set_owner_only(&tmp);
        let _ = std::fs::rename(&tmp, &path);
        set_owner_only(&path);
    }
    seed.to_vec()
}

/// Best-effort chmod 0600 on Unix; no-op elsewhere.
fn set_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// HKDF-SHA256 producing a single 32-byte OKM (Extract with a zero salt, then
/// one Expand block — RFC 5869). Reuses the existing `hmac` + `sha2` stack; no
/// new crypto crate. Never panics: HMAC-SHA256 accepts keys of any length, and
/// the unreachable construction error falls back to a plain digest.
fn hkdf_sha256_32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(&[0u8; 32], ikm);
    let mut block_input = info.to_vec();
    block_input.push(0x01);
    hmac_sha256(&prk, &block_input)
}

/// HMAC-SHA256 over `data` with `key`. `new_from_slice` never errors for
/// HMAC-SHA256 (any key length is valid); the `Err` arm is unreachable and
/// falls back to a plain digest rather than panic (workspace no-panic rule).
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    match <Hmac<Sha256> as Mac>::new_from_slice(key) {
        Ok(mut mac) => {
            mac.update(data);
            mac.finalize().into_bytes().into()
        }
        Err(_) => {
            let mut h = Sha256::new();
            h.update(key);
            h.update(data);
            h.finalize().into()
        }
    }
}

/// `nonce (12) || ciphertext+tag`, fresh random nonce per call. On the
/// impossible AES-GCM encrypt error we return just the nonce (undecryptable →
/// `load` yields `None` → env fallback) rather than panic (workspace no-panic).
fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::rand_core::RngCore;
    use aes_gcm::aead::OsRng;

    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut out = nonce_bytes.to_vec();
    if let Ok(ct) = cipher.encrypt(Nonce::from_slice(&nonce_bytes), plaintext) {
        out.extend_from_slice(&ct);
    }
    out
}

/// Decrypt `nonce || ciphertext+tag`; `None` on short input or MAC failure.
fn decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let (nonce_bytes, ct) = data.split_at(12);
    let cipher = Aes256Gcm::new(key.into());
    cipher.decrypt(Nonce::from_slice(nonce_bytes), ct).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_response_deserializes_central_shape() {
        // Exactly the JSON central's EnrollResponse serializes (P0-S2/S4 fields).
        let json = r#"{
            "agent_id": "ff25fc09-2c0a-4c85-830a-fae43ad6e909",
            "session_id": "s",
            "session_jwt": "j",
            "proxy_token": "p",
            "proxy_token_expires_at": "2026-07-07T07:00:00+00:00",
            "audit_api_key": "ak_live_audit",
            "refresh_token": "ak_live_refresh"
        }"#;
        let r: EnrollResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(r.audit_api_key.as_deref(), Some("ak_live_audit"));
        assert_eq!(r.refresh_token.as_deref(), Some("ak_live_refresh"));
        let c = EngineCredentials::from_enroll(&r);
        assert_eq!(c.audit_api_key.as_deref(), Some("ak_live_audit"));
        assert_eq!(c.refresh_token.as_deref(), Some("ak_live_refresh"));
        assert_eq!(c.last_event_id, None);
    }

    #[test]
    fn enroll_response_tolerates_missing_optional_fields() {
        // A minimal/absent-key response (e.g. mint fail-soft) must still parse.
        let r: EnrollResponse = serde_json::from_str(r#"{"agent_id":"a"}"#).expect("parse");
        assert_eq!(r.agent_id, "a");
        assert_eq!(r.audit_api_key, None);
        assert_eq!(r.refresh_token, None);
    }

    /// (a) persist→load round-trips under the machine-KEK on the SAME host
    /// (same `dir` derives the same KEK).
    #[test]
    fn credentials_round_trip_persist_load() {
        let tmp = tempfile::tempdir().unwrap();
        let creds = EngineCredentials {
            refresh_token: Some("ak_rt".into()),
            audit_api_key: Some("ak_audit".into()),
            last_event_id: Some(42),
            ..Default::default()
        };
        creds.persist(tmp.path(), "agent-1").expect("persist");
        let loaded = EngineCredentials::load(tmp.path(), "agent-1").expect("load");
        assert_eq!(loaded, creds);
    }

    /// (b) VM-clone / KEK-rotation: a file written under KEK A, loaded under KEK
    /// B, must NOT panic and must NOT return stale creds — it degrades to `None`
    /// (the G10 re-enroll path). Simulated with the explicit-KEK seam hooks.
    #[test]
    fn vm_clone_decrypt_fails_to_none_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let creds = EngineCredentials {
            refresh_token: Some("secret-rt".into()),
            ..Default::default()
        };
        let kek_a = [0xAAu8; 32];
        let kek_b = [0xBBu8; 32];
        creds
            .persist_with_kek(tmp.path(), "agent-1", &kek_a)
            .unwrap();
        // Wrong KEK → None (not a panic, not stale creds).
        assert!(EngineCredentials::load_with_kek(tmp.path(), "agent-1", &kek_b).is_none());
        // And the same KEK still round-trips (control).
        assert_eq!(
            EngineCredentials::load_with_kek(tmp.path(), "agent-1", &kek_a),
            Some(creds)
        );
    }

    #[test]
    fn load_absent_file_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(EngineCredentials::load(tmp.path(), "never-written").is_none());
    }

    /// (c) With no system machine id, the KEK derives from a persisted
    /// `.engine-kek` seed: deterministic across calls in a temp dir, created
    /// 0600. We test the fallback seed function directly (system-id presence is
    /// host-dependent).
    #[test]
    fn persisted_kek_seed_is_deterministic_and_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let first = persisted_kek_seed(tmp.path());
        assert_eq!(first.len(), 32);
        // Second read returns the SAME persisted bytes (stable across calls).
        let second = persisted_kek_seed(tmp.path());
        assert_eq!(first, second);
        let path = tmp.path().join(".engine-kek");
        assert!(path.exists(), ".engine-kek must be created on first run");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "seed must be 0600");
        }
    }

    /// The machine-KEK is stable across calls on the same host + `dir`, so a
    /// persist/load pair always agrees (no per-boot drift).
    #[test]
    fn machine_kek_stable_across_calls() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            derive_machine_kek(tmp.path()),
            derive_machine_kek(tmp.path())
        );
    }

    #[test]
    fn shared_creds_set_last_event_id_persists_and_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            EngineCredentials::default(),
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );
        shared.set_last_event_id(7).expect("set");
        assert_eq!(shared.snapshot().last_event_id, Some(7));
        // Persisted to disk and reloadable by a fresh loader (boot-load path).
        let loaded = EngineCredentials::load(tmp.path(), "agent-1").expect("load");
        assert_eq!(loaded.last_event_id, Some(7));
    }

    /// Lost-update guard (P1c constraint (c)): a rotation that lands AFTER a
    /// `set_last_event_id(42)` must persist a file that round-trips BOTH the new
    /// token AND `last_event_id = 42`. Proves the two writers share one store
    /// and neither clobbers the other's field.
    #[test]
    fn shared_creds_rotation_preserves_last_event_id() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            EngineCredentials {
                refresh_token: Some("rt_old".into()),
                audit_api_key: Some("ak_old".into()),
                last_event_id: None,
                ..Default::default()
            },
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );

        // SSE writer records an event id first.
        shared.set_last_event_id(42).expect("set id");
        // Then the audit drain loop rotates the credential pair.
        shared
            .apply_rotation(Some("rt_new".into()), Some("ak_new".into()))
            .expect("rotate");

        // The on-disk file carries BOTH the new token AND last_event_id=42.
        let loaded = EngineCredentials::load(tmp.path(), "agent-1").expect("load");
        assert_eq!(loaded.refresh_token.as_deref(), Some("rt_new"));
        assert_eq!(loaded.audit_api_key.as_deref(), Some("ak_new"));
        assert_eq!(
            loaded.last_event_id,
            Some(42),
            "rotation must NOT clobber the SSE-written last_event_id"
        );
        // And the reverse order: an id recorded AFTER a rotation preserves the
        // rotated token.
        shared.set_last_event_id(99).expect("set id 2");
        let loaded = EngineCredentials::load(tmp.path(), "agent-1").expect("load 2");
        assert_eq!(loaded.refresh_token.as_deref(), Some("rt_new"));
        assert_eq!(loaded.last_event_id, Some(99));
    }

    #[test]
    fn shared_creds_snapshot_reads_refresh_token() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = SharedEngineCreds::new(
            EngineCredentials {
                refresh_token: Some("rt".into()),
                ..Default::default()
            },
            tmp.path().to_path_buf(),
            "agent-1".into(),
        );
        assert_eq!(shared.snapshot().refresh_token.as_deref(), Some("rt"));
    }

    /// Serde back-compat: a partial-field `config.enc` (only the three original
    /// P1a–P1c fields) encrypted under the CURRENT machine-KEK MUST still
    /// deserialize — the P1d fields default to `None`. (A file keyed by the
    /// OLD operator secret is intentionally NOT loadable under the machine-KEK;
    /// it falls into the re-enroll path — see `vm_clone_decrypt_fails_to_none`.)
    #[test]
    fn partial_field_config_enc_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        // Only the three original fields present on disk.
        let old_json = br#"{"refresh_token":"rt_old","audit_api_key":"ak_old","last_event_id":5}"#;
        let encrypted = encrypt(&derive_machine_kek(tmp.path()), old_json);
        let path = EngineCredentials::path(tmp.path(), "agent-old");
        std::fs::write(&path, &encrypted).unwrap();

        let loaded = EngineCredentials::load(tmp.path(), "agent-old")
            .expect("partial-field .enc must still load");
        assert_eq!(loaded.refresh_token.as_deref(), Some("rt_old"));
        assert_eq!(loaded.audit_api_key.as_deref(), Some("ak_old"));
        assert_eq!(loaded.last_event_id, Some(5));
        // The P1d-added fields default to None on a partial file.
        assert_eq!(loaded.gateway_url, None);
        assert_eq!(loaded.agent_id, None);
        assert_eq!(loaded.tenant_id, None);
    }

    /// The P1d fields round-trip through persist/load like the others.
    #[test]
    fn new_fields_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let creds = EngineCredentials {
            refresh_token: Some("rt".into()),
            audit_api_key: Some("ak".into()),
            last_event_id: Some(1),
            gateway_url: Some("https://central.example".into()),
            agent_id: Some("agent-xyz".into()),
            tenant_id: Some("tenant-abc".into()),
            operator_secret_hex: Some("d".repeat(64)),
            service_secret_hex: Some("e".repeat(64)),
        };
        creds.persist(tmp.path(), "agent-xyz").expect("persist");
        let loaded = EngineCredentials::load(tmp.path(), "agent-xyz").expect("load");
        assert_eq!(loaded, creds);
    }

    #[tokio::test]
    async fn enroll_with_token_sends_api_key_header_and_parses_response() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/launcher/enroll"))
            .and(header("x-api-key", "enrol_tok_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "agent_id": "ff25fc09-2c0a-4c85-830a-fae43ad6e909",
                "session_id": "s",
                "session_jwt": "j",
                "proxy_token": "p",
                "proxy_token_expires_at": "2026-07-07T07:00:00+00:00",
                "audit_api_key": "ak_live_audit",
                "refresh_token": "ak_live_refresh"
            })))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let resp = enroll_with_token(
            &client,
            &server.uri(),
            "enrol_tok_123",
            "my-engine",
            "governance",
            None,
            None,
        )
        .await
        .expect("enroll_with_token should succeed");
        assert_eq!(resp.agent_id, "ff25fc09-2c0a-4c85-830a-fae43ad6e909");
        assert_eq!(resp.audit_api_key.as_deref(), Some("ak_live_audit"));
        assert_eq!(resp.refresh_token.as_deref(), Some("ak_live_refresh"));
    }

    #[tokio::test]
    async fn enroll_with_token_surfaces_non_2xx_status() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/launcher/enroll"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let err = enroll_with_token(&client, &server.uri(), "bad_tok", "n", "p", None, None)
            .await
            .expect_err("403 must surface as an error");
        assert!(matches!(err, EngineCredsError::Status { status: 403, .. }));
    }

    fn sample_engine_config() -> EngineConfig {
        EngineConfig {
            config_version: 1,
            tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
            agent_id: "11111111-1111-1111-1111-111111111111".to_string(),
            gateway_url: "https://central.example".to_string(),
            operator_secret_hex: "a".repeat(64),
            service_secret_hex: "b".repeat(64),
            audit_api_key: Some("ak_engine_audit".to_string()),
            issued_at: 1_720_000_000,
        }
    }

    /// (a) A validly-signed EngineConfig verifies with the publisher pubkey, and
    /// its per-agent secrets round-trip through persist/load into config.enc.
    #[test]
    fn signed_config_verifies_and_secrets_persist() {
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let cfg = sample_engine_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        let sig_hex = hex::encode(key.sign(&msg).to_bytes());
        let pubkey_hex = hex::encode(key.verifying_key().to_bytes());

        // Verify (fail-closed contract: Ok on a genuine signature).
        verify_engine_config(&cfg, &sig_hex, &pubkey_hex).expect("valid config must verify");

        // The install path extracts the per-agent secrets and persists them.
        let tmp = tempfile::tempdir().unwrap();
        let creds = EngineCredentials {
            operator_secret_hex: Some(cfg.operator_secret_hex.clone()),
            service_secret_hex: Some(cfg.service_secret_hex.clone()),
            audit_api_key: cfg.audit_api_key.clone(),
            agent_id: Some(cfg.agent_id.clone()),
            tenant_id: Some(cfg.tenant_id.clone()),
            ..Default::default()
        };
        creds.persist(tmp.path(), &cfg.agent_id).expect("persist");
        let loaded = EngineCredentials::load(tmp.path(), &cfg.agent_id).expect("load");
        assert_eq!(
            loaded.operator_secret_hex.as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(
            loaded.service_secret_hex.as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(loaded.audit_api_key.as_deref(), Some("ak_engine_audit"));
        assert_eq!(loaded.tenant_id.as_deref(), Some(cfg.tenant_id.as_str()));
    }

    /// (b) A TAMPERED config (attacker swaps in their own operator secret) fails
    /// verification against the original signature → install would error, no
    /// persist. Fail-CLOSED.
    #[test]
    fn tampered_config_fails_verify() {
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let cfg = sample_engine_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        let sig_hex = hex::encode(key.sign(&msg).to_bytes());
        let pubkey_hex = hex::encode(key.verifying_key().to_bytes());

        // Attacker flips a byte: swaps in their own operator secret.
        let mut tampered = cfg.clone();
        tampered.operator_secret_hex = "c".repeat(64);

        let err = verify_engine_config(&tampered, &sig_hex, &pubkey_hex)
            .expect_err("tampered config must NOT verify");
        assert!(matches!(err, EngineCredsError::SigVerify(_)));
    }

    /// (b') A signature made with a DIFFERENT (attacker) key does not verify
    /// against the genuine publisher pubkey — fail-closed against key swap.
    #[test]
    fn wrong_signing_key_fails_verify() {
        use ed25519_dalek::{Signer, SigningKey};

        let publisher = SigningKey::from_bytes(&[7u8; 32]);
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let cfg = sample_engine_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        // Attacker signs the (unchanged) config with their own key.
        let forged_sig = hex::encode(attacker.sign(&msg).to_bytes());
        let publisher_pubkey = hex::encode(publisher.verifying_key().to_bytes());

        assert!(matches!(
            verify_engine_config(&cfg, &forged_sig, &publisher_pubkey),
            Err(EngineCredsError::SigVerify(_))
        ));
    }

    /// Malformed inputs (non-hex signature, wrong-length pubkey) fail-closed.
    #[test]
    fn malformed_signature_or_pubkey_fails_closed() {
        let cfg = sample_engine_config();
        // Non-hex signature.
        assert!(matches!(
            verify_engine_config(&cfg, "zznothex", &"a".repeat(64)),
            Err(EngineCredsError::SigVerify(_))
        ));
        // Wrong-length (16-byte) pubkey.
        assert!(matches!(
            verify_engine_config(&cfg, &"0".repeat(128), &"ab".repeat(8)),
            Err(EngineCredsError::SigVerify(_))
        ));
    }

    /// The signed-config fields deserialize from central's EnrollResponse shape,
    /// and the canonical bytes match `serde_json::to_vec` (byte-parity contract).
    #[test]
    fn enroll_response_carries_signed_engine_config() {
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let cfg = sample_engine_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        let sig_hex = hex::encode(key.sign(&msg).to_bytes());

        let json = serde_json::json!({
            "agent_id": cfg.agent_id,
            "engine_config": cfg,
            "signature": sig_hex,
        });
        let resp: EnrollResponse = serde_json::from_value(json).expect("deserialize");
        let got = resp.engine_config.expect("engine_config present");
        // Re-serializing the deserialized config yields the SAME signed bytes.
        assert_eq!(serde_json::to_vec(&got).expect("re-serialize"), msg);
        verify_engine_config(
            &got,
            resp.signature.as_deref().unwrap(),
            &hex::encode(key.verifying_key().to_bytes()),
        )
        .expect("re-serialized config still verifies");
    }

    #[tokio::test]
    async fn refresh_with_empty_token_errors_before_network() {
        let client = reqwest::Client::new();
        let err = refresh(&client, "http://127.0.0.1:1", "")
            .await
            .err()
            .unwrap();
        assert!(matches!(err, EngineCredsError::NoRefreshToken));
    }
}
