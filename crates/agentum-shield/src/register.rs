use std::future::Future;
use std::time::Duration;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::platform;

/// N12: TCP-connect deadline for every startup-path call to central.
pub const CENTRAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// N12: total per-request deadline (connect + headers + body) for the
/// short request/response calls (enrol, heartbeat, policy pull).
pub const CENTRAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// R05: overall deadline of the ONE enrol attempt (launcher, then device)
/// made when a persisted enrollment / identity exists — the data plane must
/// not wait minutes on an unreachable central when it can run on that state.
pub const FALLBACK_ENROLL_DEADLINE: Duration = Duration::from_secs(10);

/// Build the reqwest client used for every short request/response call
/// to central. Bounded connect + total timeouts — a half-open TCP path
/// (SYN accepted, never answered) used to hang `enroll` forever with the
/// daemon reporting `active` to systemd (N12).
pub fn central_client() -> Result<reqwest::Client, reqwest::Error> {
    central_client_with(CENTRAL_CONNECT_TIMEOUT, CENTRAL_REQUEST_TIMEOUT)
}

/// [`central_client`] with explicit deadlines (tests shrink them).
pub fn central_client_with(
    connect: Duration,
    total: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(connect)
        .timeout(total)
        .build()
}

/// Typed failure of `POST /api/v1/launcher/enroll`.
///
/// H3: the daemon must tell "central rejected the credential" (401/403 —
/// e.g. the dashboard's single-use enrollment token was already consumed by
/// the first start) apart from transport / server failures, so a restart
/// with a persisted identity keeps running instead of crash-looping.
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    /// Central rejected the API key (401 Unauthorized / 403 Forbidden).
    #[error("Enrollment rejected ({status}): {body}")]
    Rejected { status: StatusCode, body: String },
    /// Any other non-201 status.
    #[error("Enrollment failed ({status}): {body}")]
    Status { status: StatusCode, body: String },
    /// Transport / decode failure (central unreachable, bad JSON, ...).
    #[error("Enrollment request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// R05: the attempt did not finish within its overall deadline — a
    /// transport-class failure (central unreachable / half-open).
    #[error("Enrollment request did not complete within {0:?}")]
    Timeout(Duration),
}

impl EnrollError {
    /// True when central explicitly refused the credential.
    pub fn is_auth_rejection(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }

    /// N12: true when another attempt could plausibly succeed — transport
    /// failures (unreachable / timeout / half-open), 5xx, 408 and 429.
    /// A 401/403 or any other 4xx is a definitive answer: retrying it only
    /// delays the H3 fallback.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http(_) | Self::Timeout(_) => true,
            Self::Rejected { .. } => false,
            Self::Status { status, .. } => {
                status.is_server_error()
                    || *status == StatusCode::REQUEST_TIMEOUT
                    || *status == StatusCode::TOO_MANY_REQUESTS
            }
        }
    }
}

/// N12: bounded exponential-backoff policy for the enrol calls. Pure — the
/// schedule is a function of (attempt number, elapsed time) so it is unit
/// testable without sleeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Give up once `elapsed + next_delay` would exceed this.
    pub max_elapsed: Duration,
    /// Delay after the first failure; doubles per attempt.
    pub initial_delay: Duration,
    /// Upper bound for a single delay.
    pub max_delay: Duration,
}

impl RetryPolicy {
    /// Launcher enrol: up to ~5 min, 2 s → 4 → 8 → 16 → 30 → 30 …
    pub const LAUNCHER_ENROLL: RetryPolicy = RetryPolicy {
        max_elapsed: Duration::from_secs(300),
        initial_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(30),
    };

    /// Device-row enrol: best-effort (a failure falls back to the persisted
    /// identity), so a shorter budget.
    pub const DEVICE_ENROLL: RetryPolicy = RetryPolicy {
        max_elapsed: Duration::from_secs(60),
        initial_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(15),
    };

    /// Delay to wait before attempt `failed_attempts + 1`, or `None` when
    /// the budget is exhausted. `failed_attempts` is 1-based (the number of
    /// attempts that have already failed).
    pub fn next_delay(&self, failed_attempts: u32, elapsed: Duration) -> Option<Duration> {
        if failed_attempts == 0 {
            return Some(Duration::ZERO);
        }
        let shift = failed_attempts.saturating_sub(1).min(16);
        let factor = 1u32 << shift;
        let delay = self
            .initial_delay
            .saturating_mul(factor)
            .min(self.max_delay);
        if elapsed.saturating_add(delay) > self.max_elapsed {
            None
        } else {
            Some(delay)
        }
    }
}

/// Outcome of [`retry_enroll`] for the journal: how many attempts ran and
/// how long they took, alongside the result.
#[derive(Debug)]
pub struct RetryReport<T> {
    pub result: Result<T, EnrollError>,
    pub attempts: u32,
    pub elapsed: Duration,
}

/// N12: drive `attempt` under `policy`. Every failure logs a WARN with the
/// error, attempt count and next delay so the state is visible in the
/// journal; non-retryable errors (401/403, other 4xx) stop immediately.
pub async fn retry_enroll<T, F, Fut>(
    what: &str,
    policy: RetryPolicy,
    mut attempt: F,
) -> RetryReport<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, EnrollError>>,
{
    let started = tokio::time::Instant::now();
    let mut failed: u32 = 0;
    loop {
        let result = attempt().await;
        let elapsed = started.elapsed();
        match result {
            Ok(v) => {
                return RetryReport {
                    result: Ok(v),
                    attempts: failed + 1,
                    elapsed,
                }
            }
            Err(e) => {
                failed = failed.saturating_add(1);
                if !e.is_retryable() {
                    tracing::warn!(
                        call = what,
                        attempt = failed,
                        elapsed_secs = elapsed.as_secs(),
                        error = %e,
                        "{what} failed with a non-retryable error; not retrying"
                    );
                    return RetryReport {
                        result: Err(e),
                        attempts: failed,
                        elapsed,
                    };
                }
                match policy.next_delay(failed, elapsed) {
                    Some(delay) => {
                        tracing::warn!(
                            call = what,
                            attempt = failed,
                            elapsed_secs = elapsed.as_secs(),
                            retry_in_secs = delay.as_secs(),
                            budget_secs = policy.max_elapsed.as_secs(),
                            error = %e,
                            "{what} failed; retrying"
                        );
                        tokio::time::sleep(delay).await;
                    }
                    None => {
                        tracing::warn!(
                            call = what,
                            attempt = failed,
                            elapsed_secs = elapsed.as_secs(),
                            budget_secs = policy.max_elapsed.as_secs(),
                            error = %e,
                            "{what} failed; retry budget exhausted"
                        );
                        return RetryReport {
                            result: Err(e),
                            attempts: failed,
                            elapsed,
                        };
                    }
                }
            }
        }
    }
}

/// R05: how hard one enrol call tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollBudget {
    /// N12: retry with backoff under the policy.
    Retry(RetryPolicy),
    /// Exactly one attempt, bounded by this overall deadline.
    SingleAttempt(Duration),
}

impl EnrollBudget {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Retry(_) => "retry",
            Self::SingleAttempt(_) => "single_attempt",
        }
    }

    /// The longest this budget waits on central.
    pub fn max_wait(&self) -> Duration {
        match self {
            Self::Retry(policy) => policy.max_elapsed,
            Self::SingleAttempt(deadline) => *deadline,
        }
    }
}

/// R05: the enrol budgets for one daemon start, keyed on whether a persisted
/// fallback (enrollment cache or identity — exactly the states
/// `resolve_launcher_enrollment` falls back to) exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollPlan {
    pub has_fallback: bool,
    pub launcher: EnrollBudget,
    pub device: EnrollBudget,
}

impl EnrollPlan {
    /// No fallback (first install): the N12 budgets, unchanged. Fallback:
    /// one attempt per call bounded by [`FALLBACK_ENROLL_DEADLINE`], so the
    /// data plane starts within seconds while central is unreachable.
    pub fn for_start(has_fallback: bool) -> Self {
        if has_fallback {
            Self {
                has_fallback,
                launcher: EnrollBudget::SingleAttempt(FALLBACK_ENROLL_DEADLINE),
                device: EnrollBudget::SingleAttempt(FALLBACK_ENROLL_DEADLINE),
            }
        } else {
            Self {
                has_fallback,
                launcher: EnrollBudget::Retry(RetryPolicy::LAUNCHER_ENROLL),
                device: EnrollBudget::Retry(RetryPolicy::DEVICE_ENROLL),
            }
        }
    }

    /// Skip the device enrol: a fallback exists and the launcher enrol
    /// failed retryably (central unreachable) — a second call would only
    /// spend another deadline. A definitive answer (success, 401/403) still
    /// goes on to the device enrol.
    pub fn skip_device_enroll(&self, launcher_error: Option<&EnrollError>) -> bool {
        self.has_fallback && launcher_error.is_some_and(EnrollError::is_retryable)
    }
}

/// R05: drive one enrol call under `budget` — the N12 retry loop, or ONE
/// attempt cut off at the deadline (a timeout is [`EnrollError::Timeout`]:
/// retryable, not an auth rejection).
pub async fn enroll_within<T, F, Fut>(
    what: &str,
    budget: EnrollBudget,
    mut attempt: F,
) -> RetryReport<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, EnrollError>>,
{
    let deadline = match budget {
        EnrollBudget::Retry(policy) => return retry_enroll(what, policy, attempt).await,
        EnrollBudget::SingleAttempt(deadline) => deadline,
    };
    let started = tokio::time::Instant::now();
    let result = match tokio::time::timeout(deadline, attempt()).await {
        Ok(result) => result,
        Err(_) => Err(EnrollError::Timeout(deadline)),
    };
    let elapsed = started.elapsed();
    if let Err(e) = &result {
        tracing::warn!(
            call = what,
            elapsed_secs = elapsed.as_secs(),
            deadline_secs = deadline.as_secs(),
            retryable = e.is_retryable(),
            error = %e,
            "{what} failed; not retrying (single attempt — persisted enrollment/identity present)"
        );
    }
    RetryReport {
        result,
        attempts: 1,
        elapsed,
    }
}

/// Classify a non-201 enroll status. Pure, so the 401/403 → `Rejected`
/// mapping is unit-testable without a live central.
pub fn classify_enroll_status(status: StatusCode, body: String) -> EnrollError {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        EnrollError::Rejected { status, body }
    } else {
        EnrollError::Status { status, body }
    }
}

/// R98 — who a `/launcher/enroll` is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollIdentityKind {
    /// A launched / wrapped agent (`agentum-shield run --name …`): central
    /// keeps the `(name, "launcher")` identity.
    Agent,
    /// The daemon enrolling ITSELF: central attaches it to this device's own
    /// `device:<hostname>` identity (one per device) instead of a tenant-wide
    /// `agentum-shield` agent that leaked into agent lists and quotas.
    DeviceEngine,
}

impl EnrollIdentityKind {
    /// Wire value of `EnrollRequest.identity_kind` (`None` = field omitted,
    /// byte-identical to the pre-R98 request for ordinary agents).
    fn wire(self) -> Option<&'static str> {
        match self {
            Self::Agent => None,
            Self::DeviceEngine => Some("device_engine"),
        }
    }
}

#[derive(Debug, Serialize)]
struct EnrollRequest {
    api_key: String,
    name: String,
    purpose: String,
    machine_id: Option<String>,
    machine_hostname: Option<String>,
    platform: Option<String>,
    launcher_version: Option<String>,
    deployment_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_kind: Option<&'static str>,
    /// The endpoint project this daemon was installed into
    /// (`--project-id` / `--workspace-id`). Without it a device-engine enrol
    /// is headless and central refuses to bind a project-owned
    /// `device:<hostname>` identity (403).
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_id: Option<String>,
}

/// Endpoint project scope sent with a device-engine enrol.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnrollProject<'a> {
    pub project_id: Option<&'a str>,
    pub workspace_id: Option<&'a str>,
}

fn non_empty(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
// reason: enrollment response is the wire shape returned by central — every
// field is populated from JSON for round-trip fidelity even if no in-process
// consumer reads them today.
#[allow(dead_code)]
pub struct EnrollmentResponse {
    pub agent_id: String,
    pub session_id: String,
    pub session_jwt: String,
    pub proxy_token: String,
    pub proxy_token_expires_at: String,
    /// GR-04: tenant assigned by central. Defensive — central does not send
    /// it yet (the `/launcher/enroll` response change is a separate ticket);
    /// `#[serde(default)]` keeps deserialisation working until it does.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

pub async fn enroll(
    gateway: &str,
    api_key: &str,
    name: &str,
    purpose: &str,
) -> Result<EnrollmentResponse, EnrollError> {
    let client = central_client()?;
    enroll_with_client(
        &client,
        gateway,
        api_key,
        name,
        purpose,
        EnrollIdentityKind::Agent,
        EnrollProject::default(),
    )
    .await
}

/// R98 — the daemon's own enrol, typed as the device engine.
pub async fn enroll_device_engine(
    gateway: &str,
    api_key: &str,
    name: &str,
    purpose: &str,
    project: EnrollProject<'_>,
) -> Result<EnrollmentResponse, EnrollError> {
    let client = central_client()?;
    enroll_with_client(
        &client,
        gateway,
        api_key,
        name,
        purpose,
        EnrollIdentityKind::DeviceEngine,
        project,
    )
    .await
}

/// [`enroll`] on a caller-supplied client (tests inject short timeouts).
pub async fn enroll_with_client(
    client: &reqwest::Client,
    gateway: &str,
    api_key: &str,
    name: &str,
    purpose: &str,
    kind: EnrollIdentityKind,
    project: EnrollProject<'_>,
) -> Result<EnrollmentResponse, EnrollError> {
    let machine_hostname = hostname().unwrap_or_else(|| "unknown".to_string());
    let platform_str = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let launcher_version = agentum_shield::ENGINE_VERSION.to_string();

    let resp = client
        .post(format!("{}/api/v1/launcher/enroll", gateway))
        .header("X-Api-Key", api_key)
        .json(&EnrollRequest {
            api_key: api_key.to_string(),
            name: name.to_string(),
            purpose: purpose.to_string(),
            machine_id: platform::detect_machine_id().await,
            machine_hostname: Some(machine_hostname),
            platform: Some(platform_str),
            launcher_version: Some(launcher_version),
            deployment_mode: Some(platform::detect_deployment_mode().to_string()),
            identity_kind: kind.wire(),
            project_id: non_empty(project.project_id),
            workspace_id: non_empty(project.workspace_id),
        })
        .send()
        .await?;

    match resp.status() {
        StatusCode::CREATED => Ok(resp.json::<EnrollmentResponse>().await?),
        status => {
            let body = resp.text().await.unwrap_or_default();
            Err(classify_enroll_status(status, body))
        }
    }
}

/// R07 (issue #7 / WS2) — a fresh engine session from the durable device key.
///
/// Called on every start once the device holds a key, INSTEAD of re-running
/// `/launcher/enroll` with the single-use enrol token (which central burned on
/// the first enrol, so every restart used to log `ENROLLMENT FAILED`).
/// 401/403 means the key was revoked (device terminated) or the agent is
/// stopped — the caller then falls back to the enrol token, if any.
pub async fn device_session(
    gateway: &str,
    device_key: &str,
) -> Result<EnrollmentResponse, EnrollError> {
    device_session_with_client(&central_client()?, gateway, device_key).await
}

/// [`device_session`] on a caller-supplied client (tests).
pub async fn device_session_with_client(
    client: &reqwest::Client,
    gateway: &str,
    device_key: &str,
) -> Result<EnrollmentResponse, EnrollError> {
    let resp = client
        .post(format!(
            "{}/api/v1/device/session",
            gateway.trim_end_matches('/')
        ))
        .header("X-Api-Key", device_key)
        .send()
        .await?;
    match resp.status() {
        StatusCode::OK | StatusCode::CREATED => Ok(resp.json::<EnrollmentResponse>().await?),
        status => {
            let body = resp.text().await.unwrap_or_default();
            Err(classify_enroll_status(status, body))
        }
    }
}

/// R07 — `POST /api/v1/device/key/renew` response.
#[derive(Debug, Clone, Deserialize)]
pub struct RenewDeviceKeyResponse {
    pub renewed: bool,
    #[serde(default)]
    pub device_api_key: Option<String>,
    #[serde(default)]
    pub device_api_key_expires_at: Option<String>,
    #[serde(default)]
    pub previous_key_valid_until: Option<String>,
}

/// R07 — ask central to renew the device key, authenticated by that key.
/// Central only rotates inside its renew window (or with `force`); otherwise
/// it answers `renewed: false` with the current expiry.
pub async fn renew_device_key(
    client: &reqwest::Client,
    gateway: &str,
    device_key: &str,
    force: bool,
) -> Result<RenewDeviceKeyResponse, EnrollError> {
    let resp = client
        .post(format!(
            "{}/api/v1/device/key/renew",
            gateway.trim_end_matches('/')
        ))
        .header("X-Api-Key", device_key)
        .json(&serde_json::json!({ "force": force }))
        .send()
        .await?;
    match resp.status() {
        StatusCode::OK => Ok(resp.json::<RenewDeviceKeyResponse>().await?),
        status => {
            let body = resp.text().await.unwrap_or_default();
            Err(classify_enroll_status(status, body))
        }
    }
}

#[derive(Debug, Serialize)]
struct DeviceEnrollBody {
    api_key: String,
    machine_id: Option<String>,
    machine_hostname: String,
    platform: String,
    launcher_version: Option<String>,
    installed_agents: Vec<String>,
    /// Project this device enrols into (from `--project-id`). When set,
    /// central binds the device's agent to the project so it surfaces under
    /// the project's Devices view. Omitted from the wire when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    /// Owning workspace (from `--workspace-id`). Optional — central resolves
    /// it from `project_id` when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_id: Option<String>,
    /// N1: whether this daemon already holds a usable (persisted, unexpired)
    /// device key. `false` asks central to re-mint one — after a purge /
    /// reinstall the plaintext is gone and central only keeps a hash.
    device_key_held: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DeviceEnrollmentResponse {
    pub device_id: String,
    pub session_jwt: String,
    pub proxy_token: String,
    pub proxy_token_expires_at: String,
    /// GR-04: tenant assigned by central. Defensive — central does not send
    /// it yet (the `/device/enroll` response change is a separate ticket);
    /// `#[serde(default)]` keeps deserialisation working until it does.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// H5: id of the project-owned synthetic device agent
    /// (`device:<hostname>`) central binds on `/device/enroll`. This is the
    /// agent that carries the project policy and is editable via Revisions,
    /// so when present it is THE agent id the daemon syncs policy for.
    /// Optional on the wire (older centrals omit it) — `None` falls back to
    /// the `/launcher/enroll` agent id.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// N1: durable device credential, plaintext, shown ONCE. Absent on
    /// re-enrol when an active device key already exists, and on older
    /// centrals. The daemon persists it (0600) and prefers it over the
    /// enrol token for every post-enrol call.
    #[serde(default)]
    pub device_api_key: Option<String>,
    /// N1: RFC 3339 expiry of `device_api_key`, when central sets one.
    #[serde(default)]
    pub device_api_key_expires_at: Option<String>,
}

pub async fn device_enroll(
    gateway: &str,
    api_key: &str,
    project_id: Option<&str>,
    workspace_id: Option<&str>,
    device_key_held: bool,
) -> Result<DeviceEnrollmentResponse, EnrollError> {
    let machine_hostname = hostname().unwrap_or_else(|| "unknown".to_string());
    let platform_str = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let launcher_version = agentum_shield::ENGINE_VERSION.to_string();

    let client = central_client()?;
    let resp = client
        .post(format!("{}/api/v1/device/enroll", gateway))
        .header("X-Api-Key", api_key)
        .json(&DeviceEnrollBody {
            api_key: api_key.to_string(),
            machine_id: platform::detect_machine_id().await,
            machine_hostname,
            platform: platform_str,
            launcher_version: Some(launcher_version),
            installed_agents: vec![],
            project_id: project_id.map(str::to_string),
            workspace_id: workspace_id.map(str::to_string),
            device_key_held,
        })
        .send()
        .await?;

    match resp.status() {
        StatusCode::CREATED => Ok(resp.json::<DeviceEnrollmentResponse>().await?),
        status => {
            let body = resp.text().await.unwrap_or_default();
            Err(classify_enroll_status(status, body))
        }
    }
}

fn hostname() -> Option<String> {
    #[cfg(unix)]
    {
        nix::unistd::gethostname()
            .ok()
            .and_then(|h| h.into_string().ok())
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
    }
}

/// R06 (issue #5 WS1) — resolve the central URL and enrol key from the CLI.
///
/// An operator onboards with `--token lpe1.<b64(gateway)>.<key>` alone: the
/// gateway comes from the token and the key is its last segment. A bare key
/// in `--token` / `--api-key` (or an `lpe1` token pasted into `--api-key`) is
/// accepted too. `--gateway` is an optional override that must AGREE with the
/// token's gateway — a mismatch refuses to start rather than silently picking
/// one (fail closed: the token says which central minted the key).
pub(crate) fn resolve_enrol_cli(
    gateway: Option<&str>,
    api_key: Option<&str>,
    token: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let norm = |g: &str| g.trim().trim_end_matches('/').to_string();
    fn non_empty(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|v| !v.is_empty())
    }
    let gateway = non_empty(gateway).map(norm);
    let raw = match (non_empty(token), non_empty(api_key)) {
        (Some(t), Some(k)) => {
            let tk = agentum_core::enrol_token::parse(t)
                .map_err(|e| anyhow::anyhow!("--token is malformed: {e}"))?;
            let kk = agentum_core::enrol_token::parse(k)
                .map_err(|e| anyhow::anyhow!("--api-key is malformed: {e}"))?;
            if tk.key != kk.key {
                anyhow::bail!("--token and --api-key carry different keys; pass only --token");
            }
            t
        }
        (Some(t), None) => t,
        (None, Some(k)) => k,
        (None, None) => anyhow::bail!(
            "an enrolment credential is required: pass --token <lpe1 token> \
             (or --api-key / AGENTUM_API_KEY)"
        ),
    };
    let parsed = agentum_core::enrol_token::parse(raw)
        .map_err(|e| anyhow::anyhow!("enrolment token is malformed: {e}"))?;
    let gateway = match (gateway, parsed.gateway_url.map(|g| norm(&g))) {
        (Some(cli), Some(tok)) if cli != tok => anyhow::bail!(
            "--gateway {cli} does not match the gateway in the enrolment token ({tok}); \
             drop --gateway or use a token minted by that central"
        ),
        (Some(g), _) | (None, Some(g)) => g,
        (None, None) => anyhow::bail!(
            "no central URL: the credential is a bare key, so pass --gateway \
             (or use an lpe1 token, which carries it)"
        ),
    };
    Ok((gateway, parsed.key))
}

#[cfg(test)]
mod tests {
    #[test]
    fn r06_token_alone_supplies_gateway_and_key() {
        let t = agentum_core::enrol_token::encode("https://central.example/", "agk_1");
        let (g, k) = super::resolve_enrol_cli(None, None, Some(&t)).unwrap();
        assert_eq!(g, "https://central.example");
        assert_eq!(k, "agk_1");
        // Same token pasted into --api-key works too.
        let (g, k) = super::resolve_enrol_cli(None, Some(&t), None).unwrap();
        assert_eq!(
            (g.as_str(), k.as_str()),
            ("https://central.example", "agk_1")
        );
        // A matching --gateway override (trailing slash ignored) is fine.
        assert!(super::resolve_enrol_cli(Some("https://central.example/"), None, Some(&t)).is_ok());
    }

    #[test]
    fn r06_gateway_mismatch_and_missing_inputs_fail_closed() {
        let t = agentum_core::enrol_token::encode("https://central.example", "agk_1");
        let err = super::resolve_enrol_cli(Some("https://evil.example"), None, Some(&t))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match"), "{err}");
        // Bare key needs --gateway.
        assert!(super::resolve_enrol_cli(None, Some("agk_bare"), None).is_err());
        let (g, k) =
            super::resolve_enrol_cli(Some("http://127.0.0.1:7071"), Some("agk_bare"), None)
                .unwrap();
        assert_eq!(
            (g.as_str(), k.as_str()),
            ("http://127.0.0.1:7071", "agk_bare")
        );
        // Nothing at all.
        assert!(super::resolve_enrol_cli(Some("https://c"), None, None).is_err());
        // Malformed lpe1.
        assert!(super::resolve_enrol_cli(None, None, Some("lpe1.bad")).is_err());
        // Conflicting --token / --api-key.
        assert!(super::resolve_enrol_cli(None, Some("agk_other"), Some(&t)).is_err());
    }

    use super::*;

    fn enroll_body(kind: EnrollIdentityKind) -> serde_json::Value {
        serde_json::to_value(EnrollRequest {
            api_key: "k".into(),
            name: "agentum-shield".into(),
            purpose: "p".into(),
            machine_id: None,
            machine_hostname: Some("vk-laptop".into()),
            platform: None,
            launcher_version: None,
            deployment_mode: None,
            identity_kind: kind.wire(),
            project_id: None,
            workspace_id: None,
        })
        .expect("serialise")
    }

    #[test]
    fn device_engine_enrol_carries_its_project_scope() {
        let v = serde_json::to_value(EnrollRequest {
            api_key: "k".into(),
            name: "agentum-shield".into(),
            purpose: "p".into(),
            machine_id: None,
            machine_hostname: Some("vk-laptop".into()),
            platform: None,
            launcher_version: None,
            deployment_mode: None,
            identity_kind: EnrollIdentityKind::DeviceEngine.wire(),
            project_id: non_empty(Some(" aedb060f-6d50-48e4-949f-12dbe9c7ed0a ")),
            workspace_id: non_empty(Some("")),
        })
        .expect("serialise");
        assert_eq!(v["project_id"], "aedb060f-6d50-48e4-949f-12dbe9c7ed0a");
        assert!(
            v.get("workspace_id").is_none(),
            "empty scope is omitted: {v}"
        );
    }

    #[test]
    fn r98_daemon_enrol_is_typed_device_engine() {
        let v = enroll_body(EnrollIdentityKind::DeviceEngine);
        assert_eq!(v["identity_kind"], "device_engine");
        assert_eq!(v["machine_hostname"], "vk-laptop");
    }

    #[test]
    fn r98_agent_enrol_omits_identity_kind() {
        let v = enroll_body(EnrollIdentityKind::Agent);
        assert!(v.get("identity_kind").is_none(), "{v}");
    }

    #[test]
    fn enroll_401_and_403_classify_as_auth_rejection() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let e = classify_enroll_status(status, "Invalid API key".into());
            assert!(e.is_auth_rejection(), "{status} must be an auth rejection");
        }
    }

    #[test]
    fn enroll_5xx_is_not_auth_rejection() {
        let e = classify_enroll_status(StatusCode::INTERNAL_SERVER_ERROR, String::new());
        assert!(!e.is_auth_rejection());
        assert!(e.to_string().contains("500"));
    }

    #[test]
    fn device_enroll_response_parses_optional_agent_id() {
        let with = r#"{"device_id":"d1","session_jwt":"j","proxy_token":"p",
            "proxy_token_expires_at":"2026-01-01T00:00:00Z","tenant_id":"t1",
            "agent_id":"agent-b"}"#;
        let r: DeviceEnrollmentResponse = serde_json::from_str(with).expect("parse");
        assert_eq!(r.agent_id.as_deref(), Some("agent-b"));
        assert_eq!(r.tenant_id.as_deref(), Some("t1"));

        // Older centrals omit agent_id entirely.
        let without = r#"{"device_id":"d1","session_jwt":"j","proxy_token":"p",
            "proxy_token_expires_at":"2026-01-01T00:00:00Z","tenant_id":"t1"}"#;
        let r: DeviceEnrollmentResponse = serde_json::from_str(without).expect("parse");
        assert!(r.agent_id.is_none());
    }

    #[test]
    fn device_enroll_response_parses_optional_device_api_key() {
        let with = r#"{"device_id":"d1","session_jwt":"j","proxy_token":"p",
            "proxy_token_expires_at":"2026-01-01T00:00:00Z",
            "device_api_key":"agk_secret","device_api_key_expires_at":"2027-01-01T00:00:00Z"}"#;
        let r: DeviceEnrollmentResponse = serde_json::from_str(with).expect("parse");
        assert_eq!(r.device_api_key.as_deref(), Some("agk_secret"));
        assert_eq!(
            r.device_api_key_expires_at.as_deref(),
            Some("2027-01-01T00:00:00Z")
        );

        // Older central / re-enrol with an active key: both absent.
        let without = r#"{"device_id":"d1","session_jwt":"j","proxy_token":"p",
            "proxy_token_expires_at":"2026-01-01T00:00:00Z"}"#;
        let r: DeviceEnrollmentResponse = serde_json::from_str(without).expect("parse");
        assert!(r.device_api_key.is_none());
        assert!(r.device_api_key_expires_at.is_none());

        // Explicit nulls also work.
        let nulls = r#"{"device_id":"d1","session_jwt":"j","proxy_token":"p",
            "proxy_token_expires_at":"2026-01-01T00:00:00Z",
            "device_api_key":null,"device_api_key_expires_at":null}"#;
        let r: DeviceEnrollmentResponse = serde_json::from_str(nulls).expect("parse");
        assert!(r.device_api_key.is_none());
    }

    // ── N12: retry policy ───────────────────────────────────────────────

    #[test]
    fn retryability_classification() {
        assert!(!classify_enroll_status(StatusCode::UNAUTHORIZED, String::new()).is_retryable());
        assert!(!classify_enroll_status(StatusCode::FORBIDDEN, String::new()).is_retryable());
        assert!(!classify_enroll_status(StatusCode::BAD_REQUEST, String::new()).is_retryable());
        assert!(!classify_enroll_status(StatusCode::NOT_FOUND, String::new()).is_retryable());
        assert!(classify_enroll_status(StatusCode::REQUEST_TIMEOUT, String::new()).is_retryable());
        assert!(
            classify_enroll_status(StatusCode::TOO_MANY_REQUESTS, String::new()).is_retryable()
        );
        assert!(classify_enroll_status(StatusCode::BAD_GATEWAY, String::new()).is_retryable());
        assert!(
            classify_enroll_status(StatusCode::INTERNAL_SERVER_ERROR, String::new()).is_retryable()
        );
    }

    #[test]
    fn retry_policy_backoff_doubles_and_caps() {
        let p = RetryPolicy::LAUNCHER_ENROLL;
        let z = Duration::ZERO;
        assert_eq!(p.next_delay(0, z), Some(Duration::ZERO));
        assert_eq!(p.next_delay(1, z), Some(Duration::from_secs(2)));
        assert_eq!(p.next_delay(2, z), Some(Duration::from_secs(4)));
        assert_eq!(p.next_delay(3, z), Some(Duration::from_secs(8)));
        assert_eq!(p.next_delay(4, z), Some(Duration::from_secs(16)));
        assert_eq!(p.next_delay(5, z), Some(Duration::from_secs(30)));
        assert_eq!(p.next_delay(6, z), Some(Duration::from_secs(30)));
        // Huge attempt counts must not overflow the shift.
        assert_eq!(p.next_delay(u32::MAX, z), Some(Duration::from_secs(30)));
    }

    #[test]
    fn retry_policy_is_bounded_by_max_elapsed() {
        let p = RetryPolicy::LAUNCHER_ENROLL;
        // 270 s elapsed + 30 s delay == 300 s: still allowed (inclusive).
        assert_eq!(
            p.next_delay(9, Duration::from_secs(270)),
            Some(Duration::from_secs(30))
        );
        // 271 s + 30 s > 300 s: budget exhausted.
        assert_eq!(p.next_delay(9, Duration::from_secs(271)), None);
        assert_eq!(p.next_delay(1, Duration::from_secs(600)), None);
        // Whole schedule never exceeds the budget: simulate worst case where
        // every attempt itself takes CENTRAL_REQUEST_TIMEOUT.
        let mut elapsed = Duration::ZERO;
        let mut attempts = 0u32;
        loop {
            elapsed += CENTRAL_REQUEST_TIMEOUT;
            attempts += 1;
            match p.next_delay(attempts, elapsed) {
                Some(d) => elapsed += d,
                None => break,
            }
        }
        assert!(elapsed <= p.max_elapsed + CENTRAL_REQUEST_TIMEOUT);
        assert!(
            attempts >= 5,
            "budget should allow several attempts, got {attempts}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn retry_driver_retries_transport_errors_until_success() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let report = retry_enroll("test-enroll", RetryPolicy::LAUNCHER_ENROLL, || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 3 {
                    Err(classify_enroll_status(
                        StatusCode::BAD_GATEWAY,
                        "upstream".into(),
                    ))
                } else {
                    Ok(n)
                }
            }
        })
        .await;
        assert_eq!(report.result.expect("eventually ok"), 3);
        assert_eq!(report.attempts, 3);
        // 2 s + 4 s of (paused, auto-advanced) sleep.
        assert_eq!(report.elapsed, Duration::from_secs(6));
    }

    /// N13: a first-try success must perform exactly ONE call and the
    /// driver must return without sleeping or re-invoking the attempt —
    /// i.e. `retry_enroll` cannot be the source of a doubled
    /// `/launcher/enroll` or a doubled "Device enrolled" line. The daemon
    /// has a single call site (`shield/run.rs`) and a single log site
    /// downstream of this driver, so two lines in the journal mean two
    /// daemon processes (the log now carries `pid` to make that visible).
    #[tokio::test(start_paused = true)]
    async fn retry_driver_first_try_success_calls_attempt_exactly_once() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let report = retry_enroll("test-enroll", RetryPolicy::LAUNCHER_ENROLL, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, EnrollError>("enrolled") }
        })
        .await;
        assert_eq!(report.result.expect("ok"), "enrolled");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "attempt must run once");
        assert_eq!(report.attempts, 1);
        // No backoff sleep may have been scheduled on a first-try success.
        assert_eq!(report.elapsed, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_driver_stops_immediately_on_auth_rejection() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let report = retry_enroll("test-enroll", RetryPolicy::LAUNCHER_ENROLL, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                Err::<(), _>(classify_enroll_status(
                    StatusCode::UNAUTHORIZED,
                    "bad key".into(),
                ))
            }
        })
        .await;
        assert!(report.result.expect_err("rejected").is_auth_rejection());
        assert_eq!(report.attempts, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_driver_gives_up_within_budget() {
        let policy = RetryPolicy::LAUNCHER_ENROLL;
        let report = retry_enroll("test-enroll", policy, || async {
            Err::<(), _>(classify_enroll_status(
                StatusCode::SERVICE_UNAVAILABLE,
                "down".into(),
            ))
        })
        .await;
        assert!(report.result.is_err());
        assert!(report.elapsed <= policy.max_elapsed, "{:?}", report.elapsed);
        // 2+4+8+16+30*k: 30+30*k ≤ 300 → k = 9 → 13 failed attempts.
        assert_eq!(report.attempts, 14);
    }

    // ── R05: prompt enrol when a persisted fallback exists ───────────────

    fn status(code: u16) -> EnrollError {
        classify_enroll_status(StatusCode::from_u16(code).expect("status"), String::new())
    }

    #[test]
    fn enroll_plan_keeps_the_n12_budgets_without_a_fallback() {
        let plan = EnrollPlan::for_start(false);
        assert_eq!(
            plan.launcher,
            EnrollBudget::Retry(RetryPolicy::LAUNCHER_ENROLL)
        );
        assert_eq!(plan.device, EnrollBudget::Retry(RetryPolicy::DEVICE_ENROLL));
        assert_eq!(plan.launcher.max_wait(), Duration::from_secs(300));
        assert_eq!(plan.device.max_wait(), Duration::from_secs(60));
    }

    #[test]
    fn enroll_plan_is_one_bounded_attempt_with_a_fallback() {
        let plan = EnrollPlan::for_start(true);
        assert_eq!(FALLBACK_ENROLL_DEADLINE, Duration::from_secs(10));
        for budget in [plan.launcher, plan.device] {
            assert_eq!(
                budget,
                EnrollBudget::SingleAttempt(FALLBACK_ENROLL_DEADLINE)
            );
            assert_eq!(budget.label(), "single_attempt");
        }
    }

    #[test]
    fn timeout_is_a_retryable_transport_failure() {
        let e = EnrollError::Timeout(FALLBACK_ENROLL_DEADLINE);
        assert!(e.is_retryable());
        assert!(!e.is_auth_rejection());
        assert!(e.to_string().contains("10s"), "{e}");
    }

    #[test]
    fn device_enroll_skipped_only_after_a_retryable_launcher_failure_with_a_fallback() {
        let with = EnrollPlan::for_start(true);
        let without = EnrollPlan::for_start(false);
        let unreachable = [
            EnrollError::Timeout(FALLBACK_ENROLL_DEADLINE),
            status(502),
            status(503),
            status(408),
            status(429),
        ];
        for e in &unreachable {
            assert!(with.skip_device_enroll(Some(e)), "{e}");
            assert!(!without.skip_device_enroll(Some(e)), "no fallback: {e}");
        }
        // A definitive answer (e.g. the consumed single-use token) still
        // goes on to the device enrol, as does a fresh success.
        for code in [401, 403, 400, 404] {
            let e = status(code);
            assert!(!with.skip_device_enroll(Some(&e)), "{e}");
        }
        assert!(!with.skip_device_enroll(None));
    }

    /// R05: with a fallback the enrol is ONE attempt, cut off at the deadline
    /// even when central never answers (no 300 s retry loop).
    #[tokio::test(start_paused = true)]
    async fn single_attempt_is_bounded_by_the_deadline() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let budget = EnrollPlan::for_start(true).launcher;
        let report = enroll_within("launcher enroll", budget, || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<(), EnrollError>>()
        })
        .await;
        let err = report.result.expect_err("cut off at the deadline");
        assert!(
            matches!(err, EnrollError::Timeout(d) if d == FALLBACK_ENROLL_DEADLINE),
            "{err}"
        );
        assert!(err.is_retryable() && !err.is_auth_rejection());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(report.attempts, 1);
        assert_eq!(report.elapsed, FALLBACK_ENROLL_DEADLINE);
    }

    /// R05: a single attempt is never retried, whatever the failure; a
    /// success passes straight through.
    #[tokio::test(start_paused = true)]
    async fn single_attempt_never_retries() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let budget = EnrollBudget::SingleAttempt(FALLBACK_ENROLL_DEADLINE);
        for code in [503, 401] {
            let calls = AtomicU32::new(0);
            let report = enroll_within("device enroll", budget, || {
                calls.fetch_add(1, Ordering::SeqCst);
                async move { Err::<(), _>(status(code)) }
            })
            .await;
            assert!(report.result.is_err(), "{code}");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{code}");
            assert_eq!(report.attempts, 1, "{code}");
            assert_eq!(report.elapsed, Duration::ZERO, "{code}");
        }
        let report = enroll_within("device enroll", budget, || async {
            Ok::<_, EnrollError>("enrolled")
        })
        .await;
        assert_eq!(report.result.expect("ok"), "enrolled");
    }

    /// R05: without a fallback the plan still drives the full N12 retry
    /// budgets — launcher 300 s, device 60 s.
    #[tokio::test(start_paused = true)]
    async fn no_fallback_keeps_the_retry_budgets() {
        let plan = EnrollPlan::for_start(false);
        let down = || async { Err::<(), _>(status(503)) };
        let launcher = enroll_within("launcher enroll", plan.launcher, down).await;
        assert_eq!(launcher.attempts, 14);
        assert_eq!(launcher.elapsed, Duration::from_secs(300));
        let device = enroll_within("device enroll", plan.device, down).await;
        // 2 + 4 + 8 + 15 + 15 + 15 = 59 s of backoff, then the budget is spent.
        assert_eq!(device.attempts, 7);
        assert_eq!(device.elapsed, Duration::from_secs(59));
    }

    /// R05 live repro: a half-open central (accepts, never answers). The
    /// client's own total timeout is 30 s; the fallback's single attempt is
    /// cut off at its deadline (shortened here) and counts as "central
    /// unreachable", so the device enrol is skipped.
    #[tokio::test]
    async fn single_attempt_cuts_a_half_open_central_short() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let hold = tokio::spawn(async move {
            let mut parked = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                parked.push(sock);
            }
        });
        let client = central_client().expect("client");
        let started = std::time::Instant::now();
        let budget = EnrollBudget::SingleAttempt(Duration::from_millis(300));
        let report = enroll_within("launcher enroll", budget, || {
            enroll_with_client(
                &client,
                &url,
                "k",
                "agentum-shield",
                "p",
                EnrollIdentityKind::DeviceEngine,
                EnrollProject::default(),
            )
        })
        .await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "took {took:?}");
        let err = report.result.expect_err("cut off");
        assert!(matches!(err, EnrollError::Timeout(_)), "{err}");
        assert!(EnrollPlan::for_start(true).skip_device_enroll(Some(&err)));
        hold.abort();
    }

    /// N12 live repro: a listener that accepts the TCP connection and never
    /// answers. Without a total timeout `enroll` hung indefinitely.
    #[tokio::test]
    async fn enroll_times_out_against_half_open_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Accept and park every connection so the client sees an open
        // socket with no response bytes.
        let hold = tokio::spawn(async move {
            let mut parked = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                parked.push(sock);
            }
        });

        let client = central_client_with(Duration::from_secs(5), Duration::from_millis(400))
            .expect("client");
        let started = std::time::Instant::now();
        let err = enroll_with_client(
            &client,
            &format!("http://{addr}"),
            "k",
            "n",
            "p",
            EnrollIdentityKind::Agent,
            EnrollProject::default(),
        )
        .await
        .expect_err("must time out");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "took {took:?}");
        match &err {
            EnrollError::Http(e) => assert!(e.is_timeout(), "not a timeout: {e}"),
            other => panic!("expected transport timeout, got {other:?}"),
        }
        assert!(err.is_retryable());
        hold.abort();
    }
}
