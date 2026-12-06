//! OIDC bearer-token verifier.
//!
//! Two callers share one verifier:
//!
//! - **Revision push-token CI path** (`crates/agentum-api/src/routes/push_token.rs`):
//!   an OIDC ID token from an allow-listed CI provider (GitHub Actions,
//!   GitLab, …) — [`OidcVerifier::verify`], no audience requirement (CI
//!   issuers frequently omit `aud`; the push-principals row binds `sub`).
//! - **Console operator path** (OPEN-18 / RBAC-03d, `middleware/auth.rs`):
//!   the BFF forwards the operator's Zitadel token as `X-Agentum-Oidc-Token`
//!   — [`OidcVerifier::verify_operator_token`], which additionally REQUIRES
//!   `aud` to contain a configured operator audience (Zitadel project id or
//!   client id) and the verified `email` to match the HMAC-asserted email.
//!
//! The verifier:
//!
//! 1. Decodes the JWT header; only asymmetric algorithms are accepted
//!    (RS256/384/512, PS256/384/512, ES256/384). `none` / HS* are rejected
//!    (`alg_not_allowed`), closing the alg-confusion hole.
//! 2. Peeks at the unverified payload to read `iss` (signature check still
//!    pending) and enforces the issuer allowlist BEFORE any outbound HTTP
//!    call (`issuer_not_allowed`). An `http://` issuer is additionally
//!    rejected (`insecure_issuer_not_opted_in`) unless it is listed verbatim
//!    in the insecure opt-in list.
//! 3. Fetches `<iss>/.well-known/openid-configuration` (optionally through an
//!    in-cluster base URL with the public `Host` header), requires the
//!    document's `issuer` to equal `iss`, then fetches the advertised
//!    `jwks_uri`. Bodies are size-capped, redirects are never followed, and
//!    an `http://` `jwks_uri` must share the opted-in issuer's origin. The
//!    JWKS is cached per issuer (TTL, LRU-bounded); a `kid` miss forces at
//!    most one refresh per `kid_miss_refresh_interval`; fetch failures back
//!    off for `fetch_failure_backoff` (requests in that window are rejected).
//! 4. Selects the JWK matching `kid`, checks it is a signing key of the
//!    header's algorithm family (and `alg`, when the JWK names one), then runs
//!    `jsonwebtoken` validation: signature, `exp`, `nbf` (60 s skew), `iss`
//!    exact match, and on the operator path `aud`.
//!
//! Every failure is `AgentumError::InvalidToken` — the token is rejected,
//! never ignored.
//!
//! ## Operator configuration (env)
//!
//! | Variable | Meaning |
//! |---|---|
//! | `AGENTUM_OIDC_ALLOWED_ISSUERS` | Comma-separated issuer allowlist (exact `iss` strings). Overrides the config-file `oidc_allowed_issuers`; unset and no config value → GitHub Actions default; set to `""` → feature disabled. |
//! | `AGENTUM_OIDC_ALLOW_INSECURE_ISSUERS` | Comma-separated `http://` issuers allowed WITHOUT TLS (exact match; default none). Each must also be in the allowlist. In-cluster IdPs only. |
//! | `AGENTUM_OIDC_ISSUER_INTERNAL_URLS` | Comma-separated `issuer=base_url` pairs: fetch discovery/JWKS for `issuer` via `base_url`, sending the issuer's authority as `Host`. An `http://` base URL requires the issuer to be insecure-opted-in. |
//! | `AGENTUM_OIDC_OPERATOR_AUDIENCES` | Comma-separated audiences accepted on the operator path. |
//! | `AGENTUM_OIDC_OPERATOR_AUDIENCE_FILES` | Comma-separated files, each holding one audience (e.g. a mounted Secret key). Re-read every 30 s; missing files are skipped. |
//!
//! With no operator audience configured (both sources empty), every operator
//! token is rejected (`operator audience not configured`).

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use lru::LruCache;
use parking_lot::Mutex;
use reqwest::Url;
use serde::Deserialize;

use agentum_core::AgentumError;

/// Default issuer pre-listed when `AGENTUM_OIDC_ALLOWED_ISSUERS` is unset.
/// Harmless without an `agent_revisions_push_principals` row that matches
/// an incoming `sub`; reduces operator setup steps for the common GHA case.
pub const DEFAULT_ALLOWED_ISSUER_GITHUB_ACTIONS: &str =
    "https://token.actions.githubusercontent.com";

/// Env var: comma-separated issuer allowlist.
pub const ENV_OIDC_ALLOWED_ISSUERS: &str = "AGENTUM_OIDC_ALLOWED_ISSUERS";
/// Env var: comma-separated `http://` issuers permitted without TLS.
pub const ENV_OIDC_ALLOW_INSECURE_ISSUERS: &str = "AGENTUM_OIDC_ALLOW_INSECURE_ISSUERS";
/// Env var: comma-separated `issuer=internal_base_url` fetch overrides.
pub const ENV_OIDC_ISSUER_INTERNAL_URLS: &str = "AGENTUM_OIDC_ISSUER_INTERNAL_URLS";
/// Env var: comma-separated operator-path audiences.
pub const ENV_OIDC_OPERATOR_AUDIENCES: &str = "AGENTUM_OIDC_OPERATOR_AUDIENCES";
/// Env var: comma-separated files each holding one operator-path audience.
pub const ENV_OIDC_OPERATOR_AUDIENCE_FILES: &str = "AGENTUM_OIDC_OPERATOR_AUDIENCE_FILES";

const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);
const DEFAULT_KID_MISS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_FETCH_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
const JWKS_CACHE_SIZE: usize = 32;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on a discovery document / JWKS body.
const MAX_DOC_BYTES: usize = 256 * 1024;
/// Clock skew tolerated on `exp` / `nbf`.
const CLOCK_SKEW_SECS: u64 = 60;
const AUDIENCE_FILE_TTL: Duration = Duration::from_secs(30);
const MAX_AUDIENCE_FILE_BYTES: u64 = 4096;

/// Asymmetric signature algorithms accepted from an IdP JWKS. HS* (shared
/// secret — alg confusion with a public key) and `none` are never accepted.
const ALLOWED_ALGS: [Algorithm; 8] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
];

/// Parsed OIDC claim set. `custom` retains the remaining claims so
/// downstream callers can read provider-specific fields like
/// `repository` (GitHub Actions) or `project_path` (GitLab).
#[derive(Debug, Clone, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub sub: String,
    /// Optional `aud` claim. Many CI issuers omit it for short-lived
    /// tokens; we accept either string or array here. The operator path
    /// requires and validates it.
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    /// Optional `jti` for audit forensics — not all issuers emit it.
    #[serde(default)]
    pub jti: Option<String>,
    /// Everything else (`repository`, `repository_owner`, `workflow`,
    /// `environment`, `ref`, `email`, …). The push-token handler reads
    /// `email` (if present) for the actor_email field.
    #[serde(flatten)]
    pub custom: serde_json::Value,
}

/// Zitadel projects the assigned roles into this claim as a
/// `Record<roleKey, Record<orgId, orgDomain>>` object. The keys are the
/// role names (e.g. `support`, `auditor`, `superadmin`). RBAC-03d reads the
/// keys to cross-check the HMAC-asserted platform role.
pub const ZITADEL_PROJECT_ROLES_CLAIM: &str = "urn:zitadel:iam:org:project:roles";

impl OidcClaims {
    /// Convenience accessor — wall-clock `iat` as `DateTime<Utc>` for
    /// audit emission.
    pub fn issued_at(&self) -> Option<DateTime<Utc>> {
        DateTime::<Utc>::from_timestamp(self.iat, 0)
    }

    /// Extract the role-key set from the Zitadel project-roles claim
    /// (`urn:zitadel:iam:org:project:roles`). The claim is an object whose
    /// keys are role names; this returns those keys verbatim (no
    /// lower-casing — the caller maps case-insensitively).
    ///
    /// Returns an empty vec when the claim is absent or not an object.
    /// authn owns `OidcClaims` but must NOT depend on agentum-api's
    /// `PlatformRole` enum (RBAC-03d) — so this returns the raw keys and the
    /// API crate does the enum mapping.
    pub fn zitadel_project_role_keys(&self) -> Vec<String> {
        self.custom
            .get(ZITADEL_PROJECT_ROLES_CLAIM)
            .and_then(|v| v.as_object())
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default()
    }
}

/// Verifier configuration. Build from the environment with
/// [`OidcVerifierConfig::from_env`]; see the module docs for the variables.
#[derive(Debug, Clone)]
pub struct OidcVerifierConfig {
    /// Exact `iss` strings trusted at all.
    pub allowed_issuers: Vec<String>,
    /// Exact `http://` issuers trusted without TLS (must also be allowed).
    pub insecure_issuers: Vec<String>,
    /// `(issuer, internal_base_url)` fetch overrides.
    pub issuer_internal_urls: Vec<(String, String)>,
    /// Audiences accepted on the operator path.
    pub operator_audiences: Vec<String>,
    /// Files each holding one operator-path audience (missing → skipped).
    pub operator_audience_files: Vec<PathBuf>,
    /// JWKS cache lifetime per issuer.
    pub jwks_cache_ttl: Duration,
    /// Minimum spacing between `kid`-miss forced JWKS refreshes per issuer.
    pub kid_miss_refresh_interval: Duration,
    /// After a failed discovery/JWKS fetch, reject without refetching for
    /// this long (bounds outbound traffic while the IdP is down).
    pub fetch_failure_backoff: Duration,
}

impl Default for OidcVerifierConfig {
    fn default() -> Self {
        Self {
            allowed_issuers: Vec::new(),
            insecure_issuers: Vec::new(),
            issuer_internal_urls: Vec::new(),
            operator_audiences: Vec::new(),
            operator_audience_files: Vec::new(),
            jwks_cache_ttl: DEFAULT_JWKS_CACHE_TTL,
            kid_miss_refresh_interval: DEFAULT_KID_MISS_REFRESH_INTERVAL,
            fetch_failure_backoff: DEFAULT_FETCH_FAILURE_BACKOFF,
        }
    }
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_config_url(var: &str, raw: &str) -> Result<Url, AgentumError> {
    Url::parse(raw).map_err(|e| AgentumError::Config(format!("{var}: `{raw}` is not a URL: {e}")))
}

impl OidcVerifierConfig {
    /// Load from the process environment. `config_file_issuers` is the
    /// `oidc_allowed_issuers` list from `agentum.yaml`; the
    /// `AGENTUM_OIDC_ALLOWED_ISSUERS` env var, when set, takes precedence.
    pub fn from_env(config_file_issuers: &[String]) -> Result<Self, AgentumError> {
        Self::from_lookup(config_file_issuers, |k| std::env::var(k).ok())
    }

    /// [`Self::from_env`] with an injectable variable lookup (tests).
    pub fn from_lookup<F>(config_file_issuers: &[String], lookup: F) -> Result<Self, AgentumError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let allowed_issuers = match lookup(ENV_OIDC_ALLOWED_ISSUERS) {
            Some(raw) => parse_allowed_issuers_env(Some(&raw)),
            None if !config_file_issuers.is_empty() => config_file_issuers.to_vec(),
            None => parse_allowed_issuers_env(None),
        };

        let insecure_issuers = lookup(ENV_OIDC_ALLOW_INSECURE_ISSUERS)
            .map(|r| split_list(&r))
            .unwrap_or_default();
        for iss in &insecure_issuers {
            let url = parse_config_url(ENV_OIDC_ALLOW_INSECURE_ISSUERS, iss)?;
            if url.scheme() != "http" {
                return Err(AgentumError::Config(format!(
                    "{ENV_OIDC_ALLOW_INSECURE_ISSUERS}: `{iss}` must be an http:// issuer"
                )));
            }
        }

        let mut issuer_internal_urls = Vec::new();
        if let Some(raw) = lookup(ENV_OIDC_ISSUER_INTERNAL_URLS) {
            for entry in split_list(&raw) {
                let (iss, base) = entry.split_once('=').ok_or_else(|| {
                    AgentumError::Config(format!(
                        "{ENV_OIDC_ISSUER_INTERNAL_URLS}: `{entry}` is not `issuer=base_url`"
                    ))
                })?;
                let (iss, base) = (iss.trim(), base.trim());
                parse_config_url(ENV_OIDC_ISSUER_INTERNAL_URLS, iss)?;
                let base_url = parse_config_url(ENV_OIDC_ISSUER_INTERNAL_URLS, base)?;
                if !matches!(base_url.scheme(), "http" | "https") || base_url.host_str().is_none() {
                    return Err(AgentumError::Config(format!(
                        "{ENV_OIDC_ISSUER_INTERNAL_URLS}: `{base}` must be an http(s) base URL"
                    )));
                }
                issuer_internal_urls.push((iss.to_string(), base.to_string()));
            }
        }

        let operator_audiences = lookup(ENV_OIDC_OPERATOR_AUDIENCES)
            .map(|r| split_list(&r))
            .unwrap_or_default();
        let operator_audience_files = lookup(ENV_OIDC_OPERATOR_AUDIENCE_FILES)
            .map(|r| split_list(&r).into_iter().map(PathBuf::from).collect())
            .unwrap_or_default();

        Ok(Self {
            allowed_issuers,
            insecure_issuers,
            issuer_internal_urls,
            operator_audiences,
            operator_audience_files,
            ..Self::default()
        })
    }
}

#[derive(Default)]
struct IssuerCacheEntry {
    /// Last good JWKS and when it was fetched.
    jwks: Option<(JwkSet, Instant)>,
    /// Last fetch attempt (success or failure) — rate-limits kid-miss refresh.
    last_fetch: Option<Instant>,
    /// Last failed fetch — drives the failure backoff.
    last_failure: Option<Instant>,
}

/// Outcome of the JWKS cache step.
enum CacheLookup {
    Hit(Box<Jwk>),
    Fetch,
}

/// JWKS-fetching OIDC JWT verifier. Cheap to clone (`Arc` interior).
#[derive(Clone)]
pub struct OidcVerifier {
    inner: Arc<OidcVerifierInner>,
}

struct OidcVerifierInner {
    allowed_issuers: HashSet<String>,
    insecure_issuers: HashSet<String>,
    internal_urls: HashMap<String, Url>,
    operator_audiences: Vec<String>,
    operator_audience_files: Vec<PathBuf>,
    audience_file_cache: Mutex<Option<(Instant, Vec<String>)>>,
    cache: Mutex<LruCache<String, IssuerCacheEntry>>,
    /// Task M #9: per-issuer single-flight lock for discovery/JWKS fetches
    /// (keyed by the fixed allowlist), so concurrent cold-cache / stale /
    /// kid-miss requests trigger ONE fetch and then share its result.
    fetch_locks: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// HTTPS-only client — every fetch for a non-opted-in issuer.
    https_client: reqwest::Client,
    /// Plain client — ONLY for fetches of insecure-opted-in issuers.
    http_client: reqwest::Client,
    jwks_cache_ttl: Duration,
    kid_miss_refresh_interval: Duration,
    fetch_failure_backoff: Duration,
}

fn invalid(msg: impl Into<String>) -> AgentumError {
    AgentumError::InvalidToken(msg.into())
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// `host[:port]` of `url` as a `Host` header value.
fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    })
}

/// The JWK must be a signing key of the header algorithm's family (and name
/// that algorithm, when it names one at all).
fn check_jwk_matches(jwk: &Jwk, alg: Algorithm) -> Result<(), AgentumError> {
    if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)) {
        return Err(invalid("oidc jwk is not a signing key"));
    }
    if let Some(ka) = &jwk.common.key_algorithm {
        if format!("{ka:?}") != format!("{alg:?}") {
            return Err(invalid(format!(
                "oidc jwk alg mismatch: jwk={ka:?} token={alg:?}"
            )));
        }
    }
    let family_ok = match (&jwk.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES256) => p.curve == EllipticCurve::P256,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES384) => p.curve == EllipticCurve::P384,
        _ => false,
    };
    if !family_ok {
        return Err(invalid(format!(
            "oidc jwk key type does not match alg {alg:?}"
        )));
    }
    Ok(())
}

impl OidcVerifier {
    /// Construct a verifier with only an issuer allowlist (HTTPS issuers,
    /// no operator audience). Empty list → every `verify()` call fails with
    /// `issuer_not_allowed` (feature effectively disabled).
    pub fn new(allowed_issuers: Vec<String>) -> Result<Self, AgentumError> {
        Self::with_config(OidcVerifierConfig {
            allowed_issuers,
            ..OidcVerifierConfig::default()
        })
    }

    /// Construct a verifier from a full [`OidcVerifierConfig`].
    pub fn with_config(cfg: OidcVerifierConfig) -> Result<Self, AgentumError> {
        let cap = NonZeroUsize::new(JWKS_CACHE_SIZE).ok_or_else(|| {
            AgentumError::Config("JWKS_CACHE_SIZE must be > 0 (PRE-S2-10b)".into())
        })?;
        let https_client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            // HTTPS-only — JWKS endpoints MUST be reachable over TLS unless
            // the issuer is explicitly insecure-opted-in (`http_client`).
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AgentumError::Config(format!("OidcVerifier reqwest client build: {e}")))?;
        let http_client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AgentumError::Config(format!("OidcVerifier reqwest client build: {e}")))?;

        let allowed_issuers: HashSet<String> = cfg.allowed_issuers.into_iter().collect();
        let insecure_issuers: HashSet<String> = cfg.insecure_issuers.into_iter().collect();
        for iss in &allowed_issuers {
            if iss.starts_with("http://") && !insecure_issuers.contains(iss) {
                tracing::warn!(
                    issuer = %iss,
                    "OIDC issuer is http:// but not in {ENV_OIDC_ALLOW_INSECURE_ISSUERS}; its tokens will be rejected"
                );
            }
        }
        for iss in &insecure_issuers {
            if !allowed_issuers.contains(iss) {
                tracing::warn!(
                    issuer = %iss,
                    "{ENV_OIDC_ALLOW_INSECURE_ISSUERS} lists an issuer that is not in {ENV_OIDC_ALLOWED_ISSUERS}; it stays untrusted"
                );
            } else {
                tracing::warn!(
                    issuer = %iss,
                    "OIDC issuer trusted over plain HTTP (explicit opt-in) — use only for in-cluster IdPs"
                );
            }
        }
        let mut internal_urls = HashMap::new();
        for (iss, base) in cfg.issuer_internal_urls {
            let url = Url::parse(&base).map_err(|e| {
                AgentumError::Config(format!("{ENV_OIDC_ISSUER_INTERNAL_URLS}: `{base}`: {e}"))
            })?;
            internal_urls.insert(iss, url);
        }

        let fetch_locks = allowed_issuers
            .iter()
            .map(|iss| (iss.clone(), Arc::new(tokio::sync::Mutex::new(()))))
            .collect();

        Ok(Self {
            inner: Arc::new(OidcVerifierInner {
                fetch_locks,
                allowed_issuers,
                insecure_issuers,
                internal_urls,
                operator_audiences: cfg.operator_audiences,
                operator_audience_files: cfg.operator_audience_files,
                audience_file_cache: Mutex::new(None),
                cache: Mutex::new(LruCache::new(cap)),
                https_client,
                http_client,
                jwks_cache_ttl: cfg.jwks_cache_ttl,
                kid_miss_refresh_interval: cfg.kid_miss_refresh_interval,
                fetch_failure_backoff: cfg.fetch_failure_backoff,
            }),
        })
    }

    /// `true` when the allowlist is non-empty; used by the handler to
    /// short-circuit allowlist enforcement when the feature is disabled
    /// (an OIDC token presented against a verifier with no allowed
    /// issuers MUST still be rejected; we never silently accept it).
    pub fn is_enabled(&self) -> bool {
        !self.inner.allowed_issuers.is_empty()
    }

    /// Verify a JWT bearer token WITHOUT an audience requirement (revision
    /// push-token CI path). Returns the parsed claim set on success. Every
    /// failure maps to `InvalidToken`:
    ///
    /// - malformed JWT structure / header / payload, disallowed `alg`
    /// - `iss` not in the allowlist (`issuer_not_allowed`), or `http://`
    ///   without opt-in (`insecure_issuer_not_opted_in`)
    /// - discovery / JWKS fetch errors, discovery `issuer` mismatch
    /// - `kid` not present in the issuer's JWKS (after one refresh)
    /// - signature / `exp` / `nbf` / `iss` validation failure
    pub async fn verify(&self, token: &str) -> Result<OidcClaims, AgentumError> {
        self.verify_inner(token, None).await
    }

    /// Console operator path (OPEN-18 / RBAC-03d): [`Self::verify`] plus a
    /// REQUIRED `aud` that intersects the configured operator audiences, plus
    /// a case-insensitive match of the verified `email` claim against the
    /// HMAC-asserted `expected_email` — so a compromised BFF cannot forge an
    /// arbitrary operator identity — plus `email_verified == true` and, when
    /// the token carries `azp` (REQUIRED when `aud` has several entries),
    /// `azp` equal to a configured audience (the client id). No configured
    /// audience → reject.
    pub async fn verify_operator_token(
        &self,
        token: &str,
        expected_email: &str,
    ) -> Result<OidcClaims, AgentumError> {
        let audiences = self.operator_audiences().await;
        if audiences.is_empty() {
            return Err(invalid(format!(
                "oidc operator audience not configured ({ENV_OIDC_OPERATOR_AUDIENCES} / {ENV_OIDC_OPERATOR_AUDIENCE_FILES})"
            )));
        }
        let claims = self.verify_inner(token, Some(&audiences)).await?;
        let oidc_email = claims
            .custom
            .get("email")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if oidc_email.is_empty() || !oidc_email.eq_ignore_ascii_case(expected_email) {
            return Err(invalid(format!(
                "oidc email mismatch: hmac={expected_email} oidc={oidc_email}"
            )));
        }
        // Task M #9: the email is only an identity if the IdP verified it.
        // Exactly the JSON boolean `true`; missing / false / "true" reject.
        if claims.custom.get("email_verified") != Some(&serde_json::Value::Bool(true)) {
            return Err(invalid("oidc email_verified is not true"));
        }
        // Task M #9: `azp` (authorized party), when present, must be the
        // configured client id — a token minted for another client of the
        // same project is not an operator token.
        // Fix round 1: with more than one `aud` entry, `azp` is REQUIRED
        // (OIDC Core §2) — otherwise the token's intended client is unknown.
        let multi_aud = claims
            .aud
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| a.len() > 1);
        match claims.custom.get("azp") {
            Some(azp) => match azp.as_str() {
                Some(a) if audiences.iter().any(|aud| aud == a) => {}
                _ => return Err(invalid("oidc azp is not the configured client id")),
            },
            None if multi_aud => {
                return Err(invalid("oidc azp is required when aud has several entries"))
            }
            None => {}
        }
        Ok(claims)
    }

    async fn verify_inner(
        &self,
        token: &str,
        audiences: Option<&[String]>,
    ) -> Result<OidcClaims, AgentumError> {
        let header =
            decode_header(token).map_err(|e| invalid(format!("oidc header parse: {e}")))?;
        if !ALLOWED_ALGS.contains(&header.alg) {
            return Err(invalid(format!("oidc alg_not_allowed: {:?}", header.alg)));
        }
        let kid = header
            .kid
            .as_ref()
            .ok_or_else(|| invalid("oidc token missing kid"))?
            .clone();

        // Peek at the unverified payload to read `iss` without trusting
        // the signature yet — the allowlist check is enforced before we
        // make any outbound network call, so an attacker cannot drive us
        // to fetch arbitrary `.well-known/openid-configuration` URLs.
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(invalid("oidc malformed jwt"));
        }
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| invalid(format!("oidc payload b64: {e}")))?;
        let unverified: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| invalid(format!("oidc payload json: {e}")))?;
        let iss = unverified
            .get("iss")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("oidc missing iss"))?
            .to_string();

        if !self.inner.allowed_issuers.contains(&iss) {
            return Err(invalid(format!("oidc issuer_not_allowed: {iss}")));
        }
        let iss_url = Url::parse(&iss).map_err(|e| invalid(format!("oidc issuer url: {e}")))?;
        match iss_url.scheme() {
            "https" => {}
            "http" if self.inner.insecure_issuers.contains(&iss) => {}
            "http" => {
                return Err(invalid(format!(
                "oidc insecure_issuer_not_opted_in: {iss} (set {ENV_OIDC_ALLOW_INSECURE_ISSUERS})"
            )))
            }
            other => return Err(invalid(format!("oidc issuer scheme not allowed: {other}"))),
        }

        let jwk = self.resolve_jwk(&iss, &iss_url, &kid).await?;
        check_jwk_matches(&jwk, header.alg)?;
        let key =
            DecodingKey::from_jwk(&jwk).map_err(|e| invalid(format!("oidc jwk decode: {e}")))?;

        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = CLOCK_SKEW_SECS;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_issuer(&[&iss]);
        match audiences {
            Some(auds) => {
                validation.set_audience(auds);
                validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
            }
            None => {
                // CI tokens frequently omit `aud`; the push-token handler
                // binds `sub` to a push-principal row instead.
                validation.set_required_spec_claims(&["exp", "iss", "sub"]);
                validation.validate_aud = false;
            }
        }

        let data = decode::<OidcClaims>(token, &key, &validation)
            .map_err(|e| invalid(format!("oidc verify: {e}")))?;
        Ok(data.claims)
    }

    /// Configured operator audiences: the literal list plus the contents of
    /// the audience files (re-read at most every [`AUDIENCE_FILE_TTL`]).
    async fn operator_audiences(&self) -> Vec<String> {
        let mut out = self.inner.operator_audiences.clone();
        if self.inner.operator_audience_files.is_empty() {
            return out;
        }
        {
            let guard = self.inner.audience_file_cache.lock();
            if let Some((at, auds)) = guard.as_ref() {
                if at.elapsed() < AUDIENCE_FILE_TTL {
                    out.extend(auds.iter().cloned());
                    return out;
                }
            }
        }
        let mut from_files = Vec::new();
        for path in &self.inner.operator_audience_files {
            let Ok(meta) = tokio::fs::metadata(path).await else {
                continue; // optional Secret key not written yet
            };
            if meta.len() > MAX_AUDIENCE_FILE_BYTES {
                tracing::warn!(path = %path.display(), "OIDC audience file too large; ignored");
                continue;
            }
            match tokio::fs::read_to_string(path).await {
                Ok(s) => {
                    let s = s.trim();
                    if !s.is_empty() {
                        from_files.push(s.to_string());
                    }
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "OIDC audience file unreadable; ignored")
                }
            }
        }
        *self.inner.audience_file_cache.lock() = Some((Instant::now(), from_files.clone()));
        out.extend(from_files);
        out
    }

    /// Find the JWK for `kid`, fetching / refreshing the issuer's JWKS as the
    /// cache policy allows. Fails closed on every error.
    ///
    /// Task M #9 — single-flight: a request that must fetch takes the
    /// issuer's fetch lock and re-checks the cache once it holds it; if
    /// another request fetched meanwhile, that result (keys or failure) is
    /// used and no second fetch is made.
    async fn resolve_jwk(&self, iss: &str, iss_url: &Url, kid: &str) -> Result<Jwk, AgentumError> {
        let started = Instant::now();
        if let CacheLookup::Hit(jwk) = self.lookup_cached(iss, kid, None)? {
            return Ok(*jwk);
        }
        let lock = self
            .inner
            .fetch_locks
            .get(iss)
            .cloned()
            .ok_or_else(|| invalid(format!("oidc issuer_not_allowed: {iss}")))?;
        let _flight = lock.lock().await;
        if let CacheLookup::Hit(jwk) = self.lookup_cached(iss, kid, Some(started))? {
            return Ok(*jwk);
        }

        let fetched = self.fetch_jwks(iss, iss_url).await;

        let mut guard = self.inner.cache.lock();
        if !guard.contains(iss) {
            guard.put(iss.to_string(), IssuerCacheEntry::default());
        }
        let entry = guard
            .get_mut(iss)
            .ok_or_else(|| invalid("oidc jwks cache entry vanished"))?;
        let now = Instant::now();
        entry.last_fetch = Some(now);
        match fetched {
            Ok(jwks) => {
                entry.last_failure = None;
                let found = jwks.find(kid).cloned();
                entry.jwks = Some((jwks, now));
                found.ok_or_else(|| invalid(format!("oidc kid not in jwks: {kid}")))
            }
            Err(e) => {
                entry.last_failure = Some(now);
                Err(e)
            }
        }
    }

    /// Cache step of [`Self::resolve_jwk`]. `fetched_since`: when set and a
    /// fetch completed at/after it (another request's single-flight fetch),
    /// answer from that fetch's outcome and never ask for another.
    fn lookup_cached(
        &self,
        iss: &str,
        kid: &str,
        fetched_since: Option<Instant>,
    ) -> Result<CacheLookup, AgentumError> {
        let now = Instant::now();
        let mut guard = self.inner.cache.lock();
        let Some(entry) = guard.get(iss) else {
            return Ok(CacheLookup::Fetch);
        };
        if let Some(since) = fetched_since {
            if entry.last_fetch.is_some_and(|t| t >= since) {
                if entry.last_failure.is_some_and(|t| t >= since) {
                    return Err(invalid(format!(
                        "oidc jwks unavailable for {iss} (recent fetch failure; backing off)"
                    )));
                }
                return match entry.jwks.as_ref().and_then(|(jwks, _)| jwks.find(kid)) {
                    Some(jwk) => Ok(CacheLookup::Hit(Box::new(jwk.clone()))),
                    None => Err(invalid(format!("oidc kid not in jwks: {kid}"))),
                };
            }
        }
        if let Some((jwks, fetched_at)) = &entry.jwks {
            if now.duration_since(*fetched_at) < self.inner.jwks_cache_ttl {
                if let Some(jwk) = jwks.find(kid) {
                    return Ok(CacheLookup::Hit(Box::new(jwk.clone())));
                }
                // kid miss on a fresh cache: refresh at most once per
                // `kid_miss_refresh_interval` (key rotation), never on
                // every forged kid.
                let may_refresh = entry
                    .last_fetch
                    .is_none_or(|t| now.duration_since(t) >= self.inner.kid_miss_refresh_interval);
                if !may_refresh {
                    return Err(invalid(format!("oidc kid not in jwks: {kid}")));
                }
            }
        }
        if let Some(failed_at) = entry.last_failure {
            if now.duration_since(failed_at) < self.inner.fetch_failure_backoff {
                return Err(invalid(format!(
                    "oidc jwks unavailable for {iss} (recent fetch failure; backing off)"
                )));
            }
        }
        Ok(CacheLookup::Fetch)
    }

    async fn fetch_jwks(&self, iss: &str, iss_url: &Url) -> Result<JwkSet, AgentumError> {
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            iss.trim_end_matches('/')
        );
        let body = self
            .get_bounded(iss, &discovery_url, "oidc discovery")
            .await?;
        let discovery: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| invalid(format!("oidc discovery json: {e}")))?;
        // OIDC Discovery §4.3: the document's issuer MUST equal the issuer
        // it was fetched for.
        let doc_issuer = discovery
            .get("issuer")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("oidc discovery missing issuer"))?;
        if doc_issuer != iss {
            return Err(invalid(format!(
                "oidc discovery issuer mismatch: token={iss} discovery={doc_issuer}"
            )));
        }
        let jwks_uri = discovery
            .get("jwks_uri")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("oidc discovery missing jwks_uri"))?;
        let jwks_url =
            Url::parse(jwks_uri).map_err(|e| invalid(format!("oidc jwks_uri invalid: {e}")))?;
        match jwks_url.scheme() {
            "https" => {}
            "http"
                if self.inner.insecure_issuers.contains(iss) && same_origin(&jwks_url, iss_url) => {
            }
            _ => {
                return Err(invalid(format!(
                "oidc jwks_uri must be https, or http on the opted-in issuer's origin: {jwks_uri}"
            )))
            }
        }
        let body = self.get_bounded(iss, jwks_uri, "oidc jwks").await?;
        serde_json::from_slice::<JwkSet>(&body).map_err(|e| invalid(format!("oidc jwks json: {e}")))
    }

    /// Map a public URL under `iss` onto the issuer's configured internal
    /// base URL. Returns the URL to fetch plus the `Host` header to send.
    fn map_internal(
        &self,
        iss: &str,
        public_url: &str,
    ) -> Result<(Url, Option<String>), AgentumError> {
        let parse = |u: &str| Url::parse(u).map_err(|e| invalid(format!("oidc fetch url: {e}")));
        let Some(base) = self.inner.internal_urls.get(iss) else {
            return Ok((parse(public_url)?, None));
        };
        let prefix = iss.trim_end_matches('/');
        let rest = match public_url.strip_prefix(prefix) {
            Some(r) if r.is_empty() || r.starts_with('/') => r,
            _ => return Ok((parse(public_url)?, None)),
        };
        let mapped = format!("{}{}", base.as_str().trim_end_matches('/'), rest);
        let host = authority(&parse(iss)?);
        Ok((parse(&mapped)?, host))
    }

    /// GET with redirects disabled, plain HTTP only for opted-in issuers, and
    /// a hard body cap.
    async fn get_bounded(
        &self,
        iss: &str,
        public_url: &str,
        what: &str,
    ) -> Result<Vec<u8>, AgentumError> {
        let (url, host) = self.map_internal(iss, public_url)?;
        let client = match url.scheme() {
            "https" => &self.inner.https_client,
            "http" if self.inner.insecure_issuers.contains(iss) => &self.inner.http_client,
            other => {
                return Err(invalid(format!(
                    "{what}: refusing {other}:// fetch for an issuer not in {ENV_OIDC_ALLOW_INSECURE_ISSUERS}"
                )))
            }
        };
        let mut req = client.get(url);
        if let Some(h) = host {
            req = req.header(reqwest::header::HOST, h);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| invalid(format!("{what} fetch: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(invalid(format!("{what} status: {status}")));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_DOC_BYTES as u64)
        {
            return Err(invalid(format!("{what} body too large")));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| invalid(format!("{what} read: {e}")))?
        {
            if buf.len() + chunk.len() > MAX_DOC_BYTES {
                return Err(invalid(format!("{what} body too large")));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }
}

/// Parse the `AGENTUM_OIDC_ALLOWED_ISSUERS` env-var value into a
/// deduplicated allowlist. Empty / whitespace entries are dropped. When
/// the env var is unset entirely, the GHA default is included so common
/// CI flows work without extra setup.
pub fn parse_allowed_issuers_env(raw: Option<&str>) -> Vec<String> {
    match raw {
        None => vec![DEFAULT_ALLOWED_ISSUER_GITHUB_ACTIONS.to_string()],
        // An explicitly-set-but-empty env var (e.g. `=""`) disables the
        // feature entirely; we honour that by returning an empty vec rather
        // than re-injecting the default.
        Some(v) => split_list(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a JSON payload into `OidcClaims` for role-key extraction tests.
    fn claims_from_json(payload: serde_json::Value) -> OidcClaims {
        serde_json::from_value(payload).expect("valid OidcClaims json")
    }

    #[test]
    fn zitadel_role_keys_extracted_from_claim() {
        // RBAC-03d: the Zitadel project-roles claim is a Record<roleKey, …>;
        // we return the keys verbatim.
        let claims = claims_from_json(serde_json::json!({
            "iss": "https://zitadel.example",
            "sub": "op",
            "exp": 9999999999i64,
            "iat": 1,
            "urn:zitadel:iam:org:project:roles": {
                "support": { "orgid1": "org.example" },
                "auditor": { "orgid1": "org.example" }
            }
        }));
        let mut keys = claims.zitadel_project_role_keys();
        keys.sort();
        assert_eq!(keys, vec!["auditor".to_string(), "support".to_string()]);
    }

    #[test]
    fn zitadel_role_keys_empty_when_claim_absent() {
        let claims = claims_from_json(serde_json::json!({
            "iss": "https://zitadel.example",
            "sub": "op",
            "exp": 9999999999i64,
            "iat": 1
        }));
        assert!(claims.zitadel_project_role_keys().is_empty());
    }

    #[test]
    fn zitadel_role_keys_empty_when_claim_not_object() {
        // Defensive: a malformed claim (string/array) yields no keys rather
        // than a parse panic.
        let claims = claims_from_json(serde_json::json!({
            "iss": "https://zitadel.example",
            "sub": "op",
            "exp": 9999999999i64,
            "iat": 1,
            "urn:zitadel:iam:org:project:roles": "support"
        }));
        assert!(claims.zitadel_project_role_keys().is_empty());
    }

    #[test]
    fn parse_env_unset_yields_gha_default() {
        let v = parse_allowed_issuers_env(None);
        assert_eq!(v, vec![DEFAULT_ALLOWED_ISSUER_GITHUB_ACTIONS.to_string()]);
    }

    #[test]
    fn parse_env_explicit_empty_disables_feature() {
        // Operator opting out of the GHA default sets the env to "".
        let v = parse_allowed_issuers_env(Some(""));
        assert!(v.is_empty());
    }

    #[test]
    fn parse_env_comma_separated() {
        let v = parse_allowed_issuers_env(Some(
            "https://token.actions.githubusercontent.com,https://gitlab.com",
        ));
        assert_eq!(
            v,
            vec![
                "https://token.actions.githubusercontent.com".to_string(),
                "https://gitlab.com".to_string()
            ]
        );
    }

    #[test]
    fn parse_env_trims_and_drops_empties() {
        let v = parse_allowed_issuers_env(Some(" https://a , , https://b "));
        assert_eq!(v, vec!["https://a".to_string(), "https://b".to_string()]);
    }

    #[test]
    fn verifier_is_enabled_only_with_issuers() {
        let v = OidcVerifier::new(vec![]).expect("build");
        assert!(!v.is_enabled());
        let v2 = OidcVerifier::new(vec!["https://example.com".into()]).expect("build");
        assert!(v2.is_enabled());
    }

    #[tokio::test]
    async fn verify_rejects_token_with_no_kid() {
        // Hand-rolled minimal JWT with `alg: RS256` and NO `kid`.
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://example.com","sub":"x","exp":9999999999,"iat":1}"#);
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{header_b64}.{payload_b64}.{sig_b64}");
        let v = OidcVerifier::new(vec!["https://example.com".into()]).expect("build");
        let err = v.verify(&token).await.expect_err("must reject");
        match err {
            AgentumError::InvalidToken(msg) => assert!(msg.contains("missing kid"), "{msg}"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn verify_rejects_disallowed_issuer_before_network() {
        // kid present, iss is NOT in allowlist → fast-fail without any
        // .well-known fetch. We assert by giving the verifier an allowed
        // list that does not include the token's `iss` and confirming
        // the error message.
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#);
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://evil.example","sub":"x","exp":9999999999,"iat":1}"#);
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{header_b64}.{payload_b64}.{sig_b64}");
        let v = OidcVerifier::new(vec!["https://good.example".into()]).expect("build");
        let err = v.verify(&token).await.expect_err("must reject");
        match err {
            AgentumError::InvalidToken(msg) => {
                assert!(msg.contains("issuer_not_allowed"), "{msg}");
                assert!(msg.contains("evil.example"), "{msg}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn verify_rejects_hs256_before_anything_else() {
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://good.example","sub":"x","exp":9999999999,"iat":1}"#);
        let token = format!("{header_b64}.{payload_b64}.c2ln");
        let v = OidcVerifier::new(vec!["https://good.example".into()]).expect("build");
        let err = v.verify(&token).await.expect_err("must reject");
        match err {
            AgentumError::InvalidToken(msg) => assert!(msg.contains("alg_not_allowed"), "{msg}"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn host_authority_keeps_explicit_port_only() {
        let u = Url::parse("http://localhost:8080").expect("url");
        assert_eq!(authority(&u).as_deref(), Some("localhost:8080"));
        let u = Url::parse("https://idp.example").expect("url");
        assert_eq!(authority(&u).as_deref(), Some("idp.example"));
    }

    #[tokio::test]
    async fn verify_rejects_malformed_jwt() {
        let v = OidcVerifier::new(vec!["https://good.example".into()]).expect("build");
        let err = v
            .verify("not.a.jwt.too.many.dots")
            .await
            .expect_err("must reject");
        match err {
            AgentumError::InvalidToken(_) => (),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn verify_operator_token_propagates_verify_failure() {
        // OPEN-18: a malformed / unverifiable token must fail at the
        // signature/structure stage inside `verify`, before any email
        // comparison — the wrapper never trusts an unverified email claim.
        let v = OidcVerifier::with_config(OidcVerifierConfig {
            allowed_issuers: vec!["https://good.example".into()],
            operator_audiences: vec!["aud".into()],
            ..OidcVerifierConfig::default()
        })
        .expect("build");
        let err = v
            .verify_operator_token("not.a.jwt.too.many.dots", "op@example.com")
            .await
            .expect_err("must reject");
        match err {
            AgentumError::InvalidToken(_) => (),
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
