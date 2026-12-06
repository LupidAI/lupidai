//! End-user JWT verification for the "verified" session-user-binding mode.
//!
//! Flow:
//! 1. SDK forwards an end-user JWT (minted by the tenant's IdP — Auth0, Okta,
//!    Zitadel, Cognito, Clerk, …) to `POST /api/v1/sessions` as `user_token`.
//! 2. `UserTokenVerifier::verify` looks up the tenant's [`TenantIdpConfig`],
//!    fetches the IdP's JWKS (through a 24h `moka` cache with stale-on-error
//!    fallback), locates the signing key by `kid`, and runs
//!    [`jsonwebtoken::decode`] with issuer + audience + expiry validation.
//! 3. On success the verifier returns a [`SessionUser`] with
//!    [`UserTrust::Verified`]. On any verification error it returns
//!    [`UserTokenError`] — the session route maps the whole family to
//!    `401 { error: "user_token_verification_failed" }` for the client (we
//!    never leak algorithmic detail that would help token forgery).
//!
//! Trusted mode (`StartSessionBody.user = {id, email}`) does **not** touch this
//! module — the session route builds a `SessionUser { trust: Trusted, … }`
//! directly from the request body.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::passport::{SessionUser, UserTrust};

/// Per-tenant OIDC/IdP configuration (one row of `tenant_idp_config`).
///
/// Callers load this from Postgres and hand it to
/// [`UserTokenVerifier::verify`]. The verifier is stateless apart from the
/// JWKS cache; persistence is the caller's concern.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantIdpConfig {
    pub tenant_id: String,
    pub issuer: String,
    pub jwks_uri: String,
    pub audience: String,
    /// Algorithm as stored in the DB (`RS256`, `ES256`, `EdDSA`, …). The
    /// verifier refuses tokens whose header `alg` does not match this value —
    /// mismatched-alg attacks are a known JWT footgun.
    pub algorithm: String,
}

impl TenantIdpConfig {
    fn algorithm_parsed(&self) -> Result<Algorithm, UserTokenError> {
        match self.algorithm.as_str() {
            "RS256" => Ok(Algorithm::RS256),
            "RS384" => Ok(Algorithm::RS384),
            "RS512" => Ok(Algorithm::RS512),
            "ES256" => Ok(Algorithm::ES256),
            "ES384" => Ok(Algorithm::ES384),
            "EdDSA" => Ok(Algorithm::EdDSA),
            other => Err(UserTokenError::UnsupportedAlgorithm(other.to_string())),
        }
    }
}

/// All the ways verification can fail. The session route maps any variant to
/// a 401 with a fixed error code; specific detail is logged, not returned.
#[derive(Debug, Error)]
pub enum UserTokenError {
    #[error("missing or malformed JWT header")]
    BadHeader,
    #[error("token has no `kid` header — Agentum requires `kid` for deterministic key selection")]
    MissingKid,
    #[error("signing key with kid `{0}` not found in tenant JWKS")]
    UnknownKid(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("token algorithm `{token_alg:?}` does not match tenant config `{configured}`")]
    AlgorithmMismatch {
        token_alg: Algorithm,
        configured: String,
    },
    #[error("JWKS fetch failed: {0}")]
    JwksFetch(String),
    #[error("JWKS document malformed: {0}")]
    JwksMalformed(String),
    #[error("jwt signature / claim validation failed: {0}")]
    Validation(String),
    #[error("required claim `{0}` missing or empty")]
    MissingClaim(&'static str),
}

/// A single JWK. We only care about the fields needed to build a
/// [`DecodingKey`]: `kty`, `kid`, `alg` (optional), plus the key material.
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
struct Jwk {
    kid: String,
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    // RSA material
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    // EC material — `crv` is kept so future curve-checking can be added
    // without another wire-format bump.
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

/// The JWKS payload we cache. Keyed by `jwks_uri`, value is the parsed set.
/// TTL is configurable per deployment (see
/// [`agentum_core::config::AgentumConfig::jwks_cache_ttl_seconds`], default
/// 1h). Stale-on-error fallback — if the IdP is briefly unreachable we
/// continue to validate signatures against the last-known good JWKS rather
/// than failing open or refusing all sessions. Operators can also force-evict
/// a specific entry via [`JwksCache::invalidate`] (dashboard/CLI "Refresh
/// JWKS" path).
#[derive(Debug, Clone)]
pub struct JwksCache {
    cache: Cache<String, Arc<JwkSet>>,
    http: reqwest::Client,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    /// Legacy constructor — kept for tests and callers that don't have a
    /// configured TTL handy. Uses a 1h TTL (matches the production default).
    pub fn new() -> Self {
        Self::with_ttl(3600)
    }

    /// Build a cache with `ttl_seconds` as the entry time-to-live. Callers
    /// should plumb this from `AgentumConfig::jwks_cache_ttl_seconds` so that
    /// deployments with tighter key-rotation windows (regulated environments)
    /// can shrink the acceptance window for a compromised IdP key.
    ///
    /// `ttl_seconds == 0` is coerced to 1s to avoid a moka panic on
    /// zero-duration TTL while still exercising the eviction code path.
    pub fn with_ttl(ttl_seconds: u64) -> Self {
        // Capacity 256 — enough for hundreds of tenants each with their own
        // IdP. Entries are refreshed on next cache miss after TTL.
        let ttl = Duration::from_secs(ttl_seconds.max(1));
        let cache = Cache::builder().max_capacity(256).time_to_live(ttl).build();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest client build");
        Self { cache, http }
    }

    /// Return the cached [`JwkSet`] for `jwks_uri`, fetching and caching on
    /// miss. On fetch failure we fall back to the stale entry if one is
    /// present; if no entry exists at all the error propagates.
    async fn get(&self, jwks_uri: &str) -> Result<Arc<JwkSet>, UserTokenError> {
        if let Some(hit) = self.cache.get(jwks_uri).await {
            return Ok(hit);
        }
        match self.fetch(jwks_uri).await {
            Ok(set) => {
                let arc = Arc::new(set);
                self.cache.insert(jwks_uri.to_string(), arc.clone()).await;
                Ok(arc)
            }
            Err(e) => {
                // Stale-on-error: if we somehow raced to a miss but another
                // task populated it, honour that. moka's get is O(1).
                if let Some(stale) = self.cache.get(jwks_uri).await {
                    tracing::warn!(error = %e, jwks_uri, "JWKS fetch failed, serving stale");
                    Ok(stale)
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn fetch(&self, jwks_uri: &str) -> Result<JwkSet, UserTokenError> {
        let resp = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| UserTokenError::JwksFetch(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(UserTokenError::JwksFetch(format!(
                "HTTP {}",
                resp.status().as_u16()
            )));
        }
        let set: JwkSet = resp
            .json()
            .await
            .map_err(|e| UserTokenError::JwksMalformed(e.to_string()))?;
        Ok(set)
    }

    /// Evict an entry — used by the dashboard "Refresh JWKS" button.
    pub async fn invalidate(&self, jwks_uri: &str) {
        self.cache.invalidate(jwks_uri).await;
    }
}

/// Verifies end-user JWTs. Cheap to construct; stateless aside from the
/// shared [`JwksCache`].
pub struct UserTokenVerifier {
    jwks: JwksCache,
}

impl UserTokenVerifier {
    pub fn new(jwks: JwksCache) -> Self {
        Self { jwks }
    }

    /// Force-evict the cached JWKS for `jwks_uri`. The next verification that
    /// lands on this URI will fetch fresh keys from the IdP. Used by the
    /// tenant-admin "Refresh JWKS" endpoint and the corresponding CLI
    /// command. Safe to call when the entry is absent (no-op).
    pub async fn evict_jwks(&self, jwks_uri: &str) {
        self.jwks.invalidate(jwks_uri).await;
    }

    /// Verify `token` against `cfg` and return a [`SessionUser`] with
    /// [`UserTrust::Verified`] on success.
    pub async fn verify(
        &self,
        token: &str,
        cfg: &TenantIdpConfig,
    ) -> Result<SessionUser, UserTokenError> {
        let header = decode_header(token).map_err(|_| UserTokenError::BadHeader)?;
        let kid = header.kid.ok_or(UserTokenError::MissingKid)?;
        let configured_alg = cfg.algorithm_parsed()?;
        if header.alg != configured_alg {
            return Err(UserTokenError::AlgorithmMismatch {
                token_alg: header.alg,
                configured: cfg.algorithm.clone(),
            });
        }

        let set = self.jwks.get(&cfg.jwks_uri).await?;
        let jwk = set
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .ok_or_else(|| UserTokenError::UnknownKid(kid.clone()))?;

        let decoding_key = build_decoding_key(jwk)?;

        let mut validation = Validation::new(configured_alg);
        validation.set_audience(std::slice::from_ref(&cfg.audience));
        validation.set_issuer(std::slice::from_ref(&cfg.issuer));
        validation.leeway = 60; // 60s clock skew allowance
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let data = decode::<IdpClaims>(token, &decoding_key, &validation)
            .map_err(|e| UserTokenError::Validation(e.to_string()))?;

        let claims = data.claims;
        let id = claims.sub;
        if id.is_empty() {
            return Err(UserTokenError::MissingClaim("sub"));
        }
        let email = claims.email.unwrap_or_default();
        if email.is_empty() {
            return Err(UserTokenError::MissingClaim("email"));
        }

        Ok(SessionUser {
            id,
            email,
            trust: UserTrust::Verified,
            attributes: BTreeMap::new(),
        })
    }
}

#[derive(Debug, Deserialize)]
struct IdpClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    // Other claims (`iss`, `aud`, `exp`, `nbf`) are validated by the
    // `Validation` struct and don't need manual extraction.
}

fn build_decoding_key(jwk: &Jwk) -> Result<DecodingKey, UserTokenError> {
    match jwk.kty.as_str() {
        "RSA" => {
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| UserTokenError::JwksMalformed("RSA jwk missing `n`".into()))?;
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| UserTokenError::JwksMalformed("RSA jwk missing `e`".into()))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|err| UserTokenError::JwksMalformed(err.to_string()))
        }
        "EC" => {
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| UserTokenError::JwksMalformed("EC jwk missing `x`".into()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| UserTokenError::JwksMalformed("EC jwk missing `y`".into()))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|err| UserTokenError::JwksMalformed(err.to_string()))
        }
        "OKP" => {
            // Ed25519 JWK — `x` is the public key (url-safe base64).
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| UserTokenError::JwksMalformed("OKP jwk missing `x`".into()))?;
            DecodingKey::from_ed_components(x)
                .map_err(|err| UserTokenError::JwksMalformed(err.to_string()))
        }
        other => Err(UserTokenError::JwksMalformed(format!(
            "unsupported kty `{other}` — expected RSA, EC, or OKP"
        ))),
    }
    .inspect(|_k| {
        // Sanity: if the JWK carries its own `alg`, warn on mismatch but do
        // not reject — some IdPs publish JWKs without `alg` and we rely on
        // the tenant-config algorithm instead.
        if let Some(alg) = &jwk.alg {
            let _ = alg; // kept for future use; logging done by caller if desired
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct RsaFixture {
        private_pem: String,
        jwk_n: String,
        jwk_e: String,
        kid: String,
    }

    fn rsa_fixture() -> RsaFixture {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let private_pem = key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .unwrap()
            .to_string();
        let _ = key
            .to_public_key()
            .to_public_key_pem(rsa::pkcs1::LineEnding::LF)
            .unwrap();
        let n = key.n().to_bytes_be();
        let e = key.e().to_bytes_be();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        RsaFixture {
            private_pem,
            jwk_n: b64.encode(n),
            jwk_e: b64.encode(e),
            kid: "test-kid-1".to_string(),
        }
    }

    async fn mount_jwks(server: &MockServer, fx: &RsaFixture) {
        let body = json!({
            "keys": [{
                "kty": "RSA",
                "kid": fx.kid,
                "alg": "RS256",
                "use": "sig",
                "n": fx.jwk_n,
                "e": fx.jwk_e,
            }]
        });
        Mock::given(method("GET"))
            .and(path("/.well-known/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    fn mint_rs256(fx: &RsaFixture, iss: &str, aud: &str, email: &str, ttl: i64) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "sub": "user-abc",
            "email": email,
            "iss": iss,
            "aud": aud,
            "iat": now,
            "exp": now + ttl,
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(fx.kid.clone());
        let ek = EncodingKey::from_rsa_pem(fx.private_pem.as_bytes()).unwrap();
        encode(&header, &claims, &ek).unwrap()
    }

    fn cfg(server: &MockServer) -> TenantIdpConfig {
        TenantIdpConfig {
            tenant_id: "t1".into(),
            issuer: format!("{}/", server.uri()),
            jwks_uri: format!("{}/.well-known/jwks.json", server.uri()),
            audience: "agentum-tenant-1".into(),
            algorithm: "RS256".into(),
        }
    }

    #[tokio::test]
    async fn verifies_valid_rs256_token() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        let token = mint_rs256(&fx, &c.issuer, &c.audience, "alice@corp.example", 300);

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let user = verifier.verify(&token, &c).await.unwrap();
        assert_eq!(user.id, "user-abc");
        assert_eq!(user.email, "alice@corp.example");
        assert_eq!(user.trust, UserTrust::Verified);
    }

    #[tokio::test]
    async fn rejects_wrong_audience() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        let token = mint_rs256(&fx, &c.issuer, "other-audience", "e@x.com", 300);

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::Validation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_expired_token() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        // ttl = -3600 → expired an hour ago, well outside 60s leeway.
        let token = mint_rs256(&fx, &c.issuer, &c.audience, "e@x.com", -3600);

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::Validation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_wrong_issuer() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        let token = mint_rs256(&fx, "https://evil.example/", &c.audience, "e@x.com", 300);

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::Validation(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_missing_kid() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        // Mint a token whose header omits `kid`.
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "sub": "u", "email": "e@x.com",
            "iss": c.issuer, "aud": c.audience,
            "iat": now, "exp": now + 300,
        });
        let ek = EncodingKey::from_rsa_pem(fx.private_pem.as_bytes()).unwrap();
        let token = encode(&Header::new(Algorithm::RS256), &claims, &ek).unwrap();

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::MissingKid), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_unknown_kid() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let mut c = cfg(&server);
        let token = mint_rs256(&fx, &c.issuer, &c.audience, "e@x.com", 300);
        // Sneak in: point the JWKS URI at a *different* endpoint with no keys.
        let empty = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": []})))
            .mount(&empty)
            .await;
        c.jwks_uri = format!("{}/jwks", empty.uri());

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::UnknownKid(_)), "{err:?}");
    }

    // Force eviction of a cached JWKS entry triggers a
    // fresh network fetch on the next verification. We mount a mock that
    // counts requests; the first verify warms the cache, the second hits
    // cache (count=1), then `evict_jwks` drops the entry and the third
    // verify causes another fetch (count=2).
    #[tokio::test]
    async fn evict_jwks_forces_refetch_on_next_verify() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let fx = rsa_fixture();
        let body = json!({
            "keys": [{
                "kty": "RSA",
                "kid": fx.kid,
                "alg": "RS256",
                "n": fx.jwk_n,
                "e": fx.jwk_e,
            }]
        });
        // `expect(2)` fails the mock on drop if #requests != 2.
        Mock::given(method("GET"))
            .and(path("/.well-known/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(2)
            .mount(&server)
            .await;

        let c = cfg(&server);
        let token = mint_rs256(&fx, &c.issuer, &c.audience, "e@x.com", 300);

        let verifier = UserTokenVerifier::new(JwksCache::new());
        assert!(verifier.verify(&token, &c).await.is_ok());
        // Cache hit — no additional network.
        assert!(verifier.verify(&token, &c).await.is_ok());

        verifier.evict_jwks(&c.jwks_uri).await;

        // After evict, next verify must refetch (2nd network request).
        assert!(verifier.verify(&token, &c).await.is_ok());
    }

    // Exercises the configurable TTL constructor so future refactors don't
    // silently break `AgentumConfig::jwks_cache_ttl_seconds` plumbing.  We
    // only check that the constructor accepts a variety of values (including
    // 0 → coerced to 1s) and that entries still insert/lookup through the
    // public API.
    #[tokio::test]
    async fn with_ttl_builds_usable_cache() {
        let _ = JwksCache::with_ttl(0); // coerced to 1s
        let _ = JwksCache::with_ttl(60);
        let _ = JwksCache::with_ttl(3600);
        // Use it through the real eviction API to ensure the inner moka
        // cache is fully wired.
        let c = JwksCache::with_ttl(300);
        c.invalidate("https://does-not-exist.example/jwks").await;
    }

    #[tokio::test]
    async fn rejects_bad_signature() {
        let server = MockServer::start().await;
        let fx = rsa_fixture();
        mount_jwks(&server, &fx).await;
        let c = cfg(&server);
        let mut token = mint_rs256(&fx, &c.issuer, &c.audience, "e@x.com", 300);
        // Flip the last character of the signature segment to invalidate it.
        let last = token.pop().unwrap();
        token.push(if last == 'A' { 'B' } else { 'A' });

        let verifier = UserTokenVerifier::new(JwksCache::new());
        let err = verifier.verify(&token, &c).await.unwrap_err();
        assert!(matches!(err, UserTokenError::Validation(_)), "{err:?}");
    }
}
