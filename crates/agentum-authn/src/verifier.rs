use std::sync::Arc;
use std::time::Duration;

use agentum_core::{models::agent::AgentStatus, AgentumError};
use agentum_identity::{passport::AgentClaims, AgentPassport, AgentRegistry};
use jsonwebtoken::DecodingKey;
use moka::sync::Cache as SyncCache;
use uuid::Uuid;

use crate::blocklist::RevocationBlocklist;

/// Capacity and TTL for the in-process DecodingKey cache.
const KEY_CACHE_CAPACITY: u64 = 10_000;
/// 1 hour — keys are stable until explicit rotation (which calls invalidate_key() to evict
/// immediately). Increasing from 10 min → 1 hour eliminates ~50-200µs PEM decode + DB lookup
/// for long-running agents that hold the same JWT across many requests.
const KEY_CACHE_TTL_SECS: u64 = 3600;

/// Capacity and TTL for the JWT claim cache (keyed by JTI).
/// Safe to extend because:
///   1. Blocklist is checked BEFORE the cache — revoked tokens can't bypass it.
///   2. exp is validated ON EVERY cache hit — expired tokens are ejected immediately.
///   3. JWT lifetime is 15 min; 10 min TTL never serves a claim after token expiry.
///
/// Increasing from 5→10 min removes ~300-500µs EdDSA re-verify for high-frequency agents.
const CLAIM_CACHE_CAPACITY: u64 = 50_000;
const CLAIM_CACHE_TTL_SECS: u64 = 600; // 10 min

pub struct JwtVerifier {
    registry: Arc<AgentRegistry>,
    blocklist: Arc<RevocationBlocklist>,
    /// Caches parsed `DecodingKey` per agent — avoids ~50-200µs PEM decode per request.
    /// Uses `moka::sync::Cache` with `try_get_with` — automatic singleflight semantics.
    key_cache: SyncCache<Uuid, Arc<DecodingKey>>,
    /// Caches verified `AgentClaims` by JTI — skips ~300-500µs EdDSA verify on repeat tokens.
    ///
    /// # Singleflight via `moka::sync::Cache::try_get_with`
    ///
    /// Uses `moka::sync::Cache` with `try_get_with()` for singleflight semantics.
    /// Under concurrent burst (e.g. 100 requests for the same JTI arriving
    /// simultaneously after a key rotation), `try_get_with` ensures exactly
    /// **one** EdDSA run; all 99 other callers wait and share the result.
    ///
    /// The sync variant (~200-300ns per hit) replaces the async variant
    /// (~500ns-1.5µs per hit) — the async `Future` polling overhead was
    /// unnecessary since all inner operations (EdDSA verify, key_cache lookup)
    /// are synchronous.
    ///
    /// Blocklist + status checks are still performed per-request BEFORE entering
    /// the cache so revocations and agent suspension take effect immediately.
    claim_cache: SyncCache<String, Arc<AgentClaims>>,
}

impl JwtVerifier {
    pub fn new(registry: Arc<AgentRegistry>, blocklist: Arc<RevocationBlocklist>) -> Self {
        let key_cache = SyncCache::builder()
            .max_capacity(KEY_CACHE_CAPACITY)
            .time_to_live(Duration::from_secs(KEY_CACHE_TTL_SECS))
            .build();
        let claim_cache = SyncCache::builder()
            .max_capacity(CLAIM_CACHE_CAPACITY)
            .time_to_live(Duration::from_secs(CLAIM_CACHE_TTL_SECS))
            .build();
        Self {
            registry,
            blocklist,
            key_cache,
            claim_cache,
        }
    }

    /// Invalidate the cached DecodingKey and any cached claims for an agent
    /// after key rotation. Claim cache entries are JTI-keyed so they cannot be
    /// directly purged by agent_id; the TTL eviction handles them.
    pub fn invalidate_key(&self, agent_id: &Uuid) {
        self.key_cache.invalidate(agent_id);
    }

    /// Invalidate a single JTI from the claim cache.
    /// Called by the revocation poller when a cross-replica revocation is discovered.
    pub fn invalidate_cached_jti(&self, jti: &str) {
        self.claim_cache.invalidate(jti);
    }

    /// Full verification pipeline:
    /// 1. Decode claims without signature check (to get jti + agent_id)
    /// 2. O(1) lock-free blocklist check (pure memory, no DB, no await)
    /// 3. Lookup agent from registry (served from moka cache ~200ns)
    /// 4. Assert agent is Active
    ///    5a. (cache hit) Return Arc<AgentClaims> — 1 atomic increment, zero allocations
    ///    5b. (cache miss) Verify signature using cached DecodingKey; insert into claim cache
    ///
    /// Returns `Arc<AgentClaims>` so the hot-path cache hit is one atomic `fetch_add(1)`
    /// instead of cloning every String field.  Fields are accessible via auto-deref.
    pub async fn verify(&self, token: &str) -> Result<Arc<AgentClaims>, AgentumError> {
        // Step 1: decode without verifying — we need jti and agent_id first.
        let unverified = self.decode_claims_unverified(token)?;

        // Step 2: lock-free blocklist check — no .await, no Tokio scheduler involvement.
        // MUST be before claim cache to prevent serving a cached entry for a revoked token.
        if self.blocklist.is_revoked(&unverified.jti) {
            return Err(AgentumError::TokenRevoked(unverified.jti));
        }

        // Step 3: lookup agent for their public key (served from moka cache ~200ns).
        let agent_id = Uuid::parse_str(&unverified.agent_id)?;
        let agent = self.registry.lookup(&agent_id).await?;

        // Step 4: agent must be active — suspended/quarantined agents cannot use tokens.
        // Always checked even on claim-cache hit so suspensions take effect immediately.
        if agent.status != AgentStatus::Active {
            return Err(AgentumError::AgentNotActive(agent.status));
        }

        // Step 5: singleflight EdDSA verification via moka::sync::Cache::try_get_with.
        //
        // Under concurrent burst (100 requests same JTI arriving simultaneously):
        //   - Without singleflight: 100 parallel EdDSA verifications (~300-500µs each)
        //   - With singleflight: 1 EdDSA run, 99 waiters share the result
        //
        // All inner operations (key_cache lookup, EdDSA verify) are synchronous,
        // so the sync cache avoids unnecessary Future polling overhead.
        let token_owned = token.to_owned();
        let public_key_pem = agent.public_key_pem.clone();
        let key_cache = self.key_cache.clone();
        let jti = unverified.jti.clone();

        let claims = self
            .claim_cache
            .try_get_with(jti.clone(), || {
                // Singleflight scope: only one caller runs this closure per JTI.
                let decoding_key = key_cache
                    .try_get_with(agent_id, || {
                        DecodingKey::from_ed_pem(public_key_pem.as_bytes())
                            .map(Arc::new)
                            .map_err(|e| {
                                AgentumError::InvalidKey(format!("PEM decode failed: {e}"))
                            })
                    })
                    .map_err(|e| AgentumError::InvalidKey((*e).to_string()))?;

                let c = Arc::new(AgentPassport::verify_jwt_with_key(
                    &token_owned,
                    &decoding_key,
                )?);
                Ok::<Arc<AgentClaims>, AgentumError>(c)
            })
            .map_err(|arc_e| AgentumError::InvalidToken(arc_e.to_string()))?;

        // Validate exp on every access — moka TTL is insertion-time-based, not JWT-exp-based.
        // exp=0 means no expiry (revocation-only invalidation via blocklist).
        if claims.exp > 0 && claims.exp <= chrono::Utc::now().timestamp() {
            self.claim_cache.invalidate(&jti);
            return Err(AgentumError::InvalidToken(format!(
                "token expired: {}",
                jti
            )));
        }

        // CRITICAL-6 — close the silent SYSTEM_TENANT elevation on the JWT
        // path. `AgentClaims.tenant_id` is `#[serde(default)]`, so a
        // pre-tenancy or malformed token presents `""`, which downstream
        // (gateway enforcer, decision cache key) hashes as a distinct
        // tenant that falls through to the system PolicySet. Reject empty
        // `tenant_id` explicitly — JWTs have been minted with tenant_id
        // since the multi-tenant release; any session whose token lacks it
        // is either a bug or a forged-old-shape token.
        if claims.tenant_id.is_empty() {
            self.claim_cache.invalidate(&jti);
            return Err(AgentumError::InvalidToken(format!(
                "token missing tenant_id claim: {}",
                jti
            )));
        }

        // CRITICAL-6 — defense-in-depth: the EdDSA signature already binds
        // `tenant_id` cryptographically, but a future bug that mints a
        // valid signature against the wrong agent.tenant_id would silently
        // route the request to the wrong tenant's PolicySet. Pin the JWT
        // claim to the DB-of-record on every verify.
        if claims.tenant_id != agent.tenant_id {
            self.claim_cache.invalidate(&jti);
            tracing::warn!(
                jti = %jti,
                claim_tenant = %claims.tenant_id,
                agent_tenant = %agent.tenant_id,
                "JWT tenant_id does not match agent's owning tenant; rejecting"
            );
            return Err(AgentumError::InvalidToken(format!(
                "tenant_id mismatch: {}",
                jti
            )));
        }

        Ok(claims)
    }

    /// Batch-verify N JWTs in a single Ed25519 multi-scalar multiplication pass.
    ///
    /// Semantics mirror `verify()` per token: blocklist is checked first, the claim
    /// cache is consulted on every token (cache hits skip batch), and the batch
    /// Ed25519 path is only taken for the remaining cache-miss tokens.
    ///
    /// The returned `Vec` is parallel to `tokens`; index `i` holds the result for
    /// `tokens[i]`.  Valid tokens whose claims are not yet cached are inserted into
    /// the claim cache so subsequent `verify()` calls for the same JTI are fast.
    ///
    /// The CRITICAL-6 tenant cross-check runs per token in the Valid arm, matching
    /// `verify()`: a token with an empty `tenant_id` claim is rejected, and a token
    /// whose `tenant_id` claim diverges from the agent's DB-of-record tenant is
    /// rejected (and its JTI invalidated) BEFORE the claims are cached, so a
    /// cross-tenant or empty-tenant token is never cached and never returned `Ok`.
    ///
    /// # When to prefer `verify_many` over `verify`
    ///
    /// Use `verify_many` when you have ≥ 4 *distinct* new tokens arriving
    /// simultaneously (e.g., gateway burst at startup, bulk session import).
    /// Below that threshold the batch overhead is not worth it — individual
    /// `verify()` calls with moka singleflight are more efficient.
    pub async fn verify_many(
        &self,
        tokens: &[&str],
    ) -> Vec<Result<Arc<AgentClaims>, AgentumError>> {
        if tokens.is_empty() {
            return vec![];
        }

        // ── Phase 1: Pre-checks ──────────────────────────────────────────────
        // For each token we either resolve it immediately (blocklist hit, cache
        // hit, inactive agent, parse error) or collect it for batch EdDSA.

        enum Slot {
            Done(Result<Arc<AgentClaims>, AgentumError>),
            /// Needs EdDSA; stores index into the parallel batch vecs.
            Pending(usize),
        }

        let mut slots: Vec<Slot> = Vec::with_capacity(tokens.len());
        // Parallel vecs for the batch call.
        let mut batch_raw: Vec<&str> = Vec::new();
        let mut batch_keys: Vec<ed25519_dalek::VerifyingKey> = Vec::new();
        // Decoded (unverified) claims kept alive so we can insert into cache after verify.
        let mut batch_claims_buf: Vec<AgentClaims> = Vec::new();
        // Agent's DB-of-record tenant, parallel to batch_claims_buf, so the
        // CRITICAL-6 tenant cross-check (parity with verify(), see :176-193)
        // can run in the Valid arm BEFORE the claims are cached.
        let mut batch_agent_tenants: Vec<String> = Vec::new();

        for &token in tokens.iter() {
            let unverified = match self.decode_claims_unverified(token) {
                Ok(c) => c,
                Err(e) => {
                    slots.push(Slot::Done(Err(e)));
                    continue;
                }
            };

            // Blocklist check — lock-free, no await.
            if self.blocklist.is_revoked(&unverified.jti) {
                slots.push(Slot::Done(Err(AgentumError::TokenRevoked(unverified.jti))));
                continue;
            }

            // Claim cache — skip batch for already-verified tokens.
            if let Some(cached) = self.claim_cache.get(&unverified.jti) {
                if cached.exp == 0 || cached.exp > chrono::Utc::now().timestamp() {
                    slots.push(Slot::Done(Ok(cached)));
                    continue;
                } else {
                    self.claim_cache.invalidate(&unverified.jti);
                }
            }

            // Agent lookup + status check.
            let agent_id = match uuid::Uuid::parse_str(&unverified.agent_id) {
                Ok(id) => id,
                Err(e) => {
                    slots.push(Slot::Done(Err(AgentumError::from(e))));
                    continue;
                }
            };
            let agent = match self.registry.lookup(&agent_id).await {
                Ok(a) => a,
                Err(e) => {
                    slots.push(Slot::Done(Err(e)));
                    continue;
                }
            };
            if agent.status != AgentStatus::Active {
                slots.push(Slot::Done(Err(AgentumError::AgentNotActive(agent.status))));
                continue;
            }

            // Parse ed25519_dalek::VerifyingKey for the batch call.
            let vk = match crate::batch_verify::verifying_key_from_pem(&agent.public_key_pem) {
                Ok(k) => k,
                Err(e) => {
                    slots.push(Slot::Done(Err(e)));
                    continue;
                }
            };

            let batch_idx = batch_raw.len();
            batch_raw.push(token);
            batch_keys.push(vk);
            batch_claims_buf.push(unverified);
            batch_agent_tenants.push(agent.tenant_id);
            slots.push(Slot::Pending(batch_idx));
        }

        // ── Phase 2: Batch EdDSA ─────────────────────────────────────────────
        let batch_outcomes = if batch_raw.is_empty() {
            vec![]
        } else {
            crate::batch_verify::verify_batch(&batch_raw, &batch_keys)
        };

        // ── Phase 3: Assemble results ────────────────────────────────────────
        let mut results = Vec::with_capacity(tokens.len());
        for slot in slots {
            match slot {
                Slot::Done(r) => results.push(r),
                Slot::Pending(idx) => {
                    use crate::batch_verify::BatchVerifyOutcome;
                    match batch_outcomes[idx] {
                        BatchVerifyOutcome::Valid => {
                            let claims_ref = &batch_claims_buf[idx];

                            // CRITICAL-6 parity with verify() (:168-174) — reject
                            // tokens whose tenant_id claim is empty (#[serde(default)]
                            // shape).
                            if claims_ref.tenant_id.is_empty() {
                                results.push(Err(AgentumError::InvalidToken(format!(
                                    "token missing tenant_id claim: {}",
                                    claims_ref.jti
                                ))));
                            // CRITICAL-6 parity with verify() (:181-193) — pin the JWT
                            // claim to the agent's DB-of-record tenant. MUST run before
                            // the claim_cache insert so a cross-tenant token is never
                            // cached and never returned Ok.
                            } else if claims_ref.tenant_id != batch_agent_tenants[idx] {
                                self.claim_cache.invalidate(&claims_ref.jti);
                                tracing::warn!(
                                    jti = %claims_ref.jti,
                                    claim_tenant = %claims_ref.tenant_id,
                                    agent_tenant = %batch_agent_tenants[idx],
                                    "JWT tenant_id does not match agent's owning tenant; rejecting (batch path)"
                                );
                                results.push(Err(AgentumError::InvalidToken(format!(
                                    "tenant_id mismatch: {}",
                                    claims_ref.jti
                                ))));
                            } else {
                                // The decoded claims are now authenticated AND
                                // tenant-pinned — insert into cache.
                                let claims = Arc::new(batch_claims_buf[idx].clone());
                                self.claim_cache.insert(claims.jti.clone(), claims.clone());
                                results.push(Ok(claims));
                            }
                        }
                        BatchVerifyOutcome::Invalid => {
                            results.push(Err(AgentumError::InvalidToken(format!(
                                "batch Ed25519 verification failed for token {idx}"
                            ))));
                        }
                    }
                }
            }
        }
        results
    }

    /// Pre-populate the claim cache from already-verified `AgentClaims`.
    ///
    /// Call this immediately after `AgentPassport::issue_session_jwt()` — the caller
    /// already has the verified `AgentClaims` struct, so we avoid any re-parsing of
    /// raw token bytes.  This eliminates the previous design risk of inserting
    /// unverified (signature-unchecked) claims into the shared cache.
    ///
    /// The gateway `verify()` still validates `exp` on every cache hit, so an
    /// expired warm entry is ejected before use.
    pub async fn warm_cache(&self, claims: AgentClaims) {
        if claims.exp > 0 && claims.exp <= chrono::Utc::now().timestamp() {
            return;
        }
        if self.claim_cache.get(&claims.jti).is_none() {
            let jti = claims.jti.clone();
            self.claim_cache.insert(jti, Arc::new(claims));
        }
    }

    /// Decode claims from token without verifying signature or expiry.
    /// Only used internally to extract jti/agent_id/exp for the pre-checks.
    ///
    /// # SIMD acceleration
    /// Instead of going through `jsonwebtoken::decode` (which uses the `base64` crate
    /// internally, processing ~1 byte/cycle), we:
    /// 1. Split the JWT on '.' to isolate the base64url payload segment
    /// 2. Decode with `base64-simd` (AVX2: 16–32 bytes/cycle, ~150 ns saved per call)
    /// 3. Deserialize with `serde_json::from_slice` directly into `AgentClaims`
    ///
    /// No signature validation occurs here — the full EdDSA verify happens in
    /// `AgentPassport::verify_jwt_with_key` (cache miss path only).
    fn decode_claims_unverified(&self, token: &str) -> Result<AgentClaims, AgentumError> {
        // JWT structure: "<header_b64>.<payload_b64>.<signature_b64>"
        let mut iter = token.splitn(3, '.');
        let _header = iter
            .next()
            .ok_or_else(|| AgentumError::InvalidToken("malformed JWT: missing header".into()))?;
        let payload_b64 = iter
            .next()
            .ok_or_else(|| AgentumError::InvalidToken("malformed JWT: missing payload".into()))?;

        // SIMD base64url decode (no padding).
        // Falls back to scalar on CPUs without AVX2/SSE2; return type is always Vec<u8>.
        let payload_bytes = base64_simd::URL_SAFE_NO_PAD
            .decode_to_vec(payload_b64.as_bytes())
            .map_err(|_| AgentumError::InvalidToken("JWT payload: invalid base64".into()))?;

        serde_json::from_slice::<AgentClaims>(&payload_bytes)
            .map_err(|e| AgentumError::InvalidToken(format!("JWT payload: bad JSON: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::agent::{Agent, TrustLevel};
    use agentum_identity::AgentPassport;
    use chrono::Utc;
    use uuid::Uuid;

    fn make_active_agent(passport: &AgentPassport) -> Agent {
        Agent {
            agent_id: Uuid::new_v4(),
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            name: "verifier-test".into(),
            owner_email: "test@example.com".into(),
            purpose: "testing".into(),
            framework: "custom".into(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: TrustLevel::Medium,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: passport.public_key_pem(),
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_active: None,
            workspace_archived_at: None,
            governance_posture: None,
        }
    }

    // For tests we test blocklist in isolation (already tested in blocklist.rs).
    // Here we confirm the unverified decode + claim extraction works.

    #[test]
    fn unverified_decode_extracts_jti() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            sqlx::any::install_default_drivers();
            let db_url = std::env::var("TEST_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
            let pool = sqlx::any::AnyPoolOptions::new().max_connections(1).connect(&db_url).await.unwrap();
            // Create an isolated schema for this test run
            let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
            sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
                .execute(&pool).await.unwrap();
            sqlx::query(&format!("SET search_path TO \"{schema}\""))
                .execute(&pool).await.unwrap();
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)"
            ).execute(&pool).await.unwrap();
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT, agent_id TEXT, jwt_jti TEXT, status TEXT)"
            ).execute(&pool).await.unwrap();
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT, name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE)"
            ).execute(&pool).await.unwrap();

            let blocklist = Arc::new(RevocationBlocklist::load_from_db(pool.clone()).await.unwrap());
            let encryptor = agentum_identity::CredentialEncryptor::generate().0;
            let registry = Arc::new(AgentRegistry::new(pool, encryptor));

            let verifier = JwtVerifier::new(registry, blocklist);

            let passport = AgentPassport::generate();
            let agent = make_active_agent(&passport);
            let session_id = Uuid::new_v4().to_string();
            let (jwt, _, _) = passport
                .issue_session_jwt(&agent, &session_id, vec![], None)
                .unwrap();

            let claims = verifier.decode_claims_unverified(&jwt).unwrap();
            assert_eq!(claims.agent_id, agent.agent_id.to_string());
            assert!(!claims.jti.is_empty());
        });
    }

    #[tokio::test]
    async fn warm_cache_populates_claim_cache() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT, agent_id TEXT, jwt_jti TEXT, status TEXT)"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT, name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE)"
        ).execute(&pool).await.unwrap();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let encryptor = agentum_identity::CredentialEncryptor::generate().0;
        let registry = Arc::new(AgentRegistry::new(pool, encryptor));
        let verifier = JwtVerifier::new(registry, blocklist);

        let passport = AgentPassport::generate();
        let agent = make_active_agent(&passport);
        let session_id = Uuid::new_v4().to_string();
        let (jwt, _, issued_claims) = passport
            .issue_session_jwt(&agent, &session_id, vec![], None)
            .unwrap();

        // warm_cache uses the already-verified claims struct.
        verifier.warm_cache(issued_claims).await;

        // The cache should now have the entry
        let claims = verifier.decode_claims_unverified(&jwt).unwrap();
        assert!(verifier.claim_cache.get(&claims.jti).is_some());
    }

    #[tokio::test]
    async fn verify_many_rejects_tenant_mismatch_like_verify() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT, agent_id TEXT, jwt_jti TEXT, status TEXT)"
        ).execute(&pool).await.unwrap();
        // This test exercises registry.lookup() (the existing two do not), so the
        // agents table needs the extra columns agent_select() reads + a projects
        // table for the LEFT JOIN, otherwise lookup() fails with a SQL error.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT, tenant_id TEXT NOT NULL, name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT, auth_mode TEXT, project_id TEXT)"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS projects (project_id TEXT PRIMARY KEY, deleted_at TIMESTAMPTZ)"
        ).execute(&pool).await.unwrap();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let encryptor = agentum_identity::CredentialEncryptor::generate().0;
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let verifier = JwtVerifier::new(registry, blocklist);

        // Seed an active agent whose DB-of-record tenant is SYSTEM_TENANT_ID_STR.
        let passport = AgentPassport::generate();
        let mut agent = make_active_agent(&passport);
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, declared_tools, data_classes, trust_level, status, version, public_key_pem, private_key_enc, created_at, updated_at, shared_user_model) \
             VALUES ($1, $2, $3, $4, '', 'custom', '[]', '[]', 'medium', 'active', 1, $5, '', $6, $6, FALSE)"
        )
        .bind(agent.agent_id.to_string())
        .bind(&agent.tenant_id)
        .bind(&agent.name)
        .bind(&agent.owner_email)
        .bind(agent.public_key_pem.clone())
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        // Mint a validly-signed token whose tenant_id claim diverges from the
        // registered row's tenant — the forged-claim scenario CRITICAL-6 pins.
        agent.tenant_id = "11111111-1111-1111-1111-111111111111".into();
        let session_id = Uuid::new_v4().to_string();
        let (bad_jwt, _, _) = passport
            .issue_session_jwt(&agent, &session_id, vec![], None)
            .unwrap();

        // Batch path must reject with the tenant_id-mismatch error.
        let results = verifier.verify_many(&[bad_jwt.as_str()]).await;
        assert_eq!(results.len(), 1);
        let batch_err = match &results[0] {
            Err(AgentumError::InvalidToken(msg)) => {
                assert!(
                    msg.contains("tenant_id mismatch"),
                    "expected tenant_id mismatch, got: {msg}"
                );
                results[0].as_ref().err().unwrap().to_string()
            }
            other => panic!("expected Err(InvalidToken), got: {other:?}"),
        };

        // Nothing cross-tenant was cached.
        let bad_claims = verifier.decode_claims_unverified(&bad_jwt).unwrap();
        assert!(verifier.claim_cache.get(&bad_claims.jti).is_none());

        // Single-path parity: same token, identical refusal Display string.
        let single = verifier.verify(&bad_jwt).await;
        let single_err = match single {
            Err(AgentumError::InvalidToken(ref msg)) => {
                assert!(
                    msg.contains("tenant_id mismatch"),
                    "expected tenant_id mismatch, got: {msg}"
                );
                single.as_ref().err().unwrap().to_string()
            }
            other => panic!("expected Err(InvalidToken), got: {other:?}"),
        };
        assert_eq!(batch_err, single_err);

        // Positive control: a token minted from the DB-of-record tenant verifies.
        agent.tenant_id = agentum_core::SYSTEM_TENANT_ID_STR.into();
        let good_session = Uuid::new_v4().to_string();
        let (good_jwt, _, _) = passport
            .issue_session_jwt(&agent, &good_session, vec![], None)
            .unwrap();
        let good_results = verifier.verify_many(&[good_jwt.as_str()]).await;
        assert_eq!(good_results.len(), 1);
        assert!(
            good_results[0].is_ok(),
            "positive control should verify: {good_results:?}"
        );
    }
}
