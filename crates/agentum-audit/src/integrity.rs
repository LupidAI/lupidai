//! Audit integrity / hash chaining.
//!
//! Tamper-evidence for the audit trail. Without a hash chain, a compromised
//! DBA (or a compromised ClickHouse operator) can modify rows to cover their
//! tracks. A per-tenant chain of `(merkle_root, previous_root)` rows makes
//! any modification detectable:
//!
//! * changing an event flips the merkle root of its batch → verify diverges;
//! * changing a batch row flips the `previous_root` backlink of the next
//!   batch → verify flags the exact batch that broke;
//! * deleting an event drops a merkle leaf → verify diverges;
//! * deleting a batch row orphans the chain → verify flags the gap.
//!
//! # Storage
//!
//! One row per (tenant, flight-batch) in `audit_integrity` (migration 053).
//! Each row carries the merkle root, the previous batch's root for chain
//! linkage, and an explicit `event_ids` JSON array so verification can
//! re-fetch exactly the batch's members by ID (robust to low-precision
//! `ts` columns — ClickHouse stores `DateTime` with second precision).
//!
//! # Canonical hash form
//!
//! Events are hashed via `canonical_event_bytes`: a field-by-field NUL-
//! separated encoding that uses `ts.timestamp()` (seconds, not RFC3339)
//! so the hash survives ClickHouse's second-precision storage. Detail JSON
//! is serialized via `serde_json::to_string` (deterministic under
//! BTreeMap-backed `Value`, which is the default on this workspace — no
//! `preserve_order` feature enabled). Floats use a fixed 6-decimal-place
//! formatting.
//!
//! # Multi-tenant flight batches
//!
//! `FlightRecorder` drains a ring buffer that can mix tenants. For
//! integrity we split each flush batch by `tenant_id` and emit one row
//! per (tenant, slice). Each tenant has its own chain — verification
//! scopes by tenant and walks its own batches in `batch_id` order.

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{AnyPool, Row};
use uuid::Uuid;

use agentum_core::{models::audit::AuditEvent, AgentumError};

// ─── Canonical event encoding ────────────────────────────────────────────────

/// Canonical byte form used for hashing a single event. Matches write-path
/// and verify-path by:
/// * using `ts.timestamp()` (seconds) — ClickHouse `DateTime` is second
///   precision, so RFC3339 strings would lose the sub-second component on
///   read-back;
/// * formatting `risk_score` to 6 decimal places to avoid `f32` display
///   non-determinism;
/// * serializing `detail` via `serde_json::to_string` (deterministic: the
///   workspace does not enable `preserve_order`, so `Value::Object` is a
///   `BTreeMap`).
///
/// Empty optional fields are encoded as the empty string, not omitted,
/// because a later field's position must stay stable.
///
/// Version tag semantics:
/// * `v1\x00` = pre-migration 064 events (no sequence_no field)
/// * `v2\x00` = post-migration 064 events (includes sequence_no at end)
pub fn canonical_event_bytes(ev: &AuditEvent) -> Vec<u8> {
    let mut parts: Vec<u8> = Vec::with_capacity(512);
    // Version tag — if the canonical form ever changes, bump this so old
    // integrity rows don't silently collide with new hashes.
    if ev.sequence_no.is_some() {
        parts.extend_from_slice(b"v2\x00");
    } else {
        parts.extend_from_slice(b"v1\x00");
    }
    parts.extend_from_slice(ev.event_id.to_string().as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.event_type.to_string().as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.ts.timestamp().to_string().as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.tenant_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.agent_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.session_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.actor.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.tool.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.resource.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.outcome.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.rule_id.as_deref().unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(format!("{:.6}", ev.risk_score).as_bytes());
    parts.push(0);
    let detail_str = serde_json::to_string(&ev.detail).unwrap_or_default();
    parts.extend_from_slice(detail_str.as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.user_id.as_deref().unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.user_email.as_deref().unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.user_trust.as_deref().unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(ev.resource_id.as_deref().unwrap_or("").as_bytes());
    // Append sequence_no if present (v2 events only)
    if let Some(seq) = ev.sequence_no {
        parts.push(0);
        parts.extend_from_slice(seq.to_string().as_bytes());
    }
    parts
}

/// SHA-256 hex digest of [`canonical_event_bytes`].
pub fn event_hash_hex(ev: &AuditEvent) -> String {
    let bytes = canonical_event_bytes(ev);
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}

/// Canonical byte form for an integrity *row* (not event leaves).
/// This is the input signed by Ed25519. Same NUL-separated structure as events,
/// applied to the row fields: tenant_id, merkle_root, previous_root (or empty),
/// event_count, first_ts (epoch seconds), last_ts (epoch seconds), event_ids
/// (sorted, joined by comma). Changing any of these fields breaks the signature.
pub fn canonical_row_bytes(
    tenant_id: &str,
    merkle_root: &str,
    previous_root: Option<&str>,
    event_count: i64,
    first_ts: DateTime<Utc>,
    last_ts: DateTime<Utc>,
    event_ids: &[Uuid],
) -> Vec<u8> {
    let mut parts: Vec<u8> = Vec::with_capacity(512);
    parts.extend_from_slice(b"row-v1\x00");
    parts.extend_from_slice(tenant_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(merkle_root.as_bytes());
    parts.push(0);
    parts.extend_from_slice(previous_root.unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(event_count.to_string().as_bytes());
    parts.push(0);
    parts.extend_from_slice(first_ts.timestamp().to_string().as_bytes());
    parts.push(0);
    parts.extend_from_slice(last_ts.timestamp().to_string().as_bytes());
    parts.push(0);
    // Event IDs sorted ascending (already true from `group_batch_by_tenant`),
    // comma-separated for a stable string form.
    let ids_csv = event_ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    parts.extend_from_slice(ids_csv.as_bytes());
    parts
}

/// Normalise a timestamp to the exact textual form bound into an anchor cert
/// (M1-A2). Postgres `TIMESTAMPTZ` stores microsecond precision, so the signer
/// and the verify recompute MUST agree on a fixed sub-second precision or the
/// round-tripped DB text would fail to reproduce the signed bytes. We render
/// micros-precision RFC3339 with a `Z`/offset — a value that survives a
/// TIMESTAMPTZ round-trip unchanged when re-normalised on read.
pub fn normalize_cert_timestamp(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Canonical byte form for an anchor-signed VERIFYING-KEY *certificate*
/// (M1-A1 — audit-integrity trust-anchor).
///
/// A config-pinned anchor key signs these bytes over an `audit_integrity_keys`
/// row; verify (in M1-A2) reconstructs them and checks the signature against
/// the pinned anchor pubkey BEFORE trusting the row's `public_key_pem`. A DBA
/// who substitutes `public_key_pem` (or inserts a fresh row) cannot produce a
/// matching signature — the trust root moves from "DB write permission" to
/// "possession of the anchor private key" (SoD control CC7.2 / §164.312(b)).
///
/// Field selection is the security contract (adversarial amendments 3 +
/// anti-back-dating). It binds:
/// * `anchor_key_id` — which pinned anchor signed this cert (rotation seam);
/// * `key_id`        — the verifying-key row identity (prevents lifting a cert
///   onto a different row — closes the pre-existing `canonical_row_bytes`
///   omits-`key_id` cleanliness quirk for the cert layer);
/// * `tenant_id`     — scopes the cert to its tenant (no cross-tenant replay);
/// * `public_key_pem`— the substitutable artifact this cert protects;
/// * `created_at`    — when the key was minted;
/// * `rotated_at`    — the key's rotation state (`""` = NULL/active); a DBA
///   cannot silently un-rotate/rollback a key without breaking its cert;
/// * `signed_at`     — when the cert was signed (anti-back-dating + windowed
///   anchor `[not_before, not_after]` check).
///
/// Domain-prefixed `anchor-cert-v1\0`, NUL-separated, in exactly this field
/// order. Invariant I1: this is ADDITIVE — it does NOT alter
/// [`canonical_row_bytes`] or [`canonical_event_bytes`].
#[allow(clippy::too_many_arguments)]
pub fn canonical_anchor_cert_bytes(
    anchor_key_id: &str,
    key_id: &str,
    tenant_id: &str,
    public_key_pem: &str,
    created_at: &str,
    rotated_at: Option<&str>,
    signed_at: &str,
) -> Vec<u8> {
    let mut parts: Vec<u8> = Vec::with_capacity(512);
    parts.extend_from_slice(b"anchor-cert-v1\x00");
    parts.extend_from_slice(anchor_key_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(key_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(tenant_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(public_key_pem.as_bytes());
    parts.push(0);
    parts.extend_from_slice(created_at.as_bytes());
    parts.push(0);
    parts.extend_from_slice(rotated_at.unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(signed_at.as_bytes());
    parts
}

/// Canonical byte form for a signed *erasure ledger* row (W4 B1-3).
///
/// This is the input the `IntegritySigner` (Ed25519, same key as the audit
/// chain) signs so the `erasure_log` row itself becomes tamper-evident +
/// chained — closing the shape-A trust-root flaw where a compromised DBA
/// could forge a row to launder a real tamper as an "approved erasure".
///
/// The verifier reconstructs these exact bytes and checks the signature BEFORE
/// honouring any hash-substitution, so the field selection here is the
/// security contract. It binds:
/// * `erasure_id` — the ledger row identity;
/// * `tenant_id` — scopes the row to its tenant's chain;
/// * `subject_type` / `subject_hmac` — who the erasure covers;
/// * the SORTED `event_id -> original_leaf_hash` map — the exact approved
///   delta (both which events, and their original hashes; a forger cannot
///   swap either without breaking the signature);
/// * `prev_hash` — backlink to the tenant's prior ledger row's signature
///   (empty for the first row), chaining the ledger;
/// * `requested_at` (epoch seconds) — pins the row in time.
///
/// The `event_hashes` map is serialised deterministically by sorting keys
/// ascending and joining `"<event_id>=<hash>"` pairs with `\x1f` (unit
/// separator), independent of the JSON encoding stored in the column.
pub fn canonical_erasure_row_bytes(
    erasure_id: &str,
    tenant_id: &str,
    subject_type: &str,
    subject_hmac: &str,
    event_hashes: &std::collections::BTreeMap<String, String>,
    prev_hash: Option<&str>,
    requested_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut parts: Vec<u8> = Vec::with_capacity(512);
    parts.extend_from_slice(b"erasure-row-v1\x00");
    parts.extend_from_slice(erasure_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(tenant_id.as_bytes());
    parts.push(0);
    parts.extend_from_slice(subject_type.as_bytes());
    parts.push(0);
    parts.extend_from_slice(subject_hmac.as_bytes());
    parts.push(0);
    // Deterministic map digest: BTreeMap is already sorted by key ascending.
    // Join "event_id=hash" pairs with the unit separator (0x1f); pairs by the
    // record separator (0x1e) — neither appears in UUIDs or hex hashes.
    let map_str = event_hashes
        .iter()
        .map(|(k, v)| format!("{k}\x1f{v}"))
        .collect::<Vec<_>>()
        .join("\x1e");
    parts.extend_from_slice(map_str.as_bytes());
    parts.push(0);
    parts.extend_from_slice(prev_hash.unwrap_or("").as_bytes());
    parts.push(0);
    parts.extend_from_slice(requested_at.timestamp().to_string().as_bytes());
    parts
}

// ─── Erasure ledger trust evaluation (W4 B1-3) ───────────────────────────────

/// A single row of the signed, chained erasure ledger (`erasure_log` after
/// migration 217), decoded for trust evaluation. Pure data — no DB coupling —
/// so the anti-laundering trust decision can be unit-tested offline.
#[derive(Debug, Clone)]
pub struct EraseLedgerRow {
    pub erasure_id: String,
    pub tenant_id: String,
    pub subject_type: String,
    pub subject_hmac: String,
    /// `event_id -> original_leaf_hash` snapshotted at request time.
    pub event_hashes: std::collections::BTreeMap<String, String>,
    /// Ed25519 signature hex over [`canonical_erasure_row_bytes`]. `None` for
    /// pre-migration (unsigned) rows.
    pub signature: Option<String>,
    /// Key id whose public key verifies `signature`.
    pub signing_key_id: Option<String>,
    /// Backlink to the prior signed row's signature (`None`/empty on the first).
    pub prev_hash: Option<String>,
    pub requested_at: DateTime<Utc>,
}

/// Evaluate a tenant's erasure ledger and return the APPROVED hash
/// substitutions `event_id -> original_leaf_hash`.
///
/// This is the security crux of erasure-aware verify and the anti-laundering
/// guarantee. `rows` MUST be in ascending `requested_at` (chain) order.
/// `verify_row_sig` is a closure `(signing_key_id, canonical_bytes,
/// signature_hex) -> bool` that returns whether the Ed25519 signature is valid
/// under the key referenced by `signing_key_id` (the caller supplies the key
/// lookup + verification; this keeps the trust logic pure and DB-free).
///
/// A row contributes substitutions ONLY when BOTH hold:
/// * its `prev_hash` equals the prior SIGNATURE-VERIFIED row's signature
///   (empty/`None` on the first), AND
/// * `verify_row_sig` accepts its own signature over its canonical bytes.
///
/// The moment a row fails either check (forged / unsigned / reordered /
/// deleted-predecessor), the chain expectation is RESET to `None` so that
/// row's substitutions are dropped and no later row can be silently re-trusted
/// off the broken link. Unsigned (pre-migration) rows contribute nothing and
/// break the running chain (they carry no signature to extend it).
pub fn verified_erasure_substitutions<F>(
    rows: &[EraseLedgerRow],
    mut verify_row_sig: F,
) -> HashMap<Uuid, String>
where
    F: FnMut(&str, &[u8], &str) -> bool,
{
    let mut substitutions: HashMap<Uuid, String> = HashMap::new();
    let mut expected_prev: Option<String> = None;

    for row in rows {
        let (signature, signing_key_id) = match (&row.signature, &row.signing_key_id) {
            (Some(s), Some(k)) if !s.is_empty() && !k.is_empty() => (s.as_str(), k.as_str()),
            // Unsigned row: contributes nothing and cannot extend the chain.
            _ => {
                expected_prev = None;
                continue;
            }
        };

        // 1) prev_hash chain check.
        let prev_matches = match (expected_prev.as_deref(), row.prev_hash.as_deref()) {
            (None, None) => true,
            (None, Some("")) => true,
            (Some(exp), Some(act)) => exp == act,
            _ => false,
        };
        if !prev_matches {
            expected_prev = None;
            continue;
        }

        // 2) Own-signature check over canonical bytes.
        let canonical = canonical_erasure_row_bytes(
            &row.erasure_id,
            &row.tenant_id,
            &row.subject_type,
            &row.subject_hmac,
            &row.event_hashes,
            row.prev_hash.as_deref(),
            row.requested_at,
        );
        if !verify_row_sig(signing_key_id, &canonical, signature) {
            expected_prev = None;
            continue;
        }

        // Trusted: honour substitutions, extend the chain to this signature.
        for (id_str, hash_hex) in &row.event_hashes {
            if let Ok(id) = Uuid::parse_str(id_str) {
                substitutions.insert(id, hash_hex.clone());
            }
        }
        expected_prev = Some(signature.to_string());
    }

    substitutions
}

// ─── Merkle root ─────────────────────────────────────────────────────────────

/// Binary merkle root over a sequence of hex-encoded leaf hashes. On an odd
/// number of nodes at any level, the last node is duplicated (Bitcoin-style)
/// so the tree stays balanced and deterministic. Returns the empty-string
/// sentinel for an empty input; callers that care about empty batches should
/// filter upstream.
pub fn merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return String::new();
    }
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|h| {
            let bytes = hex::decode(h).unwrap_or_else(|_| Sha256::digest(h.as_bytes()).to_vec());
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[..32.min(bytes.len())]);
            arr
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            let mut hasher = Sha256::new();
            hasher.update(left);
            hasher.update(right);
            let out = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            next.push(arr);
            i += 2;
        }
        level = next;
    }
    hex::encode(level[0])
}

// ─── IntegritySigner trait ───────────────────────────────────────────────────

/// Ed25519 signature provider for integrity rows. The signer
/// computes a cryptographic signature over the row's canonical bytes so external
/// auditors can verify the integrity trail offline without trusting Agentum's
/// online verification endpoint. Private keys live in the vault backend (or in-
/// memory for tests); public keys are exported to `audit_integrity_keys` table.
#[async_trait]
pub trait IntegritySigner: Send + Sync {
    /// Sign the canonical bytes of an integrity row. Returns `(signature_hex, key_id, signed_at)`.
    /// The signer is responsible for key rotation / creation — if no active key exists for
    /// `tenant_id`, it should mint one and persist the public key to `audit_integrity_keys`.
    async fn sign(
        &self,
        tenant_id: &str,
        canonical_bytes: &[u8],
    ) -> Result<(String, String, DateTime<Utc>), AgentumError>;

    /// SEC-9: synchronously mint a fresh active signing key for `tenant_id` and
    /// persist its public PEM to `audit_integrity_keys`, returning the new
    /// `key_id`. Callers use this after stamping the previous key's `rotated_at`
    /// so an active key always exists (no no-active-key window) — the signer's
    /// lazy mint-on-next-`sign()` would otherwise leave a gap until the next
    /// batch flush. Old rotated rows are NEVER deleted, so past segments stay
    /// verifiable under their old public key.
    ///
    /// Default impl is a no-op that returns an empty `key_id` — test signers
    /// hold a single fixed key and have nothing to rotate.
    async fn force_create_for_tenant(&self, _tenant_id: &str) -> Result<String, AgentumError> {
        Ok(String::new())
    }
}

// ─── IntegrityStore trait + DB impl ──────────────────────────────────────────

/// Serialisable snapshot of a single audit_integrity row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityRecord {
    pub batch_id: i64,
    pub tenant_id: String,
    pub merkle_root: String,
    pub previous_root: Option<String>,
    pub event_count: i64,
    pub first_ts: DateTime<Utc>,
    pub last_ts: DateTime<Utc>,
    /// Event IDs in the batch, in hash order (ascending by `event_id`).
    pub event_ids: Vec<Uuid>,
    /// Ed25519 signature over the row's canonical bytes (nullable for pre-migration batches).
    pub signature: Option<String>,
    /// Key ID referencing `audit_integrity_keys` table.
    pub signing_key_id: Option<String>,
    /// UTC timestamp when the signature was computed.
    pub signed_at: Option<DateTime<Utc>>,
}

/// Persistence backend for the integrity chain. The trait exists so tests
/// can stub the store out, but production always uses [`DbIntegrityStore`].
#[async_trait]
pub trait IntegrityStore: Send + Sync {
    /// Append a single (tenant, batch) integrity row. Implementations must
    /// compute `previous_root` by reading the most recent prior row for the
    /// same tenant (or `NULL` on first batch) so concurrent flushes from two
    /// nodes still produce a coherent chain ordered by `batch_id`.
    async fn append(&self, input: AppendIntegrity<'_>) -> Result<IntegrityRecord, AgentumError>;

    /// Fetch the tenant's integrity rows whose `[first_ts, last_ts]` window
    /// overlaps the requested range, ordered ASC by `batch_id`.
    async fn fetch_range(
        &self,
        tenant_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<IntegrityRecord>, AgentumError>;
}

/// Arguments to [`IntegrityStore::append`]. Separate struct so the signature
/// can grow (e.g. with a HMAC signature over the row) without breaking
/// callers.
pub struct AppendIntegrity<'a> {
    pub tenant_id: &'a str,
    pub merkle_root: &'a str,
    pub event_count: i64,
    pub first_ts: DateTime<Utc>,
    pub last_ts: DateTime<Utc>,
    pub event_ids: &'a [Uuid],
}

/// Postgres (via sqlx::Any) implementation. Uses `CAST($n AS TIMESTAMPTZ)`
/// on insert and `CAST(col AS TEXT) AS col` on select — matches the pattern
/// used by `routes/admin_keys.rs`, `routes/policy_proposals.rs`,
/// `routes/tenant_audit_keys.rs` etc. for sqlx::Any + PG TIMESTAMPTZ
/// compatibility.
pub struct DbIntegrityStore {
    pool: AnyPool,
    signer: Arc<dyn IntegritySigner>,
}

impl DbIntegrityStore {
    pub fn new(pool: AnyPool, signer: Arc<dyn IntegritySigner>) -> Self {
        Self { pool, signer }
    }

    async fn latest_root_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<String>, AgentumError> {
        let row_opt = sqlx::query(
            "SELECT merkle_root FROM audit_integrity \
             WHERE tenant_id = $1 ORDER BY batch_id DESC LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("audit_integrity select: {e}")))?;
        Ok(row_opt.and_then(|r| r.try_get::<String, _>("merkle_root").ok()))
    }
}

#[async_trait]
impl IntegrityStore for DbIntegrityStore {
    async fn append(&self, input: AppendIntegrity<'_>) -> Result<IntegrityRecord, AgentumError> {
        let previous_root = self.latest_root_for_tenant(input.tenant_id).await?;

        // Compute canonical bytes for the integrity *row* itself
        // (same NUL-separated encoding as event leaves, but applied to the row struct).
        let canonical = canonical_row_bytes(
            input.tenant_id,
            input.merkle_root,
            previous_root.as_deref(),
            input.event_count,
            input.first_ts,
            input.last_ts,
            input.event_ids,
        );
        let (signature, signing_key_id, signed_at) =
            self.signer.sign(input.tenant_id, &canonical).await?;

        // JSON-encode event_ids so we can rehydrate them in fetch_range.
        let event_ids_json = serde_json::to_string(
            &input
                .event_ids
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>(),
        )
        .map_err(AgentumError::Serialization)?;

        let first_ts_str = input.first_ts.to_rfc3339();
        let last_ts_str = input.last_ts.to_rfc3339();
        let signed_at_str = signed_at.to_rfc3339();

        // Two-path insert for NULL previous_root: sqlx::Any has limited
        // support for binding Option<&str> into PG TEXT. Mirrors the pattern
        // used by other routes that needed to insert nullable text.
        let row = match previous_root.as_deref() {
            Some(prev) => sqlx::query(
                "INSERT INTO audit_integrity \
                    (tenant_id, merkle_root, previous_root, event_count, first_ts, last_ts, event_ids, \
                     signature, signing_key_id, signed_at) \
                 VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), CAST($6 AS TIMESTAMPTZ), $7, $8, $9, CAST($10 AS TIMESTAMPTZ)) \
                 RETURNING batch_id",
            )
            .bind(input.tenant_id)
            .bind(input.merkle_root)
            .bind(prev)
            .bind(input.event_count)
            .bind(&first_ts_str)
            .bind(&last_ts_str)
            .bind(&event_ids_json)
            .bind(&signature)
            .bind(&signing_key_id)
            .bind(&signed_at_str)
            .fetch_one(&self.pool)
            .await,
            None => sqlx::query(
                "INSERT INTO audit_integrity \
                    (tenant_id, merkle_root, event_count, first_ts, last_ts, event_ids, \
                     signature, signing_key_id, signed_at) \
                 VALUES ($1, $2, $3, CAST($4 AS TIMESTAMPTZ), CAST($5 AS TIMESTAMPTZ), $6, $7, $8, CAST($9 AS TIMESTAMPTZ)) \
                 RETURNING batch_id",
            )
            .bind(input.tenant_id)
            .bind(input.merkle_root)
            .bind(input.event_count)
            .bind(&first_ts_str)
            .bind(&last_ts_str)
            .bind(&event_ids_json)
            .bind(&signature)
            .bind(&signing_key_id)
            .bind(&signed_at_str)
            .fetch_one(&self.pool)
            .await,
        }
        .map_err(|e| {
            // Ghost / unprovisioned tenant: `audit_integrity` FK-references
            // `tenants`. Warn once and return `NotFound` so the chain is
            // skipped quietly rather than logged as a gap (WD1 Defect 2).
            // (The signer above usually surfaces this first via the key
            // insert, but the row insert can also be the first to trip it.)
            if crate::ghost_tenant::is_missing_tenant_fk(&e) {
                crate::ghost_tenant::warn_ghost_tenant_once(input.tenant_id);
                AgentumError::NotFound(format!(
                    "tenant {} not provisioned (no tenants row); integrity row skipped",
                    input.tenant_id
                ))
            } else {
                AgentumError::Gateway(format!("audit_integrity insert: {e}"))
            }
        })?;

        let batch_id: i64 = decode_batch_id(&row)?;

        // Asynchronously anchor this batch to an external witness
        // (Rekor or S3 Object Lock) if the tenant has opted in. This is best-effort
        // and non-blocking; failures are logged + enqueued to DLQ.
        {
            let pool_clone = self.pool.clone();
            let tenant_id_owned = input.tenant_id.to_string();
            let merkle_root_owned = input.merkle_root.to_string();
            let signature_owned = signature.clone();
            let signing_key_id_owned = signing_key_id.clone();
            let signed_at_owned = signed_at;
            let batch_id_copy = batch_id;

            tokio::spawn(async move {
                match anchor_batch_async(
                    pool_clone,
                    tenant_id_owned.clone(),
                    batch_id_copy,
                    merkle_root_owned,
                    signature_owned,
                    signing_key_id_owned,
                    signed_at_owned,
                )
                .await
                {
                    Ok(AnchorOutcome::Anchored) => {
                        metrics::counter!("agentum_audit_integrity_anchor_success_total")
                            .increment(1);
                    }
                    Ok(AnchorOutcome::Skipped) => {
                        // Tenant has no external anchor backend configured — not an error.
                        metrics::counter!("agentum_audit_integrity_anchor_skipped_total")
                            .increment(1);
                    }
                    Err(e) => {
                        metrics::counter!("agentum_audit_integrity_anchor_failure_total")
                            .increment(1);
                        tracing::warn!(
                            tenant_id = %tenant_id_owned,
                            batch_id = %batch_id_copy,
                            error = %e,
                            "failed to anchor integrity batch"
                        );
                    }
                }
            });
        }

        Ok(IntegrityRecord {
            batch_id,
            tenant_id: input.tenant_id.to_string(),
            merkle_root: input.merkle_root.to_string(),
            previous_root,
            event_count: input.event_count,
            first_ts: input.first_ts,
            last_ts: input.last_ts,
            event_ids: input.event_ids.to_vec(),
            signature: Some(signature),
            signing_key_id: Some(signing_key_id),
            signed_at: Some(signed_at),
        })
    }

    async fn fetch_range(
        &self,
        tenant_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<IntegrityRecord>, AgentumError> {
        // Overlap: batch's [first_ts, last_ts] intersects [from, to] iff
        // last_ts >= from AND first_ts <= to.
        let rows = sqlx::query(
            "SELECT batch_id, tenant_id, merkle_root, previous_root, event_count, \
                    CAST(first_ts AS TEXT) AS first_ts, \
                    CAST(last_ts AS TEXT) AS last_ts, event_ids, \
                    signature, signing_key_id, CAST(signed_at AS TEXT) AS signed_at \
             FROM audit_integrity \
             WHERE tenant_id = $1 AND last_ts >= CAST($2 AS TIMESTAMPTZ) \
                   AND first_ts <= CAST($3 AS TIMESTAMPTZ) \
             ORDER BY batch_id ASC",
        )
        .bind(tenant_id)
        .bind(from.to_rfc3339())
        .bind(to.to_rfc3339())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("audit_integrity fetch_range: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let batch_id: i64 = decode_batch_id(&row)?;
            let tenant_id: String = row
                .try_get("tenant_id")
                .map_err(|e| AgentumError::Gateway(format!("tenant_id decode: {e}")))?;
            let merkle_root: String = row
                .try_get("merkle_root")
                .map_err(|e| AgentumError::Gateway(format!("merkle_root decode: {e}")))?;
            let previous_root: Option<String> = row
                .try_get::<Option<String>, _>("previous_root")
                .ok()
                .flatten();
            // sqlx::Any INTEGER decodes as i32 on some backends, i64 on
            // others — accept both.
            let event_count: i64 = match row.try_get::<i64, _>("event_count") {
                Ok(v) => v,
                Err(_) => row
                    .try_get::<i32, _>("event_count")
                    .map_err(|e| AgentumError::Gateway(format!("event_count decode: {e}")))?
                    as i64,
            };
            let first_ts_str: String = row
                .try_get("first_ts")
                .map_err(|e| AgentumError::Gateway(format!("first_ts decode: {e}")))?;
            let last_ts_str: String = row
                .try_get("last_ts")
                .map_err(|e| AgentumError::Gateway(format!("last_ts decode: {e}")))?;
            let event_ids_json: String = row
                .try_get("event_ids")
                .map_err(|e| AgentumError::Gateway(format!("event_ids decode: {e}")))?;

            let first_ts = parse_ts(&first_ts_str)?;
            let last_ts = parse_ts(&last_ts_str)?;
            let event_id_strs: Vec<String> =
                serde_json::from_str(&event_ids_json).map_err(AgentumError::Serialization)?;
            let event_ids: Vec<Uuid> = event_id_strs
                .iter()
                .map(|s| Uuid::parse_str(s).unwrap_or_default())
                .collect();

            // Nullable signature columns (NULL for pre-migration batches).
            let signature: Option<String> = row.try_get("signature").ok().flatten();
            let signing_key_id: Option<String> = row.try_get("signing_key_id").ok().flatten();
            let signed_at_str_opt: Option<String> = row.try_get("signed_at").ok().flatten();
            let signed_at = signed_at_str_opt.and_then(|s| parse_ts(&s).ok());

            out.push(IntegrityRecord {
                batch_id,
                tenant_id,
                merkle_root,
                previous_root,
                event_count,
                first_ts,
                last_ts,
                event_ids,
                signature,
                signing_key_id,
                signed_at,
            });
        }
        Ok(out)
    }
}

fn decode_batch_id(row: &sqlx::any::AnyRow) -> Result<i64, AgentumError> {
    // PG returns SERIAL as i32; we accept both sizes.
    match row.try_get::<i64, _>("batch_id") {
        Ok(v) => Ok(v),
        Err(_) => Ok(row
            .try_get::<i32, _>("batch_id")
            .map_err(|e| AgentumError::Gateway(format!("batch_id decode: {e}")))?
            as i64),
    }
}

fn parse_ts(s: &str) -> Result<DateTime<Utc>, AgentumError> {
    // Try RFC3339 first (what we write); fall back to PG's
    // "YYYY-MM-DD HH:MM:SS.ffffff+00" cast-to-text format.
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Ok(t.with_timezone(&Utc));
    }
    if let Ok(t) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%#z") {
        return Ok(t.with_timezone(&Utc));
    }
    // Last resort: treat `YYYY-MM-DD HH:MM:SS` as UTC.
    if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(t, Utc));
    }
    Err(AgentumError::Gateway(format!("unparseable ts: {s}")))
}

// ─── Batch grouping and hashing ──────────────────────────────────────────────

/// Group events in a flush batch by tenant_id, and for each tenant compute:
/// the sorted event_ids, the merkle root (leaves = SHA-256 of canonical bytes,
/// sorted ASC by event_id for determinism), and the (first_ts, last_ts) span.
///
/// Returns one `PerTenantBatch` per distinct tenant_id in `batch`.
pub fn group_batch_by_tenant(batch: &[AuditEvent]) -> Vec<PerTenantBatch> {
    let mut by_tenant: HashMap<&str, Vec<&AuditEvent>> = HashMap::new();
    for ev in batch {
        by_tenant.entry(ev.tenant_id.as_str()).or_default().push(ev);
    }
    let mut out = Vec::with_capacity(by_tenant.len());
    for (tenant_id, mut events) in by_tenant {
        // Sort by event_id for deterministic hashing.
        events.sort_by_key(|e| e.event_id);
        let event_ids: Vec<Uuid> = events.iter().map(|e| e.event_id).collect();
        let leaves: Vec<String> = events.iter().map(|e| event_hash_hex(e)).collect();
        let root = merkle_root(&leaves);
        let first_ts = events.iter().map(|e| e.ts).min().unwrap_or_else(Utc::now);
        let last_ts = events.iter().map(|e| e.ts).max().unwrap_or_else(Utc::now);
        out.push(PerTenantBatch {
            tenant_id: tenant_id.to_string(),
            merkle_root: root,
            event_count: events.len() as i64,
            first_ts,
            last_ts,
            event_ids,
        });
    }
    // Deterministic order for test stability (and so concurrent flushes from
    // two nodes that happened to drain the same tenants produce a repeatable
    // shape).
    out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
    out
}

/// One (tenant, slice) output of [`group_batch_by_tenant`] — ready to be
/// written to [`IntegrityStore::append`].
#[derive(Debug, Clone)]
pub struct PerTenantBatch {
    pub tenant_id: String,
    pub merkle_root: String,
    pub event_count: i64,
    pub first_ts: DateTime<Utc>,
    pub last_ts: DateTime<Utc>,
    pub event_ids: Vec<Uuid>,
}

// ─── Verify outcome ──────────────────────────────────────────────────────────

/// Result of a verify-chain walk. Matches the wire shape documented in the
/// task spec: `{valid: true, batches_checked: N}` or
/// `{valid: false, break_at: <batch_id>, detail: "..."}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VerifyOutcome {
    Ok {
        valid: bool,
        batches_checked: usize,
    },
    Break {
        valid: bool,
        break_at: i64,
        detail: String,
    },
}

impl VerifyOutcome {
    pub fn ok(batches_checked: usize) -> Self {
        VerifyOutcome::Ok {
            valid: true,
            batches_checked,
        }
    }
    pub fn broken(break_at: i64, detail: impl Into<String>) -> Self {
        VerifyOutcome::Break {
            valid: false,
            break_at,
            detail: detail.into(),
        }
    }
    pub fn is_valid(&self) -> bool {
        matches!(self, VerifyOutcome::Ok { .. })
    }
}

// ─── IntegritySigner implementations ─────────────────────────────────────────

use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::sync::Arc;

/// Production signer that auto-mints Ed25519 keys per tenant
/// and persists public keys to `audit_integrity_keys` table. Private keys live
/// in memory only (never written to PG). On restart, new keys are minted and
/// old batches continue to verify under the old public keys. This is acceptable
/// for the audit trail: signature coverage starts fresh on each deploy, and
/// pre-deploy batches fall back to merkle-only verification.
pub struct DbIntegritySigner {
    pool: AnyPool,
    /// In-memory cache: tenant_id -> (SigningKey, key_id). Keys are minted
    /// on first append per tenant per process lifetime.
    keys: Arc<DashMap<String, (SigningKey, String)>>,
    /// Config-pinned trust anchor (M1-A2). When a sign-eligible anchor is
    /// configured, each freshly-minted verifying-key row is anchor-certified
    /// (cert emitted in `mint_and_cache_key`). Unanchored deploys leave the
    /// cert columns NULL and verify degrades per the config-gate.
    anchor_keyring: Arc<crate::anchor_keyring::AnchorKeyring>,
    /// M1-D: envelope cipher for the PERSISTED per-tenant signing key. When
    /// `Some`, the private seed is sealed under a non-DB KEK and stored in
    /// `signing_key_enc` at mint, and RELOADED (not re-minted) on restart. When
    /// `None` (no KEK configured), the signer keeps the legacy ephemeral
    /// behavior: mint fresh per restart, `signing_key_enc` stays NULL.
    signing_kek: Option<crate::signing_key_cipher::SigningKekCipher>,
}

impl DbIntegritySigner {
    /// Legacy constructor — no persisted signing key (ephemeral behavior).
    /// Prefer [`DbIntegritySigner::with_signing_kek`] to pass the M1-D KEK.
    pub fn new(pool: AnyPool, anchor_keyring: Arc<crate::anchor_keyring::AnchorKeyring>) -> Self {
        Self::with_signing_kek(pool, anchor_keyring, None)
    }

    /// M1-D constructor. `signing_kek = Some(_)` enables persistent
    /// envelope-encrypted signing keys (mint-once, reload-across-restarts);
    /// `None` preserves the legacy ephemeral behavior (backward compat).
    pub fn with_signing_kek(
        pool: AnyPool,
        anchor_keyring: Arc<crate::anchor_keyring::AnchorKeyring>,
        signing_kek: Option<crate::signing_key_cipher::SigningKekCipher>,
    ) -> Self {
        Self {
            pool,
            keys: Arc::new(DashMap::new()),
            anchor_keyring,
            signing_kek,
        }
    }

    async fn get_or_create_key(
        &self,
        tenant_id: &str,
    ) -> Result<(SigningKey, String), AgentumError> {
        // Fast path: key already in memory.
        if let Some(entry) = self.keys.get(tenant_id) {
            let (sk, kid) = entry.value();
            return Ok((sk.clone(), kid.clone()));
        }

        // M1-D reload path: on a DashMap miss with a KEK configured, try to
        // RELOAD the persisted active signing key BEFORE minting a fresh one.
        // This is what eliminates per-restart key churn: a new `DbIntegritySigner`
        // (empty DashMap) with the same KEK + the persisted row reuses the SAME
        // key_id (no new row, no new cert), so anchored history stays verifiable.
        if let Some(cipher) = self.signing_kek.as_ref() {
            if let Some((sk, kid)) = self.try_reload_persisted_key(tenant_id, cipher).await? {
                self.keys
                    .insert(tenant_id.to_string(), (sk.clone(), kid.clone()));
                return Ok((sk, kid));
            }
        }

        // Slow path: no persisted+decryptable active key — mint a fresh key,
        // persist its public PEM (+ sealed private seed when a KEK is present),
        // cache the private key, and return it.
        self.mint_and_cache_key(tenant_id).await
    }

    /// M1-D: attempt to reload the persisted active signing key for `tenant_id`.
    ///
    /// SELECTs the most-recent active (`rotated_at IS NULL`) row that carries a
    /// sealed private seed (`signing_key_enc IS NOT NULL`), decrypts it under the
    /// KEK, and reconstructs the `SigningKey`. Returns `Ok(None)` when there is no
    /// such row (→ caller mints fresh). A DB error surfaces as `Err`. A DECRYPT
    /// failure (wrong KEK / corrupt envelope) surfaces as `Err` too — FAIL-CLOSED:
    /// we do NOT silently fall through to minting a fresh key, which would orphan
    /// the anchored history behind the old (now-unopenable) sealed seed.
    async fn try_reload_persisted_key(
        &self,
        tenant_id: &str,
        cipher: &crate::signing_key_cipher::SigningKekCipher,
    ) -> Result<Option<(SigningKey, String)>, AgentumError> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT key_id, signing_key_enc FROM audit_integrity_keys \
             WHERE tenant_id = $1 AND rotated_at IS NULL AND signing_key_enc IS NOT NULL \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            AgentumError::Gateway(format!("audit_integrity_keys persisted-key select: {e}"))
        })?;

        let Some((key_id, sealed)) = row else {
            return Ok(None);
        };

        // FAIL-CLOSED on decrypt failure: a wrong KEK or a DBA-corrupted envelope
        // must surface, never silently re-mint (which would orphan history).
        let seed = cipher.open(&sealed).map_err(|e| {
            AgentumError::Gateway(format!(
                "audit signing-key reload for tenant {tenant_id} (key {key_id}) \
                 failed to decrypt under the configured KEK: {e}"
            ))
        })?;
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(Some((signing_key, key_id)))
    }

    /// Mint a brand-new Ed25519 key for `tenant_id`, INSERT its public PEM into
    /// `audit_integrity_keys` (as a fresh active row — never touching prior
    /// rotated rows), overwrite the in-memory cache so subsequent `sign()` calls
    /// use it, and return `(SigningKey, key_id)`.
    ///
    /// Overwriting the cache is essential for SEC-9 eager rotation: after the
    /// rotate handler stamps the old row's `rotated_at` in SQL, this signer's
    /// in-memory cache still holds the OLD `SigningKey`; a plain
    /// `get_or_create_key` would hit the fast path and keep signing under the
    /// just-rotated key. Minting + `insert` replaces the cache atomically.
    async fn mint_and_cache_key(
        &self,
        tenant_id: &str,
    ) -> Result<(SigningKey, String), AgentumError> {
        let signing_key = SigningKey::generate(&mut rand::thread_rng());
        let verifying_key = signing_key.verifying_key();
        let public_key_bytes = verifying_key.to_bytes();

        // PEM encode the public key (RFC 8410 format for Ed25519).
        // The standard PEM wrapper for Ed25519 public keys is:
        // -----BEGIN PUBLIC KEY-----
        // base64(ASN.1 DER encoding of SubjectPublicKeyInfo)
        // -----END PUBLIC KEY-----
        // For simplicity, we store raw base64 of the 32-byte public key with
        // a custom PEM-like header. External verifiers will parse this.
        let public_key_pem = format!(
            "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, public_key_bytes)
        );

        let key_id = uuid::Uuid::new_v4().to_string();
        // M1-A2: bind the NORMALISED (micros-precision) created_at into both the
        // row and the anchor cert, so the value survives a TIMESTAMPTZ round-trip
        // and the verify-side cert recompute reproduces these exact bytes.
        let created_at = crate::integrity::normalize_cert_timestamp(Utc::now());

        // M1-D: when a KEK is configured, seal the fresh private SEED and persist
        // it in the SAME INSERT so the key can be RELOADED (not re-minted) after a
        // restart. No KEK → `signing_key_enc` stays NULL (legacy ephemeral key).
        // Fail the mint on a seal error — never persist a row whose private half
        // was meant to be recoverable but silently was not.
        let signing_key_enc: Option<String> = match self.signing_kek.as_ref() {
            Some(cipher) => {
                let seed = signing_key.to_bytes();
                Some(cipher.seal(&seed).map_err(|e| {
                    AgentumError::Gateway(format!(
                        "audit signing-key seal for tenant {tenant_id}: {e}"
                    ))
                })?)
            }
            None => None,
        };

        sqlx::query(
            "INSERT INTO audit_integrity_keys \
             (key_id, tenant_id, public_key_pem, created_at, signing_key_enc) \
             VALUES ($1, $2, $3, CAST($4 AS TIMESTAMPTZ), $5)",
        )
        .bind(&key_id)
        .bind(tenant_id)
        .bind(&public_key_pem)
        .bind(&created_at)
        .bind(&signing_key_enc)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            // Ghost / unprovisioned tenant: no `public.tenants` row to FK
            // against. Warn once and return a distinguishable `NotFound` so
            // `write_integrity` skips the chain for this tenant instead of
            // logging an ERROR + fabricating a gap every cycle (WD1 Defect 2).
            if crate::ghost_tenant::is_missing_tenant_fk(&e) {
                crate::ghost_tenant::warn_ghost_tenant_once(tenant_id);
                AgentumError::NotFound(format!(
                    "tenant {tenant_id} not provisioned (no tenants row); integrity key skipped"
                ))
            } else {
                AgentumError::Gateway(format!("audit_integrity_keys insert: {e}"))
            }
        })?;

        // M1-A2 amendment: anchor-certify the freshly-minted verifying-key row.
        // If a sign-eligible anchor is configured, sign a cert over the row's
        // canonical bytes (rotated_at="" for a fresh active key) and UPDATE the
        // cert columns. If unanchored, leave them NULL (verify degrades per the
        // config-gate). Fail the mint on a signing error in an anchored deploy —
        // never silently persist an uncertified row where an anchor is pinned.
        if let Some((anchor_key_id, _)) =
            self.anchor_keyring.sign_eligible_key_for_tenant(tenant_id)
        {
            let signed_at = crate::integrity::normalize_cert_timestamp(Utc::now());
            let cert_bytes = crate::integrity::canonical_anchor_cert_bytes(
                anchor_key_id,
                &key_id,
                tenant_id,
                &public_key_pem,
                &created_at,
                None,
                &signed_at,
            );
            let (cert_anchor_key_id, anchor_signature) = self
                .anchor_keyring
                .sign_cert_for_tenant(&cert_bytes, tenant_id)
                .ok_or_else(|| {
                    AgentumError::Gateway(
                        "anchor cert signing failed: sign-eligible anchor vanished".to_string(),
                    )
                })?;

            // `cert_signed_at` is a TEXT column (migration 218) — store the
            // normalised RFC3339 string verbatim (no TIMESTAMPTZ cast, which would
            // re-render the text form and break the cert-bytes recompute).
            sqlx::query(
                "UPDATE audit_integrity_keys \
                 SET anchor_signature = $1, anchor_key_id = $2, cert_signed_at = $3 \
                 WHERE key_id = $4",
            )
            .bind(&anchor_signature)
            .bind(&cert_anchor_key_id)
            .bind(&signed_at)
            .bind(&key_id)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AgentumError::Gateway(format!("audit_integrity_keys anchor-cert update: {e}"))
            })?;
        }

        self.keys
            .insert(tenant_id.to_string(), (signing_key.clone(), key_id.clone()));
        Ok((signing_key, key_id))
    }
}

#[async_trait]
impl IntegritySigner for DbIntegritySigner {
    async fn sign(
        &self,
        tenant_id: &str,
        canonical_bytes: &[u8],
    ) -> Result<(String, String, DateTime<Utc>), AgentumError> {
        let (signing_key, key_id) = self.get_or_create_key(tenant_id).await?;
        let signature: Signature = signing_key.sign(canonical_bytes);
        let signature_hex = hex::encode(signature.to_bytes());
        let signed_at = Utc::now();
        Ok((signature_hex, key_id, signed_at))
    }

    /// SEC-9: unconditionally mint a new active key and overwrite the cache. The
    /// rotate handler calls this AFTER stamping the previous key's `rotated_at`,
    /// guaranteeing an active key exists immediately (no no-active-key window).
    async fn force_create_for_tenant(&self, tenant_id: &str) -> Result<String, AgentumError> {
        let (_signing_key, key_id) = self.mint_and_cache_key(tenant_id).await?;
        Ok(key_id)
    }
}

/// Test-only signer that uses a fixed in-memory key (no DB persistence).
pub struct InMemoryIntegritySigner {
    signing_key: SigningKey,
    key_id: String,
}

impl Default for InMemoryIntegritySigner {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryIntegritySigner {
    #[allow(dead_code)]
    pub fn new() -> Self {
        let signing_key = SigningKey::generate(&mut rand::thread_rng());
        let key_id = uuid::Uuid::new_v4().to_string();
        Self {
            signing_key,
            key_id,
        }
    }

    #[allow(dead_code)]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

#[async_trait]
impl IntegritySigner for InMemoryIntegritySigner {
    async fn sign(
        &self,
        _tenant_id: &str,
        canonical_bytes: &[u8],
    ) -> Result<(String, String, DateTime<Utc>), AgentumError> {
        let signature: Signature = self.signing_key.sign(canonical_bytes);
        let signature_hex = hex::encode(signature.to_bytes());
        let signed_at = Utc::now();
        Ok((signature_hex, self.key_id.clone(), signed_at))
    }
}

// ─── External Anchor Helper ──────────────────────────────────────────────────

/// Asynchronously anchor a batch to an external witness
/// (Rekor or S3 Object Lock) based on the tenant's `external_anchor_backend`
/// setting. This function is spawned in a background task by `DbIntegrityStore::append`
/// and is best-effort: failures are logged and enqueued to DLQ, but do NOT
/// block the integrity append path.
/// Outcome of `anchor_batch_async` — distinguishes tenants that have no
/// external backend configured (which is a valid, intentional state) from
/// tenants whose anchor attempt failed (which warrants alerting).
pub(crate) enum AnchorOutcome {
    /// Anchor receipt was successfully written to the chosen external witness.
    Anchored,
    /// Tenant has no external anchor backend configured — anchoring was skipped.
    /// This is the default for tenants that haven't opted into external anchoring.
    Skipped,
}

async fn anchor_batch_async(
    pool: AnyPool,
    tenant_id: String,
    batch_id: i64,
    merkle_root: String,
    signature: String,
    signing_key_id: String,
    signed_at: DateTime<Utc>,
) -> Result<AnchorOutcome, AgentumError> {
    use crate::anchor::{
        AnchorBackend, AnchorEntry, ExternalAnchor, RekorAnchor, S3ObjectLockAnchor,
    };

    // Query the tenant's anchor backend preference from tenant_settings.
    // If the tenant has no row in tenant_settings (unlikely but possible for
    // legacy tenants), treat as `none`.
    // COALESCE so a row whose `external_anchor_backend` is NULL (the default for
    // any tenant that never opted into external anchoring) decodes as the empty
    // string instead of erroring. `sqlx::AnyPool` cannot decode a SQL NULL into a
    // non-`Option` `String`, which previously made EVERY integrity batch fail to
    // anchor with "String is not compatible with SQL type NULL". The empty string
    // falls through the `!s.is_empty()` guard below to `AnchorBackend::None`
    // (Skipped) — identical to the no-row case. Same idiom as the
    // `COALESCE(...)` guards in `routes/compliance.rs` / `routes/audit_ingest.rs`.
    let backend_str_opt: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(external_anchor_backend, '') FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("tenant_settings query: {e}")))?;

    let backend = match backend_str_opt.as_deref() {
        Some(s) if !s.is_empty() => s.parse::<AnchorBackend>()?,
        _ => AnchorBackend::None,
    };

    if backend == AnchorBackend::None {
        return Ok(AnchorOutcome::Skipped);
    }

    let entry = AnchorEntry {
        tenant_id: tenant_id.clone(),
        batch_id,
        merkle_root,
        signature,
        signing_key_id,
        signed_at,
    };

    // Instantiate the anchor backend and submit with up to 3 attempts
    // (exponential backoff: 1 s → 2 s → give up). Retries cover transient
    // network errors to Rekor; permanent errors (NotImplemented, bad config)
    // propagate immediately. A future sprint can extend this to read S3 bucket
    // + region from tenant_settings or agentum.yaml.
    const MAX_ATTEMPTS: u32 = 3;
    let receipt = match backend {
        AnchorBackend::Rekor => {
            let anchor = RekorAnchor::public();
            let mut last_err = None;
            let mut result = None;
            for attempt in 1..=MAX_ATTEMPTS {
                match anchor.submit(&entry).await {
                    Ok(r) => {
                        result = Some(r);
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            batch_id = %batch_id,
                            attempt,
                            error = %e,
                            "anchor submit failed — will retry"
                        );
                        last_err = Some(e);
                        if attempt < MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_secs(
                                1u64 << (attempt - 1),
                            ))
                            .await;
                        }
                    }
                }
            }
            match result {
                Some(r) => r,
                None => return Err(last_err.unwrap()),
            }
        }
        AnchorBackend::S3 => {
            // OPEN-33: fetch the per-tenant S3 config columns added by
            // migration 167. The actual WORM PutObject lives in
            // `S3ObjectLockAnchor::submit`, gated behind the `s3-object-lock`
            // Cargo feature; the disabled-feature stub returns
            // `AgentumError::Config` so a misbuilt binary is distinguishable
            // at DLQ-inspection time.
            let (s3_bucket_opt, s3_region_opt, s3_prefix_opt): (
                Option<String>,
                Option<String>,
                Option<String>,
            ) = sqlx::query_as(
                "SELECT anchor_s3_bucket, anchor_s3_region, anchor_s3_key_prefix \
                 FROM tenant_settings WHERE tenant_id = $1",
            )
            .bind(&tenant_id)
            .fetch_optional(&pool)
            .await
            .map_err(|e| AgentumError::Gateway(format!("tenant_settings S3 config query: {e}")))?
            .unwrap_or((None, None, None));

            let bucket = s3_bucket_opt.ok_or_else(|| {
                AgentumError::Config(format!(
                    "tenant {tenant_id} has external_anchor_backend='s3' \
                     but anchor_s3_bucket is NULL in tenant_settings"
                ))
            })?;
            let region = s3_region_opt.unwrap_or_else(|| "us-east-1".to_string());
            let prefix = s3_prefix_opt.unwrap_or_else(|| "agentum/anchors".to_string());

            let anchor = S3ObjectLockAnchor {
                bucket,
                prefix,
                region,
            };
            let mut last_err_s3 = None;
            let mut result_s3 = None;
            for attempt in 1..=MAX_ATTEMPTS {
                match anchor.submit(&entry).await {
                    Ok(r) => {
                        result_s3 = Some(r);
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            batch_id = %batch_id,
                            attempt,
                            error = %e,
                            "S3 anchor submit failed — will retry"
                        );
                        last_err_s3 = Some(e);
                        if attempt < MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_secs(
                                1u64 << (attempt - 1),
                            ))
                            .await;
                        }
                    }
                }
            }
            match result_s3 {
                Some(r) => r,
                None => {
                    return Err(last_err_s3.unwrap_or_else(|| {
                        AgentumError::Gateway("S3 anchor: no attempts ran".to_string())
                    }))
                }
            }
        }
        AnchorBackend::None => unreachable!(),
    };

    // Write the anchor receipt to `audit_integrity_anchors`.
    let anchored_at_str = receipt.anchored_at.to_rfc3339();
    sqlx::query(
        "INSERT INTO audit_integrity_anchors \
            (anchor_id, batch_id, tenant_id, anchor_backend, rekor_uuid, rekor_log_index, rekor_entry_url, \
             s3_bucket, s3_key, s3_version_id, anchored_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, CAST($11 AS TIMESTAMPTZ))",
    )
    .bind(&receipt.anchor_id)
    .bind(receipt.batch_id)
    .bind(&tenant_id)
    .bind(receipt.anchor_backend.to_string())
    .bind(receipt.rekor_uuid)
    .bind(receipt.rekor_log_index)
    .bind(receipt.rekor_entry_url)
    .bind(receipt.s3_bucket)
    .bind(receipt.s3_key)
    .bind(receipt.s3_version_id)
    .bind(&anchored_at_str)
    .execute(&pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity_anchors insert: {e}")))?;

    tracing::info!(
        tenant_id = %tenant_id,
        batch_id = %batch_id,
        anchor_backend = %receipt.anchor_backend,
        anchor_id = %receipt.anchor_id,
        "successfully anchored integrity batch"
    );

    Ok(AnchorOutcome::Anchored)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};

    fn make_event(idx: u8, tenant: &str) -> AuditEvent {
        let ts = DateTime::<Utc>::from_timestamp(1_700_000_000 + idx as i64, 0).unwrap();
        AuditEvent {
            event_id: Uuid::from_bytes([idx; 16]),
            event_type: AuditEventType::SessionStarted,
            log_timestamp: ts,
            ts,
            tenant_id: tenant.to_string(),
            agent_id: format!("agent-{idx}"),
            session_id: format!("session-{idx}"),
            actor: format!("op:test-{idx}@example.com"),
            tool: "test.tool".to_string(),
            resource: "test.resource".to_string(),
            outcome: "allow".to_string(),
            rule_id: None,
            risk_score: 0.123_456,
            detail: serde_json::json!({"k": "v", "n": idx}),
            ..Default::default()
        }
    }

    #[test]
    fn canonical_form_is_deterministic() {
        let ev = make_event(1, "tenant-a");
        let a = canonical_event_bytes(&ev);
        let b = canonical_event_bytes(&ev);
        assert_eq!(a, b, "same event must produce same canonical bytes");
    }

    #[test]
    fn canonical_form_differs_when_outcome_changes() {
        let mut ev_a = make_event(1, "tenant-a");
        let mut ev_b = ev_a.clone();
        ev_a.outcome = "allow".into();
        ev_b.outcome = "deny".into();
        assert_ne!(
            canonical_event_bytes(&ev_a),
            canonical_event_bytes(&ev_b),
            "tamper must change hash input"
        );
    }

    #[test]
    fn canonical_form_differs_when_detail_changes() {
        let mut ev_a = make_event(1, "tenant-a");
        let mut ev_b = ev_a.clone();
        ev_a.detail = serde_json::json!({"k": "v1"});
        ev_b.detail = serde_json::json!({"k": "v2"});
        assert_ne!(event_hash_hex(&ev_a), event_hash_hex(&ev_b));
    }

    #[test]
    fn merkle_root_empty_is_empty_string() {
        assert_eq!(merkle_root(&[]), "");
    }

    #[test]
    fn merkle_root_single_leaf_is_the_leaf_itself() {
        // A one-leaf tree has no intermediate hashes — root = leaf. This is
        // the common convention (Bitcoin's duplicate-on-odd rule kicks in
        // only at intermediate levels, not when a level already has exactly
        // one node).
        let leaf = event_hash_hex(&make_event(1, "t"));
        assert_eq!(merkle_root(std::slice::from_ref(&leaf)), leaf);
    }

    #[test]
    fn merkle_root_two_leaves_pair_hashes() {
        // Two-leaf tree: root = sha256(leaf0 || leaf1).
        let l0 = event_hash_hex(&make_event(1, "t"));
        let l1 = event_hash_hex(&make_event(2, "t"));
        let b0 = hex::decode(&l0).unwrap();
        let b1 = hex::decode(&l1).unwrap();
        let mut h = Sha256::new();
        h.update(&b0);
        h.update(&b1);
        assert_eq!(merkle_root(&[l0, l1]), hex::encode(h.finalize()));
    }

    #[test]
    fn merkle_root_three_leaves_duplicates_last_on_odd() {
        // Three-leaf tree: level 1 = [h(l0||l1), h(l2||l2)]; root = h(lvl1[0] || lvl1[1]).
        let leaves: Vec<String> = (0..3)
            .map(|i| event_hash_hex(&make_event(i, "t")))
            .collect();
        let b: Vec<[u8; 32]> = leaves
            .iter()
            .map(|h| {
                let mut a = [0u8; 32];
                a.copy_from_slice(&hex::decode(h).unwrap());
                a
            })
            .collect();
        let mut h01 = Sha256::new();
        h01.update(b[0]);
        h01.update(b[1]);
        let mut h22 = Sha256::new();
        h22.update(b[2]);
        h22.update(b[2]);
        let r0 = h01.finalize();
        let r1 = h22.finalize();
        let mut root = Sha256::new();
        root.update(r0);
        root.update(r1);
        assert_eq!(merkle_root(&leaves), hex::encode(root.finalize()));
    }

    #[test]
    fn merkle_root_is_deterministic_across_calls() {
        let events: Vec<AuditEvent> = (0..5).map(|i| make_event(i, "t")).collect();
        let leaves: Vec<String> = events.iter().map(event_hash_hex).collect();
        assert_eq!(merkle_root(&leaves), merkle_root(&leaves));
    }

    #[test]
    fn merkle_root_changes_when_any_leaf_changes() {
        let events: Vec<AuditEvent> = (0..5).map(|i| make_event(i, "t")).collect();
        let leaves_a: Vec<String> = events.iter().map(event_hash_hex).collect();

        let mut events_b = events.clone();
        events_b[2].outcome = "deny".into();
        let leaves_b: Vec<String> = events_b.iter().map(event_hash_hex).collect();

        assert_ne!(merkle_root(&leaves_a), merkle_root(&leaves_b));
    }

    #[test]
    fn group_batch_by_tenant_splits_and_sorts() {
        let batch: Vec<AuditEvent> = vec![
            make_event(3, "tenant-b"),
            make_event(1, "tenant-a"),
            make_event(2, "tenant-a"),
            make_event(4, "tenant-b"),
        ];
        let groups = group_batch_by_tenant(&batch);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].tenant_id, "tenant-a");
        assert_eq!(groups[0].event_count, 2);
        assert_eq!(groups[1].tenant_id, "tenant-b");
        assert_eq!(groups[1].event_count, 2);
        // Events sorted by event_id within group.
        assert_eq!(groups[0].event_ids[0], Uuid::from_bytes([1u8; 16]));
        assert_eq!(groups[0].event_ids[1], Uuid::from_bytes([2u8; 16]));
    }

    #[test]
    fn group_batch_by_tenant_produces_different_roots_per_tenant() {
        // Two tenants with identical event shapes but different tenant_id
        // must produce distinct merkle roots (because tenant_id is inside
        // the canonical form).
        let a = make_event(1, "tenant-a");
        let b = make_event(1, "tenant-b");
        assert_ne!(event_hash_hex(&a), event_hash_hex(&b));
    }

    #[test]
    fn verify_outcome_serialises_to_expected_shape() {
        let ok = VerifyOutcome::ok(42);
        let s = serde_json::to_string(&ok).unwrap();
        assert!(s.contains(r#""valid":true"#));
        assert!(s.contains(r#""batches_checked":42"#));

        let bad = VerifyOutcome::broken(7, "merkle mismatch");
        let s = serde_json::to_string(&bad).unwrap();
        assert!(s.contains(r#""valid":false"#));
        assert!(s.contains(r#""break_at":7"#));
        assert!(s.contains(r#""detail":"merkle mismatch""#));
    }

    #[test]
    fn risk_score_fixed_precision_is_stable() {
        let mut ev_a = make_event(1, "t");
        let mut ev_b = ev_a.clone();
        ev_a.risk_score = 0.123_456_7_f32;
        ev_b.risk_score = 0.123_456_8_f32;
        // 6-decimal-place formatting may or may not collapse these — that's
        // fine; what matters is that identical scores produce identical
        // bytes. Assert that here explicitly.
        let mut same_a = make_event(2, "t");
        let mut same_b = same_a.clone();
        same_a.risk_score = 0.5;
        same_b.risk_score = 0.5;
        assert_eq!(
            canonical_event_bytes(&same_a),
            canonical_event_bytes(&same_b)
        );
        let _ = (ev_a, ev_b);
    }

    // ─── Signer tests ────────────────────────────────────────────────────────

    use ed25519_dalek::{Signature, Verifier};

    #[test]
    fn canonical_row_bytes_is_deterministic() {
        let tenant = "tenant-x";
        let root = "aabbccdd";
        let prev = Some("11223344");
        let count = 42;
        let ts_a = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let ts_b = DateTime::<Utc>::from_timestamp(1_700_000_100, 0).unwrap();
        let ids = vec![Uuid::from_bytes([1u8; 16]), Uuid::from_bytes([2u8; 16])];

        let bytes_1 = canonical_row_bytes(tenant, root, prev, count, ts_a, ts_b, &ids);
        let bytes_2 = canonical_row_bytes(tenant, root, prev, count, ts_a, ts_b, &ids);
        assert_eq!(
            bytes_1, bytes_2,
            "same row must produce same canonical bytes"
        );
    }

    #[test]
    fn canonical_row_bytes_differs_when_merkle_root_changes() {
        let tenant = "tenant-x";
        let count = 42;
        let ts_a = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let ts_b = DateTime::<Utc>::from_timestamp(1_700_000_100, 0).unwrap();
        let ids = vec![Uuid::from_bytes([1u8; 16])];

        let bytes_a = canonical_row_bytes(tenant, "root-a", None, count, ts_a, ts_b, &ids);
        let bytes_b = canonical_row_bytes(tenant, "root-b", None, count, ts_a, ts_b, &ids);
        assert_ne!(bytes_a, bytes_b, "tamper must change hash input");
    }

    #[tokio::test]
    async fn in_memory_signer_produces_verifiable_signature() {
        let signer = InMemoryIntegritySigner::new();
        let verifying_key = signer.verifying_key();
        let canonical = b"test-canonical-bytes";

        let (sig_hex, key_id, _signed_at) = signer.sign("tenant-a", canonical).await.unwrap();
        assert!(!sig_hex.is_empty());
        assert!(!key_id.is_empty());

        let sig_bytes = hex::decode(&sig_hex).unwrap();
        let signature = Signature::from_bytes(&sig_bytes.try_into().unwrap());
        assert!(
            verifying_key.verify(canonical, &signature).is_ok(),
            "signature must verify"
        );
    }

    #[tokio::test]
    async fn in_memory_signer_same_key_reuse_across_calls() {
        let signer = InMemoryIntegritySigner::new();
        let (_sig1, kid1, _) = signer.sign("tenant-a", b"canonical-1").await.unwrap();
        let (_sig2, kid2, _) = signer.sign("tenant-a", b"canonical-2").await.unwrap();
        assert_eq!(kid1, kid2, "same signer must reuse same key_id");
    }

    #[tokio::test]
    async fn in_memory_signer_signature_mismatch_on_tampered_data() {
        let signer = InMemoryIntegritySigner::new();
        let verifying_key = signer.verifying_key();
        let canonical = b"original-data";

        let (sig_hex, _, _) = signer.sign("tenant-a", canonical).await.unwrap();
        let sig_bytes = hex::decode(&sig_hex).unwrap();
        let signature = Signature::from_bytes(&sig_bytes.try_into().unwrap());

        let tampered = b"tampered-data";
        assert!(
            verifying_key.verify(tampered, &signature).is_err(),
            "signature must fail on tampered data"
        );
    }

    // ── SEC-9: eager replacement mint on rotate ──────────────────────────────

    #[tokio::test]
    async fn in_memory_signer_force_create_is_noop() {
        // Test signers hold a single fixed key — the default trait impl returns
        // an empty key_id and does not disturb signing.
        let signer = InMemoryIntegritySigner::new();
        let kid = signer.force_create_for_tenant("tenant-a").await.unwrap();
        assert!(kid.is_empty(), "in-memory signer has nothing to mint");
    }

    /// Build an `AnyPool` from `DATABASE_URL`/`TEST_DATABASE_URL`, skipping
    /// cleanly when unset or when the `audit_integrity_keys` schema is absent.
    /// Mirrors the `pg_any_or_skip` pattern per `.claude/rules/tests.md`.
    async fn pg_any_or_skip() -> Option<AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        agentum_core::install_db_drivers();
        match sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => {
                if sqlx::query("SELECT 1 FROM audit_integrity_keys LIMIT 1")
                    .execute(&p)
                    .await
                    .is_err()
                {
                    eprintln!("[sec-9] audit_integrity_keys missing — skipping");
                    return None;
                }
                Some(p)
            }
            Err(e) => {
                eprintln!("[sec-9] Postgres unreachable: {e} — skipping");
                None
            }
        }
    }

    /// Count active (rotated_at IS NULL) keys for a tenant.
    async fn active_key_count(pool: &AnyPool, tenant_id: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_integrity_keys \
             WHERE tenant_id = $1 AND rotated_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn db_signer_force_create_leaves_active_key_and_no_window() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = format!("sec9-tenant-{}", uuid::Uuid::new_v4());
        // Seed the tenant row so the FK to `tenants` is satisfied.
        let _ = sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
            .bind(&tenant_id)
            .bind("sec9-test")
            .execute(&pool)
            .await;

        let signer = DbIntegritySigner::new(
            pool.clone(),
            Arc::new(crate::anchor_keyring::AnchorKeyring::empty()),
        );

        // First `sign` lazily mints the initial active key.
        let (_sig, kid1, _ts) = signer.sign(&tenant_id, b"first").await.unwrap();
        assert_eq!(active_key_count(&pool, &tenant_id).await, 1);

        // Rotate: stamp the active key rotated, then eager-mint the replacement.
        sqlx::query(
            "UPDATE audit_integrity_keys SET rotated_at = now() \
             WHERE tenant_id = $1 AND rotated_at IS NULL",
        )
        .bind(&tenant_id)
        .execute(&pool)
        .await
        .unwrap();
        let kid2 = signer.force_create_for_tenant(&tenant_id).await.unwrap();

        // No no-active-key window: exactly one active key exists immediately,
        // and it is the freshly-minted replacement (not the rotated one).
        assert_eq!(active_key_count(&pool, &tenant_id).await, 1);
        assert_ne!(kid1, kid2, "replacement key must be distinct");

        // The signer's cache was overwritten: the next signature uses the NEW
        // key, never the just-rotated one.
        let (_sig, kid3, _ts) = signer.sign(&tenant_id, b"second").await.unwrap();
        assert_eq!(kid3, kid2, "sign must use the eager-minted replacement");

        // Old rotated rows are NEVER deleted — total keys grew to 2.
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_integrity_keys WHERE tenant_id = $1")
                .bind(&tenant_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            total, 2,
            "rotated key must be retained for past-segment verify"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM audit_integrity_keys WHERE tenant_id = $1")
            .bind(&tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .execute(&pool)
            .await;
    }

    // ─── W4 B1-3: erasure-aware verify (shape-A substitution) ─────────────────
    //
    // These exercise the SECURITY CRUX offline: honour a hash substitution ONLY
    // from a ledger row whose OWN Ed25519 signature + prev_hash chain verify.
    // The full DB-backed `verify_audit_chain` path is exercised by the API
    // crate; here we pin the trust decision + the merkle-substitution effect
    // that the handler builds on.

    /// Sign a ledger row's canonical bytes with a fixed key; returns
    /// `(signature_hex, key_id, verifying_key)`.
    fn sign_erasure_row(
        signer: &InMemoryIntegritySigner,
        row: &EraseLedgerRow,
    ) -> (String, String) {
        let canonical = canonical_erasure_row_bytes(
            &row.erasure_id,
            &row.tenant_id,
            &row.subject_type,
            &row.subject_hmac,
            &row.event_hashes,
            row.prev_hash.as_deref(),
            row.requested_at,
        );
        let sig: Signature = signer.signing_key.sign(&canonical);
        (hex::encode(sig.to_bytes()), signer.key_id.clone())
    }

    fn verify_closure(vk: VerifyingKey) -> impl FnMut(&str, &[u8], &str) -> bool {
        move |_kid: &str, canonical: &[u8], sig_hex: &str| {
            let Ok(bytes) = hex::decode(sig_hex) else {
                return false;
            };
            let Ok(arr): Result<[u8; 64], _> = bytes.try_into() else {
                return false;
            };
            let sig = Signature::from_bytes(&arr);
            vk.verify(canonical, &sig).is_ok()
        }
    }

    fn ledger_row(
        erasure_id: &str,
        event_hashes: std::collections::BTreeMap<String, String>,
        prev_hash: Option<String>,
    ) -> EraseLedgerRow {
        EraseLedgerRow {
            erasure_id: erasure_id.to_string(),
            tenant_id: "tenant-a".to_string(),
            subject_type: "user".to_string(),
            subject_hmac: "hmac-xyz".to_string(),
            event_hashes,
            signature: None,
            signing_key_id: None,
            prev_hash,
            requested_at: DateTime::<Utc>::from_timestamp(1_700_000_500, 0).unwrap(),
        }
    }

    /// Test 1 — a VALID signed ledger row yields the approved substitution, and
    /// the merkle root recomputes GREEN when the live (redacted) leaf is
    /// swapped for the snapshotted original.
    #[test]
    fn valid_signed_ledger_yields_green_after_redaction() {
        let signer = InMemoryIntegritySigner::new();
        let vk = signer.verifying_key();

        // Original batch (pre-erasure).
        let ev = make_event(1, "tenant-a");
        let original_leaf = event_hash_hex(&ev);
        let committed_root = merkle_root(std::slice::from_ref(&original_leaf));

        // Snapshot the original hash into a signed ledger row.
        let mut map = std::collections::BTreeMap::new();
        map.insert(ev.event_id.to_string(), original_leaf.clone());
        let mut row = ledger_row("er-1", map, None);
        let (sig, kid) = sign_erasure_row(&signer, &row);
        row.signature = Some(sig);
        row.signing_key_id = Some(kid);

        let subs = verified_erasure_substitutions(std::slice::from_ref(&row), verify_closure(vk));
        assert_eq!(
            subs.get(&ev.event_id),
            Some(&original_leaf),
            "valid signed row must yield the approved substitution"
        );

        // Now the event is redacted → its live leaf diverges.
        let mut redacted = ev.clone();
        redacted.user_email = Some("[ERASED]".into());
        redacted.actor = "[ERASED]".into();
        let live_leaf = event_hash_hex(&redacted);
        assert_ne!(live_leaf, original_leaf, "redaction must change the leaf");

        // Verify recompute with substitution → GREEN.
        let substituted = subs.get(&redacted.event_id).cloned().unwrap();
        assert_eq!(
            merkle_root(&[substituted]),
            committed_root,
            "substituting the approved original hash must recompute the committed root"
        );
    }

    /// Test 2 — a non-approved mutation (no ledger row, or a ledger row covering
    /// DIFFERENT event_ids) yields NO substitution for the tampered event → the
    /// live diverged leaf is used → root mismatch (TAMPERED).
    #[test]
    fn unapproved_mutation_is_not_substituted() {
        let signer = InMemoryIntegritySigner::new();
        let vk = signer.verifying_key();

        let ev = make_event(1, "tenant-a");
        let other = make_event(2, "tenant-a"); // a DIFFERENT event
        let committed_root = merkle_root(&[event_hash_hex(&ev)]);

        // Ledger row covers `other`, not `ev`.
        let mut map = std::collections::BTreeMap::new();
        map.insert(other.event_id.to_string(), event_hash_hex(&other));
        let mut row = ledger_row("er-2", map, None);
        let (sig, kid) = sign_erasure_row(&signer, &row);
        row.signature = Some(sig);
        row.signing_key_id = Some(kid);

        let subs = verified_erasure_substitutions(std::slice::from_ref(&row), verify_closure(vk));
        assert!(
            !subs.contains_key(&ev.event_id),
            "an event not covered by any ledger row must not be substituted"
        );

        // ev is tampered (not erased) → live diverged leaf → root mismatch.
        let mut tampered = ev.clone();
        tampered.outcome = "deny".into();
        let live = event_hash_hex(&tampered);
        assert_ne!(
            merkle_root(&[live]),
            committed_root,
            "an unapproved mutation must fail verification (TAMPERED)"
        );
    }

    /// Test 3 — THE anti-laundering guarantee. A FORGED ledger row (a) bad
    /// signature, (b) absent signature, or (c) broken prev_hash chain must NOT
    /// have its substitutions honoured — a DBA cannot launder a real tamper.
    #[test]
    fn forged_ledger_row_substitutions_are_not_honoured() {
        let signer = InMemoryIntegritySigner::new();
        let vk = signer.verifying_key();
        let ev = make_event(1, "tenant-a");
        let laundered = "deadbeef".repeat(8); // the attacker's chosen "original"

        // (a) BAD signature: attacker signs with a DIFFERENT key.
        let attacker = InMemoryIntegritySigner::new();
        let mut map_a = std::collections::BTreeMap::new();
        map_a.insert(ev.event_id.to_string(), laundered.clone());
        let mut row_a = ledger_row("forged-a", map_a, None);
        let (bad_sig, _) = sign_erasure_row(&attacker, &row_a); // wrong key
        row_a.signature = Some(bad_sig);
        row_a.signing_key_id = Some(signer.key_id.clone()); // claims the real key
        let subs_a =
            verified_erasure_substitutions(std::slice::from_ref(&row_a), verify_closure(vk));
        assert!(
            subs_a.is_empty(),
            "a row signed by the wrong key must yield NO substitutions (no laundering)"
        );

        // (b) ABSENT signature: a plain forged row (pre-217 shape).
        let mut map_b = std::collections::BTreeMap::new();
        map_b.insert(ev.event_id.to_string(), laundered.clone());
        let row_b = ledger_row("forged-b", map_b, None); // signature stays None
        let subs_b =
            verified_erasure_substitutions(std::slice::from_ref(&row_b), verify_closure(vk));
        assert!(
            subs_b.is_empty(),
            "an unsigned row must yield NO substitutions (no laundering)"
        );

        // (c) BROKEN prev_hash chain: a validly-signed row that backlinks to a
        //     bogus predecessor signature → chain break → dropped.
        let mut map_c = std::collections::BTreeMap::new();
        map_c.insert(ev.event_id.to_string(), laundered.clone());
        // First establish a legit row so the chain has a real head.
        let mut head = ledger_row("head", std::collections::BTreeMap::new(), None);
        let (head_sig, head_kid) = sign_erasure_row(&signer, &head);
        head.signature = Some(head_sig.clone());
        head.signing_key_id = Some(head_kid);
        // Now a signed row whose prev_hash points to a WRONG predecessor.
        let mut row_c = ledger_row("forged-c", map_c, Some("not-the-head-sig".to_string()));
        let (sig_c, kid_c) = sign_erasure_row(&signer, &row_c);
        row_c.signature = Some(sig_c);
        row_c.signing_key_id = Some(kid_c);
        let subs_c = verified_erasure_substitutions(&[head, row_c], verify_closure(vk));
        assert!(
            !subs_c.contains_key(&ev.event_id),
            "a chain-broken row must yield NO substitution for its events (no laundering)"
        );
    }

    /// Test 4 — per-field integrity for NON-erased events (I2). An event that
    /// is NOT covered by any ledger row and is mutated in a single PII field
    /// still diverges (detection preserved).
    #[test]
    fn non_erased_event_field_tamper_still_detected() {
        // No ledger rows at all.
        let subs = verified_erasure_substitutions(&[], |_, _, _| true);
        assert!(subs.is_empty());

        let ev = make_event(7, "tenant-a");
        let committed = event_hash_hex(&ev);
        let mut mutated = ev.clone();
        mutated.user_email = Some("attacker@evil.example".into());
        assert_ne!(
            event_hash_hex(&mutated),
            committed,
            "a single-field PII mutation on a non-erased event must be detected"
        );
        // With no substitution available, the live (mutated) leaf is used and
        // the batch root diverges → TAMPERED.
        assert!(!subs.contains_key(&mutated.event_id));
    }

    /// Test 3-supplement — a valid multi-row chain honours ALL rows' subs; the
    /// prev_hash chain threads signature→prev_hash correctly.
    #[test]
    fn valid_two_row_chain_honours_all_substitutions() {
        let signer = InMemoryIntegritySigner::new();
        let vk = signer.verifying_key();

        let ev1 = make_event(1, "tenant-a");
        let ev2 = make_event(2, "tenant-a");

        let mut map1 = std::collections::BTreeMap::new();
        map1.insert(ev1.event_id.to_string(), event_hash_hex(&ev1));
        let mut row1 = ledger_row("r1", map1, None);
        let (sig1, kid1) = sign_erasure_row(&signer, &row1);
        row1.signature = Some(sig1.clone());
        row1.signing_key_id = Some(kid1);

        let mut map2 = std::collections::BTreeMap::new();
        map2.insert(ev2.event_id.to_string(), event_hash_hex(&ev2));
        // row2 backlinks to row1's signature — a valid chain.
        let mut row2 = ledger_row("r2", map2, Some(sig1));
        let (sig2, kid2) = sign_erasure_row(&signer, &row2);
        row2.signature = Some(sig2);
        row2.signing_key_id = Some(kid2);

        let subs = verified_erasure_substitutions(&[row1, row2], verify_closure(vk));
        assert!(subs.contains_key(&ev1.event_id));
        assert!(subs.contains_key(&ev2.event_id));
    }

    #[tokio::test]
    async fn db_signer_force_create_on_no_key_tenant_mints_first() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = format!("sec9-nokey-{}", uuid::Uuid::new_v4());
        let _ = sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
            .bind(&tenant_id)
            .bind("sec9-nokey")
            .execute(&pool)
            .await;

        let signer = DbIntegritySigner::new(
            pool.clone(),
            Arc::new(crate::anchor_keyring::AnchorKeyring::empty()),
        );
        // No prior key: force_create still mints one so an active key exists.
        let kid = signer.force_create_for_tenant(&tenant_id).await.unwrap();
        assert!(!kid.is_empty());
        assert_eq!(active_key_count(&pool, &tenant_id).await, 1);

        let _ = sqlx::query("DELETE FROM audit_integrity_keys WHERE tenant_id = $1")
            .bind(&tenant_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .execute(&pool)
            .await;
    }

    // ── M1-A2: anchor-certified verifying keys — config-gated fail-closed ─────
    //
    // These exercise the END-TO-END control against a real Postgres: the signer
    // mints a key + emits an anchor cert, we read the row back, and reconstruct
    // the verify-side decision EXACTLY as `agentum-api`'s
    // `resolve_and_anchor_check_key` does (same `canonical_anchor_cert_bytes`
    // recompute + `verify_cert`). Each scenario is one adversarial row mutation.
    mod anchor_control {
        use super::*;
        use crate::anchor_keyring::{AnchorKeyring, TrustedAnchor};
        use ed25519_dalek::SigningKey;

        /// Verdict from the verify-side recompute, mirroring the api-side
        /// `AnchorCheck` enum. `anchored` reflects the CONFIG-level gate.
        #[derive(Debug, PartialEq)]
        enum Verdict {
            Trusted,
            CertMissing,
            CertInvalid,
        }

        /// Read a key row and apply the config-gated fail-closed anchor check —
        /// the same logic the api verify sites run. Returns the verdict.
        async fn anchor_check(
            pool: &AnyPool,
            keyring: &AnchorKeyring,
            key_id: &str,
            tenant_id: &str,
        ) -> Verdict {
            let row = sqlx::query(
                "SELECT public_key_pem, anchor_signature, anchor_key_id, cert_signed_at, \
                        CAST(created_at AS TEXT) AS created_at, \
                        CAST(rotated_at AS TEXT) AS rotated_at \
                 FROM audit_integrity_keys WHERE key_id = $1 AND tenant_id = $2",
            )
            .bind(key_id)
            .bind(tenant_id)
            .fetch_one(pool)
            .await
            .unwrap();

            let public_key_pem: String = row.try_get("public_key_pem").unwrap();
            let anchor_signature: Option<String> = row.try_get("anchor_signature").ok().flatten();
            let anchor_key_id: Option<String> = row.try_get("anchor_key_id").ok().flatten();
            let cert_signed_at: Option<String> = row.try_get("cert_signed_at").ok().flatten();
            let created_at: String = row.try_get("created_at").unwrap();
            let rotated_at: Option<String> = row.try_get("rotated_at").ok().flatten();

            // CONFIG gate: unanchored → always trusted (verify behaves as before).
            if !keyring.is_configured() {
                return Verdict::Trusted;
            }
            let (Some(sig), Some(aki), Some(csa)) = (
                anchor_signature.as_deref(),
                anchor_key_id.as_deref(),
                cert_signed_at.as_deref(),
            ) else {
                return Verdict::CertMissing;
            };
            let signed_at = match parse_ts(csa) {
                Some(t) => t,
                None => return Verdict::CertInvalid,
            };
            let created_norm = match parse_ts(&created_at) {
                Some(t) => normalize_cert_timestamp(t),
                None => return Verdict::CertInvalid,
            };
            let rotated_norm: Option<String> = match rotated_at.as_deref() {
                Some(r) => match parse_ts(r) {
                    Some(t) => Some(normalize_cert_timestamp(t)),
                    None => return Verdict::CertInvalid,
                },
                None => None,
            };
            let cert_bytes = canonical_anchor_cert_bytes(
                aki,
                key_id,
                tenant_id,
                &public_key_pem,
                &created_norm,
                rotated_norm.as_deref(),
                &normalize_cert_timestamp(signed_at),
            );
            if keyring.verify_cert(&cert_bytes, aki, sig, signed_at) {
                Verdict::Trusted
            } else {
                Verdict::CertInvalid
            }
        }

        /// Parse a Postgres `CAST(... AS TEXT)` timestamp (RFC3339, `+00` short
        /// offset, or naive) — mirrors the api-side `parse_pg_timestamp`.
        fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
            let s = s.trim();
            if let Ok(t) = DateTime::parse_from_rfc3339(s) {
                return Some(t.with_timezone(&Utc));
            }
            let cand = s.replacen(' ', "T", 1);
            let cand = if cand.ends_with("+00") {
                format!("{cand}:00")
            } else {
                cand
            };
            if let Ok(t) = DateTime::parse_from_rfc3339(&cand) {
                return Some(t.with_timezone(&Utc));
            }
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f")
                .map(|t| DateTime::<Utc>::from_naive_utc_and_offset(t, Utc))
                .ok()
        }

        fn test_keyring(seed: u8) -> Arc<AnchorKeyring> {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            Arc::new(
                AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
                    "test-anchor",
                    sk,
                    None,
                    None,
                )])
                .unwrap(),
            )
        }

        async fn seed_tenant(pool: &AnyPool, tenant_id: &str) {
            let _ = sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
                .bind(tenant_id)
                .bind("m1a2-test")
                .execute(pool)
                .await;
        }

        async fn cleanup(pool: &AnyPool, tenant_id: &str) {
            let _ = sqlx::query("DELETE FROM audit_integrity_keys WHERE tenant_id = $1")
                .bind(tenant_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
                .bind(tenant_id)
                .execute(pool)
                .await;
        }

        // (1) Anchored + valid cert → verify GREEN.
        #[tokio::test]
        async fn anchored_valid_cert_verifies() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-valid-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = test_keyring(1);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_id = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::Trusted,
                "freshly minted + certified key must verify GREEN"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (2) Anchored + DBA UPDATE public_key_pem → FAILS closed (cert_invalid).
        // This is THE substitution attack the control defeats.
        #[tokio::test]
        async fn anchored_dba_substitutes_pubkey_fails_closed() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-sub-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = test_keyring(2);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_id = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            // DBA substitutes the verifying key with one they control. They CANNOT
            // produce a matching anchor signature (no anchor private key).
            let evil = SigningKey::from_bytes(&[99u8; 32]);
            let evil_pem = format!(
                "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    evil.verifying_key().to_bytes()
                )
            );
            sqlx::query("UPDATE audit_integrity_keys SET public_key_pem = $1 WHERE key_id = $2")
                .bind(&evil_pem)
                .bind(&key_id)
                .execute(&pool)
                .await
                .unwrap();

            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::CertInvalid,
                "substituted pubkey must FAIL closed (anchor_cert_invalid)"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (3) Anchored + anchor_signature NULLed → FAILS closed (cert_missing).
        // The per-row-downgrade attack is defeated by the CONFIG gate.
        #[tokio::test]
        async fn anchored_nulled_signature_fails_closed() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-null-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = test_keyring(3);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_id = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            // DBA NULLs the cert to try to ride the "unanchored degrade" branch.
            sqlx::query(
                "UPDATE audit_integrity_keys SET anchor_signature = NULL WHERE key_id = $1",
            )
            .bind(&key_id)
            .execute(&pool)
            .await
            .unwrap();

            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::CertMissing,
                "NULLed cert in an ANCHORED deploy must FAIL closed — degrade is \
                 NOT available per-row"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (4) Anchored + cross-tenant cert replay → FAILS (tenant_id bound).
        #[tokio::test]
        async fn anchored_cross_tenant_replay_fails() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_a = format!("m1a2-xta-{}", Uuid::new_v4());
            let tenant_b = format!("m1a2-xtb-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_a).await;
            seed_tenant(&pool, &tenant_b).await;
            let keyring = test_keyring(4);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_a = signer.force_create_for_tenant(&tenant_a).await.unwrap();

            // Read tenant_a's cert columns and paste them onto a tenant_b row (a
            // DBA lifting a valid cert across tenants). The cert binds tenant_id,
            // so verifying it under tenant_b recomputes different bytes → reject.
            let row = sqlx::query(
                "SELECT anchor_signature, anchor_key_id, cert_signed_at, public_key_pem, \
                        CAST(created_at AS TEXT) AS created_at \
                 FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(&key_a)
            .fetch_one(&pool)
            .await
            .unwrap();
            let sig: String = row.try_get("anchor_signature").unwrap();
            let aki: String = row.try_get("anchor_key_id").unwrap();
            let csa: String = row.try_get("cert_signed_at").unwrap();
            let pem: String = row.try_get("public_key_pem").unwrap();
            let created: String = row.try_get("created_at").unwrap();

            let key_b = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO audit_integrity_keys \
                 (key_id, tenant_id, public_key_pem, created_at, anchor_signature, \
                  anchor_key_id, cert_signed_at) \
                 VALUES ($1, $2, $3, CAST($4 AS TIMESTAMPTZ), $5, $6, $7)",
            )
            .bind(&key_b)
            .bind(&tenant_b)
            .bind(&pem)
            .bind(&created)
            .bind(&sig)
            .bind(&aki)
            .bind(&csa)
            .execute(&pool)
            .await
            .unwrap();

            assert_eq!(
                anchor_check(&pool, &keyring, &key_b, &tenant_b).await,
                Verdict::CertInvalid,
                "cross-tenant cert replay must FAIL (tenant_id is bound)"
            );
            cleanup(&pool, &tenant_a).await;
            cleanup(&pool, &tenant_b).await;
        }

        // (5) Anchored + un-rotate (DBA sets rotated_at back to NULL after rotate)
        // → FAILS (rotated_at bound into the re-signed cert).
        #[tokio::test]
        async fn anchored_un_rotate_fails() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-unrot-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = test_keyring(5);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_id = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            // Simulate a rotate: set rotated_at + re-sign the cert over it (what the
            // api rotate handler does).
            let rotated_at = normalize_cert_timestamp(Utc::now());
            let cert_signed_at = normalize_cert_timestamp(Utc::now());
            let row = sqlx::query(
                "SELECT public_key_pem, CAST(created_at AS TEXT) AS created_at \
                 FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(&key_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let pem: String = row.try_get("public_key_pem").unwrap();
            let created_raw: String = row.try_get("created_at").unwrap();
            let created_norm = normalize_cert_timestamp(parse_ts(&created_raw).unwrap());
            let cert_bytes = canonical_anchor_cert_bytes(
                "test-anchor",
                &key_id,
                &tenant_id,
                &pem,
                &created_norm,
                Some(&rotated_at),
                &cert_signed_at,
            );
            let (_aki, sig) = keyring.sign_cert(&cert_bytes).unwrap();
            sqlx::query(
                "UPDATE audit_integrity_keys \
                 SET rotated_at = CAST($1 AS TIMESTAMPTZ), anchor_signature = $2, \
                     cert_signed_at = $3 WHERE key_id = $4",
            )
            .bind(&rotated_at)
            .bind(&sig)
            .bind(&cert_signed_at)
            .bind(&key_id)
            .execute(&pool)
            .await
            .unwrap();
            // Rotated row verifies GREEN (cert re-signed over the new rotated_at).
            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::Trusted,
                "re-signed rotated row must verify GREEN"
            );

            // DBA un-rotates: rotated_at back to NULL, cert unchanged. The cert was
            // signed over rotated_at=<ts>; recomputing with rotated_at="" breaks it.
            sqlx::query("UPDATE audit_integrity_keys SET rotated_at = NULL WHERE key_id = $1")
                .bind(&key_id)
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::CertInvalid,
                "un-rotate (rotated_at → NULL) must FAIL (rotated_at is bound)"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (6) Rotate in an anchored deploy → old row re-signed + new key certified,
        // BOTH verify GREEN. Exercises the mint-emits-cert path for the new key.
        #[tokio::test]
        async fn anchored_rotate_both_keys_verify() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-rot-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = test_keyring(6);
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let old_key = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            // Rotate: re-sign the old row over rotated_at (as the api handler does),
            // then mint a new active key (auto-certified in mint_and_cache_key).
            let rotated_at = normalize_cert_timestamp(Utc::now());
            let cert_signed_at = normalize_cert_timestamp(Utc::now());
            let row = sqlx::query(
                "SELECT public_key_pem, CAST(created_at AS TEXT) AS created_at \
                 FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(&old_key)
            .fetch_one(&pool)
            .await
            .unwrap();
            let pem: String = row.try_get("public_key_pem").unwrap();
            let created_raw: String = row.try_get("created_at").unwrap();
            let created_norm = normalize_cert_timestamp(parse_ts(&created_raw).unwrap());
            let cert_bytes = canonical_anchor_cert_bytes(
                "test-anchor",
                &old_key,
                &tenant_id,
                &pem,
                &created_norm,
                Some(&rotated_at),
                &cert_signed_at,
            );
            let (_aki, sig) = keyring.sign_cert(&cert_bytes).unwrap();
            sqlx::query(
                "UPDATE audit_integrity_keys \
                 SET rotated_at = CAST($1 AS TIMESTAMPTZ), anchor_signature = $2, \
                     cert_signed_at = $3 WHERE key_id = $4",
            )
            .bind(&rotated_at)
            .bind(&sig)
            .bind(&cert_signed_at)
            .bind(&old_key)
            .execute(&pool)
            .await
            .unwrap();
            let new_key = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            assert_eq!(
                anchor_check(&pool, &keyring, &old_key, &tenant_id).await,
                Verdict::Trusted,
                "rotated old key must still verify GREEN (re-signed over rotated_at)"
            );
            assert_eq!(
                anchor_check(&pool, &keyring, &new_key, &tenant_id).await,
                Verdict::Trusted,
                "newly minted key must verify GREEN (auto-certified at mint)"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (7) Unanchored deploy → verify GREEN as today; cert columns left NULL.
        #[tokio::test]
        async fn unanchored_deploy_leaves_null_and_trusts() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1a2-unanch-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;
            let keyring = Arc::new(AnchorKeyring::empty());
            let signer = DbIntegritySigner::new(pool.clone(), keyring.clone());
            let key_id = signer.force_create_for_tenant(&tenant_id).await.unwrap();

            // No cert emitted (unanchored) — the column stays NULL. AnyPool cannot
            // decode a bare NULL scalar, so read via a row + try_get (yields None).
            let row =
                sqlx::query("SELECT anchor_signature FROM audit_integrity_keys WHERE key_id = $1")
                    .bind(&key_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let sig: Option<String> = row.try_get("anchor_signature").ok().flatten();
            assert!(
                sig.is_none(),
                "unanchored mint must leave anchor_signature NULL"
            );

            assert_eq!(
                anchor_check(&pool, &keyring, &key_id, &tenant_id).await,
                Verdict::Trusted,
                "unanchored deploy verifies as before (config-gate skips the check)"
            );
            cleanup(&pool, &tenant_id).await;
        }
    }

    // ── M1-D: persistent envelope-encrypted signing keys under a non-DB KEK ───
    //
    // These exercise mint-once + reload-across-restarts against a real Postgres.
    // The restart is simulated by constructing a SECOND `DbIntegritySigner`
    // (empty DashMap) over the SAME pool + KEK: on a cache miss it must RELOAD
    // the persisted active key (same key_id, no new row) instead of minting.
    mod persistent_signing {
        use super::*;
        use crate::anchor_keyring::{AnchorKeyring, TrustedAnchor};
        use crate::signing_key_cipher::SigningKekCipher;
        use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};

        fn kek_cipher(byte: u8) -> SigningKekCipher {
            SigningKekCipher::new([byte; 32])
        }

        fn anchored_keyring(seed: u8) -> Arc<AnchorKeyring> {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            Arc::new(
                AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
                    "m1d-anchor",
                    sk,
                    None,
                    None,
                )])
                .unwrap(),
            )
        }

        async fn seed_tenant(pool: &AnyPool, tenant_id: &str) {
            let _ = sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
                .bind(tenant_id)
                .bind("m1d-test")
                .execute(pool)
                .await;
        }

        async fn cleanup(pool: &AnyPool, tenant_id: &str) {
            let _ = sqlx::query("DELETE FROM audit_integrity_keys WHERE tenant_id = $1")
                .bind(tenant_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
                .bind(tenant_id)
                .execute(pool)
                .await;
        }

        /// Read `public_key_pem` for a key and parse the 32-byte Ed25519
        /// verifying key from the signer's PEM form.
        async fn public_key_for(pool: &AnyPool, key_id: &str) -> VerifyingKey {
            let pem: String = sqlx::query_scalar(
                "SELECT public_key_pem FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(key_id)
            .fetch_one(pool)
            .await
            .unwrap();
            crate::anchor_keyring::parse_anchor_public_key_pem(&pem).unwrap()
        }

        async fn signing_key_enc_for(pool: &AnyPool, key_id: &str) -> Option<String> {
            let row =
                sqlx::query("SELECT signing_key_enc FROM audit_integrity_keys WHERE key_id = $1")
                    .bind(key_id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            row.try_get::<Option<String>, _>("signing_key_enc")
                .ok()
                .flatten()
        }

        // (a) With a KEK: mint → signing_key_enc non-NULL, and a signature made by
        // the cached key verifies against the persisted public key.
        #[tokio::test]
        async fn mint_persists_encrypted_seed_and_signs() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1d-mint-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;

            let signer = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                Arc::new(AnchorKeyring::empty()),
                Some(kek_cipher(21)),
            );
            let (sig_hex, key_id, _ts) = signer.sign(&tenant_id, b"payload-a").await.unwrap();

            // signing_key_enc is persisted (non-NULL) when a KEK is present.
            let enc = signing_key_enc_for(&pool, &key_id).await;
            assert!(
                enc.is_some(),
                "signing_key_enc must be persisted with a KEK"
            );

            // Signature verifies against the persisted public key.
            let vk = public_key_for(&pool, &key_id).await;
            let sig_bytes: [u8; 64] = hex::decode(&sig_hex).unwrap().try_into().unwrap();
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            assert!(vk.verify(b"payload-a", &sig).is_ok());
            cleanup(&pool, &tenant_id).await;
        }

        // (b) RESTART SIMULATION: a fresh signer (empty DashMap) with the SAME KEK
        // + the persisted row RELOADS the same key (same key_id, no new row) and
        // produces signatures that verify against the ORIGINAL public key. Also
        // confirms the M1-A2 anchor cert survives the reload (still verifies).
        #[tokio::test]
        async fn restart_reloads_same_key_no_new_row() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1d-restart-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;

            let keyring = anchored_keyring(31);
            // First process: mint + persist under the KEK (anchored → cert emitted).
            let signer1 = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                keyring.clone(),
                Some(kek_cipher(32)),
            );
            let (_s1, key_id1, _t1) = signer1.sign(&tenant_id, b"before-restart").await.unwrap();
            let orig_vk = public_key_for(&pool, &key_id1).await;
            // Capture the original anchor cert so we can confirm it survives reload.
            let cert_before = sqlx::query_scalar::<_, String>(
                "SELECT anchor_signature FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(&key_id1)
            .fetch_one(&pool)
            .await
            .unwrap();

            // "Restart": brand-new signer, empty DashMap, SAME KEK + pool.
            let signer2 = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                keyring.clone(),
                Some(kek_cipher(32)),
            );
            let (s2_hex, key_id2, _t2) = signer2.sign(&tenant_id, b"after-restart").await.unwrap();

            // Same key_id — the persisted key was RELOADED, not re-minted.
            assert_eq!(key_id1, key_id2, "restart must reload the SAME key_id");

            // No new row: exactly one row for the tenant.
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_integrity_keys WHERE tenant_id = $1",
            )
            .bind(&tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(total, 1, "restart must NOT insert a new key row");

            // The reloaded key's signatures verify against the ORIGINAL pubkey.
            let sig_bytes: [u8; 64] = hex::decode(&s2_hex).unwrap().try_into().unwrap();
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            assert!(
                orig_vk.verify(b"after-restart", &sig).is_ok(),
                "reloaded key must verify against the ORIGINAL public key"
            );

            // The M1-A2 anchor cert is untouched by the reload (no re-mint / re-cert).
            let cert_after = sqlx::query_scalar::<_, String>(
                "SELECT anchor_signature FROM audit_integrity_keys WHERE key_id = $1",
            )
            .bind(&key_id1)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                cert_before, cert_after,
                "reload must not re-sign / churn the anchor cert"
            );
            cleanup(&pool, &tenant_id).await;
        }

        // (c) WRONG KEK → open fails → fail-closed: the reload surfaces an Err and
        // does NOT silently mint a fresh key that would orphan anchored history.
        #[tokio::test]
        async fn wrong_kek_fails_closed_on_reload() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1d-wrongkek-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;

            // Mint under the RIGHT KEK.
            let signer_good = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                Arc::new(AnchorKeyring::empty()),
                Some(kek_cipher(41)),
            );
            let (_s, key_id, _t) = signer_good.sign(&tenant_id, b"sealed").await.unwrap();

            // "Restart" with the WRONG KEK.
            let signer_bad = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                Arc::new(AnchorKeyring::empty()),
                Some(kek_cipher(42)),
            );
            let err = signer_bad.sign(&tenant_id, b"noop").await;
            assert!(
                err.is_err(),
                "a wrong KEK must FAIL CLOSED, not silently re-mint"
            );

            // Crucially: no new key was minted (history is not orphaned).
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_integrity_keys WHERE tenant_id = $1",
            )
            .bind(&tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(total, 1, "wrong-KEK must NOT mint a new orphaning key");
            // The original key_id is still the sole row.
            let only: String =
                sqlx::query_scalar("SELECT key_id FROM audit_integrity_keys WHERE tenant_id = $1")
                    .bind(&tenant_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(only, key_id);
            cleanup(&pool, &tenant_id).await;
        }

        // (d) NO KEK configured → ephemeral behavior preserved: signing_key_enc
        // stays NULL, and a "restart" mints a FRESH key (new key_id, new row).
        #[tokio::test]
        async fn no_kek_preserves_ephemeral_behavior() {
            let Some(pool) = pg_any_or_skip().await else {
                return;
            };
            let tenant_id = format!("m1d-nokek-{}", Uuid::new_v4());
            seed_tenant(&pool, &tenant_id).await;

            let signer1 = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                Arc::new(AnchorKeyring::empty()),
                None,
            );
            let (_s, key_id1, _t) = signer1.sign(&tenant_id, b"a").await.unwrap();
            assert!(
                signing_key_enc_for(&pool, &key_id1).await.is_none(),
                "no KEK → signing_key_enc must stay NULL"
            );

            // "Restart" without a KEK: no reload path → mints a fresh key.
            let signer2 = DbIntegritySigner::with_signing_kek(
                pool.clone(),
                Arc::new(AnchorKeyring::empty()),
                None,
            );
            let (_s2, key_id2, _t2) = signer2.sign(&tenant_id, b"b").await.unwrap();
            assert_ne!(
                key_id1, key_id2,
                "no KEK → ephemeral: restart mints a fresh key"
            );
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_integrity_keys WHERE tenant_id = $1",
            )
            .bind(&tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(total, 2, "ephemeral restart appends a new key row");
            cleanup(&pool, &tenant_id).await;
        }
    }
}
