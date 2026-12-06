//! Three-stage audit log pipeline.
//!
//! Runs every audit event through `annotate → mask → store` before it hits
//! PostgreSQL or ClickHouse. The masking layer transforms sensitive fields
//! (user email, actor, `detail.*` PII matches) into non-reversible or
//! partially-reversible forms according to a per-tenant masking policy.
//!
//! # Stages
//! 1. **ANNOTATION** — augment `AuditEvent.field_sensitivity` with auto-detected
//!    PII hits inside the free-form `detail` JSON. The structural fields
//!    (`user_email`, `user_id`, `resource_id`, etc.) already carry sensitivity
//!    labels from [`AuditEvent::with_default_sensitivity`].
//! 2. **MASKING** — apply the tenant's masking policy to each annotated field.
//!    Seven modes (`plaintext`, `hmac`, `partial`, `encrypt`, `tokenize`,
//!    `drop`, `redact`) cover the spectrum from "correlation without
//!    disclosure" (HMAC) to "remove entirely" (drop).
//! 3. **STORAGE** — the existing [`crate::store::AuditStore::write_batch`] path.
//!
//! # Per-tenant policy
//! Injected via a [`PolicyProvider`] trait so the pipeline itself doesn't
//! reach into the API crate's database. The API layer builds a provider
//! backed by `tenant_settings.audit_masking_policy`.
//!
//! # HMAC hierarchy
//! Per-tenant HMAC salts are loaded from `tenant_audit_keys`
//! via the [`crate::keys::TenantKeyProvider`] trait so HMAC values cannot be
//! correlated across tenants. If the provider fails (DB outage, schema missing)
//! the pipeline falls back to the bootstrap salt passed at construction time
//! and logs a warning, so events still get masked rather than dropping cleartext.
//!
//! # Encrypt / tokenize
//! The per-field `MaskingMode::Encrypt` / `Tokenize` modes still fall back to
//! `redact` inside `apply_string_mode` — per-field reversible encryption is a
//! later task.
//!
//! # Detail-at-rest encryption (R49, opt-in)
//! Separately from the per-field modes, the whole post-mask `detail` JSON can
//! be AES-256-GCM-encrypted with the per-tenant DEK when the
//! `AGENTUM_AUDIT_DETAIL_ENCRYPT` env gate is on (default OFF). The stored
//! `detail` becomes an `"enc-v1:<dek_version>:<base64(nonce||ct)>"` envelope and
//! `pii_key_id` is set to a non-reversible DEK fingerprint. This removes
//! ClickHouse-at-rest plaintext for opt-in observe-prompt content without
//! changing default behavior. Read-path/dashboard decryption (via
//! [`decrypt_detail`]) is a documented follow-on; the gate stays default-off
//! until it ships to avoid dashboard opacity. Root-key compromise radius is
//! unchanged (one-level wrap); customer-KMS two-level BYOK remains the separate
//! M10 epic.

use std::collections::HashMap;
use std::sync::Arc;

use aes_gcm::{
    aead::{Aead, OsRng, Payload},
    AeadCore, Aes256Gcm, Key, Nonce,
};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentum_core::models::audit::{AuditEvent, FieldSensitivity};

use crate::custom_classifier::{CustomClassifications, NoCustomClassifications};
use crate::keys::{StaticKeyProvider, TenantKeyProvider};
use crate::pricing::PricingBook;

type HmacSha256 = Hmac<Sha256>;

// ─── Masking mode ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskingMode {
    /// No transformation. For non-sensitive fields or self-hosted deployments
    /// that apply their own encryption at the storage layer.
    Plaintext,
    /// Deterministic HMAC-SHA256 with the per-tenant salt. Preserves equality
    /// (same input → same output) so operators can correlate without learning
    /// the plaintext. Output: `hmac-sha256:<32 hex chars>`.
    Hmac,
    /// Keep the first and last few characters, replace the middle with `*`.
    /// Typical output: `a***@h******l.com` for emails. Leaks structural hints.
    Partial,
    /// AES-256-GCM with the per-tenant DEK. Reversible by authorised incident
    /// responders. **Stubbed** — falls back to `redact`.
    Encrypt,
    /// Replace with an opaque token; mapping held in `audit_tokens`. Reversible
    /// via a separate access-controlled lookup. **Stubbed.**
    Tokenize,
    /// Drop the field entirely. Strongest minimisation; irreversible.
    Drop,
    /// Replace with `[REDACTED:<label>]`. Preserves the fact that a value was
    /// present without revealing it.
    Redact,
}

impl MaskingMode {
    /// Stage-2 fallback: when a mode can't be served (encrypt/tokenize not
    /// yet wired), degrade to `redact` rather than leaking cleartext.
    fn effective(self) -> MaskingMode {
        match self {
            MaskingMode::Encrypt | MaskingMode::Tokenize => MaskingMode::Redact,
            other => other,
        }
    }
}

// ─── Masking policy ──────────────────────────────────────────────────────────

/// Per-tenant masking configuration. The `default` applies to any field whose
/// name isn't explicitly listed. `fields` keys match structural field names
/// (`user_email`, `user_id`, `actor`, `resource_id`) as well as dotted paths
/// into `detail` (`detail.source_ip`, `detail.patient_record.mrn`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskingPolicy {
    pub default: MaskingMode,
    #[serde(default)]
    pub fields: HashMap<String, MaskingMode>,
    /// Masking mode for fields inside `detail` that the annotation stage
    /// flagged as matching a PII pattern. Defaults to `redact` — matches the
    /// "catch the developer mistake" intent.
    #[serde(default = "default_detail_pii_mode")]
    pub detail_pii: MaskingMode,
    /// Masking mode keyed by classifier label
    /// (e.g. `PHI:MRN → encrypt`). Resolved when the Stage-1 annotator
    /// attaches one or more labels to a field via
    /// [`AuditEvent::tag_label`]. When multiple labels are present the
    /// masker picks the strongest mode by [`mode_strength`]. Empty by
    /// default — covers the common case where tenants haven't declared
    /// any custom classifications.
    #[serde(default)]
    pub by_label: HashMap<String, MaskingMode>,
}

fn default_detail_pii_mode() -> MaskingMode {
    MaskingMode::Redact
}

impl MaskingPolicy {
    /// The default masking table: HMAC for identity
    /// correlation fields, partial for IP addresses, redact for PII inside
    /// `detail`.
    pub fn standard_default() -> Self {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Hmac);
        fields.insert("user_id".into(), MaskingMode::Hmac);
        fields.insert("actor".into(), MaskingMode::Hmac);
        fields.insert("resource_id".into(), MaskingMode::Plaintext);
        fields.insert("detail.source_ip".into(), MaskingMode::Partial);
        Self {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        }
    }

    fn mode_for(&self, field: &str) -> MaskingMode {
        self.fields.get(field).copied().unwrap_or(self.default)
    }

    /// Resolve the strongest mode across all labels
    /// attached to a field. Returns `None` if no label has a configured
    /// mode in `by_label`.
    fn mode_for_labels(&self, labels: &[String]) -> Option<MaskingMode> {
        labels
            .iter()
            .filter_map(|l| self.by_label.get(l).copied())
            .max_by_key(|m| mode_strength(*m))
    }
}

/// Numeric strength rank for tie-breaking when a field carries multiple
/// classifier labels. Mirrors the `agentum-compliance::mode_rank` order:
/// higher = more protective. The audit pipeline picks the strongest
/// mode rather than averaging so a `Drop` rule beats a co-located
/// `Hmac` rule even if the latter was registered first.
pub fn mode_strength(mode: MaskingMode) -> u8 {
    match mode {
        MaskingMode::Plaintext => 0,
        MaskingMode::Partial => 1,
        MaskingMode::Hmac => 2,
        MaskingMode::Redact => 3,
        MaskingMode::Tokenize => 4,
        MaskingMode::Encrypt => 5,
        MaskingMode::Drop => 6,
    }
}

impl Default for MaskingPolicy {
    fn default() -> Self {
        Self::standard_default()
    }
}

// ─── Policy provider ─────────────────────────────────────────────────────────

/// Resolves a masking policy for a tenant. The concrete API-crate impl
/// reads `tenant_settings.audit_masking_policy`; the default
/// impl here returns the standard policy for every tenant.
pub trait PolicyProvider: Send + Sync {
    fn policy_for(&self, tenant_id: &str) -> Arc<MaskingPolicy>;
}

/// Always returns the standard default policy. Used when no per-tenant
/// configuration has been wired yet.
pub struct DefaultPolicyProvider {
    policy: Arc<MaskingPolicy>,
}

impl DefaultPolicyProvider {
    pub fn new() -> Self {
        Self {
            policy: Arc::new(MaskingPolicy::standard_default()),
        }
    }
}

impl Default for DefaultPolicyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyProvider for DefaultPolicyProvider {
    fn policy_for(&self, _tenant_id: &str) -> Arc<MaskingPolicy> {
        Arc::clone(&self.policy)
    }
}

/// Test-oriented provider: serve a fixed per-tenant mapping + a fallback.
pub struct StaticPolicyProvider {
    by_tenant: HashMap<String, Arc<MaskingPolicy>>,
    fallback: Arc<MaskingPolicy>,
}

impl StaticPolicyProvider {
    pub fn new(fallback: MaskingPolicy) -> Self {
        Self {
            by_tenant: HashMap::new(),
            fallback: Arc::new(fallback),
        }
    }

    pub fn with_tenant(mut self, tenant_id: impl Into<String>, policy: MaskingPolicy) -> Self {
        self.by_tenant.insert(tenant_id.into(), Arc::new(policy));
        self
    }
}

impl PolicyProvider for StaticPolicyProvider {
    fn policy_for(&self, tenant_id: &str) -> Arc<MaskingPolicy> {
        self.by_tenant
            .get(tenant_id)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.fallback))
    }
}

// ─── Inline PII scanner (Stage 1 annotation) ─────────────────────────────────

struct PiiPattern {
    label: &'static str,
    sensitivity: FieldSensitivity,
    regex: Regex,
}

/// Label of the built-in phone pattern (the only one with a UUID exemption).
const PHONE_LABEL: &str = "PII:PHONE";

static PII_PATTERNS: Lazy<Vec<PiiPattern>> = Lazy::new(|| {
    vec![
        PiiPattern {
            label: "PII:EMAIL",
            sensitivity: FieldSensitivity::Pii,
            regex: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                .expect("valid email regex"),
        },
        PiiPattern {
            label: "PII:SSN",
            sensitivity: FieldSensitivity::Pii,
            regex: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid ssn regex"),
        },
        PiiPattern {
            label: "FINANCIAL:CC",
            sensitivity: FieldSensitivity::Pci,
            regex: Regex::new(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")
                .expect("valid cc regex"),
        },
        PiiPattern {
            label: PHONE_LABEL,
            sensitivity: FieldSensitivity::Pii,
            regex: Regex::new(r"\b\+?\d{1,3}[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}\b")
                .expect("valid phone regex"),
        },
    ]
});

/// Byte spans of every canonical UUID (`8-4-4-4-12` hex, either case) in
/// `s`. A span must not be glued to further hex digits / hyphens on either
/// side, so a longer hex run is never mistaken for a UUID.
fn uuid_spans(s: &str) -> Vec<(usize, usize)> {
    const LEN: usize = 36;
    let b = s.as_bytes();
    let mut out = Vec::new();
    if b.len() < LEN {
        return out;
    }
    let is_glue = |c: u8| c.is_ascii_hexdigit() || c == b'-';
    let mut i = 0;
    while i + LEN <= b.len() {
        let w = &b[i..i + LEN];
        let shaped = w.iter().enumerate().all(|(k, &c)| match k {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        });
        let left_ok = i == 0 || !is_glue(b[i - 1]);
        let right_ok = i + LEN == b.len() || !is_glue(b[i + LEN]);
        if shaped && left_ok && right_ok {
            out.push((i, i + LEN));
            i += LEN;
        } else {
            i += 1;
        }
    }
    out
}

/// Walk every string leaf inside a JSON value, returning `(json_pointer, label)`
/// for each PII hit. `prefix` is the dotted path accumulated so far.
fn scan_json_for_pii(
    value: &serde_json::Value,
    prefix: &str,
    out: &mut Vec<(String, &'static str, FieldSensitivity)>,
) {
    match value {
        serde_json::Value::String(s) => {
            // U2 / AUD-3 — a PHONE match that lies wholly inside a canonical
            // UUID is an identifier, not PII (the 12-digit tail of a
            // zero-padded tenant id satisfies the phone pattern). The
            // exemption is phone-only and containment-only: any other
            // pattern (an email that contains a UUID) or a phone match that
            // extends outside the UUID still counts.
            let uuids = uuid_spans(s);
            for pat in PII_PATTERNS.iter() {
                let phone = pat.label == PHONE_LABEL;
                let hit = pat.regex.find_iter(s).any(|m| {
                    !(phone && uuids.iter().any(|&(a, b)| a <= m.start() && m.end() <= b))
                });
                if hit {
                    out.push((prefix.to_string(), pat.label, pat.sensitivity));
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                let new_prefix = if prefix.is_empty() {
                    format!("[{i}]")
                } else {
                    format!("{prefix}[{i}]")
                };
                scan_json_for_pii(v, &new_prefix, out);
            }
        }
        serde_json::Value::Object(obj) => {
            for (k, v) in obj.iter() {
                let new_prefix = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                scan_json_for_pii(v, &new_prefix, out);
            }
        }
        _ => {}
    }
}

/// Analogous to [`scan_json_for_pii`] but driven by the
/// tenant's [`CustomClassificationRule`] set. Each rule may be:
/// * regex + no field_paths → applies to every string leaf
/// * regex + field_paths → only at the listed dotted paths
/// * NULL pattern + field_paths → unconditional flag for the listed paths
///
/// The `prefix` is the dotted path accumulated so far (matching the same
/// convention `field_sensitivity` keys use elsewhere — without the leading
/// `detail.` because the caller adds it).
fn scan_json_for_custom_rules(
    value: &serde_json::Value,
    prefix: &str,
    rules: &[crate::custom_classifier::CustomClassificationRule],
    out: &mut Vec<(String, String, FieldSensitivity)>,
) {
    // Path-only rules at the current prefix fire regardless of value type.
    // These let tenants flag a whole subtree (e.g. `detail.legal_memo`)
    // even when the value is an object or array. Skip the empty-prefix
    // root match — flagging the whole `detail.` tree would never make sense.
    if !prefix.is_empty() {
        let detail_key = format!("detail.{prefix}");
        for r in rules {
            if r.pattern.is_none() && r.applies_to_path(&detail_key) {
                out.push((prefix.to_string(), r.label.clone(), r.sensitivity));
            }
        }
    }

    match value {
        serde_json::Value::String(s) => {
            let detail_key = format!("detail.{prefix}");
            for r in rules {
                let Some(re) = r.pattern.as_ref() else {
                    continue;
                };
                if !r.applies_to_path(&detail_key) {
                    continue;
                }
                if re.is_match(s) {
                    out.push((prefix.to_string(), r.label.clone(), r.sensitivity));
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                let new_prefix = if prefix.is_empty() {
                    format!("[{i}]")
                } else {
                    format!("{prefix}[{i}]")
                };
                scan_json_for_custom_rules(v, &new_prefix, rules, out);
            }
        }
        serde_json::Value::Object(obj) => {
            for (k, v) in obj.iter() {
                let new_prefix = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                scan_json_for_custom_rules(v, &new_prefix, rules, out);
            }
        }
        _ => {}
    }
}

/// Sensitivity strength used by Stage-1 to keep the strongest tag when
/// multiple classifiers agree on the same path. Order mirrors the
/// regulator-defined hierarchy: secret > pci > phi > pii > internal > public.
fn field_sensitivity_strength(s: FieldSensitivity) -> u8 {
    match s {
        FieldSensitivity::Public => 0,
        FieldSensitivity::Internal => 1,
        FieldSensitivity::Pii => 2,
        FieldSensitivity::Phi => 3,
        FieldSensitivity::Pci => 4,
        FieldSensitivity::Secret => 5,
    }
}

// ─── Masking primitives ──────────────────────────────────────────────────────

/// Deterministic HMAC-SHA256 of `value` under `salt`, encoded as
/// `hmac-sha256:<32 hex chars>` (first 16 bytes of the digest). 16 bytes gives
/// a 2^128 collision space — overkill for correlation but cheap.
///
/// Public so callers outside the pipeline (e.g. the DSAR
/// exporter) can compute the same form to look up stored HMACs by
/// plaintext subject.
pub fn hmac_mask(salt: &[u8], value: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(value.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("hmac-sha256:{}", hex::encode(&digest[..16]))
}

/// First `keep_prefix` + last `keep_suffix` characters preserved; middle
/// replaced with a fixed-width `***`. Falls back to full redact when the value
/// is too short to leak less than the redaction marker itself.
fn partial_mask(value: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= keep_prefix + keep_suffix + 1 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(keep_prefix).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(keep_suffix)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}***{suffix}")
}

/// Default partial shape: first char + last 3 chars. Appropriate for emails
/// and short identifiers; last-octet IP masking is handled
/// specially below.
fn partial_mask_default(value: &str) -> String {
    partial_mask(value, 1, 3)
}

/// Mask the last octet of an IPv4 address, e.g. `192.168.1.42` → `192.168.1.***`.
/// Falls through to the default partial mask when the input doesn't parse as
/// an IPv4.
fn partial_mask_ip(value: &str) -> String {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return format!("{}.{}.{}.***", parts[0], parts[1], parts[2]);
    }
    // IPv6 or unknown: redact tail after the last colon.
    if let Some(idx) = value.rfind(':') {
        return format!("{}:***", &value[..idx]);
    }
    partial_mask_default(value)
}

fn redact_with_label(label: &str) -> String {
    format!("[REDACTED:{label}]")
}

// ─── Pipeline ────────────────────────────────────────────────────────────────

/// Audit event pipeline. Constructed once at startup and shared across all
/// emit sites via the [`crate::FlightRecorder`].
pub struct AuditPipeline {
    /// Fallback salt used when the tenant-key provider is unavailable.
    /// The production `DbTenantKeyProvider` auto-provisions per-tenant
    /// salts; this field only matters on DB outage or in tests that
    /// construct a bare pipeline.
    bootstrap_salt: [u8; 32],
    policy_provider: Arc<dyn PolicyProvider>,
    key_provider: Arc<dyn TenantKeyProvider>,
    /// Per-tenant custom classification rules.
    /// Defaults to [`NoCustomClassifications`] so callers that haven't
    /// wired the DB-backed provider get the same behaviour as before.
    custom_classifications: Arc<dyn CustomClassifications>,
    /// Optional pricing book for enriching `LlmCall` events
    /// that arrive without a pre-computed `cost_usd`. When present, `annotate`
    /// back-fills `detail.cost_usd` using `input_tokens + output_tokens + model`
    /// so all stored events carry a concrete cost regardless of emitter.
    pricing: Option<Arc<arc_swap::ArcSwap<PricingBook>>>,
    /// Opt-in DEK-at-rest encryption of the whole `detail` JSON (R49).
    /// Default `false` so behavior + the dashboard read-path are unchanged.
    /// Flipped on via `AGENTUM_AUDIT_DETAIL_ENCRYPT=1` at construction.
    /// When on, `mask()` AES-256-GCM-encrypts the post-mask `detail` blob
    /// with the per-tenant DEK and replaces it with an
    /// `"enc-v1:<dek_version>:<base64(nonce||ct)>"` envelope. Read-path
    /// decryption is a documented follow-on (see [`decrypt_detail`]).
    detail_encrypt: bool,
}

/// Fixed AAD label bound into every R49 `detail` ciphertext. Distinct from
/// the per-tenant DEK-wrap AAD in `keys.rs` so an envelope can never be
/// confused with the wrapped-DEK ciphertext.
const DETAIL_ENCRYPT_AAD: &[u8] = b"agentum_audit_detail:v1";

/// Envelope prefix for an R49-encrypted `detail` blob.
const DETAIL_ENCRYPT_PREFIX: &str = "enc-v1:";

/// Read the R49 opt-in gate from the environment. Accepts `1` / `true`
/// (case-insensitive); anything else (incl. unset) is `false` so the
/// default posture is unchanged.
fn detail_encrypt_from_env() -> bool {
    std::env::var("AGENTUM_AUDIT_DETAIL_ENCRYPT")
        .map(|v| {
            let v = v.trim();
            v == "1" || v.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

impl AuditPipeline {
    /// Build a pipeline with the given bootstrap salt + policy provider +
    /// tenant-key provider. The bootstrap salt is only used if `key_provider`
    /// returns an error for a given tenant; under normal operation every
    /// event is masked with the per-tenant salt resolved by the provider.
    ///
    /// Custom classifications default to [`NoCustomClassifications`] —
    /// call [`AuditPipeline::with_custom_classifications`] to attach a
    /// real provider after construction. Done as a builder rather than a
    /// constructor argument so the existing call sites don't need to
    /// thread a provider through every test harness.
    pub fn new(
        bootstrap_salt: [u8; 32],
        policy_provider: Arc<dyn PolicyProvider>,
        key_provider: Arc<dyn TenantKeyProvider>,
    ) -> Self {
        Self {
            bootstrap_salt,
            policy_provider,
            key_provider,
            custom_classifications: Arc::new(NoCustomClassifications::new()),
            pricing: None,
            detail_encrypt: detail_encrypt_from_env(),
        }
    }

    /// Builder override for the R49 `detail`-at-rest encryption gate, for
    /// tests and wiring sites that want it on without setting the process
    /// env var. Production reads the gate from `AGENTUM_AUDIT_DETAIL_ENCRYPT`
    /// at [`AuditPipeline::new`].
    pub fn with_detail_encrypt(mut self, on: bool) -> Self {
        self.detail_encrypt = on;
        self
    }

    /// Attach a per-tenant custom-classifications
    /// provider. Builder-style so production callers (the API state
    /// layer) wire it once at startup without disturbing tests that
    /// don't need it.
    pub fn with_custom_classifications(mut self, provider: Arc<dyn CustomClassifications>) -> Self {
        self.custom_classifications = provider;
        self
    }

    /// Attach the pricing book so the pipeline can back-fill
    /// `detail.cost_usd` on `LlmCall` events emitted without it (e.g., direct
    /// SDK usage bypassing the gateway). Idempotent: skipped when the event
    /// already carries a non-null `cost_usd`.
    ///
    /// Takes the `ArcSwap` handle (not a fixed snapshot) so that hot-reloading
    /// the book via `POST /api/v1/admin/pricing/reload` is reflected here too —
    /// the pipeline `.load()`s the current book per event. Share the same handle
    /// that `AppState.pricing` holds so one `.store()` updates both consumers.
    pub fn with_pricing(mut self, book: Arc<arc_swap::ArcSwap<PricingBook>>) -> Self {
        self.pricing = Some(book);
        self
    }

    /// Convenience constructor for tests and wiring sites that don't yet have
    /// per-tenant policy or key plumbing. All tenants share the `bootstrap_salt`.
    pub fn with_default_policy(bootstrap_salt: [u8; 32]) -> Self {
        Self::new(
            bootstrap_salt,
            Arc::new(DefaultPolicyProvider::new()),
            Arc::new(StaticKeyProvider::with_salt(bootstrap_salt)),
        )
    }

    /// Stage 1 — scan every string value inside `detail` and tag the hits
    /// in `field_sensitivity` + `field_labels`. Structural fields were already
    /// tagged by [`AuditEvent::with_default_sensitivity`] during `emit()`.
    ///
    /// Two scanners run in sequence:
    /// 1. The built-in [`PII_PATTERNS`] (email / SSN / CC / phone) — every
    ///    tenant gets these.
    /// 2. The tenant's [`CustomClassifications`] — additional regex /
    ///    path-only rules declared via the dashboard. Hits accumulate
    ///    alongside the built-in labels; the masker resolves the
    ///    strongest mode across all labels attached to a path.
    pub fn annotate(&self, event: &mut AuditEvent) {
        // Back-fill cost_usd for LlmCall events that were
        // emitted without it (non-gateway emitters, unknown models, etc.).
        // Idempotent: existing non-null values are preserved unchanged.
        use agentum_core::models::audit::AuditEventType;
        if event.event_type == AuditEventType::LlmCall {
            if let Some(swap) = &self.pricing {
                let needs_cost = event
                    .detail
                    .get("cost_usd")
                    .map(|v| v.is_null())
                    .unwrap_or(true);
                if needs_cost {
                    // Lock-free snapshot of the current book — picks up a
                    // hot-reload (`pricing.store(...)`) without a restart.
                    let book = swap.load();
                    let model = event
                        .detail
                        .get("model")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let input = event
                        .detail
                        .get("input_tokens")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let output = event
                        .detail
                        .get("output_tokens")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if let Some(cost) = book.compute_cost(model, input, output) {
                        if let Some(obj) = event.detail.as_object_mut() {
                            obj.insert("cost_usd".to_string(), serde_json::Value::from(cost));
                        }
                    }
                }
            }
        }

        // Universally enforce minimum risk floor for denied events.
        // audit_ingest already applies this at build time; centralising it here
        // covers every other emitter (gateway, shield, direct SDK) that emits
        // an event with outcome = "deny" without adjusting the risk score.
        // `.max()` is idempotent so the audit_ingest double-application is safe.
        if event.outcome == "deny" {
            let floor = 0.75_f32;
            if event.risk_score < floor {
                event.risk_score = floor;
                if let Some(ref mut d) = event.risk_decomposition {
                    d.total = floor;
                }
            }
        }

        let mut hits = Vec::new();
        scan_json_for_pii(&event.detail, "", &mut hits);
        for (path, label, sensitivity) in hits {
            let tagged_key = format!("detail.{path}");
            event
                .field_sensitivity
                .insert(tagged_key.clone(), sensitivity);
            event.tag_label(&tagged_key, label);
        }

        // Per-tenant custom rules. Skip work entirely
        // when the tenant has none (the common case); the
        // [`NoCustomClassifications`] default returns an empty Arc.
        let rules = self
            .custom_classifications
            .classifications_for(&event.tenant_id);
        if rules.is_empty() {
            return;
        }
        let mut custom_hits: Vec<(String, String, FieldSensitivity)> = Vec::new();
        scan_json_for_custom_rules(&event.detail, "", &rules, &mut custom_hits);
        for (path, label, sensitivity) in custom_hits {
            let tagged_key = format!("detail.{path}");
            // The strongest sensitivity wins so a tenant rule that
            // declares PHI on a path the built-in scanner already
            // tagged as PII can elevate it. We sort by the same
            // [`field_sensitivity_strength`] used elsewhere.
            let existing = event.field_sensitivity.get(&tagged_key).copied();
            let new = match existing {
                Some(prev)
                    if field_sensitivity_strength(prev)
                        >= field_sensitivity_strength(sensitivity) =>
                {
                    prev
                }
                _ => sensitivity,
            };
            event.field_sensitivity.insert(tagged_key.clone(), new);
            event.tag_label(&tagged_key, label);
        }
    }

    /// Stage 2 — apply the tenant's masking policy to the event in-place.
    /// Async so the [`TenantKeyProvider`] can hit the DB (cached) to
    /// resolve the tenant's salt.
    pub async fn mask(&self, event: &mut AuditEvent) {
        let policy = self.policy_provider.policy_for(&event.tenant_id);

        // Resolve the tenant's keys. On error (DB down, provisioning
        // failed) fall back to the bootstrap salt so events are still
        // masked — the alternative is leaking cleartext.
        //
        // `dek` is only consumed by the R49 detail-encrypt step below; on
        // key-provider failure it stays `None` so we fail-CLOSED (redact the
        // detail) rather than encrypt under the bootstrap salt.
        let (salt, dek): (_, Option<([u8; 32], i32)>) =
            match self.key_provider.keys_for(&event.tenant_id).await {
                Ok(keys) => (keys.hmac_salt, Some((keys.dek, keys.dek_version))),
                // Ghost / unprovisioned tenant (no `public.tenants` row): the
                // provider already warned once per tenant_id, so downgrade the
                // per-event log to `debug!` to avoid spamming. Still fall back
                // to the bootstrap salt — no cleartext leak (WD1 Defect 2).
                Err(e @ agentum_core::AgentumError::NotFound(_)) => {
                    tracing::debug!(
                        tenant_id = %event.tenant_id,
                        error = %e,
                        "ghost/unprovisioned tenant; falling back to bootstrap salt"
                    );
                    (self.bootstrap_salt, None)
                }
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %event.tenant_id,
                        error = %e,
                        "tenant key provider failed; falling back to bootstrap salt"
                    );
                    (self.bootstrap_salt, None)
                }
            };

        // Structural fields.
        if let Some(email) = event.user_email.take() {
            if let Some(masked) = apply_string_mode(
                &salt,
                policy.mode_for("user_email"),
                &email,
                "PII:EMAIL",
                false,
            ) {
                event.user_email = Some(masked);
            }
        }
        if let Some(user_id) = event.user_id.take() {
            if let Some(masked) = apply_string_mode(
                &salt,
                policy.mode_for("user_id"),
                &user_id,
                "PII:USER_ID",
                false,
            ) {
                event.user_id = Some(masked);
            }
        }
        if let Some(resource_id) = event.resource_id.take() {
            if let Some(masked) = apply_string_mode(
                &salt,
                policy.mode_for("resource_id"),
                &resource_id,
                "INTERNAL:RESOURCE_ID",
                false,
            ) {
                event.resource_id = Some(masked);
            }
        }
        if !event.actor.is_empty() {
            let actor = std::mem::take(&mut event.actor);
            if let Some(masked) = apply_string_mode(
                &salt,
                policy.mode_for("actor"),
                &actor,
                "INTERNAL:ACTOR",
                false,
            ) {
                event.actor = masked;
            }
        }

        // Walk `detail` and apply per-path modes. Path-specific overrides beat
        // the per-annotation PII catch-all, which beats the policy default.
        if event.detail.is_object() || event.detail.is_array() {
            let detail = std::mem::replace(&mut event.detail, serde_json::Value::Null);
            // Move field_labels out so mask_json can read them without
            // needing two simultaneous borrows on `event`.
            let labels = std::mem::take(&mut event.field_labels);
            event.detail = self.mask_json(
                &salt,
                detail,
                "",
                &policy,
                &event.field_sensitivity,
                &labels,
            );
            event.field_labels = labels;
        }

        // R49 — opt-in DEK-at-rest encryption of the whole (post-mask)
        // `detail` blob. Default-off; only runs when the gate is on AND the
        // tenant key provider gave us a DEK. Fail-CLOSED: any error (missing
        // DEK, serialize, encrypt) redacts the detail rather than shipping
        // plaintext to ClickHouse.
        if self.detail_encrypt && !event.detail.is_null() {
            match dek.and_then(|(key, version)| {
                encrypt_detail(&event.detail, &key, version).map(|env| (env, key))
            }) {
                Some((envelope, key)) => {
                    event.detail = serde_json::Value::String(envelope);
                    event.pii_key_id = Some(dek_fingerprint(&key));
                }
                None => {
                    // Could not encrypt — redact rather than leak cleartext.
                    event.detail = serde_json::Value::String(redact_with_label("ENCRYPTED:DETAIL"));
                }
            }
        }
    }

    fn mask_json(
        &self,
        salt: &[u8; 32],
        value: serde_json::Value,
        prefix: &str,
        policy: &MaskingPolicy,
        sensitivity_map: &HashMap<String, FieldSensitivity>,
        labels_map: &HashMap<String, Vec<String>>,
    ) -> serde_json::Value {
        match value {
            serde_json::Value::String(s) => {
                let detail_key = format!("detail.{prefix}");
                // Resolution order:
                // 1. explicit per-path mode in `policy.fields` (operator
                //    set this for a specific dotted path);
                // 2. strongest mode from `policy.by_label` across all
                //    classifier labels attached to this path
                //    (lets tenants say `PHI:MRN → encrypt`);
                // 3. Stage-1 PII catch-all → `policy.detail_pii`;
                // 4. policy default.
                let mode = if let Some(explicit) = policy.fields.get(&detail_key).copied() {
                    explicit
                } else if let Some(label_mode) = labels_map
                    .get(&detail_key)
                    .and_then(|labels| policy.mode_for_labels(labels))
                {
                    label_mode
                } else if sensitivity_map.contains_key(&detail_key) {
                    // Auto-detected PII — apply the policy's detail_pii mode
                    // unless the operator opted into `plaintext` at the top
                    // level (then auto-detection should still bite because the
                    // whole point of defense-in-depth is to catch mistakes).
                    policy.detail_pii
                } else {
                    policy.default
                };
                // IP-shaped strings keyed under `*source_ip*` get partial-IP
                // masking regardless of the generic partial shape. When
                // a custom rule attached one or more labels, the redact
                // marker uses the first label so operators can see which
                // rule fired in the stored output.
                let label_str: String = if prefix.ends_with("source_ip") {
                    "NETWORK:IP".to_string()
                } else if let Some(labels) = labels_map.get(&detail_key) {
                    labels
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "PII:FIELD".to_string())
                } else {
                    "PII:FIELD".to_string()
                };
                match apply_string_mode(salt, mode, &s, &label_str, prefix.ends_with("source_ip")) {
                    Some(masked) => serde_json::Value::String(masked),
                    None => serde_json::Value::Null,
                }
            }
            serde_json::Value::Object(obj) => {
                let mut out = serde_json::Map::with_capacity(obj.len());
                for (k, v) in obj.into_iter() {
                    let new_prefix = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    let detail_key = format!("detail.{new_prefix}");
                    // Object-level drop also fires for path-only custom
                    // rules whose effective per-label mode is `Drop` —
                    // lets a tenant declare "remove the legal_memo
                    // subtree entirely" with one rule.
                    let path_mode = policy.fields.get(&detail_key).copied();
                    let label_mode = labels_map
                        .get(&detail_key)
                        .and_then(|labels| policy.mode_for_labels(labels));
                    let drop_at_path = path_mode == Some(MaskingMode::Drop)
                        || label_mode == Some(MaskingMode::Drop);
                    if drop_at_path {
                        continue;
                    }
                    let masked =
                        self.mask_json(salt, v, &new_prefix, policy, sensitivity_map, labels_map);
                    out.insert(k, masked);
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => serde_json::Value::Array(
                arr.into_iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let new_prefix = if prefix.is_empty() {
                            format!("[{i}]")
                        } else {
                            format!("{prefix}[{i}]")
                        };
                        self.mask_json(salt, v, &new_prefix, policy, sensitivity_map, labels_map)
                    })
                    .collect(),
            ),
            other => other,
        }
    }

    /// Process a batch: annotate each event, then mask. Called by
    /// [`crate::FlightRecorder`] between drain and `write_batch`. Async
    /// because masking resolves per-tenant salts via the provider.
    pub async fn process_batch(&self, batch: &mut [AuditEvent]) {
        for event in batch.iter_mut() {
            self.annotate(event);
            self.mask(event).await;
        }
    }
}

/// Return `Some(masked)` to replace the field, or `None` to drop it.
fn apply_string_mode(
    salt: &[u8],
    mode: MaskingMode,
    value: &str,
    redact_label: &str,
    is_ip: bool,
) -> Option<String> {
    match mode.effective() {
        MaskingMode::Plaintext => Some(value.to_string()),
        MaskingMode::Hmac => Some(hmac_mask(salt, value)),
        MaskingMode::Partial => Some(if is_ip {
            partial_mask_ip(value)
        } else {
            partial_mask_default(value)
        }),
        MaskingMode::Drop => None,
        MaskingMode::Redact => Some(redact_with_label(redact_label)),
        // Stubbed — degraded to Redact by `effective()`; this arm is unreachable
        // but required for exhaustiveness.
        MaskingMode::Encrypt | MaskingMode::Tokenize => Some(redact_with_label(redact_label)),
    }
}

// ─── R49 detail-at-rest encryption ────────────────────────────────────────────

/// Error from the R49 `detail` encrypt/decrypt helpers.
#[derive(Debug, thiserror::Error)]
pub enum DetailCryptoError {
    #[error("serialize detail: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("aead encrypt failed")]
    Encrypt,
    #[error("aead decrypt failed (tag mismatch or truncated ciphertext)")]
    Decrypt,
    #[error("malformed envelope: {0}")]
    Envelope(String),
    #[error("base64 decode: {0}")]
    Base64(#[from] base64::DecodeError),
}

/// `SHA-256(dek)[..8]` hex (16 hex chars). Matches the documented
/// `pii_key_id` convention (fingerprint, never the secret) used by the Y06
/// column so audit queries can group rows by encryption epoch without
/// revealing the DEK.
fn dek_fingerprint(dek: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(dek);
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// AES-256-GCM-encrypt the serialized `detail` JSON with the per-tenant DEK,
/// returning the `"enc-v1:<dek_version>:<base64(nonce||ct)>"` envelope, or
/// `None` on any failure (caller fail-closes by redacting). The ciphertext
/// carries the GCM tag appended by the `aes-gcm` crate; the AAD is the fixed
/// [`DETAIL_ENCRYPT_AAD`] label.
fn encrypt_detail(detail: &serde_json::Value, dek: &[u8; 32], dek_version: i32) -> Option<String> {
    encrypt_detail_inner(detail, dek, dek_version).ok()
}

fn encrypt_detail_inner(
    detail: &serde_json::Value,
    dek: &[u8; 32],
    dek_version: i32,
) -> Result<String, DetailCryptoError> {
    let plaintext = serde_json::to_vec(detail)?;
    use aes_gcm::KeyInit as _;
    let key = Key::<Aes256Gcm>::from_slice(dek);
    let cipher = Aes256Gcm::new(key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: DETAIL_ENCRYPT_AAD,
            },
        )
        .map_err(|_| DetailCryptoError::Encrypt)?;
    let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ciphertext);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    Ok(format!("{DETAIL_ENCRYPT_PREFIX}{dek_version}:{b64}"))
}

/// Reverse [`encrypt_detail`] for callers/tests and the future read-path:
/// parse the `"enc-v1:<version>:<base64(nonce||ct)>"` envelope and AES-256-GCM
/// decrypt it with `dek`, returning the original `detail` JSON. The
/// `<version>` segment is informational — the DEK must already be the one in
/// force for that envelope; a mismatch surfaces as [`DetailCryptoError::Decrypt`]
/// via the AEAD tag check.
pub fn decrypt_detail(
    detail_str: &str,
    dek: &[u8; 32],
) -> Result<serde_json::Value, DetailCryptoError> {
    let rest = detail_str
        .strip_prefix(DETAIL_ENCRYPT_PREFIX)
        .ok_or_else(|| DetailCryptoError::Envelope("missing enc-v1 prefix".into()))?;
    // rest = "<version>:<base64>"
    let (_version, b64) = rest
        .split_once(':')
        .ok_or_else(|| DetailCryptoError::Envelope("missing version separator".into()))?;
    let blob = base64::engine::general_purpose::STANDARD.decode(b64)?;
    if blob.len() < 12 {
        return Err(DetailCryptoError::Envelope(format!(
            "blob too short: {} bytes, need at least 12 (nonce)",
            blob.len()
        )));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    use aes_gcm::KeyInit as _;
    let key = Key::<Aes256Gcm>::from_slice(dek);
    let cipher = Aes256Gcm::new(key);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: DETAIL_ENCRYPT_AAD,
            },
        )
        .map_err(|_| DetailCryptoError::Decrypt)?;
    let value = serde_json::from_slice(&plaintext)?;
    Ok(value)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::audit::{AuditEvent, AuditEventType};
    use serde_json::json;

    fn pipeline_with_policy(policy: MaskingPolicy) -> AuditPipeline {
        AuditPipeline::new(
            [7u8; 32],
            Arc::new(StaticPolicyProvider::new(policy)),
            Arc::new(StaticKeyProvider::with_salt([7u8; 32])),
        )
    }

    fn event_with_email(email: &str, tenant: &str) -> AuditEvent {
        AuditEvent {
            tenant_id: tenant.to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            user_email: Some(email.to_string()),
            user_id: Some("user-1".to_string()),
            actor: "op:admin@example.com".to_string(),
            resource_id: Some("res-1".to_string()),
            ..AuditEvent::default()
        }
    }

    #[tokio::test]
    async fn default_policy_hmacs_user_email() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = event_with_email("alice@hospital.com", "tenant-a");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let masked = e.user_email.as_deref().unwrap();
        assert!(masked.starts_with("hmac-sha256:"), "got: {masked}");
        assert!(!masked.contains("alice"), "cleartext leaked");
    }

    #[tokio::test]
    async fn tenant_plaintext_override_stores_email_cleartext() {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Plaintext);
        let override_policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Plaintext,
            by_label: HashMap::new(),
        };
        let provider = StaticPolicyProvider::new(MaskingPolicy::standard_default())
            .with_tenant("tenant-plaintext", override_policy);
        let p = AuditPipeline::new(
            [7u8; 32],
            Arc::new(provider),
            Arc::new(StaticKeyProvider::with_salt([7u8; 32])),
        );

        let mut e = event_with_email("alice@hospital.com", "tenant-plaintext");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(e.user_email.as_deref(), Some("alice@hospital.com"));
    }

    #[tokio::test]
    async fn hmac_is_deterministic_within_tenant_salt() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut a = event_with_email("alice@hospital.com", "tenant-a");
        let mut b = event_with_email("alice@hospital.com", "tenant-a");
        p.process_batch(std::slice::from_mut(&mut a)).await;
        p.process_batch(std::slice::from_mut(&mut b)).await;
        assert_eq!(a.user_email, b.user_email);
    }

    #[tokio::test]
    async fn different_emails_get_different_hmacs() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut a = event_with_email("alice@hospital.com", "tenant-a");
        let mut b = event_with_email("bob@hospital.com", "tenant-a");
        p.process_batch(std::slice::from_mut(&mut a)).await;
        p.process_batch(std::slice::from_mut(&mut b)).await;
        assert_ne!(a.user_email, b.user_email);
    }

    #[tokio::test]
    async fn partial_mode_preserves_structure() {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Partial);
        let p = pipeline_with_policy(MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        });
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let masked = e.user_email.as_deref().unwrap();
        assert!(masked.starts_with("a***"), "got: {masked}");
        assert!(masked.ends_with("com"), "got: {masked}");
    }

    #[tokio::test]
    async fn drop_mode_removes_field() {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Drop);
        let p = pipeline_with_policy(MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        });
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert!(e.user_email.is_none());
    }

    #[tokio::test]
    async fn redact_mode_tags_with_label() {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Redact);
        let p = pipeline_with_policy(MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        });
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(e.user_email.as_deref(), Some("[REDACTED:PII:EMAIL]"));
    }

    #[tokio::test]
    async fn encrypt_mode_falls_back_to_redact_until_2512() {
        let mut fields = HashMap::new();
        fields.insert("user_email".into(), MaskingMode::Encrypt);
        let p = pipeline_with_policy(MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        });
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(e.user_email.as_deref(), Some("[REDACTED:PII:EMAIL]"));
    }

    #[tokio::test]
    async fn detail_pii_is_auto_detected_and_redacted() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({
                "note": "contact: carol@example.com if needed",
                "ssn": "123-45-6789",
                "benign": "nothing to see here",
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let note = e.detail.get("note").and_then(|v| v.as_str()).unwrap();
        let ssn = e.detail.get("ssn").and_then(|v| v.as_str()).unwrap();
        let benign = e.detail.get("benign").and_then(|v| v.as_str()).unwrap();
        assert!(note.starts_with("[REDACTED:"), "got: {note}");
        assert!(ssn.starts_with("[REDACTED:"), "got: {ssn}");
        assert_eq!(benign, "nothing to see here", "clean text unchanged");
    }

    /// U2 / AUD-3 — a canonical UUID (zero-padded tenant ids in particular)
    /// is an identifier, not a phone number. The 12-digit last segment of
    /// `00000000-0000-0000-0000-000000000001` used to satisfy the phone
    /// regex and the whole `tenant_id` leaf was stored as
    /// `[REDACTED:PII:PHONE]`.
    #[tokio::test]
    async fn uuid_leaves_are_not_redacted_as_phone_numbers() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::DecisionEmitted,
            detail: json!({
                "tenant_id": "00000000-0000-0000-0000-000000000001",
                "agent_ref": "agent://21a252e1-e6f2-4c1a-9000-000000000123",
                "upper": "00000000-0000-0000-0000-00000000000A",
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let get = |k: &str| {
            e.detail
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(get("tenant_id"), "00000000-0000-0000-0000-000000000001");
        assert_eq!(
            get("agent_ref"),
            "agent://21a252e1-e6f2-4c1a-9000-000000000123"
        );
        assert_eq!(get("upper"), "00000000-0000-0000-0000-00000000000A");
    }

    /// U2 fix round 1 — the UUID exemption is phone-only and only for a
    /// match wholly inside the UUID: an email that merely CONTAINS a UUID is
    /// still an email and must stay redacted.
    #[tokio::test]
    async fn emails_containing_uuids_are_still_redacted() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({
                "a": "alice+21a252e1-e6f2-4c1a-9000-000000000123@gmail.com",
                "b": "00000000-0000-0000-0000-000000000001@corp.com",
                "c": "00000000-0000-0000-0000-000000000001_alice@corp.com",
                "d": "bob@00000000-0000-0000-0000-000000000001.example.com",
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        for k in ["a", "b", "c", "d"] {
            let v = e.detail.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            assert!(
                v.starts_with("[REDACTED:"),
                "{k} must stay redacted, got: {v}"
            );
            assert!(!v.contains('@'), "{k} leaked: {v}");
        }
    }

    /// U2 / AUD-3 — the UUID exemption must not open a hole: a real phone
    /// number next to a UUID in the same leaf is still redacted, and a bare
    /// phone number still is.
    #[tokio::test]
    async fn phone_numbers_beside_uuids_are_still_redacted() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({
                "mixed": "agent 21a252e1-e6f2-4c1a-9000-000000000123 called +1 415-555-0100",
                "phone": "+1 415 555 0100",
                "digits": "000000000001",
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        for k in ["mixed", "phone", "digits"] {
            let v = e.detail.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            assert!(
                v.starts_with("[REDACTED:"),
                "{k} must stay redacted, got: {v}"
            );
        }
    }

    #[tokio::test]
    async fn detail_source_ip_partial_masks_last_octet() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "source_ip": "192.168.1.42" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let ip = e.detail.get("source_ip").and_then(|v| v.as_str()).unwrap();
        assert_eq!(ip, "192.168.1.***");
    }

    #[tokio::test]
    async fn nested_detail_objects_are_walked() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({
                "user": { "email": "deep@hospital.com" },
                "clean": "surface value"
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        let nested = e
            .detail
            .get("user")
            .and_then(|v| v.get("email"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(nested.starts_with("[REDACTED:"), "got: {nested}");
    }

    #[tokio::test]
    async fn actor_is_hmac_by_default() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert!(e.actor.starts_with("hmac-sha256:"), "got: {}", e.actor);
    }

    #[tokio::test]
    async fn resource_id_is_plaintext_by_default() {
        let p = AuditPipeline::with_default_policy([7u8; 32]);
        let mut e = event_with_email("alice@hospital.com", "t");
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(e.resource_id.as_deref(), Some("res-1"));
    }

    #[tokio::test]
    async fn explicit_plaintext_on_detail_field_overrides_auto_detection() {
        let mut fields = HashMap::new();
        fields.insert("detail.note".into(), MaskingMode::Plaintext);
        let p = pipeline_with_policy(MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields,
            detail_pii: MaskingMode::Redact,
            by_label: HashMap::new(),
        });
        let mut e = AuditEvent {
            tenant_id: "t".to_string(),
            agent_id: "agent-1".to_string(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "note": "carol@example.com" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(
            e.detail.get("note").and_then(|v| v.as_str()),
            Some("carol@example.com"),
        );
    }

    #[tokio::test]
    async fn per_tenant_salt_produces_different_hmacs() {
        // DoD: two tenants with the same `user_email` produce different
        // HMAC values in their audit logs. Uses the StaticKeyProvider-based
        // construction to simulate what DbTenantKeyProvider would do per-tenant.
        use crate::keys::{TenantKeyProvider, TenantKeys};
        use async_trait::async_trait;

        struct TwoTenantProvider {
            a: TenantKeys,
            b: TenantKeys,
        }

        #[async_trait]
        impl TenantKeyProvider for TwoTenantProvider {
            async fn keys_for(
                &self,
                tenant_id: &str,
            ) -> Result<TenantKeys, agentum_core::AgentumError> {
                Ok(match tenant_id {
                    "tenant-a" => self.a.clone(),
                    _ => self.b.clone(),
                })
            }
            async fn invalidate(&self, _tenant_id: &str) {}
        }

        let provider = TwoTenantProvider {
            a: TenantKeys {
                hmac_salt: [1u8; 32],
                dek: [0u8; 32],
                dek_version: 1,
            },
            b: TenantKeys {
                hmac_salt: [2u8; 32],
                dek: [0u8; 32],
                dek_version: 1,
            },
        };
        let p = AuditPipeline::new(
            [7u8; 32],
            Arc::new(DefaultPolicyProvider::new()),
            Arc::new(provider),
        );

        let mut a = event_with_email("alice@hospital.com", "tenant-a");
        let mut b = event_with_email("alice@hospital.com", "tenant-b");
        p.process_batch(std::slice::from_mut(&mut a)).await;
        p.process_batch(std::slice::from_mut(&mut b)).await;
        assert_ne!(
            a.user_email, b.user_email,
            "same email across tenants must hash to different HMACs"
        );
    }

    #[tokio::test]
    async fn salt_rotation_changes_hmac_for_same_email() {
        // DoD: rotation produces new HMACs for new events without breaking
        // old event queries (old events keep their pre-rotation HMAC).
        use crate::keys::{TenantKeyProvider, TenantKeys};
        use async_trait::async_trait;
        use tokio::sync::Mutex;

        struct RotatingProvider {
            keys: Mutex<TenantKeys>,
        }

        #[async_trait]
        impl TenantKeyProvider for RotatingProvider {
            async fn keys_for(
                &self,
                _tenant_id: &str,
            ) -> Result<TenantKeys, agentum_core::AgentumError> {
                Ok(self.keys.lock().await.clone())
            }
            async fn invalidate(&self, _tenant_id: &str) {}
        }

        let provider = Arc::new(RotatingProvider {
            keys: Mutex::new(TenantKeys {
                hmac_salt: [11u8; 32],
                dek: [0u8; 32],
                dek_version: 1,
            }),
        });
        let p = AuditPipeline::new(
            [7u8; 32],
            Arc::new(DefaultPolicyProvider::new()),
            provider.clone(),
        );

        let mut before = event_with_email("alice@hospital.com", "tenant-a");
        p.process_batch(std::slice::from_mut(&mut before)).await;

        // Simulate rotation
        *provider.keys.lock().await = TenantKeys {
            hmac_salt: [22u8; 32],
            dek: [0u8; 32],
            dek_version: 2,
        };

        let mut after = event_with_email("alice@hospital.com", "tenant-a");
        p.process_batch(std::slice::from_mut(&mut after)).await;
        assert_ne!(
            before.user_email, after.user_email,
            "post-rotation HMAC must differ"
        );
    }

    #[test]
    fn policy_roundtrips_through_json() {
        let p = MaskingPolicy::standard_default();
        let s = serde_json::to_string(&p).unwrap();
        let back: MaskingPolicy = serde_json::from_str(&s).unwrap();
        assert_eq!(back.fields.get("user_email"), Some(&MaskingMode::Hmac),);
    }

    // ─── Custom classification rules ────────────────────────────────────────

    /// Build a pipeline that wires the supplied custom-rule provider
    /// alongside a per-test masking policy + tenant salt.
    fn pipeline_with_custom(
        policy: MaskingPolicy,
        provider: crate::custom_classifier::StaticCustomClassifications,
    ) -> AuditPipeline {
        AuditPipeline::new(
            [7u8; 32],
            Arc::new(StaticPolicyProvider::new(policy)),
            Arc::new(StaticKeyProvider::with_salt([7u8; 32])),
        )
        .with_custom_classifications(Arc::new(provider))
    }

    fn rule_regex(
        label: &str,
        pattern: &str,
        sensitivity: FieldSensitivity,
    ) -> CustomClassificationRule {
        CustomClassificationRule {
            id: uuid::Uuid::new_v4().to_string(),
            label: label.to_string(),
            pattern: Some(regex::Regex::new(pattern).unwrap()),
            field_paths: Vec::new(),
            sensitivity,
        }
    }

    fn rule_path_only(
        label: &str,
        paths: &[&str],
        sensitivity: FieldSensitivity,
    ) -> CustomClassificationRule {
        CustomClassificationRule {
            id: uuid::Uuid::new_v4().to_string(),
            label: label.to_string(),
            pattern: None,
            field_paths: paths.iter().map(|s| s.to_string()).collect(),
            sensitivity,
        }
    }

    fn rule_regex_with_paths(
        label: &str,
        pattern: &str,
        paths: &[&str],
        sensitivity: FieldSensitivity,
    ) -> CustomClassificationRule {
        CustomClassificationRule {
            id: uuid::Uuid::new_v4().to_string(),
            label: label.to_string(),
            pattern: Some(regex::Regex::new(pattern).unwrap()),
            field_paths: paths.iter().map(|s| s.to_string()).collect(),
            sensitivity,
        }
    }

    use crate::custom_classifier::{CustomClassificationRule, StaticCustomClassifications};

    /// DoD scenario: healthcare tenant adds `PHI:MRN` regex; the audit
    /// event's MRN-12345678 value lands in the stored `detail` JSON
    /// under whatever mode the tenant configured for `PHI:MRN`. Here we
    /// configure `Encrypt` (which the runtime degrades to `Redact`)
    /// so the assertion is a `[REDACTED:PHI:MRN]` shape.
    #[tokio::test]
    async fn dod_phi_mrn_rule_redacts_mrn_value() {
        let mut by_label = HashMap::new();
        by_label.insert("PHI:MRN".into(), MaskingMode::Encrypt);
        let policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields: HashMap::new(),
            detail_pii: MaskingMode::Redact,
            by_label,
        };
        let provider = StaticCustomClassifications::new().with_tenant(
            "hospital",
            vec![rule_regex(
                "PHI:MRN",
                r"\bMRN-\d{8}\b",
                FieldSensitivity::Phi,
            )],
        );
        let p = pipeline_with_custom(policy, provider);

        let mut e = AuditEvent {
            tenant_id: "hospital".into(),
            agent_id: "agent-1".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "patient": "MRN-12345678" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        let v = e.detail.get("patient").and_then(|v| v.as_str()).unwrap();
        assert_eq!(v, "[REDACTED:PHI:MRN]", "expected redacted MRN got: {v}");
    }

    /// Path-only rule: tenant declares `detail.legal_memo` privileged.
    /// Configured to `Drop`; the field disappears from the stored detail.
    #[tokio::test]
    async fn path_only_rule_with_drop_removes_subtree() {
        let mut by_label = HashMap::new();
        by_label.insert("LEGAL:PRIV".into(), MaskingMode::Drop);
        let policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields: HashMap::new(),
            detail_pii: MaskingMode::Redact,
            by_label,
        };
        let provider = StaticCustomClassifications::new().with_tenant(
            "law-firm",
            vec![rule_path_only(
                "LEGAL:PRIV",
                &["detail.legal_memo"],
                FieldSensitivity::Secret,
            )],
        );
        let p = pipeline_with_custom(policy, provider);

        let mut e = AuditEvent {
            tenant_id: "law-firm".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "legal_memo": "privileged content", "other": "ok" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        assert!(
            e.detail.get("legal_memo").is_none(),
            "legal_memo should be dropped: {}",
            e.detail
        );
        assert_eq!(e.detail.get("other").and_then(|v| v.as_str()), Some("ok"));
    }

    /// Regex + field_paths constraint: the rule only fires inside the
    /// declared path, not against a same-shaped value elsewhere.
    #[tokio::test]
    async fn regex_with_field_paths_constrains_match_location() {
        let mut by_label = HashMap::new();
        by_label.insert("PCI:ROUTING".into(), MaskingMode::Hmac);
        let policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields: HashMap::new(),
            detail_pii: MaskingMode::Plaintext,
            by_label,
        };
        let provider = StaticCustomClassifications::new().with_tenant(
            "bank",
            vec![rule_regex_with_paths(
                "PCI:ROUTING",
                r"^\d{9}$",
                &["detail.routing_number"],
                FieldSensitivity::Pci,
            )],
        );
        let p = pipeline_with_custom(policy, provider);

        let mut e = AuditEvent {
            tenant_id: "bank".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({
                "routing_number": "123456789",
                "phone_extension": "123456789"
            }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        let routing = e
            .detail
            .get("routing_number")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            routing.starts_with("hmac-sha256:"),
            "routing got: {routing}"
        );
        // Same shape elsewhere — rule does NOT apply, value passes
        // through Plaintext default.
        assert_eq!(
            e.detail.get("phone_extension").and_then(|v| v.as_str()),
            Some("123456789"),
            "phone_extension should be untouched: {}",
            e.detail
        );
    }

    /// Strongest mode wins when multiple labels match the same field.
    /// Here a custom `PHI:MRN` rule declares `Encrypt` and the built-in
    /// `PII:EMAIL` matches the same string fragment — the masker picks
    /// the stronger Encrypt.
    #[tokio::test]
    async fn multiple_labels_pick_strongest_mode() {
        let mut by_label = HashMap::new();
        by_label.insert("CUSTOM:ALL".into(), MaskingMode::Drop);
        let policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields: HashMap::new(),
            detail_pii: MaskingMode::Hmac,
            by_label,
        };
        let provider = StaticCustomClassifications::new().with_tenant(
            "tenant-a",
            vec![rule_regex("CUSTOM:ALL", r".+", FieldSensitivity::Pii)],
        );
        let p = pipeline_with_custom(policy, provider);

        // Email — both built-in PII:EMAIL and custom CUSTOM:ALL match.
        // Drop > detail_pii.
        let mut e = AuditEvent {
            tenant_id: "tenant-a".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "x": "alice@example.com" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert!(
            e.detail.get("x").is_none(),
            "field should be dropped (strongest mode wins): {}",
            e.detail
        );
    }

    /// Tenants with no rules pay zero cost — annotation is a no-op for
    /// custom rules and the built-in scanner runs as before.
    #[tokio::test]
    async fn tenant_without_rules_falls_back_to_built_in() {
        let provider = StaticCustomClassifications::new(); // no tenant configured
        let p = pipeline_with_custom(MaskingPolicy::standard_default(), provider);

        let mut e = AuditEvent {
            tenant_id: "no-rules".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "note": "ssn 123-45-6789" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        // Built-in PII:SSN should still fire.
        let v = e.detail.get("note").and_then(|v| v.as_str()).unwrap();
        assert!(v.starts_with("[REDACTED:"), "got: {v}");
    }

    /// Custom rule attaches a label to the masker's tracking maps so
    /// the redact marker uses the rule's label, not the generic
    /// `PII:FIELD` fallback.
    #[tokio::test]
    async fn redact_marker_uses_custom_label() {
        let mut by_label = HashMap::new();
        by_label.insert("PHI:MRN".into(), MaskingMode::Redact);
        let policy = MaskingPolicy {
            default: MaskingMode::Plaintext,
            fields: HashMap::new(),
            detail_pii: MaskingMode::Redact,
            by_label,
        };
        let provider = StaticCustomClassifications::new().with_tenant(
            "tenant-a",
            vec![rule_regex(
                "PHI:MRN",
                r"\bMRN-\d{8}\b",
                FieldSensitivity::Phi,
            )],
        );
        let p = pipeline_with_custom(policy, provider);

        let mut e = AuditEvent {
            tenant_id: "tenant-a".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "id": "MRN-99999999" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        let v = e.detail.get("id").and_then(|v| v.as_str()).unwrap();
        assert_eq!(v, "[REDACTED:PHI:MRN]");
    }

    // ─── R49 detail-at-rest encryption ──────────────────────────────────────

    use crate::keys::{TenantKeyProvider, TenantKeys};
    use async_trait::async_trait;

    /// Provider that hands back a known DEK so encrypt/decrypt round-trips
    /// are deterministic in tests.
    struct KnownDekProvider {
        keys: TenantKeys,
    }

    #[async_trait]
    impl TenantKeyProvider for KnownDekProvider {
        async fn keys_for(
            &self,
            _tenant_id: &str,
        ) -> Result<TenantKeys, agentum_core::AgentumError> {
            Ok(self.keys.clone())
        }
        async fn invalidate(&self, _tenant_id: &str) {}
    }

    /// Provider that always errors — exercises the fail-CLOSED path.
    struct FailingKeyProvider;

    #[async_trait]
    impl TenantKeyProvider for FailingKeyProvider {
        async fn keys_for(
            &self,
            _tenant_id: &str,
        ) -> Result<TenantKeys, agentum_core::AgentumError> {
            Err(agentum_core::AgentumError::Gateway("boom".into()))
        }
        async fn invalidate(&self, _tenant_id: &str) {}
    }

    fn pipeline_with_dek(dek: [u8; 32]) -> AuditPipeline {
        AuditPipeline::new(
            [7u8; 32],
            Arc::new(DefaultPolicyProvider::new()),
            Arc::new(KnownDekProvider {
                keys: TenantKeys {
                    hmac_salt: [9u8; 32],
                    dek,
                    dek_version: 3,
                },
            }),
        )
        .with_detail_encrypt(true)
    }

    #[tokio::test]
    async fn detail_encrypt_replaces_plaintext_and_sets_pii_key_id() {
        let dek = [42u8; 32];
        let p = pipeline_with_dek(dek);
        let mut e = AuditEvent {
            tenant_id: "t".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "messages": [{ "role": "user", "content": "hello world" }] }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        let s = e
            .detail
            .as_str()
            .expect("detail should be an envelope string");
        assert!(s.starts_with("enc-v1:3:"), "got: {s}");
        assert!(!s.contains("hello world"), "plaintext leaked: {s}");
        assert!(
            e.pii_key_id.is_some(),
            "pii_key_id must be set when encrypted"
        );
        assert_eq!(e.pii_key_id.as_deref().unwrap().len(), 16);
    }

    #[tokio::test]
    async fn detail_encrypt_round_trips_via_decrypt_detail() {
        let dek = [42u8; 32];
        let p = pipeline_with_dek(dek);
        // No PII so the mask pass leaves the structure intact; we then assert
        // decrypt recovers the masked detail exactly.
        let original = json!({ "model": "gpt-4o", "max_tokens": 256, "stream": false });
        let mut e = AuditEvent {
            tenant_id: "t".into(),
            event_type: AuditEventType::SessionStarted,
            detail: original.clone(),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;

        let s = e.detail.as_str().unwrap();
        let recovered = decrypt_detail(s, &dek).expect("decrypt should succeed");
        assert_eq!(recovered, original);
    }

    #[tokio::test]
    async fn detail_encrypt_off_by_default_leaves_plaintext() {
        // Same provider, but gate left off → no envelope, no pii_key_id.
        let p = AuditPipeline::new(
            [7u8; 32],
            Arc::new(DefaultPolicyProvider::new()),
            Arc::new(KnownDekProvider {
                keys: TenantKeys {
                    hmac_salt: [9u8; 32],
                    dek: [42u8; 32],
                    dek_version: 3,
                },
            }),
        );
        let mut e = AuditEvent {
            tenant_id: "t".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "model": "gpt-4o" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        assert_eq!(
            e.detail.get("model").and_then(|v| v.as_str()),
            Some("gpt-4o")
        );
        assert!(e.pii_key_id.is_none());
    }

    #[tokio::test]
    async fn detail_encrypt_fails_closed_when_key_provider_errors() {
        let p = AuditPipeline::new(
            [7u8; 32],
            Arc::new(DefaultPolicyProvider::new()),
            Arc::new(FailingKeyProvider),
        )
        .with_detail_encrypt(true);
        let mut e = AuditEvent {
            tenant_id: "t".into(),
            event_type: AuditEventType::SessionStarted,
            detail: json!({ "secret": "do not leak" }),
            ..AuditEvent::default()
        };
        p.process_batch(std::slice::from_mut(&mut e)).await;
        // Fail-CLOSED: redacted marker, never the plaintext.
        let s = e
            .detail
            .as_str()
            .expect("detail should be a redact marker string");
        assert_eq!(s, "[REDACTED:ENCRYPTED:DETAIL]");
        assert!(!s.contains("do not leak"));
    }

    #[tokio::test]
    async fn decrypt_detail_rejects_wrong_dek() {
        let dek = [42u8; 32];
        let envelope = encrypt_detail_inner(&json!({ "a": 1 }), &dek, 1).unwrap();
        let wrong = [7u8; 32];
        let err = decrypt_detail(&envelope, &wrong).unwrap_err();
        assert!(matches!(err, DetailCryptoError::Decrypt), "got: {err:?}");
    }

    #[test]
    fn decrypt_detail_rejects_malformed_envelope() {
        let dek = [1u8; 32];
        assert!(matches!(
            decrypt_detail("not-an-envelope", &dek).unwrap_err(),
            DetailCryptoError::Envelope(_)
        ));
        assert!(matches!(
            decrypt_detail("enc-v1:no-separator-after-version", &dek).unwrap_err(),
            DetailCryptoError::Envelope(_)
        ));
    }

    #[test]
    fn dek_fingerprint_is_stable_and_not_the_key() {
        let dek = [42u8; 32];
        let fp = dek_fingerprint(&dek);
        assert_eq!(fp.len(), 16);
        assert_eq!(fp, dek_fingerprint(&dek), "must be deterministic");
        assert_ne!(dek_fingerprint(&[7u8; 32]), fp, "different keys differ");
        assert!(
            !fp.contains("2a2a"),
            "fingerprint should not echo the key bytes"
        );
    }
}
