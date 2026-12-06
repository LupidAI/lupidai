//! Central-side policy distribution.
//!
//! Shield endpoints poll `/api/v1/policy/manifest` on a 30-300 s cadence
//! (ETag-aware) for steady-state, and subscribe to
//! `/api/v1/policy/stream` for urgent pushes. Bundles themselves are
//! content-addressed (`/api/v1/policy/bundle/:hash`) so they are
//! cacheable forever behind any intermediate HTTP cache.
//!
//! Publisher signs the manifest with Ed25519; Shield verifies before
//! applying. Signing key is generated lazily on first publish if the env
//! variable `AGENTUM_POLICY_PUBLISHER_KEY_HEX` isn't set.
//!
//! # Structured bundle body
//!
//! The bundle bytes are still opaque from the pipeline's perspective —
//! blake3 + ed25519 sign the bytes regardless of what they contain.
//! A structured JSON shape ([`PolicyBundleBody`]) carries `process_rules`
//! alongside the existing opaque cedar bundle. Older endpoints continue
//! to ignore the new field (graceful-degrade via `#[serde(default)]`);
//! newer endpoints parse the JSON body and hand the rules to the
//! `ExecConsumer`.
//!
//! The structured path is OPT-IN via the [`PolicyStore::publish_structured`]
//! helper. Existing callers (tests, arbitrary opaque-bytes publishers)
//! keep working unchanged.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    routing::{get, post},
    Extension, Json, Router,
};
use ed25519_dalek::{Signer, SigningKey as DalekKey, VerifyingKey};
use futures::stream::StreamExt;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use agentum_core::ProcessRuleWire;

use crate::error::ApiError;
use crate::middleware::{
    reject_read_only_for_mutation, reject_scoped_key, OperatorIdentity, OperatorRole,
    ServiceIdentity,
};
use crate::state::AppState;

/// Canonical manifest. Signature is over the canonical JSON of
/// `{version, bundle_hash_hex, poll_interval_secs, published_at_unix}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyManifest {
    pub version: u64,
    pub bundle_hash_hex: String,
    pub poll_interval_secs: u64,
    pub published_at_unix: u64,
    pub publisher_pubkey_hex: String,
    pub signature_hex: String,
}

/// Structured bundle body.
///
/// When central wants to ship more than an opaque cedar archive, it
/// JSON-encodes this struct + publishes the bytes as usual. The
/// endpoint detects the JSON shape, deserializes, and hands the rule
/// payload to the appropriate consumer. Fields are additive +
/// `#[serde(default)]` everywhere so schema drift is graceful in both
/// directions.
///
/// Fields MUST stay tolerant to forward-compatible extensions. Never
/// use `#[serde(deny_unknown_fields)]` — the whole point of this
/// structure is to let central add new policy tiers without breaking
/// older endpoints.
///
/// The wire-level field name `process_rules` MUST stay stable. The
/// endpoint's puller greps on this exact key when parsing older-
/// manifest bodies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyBundleBody {
    /// Opaque Cedar policy archive, base64-encoded. Preserves the
    /// contract for callers that ONLY want cedar distribution. Absent
    /// when the publisher ships process rules without cedar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cedar_bundle_b64: Option<String>,

    /// Process-exec rules for the endpoint's `ExecConsumer`. Each entry
    /// compiles on the endpoint into a
    /// `ProcessRule` (glob + regex + mode). Empty Vec means "no
    /// process rules" — the endpoint treats an empty set as
    /// ExecConsumer.spawn's no-op fast path.
    #[serde(default)]
    pub process_rules: Vec<ProcessRuleWire>,
}

/// What the publisher hands us before we sign + fan out.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublishRequest {
    /// Raw bundle bytes (tar.zst of Cedar files) base64-encoded.
    pub bundle_b64: String,
    /// Optional. If omitted we keep the existing poll interval (default 300 s).
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
    /// If true, emit an SSE `urgent` push to all connected Shields so they
    /// re-fetch the manifest without waiting for the next poll cycle.
    #[serde(default)]
    pub urgent: bool,
}

#[derive(Debug, Serialize)]
pub struct PublishResponse {
    pub version: u64,
    pub bundle_hash_hex: String,
}

/// Urgent event broadcast on the central `live` SSE channel (`/policy/stream`).
///
/// Tagged-union — each variant maps to a distinct SSE event-type
/// label emitted by `live_stream`, allowing subscribers to dispatch by label
/// without parsing the JSON body. Adding a new variant + a new label arm in
/// `live_stream` is the compile-checked extension path.
///
/// Wire shape (with `#[serde(tag = "kind")]`):
/// - `{"kind":"policy","version":...,"bundle_hash_hex":"...","reason":"..."[,"tenant_id":"..."]}` → SSE event `policy`
/// - `{"kind":"schema_changed","tenant_id":"...","schema_version":...,"schema_hash":"..."}` → SSE event `schema_changed`
/// - `{"kind":"capability_effective_set_changed","tenant_id":"...","scope_value":"...","capability_set_hash":"..."}` → SSE event `capability_effective_set_changed`
/// - `{"kind":"capability_set_invalidate_all_scopes","tenant_id":"..."}` → SSE event `capability_set_invalidate_all_scopes`
/// - `{"kind":"agent_suspended","tenant_id":"...","agent_id":"..."}` → SSE event `agent_suspended`
/// - `{"kind":"agent_activated","tenant_id":"...","agent_id":"..."}` → SSE event `agent_activated`
/// - `{"kind":"hitl_grant","tenant_id":"...","agent_id":"...","tool":"...","args_hash":"...","granted_by":"...","expires_at":"...","request_id":"..."}` → SSE event `hitl_grant`
///
/// GR-01 — tenant scoping: every variant carries the originating tenant so
/// `live_stream` can filter the broadcast per subscriber. `Policy.tenant_id`
/// is `Option<String>` — `None` means "global" (endpoint-plane manifest
/// publish, `"*"`-wildcard / legacy cedar-reload payloads) and is forwarded
/// to every subscriber. All other variants carry a required `tenant_id`.
#[derive(Debug, Serialize, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UrgentEvent {
    /// Cedar policy reload (existing semantics; preserves the legacy
    /// wire shape modulo the added `kind` discriminator field).
    Policy {
        version: u64,
        bundle_hash_hex: String,
        reason: &'static str,
        /// `None` = global event (endpoint-plane manifest publish, wildcard
        /// cedar reload) — visible to every tenant's subscribers. The
        /// `skip_serializing_if` keeps today's exact wire bytes for global
        /// Policy events.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant_id: Option<String>,
    },
    /// Identity-schema + entity_types live swap.
    SchemaChanged {
        tenant_id: String,
        schema_version: i64,
        schema_hash: String,
    },
    /// Per-scope toggle invalidation.
    CapabilityEffectiveSetChanged {
        tenant_id: String,
        scope_value: String,
        capability_set_hash: String,
    },
    /// Bulk flush variant; invalidates every scope's toggle set.
    CapabilitySetInvalidateAllScopes { tenant_id: String },
    /// Agent-scoped fail-CLOSED fast-path (W01a). Fired alongside the
    /// coarse `Policy { reason: "cedar_reload" }` event on suspend /
    /// quarantine / kill so PDP subscribers can short-circuit cached
    /// allow decisions for a specific agent without waiting for the
    /// follow-up bundle refetch. Additive — the existing
    /// `cedar_reload` continues to fire. Activation / un-suspend is
    /// the counterpart `AgentActivated` variant below (GR-09).
    AgentSuspended { tenant_id: String, agent_id: String },
    /// GR-09 / W01b: counterpart of `AgentSuspended`. Emitted on any
    /// lifecycle transition INTO `Active` so PDP subscribers remove the
    /// agent from their fail-CLOSED `suspended_agents` set without
    /// waiting for the next bundle refetch.
    AgentActivated { tenant_id: String, agent_id: String },
    /// GR-07: post-approval HITL grant push. Emitted by `decide_request`
    /// when a `tool:`-action approval finalises as Approved. The PDP
    /// inserts the grant into its local `HitlGrantCache` directly (no
    /// bundle refetch). `args_hash` is the canonical-JSON SHA-256 of the
    /// tool-call `arguments` value (W02 algorithm,
    /// `agentum-pdp/src/hitl.rs::hash_args`); `expires_at` is RFC3339.
    HitlGrant {
        tenant_id: String,
        agent_id: String,
        tool: String,
        args_hash: String,
        granted_by: String,
        expires_at: String,
        request_id: String,
    },
    /// C3-01: explicit HITL DENY push. Emitted by `decide_request` when an
    /// approval finalises as Denied. A PDP holding the matching pre-flight
    /// request (`agent_id`, `tool`, `args_hash`) releases it immediately with a
    /// 403 instead of waiting out the hold-window timeout. No grant is recorded.
    /// `args_hash` is the same canonical-JSON SHA-256 of the tool-call
    /// `arguments` value the grant path uses (`agentum-pdp/src/hitl.rs::hash_args`).
    HitlDeny {
        tenant_id: String,
        agent_id: String,
        tool: String,
        args_hash: String,
        request_id: String,
    },
}

/// An [`UrgentEvent`] stamped with a process-global monotonic `id` (S3). The id
/// is unique across ALL variants and tenants (one [`GlobalPolicyStore::seq`]
/// counter) and is emitted as the SSE `id:` field, so a subscriber that
/// reconnects with a `Last-Event-ID` header can be caught up on the events it
/// missed during the disconnect (see [`GlobalPolicyStore::replay_since`]).
/// Without this, an urgent one-shot event (e.g. `AgentSuspended`, `HitlDeny`)
/// that fired while the PDP's SSE was down was lost until the next bundle poll.
#[derive(Debug, Clone, Serialize)]
pub struct SeqEvent {
    pub id: u64,
    #[serde(flatten)]
    pub event: UrgentEvent,
}

/// How many recent events the in-memory replay ring retains for `Last-Event-ID`
/// catch-up. Bounds memory (each entry is a small enum) while covering a
/// realistic reconnect gap; older events fall off (a subscriber that missed
/// more than this many events re-syncs via the bundle poll instead).
const REPLAY_RING_CAP: usize = 1024;

/// Per-tenant slice of the endpoint-plane signed-bundle store. Each tenant
/// gets its own manifest + content-addressed `bundles` map so the blake3
/// hash space is partitioned — tenant B can no longer fetch tenant A's
/// signed bundle by guessing/learning its hash (GR-01). The Ed25519 signing
/// key is SHARED across tenants for v1; per-tenant signing keys are a
/// documented v1.1 hardening item (each `TenantPolicyStore` would own its
/// own `DalekKey` and `publisher_pubkey_hex`), not built here.
pub struct TenantPolicyStore {
    /// Shared signing key (held by `Arc` from the [`GlobalPolicyStore`]).
    signing: Arc<DalekKey>,
    manifest: RwLock<Option<PolicyManifest>>,
    bundles: RwLock<HashMap<String, Bytes>>,
}

impl TenantPolicyStore {
    fn new(signing: Arc<DalekKey>) -> Self {
        Self {
            signing,
            manifest: RwLock::new(None),
            bundles: RwLock::new(HashMap::new()),
        }
    }

    pub fn publisher_pubkey_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    /// ENG-4 — the `bundle_hash_hex` of this tenant's current (latest-published)
    /// manifest, or `None` if nothing has been published yet. Cloned out so no
    /// `RwLock` read guard is held across an `.await` in callers.
    pub fn current_bundle_hash(&self) -> Option<String> {
        self.manifest
            .read()
            .as_ref()
            .map(|m| m.bundle_hash_hex.clone())
    }

    /// Publish a structured [`PolicyBundleBody`] through the
    /// existing signed-bundle pipeline. The body is JSON-encoded; the
    /// resulting bytes are hashed + signed exactly like any other
    /// opaque bundle, so the existing endpoint verification path
    /// (blake3 + ed25519) applies without modification.
    ///
    /// `tenant_id` is the originating tenant; it is forwarded onto the
    /// emitted [`UrgentEvent::Policy`] so the central `filtered_sse_stream`
    /// only delivers the policy-ready signal to that tenant's subscribers.
    /// Returns `(manifest, event)` — the [`UrgentEvent::Policy`] to broadcast is
    /// RETURNED rather than sent here so the caller ([`GlobalPolicyStore`]) can
    /// route it through [`GlobalPolicyStore::emit`] for id-stamping + replay-ring
    /// recording (S3). The tenant store has no access to the global seq/ring.
    pub fn publish_structured(
        &self,
        body: &PolicyBundleBody,
        poll_interval_secs: u64,
        urgent: bool,
        tenant_id: &str,
    ) -> (PolicyManifest, UrgentEvent) {
        // serde_json can only fail on a serializer / non-map-key
        // encoding error — our struct is a plain record so this never
        // fails in practice. Fall back to "{}" so the pipeline still
        // produces a publishable (empty) bundle rather than panicking.
        let bytes = serde_json::to_vec(body).unwrap_or_else(|e| {
            tracing::error!(
                target: "agentum::central::policy_dist",
                error = %e,
                "policy bundle body serialize failed; publishing empty JSON"
            );
            b"{}".to_vec()
        });
        self.publish(Bytes::from(bytes), poll_interval_secs, urgent, tenant_id)
    }

    /// Returns `(manifest, event)` — see [`Self::publish_structured`] for why the
    /// event is returned instead of sent.
    fn publish(
        &self,
        bundle: Bytes,
        poll_interval_secs: u64,
        urgent: bool,
        tenant_id: &str,
    ) -> (PolicyManifest, UrgentEvent) {
        let bundle_hash = blake3::hash(&bundle);
        let bundle_hash_hex = hex::encode(bundle_hash.as_bytes());

        let prev_version = self
            .manifest
            .read()
            .as_ref()
            .map(|m| m.version)
            .unwrap_or(0);
        let version = prev_version + 1;
        let published_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Canonical byte layout for the signature:
        // version_be || bundle_hash || poll_interval_be || published_at_be
        let mut msg = Vec::with_capacity(8 + 32 + 8 + 8);
        msg.extend_from_slice(&version.to_be_bytes());
        msg.extend_from_slice(bundle_hash.as_bytes());
        msg.extend_from_slice(&poll_interval_secs.to_be_bytes());
        msg.extend_from_slice(&published_at_unix.to_be_bytes());
        let sig = self.signing.sign(&msg);

        let manifest = PolicyManifest {
            version,
            bundle_hash_hex: bundle_hash_hex.clone(),
            poll_interval_secs,
            published_at_unix,
            publisher_pubkey_hex: self.publisher_pubkey_hex(),
            signature_hex: hex::encode(sig.to_bytes()),
        };

        self.bundles.write().insert(bundle_hash_hex.clone(), bundle);
        *self.manifest.write() = Some(manifest.clone());

        // PDPC-B1: the policy-ready signal is now tenant-scoped — only this
        // tenant's subscribers should re-fetch. `filtered_sse_stream`
        // (GR-01) honours `Policy.tenant_id`, so stamping it here keeps
        // tenant B's PDP/SDK subscribers from being woken by tenant A's
        // publish. The shield daemon poll-path (ETag manifest) does not
        // consume this SSE event, so this is not a one-sided wire change.
        let reason = if urgent { "urgent" } else { "new_version" };
        let event = UrgentEvent::Policy {
            version,
            bundle_hash_hex,
            reason,
            tenant_id: Some(tenant_id.to_string()),
        };
        (manifest, event)
    }
}

/// Process-global endpoint-plane store, partitioned per tenant (PDPC-B1 /
/// GR-01). Each tenant owns its own [`TenantPolicyStore`] (manifest +
/// content-addressed bundle map); the `live` SSE channel stays GLOBAL and
/// is filtered per subscriber by [`filtered_sse_stream`]. The signing key
/// is shared across tenants for v1.
pub struct GlobalPolicyStore {
    /// Shared Ed25519 signing key (v1; per-tenant keys are a v1.1 item).
    signing: Arc<DalekKey>,
    tenants: dashmap::DashMap<String, Arc<TenantPolicyStore>>,
    /// The urgent-event fan-out. Carries [`SeqEvent`] (id-stamped) so the SSE
    /// layer can emit a resumable `id:` (S3). All sends go through
    /// [`GlobalPolicyStore::emit`], which stamps the id and records the event
    /// in [`Self::replay_ring`] before broadcasting.
    live: broadcast::Sender<SeqEvent>,
    /// Monotonic event-id source (S3). Ids start at 1; 0 is reserved to mean
    /// "no Last-Event-ID" so a fresh subscriber replays nothing.
    seq: AtomicU64,
    /// Bounded ring of the most recent [`SeqEvent`]s for `Last-Event-ID`
    /// catch-up on reconnect (S3). Guarded by a `parking_lot::Mutex`; never
    /// held across an `.await`.
    replay_ring: Mutex<VecDeque<SeqEvent>>,
}

impl GlobalPolicyStore {
    fn new() -> Arc<Self> {
        let signing = Arc::new(load_or_generate_key());
        let (tx, _rx) = broadcast::channel(64);
        Arc::new(Self {
            signing,
            tenants: dashmap::DashMap::new(),
            live: tx,
            seq: AtomicU64::new(0),
            replay_ring: Mutex::new(VecDeque::with_capacity(REPLAY_RING_CAP)),
        })
    }

    /// Fresh instance backed by an ephemeral signing key. For integration
    /// tests that need a dedicated store per test (the production
    /// `policy_store` returns a process-global `OnceLock` — unsuitable
    /// for parallel tests that want independent state).
    pub fn new_for_tests() -> Arc<Self> {
        Self::new()
    }

    pub fn publisher_pubkey_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    /// Sign arbitrary bytes with the SAME Ed25519 publisher key that signs
    /// policy-bundle manifests (VG-15-S2). Reused verbatim so the engine
    /// verifies a signed EngineConfig with the already-distributed
    /// `publisher_pubkey_hex` — no new key, no new crypto. Returns the raw
    /// 64-byte Ed25519 signature hex-encoded.
    pub fn sign_bytes_hex(&self, msg: &[u8]) -> String {
        hex::encode(self.signing.sign(msg).to_bytes())
    }

    /// Resolve (creating if absent) the [`TenantPolicyStore`] for `tenant_id`.
    /// The returned `Arc` is cloned out so the caller never holds a DashMap
    /// shard guard across an `.await` (lock-across-await rule).
    pub fn tenant(&self, tenant_id: &str) -> Arc<TenantPolicyStore> {
        if let Some(existing) = self.tenants.get(tenant_id) {
            return Arc::clone(existing.value());
        }
        let created = Arc::new(TenantPolicyStore::new(Arc::clone(&self.signing)));
        // `entry` collapses the race where two callers create concurrently:
        // the first insert wins, later callers get the stored Arc.
        Arc::clone(
            self.tenants
                .entry(tenant_id.to_string())
                .or_insert(created)
                .value(),
        )
    }

    /// ENG-4 — the current DESIRED bundle content-hash for `tenant_id`, i.e. the
    /// `bundle_hash_hex` of the most-recently-published manifest for that tenant.
    /// `None` when the tenant has never published a bundle. The engine-heartbeat
    /// sync-state derivation compares an engine's APPLIED hash against this.
    pub fn desired_bundle_hash(&self, tenant_id: &str) -> Option<String> {
        self.tenant(tenant_id).current_bundle_hash()
    }

    /// Broadcast an [`UrgentEvent`] to every subscriber on the
    /// SSE `live` channel. Returns the number of receivers that were notified;
    /// the caller may ignore the count (a zero-subscriber send is not an
    /// error). Used by `policy_reload_bridge` to bridge `pg_notify` into the
    /// PDP-facing SSE stream.
    pub fn publish_urgent(&self, ev: UrgentEvent) -> usize {
        self.emit(ev)
    }

    /// Stamp `ev` with the next monotonic id, record it in the replay ring, and
    /// broadcast it (S3). The single choke point for every urgent send so ids
    /// are globally ordered and every event is replayable on reconnect. Returns
    /// the number of live receivers notified (a zero-subscriber send is fine).
    fn emit(&self, ev: UrgentEvent) -> usize {
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let seq_ev = SeqEvent { id, event: ev };
        {
            let mut ring = self.replay_ring.lock();
            if ring.len() >= REPLAY_RING_CAP {
                ring.pop_front();
            }
            ring.push_back(seq_ev.clone());
        }
        self.live.send(seq_ev).unwrap_or(0)
    }

    /// The highest event id emitted so far (0 = nothing emitted yet). A fresh
    /// subscriber with no `Last-Event-ID` starts its cursor here so it only
    /// receives events from now on.
    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// Snapshot the replay-ring events with `id > last_id`, oldest-first (S3).
    /// A reconnecting subscriber passes its `Last-Event-ID`; anything still in
    /// the ring that it missed is replayed before it joins the live stream.
    /// Events that have fallen off the ring are NOT returned — that subscriber
    /// re-syncs via the bundle poll instead.
    pub fn replay_since(&self, last_id: u64) -> Vec<SeqEvent> {
        self.replay_ring
            .lock()
            .iter()
            .filter(|se| se.id > last_id)
            .cloned()
            .collect()
    }

    /// Test-only subscriber for the `live` SSE channel. Tests that bypass the
    /// HTTP layer call this to assert the bridge published an event without
    /// standing up an Axum SSE response. Yields [`SeqEvent`]; match on
    /// `.event` for the underlying [`UrgentEvent`].
    pub fn subscribe_live(&self) -> broadcast::Receiver<SeqEvent> {
        self.live.subscribe()
    }

    /// Convenience: publish opaque bundle bytes into `tenant_id`'s slice.
    pub fn publish(
        &self,
        bundle: Bytes,
        poll_interval_secs: u64,
        urgent: bool,
        tenant_id: &str,
    ) -> PolicyManifest {
        let (manifest, event) =
            self.tenant(tenant_id)
                .publish(bundle, poll_interval_secs, urgent, tenant_id);
        self.emit(event);
        manifest
    }

    /// Convenience: publish a structured body into `tenant_id`'s slice.
    pub fn publish_structured(
        &self,
        body: &PolicyBundleBody,
        poll_interval_secs: u64,
        urgent: bool,
        tenant_id: &str,
    ) -> PolicyManifest {
        let (manifest, event) =
            self.tenant(tenant_id)
                .publish_structured(body, poll_interval_secs, urgent, tenant_id);
        self.emit(event);
        manifest
    }
}

fn load_or_generate_key() -> DalekKey {
    if let Ok(hex_str) = std::env::var("AGENTUM_POLICY_PUBLISHER_KEY_HEX") {
        if let Ok(bytes) = hex::decode(hex_str.trim()) {
            if bytes.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes);
                return DalekKey::from_bytes(&seed);
            }
        }
        tracing::warn!(
            target: "agentum::central::policy_dist",
            "AGENTUM_POLICY_PUBLISHER_KEY_HEX present but invalid; generating ephemeral key"
        );
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = DalekKey::from_bytes(&seed);
    let vk = VerifyingKey::from(&key);
    tracing::warn!(
        target: "agentum::central::policy_dist",
        pubkey_hex = %hex::encode(vk.to_bytes()),
        "generated ephemeral policy publisher key — persist via AGENTUM_POLICY_PUBLISHER_KEY_HEX"
    );
    key
}

/// Backwards-compatible alias. PDPC-B1 partitioned the endpoint-plane store
/// per tenant ([`GlobalPolicyStore`] + [`TenantPolicyStore`]); the global
/// handle keeps the name `PolicyStore` so the cross-replica bridges
/// (`publish_urgent` / `subscribe_live`) and the capability tests need no
/// churn. Per-tenant reads/writes go through [`GlobalPolicyStore::tenant`].
pub type PolicyStore = GlobalPolicyStore;

pub fn policy_store(_state: &AppState) -> Arc<GlobalPolicyStore> {
    static STORE: OnceLock<Arc<GlobalPolicyStore>> = OnceLock::new();
    STORE.get_or_init(GlobalPolicyStore::new).clone()
}

// ── TC1: cross-replica fan-out helpers ──────────────────────────────────
//
// Each `publish_urgent(..)` call only reaches subscribers on the *same*
// process. In a multi-replica deployment the originating replica must also
// fire a `pg_notify` so the sibling bridges (`run_agent_lifecycle_bridge` /
// `run_hitl_grant_bridge`) re-broadcast the event into each replica's local
// `PolicyStore.live`. Both helpers are best-effort: a `pg_notify` failure is
// logged at `warn` and swallowed so it never fails the caller's HTTP response.

/// Best-effort `pg_notify` for agent lifecycle events (suspend / activate).
/// Fires `pg_notify(AGENT_LIFECYCLE_CHANNEL, <json>)` so replica B's bridge
/// relays the event into its own `PolicyStore.live` broadcast.
pub async fn emit_agent_lifecycle_notify(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    kind: &str, // "agent_suspended" | "agent_activated"
) {
    use agentum_authz::AGENT_LIFECYCLE_CHANNEL;
    let payload = serde_json::json!({
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "event_kind": kind,
    });
    let json = match serde_json::to_string(&payload) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!(error = %e, "emit_agent_lifecycle_notify: serialize failed");
            return;
        }
    };
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(AGENT_LIFECYCLE_CHANNEL)
        .bind(&json)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            channel = AGENT_LIFECYCLE_CHANNEL,
            "emit_agent_lifecycle_notify: pg_notify failed (best-effort)"
        );
    }
}

/// Best-effort `pg_notify` for HITL grant delivery across replicas.
/// Fires `pg_notify(HITL_GRANT_CHANNEL, <json>)` so replica B's bridge
/// relays the grant into its own `PolicyStore.live` broadcast.
pub async fn emit_hitl_grant_notify(
    pool: &sqlx::AnyPool,
    payload: &agentum_authz::HitlGrantNotifyPayload,
) {
    use agentum_authz::HITL_GRANT_CHANNEL;
    let json = match serde_json::to_string(payload) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!(error = %e, "emit_hitl_grant_notify: serialize failed");
            return;
        }
    };
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(HITL_GRANT_CHANNEL)
        .bind(&json)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            channel = HITL_GRANT_CHANNEL,
            "emit_hitl_grant_notify: pg_notify failed (best-effort)"
        );
    }
}

/// C3-01: best-effort `pg_notify` for HITL DENY delivery across replicas.
/// Fires `pg_notify(HITL_DENY_CHANNEL, <json>)` so replica B's bridge
/// (`run_hitl_deny_bridge`) relays the deny into its own `PolicyStore.live`
/// broadcast as `UrgentEvent::HitlDeny`. Best-effort: a `pg_notify` failure is
/// logged at `warn` and swallowed so it never fails the operator's decide
/// response (the PDP's hold-window timeout remains the fail-CLOSED fallback).
pub async fn emit_hitl_deny_notify(
    pool: &sqlx::AnyPool,
    payload: &agentum_authz::HitlDenyNotifyPayload,
) {
    use agentum_authz::HITL_DENY_CHANNEL;
    let json = match serde_json::to_string(payload) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!(error = %e, "emit_hitl_deny_notify: serialize failed");
            return;
        }
    };
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(HITL_DENY_CHANNEL)
        .bind(&json)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            channel = HITL_DENY_CHANNEL,
            "emit_hitl_deny_notify: pg_notify failed (best-effort)"
        );
    }
}

// ── Handlers ────────────────────────────────────────────────────────────

pub async fn get_manifest(
    State(state): State<Arc<AppState>>,
    Extension(svc): Extension<ServiceIdentity>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // PDPC-B1: the manifest is resolved within the caller's tenant slice so
    // tenant B never reads tenant A's published manifest.
    // PDPC-B2: the tenant comes from the service principal (or the dual-accept
    // legacy operator credential), not a human operator identity.
    let store = policy_store(&state).tenant(&svc.tenant_id);
    let Some(manifest) = store.manifest.read().clone() else {
        return (StatusCode::NOT_FOUND, "no policy published yet").into_response();
    };
    let etag = format!("\"{}\"", manifest.bundle_hash_hex);
    if let Some(inm) = headers.get(header::IF_NONE_MATCH) {
        if inm.to_str().map(|s| s == etag).unwrap_or(false) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            let _ = resp
                .headers_mut()
                .insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
            return resp;
        }
    }
    let mut resp = Json(manifest).into_response();
    let h = resp.headers_mut();
    h.insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=15, must-revalidate"),
    );
    resp
}

pub async fn get_bundle(
    State(state): State<Arc<AppState>>,
    Extension(svc): Extension<ServiceIdentity>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    // PDPC-B1: the content-addressed hash space is partitioned per tenant.
    // A hash that resolves in tenant A's slice is absent from tenant B's,
    // so a cross-tenant `get_bundle(hashA)` returns 404 — closing GR-01.
    // PDPC-B2: the tenant comes from the service principal (or the dual-accept
    // legacy operator credential).
    let store = policy_store(&state).tenant(&svc.tenant_id);
    let Some(bytes) = store.bundles.read().get(&hash).cloned() else {
        return (StatusCode::NOT_FOUND, "unknown bundle hash").into_response();
    };
    let etag = format!("\"{hash}\"");
    let mut resp = (StatusCode::OK, bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.agentum.policy.bundle.v1"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=86400"),
    );
    h.insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
    resp
}

/// Key-shape gates for the bundle-publish routes: a read-only key cannot
/// publish (it is a mutation), and an agent-scoped key cannot publish a
/// tenant-wide bundle. Pure, so it runs before any lookup.
fn bundle_publish_key_guard(op: &OperatorIdentity) -> Result<(), ApiError> {
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    Ok(())
}

/// Authorization for `POST /policy/publish` and
/// `POST /policy/publish_process_rules`.
///
/// Both sign and ship an endpoint bundle to every endpoint in the caller's
/// tenant and (when urgent) trigger an immediate refetch, so they are
/// tenant-wide policy writes: `TenantPolicyManage` (the action that gates the
/// `/tenant/policies/*` write cluster), with the legacy HMAC tenant-admin
/// bridge at `Admin` so admin operator/API keys without `role_grants` rows
/// (the seed scripts) keep working. Viewer/operator keys, platform
/// Support/Auditor, read-only keys and agent-scoped keys are refused (403).
///
/// Errors come back in the handlers' existing `(StatusCode, String)` shape,
/// with the status the crate's `ApiError` mapping assigns (403 for a refusal)
/// and a generic message for server errors so no internals leak.
async fn authorize_bundle_publish(
    state: &AppState,
    op: &OperatorIdentity,
) -> Result<(), (StatusCode, String)> {
    let result = match bundle_publish_key_guard(op) {
        Ok(()) => crate::middleware::scope_access::require_tenant_action(
            state,
            op,
            crate::middleware::scope_access::Action::TenantPolicyManage,
            OperatorRole::Admin,
        )
        .await
        .map_err(ApiError),
        Err(e) => Err(e),
    };
    result.map_err(|e| {
        let message = e.0.to_string();
        let status = e.into_response().status();
        if status.is_server_error() {
            (status, "internal error".to_string())
        } else {
            (status, message)
        }
    })
}

pub async fn publish(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<PublishRequest>,
) -> Result<Json<PublishResponse>, (StatusCode, String)> {
    use base64::prelude::*;
    authorize_bundle_publish(&state, &op).await?;
    let bundle = BASE64_STANDARD
        .decode(req.bundle_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad base64: {e}")))?;
    let bundle = Bytes::from(bundle);
    // PDPC-B1: write into the publisher's tenant slice; the emitted
    // `Policy` SSE event is stamped with `op.tenant_id`.
    let store = policy_store(&state);
    let manifest = store.publish(
        bundle,
        req.poll_interval_secs.unwrap_or(300),
        req.urgent,
        &op.tenant_id,
    );
    Ok(Json(PublishResponse {
        version: manifest.version,
        bundle_hash_hex: manifest.bundle_hash_hex,
    }))
}

/// Publish an updated manifest containing every current
/// `device_process_rules` row as `process_rules`. No per-device
/// scoping on the wire yet; the endpoint applies the full ruleset
/// process-wide. Per-tenant / per-cgroup scoping is deferred.
///
/// This is an admin-API route: MUST be mounted behind
/// `api_key_middleware` (see `admin_router`). Callers are typically
/// operators running `e2e-demo-install.sh` or the central control
/// plane after an API-driven rule edit. Gated by
/// [`authorize_bundle_publish`] (tenant policy-manage; no read-only or
/// agent-scoped keys).
pub async fn publish_process_rules(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<PublishResponse>, (StatusCode, String)> {
    authorize_bundle_publish(&state, &op).await?;
    // PDPC-B1: load only this tenant's process rules + publish into this
    // tenant's slice, so a publish never ships another tenant's
    // process-exec rules.
    let rules = load_all_process_rules(&state.pool, &op.tenant_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("process rules DB load failed: {e}"),
            )
        })?;
    let body = PolicyBundleBody {
        cedar_bundle_b64: None,
        process_rules: rules,
    };
    let store = policy_store(&state);
    let manifest = store.publish_structured(&body, 300, true, &op.tenant_id);
    Ok(Json(PublishResponse {
        version: manifest.version,
        bundle_hash_hex: manifest.bundle_hash_hex,
    }))
}

/// Load every process-rule row from `device_process_rules` + project
/// to the wire type. Empty Vec on an empty table — valid, just means
/// no rules yet. The endpoint treats that as an empty rule set (no
/// kills).
///
/// Exposed at module scope (rather than inside the handler body) so
/// the DB-backed integration test + the e2e-demo-install smoke can
/// share the exact compiled path.
pub async fn load_all_process_rules(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<ProcessRuleWire>, sqlx::Error> {
    // PDPC-B1: filter on `tenant_id` (column added in
    // migrations/176_device_process_rules_tenant_id.sql; existing rows
    // default to SYSTEM_TENANT_ID_STR).
    let rows = sqlx::query(
        "SELECT exe_pattern, argv_pattern, mode, alert_label \
         FROM device_process_rules \
         WHERE tenant_id = $1 \
         ORDER BY created_at",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    use sqlx::Row;
    let rules: Vec<ProcessRuleWire> = rows
        .iter()
        .map(|r| {
            ProcessRuleWire::new(
                r.get::<String, _>("exe_pattern"),
                r.try_get::<String, _>("argv_pattern").ok(),
                r.get::<String, _>("mode"),
                r.try_get::<String, _>("alert_label").ok(),
            )
        })
        .collect();
    Ok(rules)
}

/// GR-01 — the tenant an event belongs to, or `None` if it is global
/// (visible to every tenant's subscribers).
fn event_tenant(ev: &UrgentEvent) -> Option<&str> {
    match ev {
        UrgentEvent::Policy { tenant_id, .. } => tenant_id.as_deref(),
        UrgentEvent::SchemaChanged { tenant_id, .. }
        | UrgentEvent::CapabilityEffectiveSetChanged { tenant_id, .. }
        | UrgentEvent::CapabilitySetInvalidateAllScopes { tenant_id }
        | UrgentEvent::AgentSuspended { tenant_id, .. }
        | UrgentEvent::AgentActivated { tenant_id, .. }
        | UrgentEvent::HitlGrant { tenant_id, .. }
        | UrgentEvent::HitlDeny { tenant_id, .. } => Some(tenant_id.as_str()),
    }
}

/// GR-01 — whether `ev` should be forwarded to a subscriber whose tenant is
/// `caller_tenant`. `see_all` callers receive every tenant's events; everyone
/// else receives only global events (`event_tenant` returns `None`) and events
/// stamped with their own tenant.
fn event_visible_to(ev: &UrgentEvent, caller_tenant: &str, see_all: bool) -> bool {
    see_all
        || match event_tenant(ev) {
            None => true,
            Some(t) => t == caller_tenant,
        }
}

/// Variant → SSE event-type label. Renaming any of these breaks every PDP /
/// SDK subscriber, so the mapping is also pinned by tests.
fn event_label(ev: &UrgentEvent) -> &'static str {
    match ev {
        UrgentEvent::Policy { .. } => "policy",
        UrgentEvent::SchemaChanged { .. } => "schema_changed",
        UrgentEvent::CapabilityEffectiveSetChanged { .. } => "capability_effective_set_changed",
        UrgentEvent::CapabilitySetInvalidateAllScopes { .. } => {
            "capability_set_invalidate_all_scopes"
        }
        UrgentEvent::AgentSuspended { .. } => "agent_suspended",
        UrgentEvent::AgentActivated { .. } => "agent_activated",
        UrgentEvent::HitlGrant { .. } => "hitl_grant",
        UrgentEvent::HitlDeny { .. } => "hitl_deny",
    }
}

/// Build the SSE frame for one id-stamped event, honoring tenant visibility
/// (S3). Returns `None` when the event is not visible to `caller_tenant`. The
/// SSE `data:` body is the bare [`UrgentEvent`] JSON (unchanged wire bytes —
/// clients parse the same shape); the monotonic id rides the SSE `id:` field so
/// a reconnect can resume via `Last-Event-ID`.
fn seq_event_to_sse(se: &SeqEvent, caller_tenant: &str, see_all: bool) -> Option<Event> {
    if !event_visible_to(&se.event, caller_tenant, see_all) {
        return None;
    }
    let label = event_label(&se.event);
    serde_json::to_string(&se.event).ok().map(|json| {
        Event::default()
            .id(se.id.to_string())
            .event(label)
            .data(json)
    })
}

/// Factored out of `live_stream` so unit tests can drive a raw
/// `broadcast::Receiver` through the exact production filter. `lagged`
/// notices are forwarded to all subscribers (they carry no tenant data).
fn filtered_sse_stream(
    rx: broadcast::Receiver<SeqEvent>,
    caller_tenant: String,
    see_all: bool,
) -> impl futures::Stream<Item = Result<Event, Infallible>> {
    BroadcastStream::new(rx).filter_map(move |item| {
        let caller_tenant = caller_tenant.clone();
        async move {
            match item {
                Ok(se) => seq_event_to_sse(&se, &caller_tenant, see_all).map(Ok),
                Err(_) => Some(Ok(Event::default()
                    .event("lagged")
                    .data("subscriber_lagged"))),
            }
        }
    })
}

/// GR-01 — subscribe the caller to the urgent SSE plane, filtered to the
/// caller's tenant.
///
/// See-all semantics: a caller receives ALL tenants' events iff they are a
/// platform operator (SuperAdmin/Support/Auditor — RBAC-03b read widen) **or**
/// their tenant equals [`agentum_core::SYSTEM_TENANT_ID_STR`] (legacy YAML/HMAC
/// operator keys coerce to the system tenant by design and are platform-level
/// credentials).
/// Everyone else receives only global events (`Policy { tenant_id: None }`)
/// and events stamped with their own tenant. `lagged` notices are forwarded
/// to everyone (no tenant data).
pub async fn live_stream(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let store = policy_store(&state);
    // Subscribe BEFORE snapshotting the replay ring so no event can slip
    // through the gap (an event emitted between snapshot and subscribe would
    // otherwise be lost). The cost is that an event in both the ring snapshot
    // and the live buffer is delivered twice — harmless: every UrgentEvent is
    // idempotent on the PDP and carries the same SSE id, so the client's
    // Last-Event-ID cursor de-dupes it.
    let rx = store.live.subscribe();
    // RBAC-03b read widen: platform operators (SuperAdmin/Support/Auditor) see
    // all tenants' policy-stream events; legacy system-tenant keys keep see-all.
    let see_all = op.can_read_all_tenants() || op.tenant_id == agentum_core::SYSTEM_TENANT_ID_STR;

    // S3 — resume-on-reconnect: if the client sends `Last-Event-ID`, replay the
    // events it missed (still in the ring, tenant-filtered) BEFORE joining the
    // live stream. A gap larger than the ring falls back to the bundle poll.
    let last_id: Option<u64> = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let replay: Vec<Result<Event, Infallible>> = last_id
        .map(|lid| store.replay_since(lid))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|se| seq_event_to_sse(&se, &op.tenant_id, see_all).map(Ok))
        .collect();
    if !replay.is_empty() {
        metrics::counter!("agentum_policy_sse_replayed_total").increment(replay.len() as u64);
    }

    let live = filtered_sse_stream(rx, op.tenant_id.clone(), see_all);
    let stream = futures::stream::iter(replay).chain(live);
    let sse = Sse::new(Box::pin(stream)).keep_alive(KeepAlive::default());
    let mut response = sse.into_response();
    // Prevent intermediary proxies from coalescing or caching SSE
    // frames. Mirrors the pattern at `routes/schema.rs::schema_stream`.
    response
        .headers_mut()
        .insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    response
        .headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    response
}

/// Operator-authed policy SSE — mounted inside `api_routes()` behind
/// `api_key_middleware` so the console/BFF subscribe with an operator key.
///
/// GR-01 — `/policy/stream` is tenant-filtered: each subscriber receives only
/// global events plus events stamped with its own tenant. SuperAdmin callers
/// and callers on [`agentum_core::SYSTEM_TENANT_ID_STR`] see all tenants'
/// events (platform-level credentials). See [`live_stream`].
///
/// PDPC-B2 — `get_manifest`/`get_bundle` were moved OUT of this router into
/// [`service_pull_router`] (behind `service_auth_middleware`). `live_stream`
/// stays here, operator-authed, because the console SSE depends on it.
pub fn public_router() -> Router<Arc<AppState>> {
    Router::new().route("/policy/stream", get(live_stream))
}

/// PDPC-B2 — service-principal bundle/manifest pull. Mounted directly in
/// `build_router()` behind `service_auth_middleware` (mirroring
/// `hitl::service_router`), NOT inside `api_routes()` / `api_key_middleware`.
///
/// Only PDP / R22 / gateway / endpoint pullers (service credentials) — plus the
/// dual-accept legacy operator credential during the rollout window — may pull.
/// A human Viewer-role operator key can no longer read the bundle once the
/// dual-accept window closes (PDPC-B6).
///
/// Integrity: bundles are Ed25519-signed and blake3-verified by Shield.
/// Confidentiality: Cedar rules and process block-lists must not be
/// world-readable, which is the whole reason this is service-scoped.
pub fn service_pull_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/policy/manifest", get(get_manifest))
        .route("/policy/bundle/:hash", get(get_bundle))
}

/// Admin policy write. Must be mounted behind `api_key_middleware`. Each
/// handler authorizes itself via [`authorize_bundle_publish`].
pub fn admin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/policy/publish", post(publish))
        .route("/policy/publish_process_rules", post(publish_process_rules))
}

// ── Standalone routers (test + alt-mount, PolicyStore-stated) ──────────

/// Same endpoints as [`public_router`] but wired directly against a
/// `PolicyStore` — used by integration tests that don't want to bring up
/// the full `AppState` stack. No SSE: the broadcast channel is still
/// exercised by unit tests and is unnecessary for puller e2e.
pub fn public_router_standalone() -> Router<Arc<PolicyStore>> {
    Router::new()
        .route("/policy/manifest", get(get_manifest_bare))
        .route("/policy/bundle/:hash", get(get_bundle_bare))
}

/// Admin-write counterpart to [`public_router_standalone`].
pub fn admin_router_standalone() -> Router<Arc<PolicyStore>> {
    Router::new()
        .route("/policy/publish", post(publish_bare))
        .route(
            "/policy/publish_process_rules",
            post(publish_process_rules_bare),
        )
}

/// Fixed tenant the standalone (`_bare`) test routers operate within.
/// These routers carry no auth middleware (and therefore no
/// `OperatorIdentity`), so they pin a single tenant slice — sufficient for
/// the puller / process-rules e2e tests that only exercise one tenant.
const STANDALONE_TEST_TENANT: &str = agentum_core::SYSTEM_TENANT_ID_STR;

/// Publish a wire-supplied `Vec<ProcessRuleWire>` directly
/// through the signed pipeline. Used by integration tests that don't
/// bring up `AppState` + the DB backing.
async fn publish_process_rules_bare(
    State(store): State<Arc<PolicyStore>>,
    Json(rules): Json<Vec<ProcessRuleWire>>,
) -> Result<Json<PublishResponse>, (StatusCode, String)> {
    let body = PolicyBundleBody {
        cedar_bundle_b64: None,
        process_rules: rules,
    };
    let manifest = store.publish_structured(&body, 300, true, STANDALONE_TEST_TENANT);
    Ok(Json(PublishResponse {
        version: manifest.version,
        bundle_hash_hex: manifest.bundle_hash_hex,
    }))
}

async fn get_manifest_bare(
    State(store): State<Arc<PolicyStore>>,
    headers: HeaderMap,
) -> axum::response::Response {
    let tenant_store = store.tenant(STANDALONE_TEST_TENANT);
    let Some(manifest) = tenant_store.manifest.read().clone() else {
        return (StatusCode::NOT_FOUND, "no policy published yet").into_response();
    };
    let etag = format!("\"{}\"", manifest.bundle_hash_hex);
    if let Some(inm) = headers.get(header::IF_NONE_MATCH) {
        if inm.to_str().map(|s| s == etag).unwrap_or(false) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            let _ = resp
                .headers_mut()
                .insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
            return resp;
        }
    }
    let mut resp = Json(manifest).into_response();
    let h = resp.headers_mut();
    h.insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=15, must-revalidate"),
    );
    resp
}

async fn get_bundle_bare(
    State(store): State<Arc<PolicyStore>>,
    Path(hash): Path<String>,
) -> axum::response::Response {
    let tenant_store = store.tenant(STANDALONE_TEST_TENANT);
    let Some(bytes) = tenant_store.bundles.read().get(&hash).cloned() else {
        return (StatusCode::NOT_FOUND, "unknown bundle hash").into_response();
    };
    let etag = format!("\"{hash}\"");
    let mut resp = (StatusCode::OK, bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.agentum.policy.bundle.v1"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    h.insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
    resp
}

async fn publish_bare(
    State(store): State<Arc<PolicyStore>>,
    Json(req): Json<PublishRequest>,
) -> Result<Json<PublishResponse>, (StatusCode, String)> {
    use base64::prelude::*;
    let bundle = BASE64_STANDARD
        .decode(req.bundle_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad base64: {e}")))?;
    let bundle = Bytes::from(bundle);
    let manifest = store.publish(
        bundle,
        req.poll_interval_secs.unwrap_or(300),
        req.urgent,
        STANDALONE_TEST_TENANT,
    );
    Ok(Json(PublishResponse {
        version: manifest.version,
        bundle_hash_hex: manifest.bundle_hash_hex,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "tenant-test";

    #[test]
    fn publish_then_manifest_matches_hash() {
        let store = GlobalPolicyStore::new();
        let bundle = Bytes::from_static(b"fake cedar bundle contents");
        let m = store.publish(bundle.clone(), 300, false, T);
        assert_eq!(m.version, 1);
        assert_eq!(
            m.bundle_hash_hex,
            hex::encode(blake3::hash(&bundle).as_bytes())
        );
        assert!(store
            .tenant(T)
            .bundles
            .read()
            .contains_key(&m.bundle_hash_hex));
    }

    #[test]
    fn manifest_signature_verifies() {
        let store = GlobalPolicyStore::new();
        let bundle = Bytes::from_static(b"payload");
        let m = store.publish(bundle, 300, false, T);

        let pk_bytes: [u8; 32] = hex::decode(&m.publisher_pubkey_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: [u8; 64] = hex::decode(&m.signature_hex).unwrap().try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let mut msg = Vec::new();
        msg.extend_from_slice(&m.version.to_be_bytes());
        msg.extend_from_slice(&hex::decode(&m.bundle_hash_hex).unwrap());
        msg.extend_from_slice(&m.poll_interval_secs.to_be_bytes());
        msg.extend_from_slice(&m.published_at_unix.to_be_bytes());
        assert!(vk.verify_strict(&msg, &sig).is_ok());
    }

    #[test]
    fn publish_increments_version() {
        let store = GlobalPolicyStore::new();
        let m1 = store.publish(Bytes::from_static(b"a"), 300, false, T);
        let m2 = store.publish(Bytes::from_static(b"b"), 300, false, T);
        assert_eq!(m2.version, m1.version + 1);
        assert_ne!(m1.bundle_hash_hex, m2.bundle_hash_hex);
    }

    #[test]
    fn per_tenant_hash_space_isolates_bundles() {
        // PDPC-B1 / GR-01: a bundle published under tenant A is NOT
        // resolvable from tenant B's slice, even with the exact hash.
        let store = GlobalPolicyStore::new();
        let m = store.publish(
            Bytes::from_static(b"tenant-a-secret"),
            300,
            false,
            "tenant-A",
        );
        assert!(store
            .tenant("tenant-A")
            .bundles
            .read()
            .contains_key(&m.bundle_hash_hex));
        assert!(
            !store
                .tenant("tenant-B")
                .bundles
                .read()
                .contains_key(&m.bundle_hash_hex),
            "tenant B must not see tenant A's bundle"
        );
        // And tenant B starts with no manifest of its own.
        assert!(store.tenant("tenant-B").manifest.read().is_none());
    }

    #[test]
    fn urgent_flag_broadcasts_with_tenant_id() {
        let store = GlobalPolicyStore::new();
        let mut rx = store.subscribe_live();
        store.publish(Bytes::from_static(b"x"), 300, true, T);
        let ev = rx.try_recv().unwrap();
        match ev.event {
            UrgentEvent::Policy {
                reason, tenant_id, ..
            } => {
                assert_eq!(reason, "urgent");
                // PDPC-B1: the policy-ready signal is now tenant-scoped.
                assert_eq!(tenant_id.as_deref(), Some(T));
            }
            other => panic!("expected UrgentEvent::Policy, got {other:?}"),
        }
    }

    // ── structured bundle body + process rules ────────────────

    #[test]
    fn policy_bundle_body_roundtrip_with_process_rules() {
        let body = PolicyBundleBody {
            cedar_bundle_b64: Some("AAA=".to_string()),
            process_rules: vec![
                ProcessRuleWire::new(
                    "*/bash",
                    Some("pwd".into()),
                    "block",
                    Some("codex_shell_pwd".into()),
                ),
                ProcessRuleWire::new("*/nc", None, "block_and_alert", Some("exfil_nc".into())),
            ],
        };
        let bytes = serde_json::to_vec(&body).unwrap();
        let back: PolicyBundleBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back.cedar_bundle_b64.as_deref(), Some("AAA="));
        assert_eq!(back.process_rules.len(), 2);
        assert_eq!(back.process_rules[0].exe_pattern, "*/bash");
        assert_eq!(back.process_rules[1].mode, "block_and_alert");
    }

    #[test]
    fn older_bundle_without_process_rules_deserializes() {
        // An older central ships a bundle body that omits
        // the `process_rules` field entirely. Must deserialize
        // cleanly into an empty Vec so endpoints don't reject
        // older bundles.
        let older_body = r#"{"cedar_bundle_b64":"AAA="}"#;
        let body: PolicyBundleBody = serde_json::from_str(older_body).unwrap();
        assert!(body.process_rules.is_empty());
        assert_eq!(body.cedar_bundle_b64.as_deref(), Some("AAA="));
    }

    #[test]
    fn process_rules_only_bundle_body_roundtrips() {
        // A publisher that ships ONLY process rules (no cedar
        // archive). The body's `cedar_bundle_b64` is None and must
        // serialize without the key present.
        let body = PolicyBundleBody {
            cedar_bundle_b64: None,
            process_rules: vec![ProcessRuleWire::new("*/bash", None, "warn", None)],
        };
        let bytes = serde_json::to_vec(&body).unwrap();
        let s = String::from_utf8_lossy(&bytes);
        assert!(!s.contains("cedar_bundle_b64"));
        assert!(s.contains("process_rules"));
    }

    #[test]
    fn publish_structured_produces_manifest_over_json_body() {
        let store = GlobalPolicyStore::new();
        let body = PolicyBundleBody {
            cedar_bundle_b64: None,
            process_rules: vec![ProcessRuleWire::new(
                "*/bash",
                Some("pwd".into()),
                "block",
                None,
            )],
        };
        let m = store.publish_structured(&body, 300, false, T);
        // The stored bundle bytes hash to the manifest's hash — same
        // invariant as the opaque-bundle path.
        let stored = store
            .tenant(T)
            .bundles
            .read()
            .get(&m.bundle_hash_hex)
            .cloned();
        let stored_bytes = stored.expect("bundle stored after publish_structured");
        let actual_hash = hex::encode(blake3::hash(&stored_bytes).as_bytes());
        assert_eq!(actual_hash, m.bundle_hash_hex);

        // The stored bytes round-trip to the same body.
        let back: PolicyBundleBody = serde_json::from_slice(&stored_bytes).unwrap();
        assert_eq!(back.process_rules.len(), 1);
        assert_eq!(back.process_rules[0].exe_pattern, "*/bash");
    }

    #[test]
    fn publish_structured_signature_verifies() {
        // Publishing a structured body produces a manifest whose
        // signature verifies under the publisher's pubkey, identical
        // to the opaque-bytes path.
        let store = GlobalPolicyStore::new();
        let body = PolicyBundleBody {
            cedar_bundle_b64: None,
            process_rules: vec![ProcessRuleWire::new("*/bash", None, "warn", None)],
        };
        let m = store.publish_structured(&body, 300, false, T);

        let pk_bytes: [u8; 32] = hex::decode(&m.publisher_pubkey_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: [u8; 64] = hex::decode(&m.signature_hex).unwrap().try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let mut msg = Vec::new();
        msg.extend_from_slice(&m.version.to_be_bytes());
        msg.extend_from_slice(&hex::decode(&m.bundle_hash_hex).unwrap());
        msg.extend_from_slice(&m.poll_interval_secs.to_be_bytes());
        msg.extend_from_slice(&m.published_at_unix.to_be_bytes());
        assert!(vk.verify_strict(&msg, &sig).is_ok());
    }

    // ── W01a: AgentSuspended SSE variant ──────────────────────

    #[test]
    fn agent_suspended_serializes_with_kind_and_ids() {
        // The wire shape MUST carry `kind: "agent_suspended"` +
        // `tenant_id` + `agent_id` so PDP subscribers can dispatch
        // on the kind discriminator and blocklist the right agent
        // without parsing the bundle body.
        let ev = UrgentEvent::AgentSuspended {
            tenant_id: "tenant-abc".to_string(),
            agent_id: "agent-xyz".to_string(),
        };
        let json = serde_json::to_value(&ev).expect("serialize AgentSuspended");
        assert_eq!(json["kind"], "agent_suspended");
        assert_eq!(json["tenant_id"], "tenant-abc");
        assert_eq!(json["agent_id"], "agent-xyz");
    }

    #[test]
    fn publish_urgent_fans_out_agent_suspended() {
        // `publish_urgent(AgentSuspended { .. })` reaches every
        // subscriber on the live broadcast channel — the same
        // mechanism that backs `/policy/stream`.
        let store = PolicyStore::new();
        let mut rx = store.subscribe_live();
        let _ = store.publish_urgent(UrgentEvent::AgentSuspended {
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
        });
        let ev = rx.try_recv().expect("AgentSuspended delivered");
        match ev.event {
            UrgentEvent::AgentSuspended {
                tenant_id,
                agent_id,
            } => {
                assert_eq!(tenant_id, "t1");
                assert_eq!(agent_id, "a1");
            }
            other => panic!("expected AgentSuspended, got {other:?}"),
        }
    }

    #[test]
    fn agent_suspended_coexists_with_policy_event() {
        // W01a is additive: a caller that emits BOTH the legacy
        // `Policy { reason: "cedar_reload" }` and the new
        // `AgentSuspended` (the actual suspend/quarantine/kill
        // pattern) must deliver BOTH to a single subscriber.
        let store = PolicyStore::new();
        let mut rx = store.subscribe_live();
        let _ = store.publish_urgent(UrgentEvent::Policy {
            version: 0,
            bundle_hash_hex: String::new(),
            reason: "cedar_reload",
            tenant_id: None,
        });
        let _ = store.publish_urgent(UrgentEvent::AgentSuspended {
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
        });

        let first = rx.try_recv().expect("first event delivered");
        let second = rx.try_recv().expect("second event delivered");

        let saw_policy = matches!(
            &first.event,
            UrgentEvent::Policy { reason, .. } if *reason == "cedar_reload"
        ) || matches!(
            &second.event,
            UrgentEvent::Policy { reason, .. } if *reason == "cedar_reload"
        );
        let saw_suspended = matches!(
            &first.event,
            UrgentEvent::AgentSuspended { tenant_id, agent_id }
                if tenant_id == "t1" && agent_id == "a1"
        ) || matches!(
            &second.event,
            UrgentEvent::AgentSuspended { tenant_id, agent_id }
                if tenant_id == "t1" && agent_id == "a1"
        );
        assert!(
            saw_policy,
            "expected Policy/cedar_reload, got {first:?} + {second:?}"
        );
        assert!(
            saw_suspended,
            "expected AgentSuspended, got {first:?} + {second:?}"
        );
    }

    #[test]
    fn agent_suspended_label_matches_kebab_snake_convention() {
        // Lock the SSE event-type label string. Once shipped,
        // renaming this label breaks every PDP subscriber.
        // Compile-time guard: the match arm in `live_stream` is
        // exhaustive, so the only way to reach this assertion is
        // with the agreed-upon label.
        let ev = UrgentEvent::AgentSuspended {
            tenant_id: "t".into(),
            agent_id: "a".into(),
        };
        // Snake-case to match the existing siblings (`policy`,
        // `schema_changed`, `capability_effective_set_changed`).
        let label = event_label(&ev);
        assert_eq!(label, "agent_suspended");
    }

    // ── GR-09 / GR-07: AgentActivated + HitlGrant SSE variants ─

    #[test]
    fn agent_activated_serializes_with_kind_and_ids() {
        let ev = UrgentEvent::AgentActivated {
            tenant_id: "tenant-abc".to_string(),
            agent_id: "agent-xyz".to_string(),
        };
        let json = serde_json::to_value(&ev).expect("serialize AgentActivated");
        assert_eq!(json["kind"], "agent_activated");
        assert_eq!(json["tenant_id"], "tenant-abc");
        assert_eq!(json["agent_id"], "agent-xyz");
    }

    #[test]
    fn agent_activated_label_matches_convention() {
        let ev = UrgentEvent::AgentActivated {
            tenant_id: "t".into(),
            agent_id: "a".into(),
        };
        assert_eq!(event_label(&ev), "agent_activated");
    }

    #[test]
    fn hitl_grant_serializes_full_wire_shape() {
        let ev = UrgentEvent::HitlGrant {
            tenant_id: "tenant-abc".to_string(),
            agent_id: "agent-xyz".to_string(),
            tool: "bash".to_string(),
            args_hash: "deadbeef".to_string(),
            granted_by: "operator@example.com".to_string(),
            expires_at: "2026-06-12T00:00:00+00:00".to_string(),
            request_id: "req-1".to_string(),
        };
        let json = serde_json::to_value(&ev).expect("serialize HitlGrant");
        assert_eq!(json["kind"], "hitl_grant");
        assert_eq!(json["tenant_id"], "tenant-abc");
        assert_eq!(json["agent_id"], "agent-xyz");
        assert_eq!(json["tool"], "bash");
        assert_eq!(json["args_hash"], "deadbeef");
        assert_eq!(json["granted_by"], "operator@example.com");
        assert_eq!(json["expires_at"], "2026-06-12T00:00:00+00:00");
        assert_eq!(json["request_id"], "req-1");
    }

    #[test]
    fn hitl_grant_label_matches_convention() {
        let ev = UrgentEvent::HitlGrant {
            tenant_id: "t".into(),
            agent_id: "a".into(),
            tool: "bash".into(),
            args_hash: "h".into(),
            granted_by: "op".into(),
            expires_at: "2026-06-12T00:00:00+00:00".into(),
            request_id: "r".into(),
        };
        assert_eq!(event_label(&ev), "hitl_grant");
    }

    /// C3-01: the deny event serializes with `kind: "hitl_deny"`, carries the
    /// release key fields, and `event_label` returns the matching SSE label the
    /// PDP subscriber gates on. Renaming either breaks the cross-crate contract.
    #[test]
    fn hitl_deny_serializes_and_labels() {
        let ev = UrgentEvent::HitlDeny {
            tenant_id: "tenant-abc".to_string(),
            agent_id: "agent-xyz".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: "deadbeef".to_string(),
            request_id: "req-1".to_string(),
        };
        assert_eq!(event_label(&ev), "hitl_deny");
        let json = serde_json::to_value(&ev).expect("serialize HitlDeny");
        assert_eq!(json["kind"], "hitl_deny");
        assert_eq!(json["tenant_id"], "tenant-abc");
        assert_eq!(json["agent_id"], "agent-xyz");
        assert_eq!(json["tool"], "chat.completion");
        assert_eq!(json["args_hash"], "deadbeef");
        assert_eq!(json["request_id"], "req-1");
    }

    /// C3-01: GR-01 tenant-scoping — the deny event is stamped with its tenant
    /// and is NOT visible to a foreign tenant's subscriber (never broadcast
    /// cross-tenant).
    #[test]
    fn hitl_deny_is_tenant_scoped() {
        let ev = UrgentEvent::HitlDeny {
            tenant_id: "acme".to_string(),
            agent_id: "a".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: "h".to_string(),
            request_id: "r".to_string(),
        };
        assert_eq!(event_tenant(&ev), Some("acme"));
        assert!(event_visible_to(&ev, "acme", false));
        assert!(!event_visible_to(&ev, "other", false));
        // see_all subscribers still receive it.
        assert!(event_visible_to(&ev, "other", true));
    }

    #[test]
    fn publish_urgent_fans_out_hitl_grant_and_activated() {
        let store = PolicyStore::new();
        let mut rx = store.subscribe_live();
        let _ = store.publish_urgent(UrgentEvent::AgentActivated {
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
        });
        let _ = store.publish_urgent(UrgentEvent::HitlGrant {
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            tool: "bash".into(),
            args_hash: "h".into(),
            granted_by: "op".into(),
            expires_at: "2026-06-12T00:00:00+00:00".into(),
            request_id: "r".into(),
        });
        let first = rx.try_recv().expect("AgentActivated delivered");
        assert!(matches!(first.event, UrgentEvent::AgentActivated { .. }));
        let second = rx.try_recv().expect("HitlGrant delivered");
        assert!(matches!(second.event, UrgentEvent::HitlGrant { .. }));
    }

    // ── S3: monotonic event id + Last-Event-ID replay ─────────

    #[test]
    fn events_get_monotonic_ids_and_replay_since_returns_only_the_gap() {
        let store = GlobalPolicyStore::new();
        assert_eq!(store.current_seq(), 0, "no events emitted yet");

        // Emit three urgent events; ids must be 1,2,3 (monotonic from 1).
        for i in 0..3 {
            let _ = store.publish_urgent(UrgentEvent::AgentSuspended {
                tenant_id: "t1".into(),
                agent_id: format!("a{i}"),
            });
        }
        assert_eq!(store.current_seq(), 3);

        // A subscriber that last saw id=1 replays exactly the events after it.
        let missed = store.replay_since(1);
        assert_eq!(missed.len(), 2, "events 2 and 3 are the gap");
        assert_eq!(missed[0].id, 2);
        assert_eq!(missed[1].id, 3);
        assert!(missed.iter().all(|se| se.id > 1));

        // A fully-caught-up subscriber (last id == head) replays nothing.
        assert!(store.replay_since(3).is_empty());
        // A brand-new subscriber (Last-Event-ID absent → cursor 0) would replay
        // everything still in the ring.
        assert_eq!(store.replay_since(0).len(), 3);
    }

    #[test]
    fn replay_ring_is_bounded_and_drops_oldest() {
        let store = GlobalPolicyStore::new();
        // Emit one more than the ring capacity; the oldest must fall off.
        for i in 0..(REPLAY_RING_CAP + 5) {
            let _ = store.publish_urgent(UrgentEvent::AgentSuspended {
                tenant_id: "t1".into(),
                agent_id: format!("a{i}"),
            });
        }
        // Everything is still counted by the monotonic seq...
        assert_eq!(store.current_seq() as usize, REPLAY_RING_CAP + 5);
        // ...but the ring holds at most CAP, and the earliest 5 ids are gone.
        let all = store.replay_since(0);
        assert_eq!(all.len(), REPLAY_RING_CAP);
        assert_eq!(all.first().unwrap().id, 6, "ids 1..=5 fell off the ring");
    }

    // ── GR-01: tenant-scoped SSE filtering ────────────────────

    use tokio::sync::broadcast as bcast;

    fn suspend(tenant: &str, agent: &str) -> UrgentEvent {
        UrgentEvent::AgentSuspended {
            tenant_id: tenant.into(),
            agent_id: agent.into(),
        }
    }

    /// Count items emitted by `filtered_sse_stream` for a fully-controlled
    /// channel. Dropping `tx` ends the `BroadcastStream`, so `collect()`
    /// terminates deterministically. Axum's `Event` exposes no field
    /// getters, hence count-based assertions.
    async fn count_filtered(events: Vec<UrgentEvent>, caller: &str, see_all: bool) -> usize {
        let (tx, rx) = bcast::channel::<SeqEvent>(16);
        for (i, ev) in events.into_iter().enumerate() {
            let _ = tx.send(SeqEvent {
                id: (i as u64) + 1,
                event: ev,
            });
        }
        drop(tx);
        let stream = filtered_sse_stream(rx, caller.to_string(), see_all);
        stream.collect::<Vec<_>>().await.len()
    }

    #[tokio::test]
    async fn filtered_stream_drops_foreign_tenant_suspend() {
        let n = count_filtered(
            vec![suspend("t-B", "agent-b"), suspend("t-A", "agent-a")],
            "t-A",
            false,
        )
        .await;
        assert_eq!(n, 1, "only the t-A event passes for a t-A caller");
    }

    #[tokio::test]
    async fn filtered_stream_passes_same_tenant_suspend() {
        let n = count_filtered(vec![suspend("t-A", "agent-a")], "t-A", false).await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn filtered_stream_see_all_receives_both_tenants() {
        let n = count_filtered(
            vec![suspend("t-B", "agent-b"), suspend("t-A", "agent-a")],
            "t-A",
            true,
        )
        .await;
        assert_eq!(n, 2, "see_all forwards every tenant's event");
    }

    #[test]
    fn event_visible_to_global_policy_event_reaches_all() {
        let global = UrgentEvent::Policy {
            version: 1,
            bundle_hash_hex: "h".into(),
            reason: "new_version",
            tenant_id: None,
        };
        assert!(event_visible_to(&global, "t-A", false));
        assert!(event_visible_to(&global, "t-B", false));

        let scoped = UrgentEvent::Policy {
            version: 1,
            bundle_hash_hex: "h".into(),
            reason: "cedar_reload",
            tenant_id: Some("t-B".into()),
        };
        assert!(!event_visible_to(&scoped, "t-A", false));
        assert!(event_visible_to(&scoped, "t-B", false));
    }

    #[test]
    fn event_visible_to_system_tenant_and_superadmin() {
        use crate::middleware::OperatorRole;

        // Compute `see_all` exactly as `live_stream` does.
        let see_all = |role: OperatorRole, tenant: &str| {
            role.is_super_admin() || tenant == agentum_core::SYSTEM_TENANT_ID_STR
        };

        // SuperAdmin on an ordinary tenant sees all.
        assert!(see_all(OperatorRole::SuperAdmin, "t-A"));
        // System-tenant operator sees all.
        assert!(see_all(
            OperatorRole::Operator,
            agentum_core::SYSTEM_TENANT_ID_STR
        ));
        // Ordinary operator on an ordinary tenant does NOT.
        assert!(!see_all(OperatorRole::Operator, "t-A"));

        // And the visibility predicate honours it: a foreign-tenant event is
        // visible only when see_all is true.
        let foreign = suspend("t-B", "agent-b");
        assert!(!event_visible_to(&foreign, "t-A", false));
        assert!(event_visible_to(&foreign, "t-A", true));
    }

    #[test]
    fn global_policy_event_omits_tenant_id_on_the_wire() {
        // Wire-compat lock: `Policy { tenant_id: None }` must serialise
        // without the `tenant_id` key at all (today's exact bytes).
        let ev = UrgentEvent::Policy {
            version: 7,
            bundle_hash_hex: "abc".into(),
            reason: "new_version",
            tenant_id: None,
        };
        let json = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(json["kind"], "policy");
        assert!(
            json.get("tenant_id").is_none(),
            "global Policy event must omit tenant_id: {json}"
        );
    }

    #[test]
    fn scoped_events_serialize_tenant_id() {
        let policy = UrgentEvent::Policy {
            version: 1,
            bundle_hash_hex: "h".into(),
            reason: "cedar_reload",
            tenant_id: Some("acme".into()),
        };
        assert_eq!(
            serde_json::to_value(&policy).expect("ser")["tenant_id"],
            "acme"
        );

        let schema = UrgentEvent::SchemaChanged {
            tenant_id: "acme".into(),
            schema_version: 3,
            schema_hash: "sh".into(),
        };
        assert_eq!(
            serde_json::to_value(&schema).expect("ser")["tenant_id"],
            "acme"
        );

        let cap = UrgentEvent::CapabilityEffectiveSetChanged {
            tenant_id: "acme".into(),
            scope_value: "project:p".into(),
            capability_set_hash: "ch".into(),
        };
        assert_eq!(
            serde_json::to_value(&cap).expect("ser")["tenant_id"],
            "acme"
        );

        let invalidate = UrgentEvent::CapabilitySetInvalidateAllScopes {
            tenant_id: "acme".into(),
        };
        assert_eq!(
            serde_json::to_value(&invalidate).expect("ser")["tenant_id"],
            "acme"
        );
    }

    // ── Bundle publish authorization ───────────────────────────────────────

    fn publish_op(
        role: OperatorRole,
        agent_scope: Option<&str>,
        scope_features: Option<Vec<String>>,
    ) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.com".to_string(),
            role,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: T.to_string(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features,
        }
    }

    #[test]
    fn bundle_publish_refuses_agent_scoped_and_read_only_keys() {
        // Even an admin-role key is refused when it is agent-scoped or
        // read-only: publishing ships a tenant-wide signed bundle.
        let scoped = publish_op(OperatorRole::Admin, Some("agent-1"), None);
        assert!(bundle_publish_key_guard(&scoped).is_err());
        let read_only = publish_op(
            OperatorRole::Admin,
            None,
            Some(vec!["read_only".to_string()]),
        );
        assert!(bundle_publish_key_guard(&read_only).is_err());
        let admin = publish_op(OperatorRole::Admin, None, None);
        assert!(bundle_publish_key_guard(&admin).is_ok());
    }

    /// The bug: neither publish handler checked a role, so a viewer or
    /// read-only key could publish an arbitrary signed endpoint bundle and
    /// trigger an urgent refetch. Both now authorize BEFORE touching the
    /// store, with the tenant policy-manage action at an `Admin` legacy floor.
    #[test]
    fn both_publish_handlers_authorize_before_publishing() {
        let src = include_str!("policy_distribution.rs");
        for (handler, publish_call) in [
            ("pub async fn publish(", "store.publish("),
            (
                "pub async fn publish_process_rules(",
                "store.publish_structured(",
            ),
        ] {
            let start = src.find(handler).expect("handler present");
            let body = &src[start..];
            let body = &body[..body.find("\n}\n").expect("end of handler")];
            let auth = body
                .find("authorize_bundle_publish(&state, &op)")
                .unwrap_or_else(|| panic!("{handler} must call authorize_bundle_publish"));
            let publish = body.find(publish_call).expect("publish call");
            assert!(auth < publish, "{handler}: authorize before publish");
        }
        let start = src
            .find("async fn authorize_bundle_publish(")
            .expect("authorize_bundle_publish present");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of authorize_bundle_publish")];
        assert!(body.contains("bundle_publish_key_guard(op)"));
        assert!(body.contains("Action::TenantPolicyManage"));
        assert!(body.contains("OperatorRole::Admin"));
    }

    #[test]
    fn tenant_policy_manage_is_not_granted_to_read_or_operator_roles() {
        use crate::middleware::scope_access::{resolve_actions_for_role, Action};
        use agentum_core::models::role_grant::Role;
        for role in [
            Role::TenantViewer,
            Role::TenantOperator,
            Role::TenantAuditor,
        ] {
            assert!(
                !resolve_actions_for_role(role).contains(&Action::TenantPolicyManage),
                "{role:?} must not publish bundles"
            );
        }
        for role in [Role::TenantAdmin, Role::TenantOwner] {
            assert!(resolve_actions_for_role(role).contains(&Action::TenantPolicyManage));
        }
    }
}
