//! CLI and environment variable configuration for the PDP sidecar.
//!
//! All flags can be set via environment variables — useful for container
//! deployments where injecting env vars is simpler than rewriting argv.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Default Unix-domain socket path for the PDP listener.
pub const DEFAULT_UDS_PATH: &str = "/run/agentum/pdp.sock";

/// Resolved listener transport. UDS is the safe-by-default; TCP is opt-in via
/// `PDP_ALLOW_TCP=1`.
#[derive(Debug, Clone)]
pub enum ListenConfig {
    /// Unix-domain socket. Peer-credential validation gates the authed routes.
    Unix {
        path: PathBuf,
        /// uids permitted by `peer_cred_middleware`. Defaults to the PDP's own
        /// uid (`libc::getuid()`). Override via `PDP_ALLOWED_UIDS=1000,65532`.
        allowed_uids: Vec<u32>,
    },
    /// TCP loopback (or operator-supplied bind). The service-token
    /// middleware gates the authed routes.
    Tcp { addr: SocketAddr },
}

/// Agentum local PDP sidecar.
///
/// Syncs Cedar policies from the Agentum gateway API and evaluates them
/// in-process to serve fast local authorization decisions without
/// round-trips to the remote gateway.
#[derive(Debug, Clone, Parser)]
#[command(name = "agentum-pdp", version, about)]
pub struct Config {
    /// Agentum gateway base URL.
    #[arg(long, env = "AGENTUM_URL", default_value = "http://localhost:7071")]
    pub gateway_url: String,

    /// Agent UUID to fetch and evaluate policies for.
    #[arg(long, env = "AGENTUM_AGENT_ID")]
    pub agent_id: String,

    /// Operator email used in the X-Agentum-Operator HMAC header.
    #[arg(long, env = "AGENTUM_OPERATOR_EMAIL")]
    pub operator_email: String,

    /// Operator role embedded in the HMAC header.
    ///
    /// Defaults to `operator` because the central HITL service endpoint
    /// (`POST /hitl/service/*`) requires `Operator` role — the R22 proxy
    /// plane cannot create approval requests with a lower role
    /// (GAP-DEPLOY-ROLE). A `viewer` default silently broke HITL on every
    /// out-of-the-box install.
    #[arg(long, env = "AGENTUM_OPERATOR_ROLE", default_value = "operator")]
    pub operator_role: String,

    /// Operator tenant UUID embedded in the HMAC header.
    #[arg(
        long,
        env = "AGENTUM_OPERATOR_TENANT",
        default_value = "00000000-0000-0000-0000-000000000001"
    )]
    pub operator_tenant: String,

    /// 64-hex-character HMAC-SHA256 key (32 bytes) for signing
    /// the X-Agentum-Operator header.
    ///
    /// VG-15-S5: now `Option` at the CLI level so `engine run` can parse an
    /// env-less process (no `AGENTUM_OPERATOR_SECRET`) and let a signed
    /// `EngineConfig` supply the per-agent operator secret instead (store > env,
    /// applied in [`Config::apply_store_overrides`]). `validate` still requires a
    /// 64-hex value from ONE of the two sources, so an env-only deployment with
    /// no secret fails exactly as before (back-compat).
    #[arg(long, env = "AGENTUM_OPERATOR_SECRET")]
    pub operator_secret: Option<String>,

    /// 64-hex-character HMAC-SHA256 key (32 bytes) for the service-principal
    /// credential (PDPC-B2/B3). When set, the bundle puller signs its
    /// `?bundle=true` fetch with `build_service_header` (reserved `service`
    /// role) against central's dedicated service-pull route. When unset, the
    /// puller falls back to the legacy operator credential so a mixed fleet
    /// keeps working under central's dual-accept window (PDPC-B6 closes it).
    #[arg(long, env = "AGENTUM_SERVICE_SECRET_HEX")]
    pub service_secret: Option<String>,

    /// TCP port the PDP HTTP server listens on.
    #[arg(long, env = "PDP_PORT", default_value_t = 7080)]
    pub port: u16,

    /// IP address the PDP HTTP server binds to.
    #[arg(long, env = "PDP_BIND", default_value = "127.0.0.1")]
    pub bind: String,

    /// How often (in seconds) to re-fetch the policy from the gateway.
    #[arg(long, env = "PDP_SYNC_INTERVAL", default_value_t = 60)]
    pub sync_interval: u64,

    /// Maximum number of cached authorization decisions.
    #[arg(long, env = "PDP_CACHE_SIZE", default_value_t = 4096)]
    pub cache_size: u64,

    /// Directory for persisting the last-known Cedar policy to disk.
    /// When set, the PDP loads the cached policy on startup (offline resilience)
    /// and writes the policy here after every successful gateway sync.
    /// Defaults to `/var/lib/agentum/pdp` when the dir exists, otherwise disabled.
    #[arg(
        long,
        env = "PDP_POLICY_CACHE_DIR",
        default_value = "/var/lib/agentum/pdp"
    )]
    pub policy_cache_dir: String,

    /// Bearer token required on `/v1/authorize` and `/v1/authorize/batch`.
    ///
    /// When unset, startup fails unless `--allow-unauthenticated` is also
    /// passed (dev-only escape hatch). The SDK presents this token via the
    /// `Authorization: Bearer <token>` header.
    #[arg(long, env = "AGENTUM_PDP_SERVICE_TOKEN")]
    pub service_token: Option<String>,

    /// Dev-only: allow the PDP to start without a service token.
    ///
    /// In production this MUST stay `false`; otherwise any process on the
    /// host can call `/v1/authorize`. Mirrors the OPA / Dapr sidecar pattern
    /// of "loopback + per-pod token".
    #[arg(long, default_value_t = false)]
    pub allow_unauthenticated: bool,

    /// Enable the SSE policy-invalidation subscriber.
    ///
    /// When `true` (default) the PDP opens a long-lived SSE connection to
    /// `${gateway_url}/api/v1/policy/stream` and refetches the policy
    /// bundle on every `policy` / `lagged` event for sub-second
    /// invalidation. The pull loop remains as the correctness backstop;
    /// SSE failure is logged at `warn` and never crashes the PDP. Disable
    /// via `PDP_ENABLE_SSE=false` if a proxy chain mangles SSE.
    #[arg(long, env = "PDP_ENABLE_SSE", default_value_t = true)]
    pub enable_sse: bool,

    /// Explicit override for the SSE stream URL.
    ///
    /// When unset, defaults to `${gateway_url}/api/v1/policy/stream`. Use
    /// this to point the PDP at a different host or path without changing
    /// `gateway_url` (which is also used by the polling path).
    #[arg(long, env = "PDP_SSE_URL")]
    pub sse_url: Option<String>,

    /// Bind address for the Prometheus metrics exporter.
    ///
    /// When non-empty, the PDP installs a `metrics-exporter-prometheus`
    /// recorder and spawns an HTTP server on this address serving
    /// `GET /metrics` in Prometheus text format. The exporter runs its own
    /// HTTP server independent of the policy-decision listener — there is
    /// **no** `/metrics` route on the policy-decision router. Setting this
    /// to the empty string disables the exporter entirely (useful when
    /// embedded as a library — the host process owns the recorder).
    ///
    /// Default `127.0.0.1:9100` is loopback-only. Operators wanting remote
    /// scrape configure `PDP_METRICS_LISTEN=0.0.0.0:9100` with their own
    /// NetworkPolicy / firewall ACL. Note: port 9100 is the Prometheus
    /// node-exporter default; if PDP is co-located on a host running
    /// node-exporter, override the port (e.g. `127.0.0.1:9464`).
    #[arg(long, env = "PDP_METRICS_LISTEN", default_value = "127.0.0.1:9100")]
    pub metrics_listen: String,

    // ─── R22: LLM reverse-proxy plane ──────────────────────────────────
    /// Bind address for the LLM reverse-proxy listener (ADR-0011).
    ///
    /// Empty / unset = the proxy plane is **disabled** (the PDP serves only
    /// the decision plane on `/v1/authorize`). When set it must be a
    /// loopback address — `resolve_proxy_listen` rejects a non-loopback bind
    /// so the proxy can never become an open relay. Default port 7081.
    #[arg(long, env = "PDP_PROXY_LISTEN", default_value = "")]
    pub proxy_listen: String,

    /// Proxy enforcement mode — `enforce` (default) rewrites blocked tool
    /// calls; `observe` runs the full pipeline + audit but never rewrites.
    #[arg(long, env = "PDP_PROXY_MODE", default_value = "enforce")]
    pub proxy_mode: String,

    /// VG-37b: escape hatch for the R22 unconfirmed-pattern passthrough gate.
    ///
    /// A request the proxy cannot confirm as a real LLM call (`detect_provider`
    /// None OR body parse failed OR `confirm_llm_request` found no marker) is
    /// now DENIED under Enforce by default (fail-CLOSED). Set
    /// `PDP_PROXY_PASSTHROUGH_ALLOW=1` (or `true`) to opt OUT — the proxy then
    /// forwards unconfirmed patterns upstream as before (still audited with a
    /// `would_block` posture signal). Unset = the new fail-closed default.
    ///
    /// Resolved through [`Config::proxy_allow_unconfirmed_passthrough`], which
    /// also honors the DEPRECATED `PDP_PROXY_PASSTHROUGH_DENY` for back-compat.
    #[arg(long, env = "PDP_PROXY_PASSTHROUGH_ALLOW")]
    pub proxy_passthrough_allow: Option<String>,

    /// VG-37b: DEPRECATED legacy opt-IN block for the unconfirmed passthrough
    /// gate. Superseded by `PDP_PROXY_PASSTHROUGH_ALLOW` (opt-OUT). Retained for
    /// back-compat: a deployment that set `PDP_PROXY_PASSTHROUGH_DENY=false` to
    /// keep passthrough ON is mapped to allow=true. `PDP_PROXY_PASSTHROUGH_ALLOW`
    /// wins when both are present. See
    /// [`Config::proxy_allow_unconfirmed_passthrough`].
    #[arg(long, env = "PDP_PROXY_PASSTHROUGH_DENY")]
    pub proxy_passthrough_deny: Option<String>,

    /// SHAPE-1 — comma-separated `[<segment>:]<prefix>` path prefixes stripped
    /// from the DETECTION copy of the path only (the forwarded path is unchanged).
    /// Default empty = no-op. Resolved once at startup.
    #[arg(long, env = "PDP_PROXY_STRIP_PATH_PREFIX", default_value = "")]
    pub proxy_strip_path_prefix: String,

    /// SHAPE-1 — comma-separated `[<segment>:]<path>=<shape>` declarations of an
    /// INTERNAL gateway's wire shape, where `<shape>` is one of openai, anthropic,
    /// cohere, gemini, bedrock_converse, bedrock_invoke. Default empty = no-op.
    ///
    /// A declaration can only ADD classification where the shared classifier was
    /// silent — never override it. Declaring a path ALSO lets a model-less body
    /// confirm (internal gateways resolve the model server-side), so model-keyed
    /// Cedar rules will not match those turns. Never declare a path whose body
    /// shape no parser understands: that yields turns that look governed while
    /// nothing is actually enforced.
    #[arg(long, env = "PDP_PROXY_PATH_SHAPE", default_value = "")]
    pub proxy_path_shape: String,

    /// Agent-scoped API key the proxy plane's audit shipper presents to
    /// central's `/audit/ingest/batch` (`X-API-Key`). Unset = audit shipping
    /// disabled (one-time warn). The PDP's HMAC operator credential is
    /// rejected at ingest, so this is a separate credential.
    #[arg(long, env = "AGENTUM_AUDIT_API_KEY")]
    pub audit_api_key: Option<String>,

    /// VG-01: maximum bundle staleness (seconds) before the engine fails CLOSED.
    ///
    /// When set to a non-zero value, BOTH decision surfaces — `/v1/authorize`
    /// (+ `/batch`) and the R22 LLM reverse proxy — refuse to serve off an
    /// enforcement bundle older than this window (and refuse when no bundle was
    /// ever loaded). This closes the #1 fail-OPEN seam (engine gap G1): central
    /// going dark would otherwise let the engine enforce a frozen bundle forever,
    /// so a revoked capability / suspend pushed AFTER contact was lost never
    /// lands. A stale decision surface returns `deny_stale_bundle` instead.
    ///
    /// **FAIL-CLOSED DEFAULT (ENG-6 B1a): unset resolves to `Some(900)`** — 15×
    /// the 60s sync poll, so 15 consecutive missed polls (a real outage, not a
    /// routine deploy / SSE blip) fails closed. `AGENTUM_PDP_MAX_STALENESS_SECS=0`
    /// is the availability-first opt-out: an explicit `0` stays disabled (serves
    /// the last bundle forever if central dies). The default is resolved AFTER
    /// parse (in [`Config::resolve_defaults`]) — NOT via clap `default_value_t`,
    /// which would make an explicit `0` unreachable.
    #[arg(long, env = "AGENTUM_PDP_MAX_STALENESS_SECS")]
    pub max_staleness_secs: Option<u64>,

    /// VG-15-S5 (not a CLI/env arg — set by [`Config::apply_store_overrides`]).
    ///
    /// `true` when the operator secret was supplied by a signed `EngineConfig`
    /// (per-agent) rather than the shared `AGENTUM_OPERATOR_SECRET` env var.
    /// Central verifies the per-agent secret ONLY on the SERVICE plane (bundle
    /// fetch — VG-15-S3); it does NOT yet verify a per-agent OPERATOR HMAC on
    /// `/policy/stream`. So a secret-less (per-agent-only) engine must DEGRADE
    /// SSE gracefully — skip the subscription and rely on the poll loop — rather
    /// than crash-loop on SSE 401s. See `run_sidecar`'s SSE branch.
    #[arg(skip)]
    pub operator_secret_from_store: bool,
}

impl Config {
    /// Return the path where the cached Cedar policy file for this agent should
    /// be stored, or `None` when `policy_cache_dir` is empty (caching disabled).
    ///
    /// The path is `<policy_cache_dir>/<agent_id>.cedar`.  Existence of the
    /// directory is NOT checked here — callers handle I/O errors gracefully.
    pub fn policy_cache_path(&self) -> Option<PathBuf> {
        if self.policy_cache_dir.is_empty() {
            return None;
        }
        Some(PathBuf::from(&self.policy_cache_dir).join(format!("{}.cedar", self.agent_id)))
    }

    /// Resolve the Prometheus exporter listen address.
    ///
    /// Returns `Ok(None)` when `metrics_listen` is empty (exporter disabled).
    /// Returns `Ok(Some(addr))` when the string parses cleanly as a
    /// `SocketAddr`. Returns `Err` when the value is malformed so startup
    /// fails fast rather than silently dropping metrics.
    pub fn metrics_listen_addr(&self) -> anyhow::Result<Option<SocketAddr>> {
        let trimmed = self.metrics_listen.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let addr: SocketAddr = trimmed.parse().map_err(|e| {
            anyhow::anyhow!("PDP_METRICS_LISTEN={trimmed:?}: invalid socket address: {e}")
        })?;
        Ok(Some(addr))
    }

    /// Resolve the R22 proxy-plane listen address.
    ///
    /// Returns `Ok(None)` when `proxy_listen` is empty (plane disabled).
    /// Returns `Ok(Some(addr))` for a valid LOOPBACK socket address. A
    /// non-loopback bind is rejected — the reverse proxy carries an
    /// application's provider API key untouched and must never be reachable
    /// off-host (ADR-0011).
    pub fn proxy_listen_addr(&self) -> anyhow::Result<Option<SocketAddr>> {
        let trimmed = self.proxy_listen.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let addr: SocketAddr = trimmed.parse().map_err(|e| {
            anyhow::anyhow!("PDP_PROXY_LISTEN={trimmed:?}: invalid socket address: {e}")
        })?;
        if !addr.ip().is_loopback() {
            anyhow::bail!(
                "PDP_PROXY_LISTEN={trimmed:?}: refusing non-loopback bind. The LLM \
                 reverse proxy is loopback-only (ADR-0011) — bind 127.0.0.1 or ::1."
            );
        }
        Ok(Some(addr))
    }

    /// Resolve the proxy enforcement mode. Anything other than `observe`
    /// (case-insensitive) is treated as `enforce` (fail-safe to enforcing).
    pub fn proxy_gateway_mode(&self) -> agentum_mitm_core::GatewayMode {
        if self.proxy_mode.trim().eq_ignore_ascii_case("observe") {
            agentum_mitm_core::GatewayMode::Observe
        } else {
            agentum_mitm_core::GatewayMode::Enforce
        }
    }

    /// VG-37b: resolve whether the R22 proxy is allowed to forward
    /// unconfirmed-pattern requests upstream (fail-OPEN) rather than deny them
    /// (fail-CLOSED, the new default under Enforce).
    ///
    /// Resolution order:
    ///   1. `PDP_PROXY_PASSTHROUGH_ALLOW` (opt-OUT) — `true`/`1` => allow,
    ///      anything else => deny. Wins when present.
    ///   2. DEPRECATED `PDP_PROXY_PASSTHROUGH_DENY` (legacy opt-IN block) —
    ///      `true`/`1` => deny; `false`/`0`/other => allow (back-compat: a
    ///      deployment that set `=false` to keep passthrough ON keeps it ON).
    ///   3. Neither set => `false` (fail-CLOSED default; the mode-gate in
    ///      `handle_proxy` only denies under Enforce).
    pub fn proxy_allow_unconfirmed_passthrough(&self) -> bool {
        fn is_truthy(v: &str) -> bool {
            matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1")
        }
        if let Some(allow) = self.proxy_passthrough_allow.as_deref() {
            return is_truthy(allow);
        }
        if let Some(deny) = self.proxy_passthrough_deny.as_deref() {
            // Legacy semantics: DENY=true blocks (allow=false); anything else
            // (incl. the explicit `=false`) keeps the old fail-OPEN passthrough.
            return !is_truthy(deny);
        }
        false
    }

    /// SHAPE-1 — build the R22-local internal-gateway declarations. Empty
    /// config yields an inert rule set (byte-for-byte the prior behaviour).
    pub fn proxy_shape_rules(&self) -> crate::upstream_shape::ShapeRules {
        crate::upstream_shape::ShapeRules::from_config_strings(
            &self.proxy_strip_path_prefix,
            &self.proxy_path_shape,
        )
    }

    /// Parse config from CLI args and env vars, then validate the secret.
    pub fn parse_and_validate() -> anyhow::Result<Self> {
        let mut cfg = Self::parse();
        cfg.resolve_defaults();
        cfg.validate()?;
        Ok(cfg)
    }

    /// ENG-6 B1a: default staleness window (seconds) when the operator did not
    /// set `AGENTUM_PDP_MAX_STALENESS_SECS`. 900s = 15× the 60s sync poll.
    pub const DEFAULT_MAX_STALENESS_SECS: u64 = 900;

    /// Resolve post-parse defaults that must NOT be expressed via clap
    /// `default_value_t` (because the sentinel value the operator passes needs
    /// to survive distinctly from "unset").
    ///
    /// ENG-6 B1a — staleness gate is now FAIL-CLOSED by default. An UNSET
    /// `max_staleness_secs` (`None`) resolves to `Some(900)`; an operator who
    /// explicitly passes `0` keeps `Some(0)` (the availability-first opt-out,
    /// treated as disabled downstream via `.filter(|n| *n > 0)`). Using
    /// `default_value_t` here would make an explicit `0` indistinguishable from
    /// unset, silently defeating the opt-out — so the default is applied here
    /// after parse instead.
    pub fn resolve_defaults(&mut self) {
        if self.max_staleness_secs.is_none() {
            self.max_staleness_secs = Some(Self::DEFAULT_MAX_STALENESS_SECS);
        }
    }

    /// VG-15-S5: whether the engine should open the SSE fast-invalidation
    /// subscription at run time.
    ///
    /// SSE is attempted only when it is enabled AND the operator secret is the
    /// SHARED env secret (not a per-agent secret from a signed `EngineConfig`).
    /// Central's per-agent HMAC verify is SERVICE-plane-only (VG-15-S3); it does
    /// not yet verify a per-agent operator HMAC on `/policy/stream`, so a
    /// secret-less (per-agent-only) engine must DEGRADE to poll-only rather than
    /// crash-loop on SSE 401s. The 60s poll loop still works because the
    /// per-agent SERVICE secret authenticates the bundle fetch.
    pub fn should_attempt_sse(&self) -> bool {
        self.enable_sse && !self.operator_secret_from_store
    }

    /// Decode the hex secret and return the raw bytes.
    ///
    /// Returns an error if the string is not valid hex or not exactly 64 hex
    /// characters (32 bytes), which is the required HMAC-SHA256 key length.
    pub fn secret_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let raw = self.operator_secret.as_deref().unwrap_or("");
        if raw.trim().is_empty() {
            // VG-15-S5: neither env nor store supplied an operator secret. This
            // is the legacy "missing required secret" failure — surfaced here so
            // `validate()` fails fast with the same message as before.
            anyhow::bail!(
                "operator secret is required: set AGENTUM_OPERATOR_SECRET (64 hex \
                 chars / 32 bytes) OR install a signed EngineConfig that supplies \
                 the per-agent operator secret"
            );
        }
        let bytes = hex::decode(raw.trim())
            .map_err(|e| anyhow::anyhow!("operator_secret is not valid hex: {e}"))?;
        if bytes.len() != 32 {
            anyhow::bail!(
                "operator_secret must be exactly 64 hex characters (32 bytes), got {} bytes",
                bytes.len()
            );
        }
        Ok(bytes)
    }

    /// Decode the optional service-principal hex secret (PDPC-B3).
    ///
    /// Returns `Ok(None)` when `AGENTUM_SERVICE_SECRET_HEX` is unset or empty
    /// (the puller falls back to the legacy operator credential under central's
    /// dual-accept window). Returns `Ok(Some(bytes))` for a valid 64-hex (32
    /// byte) value. Returns `Err` on malformed hex or wrong length so startup
    /// fails fast rather than silently shipping an unverifiable header.
    pub fn service_secret_bytes(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let raw = match self.service_secret.as_deref() {
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => return Ok(None),
        };
        let bytes = hex::decode(raw)
            .map_err(|e| anyhow::anyhow!("AGENTUM_SERVICE_SECRET_HEX is not valid hex: {e}"))?;
        if bytes.len() != 32 {
            anyhow::bail!(
                "AGENTUM_SERVICE_SECRET_HEX must be exactly 64 hex characters (32 bytes), got {} bytes",
                bytes.len()
            );
        }
        Ok(Some(bytes))
    }

    /// Validate the resolved config (secret decode, agent-id shape, listener
    /// gates). Public so the `engine run` path can re-validate AFTER overlaying
    /// the persisted store (`apply_store_overrides`), matching what
    /// `parse_and_validate` does for the legacy path.
    pub fn validate(&self) -> anyhow::Result<()> {
        // Eagerly validate so startup fails fast on misconfiguration.
        self.secret_bytes()?;
        // Validate the optional service secret up front too (PDPC-B3): a
        // malformed value should fail at boot, not on the first fetch.
        self.service_secret_bytes()?;

        if self.agent_id.is_empty() {
            anyhow::bail!("--agent-id / AGENTUM_AGENT_ID must not be empty");
        }
        let parsed_agent_id = uuid::Uuid::parse_str(&self.agent_id)
            .map_err(|_| anyhow::anyhow!("--agent-id must be a valid UUID"))?;
        // PASS2-PDP-01 item D: the all-zeros UUID is a placeholder, never a
        // real registered agent. Booting with it causes central's bundle sync
        // to 404 → the engine stays deny-all → the PDP reports unhealthy (the
        // docker PDP-unhealthy symptom). Fail fast with an explicit message.
        if parsed_agent_id.is_nil() {
            anyhow::bail!(
                "AGENTUM_AGENT_ID must be a real registered agent, not the zero \
                 UUID (00000000-0000-0000-0000-000000000000)"
            );
        }

        if self.operator_email.is_empty() {
            anyhow::bail!("--operator-email / AGENTUM_OPERATOR_EMAIL must not be empty");
        }

        // Hard-fail TCP requests without explicit opt-in. We resolve the
        // listener early so a stray `PDP_LISTEN=tcp://...` or legacy
        // `PDP_PORT`/`PDP_BIND` env var cannot quietly downgrade security.
        let listen = Self::resolve_listen_from_env(&self.bind, self.port)?;

        // Service token is mandatory on TCP (matches the dev-escape gate).
        // On UDS the peer-cred middleware is the primary gate; the service
        // token becomes an optional second factor (validated if present).
        if matches!(listen, ListenConfig::Tcp { .. })
            && self.service_token.is_none()
            && !self.allow_unauthenticated
        {
            anyhow::bail!(
                "agentum-pdp: refusing to start TCP listener without \
                 AGENTUM_PDP_SERVICE_TOKEN. Set the env var, or pass \
                 --allow-unauthenticated for dev only."
            );
        }

        // R22: fail fast on a malformed / non-loopback proxy bind.
        self.proxy_listen_addr()?;

        // GAP-DEPLOY-ROLE: when the R22 proxy plane is enabled, central's HITL
        // service endpoint requires `Operator` role (or higher). A lower role
        // (the old `viewer` default) makes every pre-flight HITL hold fail at
        // central — fail fast at startup with an explicit message rather than
        // silently breaking HITL on the live plane.
        if self.proxy_listen_addr()?.is_some()
            && operator_role_rank(&self.operator_role) < OPERATOR_ROLE_RANK
        {
            anyhow::bail!(
                "R22 proxy plane requires AGENTUM_OPERATOR_ROLE=operator or higher (current: {})",
                self.operator_role
            );
        }

        Ok(())
    }

    /// Resolve the listener transport from CLI/env, returning the chosen
    /// `ListenConfig`. Order of precedence:
    /// 1. `PDP_LISTEN=unix://<path>` → UDS.
    /// 2. `PDP_LISTEN=tcp://<addr>` → TCP (requires `PDP_ALLOW_TCP=1`).
    /// 3. Legacy `PDP_PORT` or `PDP_BIND` set without `PDP_LISTEN` → TCP at
    ///    `<bind>:<port>` (requires `PDP_ALLOW_TCP=1`).
    /// 4. Default → UDS at `/run/agentum/pdp.sock` with `allowed_uids =
    ///    [libc::getuid()]`.
    pub fn resolve_listen(&self) -> anyhow::Result<ListenConfig> {
        Self::resolve_listen_from_env(&self.bind, self.port)
    }

    fn resolve_listen_from_env(bind: &str, port: u16) -> anyhow::Result<ListenConfig> {
        if let Ok(raw) = std::env::var("PDP_LISTEN") {
            if let Some(rest) = raw.strip_prefix("unix://") {
                if !rest.starts_with('/') {
                    anyhow::bail!(
                        "PDP_LISTEN=unix:// requires an absolute socket path (got {raw:?})"
                    );
                }
                return Ok(ListenConfig::Unix {
                    path: PathBuf::from(rest),
                    allowed_uids: parse_allowed_uids()?,
                });
            }
            if let Some(rest) = raw.strip_prefix("tcp://") {
                ensure_allow_tcp_set("PDP_LISTEN=tcp://...")?;
                let addr: SocketAddr = rest.parse().map_err(|e| {
                    anyhow::anyhow!("PDP_LISTEN=tcp:// has invalid socket addr {rest:?}: {e}")
                })?;
                return Ok(ListenConfig::Tcp { addr });
            }
            anyhow::bail!("PDP_LISTEN={raw:?}: unknown scheme (expected unix:// or tcp://)");
        }

        // Legacy path: PDP_PORT and/or PDP_BIND set without PDP_LISTEN.
        // `clap` already populated `port`/`bind` from these env vars; we have
        // to inspect the raw env to detect whether the operator actually set
        // one (vs leaving the default).
        let legacy_port = std::env::var("PDP_PORT").is_ok();
        let legacy_bind = std::env::var("PDP_BIND").is_ok();
        if legacy_port || legacy_bind {
            ensure_allow_tcp_set("legacy PDP_PORT/PDP_BIND")?;
            let addr: SocketAddr = format!("{bind}:{port}")
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid bind address {bind:?}:{port}: {e}"))?;
            return Ok(ListenConfig::Tcp { addr });
        }

        // Default: UDS at the well-known path. `PDP_ALLOWED_UIDS` (if set)
        // overrides the default of `[libc::getuid()]`.
        Ok(ListenConfig::Unix {
            path: PathBuf::from(DEFAULT_UDS_PATH),
            allowed_uids: parse_allowed_uids()?,
        })
    }
}

// ─── P1d-i: `agentum-pdp engine …` subcommand surface ──────────────────────
//
// Back-compat is the cardinal invariant: a bare `agentum-pdp` invocation (with
// today's env vars / flags) must parse and run byte-identically — existing rig
// scripts and systemd units call it that way. We achieve that with a two-phase
// dispatch rather than a single flattened `clap::Parser`:
//
//   1. If argv[1] == "engine", parse the subcommand-only [`EngineCli`].
//   2. Otherwise, fall through to `Config::parse_and_validate()` UNCHANGED —
//      the legacy binary's argument grammar is preserved verbatim (required
//      `--agent-id` / `--operator-secret` / … still error identically when
//      absent).
//
// The rejected alternative was the spec's literal
// `Cli { cmd: Option<Cmd>, #[command(flatten)] legacy: Config }`. That shape is
// unusable here: because `Config` carries genuinely-required fields
// (`agent_id`, `operator_email`, `operator_secret`), clap requires them at the
// top level even when an `engine install` subcommand is present — and
// `install` is precisely the command that PRODUCES the `agent_id`, so it cannot
// be made to supply one. `subcommand_negates_reqs` does not lift the
// requirement for env-backed required args (verified empirically against clap
// 4). Two-phase dispatch is the only shape that keeps `install` usable AND the
// legacy grammar byte-identical.

/// The top-level parser used ONLY when argv[1] is `engine` (`agentum-pdp
/// engine …`); the legacy env-var flow is otherwise untouched. The single
/// `engine` variant matches the `engine` token in argv, and its nested
/// subcommand is `install` / `run`.
#[derive(Debug, Parser)]
#[command(name = "agentum-pdp", version, about)]
pub struct EngineCli {
    #[command(subcommand)]
    pub top: EngineTop,
}

/// The `engine` command layer (`agentum-pdp engine <install|run>`).
#[derive(Debug, Subcommand)]
pub enum EngineTop {
    /// `agentum-pdp engine …` — the engine lifecycle commands.
    Engine {
        #[command(subcommand)]
        cmd: EngineCmd,
    },
}

/// `agentum-pdp engine <install|run>`. `status` / `doctor` land in P1d-ii.
#[derive(Debug, Subcommand)]
pub enum EngineCmd {
    /// Enrol this engine with central using an enrol token and write the
    /// durable `config.enc` credential store, pre-creating the data / spill /
    /// policy-cache directories that `engine run` will use.
    Install(EngineInstallArgs),
    /// Run the PDP sidecar, preferring the persisted `config.enc` store over
    /// env vars for gateway_url / agent_id / tenant_id (store > env). With no
    /// store present this is exactly the legacy `run`.
    Run(EngineRunArgs),
}

/// Flags for `agentum-pdp engine install`.
#[derive(Debug, Args)]
pub struct EngineInstallArgs {
    /// Enrol token minted by central (`POST /api/v1/launcher/enrol-token`).
    /// Presented as `X-API-Key`; the tenant is resolved from it server-side.
    #[arg(long, env = "AGENTUM_ENROL_TOKEN")]
    pub token: String,

    /// Central gateway base URL to enrol against and persist for `engine run`.
    #[arg(long, env = "AGENTUM_URL", default_value = "http://localhost:7071")]
    pub gateway: String,

    /// Human-readable engine name recorded on central.
    #[arg(long, default_value = "agentum-engine")]
    pub name: String,

    /// Purpose string recorded on central (must be non-empty).
    #[arg(long, default_value = "governance")]
    pub purpose: String,

    /// Optional project UUID to enrol into. Requires `--workspace-id`.
    #[arg(long)]
    pub project_id: Option<String>,

    /// Owning workspace UUID for `--project-id`.
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// Directory the engine treats as its data root — the spill dir is derived
    /// from it (mirrors `AuditShipper` / `resolve_spill_config`). Defaults to
    /// the same well-known path the sidecar uses.
    #[arg(long, env = "AGENTUM_DATA_DIR", default_value = "/var/lib/agentum/pdp")]
    pub data_dir: String,

    /// Where the encrypted `config.enc` + Cedar bundle cache live. Defaults to
    /// the sidecar's `PDP_POLICY_CACHE_DIR`.
    #[arg(
        long,
        env = "PDP_POLICY_CACHE_DIR",
        default_value = "/var/lib/agentum/pdp"
    )]
    pub policy_cache_dir: String,
}

/// Flags for `agentum-pdp engine run`. Empty for now: `run` inherits every
/// operational knob from the env vars / legacy flags (via `Config::parse`),
/// applying the store>env precedence for the three identity/routing fields.
#[derive(Debug, Args)]
pub struct EngineRunArgs {}

impl Config {
    /// P1d-i — apply the persisted `config.enc` store's identity/routing fields
    /// onto a `Config` parsed from env/flags, with **store > env** precedence
    /// for `gateway_url` / `agent_id` / `operator_tenant`.
    ///
    /// Precedence rationale (documented here, the single resolution site): the
    /// store is written at `engine install` time from the enrol response +
    /// operator flags, so it is the more authoritative, restart-durable source
    /// — a rotated gateway or a repointed install survives without re-exporting
    /// env vars. When the store field is `None` (env-only deployment, or a
    /// field central never returned such as `tenant_id`) the env/flag value is
    /// kept unchanged, so a no-store deployment behaves exactly as legacy `run`.
    ///
    /// Only these three fields are overridden — every other operational knob
    /// (ports, sync interval, proxy plane, secrets) stays env/flag-driven.
    pub fn apply_store_overrides(&mut self, store: &crate::engine_creds::EngineCredentials) {
        if let Some(g) = store.gateway_url.as_deref().filter(|s| !s.is_empty()) {
            self.gateway_url = g.to_string();
        }
        if let Some(a) = store.agent_id.as_deref().filter(|s| !s.is_empty()) {
            self.agent_id = a.to_string();
        }
        if let Some(t) = store.tenant_id.as_deref().filter(|s| !s.is_empty()) {
            self.operator_tenant = t.to_string();
        }
        // VG-15-S5: a signed EngineConfig supplies per-agent operator/service
        // secrets. Store > env: when the store carries one, it REPLACES the env
        // value for THIS engine's HMAC signing. This drops the hard requirement
        // on the shared `AGENTUM_OPERATOR_SECRET`/`AGENTUM_SERVICE_SECRET_HEX`
        // env vars — a signed-config install runs secret-less on the env side.
        if let Some(op) = store
            .operator_secret_hex
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            self.operator_secret = Some(op.to_string());
            // Mark the operator secret as per-agent so SSE degrades (central does
            // not verify a per-agent operator HMAC on /policy/stream yet — S3
            // scoped per-agent verify to the SERVICE plane only).
            self.operator_secret_from_store = true;
        }
        if let Some(sv) = store
            .service_secret_hex
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            self.service_secret = Some(sv.to_string());
        }
    }
}

/// Peek at the process args: is this an `agentum-pdp engine …` invocation? A
/// bare `agentum-pdp` (legacy) returns `false` so the caller stays on the
/// byte-identical env-var path.
pub fn is_engine_invocation() -> bool {
    std::env::args().nth(1).as_deref() == Some("engine")
}

/// Parse the `engine` subcommand tree from the process args. Only call this
/// when [`is_engine_invocation`] returned `true`.
pub fn parse_engine_cli() -> EngineCli {
    EngineCli::parse()
}

/// Parse `PDP_ALLOWED_UIDS=1000,65532` into a `Vec<u32>`. When unset, defaults
/// to `[libc::getuid()]`.
fn parse_allowed_uids() -> anyhow::Result<Vec<u32>> {
    match std::env::var("PDP_ALLOWED_UIDS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(',')
            .map(|s| {
                s.trim().parse::<u32>().map_err(|e| {
                    anyhow::anyhow!("PDP_ALLOWED_UIDS contains invalid uid {s:?}: {e}")
                })
            })
            .collect(),
        _ => {
            // SAFETY: see `resolve_listen_from_env`.
            let uid = unsafe { libc::getuid() };
            Ok(vec![uid])
        }
    }
}

/// Numeric rank of the `Operator` role — the minimum required to create HITL
/// approval requests against central. Mirrors the central role ordering
/// (`Viewer=0 < Operator=1 < Admin=2 < Owner=3 < SuperAdmin=4`); the PDP only
/// needs the threshold, not the full enum (which lives in `agentum-api` and is
/// not a PDP dependency).
const OPERATOR_ROLE_RANK: u8 = 1;

/// Rank a PDP operator-role string against the central ordering. Unknown /
/// empty roles rank as `0` (below Operator) so a typo fails-closed rather than
/// silently passing the proxy-plane gate.
fn operator_role_rank(role: &str) -> u8 {
    match role.trim().to_ascii_lowercase().as_str() {
        "operator" => 1,
        "admin" => 2,
        "owner" => 3,
        "superadmin" => 4,
        // "viewer" and any unrecognised value rank below Operator.
        _ => 0,
    }
}

fn ensure_allow_tcp_set(via: &str) -> anyhow::Result<()> {
    let allow = std::env::var("PDP_ALLOW_TCP").unwrap_or_default();
    if allow == "1" || allow.eq_ignore_ascii_case("true") {
        return Ok(());
    }
    anyhow::bail!(
        "agentum-pdp: refusing to start TCP listener requested via {via}. \
         The PDP defaults to a Unix-domain socket at {DEFAULT_UDS_PATH}. \
         If you really want TCP loopback (multi-tenant hosts: do not), set \
         PDP_ALLOW_TCP=1 to acknowledge the trade-off."
    );
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialize tests that mutate process-wide env vars. Multiple tests in
    /// this module read `PDP_LISTEN`, `PDP_PORT`, `PDP_BIND`, `PDP_ALLOW_TCP`,
    /// and `PDP_ALLOWED_UIDS`; without serialization their setters race.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// RAII helper that snapshots and restores a set of env vars across a
    /// test, regardless of panic. Acquires `ENV_LOCK` for the lifetime of
    /// the guard so concurrent env mutations stay isolated.
    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        snapshot: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&'static str]) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let snapshot = keys
                .iter()
                .map(|k| (*k, std::env::var(k).ok()))
                .collect::<Vec<_>>();
            for k in keys {
                std::env::remove_var(k);
            }
            Self {
                _lock: lock,
                snapshot,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in self.snapshot.drain(..) {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    const ENV_KEYS: &[&str] = &[
        "PDP_LISTEN",
        "PDP_PORT",
        "PDP_BIND",
        "PDP_ALLOW_TCP",
        "PDP_ALLOWED_UIDS",
    ];

    fn valid_config() -> Config {
        Config {
            gateway_url: "http://localhost:7071".into(),
            agent_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            operator_email: "test@example.com".into(),
            operator_role: "viewer".into(),
            operator_tenant: "00000000-0000-0000-0000-000000000001".into(),
            operator_secret: Some("a".repeat(64)), // 64 hex 'a' chars = 32 bytes
            proxy_strip_path_prefix: String::new(),
            proxy_path_shape: String::new(),
            service_secret: None,
            port: 7080,
            bind: "127.0.0.1".into(),
            sync_interval: 60,
            cache_size: 4096,
            policy_cache_dir: "/var/lib/agentum/pdp".into(),
            // Default test config keeps the dev escape hatch flipped on so
            // existing tests don't have to set a service token. The new
            // `validate()` gate is exercised explicitly below.
            service_token: None,
            allow_unauthenticated: true,
            enable_sse: true,
            sse_url: None,
            metrics_listen: "127.0.0.1:9100".into(),
            proxy_listen: String::new(),
            proxy_mode: "enforce".into(),
            // VG-37b: unset both passthrough knobs — the fail-closed default.
            proxy_passthrough_allow: None,
            proxy_passthrough_deny: None,
            audit_api_key: None,
            // VG-01: default-OFF so the existing suite exercises legacy behavior.
            max_staleness_secs: None,
            // VG-15-S5: env-sourced operator secret by default (SSE enabled).
            operator_secret_from_store: false,
        }
    }

    #[test]
    fn secret_bytes_valid_64hex() {
        let bytes = valid_config().secret_bytes().unwrap();
        assert_eq!(bytes.len(), 32);
    }

    // VG-37b: fail-CLOSED default + opt-OUT + legacy back-compat resolution.
    #[test]
    fn passthrough_default_is_fail_closed() {
        let cfg = valid_config();
        assert!(
            !cfg.proxy_allow_unconfirmed_passthrough(),
            "unset both knobs => deny (fail-closed default)"
        );
    }

    #[test]
    fn passthrough_allow_opt_out_forwards() {
        let mut cfg = valid_config();
        for v in ["1", "true", "TRUE"] {
            cfg.proxy_passthrough_allow = Some(v.to_string());
            assert!(
                cfg.proxy_allow_unconfirmed_passthrough(),
                "PDP_PROXY_PASSTHROUGH_ALLOW={v} must opt out (allow)"
            );
        }
        cfg.proxy_passthrough_allow = Some("no".to_string());
        assert!(!cfg.proxy_allow_unconfirmed_passthrough());
    }

    #[test]
    fn passthrough_legacy_deny_false_maps_to_allow() {
        let mut cfg = valid_config();
        cfg.proxy_passthrough_deny = Some("false".to_string());
        assert!(
            cfg.proxy_allow_unconfirmed_passthrough(),
            "legacy PDP_PROXY_PASSTHROUGH_DENY=false keeps passthrough ON (allow)"
        );
        cfg.proxy_passthrough_deny = Some("true".to_string());
        assert!(
            !cfg.proxy_allow_unconfirmed_passthrough(),
            "legacy PDP_PROXY_PASSTHROUGH_DENY=true still denies"
        );
    }

    #[test]
    fn passthrough_allow_wins_over_legacy_deny() {
        let mut cfg = valid_config();
        cfg.proxy_passthrough_allow = Some("1".to_string());
        cfg.proxy_passthrough_deny = Some("true".to_string());
        assert!(
            cfg.proxy_allow_unconfirmed_passthrough(),
            "the new ALLOW knob wins when both are set"
        );
    }

    #[test]
    fn secret_bytes_invalid_hex() {
        let mut cfg = valid_config();
        cfg.operator_secret = Some("Z".repeat(64));
        assert!(cfg.secret_bytes().is_err());
    }

    #[test]
    fn secret_bytes_too_short() {
        let mut cfg = valid_config();
        cfg.operator_secret = Some("deadbeef".into()); // 8 hex chars = 4 bytes
        assert!(cfg.secret_bytes().is_err());
    }

    #[test]
    fn secret_bytes_too_long() {
        let mut cfg = valid_config();
        cfg.operator_secret = Some("a".repeat(128)); // 128 hex chars = 64 bytes
        assert!(cfg.secret_bytes().is_err());
    }

    // ─── PDPC-B3: service-secret decode ───────────────────────────────

    #[test]
    fn service_secret_bytes_none_when_unset() {
        let cfg = valid_config();
        assert!(cfg.service_secret_bytes().expect("unset is ok").is_none());
    }

    #[test]
    fn service_secret_bytes_none_when_empty_or_whitespace() {
        let mut cfg = valid_config();
        cfg.service_secret = Some("   ".into());
        assert!(cfg
            .service_secret_bytes()
            .expect("whitespace is ok")
            .is_none());
    }

    #[test]
    fn service_secret_bytes_valid_64hex() {
        let mut cfg = valid_config();
        cfg.service_secret = Some("b".repeat(64));
        let bytes = cfg
            .service_secret_bytes()
            .expect("valid")
            .expect("some when set");
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn service_secret_bytes_invalid_hex_is_rejected() {
        let mut cfg = valid_config();
        cfg.service_secret = Some("Z".repeat(64));
        assert!(cfg.service_secret_bytes().is_err());
    }

    #[test]
    fn service_secret_bytes_wrong_length_is_rejected() {
        let mut cfg = valid_config();
        cfg.service_secret = Some("deadbeef".into()); // 4 bytes
        assert!(cfg.service_secret_bytes().is_err());
    }

    #[test]
    fn validate_empty_agent_id() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.agent_id = "".into();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn validate_empty_email() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.operator_email = "".into();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn validate_invalid_uuid() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.agent_id = "not-a-uuid".into();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("UUID"));
    }

    #[test]
    fn validate_rejects_zero_uuid_agent_id() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.agent_id = "00000000-0000-0000-0000-000000000000".into();
        let err = cfg.validate().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("real registered agent"),
            "zero-UUID error must explain the placeholder: {msg}"
        );
        assert!(
            msg.contains("zero UUID"),
            "error must name the zero UUID: {msg}"
        );
    }

    #[test]
    fn validate_valid_config() {
        let _g = EnvGuard::new(ENV_KEYS);
        let cfg = valid_config();
        assert!(cfg.secret_bytes().is_ok());
        assert!(uuid::Uuid::parse_str(&cfg.agent_id).is_ok());
        assert!(cfg.validate().is_ok());
    }

    /// ENG-6 B1a: an UNSET `max_staleness_secs` resolves to the fail-closed
    /// default (`Some(900)`) after parse.
    #[test]
    fn resolve_defaults_unset_becomes_fail_closed_900() {
        let mut cfg = valid_config();
        cfg.max_staleness_secs = None;
        cfg.resolve_defaults();
        assert_eq!(cfg.max_staleness_secs, Some(900));
    }

    /// ENG-6 B1a: an EXPLICIT `0` (availability-first opt-out) survives default
    /// resolution — it must NOT be coerced to 900. `Some(0)` is treated as
    /// disabled downstream via `.filter(|n| *n > 0)`.
    #[test]
    fn resolve_defaults_explicit_zero_stays_disabled() {
        let mut cfg = valid_config();
        cfg.max_staleness_secs = Some(0);
        cfg.resolve_defaults();
        assert_eq!(cfg.max_staleness_secs, Some(0));
    }

    /// ENG-6 B1a: an explicit non-zero window is preserved verbatim.
    #[test]
    fn resolve_defaults_explicit_window_preserved() {
        let mut cfg = valid_config();
        cfg.max_staleness_secs = Some(120);
        cfg.resolve_defaults();
        assert_eq!(cfg.max_staleness_secs, Some(120));
    }

    #[test]
    fn policy_cache_path_returns_none_when_dir_empty() {
        let mut cfg = valid_config();
        cfg.policy_cache_dir = "".into();
        assert!(cfg.policy_cache_path().is_none());
    }

    #[test]
    fn policy_cache_path_contains_agent_id_and_cedar_extension() {
        let cfg = valid_config();
        let path = cfg.policy_cache_path().expect("should return Some");
        let file_name = path.file_name().unwrap().to_string_lossy();
        assert!(file_name.ends_with(".cedar"));
        assert!(file_name.contains(&cfg.agent_id));
    }

    #[test]
    fn policy_cache_path_uses_configured_dir() {
        let mut cfg = valid_config();
        cfg.policy_cache_dir = "/tmp/pdp-cache".into();
        let path = cfg.policy_cache_path().expect("should return Some");
        assert!(path.starts_with("/tmp/pdp-cache"));
    }

    #[test]
    fn boot_tcp_without_token_and_without_allow_unauthenticated_is_rejected_by_validate() {
        let _g = EnvGuard::new(ENV_KEYS);
        // Force the TCP path (with explicit opt-in) so the TCP-only
        // service-token gate is exercised.
        std::env::set_var("PDP_LISTEN", "tcp://127.0.0.1:7080");
        std::env::set_var("PDP_ALLOW_TCP", "1");
        let mut cfg = valid_config();
        cfg.service_token = None;
        cfg.allow_unauthenticated = false;
        let err = cfg.validate().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("AGENTUM_PDP_SERVICE_TOKEN"),
            "error must mention the env var: {msg}"
        );
        assert!(
            msg.contains("--allow-unauthenticated"),
            "error must mention the dev escape hatch: {msg}"
        );
    }

    #[test]
    fn boot_uds_without_token_passes_validate() {
        let _g = EnvGuard::new(ENV_KEYS);
        // Default UDS path: peer-creds is the primary gate, the service
        // token is optional. Validate must accept this.
        let mut cfg = valid_config();
        cfg.service_token = None;
        cfg.allow_unauthenticated = false;
        assert!(
            cfg.validate().is_ok(),
            "UDS default should not require AGENTUM_PDP_SERVICE_TOKEN"
        );
    }

    #[test]
    fn boot_with_service_token_passes_validate() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.service_token = Some("super-secret".into());
        cfg.allow_unauthenticated = false;
        assert!(cfg.validate().is_ok());
    }

    // ─── ListenConfig + PDP_ALLOW_TCP gate ─────────────────────────────

    #[test]
    fn resolve_listen_default_is_uds() {
        let _g = EnvGuard::new(ENV_KEYS);
        let cfg = valid_config();
        let listen = cfg.resolve_listen().expect("default UDS");
        match listen {
            ListenConfig::Unix { path, allowed_uids } => {
                assert_eq!(path.to_string_lossy(), DEFAULT_UDS_PATH);
                assert_eq!(allowed_uids.len(), 1);
                // SAFETY: see resolve_listen_from_env.
                assert_eq!(allowed_uids[0], unsafe { libc::getuid() });
            }
            ListenConfig::Tcp { addr } => panic!("expected UDS default, got TCP {addr}"),
        }
    }

    #[test]
    fn resolve_listen_tcp_without_allow_tcp_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_LISTEN", "tcp://127.0.0.1:7080");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("PDP_ALLOW_TCP"),
            "error must mention PDP_ALLOW_TCP: {msg}"
        );
    }

    #[test]
    fn resolve_listen_tcp_with_allow_tcp_succeeds() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_LISTEN", "tcp://127.0.0.1:7080");
        std::env::set_var("PDP_ALLOW_TCP", "1");
        let cfg = valid_config();
        let listen = cfg.resolve_listen().expect("opt-in TCP");
        match listen {
            ListenConfig::Tcp { addr } => assert_eq!(addr.to_string(), "127.0.0.1:7080"),
            ListenConfig::Unix { .. } => panic!("expected TCP, got UDS"),
        }
    }

    #[test]
    fn resolve_listen_legacy_pdp_port_without_allow_tcp_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_PORT", "7080");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("PDP_ALLOW_TCP"),
            "legacy PDP_PORT must require opt-in: {msg}"
        );
        assert!(
            msg.contains("legacy") || msg.contains("PDP_PORT") || msg.contains("PDP_BIND"),
            "error must reference legacy migration: {msg}"
        );
    }

    #[test]
    fn resolve_listen_legacy_pdp_bind_without_allow_tcp_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_BIND", "0.0.0.0");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        assert!(err.to_string().contains("PDP_ALLOW_TCP"));
    }

    #[test]
    fn resolve_listen_legacy_pdp_port_with_allow_tcp_succeeds() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_PORT", "7080");
        std::env::set_var("PDP_ALLOW_TCP", "1");
        let mut cfg = valid_config();
        cfg.bind = "127.0.0.1".into();
        cfg.port = 7080;
        let listen = cfg.resolve_listen().expect("legacy TCP opt-in");
        match listen {
            ListenConfig::Tcp { addr } => assert_eq!(addr.to_string(), "127.0.0.1:7080"),
            ListenConfig::Unix { .. } => panic!("expected legacy TCP"),
        }
    }

    #[test]
    fn resolve_listen_uds_explicit_path() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_LISTEN", "unix:///tmp/agentum-pdp-test.sock");
        let cfg = valid_config();
        let listen = cfg.resolve_listen().expect("explicit UDS");
        match listen {
            ListenConfig::Unix { path, .. } => {
                assert_eq!(path.to_string_lossy(), "/tmp/agentum-pdp-test.sock");
            }
            ListenConfig::Tcp { .. } => panic!("expected UDS"),
        }
    }

    #[test]
    fn resolve_listen_uds_relative_path_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_LISTEN", "unix://relative/path.sock");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        assert!(
            err.to_string().contains("absolute"),
            "relative socket path must be rejected: {err}"
        );
    }

    #[test]
    fn resolve_listen_unknown_scheme_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_LISTEN", "udp://127.0.0.1:7080");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        assert!(err.to_string().contains("unknown scheme"));
    }

    #[test]
    fn resolve_listen_uds_allowed_uids_override() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_ALLOWED_UIDS", "1000,65532");
        let cfg = valid_config();
        let listen = cfg
            .resolve_listen()
            .expect("UDS with allowed_uids override");
        match listen {
            ListenConfig::Unix { allowed_uids, .. } => {
                assert_eq!(allowed_uids, vec![1000, 65532]);
            }
            ListenConfig::Tcp { .. } => panic!("expected UDS"),
        }
    }

    // ─── PDP_METRICS_LISTEN parser ────────────────────────────────────

    #[test]
    fn metrics_listen_default_is_loopback_9100() {
        let cfg = valid_config();
        let addr = cfg
            .metrics_listen_addr()
            .expect("default must parse")
            .expect("default must be Some");
        assert_eq!(addr.to_string(), "127.0.0.1:9100");
    }

    #[test]
    fn metrics_listen_empty_string_disables_exporter() {
        let mut cfg = valid_config();
        cfg.metrics_listen = String::new();
        let resolved = cfg.metrics_listen_addr().expect("empty must succeed");
        assert!(
            resolved.is_none(),
            "empty PDP_METRICS_LISTEN must disable the exporter"
        );
    }

    #[test]
    fn metrics_listen_whitespace_only_disables_exporter() {
        let mut cfg = valid_config();
        cfg.metrics_listen = "   ".into();
        let resolved = cfg.metrics_listen_addr().expect("whitespace must succeed");
        assert!(resolved.is_none());
    }

    #[test]
    fn metrics_listen_explicit_address_parses() {
        let mut cfg = valid_config();
        cfg.metrics_listen = "0.0.0.0:9464".into();
        let addr = cfg
            .metrics_listen_addr()
            .expect("valid addr must parse")
            .expect("valid addr must be Some");
        assert_eq!(addr.to_string(), "0.0.0.0:9464");
    }

    #[test]
    fn metrics_listen_malformed_is_rejected() {
        let mut cfg = valid_config();
        cfg.metrics_listen = "not-a-socket".into();
        let err = cfg.metrics_listen_addr().unwrap_err();
        assert!(
            err.to_string().contains("PDP_METRICS_LISTEN"),
            "error must mention env var: {err}"
        );
    }

    // ─── R22 proxy plane ──────────────────────────────────────────────

    #[test]
    fn proxy_listen_empty_disables_plane() {
        let cfg = valid_config();
        assert!(cfg.proxy_listen_addr().expect("empty ok").is_none());
    }

    #[test]
    fn proxy_listen_loopback_v4_parses() {
        let mut cfg = valid_config();
        cfg.proxy_listen = "127.0.0.1:7081".into();
        let addr = cfg.proxy_listen_addr().expect("valid").expect("some");
        assert_eq!(addr.to_string(), "127.0.0.1:7081");
    }

    #[test]
    fn proxy_listen_loopback_v6_parses() {
        let mut cfg = valid_config();
        cfg.proxy_listen = "[::1]:7081".into();
        assert!(cfg.proxy_listen_addr().expect("valid").is_some());
    }

    #[test]
    fn proxy_listen_non_loopback_is_rejected() {
        let mut cfg = valid_config();
        cfg.proxy_listen = "0.0.0.0:7081".into();
        let err = cfg.proxy_listen_addr().unwrap_err();
        assert!(
            err.to_string().contains("loopback"),
            "non-loopback bind must be rejected: {err}"
        );
    }

    #[test]
    fn proxy_listen_malformed_is_rejected() {
        let mut cfg = valid_config();
        cfg.proxy_listen = "not-a-socket".into();
        let err = cfg.proxy_listen_addr().unwrap_err();
        assert!(err.to_string().contains("PDP_PROXY_LISTEN"));
    }

    #[test]
    fn proxy_mode_defaults_to_enforce() {
        let cfg = valid_config();
        assert_eq!(
            cfg.proxy_gateway_mode(),
            agentum_mitm_core::GatewayMode::Enforce
        );
    }

    #[test]
    fn proxy_mode_observe_is_recognised() {
        let mut cfg = valid_config();
        cfg.proxy_mode = "Observe".into();
        assert_eq!(
            cfg.proxy_gateway_mode(),
            agentum_mitm_core::GatewayMode::Observe
        );
    }

    #[test]
    fn proxy_mode_unknown_falls_back_to_enforce() {
        let mut cfg = valid_config();
        cfg.proxy_mode = "garbage".into();
        assert_eq!(
            cfg.proxy_gateway_mode(),
            agentum_mitm_core::GatewayMode::Enforce
        );
    }

    // ─── GAP-DEPLOY-ROLE: operator-role default + proxy-plane gate ─────

    #[test]
    fn operator_role_default_is_operator() {
        // The clap default for AGENTUM_OPERATOR_ROLE must be `operator` so the
        // out-of-the-box install can create HITL approval requests.
        let cmd = <Config as clap::CommandFactory>::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "operator_role")
            .expect("operator_role arg must exist");
        let default = arg
            .get_default_values()
            .first()
            .map(|s| s.to_string_lossy().to_string())
            .expect("operator_role must carry a default");
        assert_eq!(default, "operator");
    }

    #[test]
    fn operator_role_rank_orders_correctly() {
        assert!(operator_role_rank("viewer") < OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("") < OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("garbage") < OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("operator") >= OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("Operator") >= OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("admin") >= OPERATOR_ROLE_RANK);
        assert!(operator_role_rank("superadmin") >= OPERATOR_ROLE_RANK);
    }

    #[test]
    fn validate_proxy_enabled_with_viewer_role_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.operator_role = "viewer".into();
        cfg.proxy_listen = "127.0.0.1:7081".into();
        let err = cfg.validate().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("AGENTUM_OPERATOR_ROLE=operator"),
            "error must name the required env var: {msg}"
        );
        assert!(
            msg.contains("viewer"),
            "error must echo the current role: {msg}"
        );
    }

    #[test]
    fn validate_proxy_enabled_with_operator_role_passes() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.operator_role = "operator".into();
        cfg.proxy_listen = "127.0.0.1:7081".into();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_proxy_disabled_allows_viewer_role() {
        let _g = EnvGuard::new(ENV_KEYS);
        let mut cfg = valid_config();
        cfg.operator_role = "viewer".into();
        cfg.proxy_listen = String::new();
        assert!(
            cfg.validate().is_ok(),
            "viewer is fine when the proxy plane is off"
        );
    }

    // ─── P1d-i: CLI back-compat + engine subcommand parsing ───────────

    /// Back-compat cardinal invariant: a bare `agentum-pdp` invocation with
    /// today's flags parses EXACTLY as before through `Config`. This is the
    /// legacy path the two-phase dispatch preserves verbatim.
    #[test]
    fn legacy_bare_invocation_parses_as_config() {
        let cfg = Config::try_parse_from([
            "agentum-pdp",
            "--gateway-url",
            "http://localhost:7071",
            "--agent-id",
            "550e8400-e29b-41d4-a716-446655440000",
            "--operator-email",
            "op@example.com",
            "--operator-secret",
            &"a".repeat(64),
        ])
        .expect("legacy bare invocation must parse");
        assert_eq!(cfg.agent_id, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(cfg.operator_email, "op@example.com");
        assert_eq!(cfg.gateway_url, "http://localhost:7071");
    }

    /// Legacy required args still error identically when absent — the two-phase
    /// dispatch must NOT relax the legacy grammar. (No env vars are set for the
    /// required fields in this test, so clap reports the missing arg.)
    #[test]
    fn legacy_missing_required_args_still_errors() {
        let _g = EnvGuard::new(&[
            "AGENTUM_AGENT_ID",
            "AGENTUM_OPERATOR_EMAIL",
            "AGENTUM_OPERATOR_SECRET",
            "AGENTUM_URL",
        ]);
        let err = Config::try_parse_from(["agentum-pdp"])
            .expect_err("bare invocation with no env must still error");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
            "legacy grammar must keep the required-arg error"
        );
    }

    /// `engine install` parses WITHOUT any of the legacy required args — the
    /// whole point of the two-phase split. (`--agent-id` etc. are not on the
    /// `engine` subcommand grammar at all.)
    #[test]
    fn engine_install_parses_without_legacy_required_args() {
        let cli = EngineCli::try_parse_from([
            "agentum-pdp",
            "engine",
            "install",
            "--token",
            "enrol_tok",
            "--gateway",
            "https://central.example",
            "--name",
            "eng-1",
        ])
        .expect("engine install must parse without --agent-id/--operator-secret");
        let EngineTop::Engine { cmd } = cli.top;
        match cmd {
            EngineCmd::Install(args) => {
                assert_eq!(args.token, "enrol_tok");
                assert_eq!(args.gateway, "https://central.example");
                assert_eq!(args.name, "eng-1");
                assert_eq!(args.purpose, "governance");
            }
            EngineCmd::Run(_) => panic!("expected Install"),
        }
    }

    #[test]
    fn engine_run_parses() {
        let cli = EngineCli::try_parse_from(["agentum-pdp", "engine", "run"])
            .expect("engine run must parse");
        let EngineTop::Engine { cmd } = cli.top;
        assert!(matches!(cmd, EngineCmd::Run(_)));
    }

    /// The dispatcher only diverts to the engine tree when argv[1] is `engine`.
    /// (Exercised via the free-standing check `is_engine_invocation` uses.)
    #[test]
    fn apply_store_overrides_prefers_store_and_leaves_none_alone() {
        use crate::engine_creds::EngineCredentials;
        let mut cfg = valid_config();
        cfg.gateway_url = "http://env-gw:7071".into();
        cfg.agent_id = "550e8400-e29b-41d4-a716-446655440000".into();
        cfg.operator_tenant = "env-tenant".into();

        // Store has gateway_url + agent_id (win) but tenant_id None (env kept).
        let store = EngineCredentials {
            gateway_url: Some("https://store-gw".into()),
            agent_id: Some("store-agent".into()),
            tenant_id: None,
            ..Default::default()
        };
        cfg.apply_store_overrides(&store);
        assert_eq!(cfg.gateway_url, "https://store-gw", "store gateway wins");
        assert_eq!(cfg.agent_id, "store-agent", "store agent_id wins");
        assert_eq!(
            cfg.operator_tenant, "env-tenant",
            "None store field must leave the env value untouched"
        );
    }

    #[test]
    fn apply_store_overrides_empty_store_is_noop() {
        use crate::engine_creds::EngineCredentials;
        let mut cfg = valid_config();
        cfg.gateway_url = "http://env-gw:7071".into();
        let before = cfg.gateway_url.clone();
        let agent_before = cfg.agent_id.clone();
        // A default (all-None, empty-string) store must not touch anything —
        // this is the env-only / no-store legacy path.
        cfg.apply_store_overrides(&EngineCredentials::default());
        assert_eq!(cfg.gateway_url, before);
        assert_eq!(cfg.agent_id, agent_before);
    }

    /// VG-15-S5 (c): a signed-config store supplies per-agent operator + service
    /// secrets — they REPLACE the env values (store > env) and the operator
    /// secret's per-agent provenance flips the SSE-degradation flag.
    #[test]
    fn apply_store_overrides_overlays_per_agent_secrets_and_flags_sse_degrade() {
        use crate::engine_creds::EngineCredentials;
        let mut cfg = valid_config();
        cfg.operator_secret = Some("a".repeat(64)); // env-shared secret
        cfg.service_secret = None;
        assert!(!cfg.operator_secret_from_store);

        let store = EngineCredentials {
            operator_secret_hex: Some("d".repeat(64)),
            service_secret_hex: Some("e".repeat(64)),
            ..Default::default()
        };
        cfg.apply_store_overrides(&store);

        assert_eq!(
            cfg.operator_secret.as_deref(),
            Some("d".repeat(64).as_str()),
            "per-agent operator secret must replace the env value (store > env)"
        );
        assert_eq!(
            cfg.service_secret.as_deref(),
            Some("e".repeat(64).as_str()),
            "per-agent service secret must replace the env value (store > env)"
        );
        assert!(
            cfg.operator_secret_from_store,
            "per-agent operator secret must flag SSE degradation"
        );
        // The overlaid secrets still decode.
        assert_eq!(cfg.secret_bytes().expect("op decode").len(), 32);
        assert_eq!(
            cfg.service_secret_bytes()
                .expect("svc decode")
                .unwrap()
                .len(),
            32
        );
    }

    /// VG-15-S5 (d): back-compat — an env-only config with NO store keeps the env
    /// operator secret and does NOT flag SSE degradation (SSE stays enabled).
    #[test]
    fn env_only_no_store_keeps_env_secret_and_sse() {
        use crate::engine_creds::EngineCredentials;
        let mut cfg = valid_config();
        cfg.operator_secret = Some("a".repeat(64));
        cfg.apply_store_overrides(&EngineCredentials::default());
        assert_eq!(
            cfg.operator_secret.as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert!(
            !cfg.operator_secret_from_store,
            "env-only install must not flag SSE degradation"
        );
    }

    /// VG-15-S5: with NEITHER env nor store operator secret, `secret_bytes`
    /// fails (the legacy required-secret failure), so `validate` fails fast.
    #[test]
    fn no_operator_secret_anywhere_fails() {
        let mut cfg = valid_config();
        cfg.operator_secret = None;
        assert!(
            cfg.secret_bytes().is_err(),
            "a config with no operator secret from any source must error"
        );
    }

    /// VG-15-S5 (e): a secret-less (per-agent operator secret from a signed
    /// config) engine must DEGRADE SSE — `should_attempt_sse()` is false so
    /// `run_sidecar` takes the poll-only path and never opens SSE. An env-only
    /// engine (SSE on) still attempts SSE; `PDP_ENABLE_SSE=false` never does.
    #[test]
    fn secret_less_engine_degrades_sse_to_poll_only() {
        use crate::engine_creds::EngineCredentials;

        // Env-only: SSE attempted.
        let mut env_cfg = valid_config();
        env_cfg.enable_sse = true;
        assert!(env_cfg.should_attempt_sse(), "env-only engine attempts SSE");

        // Signed-config (per-agent secret) install: SSE degraded to poll-only.
        let mut store_cfg = valid_config();
        store_cfg.enable_sse = true;
        store_cfg.apply_store_overrides(&EngineCredentials {
            operator_secret_hex: Some("d".repeat(64)),
            service_secret_hex: Some("e".repeat(64)),
            ..Default::default()
        });
        assert!(
            !store_cfg.should_attempt_sse(),
            "per-agent-secret engine must NOT attempt SSE (poll-only degradation)"
        );

        // Explicit disable always wins.
        let mut off_cfg = valid_config();
        off_cfg.enable_sse = false;
        assert!(!off_cfg.should_attempt_sse());
    }

    #[test]
    fn engine_dispatch_recognises_only_engine_prefix() {
        let is_engine = |argv1: Option<&str>| argv1 == Some("engine");
        assert!(is_engine(Some("engine")));
        assert!(!is_engine(Some("--agent-id")));
        assert!(!is_engine(None));
    }

    #[test]
    fn resolve_listen_allowed_uids_invalid_is_rejected() {
        let _g = EnvGuard::new(ENV_KEYS);
        std::env::set_var("PDP_ALLOWED_UIDS", "abc,123");
        let cfg = valid_config();
        let err = cfg.resolve_listen().unwrap_err();
        assert!(err.to_string().contains("PDP_ALLOWED_UIDS"));
    }
}
