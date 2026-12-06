//! `mock-central` — a tiny reference central server for the open-source
//! Agentum/Lupid engine (ENG-3).
//!
//! The PDP server (`agentum-pdp`) normally pulls its `EnforcementBundle` from
//! the proprietary central plane over HTTP, re-syncs on SSE invalidation, and
//! ships audit back up. Without a central, the OSS engine cannot demonstrate
//! that full loop. This binary closes that gap: it compiles a customer-authored
//! `<agent>.lupid.yaml` manifest into an in-memory `EnforcementBundle` (reusing
//! the same DB-free compile path as `lupid-bundle`, ENG-2) and serves it on the
//! exact routes the PDP fetches, with a working SSE invalidation channel and an
//! audit sink — so an operator can run a real local PDP against it end-to-end.
//!
//! ```text
//! mock-central --manifest <path.lupid.yaml> [--port 7071] [--agent-id <id>]
//! ```
//!
//! ## Endpoints
//! - `GET  /api/v1/service/policies/:agent_id/bundle` — primary bundle pull.
//! - `GET  /api/v1/policies/:agent_id` (`?bundle=true`) — legacy bundle pull.
//! - `GET  /api/v1/policy/stream` — SSE; keepalive comment every ~15s, pushes
//!   `event: policy` to every connected client on invalidation.
//! - `POST /admin/invalidate` — triggers the SSE `event: policy` broadcast.
//! - `POST /api/v1/audit/ingest/batch` (+ catch `/api/v1/logs`) — audit sink.
//! - `GET  /health` — liveness.
//!
//! ## Auth
//! This is a LOCAL reference server: it does NOT verify the service/operator
//! HMAC (`X-Agentum-Operator`). Any (or no) auth header is accepted. A real
//! central MUST verify the header; this mock deliberately does not so an
//! operator can run the demo loop without minting credentials. The startup log
//! restates this.
//!
//! This is a NEW binary in the `agentum-pdp` crate; it does not touch the
//! server's env-driven `main.rs` entry point.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agentum_pdp::bundle_authoring::{compile_manifest, parse_and_validate, resolve_agent_id};
use agentum_pdp::state::EnforcementBundle;
use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use futures::stream::{self, Stream};
use tokio::sync::broadcast;

#[derive(Debug, Parser)]
#[command(
    name = "mock-central",
    about = "Reference central: serve a locally-authored bundle + SSE invalidation + audit sink so a local PDP can run the full engine loop with no proprietary central."
)]
struct Cli {
    /// Path to the `<agent>.lupid.yaml` manifest to compile + serve.
    #[arg(long)]
    manifest: std::path::PathBuf,

    /// TCP port to bind on `127.0.0.1`. Defaults to 7071 (the dev API port).
    #[arg(long, default_value_t = 7071)]
    port: u16,

    /// Stable agent identifier this bundle governs. Defaults to
    /// `metadata.agent_id` then `metadata.name` from the manifest. The bundle is
    /// served for ANY requested `:agent_id` (single-agent reference server), but
    /// this value is what the startup launch hint prints.
    #[arg(long)]
    agent_id: Option<String>,

    /// OPTIONAL operator-plane config overlay (JSON) deep-merged onto the
    /// manifest-compiled bundle before serving. Lets local tests exercise
    /// EnforcementBundle fields the manifest does not carry — `dlp`,
    /// `header_dimension_sources`, `mcp_servers`/grants — i.e. what production
    /// central projects. Overlay keys win; the compiled base stays correct.
    #[arg(long)]
    bundle_overlay: Option<std::path::PathBuf>,
}

/// Shared server state: the compiled bundle, the SSE broadcast channel, and an
/// audit-event counter.
struct AppState {
    /// The compiled bundle, served verbatim on every pull. `EnforcementBundle`
    /// derives `Serialize` and its field names match the PDP's `BundleResponse`
    /// deserialiser field-for-field (`crates/agentum-pdp/src/sync.rs`), so we
    /// serialise it directly — no separate wire struct, no drift.
    bundle: EnforcementBundle,
    /// SSE invalidation fan-out. Each connected `/policy/stream` client holds a
    /// receiver; `/admin/invalidate` sends a unit value that becomes an
    /// `event: policy` frame for every subscriber.
    invalidate_tx: broadcast::Sender<()>,
    /// Total audit events received across all `ingest` batches (observability).
    audit_events: AtomicU64,
}

/// Recursively deep-merge `overlay` into `base`: object values merge key-by-key,
/// any non-object overlay value replaces. Used to layer operator-plane bundle
/// fields onto the manifest-compiled base for local testing.
fn merge_json(base: &mut serde_json::Value, overlay: &serde_json::Value) {
    match (base, overlay) {
        (serde_json::Value::Object(b), serde_json::Value::Object(o)) => {
            for (k, v) in o {
                merge_json(b.entry(k.clone()).or_insert(serde_json::Value::Null), v);
            }
        }
        (b, o) => *b = o.clone(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // Compile the manifest → in-memory bundle (shared ENG-2 path).
    let yaml = std::fs::read_to_string(&cli.manifest)
        .with_context(|| format!("failed to read manifest at {}", cli.manifest.display()))?;
    let manifest = parse_and_validate(&yaml)
        .with_context(|| format!("manifest at {}", cli.manifest.display()))?;
    let agent_id = resolve_agent_id(cli.agent_id.as_deref(), &manifest)?;
    let compiled = compile_manifest(&manifest, &agent_id)?;

    // Optional operator-plane overlay (dlp / header_dimension_sources / mcp),
    // deep-merged onto the compiler-correct base bundle.
    let mut bundle = compiled.bundle;
    if let Some(overlay_path) = cli.bundle_overlay.as_ref() {
        let overlay_str = std::fs::read_to_string(overlay_path).with_context(|| {
            format!(
                "failed to read bundle overlay at {}",
                overlay_path.display()
            )
        })?;
        let overlay: serde_json::Value = serde_json::from_str(&overlay_str).with_context(|| {
            format!(
                "bundle overlay at {} is not valid JSON",
                overlay_path.display()
            )
        })?;
        let mut base = serde_json::to_value(&bundle).context("serialize compiled bundle")?;
        merge_json(&mut base, &overlay);
        bundle = serde_json::from_value(base)
            .context("re-deserialize merged bundle — check overlay field shapes")?;
        tracing::info!(overlay = %overlay_path.display(),
            "applied bundle overlay (operator-plane: dlp / header_dimension_sources / mcp)");
    }

    let (invalidate_tx, _rx) = broadcast::channel::<()>(64);
    let state = Arc::new(AppState {
        bundle,
        invalidate_tx,
        audit_events: AtomicU64::new(0),
    });

    let app = Router::new()
        // Primary service-pull route.
        .route("/api/v1/service/policies/:agent_id/bundle", get(get_bundle))
        // Legacy operator-pull route (`?bundle=true`).
        .route("/api/v1/policies/:agent_id", get(get_bundle_legacy))
        // SSE invalidation stream.
        .route("/api/v1/policy/stream", get(policy_stream))
        // Demo trigger for live invalidation.
        .route("/admin/invalidate", post(admin_invalidate))
        // Audit sink (batch + a permissive catch for the SDK `/logs` shape).
        .route("/api/v1/audit/ingest/batch", post(audit_ingest))
        .route("/api/v1/logs", post(audit_ingest))
        .route("/health", get(|| async { StatusCode::OK }))
        .with_state(Arc::clone(&state));

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], cli.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind {addr}"))?;
    let bound = listener.local_addr().unwrap_or(addr);

    print_launch_hint(
        &agent_id,
        bound.port(),
        compiled.tool_count,
        compiled.cap_count,
    );

    axum::serve(listener, app)
        .await
        .context("mock-central server error")?;
    Ok(())
}

/// Serialise the bundle into the `BundleResponse` JSON shape the PDP fetches.
///
/// `EnforcementBundle` derives `Serialize`; its field names line up with the
/// PDP's `BundleResponse` deserialiser (every field present), so a direct
/// `Json(&bundle)` is byte-compatible with what `fetch_policy` expects.
async fn get_bundle(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    tracing::info!(requested_agent_id = %agent_id, "serving bundle (service-pull route)");
    (StatusCode::OK, Json(state.bundle.clone()))
}

/// Legacy `GET /api/v1/policies/:agent_id` route. The PDP appends
/// `?bundle=true`; we ignore the query param and always serve the full bundle
/// (the legacy non-bundle shape is a strict subset, so this stays compatible).
async fn get_bundle_legacy(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    tracing::info!(requested_agent_id = %agent_id, "serving bundle (legacy route)");
    (StatusCode::OK, Json(state.bundle.clone()))
}

/// SSE invalidation stream. Each client gets a fresh broadcast receiver; an
/// `/admin/invalidate` send becomes an `event: policy` frame here. The PDP's
/// subscriber re-syncs on `event: policy` and ignores the (empty) payload
/// (`crates/agentum-pdp/src/sse_subscriber.rs`). A keepalive comment goes out
/// every ~15s so idle proxies don't drop the connection.
async fn policy_stream(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.invalidate_tx.subscribe();
    tracing::info!("policy/stream client connected");
    // Drive a `futures::stream` off the broadcast receiver (no extra
    // tokio-stream dep). Each successful receive becomes a `policy` event; a
    // `Lagged` overflow becomes a `lagged` event (the PDP treats both as
    // "refetch"). On `Closed` the stream ends and the SSE connection closes.
    let stream = stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(()) => {
                let ev: Result<Event, std::convert::Infallible> =
                    Ok(Event::default().event("policy").data("{}"));
                Some((ev, rx))
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                let ev: Result<Event, std::convert::Infallible> =
                    Ok(Event::default().event("lagged").data("{}"));
                Some((ev, rx))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

/// Trigger an SSE `event: policy` broadcast to every connected client so the
/// operator can demo live policy invalidation → PDP re-fetch.
async fn admin_invalidate(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // `send` errors only when there are zero receivers; that's fine — nothing
    // to invalidate. Report the count either way.
    let receivers = state.invalidate_tx.send(()).unwrap_or(0);
    tracing::info!(receivers, "admin/invalidate — broadcast policy event");
    (
        StatusCode::OK,
        Json(serde_json::json!({ "invalidated": true, "receivers": receivers })),
    )
}

/// Audit sink: accept any JSON body, count the events it carries, log, return
/// 200. Mirrors central's `POST /api/v1/audit/ingest/batch` so the PDP's audit
/// shipper sees a 2xx and never spills/retries. We count array length when the
/// body is a JSON array (the batch shape) or `{"events":[...]}`, else 1.
async fn audit_ingest(
    State(state): State<Arc<AppState>>,
    body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    // Normalise the batch into a flat event list (accepts a bare array, an
    // `{events:[...]}` envelope, or a single object).
    let events: Vec<serde_json::Value> = match body.as_ref().map(|Json(v)| v) {
        Some(serde_json::Value::Array(items)) => items.clone(),
        Some(serde_json::Value::Object(map)) => map
            .get("events")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_else(|| vec![serde_json::Value::Object(map.clone())]),
        Some(other) => vec![other.clone()],
        None => Vec::new(),
    };
    let n = events.len() as u64;
    // Persist every event to a JSONL sink so local tests can ASSERT audit shapes
    // (eP1 llm_turn_observed, llm_tool_call_blocked, tokens/cost, tool_sequence)
    // WITHOUT a real ClickHouse. Path via MOCK_AUDIT_SINK (default /tmp/...).
    if n > 0 {
        let path = std::env::var("MOCK_AUDIT_SINK")
            .unwrap_or_else(|_| "/tmp/agentum-mock-audit-sink.jsonl".to_string());
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                for ev in &events {
                    let _ = writeln!(f, "{ev}");
                }
            }
            Err(e) => tracing::warn!(error = %e, path, "audit sink: could not open sink file"),
        }
    }
    let total = state.audit_events.fetch_add(n, Ordering::Relaxed) + n;
    tracing::info!(received = n, total, "received {n} audit events -> sink");
    (StatusCode::OK, Json(serde_json::json!({ "accepted": n })))
}

/// Print the served agent id and the exact command to run a local PDP against
/// this mock. The mock does not enforce auth, but a real PDP still derives its
/// disk-cache key from `AGENTUM_OPERATOR_SECRET`, so we include a sample secret.
fn print_launch_hint(agent_id: &str, port: u16, tool_count: usize, cap_count: usize) {
    let base = format!("http://localhost:{port}");
    println!("mock-central serving a locally-authored bundle:");
    println!("  agent_id:     {agent_id}");
    println!("  tools:        {tool_count}");
    println!("  capabilities: {cap_count}");
    println!("  base URL:     {base}");
    println!();
    println!("AUTH: this reference server does NOT verify the X-Agentum-Operator HMAC.");
    println!("      Any (or no) auth header is accepted — local demo only.");
    println!();
    println!("run a local PDP against this mock-central:");
    println!(
        "  AGENTUM_URL={base} \\\n    AGENTUM_OPERATOR_SECRET=0000000000000000000000000000000000000000000000000000000000000000 \\\n    PDP_POLICY_CACHE_DIR=/tmp/agentum-pdp \\\n    agentum-pdp --agent-id {agent_id}"
    );
    println!();
    println!("trigger a live invalidation (PDP re-fetches the bundle):");
    println!("  curl -XPOST {base}/admin/invalidate");
}
