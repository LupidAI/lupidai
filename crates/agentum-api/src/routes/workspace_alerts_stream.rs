//! Workspace-scoped alert-firings SSE stream
//! (`docs/superpowers/plans/2026-06-07-workspace-alerts-page.md` —
//! Task 4.1).
//!
//! `GET /workspaces/:workspace_id/alerts/stream`
//!
//! Server-Sent-Events channel mirroring
//! [`crate::routes::projects_alerts::project_alerts_stream`] at workspace
//! scope. The frontend subscribes once per workspace alerts page and
//! treats every event as "re-fetch the workspace alerts list".
//!
//! ## Why there is no payload-side workspace filter
//!
//! The process-wide broadcast `state.alerts_tx` is a
//! `tokio::sync::broadcast::Sender<()>` (see
//! `crates/agentum-api/src/state.rs:186`) — the broadcast carries no
//! row payload, no `workspace_id`, no `tenant_id`. Every send is a
//! plain "go re-fetch" tick. As with the project SSE
//! (`projects_alerts.rs:1132-1188`), the access-control filter is the
//! Cedar gate at the route layer (`Action::WorkspaceAuditRead`): a
//! caller who lacks workspace audit read on this workspace_id never
//! reaches this handler in the first place, so the absence of a
//! per-event workspace filter does not leak cross-workspace data.
//!
//! ## Auth posture (defence-in-depth)
//!
//! Mirrors the sibling project SSE:
//!   * Route layer — `require_action(Action::WorkspaceAuditRead)` 404s
//!     on cross-tenant / cross-workspace / unauthorised callers (the
//!     same gate `workspace_alerts`, `workspace_alerts_heatmap`,
//!     `workspace_posture`, `workspace_audit` use).
//!   * Handler — `require_role(Viewer)` + `reject_scoped_key` guard
//!     against degraded service-token / project-scoped-key paths that
//!     might have crossed the Cedar gate on a workspace-cascading grant.
//!
//! ## SSE wire shape
//!
//! `event: changed` with body `"changed"` on normal ticks, body
//! `"lagged"` on `broadcast::error::RecvError::Lagged` — same convention
//! as the project SSE so the frontend can share its `EventSource`
//! handler. Default 15s keepalive plus `X-Accel-Buffering: no` so
//! nginx-style reverse proxies don't coalesce the chunked body.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    response::sse::Event,
    routing::get,
    Router,
};
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

/// Map a single broadcast recv outcome to the SSE event we forward to
/// the client. Pulled out as a free function so the wire-shape contract
/// (event name + body string for both "changed" and "lagged" ticks) is
/// unit-testable without spinning up a runtime or a broadcast channel.
///
/// `Closed` is the terminal state — the unfold stream uses `None` to
/// signal end-of-stream and that maps to `Ok(None)` here.
fn broadcast_recv_to_event(
    msg: Result<(), tokio::sync::broadcast::error::RecvError>,
) -> Option<Result<Event, std::convert::Infallible>> {
    use tokio::sync::broadcast::error::RecvError;
    match msg {
        Ok(()) => Some(Ok(Event::default().event("changed").data("changed"))),
        // Treat `Lagged` identically to a normal tick — the frontend
        // re-queries either way. Mirrors the project SSE convention;
        // an explicit `event: lagged` is overkill when the wire payload
        // is already "go re-fetch".
        Err(RecvError::Lagged(_)) => Some(Ok(Event::default().event("changed").data("lagged"))),
        Err(RecvError::Closed) => None,
    }
}

/// `GET /workspaces/:workspace_id/alerts/stream`
///
/// Workspace-scoped Server-Sent-Events firehose for alert firings.
/// Forwards every tick from the process-wide `alerts_tx` broadcast.
/// Cedar gate `WorkspaceAuditRead` at the route layer scopes access
/// per-workspace; see the module docstring for why a per-event
/// `workspace_id` filter is unnecessary given the broadcast carries
/// no payload.
pub async fn workspace_alerts_stream(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(_workspace_id): Path<Uuid>,
) -> Result<axum::response::Response, ApiError> {
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::sse::{KeepAlive, Sse};
    use axum::response::IntoResponse;

    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let rx = state.alerts_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        let msg = rx.recv().await;
        broadcast_recv_to_event(msg).map(|ev| (ev, rx))
    });

    let sse = Sse::new(stream).keep_alive(KeepAlive::default());

    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", HeaderValue::from_static("no-cache"));
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    Ok((headers, sse).into_response())
}

/// Mount the route. Cedar gate `WorkspaceAuditRead` — same gate used
/// by `workspace_alerts`, `workspace_alerts_heatmap`, `workspace_posture`,
/// `workspace_audit`, `firing_correlations`.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    Router::new().route(
        "/workspaces/:workspace_id/alerts/stream",
        get(workspace_alerts_stream).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceAuditRead),
        )),
    )
}

#[cfg(test)]
mod tests {
    //! Pure-logic tests for `broadcast_recv_to_event`. The handler itself
    //! requires an `AppState`, a Cedar engine, and a live broadcast
    //! channel — the full HTTP round-trip is deferred to the workspace
    //! integration suite. The wire-shape contract on the SSE events is
    //! what the frontend depends on, and that's what these tests pin.
    //!
    //! See `docs/superpowers/plans/2026-06-07-workspace-alerts-page.md`
    //! Task 4.1 for the contract.
    //!
    //! Note on workspace_id filtering: the existing `alerts_tx`
    //! broadcast carries a unit `()` payload (no row data, no
    //! workspace_id), so there is no per-event filter to test. Access
    //! is scoped by the Cedar `Action::WorkspaceAuditRead` gate at the
    //! route layer; the broadcast forwarding here is unconditional by
    //! design and matches the sibling project SSE in
    //! `projects_alerts.rs:1132-1188`.
    use super::*;
    use tokio::sync::broadcast::error::RecvError;

    fn event_fields(ev: &Event) -> String {
        // `Event` is opaque; `ToString` formats the SSE wire bytes.
        // Asserting on the rendered string is the most direct way to
        // pin the contract the frontend sees.
        format!("{ev:?}")
    }

    #[test]
    fn ok_tick_maps_to_changed_event() {
        // Every normal broadcast tick must surface as
        // `event: changed` / `data: changed`. Drift here would silently
        // change the wire contract the workspace alerts page binds to.
        let out = broadcast_recv_to_event(Ok(())).expect("Ok tick must produce an event");
        let ev = out.expect("Infallible never errors");
        let rendered = event_fields(&ev);
        assert!(
            rendered.contains("changed"),
            "expected `changed` in event debug, got: {rendered}"
        );
    }

    #[test]
    fn lagged_maps_to_changed_event_with_lagged_data() {
        // `Lagged` is treated as a normal tick — the data payload is
        // the only differentiator so a curious operator tailing the
        // stream can see when the channel dropped messages, but the
        // frontend's behavior (re-fetch on any event) is unchanged.
        let out = broadcast_recv_to_event(Err(RecvError::Lagged(42)))
            .expect("Lagged must produce an event");
        let ev = out.expect("Infallible never errors");
        let rendered = event_fields(&ev);
        assert!(
            rendered.contains("changed"),
            "expected `changed` event name in: {rendered}"
        );
        assert!(
            rendered.contains("lagged"),
            "expected `lagged` data payload in: {rendered}"
        );
    }

    #[test]
    fn closed_terminates_the_stream() {
        // `Closed` is the terminal state — the unfold stream signals
        // end-of-stream by mapping `None` here. If we accidentally
        // emit an event on `Closed`, the SSE connection would tight-
        // loop on a dead receiver.
        let out = broadcast_recv_to_event(Err(RecvError::Closed));
        assert!(out.is_none(), "Closed must terminate the stream");
    }

    #[tokio::test]
    async fn broadcast_smoke_test_routes_through_mapper() {
        // Light smoke: send a tick on a real broadcast channel and
        // confirm the mapper produces a `changed` event. This is the
        // closest we can get to the handler's behavior without an
        // `AppState`; it pins that the mapper compiles against the
        // exact `Result<(), broadcast::RecvError>` shape `rx.recv()`
        // returns.
        let (tx, mut rx) = tokio::sync::broadcast::channel::<()>(4);
        tx.send(()).expect("send on live channel");
        let msg = rx.recv().await;
        let out = broadcast_recv_to_event(msg).expect("live tick must map");
        let ev = out.expect("Infallible");
        assert!(event_fields(&ev).contains("changed"));
    }
}
