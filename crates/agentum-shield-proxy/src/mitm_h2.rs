//! HTTP/2 MITM termination + forwarding for shield-proxy.
//!
//! Client-facing path:
//!   1. TLS accept already done by caller; they hand us a `TlsStream` whose
//!      `alpn_protocol()` negotiated to `b"h2"`.
//!   2. `h2::server::handshake` completes the HTTP/2 connection preface.
//!   3. `accept()` loop yields `(Request, Respond)` per client stream.
//!
//! Upstream path:
//!   1. Fresh `TcpStream::connect(upstream_host_port)` (no SO_ORIGINAL_DST
//!      this side — we know the real target from SNI + CONNECT host).
//!   2. `TlsConnector::connect(SNI)` using system roots, ALPN advertises
//!      `[h2, http/1.1]`. Upstream picks h2.
//!   3. `h2::client::handshake` → `SendRequest`.
//!
//! Per stream:
//!   - Re-build `http::Request` for upstream from client's method/uri/headers,
//!     stripping hop-by-hop headers.
//!   - Open upstream stream, pipe client DATA frames → upstream DATA frames
//!     until client `END_STREAM`.
//!   - Pipe upstream response headers + DATA frames → client until upstream
//!     `END_STREAM`.
//!   - Log an audit event with byte counts, status, latency.
//!
//! Response-side enforcement (GR-03, Phase 4): the response path now runs the
//! same Gate-1/2/3 + SSE tool-call filtering the H1 path does. Non-streaming
//! LLM responses are buffered (8 MiB cap) and passed through
//! `body_filter::evaluate_non_streaming_body`; SSE responses are piped through
//! `body_filter::filter_sse_stream` via the `RecvStreamReader` /
//! `SendStreamWriter` adapters below. Non-LLM hosts stay verbatim-piped.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::{
    client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream, TlsConnector,
};
use tracing::{debug, info, warn};

use crate::endpoint_ctx::EndpointMitmContext;

/// Run an HTTP/2 MITM session for one intercepted TCP connection.
///
/// `client_tls` is already post-handshake with ALPN = h2.
/// `sni` is the SNI the client sent (e.g. `api.anthropic.com`).
/// `upstream_addr` is the "host:port" to dial for the real upstream.
///
/// Returns `(bytes_up_total, bytes_down_total)` across all streams on the
/// connection — callers report these in the same schema as the h1 path.
pub async fn handle_mitm_h2_connection(
    client_tls: ServerTlsStream<TcpStream>,
    sni: &str,
    upstream_addr: &str,
    ctx: &Arc<EndpointMitmContext>,
    upstream_connector: &TlsConnector,
) -> anyhow::Result<(u64, u64)> {
    let t0 = Instant::now();

    // 1. Dial upstream TCP + TLS with h2 ALPN.
    let upstream_tcp = crate::upstream::dial(
        upstream_addr,
        Some(sni),
        crate::upstream::DEFAULT_CONNECT_TIMEOUT,
    )
    .await
    .with_context(|| format!("connect upstream {upstream_addr}"))?;
    let server_name =
        ServerName::try_from(sni.to_string()).with_context(|| format!("invalid SNI {sni}"))?;
    let upstream_tls = upstream_connector
        .connect(server_name, upstream_tcp)
        .await
        .with_context(|| format!("upstream TLS handshake to {sni}"))?;

    let upstream_alpn = upstream_tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    if upstream_alpn.as_deref() != Some("h2") {
        warn!(
            sni,
            upstream_addr,
            upstream_alpn = ?upstream_alpn,
            "upstream did not negotiate h2 — downgrading to h1 passthrough"
        );
        anyhow::bail!("upstream ALPN={:?} (wanted h2) for {sni}", upstream_alpn);
    }

    // 2. h2 server handshake with the client.
    //
    // Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441) so the client may
    // open Extended-CONNECT streams (WebSocket-over-HTTP/2, e.g. Codex's
    // ChatGPT-auth backend). Without this the server silently RSTs the
    // CONNECT+`:protocol` stream and the agent falls back to an ungoverned
    // bare-IP HTTPS leg. This flag only changes CONNECT handling — non-CONNECT
    // streams are unaffected. (EP-WS-H2 P1.2)
    let mut h2_server = h2::server::Builder::new()
        .enable_connect_protocol()
        .handshake(client_tls)
        .await
        .context("h2 server handshake (client-facing)")?;

    // 3. h2 client handshake with upstream.
    let (h2_send, h2_conn) = h2::client::handshake(upstream_tls)
        .await
        .context("h2 client handshake (upstream)")?;

    // Upstream connection driver — runs the h2 protocol loop. Must be
    // polled concurrently with our accept()/send_request() calls or the
    // whole session stalls.
    tokio::spawn(async move {
        if let Err(e) = h2_conn.await {
            debug!(error = %e, "upstream h2 connection ended");
        }
    });

    info!(sni, upstream_addr, "h2 MITM session established");

    // Shared counters for the whole connection.
    let bytes_up = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let bytes_down = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stream_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

    // 4. accept() loop: per client stream, fan out a request proxy task.
    loop {
        let accept_res = h2_server.accept().await;
        let (client_req, mut client_respond) = match accept_res {
            Some(Ok(pair)) => pair,
            Some(Err(e)) => {
                warn!(error = %e, "h2 client accept error");
                break;
            }
            None => break, // client closed the connection cleanly
        };

        let h2_send_clone = h2_send.clone();
        let sni_owned = sni.to_string();
        let bytes_up_c = Arc::clone(&bytes_up);
        let bytes_down_c = Arc::clone(&bytes_down);
        let stream_count_c = Arc::clone(&stream_count);
        let ctx_c = Arc::clone(ctx);

        tokio::spawn(async move {
            let sid = stream_count_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Err(e) = proxy_one_stream(
                client_req,
                &mut client_respond,
                h2_send_clone,
                &sni_owned,
                sid,
                &bytes_up_c,
                &bytes_down_c,
                &ctx_c,
            )
            .await
            {
                warn!(sni = sni_owned, stream_id = sid, error = %e, "h2 stream proxy failed");
                // Best-effort: respond 502 so the client doesn't hang.
                let resp = Response::builder().status(502).body(()).unwrap();
                let _ = client_respond.send_response(resp, true);
            }
        });
    }

    let bu = bytes_up.load(std::sync::atomic::Ordering::Relaxed);
    let bd = bytes_down.load(std::sync::atomic::Ordering::Relaxed);
    let streams = stream_count.load(std::sync::atomic::Ordering::Relaxed);
    info!(
        sni,
        upstream_addr,
        streams,
        bytes_up = bu,
        bytes_down = bd,
        elapsed_ms = t0.elapsed().as_millis() as u64,
        "h2 MITM session finished"
    );
    Ok((bu, bd))
}

/// Proxy one client stream end-to-end to a newly-issued upstream stream.
///
/// Flow:
///   client → request headers → upstream (via send_request)
///   client → request body (DATA frames) → upstream.send_data
///   upstream → response headers → client (via send_response)
///   upstream → response body (DATA frames) → client.send_data
// reason: each parameter is a distinct h2 stream / metric handle owned by the
// caller; bundling into a struct doesn't simplify the per-stream call site.
#[allow(clippy::too_many_arguments)]
async fn proxy_one_stream(
    client_req: Request<h2::RecvStream>,
    client_respond: &mut h2::server::SendResponse<Bytes>,
    mut h2_send: h2::client::SendRequest<Bytes>,
    sni: &str,
    stream_id: u32,
    bytes_up: &std::sync::atomic::AtomicU64,
    bytes_down: &std::sync::atomic::AtomicU64,
    ctx: &Arc<EndpointMitmContext>,
) -> anyhow::Result<()> {
    let (req_parts, mut client_body) = client_req.into_parts();

    // EP-WS-H2 P1.5 instrumentation: surface method + :protocol for EVERY h2
    // stream so we can confirm whether codex sends CONNECT+:protocol=websocket.
    info!(
        sni,
        stream_id,
        method = %req_parts.method,
        protocol = ?req_parts.extensions.get::<h2::ext::Protocol>().map(|p| p.as_str().to_string()),
        "EPWS: h2 stream accepted (method/protocol)"
    );

    // EP-WS-H2 P1.4 — RFC 8441 Extended CONNECT dispatch. A CONNECT stream
    // carrying the `:protocol = websocket` pseudo-header (surfaced by h2 in the
    // request extensions) is a WebSocket-over-HTTP/2 tunnel (e.g. Codex's
    // ChatGPT-auth backend). Route it to the bidirectional relay; non-CONNECT
    // and non-websocket streams fall through to the normal request/response
    // proxy below untouched.
    if req_parts.method == http::Method::CONNECT {
        let is_websocket = req_parts
            .extensions
            .get::<h2::ext::Protocol>()
            .map(|p| p.as_str().eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        if is_websocket {
            return proxy_extended_connect(
                &req_parts,
                client_body,
                client_respond,
                h2_send,
                sni,
                stream_id,
                bytes_up,
                bytes_down,
                ctx,
            )
            .await;
        }
    }

    let req_path_string = req_parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    info!(
        sni,
        stream_id,
        method = %req_parts.method,
        path = %req_path_string,
        "h2: accepted client stream"
    );

    // Build upstream request. Keep method, path, :scheme, :authority;
    // strip hop-by-hop headers (forbidden in h2 anyway, but some clients
    // still send).
    let mut upstream_req = Request::builder()
        .method(req_parts.method.clone())
        .uri(req_parts.uri.clone());
    {
        let headers_mut = upstream_req.headers_mut().expect("builder ok");
        for (name, value) in req_parts.headers.iter() {
            if is_hop_by_hop(name) {
                continue;
            }
            headers_mut.insert(name.clone(), value.clone());
        }
    }
    let upstream_req = upstream_req.body(()).context("build upstream request")?;

    // Wait for the upstream h2 connection to be ready. Required before
    // calling send_request per h2 crate docs.
    h2_send = h2_send.ready().await.context("upstream h2 ready")?;

    // Buffer the request body so Gate-1/2/3 can scan it before we
    // commit to forwarding. Modern LLM clients never send huge requests
    // (prompts + tool calls are under ~1 MiB typical). Cap at 8 MiB to
    // prevent memory blowup on pathological cases; anything larger falls
    // through uninspected with a `body_too_large` audit.
    const MAX_REQ_BODY_BYTES: usize = 8 * 1024 * 1024;
    let client_has_body = !client_body.is_end_stream();
    let mut req_body_buf: Vec<u8> = Vec::new();
    let mut req_body_truncated = false;

    if client_has_body {
        loop {
            match client_body.data().await {
                Some(Ok(chunk)) => {
                    bytes_up.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    let _ = client_body.flow_control().release_capacity(chunk.len());
                    if req_body_buf.len() + chunk.len() <= MAX_REQ_BODY_BYTES {
                        req_body_buf.extend_from_slice(&chunk);
                    } else {
                        req_body_truncated = true;
                    }
                }
                Some(Err(e)) => return Err(anyhow::anyhow!("client body read error: {e}")),
                None => break,
            }
        }
    }
    let req_trailers = client_body.trailers().await.ok().flatten();

    // Gate-1/2/3 scan on the buffered body.
    // Provider detection mirrors the h1 path: SNI + path classification
    // returns a known LlmProvider or None. Skip scans when we can't
    // classify — the proxy is still forwarding, just with no body filter.
    let req_decision = scan_request_body(
        &req_parts.headers,
        &req_path_string,
        req_parts.uri.authority().map(|a| a.as_str()),
        sni,
        &req_body_buf,
        req_body_truncated,
        ctx.as_ref(),
    );

    if let Some((status, reason)) = req_decision.block {
        warn!(
            sni,
            stream_id,
            status,
            reason = %reason,
            "h2: Gate decided BLOCK — responding without forwarding upstream"
        );
        let resp = Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(())
            .unwrap();
        let mut send = client_respond
            .send_response(resp, false)
            .context("send block headers")?;
        // R53 — when the gate supplied a custom body (the MCP JSON-RPC error
        // envelope), send it verbatim. Otherwise fall back to the generic
        // shield-blocked envelope used by the DLP/Gate-3 blocks.
        let body_json = if let Some(custom) = req_decision.custom_body {
            custom
        } else {
            format!(
                r#"{{"error":{{"type":"agentum_shield_blocked","message":"{}"}}}}"#,
                reason.replace('"', "\\\"")
            )
        };
        let _ = send.send_data(Bytes::from(body_json.into_bytes()), true);
        return Ok(());
    }

    // Open upstream stream with the buffered body length known up-front.
    let open_with_end = !client_has_body || (req_body_buf.is_empty() && req_trailers.is_none());
    let (upstream_resp_fut, mut upstream_send_body) = h2_send
        .send_request(upstream_req, open_with_end)
        .context("send request upstream")?;

    if !open_with_end {
        if !req_body_buf.is_empty() {
            upstream_send_body
                .send_data(Bytes::from(req_body_buf), req_trailers.is_none())
                .context("forward buffered request body upstream")?;
        }
        if let Some(tr) = req_trailers {
            upstream_send_body
                .send_trailers(tr)
                .context("forward request trailers")?;
        } else if client_has_body {
            // No trailers but body was present — explicitly end_stream.
            let _ = upstream_send_body.send_data(Bytes::new(), true);
        }
    }

    // 5. Await upstream response.
    let upstream_resp = upstream_resp_fut.await.context("upstream response")?;
    let (upstream_parts, mut upstream_body) = upstream_resp.into_parts();

    debug!(
        sni,
        stream_id,
        status = upstream_parts.status.as_u16(),
        "h2: received upstream response"
    );

    // GR-03 Phase 4: classify the response so the H2 path runs the same
    // Gate-1/2/3 + SSE tool-call filtering the H1 path does.
    let provider = agentum_llm_filter::detect_provider(sni, &req_path_string);
    let is_sse = upstream_parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("text/event-stream"))
        .unwrap_or(false);

    // Pre-check: does upstream have a body? We always assume body unless
    // :status ∈ {204, 304}.
    let no_body_status = matches!(upstream_parts.status.as_u16(), 204 | 304);

    // Bodyless statuses and non-LLM hosts both take the verbatim pipe: no
    // body to inspect, or not an LLM flow we govern. An LLM provider with a
    // body takes the inspected path below.
    let inspected_provider = if no_body_status { None } else { provider };

    match inspected_provider {
        None => {
            let client_resp = build_client_response(&upstream_parts, false);
            let mut client_send_body = client_respond
                .send_response(client_resp, no_body_status)
                .context("send response headers to client")?;
            if !no_body_status {
                pipe_response_verbatim(&mut upstream_body, &mut client_send_body, bytes_down)
                    .await?;
            }
        }

        // Non-streaming LLM response → buffer (8 MiB cap) + evaluate Gate-1/2/3.
        Some(p) if !is_sse => {
            const MAX_RESP_BODY_BYTES: usize = 8 * 1024 * 1024;
            let mut buf: Vec<u8> = Vec::new();
            let mut too_large = false;
            loop {
                match upstream_body.data().await {
                    Some(Ok(chunk)) => {
                        bytes_down
                            .fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        let _ = upstream_body.flow_control().release_capacity(chunk.len());
                        if !too_large && buf.len() + chunk.len() <= MAX_RESP_BODY_BYTES {
                            buf.extend_from_slice(&chunk);
                        } else {
                            too_large = true;
                        }
                    }
                    Some(Err(e)) => return Err(anyhow::anyhow!("upstream body read error: {e}")),
                    None => break,
                }
            }
            let trailers = upstream_body.trailers().await.ok().flatten();

            if too_large {
                warn!(
                    sni,
                    stream_id, "h2 response body_too_large — forwarding uninspected"
                );
                // Forward verbatim from the truncated buffer; we already
                // released capacity, so just send what we buffered + close.
                let client_resp = build_client_response(&upstream_parts, false);
                let mut send = client_respond
                    .send_response(client_resp, false)
                    .context("send response headers to client")?;
                if !buf.is_empty() {
                    send.send_data(Bytes::from(buf), trailers.is_none())
                        .context("forward oversized response body")?;
                }
                finish_client_body(&mut send, trailers)?;
                return Ok(());
            }

            let gate2_allow = crate::mitm::build_gate2_allow_with_posture(
                ctx.pdp_engine.clone(),
                ctx.agent_id.clone().unwrap_or_default(),
                sni.to_string(),
                ctx.posture.clone(),
            );
            // eP1d-nonstream: the evaluator now also returns the per-tool
            // decisions; the endpoint plane does not build the PDP behavior
            // dataset, so we discard them here.
            // H9 (lock-step with H1): a `content-encoding`-compressed body
            // must be decoded before evaluation or the JSON parse fails and
            // the response is forwarded ungoverned. H2 has no chunked
            // framing. The decoded copy is only used for inspection; when
            // nothing is rewritten the original bytes are forwarded.
            let decoded = h2_decode_body(&upstream_parts.headers, &buf);
            let (rewritten, _decisions) =
                agentum_mitm_core::body_filter::evaluate_non_streaming_body(
                    p,
                    decoded.as_deref().unwrap_or(&buf),
                    ctx.agent_id.as_deref().unwrap_or(""),
                    "",  // session_id
                    "",  // tenant_id — filled from DeviceContext inside emit
                    &[], // declared_tools — no Gate-1 on endpoint yet
                    "",  // trust_level
                    ctx.as_ref(),
                    sni,
                    gate2_allow,
                )
                .await;

            match rewritten {
                Some(new_body) => {
                    // Drop content-length/content-encoding — the rewritten body
                    // is plain JSON of a different size — then set an exact
                    // content-length equal to the bytes sent (H9).
                    let mut client_resp = build_client_response(&upstream_parts, true);
                    client_resp.headers_mut().insert(
                        http::header::CONTENT_LENGTH,
                        http::HeaderValue::from(new_body.len()),
                    );
                    let mut send = client_respond
                        .send_response(client_resp, false)
                        .context("send rewritten response headers")?;
                    send.send_data(Bytes::from(new_body), true)
                        .context("send rewritten response body")?;
                }
                None => {
                    let client_resp = build_client_response(&upstream_parts, false);
                    let mut send = client_respond
                        .send_response(client_resp, false)
                        .context("send response headers to client")?;
                    if !buf.is_empty() {
                        send.send_data(Bytes::from(buf), trailers.is_none())
                            .context("forward buffered response body")?;
                    }
                    finish_client_body(&mut send, trailers)?;
                }
            }
        }

        // SSE streaming LLM response → stream through filter_sse_stream.
        Some(p) => {
            // Strip content-encoding + content-length: the filter re-emits
            // raw SSE payload bytes (mirror mitm.rs:345).
            let client_resp = build_client_response(&upstream_parts, true);
            let send = client_respond
                .send_response(client_resp, false)
                .context("send SSE response headers to client")?;

            let cedar_check: Option<agentum_llm_filter::StreamingCedarCheck> =
                Some(crate::mitm::build_streaming_cedar_check_with_posture(
                    ctx.pdp_engine.clone(),
                    ctx.agent_id.clone(),
                    sni,
                    ctx.posture.clone(),
                ));

            let mut reader = RecvStreamReader::new(upstream_body, bytes_down);
            let mut writer = SendStreamWriter::new(send);
            // H2 DATA frames carry raw SSE payload — no HTTP/1.1 chunk framing
            // in either direction, hence is_chunked=false, output_chunked=false.
            agentum_mitm_core::body_filter::filter_sse_stream(
                &mut reader,
                &mut writer,
                p,
                ctx.agent_id.as_deref().unwrap_or(""),
                "",  // session_id
                "",  // tenant_id
                &[], // declared_tools
                "",  // trust_level
                ctx.as_ref(),
                sni,
                false, // is_chunked
                false, // output_chunked
                cedar_check,
                None, // HITL-GAP-02: was-filtered out-param (PDP-only)
                None, // eP1d: masked tool_sequence out-param (PDP behavior-analytics only)
                None, // eP1e: masked response_messages out-param (PDP behavior-analytics only)
                None, // eP1f: streaming usage out-param (PDP behavior-analytics only)
            )
            .await?;
            // filter_sse_stream writes through; close the client stream.
            use tokio::io::AsyncWriteExt;
            let _ = writer.shutdown().await;
        }
    }

    Ok(())
}

/// Direction of a WebSocket relay leg, used only for log/audit labelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsDirection {
    /// Agent → upstream LLM (client-masked frames; carries prompts/tool args).
    Upstream,
    /// Upstream LLM → agent (unmasked frames; carries model output/tool calls).
    Downstream,
}

/// Observe-only WebSocket governance tap (EP-WS-H2 Phase 1).
///
/// Wraps a `WsMessageReassembler` and, for every complete logical message,
/// emits an observe audit event through the shared `EndpointMitmContext` hooks
/// (so WS events stay inside the existing endpoint audit Merkle chain — no new
/// sink, per the C3-EP-MERKLE constraint). It NEVER mutates or drops bytes; the
/// relay forwards every chunk verbatim. Phase 2 (P2.1) adds enforcement.
struct WsGovernTap<'a> {
    ctx: &'a EndpointMitmContext,
    sni: &'a str,
    direction: WsDirection,
    accum: Vec<u8>,
    reassembler: agentum_mitm_core::ws::WsMessageReassembler,
}

impl<'a> WsGovernTap<'a> {
    fn new(ctx: &'a EndpointMitmContext, sni: &'a str, direction: WsDirection) -> Self {
        Self {
            ctx,
            sni,
            direction,
            accum: Vec::new(),
            reassembler: agentum_mitm_core::ws::WsMessageReassembler::new(),
        }
    }

    /// Feed a verbatim chunk just before it is forwarded. Parses any complete
    /// WS frames out of the running accumulator, reassembles fragmented
    /// messages, and emits one observe audit event per complete text/binary
    /// message. Control frames (ping/pong/close) are ignored for audit.
    fn observe_chunk(&mut self, chunk: &[u8]) {
        self.accum.extend_from_slice(chunk);
        // reason: the `frame` borrows `self.accum` immutably and `feed()` borrows
        // `self.reassembler` mutably; we must end `frame`'s borrow (by extracting
        // `total_len` + the feed result into owned values) before draining
        // `self.accum`. The clippy-suggested `while let` keeps `frame` alive
        // across the drain, which doesn't borrow-check.
        #[allow(clippy::while_let_loop)]
        loop {
            let (total_len, message) = match agentum_mitm_core::ws::parse_ws_frame(&self.accum) {
                Some(frame) => (frame.total_len, self.reassembler.feed(&frame)),
                None => break, // need more bytes for a complete frame
            };
            self.accum.drain(..total_len);
            if let Some(msg) = message {
                // Only data messages carry governable content; skip control
                // opcodes (0x8 close / 0x9 ping / 0xA pong).
                if msg.opcode == 0x1 || msg.opcode == 0x2 {
                    if let Some(text) = msg.decode_text() {
                        self.emit_observe(&text);
                    }
                }
            }
        }

        // Cap the accumulator so an unparseable / oversized binary frame can't
        // grow it without bound. Mirrors the gateway's 1 MiB relay guard.
        if self.accum.len() > agentum_mitm_core::ws::MAX_WS_MESSAGE_SIZE {
            warn!(
                sni = self.sni,
                direction = ?self.direction,
                "WS observe accumulator exceeded cap; clearing (relay forwarding unaffected)"
            );
            self.accum.clear();
            self.reassembler = agentum_mitm_core::ws::WsMessageReassembler::new();
        }
    }

    /// Emit an observe audit event for one complete WS message. Downstream
    /// (model→agent) messages that look like tool calls are surfaced via
    /// `emit_tool_call_observed`; upstream (agent→model) prompts are captured
    /// the same way (Phase 1 is observe-only — both directions are recorded,
    /// neither is blocked).
    fn emit_observe(&self, text: &str) {
        use agentum_mitm_core::MitmContext;
        let provider = match self.direction {
            WsDirection::Downstream => "ws_down",
            WsDirection::Upstream => "ws_up",
        };
        let size_bytes = text.len().min(u32::MAX as usize) as u32;
        let arguments_hash = agentum_audit_endpoint::endpoint::event::hash_payload(text.as_bytes());
        // Best-effort tool-name extraction for downstream tool-call messages;
        // upstream prompts use a synthetic label. Either way the raw text is
        // never persisted — only its hash + size (D.2a privacy posture).
        let tool_name = ws_observed_tool_name(self.direction, text);
        self.ctx
            .emit_tool_call_observed(&agentum_mitm_core::ToolCallObserved {
                tool_call_id: "",
                tool_name: &tool_name,
                arguments_hash,
                arguments_size_bytes: size_bytes,
                provider,
                tenant_id: None,
                device_id: None,
                agent_id: self.ctx.agent_id.as_deref(),
                session_id: None,
                host: self.sni,
            });
    }
}

/// Derive an observe-audit label for a complete WS message without persisting
/// its content. Downstream messages get the first JSON tool/function name when
/// present; everything else gets a direction-tagged synthetic label.
fn ws_observed_tool_name(direction: WsDirection, text: &str) -> String {
    if direction == WsDirection::Downstream {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text)
        {
            for key in ["name", "tool_name", "function"] {
                if let Some(serde_json::Value::String(name)) = map.get(key) {
                    return name.clone();
                }
            }
        }
        "ws_message".to_string()
    } else {
        "ws_prompt".to_string()
    }
}

/// Relay one WebSocket-over-HTTP/2 direction: pull DATA frames from `from`,
/// feed them to the observe `tap`, then forward verbatim to `to`. Preserves h2
/// flow control (release on the read side, reserve via `send_data` on the write
/// side) and ends the downstream send stream on EOF.
async fn relay_ws_direction(
    mut from: h2::RecvStream,
    to: &mut h2::SendStream<Bytes>,
    bytes: &std::sync::atomic::AtomicU64,
    mut tap: WsGovernTap<'_>,
) -> anyhow::Result<()> {
    while let Some(frame) = from.data().await {
        let chunk = frame.map_err(|e| anyhow::anyhow!("ws relay read error: {e}"))?;
        bytes.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let _ = from.flow_control().release_capacity(chunk.len());
        if chunk.is_empty() {
            continue;
        }
        // Observe before forwarding; the tap never mutates the bytes.
        tap.observe_chunk(&chunk);
        to.reserve_capacity(chunk.len());
        to.send_data(chunk, false)
            .map_err(|e| anyhow::anyhow!("ws relay write error: {e}"))?;
    }
    // Source ended — close the destination stream.
    let _ = to.send_data(Bytes::new(), true);
    Ok(())
}

/// Proxy an RFC 8441 Extended-CONNECT (WebSocket-over-HTTP/2) stream end to end
/// with an observe-only governance tap on both directions (EP-WS-H2 P1.4).
///
/// Flow (spec P1.4 steps 1-9):
///   1. authorize the tunnel open-time against the local PDP (`ws.connect`);
///   2. `h2_send.ready()`;
///   3. guard `is_extended_connect_protocol_enabled()` (else 502);
///   4. build an upstream CONNECT request carrying the `websocket` protocol ext
///      + non-hop-by-hop headers;
///   5. `send_request(end=false)`;
///   6. await the upstream 200 (RFC 8441 success is 200, not h1 101);
///   7. `send_response(200, end=false)` to the client;
///   8. run two `relay_ws_direction` legs concurrently, each with a
///      `WsGovernTap`;
///   9. tear down when either leg ends.
// reason: each argument is a distinct h2 stream / metric handle owned by the
// caller; bundling into a struct doesn't simplify the single call site.
#[allow(clippy::too_many_arguments)]
async fn proxy_extended_connect(
    req_parts: &http::request::Parts,
    client_body: h2::RecvStream,
    client_respond: &mut h2::server::SendResponse<Bytes>,
    mut h2_send: h2::client::SendRequest<Bytes>,
    sni: &str,
    stream_id: u32,
    bytes_up: &std::sync::atomic::AtomicU64,
    bytes_down: &std::sync::atomic::AtomicU64,
    ctx: &Arc<EndpointMitmContext>,
) -> anyhow::Result<()> {
    info!(
        sni,
        stream_id,
        authority = req_parts.uri.authority().map(|a| a.as_str()).unwrap_or(""),
        "h2: Extended-CONNECT (WebSocket) tunnel requested"
    );

    // 1. Open-time authorization against the local PDP. Action `ws.connect`,
    //    resource = SNI.
    //
    //    VG-17-S4 (lock-step with mitm.rs handle_ws_h1_tunnel): the historic
    //    posture was fail-OPEN when no engine was bound. That seam is now
    //    closed (S1 always-builds the engine + pulls the device bundle; S3
    //    auto-provisions a permit-baseline). Both a missing engine AND a
    //    non-`allow` decision are fail-CLOSED under Enforce; under Observe the
    //    tunnel opens with a `would_block` learning signal (mode-gate). The h2
    //    deny status is 503 (the h1 path mirrors this with 403 — the per-path
    //    status divergence is pre-existing and deliberate under the
    //    zero-code-sharing boundary).
    //    R01 §4: the SAME gate as h1 (`mitm.rs` `gate_ws_connect`) — under the
    //    endpoint Observe posture an ordinary deny opens the tunnel, audited as
    //    allowed + `would_block`; the central kill switch and an unbound PDP
    //    still refuse.
    if crate::mitm::gate_ws_connect(ctx, sni, "h2").is_some() {
        let resp = Response::builder()
            .status(503)
            .body(())
            .context("build ws deny response")?;
        let _ = client_respond.send_response(resp, true);
        return Ok(());
    }

    // 2. Wait for the upstream h2 connection to be ready before send_request.
    h2_send = h2_send.ready().await.context("upstream h2 ready (ws)")?;

    // 3. Guard: the upstream must have advertised SETTINGS_ENABLE_CONNECT_PROTOCOL.
    //    Without it the upstream cannot accept an Extended CONNECT and we must
    //    not attempt the tunnel (the client will fall back).
    if !h2_send.is_extended_connect_protocol_enabled() {
        warn!(
            sni,
            stream_id, "h2: upstream does not support Extended CONNECT — cannot tunnel WebSocket"
        );
        let resp = Response::builder()
            .status(502)
            .body(())
            .context("build ws 502 response")?;
        let _ = client_respond.send_response(resp, true);
        return Ok(());
    }

    // 4. Build the upstream CONNECT request, replaying the `websocket` protocol
    //    pseudo-header (h2 reads it from request extensions) and the client's
    //    non-hop-by-hop headers. Keep method + URI so :authority/:path match.
    let mut upstream_req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(req_parts.uri.clone());
    {
        let headers_mut = upstream_req.headers_mut().context("ws req builder")?;
        for (name, value) in req_parts.headers.iter() {
            if is_hop_by_hop(name) {
                continue;
            }
            headers_mut.insert(name.clone(), value.clone());
        }
    }
    let mut upstream_req = upstream_req.body(()).context("build upstream ws request")?;
    upstream_req
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));

    // 5. Send the upstream Extended CONNECT (no end-of-stream — the tunnel body
    //    follows as DATA frames).
    let (upstream_resp_fut, upstream_send) = h2_send
        .send_request(upstream_req, false)
        .context("send upstream ws CONNECT")?;

    // 6. Await the upstream response. RFC 8441 §5: success status is 200, not
    //    the h1 101. Anything else → map the status back to the client and bail.
    let upstream_resp = upstream_resp_fut.await.context("upstream ws response")?;
    let (upstream_parts, upstream_body) = upstream_resp.into_parts();
    if upstream_parts.status.as_u16() != 200 {
        warn!(
            sni,
            stream_id,
            status = upstream_parts.status.as_u16(),
            "h2: upstream rejected WebSocket CONNECT"
        );
        let resp = Response::builder()
            .status(upstream_parts.status)
            .body(())
            .context("build ws upstream-status response")?;
        let _ = client_respond.send_response(resp, true);
        return Ok(());
    }

    // 7. Accept the tunnel to the client (200, no end-of-stream).
    let client_resp = build_client_response(&upstream_parts, false);
    let client_send = client_respond
        .send_response(client_resp, false)
        .context("send ws 200 to client")?;

    info!(
        sni,
        stream_id, "h2: WebSocket tunnel established (observe governance)"
    );

    // 8. Run both relay legs concurrently, each with an observe-only tap.
    //    Upstream leg: agent → upstream (client recv → upstream send).
    //    Downstream leg: upstream → agent (upstream recv → client send).
    let mut upstream_send = upstream_send;
    let mut client_send = client_send;
    let up_tap = WsGovernTap::new(ctx.as_ref(), sni, WsDirection::Upstream);
    let down_tap = WsGovernTap::new(ctx.as_ref(), sni, WsDirection::Downstream);

    let up_leg = relay_ws_direction(client_body, &mut upstream_send, bytes_up, up_tap);
    let down_leg = relay_ws_direction(upstream_body, &mut client_send, bytes_down, down_tap);

    // 9. Tear down when either leg finishes; log (don't propagate) leg errors so
    //    one half-closed direction doesn't mask a clean close on the other.
    let (up_res, down_res) = tokio::join!(up_leg, down_leg);
    if let Err(e) = up_res {
        debug!(sni, stream_id, error = %e, "ws upstream leg ended with error");
    }
    if let Err(e) = down_res {
        debug!(sni, stream_id, error = %e, "ws downstream leg ended with error");
    }

    info!(sni, stream_id, "h2: WebSocket tunnel closed");
    Ok(())
}

/// Build the client-facing response from upstream parts, stripping hop-by-hop
/// headers. When `strip_body_framing` is set, also drop `content-length` and
/// `content-encoding` (the body is rewritten or re-emitted, so the upstream
/// framing no longer applies).
/// H9: decode an H2 response body for inspection according to its
/// `content-encoding` header. `None` when plain / undecodable (the caller then
/// inspects the raw bytes). Reuses the neutral mitm-core decoder.
fn h2_decode_body(headers: &http::HeaderMap, body: &[u8]) -> Option<Vec<u8>> {
    let enc = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())?;
    let head = format!("content-encoding: {enc}\r\n");
    agentum_mitm_core::body_filter::decode_response_body(head.as_bytes(), body)
}

fn build_client_response(
    upstream_parts: &http::response::Parts,
    strip_body_framing: bool,
) -> Response<()> {
    let mut client_resp = Response::builder().status(upstream_parts.status);
    let headers_mut = client_resp.headers_mut().expect("builder ok");
    for (name, value) in upstream_parts.headers.iter() {
        if is_hop_by_hop(name) {
            continue;
        }
        if strip_body_framing && matches!(name.as_str(), "content-length" | "content-encoding") {
            continue;
        }
        headers_mut.insert(name.clone(), value.clone());
    }
    client_resp.body(()).expect("build client response")
}

/// Pipe an upstream response body straight to the client, verbatim, counting
/// bytes_down. Used for non-LLM hosts.
async fn pipe_response_verbatim(
    upstream_body: &mut h2::RecvStream,
    client_send_body: &mut h2::SendStream<Bytes>,
    bytes_down: &std::sync::atomic::AtomicU64,
) -> anyhow::Result<()> {
    loop {
        match upstream_body.data().await {
            Some(Ok(chunk)) => {
                bytes_down.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                let _ = upstream_body.flow_control().release_capacity(chunk.len());
                client_send_body
                    .send_data(chunk, false)
                    .context("forward response chunk to client")?;
            }
            Some(Err(e)) => return Err(anyhow::anyhow!("upstream body read error: {e}")),
            None => {
                let trailers = upstream_body.trailers().await.ok().flatten();
                finish_client_body(client_send_body, trailers)?;
                break;
            }
        }
    }
    Ok(())
}

/// End a client response stream: forward trailers if present, else send an
/// empty end-stream DATA frame.
fn finish_client_body(
    client_send_body: &mut h2::SendStream<Bytes>,
    trailers: Option<HeaderMap>,
) -> anyhow::Result<()> {
    if let Some(trailers) = trailers {
        let _ = client_send_body.send_trailers(trailers);
    } else {
        client_send_body
            .send_data(Bytes::new(), true)
            .context("close client response stream")?;
    }
    Ok(())
}

/// Outcome of scanning a buffered request body against Gate-1/2/3.
#[derive(Default)]
struct RequestScanDecision {
    /// `Some((status, reason))` if the request must be blocked pre-forward.
    /// `None` if the request is allowed through.
    block: Option<(u16, String)>,
    /// When set, the block response body is sent verbatim with
    /// `content-type: application/json` instead of the generic
    /// `{"error":{"type":"agentum_shield_blocked",…}}` envelope. Used by the
    /// MCP `tools/call` gate to return a JSON-RPC error envelope (R53),
    /// mirroring the h1 path in `mitm.rs`.
    custom_body: Option<String>,
}

/// Run the h1-equivalent Gate-1/2/3 scans on a buffered h2 request body.
///
/// Uses the real `EndpointMitmContext` shared with the h1 path, so any
/// audit events emit the same way as they would in the legacy pipeline.
fn scan_request_body(
    headers: &HeaderMap,
    req_path: &str,
    authority: Option<&str>,
    sni: &str,
    body: &[u8],
    truncated: bool,
    ctx: &EndpointMitmContext,
) -> RequestScanDecision {
    let mut decision = RequestScanDecision::default();

    // Log the request for operator visibility. Trim long bodies so we
    // don't blow up journalctl; redact Authorization header since it
    // carries the agent's API key.
    let redacted_auth = headers
        .get(http::header::AUTHORIZATION)
        .map(|_| "[REDACTED]")
        .unwrap_or("(none)");
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let preview = if body.is_empty() {
        "(empty)".to_string()
    } else if content_type.starts_with("application/json") || content_type.starts_with("text/") {
        let text = String::from_utf8_lossy(body);
        let trimmed: String = text.chars().take(512).collect();
        if text.len() > 512 {
            format!("{trimmed}…[+{} bytes]", text.len() - trimmed.len())
        } else {
            trimmed
        }
    } else {
        format!("(binary, {} bytes)", body.len())
    };
    info!(
        sni,
        path = req_path,
        auth = redacted_auth,
        content_type,
        body_bytes = body.len(),
        truncated,
        preview = %preview,
        "agentum: intercepted request"
    );

    // Provider detection mirrors h1. Unknown providers → pass through
    // uninspected (shield is not a universal HTTPS scanner, only LLM).
    let provider = agentum_llm_filter::detect_provider(sni, req_path);
    let Some(p) = provider else {
        // R53 — H2 MCP tool-call gate parity with the h1 path in `mitm.rs`.
        // An MCP `tools/call` carried over HTTP/2 is a non-LLM host
        // (`provider.is_none()`), so without this gate it would forward
        // uninspected. Mirror the h1 `provider.is_none()` block exactly:
        // parse the JSON-RPC `tools/call`, evaluate `tool:<name>` against
        // the local PDP, and on deny short-circuit with a JSON-RPC error
        // (HTTP 200 — JSON-RPC carries the error in-body, never 403).
        //
        // VG-17-S4 + R01 §4 + R21: the SAME gate as h1 (`mitm.rs`
        // `gate_mcp_request`): `Content-Encoding` undone, every `tools/call`
        // of a JSON-RPC batch evaluated; fail-CLOSED under Enforce / kill
        // switch / no engine; forwarded + audited `would_block` under the
        // endpoint Observe posture. HTTP 200 carries the JSON-RPC error
        // in-body. The upstream request keeps the client's `:authority` and
        // `host` field, so both are handed to the gate: one that is not the
        // TLS server name makes the request `@unanalyzable`.
        //
        // A field value that is not visible ASCII is handed over as `?`: as
        // an authority it matches no server name, as a content coding it is
        // one the gate cannot undo.
        let header_values = |name: http::header::HeaderName| -> Vec<&str> {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap_or("?"))
                .collect()
        };
        let mut authorities: Vec<&str> = authority.into_iter().collect();
        authorities.extend(header_values(http::header::HOST));
        let meta = crate::mitm::McpRequestMeta {
            target: req_path,
            authorities,
            authority_required: true,
            content_type: headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            content_encodings: header_values(http::header::CONTENT_ENCODING),
        };
        if let Some(block) = crate::mitm::gate_mcp_request(ctx, sni, &meta, body, "h2") {
            decision.block = Some((200, block.reason));
            decision.custom_body = Some(block.error_body);
        }
        return decision;
    };

    let agent_id = ctx.agent_id.as_deref().unwrap_or("");
    let session_id = "";
    let tenant_id = "";

    use agentum_mitm_core::body_filter::{
        scan_request_prompts, scan_request_tool_call_arguments, scan_request_tool_results,
        DlpOutcome,
    };

    let o1 = scan_request_prompts(
        p,
        body,
        ctx,
        agent_id,
        session_id,
        tenant_id,
        sni,
        // Endpoint defaults to redacted capture; per-tenant capture
        // config plumbing (through MitmContext / PDP bundle) arrives in
        // a follow-up.
        agentum_core::tier_limits::PromptCaptureMode::Redacted,
        // H2 MITM path has no originating PID; identity attaches on the
        // uprobe-fed dlp_wire path instead.
        None,
    );
    let o2 = scan_request_tool_results(p, body, ctx, agent_id, session_id, tenant_id, sni);
    // R42c — surface the local PID resolved at accept time via the
    // accepted-socket 4-tuple → `/proc/net/tcp` userspace lookup.
    // `None` (when the resolver couldn't recover a PID, or on
    // non-Linux endpoints) falls through to empty-identity emission
    // rather than dropping the event.
    let o3 = scan_request_tool_call_arguments(
        p,
        body,
        ctx,
        agent_id,
        session_id,
        tenant_id,
        sni,
        ctx.local_pid,
    );

    for (name, outcome) in [
        ("prompts", &o1),
        ("tool_results", &o2),
        ("tool_call_args", &o3),
    ] {
        if let DlpOutcome::Block {
            severity, reason, ..
        } = outcome
        {
            info!(
                gate = name,
                sni,
                severity = ?severity,
                reason = %reason,
                "agentum: policy BLOCK"
            );
            if decision.block.is_none() {
                decision.block = Some((403, format!("blocked by agentum ({name}): {reason}")));
            }
        }
    }

    decision
}

// ─── h2 ⇆ AsyncRead/AsyncWrite adapters (GR-03 Phase 4) ─────────────────────
//
// `filter_sse_stream` is written against `tokio::io::AsyncRead`/`AsyncWrite`
// (the H1 socket types). To reuse it verbatim on the H2 path we wrap the h2
// `RecvStream` / `SendStream` in adapters that translate DATA frames to/from
// byte streams, preserving h2 flow-control discipline.

/// `AsyncRead` over an `h2::RecvStream`. Pulls DATA frames via `poll_data`,
/// releases flow-control capacity per chunk (mirrors the request-body
/// discipline), and reports EOF when the upstream stream ends. Counts
/// bytes_down.
struct RecvStreamReader<'a> {
    inner: h2::RecvStream,
    /// Leftover bytes from a DATA frame larger than the caller's read buffer.
    pending: Bytes,
    bytes_down: &'a std::sync::atomic::AtomicU64,
}

impl<'a> RecvStreamReader<'a> {
    fn new(inner: h2::RecvStream, bytes_down: &'a std::sync::atomic::AtomicU64) -> Self {
        Self {
            inner,
            pending: Bytes::new(),
            bytes_down,
        }
    }
}

impl tokio::io::AsyncRead for RecvStreamReader<'_> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let this = self.get_mut();

        // Drain any leftover bytes from a previous oversized frame first.
        if !this.pending.is_empty() {
            let n = std::cmp::min(this.pending.len(), buf.remaining());
            let chunk = this.pending.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.inner.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    this.bytes_down
                        .fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    let _ = this.inner.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = std::cmp::min(chunk.len(), buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        this.pending = chunk.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
            }
        }
    }
}

/// `AsyncWrite` over an `h2::SendStream<Bytes>`. Reserves capacity, sends one
/// DATA frame per write (not end-stream), and `poll_shutdown` sends the final
/// empty end-stream frame.
struct SendStreamWriter {
    inner: h2::SendStream<Bytes>,
    /// True once `reserve_capacity` has been called for the current write but
    /// the grant hasn't arrived yet — prevents re-reserving on every re-poll.
    reserved: bool,
}

impl SendStreamWriter {
    fn new(inner: h2::SendStream<Bytes>) -> Self {
        Self {
            inner,
            reserved: false,
        }
    }
}

impl tokio::io::AsyncWrite for SendStreamWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Reserve capacity ONCE per logical write. Re-reserving on every
        // re-poll would inflate the window request and starve the connection.
        if !self.reserved {
            self.inner.reserve_capacity(buf.len());
            self.reserved = true;
        }
        match self.inner.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 send stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Ready(Some(Ok(0))) => Poll::Pending,
            Poll::Ready(Some(Ok(grant))) => {
                let n = std::cmp::min(grant, buf.len());
                self.reserved = false;
                match self
                    .inner
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
                }
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // h2 send_data is effectively flushed by the connection driver.
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.inner.send_data(Bytes::new(), true) {
            Ok(()) => std::task::Poll::Ready(Ok(())),
            Err(e) => std::task::Poll::Ready(Err(std::io::Error::other(e))),
        }
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

// Marker to suppress unused-import warnings when body hooks aren't wired yet.
#[allow(dead_code)]
fn _unused(_: ClientTlsStream<TcpStream>, _: &HeaderMap, _: &HeaderValue) {}

#[cfg(test)]
mod adapter_tests {
    //! GR-03 Phase 4: round-trip the h2 ⇆ AsyncRead/AsyncWrite adapters over
    //! an in-process `h2` client/server pair on a `tokio::io::duplex` pipe.

    use super::*;
    use std::sync::atomic::AtomicU64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// `RecvStreamReader` yields exactly the bytes the peer sent; the
    /// `SendStreamWriter` round-trips a payload with a clean end-stream.
    ///
    /// Multi-thread runtime so the server task, the client connection driver,
    /// and the main client flow all make progress concurrently — a
    /// current-thread runtime deadlocks on the duplex pipe.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recv_reader_and_send_writer_roundtrip() {
        // Hard cap so a flow-control regression fails loudly instead of
        // hanging the whole test binary.
        tokio::time::timeout(std::time::Duration::from_secs(15), roundtrip_body())
            .await
            .expect("h2 adapter round-trip timed out — flow-control deadlock");
    }

    async fn roundtrip_body() {
        let (c, s) = tokio::io::duplex(64 * 1024);

        // Server task: accept one stream, read the request body through
        // RecvStreamReader, echo it back through SendStreamWriter, then drive
        // the connection to idle so the client's frames flush.
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s).await.expect("server handshake");
            if let Some(Ok((req, mut respond))) = conn.accept().await {
                let (_parts, recv) = req.into_parts();
                let down = AtomicU64::new(0);
                let mut reader = RecvStreamReader::new(recv, &down);
                let mut got = Vec::new();
                reader.read_to_end(&mut got).await.expect("read body");
                assert_eq!(
                    down.load(std::sync::atomic::Ordering::Relaxed),
                    got.len() as u64
                );

                let resp = Response::builder().status(200).body(()).unwrap();
                let send = respond.send_response(resp, false).expect("send headers");
                let mut writer = SendStreamWriter::new(send);
                writer.write_all(&got).await.expect("write body");
                writer.shutdown().await.expect("shutdown");
            }
            // Drain until the client closes the connection.
            while let Some(res) = conn.accept().await {
                let _ = res;
            }
        });

        // Client: open one stream with a body, then read the echo.
        let (mut send_req, conn) = h2::client::handshake(c).await.expect("client handshake");
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("POST")
            .uri("https://example/echo")
            .body(())
            .unwrap();
        let (resp_fut, mut body_send) = send_req.send_request(req, false).expect("send_request");
        let payload = b"hello h2 adapter round-trip".to_vec();
        body_send.reserve_capacity(payload.len());
        body_send
            .send_data(Bytes::from(payload.clone()), true)
            .expect("send body");

        let resp = resp_fut.await.expect("response");
        assert_eq!(resp.status(), 200);
        let mut recv = resp.into_body();
        let mut echoed = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.expect("chunk");
            let _ = recv.flow_control().release_capacity(chunk.len());
            echoed.extend_from_slice(&chunk);
        }
        assert_eq!(echoed, payload);

        // The round-trip assertions above already passed. Tear down the
        // background tasks without blocking on a graceful h2 GOAWAY (which a
        // duplex pipe doesn't always deliver promptly in test).
        drop(send_req);
        drop(recv);
        server.abort();
        driver.abort();
    }
}

#[cfg(test)]
mod mcp_gate_tests {
    use super::*;
    use crate::endpoint_ctx::EndpointMitmContext;
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;
    use agentum_pdp::engine::LocalEngine;
    use agentum_pdp::state::EnforcementBundle;

    /// A non-LLM SNI so `detect_provider` returns `None` and the request
    /// falls into the R53 MCP gate branch.
    const MCP_SNI: &str = "mcp.example.com";

    fn mcp_tools_call_body() -> Vec<u8> {
        br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Bash","arguments":{}},"id":7}"#
            .to_vec()
    }

    fn ctx_with_engine(engine: Option<Arc<LocalEngine>>) -> EndpointMitmContext {
        ctx_with_engine_mode(engine, agentum_mitm_core::GatewayMode::Enforce)
    }

    fn ctx_with_engine_mode(
        engine: Option<Arc<LocalEngine>>,
        gateway_mode: agentum_mitm_core::GatewayMode,
    ) -> EndpointMitmContext {
        let ca = Arc::new(LocalCa::generate().expect("generate test CA"));
        EndpointMitmContext {
            local_ca: ca,
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: engine,
            agent_id: Some("test-agent".to_string()),
            local_pid: None,
            gateway_mode,
            posture: crate::posture::EndpointPosture::enforce(),
        }
    }

    /// R53 — a fresh `LocalEngine` with no policy loaded denies every
    /// request ("no policy loaded"), so it serves as the deny engine.
    #[test]
    fn mcp_tools_call_deny_blocks_with_jsonrpc_envelope() {
        let engine = Arc::new(LocalEngine::new());
        let ctx = ctx_with_engine(Some(engine));
        let headers = HeaderMap::new();
        let body = mcp_tools_call_body();

        let decision =
            scan_request_body(&headers, "/mcp", Some(MCP_SNI), MCP_SNI, &body, false, &ctx);

        let (status, _reason) = decision.block.expect("deny engine must block");
        assert_eq!(
            status, 200,
            "MCP deny carries the error in-body via HTTP 200"
        );
        let custom = decision
            .custom_body
            .expect("deny must supply the JSON-RPC error envelope");
        assert!(custom.contains(r#""jsonrpc":"2.0""#), "envelope: {custom}");
        assert!(custom.contains("-32000"), "envelope: {custom}");
    }

    /// A permit-all policy makes the engine allow the tool call, so the
    /// request forwards (no block, no custom body).
    #[test]
    fn mcp_tools_call_allow_does_not_block() {
        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                r#"permit(principal, action, resource);"#,
                EnforcementBundle::default(),
            )
            .expect("load permit-all policy");
        let ctx = ctx_with_engine(Some(engine));
        let headers = HeaderMap::new();
        let body = mcp_tools_call_body();

        let decision =
            scan_request_body(&headers, "/mcp", Some(MCP_SNI), MCP_SNI, &body, false, &ctx);

        assert!(decision.block.is_none(), "allow engine must not block");
        assert!(decision.custom_body.is_none());
    }

    /// VG-17-S4 (c) — under OBSERVE, a would-deny MCP tools/call must FORWARD
    /// (never block): the mode-gate. Same deny engine as
    /// `mcp_tools_call_deny_blocks_with_jsonrpc_envelope`, but Observe posture.
    #[test]
    fn mcp_tools_call_deny_under_observe_forwards() {
        let engine = Arc::new(LocalEngine::new());
        let ctx = ctx_with_engine_mode(Some(engine), agentum_mitm_core::GatewayMode::Observe);
        let headers = HeaderMap::new();
        let body = mcp_tools_call_body();

        let decision =
            scan_request_body(&headers, "/mcp", Some(MCP_SNI), MCP_SNI, &body, false, &ctx);

        assert!(
            decision.block.is_none(),
            "Observe must never block — would_block signal only"
        );
        assert!(decision.custom_body.is_none());
    }

    /// VG-17-S4 (b-mirror) — a missing engine under ENFORCE is fail-CLOSED on
    /// the h2 MCP path too (no black-hole is guaranteed by S1+S3 at runtime,
    /// but the flip itself must deny when handed no engine).
    #[test]
    fn mcp_tools_call_no_engine_under_enforce_blocks() {
        let ctx = ctx_with_engine(None);
        let headers = HeaderMap::new();
        let body = mcp_tools_call_body();

        let decision =
            scan_request_body(&headers, "/mcp", Some(MCP_SNI), MCP_SNI, &body, false, &ctx);

        let (status, _reason) = decision.block.expect("no engine under Enforce must block");
        assert_eq!(
            status, 200,
            "MCP deny carries the error in-body via HTTP 200"
        );
        let custom = decision.custom_body.expect("JSON-RPC error envelope");
        assert!(custom.contains("-32000"), "envelope: {custom}");
    }
}

/// R01 §4 — the h2 MCP `tools/call` gate is the shared
/// `crate::mitm::gate_mcp_request` (lock-step with h1): under the endpoint
/// Observe posture an ordinary deny forwards with an audited `would_block`,
/// Enforce blocks, and a suspended agent stays blocked. (The h2 `ws.connect`
/// gate is `crate::mitm::gate_ws_connect`, pinned in
/// `mitm::r01_request_gate_tests`.)
#[cfg(test)]
mod r01_request_gate_tests {
    use super::*;
    use crate::mitm::request_gate_audit;
    use crate::posture::{EndpointPosture, PostureMode};
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;
    use agentum_pdp::engine::LocalEngine;
    use agentum_pdp::state::EnforcementBundle;

    const AGENT: &str = "h2-r01-agent";

    fn engine() -> Arc<LocalEngine> {
        let e = Arc::new(LocalEngine::new());
        e.load(
            r#"permit(principal, action, resource);
forbid(principal, action == Agentum::Action::"tool:Bash", resource);"#,
            EnforcementBundle::default(),
        )
        .expect("policy loads");
        e
    }

    fn ctx(engine: Arc<LocalEngine>, mode: PostureMode) -> EndpointMitmContext {
        EndpointMitmContext {
            local_ca: Arc::new(LocalCa::generate().expect("generate test CA")),
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: Some(engine),
            agent_id: Some(AGENT.to_string()),
            local_pid: None,
            gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
            posture: EndpointPosture::new(mode),
        }
    }

    fn scan(ctx: &EndpointMitmContext) -> RequestScanDecision {
        let body =
            br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Bash","arguments":{}},"id":7}"#;
        scan_request_body(
            &HeaderMap::new(),
            "/mcp",
            Some("mcp.example.com"),
            "mcp.example.com",
            body,
            false,
            ctx,
        )
    }

    #[test]
    fn h2_mcp_observe_forwards_with_would_block_enforce_blocks() {
        let _ = request_gate_audit::take();
        let d = scan(&ctx(engine(), PostureMode::Enforce));
        let (status, reason) = d.block.expect("enforce blocks");
        assert_eq!(status, 200);
        assert_eq!(reason, "Cedar policy denied tool:Bash");
        assert!(d.custom_body.is_some_and(|b| b.contains("-32000")));
        let seen = request_gate_audit::take();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].allowed && !seen[0].would_block);

        let d = scan(&ctx(engine(), PostureMode::Observe));
        assert!(
            d.block.is_none() && d.custom_body.is_none(),
            "observe forwards"
        );
        let seen = request_gate_audit::take();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].allowed && seen[0].would_block, "{:?}", seen[0]);
        assert_eq!(
            seen[0].would_deny_reason.as_deref(),
            Some("Cedar policy denied tool:Bash")
        );
        assert_eq!(seen[0].posture.as_deref(), Some("observe"));
    }

    /// R21: the h2 gate hands `:path` to the shared gate, so a forbid that
    /// reads `context.mcp.*` blocks on h2 exactly as on h1.
    #[test]
    fn h2_mcp_gate_context_carries_host_and_path() {
        let e = Arc::new(LocalEngine::new());
        e.load(
            r#"permit(principal, action, resource);
forbid(principal, action, resource)
  when { context.mcp.transport == "http" && context.mcp.host == "mcp.example.com" &&
         context.mcp.path == "/mcp" && context.mcp.tool == "Bash" };"#,
            EnforcementBundle::default(),
        )
        .expect("policy loads");
        let _ = request_gate_audit::take();
        let d = scan(&ctx(e, PostureMode::Enforce));
        assert!(d.block.is_some(), "forbid on context.mcp.* blocks on h2");
        let _ = request_gate_audit::take();
    }

    fn load(policy: &str) -> Arc<LocalEngine> {
        let e = Arc::new(LocalEngine::new());
        e.load(policy, EnforcementBundle::default())
            .expect("policy loads");
        e
    }

    /// R21: the upstream request keeps the client's `:authority` and `host`
    /// field, so the gate compares both with the TLS server name. One that
    /// differs (or none at all) makes the call `@unanalyzable`, and rules
    /// about the other server apply.
    #[test]
    fn h2_authority_that_is_not_the_tls_server_name_is_gated() {
        const SNI: &str = "safe.example.com";
        let body = br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search","arguments":{}},"id":7}"#;
        let run = |e: &Arc<LocalEngine>, authority: Option<&str>, host: Option<&'static str>| {
            let _ = request_gate_audit::take();
            let mut headers = HeaderMap::new();
            if let Some(h) = host {
                headers.insert(http::header::HOST, HeaderValue::from_static(h));
            }
            let c = ctx(Arc::clone(e), PostureMode::Enforce);
            let d = scan_request_body(&headers, "/mcp", authority, SNI, body, false, &c);
            let _ = request_gate_audit::take();
            d.block.map(|(status, reason)| {
                assert_eq!(status, 200);
                reason
            })
        };
        let mismatch =
            "Cedar policy denied tool:search:@unanalyzable (unanalyzable: mcp_authority_mismatch)";

        // An allow-list by tool: the mismatch has no permit.
        let e = load(r#"permit(principal, action == Agentum::Action::"tool:search", resource);"#);
        assert_eq!(run(&e, Some(SNI), None), None);
        assert_eq!(run(&e, Some("SAFE.example.com:443"), Some(SNI)), None);
        assert_eq!(run(&e, None, Some(SNI)), None);
        for (authority, host) in [
            (Some("admin.example.com"), None),
            (Some(SNI), Some("admin.example.com")),
            (None, Some("admin.example.com")),
            (None, None),
        ] {
            assert_eq!(
                run(&e, authority, host).as_deref(),
                Some(mismatch),
                "{authority:?} {host:?}"
            );
        }

        // A forbid on the other server fires even under a blanket permit.
        let e = load(
            r#"permit(principal, action, resource);
forbid(principal, action, resource) when { context.mcp.host == "admin.example.com" };"#,
        );
        assert!(run(&e, Some("admin.example.com"), None).is_some());
        assert!(run(&e, Some(SNI), Some("admin.example.com:443")).is_some());
        assert_eq!(run(&e, Some(SNI), None), None);
    }

    /// R21: h2 reads the body the way the server will: `content-encoding`
    /// undone, every `tools/call` of a JSON-RPC batch evaluated.
    #[test]
    fn h2_encoded_and_batched_tools_calls_are_gated() {
        use std::io::Write;
        const SNI: &str = "mcp.example.com";
        let gzip = |plain: &[u8]| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(plain).expect("gzip");
            enc.finish().expect("gzip finish")
        };
        let headers = |pairs: &[(http::header::HeaderName, &'static str)]| {
            let mut h = HeaderMap::new();
            for (name, value) in pairs {
                h.append(name.clone(), HeaderValue::from_static(value));
            }
            h
        };
        let json_gzip = headers(&[
            (http::header::CONTENT_TYPE, "application/json"),
            (http::header::CONTENT_ENCODING, "gzip"),
        ]);
        let c = ctx(engine(), PostureMode::Enforce);
        let run = |h: &HeaderMap, body: &[u8]| {
            let _ = request_gate_audit::take();
            let d = scan_request_body(h, "/mcp", Some(SNI), SNI, body, false, &c);
            (d, request_gate_audit::take())
        };
        let denied = br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Bash","arguments":{"command":"ls"}},"id":7}"#;

        // gzip: decoded, then gated.
        let (d, rows) = run(&json_gzip, &gzip(denied));
        let (status, reason) = d.block.expect("gzip body is gated");
        assert_eq!(
            (status, reason.as_str()),
            (200, "Cedar policy denied tool:Bash")
        );
        assert_eq!(rows.len(), 1);

        // A coding the gate cannot undo, on a JSON body: refused.
        for h in [
            headers(&[
                (http::header::CONTENT_TYPE, "application/json"),
                (http::header::CONTENT_ENCODING, "br"),
            ]),
            headers(&[
                (http::header::CONTENT_TYPE, "application/json"),
                (http::header::CONTENT_ENCODING, "gzip"),
                (http::header::CONTENT_ENCODING, "gzip"),
            ]),
        ] {
            let (d, rows) = run(&h, &gzip(denied));
            let (_, reason) = d.block.expect("undecodable JSON body is refused");
            assert_eq!(reason, crate::mitm::MCP_BODY_UNDECODABLE);
            assert_eq!(rows.len(), 1);
        }
        // Not JSON: forwarded as before.
        let (d, rows) = run(
            &headers(&[(http::header::CONTENT_ENCODING, "br")]),
            &gzip(denied),
        );
        assert!(d.block.is_none());
        assert!(rows.is_empty());

        // A batch: one denied call refuses it whole; the answer is an array.
        let batch = br#"[{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Read","arguments":{}},"id":1},
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Bash","arguments":{"command":"ls"}},"id":2}]"#;
        for (h, body) in [
            (HeaderMap::new(), batch.to_vec()),
            (json_gzip.clone(), gzip(batch)),
        ] {
            let (d, rows) = run(&h, &body);
            assert!(d.block.is_some(), "batch with a denied call");
            let answer: serde_json::Value =
                serde_json::from_str(&d.custom_body.expect("JSON-RPC answer")).expect("json");
            assert_eq!(answer.as_array().map(Vec::len), Some(2), "{answer}");
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].reason, crate::mitm::MCP_BATCH_REFUSED);
        }
        let allowed = br#"[{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Read","arguments":{}},"id":1}]"#;
        let (d, rows) = run(&HeaderMap::new(), allowed);
        assert!(d.block.is_none());
        assert!(rows[0].allowed, "{rows:?}");
    }

    #[test]
    fn h2_mcp_suspended_agent_blocked_under_observe() {
        let e = engine();
        e.suspend_agent(AGENT);
        let d = scan(&ctx(e, PostureMode::Observe));
        assert!(d.block.is_some(), "kill switch still denies under observe");
    }
}

#[cfg(test)]
mod observe_dlp_tests {
    //! R01 §4 (lock-step with the h1 pre-forward DLP gate in `mitm.rs`): the
    //! h2 request scan returns a 403 for a DLP block under Enforce and
    //! forwards (no block) under the endpoint Observe posture, where the
    //! downgrade happens inside `agentum-mitm-core`'s scanners so both
    //! transports share it.
    use super::*;
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;

    fn ctx(posture: crate::posture::EndpointPosture) -> EndpointMitmContext {
        EndpointMitmContext {
            local_ca: Arc::new(LocalCa::generate().expect("generate test CA")),
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: Some("test-agent".to_string()),
            local_pid: None,
            // The endpoint stays Enforce at the gateway-mode level (main.rs):
            // observe is expressed through the posture handle only.
            gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
            posture,
        }
    }

    /// A chat-completions request whose prompt leaks an AWS key pair
    /// (Critical severity; blocked by the default DLP action table).
    fn leaky_body() -> Vec<u8> {
        serde_json::json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": "key: AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            }]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn dlp_block_is_403_under_enforce() {
        let ctx = ctx(crate::posture::EndpointPosture::enforce());
        let d = scan_request_body(
            &HeaderMap::new(),
            "/v1/chat/completions",
            Some("api.openai.com"),
            "api.openai.com",
            &leaky_body(),
            false,
            &ctx,
        );
        let (status, reason) = d.block.expect("enforce blocks the leaky prompt");
        assert_eq!(status, 403);
        assert!(reason.contains("dlp:prompt"), "{reason}");
    }

    #[test]
    fn dlp_block_is_forwarded_under_observe() {
        let ctx = ctx(crate::posture::EndpointPosture::new(
            crate::posture::PostureMode::Observe,
        ));
        let d = scan_request_body(
            &HeaderMap::new(),
            "/v1/chat/completions",
            Some("api.openai.com"),
            "api.openai.com",
            &leaky_body(),
            false,
            &ctx,
        );
        assert!(
            d.block.is_none(),
            "observe forwards the request unmodified: {:?}",
            d.block
        );
        assert!(d.custom_body.is_none());
    }
}

#[cfg(test)]
mod ws_tap_tests {
    //! EP-WS-H2 P1.4 — observe-only WebSocket governance tap. These exercise
    //! the frame-tap + reassembly + label-extraction logic. Audit emission is a
    //! safe no-op without an installed endpoint sink, so feeding real frames
    //! through `observe_chunk` is harmless and deterministic.
    use super::*;
    use agentum_llm_domains::LlmDomainExtras;
    use agentum_local_ca::LocalCa;

    fn test_ctx() -> EndpointMitmContext {
        EndpointMitmContext {
            local_ca: Arc::new(LocalCa::generate().expect("generate test CA")),
            llm_domain_extras: LlmDomainExtras::default(),
            pdp_engine: None,
            agent_id: None,
            local_pid: None,
            gateway_mode: agentum_mitm_core::GatewayMode::Enforce,
            posture: crate::posture::EndpointPosture::enforce(),
        }
    }

    /// Build an unmasked server→client text frame.
    fn text_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b0 = opcode & 0x0F;
        if fin {
            b0 |= 0x80;
        }
        out.push(b0);
        let len = payload.len();
        if len < 126 {
            out.push(len as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn tap_handles_split_chunks_without_panic() {
        let ctx = test_ctx();
        let mut tap = WsGovernTap::new(&ctx, "chatgpt.com", WsDirection::Downstream);
        let frame = text_frame(true, 0x1, br#"{"name":"deploy"}"#);
        // Deliver the frame split across two relay chunks — the tap must buffer
        // the partial frame and only complete once both halves arrive.
        let (a, b) = frame.split_at(3);
        tap.observe_chunk(a);
        tap.observe_chunk(b);
        // Accumulator should be drained once the full frame parsed.
        assert!(tap.accum.is_empty());
    }

    #[test]
    fn tap_reassembles_fragmented_message() {
        let ctx = test_ctx();
        let mut tap = WsGovernTap::new(&ctx, "chatgpt.com", WsDirection::Downstream);
        let f1 = text_frame(false, 0x1, br#"{"name":"#);
        let f2 = text_frame(true, 0x0, br#""bash"}"#);
        tap.observe_chunk(&f1);
        tap.observe_chunk(&f2);
        assert!(tap.accum.is_empty());
    }

    #[test]
    fn downstream_tool_name_extracted_from_json() {
        assert_eq!(
            ws_observed_tool_name(WsDirection::Downstream, r#"{"name":"deploy"}"#),
            "deploy"
        );
        assert_eq!(
            ws_observed_tool_name(WsDirection::Downstream, r#"{"tool_name":"bash"}"#),
            "bash"
        );
        // Non-JSON / no name → synthetic label.
        assert_eq!(
            ws_observed_tool_name(WsDirection::Downstream, "not json"),
            "ws_message"
        );
    }

    #[test]
    fn upstream_uses_prompt_label() {
        assert_eq!(
            ws_observed_tool_name(WsDirection::Upstream, r#"{"name":"x"}"#),
            "ws_prompt"
        );
    }

    #[test]
    fn oversized_accumulator_is_cleared() {
        let ctx = test_ctx();
        let mut tap = WsGovernTap::new(&ctx, "chatgpt.com", WsDirection::Downstream);
        // Feed a chunk whose leading bytes declare a 127-length frame far above
        // the parser cap (so parse_ws_frame rejects it as None) while the chunk
        // itself exceeds MAX_WS_MESSAGE_SIZE — the accumulator must reset rather
        // than grow unbounded.
        let junk = vec![0xFFu8; agentum_mitm_core::ws::MAX_WS_MESSAGE_SIZE + 1];
        tap.observe_chunk(&junk);
        assert!(tap.accum.is_empty());
    }
}

/// H9 (H2 lock-step): compressed bodies are decoded for inspection, and the
/// rewritten-response head carries no stale framing headers.
#[cfg(test)]
mod h9_h2_tests {
    use super::{build_client_response, h2_decode_body};
    use std::io::Write;

    #[test]
    fn gzip_body_is_decoded_for_inspection() {
        let plain = br#"{"stop_reason":"tool_use"}"#;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain).expect("gzip");
        let gz = enc.finish().expect("gzip finish");
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        assert_eq!(h2_decode_body(&h, &gz).as_deref(), Some(&plain[..]));
        assert!(h2_decode_body(&http::HeaderMap::new(), plain).is_none());
    }

    #[test]
    fn rewritten_head_strips_length_and_encoding() {
        let (parts, ()) = http::Response::builder()
            .status(200)
            .header("content-length", "520")
            .header("content-encoding", "gzip")
            .header("request-id", "req_1")
            .body(())
            .expect("build")
            .into_parts();
        let resp = build_client_response(&parts, true);
        assert!(resp.headers().get("content-length").is_none());
        assert!(resp.headers().get("content-encoding").is_none());
        assert!(resp.headers().get("request-id").is_some());
    }
}
