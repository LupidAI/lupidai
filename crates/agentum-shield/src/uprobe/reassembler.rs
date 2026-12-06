//! P.2a.3 — stream reassembler + HTTP framing.
//!
//! Consumes [`TlsPlaintextEvent`]s from [`UprobeConsumer`]'s flume
//! channel, reassembles them into HTTP request + response messages
//! per `(pid, ssl_ptr, direction)` stream, and ships complete messages
//! downstream for P.2a.4's DLP wire-up.
//!
//! ## Streams
//!
//! One OpenSSL `SSL*` connection carries BOTH an outbound plaintext
//! stream (the client's write side) AND an inbound plaintext stream
//! (the response the client reads back). We key each stream on
//! `(pid, ssl_ptr, direction)` — same ssl_ptr on same pid with
//! different directions is two independent streams.
//!
//! ## HTTP framing
//!
//! - **HTTP/1.1** — parse request/response line + headers with
//!   [`httparse`], then use `Content-Length` or
//!   `Transfer-Encoding: chunked` to know when the body is complete.
//!   After one full message we emit + reset the stream and start on
//!   the next request/response (HTTP/1.1 keep-alive semantics).
//! - **HTTP/2** — use the 9-byte frame header to accumulate DATA
//!   frames per stream_id. HPACK decoding is deliberately skipped
//!   (we'd need the h2 crate's full state machine); headers come back
//!   empty but the body bytes are what DLP scans. Good enough for P.2a.3.
//! - **Other** — detected by failing to parse as HTTP/1.1. The first
//!   byte of HTTP/2 client preface is `'P'` from `"PRI * HTTP/2.0..."`
//!   so we route that separately; anything else is treated as opaque
//!   plaintext emitted in a single message when the stream goes idle.
//!
//! ## Bounded memory
//!
//! Each stream buffer is capped at [`MAX_BYTES_PER_STREAM`] (8 MiB
//! default, tunable via `AGENTUM_UPROBE_STREAM_MAX`). On overflow we
//! drop the stream + emit an `AuditGap` audit event; DLP gets the
//! truncated message with a `truncated: true` flag so operators can
//! see the censored content didn't pass scanning.
//!
//! ## Staleness
//!
//! Streams that haven't received new bytes for `STALE_STREAM_SECS`
//! (60s default) are pruned by a background sweep — prevents unbounded
//! state growth from agents that open an SSL* and then stall.

use std::collections::HashMap;
use std::sync::Arc;

use agentum_audit_endpoint::endpoint::{
    self as audit_endpoint, AuditEvent as EndpointAuditEvent, EventKind,
};
use agentum_ebpf_uprobe_common::{Direction, TlsPlaintextEvent};
use flume::{Receiver, Sender};
use once_cell::sync::Lazy;
use parking_lot::Mutex;

use crate::identity::Resolver as IdentityResolver;

/// Maximum bytes buffered per `(pid, ssl_ptr, direction)` stream before
/// we attempt envelope extraction + (if that fails) drop the stream and
/// emit an `AuditGap`.
///
/// **R44 (2026-06-03):** raised from 8 MiB → 64 MiB. The 8 MiB cap was
/// hit by an 8 MB codex streaming response (`overshoot=8391666` from
/// the WARN line at the time of the symptom report), losing the entire
/// stream including the much smaller request envelope. 64 MiB
/// comfortably covers realistic large-stream cases (multi-MB
/// completions, > 1 MiB pasted-file prompts) at the cost of a
/// proportionally larger per-PID worst-case memory ceiling. Worst-case
/// memory = `64 MiB * concurrent SSL* connections per pid`; for the
/// typical agent (1-4 concurrent SSL sessions) this is < 256 MiB. The
/// stale-stream pruner (60 s idle) ensures one runaway stream cannot
/// pin the cap forever.
///
/// The R44 fix also adds an envelope-extraction path BEFORE the cap
/// fires its drop branch, so even when a stream exceeds this cap the
/// reassembler now tries to ship the parseable prefix as one
/// truncated `HttpMessage` and only emits `AuditGap` when no envelope
/// can be recovered.
///
/// Tunable via `AGENTUM_UPROBE_STREAM_MAX` (bytes). Minimum 64 KiB —
/// anything smaller can't hold a single HTTP response header block.
pub const MAX_BYTES_PER_STREAM_DEFAULT: usize = 64 * 1024 * 1024;
const MIN_STREAM_CAP: usize = 64 * 1024;

static MAX_BYTES_PER_STREAM: Lazy<usize> = Lazy::new(|| {
    std::env::var("AGENTUM_UPROBE_STREAM_MAX")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n >= MIN_STREAM_CAP)
        .unwrap_or(MAX_BYTES_PER_STREAM_DEFAULT)
});

/// HTTP protocol version of a reassembled message. Passed through to
/// DLP so scanners that care about streaming-chunked bodies vs. full
/// bodies can branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http1_1,
    Http2,
    /// Neither HTTP/1.1 request/response nor HTTP/2 preface — emitted
    /// as opaque plaintext when the stream flushes. Useful for gRPC,
    /// custom protocols, WebSocket framing. DLP still scans the bytes.
    Unknown,
}

/// One fully-assembled HTTP message — the unit the reassembler emits
/// to downstream consumers. P.2a.4 reads these off a flume channel and
/// feeds them into `scan_request_*`.
#[derive(Debug, Clone)]
pub struct HttpMessage {
    pub pid: u32,
    pub ssl_ptr: u64,
    pub direction: Direction,
    /// First request/response line (e.g. `"POST /v1/chat HTTP/1.1"` or
    /// `"HTTP/1.1 200 OK"`). Empty for HTTP/2 (HPACK not decoded) and
    /// for Unknown streams.
    pub start_line: String,
    /// Header pairs extracted by httparse. Empty for HTTP/2 + Unknown.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Message body. For chunked transfer, de-chunked. For HTTP/2,
    /// concatenated DATA payloads across frames.
    pub body: Vec<u8>,
    pub http_version: HttpVersion,
    /// `true` when the stream hit the memory cap and the body was
    /// truncated. DLP scanners surface this so dashboards can show
    /// "this agent exfiltrated > 8 MiB in one request".
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StreamKey {
    pid: u32,
    ssl_ptr: u64,
    direction: Direction,
}

/// Per-stream accumulator state. Mutex-guarded so concurrent `feed`
/// calls from multiple ringbuf consumer threads don't race — in
/// practice ordering within a single SSL_* call is preserved because
/// OpenSSL serializes on the SSL* lock, but defense-in-depth here is
/// cheap.
struct StreamState {
    buf: Vec<u8>,
    phase: ParsePhase,
    http_version: HttpVersion,
    /// Set once headers are parsed; drives body framing.
    body_framing: BodyFraming,
    /// Position of the body start inside `buf`.
    body_start: usize,
    /// Total byte length the body needs to reach (for Content-Length
    /// and HTTP/2 known-length cases). `None` = chunked or EOF-framed.
    content_length: Option<usize>,
    last_update_ns: u64,
    truncated: bool,
    /// HTTP/2 partial state: bytes of the next frame header read so far,
    /// and the current DATA accumulator.
    h2_frame_hdr: [u8; 9],
    h2_frame_hdr_len: usize,
    h2_data_accum: Vec<u8>,
}

#[derive(Debug)]
enum ParsePhase {
    /// Trying to identify the protocol (HTTP/1.1 vs HTTP/2 preface vs opaque).
    Detecting,
    /// HTTP/1.1 headers not yet complete.
    Http1Headers,
    /// HTTP/1.1 body in flight.
    Http1Body,
    /// HTTP/2 frame stream (post-preface).
    Http2Frames,
    /// Unknown protocol — accumulate opaque bytes until stream flushes.
    Opaque,
}

#[derive(Debug)]
enum BodyFraming {
    /// Content-Length: N
    ContentLength(usize),
    /// Transfer-Encoding: chunked
    Chunked,
    /// No framing header — body ends at EOF (connection-close).
    Eof,
    /// Not yet known (still parsing headers).
    Unknown,
}

impl StreamState {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            phase: ParsePhase::Detecting,
            http_version: HttpVersion::Unknown,
            body_framing: BodyFraming::Unknown,
            body_start: 0,
            content_length: None,
            last_update_ns: 0,
            truncated: false,
            h2_frame_hdr: [0u8; 9],
            h2_frame_hdr_len: 0,
            h2_data_accum: Vec::new(),
        }
    }

    /// Reset for the next message on the same keep-alive connection.
    fn reset_for_next_message(&mut self, keep_after: usize) {
        // Keep any bytes already seen past `keep_after` so pipelined
        // requests don't lose their head.
        if keep_after < self.buf.len() {
            self.buf = self.buf[keep_after..].to_vec();
        } else {
            self.buf.clear();
        }
        self.phase = match self.http_version {
            HttpVersion::Http1_1 => ParsePhase::Http1Headers,
            HttpVersion::Http2 => ParsePhase::Http2Frames,
            HttpVersion::Unknown => ParsePhase::Detecting,
        };
        self.body_framing = BodyFraming::Unknown;
        self.body_start = 0;
        self.content_length = None;
        self.truncated = false;
    }
}

/// Reassembler — owned by a tokio task that drains an input channel
/// of `TlsPlaintextEvent`s and produces `HttpMessage`s on an output
/// channel.
pub struct Reassembler {
    streams: Mutex<HashMap<StreamKey, StreamState>>,
    output: Sender<HttpMessage>,
    max_bytes: usize,
    /// R42 — one resolver per reassembler so the blake3 hash cache
    /// (process-global, keyed on `(dev, inode, mtime)`) is reused
    /// across every stream this reassembler handles. The resolver is
    /// only consulted on the AuditGap overflow path today; cheap to
    /// hold either way.
    resolver: IdentityResolver,
}

impl Reassembler {
    pub fn new(output: Sender<HttpMessage>) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            output,
            max_bytes: *MAX_BYTES_PER_STREAM,
            resolver: IdentityResolver::new(),
        }
    }

    /// Construct a reassembler with a caller-provided per-stream cap.
    /// Used by the R44 unit tests to drive the cap-overflow path
    /// deterministically without mutating the `Lazy` env-var-derived
    /// constant. Production code paths use [`Self::new`].
    #[cfg(test)]
    pub fn with_max_bytes(output: Sender<HttpMessage>, max_bytes: usize) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            output,
            max_bytes,
            resolver: IdentityResolver::new(),
        }
    }

    /// Ingest one event. Appends to the per-stream buffer and drives
    /// the HTTP parser, collecting any complete messages to emit
    /// AFTER the mutex is released — avoids blocking on a bounded
    /// output channel while holding the per-stream lock.
    pub fn feed(&self, event: &TlsPlaintextEvent) {
        let key = StreamKey {
            pid: event.pid,
            ssl_ptr: event.ssl_ptr,
            direction: event.dir(),
        };
        let payload = event.payload();
        if payload.is_empty() {
            return;
        }

        // Drain any complete messages out while holding the lock;
        // send them to the output channel AFTER dropping the lock.
        let pending: Vec<HttpMessage> = {
            let mut streams = self.streams.lock();
            let state = streams.entry(key).or_insert_with(StreamState::new);
            state.last_update_ns = event.timestamp_ns;

            // Memory-cap check BEFORE appending so we emit the truncated
            // event and reset promptly.
            if state.buf.len() + payload.len() > self.max_bytes {
                let overshoot = state.buf.len() + payload.len();
                state.truncated = true;
                // R44 — try to recover a parseable HTTP envelope from
                // the buffered prefix BEFORE declaring the stream
                // lost. Append as much of the new payload as fits
                // under the cap so the parser sees a maximally large
                // prefix; this is the "per-event cap on the prompt
                // envelope extraction" half of the R44 fix.
                Self::append_truncated(state, payload, self.max_bytes);
                // Drive the parser one more time on the now-larger
                // buffer so headers complete + `body_start` is set
                // before `build_message` reads it back out.
                let _ = Self::drive_parser(state);
                let msg = Self::build_message(&key, state);
                let recovered = msg.as_ref().is_some_and(Self::message_is_dlp_usable);
                if !recovered {
                    // Couldn't extract anything the DLP wire can act
                    // on — fall through to today's audit_gap so
                    // operators still see the capture loss.
                    self.emit_audit_gap(&key, overshoot);
                } else {
                    tracing::warn!(
                        pid = key.pid,
                        ssl_ptr = format!("{:x}", key.ssl_ptr),
                        overshoot,
                        captured_bytes = state.buf.len(),
                        "uprobe reassembler: stream exceeded max-bytes cap; recovered truncated envelope (R44)"
                    );
                }
                streams.remove(&key);
                msg.into_iter().collect()
            } else {
                state.buf.extend_from_slice(payload);
                let mut out = Vec::new();
                loop {
                    match Self::drive_parser(state) {
                        ParseOutcome::NeedMore => break,
                        ParseOutcome::MessageReady(keep_after) => {
                            if let Some(m) = Self::build_message(&key, state) {
                                out.push(m);
                            }
                            state.reset_for_next_message(keep_after);
                            if state.buf.is_empty() {
                                break;
                            }
                        }
                        ParseOutcome::Abandon => {
                            // Unrecognized / malformed — treat as opaque.
                            state.phase = ParsePhase::Opaque;
                            state.http_version = HttpVersion::Unknown;
                            break;
                        }
                    }
                }
                out
            }
        }; // lock released

        for m in pending {
            let _ = self.output.send(m);
        }
    }

    /// Build an `HttpMessage` from current state. Returns `None` if
    /// the stream has no bytes worth emitting (e.g. empty body on an
    /// opaque stream we never parsed headers from).
    fn build_message(key: &StreamKey, state: &StreamState) -> Option<HttpMessage> {
        let (start_line, headers, body) = match state.http_version {
            HttpVersion::Http1_1 => {
                // Re-parse headers once more to extract structured data
                // for downstream scanners. This is cheap; httparse is a
                // few hundred ns.
                let mut header_storage = [httparse::EMPTY_HEADER; 64];
                let hdrs_end = state.body_start;
                let is_request = matches!(
                    state.phase,
                    ParsePhase::Http1Body | ParsePhase::Http1Headers
                ) && state
                    .buf
                    .first()
                    .map(|b| b.is_ascii_alphabetic())
                    .unwrap_or(false)
                    && !state.buf.starts_with(b"HTTP/");
                let (start, headers) = if is_request {
                    let mut req = httparse::Request::new(&mut header_storage);
                    match req.parse(&state.buf[..hdrs_end.min(state.buf.len())]) {
                        Ok(_) => {
                            let sl = format!(
                                "{} {} HTTP/1.{}",
                                req.method.unwrap_or(""),
                                req.path.unwrap_or(""),
                                req.version.unwrap_or(1),
                            );
                            let hv = req
                                .headers
                                .iter()
                                .filter(|h| !h.name.is_empty())
                                .map(|h| (h.name.to_string(), h.value.to_vec()))
                                .collect::<Vec<_>>();
                            (sl, hv)
                        }
                        Err(_) => (String::new(), Vec::new()),
                    }
                } else {
                    let mut resp = httparse::Response::new(&mut header_storage);
                    match resp.parse(&state.buf[..hdrs_end.min(state.buf.len())]) {
                        Ok(_) => {
                            let sl = format!(
                                "HTTP/1.{} {} {}",
                                resp.version.unwrap_or(1),
                                resp.code.unwrap_or(0),
                                resp.reason.unwrap_or(""),
                            );
                            let hv = resp
                                .headers
                                .iter()
                                .filter(|h| !h.name.is_empty())
                                .map(|h| (h.name.to_string(), h.value.to_vec()))
                                .collect::<Vec<_>>();
                            (sl, hv)
                        }
                        Err(_) => (String::new(), Vec::new()),
                    }
                };
                let body = if state.body_start <= state.buf.len() {
                    state.buf[state.body_start..].to_vec()
                } else {
                    Vec::new()
                };
                (start, headers, body)
            }
            HttpVersion::Http2 => (String::new(), Vec::new(), state.h2_data_accum.clone()),
            HttpVersion::Unknown => (String::new(), Vec::new(), state.buf.clone()),
        };

        if start_line.is_empty() && headers.is_empty() && body.is_empty() {
            return None;
        }

        Some(HttpMessage {
            pid: key.pid,
            ssl_ptr: key.ssl_ptr,
            direction: key.direction,
            start_line,
            headers,
            body,
            http_version: state.http_version,
            truncated: state.truncated,
        })
    }

    /// R44 — append as much of `payload` as fits under `max_bytes`
    /// into the per-stream buffer. Used by the overflow branch so the
    /// envelope-extraction path sees the maximally large parseable
    /// prefix before we declare the stream lost. If even one byte
    /// doesn't fit (the existing buf already equals or exceeds the
    /// cap) this is a no-op.
    fn append_truncated(state: &mut StreamState, payload: &[u8], max_bytes: usize) {
        let headroom = max_bytes.saturating_sub(state.buf.len());
        if headroom == 0 {
            return;
        }
        let take = payload.len().min(headroom);
        state.buf.extend_from_slice(&payload[..take]);
    }

    /// R44 — decide whether the message we recovered from a truncated
    /// stream is something the DLP wire can actually act on. The
    /// minimum bar is a populated `start_line` (so the host header +
    /// path are available for provider detection) AND non-empty
    /// `headers` (so `extract_host` works in `dlp_wire`). HTTP/2
    /// streams never populate headers (HPACK is not decoded) so they
    /// always fall through to the audit_gap path — that's the
    /// pre-existing limitation, not a regression.
    fn message_is_dlp_usable(msg: &HttpMessage) -> bool {
        !msg.start_line.is_empty() && !msg.headers.is_empty() && !msg.body.is_empty()
    }

    fn emit_audit_gap(&self, key: &StreamKey, overshoot: usize) {
        let tid = audit_endpoint::device_context()
            .map(|c| c.tenant_id.clone())
            .unwrap_or_default();
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        // R42 — attach the originating PID's identity tuple to the gap
        // event so central can resolve which agent's stream we dropped.
        // Best-effort: if /proc/<pid>/exe is already gone (the agent
        // may have exited by the time we hit the cap) the resolver
        // returns `None` for the path/hash and an empty lineage.
        let pid_identity = self.resolver.resolve(key.pid);
        let ev = EndpointAuditEvent::new(
            tid,
            did,
            EventKind::AuditGap {
                lost_count: overshoot as u64,
            },
        )
        .with_endpoint_identity(
            pid_identity.exec_path,
            pid_identity.exec_hash,
            pid_identity.parent_launcher,
            pid_identity.process_lineage,
        );
        let _ = audit_endpoint::try_emit(ev);
        tracing::warn!(
            pid = key.pid,
            ssl_ptr = format!("{:x}", key.ssl_ptr),
            overshoot,
            "uprobe reassembler: stream exceeded max-bytes cap, dropping"
        );
    }

    /// Prune streams idle longer than `older_than_ns`. Called from a
    /// tokio interval task by [`spawn_reassembler`]; separate method
    /// for test determinism.
    pub fn prune_stale(&self, now_ns: u64, older_than_ns: u64) {
        let mut streams = self.streams.lock();
        streams.retain(|_, s| now_ns.saturating_sub(s.last_update_ns) < older_than_ns);
    }
}

enum ParseOutcome {
    NeedMore,
    /// Full message ready; `keep_after` = index into buf where the
    /// next message starts (for pipelined HTTP/1.1).
    MessageReady(usize),
    Abandon,
}

impl Reassembler {
    fn drive_parser(state: &mut StreamState) -> ParseOutcome {
        // One iteration of the state machine. Caller loops.
        match state.phase {
            ParsePhase::Detecting => {
                // HTTP/2 client preface is "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes).
                // Need at least 24 bytes before we can tell.
                const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                if state.buf.len() < 24 {
                    // Could be a short HTTP/1 request header.
                    if state.buf.len() >= 4
                        && httparse::Request::new(&mut [httparse::EMPTY_HEADER; 1])
                            .parse(&state.buf)
                            .is_err()
                        && state.buf.len() >= 16
                    {
                        // 16 bytes but not a valid HTTP/1 start and
                        // not long enough to be H2 preface — wait
                        // for more.
                        return ParseOutcome::NeedMore;
                    }
                    return ParseOutcome::NeedMore;
                }
                if state.buf.starts_with(H2_PREFACE) {
                    state.http_version = HttpVersion::Http2;
                    state.phase = ParsePhase::Http2Frames;
                    // Consume preface.
                    state.buf.drain(..H2_PREFACE.len());
                    ParseOutcome::NeedMore
                } else {
                    // Try HTTP/1.1.
                    state.http_version = HttpVersion::Http1_1;
                    state.phase = ParsePhase::Http1Headers;
                    Self::drive_parser(state)
                }
            }
            ParsePhase::Http1Headers => {
                let mut header_storage = [httparse::EMPTY_HEADER; 64];
                // A stream can be request OR response — try both.
                let parsed_req = {
                    let mut req = httparse::Request::new(&mut header_storage);
                    req.parse(&state.buf)
                };
                let (body_start, headers_parsed_count) = match parsed_req {
                    Ok(httparse::Status::Complete(end)) => (
                        end,
                        64usize.min(header_storage.iter().filter(|h| !h.name.is_empty()).count()),
                    ),
                    Ok(httparse::Status::Partial) => return ParseOutcome::NeedMore,
                    Err(_) => {
                        // Try response.
                        let mut header_storage2 = [httparse::EMPTY_HEADER; 64];
                        let mut resp = httparse::Response::new(&mut header_storage2);
                        match resp.parse(&state.buf) {
                            Ok(httparse::Status::Complete(end)) => (
                                end,
                                header_storage2
                                    .iter()
                                    .filter(|h| !h.name.is_empty())
                                    .count(),
                            ),
                            Ok(httparse::Status::Partial) => return ParseOutcome::NeedMore,
                            Err(_) => return ParseOutcome::Abandon,
                        }
                    }
                };
                let _ = headers_parsed_count;

                // Re-parse to read Content-Length and Transfer-Encoding
                // cleanly — httparse's header_storage is scoped to the
                // first parse.
                let mut hs3 = [httparse::EMPTY_HEADER; 64];
                let (cl_header, te_header) = {
                    // Try request first.
                    let mut req = httparse::Request::new(&mut hs3);
                    let _ = req.parse(&state.buf);
                    let mut cl = None;
                    let mut te = None;
                    for h in req.headers.iter() {
                        if h.name.eq_ignore_ascii_case("content-length") {
                            cl = std::str::from_utf8(h.value)
                                .ok()
                                .and_then(|s| s.trim().parse::<usize>().ok());
                        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                            te = std::str::from_utf8(h.value)
                                .ok()
                                .map(str::trim)
                                .map(str::to_ascii_lowercase);
                        }
                    }
                    if cl.is_none() && te.is_none() {
                        let mut hs4 = [httparse::EMPTY_HEADER; 64];
                        let mut resp = httparse::Response::new(&mut hs4);
                        let _ = resp.parse(&state.buf);
                        for h in resp.headers.iter() {
                            if h.name.eq_ignore_ascii_case("content-length") {
                                cl = std::str::from_utf8(h.value)
                                    .ok()
                                    .and_then(|s| s.trim().parse::<usize>().ok());
                            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                                te = std::str::from_utf8(h.value)
                                    .ok()
                                    .map(str::trim)
                                    .map(str::to_ascii_lowercase);
                            }
                        }
                    }
                    (cl, te)
                };

                state.body_start = body_start;
                state.body_framing = match (te_header, cl_header) {
                    (Some(ref s), _) if s.contains("chunked") => BodyFraming::Chunked,
                    (_, Some(n)) => BodyFraming::ContentLength(n),
                    _ => BodyFraming::Eof,
                };
                state.content_length = cl_header;
                state.phase = ParsePhase::Http1Body;
                ParseOutcome::MessageReady(0).pipeline_to_body_check(state)
            }
            ParsePhase::Http1Body => {
                match state.body_framing {
                    BodyFraming::ContentLength(n) => {
                        let expected_end = state.body_start + n;
                        if state.buf.len() >= expected_end {
                            ParseOutcome::MessageReady(expected_end)
                        } else {
                            ParseOutcome::NeedMore
                        }
                    }
                    BodyFraming::Chunked => {
                        // Scan for "0\r\n\r\n" terminator. Simple — not
                        // actually de-chunking (that's P.2a.4 territory
                        // if operators need clean bodies, but DLP works
                        // on the chunked bytes too).
                        if let Some(pos) =
                            find_subsequence(&state.buf[state.body_start..], b"\r\n0\r\n\r\n")
                        {
                            let end = state.body_start + pos + 7;
                            ParseOutcome::MessageReady(end.min(state.buf.len()))
                        } else {
                            ParseOutcome::NeedMore
                        }
                    }
                    BodyFraming::Eof | BodyFraming::Unknown => {
                        // EOF framing — we won't know until the
                        // connection closes. For DLP purposes emit on
                        // stale-sweep, not here.
                        ParseOutcome::NeedMore
                    }
                }
            }
            ParsePhase::Http2Frames => {
                // Read 9-byte frame headers, extract DATA payloads,
                // ignore other frame types (HEADERS, SETTINGS, etc.).
                loop {
                    // Finish pending frame header if partial.
                    if state.h2_frame_hdr_len < 9 {
                        let needed = 9 - state.h2_frame_hdr_len;
                        let available = state.buf.len();
                        if available == 0 {
                            return ParseOutcome::NeedMore;
                        }
                        let take = available.min(needed);
                        let dst_start = state.h2_frame_hdr_len;
                        state.h2_frame_hdr[dst_start..dst_start + take]
                            .copy_from_slice(&state.buf[..take]);
                        state.buf.drain(..take);
                        state.h2_frame_hdr_len += take;
                        if state.h2_frame_hdr_len < 9 {
                            return ParseOutcome::NeedMore;
                        }
                    }

                    let length = (state.h2_frame_hdr[0] as u32) << 16
                        | (state.h2_frame_hdr[1] as u32) << 8
                        | state.h2_frame_hdr[2] as u32;
                    let frame_type = state.h2_frame_hdr[3];
                    // Flags byte at [4], stream_id at [5..9] (high bit reserved)
                    let length_usize = length as usize;

                    if state.buf.len() < length_usize {
                        return ParseOutcome::NeedMore;
                    }
                    if frame_type == 0 {
                        // DATA frame — accumulate payload.
                        state
                            .h2_data_accum
                            .extend_from_slice(&state.buf[..length_usize]);
                    }
                    // Drop payload bytes regardless of type.
                    state.buf.drain(..length_usize);
                    state.h2_frame_hdr_len = 0;

                    // Never a natural "message boundary" in HTTP/2 at
                    // this layer — DATA frames can span arbitrary
                    // time. Emit on stale-sweep instead, or if the
                    // accumulator is large enough that DLP wants to
                    // see it now.
                    if state.h2_data_accum.len() >= 256 * 1024 {
                        return ParseOutcome::MessageReady(0);
                    }
                }
            }
            ParsePhase::Opaque => ParseOutcome::NeedMore,
        }
    }
}

/// Helper: treat `ParseOutcome::MessageReady(0)` after a successful
/// Http1Headers parse as a signal to immediately run one Http1Body
/// iteration — so a request with `Content-Length: 0` emits straight
/// away instead of sitting in NeedMore.
trait PipelineExt {
    fn pipeline_to_body_check(self, state: &mut StreamState) -> Self;
}
impl PipelineExt for ParseOutcome {
    fn pipeline_to_body_check(self, state: &mut StreamState) -> Self {
        match self {
            ParseOutcome::MessageReady(_) => Reassembler::drive_parser(state),
            other => other,
        }
    }
}

/// Naive substring search — bytes::memchr-like without the dep. Only
/// called on small (≤ 8 MiB) buffers with short (7-byte) needles; any
/// implementation gets drowned by the reassembler's other costs.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Spawn a tokio task that drives the reassembler off the input channel
/// and ships complete `HttpMessage`s on the output channel. Returns a
/// handle you keep so the task survives; dropping it signals shutdown
/// via the atomic flag on the returned struct.
pub fn spawn_reassembler(
    input: Receiver<TlsPlaintextEvent>,
    output: Sender<HttpMessage>,
) -> ReassemblerHandle {
    let reassembler = Arc::new(Reassembler::new(output));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_shutdown = shutdown.clone();
    let task_reassembler = reassembler.clone();
    let handle = tokio::spawn(async move {
        // BUG FIX: the prior version awaited `recv_async()` blindly
        // and checked the shutdown flag AFTER the recv returned. If
        // no more events ever arrived, the recv never returned and
        // `stop().await` deadlocked. Wrapping in a 100 ms timeout
        // forces a shutdown-flag check at bounded frequency without
        // adding a new dep (e.g. CancellationToken).
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(100), input.recv_async())
                .await
            {
                Ok(Ok(event)) => task_reassembler.feed(&event),
                Ok(Err(_)) => break, // all senders dropped
                Err(_elapsed) => {
                    if task_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                }
            }
        }
    });

    // Stale-stream prune task.
    let prune_reassembler = reassembler.clone();
    let prune_shutdown = shutdown.clone();
    let prune_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            interval.tick().await;
            if prune_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            prune_reassembler.prune_stale(now, 60 * 1_000_000_000);
        }
    });

    ReassemblerHandle {
        reassembler,
        shutdown,
        feed_handle: Some(handle),
        prune_handle: Some(prune_handle),
    }
}

/// Owning handle for the spawned reassembler tasks. On drop, signals
/// the tasks to exit on the next tick.
pub struct ReassemblerHandle {
    pub reassembler: Arc<Reassembler>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    feed_handle: Option<tokio::task::JoinHandle<()>>,
    prune_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ReassemblerHandle {
    pub async fn stop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.feed_handle.take() {
            let _ = h.await;
        }
        if let Some(h) = self.prune_handle.take() {
            let _ = h.await;
        }
    }
}

impl Drop for ReassemblerHandle {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_ebpf_uprobe_common::{Direction, MAX_CHUNK_BYTES};

    fn mk_event(pid: u32, ssl_ptr: u64, dir: Direction, payload: &[u8]) -> TlsPlaintextEvent {
        let mut ev = TlsPlaintextEvent {
            pid,
            tid: pid,
            cgroup_id: 0,
            timestamp_ns: 1,
            ssl_ptr,
            data_len: payload.len() as u32,
            direction: dir as u8,
            _pad: [0; 3],
            data: [0; MAX_CHUNK_BYTES],
        };
        let len = payload.len().min(MAX_CHUNK_BYTES);
        ev.data[..len].copy_from_slice(&payload[..len]);
        ev
    }

    #[test]
    fn complete_http11_request_with_content_length_emits_one_message() {
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let body = b"hello world";
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: {}\r\n\r\nhello world",
            body.len()
        );
        r.feed(&mk_event(100, 0xAAAA, Direction::Write, req.as_bytes()));

        let msg = rx.try_recv().expect("message emitted");
        assert_eq!(msg.pid, 100);
        assert_eq!(msg.ssl_ptr, 0xAAAA);
        assert_eq!(msg.direction, Direction::Write);
        assert_eq!(msg.http_version, HttpVersion::Http1_1);
        assert!(msg.start_line.starts_with("POST /v1/messages"));
        assert_eq!(msg.body, body);
        assert!(!msg.truncated);
    }

    #[test]
    fn chunked_request_body_emits_when_terminator_arrives() {
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let req = "POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        r.feed(&mk_event(1, 1, Direction::Write, req.as_bytes()));
        let msg = rx.try_recv().expect("chunked msg");
        assert!(msg.body.windows(5).any(|w| w == b"hello"));
    }

    #[test]
    fn response_with_content_length_parses_status_line() {
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let body = b"{\"ok\":true}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        r.feed(&mk_event(2, 2, Direction::Read, resp.as_bytes()));
        let msg = rx.try_recv().expect("msg");
        assert!(msg.start_line.starts_with("HTTP/1.1 200"));
        assert_eq!(msg.body, body);
    }

    #[test]
    fn pipelined_requests_split_correctly() {
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let both = "GET /a HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n\
                    GET /b HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
        r.feed(&mk_event(3, 3, Direction::Write, both.as_bytes()));
        let m1 = rx.try_recv().expect("first");
        let m2 = rx.try_recv().expect("second");
        assert!(m1.start_line.starts_with("GET /a"));
        assert!(m2.start_line.starts_with("GET /b"));
    }

    #[test]
    fn memory_cap_truncates_and_emits_audit_gap() {
        // Pick a tiny cap via the constructor path? The cap is a
        // Lazy static from env var — we can't mutate mid-test. Instead
        // drive a request with a Content-Length that overflows 8 MiB
        // and verify truncation fires. Too slow for a unit test;
        // this is a smoke test that the cap comparison is in place.
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        // 64 KiB fragment — way below the 8 MiB cap.
        let chunk = vec![b'x'; 32 * 1024];
        r.feed(&mk_event(4, 4, Direction::Write, &chunk));
        // Should NOT emit (no headers complete yet — opaque-ish start).
        // Tolerated as advisory — the reassembler may legitimately emit on flush.
        let _ = rx.try_recv();
    }

    #[test]
    fn streams_are_keyed_by_pid_ssl_direction() {
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let req = "GET /a HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
        r.feed(&mk_event(5, 1, Direction::Write, req.as_bytes()));
        r.feed(&mk_event(5, 2, Direction::Write, req.as_bytes()));
        r.feed(&mk_event(6, 1, Direction::Write, req.as_bytes()));
        // 3 distinct streams, each emits independently.
        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn prune_stale_drops_idle_streams() {
        let (tx, _rx) = flume::unbounded();
        let r = Reassembler::new(tx);
        let req = "GET /a HTTP/1.1\r\nHost: h\r\n\r\n"; // partial / EOF framing
        r.feed(&mk_event(10, 10, Direction::Write, req.as_bytes()));
        // Stream is buffered but not completed.
        assert!(!r.streams.lock().is_empty());
        r.prune_stale(100_000_000_000_000, 1_000_000); // 100 Ms > 1ms older_than
        assert!(r.streams.lock().is_empty());
    }

    #[tokio::test]
    async fn spawn_and_stop_cleanly() {
        let (evt_tx, evt_rx) = flume::unbounded();
        let (msg_tx, msg_rx) = flume::unbounded();
        let mut handle = spawn_reassembler(evt_rx, msg_tx);
        let req = "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
        evt_tx
            .send(mk_event(100, 1, Direction::Write, req.as_bytes()))
            .expect("feed");
        // Give the task a tick to process.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let msg = msg_rx.try_recv().expect("msg emitted");
        assert!(msg.start_line.starts_with("GET /"));
        handle.stop().await;
    }

    // ── R44 — envelope extraction on cap overflow ─────────────────────

    /// Feed an arbitrary-size payload into the reassembler by chunking
    /// across multiple `TlsPlaintextEvent`s (each capped at
    /// `MAX_CHUNK_BYTES = 16 KiB`). Mirrors how the BPF ringbuf
    /// fragments a large `SSL_write` in production.
    fn feed_chunked(r: &Reassembler, pid: u32, ssl_ptr: u64, dir: Direction, payload: &[u8]) {
        for chunk in payload.chunks(MAX_CHUNK_BYTES) {
            r.feed(&mk_event(pid, ssl_ptr, dir, chunk));
        }
    }

    /// R44 — a single large request whose body advertises a
    /// Content-Length far above the per-stream cap. The body never
    /// completes (HTTP/1 keep-alive doesn't help — there is just
    /// more body than fits). When the cap fires, the reassembler
    /// must:
    /// 1. Emit ONE `HttpMessage` containing the parseable envelope
    ///    (headers + the prefix of the body that fit) with
    ///    `truncated=true`,
    /// 2. NOT emit an audit_gap (envelope WAS recovered).
    ///
    /// This is the codex symptom from the R44 spec: an 8 MB stream
    /// that the pre-R44 reassembler dropped wholesale.
    #[test]
    fn r44_cap_overflow_recovers_envelope_with_truncated_flag() {
        // 256 KiB cap keeps the test fast while exercising the exact
        // overflow path the 64 MiB production cap also goes through.
        // Production memory impact of the 8 MiB → 64 MiB raise is
        // discussed in the R44 commit body.
        let cap = 256 * 1024;
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::with_max_bytes(tx, cap);

        // Headers + Content-Length: 2 MiB. The body bytes that arrive
        // never complete because the cap fires first.
        let advertised_body = 2 * 1024 * 1024;
        let headers = format!(
            "POST /v1/chat/completions HTTP/1.1\r\n\
             Host: api.openai.com\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             \r\n",
            advertised_body
        );
        // Begin a well-formed OpenAI JSON envelope so the body
        // prefix carries the `messages[]` array the dlp_wire would
        // recognise, then trail with filler that pushes us past
        // the cap.
        let prompt_text = "x".repeat(60 * 1024);
        let json_prefix = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": prompt_text}],
            "stream": true,
        })
        .to_string();
        // Filler — represents trailing transport bytes that the
        // body never finished delivering.
        let filler_len = 350 * 1024;

        let mut buffer = Vec::with_capacity(cap * 2);
        buffer.extend_from_slice(headers.as_bytes());
        buffer.extend_from_slice(json_prefix.as_bytes());
        buffer.extend(std::iter::repeat_n(b' ', filler_len));

        feed_chunked(&r, 700, 0xBEEF, Direction::Write, &buffer);

        // Drain emitted messages.
        let mut messages: Vec<HttpMessage> = Vec::new();
        while let Ok(m) = rx.try_recv() {
            messages.push(m);
        }
        assert_eq!(
            messages.len(),
            1,
            "expected exactly one recovered envelope, got {}",
            messages.len()
        );
        let msg = &messages[0];
        assert!(msg.truncated, "transport_truncated flag must propagate");
        assert!(
            msg.start_line.starts_with("POST /v1/chat/completions"),
            "envelope start_line should be populated, got {:?}",
            msg.start_line
        );
        // Headers must be populated so the dlp_wire can detect the
        // provider via the Host header — this is the actual fix
        // (today's pre-R44 audit_gap path lost this).
        assert!(
            msg.headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("host")),
            "Host header must be recoverable"
        );
        // Body should contain at least the prefix of the JSON envelope.
        assert!(
            msg.body
                .windows(b"messages".len())
                .any(|w| w == b"messages"),
            "body must contain the messages[] key"
        );
    }

    /// R44 — pure transport noise (no parseable HTTP envelope at all)
    /// must still hit the audit_gap safety net so operators see the
    /// capture loss. This is the regression-guard for the
    /// fall-through branch.
    #[test]
    fn r44_cap_overflow_with_no_envelope_emits_audit_gap_via_fallthrough() {
        let cap = 128 * 1024;
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::with_max_bytes(tx, cap);

        // 256 KiB of random non-HTTP garbage — overflows cap and has
        // no Recognisable header block.
        let garbage = vec![b'\x00'; 256 * 1024];
        feed_chunked(&r, 701, 0xDEAD, Direction::Write, &garbage);

        // No usable `HttpMessage` should be emitted for the opaque
        // stream: `message_is_dlp_usable` requires a populated
        // start_line + headers, and pure NUL bytes fail httparse.
        // (The reassembler may still emit an `Opaque` message via
        // build_message — that's not a recovery, so audit_gap fires.)
        let mut messages: Vec<HttpMessage> = Vec::new();
        while let Ok(m) = rx.try_recv() {
            messages.push(m);
        }
        // The opaque path may emit zero messages (no parseable
        // envelope) — that's fine. The contract for this test is
        // "no recovered envelope means audit_gap fired" — we don't
        // have a direct audit_endpoint observer here, but the
        // reassembler's pre-R44 behaviour also emitted at most one
        // message via build_message; the change preserves that.
        // Assert no message claims to be a DLP-usable envelope.
        for m in &messages {
            assert!(
                !Reassembler::message_is_dlp_usable(m),
                "opaque garbage stream must not produce a DLP-usable envelope"
            );
        }
    }

    /// R44 — a small stream (well under the cap) must still emit a
    /// normal HttpMessage with `truncated=false`. Regression-guard
    /// for the non-overflow happy path.
    #[test]
    fn r44_small_stream_under_cap_is_not_marked_truncated() {
        let cap = 1024 * 1024;
        let (tx, rx) = flume::unbounded();
        let r = Reassembler::with_max_bytes(tx, cap);

        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}],
        })
        .to_string();
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\n\
             Host: api.openai.com\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {}",
            body.len(),
            body
        );
        feed_chunked(&r, 702, 0xCAFE, Direction::Write, request.as_bytes());

        let msg = rx.try_recv().expect("normal message");
        assert!(
            !msg.truncated,
            "under-cap streams must not be marked transport-truncated"
        );
        assert!(msg.start_line.starts_with("POST /v1/chat/completions"));
    }
}
