//! W3C Trace Context extraction middleware.
//!
//! Extracts the `traceparent` header from every inbound request and stashes
//! the parsed `TraceContext` in request extensions so downstream handlers
//! can thread the trace id into audit events and Cedar eval spans.
//!
//! This middleware is transport-level only — it does NOT start a new OTel
//! span or push context onto the global tracer provider. Operators who want
//! spans exported to a collector install a `tracing-opentelemetry` layer
//! separately.
//!
//! The W3C traceparent format is exactly:
//!   `00-<32 hex trace-id>-<16 hex span-id>-<2 hex flags>`
//! See <https://www.w3.org/TR/trace-context/#traceparent-header>.
//!
//! Invalid / missing headers are silently dropped — we NEVER fail a request
//! for a malformed trace header. The downstream audit row simply records
//! `trace_id = NULL` in that case.

use axum::{extract::Request, http::HeaderMap, middleware::Next, response::Response};

/// Parsed W3C Trace Context, surfaced to handlers via request extensions.
/// Only the trace id is strictly required; span id + flags are preserved
/// so the MCP gateway can re-emit a valid traceparent upstream.
#[derive(Debug, Clone)]
pub struct TraceContext {
    /// 32-hex W3C trace id. Always 32 chars, lowercase, non-all-zero.
    pub trace_id: String,
    /// 16-hex W3C parent span id. Always 16 chars, lowercase, non-all-zero.
    pub parent_span_id: String,
    /// 2-hex W3C trace flags (currently `01` = sampled, `00` = unsampled).
    pub flags: String,
}

impl TraceContext {
    /// Re-serialise to the W3C traceparent wire format. Useful for
    /// upstream propagation (MCP gateway).
    pub fn to_header_value(&self) -> String {
        format!(
            "00-{}-{}-{}",
            self.trace_id, self.parent_span_id, self.flags
        )
    }
}

/// Parse a `traceparent` header value. Returns `None` when the header is
/// missing, malformed, uses a non-`00` version, or contains an all-zero
/// trace-id / span-id (both are forbidden by the spec).
pub fn parse_traceparent(value: &str) -> Option<TraceContext> {
    let value = value.trim();
    // `00-<32 hex>-<16 hex>-<2 hex>` → 3 dashes → 4 parts. Extra parts are
    // permitted by the spec for forward compatibility but only on versions
    // other than `00`; on v00 we reject them to keep the parse strict.
    let mut parts = value.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00" {
        return None;
    }
    if trace_id.len() != 32 || !is_ascii_hex(trace_id) || trace_id.chars().all(|c| c == '0') {
        return None;
    }
    if span_id.len() != 16 || !is_ascii_hex(span_id) || span_id.chars().all(|c| c == '0') {
        return None;
    }
    if flags.len() != 2 || !is_ascii_hex(flags) {
        return None;
    }
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        parent_span_id: span_id.to_ascii_lowercase(),
        flags: flags.to_ascii_lowercase(),
    })
}

fn is_ascii_hex(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Extract [`TraceContext`] from `headers` if a valid `traceparent` is
/// present. Exposed so sibling routes that don't go through the axum
/// middleware (e.g. handlers reading headers directly) can pick the
/// trace id off the wire consistently.
pub fn extract(headers: &HeaderMap) -> Option<TraceContext> {
    headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent)
}

/// axum middleware that parses `traceparent` and stashes a
/// [`TraceContext`] into request extensions.
pub async fn traceparent_middleware(mut request: Request, next: Next) -> Response {
    if let Some(ctx) = extract(request.headers()) {
        request.extensions_mut().insert(ctx);
    }
    next.run(request).await
}

/// Helper — return the request's trace id as an `Option<String>` for
/// emitting audit events. Cheap `.cloned()` on the 32-hex string; callers
/// that already own a `TraceContext` can just `.trace_id.clone()`.
pub fn trace_id_from_headers(headers: &HeaderMap) -> Option<String> {
    extract(headers).map(|c| c.trace_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_header() {
        let got =
            parse_traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01").unwrap();
        assert_eq!(got.trace_id, "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(got.parent_span_id, "b7ad6b7169203331");
        assert_eq!(got.flags, "01");
    }

    #[test]
    fn round_trips_to_header_value() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let ctx = parse_traceparent(tp).unwrap();
        assert_eq!(ctx.to_header_value(), tp);
    }

    #[test]
    fn rejects_wrong_version() {
        assert!(
            parse_traceparent("01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01").is_none()
        );
    }

    #[test]
    fn rejects_all_zero_trace_id() {
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-b7ad6b7169203331-01").is_none()
        );
    }

    #[test]
    fn rejects_all_zero_span_id() {
        assert!(
            parse_traceparent("00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01").is_none()
        );
    }

    #[test]
    fn rejects_wrong_length_trace_id() {
        assert!(
            parse_traceparent("00-0af7651916cd43dd8448eb211c80319-b7ad6b7169203331-01").is_none()
        );
    }

    #[test]
    fn rejects_non_hex_characters() {
        assert!(
            parse_traceparent("00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-b7ad6b7169203331-01").is_none()
        );
    }

    #[test]
    fn rejects_extra_segments_on_v00() {
        assert!(
            parse_traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-extra")
                .is_none()
        );
    }

    #[test]
    fn parses_uppercase_as_lowercase() {
        let ctx =
            parse_traceparent("00-0AF7651916CD43DD8448EB211C80319C-B7AD6B7169203331-01").unwrap();
        assert_eq!(ctx.trace_id, "0af7651916cd43dd8448eb211c80319c");
    }

    #[test]
    fn extract_from_headers_returns_none_when_absent() {
        let h = HeaderMap::new();
        assert!(extract(&h).is_none());
    }

    #[test]
    fn extract_from_headers_parses_valid_header() {
        let mut h = HeaderMap::new();
        h.insert(
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
                .parse()
                .unwrap(),
        );
        let ctx = extract(&h).unwrap();
        assert_eq!(ctx.trace_id, "0af7651916cd43dd8448eb211c80319c");
    }

    #[test]
    fn extract_from_headers_drops_malformed() {
        let mut h = HeaderMap::new();
        h.insert("traceparent", "garbage".parse().unwrap());
        assert!(extract(&h).is_none());
    }
}
