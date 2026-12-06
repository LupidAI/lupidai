//! Inline redaction. Replaces matched spans with `[REDACTED:<KIND>]`.
//!
//! Guarantees:
//! - Single output allocation sized by `text.len() + findings.len() * K`.
//! - Nested / overlapping findings are resolved by "widest first wins":
//!   the outer span gets redacted; inner nested spans are dropped.
//! - The rest of the input is preserved byte-for-byte.

use crate::classifier::Finding;

/// Replace each `finding.span` in `text` with `[REDACTED:<TAG>]`.
/// Expects `findings` to be sorted by `span.start` ascending (the
/// `Detector::scan` path guarantees this).
pub fn redact_in_place(text: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return text.to_string();
    }
    // Resolve overlaps: keep widest, skip nested.
    let mut resolved: Vec<&Finding> = Vec::with_capacity(findings.len());
    for f in findings {
        if let Some(last) = resolved.last() {
            if f.span.start < last.span.end {
                // Nested or overlapping. If the new one is wider, swap.
                if f.span.end > last.span.end {
                    let widened = f;
                    let _ = resolved.pop();
                    resolved.push(widened);
                }
                continue;
            }
        }
        resolved.push(f);
    }

    let mut out = String::with_capacity(text.len() + resolved.len() * 24);
    let mut cursor = 0usize;
    let src = text.as_bytes();
    for f in resolved {
        let s = f.span.start.min(src.len());
        let e = f.span.end.min(src.len());
        if s < cursor {
            continue; // already advanced past
        }
        // Copy unchanged bytes up to the span.
        out.push_str(std::str::from_utf8(&src[cursor..s]).unwrap_or_default());
        out.push_str("[REDACTED:");
        out.push_str(f.kind.redact_tag());
        out.push(']');
        cursor = e;
    }
    if cursor < src.len() {
        out.push_str(std::str::from_utf8(&src[cursor..]).unwrap_or_default());
    }
    out
}

/// Same contract as [`redact_in_place`] but emits the snake-case
/// kind tag inside the marker (`[REDACTED:email]` instead of
/// `[REDACTED:EMAIL]`). Used by endpoint prompt-body capture so the
/// inline marker matches the `pii_kinds` array on the audit event
/// (which is also snake-case for forward parity with the rest of the
/// `agentum-dlp` taxonomy serde shape).
pub fn redact_in_place_snake(text: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return text.to_string();
    }
    let mut resolved: Vec<&Finding> = Vec::with_capacity(findings.len());
    for f in findings {
        if let Some(last) = resolved.last() {
            if f.span.start < last.span.end {
                if f.span.end > last.span.end {
                    let widened = f;
                    let _ = resolved.pop();
                    resolved.push(widened);
                }
                continue;
            }
        }
        resolved.push(f);
    }

    let mut out = String::with_capacity(text.len() + resolved.len() * 24);
    let mut cursor = 0usize;
    let src = text.as_bytes();
    for f in resolved {
        let s = f.span.start.min(src.len());
        let e = f.span.end.min(src.len());
        if s < cursor {
            continue;
        }
        out.push_str(std::str::from_utf8(&src[cursor..s]).unwrap_or_default());
        out.push_str("[REDACTED:");
        out.push_str(f.kind.snake_tag());
        out.push(']');
        cursor = e;
    }
    if cursor < src.len() {
        out.push_str(std::str::from_utf8(&src[cursor..]).unwrap_or_default());
    }
    out
}
