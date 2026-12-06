//! Bedrock Converse streaming decoder (AWS `vnd.amazon.eventstream` framing).
//!
//! Bedrock's `converse-stream` API does NOT use `text/event-stream`. It uses
//! the AWS binary event-stream framing (`application/vnd.amazon.eventstream`),
//! so the SSE [`crate::sse::SseParser`] never sees these bytes and the
//! [`crate::sse::StreamingToolCallTracker`] tool-call Gate-1/2/3 enforcement is
//! bypassed for Bedrock streaming tool calls. This module decodes that framing
//! and extracts the `toolUse` name/input + `messageStop.stopReason` so the same
//! Gate logic the OpenAI/Anthropic SSE tracker uses can run on Bedrock streams.
//!
//! ## Wire format (one message)
//!
//! ```text
//! ┌──────────────── prelude (12 bytes) ────────────────┐
//! │ total_length: u32 (big-endian, whole message)      │
//! │ headers_length: u32 (big-endian, header block)     │
//! │ prelude_crc: u32 (CRC32 of the first 8 bytes)      │
//! ├──────────────── headers (headers_length bytes) ────┤
//! │ repeated: name_len:u8, name, value_type:u8, ...    │
//! ├──────────────── payload ───────────────────────────┤
//! │ JSON bytes (payload_len = total - 12 - headers - 4)│
//! ├──────────────── message_crc: u32 ──────────────────┤
//! └─────────────────────────────────────────────────────┘
//! ```
//!
//! Each Bedrock event message carries an `:event-type` header naming the event
//! (`contentBlockStart`, `contentBlockDelta`, `contentBlockStop`,
//! `messageStop`, …) and a JSON payload. We extract the event-type and the
//! payload JSON; the per-byte CRC fields are NOT verified — the transport
//! (TLS) already guarantees integrity and this decoder exists for governance
//! extraction, not framing repair. We DO bounds-check `total_length` /
//! `headers_length` against the buffer so a malformed frame degrades to "wait
//! for more bytes" rather than panicking or reading out of bounds.

use serde_json::Value;

/// 12-byte prelude: `total_length` (u32) + `headers_length` (u32) + `prelude_crc` (u32).
const PRELUDE_LEN: usize = 12;
/// Trailing 4-byte message CRC32 after the payload.
const MESSAGE_CRC_LEN: usize = 4;
/// Defensive upper bound on a single event-stream message. Bedrock chunk
/// events are tiny (a few hundred bytes of JSON); anything claiming to be
/// larger than 16 MiB is treated as a framing error and the stream is
/// abandoned by the caller. Keeps a corrupt `total_length` from making us
/// buffer unboundedly.
const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

/// A single decoded Bedrock event-stream message: its `:event-type` (if
/// present) and the parsed JSON payload.
#[derive(Debug, Clone)]
pub struct BedrockEvent {
    /// The `:event-type` header value (e.g. `"contentBlockStart"`).
    pub event_type: Option<String>,
    /// The decoded JSON payload. `Value::Null` if the payload was empty or
    /// not valid JSON.
    pub payload: Value,
}

/// Incremental decoder for the AWS event-stream framing.
///
/// Feed arbitrary byte chunks (frames may split across TCP segments); pull out
/// any complete messages. State (the partial-message buffer) persists across
/// `feed` calls, exactly like [`crate::sse::SseParser`].
pub struct BedrockEventStreamDecoder {
    buf: Vec<u8>,
    /// Set once a `total_length` is seen that is implausibly large or a
    /// header block exceeds the message — the caller should abandon the
    /// stream rather than spin. Sticky.
    pub framing_error: bool,
}

impl Default for BedrockEventStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl BedrockEventStreamDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8192),
            framing_error: false,
        }
    }

    /// Append bytes and extract any complete event-stream messages.
    pub fn feed(&mut self, data: &[u8]) -> Vec<BedrockEvent> {
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();

        loop {
            if self.framing_error {
                break;
            }
            if self.buf.len() < PRELUDE_LEN {
                break; // not enough for a prelude yet
            }

            let total_length =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            let headers_length =
                u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;

            // Bounds: a sane message is at least prelude + trailing CRC, the
            // header block must fit inside the message, and `total_length`
            // must be plausible. A violation means the framing is corrupt —
            // mark sticky so the caller abandons the stream.
            let len_in_range =
                (PRELUDE_LEN + MESSAGE_CRC_LEN..=MAX_MESSAGE_LEN).contains(&total_length);
            let headers_fit =
                headers_length <= total_length.saturating_sub(PRELUDE_LEN + MESSAGE_CRC_LEN);
            if !len_in_range || !headers_fit {
                self.framing_error = true;
                break;
            }

            if self.buf.len() < total_length {
                break; // wait for the rest of this message
            }

            // Slice the message out and advance the buffer.
            let message = self.buf[..total_length].to_vec();
            self.buf.drain(..total_length);

            if let Some(evt) = decode_message(&message, headers_length) {
                events.push(evt);
            }
        }

        events
    }
}

/// Decode one complete message (`total_length` bytes) into a [`BedrockEvent`].
fn decode_message(message: &[u8], headers_length: usize) -> Option<BedrockEvent> {
    let headers_start = PRELUDE_LEN;
    let headers_end = headers_start.checked_add(headers_length)?;
    if headers_end > message.len() {
        return None;
    }
    let payload_start = headers_end;
    // Payload runs from end-of-headers to the start of the trailing CRC.
    let payload_end = message.len().checked_sub(MESSAGE_CRC_LEN)?;
    if payload_end < payload_start {
        return None;
    }

    let header_bytes = &message[headers_start..headers_end];
    let event_type = parse_event_type(header_bytes);

    let payload_bytes = &message[payload_start..payload_end];
    let payload = if payload_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(payload_bytes).unwrap_or(Value::Null)
    };

    Some(BedrockEvent {
        event_type,
        payload,
    })
}

/// Parse the `:event-type` header out of the header block.
///
/// Header encoding (per AWS event-stream spec): a sequence of
/// `name_len: u8`, `name: [u8; name_len]`, `value_type: u8`, then a
/// type-specific value. We only need the string-valued (`value_type == 7`)
/// `:event-type` header; every other header is skipped by walking its value
/// length. On any malformed header we stop walking and return what we have —
/// best-effort, never panics.
fn parse_event_type(headers: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i < headers.len() {
        let name_len = *headers.get(i)? as usize;
        i += 1;
        let name_end = i.checked_add(name_len)?;
        if name_end > headers.len() {
            return None;
        }
        let name = &headers[i..name_end];
        i = name_end;

        let value_type = *headers.get(i)?;
        i += 1;

        // Determine the value length by type. We only fully parse the string
        // type (7); for the others we advance past their fixed/declared width.
        let value_len: usize = match value_type {
            // 0 = bool true (0 bytes), 1 = bool false (0 bytes)
            0 | 1 => 0,
            // 2 = byte
            2 => 1,
            // 3 = short
            3 => 2,
            // 4 = integer
            4 => 4,
            // 5 = long
            5 => 8,
            // 6 = byte array (2-byte length prefix)
            // 7 = string (2-byte length prefix)
            6 | 7 => {
                let len_hi = *headers.get(i)? as usize;
                let len_lo = *headers.get(i + 1)? as usize;
                i += 2;
                (len_hi << 8) | len_lo
            }
            // 8 = timestamp (8 bytes), 9 = uuid (16 bytes)
            8 => 8,
            9 => 16,
            // Unknown header value type — bail out, we can't safely advance.
            _ => return None,
        };

        let value_end = i.checked_add(value_len)?;
        if value_end > headers.len() {
            return None;
        }

        if value_type == 7 && name == b":event-type" {
            return std::str::from_utf8(&headers[i..value_end])
                .ok()
                .map(str::to_string);
        }
        i = value_end;
    }
    None
}

/// Encode a single Bedrock event-stream message: 12-byte prelude (with the two
/// CRC slots zeroed — we do not compute CRC32), a header block containing only
/// the `:event-type` string header, the JSON payload, and a zeroed trailing
/// message CRC. Used in tests to synthesize fixtures; also available to the
/// caller if it ever wants to re-encode a block notice in-band.
///
/// CRC fields are written as zero: the downstream consumer of these bytes is
/// the governing proxy's own re-emission path, not a CRC-strict AWS SDK on the
/// wire. (Full CRC32 re-encoding is a follow-up — see the module TODO.)
pub fn encode_message(event_type: &str, payload: &Value) -> Vec<u8> {
    // Header block: name_len(u8) + name + value_type(u8=7) + value_len(u16) + value.
    let name = b":event-type";
    let value = event_type.as_bytes();
    let mut headers = Vec::with_capacity(1 + name.len() + 1 + 2 + value.len());
    headers.push(name.len() as u8);
    headers.extend_from_slice(name);
    headers.push(7u8); // string value type
    headers.extend_from_slice(&(value.len() as u16).to_be_bytes());
    headers.extend_from_slice(value);

    let payload_bytes = if payload.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(payload).unwrap_or_default()
    };

    let headers_length = headers.len();
    let total_length = PRELUDE_LEN + headers_length + payload_bytes.len() + MESSAGE_CRC_LEN;

    let mut out = Vec::with_capacity(total_length);
    out.extend_from_slice(&(total_length as u32).to_be_bytes());
    out.extend_from_slice(&(headers_length as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // prelude_crc (not computed)
    out.extend_from_slice(&headers);
    out.extend_from_slice(&payload_bytes);
    out.extend_from_slice(&0u32.to_be_bytes()); // message_crc (not computed)
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_single_content_block_start() {
        let payload = json!({
            "contentBlockIndex": 1,
            "start": { "toolUse": { "toolUseId": "tooluse_abc", "name": "get_weather" } }
        });
        let bytes = encode_message("contentBlockStart", &payload);
        let mut dec = BedrockEventStreamDecoder::new();
        let events = dec.feed(&bytes);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type.as_deref(), Some("contentBlockStart"));
        assert_eq!(
            events[0]
                .payload
                .pointer("/start/toolUse/name")
                .and_then(Value::as_str),
            Some("get_weather")
        );
        assert!(!dec.framing_error);
    }

    #[test]
    fn decodes_multiple_messages_in_one_feed() {
        let mut bytes = encode_message("messageStart", &json!({"role": "assistant"}));
        bytes.extend(encode_message(
            "contentBlockStart",
            &json!({"contentBlockIndex": 0, "start": {"toolUse": {"toolUseId": "t1", "name": "bash"}}}),
        ));
        bytes.extend(encode_message(
            "messageStop",
            &json!({"stopReason": "tool_use"}),
        ));
        let mut dec = BedrockEventStreamDecoder::new();
        let events = dec.feed(&bytes);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event_type.as_deref(), Some("messageStart"));
        assert_eq!(events[1].event_type.as_deref(), Some("contentBlockStart"));
        assert_eq!(events[2].event_type.as_deref(), Some("messageStop"));
        assert_eq!(
            events[2].payload.get("stopReason").and_then(Value::as_str),
            Some("tool_use")
        );
    }

    #[test]
    fn handles_split_across_feeds() {
        let bytes = encode_message(
            "contentBlockDelta",
            &json!({"contentBlockIndex": 0, "delta": {"toolUse": {"input": "{\"city\":"}}}),
        );
        // Split mid-message.
        let split = bytes.len() / 2;
        let mut dec = BedrockEventStreamDecoder::new();
        assert!(dec.feed(&bytes[..split]).is_empty()); // incomplete
        let events = dec.feed(&bytes[split..]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type.as_deref(), Some("contentBlockDelta"));
        assert_eq!(
            events[0]
                .payload
                .pointer("/delta/toolUse/input")
                .and_then(Value::as_str),
            Some("{\"city\":")
        );
    }

    #[test]
    fn implausible_total_length_sets_framing_error() {
        // total_length = 0xFFFFFFFF (way over MAX_MESSAGE_LEN), headers_length = 0.
        let mut bytes = vec![0xFFu8, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(&[0u8; 8]);
        let mut dec = BedrockEventStreamDecoder::new();
        let events = dec.feed(&bytes);
        assert!(events.is_empty());
        assert!(dec.framing_error);
    }

    #[test]
    fn empty_payload_decodes_to_null() {
        let bytes = encode_message("contentBlockStop", &Value::Null);
        let mut dec = BedrockEventStreamDecoder::new();
        let events = dec.feed(&bytes);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type.as_deref(), Some("contentBlockStop"));
        assert!(events[0].payload.is_null());
    }

    #[test]
    fn header_with_non_string_value_is_skipped() {
        // Build a message with an extra integer header before :event-type so
        // the walker has to skip a non-string value type.
        let event_type = "contentBlockStart";
        let payload = json!({"start": {"toolUse": {"name": "x"}}});

        // headers: int header "n" then :event-type string.
        let mut headers = Vec::new();
        headers.push(1u8); // name_len
        headers.extend_from_slice(b"n");
        headers.push(4u8); // integer
        headers.extend_from_slice(&7i32.to_be_bytes());
        // :event-type string header
        headers.push(b":event-type".len() as u8);
        headers.extend_from_slice(b":event-type");
        headers.push(7u8);
        headers.extend_from_slice(&(event_type.len() as u16).to_be_bytes());
        headers.extend_from_slice(event_type.as_bytes());

        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let headers_length = headers.len();
        let total_length = PRELUDE_LEN + headers_length + payload_bytes.len() + MESSAGE_CRC_LEN;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(total_length as u32).to_be_bytes());
        bytes.extend_from_slice(&(headers_length as u32).to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&headers);
        bytes.extend_from_slice(&payload_bytes);
        bytes.extend_from_slice(&0u32.to_be_bytes());

        let mut dec = BedrockEventStreamDecoder::new();
        let events = dec.feed(&bytes);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type.as_deref(), Some("contentBlockStart"));
    }
}
