//! Shared WebSocket frame parsing + message reassembly for MITM planes.
//!
//! Both the cloud `agentum-gateway` WS relay and the endpoint
//! `agentum-shield-proxy` Extended-CONNECT (RFC 8441) relay need to:
//!   1. parse RFC 6455 §5.2 frames out of a byte accumulator;
//!   2. decompress permessage-deflate (RFC 7692) payloads with a bomb cap;
//!   3. reassemble fragmented messages (opcode 0x0 continuation frames with
//!      FIN unset) into a single logical message before scanning.
//!
//! `parse_ws_frame` + `inflate_ws_payload` were lifted verbatim from
//! `agentum-gateway/src/proxy.rs` (they had zero gateway-specific deps); the
//! gateway now re-exports them from here to kill the duplication. The
//! `WsMessageReassembler` is new — it closes the gateway's documented
//! fragment-reassembly gap so multi-frame tool calls cannot evade scanning
//! (EP-WS-H2 P1.3).

use tracing::warn;

/// Maximum decompressed size of a single permessage-deflate WebSocket frame.
/// Defeats DEFLATE bombs that expand a 64 KiB compressed payload to GB.
pub const MAX_WS_INFLATE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum WebSocket frame payload length (pre-decompression) accepted by the
/// frame parser. Frames declaring more than this are rejected outright rather
/// than allocated.
pub const MAX_WS_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Maximum reassembled message size. A sequence of fragment frames is capped at
/// this total so a slow drip of continuation frames cannot exhaust memory.
/// Mirrors `MAX_WS_FRAME_SIZE` (per-message, not per-frame).
pub const MAX_WS_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// WebSocket frame format (RFC 6455 §5.2):
///
/// ```text
/// Byte 0: FIN(1) + RSV(3) + Opcode(4)
/// Byte 1: MASK(1) + PayloadLen(7)
///   if len==126: 2 more bytes (u16 big-endian)
///   if len==127: 8 more bytes (u64 big-endian)
///   if MASK set: 4 bytes mask key
/// Payload
/// ```
/// A parsed WebSocket frame, borrowing its payload from the input buffer.
#[derive(Debug)]
pub struct WsFrame<'a> {
    /// Total bytes consumed from the buffer (header + mask + payload).
    pub total_len: usize,
    /// Whether the FIN bit is set (this is the final frame of a message).
    pub fin: bool,
    /// Frame opcode (0x0=continuation, 0x1=text, 0x2=binary, 0x8=close,
    /// 0x9=ping, 0xA=pong).
    pub opcode: u8,
    /// Whether RSV1 is set (indicates permessage-deflate compression per
    /// RFC 7692). Only meaningful on the first frame of a message.
    pub compressed: bool,
    /// The 4-byte masking key if the frame was masked (client→server frames
    /// are masked per RFC 6455 §5.1), else `None`.
    pub mask: Option<[u8; 4]>,
    /// Raw payload bytes, still masked if `mask` is set and still
    /// deflate-compressed if `compressed` is set.
    pub payload: &'a [u8],
}

impl WsFrame<'_> {
    /// Return the payload with the RFC 6455 §5.3 mask removed (if any). Allocates
    /// only when the frame was masked; otherwise borrows the original slice.
    pub fn unmasked_payload(&self) -> std::borrow::Cow<'_, [u8]> {
        match self.mask {
            None => std::borrow::Cow::Borrowed(self.payload),
            Some(key) => {
                let mut out = self.payload.to_vec();
                for (i, b) in out.iter_mut().enumerate() {
                    *b ^= key[i & 3];
                }
                std::borrow::Cow::Owned(out)
            }
        }
    }
}

/// Parse a single WebSocket frame from the front of `buf`.
///
/// Returns `None` if the buffer does not yet hold a complete frame (the caller
/// should accumulate more bytes and retry) or if the frame declares a payload
/// above `MAX_WS_FRAME_SIZE` (the frame is rejected to avoid unbounded
/// allocation / 32-bit truncation).
pub fn parse_ws_frame(buf: &[u8]) -> Option<WsFrame<'_>> {
    if buf.len() < 2 {
        return None;
    }
    let fin = buf[0] & 0x80 != 0;
    let compressed = buf[0] & 0x40 != 0; // RSV1 bit
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let len7 = (buf[1] & 0x7F) as usize;

    let (payload_len, header_end) = match len7 {
        126 => {
            if buf.len() < 4 {
                return None;
            }
            let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            (len, 4)
        }
        127 => {
            if buf.len() < 10 {
                return None;
            }
            let len64 = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            // Reject pathological / overflow-bait frame sizes before the
            // `as usize` cast. On 64-bit hosts the cast is
            // lossless but a u64::MAX would force unbounded allocation in
            // the accumulator; on 32-bit hosts (ARM32 shield builds) the
            // cast silently truncates and corrupts framing.
            if len64 > MAX_WS_FRAME_SIZE as u64 {
                warn!(
                    declared_bytes = len64,
                    cap_bytes = MAX_WS_FRAME_SIZE,
                    "WS frame declares payload above cap; dropping frame"
                );
                return None;
            }
            (len64 as usize, 10)
        }
        _ => (len7, 2),
    };

    let mask_len = if masked { 4 } else { 0 };
    let total_header = header_end + mask_len;
    let total_frame = total_header + payload_len;

    if buf.len() < total_frame {
        return None; // incomplete frame
    }

    let mask = if masked {
        Some([
            buf[header_end],
            buf[header_end + 1],
            buf[header_end + 2],
            buf[header_end + 3],
        ])
    } else {
        None
    };

    let payload = &buf[total_header..total_frame];
    Some(WsFrame {
        total_len: total_frame,
        fin,
        opcode,
        compressed,
        mask,
        payload,
    })
}

/// Decompress a permessage-deflate WebSocket payload (RFC 7692).
///
/// The permessage-deflate extension compresses each message with raw DEFLATE.
/// Per RFC 7692 §7.2.2, the receiver appends `[0x00, 0x00, 0xFF, 0xFF]` to the
/// compressed data before decompressing. Returns `None` on decompression
/// failure or when the decompressed output hits `MAX_WS_INFLATE_BYTES`.
pub fn inflate_ws_payload(compressed: &[u8]) -> Option<String> {
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    // Append the DEFLATE sync flush marker per RFC 7692 §7.2.2
    let mut input = compressed.to_vec();
    input.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);

    // Cap the decompressed output to defeat DEFLATE bombs: a 64 KiB
    // compressed frame can expand to many GB if unbounded.
    // `Read::take` short-circuits at the byte count; if the decoded payload
    // exceeds the cap the decoder returns whatever fit and we drop the frame
    // (returning `None`) rather than forward truncated UTF-8 to the scanner.
    let decoder = DeflateDecoder::new(&input[..]);
    let mut bounded = decoder.take(MAX_WS_INFLATE_BYTES);
    let mut output = String::new();
    match bounded.read_to_string(&mut output) {
        Ok(_) => {
            // If the decoder produced exactly the cap, the payload was at
            // least the cap; treat as oversized and reject rather than
            // hand the scanner a possibly-truncated event.
            if output.len() as u64 >= MAX_WS_INFLATE_BYTES {
                warn!(
                    cap_bytes = MAX_WS_INFLATE_BYTES,
                    "permessage-deflate payload hit decompression cap; dropping frame"
                );
                return None;
            }
            Some(output)
        }
        Err(_) => None,
    }
}

/// Stateful permessage-deflate (RFC 7692) inflater that maintains the LZ77
/// sliding window across messages — i.e. *context takeover*.
///
/// The stateless [`inflate_ws_payload`] creates a fresh `DeflateDecoder` per
/// message. That is only correct when the peer negotiated
/// `*_no_context_takeover`; when context takeover is in effect (the default for
/// `permessage-deflate`, and what e.g. ChatGPT/codex negotiate), the compressor
/// emits back-references into the window built up by *previous* messages. A
/// fresh decoder has an empty window, so message N>1 decodes to garbage. This
/// type keeps ONE `flate2::Decompress` alive across calls so those
/// back-references resolve correctly.
///
/// Create one instance per direction (one for ws_up, one for ws_down) and feed
/// it every complete reassembled compressed message in order.
pub struct WsInflater {
    dec: flate2::Decompress,
}

impl Default for WsInflater {
    fn default() -> Self {
        Self::new()
    }
}

impl WsInflater {
    /// Create a new stateful inflater. `Decompress::new(false)` selects raw
    /// DEFLATE (no zlib header), which is what permessage-deflate uses.
    pub fn new() -> Self {
        Self {
            dec: flate2::Decompress::new(false),
        }
    }

    /// Inflate ONE complete (already reassembled + unmasked) compressed message
    /// payload, maintaining the LZ77 window across calls (context takeover).
    ///
    /// Per RFC 7692 §7.2.2 the sender strips the trailing `0x00 0x00 0xFF 0xFF`
    /// sync-flush marker; this re-appends it before inflating. Output is capped
    /// at [`MAX_WS_INFLATE_BYTES`] (DEFLATE-bomb guard). Returns `None` on
    /// decompression error or when the cap is hit — the relay then allow-forwards
    /// that single message hash-only (defensive fallback).
    ///
    /// The decoder is deliberately NOT reset between calls — that is the whole
    /// point of context takeover.
    pub fn inflate_message(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        use flate2::FlushDecompress;

        let mut input = Vec::with_capacity(payload.len() + 4);
        input.extend_from_slice(payload);
        input.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);

        let mut out: Vec<u8> = Vec::with_capacity(input.len() * 4);
        let mut consumed = 0usize;

        loop {
            let before_in = self.dec.total_in();
            let before_out = self.dec.total_out();
            // Decompress into `out` (grows as needed). `Sync` flush emits all
            // output decodable from the input seen so far without ending the
            // stream — preserving the window for the next message.
            match self
                .dec
                .decompress_vec(&input[consumed..], &mut out, FlushDecompress::Sync)
            {
                Ok(_) => {}
                Err(_) => return None,
            }
            let in_delta = (self.dec.total_in() - before_in) as usize;
            let out_delta = self.dec.total_out() - before_out;
            consumed += in_delta;

            if out.len() as u64 > MAX_WS_INFLATE_BYTES {
                warn!(
                    cap_bytes = MAX_WS_INFLATE_BYTES,
                    "permessage-deflate (stateful) payload hit decompression cap; dropping message"
                );
                return None;
            }

            // Done when all input is consumed.
            if consumed >= input.len() {
                break;
            }
            // No forward progress on either axis with input remaining → bail to
            // avoid a spin (corrupt stream or undersized `out` growth).
            if in_delta == 0 && out_delta == 0 {
                return None;
            }
        }

        Some(out)
    }
}

/// A fully reassembled WebSocket message (all fragments concatenated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteMessage {
    /// Opcode of the message (taken from the first frame: 0x1 text / 0x2 binary
    /// / control opcodes for unfragmented control frames).
    pub opcode: u8,
    /// Whether the first frame had RSV1 set (permessage-deflate). The whole
    /// message is compressed as a unit per RFC 7692.
    pub compressed: bool,
    /// The concatenated, already-unmasked payload of every fragment.
    pub payload: Vec<u8>,
}

impl CompleteMessage {
    /// Decode the message payload to text, inflating permessage-deflate first
    /// when `compressed`. Returns `None` if decompression fails or the bytes are
    /// not valid UTF-8.
    pub fn decode_text(&self) -> Option<String> {
        if self.compressed {
            inflate_ws_payload(&self.payload)
        } else {
            String::from_utf8(self.payload.clone()).ok()
        }
    }
}

/// EP-WS-H1 P2.2 — encode an RFC 6455 §5.2 WebSocket frame.
///
/// `mask` is `Some(key)` for client→server frames (which MUST be masked) and
/// `None` for server→client frames (which MUST NOT be masked). When the proxy
/// acts as the server toward the agent client, it writes unmasked frames
/// (`mask = None`). `payload` may be empty. Only the low 4 bits of `opcode`
/// are used; FIN/RSV are taken from `fin` (RSV is always 0 here — this encoder
/// does not compress).
pub fn encode_ws_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    let mut b0 = opcode & 0x0F;
    if fin {
        b0 |= 0x80;
    }
    out.push(b0);

    let masked = mask.is_some();
    let mask_bit = if masked { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            for (i, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[i & 3]);
            }
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// EP-WS-H1 P2.2 — build an RFC 6455 §5.5.1 Close control frame (opcode 0x8).
///
/// The close payload is the 2-byte big-endian `status_code` followed by the
/// UTF-8 `reason`. RFC 6455 caps a control-frame payload at 125 bytes, so the
/// `reason` is truncated (on a UTF-8 char boundary) to fit `2 + reason ≤ 125`
/// (i.e. reason ≤ 123 bytes). Common codes: `1008` (policy violation / deny),
/// `1009` (message too big). Toward the agent client the proxy is the server,
/// so callers pass `mask = None`.
pub fn build_close_frame(status_code: u16, reason: &str, mask: Option<[u8; 4]>) -> Vec<u8> {
    const MAX_REASON: usize = 123; // 125 control-frame cap - 2 status bytes
    let mut reason_bytes = reason.as_bytes();
    if reason_bytes.len() > MAX_REASON {
        // Truncate to the largest UTF-8 boundary ≤ MAX_REASON so the payload
        // stays valid UTF-8 (RFC 6455 §5.5.1 close reasons are UTF-8).
        let mut end = MAX_REASON;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason_bytes = &reason.as_bytes()[..end];
    }
    let mut payload = Vec::with_capacity(2 + reason_bytes.len());
    payload.extend_from_slice(&status_code.to_be_bytes());
    payload.extend_from_slice(reason_bytes);
    encode_ws_frame(true, 0x8, mask, &payload)
}

/// Reassembles fragmented WebSocket messages.
///
/// RFC 6455 §5.4 allows a logical message to span multiple frames: a first
/// frame carrying the real opcode (0x1/0x2) with FIN=0, zero or more
/// continuation frames (opcode 0x0, FIN=0), and a final continuation frame
/// (opcode 0x0, FIN=1). Control frames (opcode ≥ 0x8) may be interleaved and
/// are never fragmented — they pass straight through.
///
/// Feed it parsed frames; it returns `Some(CompleteMessage)` once a logical
/// message is complete, accumulating unmasked payload bytes across fragments.
#[derive(Debug, Default)]
pub struct WsMessageReassembler {
    /// `Some` while a fragmented data message is in progress.
    pending: Option<PendingMessage>,
}

#[derive(Debug)]
struct PendingMessage {
    opcode: u8,
    compressed: bool,
    payload: Vec<u8>,
}

impl WsMessageReassembler {
    /// Create an empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one parsed frame. Returns `Some(CompleteMessage)` when this frame
    /// completes a logical message (an unfragmented data frame, the final
    /// fragment of a fragmented message, or a control frame), else `None`.
    ///
    /// Control frames (opcode ≥ 0x8) are emitted immediately and never disturb
    /// an in-flight fragmented data message. A protocol violation (continuation
    /// with no message in progress, or a new data frame mid-fragment) resets the
    /// reassembler and drops the offending input by returning `None` — the relay
    /// still forwards the raw bytes verbatim; only governance scanning is
    /// skipped for the malformed sequence.
    pub fn feed(&mut self, frame: &WsFrame<'_>) -> Option<CompleteMessage> {
        // Control frames are never fragmented (RFC 6455 §5.5) and must not
        // interrupt an in-progress data message.
        if frame.opcode >= 0x8 {
            return Some(CompleteMessage {
                opcode: frame.opcode,
                compressed: false,
                payload: frame.unmasked_payload().into_owned(),
            });
        }

        match frame.opcode {
            // Continuation frame.
            0x0 => {
                let pending = self.pending.as_mut()?; // no message in progress → drop
                if !Self::extend_capped(&mut pending.payload, &frame.unmasked_payload()) {
                    self.pending = None;
                    return None;
                }
                if frame.fin {
                    let done = self.pending.take()?;
                    Some(CompleteMessage {
                        opcode: done.opcode,
                        compressed: done.compressed,
                        payload: done.payload,
                    })
                } else {
                    None
                }
            }
            // Data frame (text / binary) — first frame of a (possibly
            // fragmented) message.
            _ => {
                // A new data frame while a message is pending is a protocol
                // violation; reset and start fresh from this frame.
                if self.pending.is_some() {
                    warn!("WS data frame arrived mid-fragment; resetting reassembler");
                    self.pending = None;
                }
                if frame.fin {
                    // Unfragmented message — emit directly.
                    Some(CompleteMessage {
                        opcode: frame.opcode,
                        compressed: frame.compressed,
                        payload: frame.unmasked_payload().into_owned(),
                    })
                } else {
                    // Start a fragmented message.
                    let mut payload = Vec::new();
                    if !Self::extend_capped(&mut payload, &frame.unmasked_payload()) {
                        return None;
                    }
                    self.pending = Some(PendingMessage {
                        opcode: frame.opcode,
                        compressed: frame.compressed,
                        payload,
                    });
                    None
                }
            }
        }
    }

    /// Append `chunk` to `buf` unless doing so would exceed
    /// `MAX_WS_MESSAGE_SIZE`. Returns `false` (and leaves `buf` untouched) when
    /// the cap would be breached.
    fn extend_capped(buf: &mut Vec<u8>, chunk: &[u8]) -> bool {
        if buf.len().saturating_add(chunk.len()) > MAX_WS_MESSAGE_SIZE {
            warn!(
                cap_bytes = MAX_WS_MESSAGE_SIZE,
                "WS reassembled message exceeds cap; dropping message"
            );
            return false;
        }
        buf.extend_from_slice(chunk);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// Build an unmasked server→client frame.
    fn frame(fin: bool, opcode: u8, compressed: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b0 = opcode & 0x0F;
        if fin {
            b0 |= 0x80;
        }
        if compressed {
            b0 |= 0x40;
        }
        out.push(b0);
        push_len(&mut out, payload.len(), false);
        out.extend_from_slice(payload);
        out
    }

    /// Build a masked client→server frame.
    fn masked_frame(fin: bool, opcode: u8, key: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b0 = opcode & 0x0F;
        if fin {
            b0 |= 0x80;
        }
        out.push(b0);
        push_len(&mut out, payload.len(), true);
        out.extend_from_slice(&key);
        for (i, byte) in payload.iter().enumerate() {
            out.push(byte ^ key[i & 3]);
        }
        out
    }

    fn push_len(out: &mut Vec<u8>, len: usize, masked: bool) {
        let mask_bit = if masked { 0x80 } else { 0 };
        if len < 126 {
            out.push(mask_bit | len as u8);
        } else if len <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }

    fn deflate(text: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(text).unwrap();
        let mut out = enc.finish().unwrap();
        // Strip the RFC 7692 §7.2.1 trailing 0x00 0x00 0xFF 0xFF marker the
        // wire format omits (the inflate side re-appends it).
        if out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]) {
            out.truncate(out.len() - 4);
        }
        out
    }

    #[test]
    fn parse_single_text_frame() {
        let buf = frame(true, 0x1, false, b"hello");
        let f = parse_ws_frame(&buf).expect("complete frame");
        assert!(f.fin);
        assert_eq!(f.opcode, 0x1);
        assert!(!f.compressed);
        assert_eq!(f.total_len, buf.len());
        assert_eq!(f.payload, b"hello");
    }

    // ── EP-WS-H1 P2.2 — encode_ws_frame / build_close_frame ──────────────

    #[test]
    fn encode_unmasked_text_frame_roundtrips() {
        let enc = encode_ws_frame(true, 0x1, None, b"hello");
        let f = parse_ws_frame(&enc).expect("parse encoded frame");
        assert!(f.fin);
        assert_eq!(f.opcode, 0x1);
        assert_eq!(f.payload, b"hello");
        assert_eq!(f.total_len, enc.len());
        // Header: FIN+text=0x81, len=5 (no mask bit).
        assert_eq!(enc[0], 0x81);
        assert_eq!(enc[1], 0x05);
    }

    #[test]
    fn encode_masked_frame_unmasks_on_parse() {
        let key = [0x12, 0x34, 0x56, 0x78];
        let enc = encode_ws_frame(true, 0x1, Some(key), b"masked!");
        // MASK bit set in byte 1.
        assert_eq!(enc[1] & 0x80, 0x80);
        let f = parse_ws_frame(&enc).expect("parse masked frame");
        assert_eq!(f.unmasked_payload().into_owned(), b"masked!");
    }

    #[test]
    fn close_frame_1008_empty_reason_is_exact_bytes() {
        let frame = build_close_frame(1008, "", None);
        // 0x88 = FIN+close opcode; 0x02 = payload len 2; 0x03F0 = 1008.
        assert_eq!(frame, vec![0x88, 0x02, 0x03, 0xF0]);
    }

    #[test]
    fn close_frame_carries_status_and_reason() {
        let frame = build_close_frame(1009, "too big", None);
        assert_eq!(frame[0], 0x88);
        let f = parse_ws_frame(&frame).expect("parse close frame");
        assert_eq!(f.opcode, 0x8);
        let payload = f.unmasked_payload().into_owned();
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1009);
        assert_eq!(&payload[2..], b"too big");
    }

    #[test]
    fn close_frame_truncates_oversized_reason() {
        let long = "x".repeat(300);
        let frame = build_close_frame(1008, &long, None);
        let f = parse_ws_frame(&frame).expect("parse close frame");
        let payload = f.unmasked_payload().into_owned();
        // Control-frame payload capped at 125 bytes total.
        assert!(payload.len() <= 125);
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1008);
    }

    #[test]
    fn parse_64bit_length_frame() {
        // Payload large enough to force the 127 (u64) length encoding.
        let payload = vec![0xABu8; 70_000];
        let buf = frame(true, 0x2, false, &payload);
        // Header is byte0 + byte1(=127) + 8 length bytes = 10 bytes.
        assert_eq!(buf[1] & 0x7F, 127);
        let f = parse_ws_frame(&buf).expect("complete frame");
        assert_eq!(f.opcode, 0x2);
        assert_eq!(f.payload.len(), 70_000);
        assert_eq!(f.total_len, 10 + 70_000);
    }

    #[test]
    fn parse_masked_frame_unmasks() {
        let key = [0x11, 0x22, 0x33, 0x44];
        let buf = masked_frame(true, 0x1, key, b"governed");
        let f = parse_ws_frame(&buf).expect("complete frame");
        assert_eq!(f.mask, Some(key));
        // Raw payload is still masked; unmasked_payload reverses it.
        assert_ne!(f.payload, b"governed");
        assert_eq!(&*f.unmasked_payload(), b"governed");
    }

    #[test]
    fn parse_incomplete_frame_returns_none() {
        let buf = frame(true, 0x1, false, b"hello world");
        // Truncate so the declared payload is not fully present.
        assert!(parse_ws_frame(&buf[..buf.len() - 3]).is_none());
        // Fewer than 2 bytes is also incomplete.
        assert!(parse_ws_frame(&buf[..1]).is_none());
    }

    #[test]
    fn parse_oversize_frame_rejected() {
        // Declare a 127-length frame above the cap; should be dropped.
        let mut buf = vec![0x82u8]; // FIN + binary
        buf.push(127);
        buf.extend_from_slice(&((MAX_WS_FRAME_SIZE as u64) + 1).to_be_bytes());
        assert!(parse_ws_frame(&buf).is_none());
    }

    #[test]
    fn reassemble_three_fragments() {
        let mut r = WsMessageReassembler::new();

        let f1 = frame(false, 0x1, false, b"{\"tool\":");
        let f2 = frame(false, 0x0, false, b"\"bash\",\"arg\":");
        let f3 = frame(true, 0x0, false, b"\"rm -rf /\"}");

        let p1 = parse_ws_frame(&f1).unwrap();
        assert!(r.feed(&p1).is_none());
        let p2 = parse_ws_frame(&f2).unwrap();
        assert!(r.feed(&p2).is_none());
        let p3 = parse_ws_frame(&f3).unwrap();
        let msg = r.feed(&p3).expect("final fragment completes message");

        assert_eq!(msg.opcode, 0x1);
        assert!(!msg.compressed);
        assert_eq!(
            msg.decode_text().unwrap(),
            "{\"tool\":\"bash\",\"arg\":\"rm -rf /\"}"
        );
    }

    #[test]
    fn unfragmented_message_emitted_immediately() {
        let mut r = WsMessageReassembler::new();
        let f = frame(true, 0x1, false, b"single");
        let p = parse_ws_frame(&f).unwrap();
        let msg = r.feed(&p).expect("complete message");
        assert_eq!(msg.decode_text().unwrap(), "single");
    }

    #[test]
    fn control_frame_does_not_disturb_pending() {
        let mut r = WsMessageReassembler::new();
        // Start a fragmented message.
        let f1 = frame(false, 0x1, false, b"part1");
        let p1 = parse_ws_frame(&f1).unwrap();
        assert!(r.feed(&p1).is_none());
        // Interleave a ping (control opcode 0x9) — emitted immediately.
        let ping = frame(true, 0x9, false, b"pingdata");
        let pp = parse_ws_frame(&ping).unwrap();
        let pmsg = r.feed(&pp).expect("control frame emitted");
        assert_eq!(pmsg.opcode, 0x9);
        // Now finish the data message.
        let f2 = frame(true, 0x0, false, b"part2");
        let p2 = parse_ws_frame(&f2).unwrap();
        let msg = r.feed(&p2).expect("data message completes");
        assert_eq!(msg.decode_text().unwrap(), "part1part2");
    }

    #[test]
    fn reassemble_deflate_message() {
        let text = b"{\"function_call\":{\"name\":\"deploy\"}}";
        let compressed = deflate(text);
        let mut r = WsMessageReassembler::new();
        let f = frame(true, 0x1, true, &compressed);
        let p = parse_ws_frame(&f).unwrap();
        let msg = r.feed(&p).expect("complete compressed message");
        assert!(msg.compressed);
        assert_eq!(
            msg.decode_text().unwrap(),
            "{\"function_call\":{\"name\":\"deploy\"}}"
        );
    }

    #[test]
    fn deflate_bomb_is_capped() {
        // 8 MiB+1 of a single repeated byte compresses tiny but would inflate
        // past MAX_WS_INFLATE_BYTES — inflate must reject it.
        let huge = vec![b'A'; (MAX_WS_INFLATE_BYTES as usize) + 1];
        let bomb = deflate(&huge);
        assert!(bomb.len() < 64 * 1024, "bomb should be tiny compressed");
        assert!(inflate_ws_payload(&bomb).is_none());
    }

    #[test]
    fn reassembled_message_over_cap_dropped() {
        let mut r = WsMessageReassembler::new();
        // First fragment near the cap.
        let big = vec![b'x'; MAX_WS_MESSAGE_SIZE - 10];
        let f1 = frame(false, 0x2, false, &big);
        let p1 = parse_ws_frame(&f1).unwrap();
        assert!(r.feed(&p1).is_none());
        // Continuation that pushes over the cap → dropped, reassembler resets.
        let f2 = frame(true, 0x0, false, &[b'y'; 100]);
        let p2 = parse_ws_frame(&f2).unwrap();
        assert!(r.feed(&p2).is_none());
        // A fresh unfragmented message still works afterward.
        let f3 = frame(true, 0x1, false, b"ok");
        let p3 = parse_ws_frame(&f3).unwrap();
        assert_eq!(r.feed(&p3).unwrap().decode_text().unwrap(), "ok");
    }

    /// RFC 7692 context takeover: two messages compressed with a SINGLE shared
    /// deflate encoder (the sliding window carries over) — a single stateful
    /// `WsInflater` must decode BOTH back to the originals, while two fresh
    /// stateless `inflate_ws_payload` calls fail/corrupt on the second message.
    /// Documents exactly why the stateful path is required.
    #[test]
    fn stateful_inflater_handles_context_takeover() {
        use flate2::Compress;
        use flate2::FlushCompress;

        // One shared compressor → context takeover across messages. The two
        // messages share a lot of vocabulary so message 2 emits back-references
        // into the window built by message 1.
        let m1 = b"{\"type\":\"response.create\",\"instructions\":\"deploy the service now\"}";
        let m2 = b"{\"type\":\"response.create\",\"instructions\":\"deploy the service later\"}";

        let mut enc = Compress::new(flate2::Compression::default(), false);

        // Compress one message and return the wire payload (sync-flushed, with
        // the trailing 0x00 0x00 0xFF 0xFF marker stripped per RFC 7692).
        let mut compress_msg = |data: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; 4096];
            let before_in = enc.total_in();
            let before_out = enc.total_out();
            enc.compress(data, &mut out, FlushCompress::Sync)
                .expect("compress");
            let in_delta = (enc.total_in() - before_in) as usize;
            let out_delta = (enc.total_out() - before_out) as usize;
            assert_eq!(in_delta, data.len(), "all input consumed in one pass");
            out.truncate(out_delta);
            // Strip the RFC 7692 sync-flush marker the wire format omits.
            if out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]) {
                out.truncate(out.len() - 4);
            }
            out
        };

        let c1 = compress_msg(m1);
        let c2 = compress_msg(m2);

        // Stateful: one inflater decodes BOTH correctly.
        let mut inflater = WsInflater::new();
        let d1 = inflater.inflate_message(&c1).expect("stateful msg1");
        let d2 = inflater.inflate_message(&c2).expect("stateful msg2");
        assert_eq!(d1, m1, "stateful inflater decodes message 1");
        assert_eq!(
            d2, m2,
            "stateful inflater decodes message 2 (context takeover)"
        );

        // Stateless: msg1 happens to decode (window starts empty for both
        // peers on the first message), but msg2 — which back-references the
        // window from msg1 — must FAIL or corrupt under a fresh decoder.
        let s1 = inflate_ws_payload(&c1);
        let s2 = inflate_ws_payload(&c2);
        // msg1 stateless decode may succeed (cleanly) since there is no prior
        // window to depend on; assert it does not silently equal msg2's text.
        if let Some(ref s1_txt) = s1 {
            assert_eq!(s1_txt.as_bytes(), m1, "stateless msg1 still decodes");
        }
        let stateless_msg2_correct = matches!(s2, Some(ref t) if t.as_bytes() == m2);
        assert!(
            !stateless_msg2_correct,
            "stateless inflate MUST fail/corrupt msg2 under context takeover — \
             this is why WsInflater (stateful) is required"
        );
    }

    #[test]
    fn continuation_without_start_is_dropped() {
        let mut r = WsMessageReassembler::new();
        let f = frame(true, 0x0, false, b"orphan");
        let p = parse_ws_frame(&f).unwrap();
        assert!(r.feed(&p).is_none());
    }
}
