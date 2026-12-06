//! Decoder integration test against a committed Bedrock Converse event-stream
//! byte fixture (`tests/fixtures/bedrock_converse_stream.bin`).
//!
//! The fixture is a synthesized AWS `vnd.amazon.eventstream` capture of a
//! Converse streaming turn that makes ONE tool call (`get_employee_pii`) whose
//! `input` is split across two `contentBlockDelta` events, then a
//! `messageStop` with `stopReason: "tool_use"`. It exercises the full decode
//! path (prelude bounds, header parsing, payload JSON, message boundaries,
//! cross-message reassembly) end-to-end on real bytes rather than in-memory
//! `serde_json::Value`s. PASS2-BEDROCK-01.

use agentum_llm_filter::BedrockEventStreamDecoder;
use serde_json::Value;

const FIXTURE: &[u8] = include_bytes!("fixtures/bedrock_converse_stream.bin");

#[test]
fn decodes_committed_bedrock_converse_stream_fixture() {
    let mut dec = BedrockEventStreamDecoder::new();
    let events = dec.feed(FIXTURE);
    assert!(
        !dec.framing_error,
        "fixture must decode without framing error"
    );

    let types: Vec<&str> = events
        .iter()
        .filter_map(|e| e.event_type.as_deref())
        .collect();
    assert_eq!(
        types,
        vec![
            "messageStart",
            "contentBlockStart",
            "contentBlockDelta",
            "contentBlockDelta",
            "contentBlockStop",
            "messageStop",
        ]
    );

    // toolUse name from contentBlockStart.
    let start = &events[1];
    assert_eq!(
        start
            .payload
            .pointer("/start/toolUse/name")
            .and_then(Value::as_str),
        Some("get_employee_pii")
    );

    // messageStop carries the tool_use stopReason.
    let stop = events.last().expect("messageStop present");
    assert_eq!(
        stop.payload.get("stopReason").and_then(Value::as_str),
        Some("tool_use")
    );
}

#[test]
fn fixture_decodes_byte_by_byte_across_feeds() {
    // Feed one byte at a time — proves the decoder reassembles messages that
    // split across arbitrary TCP-segment boundaries.
    let mut dec = BedrockEventStreamDecoder::new();
    let mut collected = Vec::new();
    for b in FIXTURE {
        collected.extend(dec.feed(&[*b]));
    }
    assert!(!dec.framing_error);
    assert_eq!(collected.len(), 6, "all six messages must be recovered");
    assert_eq!(
        collected.last().and_then(|e| e.event_type.as_deref()),
        Some("messageStop")
    );
}
