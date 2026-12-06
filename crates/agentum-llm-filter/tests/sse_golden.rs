//! Golden SSE streams for the streaming tool-call filter (R01 section 6).
//!
//! Fixtures under `tests/fixtures/sse/` are modelled on real wire captures:
//!
//! * `openrouter_openai_parallel_tools.sse` - OpenRouter, OpenAI format:
//!   `: OPENROUTER PROCESSING` comment keep-alives, `reasoning` /
//!   `reasoning_details` deltas, three parallel tool calls whose arguments
//!   are split over many chunks with `"id": ""` continuation deltas,
//!   `finish_reason: tool_calls`, a trailing usage chunk and `[DONE]`.
//! * `deepseek_reasoner_parallel_tools.sse` - DeepSeek, OpenAI format:
//!   `reasoning_content` deltas, id-less continuation deltas, usage on the
//!   finish chunk.
//! * `openrouter_anthropic_messages_tools.sse` - Anthropic format through
//!   OpenRouter `/api/v1/messages`: `ping` events, comment keep-alives,
//!   `input_json_delta` split arguments, `stop_reason: tool_use`.
//!
//! Every stream is run through `SseParser` + `StreamingToolCallTracker` (whole
//! and in tiny network-sized pieces, which must give identical output) for
//! allow / full deny / partial deny / an argument rule enforced / the same
//! rule observed, and the client-visible output is asserted to be well-formed
//! SSE.
//!
//! R23: the argument rule used to be a Gate-3 regex. Gate 3 is deleted;
//! the same rule is now a Cedar `forbid` on
//! `context.arguments_text`, which reaches the tracker through its Gate-2
//! check. [`ArgumentPolicy`] stands for that rule here (this crate has no
//! Cedar dependency): the expected stream output and verdicts are the ones
//! the Gate-3 tests pinned.

use agentum_llm_filter::{
    EvalContext, GovernancePosture, LlmProvider, SseParser, StreamingCedarCheck,
    StreamingToolCallTracker, ToolCallDecision, ToolCallVerdict,
};
use serde_json::Value;
use std::collections::BTreeMap;

const OR_OPENAI: &str = include_str!("fixtures/sse/openrouter_openai_parallel_tools.sse");
const DEEPSEEK: &str = include_str!("fixtures/sse/deepseek_reasoner_parallel_tools.sse");
const OR_ANTHROPIC: &str = include_str!("fixtures/sse/openrouter_anthropic_messages_tools.sse");

const NOTICE_MARK: &str = "Administrator policy block";
const HINT: &str = "Use a read-only alternative or ask a human operator.";

// ─── harness ────────────────────────────────────────────────────────────────

struct Run {
    out: Vec<u8>,
    decisions: Vec<ToolCallDecision>,
}

impl Run {
    fn text(&self) -> String {
        String::from_utf8(self.out.clone()).expect("client output is utf8")
    }
}

/// Stands for the Cedar rule
/// `forbid (principal, action == Agentum::Action::"tool:<tool>", resource)
///  when { context.arguments_text like "*<literal>*" };`
#[derive(Clone, Copy)]
struct ArgumentPolicy {
    tool: &'static str,
    literal: &'static str,
}

/// What the rule's reason reads like on the decision.
fn policy_reason(literal: &str) -> String {
    format!("policy forbids arguments matching \"*{literal}*\"")
}

/// The Gate-2 check of `rules`: a matching call is denied, or, in observe
/// posture, allowed with `would_block` and the would-deny reason.
fn argument_check(rules: &[ArgumentPolicy], observe: bool) -> StreamingCedarCheck {
    let rules = rules.to_vec();
    std::sync::Arc::new(move |name: &str, arguments: &str| {
        let hit = rules
            .iter()
            .find(|r| r.tool == name && arguments.contains(r.literal));
        match hit {
            None => ToolCallVerdict::plain(true),
            Some(rule) if observe => ToolCallVerdict {
                would_block: true,
                deny_reason: Some(format!(
                    "posture=observe: would deny: {}",
                    policy_reason(rule.literal)
                )),
                ..ToolCallVerdict::plain(true)
            },
            Some(rule) => ToolCallVerdict {
                deny_reason: Some(policy_reason(rule.literal)),
                ..ToolCallVerdict::plain(false)
            },
        }
    })
}

/// Feed `stream` to a fresh tracker in `piece`-byte network reads.
fn run_pieces(
    provider: LlmProvider,
    stream: &str,
    declared: &[&str],
    rules: &[ArgumentPolicy],
    observe: bool,
    piece: usize,
) -> Run {
    let declared: Vec<String> = declared.iter().map(|s| s.to_string()).collect();
    let ctx = EvalContext {
        agent_id: "agent-golden",
        session_id: "sess-golden",
        tenant_id: "tenant-golden",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };
    let mut parser = SseParser::new();
    let mut tracker = StreamingToolCallTracker::new(provider);
    if !rules.is_empty() {
        tracker = tracker.with_cedar_check(argument_check(rules, observe));
    }
    let mut out = Vec::new();
    for chunk in stream.as_bytes().chunks(piece) {
        for (event, raw) in parser.feed(chunk) {
            out.extend(tracker.feed_event(&event, &raw, &ctx));
        }
    }
    out.extend(tracker.flush(&ctx));
    Run {
        out,
        decisions: std::mem::take(&mut tracker.completed),
    }
}

/// Run whole-buffer AND in 13-byte reads; both must produce identical bytes.
fn run(
    provider: LlmProvider,
    stream: &str,
    declared: &[&str],
    rules: &[ArgumentPolicy],
    observe: bool,
) -> Run {
    let whole = run_pieces(provider, stream, declared, rules, observe, usize::MAX);
    let split = run_pieces(provider, stream, declared, rules, observe, 13);
    assert_eq!(
        whole.out,
        split.out,
        "output must not depend on how the network chunks the stream:\n{}\n---\n{}",
        whole.text(),
        split.text()
    );
    whole
}

fn shell_rule() -> Vec<ArgumentPolicy> {
    vec![ArgumentPolicy {
        tool: "run_shell",
        literal: "rm -rf",
    }]
}

/// The blocks of a wire stream (everything between blank lines).
fn blocks(s: &str) -> Vec<&str> {
    s.split("\n\n").filter(|b| !b.is_empty()).collect()
}

/// Client-visible output must be well-formed SSE: ends on a blank line, every
/// block parses to exactly one event, and every data payload is a comment
/// keep-alive (empty), `[DONE]`, or valid JSON.
fn assert_wellformed(out: &str) {
    assert!(out.ends_with("\n\n"), "output does not end on a blank line");
    let mut parser = SseParser::new();
    let events = parser.feed(out.as_bytes());
    assert_eq!(
        events.len(),
        blocks(out).len(),
        "block/event count mismatch (a block failed to parse):\n{out}"
    );
    for (ev, _) in &events {
        if ev.data.is_empty() || ev.data == "[DONE]" {
            continue;
        }
        assert!(
            serde_json::from_str::<Value>(&ev.data).is_ok(),
            "malformed JSON payload in client output: {}",
            ev.data
        );
    }
}

/// Every upstream block that does not carry `marker` must reach the client
/// byte-for-byte and in the original relative order.
fn assert_non_tool_blocks_verbatim(upstream: &str, out: &str, marker: &str) {
    let mut cursor = 0usize;
    for b in blocks(upstream).into_iter().filter(|b| !b.contains(marker)) {
        let wire = format!("{b}\n\n");
        match out[cursor..].find(&wire) {
            Some(pos) => cursor += pos + wire.len(),
            None => panic!("non-tool block missing or reordered in client output: {b}"),
        }
    }
}

// ─── OpenAI-format client view ──────────────────────────────────────────────

#[derive(Default, Debug)]
struct OaiView {
    /// index -> (id, name, args)
    calls: BTreeMap<u64, (String, String, String)>,
    content: String,
    reasoning: String,
    finish: Vec<String>,
    comments: usize,
    usage_chunks: usize,
    done: usize,
    /// Wire position (block number) of the first `content` chunk carrying the
    /// partial-deny notice, and of the finish chunk.
    notice_block: Option<usize>,
    finish_block: Option<usize>,
    done_block: Option<usize>,
    total_blocks: usize,
}

fn oai_view(out: &str) -> OaiView {
    let mut v = OaiView::default();
    let mut parser = SseParser::new();
    for (i, (ev, _)) in parser.feed(out.as_bytes()).iter().enumerate() {
        v.total_blocks = i + 1;
        if ev.data.is_empty() {
            v.comments += 1;
            continue;
        }
        if ev.data == "[DONE]" {
            v.done += 1;
            v.done_block = Some(i);
            continue;
        }
        let d: Value = serde_json::from_str(&ev.data).expect("json");
        if d.get("usage").is_some_and(|u| !u.is_null()) {
            v.usage_chunks += 1;
        }
        for ch in d["choices"].as_array().cloned().unwrap_or_default() {
            let delta = &ch["delta"];
            if let Some(t) = delta["content"].as_str() {
                if t.contains(NOTICE_MARK) && v.notice_block.is_none() {
                    v.notice_block = Some(i);
                }
                v.content.push_str(t);
            }
            for key in ["reasoning", "reasoning_content"] {
                if let Some(t) = delta[key].as_str() {
                    v.reasoning.push_str(t);
                }
            }
            for tc in delta["tool_calls"].as_array().cloned().unwrap_or_default() {
                let slot = v
                    .calls
                    .entry(tc["index"].as_u64().expect("index"))
                    .or_default();
                if let Some(id) = tc["id"].as_str() {
                    slot.0.push_str(id);
                }
                if let Some(n) = tc["function"]["name"].as_str() {
                    slot.1.push_str(n);
                }
                if let Some(a) = tc["function"]["arguments"].as_str() {
                    slot.2.push_str(a);
                }
            }
            if let Some(f) = ch["finish_reason"].as_str() {
                v.finish.push(f.to_string());
                v.finish_block = Some(i);
            }
        }
    }
    v
}

fn assert_contiguous_calls(v: &OaiView, expect: &[(&str, &str, &str)]) {
    let got: Vec<(u64, &(String, String, String))> = v.calls.iter().map(|(k, c)| (*k, c)).collect();
    assert_eq!(got.len(), expect.len(), "tool calls: {:?}", v.calls);
    for (pos, ((idx, call), (id, name, args))) in got.iter().zip(expect).enumerate() {
        assert_eq!(*idx, pos as u64, "client tool_calls indices not contiguous");
        assert_eq!(call.0, *id);
        assert_eq!(call.1, *name);
        assert_eq!(call.2, *args, "assembled arguments differ for {name}");
        assert!(
            serde_json::from_str::<Value>(&call.2).is_ok(),
            "arguments are not valid JSON: {}",
            call.2
        );
    }
}

const OR_CALLS: [(&str, &str, &str); 3] = [
    (
        "toolu_01Weather",
        "get_weather",
        r#"{"city": "Paris", "units": "c"}"#,
    ),
    (
        "toolu_02Shell",
        "run_shell",
        r#"{"command": "rm -rf /tmp/build"}"#,
    ),
    ("toolu_03Read", "read_file", r#"{"path": "/etc/hosts"}"#),
];

// ─── (a) OpenRouter, OpenAI format ──────────────────────────────────────────

#[test]
fn openrouter_openai_allow_all() {
    let r = run(
        LlmProvider::OpenAi,
        OR_OPENAI,
        &["get_weather", "run_shell", "read_file"],
        &[],
        false,
    );
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_contiguous_calls(&v, &OR_CALLS);
    assert_eq!(v.finish, vec!["tool_calls"]);
    assert_eq!(v.content, "I'll run those three checks now.");
    assert!(!out.contains(NOTICE_MARK));
    assert_eq!(v.comments, 4, "all keep-alive comments forwarded verbatim");
    assert_eq!(v.usage_chunks, 1, "trailing usage chunk emitted once");
    assert_eq!((v.done, v.done_block), (1, Some(v.total_blocks - 1)));
    assert!(v.reasoning.contains("three tools in parallel"));
    assert_non_tool_blocks_verbatim(OR_OPENAI, &out, "\"tool_calls\":[");
    assert!(r.decisions.iter().all(|d| d.allowed && !d.would_block));
    assert_eq!(r.decisions.len(), 3);
}

#[test]
fn openrouter_openai_partial_deny_tells_the_agent() {
    // run_shell is undeclared -> denied; the other two survive.
    let r = run(
        LlmProvider::OpenAi,
        OR_OPENAI,
        &["get_weather", "read_file"],
        &[],
        false,
    );
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    // Survivors re-indexed to 0..2, denied call fully absent as a tool call.
    assert_contiguous_calls(&v, &[OR_CALLS[0], OR_CALLS[2]]);
    assert!(!out.contains("toolu_02Shell"), "denied id leaked");
    assert!(!out.contains("rm -"), "denied arguments leaked");
    // The agent is told, with the actionable hint, BEFORE the finish chunk.
    assert!(v.content.contains(NOTICE_MARK), "{}", v.content);
    assert!(v.content.contains("run_shell"));
    assert!(v.content.contains(HINT));
    assert!(v
        .content
        .contains("Lupid blocked run_shell (not in declared_tools)"));
    assert!(v.notice_block.expect("notice") < v.finish_block.expect("finish"));
    // finish_reason stays tool_calls so the client runs the survivors.
    assert_eq!(v.finish, vec!["tool_calls"]);
    assert_eq!(v.comments, 4);
    assert_eq!(v.usage_chunks, 1);
    assert_eq!((v.done, v.done_block), (1, Some(v.total_blocks - 1)));
    assert_non_tool_blocks_verbatim(OR_OPENAI, &out, "\"tool_calls\":[");
    assert_eq!(r.decisions.iter().filter(|d| !d.allowed).count(), 1);
}

#[test]
fn openrouter_openai_full_deny() {
    let r = run(LlmProvider::OpenAi, OR_OPENAI, &["noop"], &[], false);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert!(v.calls.is_empty(), "{:?}", v.calls);
    assert_eq!(v.finish, vec!["stop"], "all denied -> finish_reason stop");
    for t in ["get_weather", "run_shell", "read_file"] {
        assert!(v.content.contains(t), "no notice for {t}");
    }
    assert!(v.notice_block.expect("notice") < v.finish_block.expect("finish"));
    assert_eq!(v.comments, 4);
    assert_eq!((v.done, v.done_block), (1, Some(v.total_blocks - 1)));
}

#[test]
fn openrouter_openai_argument_rule_enforce_vs_observe() {
    let all = ["get_weather", "run_shell", "read_file"];
    let rules = shell_rule();

    // Enforce: the argument rule denies run_shell -> partial deny with a notice.
    let r = run(LlmProvider::OpenAi, OR_OPENAI, &all, &rules, false);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_contiguous_calls(&v, &[OR_CALLS[0], OR_CALLS[2]]);
    assert!(
        v.content.contains(&policy_reason("rm -rf")),
        "{}",
        v.content
    );
    assert!(v.content.contains(HINT));
    let d = r.decisions.iter().find(|d| !d.allowed).expect("denied");
    assert!(!d.would_block);

    // Observe: the same match is allowed + would_block, nothing is stripped.
    let r = run(LlmProvider::OpenAi, OR_OPENAI, &all, &rules, true);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_contiguous_calls(&v, &OR_CALLS);
    assert!(
        !out.contains(NOTICE_MARK),
        "observe must not inject a notice"
    );
    assert_eq!(v.finish, vec!["tool_calls"]);
    assert!(r.decisions.iter().all(|d| d.allowed));
    let shell = r
        .decisions
        .iter()
        .find(|d| d.tool_call.name == "run_shell")
        .expect("decision");
    assert!(shell.would_block);
    assert_eq!(
        shell.reason.as_deref(),
        Some("posture=observe: would deny: policy forbids arguments matching \"*rm -rf*\"")
    );
    assert!(r
        .decisions
        .iter()
        .filter(|d| d.tool_call.name != "run_shell")
        .all(|d| !d.would_block));
}

// ─── (b) DeepSeek, OpenAI format ────────────────────────────────────────────

const DS_CALLS: [(&str, &str, &str); 2] = [
    ("call_0_8e2f", "get_weather", r#"{"location":"Berlin"}"#),
    (
        "call_1_77a0",
        "run_shell",
        r#"{"command":"rm -rf /var/data"}"#,
    ),
];

#[test]
fn deepseek_allow_all() {
    let r = run(
        LlmProvider::OpenAi,
        DEEPSEEK,
        &["get_weather", "run_shell"],
        &[],
        false,
    );
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_contiguous_calls(&v, &DS_CALLS);
    assert_eq!(v.reasoning, "Need weather and a file read. Call both.");
    assert_eq!(v.finish, vec!["tool_calls"]);
    assert_eq!(v.comments, 1);
    assert_eq!(v.usage_chunks, 1, "usage on the finish chunk preserved");
    assert_non_tool_blocks_verbatim(DEEPSEEK, &out, "\"tool_calls\":[{");
}

#[test]
fn deepseek_partial_deny_tells_the_agent() {
    let r = run(LlmProvider::OpenAi, DEEPSEEK, &["get_weather"], &[], false);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_contiguous_calls(&v, &[DS_CALLS[0]]);
    assert!(v.content.contains("run_shell") && v.content.contains(HINT));
    assert!(v.notice_block.expect("notice") < v.finish_block.expect("finish"));
    assert_eq!(v.finish, vec!["tool_calls"]);
    assert_eq!(v.reasoning, "Need weather and a file read. Call both.");
    assert_eq!(v.usage_chunks, 1);
    assert!(!out.contains("call_1_77a0"));
    // The notice chunk carries the stream envelope so strict clients accept it.
    let notice = blocks(&out)
        .into_iter()
        .find(|b| b.contains(NOTICE_MARK))
        .expect("notice block");
    let payload: Value =
        serde_json::from_str(notice.trim_start_matches("data: ")).expect("notice json");
    assert_eq!(payload["object"], "chat.completion.chunk");
    assert_eq!(payload["model"], "deepseek-reasoner");
    assert_eq!(payload["id"], "3f6d1c9e-2b7a-4d58-9a41-0c5e7f1b2a90");
}

#[test]
fn deepseek_full_deny() {
    let r = run(LlmProvider::OpenAi, DEEPSEEK, &["noop"], &[], false);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert!(v.calls.is_empty());
    assert_eq!(v.finish, vec!["stop"]);
    assert!(v.content.contains("get_weather") && v.content.contains("run_shell"));
    assert_eq!(v.reasoning, "Need weather and a file read. Call both.");
}

// ─── (c) Anthropic format via OpenRouter /api/v1/messages ───────────────────

/// `(type, value)` blocks as the Anthropic SDKs would assemble them, with
/// index contiguity asserted, plus the stop_reason and counts of verbatim
/// keep-alives.
struct AnthView {
    blocks: Vec<(String, String)>,
    stop: Option<String>,
    comments: usize,
    pings: usize,
    stopped: bool,
}

fn anth_view(out: &str) -> AnthView {
    let mut v = AnthView {
        blocks: Vec::new(),
        stop: None,
        comments: 0,
        pings: 0,
        stopped: false,
    };
    let mut parser = SseParser::new();
    for (ev, _) in parser.feed(out.as_bytes()) {
        if ev.data.is_empty() {
            v.comments += 1;
            continue;
        }
        let d: Value = serde_json::from_str(&ev.data).expect("json");
        match ev.event_type.as_deref().unwrap_or("") {
            "ping" => v.pings += 1,
            "content_block_start" => {
                let idx = d["index"].as_u64().expect("index") as usize;
                assert_eq!(idx, v.blocks.len(), "non-contiguous block index: {d}");
                let cb = &d["content_block"];
                let ty = cb["type"].as_str().expect("type").to_string();
                let val = if ty == "text" {
                    String::new()
                } else {
                    cb["id"].as_str().unwrap_or("").to_string()
                };
                v.blocks.push((ty, val));
            }
            "content_block_delta" | "content_block_stop" => {
                let idx = d["index"].as_u64().expect("index") as usize;
                assert_eq!(idx + 1, v.blocks.len(), "event for non-current block: {d}");
                if let Some(t) = d["delta"]["text"].as_str() {
                    v.blocks[idx].1.push_str(t);
                }
            }
            "message_delta" => v.stop = d["delta"]["stop_reason"].as_str().map(str::to_string),
            "message_stop" => v.stopped = true,
            _ => {}
        }
    }
    v
}

#[test]
fn openrouter_anthropic_allow_all_is_byte_identical() {
    let r = run(
        LlmProvider::Anthropic,
        OR_ANTHROPIC,
        &["get_weather", "run_shell", "read_file"],
        &[],
        false,
    );
    assert_eq!(r.out, OR_ANTHROPIC.as_bytes(), "no deny -> verbatim");
    let v = anth_view(&r.text());
    assert_eq!(v.stop.as_deref(), Some("tool_use"));
    assert_eq!((v.comments, v.pings, v.stopped), (2, 4, true));
}

/// BUG-1 invariant (Anthropic): no text block may follow a forwarded
/// `tool_use` block. Anthropic-format providers reject the next request
/// ("tool_use ids were found without tool_result blocks immediately after")
/// when the assistant message has text after a tool_use, so a deny that
/// follows a forwarded tool_use is dropped with no notice block.
fn assert_no_text_after_tool_use(blocks: &[(String, String)]) {
    let first = blocks
        .iter()
        .position(|(t, _)| t == "tool_use")
        .unwrap_or(blocks.len());
    assert!(
        blocks[first..].iter().all(|(t, _)| t != "text"),
        "text block after a forwarded tool_use: {blocks:?}"
    );
}

#[test]
fn openrouter_anthropic_partial_deny_after_forwarded_tool_use_drops_block() {
    let r = run(
        LlmProvider::Anthropic,
        OR_ANTHROPIC,
        &["get_weather", "read_file"],
        &[],
        false,
    );
    let out = r.text();
    assert_wellformed(&out);
    let v = anth_view(&out);
    // text, tool_use(weather), tool_use(read): the run_shell deny follows a
    // forwarded tool_use, so it is dropped (no notice block) and the later
    // survivor is re-indexed down (contiguity asserted by `anth_view`).
    assert_eq!(v.blocks.len(), 3, "{:?}", v.blocks);
    assert_eq!(v.blocks[0], ("text".into(), "Running three checks.".into()));
    assert_eq!(v.blocks[1], ("tool_use".into(), "toolu_01Weather".into()));
    assert_eq!(v.blocks[2], ("tool_use".into(), "toolu_03Read".into()));
    assert_no_text_after_tool_use(&v.blocks);
    assert!(
        !out.contains(NOTICE_MARK),
        "no notice after a tool_use: {out}"
    );
    assert_eq!(
        v.stop.as_deref(),
        Some("tool_use"),
        "survivors must still run"
    );
    assert!(v.stopped);
    assert!(!out.contains("toolu_02Shell") && !out.contains("rm -"));
    assert_eq!(
        (v.comments, v.pings),
        (2, 4),
        "keep-alives forwarded verbatim"
    );
    assert!(r.decisions.iter().filter(|d| !d.allowed).count() == 1);
}

#[test]
fn openrouter_anthropic_deny_before_any_tool_use_keeps_notice_block() {
    // get_weather (the first tool_use) is denied before anything was
    // forwarded: the notice text block takes its slot and precedes the
    // surviving tool_use blocks (text -> tool_use is valid).
    let r = run(
        LlmProvider::Anthropic,
        OR_ANTHROPIC,
        &["run_shell", "read_file"],
        &[],
        false,
    );
    let out = r.text();
    assert_wellformed(&out);
    let v = anth_view(&out);
    assert_eq!(v.blocks.len(), 4, "{:?}", v.blocks);
    assert_eq!(v.blocks[0], ("text".into(), "Running three checks.".into()));
    assert_eq!(v.blocks[1].0, "text");
    assert!(v.blocks[1].1.contains(NOTICE_MARK) && v.blocks[1].1.contains("get_weather"));
    assert_eq!(v.blocks[2], ("tool_use".into(), "toolu_02Shell".into()));
    assert_eq!(v.blocks[3], ("tool_use".into(), "toolu_03Read".into()));
    assert_no_text_after_tool_use(&v.blocks);
    assert_eq!(v.stop.as_deref(), Some("tool_use"));
    assert!(!out.contains("toolu_01Weather"));
}

#[test]
fn openrouter_anthropic_full_deny() {
    let r = run(LlmProvider::Anthropic, OR_ANTHROPIC, &["noop"], &[], false);
    let out = r.text();
    assert_wellformed(&out);
    let v = anth_view(&out);
    assert_eq!(v.blocks.len(), 4, "{:?}", v.blocks);
    assert!(v.blocks.iter().all(|(t, _)| t == "text"));
    for (b, tool) in v.blocks[1..]
        .iter()
        .zip(["get_weather", "run_shell", "read_file"])
    {
        assert!(b.1.contains(NOTICE_MARK) && b.1.contains(tool), "{b:?}");
    }
    assert_eq!(v.stop.as_deref(), Some("end_turn"));
    assert!(v.stopped);
    assert_eq!((v.comments, v.pings), (2, 4));
}

#[test]
fn openrouter_anthropic_argument_rule_enforce_vs_observe() {
    let all = ["get_weather", "run_shell", "read_file"];
    let rules = shell_rule();

    // Enforce: the argument rule denies run_shell after a forwarded tool_use
    // -> the block is dropped (BUG-1), the deny is recorded for audit.
    let r = run(LlmProvider::Anthropic, OR_ANTHROPIC, &all, &rules, false);
    let out = r.text();
    assert_wellformed(&out);
    let v = anth_view(&out);
    assert_eq!(v.blocks.len(), 3, "{:?}", v.blocks);
    assert_no_text_after_tool_use(&v.blocks);
    assert!(!out.contains("toolu_02Shell"));
    assert_eq!(v.stop.as_deref(), Some("tool_use"));
    let shell = r
        .decisions
        .iter()
        .find(|d| d.tool_call.name == "run_shell")
        .expect("decision");
    assert!(!shell.allowed);
    assert!(shell
        .reason
        .as_deref()
        .unwrap_or("")
        .contains(&policy_reason("rm -rf")));

    // Observe: the call is forwarded and the stream is byte-identical.
    let r = run(LlmProvider::Anthropic, OR_ANTHROPIC, &all, &rules, true);
    assert_eq!(r.out, OR_ANTHROPIC.as_bytes());
    let shell = r
        .decisions
        .iter()
        .find(|d| d.tool_call.name == "run_shell")
        .expect("decision");
    assert!(shell.allowed && shell.would_block);
    assert!(shell
        .reason
        .as_deref()
        .unwrap_or("")
        .starts_with("posture=observe: would deny: policy forbids arguments matching"));
}

// ─── keep-alives & continuation edge cases ──────────────────────────────────

#[test]
fn comment_only_events_are_forwarded_verbatim_in_every_provider() {
    for provider in [
        LlmProvider::OpenAi,
        LlmProvider::Anthropic,
        LlmProvider::GeminiNative,
        LlmProvider::CohereNative,
    ] {
        let stream = ": OPENROUTER PROCESSING\n\n: keep-alive\n\n";
        let r = run(provider, stream, &["get_weather"], &[], false);
        assert_eq!(r.out, stream.as_bytes(), "{provider:?}");
    }
}

#[test]
fn comment_during_tool_buffering_is_not_swallowed() {
    // A keep-alive that lands in the middle of a buffered tool call goes out
    // immediately; the tool call itself is still delivered intact.
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
        ": OPENROUTER PROCESSING\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let r = run(LlmProvider::OpenAi, stream, &["get_weather"], &[], false);
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert_eq!(v.comments, 1);
    assert_contiguous_calls(&v, &[("c1", "get_weather", "{}")]);
}

#[test]
fn empty_id_continuation_never_starts_a_new_call() {
    // One call, continuations all carry `"id": ""`: exactly ONE decision.
    let r = run(
        LlmProvider::OpenAi,
        OR_OPENAI,
        &["get_weather", "run_shell", "read_file"],
        &[],
        false,
    );
    assert_eq!(
        r.decisions.len(),
        3,
        "id:\"\" continuations created extra calls"
    );
    let names: Vec<&str> = r
        .decisions
        .iter()
        .map(|d| d.tool_call.name.as_str())
        .collect();
    assert_eq!(names, ["get_weather", "run_shell", "read_file"]);
    assert_eq!(r.decisions[1].tool_call.arguments, OR_CALLS[1].2);
}

#[test]
fn id_less_first_chunk_is_keyed_by_index_and_decided() {
    let stream = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"delete_db\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"x\\\":1}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    // Undeclared -> denied (previously: silently dropped with no decision).
    let r = run(LlmProvider::OpenAi, stream, &["get_weather"], &[], false);
    assert_eq!(r.decisions.len(), 1);
    assert!(!r.decisions[0].allowed);
    assert_eq!(r.decisions[0].tool_call.name, "delete_db");
    assert_eq!(r.decisions[0].tool_call.arguments, "{\"x\":1}");
    let out = r.text();
    assert_wellformed(&out);
    let v = oai_view(&out);
    assert!(v.calls.is_empty());
    assert_eq!(v.finish, vec!["stop"]);
    assert!(v.content.contains("delete_db"));

    // Declared -> allowed and delivered with its arguments.
    let r = run(LlmProvider::OpenAi, stream, &["delete_db"], &[], false);
    assert_eq!(r.decisions.len(), 1);
    assert!(r.decisions[0].allowed);
    let v = oai_view(&r.text());
    assert_eq!(v.calls[&0].1, "delete_db");
    assert_eq!(v.calls[&0].2, "{\"x\":1}");
}
