// SSE streaming filter — parse SSE events and track tool calls.

use crate::evaluator::{tool_in_declared, EvalContext, GovernancePosture, ToolCallDecision};
use crate::provider::LlmProvider;
use crate::response::{DetectedToolCall, LEGACY_FUNCTION_CALL_ID_PREFIX};
use crate::rewriter::admin_block_notice;
use serde_json::Value;

/// Which OpenAI streaming SSE vocabulary this stream uses.
///
/// Auto-detected on the first NAMED event: the Responses API
/// (`/v1/responses`, used by Codex) emits `event:` lines whose value
/// starts with `"response."` (e.g. `response.output_item.added`), while
/// Chat-Completions (`/v1/chat/completions`) emits only unnamed
/// `data:` lines. Until the first named event arrives we stay
/// `Unknown` and route through the Chat-Completions path (which is the
/// only shape that uses unnamed `data:` chunks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenAiShape {
    /// Not yet determined — default; treated as Chat-Completions.
    Unknown,
    /// Classic `choices[].delta.tool_calls` streaming.
    ChatCompletions,
    /// Responses API named-event streaming (`response.*`).
    Responses,
}

/// What the caller should do with a Bedrock event-stream frame after feeding
/// the decoded event (and its original frame bytes) through
/// [`StreamingToolCallTracker::feed_bedrock_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BedrockStreamAction {
    /// Forward these bytes to the client. For a non-tool event this is the
    /// single frame just fed; for an allowed tool call it is ALL the buffered
    /// tool-call frames (start + deltas + stop) flushed in order, so the
    /// surviving tool call reaches the client intact.
    Forward(Vec<u8>),
    /// A tool-call start/delta is accumulating — the frame has been buffered;
    /// the caller must NOT forward it yet (it would leak a partial tool call we
    /// may end up blocking).
    Buffer,
    /// A completed tool call was denied by a gate — stop forwarding upstream
    /// frames, emit the block notice + audit. The buffered tool-call frames are
    /// dropped (never emitted). Never forward the blocked call.
    Block,
}

/// A parsed SSE event.
#[derive(Debug, Clone)]
pub struct SseEvent {
    /// The `event:` field (Anthropic uses named events; OpenAI does not).
    pub event_type: Option<String>,
    /// The `data:` field content (may span multiple `data:` lines, joined by `\n`).
    pub data: String,
}

/// Incremental SSE parser that handles partial reads and multi-line data fields.
///
/// Feed arbitrary byte chunks; extract complete SSE events.
pub struct SseParser {
    buf: Vec<u8>,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    /// Append bytes and extract any complete SSE events.
    ///
    /// Returns `(SseEvent, raw_bytes)` pairs. `raw_bytes` contains the original
    /// bytes for that event (including `event:`, `data:`, and blank line) so
    /// the caller can forward them unchanged.
    pub fn feed(&mut self, data: &[u8]) -> Vec<(SseEvent, Vec<u8>)> {
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();

        // SSE events are delimited by a blank line (\n\n or \r\n\r\n)
        while let Some((end, boundary_len)) = find_event_boundary(&self.buf) {
            let event_bytes = self.buf[..end + boundary_len].to_vec();
            let event_text = String::from_utf8_lossy(&self.buf[..end]);

            let event = parse_single_event(&event_text);
            self.buf.drain(..end + boundary_len);

            if let Some(evt) = event {
                events.push((evt, event_bytes));
            }
        }

        events
    }
}

/// Find the next event boundary (blank line) in the buffer.
/// Returns (position_of_last_content_byte + 1, boundary_length).
fn find_event_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    // Look for \n\n
    for i in 0..buf.len().saturating_sub(1) {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
    }
    // Look for \r\n\r\n
    for i in 0..buf.len().saturating_sub(3) {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some((i, 4));
        }
    }
    None
}

/// Parse a single SSE event text block into an SseEvent.
fn parse_single_event(text: &str) -> Option<SseEvent> {
    let mut event_type = None;
    let mut data_parts = Vec::new();
    let mut saw_comment = false;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("event:") {
            event_type = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_parts.push(rest.trim_start().to_string());
        } else if line.starts_with(':') {
            // Comment line — carries no event fields, but remember it: a
            // block made only of comments is a keep-alive
            // (`: OPENROUTER PROCESSING`) that must still reach the client.
            saw_comment = true;
        }
    }

    if data_parts.is_empty() && event_type.is_none() {
        if saw_comment {
            // Comment-only block: surfaced as an empty event (no `event:`,
            // empty `data`) so the caller sees its raw bytes;
            // `StreamingToolCallTracker::feed_event` forwards it verbatim.
            return Some(SseEvent {
                event_type: None,
                data: String::new(),
            });
        }
        return None; // Not a valid event
    }

    Some(SseEvent {
        event_type,
        data: data_parts.join("\n"),
    })
}

/// Tracks tool calls being assembled from streaming SSE events.
///
/// Buffers SSE events for tool call content blocks, evaluates policy
/// when the tool call is complete, and either flushes (allowed) or
/// discards (blocked) the buffered events.
///
/// R23: there is no Gate 3 (the argument regex block-list was deleted).
/// Cedar is the only rule language: argument rules are written on
/// `context.arguments` / `context.arguments_text` and reach this tracker
/// through the Gate-2 check ([`Self::with_cedar_check`]).
/// Sync Cedar policy check signature used by the streaming tracker.
///
/// The closure takes the tool name (e.g. `"read_employee_pii_mcp_demo-tools"`)
/// and returns a [`ToolCallVerdict`] — `allowed` for the allow/deny bool plus
/// the canonical MCP attribution (`resource` + `server_id`) the closure
/// resolved (G2). Callers in the gateway wrap their async
/// `PolicyEngine::evaluate` with `futures::FutureExt::now_or_never` — safe
/// because `evaluate()` has no internal awaits (it's sync code wrapped in
/// `async fn` for trait compatibility).
///
/// Task 2b: the closure also receives the tool call's fully-assembled
/// arguments JSON (`(tool_name, arguments_json)`). The tracker only invokes it
/// once the call is complete (after every argument delta is buffered — see
/// `evaluate_completed`), so the JSON is the whole argument object. Closures
/// that authorize on the name alone ignore the second argument.
pub type StreamingCedarCheck =
    std::sync::Arc<dyn Fn(&str, &str) -> crate::ToolCallVerdict + Send + Sync>;

pub struct StreamingToolCallTracker {
    provider: LlmProvider,
    /// Currently buffering tool call events (for Anthropic: between
    /// content_block_start and content_block_stop).
    pending: Vec<PendingToolCall>,
    /// Completed tool call decisions for audit.
    pub completed: Vec<ToolCallDecision>,
    /// Optional Gate-2 Cedar policy check. When `Some`, fires after
    /// Gate 1 (declared_tools). Closes the
    /// streaming-bypass gap that previously let Cedar `forbid` rules
    /// only fire on non-streaming responses. See `evaluate_completed`.
    cedar_check: Option<StreamingCedarCheck>,
    /// True once at least one tool_use block in this stream has been
    /// dropped (Gate-1/2 block). When set, we rewrite the trailing
    /// `message_delta` event so its `stop_reason` flips from
    /// `"tool_use"` to `"end_turn"` — otherwise Claude Code's parser
    /// sees a tool_use stop_reason without a tool_use block, errors
    /// with "tool call could not be parsed", and may even retry in a
    /// way that lets the original command slip through.
    pub rewrote_tool_use_to_text: bool,
    /// BUG-1 (Anthropic): true once an ALLOWED tool_use-type block has been
    /// forwarded to the client in this message. A later deny then emits NO
    /// notice text block (a text block after a tool_use makes the provider
    /// reject the next request), and the trailing `stop_reason` stays
    /// `tool_use` because a tool call survived.
    anthropic_tool_use_forwarded: bool,
    /// BUG-1 (Anthropic): number of upstream content blocks dropped WITHOUT a
    /// replacement block. Every later block event is re-indexed down by this
    /// amount so the client sees contiguous `index` values (the SDKs
    /// accumulate `content[index]`). Zero ⇒ bytes forwarded verbatim.
    anthropic_dropped_blocks: usize,
    /// BUG-1 analogue (OpenAI Chat-Completions): allowed tool calls forwarded
    /// so far. Surviving calls are emitted with contiguous indices `0..n` so
    /// index-keyed client accumulators never build a sparse `tool_calls`
    /// array or merge two calls that share an index.
    openai_forwarded_calls: usize,
    /// R01 §6: identity fields (`id`/`object`/`created`/`model`/
    /// `system_fingerprint`) of the most recent Chat-Completions chunk, copied
    /// onto the synthetic partial-deny notice chunk so strict clients (which
    /// require them on every chunk) accept it.
    openai_envelope: serde_json::Map<String, Value>,
    /// OpenAI streaming SSE shape — auto-detected on the first named
    /// event (`response.*` ⇒ Responses API; otherwise Chat-Completions).
    /// Only meaningful when `provider == OpenAi`.
    openai_shape: OpenAiShape,
    /// Responses API: item `id` → call id, so delta/done events that carry
    /// only `item_id` (custom tool input deltas, argument deltas) find the
    /// pending call keyed on `call_id`.
    responses_aliases: Vec<(String, String)>,
    /// Responses API decisions: `(call id, fingerprint, allowed)` where the
    /// fingerprint is the tool name + arguments that were evaluated. An ALLOW
    /// is only ever reused for exactly that call (same id AND fingerprint);
    /// any other item is evaluated afresh, and every event for a DENIED id
    /// is dropped.
    responses_decided: Vec<(String, String, bool)>,
    /// eP1e — accumulated assistant RESPONSE text for the governed-turn
    /// behavior dataset. Every TEXT-delta arm pushes a COPY of the text delta
    /// here WITHOUT changing the bytes that pass through to the client (the
    /// response streams verbatim, exactly as before). The only behavioral
    /// change this field introduces is "a string grows in memory". Read by the
    /// `filter_sse_stream` `response_text_out` slot AFTER the stream completes,
    /// where it is DLP-masked via `body_filter::build_response_messages`. Never
    /// inspected to make a forwarding decision.
    pub response_text_buf: String,
    /// eP1f — accumulated PROMPT token count for the governed-turn behavior
    /// dataset. Populated observe-only from the provider's usage-bearing
    /// streaming events (OpenAI/DeepSeek late usage chunk; Anthropic
    /// `message_start.usage.input_tokens`; Gemini `usageMetadata`; Cohere
    /// `message-end`). Read by `filter_sse_stream`'s `usage_out` slot AFTER the
    /// stream completes. `None` until a usage event is seen; absent usage never
    /// fabricates a count. Mirrors `response_text_buf` (observe-only; never
    /// alters the forwarded bytes).
    pub usage_prompt_tokens: Option<u64>,
    /// eP1f — accumulated COMPLETION token count (see `usage_prompt_tokens`).
    pub usage_completion_tokens: Option<u64>,
}

struct PendingToolCall {
    id: String,
    name: String,
    arguments_buf: String,
    index: usize,
    /// Raw SSE bytes buffered while this tool call accumulates. NOT used by
    /// OpenAI Chat-Completions (see `chat_entries`): a chat chunk can carry
    /// several calls, so its raw bytes never belong to one call alone.
    buffered_bytes: Vec<Vec<u8>>,
    /// Anthropic content-block type (`tool_use` / `server_tool_use` /
    /// `mcp_tool_use`); empty for other providers. Only a client `tool_use`
    /// counts as a forwarded tool call for the BUG-1 tail invariant.
    block_type: String,
    /// BUG-4 (Chat-Completions): ONLY this call's own `tool_calls[]`
    /// entries, in arrival order. Flushed as per-entry chunks on allow.
    chat_entries: Vec<ChatToolEntry>,
    /// Round 2 (Chat-Completions): `Some(name)` when a continuation entry
    /// carried a DIFFERENT non-empty `function.name` than the one evaluated.
    /// Accumulating clients may let the later name win, so the whole call is
    /// denied (fail-closed) instead of evaluated.
    name_conflict: Option<String>,
}

/// BUG-4: one `choices[].delta.tool_calls[]` entry owned by one pending
/// chat call, plus what is needed to re-emit it on its own.
struct ChatToolEntry {
    /// The chunk's top-level fields minus `choices` (id / object / model /
    /// created / system_fingerprint …).
    envelope: Value,
    /// `choices[].index` of the choice the entry came from.
    choice_index: Value,
    /// The `tool_calls[]` entry itself.
    entry: Value,
    /// The original chunk bytes when they contain EXACTLY this entry and
    /// nothing else worth forwarding — lets the common one-call-per-chunk
    /// shape pass byte-for-byte when its index is unchanged.
    raw: Option<Vec<u8>>,
}

impl StreamingToolCallTracker {
    pub fn new(provider: LlmProvider) -> Self {
        Self {
            provider,
            pending: Vec::new(),
            completed: Vec::new(),
            cedar_check: None,
            rewrote_tool_use_to_text: false,
            anthropic_tool_use_forwarded: false,
            anthropic_dropped_blocks: 0,
            openai_forwarded_calls: 0,
            openai_envelope: serde_json::Map::new(),
            openai_shape: OpenAiShape::Unknown,
            responses_aliases: Vec::new(),
            responses_decided: Vec::new(),
            response_text_buf: String::new(),
            usage_prompt_tokens: None,
            usage_completion_tokens: None,
        }
    }

    /// Wire a Cedar policy check (Gate 2). Closes the streaming-bypass
    /// gap: previously the streaming SSE filter only ran Gate 1, letting Cedar `forbid(action == tool:X)` rules silently
    /// not-apply to streaming chat completions. With this method the
    /// caller (gateway proxy) supplies a sync wrapper around the async
    /// `PolicyEngine::evaluate`; on `false` from the closure the tool
    /// call is treated as a Gate-2 deny and the buffered SSE bytes
    /// are replaced with a synthetic notice.
    pub fn with_cedar_check(mut self, cedar_check: StreamingCedarCheck) -> Self {
        self.cedar_check = Some(cedar_check);
        self
    }

    /// Feed an SSE event. Returns bytes to forward to the client.
    ///
    /// - Non-tool-call events: returned immediately (zero latency).
    /// - Tool call start: begins buffering, returns empty.
    /// - Tool call delta: accumulates, returns empty.
    /// - Tool call complete: evaluates policy, returns buffered bytes (allowed) or empty (blocked).
    pub fn feed_event(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        // SSE comment-only blocks (`: OPENROUTER PROCESSING`) and other
        // empty events are keep-alives: forward them verbatim in every mode
        // and for every provider, before any tool-call buffering decision.
        // They carry no data, so they can never leak a tool call.
        if event.event_type.is_none() && event.data.is_empty() {
            return raw_bytes.to_vec();
        }
        // eP1e — accumulate a COPY of any assistant TEXT delta carried by this
        // event into `response_text_buf` for the governed-turn behavior dataset.
        // This is observe-only: it NEVER alters the bytes returned below (the
        // response streams to the client verbatim, exactly as before). The only
        // effect is "a string grows in memory". Pure read of `event.data` —
        // never gated on anything that changes output.
        self.accumulate_response_text(event);
        // eP1f — accumulate token usage carried by usage-bearing streaming events
        // (OpenAI/DeepSeek late usage chunk; Anthropic message_start/message_delta;
        // Gemini usageMetadata; Cohere message-end). Observe-only, exactly like
        // `accumulate_response_text`: it NEVER changes the bytes returned below.
        self.accumulate_usage(event);
        match self.provider {
            LlmProvider::Anthropic => self.feed_anthropic(event, raw_bytes, ctx),
            LlmProvider::OpenAi => self.feed_openai(event, raw_bytes, ctx),
            LlmProvider::GeminiNative => self.feed_gemini(event, raw_bytes, ctx),
            LlmProvider::CohereNative => self.feed_cohere(event, raw_bytes, ctx),
            // Bedrock streams use the binary AWS event-stream framing
            // (`application/vnd.amazon.eventstream`), not text/event-stream, so
            // they never reach the SSE `feed_event` path — they are decoded by
            // `BedrockEventStreamDecoder` instead. Forward verbatim defensively
            // if a Bedrock-tagged tracker is ever fed an SSE event.
            LlmProvider::BedrockConverse | LlmProvider::BedrockInvokePassthrough => {
                raw_bytes.to_vec()
            }
        }
    }

    /// Feed one decoded Bedrock event-stream message (see
    /// [`crate::bedrock_stream`]). Bedrock Converse streaming uses the AWS
    /// binary `vnd.amazon.eventstream` framing, not `text/event-stream`, so it
    /// never reaches [`Self::feed_event`]. The caller decodes the framing with
    /// [`crate::bedrock_stream::BedrockEventStreamDecoder`] and drives this
    /// method per event so the SAME Gate-1/2/3 logic
    /// ([`Self::evaluate_completed`]) the OpenAI/Anthropic SSE tracker uses runs
    /// on Bedrock streaming tool calls.
    ///
    /// `raw_frame` is the ORIGINAL event-stream frame bytes for this message
    /// (the caller still owns the wire bytes). They are buffered while a tool
    /// call accumulates so an allowed tool call can be re-emitted byte-for-byte.
    ///
    /// Returns a [`BedrockStreamAction`] telling the caller what to forward.
    /// Because Bedrock's binary framing makes in-band frame *rewriting* risky,
    /// the deny path is "drop + terminate + audit" rather than a verbatim pass
    /// of the blocked tool call:
    ///
    /// - `Forward(bytes)` — emit `bytes`. For a non-tool event these are the
    ///   single frame just fed; for an allowed tool call they are all the
    ///   buffered tool-call frames flushed in order.
    /// - `Buffer` — a tool-call start/delta is accumulating; the frame is
    ///   buffered, do NOT forward it yet.
    /// - `Block` — a completed tool call was denied; stop forwarding upstream
    ///   frames and emit the block notice + audit. No verbatim pass-through of
    ///   the blocked tool call. See [`Self::completed`] for the audit
    ///   payload.
    //
    // TODO(PASS2-BEDROCK-01): full in-band frame rewrite on BLOCK — re-encode a
    // `messageStop` with `stopReason: "end_turn"` and synthesize a text
    // `contentBlock` notice so a strict AWS SDK client doesn't error on a
    // truncated stream. The interim "decode + evaluate + drop-on-block"
    // contract already guarantees NO blocked tool call reaches the client.
    pub fn feed_bedrock_event(
        &mut self,
        event_type: Option<&str>,
        payload: &serde_json::Value,
        raw_frame: &[u8],
        ctx: &EvalContext<'_>,
    ) -> BedrockStreamAction {
        match event_type {
            Some("contentBlockStart") => {
                let index = payload
                    .get("contentBlockIndex")
                    .and_then(|i| i.as_u64())
                    .unwrap_or(0) as usize;
                if let Some(tu) = payload.pointer("/start/toolUse") {
                    let id = tu
                        .get("toolUseId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let name = tu
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    tracing::debug!(tool_name = %name, "Bedrock tracker: buffering toolUse block");
                    self.pending.push(PendingToolCall {
                        id,
                        name,
                        arguments_buf: String::new(),
                        index,
                        buffered_bytes: vec![raw_frame.to_vec()],
                        block_type: String::new(),
                        chat_entries: Vec::new(),
                        name_conflict: None,
                    });
                    return BedrockStreamAction::Buffer;
                }
                BedrockStreamAction::Forward(raw_frame.to_vec())
            }
            Some("contentBlockDelta") => {
                let index = payload
                    .get("contentBlockIndex")
                    .and_then(|i| i.as_u64())
                    .unwrap_or(0) as usize;
                if let Some(input) = payload
                    .pointer("/delta/toolUse/input")
                    .and_then(|v| v.as_str())
                {
                    if let Some(pending) = self.pending.iter_mut().find(|p| p.index == index) {
                        pending.arguments_buf.push_str(input);
                        pending.buffered_bytes.push(raw_frame.to_vec());
                        return BedrockStreamAction::Buffer;
                    }
                }
                BedrockStreamAction::Forward(raw_frame.to_vec())
            }
            Some("contentBlockStop") => {
                let index = payload
                    .get("contentBlockIndex")
                    .and_then(|i| i.as_u64())
                    .unwrap_or(0) as usize;
                if let Some(pos) = self.pending.iter().position(|p| p.index == index) {
                    let mut pending = self.pending.remove(pos);
                    pending.buffered_bytes.push(raw_frame.to_vec());
                    let tc = DetectedToolCall {
                        id: pending.id.clone(),
                        name: pending.name.clone(),
                        arguments: if pending.arguments_buf.is_empty() {
                            "{}".to_string()
                        } else {
                            pending.arguments_buf.clone()
                        },
                        provider: LlmProvider::BedrockConverse,
                        index: pending.index,
                    };
                    let (allowed, reason, resource, server_id, would_block, shell) =
                        self.evaluate_completed_with_shell(&tc, ctx);
                    self.completed.push(ToolCallDecision {
                        tool_call: tc,
                        allowed,
                        would_block,
                        reason,
                        resource,
                        server_id,
                        shell,
                    });
                    if allowed {
                        // Flush every buffered frame (start + deltas + stop) so
                        // the surviving tool call reaches the client intact.
                        let mut out = Vec::new();
                        for buf in &pending.buffered_bytes {
                            out.extend_from_slice(buf);
                        }
                        return BedrockStreamAction::Forward(out);
                    }
                    self.rewrote_tool_use_to_text = true;
                    return BedrockStreamAction::Block;
                }
                BedrockStreamAction::Forward(raw_frame.to_vec())
            }
            _ => {
                // messageStart, messageStop, contentBlockDelta(text), metadata,
                // ping, etc. — nothing to gate; forward verbatim.
                BedrockStreamAction::Forward(raw_frame.to_vec())
            }
        }
    }

    /// Evaluate a completed pending tool call: Gate 1 (declared_tools),
    /// then Gate 2 (the Cedar check, when one is wired). The audit layer
    /// sees every finished tool call through `completed`.
    /// Returns `(allowed, reason, resource, server_id, would_block)`.
    /// `resource` + `server_id` (G2) are the canonical MCP attribution resolved
    /// by the `cedar_check` closure; they are audit-only and never change
    /// `allowed`. Both are `None` for non-MCP / built-in tools and on the
    /// Gate-1 deny path that never reaches the closure.
    ///
    /// `would_block` (GOVERNED-CAPABILITY-LIFECYCLE Phase A): `true` in Observe
    /// mode when the Gate-1 declared-tools fence WOULD have blocked the tool but
    /// the posture is learning-only, so the call is allowed through and the
    /// caller emits a would-deny audit. Always `false` under Inherit / Enforce.
    ///
    /// Task B: the Gate-2 verdict's shell evaluation (every evaluated shell
    /// sub-action, for audit) is written to `shell_out`; it stays `None` for
    /// non-shell tools and when Gate-2 never ran.
    fn evaluate_completed_into(
        &mut self,
        tc: &DetectedToolCall,
        ctx: &EvalContext<'_>,
        shell_out: &mut Option<crate::shell_parse::ShellEvaluation>,
    ) -> (bool, Option<String>, Option<String>, Option<String>, bool) {
        // ── R-MCP-1: route each tool to the CORRECT fence ───────────────────
        // The declared_tools fence (Gate-1) and the MCP grant-fence (Gate-2) are
        // INDEPENDENT and must not collide. An MCP-shaped tool name is authorized
        // by the operator's MCP grant (carried in `cedar_check`, the Gate-2
        // closure), NOT by `declared_tools` — MCP wire-names are never declared.
        // Running Gate-1 against an MCP wire-name hard-blocks a GRANTED MCP tool
        // before the grant-fence runs and mislabels the audit ("not in
        // declared_tools" + empty attribution, F-MCP-2). So MCP-marked tools SKIP
        // Gate-1 entirely and fall through to Gate-2, which resolves the canonical
        // `resource`/`server_id` and applies the grant. Non-MCP tools run Gate-1
        // exactly as before (byte-for-byte). Mirrors the non-streaming path in
        // `evaluator::evaluate_tool_calls` and the PDP engine fence.
        let is_mcp = crate::evaluator::is_mcp_marker(&tc.name);
        // ── Gate 1: posture-aware declared_tools fence (non-MCP tools only) ──
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A. Branches on `ctx.posture`:
        //   - Inherit → EXACT legacy behavior: empty declared = pass-through
        //     (tool set not yet provisioned); non-empty = block undeclared.
        //   - Observe → never block: an undeclared tool falls through with
        //     `would_block = true` (even with a non-empty declared set).
        //   - Enforce → default-deny: block undeclared, AND empty declared =
        //     deny-ALL-tools (not unconstrained).
        let mut would_block = false;
        if !is_mcp {
            match ctx.posture {
                GovernancePosture::Inherit => {
                    if !ctx.declared_tools.is_empty()
                        && !tool_in_declared(&tc.name, ctx.declared_tools)
                    {
                        return (
                            false,
                            Some("not in declared_tools".into()),
                            None,
                            None,
                            false,
                        );
                    }
                }
                GovernancePosture::Observe => {
                    let unconstrained = ctx.declared_tools.is_empty();
                    if !unconstrained && !tool_in_declared(&tc.name, ctx.declared_tools) {
                        // Learning mode — do NOT block; flag the would-deny and
                        // continue to Gate-2.
                        would_block = true;
                    }
                }
                GovernancePosture::Enforce => {
                    // Empty declared = deny-ALL (do not treat empty as unconstrained).
                    if !tool_in_declared(&tc.name, ctx.declared_tools) {
                        return (
                            false,
                            Some("not in declared_tools".into()),
                            None,
                            None,
                            false,
                        );
                    }
                }
            }
        }
        // Gate 2 — Cedar policy. Closes the streaming-bypass gap. The
        // wrapper closure is sync because the underlying `PolicyEngine::
        // evaluate` body has no internal awaits (cache lookup + Cedar
        // run are both sync); callers in agentum-mitm-core wrap with
        // `now_or_never()` to drive the future synchronously.
        //
        // G2: the verdict carries the canonical MCP `resource` + `server_id`
        // the closure resolved — thread them onto the decision for audit even
        // on the allow path.
        // Task G: an observe-softened Gate-2 allow carries its would-deny
        // explanation (`posture=observe …`) as the decision reason.
        let mut observe_reason: Option<String> = None;
        let (resource, server_id) = if let Some(ref cedar) = self.cedar_check {
            let mut verdict = cedar(&tc.name, &tc.arguments);
            *shell_out = verdict.shell.take();
            // F-26-MCP (C3-FIX-7): a Gate-2 would-block (Observe-mode MCP fence
            // that let the call through) must not be dropped — OR it with the
            // Gate-1 would-block so the audit labels the call `observed` /
            // `would_block` instead of a false `blocked`.
            would_block = would_block || verdict.would_block;
            if verdict.allowed && verdict.would_block {
                observe_reason = verdict.deny_reason.take();
            }
            if !verdict.allowed {
                metrics::counter!(
                    "agentum_llm_filter_cedar_block_total",
                    "tool" => tc.name.clone(),
                    "streaming" => "true".to_string(),
                )
                .increment(1);
                // `cedar_check` runs the full fence (grant allow-list AND Cedar);
                // a deny is often the per-tool GRANT, so keep the reason neutral.
                let reason = verdict
                    .deny_reason
                    .unwrap_or_else(|| format!("tool not authorized by policy: {}", tc.name));
                return (
                    false,
                    Some(reason),
                    verdict.resource,
                    verdict.server_id,
                    would_block,
                );
            }
            (verdict.resource, verdict.server_id)
        } else {
            (None, None)
        };
        // R23: there is no Gate 3; the Gate-2 check above is the only
        // argument rule there is.
        (true, observe_reason, resource, server_id, would_block)
    }

    /// [`Self::evaluate_completed_into`] plus the Gate-2 shell evaluation
    /// (Task B) as a sixth element, for the decision's audit.
    #[allow(clippy::type_complexity)]
    fn evaluate_completed_with_shell(
        &mut self,
        tc: &DetectedToolCall,
        ctx: &EvalContext<'_>,
    ) -> (
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
        Option<crate::shell_parse::ShellEvaluation>,
    ) {
        let mut shell = None;
        let (allowed, reason, resource, server_id, would_block) =
            self.evaluate_completed_into(tc, ctx, &mut shell);
        (allowed, reason, resource, server_id, would_block, shell)
    }

    /// Test seam: the 5-tuple outcome without the shell evaluation.
    #[cfg(test)]
    fn evaluate_completed(
        &mut self,
        tc: &DetectedToolCall,
        ctx: &EvalContext<'_>,
    ) -> (bool, Option<String>, Option<String>, Option<String>, bool) {
        let mut shell = None;
        self.evaluate_completed_into(tc, ctx, &mut shell)
    }

    /// Flush any remaining buffered data on stream end.
    pub fn flush(&mut self, ctx: &EvalContext<'_>) -> Vec<u8> {
        let mut output = Vec::new();
        // Evaluate any pending tool calls that weren't closed by a stop event
        let pending: Vec<PendingToolCall> = std::mem::take(&mut self.pending);
        for p in pending {
            let tc = DetectedToolCall {
                id: p.id,
                name: p.name.clone(),
                arguments: p.arguments_buf,
                provider: self.provider,
                index: p.index,
            };
            let (allowed, reason, resource, server_id, would_block, shell) =
                if let Some(other) = &p.name_conflict {
                    // Round 2: never evaluate one name and forward another.
                    tracing::warn!(
                        evaluated = %tc.name,
                        continuation = %other,
                        "SSE tracker: chat tool call renamed mid-stream — denied (fail-closed)"
                    );
                    (
                        false,
                        Some(format!(
                            "tool call renamed mid-stream ({} -> {other}); denied",
                            tc.name
                        )),
                        None,
                        None,
                        false,
                        None,
                    )
                } else {
                    self.evaluate_completed_with_shell(&tc, ctx)
                };
            // Chat-Completions re-indexing must not touch the Responses API
            // (named `response.*` events keyed by id, not `index`).
            let chat =
                self.provider == LlmProvider::OpenAi && self.openai_shape != OpenAiShape::Responses;
            match (self.provider, allowed) {
                (LlmProvider::Anthropic, true) => {
                    if p.block_type == "tool_use" {
                        self.anthropic_tool_use_forwarded = true;
                    }
                    for buf in &p.buffered_bytes {
                        output.extend(reindex_anthropic_event(buf, self.anthropic_dropped_blocks));
                    }
                }
                (LlmProvider::Anthropic, false) => {
                    // Unclosed block dropped with no replacement.
                    self.anthropic_dropped_blocks += 1;
                }
                (LlmProvider::OpenAi, true) if chat => {
                    // BUG-4: emit ONLY this call's own entries, renumbered
                    // to the next contiguous index. Never a raw chunk that
                    // could carry another (possibly denied) call.
                    let new_index = self.openai_forwarded_calls;
                    self.openai_forwarded_calls += 1;
                    for ce in &p.chat_entries {
                        match &ce.raw {
                            Some(raw) if new_index == p.index => output.extend_from_slice(raw),
                            _ => output.extend(chat_tool_entry_sse(ce, new_index)),
                        }
                    }
                }
                (LlmProvider::OpenAi, false) if chat => {}
                (_, true) => {
                    for buf in &p.buffered_bytes {
                        output.extend_from_slice(buf);
                    }
                }
                (_, false) => {}
            }
            self.completed.push(ToolCallDecision {
                tool_call: tc,
                allowed,
                would_block,
                reason,
                resource,
                server_id,
                shell,
            });
        }
        output
    }

    // ─── Anthropic streaming ───────────────────────────────────────────

    /// eP1e — extract the assistant TEXT delta from one SSE event (provider-aware)
    /// and append a COPY to [`Self::response_text_buf`]. Observe-only: it parses
    /// `event.data` and pushes text but NEVER mutates or withholds the bytes the
    /// caller forwards, so the response passes through byte-for-byte. Maps the
    /// SAME per-provider TEXT-delta arms the streaming filter forwards verbatim
    /// today:
    /// - Anthropic: `content_block_delta` with `delta.type == "text_delta"` →
    ///   `delta.text`.
    /// - OpenAI Chat-Completions: `choices[].delta.content` (string).
    /// - OpenAI Responses: `response.output_text.delta` → `delta` (string).
    /// - Gemini: `candidates[0].content.parts[].text`.
    /// - Cohere: `content-delta` → `delta.message.content.text`.
    ///
    /// Best-effort: unparseable / non-text events are silently skipped. Bedrock
    /// streaming uses the binary event-stream framing and never reaches this SSE
    /// path, so it has no arm here.
    fn accumulate_response_text(&mut self, event: &SseEvent) {
        match self.provider {
            LlmProvider::Anthropic => {
                if event.event_type.as_deref() == Some("content_block_delta") {
                    if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                        let delta = data.get("delta");
                        let is_text = delta.and_then(|d| d.get("type")).and_then(|t| t.as_str())
                            == Some("text_delta");
                        if is_text {
                            if let Some(t) =
                                delta.and_then(|d| d.get("text")).and_then(|v| v.as_str())
                            {
                                self.response_text_buf.push_str(t);
                            }
                        }
                    }
                }
            }
            LlmProvider::OpenAi => {
                // Responses-API named text deltas; the shape may not be latched
                // yet, so key off the event name directly.
                if event.event_type.as_deref() == Some("response.output_text.delta") {
                    if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                        if let Some(t) = data.get("delta").and_then(|v| v.as_str()) {
                            self.response_text_buf.push_str(t);
                        }
                    }
                    return;
                }
                // Chat-Completions text delta: choices[0].delta.content (string).
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    if let Some(t) = data
                        .get("choices")
                        .and_then(|c| c.as_array())
                        .and_then(|a| a.first())
                        .and_then(|c| c.get("delta"))
                        .and_then(|d| d.get("content"))
                        .and_then(|v| v.as_str())
                    {
                        self.response_text_buf.push_str(t);
                    }
                }
            }
            LlmProvider::GeminiNative => {
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    if let Some(parts) = data
                        .pointer("/candidates/0/content/parts")
                        .and_then(|p| p.as_array())
                    {
                        for part in parts {
                            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                self.response_text_buf.push_str(t);
                            }
                        }
                    }
                }
            }
            LlmProvider::CohereNative => {
                let event_name = event.event_type.as_deref().unwrap_or("");
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    let json_type = data.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    let kind = if !event_name.is_empty() {
                        event_name
                    } else {
                        json_type
                    };
                    if kind == "content-delta" {
                        if let Some(t) = data
                            .pointer("/delta/message/content/text")
                            .and_then(|v| v.as_str())
                        {
                            self.response_text_buf.push_str(t);
                        }
                    }
                }
            }
            LlmProvider::BedrockConverse | LlmProvider::BedrockInvokePassthrough => {}
        }
    }

    /// eP1f — accumulate token usage from the provider's usage-bearing streaming
    /// events. Observe-only counterpart to [`Self::accumulate_response_text`]:
    /// it reads `event.data`/`event.event_type` and updates the
    /// `usage_prompt_tokens` / `usage_completion_tokens` fields WITHOUT changing
    /// any forwarded byte. Absent usage events leave the fields `None` — the
    /// streaming carrier then ships NULL tokens rather than fabricating a count.
    ///
    /// Per-provider usage shapes (mirroring the non-streaming `parse_usage` in
    /// `response.rs`):
    /// - Anthropic: `message_start.usage.input_tokens` (prompt, once early) +
    ///   `message_delta.usage.output_tokens` (completion, near the end).
    /// - OpenAI/DeepSeek Chat-Completions: a late `data:` chunk (emitted only
    ///   when the request set `stream_options.include_usage:true`) carries
    ///   `usage.prompt_tokens` / `usage.completion_tokens`. It arrives just
    ///   before `[DONE]` and has an empty `choices` array.
    /// - OpenAI Responses API: `response.completed.usage.input_tokens` /
    ///   `output_tokens` (Responses uses the input/output spelling).
    /// - Gemini: `usageMetadata.promptTokenCount` / `candidatesTokenCount` in
    ///   the final chunk.
    /// - Cohere: `message-end.usage.tokens.input_tokens` / `output_tokens`.
    fn accumulate_usage(&mut self, event: &SseEvent) {
        let data: Value = match serde_json::from_str(&event.data) {
            Ok(v) => v,
            Err(_) => return, // non-JSON ([DONE], ping, etc.) — nothing to read
        };
        match self.provider {
            LlmProvider::Anthropic => {
                match event.event_type.as_deref() {
                    Some("message_start") => {
                        // input_tokens lives under message.usage on message_start.
                        if let Some(pt) = data
                            .pointer("/message/usage/input_tokens")
                            .or_else(|| data.pointer("/usage/input_tokens"))
                            .and_then(Value::as_u64)
                        {
                            self.usage_prompt_tokens = Some(pt);
                        }
                    }
                    Some("message_delta") => {
                        // output_tokens is the running total on message_delta;
                        // take the latest (last write wins — it is cumulative).
                        if let Some(ct) =
                            data.pointer("/usage/output_tokens").and_then(Value::as_u64)
                        {
                            self.usage_completion_tokens = Some(ct);
                        }
                    }
                    _ => {}
                }
            }
            LlmProvider::OpenAi => {
                // Responses API: response.completed carries the usage block.
                // Chat-Completions: the late usage chunk has a `usage` object
                // (and an empty `choices` array). Either way, read `usage`.
                if let Some(usage) = data.get("usage") {
                    if let Some(pt) = usage
                        .get("prompt_tokens")
                        .or_else(|| usage.get("input_tokens"))
                        .and_then(Value::as_u64)
                    {
                        self.usage_prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = usage
                        .get("completion_tokens")
                        .or_else(|| usage.get("output_tokens"))
                        .and_then(Value::as_u64)
                    {
                        self.usage_completion_tokens = Some(ct);
                    }
                }
            }
            LlmProvider::GeminiNative => {
                if let Some(usage) = data.get("usageMetadata") {
                    if let Some(pt) = usage.get("promptTokenCount").and_then(Value::as_u64) {
                        self.usage_prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
                        self.usage_completion_tokens = Some(ct);
                    }
                }
            }
            LlmProvider::CohereNative => {
                if let Some(tokens) = data.pointer("/usage/tokens") {
                    if let Some(pt) = tokens.get("input_tokens").and_then(Value::as_u64) {
                        self.usage_prompt_tokens = Some(pt);
                    }
                    if let Some(ct) = tokens.get("output_tokens").and_then(Value::as_u64) {
                        self.usage_completion_tokens = Some(ct);
                    }
                }
            }
            // Bedrock streams use the binary event-stream framing and bypass
            // feed_event/accumulate_usage entirely (decoded by
            // BedrockEventStreamDecoder). Streaming Bedrock usage is a known
            // follow-up, analogous to the Bedrock streaming text gap.
            LlmProvider::BedrockConverse | LlmProvider::BedrockInvokePassthrough => {}
        }
    }

    fn feed_anthropic(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        let event_name = event.event_type.as_deref().unwrap_or("");

        match event_name {
            "content_block_start" => {
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    let block = data.get("content_block").unwrap_or(&data);
                    let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if matches!(bt, "tool_use" | "server_tool_use" | "mcp_tool_use") {
                        let id = block
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let name = block
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let index =
                            data.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
                        tracing::debug!(tool_name = %name, "SSE tracker: buffering tool_use block");
                        self.pending.push(PendingToolCall {
                            id,
                            name,
                            arguments_buf: String::new(),
                            index,
                            buffered_bytes: vec![raw_bytes.to_vec()],
                            block_type: bt.to_string(),
                            chat_entries: Vec::new(),
                            name_conflict: None,
                        });
                        return Vec::new(); // buffer, don't forward
                    }
                }
                // non-tool-use block, forward (re-indexed past dropped blocks)
                reindex_anthropic_event(raw_bytes, self.anthropic_dropped_blocks)
            }

            "content_block_delta" => {
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    let delta_type = data
                        .get("delta")
                        .and_then(|d| d.get("type"))
                        .and_then(|t| t.as_str())
                        .unwrap_or("");

                    if delta_type == "input_json_delta" {
                        let index =
                            data.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
                        if let Some(pending) = self.pending.iter_mut().find(|p| p.index == index) {
                            if let Some(partial) = data
                                .get("delta")
                                .and_then(|d| d.get("partial_json"))
                                .and_then(|p| p.as_str())
                            {
                                pending.arguments_buf.push_str(partial);
                            }
                            pending.buffered_bytes.push(raw_bytes.to_vec());
                            return Vec::new(); // buffer
                        }
                    }
                }
                // non-tool delta, forward (re-indexed past dropped blocks)
                reindex_anthropic_event(raw_bytes, self.anthropic_dropped_blocks)
            }

            "content_block_stop" => {
                if let Ok(data) = serde_json::from_str::<Value>(&event.data) {
                    let index = data.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
                    if let Some(pos) = self.pending.iter().position(|p| p.index == index) {
                        let mut pending = self.pending.remove(pos);
                        pending.buffered_bytes.push(raw_bytes.to_vec());

                        let tc = DetectedToolCall {
                            id: pending.id,
                            name: pending.name.clone(),
                            arguments: pending.arguments_buf,
                            provider: LlmProvider::Anthropic,
                            index: pending.index,
                        };

                        // Gate 1 + Gate 2.
                        let tool_name = tc.name.clone();
                        let (allowed, reason, resource, server_id, would_block, shell) =
                            self.evaluate_completed_with_shell(&tc, ctx);
                        // Clone reason before the decision moves it — the block
                        // path below builds the notice from it.
                        let block_reason = reason.clone();
                        self.completed.push(ToolCallDecision {
                            tool_call: tc,
                            allowed,
                            would_block,
                            reason,
                            resource,
                            server_id,
                            shell,
                        });
                        if allowed {
                            // Flush all buffered bytes for this tool call,
                            // re-indexed past any block dropped earlier.
                            // Only a CLIENT `tool_use` makes a later notice
                            // invalid; server/MCP tool blocks are followed by
                            // their own result blocks and then text anyway.
                            if pending.block_type == "tool_use" {
                                self.anthropic_tool_use_forwarded = true;
                            }
                            let mut output = Vec::new();
                            for buf in &pending.buffered_bytes {
                                output.extend(reindex_anthropic_event(
                                    buf,
                                    self.anthropic_dropped_blocks,
                                ));
                            }
                            return output;
                        } else if self.anthropic_tool_use_forwarded {
                            // BUG-1: an allowed tool_use already reached the
                            // client. A notice text block here would FOLLOW
                            // that tool_use, and Anthropic-format providers
                            // then reject the client's next request
                            // ("tool_use ids were found without tool_result
                            // blocks immediately after"), breaking the
                            // session. Drop the denied block with no
                            // replacement (the deny is still recorded in
                            // `completed` → audited exactly as before) and
                            // shift later block indices down by one so the
                            // client's view stays contiguous. `stop_reason`
                            // stays `tool_use` (see `message_delta`).
                            self.rewrote_tool_use_to_text = true;
                            self.anthropic_dropped_blocks += 1;
                            return Vec::new();
                        } else {
                            // Visible block-notice: the blocked tool_use bytes
                            // (start + deltas + stop) are discarded so the tool
                            // id / name / arguments never leak — but instead of
                            // emitting nothing we inject a synthetic TEXT block
                            // (reusing the blocked block's `index`) carrying the
                            // same admin-block notice the non-streaming rewriter
                            // injects. The agent transcript then SHOWS the
                            // denial rather than silently dropping the turn. The
                            // trailing `message_delta` rewrite below flips
                            // `stop_reason` from `"tool_use"` to `"end_turn"`
                            // (the notice IS a text block) so Claude Code-class
                            // clients parse it as a normal text turn instead of
                            // erroring on a tool_use stop without a tool_use
                            // block.
                            //
                            // BUG-1: only reached when NO allowed tool_use was
                            // forwarded yet, so the notice precedes any later
                            // surviving tool_use (text → tool_use is valid).
                            self.rewrote_tool_use_to_text = true;
                            let notice = admin_block_notice(&tool_name, block_reason.as_deref());
                            return anthropic_text_block_sse(
                                index.saturating_sub(self.anthropic_dropped_blocks),
                                &notice,
                            );
                        }
                    }
                }
                // not tracking this index, forward (re-indexed past dropped blocks)
                reindex_anthropic_event(raw_bytes, self.anthropic_dropped_blocks)
            }

            "message_delta" => {
                // If we replaced any tool_use block with a text notice, the
                // upstream message_delta still says `stop_reason: "tool_use"`.
                // Claude Code then parses the message, sees a tool_use stop
                // without any tool_use content block, and either errors with
                // "tool call could not be parsed" or retries in ways that can
                // let the original command slip through. Rewrite the event to
                // `end_turn` so the client treats the response as a normal
                // text turn.
                //
                // BUG-1: only when NO tool_use survived. If an allowed
                // tool_use was forwarded, `stop_reason: "tool_use"` is
                // correct and must stay so the client runs the survivor.
                if self.rewrote_tool_use_to_text && !self.anthropic_tool_use_forwarded {
                    if let Ok(mut data) = serde_json::from_str::<Value>(&event.data) {
                        if let Some(delta) = data.get_mut("delta") {
                            if let Some(stop_reason) = delta.get("stop_reason") {
                                if stop_reason.as_str() == Some("tool_use") {
                                    delta["stop_reason"] = Value::String("end_turn".into());
                                    let new_data = data.to_string();
                                    let mut out = Vec::with_capacity(raw_bytes.len() + 32);
                                    out.extend_from_slice(b"event: message_delta\ndata: ");
                                    out.extend_from_slice(new_data.as_bytes());
                                    out.extend_from_slice(b"\n\n");
                                    return out;
                                }
                            }
                        }
                    }
                }
                raw_bytes.to_vec()
            }

            _ => {
                // message_start, message_stop, ping, etc. — forward
                raw_bytes.to_vec()
            }
        }
    }

    // ─── OpenAI streaming ──────────────────────────────────────────────

    fn feed_openai(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        // Shape auto-detection. The Responses API (`/v1/responses`, Codex)
        // emits NAMED events whose value starts with `response.` while
        // Chat-Completions emits only unnamed `data:` chunks. Latch the
        // shape on the first named event so neither the constructor nor
        // any caller in body_filter.rs / mitm.rs needs a new parameter.
        if self.openai_shape == OpenAiShape::Unknown {
            if let Some(name) = event.event_type.as_deref() {
                if name.starts_with("response.") {
                    self.openai_shape = OpenAiShape::Responses;
                } else if !name.is_empty() {
                    // Some other named event — not Responses; treat as
                    // Chat-Completions (which normally has no event name).
                    self.openai_shape = OpenAiShape::ChatCompletions;
                }
            }
        }
        if self.openai_shape == OpenAiShape::Responses {
            return self.feed_openai_responses(event, raw_bytes, ctx);
        }

        // OpenAI Chat-Completions streaming: all events are "data:" lines,
        // no named event types.
        if event.data == "[DONE]" {
            // Flush any pending tool calls
            let mut output = self.flush(ctx);
            output.extend_from_slice(raw_bytes);
            return output;
        }

        let data: Value = match serde_json::from_str(&event.data) {
            Ok(v) => v,
            Err(_) => {
                // Final review: an unparseable chunk that mentions a tool
                // call cannot be evaluated — drop it (fail-closed). Other
                // unparseable chunks (keep-alives, comments) pass through.
                if event.data.contains("tool_calls") || event.data.contains("function_call") {
                    tracing::warn!(
                        "SSE tracker: dropping unparseable chat chunk that mentions a tool call (fail-closed)"
                    );
                    return Vec::new();
                }
                return raw_bytes.to_vec();
            }
        };

        // Final review: legacy `delta.function_call` (pre-`tools` API) is not
        // evaluated by the tool-call buffer — strip it from every choice,
        // record a deny for audit, and replace it with the admin notice.
        let (data, legacy_notice, legacy_changed) = self.strip_legacy_function_call(data);
        let mut out = legacy_notice;
        out.extend(self.feed_openai_chat_data(data, raw_bytes, ctx, legacy_changed));
        out
    }

    /// Remove every `choices[*].delta.function_call` from `data` (recording
    /// a fail-closed deny for each newly named call and returning a notice
    /// chunk for it) and rewrite `finish_reason: "function_call"` to
    /// `"stop"`. Returns `(data, notice_bytes, changed)`.
    fn strip_legacy_function_call(&mut self, mut data: Value) -> (Value, Vec<u8>, bool) {
        let mut changed = false;
        let mut notices: Vec<String> = Vec::new();
        if let Some(choices) = data.get_mut("choices").and_then(|c| c.as_array_mut()) {
            for (pos, choice) in choices.iter_mut().enumerate() {
                if let Some(delta) = choice.get_mut("delta").and_then(|d| d.as_object_mut()) {
                    if let Some(fc) = delta.remove("function_call") {
                        changed = true;
                        let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("");
                        if !name.is_empty() {
                            let reason =
                                "legacy streaming function call is not evaluated (fail-closed)";
                            tracing::warn!(tool = %name, "SSE tracker: dropping legacy delta.function_call");
                            notices.push(admin_block_notice(name, Some(reason)));
                            self.rewrote_tool_use_to_text = true;
                            self.completed.push(ToolCallDecision {
                                tool_call: DetectedToolCall {
                                    id: format!("{LEGACY_FUNCTION_CALL_ID_PREFIX}{pos}"),
                                    name: name.to_string(),
                                    arguments: fc
                                        .get("arguments")
                                        .and_then(|a| a.as_str())
                                        .unwrap_or("")
                                        .to_string(),
                                    provider: self.provider,
                                    index: pos,
                                },
                                allowed: false,
                                would_block: false,
                                reason: Some(reason.into()),
                                resource: None,
                                server_id: None,
                                shell: None,
                            });
                        }
                    }
                }
                if choice.get("finish_reason").and_then(|f| f.as_str()) == Some("function_call") {
                    choice["finish_reason"] = Value::String("stop".into());
                    changed = true;
                }
            }
        }
        let mut out = Vec::new();
        if !notices.is_empty() {
            let chunk = serde_json::json!({
                "choices": [{
                    "index": 0,
                    "delta": {"content": notices.join("\n\n")},
                    "finish_reason": Value::Null,
                }]
            });
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(chunk.to_string().as_bytes());
            out.extend_from_slice(b"\n\n");
        }
        (data, out, changed)
    }

    /// Chat-Completions chunk handling after parsing. `modified` = the
    /// chunk was already edited (so `raw_bytes` no longer represents it).
    fn feed_openai_chat_data(
        &mut self,
        data: Value,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
        modified: bool,
    ) -> Vec<u8> {
        for key in ["id", "object", "created", "model", "system_fingerprint"] {
            if let Some(v) = data.get(key).filter(|v| !v.is_null()) {
                self.openai_envelope.insert(key.to_string(), v.clone());
            }
        }
        // ── finish_reason chunk: triggers flush regardless of `delta` shape ──
        //
        // OpenAI streaming sends the terminal chunk in two shapes that the
        // earlier code missed one of:
        //   A. `{"choices":[{"index":0,"finish_reason":"tool_calls"}]}`
        //      (delta absent — falls through the `match` `None` arm)
        //   B. `{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`
        //      (delta present but empty — historically fell through to the
        //      "no tool_calls in delta" forward path at the bottom; the
        //      finish chunk was emitted to the wire VERBATIM before the
        //      buffered tool_call deltas were flushed at `[DONE]`, leaving
        //      LibreChat / openai-node parsers seeing finish before the
        //      tool_call data they're meant to dispatch).
        //
        // Treat both shapes the same: flush pending tool_calls now, decide
        // on the finish_reason rewrite by whether any survived. This keeps
        // wire order canonical (tool_call deltas → finish_reason → [DONE])
        // for clients regardless of upstream chunk format.
        // ── BUG-4: tool_calls entries are buffered PER CALL, never as raw
        // chunks. One upstream chunk may carry several `tool_calls` entries
        // (batched gateways); forwarding that chunk for an allowed call would
        // leak every other call in it, including denied ones. Each entry is
        // stored on the call it belongs to; whatever else the chunk carried
        // (role / content / finish_reason / other choices) is forwarded
        // exactly once as a residual chunk with `tool_calls` removed.
        // Round 2: ANY choice carrying tool_calls routes through the buffer
        // (non-primary choices are dropped there, never forwarded raw).
        let has_tool_calls = data
            .get("choices")
            .and_then(|c| c.as_array())
            .is_some_and(|a| {
                a.iter()
                    .any(|c| c.get("delta").and_then(|d| d.get("tool_calls")).is_some())
            });
        let (data, residual_needed) = if has_tool_calls {
            self.buffer_chat_tool_calls(&data, raw_bytes)
        } else {
            let needed = !modified || chat_chunk_has_content(&data);
            (data, needed)
        };
        let serialize = has_tool_calls || modified;
        // Bytes that represent `data` on the wire: the original bytes only
        // when nothing was taken out of the chunk.
        let data_bytes = |d: &Value| -> Vec<u8> {
            if serialize {
                let mut out = Vec::new();
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(d.to_string().as_bytes());
                out.extend_from_slice(b"\n\n");
                out
            } else {
                raw_bytes.to_vec()
            }
        };

        let choice0 = data
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first());
        let finish_reason = choice0
            .and_then(|c| c.get("finish_reason"))
            .and_then(|f| f.as_str());

        // ── finish_reason chunk: triggers flush regardless of `delta` shape ──
        //
        // OpenAI streaming sends the terminal chunk in two shapes that the
        // earlier code missed one of:
        //   A. `{"choices":[{"index":0,"finish_reason":"tool_calls"}]}`
        //      (delta absent)
        //   B. `{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`
        //      (delta present but empty)
        // Treat both the same: flush pending tool_calls now, decide on the
        // finish_reason rewrite by whether any survived. This keeps wire
        // order canonical (tool_call deltas → finish_reason → [DONE]).
        if finish_reason == Some("tool_calls") {
            let mut output = self.flush(ctx);
            let any_allowed = self.completed.iter().any(|d| d.allowed);
            if any_allowed {
                // Some (possibly all) tools allowed — forward the finish
                // chunk (minus any tool_calls it carried) so the client
                // dispatches the surviving tool_calls.
                //
                // R01 §6 partial deny: if any call was denied, tell the agent
                // with a `delta.content` notice BEFORE the finish chunk.
                // Legacy `function_call` denies were already noticed in-stream
                // by `strip_legacy_function_call`, so they are skipped.
                let denied: Vec<String> = self
                    .completed
                    .iter()
                    .filter(|d| {
                        !d.allowed && !d.tool_call.id.starts_with(LEGACY_FUNCTION_CALL_ID_PREFIX)
                    })
                    .map(|d| {
                        crate::rewriter::admin_block_notice_with_hint(
                            &d.tool_call.name,
                            d.reason.as_deref(),
                        )
                    })
                    .collect();
                if !denied.is_empty() {
                    let mut notice_chunk = Value::Object(self.openai_envelope.clone());
                    notice_chunk["choices"] = serde_json::json!([{
                        "index": 0,
                        "delta": {"content": denied.join("\n\n")},
                        "finish_reason": Value::Null,
                    }]);
                    output.extend_from_slice(b"data: ");
                    output.extend_from_slice(notice_chunk.to_string().as_bytes());
                    output.extend_from_slice(b"\n\n");
                }
                output.extend(data_bytes(&data));
            } else {
                // ALL tools blocked. First emit a synthetic delta chunk
                // carrying the admin-block notice as assistant `content`,
                // so the agent transcript SHOWS the denial (mirrors the
                // non-streaming InjectNotice default). Then emit the
                // rewritten finish_reason: "stop" chunk below.
                let notice_text = self
                    .completed
                    .iter()
                    .filter(|d| !d.allowed)
                    .map(|d| admin_block_notice(&d.tool_call.name, d.reason.as_deref()))
                    .collect::<Vec<_>>()
                    .join("\n\n");
                if !notice_text.is_empty() {
                    let notice_chunk = serde_json::json!({
                        "choices": [{
                            "index": 0,
                            "delta": {"role": "assistant", "content": notice_text},
                            "finish_reason": Value::Null,
                        }]
                    });
                    output.extend_from_slice(b"data: ");
                    output.extend_from_slice(notice_chunk.to_string().as_bytes());
                    output.extend_from_slice(b"\n\n");
                }

                // Synthetic finish_reason: "stop" chunk so the client treats
                // the response as a complete text-only turn (without it,
                // openai-node-class parsers hang on a spinner).
                let mut rewritten = data.clone();
                if let Some(choices) = rewritten.get_mut("choices").and_then(|c| c.as_array_mut()) {
                    for choice in choices.iter_mut() {
                        if choice.get("finish_reason").and_then(|f| f.as_str())
                            == Some("tool_calls")
                        {
                            choice["finish_reason"] = Value::String("stop".into());
                        }
                    }
                }
                let new_data = rewritten.to_string();
                output.extend_from_slice(b"data: ");
                output.extend_from_slice(new_data.as_bytes());
                output.extend_from_slice(b"\n\n");
            }
            return output;
        }

        if serialize {
            // The tool_calls entries are buffered on their calls (or a legacy
            // function_call was stripped); forward the rest of the chunk
            // once, only if it carries anything.
            return if residual_needed {
                data_bytes(&data)
            } else {
                Vec::new()
            };
        }
        raw_bytes.to_vec() // no tool_calls in this chunk, forward
    }

    /// BUG-4: move every `choices[0].delta.tool_calls[]` entry of `data` onto
    /// the pending call it belongs to, and return `(residual, needed)` — the
    /// chunk with `tool_calls` removed, and whether that residual still
    /// carries anything worth forwarding (a non-null delta field, a non-null
    /// finish_reason, or another choice).
    ///
    /// - An entry with a NEW `id` starts a new call (its own `arguments`, if
    ///   any, are accumulated too — a call can arrive whole in one entry).
    /// - An entry without an `id`, or repeating the id of the MOST-RECENT
    ///   pending call at its index, is a continuation of that call (F1b:
    ///   some gateways reuse indices for distinct calls). Continuations are
    ///   stored without `id` / `type` / `function.name`; a differing
    ///   non-empty name marks the call `name_conflict` → denied at flush.
    /// - An entry that maps to no pending call is DROPPED (fail-closed).
    /// - `tool_calls` in any choice other than `choices[0]` are DROPPED and
    ///   recorded as a deny (only the primary choice is evaluated).
    /// - Top-level `usage` stays on the residual only (emitted once).
    fn buffer_chat_tool_calls(&mut self, data: &Value, raw_bytes: &[u8]) -> (Value, bool) {
        let mut residual = data.clone();
        let mut envelope = data.clone();
        if let Some(obj) = envelope.as_object_mut() {
            obj.remove("choices");
            // Round 2 (C): `usage` stays on the residual chunk only, so it is
            // emitted exactly once — never copied into per-entry chunks.
            obj.remove("usage");
        }
        let mut needed = residual.get("usage").is_some_and(|u| !u.is_null());

        let mut entries: Vec<Value> = Vec::new();
        let mut side_entries: Vec<Value> = Vec::new();
        let mut choice_index = Value::from(0u64);
        if let Some(choices) = residual.get_mut("choices").and_then(|c| c.as_array_mut()) {
            for (pos, choice) in choices.iter_mut().enumerate() {
                if pos == 0 {
                    choice_index = choice.get("index").cloned().unwrap_or(Value::from(0u64));
                }
                if choice.get("finish_reason").is_some_and(|f| !f.is_null()) {
                    needed = true;
                }
                if let Some(delta) = choice.get_mut("delta").and_then(|d| d.as_object_mut()) {
                    if let Some(Value::Array(tc)) = delta.remove("tool_calls") {
                        if pos == 0 {
                            entries = tc;
                        } else {
                            // Round 2 (A): only choices[0] is evaluated; tool
                            // calls in any other choice are dropped.
                            side_entries.extend(tc);
                        }
                    }
                    if delta.values().any(|v| !v.is_null()) {
                        needed = true;
                    }
                }
                if pos > 0 {
                    // Another choice is still present in the residual.
                    needed = true;
                }
            }
        }
        for entry in side_entries {
            let index = entry.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
            match entry.get("id").and_then(|v| v.as_str()) {
                Some(id) => {
                    let name = entry
                        .get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string();
                    let arguments = entry
                        .get("function")
                        .and_then(|f| f.get("arguments"))
                        .and_then(|a| a.as_str())
                        .unwrap_or("")
                        .to_string();
                    tracing::warn!(
                        tool = %name,
                        "SSE tracker: tool call in non-primary choice dropped (fail-closed)"
                    );
                    self.completed.push(ToolCallDecision {
                        tool_call: DetectedToolCall {
                            id: id.to_string(),
                            name,
                            arguments,
                            provider: self.provider,
                            index,
                        },
                        allowed: false,
                        would_block: false,
                        reason: Some("tool call in non-primary choice not evaluated".into()),
                        resource: None,
                        server_id: None,
                        shell: None,
                    });
                }
                None => tracing::warn!(
                    index,
                    "SSE tracker: dropping non-primary-choice tool_calls continuation (fail-closed)"
                ),
            }
        }

        // The original bytes may stand in for an entry only when the chunk
        // is exactly that one entry and nothing else.
        let sole = entries.len() == 1 && !needed;
        for entry in entries {
            let index = entry.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
            let args = entry
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(|a| a.as_str())
                .unwrap_or("")
                .to_string();
            // R01 §6: an EMPTY `id` ("") is "no id". OpenRouter-normalised
            // providers repeat `"id": ""` on every continuation delta; it must
            // continue the call at this index, never open a new one.
            let entry_id = entry
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|id| !id.is_empty())
                .map(str::to_string);
            let entry_name = entry
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            // A continuation is an entry for the most-recent pending call at
            // this index that either has no id or REPEATS that call's id.
            let cont_pos = self
                .pending
                .iter()
                .rposition(|p| p.index == index)
                .filter(|&i| {
                    entry_id
                        .as_deref()
                        .is_none_or(|id| self.pending[i].id == id)
                });
            match (cont_pos, entry_id) {
                (Some(i), _) => {
                    // Round 2 (B): forward continuations WITHOUT id / type /
                    // function.name so a client can never overwrite the
                    // evaluated identity; a differing name denies the call.
                    let mut clean = entry.clone();
                    let mut stripped = false;
                    if let Some(obj) = clean.as_object_mut() {
                        stripped |= obj.remove("id").is_some();
                        stripped |= obj.remove("type").is_some();
                        if let Some(f) = obj.get_mut("function").and_then(|f| f.as_object_mut()) {
                            stripped |= f.remove("name").is_some();
                        }
                    }
                    let pending = &mut self.pending[i];
                    if !entry_name.is_empty() && entry_name != pending.name {
                        pending.name_conflict = Some(entry_name);
                    }
                    pending.arguments_buf.push_str(&args);
                    pending.chat_entries.push(ChatToolEntry {
                        envelope: envelope.clone(),
                        choice_index: choice_index.clone(),
                        raw: (sole && !stripped).then(|| raw_bytes.to_vec()),
                        entry: clean,
                    });
                }
                (None, Some(id)) => {
                    self.pending.push(PendingToolCall {
                        id,
                        name: entry_name,
                        arguments_buf: args,
                        index,
                        buffered_bytes: Vec::new(),
                        block_type: String::new(),
                        chat_entries: vec![ChatToolEntry {
                            envelope: envelope.clone(),
                            choice_index: choice_index.clone(),
                            raw: sole.then(|| raw_bytes.to_vec()),
                            entry,
                        }],
                        name_conflict: None,
                    });
                }
                (None, None) if !entry_name.is_empty() => {
                    // R01 §6: a FIRST-chunk entry that names a function but
                    // carries no id (some OpenAI-compatible gateways omit it)
                    // is still a call: key it by its index so it is evaluated
                    // and produces a decision. The synthetic id is for audit
                    // only; the entry is forwarded as received.
                    self.pending.push(PendingToolCall {
                        id: format!("idx_{index}"),
                        name: entry_name,
                        arguments_buf: args,
                        index,
                        buffered_bytes: Vec::new(),
                        block_type: String::new(),
                        chat_entries: vec![ChatToolEntry {
                            envelope: envelope.clone(),
                            choice_index: choice_index.clone(),
                            raw: sole.then(|| raw_bytes.to_vec()),
                            entry,
                        }],
                        name_conflict: None,
                    });
                }
                (None, None) => {
                    tracing::warn!(
                        index,
                        "SSE tracker: dropping chat tool_calls entry with no pending call (fail-closed)"
                    );
                }
            }
        }
        (residual, needed)
    }

    // ─── Gemini streaming ──────────────────────────────────────────────

    /// Feed one Gemini streaming chunk.
    ///
    /// Gemini's `streamGenerateContent` emits a sequence of JSON objects (each a
    /// `GenerateContentResponse`). With `?alt=sse` they arrive as `data: {json}`
    /// SSE frames (which the [`SseParser`] already strips to the JSON in
    /// `event.data`); without it they arrive as newline-delimited JSON, which the
    /// caller normalizes into one `event.data` per object before driving this
    /// method. Either way we parse `event.data` as a single JSON object.
    ///
    /// Unlike OpenAI/Anthropic, Gemini does NOT split a `functionCall` across
    /// chunks — each `functionCall` part arrives complete in one chunk. So a
    /// chunk carrying a `functionCall` is evaluated immediately: allowed →
    /// forward the chunk; blocked → drop it (and set `rewrote_tool_use_to_text`
    /// for parity with the other providers, though Gemini clients don't hang on
    /// finishReason).
    fn feed_gemini(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        if event.data.trim().is_empty() || event.data == "[DONE]" {
            return raw_bytes.to_vec();
        }
        let data: Value = match serde_json::from_str(&event.data) {
            Ok(v) => v,
            Err(_) => return raw_bytes.to_vec(), // forward unparseable
        };

        let parts = data
            .pointer("/candidates/0/content/parts")
            .and_then(|p| p.as_array());
        let parts = match parts {
            Some(p) => p,
            None => return raw_bytes.to_vec(), // no parts — text-only / finish-only chunk
        };

        // Collect every functionCall in this chunk; if any is blocked, the whole
        // chunk is dropped (a single Gemini chunk carries at most one candidate's
        // parts, and mixing an allowed + blocked tool call inside one chunk is not
        // a shape Gemini emits — function calls each arrive in their own chunk).
        let mut had_tool_call = false;
        let mut all_allowed = true;
        for (i, part) in parts.iter().enumerate() {
            let fc = match part.get("functionCall") {
                Some(f) => f,
                None => continue,
            };
            had_tool_call = true;
            let name = fc
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = fc
                .get("args")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            let id = fc
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("gemini_call_{i}"));
            let tc = DetectedToolCall {
                id,
                name,
                arguments,
                provider: LlmProvider::GeminiNative,
                index: i,
            };
            let (allowed, reason, resource, server_id, would_block, shell) =
                self.evaluate_completed_with_shell(&tc, ctx);
            if !allowed {
                all_allowed = false;
                self.rewrote_tool_use_to_text = true;
            }
            self.completed.push(ToolCallDecision {
                tool_call: tc,
                allowed,
                would_block,
                reason,
                resource,
                server_id,
                shell,
            });
        }

        if had_tool_call && !all_allowed {
            // Drop the chunk wholesale so the blocked functionCall never reaches
            // the client. (No partial rewrite: Gemini packs one functionCall per
            // chunk, so dropping the chunk drops exactly the blocked call.)
            return Vec::new();
        }
        raw_bytes.to_vec()
    }

    // ─── Cohere streaming ──────────────────────────────────────────────

    /// Feed one Cohere Chat v2 streaming SSE event.
    ///
    /// Cohere v2 streams named SSE events:
    ///   - `tool-call-start`  — `{delta:{message:{tool_calls:{id,function:{name}}}}}`
    ///   - `tool-call-delta`  — `{delta:{message:{tool_calls:{function:{arguments}}}}}`
    ///   - `tool-call-end`    — close the current tool call → evaluate.
    ///   - everything else (content-delta, message-start/end, etc.) is forwarded.
    ///
    /// Cohere streams a single tool call at a time (no `index`), so we track the
    /// in-flight call as the sole entry in `pending`.
    fn feed_cohere(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        let event_name = event.event_type.as_deref().unwrap_or("");
        // Cohere may carry the type inside the JSON `type` field as well.
        let data: Value = serde_json::from_str(&event.data).unwrap_or(Value::Null);
        let json_type = data.get("type").and_then(|t| t.as_str()).unwrap_or("");
        let kind = if !event_name.is_empty() {
            event_name
        } else {
            json_type
        };

        match kind {
            "tool-call-start" => {
                let tc = data.pointer("/delta/message/tool_calls");
                let id = tc
                    .and_then(|t| t.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let name = tc
                    .and_then(|t| t.pointer("/function/name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                self.pending.push(PendingToolCall {
                    id,
                    name,
                    arguments_buf: String::new(),
                    index: self.pending.len(),
                    buffered_bytes: vec![raw_bytes.to_vec()],
                    block_type: String::new(),
                    chat_entries: Vec::new(),
                    name_conflict: None,
                });
                Vec::new()
            }
            "tool-call-delta" => {
                if let Some(args) = data
                    .pointer("/delta/message/tool_calls/function/arguments")
                    .and_then(|v| v.as_str())
                {
                    if let Some(pending) = self.pending.last_mut() {
                        pending.arguments_buf.push_str(args);
                        pending.buffered_bytes.push(raw_bytes.to_vec());
                        return Vec::new();
                    }
                }
                raw_bytes.to_vec()
            }
            "tool-call-end" => {
                if let Some(mut pending) = self.pending.pop() {
                    pending.buffered_bytes.push(raw_bytes.to_vec());
                    let tc = DetectedToolCall {
                        id: pending.id,
                        name: pending.name.clone(),
                        arguments: if pending.arguments_buf.is_empty() {
                            "{}".to_string()
                        } else {
                            pending.arguments_buf
                        },
                        provider: LlmProvider::CohereNative,
                        index: pending.index,
                    };
                    let (allowed, reason, resource, server_id, would_block, shell) =
                        self.evaluate_completed_with_shell(&tc, ctx);
                    self.completed.push(ToolCallDecision {
                        tool_call: tc,
                        allowed,
                        would_block,
                        reason,
                        resource,
                        server_id,
                        shell,
                    });
                    if allowed {
                        let mut out = Vec::new();
                        for buf in &pending.buffered_bytes {
                            out.extend_from_slice(buf);
                        }
                        return out;
                    }
                    self.rewrote_tool_use_to_text = true;
                    return Vec::new();
                }
                raw_bytes.to_vec()
            }
            _ => raw_bytes.to_vec(),
        }
    }

    // ─── OpenAI Responses-API streaming ────────────────────────────────

    /// Handle the Responses-API named-event SSE vocabulary
    /// (`/v1/responses`, used by Codex). Distinct from Chat-Completions:
    /// tool calls arrive as `response.output_item.added` (with a
    /// `function_call` / `mcp_call` item), accumulate arguments via
    /// `response.function_call_arguments.delta`, and finalize on
    /// `response.function_call_arguments.done` /
    /// `response.output_item.done`. Pending calls are keyed by `call_id`
    /// (fallback `id`), NOT by numeric index.
    ///
    /// While a function_call item is buffering, the raw bytes are held
    /// back. On finalize the SAME Gate-1/2/3 evaluation as the
    /// Chat-Completions path runs (`evaluate_completed`): allow ⇒ flush
    /// buffered bytes; block ⇒ drop them and emit a synthetic `message`
    /// item carrying the admin-block notice. All non-function_call events
    /// forward unchanged.
    fn feed_openai_responses(
        &mut self,
        event: &SseEvent,
        raw_bytes: &[u8],
        ctx: &EvalContext<'_>,
    ) -> Vec<u8> {
        let event_name = event.event_type.as_deref().unwrap_or("");
        let data: Value = serde_json::from_str(&event.data).unwrap_or(Value::Null);

        match event_name {
            "response.output_item.added" => {
                // The item lives under data.item (named-event shape) or
                // directly on data (flatter variant) — handle both.
                let item = data.get("item").unwrap_or(&data);
                let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if is_responses_tool_item(item_type) {
                    let id = responses_call_id(item);
                    // A re-announced id is a NEW call: never let an earlier
                    // decision for the same id stand in for evaluating it.
                    self.responses_decided.retain(|(d, _, _)| *d != id);
                    if let Some(item_id) = item.get("id").and_then(|v| v.as_str()) {
                        if item_id != id {
                            self.responses_aliases
                                .push((item_id.to_string(), id.clone()));
                        }
                    }
                    let name = item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    // Seed any arguments already present on the added item
                    // (`arguments` for function/mcp calls, `input` for
                    // custom tools such as Codex's code-mode `exec`).
                    let args = item
                        .get("arguments")
                        .or_else(|| item.get("input"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    tracing::debug!(tool_name = %name, "SSE tracker (responses): buffering function_call item");
                    self.pending.push(PendingToolCall {
                        id,
                        name,
                        arguments_buf: args,
                        index: 0,
                        buffered_bytes: vec![raw_bytes.to_vec()],
                        block_type: String::new(),
                        chat_entries: Vec::new(),
                        name_conflict: None,
                    });
                    return Vec::new(); // buffer, don't forward
                }
                raw_bytes.to_vec() // non-tool item, forward
            }

            "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                let id = self.responses_event_call_id(&data);
                if self.responses_denied(&id) {
                    return Vec::new();
                }
                if let Some(pending) = self.pending.iter_mut().find(|p| p.id == id) {
                    if let Some(delta) = data.get("delta").and_then(|d| d.as_str()) {
                        pending.arguments_buf.push_str(delta);
                    }
                    pending.buffered_bytes.push(raw_bytes.to_vec());
                    return Vec::new(); // buffer
                }
                // Orphan argument delta (no pending call): fail closed.
                Vec::new()
            }

            "response.function_call_arguments.done"
            | "response.custom_tool_call_input.done"
            | "response.output_item.done" => {
                // For .done events the call id may be on data directly or
                // under data.item — try both.
                let item = data.get("item").unwrap_or(&data);
                // Only finalize when this is a function_call/mcp_call item
                // (output_item.done also fires for message / reasoning items,
                // which we must forward unchanged).
                if event_name == "response.output_item.done" {
                    let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if !is_responses_tool_item(item_type) {
                        return raw_bytes.to_vec();
                    }
                }
                let id = {
                    let from_item = responses_call_id(item);
                    if !from_item.is_empty() {
                        from_item
                    } else {
                        self.responses_event_call_id(&data)
                    }
                };
                if !self.pending.iter().any(|p| p.id == id) {
                    if event_name != "response.output_item.done" {
                        // Argument/input `.done` with no pending call: the
                        // decided call already forwarded its own buffer, so
                        // anything else here is an orphan — fail closed.
                        return Vec::new();
                    }
                    let fp = responses_item_fingerprint(item);
                    let decided = self
                        .responses_decided_for(&id, &fp)
                        .or_else(|| self.responses_denied(&id).then_some(false));
                    let allowed = match decided {
                        Some(a) => a,
                        // Never announced by output_item.added: evaluate now.
                        None => self.evaluate_unseen_item(item, ctx),
                    };
                    if allowed {
                        return raw_bytes.to_vec();
                    }
                    if decided.is_some() {
                        // Trailing copy of an already-denied call.
                        return Vec::new();
                    }
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let reason = self.completed.last().and_then(|d| d.reason.clone());
                    return responses_message_notice_sse(&admin_block_notice(
                        name,
                        reason.as_deref(),
                    ));
                }
                if let Some(pos) = self.pending.iter().position(|p| p.id == id) {
                    let mut pending = self.pending.remove(pos);
                    pending.buffered_bytes.push(raw_bytes.to_vec());
                    if pending.arguments_buf.is_empty() {
                        // No deltas streamed: take the final input/arguments.
                        if let Some(full) = item
                            .get("arguments")
                            .or_else(|| item.get("input"))
                            .and_then(|v| v.as_str())
                        {
                            pending.arguments_buf = full.to_string();
                        }
                    }

                    let tc = DetectedToolCall {
                        id: pending.id.clone(),
                        name: pending.name.clone(),
                        arguments: pending.arguments_buf,
                        provider: LlmProvider::OpenAi,
                        index: pending.index,
                    };
                    let tool_name = tc.name.clone();
                    let (allowed, reason, resource, server_id, would_block, shell) =
                        self.evaluate_completed_with_shell(&tc, ctx);
                    self.responses_decided.push((
                        tc.id.clone(),
                        responses_fingerprint(&tc.name, &tc.arguments),
                        allowed,
                    ));
                    let block_reason = reason.clone();
                    self.completed.push(ToolCallDecision {
                        tool_call: tc,
                        allowed,
                        would_block,
                        reason,
                        resource,
                        server_id,
                        shell,
                    });
                    if allowed {
                        let mut output = Vec::new();
                        for buf in &pending.buffered_bytes {
                            output.extend_from_slice(buf);
                        }
                        return output;
                    } else {
                        // Drop the buffered function_call bytes; emit a
                        // synthetic message item carrying the notice so the
                        // agent transcript shows the denial (mirrors
                        // rewrite_openai_responses_api's InjectNotice tail).
                        let notice = admin_block_notice(&tool_name, block_reason.as_deref());
                        return responses_message_notice_sse(&notice);
                    }
                }
                raw_bytes.to_vec() // not tracking this id, forward
            }

            "response.completed" => {
                let mut output = self.flush(ctx);
                // Every tool item in the final summary must carry an ALLOW
                // for exactly that call; otherwise it is evaluated now.
                // Denied (or newly denied) items are stripped.
                let mut keep: Vec<bool> = Vec::new();
                if let Some(items) = data
                    .get("response")
                    .and_then(|r| r.get("output"))
                    .and_then(|o| o.as_array())
                {
                    for item in items {
                        let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if !is_responses_tool_item(item_type) {
                            keep.push(true);
                            continue;
                        }
                        let id = responses_call_id(item);
                        let fp = responses_item_fingerprint(item);
                        let allowed = match self
                            .responses_decided_for(&id, &fp)
                            .or_else(|| self.responses_denied(&id).then_some(false))
                        {
                            Some(a) => a,
                            None => self.evaluate_unseen_item(item, ctx),
                        };
                        keep.push(allowed);
                    }
                }
                output.extend_from_slice(&strip_items_from_completed(raw_bytes, &data, &keep));
                output
            }

            _ => raw_bytes.to_vec(), // all other events forward unchanged
        }
    }
}

/// Build a synthetic Anthropic SSE triple (content_block_start /
/// _delta / _stop) that injects a `text` block carrying `notice` at
/// `index`. Reuses the blocked tool_use block's index so the wire
/// stays well-formed.
fn anthropic_text_block_sse(index: usize, notice: &str) -> Vec<u8> {
    let start = serde_json::json!({
        "type": "content_block_start",
        "index": index,
        "content_block": {"type": "text", "text": ""}
    });
    let delta = serde_json::json!({
        "type": "content_block_delta",
        "index": index,
        "delta": {"type": "text_delta", "text": notice}
    });
    let stop = serde_json::json!({
        "type": "content_block_stop",
        "index": index
    });
    let mut out = Vec::new();
    out.extend_from_slice(b"event: content_block_start\ndata: ");
    out.extend_from_slice(start.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out.extend_from_slice(b"event: content_block_delta\ndata: ");
    out.extend_from_slice(delta.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out.extend_from_slice(b"event: content_block_stop\ndata: ");
    out.extend_from_slice(stop.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

/// BUG-1: re-emit one Anthropic SSE event with its `index` shifted down by
/// `dropped` (the number of content blocks dropped earlier in this message
/// without a replacement). `dropped == 0`, an event without an `index`, or an
/// unparseable event ⇒ the original bytes, unchanged.
fn reindex_anthropic_event(raw: &[u8], dropped: usize) -> Vec<u8> {
    if dropped == 0 {
        return raw.to_vec();
    }
    let text = String::from_utf8_lossy(raw);
    let Some(event) = parse_single_event(text.trim_end_matches(['\r', '\n'])) else {
        return raw.to_vec();
    };
    let Ok(mut data) = serde_json::from_str::<Value>(&event.data) else {
        return raw.to_vec();
    };
    let Some(index) = data.get("index").and_then(|i| i.as_u64()) else {
        return raw.to_vec();
    };
    data["index"] = Value::from(index.saturating_sub(dropped as u64));
    let mut out = Vec::with_capacity(raw.len());
    if let Some(name) = event.event_type.as_deref() {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"\n");
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(data.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

/// BUG-4: build one Chat-Completions chunk carrying ONLY `ce.entry`
/// (re-indexed to `new_index`) inside the original chunk envelope.
fn chat_tool_entry_sse(ce: &ChatToolEntry, new_index: usize) -> Vec<u8> {
    let mut entry = ce.entry.clone();
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("index".into(), Value::from(new_index as u64));
    }
    let mut chunk = match &ce.envelope {
        Value::Object(_) => ce.envelope.clone(),
        _ => Value::Object(serde_json::Map::new()),
    };
    if let Some(obj) = chunk.as_object_mut() {
        obj.insert(
            "choices".into(),
            serde_json::json!([{
                "index": ce.choice_index,
                "delta": {"tool_calls": [entry]},
                "finish_reason": Value::Null,
            }]),
        );
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(chunk.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

/// Build a synthetic Responses-API SSE pair
/// (`response.output_item.added` + `.done`) injecting a `message` item
/// whose `content[]` carries an `output_text` block with `notice` —
/// mirroring `rewrite_openai_responses_api`'s non-streaming notice.
fn responses_message_notice_sse(notice: &str) -> Vec<u8> {
    let item = serde_json::json!({
        "type": "message",
        "role": "assistant",
        "content": [{
            "type": "output_text",
            "text": notice,
        }],
    });
    let added = serde_json::json!({
        "type": "response.output_item.added",
        "item": item,
    });
    let done = serde_json::json!({
        "type": "response.output_item.done",
        "item": item,
    });
    let mut out = Vec::new();
    out.extend_from_slice(b"event: response.output_item.added\ndata: ");
    out.extend_from_slice(added.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out.extend_from_slice(b"event: response.output_item.done\ndata: ");
    out.extend_from_slice(done.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

/// Whether a (possibly edited) Chat-Completions chunk still carries anything
/// worth forwarding: usage, a non-null finish_reason, a non-null delta field,
/// or more than one choice.
fn chat_chunk_has_content(data: &Value) -> bool {
    if data.get("usage").is_some_and(|u| !u.is_null()) {
        return true;
    }
    let Some(choices) = data.get("choices").and_then(|c| c.as_array()) else {
        // Not a choices chunk at all — forward it unchanged.
        return true;
    };
    choices.len() > 1
        || choices.iter().any(|c| {
            c.get("finish_reason").is_some_and(|f| !f.is_null())
                || c.get("delta")
                    .and_then(|d| d.as_object())
                    .is_some_and(|d| d.values().any(|v| !v.is_null()))
        })
}

/// Extract the correlation key for a Responses-API function_call:
/// `call_id` preferred, falling back to `id`.
/// Responses API output item types that are tool invocations.
fn is_responses_tool_item(item_type: &str) -> bool {
    matches!(
        item_type,
        "function_call" | "mcp_call" | "custom_tool_call" | "local_shell_call"
    )
}

impl StreamingToolCallTracker {
    /// Call id for a Responses delta/done event: `call_id`/`id` directly, or
    /// the `item_id` mapped back to the call id recorded at `output_item.added`.
    fn responses_event_call_id(&self, data: &Value) -> String {
        let direct = responses_call_id(data);
        if !direct.is_empty() {
            return direct;
        }
        let item_id = data.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
        self.responses_aliases
            .iter()
            .find(|(alias, _)| alias == item_id)
            .map(|(_, call)| call.clone())
            .unwrap_or_else(|| item_id.to_string())
    }

    /// Evaluate a tool item that was never buffered (no `output_item.added`)
    /// and record the decision. Returns whether it is allowed.
    fn evaluate_unseen_item(&mut self, item: &Value, ctx: &EvalContext<'_>) -> bool {
        let tc = DetectedToolCall {
            id: responses_call_id(item),
            name: item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            arguments: item
                .get("arguments")
                .or_else(|| item.get("input"))
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default(),
            provider: LlmProvider::OpenAi,
            index: 0,
        };
        let (allowed, reason, resource, server_id, would_block, shell) =
            self.evaluate_completed_with_shell(&tc, ctx);
        self.responses_decided.push((
            tc.id.clone(),
            responses_fingerprint(&tc.name, &tc.arguments),
            allowed,
        ));
        self.completed.push(ToolCallDecision {
            tool_call: tc,
            allowed,
            would_block,
            reason,
            resource,
            server_id,
            shell,
        });
        allowed
    }

    /// Every event for a denied (non-empty) id is dropped.
    fn responses_denied(&self, id: &str) -> bool {
        !id.is_empty()
            && self
                .responses_decided
                .iter()
                .any(|(d, _, allowed)| d == id && !allowed)
    }

    /// The decision for exactly this call (same id AND fingerprint).
    fn responses_decided_for(&self, id: &str, fp: &str) -> Option<bool> {
        self.responses_decided
            .iter()
            .rev()
            .find(|(d, f, _)| d == id && f == fp)
            .map(|(_, _, allowed)| *allowed)
    }
}

/// Fingerprint of an evaluated call: tool name + arguments.
fn responses_fingerprint(name: &str, arguments: &str) -> String {
    format!("{name}\u{0}{arguments}")
}

/// Fingerprint of a Responses tool item (name + `arguments`/`input`).
fn responses_item_fingerprint(item: &Value) -> String {
    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = item
        .get("arguments")
        .or_else(|| item.get("input"))
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string())
        })
        .unwrap_or_default();
    responses_fingerprint(name, &args)
}

/// Rebuild a `response.completed` event keeping only `keep[i]` output items.
fn strip_items_from_completed(raw: &[u8], data: &Value, keep: &[bool]) -> Vec<u8> {
    if keep.iter().all(|k| *k) {
        return raw.to_vec();
    }
    let mut data = data.clone();
    let Some(output) = data
        .get_mut("response")
        .and_then(|r| r.get_mut("output"))
        .and_then(|o| o.as_array_mut())
    else {
        return raw.to_vec();
    };
    let mut i = 0usize;
    output.retain(|_| {
        let k = keep.get(i).copied().unwrap_or(false);
        i += 1;
        k
    });
    let mut out = b"event: response.completed\ndata: ".to_vec();
    out.extend_from_slice(data.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

fn responses_call_id(v: &Value) -> String {
    v.get("call_id")
        .or_else(|| v.get("id"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::EvalContext;
    use serde_json::json;

    fn test_ctx(declared: &[&str]) -> (Vec<String>, EvalContext<'static>) {
        let declared_tools: Vec<String> = declared.iter().map(|s| s.to_string()).collect();
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            // Safety: we return the owned vec alongside the ctx
            declared_tools: unsafe { &*(declared_tools.as_slice() as *const [String]) },
            trust_level: "medium",
            // Default Inherit so the existing SSE tests assert the exact legacy
            // fence behavior; posture-specific tests build their own ctx.
            posture: GovernancePosture::Inherit,
        };
        (declared_tools, ctx)
    }

    // ─── SseParser ─────────────────────────────────────────────────────

    #[test]
    fn parse_single_event() {
        let mut parser = SseParser::new();
        let events = parser.feed(b"event: message_start\ndata: {\"type\":\"message_start\"}\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.event_type.as_deref(), Some("message_start"));
        assert!(events[0].0.data.contains("message_start"));
    }

    #[test]
    fn parse_multiple_events() {
        let mut parser = SseParser::new();
        let input = b"data: hello\n\ndata: world\n\n";
        let events = parser.feed(input);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0.data, "hello");
        assert_eq!(events[1].0.data, "world");
    }

    #[test]
    fn parse_partial_feed() {
        let mut parser = SseParser::new();
        let events1 = parser.feed(b"event: content_block_start\ndata: {\"type\":");
        assert_eq!(events1.len(), 0); // incomplete

        let events2 = parser.feed(b"\"content_block_start\"}\n\n");
        assert_eq!(events2.len(), 1);
        assert_eq!(
            events2[0].0.event_type.as_deref(),
            Some("content_block_start")
        );
    }

    #[test]
    fn parse_openai_done() {
        let mut parser = SseParser::new();
        let events = parser.feed(b"data: [DONE]\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.data, "[DONE]");
    }

    #[test]
    fn parse_comment_lines() {
        let mut parser = SseParser::new();
        let events = parser.feed(b": keep-alive\ndata: test\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.data, "test");
    }

    #[test]
    fn parse_comment_only_event_is_surfaced_and_forwarded_verbatim() {
        let mut parser = SseParser::new();
        let events = parser.feed(b": OPENROUTER PROCESSING\n\ndata: x\n\n");
        assert_eq!(events.len(), 2);
        assert!(events[0].0.event_type.is_none() && events[0].0.data.is_empty());
        assert_eq!(events[0].1, b": OPENROUTER PROCESSING\n\n");
        let (_d, ctx) = test_ctx(&[]);
        for provider in [
            LlmProvider::OpenAi,
            LlmProvider::Anthropic,
            LlmProvider::GeminiNative,
            LlmProvider::CohereNative,
        ] {
            let mut tracker = StreamingToolCallTracker::new(provider);
            let out = tracker.feed_event(&events[0].0, &events[0].1, &ctx);
            assert_eq!(out, b": OPENROUTER PROCESSING\n\n", "{provider:?}");
        }
    }

    // ─── Anthropic streaming tracker ───────────────────────────────────

    #[test]
    fn anthropic_text_block_forwarded() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        let event = SseEvent {
            event_type: Some("content_block_start".into()),
            data: json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}).to_string(),
        };
        let raw = b"event: content_block_start\ndata: ...\n\n";
        let output = tracker.feed_event(&event, raw, &ctx);
        assert!(!output.is_empty()); // text blocks forwarded immediately
    }

    #[test]
    fn anthropic_allowed_tool_call_flushed() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        // content_block_start (tool_use)
        let start = SseEvent {
            event_type: Some("content_block_start".into()),
            data: json!({
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "toolu_01", "name": "get_weather"}
            })
            .to_string(),
        };
        let out = tracker.feed_event(&start, b"START\n\n", &ctx);
        assert!(out.is_empty()); // buffered

        // content_block_delta
        let delta = SseEvent {
            event_type: Some("content_block_delta".into()),
            data: json!({
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "{\"location\":\"SF\"}"}
            })
            .to_string(),
        };
        let out = tracker.feed_event(&delta, b"DELTA\n\n", &ctx);
        assert!(out.is_empty()); // buffered

        // content_block_stop
        let stop = SseEvent {
            event_type: Some("content_block_stop".into()),
            data: json!({"type": "content_block_stop", "index": 1}).to_string(),
        };
        let out = tracker.feed_event(&stop, b"STOP\n\n", &ctx);
        assert!(!out.is_empty()); // flushed because allowed

        assert_eq!(tracker.completed.len(), 1);
        assert!(tracker.completed[0].allowed);
    }

    /// Streaming Anthropic block now emits a VISIBLE notice (the synthetic
    /// content_block_start/delta/stop text triple) instead of silently
    /// dropping the buffered bytes. The tool name + arguments must NOT
    /// reach the client; the admin-block notice MUST.
    #[test]
    fn anthropic_blocked_tool_call_emits_notice() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        let start = SseEvent {
            event_type: Some("content_block_start".into()),
            data: json!({
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "toolu_01", "name": "delete_db"}
            })
            .to_string(),
        };
        tracker.feed_event(&start, b"START\n\n", &ctx);

        let delta = SseEvent {
            event_type: Some("content_block_delta".into()),
            data: json!({
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "{}"}
            })
            .to_string(),
        };
        tracker.feed_event(&delta, b"DELTA\n\n", &ctx);

        let stop = SseEvent {
            event_type: Some("content_block_stop".into()),
            data: json!({"type": "content_block_stop", "index": 1}).to_string(),
        };
        let out = tracker.feed_event(&stop, b"STOP\n\n", &ctx);
        let out_str = String::from_utf8(out).expect("utf8");

        // Visible notice emitted, original tool bytes NOT.
        assert!(
            out_str.contains("Administrator policy block"),
            "notice must be emitted: {out_str}"
        );
        assert!(
            out_str.contains("content_block_start") && out_str.contains("text_delta"),
            "notice must be a synthetic text block: {out_str}"
        );
        // The original tool_use envelope (id, block type) must NOT reach
        // the client — only the synthetic text notice does. (The notice
        // text legitimately names the blocked tool, so we check the
        // tool_use id + type rather than the bare name.)
        assert!(
            !out_str.contains("toolu_01") && !out_str.contains("tool_use"),
            "blocked tool_use envelope must not leak: {out_str}"
        );
        // The notice reuses the blocked block's index (1).
        assert!(
            out_str.contains("\"index\":1"),
            "notice must reuse the blocked block's index: {out_str}"
        );

        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
    }

    #[test]
    fn anthropic_blocked_tool_use_rewrites_message_delta_stop_reason() {
        // After a Gate-1 or Gate-2 block, the tracker sets rewrote_tool_use_to_text.
        // The next message_delta event with stop_reason "tool_use" must be rewritten
        // to "end_turn" so clients don't error on a tool_use stop without a tool block.
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        // Feed a denied tool call (Gate 1 — undeclared)
        let start = SseEvent {
            event_type: Some("content_block_start".into()),
            data: json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "toolu_01", "name": "delete_db"}
            })
            .to_string(),
        };
        tracker.feed_event(&start, b"S\n\n", &ctx);
        let stop = SseEvent {
            event_type: Some("content_block_stop".into()),
            data: json!({"type": "content_block_stop", "index": 0}).to_string(),
        };
        let blocked = tracker.feed_event(&stop, b"STOP\n\n", &ctx);
        // OPEN-27 visible block-notice: a blocked tool_use no longer drops
        // silently. The original tool_use frames are discarded (so the tool
        // id / arguments never leak) and a synthetic TEXT block carrying the
        // admin-block notice is injected in their place — so `feed_event`
        // returns the notice bytes (non-empty), not nothing.
        let blocked_str = std::str::from_utf8(&blocked).unwrap();
        assert!(
            blocked_str.contains("Administrator policy block")
                && blocked_str.contains("text_delta"),
            "blocked tool_use must emit a visible block-notice text block; got: {blocked_str}"
        );
        assert!(
            !blocked_str.contains("toolu_01"),
            "the blocked tool_use id must not leak in the notice; got: {blocked_str}"
        );
        assert!(tracker.rewrote_tool_use_to_text);

        // Now feed a message_delta with stop_reason "tool_use" — must be rewritten.
        let msg_delta = SseEvent {
            event_type: Some("message_delta".into()),
            data: json!({
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use", "stop_sequence": null},
                "usage": {"output_tokens": 10}
            })
            .to_string(),
        };
        let out = tracker.feed_event(&msg_delta, b"event: message_delta\ndata: ...\n\n", &ctx);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(
            out_str.contains("\"end_turn\""),
            "message_delta stop_reason must be rewritten to end_turn; got: {out_str}"
        );
        assert!(
            !out_str.contains("\"tool_use\""),
            "original tool_use stop_reason must be removed; got: {out_str}"
        );
    }

    // ─── OpenAI streaming tracker ──────────────────────────────────────

    #[test]
    fn openai_allowed_tool_call() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        // First chunk with id + name
        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                        "function": {"name": "get_weather", "arguments": ""}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        let out = tracker.feed_event(&e1, b"data: ...\n\n", &ctx);
        assert!(out.is_empty()); // buffering

        // Argument chunk
        let e2 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "function": {"arguments": "{\"loc\":\"SF\"}"}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        let out = tracker.feed_event(&e2, b"data: ...\n\n", &ctx);
        assert!(out.is_empty()); // still buffering

        // [DONE]
        let done = SseEvent {
            event_type: None,
            data: "[DONE]".to_string(),
        };
        let out = tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx);
        assert!(!out.is_empty()); // flushed

        assert_eq!(tracker.completed.len(), 1);
        assert!(tracker.completed[0].allowed);
    }

    /// Final review: legacy streaming `delta.function_call` is never
    /// evaluated, so it is dropped (fail-closed), recorded as a deny, and the
    /// `finish_reason: "function_call"` chunk is rewritten to `stop` — even
    /// when the function name is declared/allowed.
    #[test]
    fn openai_legacy_streaming_function_call_dropped_and_denied() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let mut out = Vec::new();
        for data in [
            json!({"choices": [{"index": 0, "delta": {"role": "assistant",
                "function_call": {"name": "get_weather", "arguments": ""}}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {
                "function_call": {"arguments": "{\"loc\":\"SF\"}"}}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "function_call"}]}),
        ] {
            let ev = SseEvent {
                event_type: None,
                data: data.to_string(),
            };
            out.extend(tracker.feed_event(&ev, b"data: RAW\n\n", &ctx));
        }
        let done = SseEvent {
            event_type: None,
            data: "[DONE]".to_string(),
        };
        out.extend(tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx));
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("function_call"), "legacy call leaked: {s}");
        assert!(!s.contains("RAW"), "raw chunk forwarded: {s}");
        assert!(s.contains("\"finish_reason\":\"stop\""), "{s}");
        assert!(
            s.contains("\"role\":\"assistant\""),
            "role residual kept: {s}"
        );
        assert_eq!(tracker.completed.len(), 1, "one audit deny");
        assert!(!tracker.completed[0].allowed);
        assert_eq!(tracker.completed[0].tool_call.name, "get_weather");
    }

    /// Final review: a chunk that fails JSON parsing but mentions a tool
    /// call is dropped instead of being forwarded verbatim.
    #[test]
    fn openai_unparseable_tool_chunk_dropped() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        for data in [
            r#"{"choices":[{"delta":{"tool_calls":[{"id":"call_1""#,
            r#"{"choices":[{"delta":{"function_call":{"name":"x"}"#,
        ] {
            let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
            let ev = SseEvent {
                event_type: None,
                data: data.to_string(),
            };
            assert!(
                tracker.feed_event(&ev, b"data: RAW\n\n", &ctx).is_empty(),
                "{data}"
            );
        }
        // Unparseable text without tool markers is still forwarded.
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let ev = SseEvent {
            event_type: None,
            data: ": keep-alive".to_string(),
        };
        assert_eq!(tracker.feed_event(&ev, b"RAW", &ctx), b"RAW".to_vec());
    }

    #[test]
    fn openai_blocked_tool_call() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                        "function": {"name": "delete_db", "arguments": ""}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        tracker.feed_event(&e1, b"data: ...\n\n", &ctx);

        let done = SseEvent {
            event_type: None,
            data: "[DONE]".to_string(),
        };
        let out = tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx);
        // Only [DONE] marker should be in output, not the tool call bytes
        assert!(out.ends_with(b"data: [DONE]\n\n"));

        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
    }

    /// Regression guard: when ALL OpenAI tool_calls are blocked, the
    /// upstream `finish_reason: "tool_calls"` chunk must be REWRITTEN to
    /// `finish_reason: "stop"` (not dropped). LibreChat / openai-node
    /// parsers treat the stream as "still in progress" until they see a
    /// terminal finish_reason chunk, even if `[DONE]` arrives — so
    /// dropping it strands the client UI in the loading state.
    /// Diagnosed empirically against LibreChat → grid.ai.juspay.net 2026-04-29.
    #[test]
    fn openai_blocked_tool_calls_rewrites_finish_reason_to_stop() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // firecrawl_scrape NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        // Tool-call delta — buffered and ultimately blocked.
        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_x", "type": "function",
                        "function": {"name": "firecrawl_scrape", "arguments": ""}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        tracker.feed_event(&e1, b"data: tc\n\n", &ctx);

        // The upstream finish chunk says tool_calls. With all tools
        // blocked, the filter must rewrite it to "stop" rather than drop.
        let finish_data = json!({
            "choices": [{"index": 0, "finish_reason": "tool_calls"}]
        })
        .to_string();
        let finish_raw = format!("data: {finish_data}\n\n");
        let finish_event = SseEvent {
            event_type: None,
            data: finish_data,
        };
        let out = tracker.feed_event(&finish_event, finish_raw.as_bytes(), &ctx);

        let out_str = String::from_utf8(out).expect("utf8 output");
        assert!(
            out_str.contains("\"finish_reason\":\"stop\""),
            "expected finish_reason rewritten to 'stop', got: {out_str}",
        );
        assert!(
            !out_str.contains("\"finish_reason\":\"tool_calls\""),
            "tool_calls finish_reason must not survive when all tools blocked: {out_str}",
        );
        // The buffered tool-call delta bytes themselves must NOT be
        // emitted (still blocked) — only the rewritten finish chunk.
        assert!(
            !out_str.contains("data: tc"),
            "blocked tool-call deltas must not be flushed: {out_str}",
        );
    }

    /// Regression guard for the wire-shape that broke LibreChat → JuspayGrid
    /// 2026-04-29. Real OpenAI streaming sends the terminal chunk as
    /// `{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`
    /// — `delta` is present but EMPTY. The earlier code only triggered the
    /// flush when `delta` was absent, so this shape forwarded the finish
    /// chunk verbatim BEFORE flushing the buffered tool_call deltas,
    /// breaking wire order. This test pins the fix: the finish chunk
    /// must trigger flush regardless of whether `delta` is `{}` or absent.
    #[test]
    fn openai_finish_with_empty_delta_triggers_flush() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        // Tool-call delta — buffered.
        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_x", "type": "function",
                        "function": {"name": "delete_db", "arguments": ""}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        tracker.feed_event(&e1, b"data: tc\n\n", &ctx);

        // Real OpenAI terminal: delta:{}, finish_reason:tool_calls.
        let finish_data = json!({
            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
        })
        .to_string();
        let finish_raw = format!("data: {finish_data}\n\n");
        let finish_event = SseEvent {
            event_type: None,
            data: finish_data,
        };
        let out = tracker.feed_event(&finish_event, finish_raw.as_bytes(), &ctx);

        // Tool was blocked → finish must rewrite to "stop".
        let out_str = String::from_utf8(out).expect("utf8");
        assert!(
            out_str.contains("\"finish_reason\":\"stop\""),
            "delta:{{}} finish chunk must trigger flush + rewrite when all tools blocked, got: {out_str}",
        );
        // The tracker MUST have evaluated the pending tool call now (not
        // deferred to [DONE]). If it didn't, the buffered deltas would
        // arrive AFTER finish on the wire — exactly the LibreChat hang we
        // fixed.
        assert_eq!(
            tracker.completed.len(),
            1,
            "tool call must be evaluated by finish event, not deferred to [DONE]",
        );
        assert!(!tracker.completed[0].allowed);
    }

    /// Regression guard for the inverse: when at least one tool call
    /// IS allowed, the original finish_reason: "tool_calls" must be
    /// preserved so the client knows to dispatch the surviving tools.
    #[test]
    fn openai_partially_allowed_tool_calls_keep_finish_reason_tool_calls() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // get_weather IS declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_y", "type": "function",
                        "function": {"name": "get_weather", "arguments": "{}"}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        tracker.feed_event(&e1, b"data: tc\n\n", &ctx);

        let finish_data = json!({
            "choices": [{"index": 0, "finish_reason": "tool_calls"}]
        })
        .to_string();
        let finish_raw = format!("data: {finish_data}\n\n");
        let finish_event = SseEvent {
            event_type: None,
            data: finish_data,
        };
        let out = tracker.feed_event(&finish_event, finish_raw.as_bytes(), &ctx);

        let out_str = String::from_utf8(out).expect("utf8 output");
        assert!(
            out_str.contains("\"finish_reason\":\"tool_calls\""),
            "allowed tool calls must keep tool_calls finish reason: {out_str}",
        );
    }

    #[test]
    fn openai_text_forwarded() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let e = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {"content": "Hello"}, "finish_reason": null}]
            })
            .to_string(),
        };
        let out = tracker.feed_event(&e, b"data: ...\n\n", &ctx);
        assert!(!out.is_empty()); // text forwarded immediately
    }

    #[test]
    fn utf8_split_across_deltas_handled() {
        // Anthropic's `input_json_delta.partial_json` CAN split a
        // multi-byte UTF-8 sequence across two deltas (character-level,
        // per the API). Concatenation on the Rust String side is safe
        // because `push_str` takes `&str` — the tracker's accumulator
        // only sees valid UTF-8 substrings that serde already parsed.
        // This test confirms the happy-path reassembly stays
        // byte-for-byte stable.
        let (_declared, ctx) = test_ctx(&["bash"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        let start = SseEvent {
            event_type: Some("content_block_start".into()),
            data: json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "toolu_u8", "name": "bash"}
            })
            .to_string(),
        };
        tracker.feed_event(&start, b"S\n\n", &ctx);

        // "あ" is 3 UTF-8 bytes. Anthropic won't split WITHIN the 3-byte
        // sequence in `partial_json` (the JSON stream itself is
        // pre-decoded text), but we DO see the character arriving in a
        // distinct delta from the surrounding JSON structure. Assert
        // that concat works and the buffer sees the full sequence.
        for chunk in &[r#"{"msg":""#, "あ", r#""}"#] {
            let d = SseEvent {
                event_type: Some("content_block_delta".into()),
                data: json!({
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "input_json_delta", "partial_json": chunk}
                })
                .to_string(),
            };
            tracker.feed_event(&d, b"d\n\n", &ctx);
        }

        let stop = SseEvent {
            event_type: Some("content_block_stop".into()),
            data: json!({"type": "content_block_stop", "index": 0}).to_string(),
        };
        tracker.feed_event(&stop, b"STOP\n\n", &ctx);

        assert!(tracker.completed[0].allowed);
        assert_eq!(tracker.completed[0].tool_call.arguments, r#"{"msg":"あ"}"#);
    }

    // ─── Gemini streaming tracker ──────────────────────────────────────

    fn gemini_chunk(name: &str, args: serde_json::Value) -> SseEvent {
        SseEvent {
            event_type: None,
            data: json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [
                        {"functionCall": {"name": name, "args": args}}
                    ]}
                }]
            })
            .to_string(),
        }
    }

    #[test]
    fn gemini_allowed_function_call_forwarded() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::GeminiNative);
        let chunk = gemini_chunk("get_weather", json!({"city": "SF"}));
        let raw = b"data: GEMINI\n\n";
        let out = tracker.feed_event(&chunk, raw, &ctx);
        // Allowed → forwarded verbatim.
        assert_eq!(out, raw.to_vec());
        assert_eq!(tracker.completed.len(), 1);
        assert!(tracker.completed[0].allowed);
    }

    #[test]
    fn gemini_blocked_function_call_dropped() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::GeminiNative);
        let chunk = gemini_chunk("delete_db", json!({}));
        let raw = b"data: {\"functionCall\":\"delete_db\"}\n\n";
        let out = tracker.feed_event(&chunk, raw, &ctx);
        // Gate-1 block → chunk dropped, blocked call NOT passed verbatim.
        assert!(out.is_empty());
        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
        assert!(tracker.rewrote_tool_use_to_text);
    }

    #[test]
    fn gemini_gate2_cedar_blocks_function_call() {
        let (_declared, ctx) = test_ctx(&["transfer_funds"]); // declared → Gate-1 passes
                                                              // Gate-2 Cedar closure denies transfer_funds.
        let cedar: StreamingCedarCheck = std::sync::Arc::new(|name: &str, _args: &str| {
            crate::ToolCallVerdict::plain(name != "transfer_funds")
        });
        let mut tracker =
            StreamingToolCallTracker::new(LlmProvider::GeminiNative).with_cedar_check(cedar);
        let chunk = gemini_chunk("transfer_funds", json!({"amount": 9999}));
        let out = tracker.feed_event(&chunk, b"data: GEMINI\n\n", &ctx);
        // Gate-2 deny → dropped; blocked call not forwarded.
        assert!(out.is_empty());
        assert!(!tracker.completed[0].allowed);
        assert!(tracker.completed[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("not authorized"));
    }

    #[test]
    fn gemini_text_chunk_forwarded() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::GeminiNative);
        let chunk = SseEvent {
            event_type: None,
            data: json!({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "hi"}]}}]
            })
            .to_string(),
        };
        let raw = b"data: TEXT\n\n";
        let out = tracker.feed_event(&chunk, raw, &ctx);
        assert_eq!(out, raw.to_vec()); // text chunk forwarded, no tool call
        assert!(tracker.completed.is_empty());
    }

    // ─── Cohere streaming tracker ──────────────────────────────────────

    fn cohere_start(id: &str, name: &str) -> SseEvent {
        SseEvent {
            event_type: Some("tool-call-start".into()),
            data: json!({
                "type": "tool-call-start",
                "delta": {"message": {"tool_calls": {
                    "id": id, "type": "function", "function": {"name": name, "arguments": ""}
                }}}
            })
            .to_string(),
        }
    }

    fn cohere_delta(args: &str) -> SseEvent {
        SseEvent {
            event_type: Some("tool-call-delta".into()),
            data: json!({
                "type": "tool-call-delta",
                "delta": {"message": {"tool_calls": {"function": {"arguments": args}}}}
            })
            .to_string(),
        }
    }

    fn cohere_end() -> SseEvent {
        SseEvent {
            event_type: Some("tool-call-end".into()),
            data: json!({"type": "tool-call-end"}).to_string(),
        }
    }

    #[test]
    fn cohere_allowed_tool_call_flushed() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::CohereNative);
        assert!(tracker
            .feed_event(&cohere_start("call_1", "get_weather"), b"START\n\n", &ctx)
            .is_empty());
        assert!(tracker
            .feed_event(&cohere_delta("{\"city\":\"SF\"}"), b"DELTA\n\n", &ctx)
            .is_empty());
        let out = tracker.feed_event(&cohere_end(), b"END\n\n", &ctx);
        assert!(!out.is_empty()); // flushed because allowed
        assert_eq!(tracker.completed.len(), 1);
        assert!(tracker.completed[0].allowed);
    }

    #[test]
    fn cohere_blocked_tool_call_discarded() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::CohereNative);
        tracker.feed_event(&cohere_start("call_1", "delete_db"), b"START\n\n", &ctx);
        tracker.feed_event(&cohere_delta("{}"), b"DELTA\n\n", &ctx);
        let out = tracker.feed_event(&cohere_end(), b"END\n\n", &ctx);
        // Gate-1 block → buffered bytes dropped; blocked call not forwarded.
        assert!(out.is_empty());
        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
        assert!(tracker.rewrote_tool_use_to_text);
    }

    // ─── OpenAI Responses-API streaming tracker ────────────────────────

    /// Codex code mode: a `custom_tool_call` named `exec` whose input streams
    /// via `response.custom_tool_call_input.delta` keyed by `item_id`. A deny
    /// must drop the item, the input deltas, the trailing
    /// `response.output_item.done` AND the item inside `response.completed`
    /// — otherwise the client still executes it (found live, 2026-10-06).
    #[test]
    fn responses_custom_tool_call_denied_everywhere() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // exec NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let ev = |name: &str, data: serde_json::Value| SseEvent {
            event_type: Some(name.into()),
            data: data.to_string(),
        };
        let item = json!({"type": "custom_tool_call", "id": "ctc_1", "call_id": "call_9",
                          "name": "exec", "input": ""});
        let out = tracker.feed_event(
            &ev("response.output_item.added", json!({"item": item})),
            b"ADDED",
            &ctx,
        );
        assert!(out.is_empty(), "custom tool item must be buffered");
        let out = tracker.feed_event(
            &ev(
                "response.custom_tool_call_input.delta",
                json!({"item_id": "ctc_1", "delta": "tools.exec_command({cmd:\"rm -rf /\"})"}),
            ),
            b"DELTA",
            &ctx,
        );
        assert!(
            out.is_empty(),
            "input delta keyed by item_id must be buffered"
        );
        let out = tracker.feed_event(
            &ev(
                "response.custom_tool_call_input.done",
                json!({"item_id": "ctc_1", "input": "tools.exec_command({cmd:\"rm -rf /\"})"}),
            ),
            b"INPUT_DONE",
            &ctx,
        );
        let notice = String::from_utf8(out).unwrap();
        assert!(notice.contains("Administrator policy block"), "{notice}");
        assert!(
            !notice.contains("rm -rf"),
            "denied input must not leak: {notice}"
        );
        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
        assert_eq!(tracker.completed[0].tool_call.name, "exec");

        let full = json!({"type": "custom_tool_call", "id": "ctc_1", "call_id": "call_9",
                          "name": "exec", "input": "tools.exec_command({cmd:\"rm -rf /\"})"});
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": full})),
            b"ITEM_DONE",
            &ctx,
        );
        assert!(
            out.is_empty(),
            "trailing output_item.done of a denied call must be dropped"
        );

        let completed = json!({"response": {"output": [
            full,
            {"type": "message", "id": "msg_1", "content": [{"type": "output_text", "text": "hi"}]}
        ]}});
        let out = tracker.feed_event(
            &ev("response.completed", completed),
            b"event: response.completed\ndata: ORIGINAL\n\n",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("rm -rf") && !out.contains("custom_tool_call"),
            "{out}"
        );
        assert!(out.contains("msg_1"), "non-denied items stay: {out}");
    }

    /// Review follow-up: a re-used call id and tool items never announced by
    /// `output_item.added` must still be evaluated, never forwarded raw.
    #[test]
    fn responses_unannounced_and_reused_ids_are_evaluated() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let ev = |name: &str, data: serde_json::Value| SseEvent {
            event_type: Some(name.into()),
            data: data.to_string(),
        };
        let ok = json!({"type": "function_call", "call_id": "c1", "name": "get_weather", "arguments": "{}"});
        tracker.feed_event(
            &ev("response.output_item.added", json!({"item": ok})),
            b"A1",
            &ctx,
        );
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": ok})),
            b"D1",
            &ctx,
        );
        assert!(!out.is_empty(), "allowed call forwards");
        let bad = json!({"type": "function_call", "call_id": "c1", "name": "delete_db", "arguments": "{\"x\":\"prod\"}"});
        tracker.feed_event(
            &ev("response.output_item.added", json!({"item": bad})),
            b"A2",
            &ctx,
        );
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": bad})),
            b"RAW_BAD",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("RAW_BAD") && out.contains("Administrator policy block"),
            "{out}"
        );
        let sneaky =
            json!({"type": "custom_tool_call", "call_id": "c2", "name": "exec", "input": "x"});
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": sneaky})),
            b"RAW_SNEAKY",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("RAW_SNEAKY") && out.contains("Administrator policy block"),
            "{out}"
        );
        let only_final = json!({"type": "function_call", "call_id": "c3", "name": "delete_db", "arguments": "{}"});
        let out = tracker.feed_event(
            &ev(
                "response.completed",
                json!({"response": {"output": [only_final]}}),
            ),
            b"event: response.completed\ndata: ORIGINAL\n\n",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("ORIGINAL") && !out.contains("delete_db"),
            "{out}"
        );
    }

    /// Review follow-up 2: decisions are bound to the exact call (id + name +
    /// arguments). Id-less calls, an allowed id whose arguments change in the
    /// final summary, and orphan argument events never ride an earlier ALLOW.
    #[test]
    fn responses_allow_is_bound_to_the_exact_call() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let ev = |name: &str, data: serde_json::Value| SseEvent {
            event_type: Some(name.into()),
            data: data.to_string(),
        };
        // Allowed call WITHOUT an id.
        let ok = json!({"type": "function_call", "name": "get_weather", "arguments": "{}"});
        tracker.feed_event(
            &ev("response.output_item.added", json!({"item": ok})),
            b"A",
            &ctx,
        );
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": ok})),
            b"OK_DONE",
            &ctx,
        );
        assert!(!out.is_empty());
        // A different id-less call at output_item.done must not reuse that ALLOW.
        let bad = json!({"type": "function_call", "name": "delete_db", "arguments": "{}"});
        let out = tracker.feed_event(
            &ev("response.output_item.done", json!({"item": bad})),
            b"RAW_BAD",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(
            !out.contains("RAW_BAD") && out.contains("Administrator policy block"),
            "{out}"
        );
        // Orphan argument events are dropped.
        let out = tracker.feed_event(
            &ev(
                "response.function_call_arguments.delta",
                json!({"call_id": "zz", "delta": "x"}),
            ),
            b"ORPHAN_DELTA",
            &ctx,
        );
        assert!(out.is_empty());
        let out = tracker.feed_event(
            &ev(
                "response.function_call_arguments.done",
                json!({"call_id": "zz", "arguments": "x"}),
            ),
            b"ORPHAN_DONE",
            &ctx,
        );
        assert!(out.is_empty());
        // Allowed id c9 whose arguments differ in response.completed: re-evaluated.
        let c9 = json!({"type": "function_call", "call_id": "c9", "name": "get_weather", "arguments": "{}"});
        tracker.feed_event(
            &ev("response.output_item.added", json!({"item": c9})),
            b"A9",
            &ctx,
        );
        tracker.feed_event(
            &ev("response.output_item.done", json!({"item": c9})),
            b"D9",
            &ctx,
        );
        let swapped = json!({"type": "function_call", "call_id": "c9", "name": "delete_db", "arguments": "{}"});
        let out = tracker.feed_event(
            &ev(
                "response.completed",
                json!({"response": {"output": [swapped, c9]}}),
            ),
            b"event: response.completed\ndata: ORIGINAL\n\n",
            &ctx,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("delete_db"), "{out}");
    }

    /// (1) A Responses-API stream invoking a tool NOT in declared_tools
    /// must be blocked: the function_call bytes are dropped, a notice is
    /// emitted, and the tracker records the call as not-allowed.
    #[test]
    fn responses_api_blocked_tool_drops_bytes_emits_notice() {
        let (_declared, ctx) = test_ctx(&["get_weather"]); // delete_db NOT declared
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let added = SseEvent {
            event_type: Some("response.output_item.added".into()),
            data: json!({
                "type": "response.output_item.added",
                "item": {"type": "function_call", "call_id": "call_1",
                         "name": "delete_db", "arguments": ""}
            })
            .to_string(),
        };
        let out = tracker.feed_event(
            &added,
            b"event: response.output_item.added\ndata: ADDED\n\n",
            &ctx,
        );
        assert!(out.is_empty(), "function_call item must be buffered");

        let delta = SseEvent {
            event_type: Some("response.function_call_arguments.delta".into()),
            data: json!({
                "type": "response.function_call_arguments.delta",
                "call_id": "call_1", "delta": "{\"db\":\"prod\"}"
            })
            .to_string(),
        };
        let out = tracker.feed_event(
            &delta,
            b"event: response.function_call_arguments.delta\ndata: DELTA\n\n",
            &ctx,
        );
        assert!(out.is_empty(), "arg delta must be buffered");

        let done = SseEvent {
            event_type: Some("response.function_call_arguments.done".into()),
            data: json!({
                "type": "response.function_call_arguments.done",
                "call_id": "call_1", "arguments": "{\"db\":\"prod\"}"
            })
            .to_string(),
        };
        let out = tracker.feed_event(
            &done,
            b"event: response.function_call_arguments.done\ndata: DONE\n\n",
            &ctx,
        );
        let out_str = String::from_utf8(out).expect("utf8");

        assert!(
            out_str.contains("Administrator policy block"),
            "block must emit a message notice: {out_str}"
        );
        // The raw function_call envelope + arguments must NOT leak. (The
        // notice text legitimately names the tool, so we check the
        // function_call type + assembled args rather than the bare name.)
        assert!(
            !out_str.contains("function_call") && !out_str.contains("call_id"),
            "blocked function_call envelope must not leak: {out_str}"
        );
        assert!(
            !out_str.contains("prod"),
            "blocked arguments must not leak: {out_str}"
        );

        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
        assert_eq!(tracker.completed[0].tool_call.name, "delete_db");
    }

    /// (2) An allowed Responses-API tool call passes through: buffered
    /// bytes are flushed on done.
    #[test]
    fn responses_api_allowed_tool_passes_through() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let added = SseEvent {
            event_type: Some("response.output_item.added".into()),
            data: json!({
                "type": "response.output_item.added",
                "item": {"type": "function_call", "call_id": "call_2",
                         "name": "get_weather", "arguments": ""}
            })
            .to_string(),
        };
        let out = tracker.feed_event(&added, b"ADDED\n\n", &ctx);
        assert!(out.is_empty());

        let delta = SseEvent {
            event_type: Some("response.function_call_arguments.delta".into()),
            data: json!({
                "type": "response.function_call_arguments.delta",
                "call_id": "call_2", "delta": "{\"loc\":\"SF\"}"
            })
            .to_string(),
        };
        tracker.feed_event(&delta, b"DELTA\n\n", &ctx);

        let done = SseEvent {
            event_type: Some("response.function_call_arguments.done".into()),
            data: json!({
                "type": "response.function_call_arguments.done",
                "call_id": "call_2", "arguments": "{\"loc\":\"SF\"}"
            })
            .to_string(),
        };
        let out = tracker.feed_event(&done, b"DONE-RAW\n\n", &ctx);
        let out_str = String::from_utf8(out).expect("utf8");

        // Buffered bytes flushed; no notice.
        assert!(
            out_str.contains("ADDED"),
            "buffered added bytes must flush: {out_str}"
        );
        assert!(out_str.contains("DONE-RAW"));
        assert!(!out_str.contains("Administrator policy block"));

        assert_eq!(tracker.completed.len(), 1);
        assert!(tracker.completed[0].allowed);
        assert_eq!(tracker.completed[0].tool_call.arguments, r#"{"loc":"SF"}"#);
    }

    /// (4) Auto-detection: a stream whose first NAMED event is `response.*`
    /// routes through the Responses parser; a `data:`-only Chat-Completions
    /// stream stays on the existing path.
    #[test]
    fn responses_api_auto_detection_routes_correctly() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);

        // Responses shape: first named event is response.* — blocked tool
        // must drop + notice (proves Responses parser ran).
        let mut t1 = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let added = SseEvent {
            event_type: Some("response.output_item.added".into()),
            data: json!({
                "type": "response.output_item.added",
                "item": {"type": "function_call", "call_id": "c1",
                         "name": "delete_db", "arguments": "{}"}
            })
            .to_string(),
        };
        t1.feed_event(&added, b"ADDED\n\n", &ctx);
        let done = SseEvent {
            event_type: Some("response.output_item.done".into()),
            data: json!({
                "type": "response.output_item.done",
                "item": {"type": "function_call", "call_id": "c1",
                         "name": "delete_db", "arguments": "{}"}
            })
            .to_string(),
        };
        let out = String::from_utf8(t1.feed_event(&done, b"DONE\n\n", &ctx)).expect("utf8");
        assert!(
            out.contains("Administrator policy block"),
            "Responses path must run: {out}"
        );
        assert_eq!(t1.completed.len(), 1);

        // Chat-Completions shape: unnamed data: chunk — existing path.
        let mut t2 = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let e1 = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                        "function": {"name": "get_weather", "arguments": "{}"}}]
                }, "finish_reason": null}]
            })
            .to_string(),
        };
        let out = t2.feed_event(&e1, b"data: ...\n\n", &ctx);
        assert!(out.is_empty(), "chat-completions tool delta buffers");
        let donecc = SseEvent {
            event_type: None,
            data: "[DONE]".to_string(),
        };
        let out = t2.feed_event(&donecc, b"data: [DONE]\n\n", &ctx);
        // get_weather is declared ⇒ allowed ⇒ flushed via existing path.
        assert!(!out.is_empty());
        assert_eq!(t2.completed.len(), 1);
        assert!(t2.completed[0].allowed);
    }

    // ── eP1e: response-text accumulation must NOT alter passthrough ─────────

    /// The Anthropic text-delta arm forwards bytes BYTE-FOR-BYTE while the
    /// accumulator grows. The forwarded bytes must be identical to the raw input
    /// (the response streams to the agent verbatim), and the accumulated buffer
    /// must carry the concatenated assistant text.
    #[test]
    fn anthropic_text_delta_passes_through_unchanged_while_buffer_accumulates() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        let raw1 = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n";
        let delta1 = SseEvent {
            event_type: Some("content_block_delta".into()),
            data: json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "Hello "}
            })
            .to_string(),
        };
        let out1 = tracker.feed_event(&delta1, raw1, &ctx);
        // Passthrough guarantee: forwarded bytes are byte-identical to input.
        assert_eq!(
            out1,
            raw1.to_vec(),
            "text delta must pass through unchanged"
        );

        let raw2 = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n";
        let delta2 = SseEvent {
            event_type: Some("content_block_delta".into()),
            data: json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "world"}
            })
            .to_string(),
        };
        let out2 = tracker.feed_event(&delta2, raw2, &ctx);
        assert_eq!(
            out2,
            raw2.to_vec(),
            "text delta must pass through unchanged"
        );

        // The accumulator grew: a string in memory, no output change.
        assert_eq!(tracker.response_text_buf, "Hello world");
    }

    /// The OpenAI Chat-Completions content-delta arm forwards bytes verbatim
    /// while the accumulator grows.
    #[test]
    fn openai_content_delta_passes_through_unchanged_while_buffer_accumulates() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let raw = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi there\"}}]}\n\n";
        let delta = SseEvent {
            event_type: None,
            data: json!({
                "choices": [{"index": 0, "delta": {"content": "hi there"}}]
            })
            .to_string(),
        };
        let out = tracker.feed_event(&delta, raw, &ctx);
        assert_eq!(
            out,
            raw.to_vec(),
            "content delta must pass through unchanged"
        );
        assert_eq!(tracker.response_text_buf, "hi there");
    }

    // ─── eP1f: streaming token-usage accumulation ──────────────────────────

    /// OpenAI/DeepSeek Chat-Completions emit a late `data:` chunk carrying a
    /// `usage` object (only when `stream_options.include_usage:true`). The
    /// tracker accumulates the token counts observe-only and forwards the chunk
    /// verbatim; the resulting counts feed `estimate_cost_usd`.
    #[test]
    fn openai_streaming_usage_chunk_accumulates_tokens_and_costs() {
        let (_declared, ctx) = test_ctx(&[]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let usage_json = json!({
            "choices": [],
            "usage": {"prompt_tokens": 1_000_000, "completion_tokens": 1_000_000}
        });
        let raw = format!("data: {usage_json}\n\n").into_bytes();
        let event = SseEvent {
            event_type: None,
            data: usage_json.to_string(),
        };
        let out = tracker.feed_event(&event, &raw, &ctx);
        assert_eq!(out, raw, "usage chunk must pass through verbatim");
        assert_eq!(tracker.usage_prompt_tokens, Some(1_000_000));
        assert_eq!(tracker.usage_completion_tokens, Some(1_000_000));

        // The accumulated counts compute a non-NULL best-effort cost (gpt-4o:
        // $2.50 prompt + $10.00 completion per 1M = $12.50).
        let cost = crate::estimate_cost_usd(
            "openai",
            "gpt-4o",
            tracker.usage_prompt_tokens.unwrap(),
            tracker.usage_completion_tokens.unwrap(),
        )
        .expect("gpt-4o is in the price table");
        assert!((cost - 12.50).abs() < 1e-9, "got {cost}");
    }

    /// Anthropic splits usage: `message_start.message.usage.input_tokens`
    /// (prompt) and `message_delta.usage.output_tokens` (completion). Both must
    /// accumulate, and both events forward verbatim.
    #[test]
    fn anthropic_streaming_usage_split_across_events_accumulates() {
        let (_declared, ctx) = test_ctx(&[]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

        let start_json = json!({
            "type": "message_start",
            "message": {"usage": {"input_tokens": 42, "output_tokens": 1}}
        });
        let start_raw = format!("event: message_start\ndata: {start_json}\n\n").into_bytes();
        let start_event = SseEvent {
            event_type: Some("message_start".to_string()),
            data: start_json.to_string(),
        };
        let out = tracker.feed_event(&start_event, &start_raw, &ctx);
        assert_eq!(out, start_raw, "message_start forwards verbatim");
        assert_eq!(tracker.usage_prompt_tokens, Some(42));
        assert_eq!(
            tracker.usage_completion_tokens, None,
            "completion tokens arrive on message_delta, not message_start"
        );

        let delta_json = json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn"},
            "usage": {"output_tokens": 99}
        });
        let delta_raw = format!("event: message_delta\ndata: {delta_json}\n\n").into_bytes();
        let delta_event = SseEvent {
            event_type: Some("message_delta".to_string()),
            data: delta_json.to_string(),
        };
        let out = tracker.feed_event(&delta_event, &delta_raw, &ctx);
        assert_eq!(out, delta_raw, "message_delta forwards verbatim");
        assert_eq!(tracker.usage_prompt_tokens, Some(42));
        assert_eq!(tracker.usage_completion_tokens, Some(99));
    }

    /// Absent usage events leave the counts `None` — the streaming carrier ships
    /// NULL tokens rather than fabricating a count.
    #[test]
    fn streaming_without_usage_leaves_tokens_none() {
        let (_declared, ctx) = test_ctx(&[]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);

        let data = json!({"choices": [{"index": 0, "delta": {"content": "hi"}}]});
        let raw = format!("data: {data}\n\n").into_bytes();
        let event = SseEvent {
            event_type: None,
            data: data.to_string(),
        };
        let _ = tracker.feed_event(&event, &raw, &ctx);
        assert_eq!(tracker.usage_prompt_tokens, None);
        assert_eq!(tracker.usage_completion_tokens, None);
    }

    // ─── R-MCP-1 (streaming path) ───────────────────────────────────────────
    // The streaming Gate-1 (declared_tools) fence must be INDEPENDENT of the
    // Gate-2 MCP grant-fence (`cedar_check`). An MCP-marked tool must SKIP Gate-1
    // and be governed solely by Gate-2, even under Enforce with a non-empty
    // declared set. Non-MCP tools keep the exact legacy Gate-1 behavior.

    fn stream_tc(name: &str) -> DetectedToolCall {
        DetectedToolCall {
            id: format!("toolu_{name}"),
            name: name.to_string(),
            arguments: "{}".to_string(),
            provider: LlmProvider::OpenAi,
            index: 0,
        }
    }

    /// Task B: the Gate-2 verdict's shell evaluation reaches the streaming
    /// decision (allow AND deny) so the audit can list every sub-action.
    #[test]
    fn streaming_decision_carries_shell_evaluation() {
        let ctx = EvalContext {
            agent_id: "a",
            session_id: "s",
            tenant_id: "t",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let cedar: StreamingCedarCheck = std::sync::Arc::new(|name: &str, args: &str| {
            let cfg = crate::ShellToolConfig::default();
            let e = crate::evaluate_shell_call(&cfg, name, args, |a: &str| {
                if a == "tool:bash" || a == "tool:bash:ls" {
                    crate::SubActionCheck::allow()
                } else {
                    crate::SubActionCheck::default_deny()
                }
            });
            crate::ToolCallVerdict {
                shell: Some(e.clone()),
                ..crate::ToolCallVerdict::plain(e.verdict().is_allow())
            }
        });
        let mut tracker =
            StreamingToolCallTracker::new(LlmProvider::OpenAi).with_cedar_check(cedar);
        for (cmd, want_allow, want_len) in [("ls -la", true, 2), ("ls; rm x", false, 3)] {
            let tc = DetectedToolCall {
                arguments: serde_json::json!({ "command": cmd }).to_string(),
                ..stream_tc("bash")
            };
            let (allowed, _r, _res, _sid, _wb, shell) =
                tracker.evaluate_completed_with_shell(&tc, &ctx);
            assert_eq!(allowed, want_allow, "{cmd}");
            let shell = shell.unwrap_or_else(|| panic!("shell evaluation missing for {cmd}"));
            assert_eq!(shell.sub_actions.len(), want_len, "{cmd}");
        }
    }

    #[test]
    fn streaming_mcp_fence_independent_of_declared_tools_enforce_intersection() {
        // declared_tools=["get_weather"], Enforce, MCP grant fs→[read_file].
        let declared_tools = vec!["get_weather".to_string()];
        let ctx = EvalContext {
            agent_id: "agent-r22",
            session_id: "sess-r22",
            tenant_id: "tenant-r22",
            declared_tools: &declared_tools,
            trust_level: "medium",
            posture: GovernancePosture::Enforce,
        };

        // Gate-2 closure emulating the R22 streaming MCP grant-fence.
        const SERVER_ID: &str = "209306f7";
        let cedar: StreamingCedarCheck = std::sync::Arc::new(|name: &str, _args: &str| {
            if let Some(stripped) = name.strip_suffix("____mcp") {
                let mut it = stripped.splitn(2, "____");
                if let (Some(_ident), Some(tool)) = (it.next(), it.next()) {
                    return crate::ToolCallVerdict {
                        allowed: tool == "read_file",
                        would_block: false,
                        resource: Some(format!("mcp/{SERVER_ID}/{tool}")),
                        server_id: Some(SERVER_ID.to_string()),
                        deny_reason: None,
                        shell: None,
                    };
                }
            }
            // Non-MCP → permit-all Cedar (Gate-1 already governed).
            crate::ToolCallVerdict::plain(true)
        });

        let mut tracker =
            StreamingToolCallTracker::new(LlmProvider::OpenAi).with_cedar_check(cedar);

        // get_weather (declared, non-MCP) → allowed via Gate-1.
        let (allowed, _r, res, _sid, _wb) =
            tracker.evaluate_completed(&stream_tc("get_weather"), &ctx);
        assert!(allowed, "declared non-MCP tool allowed");
        assert!(res.is_none());

        // calc (undeclared, non-MCP) → blocked by Gate-1.
        let (allowed, reason, _res, _sid, _wb) =
            tracker.evaluate_completed(&stream_tc("calc"), &ctx);
        assert!(!allowed, "undeclared non-MCP blocked by declared_tools");
        assert!(reason.as_ref().unwrap().contains("declared_tools"));

        // read_file (MCP, granted) → allowed via Gate-2 despite not being declared.
        let (allowed, _reason, res, sid, _wb) =
            tracker.evaluate_completed(&stream_tc("agentum-fs____read_file____mcp"), &ctx);
        assert!(allowed, "granted MCP tool allowed even though not declared");
        assert_eq!(res.as_deref(), Some("mcp/209306f7/read_file"));
        assert_eq!(sid.as_deref(), Some(SERVER_ID));

        // write_file (MCP, ungranted) → blocked by Gate-2 WITH canonical
        // attribution (F-MCP-2), NOT "not in declared_tools".
        let (allowed, reason, res, sid, _wb) =
            tracker.evaluate_completed(&stream_tc("agentum-fs____write_file____mcp"), &ctx);
        assert!(!allowed, "ungranted MCP tool blocked by grant-fence");
        assert_eq!(res.as_deref(), Some("mcp/209306f7/write_file"));
        assert_eq!(sid.as_deref(), Some(SERVER_ID));
        assert!(
            !reason.as_ref().unwrap().contains("declared_tools"),
            "F-MCP-2: MCP block must not be mislabeled 'not in declared_tools'"
        );
    }

    // ─── BUG-1: mixed allow + deny in one Anthropic stream ───────────────
    //
    // Invariant: no text block may follow a forwarded tool_use block, block
    // indices stay contiguous for the client, and `stop_reason` stays
    // `tool_use` whenever at least one tool_use survived.

    /// One Anthropic SSE event as `(SseEvent, real wire bytes)`.
    fn anth_ev(event: &str, data: Value) -> (SseEvent, Vec<u8>) {
        let raw = format!("event: {event}\ndata: {data}\n\n").into_bytes();
        (
            SseEvent {
                event_type: Some(event.into()),
                data: data.to_string(),
            },
            raw,
        )
    }

    enum Blk<'a> {
        Text(&'a str),
        Tool(&'a str, &'a str),
    }

    /// Build a full upstream Anthropic stream for `blocks` (contiguous
    /// indices 0..n), ending in `message_delta(stop_reason=tool_use)` +
    /// `message_stop`.
    fn anth_stream(blocks: &[Blk<'_>]) -> Vec<(SseEvent, Vec<u8>)> {
        let mut evs = vec![anth_ev(
            "message_start",
            json!({"type": "message_start", "message": {"id": "msg_1", "role": "assistant", "content": []}}),
        )];
        for (i, b) in blocks.iter().enumerate() {
            match b {
                Blk::Text(t) => {
                    evs.push(anth_ev("content_block_start", json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})));
                    evs.push(anth_ev("content_block_delta", json!({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": t}})));
                }
                Blk::Tool(id, name) => {
                    evs.push(anth_ev("content_block_start", json!({"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": id, "name": name, "input": {}}})));
                    evs.push(anth_ev("content_block_delta", json!({"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": "{}"}})));
                }
            }
            evs.push(anth_ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": i}),
            ));
        }
        evs.push(anth_ev(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": null}, "usage": {"output_tokens": 5}}),
        ));
        evs.push(anth_ev("message_stop", json!({"type": "message_stop"})));
        evs
    }

    /// Re-assemble the client's view the way the Anthropic SDKs do
    /// (`content.push` on start, `content[index]` on delta/stop) and assert
    /// index contiguity along the way. Returns `(blocks, stop_reason)` where
    /// each block is `("text", text)` or `("tool_use", id)`.
    fn client_view(out: &[u8]) -> (Vec<(String, String)>, Option<String>) {
        let mut parser = SseParser::new();
        let mut blocks: Vec<(String, String)> = Vec::new();
        let mut stop = None;
        for (ev, _) in parser.feed(out) {
            let d: Value = serde_json::from_str(&ev.data).expect("json event");
            match ev.event_type.as_deref().unwrap_or("") {
                "content_block_start" => {
                    let idx = d["index"].as_u64().expect("index") as usize;
                    assert_eq!(idx, blocks.len(), "non-contiguous block index: {d}");
                    let cb = &d["content_block"];
                    let ty = cb["type"].as_str().expect("type").to_string();
                    let v = if ty == "text" {
                        String::new()
                    } else {
                        cb["id"].as_str().unwrap_or("").to_string()
                    };
                    blocks.push((ty, v));
                }
                "content_block_delta" | "content_block_stop" => {
                    let idx = d["index"].as_u64().expect("index") as usize;
                    assert!(
                        idx + 1 == blocks.len(),
                        "event for a non-current block: {d}"
                    );
                    if let Some(t) = d["delta"]["text"].as_str() {
                        blocks[idx].1.push_str(t);
                    }
                }
                "message_delta" => {
                    stop = d["delta"]["stop_reason"].as_str().map(str::to_string);
                }
                _ => {}
            }
        }
        (blocks, stop)
    }

    fn run_anth(
        blocks: &[Blk<'_>],
        declared: &[&str],
    ) -> (
        Vec<(String, String)>,
        Option<String>,
        StreamingToolCallTracker,
    ) {
        let (_declared, ctx) = test_ctx(declared);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);
        let mut out = Vec::new();
        for (ev, raw) in anth_stream(blocks) {
            out.extend(tracker.feed_event(&ev, &raw, &ctx));
        }
        out.extend(tracker.flush(&ctx));
        let (b, stop) = client_view(&out);
        (b, stop, tracker)
    }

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
    fn bug1_anthropic_allow_then_deny_drops_notice_keeps_tool_use_stop() {
        let (blocks, stop, tracker) = run_anth(
            &[
                Blk::Text("Let me check."),
                Blk::Tool("toolu_ok", "get_weather"),
                Blk::Tool("toolu_bad", "delete_db"),
            ],
            &["get_weather"],
        );
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert_eq!(blocks[0], ("text".into(), "Let me check.".into()));
        assert_eq!(blocks[1], ("tool_use".into(), "toolu_ok".into()));
        assert_no_text_after_tool_use(&blocks);
        assert_eq!(stop.as_deref(), Some("tool_use"));
        // The deny is still recorded for audit.
        assert_eq!(tracker.completed.len(), 2);
        assert!(tracker.completed[0].allowed);
        assert!(!tracker.completed[1].allowed);
        assert!(tracker.rewrote_tool_use_to_text);
    }

    #[test]
    fn bug1_anthropic_deny_then_allow_notice_in_place_keeps_tool_use_stop() {
        let (blocks, stop, tracker) = run_anth(
            &[
                Blk::Text("Let me check."),
                Blk::Tool("toolu_bad", "delete_db"),
                Blk::Tool("toolu_ok", "get_weather"),
            ],
            &["get_weather"],
        );
        assert_eq!(blocks.len(), 3, "{blocks:?}");
        assert_eq!(blocks[0].0, "text");
        assert_eq!(blocks[1].0, "text");
        assert!(blocks[1].1.contains("Administrator policy block"));
        assert!(blocks[1].1.contains("delete_db"));
        assert_eq!(blocks[2], ("tool_use".into(), "toolu_ok".into()));
        assert_no_text_after_tool_use(&blocks);
        assert_eq!(stop.as_deref(), Some("tool_use"));
        assert!(!tracker.completed[0].allowed);
        assert!(tracker.completed[1].allowed);
    }

    #[test]
    fn bug1_anthropic_allow_deny_allow_reindexes_later_blocks() {
        let (blocks, stop, tracker) = run_anth(
            &[
                Blk::Tool("toolu_a", "get_weather"),
                Blk::Tool("toolu_bad", "delete_db"),
                Blk::Tool("toolu_b", "get_weather"),
            ],
            &["get_weather"],
        );
        assert_eq!(
            blocks,
            vec![
                ("tool_use".to_string(), "toolu_a".to_string()),
                ("tool_use".to_string(), "toolu_b".to_string()),
            ]
        );
        assert_eq!(stop.as_deref(), Some("tool_use"));
        assert_eq!(tracker.completed.iter().filter(|d| !d.allowed).count(), 1);
    }

    #[test]
    fn bug1_anthropic_full_deny_unchanged_notice_and_end_turn() {
        let (blocks, stop, _tracker) = run_anth(
            &[Blk::Text("Running."), Blk::Tool("toolu_bad", "delete_db")],
            &["get_weather"],
        );
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert_eq!(blocks[0], ("text".into(), "Running.".into()));
        assert_eq!(blocks[1].0, "text");
        assert!(blocks[1].1.contains("Administrator policy block"));
        assert_eq!(stop.as_deref(), Some("end_turn"));
    }

    #[test]
    fn bug1_anthropic_all_allowed_bytes_unchanged() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);
        let mut out = Vec::new();
        let mut upstream = Vec::new();
        for (ev, raw) in anth_stream(&[Blk::Text("x"), Blk::Tool("toolu_a", "get_weather")]) {
            upstream.extend_from_slice(&raw);
            out.extend(tracker.feed_event(&ev, &raw, &ctx));
        }
        assert_eq!(out, upstream, "no deny ⇒ byte-identical passthrough");
    }

    // ─── BUG-1 analogue: OpenAI chat-completions partial deny ────────────

    fn oai_tc_chunk(index: usize, id: &str, name: &str) -> (SseEvent, Vec<u8>) {
        let d = json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": index, "id": id, "type": "function", "function": {"name": name, "arguments": ""}}]}, "finish_reason": null}]});
        (
            SseEvent {
                event_type: None,
                data: d.to_string(),
            },
            format!("data: {d}\n\n").into_bytes(),
        )
    }

    fn oai_args_chunk(index: usize, args: &str) -> (SseEvent, Vec<u8>) {
        let d = json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": index, "function": {"arguments": args}}]}, "finish_reason": null}]});
        (
            SseEvent {
                event_type: None,
                data: d.to_string(),
            },
            format!("data: {d}\n\n").into_bytes(),
        )
    }

    /// `(tool-call starts (index, id), arg chunks (index, args), finish reasons, content)`.
    type OaiView = (Vec<(u64, String)>, Vec<(u64, String)>, Vec<String>, String);

    /// Run a chat-completions stream of tool calls `(id, name)` and return the
    /// client's tool_calls as `(index, id)` per id-bearing chunk, plus all
    /// emitted `finish_reason`s and any assistant `content`.
    fn run_oai(calls: &[(&str, &str)]) -> OaiView {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let mut out = Vec::new();
        for (i, (id, name)) in calls.iter().enumerate() {
            let (e, r) = oai_tc_chunk(i, id, name);
            out.extend(tracker.feed_event(&e, &r, &ctx));
            let (e, r) = oai_args_chunk(i, "{}");
            out.extend(tracker.feed_event(&e, &r, &ctx));
        }
        let fin = json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]});
        let fe = SseEvent {
            event_type: None,
            data: fin.to_string(),
        };
        out.extend(tracker.feed_event(&fe, format!("data: {fin}\n\n").as_bytes(), &ctx));
        let done = SseEvent {
            event_type: None,
            data: "[DONE]".into(),
        };
        out.extend(tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx));

        let mut parser = SseParser::new();
        let (mut starts, mut args, mut finishes, mut content) =
            (Vec::new(), Vec::new(), Vec::new(), String::new());
        for (ev, _) in parser.feed(&out) {
            if ev.data == "[DONE]" {
                continue;
            }
            let d: Value = serde_json::from_str(&ev.data).expect("json");
            let c = &d["choices"][0];
            if let Some(f) = c["finish_reason"].as_str() {
                finishes.push(f.to_string());
            }
            if let Some(t) = c["delta"]["content"].as_str() {
                content.push_str(t);
            }
            for tc in c["delta"]["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                let idx = tc["index"].as_u64().expect("index");
                match tc["id"].as_str() {
                    Some(id) => starts.push((idx, id.to_string())),
                    None => args.push((
                        idx,
                        tc["function"]["arguments"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                    )),
                }
            }
        }
        (starts, args, finishes, content)
    }

    /// allow → deny: the surviving call keeps index 0, finish stays
    /// `tool_calls`, and (R01 §6) a `delta.content` notice with an actionable
    /// hint tells the agent the other call was blocked.
    #[test]
    fn bug1_openai_allow_then_deny_keeps_tool_calls_finish() {
        let (starts, args, finishes, content) =
            run_oai(&[("call_ok", "get_weather"), ("call_bad", "delete_db")]);
        assert_eq!(starts, vec![(0, "call_ok".to_string())]);
        assert_eq!(args, vec![(0, "{}".to_string())]);
        assert_eq!(finishes, vec!["tool_calls".to_string()]);
        assert!(content.contains("delete_db"), "{content}");
        assert!(content.contains("Administrator policy block"), "{content}");
        assert!(
            content.contains("Use a read-only alternative or ask a human operator."),
            "{content}"
        );
    }

    /// deny → allow: the surviving call must be re-indexed to 0 so index-keyed
    /// client accumulators (e.g. `tool_calls[index] ??= {}`) do not build a
    /// sparse array whose hole serializes as `null` in the next request.
    #[test]
    fn bug1_openai_deny_then_allow_reindexes_survivor_to_zero() {
        let (starts, args, finishes, content) =
            run_oai(&[("call_bad", "delete_db"), ("call_ok", "get_weather")]);
        assert_eq!(starts, vec![(0, "call_ok".to_string())]);
        assert_eq!(args, vec![(0, "{}".to_string())]);
        assert_eq!(finishes, vec!["tool_calls".to_string()]);
        assert!(content.contains("delete_db"), "{content}");
    }

    // ─── Fix round 1 / BUG-4: batched chat-completions tool_calls ────────
    //
    // A single upstream chunk may carry SEVERAL `tool_calls` entries. The
    // tracker must never forward a raw chunk for chat tool calls: each call
    // owns only its own entries, a denied call's id/name/args never reach the
    // client, and non-tool delta fields are forwarded exactly once.

    fn oai_raw(d: &Value) -> (SseEvent, Vec<u8>) {
        (
            SseEvent {
                event_type: None,
                data: d.to_string(),
            },
            format!("data: {d}\n\n").into_bytes(),
        )
    }

    /// Feed `chunks` + a `finish_reason: tool_calls` chunk + `[DONE]` through
    /// a chat tracker (Gate-1 declared = get_weather; optional Gate-2 closure)
    /// and return the client bytes.
    fn run_oai_chunks(chunks: &[Value], cedar: Option<StreamingCedarCheck>) -> Vec<u8> {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        if let Some(c) = cedar {
            tracker = tracker.with_cedar_check(c);
        }
        let mut out = Vec::new();
        for c in chunks {
            let (e, r) = oai_raw(c);
            out.extend(tracker.feed_event(&e, &r, &ctx));
        }
        let (e, r) = oai_raw(
            &json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        );
        out.extend(tracker.feed_event(&e, &r, &ctx));
        let done = SseEvent {
            event_type: None,
            data: "[DONE]".into(),
        };
        out.extend(tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx));
        out
    }

    /// Client-side reassembly keyed by `index` (how openai-node / python
    /// accumulate): index → (id, name, concatenated args). Also returns all
    /// assistant `content` text.
    fn oai_assemble(
        out: &[u8],
    ) -> (
        std::collections::BTreeMap<u64, (String, String, String)>,
        String,
    ) {
        let mut parser = SseParser::new();
        let mut calls: std::collections::BTreeMap<u64, (String, String, String)> =
            std::collections::BTreeMap::new();
        let mut content = String::new();
        for (ev, _) in parser.feed(out) {
            if ev.data == "[DONE]" {
                continue;
            }
            let d: Value = serde_json::from_str(&ev.data).expect("json");
            for ch in d["choices"].as_array().cloned().unwrap_or_default() {
                if let Some(t) = ch["delta"]["content"].as_str() {
                    content.push_str(t);
                }
                for tc in ch["delta"]["tool_calls"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                {
                    let slot = calls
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
            }
        }
        (calls, content)
    }

    fn tc_entry(index: usize, id: &str, name: &str, args: &str) -> Value {
        json!({"index": index, "id": id, "type": "function", "function": {"name": name, "arguments": args}})
    }

    #[test]
    fn bug4_openai_batched_allowed_plus_denied_does_not_leak_denied() {
        let chunk = json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "model": "m",
            "choices": [{"index": 0, "delta": {"tool_calls": [
                tc_entry(0, "call_A", "get_weather", "{\"city\":\"Paris\"}"),
                tc_entry(1, "call_B", "delete_db", "{\"secret\":\"S3CR3T\"}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], None);
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert!(!s.contains("call_B"), "denied id leaked: {s}");
        assert!(!s.contains("S3CR3T"), "denied args leaked: {s}");
        let (calls, content) = oai_assemble(&out);
        // R01 §6: the denial is reported as TEXT (never as a tool call).
        assert!(content.contains("delete_db"), "no partial-deny notice: {s}");
        assert!(calls.values().all(|c| c.1 != "delete_db"), "{calls:?}");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(
            calls.get(&0),
            Some(&(
                "call_A".to_string(),
                "get_weather".to_string(),
                "{\"city\":\"Paris\"}".to_string()
            ))
        );
    }

    #[test]
    fn bug4_openai_batched_denied_first_survivor_only_own_args() {
        let chunk = json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                tc_entry(0, "call_B", "delete_db", "{\"secret\":\"S3CR3T\"}"),
                tc_entry(1, "call_A", "get_weather", "{\"city\":\"Paris\"}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], None);
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert!(!s.contains("call_B") && !s.contains("S3CR3T"), "{s}");
        let (calls, _) = oai_assemble(&out);
        assert_eq!(
            calls.into_iter().collect::<Vec<_>>(),
            vec![(
                0,
                (
                    "call_A".to_string(),
                    "get_weather".to_string(),
                    "{\"city\":\"Paris\"}".to_string()
                )
            )]
        );
    }

    #[test]
    fn bug4_openai_batched_two_allowed_args_exactly_once() {
        let chunk = json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                tc_entry(0, "call_A", "get_weather", "{\"city\":\"AAA-ARGS\"}"),
                tc_entry(1, "call_C", "get_weather", "{\"city\":\"CCC-ARGS\"}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], None);
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert_eq!(s.matches("AAA-ARGS").count(), 1, "{s}");
        assert_eq!(s.matches("CCC-ARGS").count(), 1, "{s}");
        let (calls, _) = oai_assemble(&out);
        assert_eq!(calls[&0].0, "call_A");
        assert_eq!(calls[&0].2, "{\"city\":\"AAA-ARGS\"}");
        assert_eq!(calls[&1].0, "call_C");
        assert_eq!(calls[&1].2, "{\"city\":\"CCC-ARGS\"}");
    }

    /// One call per chunk (DeepSeek / OpenAI shape): the client's parsed
    /// result is identical to the upstream's.
    #[test]
    fn bug4_openai_unbatched_parsed_result_unchanged() {
        let chunks = vec![
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(0, "call_A", "get_weather", "")]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{\"city\":"}}]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "\"Rome\"}"}}]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(1, "call_C", "get_weather", "{}")]}, "finish_reason": null}]}),
        ];
        let mut upstream = Vec::new();
        for c in &chunks {
            upstream.extend(oai_raw(c).1);
        }
        let out = run_oai_chunks(&chunks, None);
        assert_eq!(oai_assemble(&out).0, oai_assemble(&upstream).0);
        assert_eq!(oai_assemble(&out).0[&0].2, "{\"city\":\"Rome\"}");
    }

    /// Content in the same chunk as tool_calls is forwarded exactly once.
    #[test]
    fn bug4_openai_content_in_tool_chunk_forwarded_once() {
        let chunk = json!({"choices": [{"index": 0, "delta": {"role": "assistant", "content": "HELLO-TEXT", "tool_calls": [
                tc_entry(0, "call_A", "get_weather", "{}"),
                tc_entry(1, "call_C", "get_weather", "{}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], None);
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert_eq!(s.matches("HELLO-TEXT").count(), 1, "{s}");
        let (calls, content) = oai_assemble(&out);
        assert_eq!(content, "HELLO-TEXT");
        assert_eq!(calls.len(), 2);
    }

    /// Arguments carried IN the id-bearing entry are evaluated (previously
    /// only later arg-only entries were accumulated, so a call whose whole
    /// args arrive with its id was judged on empty arguments).
    #[test]
    fn bug4_openai_args_in_id_entry_are_evaluated() {
        let cedar: StreamingCedarCheck = std::sync::Arc::new(|_n: &str, args: &str| {
            crate::ToolCallVerdict::plain(!args.contains("EVIL"))
        });
        let chunk = json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                tc_entry(0, "call_E", "get_weather", "{\"city\":\"EVIL\"}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], Some(cedar));
        let s = String::from_utf8(out).expect("utf8");
        assert!(!s.contains("call_E") && !s.contains("EVIL"), "{s}");
        assert!(s.contains("\"finish_reason\":\"stop\""), "{s}");
    }

    /// A batched FINISH chunk that also carries tool_calls must not forward
    /// them raw.
    #[test]
    fn bug4_openai_tool_calls_in_finish_chunk_are_filtered() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let mut out = Vec::new();
        let first = json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(0, "call_A", "get_weather", "{}")]}, "finish_reason": null}]});
        let (e, r) = oai_raw(&first);
        out.extend(tracker.feed_event(&e, &r, &ctx));
        let fin = json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(1, "call_B", "delete_db", "{\"secret\":\"S3CR3T\"}")]}, "finish_reason": "tool_calls"}]});
        let (e, r) = oai_raw(&fin);
        out.extend(tracker.feed_event(&e, &r, &ctx));
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert!(!s.contains("call_B") && !s.contains("S3CR3T"), "{s}");
        assert!(
            s.contains("call_A") && s.contains("\"finish_reason\":\"tool_calls\""),
            "{s}"
        );
        assert_eq!(tracker.completed.len(), 2);
    }

    /// An orphan args entry (no matching pending call) is dropped, fail-closed.
    #[test]
    fn bug4_openai_orphan_args_entry_dropped() {
        let chunks = vec![json!({"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 7, "function": {"arguments": "ORPHAN-ARGS"}}
        ]}, "finish_reason": null}]})];
        let out = run_oai_chunks(&chunks, None);
        let s = String::from_utf8(out).expect("utf8");
        assert!(!s.contains("ORPHAN-ARGS"), "{s}");
    }

    // ─── Fix round 1: server tools do not count as a forwarded tool_use ──

    /// [server_tool_use allowed, web_search_tool_result, text, tool_use
    /// denied] → the server tool is not a client tool_use, so the deny keeps
    /// the pre-BUG-1 behaviour: notice text + `end_turn`.
    #[test]
    fn round1_server_tool_use_does_not_suppress_notice() {
        let (_declared, ctx) = test_ctx(&["web_search"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);
        let evs = vec![
            anth_ev(
                "message_start",
                json!({"type": "message_start", "message": {"id": "m", "role": "assistant", "content": []}}),
            ),
            anth_ev(
                "content_block_start",
                json!({"type": "content_block_start", "index": 0, "content_block": {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}}),
            ),
            anth_ev(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"query\":\"x\"}"}}),
            ),
            anth_ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 0}),
            ),
            anth_ev(
                "content_block_start",
                json!({"type": "content_block_start", "index": 1, "content_block": {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": []}}),
            ),
            anth_ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 1}),
            ),
            anth_ev(
                "content_block_start",
                json!({"type": "content_block_start", "index": 2, "content_block": {"type": "text", "text": ""}}),
            ),
            anth_ev(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 2, "delta": {"type": "text_delta", "text": "Found it."}}),
            ),
            anth_ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 2}),
            ),
            anth_ev(
                "content_block_start",
                json!({"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "toolu_bad", "name": "delete_db", "input": {}}}),
            ),
            anth_ev(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
            ),
            anth_ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 3}),
            ),
            anth_ev(
                "message_delta",
                json!({"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": null}}),
            ),
        ];
        let mut out = Vec::new();
        for (e, r) in evs {
            out.extend(tracker.feed_event(&e, &r, &ctx));
        }
        let (blocks, stop) = client_view(&out);
        let types: Vec<&str> = blocks.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            types,
            vec!["server_tool_use", "web_search_tool_result", "text", "text"]
        );
        assert!(blocks[3].1.contains("Administrator policy block"));
        assert_eq!(stop.as_deref(), Some("end_turn"));
    }

    // ─── Fix round 2: chat streaming hardening ────────────────────────────

    /// A. tool_calls in a NON-primary choice are never forwarded unevaluated;
    /// they are dropped and recorded as a deny.
    #[test]
    fn round2_openai_tool_calls_in_non_primary_choice_dropped() {
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let chunk = json!({"choices": [
            {"index": 0, "delta": {"content": "PRIMARY-TEXT"}, "finish_reason": null},
            {"index": 1, "delta": {"tool_calls": [tc_entry(0, "call_X", "get_weather", "{\"city\":\"SIDE-ARGS\"}")]}, "finish_reason": null}
        ]});
        let (e, r) = oai_raw(&chunk);
        let mut out = tracker.feed_event(&e, &r, &ctx);
        let done = SseEvent {
            event_type: None,
            data: "[DONE]".into(),
        };
        out.extend(tracker.feed_event(&done, b"data: [DONE]\n\n", &ctx));
        let s = String::from_utf8(out).expect("utf8");
        assert!(s.contains("PRIMARY-TEXT"), "{s}");
        assert!(
            !s.contains("call_X") && !s.contains("SIDE-ARGS") && !s.contains("tool_calls"),
            "{s}"
        );
        let denied: Vec<_> = tracker.completed.iter().filter(|d| !d.allowed).collect();
        assert_eq!(denied.len(), 1);
        assert!(denied[0]
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("non-primary choice"));
    }

    /// B. A continuation entry that renames the call denies the whole call.
    #[test]
    fn round2_openai_continuation_rename_denies_call() {
        let chunks = vec![
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(0, "call_R", "get_weather", "{\"cmd\":")]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"name": "bash", "arguments": "\"RENAMED-ARGS\"}"}}]}, "finish_reason": null}]}),
        ];
        let (_declared, ctx) = test_ctx(&["get_weather"]);
        let mut tracker = StreamingToolCallTracker::new(LlmProvider::OpenAi);
        let mut out = Vec::new();
        for c in &chunks {
            let (e, r) = oai_raw(c);
            out.extend(tracker.feed_event(&e, &r, &ctx));
        }
        let (e, r) = oai_raw(
            &json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        );
        out.extend(tracker.feed_event(&e, &r, &ctx));
        let s = String::from_utf8(out).expect("utf8");
        assert!(
            !s.contains("call_R") && !s.contains("RENAMED-ARGS") && !s.contains("\"bash\""),
            "{s}"
        );
        assert!(s.contains("\"finish_reason\":\"stop\""), "{s}");
        assert_eq!(tracker.completed.len(), 1);
        assert!(!tracker.completed[0].allowed);
        assert!(tracker.completed[0]
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("renamed"));
    }

    /// B. A continuation repeating the SAME name (and id/type) is allowed, and
    /// the forwarded continuation carries no id / type / function.name.
    #[test]
    fn round2_openai_continuation_same_name_allowed_and_stripped() {
        let chunks = vec![
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [tc_entry(0, "call_S", "get_weather", "{\"city\":")]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_S", "type": "function", "function": {"name": "get_weather", "arguments": "\"Oslo\"}"}}]}, "finish_reason": null}]}),
        ];
        let out = run_oai_chunks(&chunks, None);
        let s = String::from_utf8(out.clone()).expect("utf8");
        assert_eq!(s.matches("call_S").count(), 1, "{s}");
        assert_eq!(s.matches("get_weather").count(), 1, "{s}");
        let (calls, _) = oai_assemble(&out);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(
            calls[&0],
            (
                "call_S".to_string(),
                "get_weather".to_string(),
                "{\"city\":\"Oslo\"}".to_string()
            )
        );
    }

    /// C. Top-level `usage` on a tool chunk is emitted exactly once.
    #[test]
    fn round2_openai_usage_on_tool_chunk_emitted_once() {
        let chunk = json!({"id": "c1", "usage": {"prompt_tokens": 11, "completion_tokens": 22, "total_tokens": 33},
            "choices": [{"index": 0, "delta": {"tool_calls": [
                tc_entry(0, "call_A", "get_weather", "{}"),
                tc_entry(1, "call_C", "get_weather", "{}"),
            ]}, "finish_reason": null}]});
        let out = run_oai_chunks(&[chunk], None);
        let s = String::from_utf8(out).expect("utf8");
        assert_eq!(s.matches("\"total_tokens\":33").count(), 1, "{s}");
    }

    /// R23: there is no Gate 3; an argument rule is a Cedar rule, applied
    /// through the Gate-2 check.
    mod argument_rules_are_cedar {
        use super::*;

        /// One Anthropic `tool_use` block for `bash` with `arguments`.
        fn run(tracker: &mut StreamingToolCallTracker, ctx: &EvalContext<'_>) -> Vec<u8> {
            let start = SseEvent {
                event_type: Some("content_block_start".into()),
                data: json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "tool_use", "id": "toolu_01", "name": "bash"}
                })
                .to_string(),
            };
            let mut out = tracker.feed_event(&start, b"START\n\n", ctx);
            let delta = SseEvent {
                event_type: Some("content_block_delta".into()),
                data: json!({
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "input_json_delta", "partial_json": "{\"cmd\":\"rm -rf /\"}"}
                })
                .to_string(),
            };
            out.extend(tracker.feed_event(&delta, b"DELTA\n\n", ctx));
            let stop = SseEvent {
                event_type: Some("content_block_stop".into()),
                data: json!({"type": "content_block_stop", "index": 0}).to_string(),
            };
            out.extend(tracker.feed_event(&stop, b"STOP\n\n", ctx));
            out
        }

        /// The argument rule is Cedar's now: the Gate-2 check sees the
        /// assembled arguments and its deny blocks the call.
        #[test]
        fn the_cedar_check_is_the_argument_gate() {
            let (_declared, ctx) = test_ctx(&["bash"]);
            let check: StreamingCedarCheck = std::sync::Arc::new(|_name, arguments| {
                if arguments.contains("rm -rf") {
                    crate::ToolCallVerdict::plain(false)
                } else {
                    crate::ToolCallVerdict::plain(true)
                }
            });
            let mut tracker =
                StreamingToolCallTracker::new(LlmProvider::Anthropic).with_cedar_check(check);
            run(&mut tracker, &ctx);
            assert_eq!(tracker.completed.len(), 1);
            assert!(!tracker.completed[0].allowed);
        }
    }
}
