// Response rewriting — when a tool call is blocked by policy, either
// silently strip it (legacy) or inject an administrator notice the
// agent can surface to the user (preferred — avoids the "mysterious
// missing tool" UX where an agent expects a result that will never
// come).

use crate::evaluator::ToolCallDecision;
use crate::provider::LlmProvider;
use crate::response::LEGACY_FUNCTION_CALL_ID_PREFIX;
use serde_json::Value;

/// How the rewriter handles tool calls that failed policy evaluation.
///
/// `InjectNotice` is the enterprise-safe default: the agent's
/// conversation with the LLM stays coherent because the blocked tool
/// call is replaced with a text explanation ("blocked by administrator
/// (Agentum)") rather than disappearing. The agent reads the notice
/// and can surface it to the user, pick a different approach, or stop
/// gracefully. `Strip` is available for operators who prefer silent
/// removal (previous default; retained for compatibility).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockedToolResponse {
    /// Remove blocked tool_use / tool_calls entries, fix
    /// stop_reason/finish_reason, and emit nothing in their place.
    /// Historical behaviour — easy to miss from the agent's side.
    Strip,
    /// Replace the blocked tool call with a synthetic text block /
    /// message content the agent sees as part of the LLM's own
    /// output. Default.
    #[default]
    InjectNotice,
}

/// Template used to build the admin-block notice. Intentionally
/// prefix-branded so operators reading support tickets and agents
/// parsing their own conversation log can pattern-match on it
/// unambiguously.
///
/// Public so the streaming SSE path (`sse.rs`) can build the exact same
/// branded text at the block site — the non-streaming rewriter and the
/// streaming tracker must inject identical notices.
pub fn admin_block_notice(tool_name: &str, reason: Option<&str>) -> String {
    let reason_line = reason.map(|r| format!("\nReason: {r}")).unwrap_or_default();
    format!(
        "⚠️ [Administrator policy block — Agentum]\n\
         The tool `{tool_name}` is not permitted by your organization's policy.{reason_line}\n\
         This action cannot be performed. Please inform the user and, if appropriate, \
         suggest an allowed alternative — do not retry this tool."
    )
}

/// [`admin_block_notice`] plus an actionable hint, used when a response was
/// only PARTIALLY denied (at least one tool call survived) so the agent
/// learns that a call was dropped and what to do next instead of silently
/// looping on a call that never comes back (R01 section 6).
pub fn admin_block_notice_with_hint(tool_name: &str, reason: Option<&str>) -> String {
    let reason_part = reason.map(|r| format!(" ({r})")).unwrap_or_default();
    format!(
        "{}\nLupid blocked {tool_name}{reason_part}. \
         Use a read-only alternative or ask a human operator.",
        admin_block_notice(tool_name, reason)
    )
}

/// Result of rewriting an LLM response.
#[derive(Debug)]
pub struct RewrittenResponse {
    /// New JSON body bytes (UTF-8).
    pub body: Vec<u8>,
    pub blocked_count: usize,
    pub allowed_count: usize,
    /// True if stop_reason/finish_reason was changed because all tool calls were blocked.
    pub stop_reason_changed: bool,
    /// Admin-block notices injected into the response, one per blocked
    /// tool call. Recorded for audit — the same text the LLM's output
    /// now contains.
    pub injected_notices: Vec<String>,
}

/// Rewrite a complete LLM response, removing blocked tool calls.
///
/// Returns `None` if no tool calls were blocked (zero-copy fast path — the caller
/// should forward the original response unchanged).
///
/// When tool calls are blocked:
/// - **Anthropic**: Removes `tool_use` blocks from `content[]`. If all tool_use blocks
///   are removed, changes `stop_reason` from `"tool_use"` to `"end_turn"`.
/// - **OpenAI**: Removes entries from `choices[0].message.tool_calls[]`. If all removed,
///   deletes the `tool_calls` key entirely and changes `finish_reason` from `"tool_calls"`
///   to `"stop"`.
pub fn rewrite_response(
    provider: LlmProvider,
    body: &mut Value,
    decisions: &[ToolCallDecision],
) -> Option<RewrittenResponse> {
    rewrite_response_with(provider, body, decisions, BlockedToolResponse::default())
}

/// Like [`rewrite_response`] but lets the caller choose between strip
/// and inject-notice semantics. Exposed primarily for tests; the
/// production path uses the Default (`InjectNotice`) via
/// `rewrite_response`.
pub fn rewrite_response_with(
    provider: LlmProvider,
    body: &mut Value,
    decisions: &[ToolCallDecision],
    mode: BlockedToolResponse,
) -> Option<RewrittenResponse> {
    let blocked_count = decisions.iter().filter(|d| !d.allowed).count();
    if blocked_count == 0 {
        return None; // fast path
    }

    let allowed_count = decisions.len() - blocked_count;

    // Pre-build notices so every backend below writes the same text.
    // Keeping order stable (matches decision order) also keeps audit
    // events aligned with what the agent sees.
    let notices: Vec<(String, String)> = decisions
        .iter()
        .filter(|d| !d.allowed)
        .map(|d| {
            let name = d.tool_call.name.clone();
            let text = admin_block_notice(&name, d.reason.as_deref());
            (name, text)
        })
        .collect();

    // Collect BOTH names and per-call IDs of blocked tool calls. The
    // backend rewriters used to match solely on name, which was wrong
    // as soon as Phase T.1's Gate 3 started making per-argument
    // decisions — two `bash` tool calls with different `cmd` args
    // could now have different fates, but the name-only match would
    // remove both. ID-based matching keeps the surviving call intact.
    let blocked_names: Vec<&str> = decisions
        .iter()
        .filter(|d| !d.allowed)
        .map(|d| d.tool_call.name.as_str())
        .collect();
    let blocked_ids: Vec<&str> = decisions
        .iter()
        .filter(|d| !d.allowed)
        .map(|d| d.tool_call.id.as_str())
        .collect();

    let stop_reason_changed = match provider {
        LlmProvider::Anthropic => {
            rewrite_anthropic(body, &blocked_names, &blocked_ids, &notices, mode)
        }
        LlmProvider::OpenAi => {
            // Responses API uses output[], Chat Completions uses choices[]
            if body.get("output").is_some() {
                rewrite_openai_responses_api(body, &blocked_names, &blocked_ids, &notices, mode)
            } else {
                rewrite_openai(body, &blocked_ids, &notices, mode)
            }
        }
        LlmProvider::BedrockConverse => {
            rewrite_bedrock_converse(body, &blocked_ids, &notices, mode)
        }
        LlmProvider::GeminiNative => rewrite_gemini(body, &blocked_ids, &notices, mode),
        LlmProvider::CohereNative => {
            rewrite_cohere(body, &blocked_names, &blocked_ids, &notices, mode)
        }
        // InvokeModel passthrough is observe-only — no tool calls parsed, nothing
        // to rewrite. (Anthropic-on-Bedrock is classified as Anthropic above.)
        LlmProvider::BedrockInvokePassthrough => false,
    };

    let serialized = serde_json::to_vec(body).ok()?;

    Some(RewrittenResponse {
        body: serialized,
        blocked_count,
        allowed_count,
        stop_reason_changed,
        // injected_notices reflects ONLY what was actually written into
        // the response body — stripping mode leaves this empty so
        // audit consumers can tell the two paths apart.
        injected_notices: if mode == BlockedToolResponse::InjectNotice {
            notices.into_iter().map(|(_, text)| text).collect()
        } else {
            Vec::new()
        },
    })
}

/// Rewrite an Anthropic response: remove blocked tool_use blocks from
/// content[], and (when mode=InjectNotice) insert a synthetic text
/// block per blocked tool BEFORE the first surviving tool_use (BUG-1:
/// no text may follow a tool_use) so the agent sees the block reason inline.
///
/// Matches on per-call ID (`blocked_ids`), NOT tool name. Same
/// tool name can appear multiple times with different arguments;
/// Gate 3 (argument blocklist) routinely blocks one instance while
/// allowing another. Name-based matching would remove both.
/// `blocked_names` stays as a signal for older paths that tracked
/// by name only — kept for parity with the old API but no longer
/// used for primary matching here.
fn rewrite_anthropic(
    body: &mut Value,
    _blocked_names: &[&str],
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    let mut stop_reason_changed = false;

    if let Some(content) = body.get_mut("content").and_then(|c| c.as_array_mut()) {
        content.retain(|block| {
            let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");

            // Remove blocked tool-call blocks (all three types) — by ID.
            if matches!(bt, "tool_use" | "server_tool_use" | "mcp_tool_use") {
                let id = block.get("id").and_then(|n| n.as_str()).unwrap_or("");
                return !blocked_ids.contains(&id);
            }

            // Remove paired result blocks whose tool call was blocked.
            // Result types reference their tool call via "tool_use_id".
            if bt.ends_with("_tool_result") || bt == "mcp_tool_result" {
                if let Some(ref_id) = block.get("tool_use_id").and_then(|v| v.as_str()) {
                    return !blocked_ids.contains(&ref_id);
                }
            }

            true // keep everything else (text, thinking, etc.)
        });

        // If the operator wants admin notices, inject one text block per
        // blocked tool BEFORE the first surviving tool-call block (or at the
        // end when none survives). BUG-1: Anthropic-format providers reject
        // the NEXT request when a text block follows a tool_use in the
        // assistant message (`tool_use ids were found without tool_result
        // blocks immediately after`), because the client's tool_result turn
        // must pair with the trailing tool_use run. Inserting before the
        // first survivor keeps the LLM's leading reasoning, keeps the notice
        // visible, and leaves every tool_use at the tail of the message.
        if mode == BlockedToolResponse::InjectNotice {
            let insert_at = content
                .iter()
                .position(|block| {
                    let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    matches!(bt, "tool_use" | "server_tool_use" | "mcp_tool_use")
                })
                .unwrap_or(content.len());
            for (offset, (_name, text)) in notices.iter().enumerate() {
                content.insert(
                    insert_at + offset,
                    serde_json::json!({
                        "type": "text",
                        "text": text,
                    }),
                );
            }
        }

        // If no tool-call blocks remain, fix stop_reason
        let has_tool_use = content.iter().any(|block| {
            let bt = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
            matches!(bt, "tool_use" | "server_tool_use" | "mcp_tool_use")
        });

        if !has_tool_use {
            if let Some(sr) = body.get("stop_reason").and_then(|s| s.as_str()) {
                if sr == "tool_use" {
                    body["stop_reason"] = Value::String("end_turn".to_string());
                    stop_reason_changed = true;
                }
            }
        }
    }

    stop_reason_changed
}

/// Rewrite an OpenAI Chat Completions response: in EVERY choice, remove
/// blocked entries from `message.tool_calls[]` and a blocked legacy
/// `message.function_call`, and (when mode=InjectNotice) append the notices
/// for that choice's removed calls to its `message.content`. A choice left
/// with no tool call gets `finish_reason: "stop"`. Returns true if any
/// finish_reason was changed.
///
/// `notices` is aligned with `blocked_ids` (both follow decision order).
/// Matching is by id; a blocked id that matches nothing in any choice still
/// gets its notice on `choices[0]` so the agent always sees the block.
fn rewrite_openai(
    body: &mut Value,
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    let mut stop_reason_changed = false;
    let Some(choices) = body.get_mut("choices").and_then(|c| c.as_array_mut()) else {
        return false;
    };
    let mut noticed = vec![false; blocked_ids.len()];
    let mut per_choice_notices: Vec<Vec<usize>> = Vec::with_capacity(choices.len());

    for (pos, choice) in choices.iter_mut().enumerate() {
        let mut removed: Vec<usize> = Vec::new();
        let mut remaining_calls = false;
        if let Some(message) = choice.get_mut("message").and_then(|m| m.as_object_mut()) {
            if let Some(tool_calls) = message.get_mut("tool_calls").and_then(|t| t.as_array_mut()) {
                // Match by id. See rewrite_anthropic for why name matching
                // is wrong as soon as Gate 3 (argument-level) decisions
                // can make the same tool name allow-or-deny per-instance.
                tool_calls.retain(|tc| {
                    let id = tc.get("id").and_then(|n| n.as_str()).unwrap_or("");
                    match blocked_ids.iter().position(|b| *b == id) {
                        Some(i) => {
                            removed.push(i);
                            false
                        }
                        None => true,
                    }
                });
                if tool_calls.is_empty() {
                    message.remove("tool_calls");
                } else {
                    remaining_calls = true;
                }
            }
            if message.get("function_call").is_some_and(|v| !v.is_null()) {
                let legacy_id = format!("{LEGACY_FUNCTION_CALL_ID_PREFIX}{pos}");
                match blocked_ids.iter().position(|b| *b == legacy_id) {
                    Some(i) => {
                        removed.push(i);
                        message.remove("function_call");
                    }
                    None => remaining_calls = true,
                }
            }
        }
        if !removed.is_empty() && !remaining_calls {
            if let Some(fr) = choice.get("finish_reason").and_then(|f| f.as_str()) {
                if fr == "tool_calls" || fr == "function_call" {
                    choice["finish_reason"] = Value::String("stop".to_string());
                    stop_reason_changed = true;
                }
            }
        }
        for &i in &removed {
            if let Some(n) = noticed.get_mut(i) {
                *n = true;
            }
        }
        per_choice_notices.push(removed);
    }

    // Blocked ids found in no choice: surface their notices on choice 0.
    let orphans: Vec<usize> = (0..blocked_ids.len()).filter(|&i| !noticed[i]).collect();
    if let Some(first) = per_choice_notices.first_mut() {
        first.extend(orphans);
    }

    if mode == BlockedToolResponse::InjectNotice {
        for (choice, idxs) in choices.iter_mut().zip(per_choice_notices.iter()) {
            if idxs.is_empty() {
                continue;
            }
            let combined_notice = idxs
                .iter()
                .filter_map(|&i| notices.get(i))
                .map(|(_, text)| text.as_str())
                .collect::<Vec<_>>()
                .join("\n\n");
            // APPEND the notices so the LLM's original reasoning survives.
            if let Some(msg_obj) = choice.get_mut("message").and_then(|m| m.as_object_mut()) {
                let existing = msg_obj
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let new_content = if existing.is_empty() {
                    combined_notice
                } else {
                    format!("{existing}\n\n{combined_notice}")
                };
                msg_obj.insert("content".to_string(), Value::String(new_content));
            }
        }
    }

    stop_reason_changed
}

/// Rewrite a Bedrock Converse response. Mirrors the Anthropic contract and
/// the TS SDK `bedrockConverseRewrite`:
///   - Each DENIED `toolUse` block in `output.message.content[]` is replaced
///     in-place with a `{ "text": <admin notice> }` block (InjectNotice) or
///     dropped (Strip). Matching is by `toolUseId` so two calls to the same
///     tool with different args get independent fates (Gate 3 parity).
///   - If no `toolUse` blocks remain and `stopReason == "tool_use"`, the
///     stop reason is flipped to `"end_turn"`.
fn rewrite_bedrock_converse(
    body: &mut Value,
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    let mut stop_reason_changed = false;

    // notices are aligned with decision order (blocked-only); consume them in
    // sequence as we encounter denied blocks so each block gets its own text.
    let mut notice_iter = notices.iter();

    // Scope the mutable content borrow so we can read/write `stopReason` after.
    let still_has_tool_use = {
        let content = match body
            .pointer_mut("/output/message/content")
            .and_then(|c| c.as_array_mut())
        {
            Some(c) => c,
            None => return false,
        };

        let mut rewritten: Vec<Value> = Vec::with_capacity(content.len());
        for block in content.drain(..) {
            let is_blocked_tool_use = block
                .get("toolUse")
                .and_then(|tu| tu.get("toolUseId"))
                .and_then(|id| id.as_str())
                .map(|id| blocked_ids.contains(&id))
                .unwrap_or(false);

            if is_blocked_tool_use {
                if mode == BlockedToolResponse::InjectNotice {
                    let text = notice_iter
                        .next()
                        .map(|(_, t)| t.clone())
                        .unwrap_or_default();
                    rewritten.push(serde_json::json!({ "text": text }));
                }
                // Strip mode: drop the block entirely.
                continue;
            }
            rewritten.push(block);
        }

        let still_has_tool_use = rewritten.iter().any(|b| {
            b.get("toolUse")
                .and_then(|tu| tu.get("toolUseId"))
                .is_some()
        });
        *content = rewritten;
        still_has_tool_use
    };

    if !still_has_tool_use {
        if let Some(sr) = body.get("stopReason").and_then(|s| s.as_str()) {
            if sr == "tool_use" {
                body["stopReason"] = Value::String("end_turn".to_string());
                stop_reason_changed = true;
            }
        }
    }

    stop_reason_changed
}

/// Rewrite an OpenAI Responses API response: remove blocked
/// `function_call` items from the `output[]` array and (when
/// mode=InjectNotice) append synthetic `message` items carrying the
/// admin notice so the agent sees it in-stream.
fn rewrite_openai_responses_api(
    body: &mut Value,
    blocked_names: &[&str],
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    // All actionable output types — same list as parse_openai_responses_api.
    const TOOL_TYPES: &[&str] = &[
        "function_call",
        "computer_call",
        "mcp_call",
        "local_shell_call",
        "shell_tool_call",
        "custom_tool_call",
        "web_search",
        "file_search_call",
        "code_interpreter_call",
        "image_generation_call",
        "apply_patch_call",
        "tool_search_call",
    ];
    // Result types paired with tool calls — should be removed when their call is blocked.
    const RESULT_TYPES: &[&str] = &[
        "function_call_output",
        "computer_call_output",
        "local_shell_call_output",
        "shell_tool_call_output",
        "custom_tool_call_output",
        "apply_patch_call_output",
        "tool_search_output",
    ];

    // Paper over the old name-only signal for callers that still
    // relied on it — but ID matching (new, per-call) is what drives
    // removal now.
    let _ = blocked_names;

    if let Some(output) = body.get_mut("output").and_then(|o| o.as_array_mut()) {
        output.retain(|item| {
            let t = item.get("type").and_then(|t| t.as_str()).unwrap_or("");

            // Remove blocked tool-call items — by call_id (falls back
            // to `id` for provider variants that omit `call_id`).
            if TOOL_TYPES.contains(&t) {
                let this_id = item
                    .get("call_id")
                    .or_else(|| item.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                return !blocked_ids.contains(&this_id);
            }

            // Remove paired result items whose call was blocked — same
            // id match.
            if RESULT_TYPES.contains(&t) {
                if let Some(ref_id) = item.get("call_id").and_then(|v| v.as_str()) {
                    return !blocked_ids.contains(&ref_id);
                }
            }

            true
        });

        // Append admin-notice messages at the tail of output[]. Each
        // becomes a message item with role=assistant + content array
        // containing an output_text block — the same shape the
        // Responses API uses for plain text output, so agents already
        // parsing output[] see it without special-casing.
        if mode == BlockedToolResponse::InjectNotice {
            for (_name, text) in notices {
                output.push(serde_json::json!({
                    "type": "message",
                    "role": "assistant",
                    "content": [{
                        "type": "output_text",
                        "text": text,
                    }],
                }));
            }
        }
    }
    false
}

/// Rewrite a Gemini native response: remove blocked `functionCall` parts from
/// `candidates[0].content.parts[]` and (when mode=InjectNotice) append a
/// synthetic `{text}` part per blocked call. If no `functionCall` parts remain
/// and `finishReason == "TOOL_CALL"`/`"STOP"`-with-tools, leave the finish
/// reason as-is (Gemini's finishReason is informational and clients don't hang
/// on it the way Anthropic/OpenAI do); we still drop the blocked calls.
///
/// Matching is by the synthetic id (`gemini_call_<i>`) that
/// [`crate::response::parse_gemini_response`] assigns, so the id ordering in
/// `parts[]` lines up with the decision ids.
fn rewrite_gemini(
    body: &mut Value,
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    let candidate = match body
        .get_mut("candidates")
        .and_then(|c| c.as_array_mut())
        .and_then(|arr| arr.first_mut())
    {
        Some(c) => c,
        None => return false,
    };

    let parts = match candidate
        .pointer_mut("/content/parts")
        .and_then(|p| p.as_array_mut())
    {
        Some(p) => p,
        None => return false,
    };

    // functionCall parts have no id on the wire; reconstruct the same synthetic
    // id parse_gemini_response used (positional `gemini_call_<i>`).
    let mut fc_index = 0usize;
    parts.retain(|part| {
        if part.get("functionCall").is_some() {
            let synth = format!("gemini_call_{fc_index}");
            // Honor an explicit id if the model supplied one (rare).
            let id = part
                .pointer("/functionCall/id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or(synth);
            fc_index += 1;
            return !blocked_ids.contains(&id.as_str());
        }
        true
    });

    if mode == BlockedToolResponse::InjectNotice {
        for (_name, text) in notices {
            parts.push(serde_json::json!({ "text": text }));
        }
    }

    // Gemini's finishReason is advisory; no stop-reason rewrite needed.
    false
}

/// Rewrite a Cohere Chat v2 response: remove blocked entries from
/// `message.tool_calls[]` (matched by id) and (when mode=InjectNotice) populate
/// `message.content` with the admin notices so the agent surfaces the block.
fn rewrite_cohere(
    body: &mut Value,
    _blocked_names: &[&str],
    blocked_ids: &[&str],
    notices: &[(String, String)],
    mode: BlockedToolResponse,
) -> bool {
    let message = match body.get_mut("message") {
        Some(m) => m,
        None => return false,
    };

    let mut tool_calls_emptied = false;
    if let Some(tool_calls) = message.get_mut("tool_calls").and_then(|t| t.as_array_mut()) {
        tool_calls.retain(|tc| {
            let id = tc.get("id").and_then(|n| n.as_str()).unwrap_or("");
            !blocked_ids.contains(&id)
        });
        if tool_calls.is_empty() {
            tool_calls_emptied = true;
        }
    }
    if tool_calls_emptied {
        if let Some(msg_obj) = message.as_object_mut() {
            msg_obj.remove("tool_calls");
        }
    }

    if mode == BlockedToolResponse::InjectNotice && !notices.is_empty() {
        let combined_notice = notices
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        // Cohere v2 `content` is an array of `{type:"text",text}` parts.
        if let Some(msg_obj) = message.as_object_mut() {
            let block = serde_json::json!({ "type": "text", "text": combined_notice });
            match msg_obj.get_mut("content").and_then(|c| c.as_array_mut()) {
                Some(arr) => arr.push(block),
                None => {
                    msg_obj.insert("content".to_string(), Value::Array(vec![block]));
                }
            }
        }
    }

    // Flip the finish_reason away from TOOL_CALL when nothing survives so the
    // client treats the turn as complete.
    let mut stop_reason_changed = false;
    if tool_calls_emptied {
        if let Some(fr) = body.get("finish_reason").and_then(|f| f.as_str()) {
            if fr.eq_ignore_ascii_case("tool_call") || fr.eq_ignore_ascii_case("tool_calls") {
                body["finish_reason"] = Value::String("COMPLETE".to_string());
                stop_reason_changed = true;
            }
        }
    }
    stop_reason_changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::LlmProvider;
    use crate::response::DetectedToolCall;
    use serde_json::json;

    #[test]
    fn hint_notice_extends_the_standard_notice() {
        let plain = admin_block_notice("bash", Some("not in declared_tools"));
        let hinted = admin_block_notice_with_hint("bash", Some("not in declared_tools"));
        assert!(hinted.starts_with(&plain));
        assert!(hinted.ends_with(
            "Lupid blocked bash (not in declared_tools). Use a read-only alternative or ask a human operator."
        ));
        assert!(admin_block_notice_with_hint("bash", None)
            .ends_with("Lupid blocked bash. Use a read-only alternative or ask a human operator."));
    }

    fn make_decision(name: &str, allowed: bool) -> ToolCallDecision {
        ToolCallDecision {
            tool_call: DetectedToolCall {
                id: format!("id_{name}"),
                name: name.to_string(),
                arguments: "{}".to_string(),
                provider: LlmProvider::Anthropic,
                index: 0,
            },
            allowed,
            would_block: false,
            reason: if allowed {
                None
            } else {
                Some("blocked".into())
            },
            resource: None,
            server_id: None,
            shell: None,
        }
    }

    fn decision_for(id: &str, name: &str, allowed: bool) -> ToolCallDecision {
        let mut d = make_decision(name, allowed);
        d.tool_call.id = id.to_string();
        d.tool_call.provider = LlmProvider::OpenAi;
        d
    }

    /// Final review: denied tool calls in `choices[1..]` and denied legacy
    /// `message.function_call` are removed, each affected choice's
    /// finish_reason flips to `stop`, and untouched choices stay intact.
    #[test]
    fn openai_rewrites_every_choice_and_legacy_function_call() {
        let mut body = json!({
            "choices": [
                {"index": 0, "message": {"role": "assistant", "tool_calls": [
                    {"id": "call_a", "type": "function",
                     "function": {"name": "grep", "arguments": "{}"}}]},
                 "finish_reason": "tool_calls"},
                {"index": 1, "message": {"role": "assistant", "tool_calls": [
                    {"id": "call_b", "type": "function",
                     "function": {"name": "bash", "arguments": "{}"}}]},
                 "finish_reason": "tool_calls"},
                {"index": 2, "message": {"role": "assistant", "content": null,
                    "function_call": {"name": "bash", "arguments": "{}"}},
                 "finish_reason": "function_call"}
            ]
        });
        let decisions = vec![
            decision_for("call_a", "grep", true),
            decision_for("call_b", "bash", false),
            decision_for("legacy_function_call:2", "bash", false),
        ];
        let out = rewrite_response(LlmProvider::OpenAi, &mut body, &decisions).expect("rewritten");
        assert!(out.stop_reason_changed);
        let v: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(v["choices"][0]["message"]["tool_calls"][0]["id"], "call_a");
        assert!(
            v["choices"][0]["message"]["content"].is_null(),
            "no notice on choice 0"
        );
        assert!(v["choices"][1]["message"].get("tool_calls").is_none());
        assert_eq!(v["choices"][1]["finish_reason"], "stop");
        assert!(v["choices"][1]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("Administrator policy block"));
        assert!(v["choices"][2]["message"].get("function_call").is_none());
        assert_eq!(v["choices"][2]["finish_reason"], "stop");
        assert!(v["choices"][2]["message"]["content"].is_string());
    }

    // ─── Anthropic rewriting ───────────────────────────────────────────

    #[test]
    fn anthropic_no_blocks_returns_none() {
        let mut body = json!({
            "content": [
                {"type": "tool_use", "id": "id_get_weather", "name": "get_weather", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![make_decision("get_weather", true)];
        assert!(rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).is_none());
    }

    #[test]
    fn anthropic_partial_block_inject_notice_default() {
        let mut body = json!({
            "content": [
                {"type": "text", "text": "Let me help."},
                {"type": "tool_use", "id": "id_get_weather", "name": "get_weather", "input": {}},
                {"type": "tool_use", "id": "id_delete_db", "name": "delete_db", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![
            make_decision("get_weather", true),
            make_decision("delete_db", false),
        ];
        let result = rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 1);
        assert_eq!(result.allowed_count, 1);
        assert!(!result.stop_reason_changed); // still has get_weather
        assert_eq!(result.injected_notices.len(), 1);
        // Every notice is prefix-branded so downstream tools can
        // pattern-match it unambiguously.
        assert!(result.injected_notices[0].contains("[Administrator policy block — Agentum]"));
        assert!(result.injected_notices[0].contains("delete_db"));

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let content = parsed["content"].as_array().unwrap();
        // BUG-1: text + admin notice + get_weather — the notice is inserted
        // BEFORE the first surviving tool_use (no text may follow a tool_use,
        // or the provider rejects the next request's tool_result pairing).
        assert_eq!(content.len(), 3);
        assert_eq!(content[1]["type"], "text");
        assert!(content[1]["text"].as_str().unwrap().contains("delete_db"));
        assert_eq!(content[2]["name"], "get_weather");
        assert_eq!(parsed["stop_reason"], "tool_use");
        assert_no_text_after_tool_use(content);
    }

    /// BUG-1 invariant: in an Anthropic assistant message no `text` block may
    /// follow a `tool_use` block.
    fn assert_no_text_after_tool_use(content: &[Value]) {
        let first_tool = content
            .iter()
            .position(|b| b["type"] == "tool_use")
            .unwrap_or(content.len());
        for b in &content[first_tool..] {
            assert_ne!(
                b["type"], "text",
                "text block after a tool_use: {content:?}"
            );
        }
    }

    /// BUG-1: deny → allow order (denied tool_use BEFORE the allowed one).
    #[test]
    fn anthropic_deny_then_allow_notice_precedes_surviving_tool_use() {
        let mut body = json!({
            "content": [
                {"type": "text", "text": "Checking."},
                {"type": "tool_use", "id": "id_delete_db", "name": "delete_db", "input": {}},
                {"type": "tool_use", "id": "id_get_weather", "name": "get_weather", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![
            make_decision("delete_db", false),
            make_decision("get_weather", true),
        ];
        let result = rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).unwrap();
        assert!(!result.stop_reason_changed);
        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let content = parsed["content"].as_array().unwrap();
        assert_eq!(content.len(), 3);
        assert_eq!(content[0]["text"], "Checking.");
        assert!(content[1]["text"].as_str().unwrap().contains("delete_db"));
        assert_eq!(content[2]["id"], "id_get_weather");
        assert_eq!(parsed["stop_reason"], "tool_use");
        assert_no_text_after_tool_use(content);
    }

    /// BUG-1: allow → deny → allow; every notice lands before the first
    /// surviving tool_use and both survivors keep their order.
    #[test]
    fn anthropic_allow_deny_allow_notices_before_first_tool_use() {
        let mut body = json!({
            "content": [
                {"type": "tool_use", "id": "id_get_weather", "name": "get_weather", "input": {}},
                {"type": "tool_use", "id": "id_delete_db", "name": "delete_db", "input": {}},
                {"type": "tool_use", "id": "id_get_time", "name": "get_time", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![
            make_decision("get_weather", true),
            make_decision("delete_db", false),
            make_decision("get_time", true),
        ];
        let result = rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).unwrap();
        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let content = parsed["content"].as_array().unwrap();
        assert_eq!(content.len(), 3);
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[1]["id"], "id_get_weather");
        assert_eq!(content[2]["id"], "id_get_time");
        assert_eq!(parsed["stop_reason"], "tool_use");
        assert_no_text_after_tool_use(content);
    }

    #[test]
    fn anthropic_partial_block_strip_mode() {
        let mut body = json!({
            "content": [
                {"type": "text", "text": "Let me help."},
                {"type": "tool_use", "id": "id_get_weather", "name": "get_weather", "input": {}},
                {"type": "tool_use", "id": "id_delete_db", "name": "delete_db", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![
            make_decision("get_weather", true),
            make_decision("delete_db", false),
        ];
        let result = rewrite_response_with(
            LlmProvider::Anthropic,
            &mut body,
            &decisions,
            BlockedToolResponse::Strip,
        )
        .unwrap();
        // Strip mode: no notices injected — legacy silent behaviour.
        assert!(result.injected_notices.is_empty());
        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let content = parsed["content"].as_array().unwrap();
        assert_eq!(content.len(), 2); // text + get_weather, no notice
    }

    #[test]
    fn anthropic_all_blocked_inject_notice_default() {
        let mut body = json!({
            "content": [
                {"type": "text", "text": "I'll do both."},
                {"type": "tool_use", "id": "id_delete_db", "name": "delete_db", "input": {}},
                {"type": "tool_use", "id": "id_rm_rf", "name": "rm_rf", "input": {}}
            ],
            "stop_reason": "tool_use"
        });
        let decisions = vec![
            make_decision("delete_db", false),
            make_decision("rm_rf", false),
        ];
        let result = rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 2);
        assert_eq!(result.allowed_count, 0);
        assert!(result.stop_reason_changed);
        assert_eq!(result.injected_notices.len(), 2);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(parsed["stop_reason"], "end_turn");
        let content = parsed["content"].as_array().unwrap();
        // original text + 2 admin notices (tool_use blocks removed)
        assert_eq!(content.len(), 3);
        assert_eq!(content[0]["type"], "text");
        // Both new blocks are text and carry the brand prefix.
        for block in content.iter().skip(1).take(2) {
            assert_eq!(block["type"], "text");
            assert!(block["text"]
                .as_str()
                .unwrap()
                .contains("[Administrator policy block — Agentum]"));
        }
    }

    // ─── OpenAI rewriting ──────────────────────────────────────────────

    #[test]
    fn openai_no_blocks_returns_none() {
        let mut body = json!({
            "choices": [{
                "message": {
                    "tool_calls": [
                        {"id": "id_get_weather", "function": {"name": "get_weather", "arguments": "{}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let decisions = vec![make_decision("get_weather", true)];
        assert!(rewrite_response(LlmProvider::OpenAi, &mut body, &decisions).is_none());
    }

    #[test]
    fn openai_partial_block() {
        let mut body = json!({
            "choices": [{
                "message": {
                    "tool_calls": [
                        {"id": "id_get_weather", "function": {"name": "get_weather", "arguments": "{}"}},
                        {"id": "id_delete_db", "function": {"name": "delete_db", "arguments": "{}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let decisions = vec![
            make_decision("get_weather", true),
            make_decision("delete_db", false),
        ];
        let result = rewrite_response(LlmProvider::OpenAi, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 1);
        assert!(!result.stop_reason_changed);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let tc = parsed["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap();
        assert_eq!(tc.len(), 1);
        assert_eq!(tc[0]["function"]["name"], "get_weather");
        // Notice injected into message.content alongside the surviving
        // allowed tool_call.
        assert_eq!(result.injected_notices.len(), 1);
        let content = parsed["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("[Administrator policy block — Agentum]"));
        assert!(content.contains("delete_db"));
    }

    #[test]
    fn openai_all_blocked_inject_notice_default() {
        let mut body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {"id": "id_delete_db", "function": {"name": "delete_db", "arguments": "{}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let decisions = vec![make_decision("delete_db", false)];
        let result = rewrite_response(LlmProvider::OpenAi, &mut body, &decisions).unwrap();
        assert!(result.stop_reason_changed);
        assert_eq!(result.injected_notices.len(), 1);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(parsed["choices"][0]["finish_reason"], "stop");
        assert!(parsed["choices"][0]["message"].get("tool_calls").is_none());
        // The admin notice replaces null content so the agent's
        // text-rendering path has something to display.
        let content = parsed["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("[Administrator policy block — Agentum]"));
        assert!(content.contains("delete_db"));
    }

    #[test]
    fn openai_existing_content_preserved_when_notice_injected() {
        // LLM emitted a sentence before the tool call. Make sure we
        // APPEND the notice rather than overwrite the thought.
        let mut body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Let me help with that.",
                    "tool_calls": [
                        {"id": "id_delete_db", "function": {"name": "delete_db", "arguments": "{}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let decisions = vec![make_decision("delete_db", false)];
        let result = rewrite_response(LlmProvider::OpenAi, &mut body, &decisions).unwrap();
        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let content = parsed["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.starts_with("Let me help with that."));
        assert!(content.contains("[Administrator policy block — Agentum]"));
    }

    // ─── Bedrock Converse rewriting ────────────────────────────────────

    fn make_bedrock_decision(id: &str, name: &str, allowed: bool) -> ToolCallDecision {
        ToolCallDecision {
            tool_call: DetectedToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: "{}".to_string(),
                provider: LlmProvider::BedrockConverse,
                index: 0,
            },
            allowed,
            would_block: false,
            reason: if allowed {
                None
            } else {
                Some("blocked".into())
            },
            resource: None,
            server_id: None,
            shell: None,
        }
    }

    #[test]
    fn rewrite_bedrock_converse_strips_tool_use() {
        let mut body = json!({
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [
                        {"text": "I'll do that."},
                        {"toolUse": {"toolUseId": "tu_delete", "name": "delete_db", "input": {}}}
                    ]
                }
            },
            "stopReason": "tool_use"
        });
        let decisions = vec![make_bedrock_decision("tu_delete", "delete_db", false)];
        let result = rewrite_response(LlmProvider::BedrockConverse, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 1);
        assert!(result.stop_reason_changed);
        assert_eq!(result.injected_notices.len(), 1);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(parsed["stopReason"], "end_turn");
        let content = parsed["output"]["message"]["content"].as_array().unwrap();
        // original text + 1 admin-notice text block; the toolUse block is gone.
        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["text"], "I'll do that.");
        assert!(content[1].get("toolUse").is_none());
        assert!(content[1]["text"]
            .as_str()
            .unwrap()
            .contains("[Administrator policy block — Agentum]"));
        assert!(content[1]["text"].as_str().unwrap().contains("delete_db"));
    }

    #[test]
    fn rewrite_bedrock_converse_partial_deny() {
        let mut body = json!({
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [
                        {"toolUse": {"toolUseId": "tu_weather", "name": "get_weather", "input": {}}},
                        {"toolUse": {"toolUseId": "tu_delete", "name": "delete_db", "input": {}}}
                    ]
                }
            },
            "stopReason": "tool_use"
        });
        let decisions = vec![
            make_bedrock_decision("tu_weather", "get_weather", true),
            make_bedrock_decision("tu_delete", "delete_db", false),
        ];
        let result = rewrite_response(LlmProvider::BedrockConverse, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 1);
        // get_weather toolUse survives → stopReason stays "tool_use".
        assert!(!result.stop_reason_changed);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(parsed["stopReason"], "tool_use");
        let content = parsed["output"]["message"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        // surviving toolUse first, denied call replaced with a text notice.
        assert_eq!(content[0]["toolUse"]["name"], "get_weather");
        assert!(content[1].get("toolUse").is_none());
        assert!(content[1]["text"].as_str().unwrap().contains("delete_db"));
    }

    #[test]
    fn rewrite_bedrock_converse_no_blocks_returns_none() {
        let mut body = json!({
            "output": {
                "message": {
                    "content": [
                        {"toolUse": {"toolUseId": "tu_weather", "name": "get_weather", "input": {}}}
                    ]
                }
            },
            "stopReason": "tool_use"
        });
        let decisions = vec![make_bedrock_decision("tu_weather", "get_weather", true)];
        assert!(rewrite_response(LlmProvider::BedrockConverse, &mut body, &decisions).is_none());
    }

    // ─── Gemini rewriting ──────────────────────────────────────────────

    fn make_gemini_decision(id: &str, name: &str, allowed: bool) -> ToolCallDecision {
        ToolCallDecision {
            tool_call: DetectedToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: "{}".to_string(),
                provider: LlmProvider::GeminiNative,
                index: 0,
            },
            allowed,
            would_block: false,
            reason: if allowed {
                None
            } else {
                Some("blocked".into())
            },
            resource: None,
            server_id: None,
            shell: None,
        }
    }

    #[test]
    fn rewrite_gemini_blocks_function_call() {
        // text part at index 0, functionCall at index 1 → synthetic id gemini_call_0
        let mut body = json!({
            "candidates": [{
                "content": {"role": "model", "parts": [
                    {"text": "I'll do that."},
                    {"functionCall": {"name": "delete_db", "args": {}}}
                ]},
                "finishReason": "STOP"
            }]
        });
        // First functionCall encountered → fc_index 0 → gemini_call_0.
        let decisions = vec![make_gemini_decision("gemini_call_0", "delete_db", false)];
        let result = rewrite_response(LlmProvider::GeminiNative, &mut body, &decisions).unwrap();
        assert_eq!(result.blocked_count, 1);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let parts = parsed["candidates"][0]["content"]["parts"]
            .as_array()
            .unwrap();
        // text survives, functionCall removed, admin notice appended.
        assert!(parts.iter().all(|p| p.get("functionCall").is_none()));
        assert!(parts.iter().any(|p| p
            .get("text")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .contains("delete_db")));
    }

    #[test]
    fn rewrite_gemini_no_blocks_returns_none() {
        let mut body = json!({
            "candidates": [{
                "content": {"parts": [{"functionCall": {"name": "get_weather", "args": {}}}]},
                "finishReason": "STOP"
            }]
        });
        let decisions = vec![make_gemini_decision("gemini_call_0", "get_weather", true)];
        assert!(rewrite_response(LlmProvider::GeminiNative, &mut body, &decisions).is_none());
    }

    // ─── Cohere rewriting ──────────────────────────────────────────────

    fn make_cohere_decision(id: &str, name: &str, allowed: bool) -> ToolCallDecision {
        ToolCallDecision {
            tool_call: DetectedToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: "{}".to_string(),
                provider: LlmProvider::CohereNative,
                index: 0,
            },
            allowed,
            would_block: false,
            reason: if allowed {
                None
            } else {
                Some("blocked".into())
            },
            resource: None,
            server_id: None,
            shell: None,
        }
    }

    #[test]
    fn rewrite_cohere_all_blocked_changes_finish_reason() {
        let mut body = json!({
            "message": {
                "role": "assistant",
                "tool_calls": [
                    {"id": "call_x", "type": "function",
                     "function": {"name": "delete_db", "arguments": "{}"}}
                ]
            },
            "finish_reason": "TOOL_CALL"
        });
        let decisions = vec![make_cohere_decision("call_x", "delete_db", false)];
        let result = rewrite_response(LlmProvider::CohereNative, &mut body, &decisions).unwrap();
        assert!(result.stop_reason_changed);

        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(parsed["finish_reason"], "COMPLETE");
        assert!(parsed["message"].get("tool_calls").is_none());
        // Notice injected as a text content block.
        let content = parsed["message"]["content"].as_array().unwrap();
        assert!(content
            .iter()
            .any(|c| c["text"].as_str().unwrap_or("").contains("delete_db")));
    }

    #[test]
    fn rewrite_cohere_partial_block_keeps_survivor() {
        let mut body = json!({
            "message": {
                "role": "assistant",
                "tool_calls": [
                    {"id": "call_ok", "type": "function",
                     "function": {"name": "get_weather", "arguments": "{}"}},
                    {"id": "call_bad", "type": "function",
                     "function": {"name": "delete_db", "arguments": "{}"}}
                ]
            },
            "finish_reason": "TOOL_CALL"
        });
        let decisions = vec![
            make_cohere_decision("call_ok", "get_weather", true),
            make_cohere_decision("call_bad", "delete_db", false),
        ];
        let result = rewrite_response(LlmProvider::CohereNative, &mut body, &decisions).unwrap();
        assert!(!result.stop_reason_changed);
        let parsed: Value = serde_json::from_slice(&result.body).unwrap();
        let tc = parsed["message"]["tool_calls"].as_array().unwrap();
        assert_eq!(tc.len(), 1);
        assert_eq!(tc[0]["id"], "call_ok");
    }

    #[test]
    fn notice_text_mentions_original_reason() {
        // Reason string from the policy decision is reflected in the
        // user-visible notice so agents (and downstream humans) see
        // WHY the block fired, not just THAT it fired.
        let mut body = json!({
            "content": [{"type": "tool_use", "id": "id_exfil", "name": "exfil", "input": {}}],
            "stop_reason": "tool_use"
        });
        let mut decisions = vec![make_decision("exfil", false)];
        decisions[0].reason = Some("cedar_policy_action_denied".into());
        let result = rewrite_response(LlmProvider::Anthropic, &mut body, &decisions).unwrap();
        assert!(result.injected_notices[0].contains("cedar_policy_action_denied"));
    }
}
