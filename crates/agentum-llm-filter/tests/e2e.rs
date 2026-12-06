//! End-to-end integration tests for the LLM filter pipeline.
//!
//! Each test exercises the full path:
//!   detect_provider → parse_response → evaluate_tool_calls
//!   → [Gate 3 argument rules] → rewrite_response
//!
//! No external services needed — these are pure in-process tests using
//! realistic API response payloads from Anthropic and OpenAI.

use agentum_llm_filter::*;

// ─── Realistic API response payloads ─────────────────────────────────────────

/// Anthropic Messages API response with two tool_use blocks.
fn anthropic_two_tools_response() -> serde_json::Value {
    serde_json::json!({
        "id": "msg_01XFDUDYJgAACzvnptvVoYEL",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [
            {
                "type": "text",
                "text": "I'll check the weather and also look up your account."
            },
            {
                "type": "tool_use",
                "id": "toolu_01A09q90qw90lq917835lq9",
                "name": "get_weather",
                "input": {"location": "San Francisco", "unit": "celsius"}
            },
            {
                "type": "tool_use",
                "id": "toolu_01B02x80xw80mx028946mx0",
                "name": "delete_database",
                "input": {"confirm": true}
            }
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 450, "output_tokens": 120}
    })
}

/// OpenAI Chat Completions response with two tool calls.
fn openai_two_tools_response() -> serde_json::Value {
    serde_json::json!({
        "id": "chatcmpl-abc123",
        "object": "chat.completion",
        "model": "gpt-4o-2024-05-13",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_abc123",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": "{\"location\":\"San Francisco\"}"
                        }
                    },
                    {
                        "id": "call_def456",
                        "type": "function",
                        "function": {
                            "name": "admin_delete_user",
                            "arguments": "{\"user_id\":\"u-123\"}"
                        }
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 100, "completion_tokens": 50}
    })
}

/// Bedrock Converse response with two tool calls.
fn bedrock_converse_two_tools_response() -> serde_json::Value {
    serde_json::json!({
        "output": {
            "message": {
                "role": "assistant",
                "content": [
                    {"text": "I'll check the weather and look up the account."},
                    {
                        "toolUse": {
                            "toolUseId": "tooluse_weather",
                            "name": "get_weather",
                            "input": {"location": "San Francisco"}
                        }
                    },
                    {
                        "toolUse": {
                            "toolUseId": "tooluse_delete",
                            "name": "delete_database",
                            "input": {"confirm": true}
                        }
                    }
                ]
            }
        },
        "stopReason": "tool_use",
        "usage": {"inputTokens": 450, "outputTokens": 120}
    })
}

/// Anthropic response with only text (no tool calls).
fn anthropic_text_only_response() -> serde_json::Value {
    serde_json::json!({
        "id": "msg_text_only",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "content": [
            {"type": "text", "text": "The weather in SF is 18°C and sunny."}
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 50, "output_tokens": 30}
    })
}

/// Anthropic request body for provider detection + prompt extraction.
fn anthropic_request_body() -> serde_json::Value {
    serde_json::json!({
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 1024,
        "messages": [
            {
                "role": "user",
                "content": "What's the weather in San Francisco?"
            }
        ],
        "tools": [
            {
                "name": "get_weather",
                "description": "Get weather for a location",
                "input_schema": {"type": "object"}
            }
        ]
    })
}

/// OpenAI request body.
fn openai_request_body() -> serde_json::Value {
    serde_json::json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "Check the weather in NYC"}
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Get weather",
                    "parameters": {"type": "object"}
                }
            }
        ],
        "stream": false
    })
}

// ─── E2E: Anthropic full pipeline ────────────────────────────────────────────

#[test]
fn e2e_anthropic_detect_parse_evaluate_rewrite() {
    // Step 1: Detect provider
    let provider = detect_provider("api.anthropic.com", "/v1/messages");
    assert_eq!(provider, Some(LlmProvider::Anthropic));
    let provider = provider.unwrap();

    // Step 2: Parse response — should find 2 tool calls
    let body = anthropic_two_tools_response();
    let parsed = parse_response(provider, &body).expect("should parse");
    assert_eq!(parsed.tool_calls.len(), 2);
    assert_eq!(parsed.tool_calls[0].name, "get_weather");
    assert_eq!(parsed.tool_calls[1].name, "delete_database");
    assert_eq!(parsed.stop_reason, "tool_use");

    // Step 3: Evaluate — allow get_weather, block delete_database
    let declared: Vec<String> = vec!["get_weather".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);
    assert_eq!(decisions.len(), 2);
    assert!(decisions[0].allowed, "get_weather should be allowed");
    assert!(!decisions[1].allowed, "delete_database should be blocked");
    assert!(decisions[1]
        .reason
        .as_ref()
        .unwrap()
        .contains("declared_tools"));

    // Step 4: Rewrite — strip delete_database, fix stop_reason
    let mut body_mut = body.clone();
    let rewritten = rewrite_response(provider, &mut body_mut, &decisions);
    assert!(rewritten.is_some(), "should rewrite when blocking");
    let rw = rewritten.unwrap();
    assert_eq!(rw.blocked_count, 1);
    assert_eq!(rw.allowed_count, 1);

    // Verify the rewritten body. Default mode (InjectNotice) inserts
    // a synthetic text block per blocked tool so the agent surfaces
    // the block to the user instead of silently losing the call.
    // BUG-1: the notice goes BEFORE the surviving tool_use — a text
    // block after a tool_use breaks the client's next request.
    let content = body_mut["content"].as_array().unwrap();
    assert_eq!(content.len(), 3, "text + 1 admin notice text + get_weather");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "text");
    assert_eq!(content[2]["type"], "tool_use");
    assert_eq!(content[2]["name"], "get_weather");
    assert!(content[1]["text"]
        .as_str()
        .unwrap()
        .contains("Administrator policy block"));
    assert!(content[1]["text"]
        .as_str()
        .unwrap()
        .contains("delete_database"));
    assert_eq!(rw.injected_notices.len(), 1);

    // stop_reason should NOT change because one tool call survived
    assert_eq!(body_mut["stop_reason"], "tool_use");
}

#[test]
fn e2e_anthropic_all_tools_blocked() {
    let provider = LlmProvider::Anthropic;
    let body = anthropic_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    // Block everything — empty declared_tools under the ENFORCE posture, which
    // is the default-deny core: empty declared = deny-ALL-tools. (Under the
    // legacy Inherit posture an empty declared set is the "unconstrained"
    // sentinel and allows through — see `evaluate_tool_calls_simple` +
    // `simple_eval_empty_declared_is_unconstrained`; GOVERNED-CAPABILITY-
    // LIFECYCLE Phase A makes "block all tools" an explicit, supported posture.)
    let declared: Vec<String> = vec![];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Enforce,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);
    assert!(!decisions[0].allowed);
    assert!(!decisions[1].allowed);

    let mut body_mut = body.clone();
    let rw = rewrite_response(provider, &mut body_mut, &decisions).unwrap();
    assert_eq!(rw.blocked_count, 2);
    assert_eq!(rw.allowed_count, 0);
    assert!(
        rw.stop_reason_changed,
        "stop_reason must change to end_turn"
    );
    assert_eq!(body_mut["stop_reason"], "end_turn");
    // Default InjectNotice mode: each blocked tool gets an admin text
    // block appended, so the agent has two "blocked by policy"
    // messages to surface to the user.
    assert_eq!(rw.injected_notices.len(), 2);

    // Original text block + 2 admin-notice text blocks remain.
    let content = body_mut["content"].as_array().unwrap();
    assert_eq!(content.len(), 3);
    assert_eq!(content[0]["type"], "text");
    for block in content.iter().skip(1).take(2) {
        assert_eq!(block["type"], "text");
        assert!(block["text"]
            .as_str()
            .unwrap()
            .contains("Administrator policy block"));
    }
}

#[test]
fn e2e_anthropic_all_tools_allowed() {
    let provider = LlmProvider::Anthropic;
    let body = anthropic_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    // Allow everything with wildcard
    let declared: Vec<String> = vec!["*".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);
    assert!(decisions[0].allowed);
    assert!(decisions[1].allowed);

    // No rewrite needed — fast path
    let mut body_mut = body.clone();
    let rw = rewrite_response(provider, &mut body_mut, &decisions);
    assert!(rw.is_none(), "should be None when nothing blocked");
}

#[test]
fn e2e_anthropic_text_only_passthrough() {
    let provider = LlmProvider::Anthropic;
    let body = anthropic_text_only_response();
    let parsed = parse_response(provider, &body);
    // No tool calls → None (no tool calls to evaluate)
    assert!(
        parsed.is_none() || parsed.unwrap().tool_calls.is_empty(),
        "text-only response should have no tool calls"
    );
}

// ─── E2E: OpenAI full pipeline ───────────────────────────────────────────────

#[test]
fn e2e_openai_detect_parse_evaluate_rewrite() {
    // Step 1: Detect
    let provider = detect_provider("api.openai.com", "/v1/chat/completions");
    assert_eq!(provider, Some(LlmProvider::OpenAi));
    let provider = provider.unwrap();

    // Step 2: Parse
    let body = openai_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();
    assert_eq!(parsed.tool_calls.len(), 2);
    assert_eq!(parsed.tool_calls[0].name, "get_weather");
    assert_eq!(parsed.tool_calls[1].name, "admin_delete_user");

    // Step 3: Evaluate — allow get_weather only
    let declared: Vec<String> = vec!["get_weather".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);
    assert!(decisions[0].allowed);
    assert!(!decisions[1].allowed);

    // Step 4: Rewrite
    let mut body_mut = body.clone();
    let rw = rewrite_response(provider, &mut body_mut, &decisions).unwrap();
    assert_eq!(rw.blocked_count, 1);
    assert_eq!(rw.allowed_count, 1);

    let tool_calls = body_mut["choices"][0]["message"]["tool_calls"]
        .as_array()
        .unwrap();
    assert_eq!(tool_calls.len(), 1);
    assert_eq!(tool_calls[0]["function"]["name"], "get_weather");
    // finish_reason stays "tool_calls" because one survived
    assert_eq!(body_mut["choices"][0]["finish_reason"], "tool_calls");
}

#[test]
fn e2e_openai_all_tools_blocked() {
    let provider = LlmProvider::OpenAi;
    let body = openai_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    // Enforce posture: empty declared = deny-ALL-tools (the default-deny core).
    // See the Anthropic counterpart above for the Inherit-vs-Enforce rationale.
    let declared: Vec<String> = vec![];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Enforce,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);

    let mut body_mut = body.clone();
    let rw = rewrite_response(provider, &mut body_mut, &decisions).unwrap();
    assert_eq!(rw.blocked_count, 2);
    assert!(rw.stop_reason_changed);
    assert_eq!(body_mut["choices"][0]["finish_reason"], "stop");
    // tool_calls key should be removed entirely
    assert!(body_mut["choices"][0]["message"]["tool_calls"].is_null());
}

// ─── E2E: Async evaluation with Cedar policy callback ────────────────────────

#[tokio::test]
async fn e2e_cedar_gate_blocks_allowed_tool() {
    // Scenario: get_weather IS in declared_tools (Gate 1 passes)
    //           but Cedar policy denies it (Gate 2 blocks)
    let provider = LlmProvider::Anthropic;
    let body = anthropic_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    let declared: Vec<String> = vec!["get_weather".into(), "delete_database".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };

    // Cedar policy: deny everything
    let decisions = agentum_llm_filter::evaluator::evaluate_tool_calls(
        &parsed.tool_calls,
        &ctx,
        |_, _, _, _| async { agentum_llm_filter::ToolCallVerdict::plain(false) },
    )
    .await;

    assert!(!decisions[0].allowed, "policy should block get_weather");
    assert!(!decisions[1].allowed, "policy should block delete_database");
    // Commit 3d6ddcf2 deliberately changed the Gate-2 deny reason so it no
    // longer mis-attributes grant denials to Cedar: the fence runs the per-tool
    // grant allow-list AND Cedar, so a deny is often the grant, not a Cedar
    // rule. The policy_check callback here is a generic deny, not specifically
    // a Cedar-rule deny, so the reason is the neutral "not authorized by
    // policy" string (evaluator.rs:146-149). Assert the real current reason.
    assert!(decisions[0]
        .reason
        .as_ref()
        .unwrap()
        .contains("not authorized by policy"));
    assert!(decisions[1]
        .reason
        .as_ref()
        .unwrap()
        .contains("not authorized by policy"));
}

#[tokio::test]
async fn e2e_cedar_gate_selective_policy() {
    // Scenario: Both tools in declared_tools, but Cedar only allows get_weather
    let provider = LlmProvider::Anthropic;
    let body = anthropic_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    let declared: Vec<String> = vec!["get_weather".into(), "delete_database".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };

    // Cedar allows only tool:get_weather
    let decisions = agentum_llm_filter::evaluator::evaluate_tool_calls(
        &parsed.tool_calls,
        &ctx,
        |_agent, action, _tenant, _args| {
            let allowed = action == "tool:get_weather";
            async move { agentum_llm_filter::ToolCallVerdict::plain(allowed) }
        },
    )
    .await;

    assert!(decisions[0].allowed, "get_weather should pass Cedar");
    assert!(!decisions[1].allowed, "delete_database should fail Cedar");
}

#[tokio::test]
async fn e2e_declared_tools_gate_skips_cedar() {
    // Scenario: Tool NOT in declared_tools — should never reach Cedar
    let provider = LlmProvider::OpenAi;
    let body = openai_two_tools_response();
    let parsed = parse_response(provider, &body).unwrap();

    // Only get_weather is declared — admin_delete_user is not
    let declared: Vec<String> = vec!["get_weather".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };

    let decisions = agentum_llm_filter::evaluator::evaluate_tool_calls(
        &parsed.tool_calls,
        &ctx,
        |_agent, action, _tenant, _args| {
            // Can't capture &mut in async closure directly, so we verify
            // by always returning true — if Cedar is called for admin_delete_user,
            // it would show as allowed, which we assert against.
            async move {
                let _ = action;
                // allow everything through Cedar
                agentum_llm_filter::ToolCallVerdict::plain(true)
            }
        },
    )
    .await;

    // get_weather: declared=yes, cedar=yes → allowed
    assert!(decisions[0].allowed);
    // admin_delete_user: declared=no → blocked at Gate 1, Cedar never called
    assert!(!decisions[1].allowed);
    assert!(
        decisions[1]
            .reason
            .as_ref()
            .unwrap()
            .contains("declared_tools"),
        "should be blocked by declared_tools, not Cedar"
    );
}

// ─── E2E: Wildcard declared_tools ────────────────────────────────────────────

#[test]
fn e2e_wildcard_prefix_matching() {
    let provider = LlmProvider::Anthropic;
    let mut body = anthropic_two_tools_response();
    // Rename tools to test wildcard
    body["content"][1]["name"] = serde_json::json!("stripe.charges.create");
    body["content"][2]["name"] = serde_json::json!("github.repos.delete");

    let parsed = parse_response(provider, &body).unwrap();
    assert_eq!(parsed.tool_calls[0].name, "stripe.charges.create");
    assert_eq!(parsed.tool_calls[1].name, "github.repos.delete");

    // declared: stripe.* (should match stripe.charges.create)
    let declared: Vec<String> = vec!["stripe.*".into()];
    let ctx = EvalContext {
        agent_id: "agent-e2e",
        session_id: "sess-e2e",
        tenant_id: "tenant-e2e",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };
    let decisions =
        agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);
    assert!(
        decisions[0].allowed,
        "stripe.* should match stripe.charges.create"
    );
    assert!(
        !decisions[1].allowed,
        "stripe.* should NOT match github.repos.delete"
    );
}

// ─── E2E: Provider detection ─────────────────────────────────────────────────

#[test]
fn e2e_provider_detection_all_variants() {
    // Anthropic
    assert_eq!(
        detect_provider("api.anthropic.com", "/v1/messages"),
        Some(LlmProvider::Anthropic)
    );
    // OpenAI
    assert_eq!(
        detect_provider("api.openai.com", "/v1/chat/completions"),
        Some(LlmProvider::OpenAi)
    );
    // Azure OpenAI
    assert_eq!(
        detect_provider(
            "mycompany.openai.azure.com",
            "/openai/deployments/gpt-4o/chat/completions"
        ),
        Some(LlmProvider::OpenAi)
    );
    // Not an LLM API path
    assert_eq!(detect_provider("api.github.com", "/repos"), None);
    assert_eq!(detect_provider("example.com", "/api/data"), None);
    // Any host serving /v1/messages IS detected (covers self-hosted, LiteLLM, etc.)
    assert_eq!(
        detect_provider("my-proxy.internal.corp", "/v1/messages"),
        Some(LlmProvider::Anthropic)
    );
    // Any host serving /v1/chat/completions IS detected (Groq, Together, vLLM, etc.)
    assert_eq!(
        detect_provider("vllm.internal:8000", "/v1/chat/completions"),
        Some(LlmProvider::OpenAi)
    );
}

// ─── E2E: Request scanning ───────────────────────────────────────────────────

#[test]
fn e2e_prompt_extraction_anthropic() {
    let body = anthropic_request_body();
    let text = extract_prompt_text(LlmProvider::Anthropic, &body);
    assert!(
        text.contains("weather in San Francisco"),
        "should extract user message text"
    );
}

#[test]
fn e2e_prompt_extraction_openai() {
    let body = openai_request_body();
    let text = extract_prompt_text(LlmProvider::OpenAi, &body);
    assert!(
        text.contains("weather in NYC"),
        "should extract user message text"
    );
}

#[test]
fn e2e_request_meta_extraction() {
    let body = anthropic_request_body();
    let meta = extract_request_meta(LlmProvider::Anthropic, &body);
    assert_eq!(meta.model, "claude-sonnet-4-20250514");
    assert!(!meta.streaming);
    assert_eq!(meta.tools_requested, vec!["get_weather"]);

    let body = openai_request_body();
    let meta = extract_request_meta(LlmProvider::OpenAi, &body);
    assert_eq!(meta.model, "gpt-4o");
    assert!(!meta.streaming);
}

// ─── E2E: SSE streaming ─────────────────────────────────────────────────────

#[test]
fn e2e_sse_anthropic_streaming_tool_blocked() {
    // Simulate a full Anthropic SSE tool call sequence
    let events = vec![
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-20250514\",\"stop_reason\":null,\"usage\":{\"input_tokens\":100,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"delete_database\",\"input\":{}}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"confirm\\\": true}\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":50}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ];

    let declared: Vec<String> = vec!["get_weather".into()]; // NOT delete_database
    let ctx = EvalContext {
        agent_id: "agent-sse",
        session_id: "sess-sse",
        tenant_id: "tenant-sse",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };

    let mut parser = SseParser::new();
    let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

    let mut output = Vec::new();
    for event_str in &events {
        let parsed_events = parser.feed(event_str.as_bytes());
        for (event, raw) in &parsed_events {
            let out = tracker.feed_event(event, raw, &ctx);
            output.extend_from_slice(&out);
        }
    }
    let final_out = tracker.flush(&ctx);
    output.extend_from_slice(&final_out);

    let output_str = String::from_utf8_lossy(&output);
    // The blocked tool call can no longer be EXECUTED: the `tool_use`
    // content block is gone, replaced by a visible admin block-notice text
    // block (the notice itself names the tool to explain the denial).
    assert!(
        !output_str.contains("\"type\":\"tool_use\""),
        "blocked tool_use block should be stripped from SSE output"
    );
    assert!(
        output_str.contains("[Administrator policy block — Agentum]"),
        "a visible block-notice should be injected for the blocked tool call"
    );
    // message_start should still pass through
    assert!(
        output_str.contains("message_start"),
        "non-tool events should pass through"
    );
}

#[test]
fn e2e_sse_anthropic_streaming_tool_allowed() {
    let events = vec![
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-20250514\",\"stop_reason\":null,\"usage\":{\"input_tokens\":100,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"location\\\": \\\"SF\\\"}\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ];

    let declared: Vec<String> = vec!["get_weather".into()];
    let ctx = EvalContext {
        agent_id: "agent-sse",
        session_id: "sess-sse",
        tenant_id: "tenant-sse",
        declared_tools: &declared,
        trust_level: "medium",
        posture: GovernancePosture::Inherit,
    };

    let mut parser = SseParser::new();
    let mut tracker = StreamingToolCallTracker::new(LlmProvider::Anthropic);

    let mut output = Vec::new();
    for event_str in &events {
        let parsed_events = parser.feed(event_str.as_bytes());
        for (event, raw) in &parsed_events {
            let out = tracker.feed_event(event, raw, &ctx);
            output.extend_from_slice(&out);
        }
    }
    output.extend_from_slice(&tracker.flush(&ctx));

    let output_str = String::from_utf8_lossy(&output);
    // Allowed tool call events should all be present
    assert!(
        output_str.contains("get_weather"),
        "allowed tool call should be in SSE output"
    );
    assert!(
        output_str.contains("content_block_start"),
        "tool block events should pass through"
    );
}

// ─── E2E: Malformed / edge cases ─────────────────────────────────────────────

#[test]
fn e2e_malformed_json_passes_through() {
    // Invalid JSON should not crash — parse_response returns None
    let body: serde_json::Value = serde_json::json!({"random": "data", "not_a_response": true});
    assert!(parse_response(LlmProvider::Anthropic, &body).is_none());
    assert!(parse_response(LlmProvider::OpenAi, &body).is_none());
}

#[test]
fn e2e_empty_tool_calls_array() {
    // Response with empty tool_calls — should parse but have 0 tool calls
    let body = serde_json::json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Sure, here's the answer.",
                "tool_calls": []
            },
            "finish_reason": "stop"
        }]
    });
    let parsed = parse_response(LlmProvider::OpenAi, &body);
    // Either None or parsed with 0 tool calls — both are correct
    if let Some(p) = parsed {
        assert!(p.tool_calls.is_empty());
    }
}

#[test]
fn e2e_streaming_detection() {
    assert!(is_streaming_request(&serde_json::json!({"stream": true})));
    assert!(!is_streaming_request(&serde_json::json!({"stream": false})));
    assert!(!is_streaming_request(
        &serde_json::json!({"model": "gpt-4o"})
    ));
}

// ─── E2E: Rewrite Content-Length correctness ─────────────────────────────────

#[test]
fn e2e_rewrite_produces_valid_json() {
    // After rewriting, the output must be valid JSON and parseable
    for provider in [
        LlmProvider::Anthropic,
        LlmProvider::OpenAi,
        LlmProvider::BedrockConverse,
    ] {
        let body = match provider {
            LlmProvider::Anthropic => anthropic_two_tools_response(),
            LlmProvider::OpenAi => openai_two_tools_response(),
            LlmProvider::BedrockConverse => bedrock_converse_two_tools_response(),
            LlmProvider::BedrockInvokePassthrough
            | LlmProvider::GeminiNative
            | LlmProvider::CohereNative => unreachable!("not in loop"),
        };
        let parsed = parse_response(provider, &body).unwrap();

        let declared: Vec<String> = vec!["get_weather".into()];
        let ctx = EvalContext {
            agent_id: "agent-e2e",
            session_id: "sess-e2e",
            tenant_id: "tenant-e2e",
            declared_tools: &declared,
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions =
            agentum_llm_filter::evaluator::evaluate_tool_calls_simple(&parsed.tool_calls, &ctx);

        let mut body_mut = body.clone();
        let rw = rewrite_response(provider, &mut body_mut, &decisions).unwrap();

        // Verify the rewritten body is valid JSON
        let re_serialized = serde_json::to_string(&body_mut);
        assert!(re_serialized.is_ok(), "rewritten body must be valid JSON");

        // Verify the byte length matches what we'd send
        let bytes = re_serialized.unwrap();
        assert_eq!(rw.body.len(), bytes.len(), "body length must match");
    }
}
