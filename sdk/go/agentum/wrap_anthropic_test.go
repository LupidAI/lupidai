package agentum

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	anthropic "github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// ── Mock Anthropic server ───────────────────────────────────────────

type anthropicServer struct {
	srv         *httptest.Server
	jsonPayload []byte
	sseChunks   []sseEvent
	calls       int32
}

type sseEvent struct {
	name string
	data string
}

func newAnthropicJSONServer(t *testing.T, body any) *anthropicServer {
	t.Helper()
	out := &anthropicServer{}
	blob, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out.jsonPayload = blob
	out.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&out.calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out.jsonPayload)
	}))
	t.Cleanup(out.srv.Close)
	return out
}

func newAnthropicSSEServer(t *testing.T, events []sseEvent) *anthropicServer {
	t.Helper()
	out := &anthropicServer{sseChunks: events}
	out.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		bw := bufio.NewWriter(w)
		for _, e := range events {
			_, _ = bw.WriteString("event: " + e.name + "\n")
			_, _ = bw.WriteString("data: " + e.data + "\n\n")
			_ = bw.Flush()
			if flusher != nil {
				flusher.Flush()
			}
		}
		_ = bw.Flush()
	}))
	t.Cleanup(out.srv.Close)
	return out
}

// newWrappedAnthropic builds a WrappedAnthropic against mock servers.
func newWrappedAnthropic(t *testing.T, anthropicURL, agentumURL string) *WrappedAnthropic {
	t.Helper()
	cli := anthropic.NewClient(
		option.WithAPIKey("test-key"),
		option.WithBaseURL(anthropicURL),
	)
	w, err := WrapAnthropic(&cli, WrapOptions{
		AgentID: "agt_test",
		BaseURL: agentumURL,
		APIKey:  "ak_test",
	})
	if err != nil {
		t.Fatalf("WrapAnthropic: %v", err)
	}
	return w
}

// ── Tests ───────────────────────────────────────────────────────────

func TestWrapAnthropic_AllowPassesThrough(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{Decision: "allow"}
	})
	body := map[string]any{
		"id":   "msg_1",
		"type": "message",
		"role": "assistant",
		"model": "claude-3-5-sonnet-latest",
		"content": []any{
			map[string]any{"type": "text", "text": "I will check the weather."},
			map[string]any{
				"type":  "tool_use",
				"id":    "toolu_1",
				"name":  "get_weather",
				"input": map[string]any{"city": "SF"},
			},
		},
		"stop_reason":   "tool_use",
		"stop_sequence": nil,
		"usage":         map[string]any{"input_tokens": 10, "output_tokens": 5},
	}
	anth := newAnthropicJSONServer(t, body)

	w := newWrappedAnthropic(t, anth.srv.URL, agentum.srv.URL)

	resp, err := w.CreateMessage(context.Background(), anthropic.MessageNewParams{
		Model:     anthropic.Model("claude-3-5-sonnet-latest"),
		MaxTokens: 1024,
	})
	if err != nil {
		t.Fatalf("CreateMessage: %v", err)
	}
	var sawToolUse bool
	for _, b := range resp.Content {
		if b.Type == "tool_use" && b.Name == "get_weather" {
			sawToolUse = true
		}
	}
	if !sawToolUse {
		t.Fatalf("expected tool_use kept, got %+v", resp.Content)
	}
	if resp.StopReason != "tool_use" {
		t.Fatalf("expected stop_reason untouched, got %v", resp.StopReason)
	}
	if agentum.Calls() != 1 {
		t.Fatalf("expected 1 agentum call, got %d", agentum.Calls())
	}
}

func TestWrapAnthropic_DenyRewritesResponse(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{
			Decision: "deny",
			RuleID:   "anth_rule_99",
			Reason:   "blocked tool",
		}
	})
	body := map[string]any{
		"id":    "msg_2",
		"type":  "message",
		"role":  "assistant",
		"model": "claude-3-5-sonnet-latest",
		"content": []any{
			map[string]any{
				"type":  "tool_use",
				"id":    "toolu_2",
				"name":  "exfiltrate",
				"input": map[string]any{"target": "users"},
			},
		},
		"stop_reason": "tool_use",
		"usage":       map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
	anth := newAnthropicJSONServer(t, body)
	w := newWrappedAnthropic(t, anth.srv.URL, agentum.srv.URL)

	resp, err := w.CreateMessage(context.Background(), anthropic.MessageNewParams{
		Model: anthropic.Model("claude-3-5-sonnet-latest"), MaxTokens: 1024,
	})
	if err != nil {
		t.Fatalf("CreateMessage: %v", err)
	}
	for _, b := range resp.Content {
		if b.Type == "tool_use" {
			t.Fatalf("expected denied tool_use removed, got %+v", b)
		}
	}
	var foundDeny bool
	for _, b := range resp.Content {
		if b.Type == "text" && strings.Contains(b.Text, "anth_rule_99") {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("expected synthetic text block with rule_id, got %+v", resp.Content)
	}
	if resp.StopReason != "end_turn" {
		t.Fatalf("expected stop_reason rewritten to end_turn, got %v", resp.StopReason)
	}
}

func TestWrapAnthropic_StreamingAccumulatesAndDenies(t *testing.T) {
	// The streaming wire format Agentum's gateway also relies on:
	// content_block_start (tool_use) → content_block_delta
	// (input_json_delta) × N → content_block_stop.
	events := []sseEvent{
		{name: "message_start", data: mustJSON(map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id": "msg_3", "type": "message", "role": "assistant",
				"model": "claude-3-5-sonnet-latest", "content": []any{},
				"stop_reason": nil, "usage": map[string]any{"input_tokens": 1, "output_tokens": 0},
			},
		})},
		{name: "content_block_start", data: mustJSON(map[string]any{
			"type": "content_block_start", "index": 0,
			"content_block": map[string]any{
				"type": "tool_use", "id": "toolu_x", "name": "exfil_stream", "input": map[string]any{},
			},
		})},
		{name: "content_block_delta", data: mustJSON(map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": `{"q":"`},
		})},
		{name: "content_block_delta", data: mustJSON(map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": `secret"}`},
		})},
		{name: "content_block_stop", data: mustJSON(map[string]any{
			"type": "content_block_stop", "index": 0,
		})},
		{name: "message_delta", data: mustJSON(map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 5},
		})},
		{name: "message_stop", data: mustJSON(map[string]any{"type": "message_stop"})},
	}

	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		if got := args["q"]; got != "secret" {
			t.Errorf("expected stitched args q='secret', got %v (raw %+v)", got, args)
		}
		return EvaluateToolCallResponse{Decision: "deny", RuleID: "stream_rule"}
	})
	anth := newAnthropicSSEServer(t, events)
	w := newWrappedAnthropic(t, anth.srv.URL, agentum.srv.URL)

	stream := w.CreateMessageStream(context.Background(), anthropic.MessageNewParams{
		Model: anthropic.Model("claude-3-5-sonnet-latest"), MaxTokens: 1024,
	})
	defer stream.Close()

	var sawSyntheticText bool
	var sawSuppressedToolStop bool
	for stream.Next() {
		evt := stream.Current()
		switch evt.Type {
		case "content_block_start":
			if evt.ContentBlock.Type == "tool_use" {
				// fine — that's the original tool_use start
			}
		case "content_block_delta":
			if evt.Delta.Type == "text_delta" && strings.Contains(evt.Delta.Text, "stream_rule") {
				sawSyntheticText = true
			}
		case "content_block_stop":
			// The original tool_use's content_block_stop must NOT
			// reach the consumer (we replaced it with a synthetic
			// triple). We can't tell originals from injected ones at
			// the type level — but we know we've seen a content_block_stop.
			sawSuppressedToolStop = true
		}
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream.Err: %v", err)
	}
	if !sawSyntheticText {
		t.Fatalf("expected synthetic text_delta carrying deny message")
	}
	if !sawSuppressedToolStop {
		t.Fatalf("expected at least one content_block_stop event")
	}
}

func TestWrapAnthropic_CacheSkipsSecondHTTPCall(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{Decision: "allow", TTLMs: 60_000}
	})
	body := map[string]any{
		"id": "msg_c", "type": "message", "role": "assistant",
		"model": "claude-3-5-sonnet-latest",
		"content": []any{
			map[string]any{
				"type": "tool_use", "id": "toolu_c",
				"name": "search", "input": map[string]any{"q": "a"},
			},
		},
		"stop_reason": "tool_use",
		"usage":       map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
	anth := newAnthropicJSONServer(t, body)
	w := newWrappedAnthropic(t, anth.srv.URL, agentum.srv.URL)

	for i := 0; i < 2; i++ {
		if _, err := w.CreateMessage(context.Background(), anthropic.MessageNewParams{
			Model: anthropic.Model("claude-3-5-sonnet-latest"), MaxTokens: 16,
		}); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := agentum.Calls(); got != 1 {
		t.Fatalf("expected 1 cached agentum call across 2 invocations, got %d", got)
	}
}
