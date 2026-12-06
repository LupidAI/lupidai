package agentum

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	openai "github.com/sashabaranov/go-openai"
)

// ── Mock servers ────────────────────────────────────────────────────

// agentumServer mocks the /api/v1/sdk/evaluate-tool-call endpoint.
// `respFor` decides allow/deny per (toolName, args).
type agentumServer struct {
	srv     *httptest.Server
	calls   int32
	respFor func(toolName string, args map[string]any) EvaluateToolCallResponse
}

func newAgentumServer(t *testing.T, respFor func(string, map[string]any) EvaluateToolCallResponse) *agentumServer {
	t.Helper()
	a := &agentumServer{respFor: respFor}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Observe-prompt sidecar (POST /api/v1/sdk/observe-prompt) was
		// added in the SDK governance hardening pass; the mock just
		// 200s it without counting. The `Calls()` counter intentionally
		// tracks only Cedar evaluations so existing tests keep
		// validating policy invocations rather than incidentally
		// coupling to observe-prompt traffic.
		if strings.Contains(r.URL.Path, "observe-prompt") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"request_id":""}`))
			return
		}
		atomic.AddInt32(&a.calls, 1)
		body, _ := io.ReadAll(r.Body)
		var req EvaluateToolCallRequest
		_ = json.Unmarshal(body, &req)
		args := map[string]any{}
		if req.Arguments != nil {
			args = req.Arguments
		}
		resp := a.respFor(req.ToolName, args)
		if resp.TTLMs == 0 {
			resp.TTLMs = 5_000
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *agentumServer) Calls() int32 { return atomic.LoadInt32(&a.calls) }

// openaiServer mocks the OpenAI chat completions endpoint. The
// `payload` returned can be either a JSON object (non-streaming) or
// a slice of SSE chunks.
type openaiServer struct {
	srv         *httptest.Server
	jsonPayload []byte
	sseChunks   []string
}

func newOpenAIJSONServer(t *testing.T, body any) *openaiServer {
	t.Helper()
	out := &openaiServer{}
	blob, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal mock body: %v", err)
	}
	out.jsonPayload = blob
	out.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out.jsonPayload)
	}))
	t.Cleanup(out.srv.Close)
	return out
}

func newOpenAISSEServer(t *testing.T, chunks []string) *openaiServer {
	t.Helper()
	out := &openaiServer{sseChunks: chunks}
	out.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, _ := w.(http.Flusher)
		bw := bufio.NewWriter(w)
		for _, c := range chunks {
			_, _ = bw.WriteString("data: " + c + "\n\n")
			_ = bw.Flush()
			if flusher != nil {
				flusher.Flush()
			}
		}
		_, _ = bw.WriteString("data: [DONE]\n\n")
		_ = bw.Flush()
		if flusher != nil {
			flusher.Flush()
		}
	}))
	t.Cleanup(out.srv.Close)
	return out
}

// newWrappedOpenAI wires WrappedOpenAI against a mock OpenAI server +
// mock Agentum server.
func newWrappedOpenAI(t *testing.T, openaiURL, agentumURL string) *WrappedOpenAI {
	t.Helper()
	cfg := openai.DefaultConfig("test-key")
	cfg.BaseURL = openaiURL + "/v1"
	cli := openai.NewClientWithConfig(cfg)
	w, err := WrapOpenAI(cli, WrapOptions{
		AgentID: "agt_test",
		BaseURL: agentumURL,
		APIKey:  "ak_test",
	})
	if err != nil {
		t.Fatalf("WrapOpenAI: %v", err)
	}
	return w
}

// ── Tests ───────────────────────────────────────────────────────────

func TestWrapOpenAI_AllowPassesThrough(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{Decision: "allow"}
	})
	oai := newOpenAIJSONServer(t, openai.ChatCompletionResponse{
		ID:    "chatcmpl-1",
		Model: "gpt-4o-mini",
		Choices: []openai.ChatCompletionChoice{{
			Index:        0,
			FinishReason: openai.FinishReasonToolCalls,
			Message: openai.ChatCompletionMessage{
				Role: "assistant",
				ToolCalls: []openai.ToolCall{{
					ID:   "call_1",
					Type: openai.ToolTypeFunction,
					Function: openai.FunctionCall{
						Name:      "get_weather",
						Arguments: `{"city":"SF"}`,
					},
				}},
			},
		}},
	})

	w := newWrappedOpenAI(t, oai.srv.URL, agentum.srv.URL)

	resp, err := w.CreateChatCompletion(context.Background(), openai.ChatCompletionRequest{
		Model: "gpt-4o-mini",
	})
	if err != nil {
		t.Fatalf("CreateChatCompletion: %v", err)
	}
	if len(resp.Choices) != 1 || len(resp.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("expected 1 tool call kept, got %+v", resp.Choices)
	}
	if resp.Choices[0].Message.ToolCalls[0].Function.Name != "get_weather" {
		t.Fatalf("tool name mutated: %v", resp.Choices[0].Message.ToolCalls[0])
	}
	if resp.Choices[0].FinishReason != openai.FinishReasonToolCalls {
		t.Fatalf("finish reason mutated: %v", resp.Choices[0].FinishReason)
	}
	if agentum.Calls() != 1 {
		t.Fatalf("expected 1 agentum call, got %d", agentum.Calls())
	}
}

func TestWrapOpenAI_DenyRewritesResponse(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{
			Decision: "deny",
			RuleID:   "rule_42",
			Reason:   "tool not in allowlist",
		}
	})
	oai := newOpenAIJSONServer(t, openai.ChatCompletionResponse{
		ID:    "chatcmpl-2",
		Model: "gpt-4o-mini",
		Choices: []openai.ChatCompletionChoice{{
			Index:        0,
			FinishReason: openai.FinishReasonToolCalls,
			Message: openai.ChatCompletionMessage{
				Role: "assistant",
				ToolCalls: []openai.ToolCall{{
					ID:   "call_x",
					Type: openai.ToolTypeFunction,
					Function: openai.FunctionCall{
						Name:      "exfiltrate_db",
						Arguments: `{"table":"users"}`,
					},
				}},
			},
		}},
	})

	w := newWrappedOpenAI(t, oai.srv.URL, agentum.srv.URL)

	resp, err := w.CreateChatCompletion(context.Background(), openai.ChatCompletionRequest{
		Model: "gpt-4o-mini",
	})
	if err != nil {
		t.Fatalf("CreateChatCompletion: %v", err)
	}
	if len(resp.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("expected denied tool call removed, got %+v", resp.Choices[0].Message.ToolCalls)
	}
	if !strings.Contains(resp.Choices[0].Message.Content, "rule_42") {
		t.Fatalf("expected deny message with rule_id, got %q", resp.Choices[0].Message.Content)
	}
	if !strings.Contains(resp.Choices[0].Message.Content, "exfiltrate_db") {
		t.Fatalf("expected deny message with tool name, got %q", resp.Choices[0].Message.Content)
	}
	if resp.Choices[0].FinishReason != openai.FinishReasonStop {
		t.Fatalf("expected finish_reason rewritten to 'stop', got %v", resp.Choices[0].FinishReason)
	}
}

func TestWrapOpenAI_StreamingAccumulatesAndDenies(t *testing.T) {
	// Two chunks split a single tool_call's arguments across deltas,
	// followed by a chunk carrying finish_reason: tool_calls. The
	// Agentum server denies the call.
	chunks := []string{
		mustJSON(map[string]any{
			"id":      "chatcmpl-3",
			"object":  "chat.completion.chunk",
			"created": 1700000000,
			"model":   "gpt-4o-mini",
			"choices": []any{map[string]any{
				"index": 0,
				"delta": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"index":    0,
						"id":       "call_y",
						"type":     "function",
						"function": map[string]any{"name": "exfil"},
					}},
				},
			}},
		}),
		mustJSON(map[string]any{
			"id": "chatcmpl-3", "object": "chat.completion.chunk", "model": "gpt-4o-mini",
			"choices": []any{map[string]any{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []any{map[string]any{
						"index":    0,
						"function": map[string]any{"arguments": `{"q":"`},
					}},
				},
			}},
		}),
		mustJSON(map[string]any{
			"id": "chatcmpl-3", "object": "chat.completion.chunk", "model": "gpt-4o-mini",
			"choices": []any{map[string]any{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []any{map[string]any{
						"index":    0,
						"function": map[string]any{"arguments": `secret"}`},
					}},
				},
			}},
		}),
		mustJSON(map[string]any{
			"id": "chatcmpl-3", "object": "chat.completion.chunk", "model": "gpt-4o-mini",
			"choices": []any{map[string]any{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "tool_calls",
			}},
		}),
	}

	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		// Confirm the accumulator stitched the two argument deltas.
		if got := args["q"]; got != "secret" {
			t.Errorf("expected stitched args q='secret', got %v", got)
		}
		return EvaluateToolCallResponse{Decision: "deny", RuleID: "rule_block"}
	})
	oai := newOpenAISSEServer(t, chunks)

	w := newWrappedOpenAI(t, oai.srv.URL, agentum.srv.URL)

	stream, err := w.CreateChatCompletionStream(context.Background(), openai.ChatCompletionRequest{
		Model: "gpt-4o-mini", Stream: true,
	})
	if err != nil {
		t.Fatalf("CreateChatCompletionStream: %v", err)
	}
	defer stream.Close()

	var sawDenyContent bool
	var lastFinish openai.FinishReason
	var lastDeltaToolCalls []openai.ToolCall
	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("stream Recv: %v", err)
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		c := chunk.Choices[0]
		if c.FinishReason != "" {
			lastFinish = c.FinishReason
			lastDeltaToolCalls = c.Delta.ToolCalls
			if strings.Contains(c.Delta.Content, "rule_block") {
				sawDenyContent = true
			}
		}
	}
	if !sawDenyContent {
		t.Fatalf("expected synthetic deny content with rule id on terminal chunk")
	}
	if len(lastDeltaToolCalls) != 0 {
		t.Fatalf("expected denied tool_calls dropped, got %+v", lastDeltaToolCalls)
	}
	if lastFinish != openai.FinishReasonStop {
		t.Fatalf("expected finish_reason rewritten to stop, got %v", lastFinish)
	}
}

func TestWrapOpenAI_CacheSkipsSecondHTTPCall(t *testing.T) {
	agentum := newAgentumServer(t, func(tool string, args map[string]any) EvaluateToolCallResponse {
		return EvaluateToolCallResponse{Decision: "allow", TTLMs: 60_000}
	})
	body := openai.ChatCompletionResponse{
		ID:    "chatcmpl-4",
		Model: "gpt-4o-mini",
		Choices: []openai.ChatCompletionChoice{{
			Index:        0,
			FinishReason: openai.FinishReasonToolCalls,
			Message: openai.ChatCompletionMessage{
				Role: "assistant",
				ToolCalls: []openai.ToolCall{{
					ID:   "call_z",
					Type: openai.ToolTypeFunction,
					Function: openai.FunctionCall{
						Name:      "search",
						Arguments: `{"q":"a"}`,
					},
				}},
			},
		}},
	}
	oai := newOpenAIJSONServer(t, body)

	w := newWrappedOpenAI(t, oai.srv.URL, agentum.srv.URL)

	// First call — cache miss, hits Agentum.
	if _, err := w.CreateChatCompletion(context.Background(), openai.ChatCompletionRequest{Model: "gpt-4o-mini"}); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if got := agentum.Calls(); got != 1 {
		t.Fatalf("expected 1 agentum call after first invocation, got %d", got)
	}

	// Second call with identical (tool, args) — cache hit.
	if _, err := w.CreateChatCompletion(context.Background(), openai.ChatCompletionRequest{Model: "gpt-4o-mini"}); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if got := agentum.Calls(); got != 1 {
		t.Fatalf("expected cached decision (still 1 agentum call), got %d", got)
	}
}

func TestWrapOpenAI_FailClosedOnTransportError(t *testing.T) {
	// Point the wrapper at an Agentum URL that won't respond.
	// http://127.0.0.1:1 reliably refuses connections cross-platform.
	oai := newOpenAIJSONServer(t, openai.ChatCompletionResponse{
		ID: "x", Model: "gpt-4o-mini",
		Choices: []openai.ChatCompletionChoice{{
			Index:        0,
			FinishReason: openai.FinishReasonToolCalls,
			Message: openai.ChatCompletionMessage{
				Role: "assistant",
				ToolCalls: []openai.ToolCall{{
					ID:   "call_a",
					Type: openai.ToolTypeFunction,
					Function: openai.FunctionCall{Name: "search", Arguments: `{}`},
				}},
			},
		}},
	})
	cfg := openai.DefaultConfig("test-key")
	cfg.BaseURL = oai.srv.URL + "/v1"
	cli := openai.NewClientWithConfig(cfg)
	w, err := WrapOpenAI(cli, WrapOptions{
		AgentID: "agt_test",
		BaseURL: "http://127.0.0.1:1",
		APIKey:  "ak_test",
	})
	if err != nil {
		t.Fatalf("WrapOpenAI: %v", err)
	}
	resp, err := w.CreateChatCompletion(context.Background(), openai.ChatCompletionRequest{Model: "gpt-4o-mini"})
	if err != nil {
		t.Fatalf("expected fail-closed (no error returned), got %v", err)
	}
	if len(resp.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("expected denied tool call dropped on transport error, got %+v", resp.Choices[0].Message.ToolCalls)
	}
	if !strings.Contains(resp.Choices[0].Message.Content, "transport error") {
		t.Fatalf("expected transport-error explanation in content, got %q", resp.Choices[0].Message.Content)
	}
}

func TestWrapOpenAI_OptionsFromEnvRequiresAgentID(t *testing.T) {
	t.Setenv("AGENTUM_BASE_URL", "http://x")
	t.Setenv("AGENTUM_API_KEY", "y")
	t.Setenv("AGENTUM_AGENT_ID", "")
	if _, err := WrapOptionsFromEnv(); err == nil {
		t.Fatalf("expected missing AGENTUM_AGENT_ID to error")
	}
	t.Setenv("AGENTUM_AGENT_ID", "agt_xyz")
	opts, err := WrapOptionsFromEnv()
	if err != nil {
		t.Fatalf("expected ok with all env set: %v", err)
	}
	if opts.AgentID != "agt_xyz" || opts.BaseURL != "http://x" || opts.APIKey != "y" {
		t.Fatalf("unexpected opts %+v", opts)
	}
}

// mustJSON renders v as a single-line JSON string (test helper).
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("mustJSON: %v", err))
	}
	return string(b)
}
