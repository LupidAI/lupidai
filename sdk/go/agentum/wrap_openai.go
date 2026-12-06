// In-process OpenAI wrapper that gates every tool call through Cedar
// before the result is returned to the caller. Built against
// `github.com/sashabaranov/go-openai` — the de-facto community SDK
// (≈9.5k GitHub stars at time of writing, used by LangChainGo, the
// majority of public Go agent frameworks, and shipped as an explicit
// integration target by OpenRouter / Together / Fireworks). The
// official `github.com/openai/openai-go` was considered but rejected:
// it currently lags feature-parity with the Python/TS clients and is
// not what most Go agent authors are reaching for in 2026.
//
// Why an explicit wrapper rather than a monkeypatch: Go has no runtime
// reflection over methods that would let us replace `(*openai.Client).
// CreateChatCompletion` in place. The user constructs an `openai.Client`
// as usual and passes it to `WrapOpenAI`; the returned WrappedOpenAI
// exposes the same two hot-path methods with the same signatures, plus
// `Underlying()` for callers who need the unwrapped client (file
// uploads, embeddings, etc.).

package agentum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	openai "github.com/sashabaranov/go-openai"
)

// WrappedOpenAI is a drop-in replacement for `*openai.Client` whose
// `CreateChatCompletion` and `CreateChatCompletionStream` methods route
// every model-emitted tool_call through Agentum's Cedar policy engine
// before they reach the caller. Denied tool_calls are stripped from the
// response and replaced with a synthetic assistant message that
// surfaces the policy reason.
//
// Use Underlying() to reach the wrapped client for non-chat APIs
// (embeddings, files, audio, etc.) — those paths are passed through
// untouched.
type WrappedOpenAI struct {
	inner *openai.Client
	cedar *CedarClient
	opts  WrapOptions
}

// WrapOpenAI wraps a `*openai.Client` with an Agentum policy gate.
//
// Returns an error when opts.AgentID is empty or the embedded
// CedarClient cannot be constructed (missing BaseURL / APIKey).
//
//	cli := openai.NewClient(os.Getenv("OPENAI_API_KEY"))
//	wrapped, err := agentum.WrapOpenAI(cli, agentum.WrapOptions{
//	    AgentID: agent.AgentID,
//	    BaseURL: "http://agentum:7071",
//	    APIKey:  os.Getenv("AGENTUM_API_KEY"),
//	})
//	resp, err := wrapped.CreateChatCompletion(ctx, req)
func WrapOpenAI(client *openai.Client, opts WrapOptions) (wrapped *WrappedOpenAI, err error) {
	if client == nil {
		return nil, errors.New("agentum.WrapOpenAI: client is nil")
	}
	if opts.AgentID == "" {
		return nil, errors.New("agentum.WrapOpenAI: opts.AgentID is required")
	}
	cedar, err := opts.resolveCedarClient()
	if err != nil {
		return nil, fmt.Errorf("agentum.WrapOpenAI: %w", err)
	}
	return &WrappedOpenAI{
		inner: client,
		cedar: cedar,
		opts:  opts,
	}, nil
}

// Underlying returns the wrapped *openai.Client. Use for non-chat APIs
// (embeddings, files, etc.) that don't need a policy gate.
func (w *WrappedOpenAI) Underlying() *openai.Client { return w.inner }

// Cedar returns the embedded Cedar client. Useful when callers need to
// invalidate the cache after a manual policy edit.
func (w *WrappedOpenAI) Cedar() *CedarClient { return w.cedar }

// CreateChatCompletion forwards to the wrapped client and then filters
// tool_calls through Agentum policy before returning.
//
// Behaviour per choice:
//   - Choice with no tool_calls: returned unchanged.
//   - All tool_calls allowed: returned unchanged.
//   - One or more denied: denied calls are removed, the assistant
//     message gains a synthetic content string explaining the block,
//     and FinishReason is rewritten to "stop" if no calls remain.
//
// On a transport error talking to Agentum the call is denied unless
// WrapOptions.FailOpen is true (default: false / fail-closed).
func (w *WrappedOpenAI) CreateChatCompletion(
	ctx context.Context,
	req openai.ChatCompletionRequest,
) (response openai.ChatCompletionResponse, err error) {
	// Sidecar observe-prompt POST. Fire-and-forget with bounded retries
	// inside the helper. Brings Go SDK to parity with TS / Python which
	// already capture prompts; without this, the Agentum dashboard's
	// "prompts observed" view is blind to Go agents (only tool decisions
	// surface), which makes incident triage materially harder.
	w.observePromptForRequest(ctx, req)

	resp, err := w.inner.CreateChatCompletion(ctx, req)
	if err != nil {
		return resp, err
	}
	for i := range resp.Choices {
		w.filterChoice(ctx, &resp.Choices[i])
	}
	return resp, nil
}

// observePromptForRequest builds an Agentum PromptObservation from a
// `go-openai` request and posts it asynchronously. Non-fatal: any
// failure inside the helper is logged but never propagated.
func (w *WrappedOpenAI) observePromptForRequest(
	ctx context.Context,
	req openai.ChatCompletionRequest,
) {
	if w.opts.BaseURL == "" || w.opts.APIKey == "" {
		// Caller supplied a bare CedarClient without BaseURL/APIKey on
		// WrapOptions — observe-prompt needs those to address the API.
		return
	}
	messages := make([]ObserveMessage, 0, len(req.Messages))
	for _, m := range req.Messages {
		// MultiContent isn't flattened in go-openai's ChatMessage type;
		// fall back to .Content (the common-case string field).
		messages = append(messages, TruncateMessage(m.Role, m.Content, 0))
	}
	params := map[string]any{}
	if req.Temperature != 0 {
		params["temperature"] = req.Temperature
	}
	if req.MaxTokens != 0 {
		params["max_tokens"] = req.MaxTokens
	}
	if req.TopP != 0 {
		params["top_p"] = req.TopP
	}
	if req.Stream {
		params["stream"] = true
	}
	obs := PromptObservation{
		AgentID:         w.opts.AgentID,
		Provider:        "openai",
		Model:           req.Model,
		Params:          params,
		Messages:        messages,
		ToolsAdvertised: req.Tools,
	}
	defaults := ObservePromptDefaults{
		BaseURL:    w.opts.BaseURL,
		APIKey:     w.opts.APIKey,
		HTTPClient: w.opts.HTTPClient,
		Timeout:    2 * time.Second,
		MaxRetries: 1,
	}
	PostObservePromptAsync(ctx, defaults, obs)
}

// filterChoice mutates a single choice in place: evaluates each
// tool_call, drops denied ones, and rewrites the message + finish_reason
// to keep the response valid for downstream consumers.
func (w *WrappedOpenAI) filterChoice(ctx context.Context, choice *openai.ChatCompletionChoice) {
	if len(choice.Message.ToolCalls) == 0 {
		return
	}
	kept := make([]openai.ToolCall, 0, len(choice.Message.ToolCalls))
	denyMsgs := make([]string, 0)
	for _, tc := range choice.Message.ToolCalls {
		if tc.Type != "" && tc.Type != openai.ToolTypeFunction {
			// Non-function tool types (e.g. retrieval) aren't gated by
			// the Cedar `tool:<name>` action contract. Pass through.
			kept = append(kept, tc)
			continue
		}
		decision, evalErr := w.evaluate(ctx, tc.Function.Name, tc.Function.Arguments)
		if evalErr != nil && !w.opts.FailOpen {
			denyMsgs = append(denyMsgs, w.opts.denyMessageFor(tc.Function.Name, nil)+
				" (transport error: "+evalErr.Error()+")")
			continue
		}
		if evalErr == nil && !decision.Allow() {
			denyMsgs = append(denyMsgs, w.opts.denyMessageFor(tc.Function.Name, decision))
			continue
		}
		kept = append(kept, tc)
	}
	choice.Message.ToolCalls = kept
	if len(denyMsgs) > 0 {
		extra := joinLines(denyMsgs)
		if choice.Message.Content == "" {
			choice.Message.Content = extra
		} else {
			choice.Message.Content = choice.Message.Content + "\n\n" + extra
		}
	}
	if len(kept) == 0 && choice.FinishReason == openai.FinishReasonToolCalls {
		choice.FinishReason = openai.FinishReasonStop
	}
}

// evaluate parses the JSON arguments string and asks the Cedar gate.
// Malformed JSON is forwarded as a nil arguments map — the policy
// can still match on the tool name, and the caller's audit trail
// records the raw arguments in the original tool_call.
func (w *WrappedOpenAI) evaluate(
	ctx context.Context,
	toolName, argsJSON string,
) (decision *EvaluateToolCallResponse, err error) {
	var args map[string]any
	if argsJSON != "" {
		_ = json.Unmarshal([]byte(argsJSON), &args)
	}
	resp, err := w.cedar.Evaluate(ctx, w.opts.AgentID, toolName, args)
	if err != nil {
		return nil, err
	}
	if w.opts.OnDecision != nil {
		w.opts.OnDecision(toolName, args, resp)
	}
	return resp, nil
}

// joinLines joins messages with a blank-line separator without pulling
// in `strings.Join` for a 3-LOC helper.
func joinLines(msgs []string) string {
	switch len(msgs) {
	case 0:
		return ""
	case 1:
		return msgs[0]
	}
	out := msgs[0]
	for _, m := range msgs[1:] {
		out += "\n\n" + m
	}
	return out
}

// ── Streaming ────────────────────────────────────────────────────────

// WrappedOpenAIStream wraps `*openai.ChatCompletionStream` so the
// caller can iterate tool_calls with the same Recv()/Close() shape as
// the underlying SDK. Tool-call deltas are accumulated by `index`
// (matching the OpenAI SSE wire-format) and policy-checked when the
// stream emits `finish_reason == "tool_calls"`. Denied calls are
// rewritten before the final chunk reaches the caller.
//
// All non-tool-call chunks are forwarded immediately and unmodified —
// the caller sees normal tokens flow with zero added latency.
type WrappedOpenAIStream struct {
	inner *openai.ChatCompletionStream
	w     *WrappedOpenAI
	ctx   context.Context

	// Per-choice tool_call accumulator, keyed by choice index → tool
	// call index. ChatGPT only ever emits choice index 0 for streaming
	// completions, but we key on it anyway to stay correct if the API
	// later changes.
	accs map[int]map[int]*streamToolCallAcc

	// pendingFinal, when non-nil, is emitted on the next Recv() call
	// after the underlying stream returns io.EOF or a final
	// finish_reason chunk that we needed to rewrite. Hands the rewrite
	// to the caller without re-ordering deltas.
	pendingFinal *openai.ChatCompletionStreamResponse

	closed bool
}

type streamToolCallAcc struct {
	id       string
	toolType openai.ToolType
	name     string
	args     string
}

// CreateChatCompletionStream forwards to the wrapped client. The
// returned stream gates tool_calls just like the non-streaming path.
func (w *WrappedOpenAI) CreateChatCompletionStream(
	ctx context.Context,
	req openai.ChatCompletionRequest,
) (stream *WrappedOpenAIStream, err error) {
	innerStream, err := w.inner.CreateChatCompletionStream(ctx, req)
	if err != nil {
		return nil, err
	}
	return &WrappedOpenAIStream{
		inner: innerStream,
		w:     w,
		ctx:   ctx,
		accs:  make(map[int]map[int]*streamToolCallAcc),
	}, nil
}

// Recv returns the next chunk. When the underlying stream emits
// `finish_reason: tool_calls`, the chunk is held back until every
// accumulated tool_call has been Cedar-evaluated; the final chunk is
// then rewritten to drop denied calls and is returned on the next
// Recv() invocation.
func (s *WrappedOpenAIStream) Recv() (response openai.ChatCompletionStreamResponse, err error) {
	if s.pendingFinal != nil {
		out := *s.pendingFinal
		s.pendingFinal = nil
		return out, nil
	}
	chunk, err := s.inner.Recv()
	if err != nil {
		return chunk, err
	}
	for i := range chunk.Choices {
		s.ingestChoice(&chunk.Choices[i])
	}
	// Rewrite on a finish_reason boundary.
	for i := range chunk.Choices {
		c := &chunk.Choices[i]
		if c.FinishReason != openai.FinishReasonToolCalls {
			continue
		}
		s.rewriteFinishedChoice(c)
	}
	return chunk, nil
}

// ingestChoice merges the choice's tool_call deltas into the
// accumulator. Tracks both `id`/`type` (set on the first delta) and
// `name`/`arguments` (concatenated across deltas).
func (s *WrappedOpenAIStream) ingestChoice(c *openai.ChatCompletionStreamChoice) {
	if len(c.Delta.ToolCalls) == 0 {
		return
	}
	choiceMap, ok := s.accs[c.Index]
	if !ok {
		choiceMap = make(map[int]*streamToolCallAcc)
		s.accs[c.Index] = choiceMap
	}
	for _, part := range c.Delta.ToolCalls {
		idx := 0
		if part.Index != nil {
			idx = *part.Index
		}
		acc, ok := choiceMap[idx]
		if !ok {
			acc = &streamToolCallAcc{}
			choiceMap[idx] = acc
		}
		if part.ID != "" {
			acc.id = part.ID
		}
		if part.Type != "" {
			acc.toolType = part.Type
		}
		if part.Function.Name != "" {
			acc.name += part.Function.Name
		}
		if part.Function.Arguments != "" {
			acc.args += part.Function.Arguments
		}
	}
}

// rewriteFinishedChoice evaluates every accumulated tool_call for the
// terminal choice and rewrites the chunk in place: denied entries are
// dropped from `delta.tool_calls`, the assistant content gets a
// synthetic explanation, and the finish_reason flips to "stop" if all
// calls were denied.
func (s *WrappedOpenAIStream) rewriteFinishedChoice(c *openai.ChatCompletionStreamChoice) {
	choiceMap := s.accs[c.Index]
	if len(choiceMap) == 0 {
		return
	}
	// Iterate in deterministic order so the rewritten Delta.ToolCalls
	// preserves the original tool_call order for the caller.
	indices := sortedIntKeys(choiceMap)
	kept := make([]openai.ToolCall, 0, len(indices))
	denyMsgs := make([]string, 0)
	for _, idx := range indices {
		acc := choiceMap[idx]
		idxCopy := idx
		tc := openai.ToolCall{
			Index:    &idxCopy,
			ID:       acc.id,
			Type:     acc.toolType,
			Function: openai.FunctionCall{Name: acc.name, Arguments: acc.args},
		}
		if tc.Type != "" && tc.Type != openai.ToolTypeFunction {
			kept = append(kept, tc)
			continue
		}
		decision, evalErr := s.w.evaluate(s.ctx, acc.name, acc.args)
		if evalErr != nil && !s.w.opts.FailOpen {
			denyMsgs = append(denyMsgs, s.w.opts.denyMessageFor(acc.name, nil)+
				" (transport error: "+evalErr.Error()+")")
			continue
		}
		if evalErr == nil && !decision.Allow() {
			denyMsgs = append(denyMsgs, s.w.opts.denyMessageFor(acc.name, decision))
			continue
		}
		kept = append(kept, tc)
	}
	c.Delta.ToolCalls = kept
	if len(denyMsgs) > 0 {
		extra := joinLines(denyMsgs)
		if c.Delta.Content == "" {
			c.Delta.Content = extra
		} else {
			c.Delta.Content = c.Delta.Content + "\n\n" + extra
		}
	}
	if len(kept) == 0 {
		c.FinishReason = openai.FinishReasonStop
	}
	// Reset the accumulator so the same stream can host a new round
	// (rare in practice but possible with parallel tool batches).
	delete(s.accs, c.Index)
}

// Close releases the underlying SSE stream.
func (s *WrappedOpenAIStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

// sortedIntKeys returns the keys of m sorted ascending. Tiny helper —
// avoids a `sort` import shared across files.
func sortedIntKeys(m map[int]*streamToolCallAcc) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Insertion sort: tool-call counts per response are tiny (≤ ~20).
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j-1] > keys[j]; j-- {
			keys[j-1], keys[j] = keys[j], keys[j-1]
		}
	}
	return keys
}
