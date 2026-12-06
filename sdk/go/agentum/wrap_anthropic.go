// In-process Anthropic wrapper. Same shape as WrapOpenAI: takes the
// official `github.com/anthropics/anthropic-sdk-go` client, returns a
// thin façade exposing the two hot-path methods used by Go agents
// (`CreateMessage` / `CreateMessageStream`). Every `tool_use` content
// block produced by the model is evaluated against Cedar before the
// caller sees the response. Denied blocks are dropped and a
// synthetic `text` block surfaces the policy reason.
//
// `Anthropic` only ships an official SDK at
// `github.com/anthropics/anthropic-sdk-go`, so there's no equivalent
// "popularity" choice to make as with OpenAI — that SDK is the target.

package agentum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	anthropic "github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	ssestream "github.com/anthropics/anthropic-sdk-go/packages/ssestream"
)

// WrappedAnthropic is a drop-in replacement for `*anthropic.Client`'s
// hot-path methods. Construct via WrapAnthropic and call
// `CreateMessage` / `CreateMessageStream`. Use Underlying() for any
// non-message API surface (counts, files, etc.) — those calls don't
// emit tool_use blocks and need no policy gate.
type WrappedAnthropic struct {
	inner *anthropic.Client
	cedar *CedarClient
	opts  WrapOptions
}

// WrapAnthropic wraps an `*anthropic.Client` with an Agentum policy gate.
//
//	cli := anthropic.NewClient(option.WithAPIKey(os.Getenv("ANTHROPIC_API_KEY")))
//	wrapped, err := agentum.WrapAnthropic(&cli, agentum.WrapOptions{
//	    AgentID: agent.AgentID,
//	    BaseURL: "http://agentum:7071",
//	    APIKey:  os.Getenv("AGENTUM_API_KEY"),
//	})
//	resp, err := wrapped.CreateMessage(ctx, params)
func WrapAnthropic(client *anthropic.Client, opts WrapOptions) (wrapped *WrappedAnthropic, err error) {
	if client == nil {
		return nil, errors.New("agentum.WrapAnthropic: client is nil")
	}
	if opts.AgentID == "" {
		return nil, errors.New("agentum.WrapAnthropic: opts.AgentID is required")
	}
	cedar, err := opts.resolveCedarClient()
	if err != nil {
		return nil, fmt.Errorf("agentum.WrapAnthropic: %w", err)
	}
	return &WrappedAnthropic{
		inner: client,
		cedar: cedar,
		opts:  opts,
	}, nil
}

// Underlying returns the wrapped *anthropic.Client.
func (w *WrappedAnthropic) Underlying() *anthropic.Client { return w.inner }

// Cedar returns the embedded Cedar client.
func (w *WrappedAnthropic) Cedar() *CedarClient { return w.cedar }

// CreateMessage forwards to `client.Messages.New` and then filters
// every `tool_use` content block through Cedar. Denied blocks are
// removed; the assistant content gains a synthetic `text` block
// explaining the block. StopReason flips to "end_turn" if every
// tool_use was denied.
func (w *WrappedAnthropic) CreateMessage(
	ctx context.Context,
	params anthropic.MessageNewParams,
	requestOpts ...option.RequestOption,
) (response *anthropic.Message, err error) {
	resp, err := w.inner.Messages.New(ctx, params, requestOpts...)
	if err != nil {
		return resp, err
	}
	w.filterMessage(ctx, resp)
	return resp, nil
}

// filterMessage mutates `m.Content` in place: drops denied tool_use
// blocks and appends a synthetic text block for each denial.
func (w *WrappedAnthropic) filterMessage(ctx context.Context, m *anthropic.Message) {
	if m == nil || len(m.Content) == 0 {
		return
	}
	hadToolUse := false
	for _, blk := range m.Content {
		if blk.Type == "tool_use" {
			hadToolUse = true
			break
		}
	}
	if !hadToolUse {
		return
	}
	kept := make([]anthropic.ContentBlockUnion, 0, len(m.Content))
	denyMsgs := make([]string, 0)
	for _, blk := range m.Content {
		if blk.Type != "tool_use" {
			kept = append(kept, blk)
			continue
		}
		decision, evalErr := w.evaluateToolUseBlock(ctx, &blk)
		if evalErr != nil && !w.opts.FailOpen {
			denyMsgs = append(denyMsgs, w.opts.denyMessageFor(blk.Name, nil)+
				" (transport error: "+evalErr.Error()+")")
			continue
		}
		if evalErr == nil && !decision.Allow() {
			denyMsgs = append(denyMsgs, w.opts.denyMessageFor(blk.Name, decision))
			continue
		}
		kept = append(kept, blk)
	}
	for _, msg := range denyMsgs {
		if textBlock, ok := newSyntheticTextBlock(msg); ok {
			kept = append(kept, textBlock)
		}
	}
	m.Content = kept

	// Recompute StopReason — if every tool_use was filtered out, the
	// caller should not loop expecting tool results.
	stillHasToolUse := false
	for _, blk := range m.Content {
		if blk.Type == "tool_use" {
			stillHasToolUse = true
			break
		}
	}
	if !stillHasToolUse && m.StopReason == "tool_use" {
		m.StopReason = "end_turn"
	}
}

// evaluateToolUseBlock parses the `input` JSON of a tool_use block and
// asks the Cedar gate.
func (w *WrappedAnthropic) evaluateToolUseBlock(
	ctx context.Context,
	blk *anthropic.ContentBlockUnion,
) (decision *EvaluateToolCallResponse, err error) {
	var args map[string]any
	if len(blk.Input) > 0 && string(blk.Input) != "null" {
		_ = json.Unmarshal(blk.Input, &args)
	}
	resp, err := w.cedar.Evaluate(ctx, w.opts.AgentID, blk.Name, args)
	if err != nil {
		return nil, err
	}
	if w.opts.OnDecision != nil {
		w.opts.OnDecision(blk.Name, args, resp)
	}
	return resp, nil
}

// newSyntheticTextBlock builds a ContentBlockUnion with type=text and
// the given message text. We construct it via JSON round-trip because
// `ContentBlockUnion` carries an unexported `JSON.raw` field that the
// Anthropic SDK uses for variant dispatch — building the struct with a
// plain literal would leave that field empty and break downstream
// `AsText()` / `AsAny()` calls.
func newSyntheticTextBlock(text string) (anthropic.ContentBlockUnion, bool) {
	payload := map[string]any{"type": "text", "text": text}
	raw, err := json.Marshal(payload)
	if err != nil {
		return anthropic.ContentBlockUnion{}, false
	}
	var out anthropic.ContentBlockUnion
	if err := json.Unmarshal(raw, &out); err != nil {
		return anthropic.ContentBlockUnion{}, false
	}
	return out, true
}

// ── Streaming ────────────────────────────────────────────────────────

// WrappedAnthropicStream wraps Anthropic's `*ssestream.Stream` so the
// caller iterates with the same Next/Current/Err/Close shape. Tool-use
// content blocks are accumulated across `content_block_start` (which
// carries `name` + `id`) and `content_block_delta` (which carries
// `input_json_delta.partial_json`). When the matching
// `content_block_stop` arrives the buffered tool_use is policy-checked;
// denied calls have their stop event replaced with a synthetic text
// block carrying the policy reason.
//
// Like the OpenAI variant, ordinary text deltas pass through
// immediately and unmodified — gating is invisible until a tool_use
// block actually finishes.
type WrappedAnthropicStream struct {
	inner *ssestream.Stream[anthropic.MessageStreamEventUnion]
	w     *WrappedAnthropic
	ctx   context.Context

	// blocks tracks per-index tool_use accumulators. Keyed by content
	// block index — Anthropic streams emit at most one open block per
	// index at a time, so this is safe to overwrite at content_block_start.
	blocks map[int64]*streamAnthroAcc

	// pending is a queue of synthetic events to surface ahead of the
	// next inner event. Used to inject deny-text blocks once a denied
	// tool_use is finalized.
	pending []anthropic.MessageStreamEventUnion

	cur    anthropic.MessageStreamEventUnion
	err    error
	closed bool

	// suppress is set when the most recent Next() should be hidden
	// from the caller (e.g. the original content_block_stop for a
	// denied tool_use). It instructs the next call to advance again
	// rather than returning the prior chunk.
	suppress bool
}

type streamAnthroAcc struct {
	id      string
	name    string
	args    string
	isToolUse bool
	denied  bool
}

// CreateMessageStream forwards to `client.Messages.NewStreaming`.
func (w *WrappedAnthropic) CreateMessageStream(
	ctx context.Context,
	params anthropic.MessageNewParams,
	requestOpts ...option.RequestOption,
) (stream *WrappedAnthropicStream) {
	innerStream := w.inner.Messages.NewStreaming(ctx, params, requestOpts...)
	return &WrappedAnthropicStream{
		inner:  innerStream,
		w:      w,
		ctx:    ctx,
		blocks: make(map[int64]*streamAnthroAcc),
	}
}

// Next advances the stream. Returns false on end-of-stream or error.
func (s *WrappedAnthropicStream) Next() bool {
	for {
		// Drain any synthetic events first so they're surfaced in
		// the natural ordering ahead of the next inner event.
		if len(s.pending) > 0 {
			s.cur = s.pending[0]
			s.pending = s.pending[1:]
			return true
		}
		if !s.inner.Next() {
			s.err = s.inner.Err()
			return false
		}
		evt := s.inner.Current()
		injected, suppress := s.handleEvent(&evt)
		if len(injected) > 0 {
			s.pending = append(s.pending, injected...)
		}
		if suppress {
			// Original event withheld — go round again.
			continue
		}
		s.cur = evt
		return true
	}
}

// handleEvent ingests a stream event into the accumulator and returns
// any synthetic events that should be surfaced after it (or in place of
// it, if `suppress` is true).
func (s *WrappedAnthropicStream) handleEvent(
	evt *anthropic.MessageStreamEventUnion,
) (injected []anthropic.MessageStreamEventUnion, suppress bool) {
	switch evt.Type {
	case "content_block_start":
		idx := evt.Index
		acc := &streamAnthroAcc{}
		// Prefer the typed access; fall back to raw JSON when the
		// implicit-subunion fields are empty (the typed dispatch is
		// lazy and not all builds populate ContentBlock for tool_use).
		blockType := evt.ContentBlock.Type
		blockID := evt.ContentBlock.ID
		blockName := evt.ContentBlock.Name
		var inlineInput any
		if evt.ContentBlock.Input != nil {
			inlineInput = evt.ContentBlock.Input
		}
		if blockType == "" {
			if raw := evt.RawJSON(); raw != "" {
				var rawEvt struct {
					ContentBlock struct {
						Type  string `json:"type"`
						ID    string `json:"id"`
						Name  string `json:"name"`
						Input any    `json:"input"`
					} `json:"content_block"`
				}
				if err := json.Unmarshal([]byte(raw), &rawEvt); err == nil {
					blockType = rawEvt.ContentBlock.Type
					if blockID == "" {
						blockID = rawEvt.ContentBlock.ID
					}
					if blockName == "" {
						blockName = rawEvt.ContentBlock.Name
					}
					if inlineInput == nil {
						inlineInput = rawEvt.ContentBlock.Input
					}
				}
			}
		}
		if blockType == "tool_use" {
			acc.isToolUse = true
			acc.id = blockID
			acc.name = blockName
			if inlineInput != nil {
				if blob, err := json.Marshal(inlineInput); err == nil && string(blob) != "null" && string(blob) != "{}" {
					acc.args = string(blob)
				}
			}
		}
		s.blocks[idx] = acc
	case "content_block_delta":
		idx := evt.Index
		acc, ok := s.blocks[idx]
		if !ok {
			break
		}
		if !acc.isToolUse {
			break
		}
		// The SDK's typed `evt.Delta` field is an implicit subunion
		// that only carries fields populated for the active variant.
		// In practice we observe `input_json_delta` events sometimes
		// arriving with `Delta.Type == ""` because the variant
		// dispatch happens lazily — fall back to parsing the raw
		// JSON of the event, which the SDK preserves verbatim.
		if evt.Delta.Type == "input_json_delta" && evt.Delta.PartialJSON != "" {
			acc.args += evt.Delta.PartialJSON
		} else if raw := evt.RawJSON(); raw != "" {
			var rawEvt struct {
				Delta struct {
					Type        string `json:"type"`
					PartialJSON string `json:"partial_json"`
				} `json:"delta"`
			}
			if err := json.Unmarshal([]byte(raw), &rawEvt); err == nil &&
				rawEvt.Delta.Type == "input_json_delta" {
				acc.args += rawEvt.Delta.PartialJSON
			}
		}
	case "content_block_stop":
		idx := evt.Index
		acc, ok := s.blocks[idx]
		if !ok || !acc.isToolUse {
			break
		}
		decision, evalErr := s.evaluateAcc(acc)
		allow := evalErr == nil && decision.Allow()
		if evalErr != nil && s.w.opts.FailOpen {
			allow = true
		}
		if !allow {
			acc.denied = true
			var msg string
			if evalErr != nil {
				msg = s.w.opts.denyMessageFor(acc.name, nil) +
					" (transport error: " + evalErr.Error() + ")"
			} else {
				msg = s.w.opts.denyMessageFor(acc.name, decision)
			}
			injected = synthesizeDenyEvents(idx, msg)
			suppress = true
		}
	}
	return injected, suppress
}

// evaluateAcc parses the accumulated args and asks the Cedar gate.
func (s *WrappedAnthropicStream) evaluateAcc(
	acc *streamAnthroAcc,
) (decision *EvaluateToolCallResponse, err error) {
	var args map[string]any
	if acc.args != "" {
		_ = json.Unmarshal([]byte(acc.args), &args)
	}
	resp, err := s.w.cedar.Evaluate(s.ctx, s.w.opts.AgentID, acc.name, args)
	if err != nil {
		return nil, err
	}
	if s.w.opts.OnDecision != nil {
		s.w.opts.OnDecision(acc.name, args, resp)
	}
	return resp, nil
}

// synthesizeDenyEvents builds a `content_block_start` (type=text) +
// `content_block_delta` (text_delta) + `content_block_stop` triple
// carrying the deny message. Reuses the same content-block index as
// the suppressed tool_use so the caller can apply a stable index-based
// patch table without renumbering.
func synthesizeDenyEvents(idx int64, message string) []anthropic.MessageStreamEventUnion {
	startPayload := map[string]any{
		"type":  "content_block_start",
		"index": idx,
		"content_block": map[string]any{
			"type": "text",
			"text": "",
		},
	}
	deltaPayload := map[string]any{
		"type":  "content_block_delta",
		"index": idx,
		"delta": map[string]any{
			"type": "text_delta",
			"text": message,
		},
	}
	stopPayload := map[string]any{
		"type":  "content_block_stop",
		"index": idx,
	}
	out := make([]anthropic.MessageStreamEventUnion, 0, 3)
	for _, p := range []map[string]any{startPayload, deltaPayload, stopPayload} {
		raw, err := json.Marshal(p)
		if err != nil {
			continue
		}
		var evt anthropic.MessageStreamEventUnion
		if err := json.Unmarshal(raw, &evt); err == nil {
			out = append(out, evt)
		}
	}
	return out
}

// Current returns the most recent event surfaced by Next().
func (s *WrappedAnthropicStream) Current() anthropic.MessageStreamEventUnion {
	return s.cur
}

// Err returns the terminal error, if any.
func (s *WrappedAnthropicStream) Err() error {
	if s.err != nil {
		return s.err
	}
	if s.inner != nil {
		return s.inner.Err()
	}
	return nil
}

// Close releases the underlying stream.
func (s *WrappedAnthropicStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}
