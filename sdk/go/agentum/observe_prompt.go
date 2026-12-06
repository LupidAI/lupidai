// Observe-prompt sidecar — Go SDK parity with the TS / Python SDKs.
//
// Why this exists — the Go SDK's `WrapOpenAI` / `WrapAnthropic` wrappers
// previously evaluated tool_calls against Cedar but did NOT capture the
// outbound prompt. That meant the Agentum dashboard's "prompts observed"
// view was blind to Go agents — operators could see tool decisions but
// had no record of what the agent was actually asking the LLM to do.
//
// This module adds the missing observe-prompt POST to
// `/api/v1/sdk/observe-prompt` with the same payload shape the TS/Python
// SDKs use, the same idempotency guarantees (per-(agent_id, request_id)
// dedup on the server side), and the same bounded-retry semantics.
//
// We intentionally do NOT attempt to reconstruct the OpenAI / Anthropic
// request body verbatim — instead, callers pass a `PromptObservation`
// struct that the wrappers populate with the fields actually present
// on the SDK request type. That keeps this module decoupled from the
// concrete LLM SDK shapes.

package agentum

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// newRequestID returns a v4-shaped UUID string. We don't pull in
// `github.com/google/uuid` to avoid adding a dependency for ten lines
// of code; the on-the-wire shape is what matters and the server
// validates it via `uuid::Uuid::parse_str` (sdk.rs:1237).
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback — extremely rare; produces a still-unique-ish id.
		return fmt.Sprintf("agentum-%d", time.Now().UnixNano())
	}
	// RFC4122 v4 + variant bits.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hexed := hex.EncodeToString(b[:])
	return hexed[0:8] + "-" + hexed[8:12] + "-" + hexed[12:16] + "-" + hexed[16:20] + "-" + hexed[20:32]
}

// PromptObservation is the structured prompt record the SDK ships to
// the Agentum control plane. Caller-populated; nothing here is
// reflected from concrete LLM SDK types so this works for any provider.
type PromptObservation struct {
	// AgentID is required.
	AgentID string `json:"agent_id"`
	// RequestID — caller-supplied UUID for idempotent retry. Generated
	// by `ObservePrompt` if left empty.
	RequestID string `json:"request_id"`
	// Provider — "openai" / "anthropic" / "openai-compatible" / "other".
	Provider string `json:"provider"`
	Model    string `json:"model"`
	// Params — typically {temperature, max_tokens, top_p, stream}.
	Params map[string]any `json:"params,omitempty"`
	// Messages — caller-truncated to a per-message byte cap to avoid
	// shipping the entire prompt verbatim. Helpers below produce these.
	Messages []ObserveMessage `json:"messages"`
	// ToolsAdvertised — optional list of tool definitions the request
	// declared.
	ToolsAdvertised any `json:"tools_advertised,omitempty"`
	// SessionID / UserID — optional; populated when the wrapper has
	// access to ALS context (future) or when the caller threads them in.
	SessionID *string `json:"session_id,omitempty"`
	UserID    *string `json:"user_id,omitempty"`
	// ClientTS — RFC3339 stamp from the SDK. Auto-filled when empty.
	ClientTS string `json:"client_ts"`
}

// ObserveMessage mirrors the Python/TS ObserveMessage payload.
type ObserveMessage struct {
	Role      string `json:"role"`
	Content   string `json:"content"`
	Name      string `json:"name,omitempty"`
	ByteCount int    `json:"byte_count,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ObservePromptDefaults — runtime knobs for the sidecar POST. Mirror
// the TS observePromptTimeoutMs / observePromptMaxRetries options.
type ObservePromptDefaults struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
	// Timeout per attempt. Default 2s.
	Timeout time.Duration
	// MaxRetries on transient (network / 5xx) failure. Default 1.
	MaxRetries int
}

// TruncateMessage builds an ObserveMessage with byte-level truncation
// at the supplied cap (default 8KB when cap <= 0). Multi-byte UTF-8
// boundary safe.
func TruncateMessage(role, content string, cap int) ObserveMessage {
	if cap <= 0 {
		cap = 8 * 1024
	}
	encoded := []byte(content)
	out := ObserveMessage{Role: role, Content: content, ByteCount: len(encoded)}
	if len(encoded) <= cap {
		return out
	}
	// Walk back to a UTF-8 boundary so we don't emit invalid bytes.
	cut := cap
	for cut > 0 && (encoded[cut]&0xC0) == 0x80 {
		cut--
	}
	out.Content = string(encoded[:cut])
	out.Truncated = true
	return out
}

// ObservePrompt posts a prompt observation to the Agentum control
// plane with bounded retries. Best-effort: errors are logged via the
// surrounding tracing hooks but never propagated, so the LLM call path
// is never blocked by audit.
func ObservePrompt(
	ctx context.Context,
	defaults ObservePromptDefaults,
	obs PromptObservation,
) error {
	if obs.RequestID == "" {
		obs.RequestID = newRequestID()
	}
	if obs.ClientTS == "" {
		obs.ClientTS = time.Now().UTC().Format(time.RFC3339)
	}
	if obs.Provider == "" {
		obs.Provider = "other"
	}
	if obs.Model == "" {
		obs.Model = "unknown"
	}

	if defaults.BaseURL == "" || defaults.APIKey == "" {
		return fmt.Errorf("agentum.ObservePrompt: BaseURL and APIKey required")
	}
	if defaults.Timeout <= 0 {
		defaults.Timeout = 2 * time.Second
	}
	if defaults.MaxRetries < 0 {
		defaults.MaxRetries = 0
	}
	httpClient := defaults.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaults.Timeout}
	}

	body, err := json.Marshal(obs)
	if err != nil {
		return fmt.Errorf("marshal observation: %w", err)
	}

	url := defaults.BaseURL
	for len(url) > 0 && url[len(url)-1] == '/' {
		url = url[:len(url)-1]
	}
	url += "/api/v1/sdk/observe-prompt"

	attempts := defaults.MaxRetries + 1
	var lastErr error
	for i := 0; i < attempts; i++ {
		ctxAttempt, cancel := context.WithTimeout(ctx, defaults.Timeout)
		req, rerr := http.NewRequestWithContext(ctxAttempt, http.MethodPost, url, bytes.NewReader(body))
		if rerr != nil {
			cancel()
			return rerr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", defaults.APIKey)
		resp, herr := httpClient.Do(req)
		if herr != nil {
			cancel()
			lastErr = herr
		} else {
			func() {
				defer resp.Body.Close()
				_, _ = io.Copy(io.Discard, resp.Body)
			}()
			cancel()
			if resp.StatusCode < 400 {
				return nil
			}
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				// Permanent client error.
				return fmt.Errorf("observe-prompt: HTTP %d", resp.StatusCode)
			}
			lastErr = fmt.Errorf("observe-prompt: HTTP %d", resp.StatusCode)
		}
		if i < attempts-1 {
			time.Sleep(time.Duration(50<<(2*i)) * time.Millisecond)
		}
	}
	return lastErr
}

// PostObservePromptAsync fires off an ObservePrompt in a goroutine
// without blocking the caller. Errors are silently dropped (the
// retry loop already handled the recoverable ones); the function
// is meant to be called as `agentum.PostObservePromptAsync(...)` from
// inside CreateChatCompletion just before the upstream POST.
//
// Coalesces concurrent posts via the package-level wait group so
// `Shutdown` (future addition) can drain pending posts on process exit.
func PostObservePromptAsync(
	ctx context.Context,
	defaults ObservePromptDefaults,
	obs PromptObservation,
) {
	observeWG.Add(1)
	go func() {
		defer observeWG.Done()
		// Detach from caller's deadline — we don't want a slow API to
		// freeze the agent's request, but we still bound by Timeout
		// inside ObservePrompt.
		bgCtx := context.Background()
		_ = ObservePrompt(bgCtx, defaults, obs)
		_ = ctx // accepted for API symmetry; intentionally unused
	}()
}

var observeWG sync.WaitGroup

// WaitForObservations blocks until all in-flight async observe-prompt
// posts complete or the supplied deadline fires. Useful for tests and
// for graceful process shutdown.
func WaitForObservations(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		observeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
