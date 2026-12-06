// Cedar policy gate for in-process Go LLM wrappers.
//
// CedarClient is the thin HTTP client for `POST /api/v1/sdk/evaluate-tool-call`.
// It mirrors the wire-format frozen by the Python and TypeScript SDKs:
//
//	REQUEST  { "agent_id": "...", "tool_name": "...", "arguments": {...}? }
//	RESPONSE { "decision": "allow"|"deny",
//	            "rule_id":  "...",
//	            "reason":   "...",
//	            "advice":   ["..."],
//	            "ttl_ms":   15000 }
//
// Decisions are cached by (tool_name, args_hash) for the server-advertised
// ttl_ms. The cache is bounded (LRU) so a long-running agent that calls
// the same tool with thousands of unique argument shapes never balloons
// memory. Reuses the existing SimulateDecisionCache shape only by spirit
// — the Cedar gate has its own, simpler key space and TTL discipline so
// the two caches stay independent.

package agentum

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EvaluateToolCallRequest mirrors the server-side request shape exactly.
type EvaluateToolCallRequest struct {
	AgentID   string         `json:"agent_id"`
	ToolName  string         `json:"tool_name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// EvaluateToolCallResponse mirrors the server-side response shape exactly.
// `Decision` is a lowercase string matching the server enum
// (`"allow"`/`"deny"`).
type EvaluateToolCallResponse struct {
	Decision string   `json:"decision"`
	RuleID   string   `json:"rule_id,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Advice   []string `json:"advice,omitempty"`
	TTLMs    int64    `json:"ttl_ms"`
}

// Allow reports whether the response represents an allow decision.
func (r *EvaluateToolCallResponse) Allow() bool {
	return r != nil && r.Decision == "allow"
}

// CedarClient evaluates a Cedar tool call against the Agentum control
// plane and caches the decision for the advertised TTL.
type CedarClient struct {
	baseURL string
	apiKey  string
	http    *http.Client

	cache *toolDecisionCache
}

// CedarClientOptions configures a CedarClient.
type CedarClientOptions struct {
	// BaseURL is the Agentum API base, e.g. `http://agentum:7071`.
	BaseURL string
	// APIKey is sent as `X-Api-Key`. Required.
	APIKey string
	// HTTPClient overrides the default HTTP client (10 s timeout).
	HTTPClient *http.Client
	// CacheSize bounds the LRU cache. Defaults to 256.
	CacheSize int
	// CacheDisabled short-circuits all caching. Useful for tests that
	// want a fresh decision on every probe.
	CacheDisabled bool
}

// NewCedarClient constructs a CedarClient. Returns an error if the
// required fields are missing.
func NewCedarClient(opts CedarClientOptions) (client *CedarClient, err error) {
	if strings.TrimSpace(opts.BaseURL) == "" {
		return nil, errors.New("agentum: cedar client requires base_url")
	}
	if strings.TrimSpace(opts.APIKey) == "" {
		return nil, errors.New("agentum: cedar client requires api_key")
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	size := opts.CacheSize
	if size <= 0 {
		size = 256
	}
	return &CedarClient{
		baseURL: strings.TrimRight(opts.BaseURL, "/"),
		apiKey:  opts.APIKey,
		http:    hc,
		cache:   newToolDecisionCache(size, opts.CacheDisabled),
	}, nil
}

// Evaluate asks the server whether agent may call tool with the given
// arguments. On a cache hit the server is not contacted. On a miss the
// returned decision is cached for `ttl_ms` from the response body. A
// non-nil error means the request itself failed; the caller should
// fail-closed (treat as deny) — see WrapOptions.FailOpen for the
// override.
func (c *CedarClient) Evaluate(
	ctx context.Context,
	agentID, toolName string,
	arguments map[string]any,
) (resp *EvaluateToolCallResponse, err error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agentum: evaluate requires agent_id")
	}
	if strings.TrimSpace(toolName) == "" {
		return nil, errors.New("agentum: evaluate requires tool_name")
	}

	key := toolCacheKey(toolName, arguments)
	if cached, ok := c.cache.get(key); ok {
		return cached, nil
	}

	body := EvaluateToolCallRequest{
		AgentID:   agentID,
		ToolName:  toolName,
		Arguments: arguments,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("agentum: marshal evaluate body: %w", err)
	}
	url := c.baseURL + "/api/v1/sdk/evaluate-tool-call"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("agentum: build evaluate request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Key", c.apiKey)

	httpResp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentum: post evaluate-tool-call: %w", err)
	}
	defer httpResp.Body.Close()
	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("agentum: read evaluate response: %w", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"agentum: evaluate-tool-call failed: %d %s",
			httpResp.StatusCode, string(respBody),
		)
	}
	var out EvaluateToolCallResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("agentum: decode evaluate response: %w (body=%s)", err, string(respBody))
	}
	if out.Decision != "allow" && out.Decision != "deny" {
		return nil, fmt.Errorf("agentum: evaluate-tool-call returned unknown decision %q", out.Decision)
	}
	if out.TTLMs > 0 {
		c.cache.put(key, &out, time.Duration(out.TTLMs)*time.Millisecond)
	}
	return &out, nil
}

// InvalidateCache wipes every cached decision. Call after a known
// out-of-band policy change so the next evaluation hits the server.
func (c *CedarClient) InvalidateCache() {
	c.cache.invalidateAll()
}

// CacheSize reports the current entry count. Intended for tests.
func (c *CedarClient) CacheSize() int { return c.cache.size() }

// toolCacheKey hashes (tool_name, arguments) into the cache key. Uses
// sha-256 so accidental key collisions are vanishingly unlikely even
// across very large per-process caches.
func toolCacheKey(toolName string, arguments map[string]any) string {
	argsBlob := StableStringify(asMapInterface(arguments))
	sum := sha256.Sum256([]byte(toolName + "\x1f" + argsBlob))
	return hex.EncodeToString(sum[:])
}

// asMapInterface coerces a typed map to `map[string]interface{}` so the
// stable-stringify path produces output identical to TS/Python. nil and
// empty inputs both flatten to `null` for cache-key stability.
func asMapInterface(m map[string]any) interface{} {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ── LRU + TTL decision cache ─────────────────────────────────────────

type toolCacheEntry struct {
	key       string
	value     *EvaluateToolCallResponse
	expiresAt time.Time
}

type toolDecisionCache struct {
	enabled bool
	maxSize int
	mu      sync.Mutex
	lru     *list.List
	index   map[string]*list.Element
}

func newToolDecisionCache(maxSize int, disabled bool) *toolDecisionCache {
	if maxSize <= 0 {
		maxSize = 256
	}
	return &toolDecisionCache{
		enabled: !disabled,
		maxSize: maxSize,
		lru:     list.New(),
		index:   make(map[string]*list.Element, maxSize),
	}
}

func (c *toolDecisionCache) get(key string) (*EvaluateToolCallResponse, bool) {
	if !c.enabled {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.index[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*toolCacheEntry)
	if !time.Now().Before(entry.expiresAt) {
		c.lru.Remove(el)
		delete(c.index, key)
		return nil, false
	}
	c.lru.MoveToBack(el)
	// Return a copy so callers can't mutate the cached value.
	clone := *entry.value
	return &clone, true
}

func (c *toolDecisionCache) put(key string, value *EvaluateToolCallResponse, ttl time.Duration) {
	if !c.enabled || ttl <= 0 || value == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clone := *value
	if el, ok := c.index[key]; ok {
		entry := el.Value.(*toolCacheEntry)
		entry.value = &clone
		entry.expiresAt = time.Now().Add(ttl)
		c.lru.MoveToBack(el)
		return
	}
	for c.lru.Len() >= c.maxSize {
		oldest := c.lru.Front()
		if oldest == nil {
			break
		}
		oldestEntry := oldest.Value.(*toolCacheEntry)
		c.lru.Remove(oldest)
		delete(c.index, oldestEntry.key)
	}
	entry := &toolCacheEntry{
		key:       key,
		value:     &clone,
		expiresAt: time.Now().Add(ttl),
	}
	c.index[key] = c.lru.PushBack(entry)
}

func (c *toolDecisionCache) invalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Init()
	c.index = make(map[string]*list.Element, c.maxSize)
}

func (c *toolDecisionCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
