package agentum

import (
	"container/list"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sprint 3.4 — client-side Cedar decision cache for SimulatePolicy.
//
// Keyed by (agent_id, action, resource, user_hash, context_hash). TTL
// comes from the server-advertised `Cache-Control: max-age=N` header (or
// the vendor `X-Agentum-Cache-Max-Age` fallback). Automatically cleared
// whenever the server's `X-Agentum-Policy-Generation` header increments
// — that fans out on every policy write site (reload, inline load, per-
// agent PUT, declarative apply, proposal approval), giving the SDK a
// dead-simple eviction primitive without webhooks.
//
// Decisions that carry HITL advice are paired with `Cache-Control:
// no-store` server-side and are additionally guarded here as defence in
// depth — the SDK must re-evaluate so middleware can re-trigger the
// approval escalation on the next call.

var maxAgeRE = regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`)

// SimulateCacheOptions configures the decision cache. Zero value is
// "enabled with default size"; the client-level option
// WithPolicyCache() threads these through NewClient.
type SimulateCacheOptions struct {
	// Disabled short-circuits both Get and Put so the cache becomes a
	// zero-overhead no-op. Useful for CI pipelines that require a fresh
	// decision on every probe.
	Disabled bool
	// MaxSize bounds the number of entries; LRU on overflow. Default 512.
	MaxSize int
}

type simulateCacheEntry struct {
	key       string
	value     PolicySimulateResponse
	expiresAt time.Time
}

// SimulateDecisionCache is an in-process TTL + LRU cache for Cedar
// decisions. Safe for concurrent use from multiple goroutines.
type SimulateDecisionCache struct {
	enabled bool
	maxSize int
	mu      sync.Mutex
	lru     *list.List
	index   map[string]*list.Element
	// generation tracks the latest observed
	// X-Agentum-Policy-Generation server header; a change evicts
	// every entry in one sweep.
	generation uint64
}

// NewSimulateDecisionCache builds a cache honouring opts. A nil-valued
// pointer is accepted and treated as the default configuration.
func NewSimulateDecisionCache(opts SimulateCacheOptions) *SimulateDecisionCache {
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = 512
	}
	return &SimulateDecisionCache{
		enabled: !opts.Disabled,
		maxSize: maxSize,
		lru:     list.New(),
		index:   make(map[string]*list.Element, maxSize),
	}
}

// SimulateCacheKey assembles the canonical per-decision key. Exposed so
// tests and integrators can probe cache behaviour deterministically.
func SimulateCacheKey(agentID, action, resource, userHash, contextHash string) string {
	// '|' is the one ASCII char Cedar identifiers can't contain, so there
	// is no risk of collision with any well-formed Cedar string.
	return agentID + "|" + action + "|" + resource + "|" + userHash + "|" + contextHash
}

// Get returns a cached decision. The second return is false on miss,
// expiry, or a disabled cache. Bumps the LRU slot on hit.
func (c *SimulateDecisionCache) Get(key string) (PolicySimulateResponse, bool) {
	if !c.enabled {
		return PolicySimulateResponse{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.index[key]
	if !ok {
		return PolicySimulateResponse{}, false
	}
	entry := el.Value.(*simulateCacheEntry)
	if !time.Now().Before(entry.expiresAt) {
		c.lru.Remove(el)
		delete(c.index, key)
		return PolicySimulateResponse{}, false
	}
	c.lru.MoveToBack(el)
	return entry.value, true
}

// Put inserts the value with the given TTL. A non-positive ttl is a
// no-op — explicit non-cacheable decisions (HITL advice, inline
// simulate, server `no-store`) short-circuit this path.
func (c *SimulateDecisionCache) Put(key string, value PolicySimulateResponse, ttl time.Duration) {
	if !c.enabled || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.index[key]; ok {
		entry := el.Value.(*simulateCacheEntry)
		entry.value = value
		entry.expiresAt = time.Now().Add(ttl)
		c.lru.MoveToBack(el)
		return
	}
	for c.lru.Len() >= c.maxSize {
		oldest := c.lru.Front()
		if oldest == nil {
			break
		}
		oldestEntry := oldest.Value.(*simulateCacheEntry)
		c.lru.Remove(oldest)
		delete(c.index, oldestEntry.key)
	}
	entry := &simulateCacheEntry{
		key:       key,
		value:     value,
		expiresAt: time.Now().Add(ttl),
	}
	c.index[key] = c.lru.PushBack(entry)
}

// InvalidateAll wipes every entry. Called explicitly from
// Client.InvalidatePolicyCache() and automatically when the server's
// X-Agentum-Policy-Generation header increments.
func (c *SimulateDecisionCache) InvalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Init()
	c.index = make(map[string]*list.Element, c.maxSize)
}

// ObserveGeneration inspects the X-Agentum-Policy-Generation header
// value. A missing / malformed header is ignored; an increase wipes the
// cache so policy changes propagate without webhooks.
func (c *SimulateDecisionCache) ObserveGeneration(headerValue string) {
	if headerValue == "" {
		return
	}
	parsed, err := strconv.ParseUint(headerValue, 10, 64)
	if err != nil || parsed == 0 {
		return
	}
	c.mu.Lock()
	changed := parsed != c.generation
	hadGen := c.generation != 0
	if changed {
		c.generation = parsed
	}
	c.mu.Unlock()
	if changed && hadGen {
		c.InvalidateAll()
	}
}

// Size reports the current entry count; intended for tests.
func (c *SimulateDecisionCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// ParseMaxAgeMs extracts the SDK-cacheable TTL from simulate response
// headers. Returns (ms, true) when the server provided an explicit
// hint; returns (0, true) for `no-store` / `max-age=0` (explicit
// "do not cache"); returns (0, false) on a missing header so callers
// fall back to a library default.
func ParseMaxAgeMs(h http.Header) (int, bool) {
	if h == nil {
		return 0, false
	}
	if vendor := h.Get("X-Agentum-Cache-Max-Age"); vendor != "" {
		if seconds, err := strconv.ParseFloat(vendor, 64); err == nil && seconds >= 0 {
			return int(seconds * 1000), true
		}
	}
	cc := h.Get("Cache-Control")
	if cc == "" {
		return 0, false
	}
	lower := strings.ToLower(cc)
	if strings.Contains(lower, "no-store") || strings.Contains(lower, "no-cache") {
		return 0, true
	}
	if m := maxAgeRE.FindStringSubmatch(lower); m != nil {
		if seconds, err := strconv.Atoi(m[1]); err == nil && seconds >= 0 {
			return seconds * 1000, true
		}
	}
	return 0, false
}

// StableStringify is a deterministic JSON encoding with sorted map
// keys. Matches the TS/Python SDK implementations so cache keys computed
// by one SDK would hash identically if probed from another.
func StableStringify(v interface{}) string {
	if v == nil {
		return "null"
	}
	return string(stableEncode(v))
}

func stableEncode(v interface{}) []byte {
	switch x := v.(type) {
	case nil:
		return []byte("null")
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]byte, 0, 64)
		parts = append(parts, '{')
		for i, k := range keys {
			if i > 0 {
				parts = append(parts, ',')
			}
			kb, _ := json.Marshal(k)
			parts = append(parts, kb...)
			parts = append(parts, ':')
			parts = append(parts, stableEncode(x[k])...)
		}
		parts = append(parts, '}')
		return parts
	case []interface{}:
		parts := make([]byte, 0, 32)
		parts = append(parts, '[')
		for i, item := range x {
			if i > 0 {
				parts = append(parts, ',')
			}
			parts = append(parts, stableEncode(item)...)
		}
		parts = append(parts, ']')
		return parts
	default:
		// Fall back to the encoding/json default for primitives. For
		// structs/pointers a round-trip through json.Marshal is fine —
		// sortedness only matters for nested dict-like maps.
		b, err := json.Marshal(v)
		if err != nil {
			return []byte("null")
		}
		// Re-encode through the sorted path if the caller handed us a
		// real map that json inlined as an object.
		if len(b) > 0 && b[0] == '{' {
			var m map[string]interface{}
			if err := json.Unmarshal(b, &m); err == nil {
				return stableEncode(m)
			}
		}
		return b
	}
}
