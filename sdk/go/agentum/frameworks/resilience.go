// Resilience primitives shared by every Agentum framework integration
// (G48 decision cache, G49 fail-mode, G50 circuit breaker + health monitor).
//
// Direct port of the TypeScript express/{decision-cache,circuit-breaker,
// health-check}.ts and the Python frameworks/_resilience.py. Behaviour is
// intentionally identical so the "minting → cache → breaker → health →
// network → fail-mode" pipeline works the same across SDKs.
//
// This file is framework-agnostic — it reads only from agentum.Client and
// agentum.AgentumSession, so every binding (Gin, chi, echo, stdlib) reuses it.

package frameworks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	agentum "github.com/agentum/agentum-go/agentum"
)

// FailMode controls how the guard responds when simulate_policy is
// unavailable (network error, circuit open, health probe down).
type FailMode string

const (
	// FailClosed denies the request (default). Returns 403.
	FailClosed FailMode = "closed"
	// FailOpen allows the request AND emits a policy_check_degraded audit
	// event so operators know the gate was bypassed.
	FailOpen FailMode = "open"
	// FailCached serves the last-known-good decision from the stale cache;
	// falls back to closed if no stale entry exists.
	FailCached FailMode = "cached"
)

// Guard decision source — populated for observability/debugging.
const (
	SourceNetwork     = "network"
	SourceCache       = "cache"
	SourceFailClosed  = "fail-closed"
	SourceFailOpen    = "fail-open"
	SourceFailCached  = "fail-cached"
	SourceBreakerOpen = "breaker-open"
	SourceHealthDown  = "health-down"
)

// ── User identity ─────────────────────────────────────────────────────────────

// GuardUser is the request-scoped end-user identity. Middleware populates
// this from the UserFromRequest callback; Guard forwards it into the Cedar
// evaluation context as `context.user.*`.
type GuardUser struct {
	ID         string            `json:"id"`
	Email      string            `json:"email,omitempty"`
	Trust      string            `json:"trust,omitempty"` // "trusted" | "verified"
	Attributes map[string]string `json:"attributes,omitempty"`
}

// ── Option structs ────────────────────────────────────────────────────────────

// DecisionCacheOptions configures the LRU policy-decision cache.
type DecisionCacheOptions struct {
	// Disabled skips cache entirely when true.
	Disabled bool
	// MaxSize caps the number of fresh entries retained. Default: 10_000.
	MaxSize int
	// TTL is how long a cached decision stays fresh. Default: 15s.
	TTL time.Duration
}

// CircuitBreakerOptions configures the closed/open/half-open breaker.
type CircuitBreakerOptions struct {
	Disabled         bool
	FailureThreshold int           // default 5
	ResetTimeout     time.Duration // default 30s
}

// HealthCheckOptions configures the background server-health poller.
type HealthCheckOptions struct {
	Disabled bool
	Interval time.Duration // default 30s
}

// ── Stable context hash ───────────────────────────────────────────────────────

// HashContext returns a deterministic string fingerprint of a Cedar context
// map so it can be used as part of the decision cache key. Keys are sorted
// so equal maps hash identically.
func HashContext(ctx map[string]any) string {
	if len(ctx) == 0 {
		return ""
	}
	return stableStringify(ctx)
}

func stableStringify(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			kj, _ := json.Marshal(k)
			parts = append(parts, string(kj)+":"+stableStringify(val[k]))
		}
		return "{" + joinParts(parts) + "}"
	case []any:
		parts := make([]string, 0, len(val))
		for _, x := range val {
			parts = append(parts, stableStringify(x))
		}
		return "[" + joinParts(parts) + "]"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%q", fmt.Sprint(v))
		}
		return string(b)
	}
}

func joinParts(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ","
		}
		out += p
	}
	return out
}

// ── Decision cache ────────────────────────────────────────────────────────────

type cacheEntry struct {
	decision  agentum.PolicySimulateResponse
	expiresAt time.Time
}

// DecisionCache is an LRU cache of Cedar policy decisions keyed by
// (user_id, action, resource, context_hash). It retains a parallel 2× "stale"
// store so FailCached mode has a last-known-good decision to serve after
// the fresh TTL expires.
type DecisionCache struct {
	mu      sync.Mutex
	maxSize int
	ttl     time.Duration
	fresh   map[string]*cacheEntry
	// order tracks insertion order for LRU eviction (front = least recently used).
	order []string
	stale map[string]agentum.PolicySimulateResponse
	// staleOrder tracks LRU order for the stale tier.
	staleOrder []string
}

// NewDecisionCache returns an empty cache with the given capacity and TTL.
// Zero/negative maxSize is coerced to 1; zero ttl means "never fresh" (put
// stores a stale-only entry — mostly useful in tests).
func NewDecisionCache(maxSize int, ttl time.Duration) *DecisionCache {
	if maxSize < 1 {
		maxSize = 1
	}
	return &DecisionCache{
		maxSize: maxSize,
		ttl:     ttl,
		fresh:   make(map[string]*cacheEntry),
		stale:   make(map[string]agentum.PolicySimulateResponse),
	}
}

// DecisionCacheKey builds the canonical cache key. userID goes first so one
// compromised user's denials can't fill the whole cache.
func DecisionCacheKey(userID, action, resource, contextHash string) string {
	return userID + "|" + action + "|" + resource + "|" + contextHash
}

// Get returns a fresh (non-expired) decision if one exists. Expired entries
// are dropped from the fresh tier but remain in stale until evicted.
func (c *DecisionCache) Get(key string) (agentum.PolicySimulateResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.fresh[key]
	if !ok {
		return agentum.PolicySimulateResponse{}, false
	}
	if !time.Now().Before(entry.expiresAt) {
		delete(c.fresh, key)
		c.removeOrder(key)
		return agentum.PolicySimulateResponse{}, false
	}
	c.promoteFresh(key)
	return entry.decision, true
}

// GetStale returns the last-known-good decision regardless of TTL. Used by
// FailCached.
func (c *DecisionCache) GetStale(key string) (agentum.PolicySimulateResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.stale[key]
	return v, ok
}

// Put stores a fresh decision + records it in the stale tier.
func (c *DecisionCache) Put(key string, decision agentum.PolicySimulateResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.fresh[key]; !exists {
		if len(c.order) >= c.maxSize {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.fresh, oldest)
		}
		c.order = append(c.order, key)
	} else {
		c.promoteFresh(key)
	}
	c.fresh[key] = &cacheEntry{decision: decision, expiresAt: time.Now().Add(c.ttl)}

	if _, exists := c.stale[key]; !exists {
		maxStale := c.maxSize * 2
		if len(c.staleOrder) >= maxStale {
			oldest := c.staleOrder[0]
			c.staleOrder = c.staleOrder[1:]
			delete(c.stale, oldest)
		}
		c.staleOrder = append(c.staleOrder, key)
	} else {
		c.promoteStale(key)
	}
	c.stale[key] = decision
}

// InvalidateAll drops every entry. Called on the PolicyUpdated webhook
// (Sprint 2.4.4).
func (c *DecisionCache) InvalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fresh = make(map[string]*cacheEntry)
	c.order = c.order[:0]
	c.stale = make(map[string]agentum.PolicySimulateResponse)
	c.staleOrder = c.staleOrder[:0]
}

// Size reports the number of fresh entries — test helper.
func (c *DecisionCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.fresh)
}

func (c *DecisionCache) promoteFresh(key string) {
	c.removeOrder(key)
	c.order = append(c.order, key)
}

func (c *DecisionCache) promoteStale(key string) {
	for i, k := range c.staleOrder {
		if k == key {
			c.staleOrder = append(c.staleOrder[:i], c.staleOrder[i+1:]...)
			break
		}
	}
	c.staleOrder = append(c.staleOrder, key)
}

func (c *DecisionCache) removeOrder(key string) {
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}

// ── Circuit breaker ───────────────────────────────────────────────────────────

// BreakerState is the current FSM state of the circuit breaker.
type BreakerState string

const (
	BreakerClosed   BreakerState = "closed"
	BreakerOpen     BreakerState = "open"
	BreakerHalfOpen BreakerState = "half-open"
)

// CircuitBreaker protects callers from a downed Agentum server by
// short-circuiting simulate_policy calls once failures cross a threshold.
//
//	closed  ──[N failures]──▶ open
//	open    ──[reset elapsed]──▶ half-open
//	half-open ──[success]──▶ closed ; ──[failure]──▶ open
//
// Only the first caller after the reset window gets to probe; everybody
// else sees open until the probe settles.
type CircuitBreaker struct {
	mu        sync.Mutex
	state     BreakerState
	failures  int
	openedAt  time.Time
	probing   bool
	threshold int
	reset     time.Duration
}

// NewCircuitBreaker returns a fresh breaker in the closed state.
func NewCircuitBreaker(failureThreshold int, resetTimeout time.Duration) *CircuitBreaker {
	if failureThreshold < 1 {
		failureThreshold = 1
	}
	if resetTimeout < 0 {
		resetTimeout = 0
	}
	return &CircuitBreaker{
		state:     BreakerClosed,
		threshold: failureThreshold,
		reset:     resetTimeout,
	}
}

// ShouldSkip returns true when the caller should skip the network and go
// straight to fail-mode behaviour. The single caller who gets to probe in
// half-open receives false — everybody else in half-open sees true.
func (b *CircuitBreaker) ShouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case BreakerClosed:
		return false
	case BreakerOpen:
		if time.Since(b.openedAt) >= b.reset {
			if !b.probing {
				b.state = BreakerHalfOpen
				b.probing = true
				return false
			}
			return true
		}
		return true
	default: // half-open
		return true
	}
}

// RecordSuccess closes the breaker.
func (b *CircuitBreaker) RecordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
	b.state = BreakerClosed
	b.probing = false
}

// RecordFailure either counts toward the threshold or re-opens the breaker
// (if the call was a half-open probe).
func (b *CircuitBreaker) RecordFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == BreakerHalfOpen {
		b.state = BreakerOpen
		b.openedAt = time.Now()
		b.probing = false
		return
	}
	b.failures++
	if b.failures >= b.threshold {
		b.state = BreakerOpen
		b.openedAt = time.Now()
	}
}

// State returns the current FSM state — test helper.
func (b *CircuitBreaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Failures returns the consecutive-failure count — test helper.
func (b *CircuitBreaker) Failures() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failures
}

// ── Health monitor ────────────────────────────────────────────────────────────

// HealthProbe is an injectable probe function (used in tests). When nil the
// monitor calls client.Health(ctx).
type HealthProbe func(ctx context.Context) error

// HealthMonitor polls the Agentum server on a fixed interval and exposes a
// Reachable() flag. When unreachable, Guard skips the network call entirely
// instead of waiting out a 30s timeout per request.
//
// Always call Stop() on shutdown or the goroutine leaks.
type HealthMonitor struct {
	client    *agentum.Client
	interval  time.Duration
	probe     HealthProbe
	reachable atomicBool
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// NewHealthMonitor constructs a monitor with the given probe interval. If
// start is true, the background goroutine runs immediately; otherwise call
// Start() explicitly.
func NewHealthMonitor(client *agentum.Client, interval time.Duration, probe HealthProbe, start bool) *HealthMonitor {
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	hm := &HealthMonitor{
		client:   client,
		interval: interval,
		probe:    probe,
	}
	hm.reachable.Store(true)
	if start {
		hm.Start()
	}
	return hm
}

// Start begins polling. Idempotent: a second call on a running monitor is a
// no-op.
func (h *HealthMonitor) Start() {
	if h.stopCh != nil {
		return
	}
	h.stopCh = make(chan struct{})
	h.doneCh = make(chan struct{})
	// Prime the reachability flag immediately so the first real request
	// sees the current state.
	h.tick()
	go h.loop()
}

// Stop halts polling; must be called to avoid goroutine leak. Idempotent.
func (h *HealthMonitor) Stop() {
	if h.stopCh == nil {
		return
	}
	close(h.stopCh)
	<-h.doneCh
	h.stopCh = nil
	h.doneCh = nil
}

// Reachable returns the current reachability flag.
func (h *HealthMonitor) Reachable() bool {
	return h.reachable.Load()
}

// ProbeNow forces an immediate probe and returns the resulting flag. Used
// in tests.
func (h *HealthMonitor) ProbeNow() bool {
	h.tick()
	return h.reachable.Load()
}

func (h *HealthMonitor) loop() {
	defer close(h.doneCh)
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.tick()
		}
	}
}

func (h *HealthMonitor) tick() {
	ctx, cancel := context.WithTimeout(context.Background(), h.interval)
	defer cancel()
	var err error
	if h.probe != nil {
		err = h.probe(ctx)
	} else {
		_, err = h.client.Health(ctx)
	}
	h.reachable.Store(err == nil)
}

// atomicBool is a tiny wrapper around sync/atomic; avoids pulling
// sync/atomic.Bool (Go 1.19+) to keep the surface obvious.
type atomicBool struct {
	mu sync.RWMutex
	v  bool
}

func (a *atomicBool) Store(v bool) {
	a.mu.Lock()
	a.v = v
	a.mu.Unlock()
}

func (a *atomicBool) Load() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.v
}

// ── Session pool ──────────────────────────────────────────────────────────────

// SessionPool is a thread-safe LRU pool of AgentumSession instances keyed
// by a caller-computed string (typically "agentID|tenantID|userID"). Two
// callers racing on the same key coalesce onto one network mint — mirrors
// the TS express session-pool `inflight` map and the Python
// `SessionPool.get_or_create`.
type SessionPool struct {
	mu       sync.Mutex
	pool     map[string]*agentum.AgentumSession
	order    []string // front = least recently used
	maxSize  int
	inflight map[string]chan struct{}
}

// NewSessionPool returns an empty pool with the given capacity.
func NewSessionPool(maxSize int) *SessionPool {
	if maxSize < 1 {
		maxSize = 1
	}
	return &SessionPool{
		pool:     make(map[string]*agentum.AgentumSession),
		maxSize:  maxSize,
		inflight: make(map[string]chan struct{}),
	}
}

// Get returns a live session if present, or nil. Expired sessions are
// dropped and closed in the background.
func (p *SessionPool) Get(key string) *agentum.AgentumSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.pool[key]
	if !ok {
		return nil
	}
	if s.IsExpired() {
		delete(p.pool, key)
		p.removeOrder(key)
		go s.Close(context.Background())
		return nil
	}
	p.promote(key)
	return s
}

// Set stores a session, evicting the LRU entry if the pool is full.
func (p *SessionPool) Set(key string, s *agentum.AgentumSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.pool[key]; !exists {
		if len(p.order) >= p.maxSize {
			oldest := p.order[0]
			p.order = p.order[1:]
			if old, ok := p.pool[oldest]; ok {
				delete(p.pool, oldest)
				go old.Close(context.Background())
			}
		}
		p.order = append(p.order, key)
	} else {
		p.promote(key)
	}
	p.pool[key] = s
}

// GetOrCreate returns a live session for key or invokes create() to mint
// one. Concurrent callers for the same key coalesce — only the first runs
// create(); the rest park on a signal channel.
func (p *SessionPool) GetOrCreate(
	key string,
	create func() (*agentum.AgentumSession, error),
) (*agentum.AgentumSession, error) {
	for {
		p.mu.Lock()
		if existing, ok := p.pool[key]; ok {
			if !existing.IsExpired() {
				p.promote(key)
				p.mu.Unlock()
				return existing, nil
			}
			delete(p.pool, key)
			p.removeOrder(key)
			go existing.Close(context.Background())
		}
		ch, inflight := p.inflight[key]
		if inflight {
			p.mu.Unlock()
			<-ch
			continue
		}
		ch = make(chan struct{})
		p.inflight[key] = ch
		p.mu.Unlock()

		session, err := create()
		p.mu.Lock()
		delete(p.inflight, key)
		close(ch)
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if _, exists := p.pool[key]; !exists {
			if len(p.order) >= p.maxSize {
				oldest := p.order[0]
				p.order = p.order[1:]
				if old, ok := p.pool[oldest]; ok {
					delete(p.pool, oldest)
					go old.Close(context.Background())
				}
			}
			p.order = append(p.order, key)
		}
		p.pool[key] = session
		p.mu.Unlock()
		return session, nil
	}
}

// CloseAll closes every pooled session. Idempotent.
func (p *SessionPool) CloseAll(ctx context.Context) {
	p.mu.Lock()
	sessions := make([]*agentum.AgentumSession, 0, len(p.pool))
	for _, s := range p.pool {
		sessions = append(sessions, s)
	}
	p.pool = make(map[string]*agentum.AgentumSession)
	p.order = nil
	p.mu.Unlock()
	for _, s := range sessions {
		_ = s.Close(ctx)
	}
}

func (p *SessionPool) promote(key string) {
	p.removeOrder(key)
	p.order = append(p.order, key)
}

func (p *SessionPool) removeOrder(key string) {
	for i, k := range p.order {
		if k == key {
			p.order = append(p.order[:i], p.order[i+1:]...)
			return
		}
	}
}

// ── Guard decision + pipeline ─────────────────────────────────────────────────

// GuardDecision is the normalised result of a policy evaluation. Source
// records how we got here so operators can see whether Cedar actually
// evaluated the request or a fail-mode fallback served it.
type GuardDecision struct {
	Allowed bool
	Outcome agentum.PolicyOutcome
	RuleID  *string
	Reason  *string
	Source  string // one of the Source* constants above
}

// GuardInternals is the per-request state attached by the middleware for
// Guard() to consume. It is part of the package's public API only to let
// different framework adapters share the simulate_and_decide pipeline
// without re-declaring these fields; application code should not read it.
type GuardInternals struct {
	AgentID        string
	Session        *agentum.AgentumSession
	User           *GuardUser
	DecisionCache  *DecisionCache
	CircuitBreaker *CircuitBreaker
	HealthMonitor  *HealthMonitor
	FailMode       FailMode
}

// SimulateAndDecideInput groups the per-request arguments to the pipeline.
type SimulateAndDecideInput struct {
	Internals        *GuardInternals
	Action           string
	Resource         string
	CedarContext     map[string]any
	SkipCache        bool
	FailModeOverride FailMode
}

// SimulateAndDecide runs cache → breaker → health → network → fail-mode.
// Emits a best-effort policy_check_degraded audit event when the network
// call fails in FailOpen mode so operators can see the gate was bypassed.
// Returns a GuardDecision; never returns an error (fail-mode always
// produces a decision).
func SimulateAndDecide(ctx context.Context, in SimulateAndDecideInput) GuardDecision {
	internals := in.Internals
	action := in.Action
	resource := in.Resource
	cache := internals.DecisionCache
	breaker := internals.CircuitBreaker
	health := internals.HealthMonitor
	user := internals.User

	failMode := in.FailModeOverride
	if failMode == "" {
		failMode = internals.FailMode
	}
	if failMode == "" {
		failMode = FailClosed
	}

	cedarContext := in.CedarContext
	if cedarContext == nil {
		cedarContext = map[string]any{}
	}

	var cacheKey string
	if cache != nil && user != nil && user.ID != "" {
		cacheKey = DecisionCacheKey(user.ID, action, resource, HashContext(cedarContext))
	}

	// 1. Cache check
	if cache != nil && cacheKey != "" && !in.SkipCache {
		if cached, ok := cache.Get(cacheKey); ok {
			return toDecision(cached, SourceCache)
		}
	}

	// 2. Breaker / health short-circuit
	if breaker != nil && breaker.ShouldSkip() {
		return fallback(failMode, cache, cacheKey, SourceBreakerOpen)
	}
	if health != nil && !health.Reachable() {
		return fallback(failMode, cache, cacheKey, SourceHealthDown)
	}

	// 3. Fresh simulate_policy call
	var simUser *agentum.SimulateUser
	if user != nil && user.ID != "" {
		trust := user.Trust
		if trust == "" {
			trust = "trusted"
		}
		simUser = &agentum.SimulateUser{
			ID:         user.ID,
			Email:      user.Email,
			Trust:      trust,
			Attributes: user.Attributes,
		}
	}

	result, err := internals.Session.SimulatePolicyWithContext(ctx, action, resource, cedarContext, simUser)
	if err != nil {
		if breaker != nil {
			breaker.RecordFailure()
		}
		if failMode == FailOpen {
			go func() {
				_ = internals.Session.IngestAuditEvent(
					context.Background(),
					"policy_check_degraded",
					map[string]any{
						"action":    action,
						"resource":  resource,
						"fail_mode": "open",
						"error":     err.Error(),
					},
				)
			}()
		}
		source := SourceFailClosed
		if failMode == FailOpen {
			source = SourceFailOpen
		} else if failMode == FailCached {
			source = SourceFailCached
		}
		return fallback(failMode, cache, cacheKey, source)
	}

	if breaker != nil {
		breaker.RecordSuccess()
	}
	if cache != nil && cacheKey != "" {
		cache.Put(cacheKey, *result)
	}
	return toDecision(*result, SourceNetwork)
}

func toDecision(r agentum.PolicySimulateResponse, source string) GuardDecision {
	return GuardDecision{
		Allowed: r.Outcome == agentum.PolicyOutcomeAllow,
		Outcome: r.Outcome,
		RuleID:  r.RuleID,
		Reason:  r.Reason,
		Source:  source,
	}
}

func fallback(mode FailMode, cache *DecisionCache, cacheKey, source string) GuardDecision {
	if mode == FailOpen {
		reason := "fail_open"
		return GuardDecision{
			Allowed: true,
			Outcome: agentum.PolicyOutcomeAllow,
			Reason:  &reason,
			Source:  source,
		}
	}
	if mode == FailCached && cache != nil && cacheKey != "" {
		if stale, ok := cache.GetStale(cacheKey); ok {
			return toDecision(stale, source)
		}
	}
	reason := "fail_closed"
	return GuardDecision{
		Allowed: false,
		Outcome: agentum.PolicyOutcomeDeny,
		Reason:  &reason,
		Source:  source,
	}
}

// EmitRequestDenied fires a best-effort request_denied audit event. Never
// blocks the response; ignores errors.
func EmitRequestDenied(
	session *agentum.AgentumSession,
	action, resource string,
	decision GuardDecision,
) {
	if session == nil {
		return
	}
	detail := map[string]any{
		"action":   action,
		"resource": resource,
		"source":   decision.Source,
	}
	if decision.RuleID != nil {
		detail["rule_id"] = *decision.RuleID
	}
	if decision.Reason != nil {
		detail["reason"] = *decision.Reason
	}
	go func() {
		_ = session.IngestAuditEvent(context.Background(), "request_denied", detail)
	}()
}

// ── GuardOptions — shared by every framework adapter ─────────────────────────

// PathFunc is a callable that computes the Cedar path for a given HTTP
// request. Framework adapters supply their own request shape.
type PathFunc func(r *http.Request) string

// ContextExtraFunc returns extra key/value pairs merged into the Cedar
// context for the request. The default context is `{path: <req.path>}`.
type ContextExtraFunc func(r *http.Request) map[string]any

// GuardOptions configures a per-route guard. Every framework adapter
// accepts this same struct.
type GuardOptions struct {
	Action           string
	Resource         string
	PathLike         string           // static path override; if empty, r.URL.Path is used
	PathFunc         PathFunc         // dynamic path override; takes precedence over PathLike
	ContextExtra     ContextExtraFunc // merged into `{path, ...}`
	SkipCache        bool
	FailModeOverride FailMode
}

// ResolvePath returns the Cedar context `path` value for the request,
// honouring PathFunc > PathLike > r.URL.Path precedence.
func (g *GuardOptions) ResolvePath(r *http.Request) string {
	if g.PathFunc != nil {
		return g.PathFunc(r)
	}
	if g.PathLike != "" {
		return g.PathLike
	}
	return r.URL.Path
}

// BuildCedarContext merges the default `{path}` with the caller-supplied
// ContextExtra map.
func (g *GuardOptions) BuildCedarContext(r *http.Request) map[string]any {
	ctx := map[string]any{"path": g.ResolvePath(r)}
	if g.ContextExtra != nil {
		for k, v := range g.ContextExtra(r) {
			ctx[k] = v
		}
	}
	return ctx
}
