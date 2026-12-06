// Package frameworks provides stdlib net/http middleware for Agentum policy
// enforcement. Because it is built on net/http alone it integrates with any
// Go HTTP framework without pulling in additional dependencies:
//
//   - Gin:          router.Use(gin.WrapH(agentumMiddleware))
//   - Echo:         e.Use(echo.WrapMiddleware(agentumMiddleware))
//   - chi:          r.Use(agentumMiddleware)
//   - gorilla/mux:  r.Use(agentumMiddleware)
//   - stdlib:       http.Handle("/", agentumMiddleware(myHandler))
//
// For first-class Gin support with session pooling, use AgentumMiddleware
// which is a native gin.HandlerFunc with LRU session pooling and ResolveAgent
// callback support.
package frameworks

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	agentum "github.com/agentum/agentum-go/agentum"
)

// contextKey is an unexported type used for values stored in request contexts.
type contextKey int

const (
	// JWTContextKey is the key under which the raw Bearer JWT string is stored
	// in the request context after extraction.
	JWTContextKey contextKey = iota
)

// JWTFromContext returns the Bearer JWT stored in ctx by AgentumHTTPMiddleware,
// or an empty string if none was found.
func JWTFromContext(ctx context.Context) string {
	v, _ := ctx.Value(JWTContextKey).(string)
	return v
}

// AgentumHTTPMiddleware returns a stdlib-compatible middleware that:
//
//  1. Extracts the Bearer JWT from the Authorization header and stores it in
//     the request context under JWTContextKey.
//  2. Calls client.IsAllowed with action = "http.<lowercase-method>" and
//     resource = the full request URL string.
//  3. In enforce mode (enforce=true) a denied request is short-circuited with
//     HTTP 403 and the downstream handler is never called.
//  4. In observe mode (enforce=false) the decision is recorded in the audit log
//     but the request is allowed through regardless.
//  5. Emits an audit event via client.IngestAuditEvent with the outcome.
//
// Errors communicating with the Agentum API are treated permissively: if
// IsAllowed returns an error the middleware fails open (allows the request
// through) and attempts to log the error via the audit event detail field.
// This prevents the middleware from becoming a hard dependency on Agentum
// availability.
//
// Compatible usage:
//
//	wrap := AgentumHTTPMiddleware(client, "agent-id", "session-id", true)
//
//	// Gin
//	router.Use(gin.WrapH(wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))))
//	// or wrap individual routes:
//	router.GET("/path", gin.WrapH(wrap(myHandler)))
//
//	// Echo
//	e.Use(echo.WrapMiddleware(wrap))
//
//	// chi / gorilla/mux / stdlib
//	r.Use(wrap)
func AgentumHTTPMiddleware(
	client *agentum.Client,
	agentID string,
	sessionID string,
	enforce bool,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()

			// 1. Extract and store JWT from Authorization header.
			jwt := extractBearerToken(r)
			if jwt != "" {
				ctx = context.WithValue(ctx, JWTContextKey, jwt)
				r = r.WithContext(ctx)
			}

			// 2. Derive action and resource for Cedar evaluation.
			action := "http." + strings.ToLower(r.Method)
			resource := requestURL(r)

			// 3. Policy check.
			allowed, checkErr := client.IsAllowed(ctx, agentID, action, resource)

			// 4. Emit audit event via the durable buffered flusher (non-blocking).
			enqueueAudit(client, agentID, sessionID, action, resource, allowed, checkErr, clientIP(r))

			// 5. Enforce or observe.
			if checkErr != nil {
				// Fail open: connectivity to Agentum should not take down the service.
				next.ServeHTTP(w, r)
				return
			}

			if !allowed && enforce {
				http.Error(w, "Forbidden by Agentum policy", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// extractBearerToken parses the Authorization header and returns the raw JWT
// string, or an empty string when the header is absent or malformed.
func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return ""
	}
	token := strings.TrimSpace(auth[len(prefix):])
	return token
}

// requestURL returns the full URL of the request as a string, including scheme
// and host when available.
func requestURL(r *http.Request) string {
	u := *r.URL // shallow copy
	if u.Host == "" {
		u.Host = r.Host
	}
	if u.Scheme == "" {
		if r.TLS != nil {
			u.Scheme = "https"
		} else {
			u.Scheme = "http"
		}
	}
	return u.String()
}

// enqueueAudit pushes an audit event onto the client's durable buffered
// flusher. Non-blocking: backpressure drops the oldest event.
func enqueueAudit(
	client *agentum.Client,
	agentID, sessionID, action, resource string,
	allowed bool,
	policyErr error,
	sourceIP string,
) {
	// Sprint B P1-4 normalization: was a single "policy.evaluated" event_type
	// that parsed to Unknown server-side. Emit canonical outcome-derived names
	// so the dashboard can filter (matches the AgentumMiddleware pattern from
	// the Sprint A P0-3 fix above).
	eventType := "policy_allow"
	outcome := "allow"
	if policyErr != nil {
		eventType = "auth_failed"
		outcome = "error"
	} else if !allowed {
		eventType = "policy_deny"
		outcome = "deny"
	}

	detail := map[string]interface{}{
		"action":   action,
		"resource": resource,
	}
	if policyErr != nil {
		detail["policy_error"] = policyErr.Error()
	}

	req := agentum.AuditIngestRequest{
		AgentID:   agentID,
		SessionID: sessionID,
		EventType: eventType,
		Outcome:   outcome,
		Resource:  resource,
		Detail:    detail,
		SourceIP:  sourceIP,
	}
	_ = client.EnqueueAuditEvent(req)
}

// clientIP extracts the best-effort client IP from the request.  Honors
// X-Forwarded-For and X-Real-IP; falls back to RemoteAddr.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if comma := strings.IndexByte(xff, ','); comma > 0 {
			return strings.TrimSpace(xff[:comma])
		}
		return strings.TrimSpace(xff)
	}
	if rip := r.Header.Get("X-Real-IP"); rip != "" {
		return rip
	}
	addr := r.RemoteAddr
	if colon := strings.LastIndexByte(addr, ':'); colon >= 0 {
		return addr[:colon]
	}
	return addr
}

// ── Gin-native session-pool middleware ────────────────────────────────────────

// AgentumMiddlewareConfig configures the native Gin Agentum middleware.
type AgentumMiddlewareConfig struct {
	// Client is the Agentum management client (must have an API key configured).
	Client *agentum.Client

	// ResolveAgent extracts the agent identity from the Gin request context.
	// It returns agentID, tenantID (empty = system tenant), and an optional error.
	// On error the middleware responds with HTTP 401 and aborts the chain.
	ResolveAgent func(c *gin.Context) (agentID, tenantID string, err error)

	// UserFromRequest extracts the authenticated end-user identity for the
	// request. Returning (nil, nil) signals the request is unauthenticated —
	// the middleware will respond 401 and abort the chain rather than mint a
	// session. Returning an error passes through as 401 as well.
	//
	// When set, the resolved user is forwarded into every downstream
	// simulate_policy call as `context.user.{id,email,trust}` so Cedar
	// policies can gate per-user.
	UserFromRequest func(c *gin.Context) (*GuardUser, error)

	// Mode controls policy enforcement: "enforce" (default) returns 403 on deny;
	// "observe" lets the request through regardless of policy outcome.
	Mode string

	// MaxSessions is the maximum number of sessions held in the pool.
	// The least-recently-used session is evicted when the pool is full.
	// Defaults to 256 when zero.
	MaxSessions int

	// DecisionCache configures the LRU cache of simulate_policy decisions
	// consulted by Guard(). Defaults to enabled (10k entries, 15s TTL).
	DecisionCache DecisionCacheOptions

	// CircuitBreaker protects against a downed Agentum server by skipping
	// simulate_policy after N consecutive failures. Defaults to enabled
	// (5 failures, 30s reset).
	CircuitBreaker CircuitBreakerOptions

	// HealthCheck polls the Agentum server and short-circuits Guard() when
	// unreachable. Defaults to enabled (30s interval).
	HealthCheck HealthCheckOptions

	// FailMode controls Guard() behaviour when simulate_policy is unavailable.
	// Defaults to FailClosed.
	FailMode FailMode
}

// AgentumContext is injected into the Gin context under the key "agentum"
// by AgentumMiddleware. Retrieve it with GetAgentumSession or c.Get("agentum").
type AgentumContext struct {
	Session   *agentum.AgentumSession
	AgentID   string
	TenantID  string
	User      *GuardUser
	Internals *GuardInternals
}

// ginContextKey is the Gin context key used to store the AgentumContext.
const ginContextKey = "agentum"

// GetAgentumSession retrieves the AgentumSession injected by AgentumMiddleware.
// Returns nil if the middleware was not used or agent resolution failed.
func GetAgentumSession(c *gin.Context) *agentum.AgentumSession {
	ctx := getAgentumContext(c)
	if ctx == nil {
		return nil
	}
	return ctx.Session
}

// GetAgentumUser retrieves the end-user identity resolved by AgentumMiddleware.
// Returns nil if the middleware was not used or no UserFromRequest callback was
// configured.
func GetAgentumUser(c *gin.Context) *GuardUser {
	ctx := getAgentumContext(c)
	if ctx == nil {
		return nil
	}
	return ctx.User
}

func getAgentumContext(c *gin.Context) *AgentumContext {
	v, exists := c.Get(ginContextKey)
	if !exists || v == nil {
		return nil
	}
	ctx, _ := v.(*AgentumContext)
	return ctx
}

// AgentumMiddleware returns a native gin.HandlerFunc that:
//
//  1. Calls cfg.UserFromRequest (if set) to resolve the end-user identity.
//     Returning (nil, nil) aborts with 401.
//  2. Calls cfg.ResolveAgent to extract agentID + tenantID from the request.
//  3. Looks up an existing session in the shared SessionPool (or creates one
//     via ConnectExisting, coalescing concurrent mints for the same key).
//  4. Injects an *AgentumContext into the Gin context under the key "agentum".
//  5. In legacy Mode=="enforce" (default), runs a blanket Cedar check
//     against "http.<method>" + request path and aborts 403 on deny. New
//     callers should use Mode="observe" and per-route Guard() instead — the
//     blanket check bypasses the decision cache / circuit breaker.
//  6. Calls c.Next() to continue the chain.
//
// Sessions are pooled by agentID+tenantID+userID so two users of the same
// agent get distinct sessions (required for per-user JWT claims).
//
// The returned gin.HandlerFunc also exposes Close() via the returned
// AgentumMiddlewareHandle — callers running tests or short-lived processes
// should call Close() on shutdown to stop the background health monitor.
func AgentumMiddleware(cfg AgentumMiddlewareConfig) gin.HandlerFunc {
	h := NewAgentumMiddleware(cfg)
	return h.HandlerFunc()
}

// AgentumMiddlewareHandle is the rich return type from NewAgentumMiddleware —
// it carries the gin.HandlerFunc AND a Close() method that tears down the
// background health monitor. Long-running processes can ignore Close() (the
// poller is a daemon goroutine); tests and short-lived servers should
// defer h.Close() to avoid goroutine leaks flagging under `go test -race`.
type AgentumMiddlewareHandle struct {
	handler  gin.HandlerFunc
	pool     *SessionPool
	cache    *DecisionCache
	breaker  *CircuitBreaker
	monitor  *HealthMonitor
	failMode FailMode
}

// HandlerFunc returns the underlying gin middleware.
func (h *AgentumMiddlewareHandle) HandlerFunc() gin.HandlerFunc { return h.handler }

// DecisionCache returns the shared cache so callers can flush it on a
// PolicyUpdated webhook.
func (h *AgentumMiddlewareHandle) DecisionCache() *DecisionCache { return h.cache }

// CircuitBreaker exposes the shared breaker (test helper).
func (h *AgentumMiddlewareHandle) CircuitBreaker() *CircuitBreaker { return h.breaker }

// HealthMonitor exposes the shared monitor (test helper).
func (h *AgentumMiddlewareHandle) HealthMonitor() *HealthMonitor { return h.monitor }

// Close stops the health monitor and drains the session pool. Idempotent.
func (h *AgentumMiddlewareHandle) Close(ctx context.Context) {
	if h.monitor != nil {
		h.monitor.Stop()
	}
	if h.pool != nil {
		h.pool.CloseAll(ctx)
	}
}

// NewAgentumMiddleware is the constructor that returns the rich handle. Use
// this (rather than AgentumMiddleware) when you need access to the decision
// cache, circuit breaker, or health monitor — or when you need to call
// Close() on shutdown.
func NewAgentumMiddleware(cfg AgentumMiddlewareConfig) *AgentumMiddlewareHandle {
	maxSessions := cfg.MaxSessions
	if maxSessions <= 0 {
		maxSessions = 256
	}
	pool := NewSessionPool(maxSessions)
	enforce := cfg.Mode != "observe"

	cache := buildDecisionCache(cfg.DecisionCache)
	breaker := buildCircuitBreaker(cfg.CircuitBreaker)
	monitor := buildHealthMonitor(cfg.Client, cfg.HealthCheck)
	failMode := cfg.FailMode
	if failMode == "" {
		failMode = FailClosed
	}

	handle := &AgentumMiddlewareHandle{
		pool:     pool,
		cache:    cache,
		breaker:  breaker,
		monitor:  monitor,
		failMode: failMode,
	}

	handle.handler = func(c *gin.Context) {
		// 1. Resolve end-user (if configured).
		var user *GuardUser
		if cfg.UserFromRequest != nil {
			resolved, err := cfg.UserFromRequest(c)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "unauthenticated: " + err.Error(),
				})
				return
			}
			if resolved == nil {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "unauthenticated",
				})
				return
			}
			user = resolved
		}

		// 2. Resolve agent.
		agentID, tenantID, err := cfg.ResolveAgent(c)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "could not resolve agent: " + err.Error(),
			})
			return
		}

		// 3. Pool / mint session.
		userKey := "anon"
		if user != nil {
			userKey = user.ID
		}
		poolKey := agentID + "|" + tenantID + "|" + userKey
		session, err := pool.GetOrCreate(poolKey, func() (*agentum.AgentumSession, error) {
			opts := &agentum.ConnectOptions{
				SkipPolicyCheck: true,
				TenantID:        tenantID,
				SourceIP:        clientIP(c.Request),
			}
			if user != nil {
				opts.User = &agentum.UserBinding{
					ID:    user.ID,
					Email: user.Email,
				}
			}
			return cfg.Client.ConnectExisting(c.Request.Context(), agentID, opts)
		})
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": "failed to create Agentum session: " + err.Error(),
			})
			return
		}

		// 4. Inject context.
		internals := &GuardInternals{
			AgentID:        agentID,
			Session:        session,
			User:           user,
			DecisionCache:  cache,
			CircuitBreaker: breaker,
			HealthMonitor:  monitor,
			FailMode:       failMode,
		}
		c.Set(ginContextKey, &AgentumContext{
			Session:   session,
			AgentID:   agentID,
			TenantID:  tenantID,
			User:      user,
			Internals: internals,
		})

		// 5. Legacy blanket policy check (back-compat pre-1.5.5). Always
		// runs the Cedar check and emits an audit event for every policy
		// evaluation (observe and enforce modes); only enforce mode
		// aborts on deny. New code should prefer per-route Guard() which
		// consults the cache, breaker, and health monitor.
		action := "http." + strings.ToLower(c.Request.Method)
		resource := c.Request.URL.Path
		allowed, policyErr := session.IsAllowed(c.Request.Context(), action, resource)
		enqueueGinAgentumAudit(
			cfg.Client,
			agentID,
			session.SessionID(),
			action,
			resource,
			c.Request.Method,
			allowed,
			policyErr,
			clientIP(c.Request),
		)
		if enforce && policyErr == nil && !allowed {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "Forbidden by Agentum policy",
			})
			return
		}

		c.Next()
	}

	return handle
}

// Guard returns a per-route gin middleware that enforces a specific
// (action, resource) Cedar check. Unlike the legacy Mode="enforce"
// blanket gate, Guard consults the decision cache, circuit breaker,
// and health monitor — and respects FailMode when the server is
// unreachable.
//
// Guard must be installed AFTER AgentumMiddleware on the same route:
//
//	r.Use(frameworks.AgentumMiddleware(cfg))
//	r.GET("/orders",
//	    frameworks.Guard(frameworks.GuardOptions{
//	        Action:   "http.get",
//	        Resource: "api.example.com",
//	    }),
//	    listOrdersHandler,
//	)
func Guard(opts GuardOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := getAgentumContext(c)
		if ctx == nil || ctx.Internals == nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": "agentum middleware missing",
				"hint":  "install AgentumMiddleware before Guard on the same route",
			})
			return
		}

		decision := SimulateAndDecide(c.Request.Context(), SimulateAndDecideInput{
			Internals:        ctx.Internals,
			Action:           opts.Action,
			Resource:         opts.Resource,
			CedarContext:     opts.BuildCedarContext(c.Request),
			SkipCache:        opts.SkipCache,
			FailModeOverride: opts.FailModeOverride,
		})

		if decision.Allowed {
			c.Next()
			return
		}

		EmitRequestDenied(ctx.Session, opts.Action, opts.Resource, decision)
		body := gin.H{"error": "forbidden", "source": decision.Source}
		if decision.RuleID != nil {
			body["rule_id"] = *decision.RuleID
		}
		if decision.Reason != nil {
			body["reason"] = *decision.Reason
		}
		c.AbortWithStatusJSON(http.StatusForbidden, body)
	}
}

// buildDecisionCache translates DecisionCacheOptions into a *DecisionCache
// (or nil when disabled).
func buildDecisionCache(opts DecisionCacheOptions) *DecisionCache {
	if opts.Disabled {
		return nil
	}
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = 10_000
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	return NewDecisionCache(maxSize, ttl)
}

func buildCircuitBreaker(opts CircuitBreakerOptions) *CircuitBreaker {
	if opts.Disabled {
		return nil
	}
	threshold := opts.FailureThreshold
	if threshold <= 0 {
		threshold = 5
	}
	reset := opts.ResetTimeout
	if reset <= 0 {
		reset = 30 * time.Second
	}
	return NewCircuitBreaker(threshold, reset)
}

func buildHealthMonitor(client *agentum.Client, opts HealthCheckOptions) *HealthMonitor {
	if opts.Disabled {
		return nil
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return NewHealthMonitor(client, interval, nil, true)
}

// enqueueGinAgentumAudit emits a canonical audit event for the Gin-native
// AgentumMiddleware. Non-blocking — the client's durable buffered flusher
// applies drop-oldest backpressure; errors from `EnqueueAuditEvent` are
// intentionally ignored so a full audit buffer cannot take down the service.
//
// Event-type selection matches backend `AuditEventType`:
//   - policyErr != nil  → `auth_failed` (Agentum infra unreachable — we
//                         failed OPEN at the request layer for availability,
//                         but we want this visible in audit logs for
//                         postmortem of any incidents during the outage).
//   - !allowed          → `policy_deny`
//   - allowed           → `policy_allow`
func enqueueGinAgentumAudit(
	client *agentum.Client,
	agentID, sessionID, action, resource, httpMethod string,
	allowed bool,
	policyErr error,
	sourceIP string,
) {
	eventType := "policy_allow"
	outcome := "allow"
	if policyErr != nil {
		eventType = "auth_failed"
		outcome = "error"
	} else if !allowed {
		eventType = "policy_deny"
		outcome = "deny"
	}

	detail := map[string]interface{}{
		"action":   action,
		"resource": resource,
		"method":   httpMethod,
	}
	if policyErr != nil {
		detail["policy_error"] = policyErr.Error()
	}

	_ = client.EnqueueAuditEvent(agentum.AuditIngestRequest{
		AgentID:   agentID,
		SessionID: sessionID,
		EventType: eventType,
		Outcome:   outcome,
		Resource:  resource,
		Detail:    detail,
		SourceIP:  sourceIP,
	})
}
