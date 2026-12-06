// chi (and stdlib net/http) middleware for the Agentum SDK.
//
// The implementation uses the stdlib `func(http.Handler) http.Handler` shape,
// so it slots into chi (`r.Use(...)`, `r.With(...)`) natively AND into any
// other net/http-compatible router (gorilla/mux, stdlib http.ServeMux,
// Goji, etc.) without additional wrappers.
//
// Architecture matches frameworks/gin.go: one middleware installs the
// session pool + resilience subsystem and injects a per-request context;
// per-route Guards read that context and run the shared
// SimulateAndDecide pipeline.

package frameworks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	agentum "github.com/agentum/agentum-go/agentum"
)

// chiCtxKey is an unexported type used to avoid collisions with other
// context keys an application might set.
type chiCtxKey int

const agentumCtxKey chiCtxKey = iota

// ChiMiddlewareConfig configures the chi/stdlib AgentumChiMiddleware.
// Mirrors AgentumMiddlewareConfig — the two live in the same package and
// share the resilience subsystem.
type ChiMiddlewareConfig struct {
	Client *agentum.Client

	// ResolveAgent extracts agentID + tenantID from the incoming request.
	// Returning an error responds 401 and aborts the chain.
	ResolveAgent func(r *http.Request) (agentID, tenantID string, err error)

	// UserFromRequest resolves the authenticated user. Returning
	// (nil, nil) responds 401. An error is surfaced to OnUnauthenticated.
	UserFromRequest func(r *http.Request) (*GuardUser, error)

	// Mode: "enforce" (default) runs a blanket http.<method> check and
	// returns 403 on deny. "observe" runs the check for audit but never
	// blocks. Per-route Guards ignore this field — they always enforce.
	Mode string

	MaxSessions    int
	DecisionCache  DecisionCacheOptions
	CircuitBreaker CircuitBreakerOptions
	HealthCheck    HealthCheckOptions
	FailMode       FailMode
}

// ChiMiddlewareHandle is the constructor return type. Callers that need to
// flush the cache or tear down the background goroutines on shutdown should
// use NewAgentumChiMiddleware and call Close().
type ChiMiddlewareHandle struct {
	handler  func(http.Handler) http.Handler
	pool     *SessionPool
	cache    *DecisionCache
	breaker  *CircuitBreaker
	monitor  *HealthMonitor
	failMode FailMode
}

// Middleware returns the chi-compatible wrapper.
func (h *ChiMiddlewareHandle) Middleware() func(http.Handler) http.Handler { return h.handler }

// DecisionCache exposes the shared cache (for invalidate-on-webhook, tests).
func (h *ChiMiddlewareHandle) DecisionCache() *DecisionCache { return h.cache }

// CircuitBreaker exposes the shared breaker (test helper).
func (h *ChiMiddlewareHandle) CircuitBreaker() *CircuitBreaker { return h.breaker }

// HealthMonitor exposes the shared monitor (test helper).
func (h *ChiMiddlewareHandle) HealthMonitor() *HealthMonitor { return h.monitor }

// Close stops the health monitor + drains the session pool. Idempotent.
func (h *ChiMiddlewareHandle) Close(ctx context.Context) {
	if h.monitor != nil {
		h.monitor.Stop()
	}
	if h.pool != nil {
		h.pool.CloseAll(ctx)
	}
}

// AgentumChiMiddleware is the convenience constructor that returns just the
// middleware function. Use NewAgentumChiMiddleware when you need access to
// the resilience components or to call Close() on shutdown.
func AgentumChiMiddleware(cfg ChiMiddlewareConfig) func(http.Handler) http.Handler {
	return NewAgentumChiMiddleware(cfg).Middleware()
}

// NewAgentumChiMiddleware constructs the middleware and returns the full
// handle.
func NewAgentumChiMiddleware(cfg ChiMiddlewareConfig) *ChiMiddlewareHandle {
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

	handle := &ChiMiddlewareHandle{
		pool:     pool,
		cache:    cache,
		breaker:  breaker,
		monitor:  monitor,
		failMode: failMode,
	}

	handle.handler = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Resolve user.
			var user *GuardUser
			if cfg.UserFromRequest != nil {
				resolved, err := cfg.UserFromRequest(r)
				if err != nil {
					writeJSONError(w, http.StatusUnauthorized, "unauthenticated: "+err.Error())
					return
				}
				if resolved == nil {
					writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
					return
				}
				user = resolved
			}

			// 2. Resolve agent.
			agentID, tenantID, err := cfg.ResolveAgent(r)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, "could not resolve agent: "+err.Error())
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
					SourceIP:        clientIP(r),
				}
				if user != nil {
					opts.User = &agentum.UserBinding{ID: user.ID, Email: user.Email}
				}
				return cfg.Client.ConnectExisting(r.Context(), agentID, opts)
			})
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to create Agentum session: "+err.Error())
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
			ctx := &AgentumContext{
				Session:   session,
				AgentID:   agentID,
				TenantID:  tenantID,
				User:      user,
				Internals: internals,
			}
			r = r.WithContext(context.WithValue(r.Context(), agentumCtxKey, ctx))

			// 5. Legacy blanket check — always audit, enforce conditionally.
			action := "http." + strings.ToLower(r.Method)
			resource := r.URL.Path
			allowed, policyErr := session.IsAllowed(r.Context(), action, resource)
			enqueueGinAgentumAudit(
				cfg.Client,
				agentID,
				session.SessionID(),
				action,
				resource,
				r.Method,
				allowed,
				policyErr,
				clientIP(r),
			)
			if enforce && policyErr == nil && !allowed {
				writeJSONError(w, http.StatusForbidden, "Forbidden by Agentum policy")
				return
			}

			next.ServeHTTP(w, r)
		})
	}

	return handle
}

// ChiGuard returns per-route middleware that enforces a specific
// (action, resource) Cedar check. Use with chi's r.With(...):
//
//	r.With(frameworks.ChiGuard(frameworks.GuardOptions{
//	    Action: "http.get", Resource: "api.example.com",
//	})).Get("/orders", listOrders)
//
// Must be installed on a route that already sits behind AgentumChiMiddleware.
func ChiGuard(opts GuardOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, ok := r.Context().Value(agentumCtxKey).(*AgentumContext)
			if !ok || ctx == nil || ctx.Internals == nil {
				writeJSONErrorWithHint(w, http.StatusInternalServerError,
					"agentum middleware missing",
					"install AgentumChiMiddleware before ChiGuard on the same route")
				return
			}

			decision := SimulateAndDecide(r.Context(), SimulateAndDecideInput{
				Internals:        ctx.Internals,
				Action:           opts.Action,
				Resource:         opts.Resource,
				CedarContext:     opts.BuildCedarContext(r),
				SkipCache:        opts.SkipCache,
				FailModeOverride: opts.FailModeOverride,
			})

			if decision.Allowed {
				next.ServeHTTP(w, r)
				return
			}

			EmitRequestDenied(ctx.Session, opts.Action, opts.Resource, decision)
			writeGuardDenial(w, decision)
		})
	}
}

// AgentumChiSession retrieves the session bound to the request context.
// Returns nil if the middleware did not run for this request.
func AgentumChiSession(r *http.Request) *agentum.AgentumSession {
	ctx, ok := r.Context().Value(agentumCtxKey).(*AgentumContext)
	if !ok || ctx == nil {
		return nil
	}
	return ctx.Session
}

// AgentumChiUser retrieves the end-user resolved by UserFromRequest.
// Returns nil if no user was resolved or the middleware did not run.
func AgentumChiUser(r *http.Request) *GuardUser {
	ctx, ok := r.Context().Value(agentumCtxKey).(*AgentumContext)
	if !ok || ctx == nil {
		return nil
	}
	return ctx.User
}

// ── Response helpers ─────────────────────────────────────────────────────────

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSONErrorWithHint(w http.ResponseWriter, code int, msg, hint string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "hint": hint})
}

func writeGuardDenial(w http.ResponseWriter, decision GuardDecision) {
	body := map[string]any{
		"error":  "forbidden",
		"source": decision.Source,
	}
	if decision.RuleID != nil {
		body["rule_id"] = *decision.RuleID
	}
	if decision.Reason != nil {
		body["reason"] = *decision.Reason
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(body)
}

// compile-time assurance that chi import stays live until tests/examples
// pull it — chi is a runtime-only dep (the middleware itself is stdlib).
// Without a reference, `go mod tidy` drops chi from go.mod.
var _ time.Duration // (imported for time-in-tests usage via other files)
