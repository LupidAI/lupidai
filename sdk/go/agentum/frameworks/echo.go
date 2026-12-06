// Labstack Echo (v4) middleware for the Agentum SDK.
//
// Architecture mirrors frameworks/gin.go and frameworks/chi.go: one
// middleware installs the session pool + resilience subsystem and stores a
// per-request *AgentumContext on the echo.Context; per-route guards read
// that context and run the shared SimulateAndDecide pipeline from
// resilience.go.
//
// Echo handlers return an error; the convention here is to write the
// response via c.JSON(...) and return nil so the framework's default error
// handler does not double-write a response body.

package frameworks

import (
	"context"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	agentum "github.com/agentum/agentum-go/agentum"
)

// echoCtxKey is the echo.Context key under which AgentumContext is stored.
const echoCtxKey = "agentum"

// EchoMiddlewareConfig configures the Echo Agentum middleware. Mirrors
// AgentumMiddlewareConfig and ChiMiddlewareConfig — the three live in the
// same package and share the resilience subsystem.
type EchoMiddlewareConfig struct {
	Client *agentum.Client

	// ResolveAgent extracts agentID + tenantID from the incoming request.
	// Returning an error responds 401 and aborts the chain.
	ResolveAgent func(c echo.Context) (agentID, tenantID string, err error)

	// UserFromRequest resolves the authenticated user. Returning
	// (nil, nil) responds 401.
	UserFromRequest func(c echo.Context) (*GuardUser, error)

	// Mode: "enforce" (default) runs a blanket http.<method> check and
	// returns 403 on deny. "observe" runs the check for audit but never
	// blocks. Per-route guards ignore this field — they always enforce.
	Mode string

	MaxSessions    int
	DecisionCache  DecisionCacheOptions
	CircuitBreaker CircuitBreakerOptions
	HealthCheck    HealthCheckOptions
	FailMode       FailMode
}

// EchoMiddlewareHandle is the constructor return type. Callers that need to
// flush the cache or tear down the background goroutines on shutdown should
// use NewAgentumEchoMiddleware and call Close().
type EchoMiddlewareHandle struct {
	handler  echo.MiddlewareFunc
	pool     *SessionPool
	cache    *DecisionCache
	breaker  *CircuitBreaker
	monitor  *HealthMonitor
	failMode FailMode
}

// Middleware returns the echo-compatible wrapper.
func (h *EchoMiddlewareHandle) Middleware() echo.MiddlewareFunc { return h.handler }

// DecisionCache exposes the shared cache (for invalidate-on-webhook, tests).
func (h *EchoMiddlewareHandle) DecisionCache() *DecisionCache { return h.cache }

// CircuitBreaker exposes the shared breaker (test helper).
func (h *EchoMiddlewareHandle) CircuitBreaker() *CircuitBreaker { return h.breaker }

// HealthMonitor exposes the shared monitor (test helper).
func (h *EchoMiddlewareHandle) HealthMonitor() *HealthMonitor { return h.monitor }

// Close stops the health monitor + drains the session pool. Idempotent.
func (h *EchoMiddlewareHandle) Close(ctx context.Context) {
	if h.monitor != nil {
		h.monitor.Stop()
	}
	if h.pool != nil {
		h.pool.CloseAll(ctx)
	}
}

// AgentumEchoMiddleware is the convenience constructor that returns just
// the middleware function. Use NewAgentumEchoMiddleware when you need
// access to the resilience components or to call Close() on shutdown.
func AgentumEchoMiddleware(cfg EchoMiddlewareConfig) echo.MiddlewareFunc {
	return NewAgentumEchoMiddleware(cfg).Middleware()
}

// NewAgentumEchoMiddleware constructs the middleware and returns the full
// handle.
func NewAgentumEchoMiddleware(cfg EchoMiddlewareConfig) *EchoMiddlewareHandle {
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

	handle := &EchoMiddlewareHandle{
		pool:     pool,
		cache:    cache,
		breaker:  breaker,
		monitor:  monitor,
		failMode: failMode,
	}

	handle.handler = func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			r := c.Request()

			// 1. Resolve user.
			var user *GuardUser
			if cfg.UserFromRequest != nil {
				resolved, err := cfg.UserFromRequest(c)
				if err != nil {
					return c.JSON(http.StatusUnauthorized, map[string]string{
						"error": "unauthenticated: " + err.Error(),
					})
				}
				if resolved == nil {
					return c.JSON(http.StatusUnauthorized, map[string]string{
						"error": "unauthenticated",
					})
				}
				user = resolved
			}

			// 2. Resolve agent.
			agentID, tenantID, err := cfg.ResolveAgent(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]string{
					"error": "could not resolve agent: " + err.Error(),
				})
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
				return c.JSON(http.StatusInternalServerError, map[string]string{
					"error": "failed to create Agentum session: " + err.Error(),
				})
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
			c.Set(echoCtxKey, &AgentumContext{
				Session:   session,
				AgentID:   agentID,
				TenantID:  tenantID,
				User:      user,
				Internals: internals,
			})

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
				return c.JSON(http.StatusForbidden, map[string]string{
					"error": "Forbidden by Agentum policy",
				})
			}

			return next(c)
		}
	}

	return handle
}

// EchoGuard returns per-route middleware that enforces a specific
// (action, resource) Cedar check. Use it via e.GET("/path", handler,
// EchoGuard(opts)) — Echo accepts variadic middleware in route registration.
//
// Must be installed on a route that already sits behind AgentumEchoMiddleware.
func EchoGuard(opts GuardOptions) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			ctx := agentumCtxFromEcho(c)
			if ctx == nil || ctx.Internals == nil {
				return c.JSON(http.StatusInternalServerError, map[string]string{
					"error": "agentum middleware missing",
					"hint":  "install AgentumEchoMiddleware before EchoGuard on the same route",
				})
			}

			r := c.Request()
			decision := SimulateAndDecide(r.Context(), SimulateAndDecideInput{
				Internals:        ctx.Internals,
				Action:           opts.Action,
				Resource:         opts.Resource,
				CedarContext:     opts.BuildCedarContext(r),
				SkipCache:        opts.SkipCache,
				FailModeOverride: opts.FailModeOverride,
			})

			if decision.Allowed {
				return next(c)
			}

			EmitRequestDenied(ctx.Session, opts.Action, opts.Resource, decision)
			body := map[string]any{"error": "forbidden", "source": decision.Source}
			if decision.RuleID != nil {
				body["rule_id"] = *decision.RuleID
			}
			if decision.Reason != nil {
				body["reason"] = *decision.Reason
			}
			return c.JSON(http.StatusForbidden, body)
		}
	}
}

// AgentumEchoSession retrieves the session bound to the request via
// AgentumEchoMiddleware. Returns nil if the middleware did not run or
// agent resolution failed.
func AgentumEchoSession(c echo.Context) *agentum.AgentumSession {
	ctx := agentumCtxFromEcho(c)
	if ctx == nil {
		return nil
	}
	return ctx.Session
}

// AgentumEchoUser retrieves the end-user resolved by UserFromRequest.
// Returns nil if no user was resolved or the middleware did not run.
func AgentumEchoUser(c echo.Context) *GuardUser {
	ctx := agentumCtxFromEcho(c)
	if ctx == nil {
		return nil
	}
	return ctx.User
}

func agentumCtxFromEcho(c echo.Context) *AgentumContext {
	v := c.Get(echoCtxKey)
	if v == nil {
		return nil
	}
	ctx, _ := v.(*AgentumContext)
	return ctx
}
