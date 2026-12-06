package frameworks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v4"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

// buildEchoApp wires an Echo app with AgentumEchoMiddleware over a fake
// upstream. The route /resource returns 200 + the resolved agent ID.
func buildEchoApp(t *testing.T, apiServer *httptest.Server, mode string) *echo.Echo {
	t.Helper()

	client := agentum.NewClient(apiServer.URL)
	e := echo.New()
	e.HideBanner = true
	e.Use(frameworks.AgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			id := c.Request().Header.Get("X-Agent-ID")
			if id == "" {
				id = "agent-echo-001"
			}
			return id, "", nil
		},
		Mode:        mode,
		MaxSessions: 4,
	}))
	e.GET("/resource", func(c echo.Context) error {
		s := frameworks.AgentumEchoSession(c)
		if s == nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "no session"})
		}
		return c.JSON(http.StatusOK, map[string]string{"agent_id": s.AgentID})
	})
	return e
}

// TestEchoMiddlewareInjectsSession verifies the middleware mints a session
// and the downstream handler can recover it via AgentumEchoSession.
func TestEchoMiddlewareInjectsSession(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	e := buildEchoApp(t, ts, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestEchoMiddlewarePolicyDenyEnforceMode verifies that a denied policy in
// enforce mode short-circuits the request with HTTP 403.
func TestEchoMiddlewarePolicyDenyEnforceMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false))
	defer ts.Close()

	e := buildEchoApp(t, ts, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in enforce mode with deny policy, got %d", rr.Code)
	}
}

// TestEchoMiddlewarePolicyDenyObserveMode verifies that observe mode never
// blocks the request even when the policy denies.
func TestEchoMiddlewarePolicyDenyObserveMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false))
	defer ts.Close()

	e := buildEchoApp(t, ts, "observe")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 in observe mode despite deny, got %d", rr.Code)
	}
}

// TestEchoMiddlewareResolveAgentError verifies a resolver error responds 401.
func TestEchoMiddlewareResolveAgentError(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	e := echo.New()
	e.HideBanner = true
	e.Use(frameworks.AgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			return "", "", &testResolveError{}
		},
		Mode: "enforce",
	}))
	e.GET("/x", func(c echo.Context) error { return c.NoContent(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on resolver error, got %d", rr.Code)
	}
}

// TestEchoMiddlewareUserFromRequestNilResolves401 verifies that returning
// (nil, nil) from UserFromRequest yields 401.
func TestEchoMiddlewareUserFromRequestNilResolves401(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	e := echo.New()
	e.HideBanner = true
	e.Use(frameworks.AgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			return "agent-x", "", nil
		},
		UserFromRequest: func(c echo.Context) (*frameworks.GuardUser, error) {
			return nil, nil
		},
		Mode: "enforce",
	}))
	e.GET("/x", func(c echo.Context) error { return c.NoContent(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when user is unresolved, got %d", rr.Code)
	}
}

// TestEchoMiddlewareSessionReuse verifies pool reuse: two requests hitting
// the same agent id should mint exactly one session.
func TestEchoMiddlewareSessionReuse(t *testing.T) {
	var sessionCreations int64
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&sessionCreations, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id": "sess-echo-reuse",
			"agent_id":   "agent-echo-reuse",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "Allow"})
	})
	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	e := echo.New()
	e.HideBanner = true
	e.Use(frameworks.AgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			return "agent-echo-reuse", "", nil
		},
		Mode: "observe",
	}))
	e.GET("/ping", func(c echo.Context) error { return c.NoContent(http.StatusOK) })

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		rr := httptest.NewRecorder()
		e.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rr.Code)
		}
	}

	if got := atomic.LoadInt64(&sessionCreations); got != 1 {
		t.Fatalf("expected 1 session creation, got %d", got)
	}
}

// TestEchoMiddlewareEmitsAuditOnAllow verifies parity with the Gin-native
// middleware: every policy evaluation enqueues an audit event.
func TestEchoMiddlewareEmitsAuditOnAllow(t *testing.T) {
	var auditCount int64
	var lastEventType, lastOutcome string
	var mu sync.Mutex

	ts := httptest.NewServer(newAPIWithAuditCapture(true, &auditCount, &lastEventType, &lastOutcome, &mu))
	defer ts.Close()

	e := buildEchoApp(t, ts, "enforce")
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	waitForAuditCount(t, &auditCount, 1, 3*time.Second)

	mu.Lock()
	defer mu.Unlock()
	if lastEventType != "policy_allow" {
		t.Fatalf("expected policy_allow, got %q", lastEventType)
	}
	if lastOutcome != "allow" {
		t.Fatalf("expected outcome=allow, got %q", lastOutcome)
	}
}

// TestEchoGuardAllowsThenDenies verifies the per-route guard short-circuits
// with 403 when SimulateAndDecide returns Deny, and lets the request through
// when it returns Allow. A shared atomic boolean toggles the upstream decision
// between requests; the per-request blanket check inside AgentumEchoMiddleware
// (Mode="observe") and the per-route guard see the same value.
func TestEchoGuardAllowsThenDenies(t *testing.T) {
	var deny atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id": "sess-echo-guard",
			"agent_id":   "agent-echo-guard",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		outcome := "Allow"
		if deny.Load() {
			outcome = "Deny"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": outcome})
	})
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	e := echo.New()
	e.HideBanner = true
	e.Use(frameworks.AgentumEchoMiddleware(frameworks.EchoMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c echo.Context) (string, string, error) {
			return "agent-echo-guard", "", nil
		},
		// User is required for the decision cache key — provide one so the
		// second call ALSO hits the network (otherwise the second guard
		// invocation would just return the cached Allow).
		UserFromRequest: func(c echo.Context) (*frameworks.GuardUser, error) {
			return &frameworks.GuardUser{ID: "u-1", Email: "u@ex.com", Trust: "trusted"}, nil
		},
		Mode:          "observe",
		DecisionCache: frameworks.DecisionCacheOptions{Disabled: true},
		HealthCheck:   frameworks.HealthCheckOptions{Disabled: true},
	}))
	e.GET("/orders",
		func(c echo.Context) error { return c.NoContent(http.StatusOK) },
		frameworks.EchoGuard(frameworks.GuardOptions{
			Action:   "http.get",
			Resource: "api.example.com",
		}),
	)

	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}

	deny.Store(true)
	req = httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr = httptest.NewRecorder()
	e.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("second request: expected 403, got %d (%s)", rr.Code, rr.Body.String())
	}
}

// TestEchoGuardWithoutMiddlewareReturns500 verifies EchoGuard fails loud
// when the user forgets to install AgentumEchoMiddleware ahead of it.
func TestEchoGuardWithoutMiddlewareReturns500(t *testing.T) {
	e := echo.New()
	e.HideBanner = true
	e.GET("/orders",
		func(c echo.Context) error { return c.NoContent(http.StatusOK) },
		frameworks.EchoGuard(frameworks.GuardOptions{
			Action:   "http.get",
			Resource: "api.example.com",
		}),
	)

	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr := httptest.NewRecorder()
	e.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when middleware missing, got %d", rr.Code)
	}
}
