package frameworks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

// buildChiApp wires a chi router with AgentumChiMiddleware. The route
// /resource returns 200 + the resolved agentID from the session context.
func buildChiApp(t *testing.T, apiServer *httptest.Server, mode string) *chi.Mux {
	t.Helper()

	client := agentum.NewClient(apiServer.URL)
	r := chi.NewRouter()
	r.Use(frameworks.AgentumChiMiddleware(frameworks.ChiMiddlewareConfig{
		Client: client,
		ResolveAgent: func(req *http.Request) (string, string, error) {
			id := req.Header.Get("X-Agent-ID")
			if id == "" {
				id = "agent-chi-001"
			}
			return id, "", nil
		},
		Mode:        mode,
		MaxSessions: 4,
	}))
	r.Get("/resource", func(w http.ResponseWriter, req *http.Request) {
		s := frameworks.AgentumChiSession(req)
		if s == nil {
			http.Error(w, `{"error":"no session"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"agent_id": s.AgentID})
	})
	return r
}

// TestChiMiddlewareInjectsSession verifies the middleware mints a session
// and the downstream handler can recover it via AgentumChiSession.
func TestChiMiddlewareInjectsSession(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	r := buildChiApp(t, ts, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestChiMiddlewarePolicyDenyEnforceMode verifies that a denied policy in
// enforce mode short-circuits the request with HTTP 403.
func TestChiMiddlewarePolicyDenyEnforceMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false))
	defer ts.Close()

	r := buildChiApp(t, ts, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in enforce mode with deny policy, got %d", rr.Code)
	}
}

// TestChiMiddlewarePolicyDenyObserveMode verifies that observe mode lets
// the request through even when the policy denies.
func TestChiMiddlewarePolicyDenyObserveMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false))
	defer ts.Close()

	r := buildChiApp(t, ts, "observe")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 in observe mode despite deny, got %d", rr.Code)
	}
}

// TestChiMiddlewareResolveAgentError verifies a resolver error responds 401.
func TestChiMiddlewareResolveAgentError(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	r := chi.NewRouter()
	r.Use(frameworks.AgentumChiMiddleware(frameworks.ChiMiddlewareConfig{
		Client: client,
		ResolveAgent: func(req *http.Request) (string, string, error) {
			return "", "", &testResolveError{}
		},
		Mode: "enforce",
	}))
	r.Get("/x", func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on resolver error, got %d", rr.Code)
	}
}

// TestChiMiddlewareEmitsAuditOnAllow verifies parity with the Gin-native
// middleware: every policy evaluation enqueues an audit event.
func TestChiMiddlewareEmitsAuditOnAllow(t *testing.T) {
	var auditCount int64
	var lastEventType, lastOutcome string
	var mu sync.Mutex

	ts := httptest.NewServer(newAPIWithAuditCapture(true, &auditCount, &lastEventType, &lastOutcome, &mu))
	defer ts.Close()

	r := buildChiApp(t, ts, "enforce")
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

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

// TestChiGuardAllowsThenDenies verifies the per-route ChiGuard short-circuits
// with 403 when SimulateAndDecide returns Deny, and lets the request through
// when Allow.
func TestChiGuardAllowsThenDenies(t *testing.T) {
	var deny atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id": "sess-chi-guard",
			"agent_id":   "agent-chi-guard",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, _ *http.Request) {
		outcome := "Allow"
		if deny.Load() {
			outcome = "Deny"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": outcome})
	})
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	r := chi.NewRouter()
	r.Use(frameworks.AgentumChiMiddleware(frameworks.ChiMiddlewareConfig{
		Client: client,
		ResolveAgent: func(req *http.Request) (string, string, error) {
			return "agent-chi-guard", "", nil
		},
		UserFromRequest: func(req *http.Request) (*frameworks.GuardUser, error) {
			return &frameworks.GuardUser{ID: "u-1", Email: "u@ex.com", Trust: "trusted"}, nil
		},
		Mode:          "observe",
		DecisionCache: frameworks.DecisionCacheOptions{Disabled: true},
		HealthCheck:   frameworks.HealthCheckOptions{Disabled: true},
	}))
	r.With(frameworks.ChiGuard(frameworks.GuardOptions{
		Action:   "http.get",
		Resource: "api.example.com",
	})).Get("/orders", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}

	deny.Store(true)
	req = httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("second request: expected 403, got %d (%s)", rr.Code, rr.Body.String())
	}
}

// TestChiGuardWithoutMiddlewareReturns500 verifies ChiGuard fails loud
// when AgentumChiMiddleware was not installed ahead of it.
func TestChiGuardWithoutMiddlewareReturns500(t *testing.T) {
	r := chi.NewRouter()
	r.With(frameworks.ChiGuard(frameworks.GuardOptions{
		Action:   "http.get",
		Resource: "api.example.com",
	})).Get("/orders", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when middleware missing, got %d", rr.Code)
	}
}
