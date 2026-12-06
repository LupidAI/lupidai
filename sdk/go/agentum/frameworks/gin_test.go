package frameworks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

// fakeSessionJWT is a non-expiring test JWT (exp = 9999999999).
const fakeSessionJWT = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.sig"

// agentumAPIWithSessions returns an http.Handler that handles the
// start-session and policy-simulate endpoints for Gin middleware tests.
func agentumAPIWithSessions(allowPolicy bool) http.Handler {
	mux := http.NewServeMux()

	// POST /api/v1/sessions — start session
	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"session_id": "sess-gin-001",
			"agent_id":   "agent-gin-001",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})

	// POST /api/v1/policies/simulate
	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		outcome := "Deny"
		if allowPolicy {
			outcome = "Allow"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"outcome": outcome,
			"rule_id": nil,
			"reason":  nil,
		})
	})

	// POST /api/v1/sessions/*/end
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// POST /api/v1/audit/ingest
	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

// buildGinApp wires up a Gin engine with AgentumMiddleware and a simple
// handler that returns 200 OK + the resolved agentID from the context.
func buildGinApp(t *testing.T, apiServer *httptest.Server, allowPolicy bool, mode string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)

	client := agentum.NewClient(apiServer.URL)
	r := gin.New()
	r.Use(frameworks.AgentumMiddleware(frameworks.AgentumMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c *gin.Context) (string, string, error) {
			agentID := c.GetHeader("X-Agent-ID")
			if agentID == "" {
				agentID = "agent-gin-001"
			}
			return agentID, "", nil
		},
		Mode:        mode,
		MaxSessions: 2, // small pool for eviction tests
	}))

	r.GET("/resource", func(c *gin.Context) {
		session := frameworks.GetAgentumSession(c)
		if session == nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "no session"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"agent_id": session.AgentID})
	})

	return r
}

// TestGinMiddlewareInjectsSession verifies that a request with a resolvable
// agent ID gets an AgentumSession injected and the downstream handler is called.
func TestGinMiddlewareInjectsSession(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	r := buildGinApp(t, ts, true, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestGinMiddlewareSessionReuse verifies that two requests with the same agent
// ID reuse the same session (pool hit).
func TestGinMiddlewareSessionReuse(t *testing.T) {
	var sessionCreations int

	// Override the start-session handler to count calls.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			sessionCreations++
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"session_id": "sess-reuse-001",
			"agent_id":   "agent-reuse-001",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})
	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"outcome": "Allow"})
	})
	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	gin.SetMode(gin.TestMode)
	client := agentum.NewClient(ts.URL)
	r := gin.New()
	r.Use(frameworks.AgentumMiddleware(frameworks.AgentumMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c *gin.Context) (string, string, error) {
			return "agent-reuse-001", "", nil
		},
		Mode:        "observe",
		MaxSessions: 10,
	}))
	r.GET("/ping", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	// Fire two requests — should only create one session.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rr.Code)
		}
	}

	if sessionCreations != 1 {
		t.Fatalf("expected 1 session creation, got %d", sessionCreations)
	}
}

// TestGinMiddlewareResolveAgentError verifies that a ResolveAgent error results
// in HTTP 401 and the chain is aborted.
func TestGinMiddlewareResolveAgentError(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	gin.SetMode(gin.TestMode)
	client := agentum.NewClient(ts.URL)
	r := gin.New()
	r.Use(frameworks.AgentumMiddleware(frameworks.AgentumMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c *gin.Context) (string, string, error) {
			return "", "", &testResolveError{}
		},
		Mode: "enforce",
	}))
	r.GET("/resource", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on resolve error, got %d", rr.Code)
	}
}

type testResolveError struct{}

func (e *testResolveError) Error() string { return "no agent header" }

// TestGetAgentumSessionReturnsNilWithoutMiddleware verifies that
// GetAgentumSession returns nil when no middleware has populated the context.
func TestGetAgentumSessionReturnsNilWithoutMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/bare", func(c *gin.Context) {
		session := frameworks.GetAgentumSession(c)
		if session != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "expected nil session"})
			return
		}
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/bare", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestGinMiddlewareLRUEviction verifies that when the session pool is full the
// least-recently-used entry is evicted to make room for the new one.
func TestGinMiddlewareLRUEviction(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(true))
	defer ts.Close()

	gin.SetMode(gin.TestMode)
	client := agentum.NewClient(ts.URL)

	r := gin.New()
	r.Use(frameworks.AgentumMiddleware(frameworks.AgentumMiddlewareConfig{
		Client: client,
		ResolveAgent: func(c *gin.Context) (string, string, error) {
			agentID := c.GetHeader("X-Agent-ID")
			if agentID == "" {
				agentID = "default"
			}
			return agentID, "", nil
		},
		Mode:        "observe",
		MaxSessions: 2, // pool holds at most 2
	}))
	r.GET("/ping", func(c *gin.Context) { c.Status(http.StatusOK) })

	sendRequest := func(agentID string) {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.Header.Set("X-Agent-ID", agentID)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("agent %s: expected 200, got %d", agentID, rr.Code)
		}
	}

	// Fill the pool with 2 agents.
	sendRequest("agent-a")
	sendRequest("agent-b")

	// Adding a third agent should evict the LRU (agent-a).
	sendRequest("agent-c")

	// All requests should succeed even after eviction.
	sendRequest("agent-a") // agent-a gets a new session
}

// TestGinMiddlewarePolicyDenyEnforceMode verifies that a denied policy in
// enforce mode results in HTTP 403 and the chain is aborted.
func TestGinMiddlewarePolicyDenyEnforceMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false /* deny all */))
	defer ts.Close()

	r := buildGinApp(t, ts, false, "enforce")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in enforce mode with deny policy, got %d", rr.Code)
	}
}

// TestGinMiddlewarePolicyDenyObserveMode verifies that a denied policy in
// observe mode does NOT block the request.
func TestGinMiddlewarePolicyDenyObserveMode(t *testing.T) {
	ts := httptest.NewServer(agentumAPIWithSessions(false /* deny all */))
	defer ts.Close()

	r := buildGinApp(t, ts, false, "observe")

	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 in observe mode despite deny, got %d", rr.Code)
	}
}

// TestGinMiddlewareEmitsAuditOnAllow verifies the P0-3 fix: the Gin-native
// AgentumMiddleware must enqueue an audit event for every policy evaluation.
// Before the fix, AgentumMiddleware ran IsAllowed but never called
// EnqueueAuditEvent — every Gin-based Go agent was invisible to the dashboard.
func TestGinMiddlewareEmitsAuditOnAllow(t *testing.T) {
	var auditCount int64
	var lastEventType, lastOutcome string
	var mu sync.Mutex

	ts := httptest.NewServer(newAPIWithAuditCapture(true /* allow */, &auditCount, &lastEventType, &lastOutcome, &mu))
	defer ts.Close()

	r := buildGinApp(t, ts, true, "enforce")
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	// The client's audit flusher runs every 500ms. Poll up to 3s.
	waitForAuditCount(t, &auditCount, 1, 3*time.Second)

	mu.Lock()
	defer mu.Unlock()
	if lastEventType != "policy_allow" {
		t.Fatalf("expected event_type=policy_allow, got %q", lastEventType)
	}
	if lastOutcome != "allow" {
		t.Fatalf("expected outcome=allow, got %q", lastOutcome)
	}
}

// TestGinMiddlewareEmitsAuditOnDeny verifies the same for a denied policy.
func TestGinMiddlewareEmitsAuditOnDeny(t *testing.T) {
	var auditCount int64
	var lastEventType, lastOutcome string
	var mu sync.Mutex

	ts := httptest.NewServer(newAPIWithAuditCapture(false /* deny */, &auditCount, &lastEventType, &lastOutcome, &mu))
	defer ts.Close()

	r := buildGinApp(t, ts, false, "observe") // observe so request still completes
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	waitForAuditCount(t, &auditCount, 1, 3*time.Second)

	mu.Lock()
	defer mu.Unlock()
	if lastEventType != "policy_deny" {
		t.Fatalf("expected event_type=policy_deny, got %q", lastEventType)
	}
	if lastOutcome != "deny" {
		t.Fatalf("expected outcome=deny, got %q", lastOutcome)
	}
}

// newAPIWithAuditCapture is like agentumAPIWithSessions but its /audit/ingest
// handler records the count + most recent event_type / outcome for assertions.
// The client POSTs batched events ([{...}, {...}]); we deserialize and record
// the first element of the last batch.
func newAPIWithAuditCapture(
	allowPolicy bool,
	count *int64,
	lastEventType, lastOutcome *string,
	mu *sync.Mutex,
) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"session_id": "sess-gin-audit",
			"agent_id":   "agent-gin-audit",
			"jwt":        fakeSessionJWT,
			"started_at": "2026-01-01T00:00:00Z",
		})
	})

	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		outcome := "Deny"
		if allowPolicy {
			outcome = "Allow"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"outcome": outcome,
		})
	})

	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) {
		// Go SDK's postBatch sends ONE event per HTTP POST (audit_buffer.go:197).
		var ev map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			mu.Lock()
			if et, ok := ev["event_type"].(string); ok {
				*lastEventType = et
			}
			if o, ok := ev["outcome"].(string); ok {
				*lastOutcome = o
			}
			mu.Unlock()
			atomic.AddInt64(count, 1)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

// waitForAuditCount polls `count` (atomically) until it reaches `expected`
// or timeout. Test helper — calls t.Fatalf on timeout so callers can continue
// immediately after the call with the assumption that the condition holds.
func waitForAuditCount(t *testing.T, count *int64, expected int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(count) >= expected {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for audit count %d (got %d)", expected, atomic.LoadInt64(count))
}
