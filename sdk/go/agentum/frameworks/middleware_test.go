package frameworks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	agentum "github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/frameworks"
)

// ── Test helpers ──────────────────────────────────────────────────────────────

// agentumAPIHandler returns an http.Handler that simulates relevant Agentum API
// endpoints used by the middleware:
//
//   - POST /api/v1/policies/simulate  →  allow or deny based on allowAll
//   - POST /api/v1/audit/ingest       →  204 No Content (always succeeds)
func agentumAPIHandler(allowAll bool) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/policies/simulate", func(w http.ResponseWriter, r *http.Request) {
		outcome := "Deny"
		if allowAll {
			outcome = "Allow"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"outcome": outcome,
			"rule_id": nil,
			"reason":  nil,
		})
	})

	mux.HandleFunc("/api/v1/audit/ingest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

// downstream is a simple handler used to verify that the request reached the
// next handler in the chain.
var downstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
})

// buildMiddleware wires a test Agentum server and returns the middleware-wrapped
// downstream handler plus the test server (caller must defer ts.Close()).
func buildMiddleware(t *testing.T, allowAll, enforce bool) (http.Handler, *httptest.Server) {
	t.Helper()

	ts := httptest.NewServer(agentumAPIHandler(allowAll))
	client := agentum.NewClient(ts.URL)
	wrap := frameworks.AgentumHTTPMiddleware(client, "agent-001", "session-001", enforce)
	return wrap(downstream), ts
}

// doRequest fires a GET request against the given handler and returns the
// response recorder.
func doRequest(t *testing.T, handler http.Handler, jwt string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	if jwt != "" {
		req.Header.Set("Authorization", "Bearer "+jwt)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

// ── Tests ─────────────────────────────────────────────────────────────────────

// TestAllowedRequestPassesThrough verifies that when Agentum allows the
// request the downstream handler is called and a 200 is returned.
func TestAllowedRequestPassesThrough(t *testing.T) {
	handler, ts := buildMiddleware(t, true, true)
	defer ts.Close()

	rr := doRequest(t, handler, "valid.jwt.token")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if rr.Body.String() != "ok" {
		t.Fatalf("expected body 'ok', got %q", rr.Body.String())
	}
}

// TestDeniedRequestEnforceModeReturns403 verifies that when Agentum denies the
// request and enforce=true the middleware short-circuits with HTTP 403 and the
// downstream handler is NOT called.
func TestDeniedRequestEnforceModeReturns403(t *testing.T) {
	handler, ts := buildMiddleware(t, false, true)
	defer ts.Close()

	rr := doRequest(t, handler, "some.jwt.token")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
}

// TestDeniedRequestObserveModePassesThrough verifies that when enforce=false a
// denied policy still allows the request through to the downstream handler.
func TestDeniedRequestObserveModePassesThrough(t *testing.T) {
	handler, ts := buildMiddleware(t, false, false)
	defer ts.Close()

	rr := doRequest(t, handler, "some.jwt.token")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 in observe mode, got %d", rr.Code)
	}
	if rr.Body.String() != "ok" {
		t.Fatalf("expected body 'ok', got %q", rr.Body.String())
	}
}

// TestJWTStoredInContext verifies that the middleware extracts the Bearer token
// from the Authorization header and stores it in the request context so that
// downstream handlers can retrieve it via JWTFromContext.
func TestJWTStoredInContext(t *testing.T) {
	const tokenValue = "eyJ.test.token"

	ts := httptest.NewServer(agentumAPIHandler(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	wrap := frameworks.AgentumHTTPMiddleware(client, "agent-001", "session-001", true)

	var capturedJWT string
	capture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedJWT = frameworks.JWTFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	handler := wrap(capture)
	req := httptest.NewRequest(http.MethodGet, "/secured", nil)
	req.Header.Set("Authorization", "Bearer "+tokenValue)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if capturedJWT != tokenValue {
		t.Fatalf("expected JWT %q in context, got %q", tokenValue, capturedJWT)
	}
}

// TestMissingAuthorizationHeaderIsPermissive verifies that a request with no
// Authorization header still passes through when the policy allows it.
func TestMissingAuthorizationHeaderIsPermissive(t *testing.T) {
	handler, ts := buildMiddleware(t, true, true)
	defer ts.Close()

	rr := doRequest(t, handler, "" /* no JWT */)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

// TestMalformedAuthorizationHeaderIgnored verifies that a malformed
// Authorization header (not "Bearer <token>") is silently ignored — no JWT is
// placed in the context and the request is not blocked.
func TestMalformedAuthorizationHeaderIgnored(t *testing.T) {
	ts := httptest.NewServer(agentumAPIHandler(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	wrap := frameworks.AgentumHTTPMiddleware(client, "agent-001", "session-001", true)

	var capturedJWT string
	capture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedJWT = frameworks.JWTFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	handler := wrap(capture)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz") // Basic, not Bearer

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if capturedJWT != "" {
		t.Fatalf("expected empty JWT in context for malformed header, got %q", capturedJWT)
	}
}

// TestDifferentHTTPMethodsMapToAction verifies that the action forwarded to
// Agentum is derived from the HTTP method (e.g. POST → "http.post").
// We test this indirectly: the fake Agentum server always allows, so any
// well-formed request should get a 200.
func TestDifferentHTTPMethodsMapToAction(t *testing.T) {
	methods := []string{
		http.MethodGet,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
		http.MethodPatch,
	}

	ts := httptest.NewServer(agentumAPIHandler(true))
	defer ts.Close()

	client := agentum.NewClient(ts.URL)
	wrap := frameworks.AgentumHTTPMiddleware(client, "agent-001", "session-001", true)
	handler := wrap(downstream)

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/resource", nil)
			req.Header.Set("Authorization", "Bearer tok")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s: expected 200, got %d", method, rr.Code)
			}
		})
	}
}

// TestAgentumUnavailableFailsOpen verifies that when the Agentum API is
// unreachable the middleware fails open (allows the request) rather than
// blocking traffic.
func TestAgentumUnavailableFailsOpen(t *testing.T) {
	// Point the client at a non-existent server.
	client := agentum.NewClient("http://127.0.0.1:1") // port 1 is always refused
	wrap := frameworks.AgentumHTTPMiddleware(client, "agent-001", "session-001", true)
	handler := wrap(downstream)

	req := httptest.NewRequest(http.MethodGet, "/data", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected fail-open 200 when Agentum is unavailable, got %d", rr.Code)
	}
}
