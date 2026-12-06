package agentum_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum"
)

// makeJWT builds a minimal unsigned JWT with the given exp Unix timestamp.
// payload is base64url-encoded JSON; header and signature are stubs.
func makeJWT(exp int64) string {
	payload := map[string]interface{}{"exp": exp, "sub": "test"}
	b, _ := json.Marshal(payload)
	encoded := base64.RawURLEncoding.EncodeToString(b)
	return "stub." + encoded + ".sig"
}

// makeSessionServer returns an httptest.Server that:
//   - POST /api/v1/sessions        → returns a Session with the provided JWT
//   - POST /api/v1/sessions/:id/end → returns 204
func makeSessionServer(t *testing.T, jwt string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			resp := map[string]interface{}{
				"session_id": "sess-go-1",
				"agent_id":   "ag-go-1",
				"jwt":        jwt,
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			}
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/end"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	return srv
}

// ── AgentumSession unit tests ─────────────────────────────────────────────────

func TestDecodeJWTExpiry_ValidExp(t *testing.T) {
	future := time.Now().Add(10 * time.Minute).Unix()
	jwt := makeJWT(future)
	// Access via ConnectExisting to get a session with a decoded expiry.
	srv := makeSessionServer(t, jwt)
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-go-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	if sess.IsExpired() {
		t.Error("expected session to not be expired")
	}
	if sess.IsNearExpiry() {
		t.Error("expected session to not be near expiry (10 min remaining)")
	}
}

func TestDecodeJWTExpiry_PastExp(t *testing.T) {
	past := time.Now().Add(-10 * time.Minute).Unix()
	jwt := makeJWT(past)
	srv := makeSessionServer(t, jwt)
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-go-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	if !sess.IsExpired() {
		t.Error("expected session to be expired")
	}
}

func TestAgentumSession_SessionID_JWT(t *testing.T) {
	future := time.Now().Add(10 * time.Minute).Unix()
	jwt := makeJWT(future)
	srv := makeSessionServer(t, jwt)
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-go-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	if sess.SessionID() != "sess-go-1" {
		t.Errorf("expected sess-go-1, got %q", sess.SessionID())
	}
	if sess.JWT() != jwt {
		t.Errorf("JWT mismatch: got %q", sess.JWT())
	}
}

func TestAgentumSession_Close_EndsSession(t *testing.T) {
	var endCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-close-1",
				"agent_id":   "ag-close-1",
				"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/end"):
			endCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-close-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !endCalled {
		t.Error("expected EndSession to be called")
	}
}

func TestAgentumSession_Close_Idempotent(t *testing.T) {
	closeCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-idm-1",
				"agent_id":   "ag-idm-1",
				"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/end"):
			closeCount++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-idm-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	_ = sess.Close(context.Background())
	_ = sess.Close(context.Background())
	_ = sess.Close(context.Background())
	if closeCount != 1 {
		t.Errorf("expected EndSession called exactly once, got %d", closeCount)
	}
}

func TestAgentumSession_IsAllowed_InjectsAgentID(t *testing.T) {
	var capturedAgentID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-pol-1",
				"agent_id":   "ag-pol-1",
				"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policies/simulate":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			capturedAgentID = body["agent_id"]
			json.NewEncoder(w).Encode(map[string]interface{}{
				"outcome": "Allow",
				"rule_id": nil,
				"reason":  nil,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-pol-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	allowed, err := sess.IsAllowed(context.Background(), "http.get", "https://api.example.com")
	if err != nil {
		t.Fatalf("IsAllowed: %v", err)
	}
	if !allowed {
		t.Error("expected Allow outcome")
	}
	if capturedAgentID != "ag-pol-1" {
		t.Errorf("expected agent_id=ag-pol-1 in policy request, got %q", capturedAgentID)
	}
}

// TestAgentumSession_Refresh_ConcurrentCoalesces verifies that N goroutines
// calling Refresh concurrently on a near-expiry session produce exactly one
// network request.  The server deliberately stalls so all goroutines arrive
// while the first network call is in-flight.
func TestAgentumSession_Refresh_ConcurrentCoalesces(t *testing.T) {
	const goroutines = 20

	var networkCalls atomic.Int64
	freshJWT := makeJWT(time.Now().Add(10 * time.Minute).Unix())
	// isSetup: first call is the ConnectExisting setup; subsequent calls are refreshes.
	var isSetup atomic.Bool
	isSetup.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			if !isSetup.Swap(false) {
				// This is a refresh call — count it and stall so goroutines pile up.
				networkCalls.Add(1)
				time.Sleep(40 * time.Millisecond)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-coal-1",
				"agent_id":   "ag-coal-1",
				"jwt":        freshJWT,
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	nearJWT := makeJWT(time.Now().Add(30 * time.Second).Unix())
	// Patch the initial setup server response to return a near-expiry JWT.
	srv2 := makeSessionServer(t, nearJWT)
	defer srv2.Close()

	// Initial connect: refreshFn wired to the counting server (srv).
	// We create the session through srv2 for the initial JWT, then use srv for refreshes.
	// Simplest: use srv for everything; first call is the setup call (isSetup=true → not counted).
	sess, err := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test")).
		ConnectExisting(context.Background(), "ag-coal-1", &agentum.ConnectOptions{
			SkipPolicyCheck:  true,
			RefreshThreshold: 60 * time.Second,
		})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	// The initial response returned freshJWT (10min from now), not a near-expiry JWT.
	// Override: force the session to appear near-expiry by using a short threshold.
	// We need the session's internal JWT to be near-expiry. Use a fresh session via srv2.
	sess2, err := agentum.NewClient(srv2.URL, agentum.WithAPIKey("sk-test")).
		ConnectExisting(context.Background(), "ag-coal-1", &agentum.ConnectOptions{
			SkipPolicyCheck:  true,
			RefreshThreshold: 60 * time.Second, // 30s remaining < 60s → near expiry
		})
	if err != nil {
		t.Fatalf("ConnectExisting (near-expiry): %v", err)
	}
	_ = sess
	if !sess2.IsNearExpiry() {
		t.Fatal("session must be near expiry for this test to be meaningful")
	}
	// Rewire sess2's refresh to the counting server by building a new session
	// that targets srv and has a near-expiry JWT. The cleanest approach: reset isSetup
	// and build a fresh session on srv with a near-expiry JWT.
	isSetup.Store(true)
	// Make srv return near-expiry JWT for the next setup call.
	// We need a second test server — use srv2 responses but counting server for refreshes.
	// Simplest self-contained approach: build the test scenario without ConnectExisting
	// by using a counting server that serves the initial near-expiry JWT directly.

	var refreshCalls atomic.Int64
	var setupDone atomic.Bool
	countingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			if setupDone.Load() {
				// Refresh call: count and stall to ensure concurrency.
				refreshCalls.Add(1)
				time.Sleep(40 * time.Millisecond)
				json.NewEncoder(w).Encode(map[string]interface{}{
					"session_id": "sess-fresh-1",
					"agent_id":   "ag-coal-2",
					"jwt":        freshJWT,
					"started_at": time.Now().Format(time.RFC3339),
					"status":     "active",
				})
				return
			}
			// Setup call: return a near-expiry JWT.
			setupDone.Store(true)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-near-1",
				"agent_id":   "ag-coal-2",
				"jwt":        nearJWT,
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer countingSrv.Close()

	finalSess, err := agentum.NewClient(countingSrv.URL, agentum.WithAPIKey("sk-test")).
		ConnectExisting(context.Background(), "ag-coal-2", &agentum.ConnectOptions{
			SkipPolicyCheck:  true,
			RefreshThreshold: 60 * time.Second,
		})
	if err != nil {
		t.Fatalf("ConnectExisting (counting server): %v", err)
	}
	if !finalSess.IsNearExpiry() {
		t.Fatal("session must be near expiry — nearJWT is 30s, threshold is 60s")
	}

	// Fire N goroutines all calling Refresh at the same time.
	var wg sync.WaitGroup
	errs := make([]error, goroutines)
	for i := range goroutines {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = finalSess.Refresh(context.Background())
		}(i)
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Errorf("goroutine %d: Refresh returned error: %v", i, e)
		}
	}

	got := refreshCalls.Load()
	if got != 1 {
		t.Errorf("expected exactly 1 refresh network call (true coalescing), got %d", got)
	}
	if finalSess.JWT() != freshJWT {
		t.Error("expected JWT to be updated to fresh token after coalesced refresh")
	}
}

// TestAgentumSession_Refresh_DoesNotBlockSessionID verifies that SessionID()
// and JWT() return immediately while a Refresh network call is in-flight.
// This catches the bug where the mutex was held across the network round-trip.
func TestAgentumSession_Refresh_DoesNotBlockSessionID(t *testing.T) {
	freshJWT := makeJWT(time.Now().Add(10 * time.Minute).Unix())
	networkCallStarted := make(chan struct{})
	var startedOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			startedOnce.Do(func() { close(networkCallStarted) })
			time.Sleep(100 * time.Millisecond) // deliberate stall
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-nb-1",
				"agent_id":   "ag-nb-1",
				"jwt":        freshJWT,
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	nearJWT := makeJWT(time.Now().Add(30 * time.Second).Unix())
	initSrv := makeSessionServer(t, nearJWT)
	defer initSrv.Close()

	sess, err := agentum.NewClient(initSrv.URL, agentum.WithAPIKey("sk-test")).
		ConnectExisting(context.Background(), "ag-nb-1", &agentum.ConnectOptions{
			SkipPolicyCheck:  true,
			RefreshThreshold: 60 * time.Second,
		})
	if err != nil {
		t.Fatalf("ConnectExisting (init): %v", err)
	}
	if !sess.IsNearExpiry() {
		t.Fatal("session must be near expiry")
	}
	// Rewire: build a second session on the slow server.
	// The slow server's first call is the setup; subsequent ones stall.
	// Use initSrv for the near-expiry JWT and srv for the refresh stall.
	var setupOnce atomic.Bool
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions" {
			if setupOnce.Swap(true) {
				// Refresh call: signal start and stall.
				startedOnce.Do(func() { close(networkCallStarted) })
				time.Sleep(100 * time.Millisecond)
				json.NewEncoder(w).Encode(map[string]interface{}{
					"session_id": "sess-stall-2",
					"agent_id":   "ag-nb-1",
					"jwt":        freshJWT,
					"started_at": time.Now().Format(time.RFC3339),
					"status":     "active",
				})
				return
			}
			// Setup call: return near-expiry JWT immediately.
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-stall-1",
				"agent_id":   "ag-nb-1",
				"jwt":        nearJWT,
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer stallSrv.Close()

	sess2, err := agentum.NewClient(stallSrv.URL, agentum.WithAPIKey("sk-test")).
		ConnectExisting(context.Background(), "ag-nb-1", &agentum.ConnectOptions{
			SkipPolicyCheck:  true,
			RefreshThreshold: 60 * time.Second,
		})
	if err != nil {
		t.Fatalf("ConnectExisting (stall server): %v", err)
	}
	_ = sess
	if !sess2.IsNearExpiry() {
		t.Fatal("sess2 must be near expiry")
	}

	// Start Refresh in the background — the server stalls for 100ms.
	go func() { _ = sess2.Refresh(context.Background()) }()

	// Wait until the network call has actually started.
	<-networkCallStarted

	// SessionID() and JWT() must return in well under 100ms (the stall duration).
	// A 15ms deadline is generous for a local goroutine switch.
	done := make(chan struct{})
	go func() {
		_ = sess2.SessionID()
		_ = sess2.JWT()
		close(done)
	}()

	select {
	case <-done:
		// pass: accessors returned before the network call completed
	case <-time.After(15 * time.Millisecond):
		t.Error("SessionID()/JWT() blocked while Refresh network call was in-flight — mutex is held across the network round-trip")
	}
}

func TestConnect_RegistersAgentAndStartsSession(t *testing.T) {
	regResp := map[string]interface{}{
		"agent_id":       "ag-conn-1",
		"name":           "conn-bot",
		"status":         "active",
		"session_jwt":    makeJWT(time.Now().Add(10 * time.Minute).Unix()),
		"public_key_pem": "",
	}
	sessResp := map[string]interface{}{
		"session_id": "sess-conn-1",
		"agent_id":   "ag-conn-1",
		"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
		"started_at": time.Now().Format(time.RFC3339),
		"status":     "active",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(regResp)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(sessResp)
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.Connect(context.Background(), agentum.RegisterAgentRequest{
		Name:       "conn-bot",
		OwnerEmail: "owner@example.com",
		Purpose:    "test",
	}, &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if sess.AgentID != "ag-conn-1" {
		t.Errorf("expected AgentID=ag-conn-1, got %q", sess.AgentID)
	}
	if sess.SessionID() != "sess-conn-1" {
		t.Errorf("expected SessionID=sess-conn-1, got %q", sess.SessionID())
	}
}

func TestConnect_PolicyProbeEmitsLogOnError(t *testing.T) {
	// When the policy probe fails, Connect should still succeed (no error returned).
	regResp := map[string]interface{}{
		"agent_id":       "ag-nopol-1",
		"name":           "nopol-bot",
		"status":         "active",
		"session_jwt":    makeJWT(time.Now().Add(10 * time.Minute).Unix()),
		"public_key_pem": "",
	}
	sessResp := map[string]interface{}{
		"session_id": "sess-nopol-1",
		"agent_id":   "ag-nopol-1",
		"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
		"started_at": time.Now().Format(time.RFC3339),
		"status":     "active",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(regResp)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(sessResp)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policies/simulate":
			// Simulate no policy
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"no policy"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	// No SkipPolicyCheck — the probe will run and log a warning.
	sess, err := c.Connect(context.Background(), agentum.RegisterAgentRequest{
		Name:       "nopol-bot",
		OwnerEmail: "owner@example.com",
		Purpose:    "test",
	}, nil)
	// Connect must succeed even when the policy probe fails.
	if err != nil {
		t.Fatalf("Connect should succeed even with probe error, got: %v", err)
	}
	if sess.AgentID != "ag-nopol-1" {
		t.Errorf("expected AgentID=ag-nopol-1, got %q", sess.AgentID)
	}
}

func TestAgentumSession_IngestAuditEvent_InjectsIDs(t *testing.T) {
	var captured agentum.AuditIngestRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-audit-1",
				"agent_id":   "ag-audit-1",
				"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/audit/ingest":
			json.NewDecoder(r.Body).Decode(&captured)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-audit-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}
	err = sess.IngestAuditEvent(context.Background(), "tool_call", map[string]interface{}{"tool": "search"})
	if err != nil {
		t.Fatalf("IngestAuditEvent: %v", err)
	}
	if captured.AgentID != "ag-audit-1" {
		t.Errorf("expected agent_id=ag-audit-1, got %q", captured.AgentID)
	}
	if captured.SessionID != "sess-audit-1" {
		t.Errorf("expected session_id=sess-audit-1, got %q", captured.SessionID)
	}
	if captured.EventType != "tool_call" {
		t.Errorf("expected event_type=tool_call, got %q", captured.EventType)
	}
}

// ── RequestApproval (Sprint 1.5.6) ───────────────────────────────────────────

// hitlServer returns a server that:
//   - POST /api/v1/sessions                 → start session (jwt, ids)
//   - POST /api/v1/sessions/:id/end          → 204
//   - POST /api/v1/hitl/agent/requests       → 201 {request_id, status:"pending"}
//     The handler captures the body and request_id is "req-N" (counter).
//   - GET  /api/v1/hitl/agent/requests/:id   → returns whatever the test
//     pre-loaded into the responses queue, in order.
type hitlPoll struct {
	body   map[string]interface{}
	status int
}

func hitlServer(t *testing.T, polls []hitlPoll) (*httptest.Server, *map[string]interface{}, *string) {
	t.Helper()
	var capturedCreate map[string]interface{}
	var capturedReqID string
	idx := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"session_id": "sess-hitl-1",
				"agent_id":   "ag-hitl-1",
				"jwt":        makeJWT(time.Now().Add(10 * time.Minute).Unix()),
				"started_at": time.Now().Format(time.RFC3339),
				"status":     "active",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/hitl/agent/requests":
			json.NewDecoder(r.Body).Decode(&capturedCreate)
			capturedReqID = "req-1"
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"request_id": capturedReqID,
				"status":     "pending",
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/hitl/agent/requests/"):
			if idx >= len(polls) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			p := polls[idx]
			idx++
			status := p.status
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(p.body)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/end"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policy/simulate":
			// Probe — return Allow so SkipPolicyCheck:false doesn't pollute logs.
			json.NewEncoder(w).Encode(map[string]interface{}{"outcome": "Allow"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(handler))
	return srv, &capturedCreate, &capturedReqID
}

func TestAgentumSession_RequestApproval_ResolvesOnApproval(t *testing.T) {
	srv, captured, _ := hitlServer(t, []hitlPoll{
		{body: map[string]interface{}{
			"request_id":  "req-1",
			"agent_id":    "ag-hitl-1",
			"status":      "approved",
			"decided_by":  []string{"op@example.com"},
			"reason":      "ok",
			"action":      "http.post",
			"resource":    "api.example.com",
			"context":     nil,
			"created_at":  "2026-04-19T00:00:00Z",
			"decided_at":  "2026-04-19T00:00:01Z",
		}},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-hitl-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}

	res, err := sess.RequestApproval(context.Background(), agentum.RequestApprovalOptions{
		Action:       "http.post",
		Resource:     "api.example.com",
		Reason:       "merge PR #42",
		Timeout:      5 * time.Second,
		PollInterval: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	if res.Status != "approved" {
		t.Errorf("expected approved, got %q", res.Status)
	}
	if len(res.DecidedBy) != 1 || res.DecidedBy[0] != "op@example.com" {
		t.Errorf("unexpected DecidedBy: %v", res.DecidedBy)
	}
	if res.Reason != "ok" {
		t.Errorf("unexpected Reason: %q", res.Reason)
	}
	if res.RequestID != "req-1" {
		t.Errorf("unexpected RequestID: %q", res.RequestID)
	}
	// Confirm body was forwarded correctly.
	if (*captured)["action"] != "http.post" || (*captured)["resource"] != "api.example.com" || (*captured)["reason"] != "merge PR #42" {
		t.Errorf("create body mismatch: %v", *captured)
	}
}

func TestAgentumSession_RequestApproval_DeniedReturnsTypedError(t *testing.T) {
	srv, _, _ := hitlServer(t, []hitlPoll{
		{body: map[string]interface{}{
			"request_id":  "req-1",
			"agent_id":    "ag-hitl-1",
			"status":      "denied",
			"decided_by":  []string{"admin@example.com"},
			"reason":      "too risky",
			"action":      "http.delete",
			"resource":    "prod-db",
			"context":     nil,
			"created_at":  "2026-04-19T00:00:00Z",
			"decided_at":  "2026-04-19T00:00:01Z",
		}},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-hitl-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}

	_, err = sess.RequestApproval(context.Background(), agentum.RequestApprovalOptions{
		Action:       "http.delete",
		Resource:     "prod-db",
		Timeout:      5 * time.Second,
		PollInterval: 250 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var denied *agentum.AgentumHitlDeniedError
	if !errorsAs(err, &denied) {
		t.Fatalf("expected *AgentumHitlDeniedError, got %T: %v", err, err)
	}
	if denied.RequestID != "req-1" {
		t.Errorf("RequestID: got %q", denied.RequestID)
	}
	if denied.Reason != "too risky" {
		t.Errorf("Reason: got %q", denied.Reason)
	}
	if len(denied.DecidedBy) != 1 || denied.DecidedBy[0] != "admin@example.com" {
		t.Errorf("DecidedBy: got %v", denied.DecidedBy)
	}
	if !agentum.IsForbidden(err) {
		t.Error("denial should also satisfy IsForbidden (status 403)")
	}
}

func TestAgentumSession_RequestApproval_TimeoutReturnsTypedError(t *testing.T) {
	pending := hitlPoll{body: map[string]interface{}{
		"request_id":  "req-1",
		"agent_id":    "ag-hitl-1",
		"status":      "pending",
		"decided_by":  []string{},
		"reason":      nil,
		"action":      "http.post",
		"resource":    "api.example.com",
		"context":     nil,
		"created_at":  "2026-04-19T00:00:00Z",
		"decided_at":  nil,
	}}
	polls := make([]hitlPoll, 50)
	for i := range polls {
		polls[i] = pending
	}
	srv, _, _ := hitlServer(t, polls)
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-hitl-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}

	_, err = sess.RequestApproval(context.Background(), agentum.RequestApprovalOptions{
		Action:       "http.post",
		Resource:     "api.example.com",
		Timeout:      600 * time.Millisecond,
		PollInterval: 250 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	var to *agentum.AgentumHitlTimeoutError
	if !errorsAs(err, &to) {
		t.Fatalf("expected *AgentumHitlTimeoutError, got %T: %v", err, err)
	}
	if to.RequestID != "req-1" {
		t.Errorf("RequestID: got %q", to.RequestID)
	}
}

func TestAgentumSession_RequestApproval_ValidatesInputs(t *testing.T) {
	c := agentum.NewClient("http://localhost:0", agentum.WithAPIKey("sk-test"))
	// Synthesise a session struct directly via ConnectExisting against a
	// dummy server so we can assert the validation runs before any HTTP.
	srv := makeSessionServer(t, makeJWT(time.Now().Add(time.Hour).Unix()))
	defer srv.Close()
	c = agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test"))
	sess, err := c.ConnectExisting(context.Background(), "ag-go-1", &agentum.ConnectOptions{SkipPolicyCheck: true})
	if err != nil {
		t.Fatalf("ConnectExisting: %v", err)
	}

	if _, err := sess.RequestApproval(context.Background(), agentum.RequestApprovalOptions{Action: "", Resource: "x"}); err == nil {
		t.Error("empty action should error")
	}
	if _, err := sess.RequestApproval(context.Background(), agentum.RequestApprovalOptions{Action: "x", Resource: ""}); err == nil {
		t.Error("empty resource should error")
	}
}

// errorsAs is a thin wrapper around errors.As, kept local because the
// session_test.go file is large and adding a top-level import of "errors"
// at the use site here keeps the diff focused on the new tests.
func errorsAs(err error, target interface{}) bool {
	return stderrors.As(err, target)
}

