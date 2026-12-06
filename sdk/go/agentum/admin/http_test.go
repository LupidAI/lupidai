package admin_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/admin"
)

// newAdminForTest returns an AdminClient pointed at srv with fast retry
// backoff so tests don't sit on jitter for seconds.
func newAdminForTest(t *testing.T, srv *httptest.Server) *admin.AdminClient {
	t.Helper()
	return admin.NewAdminClient(admin.Config{
		BaseURL:    srv.URL,
		APIKey:     "test-key",
		Retries:    3,
		RetryDelay: time.Millisecond, // fast jitter
		Timeout:    2 * time.Second,
	})
}

func TestHTTP_RetriesOn503ThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"upstream hiccup"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	// Use Policies.Reload — it's a plain POST returning 200 on success.
	if err := c.Policies.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("expected 3 calls (2 retries + success), got %d", got)
	}
}

func TestHTTP_401TypedAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"missing token"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	err := c.Policies.Reload(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var authErr *agentum.AgentumAuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("expected *AgentumAuthError, got %T: %v", err, err)
	}
	if !agentum.IsUnauthorized(err) {
		t.Error("IsUnauthorized returned false for 401")
	}
}

func TestHTTP_401RefreshFn_RetriesOnce(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			if r.Header.Get("Authorization") != "Bearer old-jwt" {
				t.Errorf("call 1: expected Bearer old-jwt, got %q", r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer new-jwt" {
			t.Errorf("call 2: expected Bearer new-jwt, got %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := admin.NewAdminClient(admin.Config{
		BaseURL:    srv.URL,
		Token:      "old-jwt",
		Retries:    3,
		RetryDelay: time.Millisecond,
		Timeout:    2 * time.Second,
		TokenRefreshFn: func(ctx context.Context) (string, error) {
			return "new-jwt", nil
		},
	})

	if err := c.Policies.Reload(context.Background()); err != nil {
		t.Fatalf("Reload after refresh: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("expected 2 calls (401 + refresh-retry), got %d", got)
	}
}

func TestHTTP_404TypedNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"agent not found"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Agents.Get(context.Background(), "missing-id")
	var nf *agentum.AgentumNotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("expected *AgentumNotFoundError, got %T: %v", err, err)
	}
	if nf.Path == "" {
		t.Error("expected Path to be populated")
	}
	if !agentum.IsNotFound(err) {
		t.Error("IsNotFound returned false for 404")
	}
}

func TestHTTP_403TypedPermission(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"scope mismatch"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	err := c.Policies.Reload(context.Background())
	var perm *agentum.AgentumPermissionError
	if !errors.As(err, &perm) {
		t.Fatalf("expected *AgentumPermissionError, got %T: %v", err, err)
	}
	if !agentum.IsForbidden(err) {
		t.Error("IsForbidden returned false for 403")
	}
}

func TestHTTP_403RoleInsufficient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"requires admin role, caller has operator","code":"role_insufficient","required":"admin","actual":"operator"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	err := c.Policies.Reload(context.Background())
	var ri *agentum.AgentumRoleInsufficientError
	if !errors.As(err, &ri) {
		t.Fatalf("expected *AgentumRoleInsufficientError, got %T: %v", err, err)
	}
	if ri.Required != "admin" || ri.Actual != "operator" {
		t.Errorf("want required=admin actual=operator, got required=%q actual=%q", ri.Required, ri.Actual)
	}
	// Still a PermissionError (embedded), still 403 — unchanged for generic callers.
	var perm *agentum.AgentumPermissionError
	if !errors.As(err, &perm) {
		t.Error("role-insufficient error should also unwrap to *AgentumPermissionError")
	}
	if !agentum.IsForbidden(err) {
		t.Error("IsForbidden returned false for role-insufficient 403")
	}
}

func TestHTTP_409TypedConflict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"duplicate name"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Agents.Register(context.Background(), agentum.RegisterAgentRequest{
		Name: "dup", OwnerEmail: "x@y.com", Purpose: "t",
	})
	var conflict *agentum.AgentumConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected *AgentumConflictError, got %T: %v", err, err)
	}
	if !agentum.IsConflict(err) {
		t.Error("IsConflict returned false for 409")
	}
}

func TestHTTP_SendsAPIKeyAndTenantHeaders(t *testing.T) {
	var gotAPIKey, gotTenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey = r.Header.Get("X-API-Key")
		gotTenant = r.Header.Get("X-Tenant-ID")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := admin.NewAdminClient(admin.Config{
		BaseURL:    srv.URL,
		APIKey:     "my-key",
		TenantID:   "tenant-42",
		Retries:    0,
		RetryDelay: time.Millisecond,
		Timeout:    2 * time.Second,
	})
	_ = c.Policies.Reload(context.Background())
	if gotAPIKey != "my-key" {
		t.Errorf("X-API-Key: want %q got %q", "my-key", gotAPIKey)
	}
	if gotTenant != "tenant-42" {
		t.Errorf("X-Tenant-ID: want %q got %q", "tenant-42", gotTenant)
	}
}

func TestHTTP_RetryAfterHeader(t *testing.T) {
	var calls int32
	start := time.Now()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Policies.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 900*time.Millisecond {
		t.Errorf("expected at least ~1s delay from Retry-After, got %v", elapsed)
	}
}

func TestHTTP_SendsBody(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody = readAll(t, r)
		_, _ = w.Write([]byte(`{"server_id":"s1","name":"s","url":"http://x","auth_type":"none","status":"active","has_api_key":false,"created_at":"2026-04-18T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Mcp.RegisterServer(context.Background(), admin.RegisterMcpServerRequest{
		Name: "stripe", URL: "https://mcp.stripe.com",
	})
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}
	if !strings.Contains(string(gotBody), `"name":"stripe"`) {
		t.Errorf("expected name in body, got %s", gotBody)
	}
}

func readAll(t *testing.T, r *http.Request) []byte {
	t.Helper()
	var out strings.Builder
	buf := make([]byte, 1024)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return []byte(out.String())
}

