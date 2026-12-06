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

func newAgentAdminForTest(t *testing.T, srv *httptest.Server, agentID string) *admin.AgentAdminClient {
	t.Helper()
	c, err := admin.NewAgentAdminClient(admin.Config{
		BaseURL:    srv.URL,
		APIKey:     "scoped-key",
		Retries:    0,
		RetryDelay: time.Millisecond,
		Timeout:    2 * time.Second,
	}, agentID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAgentScoped_NewRejectsEmptyAgentID(t *testing.T) {
	_, err := admin.NewAgentAdminClient(admin.Config{BaseURL: "http://x"}, "")
	if err == nil {
		t.Fatal("expected error for empty agentID")
	}
	if !strings.Contains(err.Error(), "non-empty") {
		t.Errorf("message: %q", err)
	}
}

func TestAgentScoped_VerifySuccess(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if !strings.HasSuffix(r.URL.Path, "/whoami") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":[],"expires_at":null}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	who, err := c.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if who.AgentScope != "a-uuid" {
		t.Errorf("AgentScope: %q", who.AgentScope)
	}
	// Cached: second call is a no-op.
	if _, err := c.Verify(context.Background()); err != nil {
		t.Fatalf("Verify (cached): %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("expected 1 /whoami call (cached), got %d", got)
	}
}

func TestAgentScoped_VerifyScopeMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"other-uuid","scope_features":null,"expires_at":null}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	_, err := c.Verify(context.Background())
	if err == nil {
		t.Fatal("expected scope mismatch error")
	}
	var sme *agentum.AgentumScopeMismatchError
	if !errors.As(err, &sme) {
		t.Fatalf("expected *AgentumScopeMismatchError, got %T: %v", err, err)
	}
	if sme.Expected != "a-uuid" || sme.Actual != "other-uuid" {
		t.Errorf("expected/actual: %+v", sme)
	}
	// Root 403 status.
	var ae *agentum.AgentumError
	if !errors.As(err, &ae) {
		t.Fatal("errors.As to AgentumError failed")
	}
	if ae.StatusCode != 403 {
		t.Errorf("StatusCode: %d", ae.StatusCode)
	}
}

func TestAgentScoped_VerifyUnscopedKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No agent_scope field → default "" → mismatch against "a-uuid".
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1"}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	_, err := c.Verify(context.Background())
	var sme *agentum.AgentumScopeMismatchError
	if !errors.As(err, &sme) {
		t.Fatalf("expected scope mismatch, got %T: %v", err, err)
	}
	if sme.Actual != "" {
		t.Errorf("Actual should be empty for unscoped key, got %q", sme.Actual)
	}
	if !strings.Contains(sme.Error(), "not scoped") {
		t.Errorf("message: %q", sme.Error())
	}
}

func TestAgentScoped_VerifyFailureInvalidatesCache(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	if _, err := c.Verify(context.Background()); err == nil {
		t.Fatal("expected 401 on first call")
	}
	// Cache cleared → second call retries /whoami.
	if _, err := c.Verify(context.Background()); err != nil {
		t.Fatalf("Verify (retry): %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("expected 2 /whoami calls (failure invalidates cache), got %d", got)
	}
}

func TestAgentScoped_CreateAgentAdminClient_EagerVerify(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
	}))
	defer srv.Close()

	_, err := admin.CreateAgentAdminClient(context.Background(), admin.Config{
		BaseURL: srv.URL, APIKey: "k", Retries: 0, Timeout: time.Second, RetryDelay: time.Millisecond,
	}, "a-uuid")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("expected 1 /whoami call from eager verify, got %d", got)
	}
}

func TestAgentScoped_LazyVerifyOnFirstCall(t *testing.T) {
	var whoamiCalls, policyCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/whoami"):
			atomic.AddInt32(&whoamiCalls, 1)
			_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
		case strings.HasSuffix(r.URL.Path, "/policies/a-uuid"):
			atomic.AddInt32(&policyCalls, 1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	if err := c.Policies.Put(context.Background(), "permit(...);"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if whoamiCalls != 1 {
		t.Errorf("whoami: want 1 got %d", whoamiCalls)
	}
	if policyCalls != 1 {
		t.Errorf("policies: want 1 got %d", policyCalls)
	}
}

func TestAgentScoped_AuditListInjectsAgentID(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/whoami") {
			_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
			return
		}
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"events":[],"total":0,"page_count":0,"limit":100,"offset":0}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	_, err := c.Audit.List(context.Background(), admin.AgentAuditQuery{
		EventType: "policy.deny", Limit: 50,
	})
	if err != nil {
		t.Fatalf("Audit.List: %v", err)
	}
	if !strings.Contains(gotQuery, "agent_id=a-uuid") {
		t.Errorf("agent_id not pinned in query: %q", gotQuery)
	}
	if !strings.Contains(gotQuery, "event_type=policy.deny") {
		t.Errorf("event_type missing: %q", gotQuery)
	}
	if !strings.Contains(gotQuery, "limit=50") {
		t.Errorf("limit missing: %q", gotQuery)
	}
}

func TestAgentScoped_ConcurrentVerifyCoalesces(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(20 * time.Millisecond) // hold long enough for goroutines to queue
		_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	done := make(chan struct{}, 10)
	for i := 0; i < 10; i++ {
		go func() {
			_, _ = c.Verify(context.Background())
			done <- struct{}{}
		}()
	}
	for i := 0; i < 10; i++ {
		<-done
	}
	// With a sync.Mutex (not RWMutex), calls serialize through Verify. First
	// succeeds & populates cache; subsequent callers see cache-hit path and
	// skip the network. Expect exactly 1 /whoami call.
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("concurrent Verify: expected 1 /whoami call, got %d", got)
	}
}

func TestAgentScoped_PoliciesDeleteStub(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/whoami") {
			_, _ = w.Write([]byte(`{"email":"a@b.com","role":"admin","tenant_id":"t1","agent_scope":"a-uuid","scope_features":null,"expires_at":null}`))
			return
		}
		t.Errorf("unexpected call to %s", r.URL.Path)
	}))
	defer srv.Close()

	c := newAgentAdminForTest(t, srv, "a-uuid")
	err := c.Policies.Delete(context.Background())
	if err == nil {
		t.Fatal("expected NotImplemented")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Errorf("message: %q", err)
	}
}
