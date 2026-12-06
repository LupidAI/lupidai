package agentum_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum"
)

// newTestServer creates an httptest.Server that responds to all requests with
// the given status code and JSON body.
func newTestServer(t *testing.T, status int, body interface{}) *httptest.Server {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal test body: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(b)
	}))
}

// newRouteServer creates an httptest.Server that dispatches by path.
func newRouteServer(t *testing.T, routes map[string]interface{}) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		b, _ := json.Marshal(body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
}

func TestNewClient(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071")
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	if c.Token() != "" {
		t.Error("expected empty initial token")
	}
}

func TestSetToken(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071")
	c.SetToken("my-jwt")
	if c.Token() != "my-jwt" {
		t.Errorf("expected 'my-jwt', got %q", c.Token())
	}
}

func TestWithToken(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071", agentum.WithToken("init-jwt"))
	if c.Token() != "init-jwt" {
		t.Errorf("expected 'init-jwt', got %q", c.Token())
	}
}

func TestHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("Health() error: %v", err)
	}
	if h.Status != "ok" {
		t.Errorf("expected status='ok', got %q", h.Status)
	}
}

func TestRegisterAgent(t *testing.T) {
	srv := newTestServer(t, http.StatusCreated, map[string]interface{}{
		"agent_id":       "agent-uuid-1",
		"name":           "test-bot",
		"status":         "active",
		"public_key_pem": "---PEM---",
		"session_jwt":    "jwt.tok.en",
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.RegisterAgent(context.Background(), agentum.RegisterAgentRequest{
		Name:       "test-bot",
		OwnerEmail: "owner@example.com",
		Purpose:    "testing",
	})
	if err != nil {
		t.Fatalf("RegisterAgent() error: %v", err)
	}
	if resp.AgentID != "agent-uuid-1" {
		t.Errorf("expected agent_id='agent-uuid-1', got %q", resp.AgentID)
	}
	if resp.SessionJWT != "jwt.tok.en" {
		t.Errorf("expected session_jwt='jwt.tok.en', got %q", resp.SessionJWT)
	}
}

func TestListAgents_ArrayResponse(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, []map[string]interface{}{
		{"agent_id": "a1", "name": "bot-1", "declared_tools": []string{}, "data_classes": []string{}},
		{"agent_id": "a2", "name": "bot-2", "declared_tools": []string{}, "data_classes": []string{}},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	agents, err := c.ListAgents(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListAgents() error: %v", err)
	}
	if len(agents) != 2 {
		t.Errorf("expected 2 agents, got %d", len(agents))
	}
}

func TestListAgents_WrappedResponse(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{
		"agents": []map[string]interface{}{
			{"agent_id": "a1", "name": "bot-1", "declared_tools": []string{}, "data_classes": []string{}},
		},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	agents, err := c.ListAgents(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListAgents() error: %v", err)
	}
	if len(agents) != 1 {
		t.Errorf("expected 1 agent, got %d", len(agents))
	}
}

func TestSimulatePolicy_Allow(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{
		"outcome": "Allow",
		"rule_id": nil,
		"reason":  nil,
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.SimulatePolicy(context.Background(), agentum.PolicySimulateRequest{
		AgentID:  "a1",
		Action:   "http.get",
		Resource: "https://api.example.com",
	})
	if err != nil {
		t.Fatalf("SimulatePolicy() error: %v", err)
	}
	if resp.Outcome != agentum.PolicyOutcomeAllow {
		t.Errorf("expected Allow, got %q", resp.Outcome)
	}
}

func TestIsAllowed_True(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{"outcome": "Allow"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	ok, err := c.IsAllowed(context.Background(), "a1", "http.get", "https://api.example.com")
	if err != nil {
		t.Fatalf("IsAllowed() error: %v", err)
	}
	if !ok {
		t.Error("expected IsAllowed=true")
	}
}

func TestIsAllowed_False(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{"outcome": "Deny"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	ok, err := c.IsAllowed(context.Background(), "a1", "http.delete", "https://api.example.com")
	if err != nil {
		t.Fatalf("IsAllowed() error: %v", err)
	}
	if ok {
		t.Error("expected IsAllowed=false")
	}
}

// ── Policy proposals (Sprint 2.1.5) ───────────────────────────────────────

func TestProposePolicy_CedarSource(t *testing.T) {
	var captured struct {
		method string
		path   string
		body   map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured.method = r.Method
		captured.path = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&captured.body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p1",
			"tenant_id": "t1",
			"agent_id": "a1",
			"proposed_by": "dev@example.com",
			"proposed_at": "2026-04-19T12:00:00Z",
			"status": "pending",
			"author_mode": "manual"
		}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	res, err := c.ProposePolicy(context.Background(), agentum.CreateProposalRequest{
		AgentID:     "a1",
		CedarSource: "permit(principal, action, resource);",
		Note:        "tighten scope",
	})
	if err != nil {
		t.Fatalf("ProposePolicy() error: %v", err)
	}
	if captured.method != "POST" {
		t.Errorf("expected POST, got %s", captured.method)
	}
	if captured.path != "/api/v1/policies/proposals" {
		t.Errorf("unexpected path: %s", captured.path)
	}
	if captured.body["agent_id"] != "a1" {
		t.Errorf("expected agent_id=a1, got %v", captured.body["agent_id"])
	}
	if _, ok := captured.body["cedar_source"]; !ok {
		t.Error("expected cedar_source in body")
	}
	if _, hasSpec := captured.body["declarative_spec"]; hasSpec {
		t.Error("declarative_spec should be omitted when cedar_source is set")
	}
	if res.Status != agentum.ProposalStatusPending {
		t.Errorf("expected status=pending, got %q", res.Status)
	}
	if res.AuthorMode != "manual" {
		t.Errorf("expected author_mode=manual, got %q", res.AuthorMode)
	}
}

func TestProposePolicy_DeclarativeSpec(t *testing.T) {
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p1", "tenant_id": "t1", "agent_id": "a1",
			"proposed_by": "dev@example.com", "proposed_at": "",
			"status": "pending", "author_mode": "declarative"
		}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.ProposePolicy(context.Background(), agentum.CreateProposalRequest{
		AgentID: "a1",
		DeclarativeSpec: map[string]any{
			"agent_id": "a1",
			"rules":    []any{},
		},
	})
	if err != nil {
		t.Fatalf("ProposePolicy() error: %v", err)
	}
	if _, ok := capturedBody["declarative_spec"]; !ok {
		t.Error("expected declarative_spec in body")
	}
	if _, hasCedar := capturedBody["cedar_source"]; hasCedar {
		t.Error("cedar_source should be omitted when declarative_spec is set")
	}
}

func TestProposePolicy_RejectsBoth(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071")
	_, err := c.ProposePolicy(context.Background(), agentum.CreateProposalRequest{
		AgentID:         "a1",
		CedarSource:     "permit(principal, action, resource);",
		DeclarativeSpec: map[string]any{"agent_id": "a1", "rules": []any{}},
	})
	if err == nil {
		t.Fatal("expected error when both CedarSource and DeclarativeSpec set")
	}
}

func TestProposePolicy_RejectsNeither(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071")
	_, err := c.ProposePolicy(context.Background(), agentum.CreateProposalRequest{
		AgentID: "a1",
	})
	if err == nil {
		t.Fatal("expected error when neither CedarSource nor DeclarativeSpec set")
	}
}

func TestListPolicyProposals_ForwardsFilters(t *testing.T) {
	var capturedQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"proposals": [], "total": 0}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.ListPolicyProposals(context.Background(), &agentum.ListProposalsQuery{
		Status:  agentum.ProposalStatusPending,
		AgentID: "a1",
	})
	if err != nil {
		t.Fatalf("ListPolicyProposals() error: %v", err)
	}
	// url.Values serialises deterministically when there's one key per name.
	if !strings.Contains(capturedQuery, "status=pending") || !strings.Contains(capturedQuery, "agent_id=a1") {
		t.Errorf("unexpected query: %s", capturedQuery)
	}
}

func TestGetPolicyProposal(t *testing.T) {
	var capturedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p1", "tenant_id": "t1", "agent_id": "a1",
			"proposed_by": "dev@example.com", "proposed_at": "",
			"status": "pending"
		}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	rec, err := c.GetPolicyProposal(context.Background(), "p1")
	if err != nil {
		t.Fatalf("GetPolicyProposal() error: %v", err)
	}
	if capturedPath != "/api/v1/policies/proposals/p1" {
		t.Errorf("unexpected path: %s", capturedPath)
	}
	if rec.ProposalID != "p1" {
		t.Errorf("expected proposal_id=p1, got %q", rec.ProposalID)
	}
}

func TestWithdrawPolicyProposal(t *testing.T) {
	var capturedMethod, capturedPath string
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"proposal_id": "p1", "status": "withdrawn"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	res, err := c.WithdrawPolicyProposal(context.Background(), "p1")
	if err != nil {
		t.Fatalf("WithdrawPolicyProposal() error: %v", err)
	}
	if capturedMethod != "POST" {
		t.Errorf("expected POST, got %s", capturedMethod)
	}
	if capturedPath != "/api/v1/policies/proposals/p1/withdraw" {
		t.Errorf("unexpected path: %s", capturedPath)
	}
	if len(capturedBody) != 0 {
		t.Errorf("expected empty body, got %v", capturedBody)
	}
	if res.Status != agentum.ProposalStatusWithdrawn {
		t.Errorf("expected status=withdrawn, got %q", res.Status)
	}
}

func TestStartSession(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{
		"session_id": "sess-1",
		"agent_id":   "a1",
		"jwt":        "jwt-tok",
		"started_at": now,
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	sess, err := c.StartSession(context.Background(), "a1")
	if err != nil {
		t.Fatalf("StartSession() error: %v", err)
	}
	if sess.SessionID != "sess-1" {
		t.Errorf("expected session_id='sess-1', got %q", sess.SessionID)
	}
}

// TestStartSessionWithUserTrusted asserts that StartSessionWithUser forwards
// {id, email, attributes} under the `user` key (trusted mode).
func TestStartSessionWithUserTrusted(t *testing.T) {
	var captured map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s-u","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.StartSessionWithUser(context.Background(), "a1", &agentum.UserBinding{
		ID: "u1", Email: "u@corp.example", Attributes: map[string]string{"role": "admin"},
	})
	if err != nil {
		t.Fatalf("StartSessionWithUser() error: %v", err)
	}
	user, ok := captured["user"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected body.user to be object, got %#v", captured["user"])
	}
	if user["id"] != "u1" || user["email"] != "u@corp.example" {
		t.Errorf("unexpected user payload: %#v", user)
	}
	if _, has := captured["user_token"]; has {
		t.Error("user_token should be absent in trusted mode")
	}
}

// TestStartSessionWithUserVerified asserts the verified-mode token is
// forwarded under `user_token` (not `user`).
func TestStartSessionWithUserVerified(t *testing.T) {
	var captured map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s-v","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.StartSessionWithUser(context.Background(), "a1", &agentum.UserBinding{
		VerifiedToken: "eyJ.verified.jwt",
	})
	if err != nil {
		t.Fatalf("StartSessionWithUser() error: %v", err)
	}
	if captured["user_token"] != "eyJ.verified.jwt" {
		t.Errorf("expected user_token forwarded, got %#v", captured["user_token"])
	}
	if _, has := captured["user"]; has {
		t.Error("user object should be absent in verified mode")
	}
}

// TestStartSessionNilUserOmitsBoth asserts the no-user-binding call shape is
// unchanged (bug-for-bug backwards compatibility).
func TestStartSessionNilUserOmitsBoth(t *testing.T) {
	var captured map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	if _, err := c.StartSession(context.Background(), "a1"); err != nil {
		t.Fatalf("StartSession() error: %v", err)
	}
	if _, has := captured["user"]; has {
		t.Error("plain StartSession must not include `user` key")
	}
	if _, has := captured["user_token"]; has {
		t.Error("plain StartSession must not include `user_token` key")
	}
	if _, has := captured["service"]; has {
		t.Error("plain StartSession must not include `service` key")
	}
}

// TestStartSessionWithUserService asserts service-mode is forwarded under
// `service` (+ `service_source`), not `user` or `user_token`.
func TestStartSessionWithUserService(t *testing.T) {
	var captured map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s-svc","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.StartSessionWithUser(context.Background(), "a1", &agentum.UserBinding{
		Service: "github-webhook",
		Source:  "github.com/acme/repo",
	})
	if err != nil {
		t.Fatalf("StartSessionWithUser(service) error: %v", err)
	}
	if captured["service"] != "github-webhook" {
		t.Errorf("expected service=%q, got %#v", "github-webhook", captured["service"])
	}
	if captured["service_source"] != "github.com/acme/repo" {
		t.Errorf("expected service_source forwarded, got %#v", captured["service_source"])
	}
	if _, has := captured["user"]; has {
		t.Error("service mode must not include `user` key")
	}
	if _, has := captured["user_token"]; has {
		t.Error("service mode must not include `user_token` key")
	}
}

// TestStartSessionServiceNoSource asserts Source is omitted when empty.
func TestStartSessionServiceNoSource(t *testing.T) {
	var captured map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"session_id":"s-svc2","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.StartSessionWithUser(context.Background(), "a1", &agentum.UserBinding{
		Service: "cron-nightly",
	})
	if err != nil {
		t.Fatalf("StartSessionWithUser(service-only) error: %v", err)
	}
	if captured["service"] != "cron-nightly" {
		t.Errorf("expected service=%q, got %#v", "cron-nightly", captured["service"])
	}
	if _, has := captured["service_source"]; has {
		t.Error("service mode with no Source must omit `service_source`")
	}
}

func TestEndSession(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	if err := c.EndSession(context.Background(), "sess-1"); err != nil {
		t.Errorf("EndSession() error: %v", err)
	}
}

func TestIssueCredential(t *testing.T) {
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{
		"lease_id":     "lease-1",
		"agent_id":     "a1",
		"service_name": "stripe",
		"value":        "sk_test_secret",
		"expires_at":   expires,
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	lease, err := c.IssueCredential(context.Background(), agentum.IssueCredentialRequest{
		AgentID:     "a1",
		ServiceName: "stripe",
	})
	if err != nil {
		t.Fatalf("IssueCredential() error: %v", err)
	}
	if lease.LeaseID != "lease-1" {
		t.Errorf("expected lease_id='lease-1', got %q", lease.LeaseID)
	}
	if lease.Value != "sk_test_secret" {
		t.Errorf("expected value='sk_test_secret', got %q", lease.Value)
	}
}

func TestErrorHandling_404(t *testing.T) {
	srv := newTestServer(t, http.StatusNotFound, map[string]interface{}{"error": "not found"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.GetAgent(context.Background(), "missing-id")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !agentum.IsNotFound(err) {
		t.Errorf("expected IsNotFound=true, got false for %v", err)
	}
}

func TestErrorHandling_401(t *testing.T) {
	srv := newTestServer(t, http.StatusUnauthorized, map[string]interface{}{"error": "Unauthorized"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.ListAgents(context.Background(), nil)
	if !agentum.IsUnauthorized(err) {
		t.Errorf("expected IsUnauthorized=true, got false for %v", err)
	}
}

func TestErrorHandling_403(t *testing.T) {
	srv := newTestServer(t, http.StatusForbidden, map[string]interface{}{"error": "Forbidden"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.ListAgents(context.Background(), nil)
	if !agentum.IsForbidden(err) {
		t.Errorf("expected IsForbidden=true, got false for %v", err)
	}
}

func TestErrorHandling_409(t *testing.T) {
	srv := newTestServer(t, http.StatusConflict, map[string]interface{}{"error": "name already exists"})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.RegisterAgent(context.Background(), agentum.RegisterAgentRequest{
		Name:       "duplicate",
		OwnerEmail: "o@test.com",
		Purpose:    "test",
	})
	if !agentum.IsConflict(err) {
		t.Errorf("expected IsConflict=true, got false for %v", err)
	}
}

func TestContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate slow server
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	c := agentum.NewClient(srv.URL)
	_, err := c.ListAgents(ctx, nil)
	if err == nil {
		t.Error("expected timeout error, got nil")
	}
}

func TestAuthorizationHeader(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithToken("test-bearer-jwt"))
	_, _ = c.ListAgents(context.Background(), nil)

	if capturedAuth != "Bearer test-bearer-jwt" {
		t.Errorf("expected 'Bearer test-bearer-jwt', got %q", capturedAuth)
	}
}

func TestListAlerts(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, []map[string]interface{}{
		{"alert_id": "al-1", "alert_type": "policy_violation", "severity": "high", "title": "test alert", "acked": false},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	alerts, err := c.ListAlerts(context.Background())
	if err != nil {
		t.Fatalf("ListAlerts() error: %v", err)
	}
	if len(alerts) != 1 {
		t.Errorf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].AlertID != "al-1" {
		t.Errorf("expected alert_id='al-1', got %q", alerts[0].AlertID)
	}
}

func TestRevokeCredential_UsesDeleteMethod(t *testing.T) {
	var capturedMethod, capturedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	if err := c.RevokeCredential(context.Background(), "lease-123"); err != nil {
		t.Fatalf("RevokeCredential() error: %v", err)
	}
	if capturedMethod != http.MethodDelete {
		t.Errorf("expected DELETE, got %q", capturedMethod)
	}
	if capturedPath != "/api/v1/vault/leases/lease-123" {
		t.Errorf("expected /api/v1/vault/leases/lease-123, got %q", capturedPath)
	}
}

func TestUpdateAgent_UsesPutMethod(t *testing.T) {
	var capturedMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"agent_id":"a1","name":"bot","declared_tools":[],"data_classes":[]}`))
	}))
	defer srv.Close()

	purpose := "updated purpose"
	c := agentum.NewClient(srv.URL)
	_, err := c.UpdateAgent(context.Background(), "a1", agentum.UpdateAgentRequest{Purpose: &purpose})
	if err != nil {
		t.Fatalf("UpdateAgent() error: %v", err)
	}
	if capturedMethod != http.MethodPut {
		t.Errorf("expected PUT, got %q", capturedMethod)
	}
}

func TestListSessions(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	srv := newTestServer(t, http.StatusOK, []map[string]interface{}{
		{"session_id": "s1", "agent_id": "a1", "jwt": "tok", "started_at": now, "status": "active"},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	sessions, err := c.ListSessions(context.Background(), "")
	if err != nil {
		t.Fatalf("ListSessions() error: %v", err)
	}
	if len(sessions) != 1 {
		t.Errorf("expected 1 session, got %d", len(sessions))
	}
	if sessions[0].SessionID != "s1" {
		t.Errorf("expected session_id='s1', got %q", sessions[0].SessionID)
	}
}

func TestListShadowAgents_UsesCorrectPath(t *testing.T) {
	var capturedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, err := c.ListShadowAgents(context.Background())
	if err != nil {
		t.Fatalf("ListShadowAgents() error: %v", err)
	}
	if capturedPath != "/api/v1/shadow" {
		t.Errorf("expected /api/v1/shadow, got %q", capturedPath)
	}
}

func TestListHitlRequests(t *testing.T) {
	srv := newTestServer(t, http.StatusOK, []map[string]interface{}{
		{
			"request_id": "hr-1",
			"agent_id":   "a1",
			"action":     "delete",
			"resource":   "/data",
			"status":     "pending",
			"created_at": time.Now().UTC().Format(time.RFC3339),
		},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	requests, err := c.ListHitlRequests(context.Background())
	if err != nil {
		t.Fatalf("ListHitlRequests() error: %v", err)
	}
	if len(requests) != 1 {
		t.Errorf("expected 1 request, got %d", len(requests))
	}
	if requests[0].RequestID != "hr-1" {
		t.Errorf("expected request_id='hr-1', got %q", requests[0].RequestID)
	}
}

func TestGetHitlRequest(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	srv := newRouteServer(t, map[string]interface{}{
		"/api/v1/hitl/requests/hr-1": map[string]interface{}{
			"request_id": "hr-1",
			"agent_id":   "a1",
			"action":     "delete",
			"resource":   "/data",
			"status":     "pending",
			"created_at": now,
		},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	req, err := c.GetHitlRequest(context.Background(), "hr-1")
	if err != nil {
		t.Fatalf("GetHitlRequest() error: %v", err)
	}
	if req.RequestID != "hr-1" {
		t.Errorf("expected request_id='hr-1', got %q", req.RequestID)
	}
}

func TestDecideHitlRequest(t *testing.T) {
	var capturedMethod, capturedPath string
	now := time.Now().UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"request_id":"hr-1","status":"approved","decided_at":"` + now + `"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.DecideHitlRequest(context.Background(), "hr-1", agentum.HitlDecision{Decision: "approve"})
	if err != nil {
		t.Fatalf("DecideHitlRequest() error: %v", err)
	}
	if capturedMethod != http.MethodPost {
		t.Errorf("expected POST, got %q", capturedMethod)
	}
	if capturedPath != "/api/v1/hitl/requests/hr-1/decide" {
		t.Errorf("expected /api/v1/hitl/requests/hr-1/decide, got %q", capturedPath)
	}
	if resp.Status != "approved" {
		t.Errorf("expected status='approved', got %q", resp.Status)
	}
}

func TestIssueDelegation(t *testing.T) {
	var capturedPath string
	now := time.Now().UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"delegation_token":"tok.del","expires_at":"` + now + `"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.IssueDelegation(context.Background(), "ag-delegator", agentum.IssueDelegationRequest{
		DelegateID: "ag-delegate",
		Scope:      []string{"read:data"},
	})
	if err != nil {
		t.Fatalf("IssueDelegation() error: %v", err)
	}
	if capturedPath != "/api/v1/agents/ag-delegator/delegate" {
		t.Errorf("expected /api/v1/agents/ag-delegator/delegate, got %q", capturedPath)
	}
	if resp.DelegationToken != "tok.del" {
		t.Errorf("expected delegation_token='tok.del', got %q", resp.DelegationToken)
	}
}

func TestVerifyDelegation(t *testing.T) {
	var capturedPath, capturedQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		capturedQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"valid":true,"scope":["read:data"]}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.VerifyDelegation(context.Background(), "ag-delegator", "tok.del")
	if err != nil {
		t.Fatalf("VerifyDelegation() error: %v", err)
	}
	if capturedPath != "/api/v1/agents/ag-delegator/delegate/verify" {
		t.Errorf("expected correct verify path, got %q", capturedPath)
	}
	if capturedQuery != "token=tok.del" {
		t.Errorf("expected token query param, got %q", capturedQuery)
	}
	if !resp.Valid {
		t.Error("expected valid=true")
	}
}

func TestWithAPIKey_SetsHeader(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-API-Key")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-test-key"))
	_, _ = c.Health(context.Background())
	if gotHeader != "sk-test-key" {
		t.Errorf("expected X-API-Key='sk-test-key', got %q", gotHeader)
	}
}

func TestHealth_SetsUserAgent(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health() error: %v", err)
	}
	if gotUA == "" {
		t.Error("expected non-empty User-Agent header from Health()")
	}
}

func TestWithTenantID_SetsHeader(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Tenant-ID")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithTenantID("tenant-abc"))
	if got := c.TenantID(); got != "tenant-abc" {
		t.Errorf("expected TenantID='tenant-abc', got %q", got)
	}
	_, _ = c.ListAgents(context.Background(), nil)
	if gotHeader != "tenant-abc" {
		t.Errorf("expected X-Tenant-ID='tenant-abc', got %q", gotHeader)
	}
}

func TestWithTenantID_HealthEndpointHeader(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Tenant-ID")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithTenantID("tenant-xyz"))
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health() error: %v", err)
	}
	if gotHeader != "tenant-xyz" {
		t.Errorf("expected X-Tenant-ID='tenant-xyz' on /health, got %q", gotHeader)
	}
}

func TestTenantID_UnsetOmitsHeader(t *testing.T) {
	var sawHeader bool
	var headerVal string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawHeader = r.Header["X-Tenant-Id"] // canonical form
		headerVal = r.Header.Get("X-Tenant-ID")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	_, _ = c.ListAgents(context.Background(), nil)
	if sawHeader || headerVal != "" {
		t.Errorf("expected no X-Tenant-ID header when unset; present=%v value=%q", sawHeader, headerVal)
	}
}

func TestSetTenantID_UpdatesAndChainable(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Tenant-ID")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL).SetTenantID("tenant-updated")
	if c.TenantID() != "tenant-updated" {
		t.Errorf("expected TenantID='tenant-updated', got %q", c.TenantID())
	}
	_, _ = c.ListAgents(context.Background(), nil)
	if gotHeader != "tenant-updated" {
		t.Errorf("expected X-Tenant-ID='tenant-updated', got %q", gotHeader)
	}
}

func TestRegisterAgentResponse_DeserializesTenantID(t *testing.T) {
	srv := newTestServer(t, http.StatusCreated, map[string]interface{}{
		"agent_id":       "a1",
		"name":           "bot",
		"status":         "active",
		"public_key_pem": "---PEM---",
		"session_jwt":    "jwt",
		"tenant_id":      "tenant-resp",
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	resp, err := c.RegisterAgent(context.Background(), agentum.RegisterAgentRequest{
		Name: "bot", OwnerEmail: "o@e.com", Purpose: "p",
	})
	if err != nil {
		t.Fatalf("RegisterAgent() error: %v", err)
	}
	if resp.TenantID != "tenant-resp" {
		t.Errorf("expected tenant_id='tenant-resp', got %q", resp.TenantID)
	}
}

func TestAgent_DeserializesTenantID(t *testing.T) {
	srv := newRouteServer(t, map[string]interface{}{
		"/api/v1/agents/a1": map[string]interface{}{
			"agent_id":       "a1",
			"name":           "bot",
			"declared_tools": []string{},
			"data_classes":   []string{},
			"tenant_id":      "tenant-agent",
		},
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	agent, err := c.GetAgent(context.Background(), "a1")
	if err != nil {
		t.Fatalf("GetAgent() error: %v", err)
	}
	if agent.TenantID != "tenant-agent" {
		t.Errorf("expected tenant_id='tenant-agent', got %q", agent.TenantID)
	}
}

func TestSession_DeserializesTenantID(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	srv := newTestServer(t, http.StatusOK, map[string]interface{}{
		"session_id": "s1",
		"agent_id":   "a1",
		"jwt":        "tok",
		"started_at": now,
		"status":     "active",
		"tenant_id":  "tenant-sess",
	})
	defer srv.Close()

	c := agentum.NewClient(srv.URL)
	sess, err := c.StartSession(context.Background(), "a1")
	if err != nil {
		t.Fatalf("StartSession() error: %v", err)
	}
	if sess.TenantID != "tenant-sess" {
		t.Errorf("expected tenant_id='tenant-sess', got %q", sess.TenantID)
	}
}

func TestWithAPIKey_AndToken_BothHeaders(t *testing.T) {
	var gotAPIKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey = r.Header.Get("X-API-Key")
		gotAuth   = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-mgmt"), agentum.WithToken("bearer-jwt"))
	_, _ = c.Health(context.Background())
	if gotAPIKey != "sk-mgmt" {
		t.Errorf("expected X-API-Key='sk-mgmt', got %q", gotAPIKey)
	}
	if gotAuth != "Bearer bearer-jwt" {
		t.Errorf("expected Authorization='Bearer bearer-jwt', got %q", gotAuth)
	}
}

// ── ConfigureMitmProxy (Sprint 2.3.1) ────────────────────────────────────────

// newMitmServer dispatches launcher/enroll + gateway/ca-cert for ConfigureMitmProxy tests.
func newMitmServer(t *testing.T, pem string) *httptest.Server {
	t.Helper()
	enroll := map[string]string{
		"agent_id":               "ag-mitm-1",
		"session_id":             "sess-mitm-1",
		"session_jwt":            "mitm.session.jwt",
		"proxy_token":            "proxy-token-xyz",
		"proxy_token_expires_at": "2099-01-01T00:00:00Z",
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/launcher/enroll":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(enroll)
		case "/api/v1/gateway/ca-cert":
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(pem))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// snapshotEnv saves and restores a set of env vars so a test doesn't leak state.
func snapshotEnv(t *testing.T, keys ...string) {
	t.Helper()
	saved := make(map[string]string, len(keys))
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			saved[k] = v
			set[k] = true
		}
	}
	t.Cleanup(func() {
		for _, k := range keys {
			if set[k] {
				_ = os.Setenv(k, saved[k])
			} else {
				_ = os.Unsetenv(k)
			}
		}
	})
}

const mitmTestPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

func TestConfigureMitmProxy_EnrollsAndReturnsConfig(t *testing.T) {
	srv := newMitmServer(t, mitmTestPEM)
	defer srv.Close()
	snapshotEnv(t, "HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "https_proxy", "http_proxy")

	caPath := filepath.Join(t.TempDir(), "ca.pem")

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-key"))
	cfg, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{
		CaPath: caPath,
		Name:   "bot",
	})
	if err != nil {
		t.Fatalf("ConfigureMitmProxy: %v", err)
	}
	if cfg.AgentID != "ag-mitm-1" {
		t.Errorf("AgentID=%q", cfg.AgentID)
	}
	if cfg.ProxyToken != "proxy-token-xyz" {
		t.Errorf("ProxyToken=%q", cfg.ProxyToken)
	}
	if cfg.CaPath != caPath {
		t.Errorf("CaPath=%q want %q", cfg.CaPath, caPath)
	}
	written, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if !strings.Contains(string(written), "BEGIN CERTIFICATE") {
		t.Errorf("CA file missing PEM header")
	}
	// proxyURL should carry the token as basic auth and use port 7070.
	if !strings.Contains(cfg.ProxyURL, "proxy-token-xyz:x@") {
		t.Errorf("ProxyURL missing basic auth: %q", cfg.ProxyURL)
	}
	if !strings.HasSuffix(strings.Split(cfg.ProxyURL, "@")[1], ":7070") {
		t.Errorf("ProxyURL missing :7070 suffix: %q", cfg.ProxyURL)
	}
}

func TestConfigureMitmProxy_SetsProcessEnvByDefault(t *testing.T) {
	srv := newMitmServer(t, mitmTestPEM)
	defer srv.Close()
	snapshotEnv(t, "HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "https_proxy", "http_proxy")

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-key"))
	cfg, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{CaPath: caPath})
	if err != nil {
		t.Fatalf("ConfigureMitmProxy: %v", err)
	}
	if got := os.Getenv("HTTPS_PROXY"); got != cfg.ProxyURL {
		t.Errorf("HTTPS_PROXY=%q want %q", got, cfg.ProxyURL)
	}
	if got := os.Getenv("HTTP_PROXY"); got != cfg.ProxyURL {
		t.Errorf("HTTP_PROXY=%q want %q", got, cfg.ProxyURL)
	}
	if got := os.Getenv("SSL_CERT_FILE"); got != caPath {
		t.Errorf("SSL_CERT_FILE=%q want %q", got, caPath)
	}
}

func TestConfigureMitmProxy_SetProcessEnvFalse(t *testing.T) {
	srv := newMitmServer(t, mitmTestPEM)
	defer srv.Close()
	snapshotEnv(t, "HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE")
	_ = os.Unsetenv("HTTPS_PROXY")

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-key"))
	no := false
	_, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{
		CaPath:        caPath,
		SetProcessEnv: &no,
	})
	if err != nil {
		t.Fatalf("ConfigureMitmProxy: %v", err)
	}
	if v, ok := os.LookupEnv("HTTPS_PROXY"); ok {
		t.Errorf("HTTPS_PROXY should be unset, got %q", v)
	}
}

func TestConfigureMitmProxy_ExplicitProxyURLInjectsToken(t *testing.T) {
	srv := newMitmServer(t, mitmTestPEM)
	defer srv.Close()
	snapshotEnv(t, "HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE")

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("sk-key"))
	cfg, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{
		CaPath:   caPath,
		ProxyURL: "http://proxy.internal:9000",
	})
	if err != nil {
		t.Fatalf("ConfigureMitmProxy: %v", err)
	}
	parsed, err := url.Parse(cfg.ProxyURL)
	if err != nil {
		t.Fatalf("parse proxyURL: %v", err)
	}
	if parsed.Hostname() != "proxy.internal" || parsed.Port() != "9000" {
		t.Errorf("unexpected host/port: %s", cfg.ProxyURL)
	}
	if parsed.User == nil || parsed.User.Username() != "proxy-token-xyz" {
		t.Errorf("expected token as basic-auth user, got %v", parsed.User)
	}
	if pw, _ := parsed.User.Password(); pw != "x" {
		t.Errorf("expected basic-auth password 'x', got %q", pw)
	}
}

func TestConfigureMitmProxy_MissingAPIKey(t *testing.T) {
	c := agentum.NewClient("http://localhost:7071")
	_, err := c.ConfigureMitmProxy(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error when API key is missing")
	}
	if !strings.Contains(err.Error(), "API key") {
		t.Errorf("expected 'API key' in error, got %q", err)
	}
}

func TestConfigureMitmProxy_403Enrollment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("invalid api_key"))
	}))
	defer srv.Close()
	snapshotEnv(t, "HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE")

	c := agentum.NewClient(srv.URL, agentum.WithAPIKey("bad"))
	_, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{
		CaPath: filepath.Join(t.TempDir(), "ca.pem"),
	})
	if err == nil {
		t.Fatal("expected error on 403 enrollment response")
	}
	var agErr *agentum.AgentumError
	if !strings.Contains(err.Error(), "invalid api_key") {
		t.Errorf("expected 'invalid api_key' in error, got %q", err)
	}
	_ = agErr
}
