package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/admin"
)

func TestPolicies_PutWrapsBody(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotPayload map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Policies.Put(context.Background(), "a1", "permit(principal, action, resource);"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if gotMethod != "PUT" {
		t.Errorf("method: want PUT got %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/a1") {
		t.Errorf("path: %s", gotPath)
	}
	if gotPayload["policy"] != "permit(principal, action, resource);" {
		t.Errorf("body.policy: %v", gotPayload["policy"])
	}
}

func TestPolicies_GetMapsPolicyToSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"agent_id":"a1","policy":"permit(principal, action, resource);","note":""}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	rec, err := c.Policies.Get(context.Background(), "a1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !strings.Contains(rec.Source, "permit(principal") {
		t.Errorf("Source: %q", rec.Source)
	}
	if rec.Note != "" {
		t.Errorf("Note: %q", rec.Note)
	}
}

func TestPolicies_GetUnsetReturnsEmptySource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"agent_id":"a1","policy":null,"note":"no policy yet"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	rec, err := c.Policies.Get(context.Background(), "a1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.Source != "" {
		t.Errorf("Source: want empty got %q", rec.Source)
	}
	if rec.Note != "no policy yet" {
		t.Errorf("Note: %q", rec.Note)
	}
}

func TestPolicies_DeleteNotImplemented(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called; method is a client-side stub")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	err := c.Policies.Delete(context.Background(), "a1")
	if err == nil {
		t.Fatal("expected NotImplemented error")
	}
	var ae *agentum.AgentumError
	if !errors.As(err, &ae) {
		t.Fatalf("expected *AgentumError, got %T", err)
	}
	if !strings.Contains(ae.Message, "not implemented") {
		t.Errorf("message: %q", ae.Message)
	}
}

func TestPolicies_ApplyDeclarativePostsSpecAndDecodesResponse(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   admin.DeclarativePolicySpec
	)
	// Decode into a raw map first so we can inspect the wire-shape rule
	// structure (rules are an interface slice after decoding back into the
	// typed DeclarativePolicySpec).
	var rawBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &rawBody)
		// Also decode into the typed spec to check AgentID round-trip.
		_ = json.Unmarshal(body, &gotBody)
		_, _ = w.Write([]byte(`{"compiled_cedar":"permit(principal, action, resource);","applied_at":"2026-04-18T12:00:00Z","policy_id":"a1"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	spec := admin.DeclarativePolicySpec{
		AgentID: "a1",
		Rules: []admin.DeclarativeRule{
			admin.DeclarativeHTTPRule{
				Kind:     "http",
				Permit:   true,
				Method:   "GET",
				Host:     "api.example.com",
				PathLike: "/orders/*",
			},
		},
	}
	res, err := c.Policies.ApplyDeclarative(context.Background(), "a1", spec)
	if err != nil {
		t.Fatalf("ApplyDeclarative: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: want POST got %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/declarative/a1") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody.AgentID != "a1" {
		t.Errorf("AgentID: want a1 got %q", gotBody.AgentID)
	}
	rules, _ := rawBody["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("rules: want 1 got %d", len(rules))
	}
	r0 := rules[0].(map[string]any)
	if r0["kind"] != "http" || r0["method"] != "GET" || r0["host"] != "api.example.com" {
		t.Errorf("rule[0] wire shape: %+v", r0)
	}
	if res.CompiledCedar == "" || !strings.Contains(res.CompiledCedar, "permit") {
		t.Errorf("CompiledCedar: %q", res.CompiledCedar)
	}
	if res.AppliedAt != "2026-04-18T12:00:00Z" {
		t.Errorf("AppliedAt: %q", res.AppliedAt)
	}
	if res.PolicyID != "a1" {
		t.Errorf("PolicyID: %q", res.PolicyID)
	}
}

func TestPolicies_ApplyDeclarativeRejectsIDMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called; mismatch rejected client-side")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ApplyDeclarative(context.Background(), "a1", admin.DeclarativePolicySpec{
		AgentID: "a2",
	})
	if err == nil {
		t.Fatal("expected client-side mismatch error")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Errorf("message: %q", err)
	}
}

func TestPolicies_ApplyDeclarativeSurfacesCompileError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"policy parse error: rule #0: http rule: host is empty"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ApplyDeclarative(context.Background(), "a1", admin.DeclarativePolicySpec{
		AgentID: "a1",
		Rules: []admin.DeclarativeRule{
			admin.DeclarativeHTTPRule{Kind: "http", Permit: true, Method: "GET", Host: ""},
		},
	})
	if err == nil {
		t.Fatal("expected compile error")
	}
	if !strings.Contains(err.Error(), "host is empty") {
		t.Errorf("message: %q", err)
	}
}

func TestPolicies_Reload(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Policies.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/policies/reload") {
		t.Errorf("path: %s", gotPath)
	}
}

// ─── Sprint 1.6.12 — OpenAPI import ─────────────────────────────────────────

func TestPolicies_ImportFromOpenAPIPostsInlineSpec(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{
			"rules": [
				{"kind":"http","permit":true,"method":"GET","host":"api.example.com","path_like":"/v1/orders/*"}
			],
			"compiled_cedar":"permit(principal, action == Agentum::Action::\"http.get\", resource);",
			"endpoint_count": 5,
			"dry_run": true
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.ImportFromOpenAPI(context.Background(), admin.OpenAPIImportOptions{
		AgentID:       "a1",
		Spec:          `{"openapi":"3.0.0","paths":{}}`,
		DefaultEffect: "permit",
		HostOverride:  "api.example.com",
		Overrides: []admin.OpenAPIOverride{
			{PathPattern: "/admin/*", Effect: "forbid"},
		},
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("ImportFromOpenAPI: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/import-openapi") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["agent_id"] != "a1" {
		t.Errorf("agent_id: %v", gotBody["agent_id"])
	}
	if _, ok := gotBody["spec"]; !ok {
		t.Error("expected `spec` field in wire body")
	}
	if _, ok := gotBody["spec_url"]; ok {
		t.Error("did not expect `spec_url` field when Spec is set")
	}
	if res.EndpointCount != 5 {
		t.Errorf("endpoint_count: %d", res.EndpointCount)
	}
	if len(res.Rules) != 1 {
		t.Fatalf("rules decoded: %d", len(res.Rules))
	}
	if _, ok := res.Rules[0].(admin.DeclarativeHTTPRule); !ok {
		t.Errorf("expected DeclarativeHTTPRule, got %T", res.Rules[0])
	}
	if !res.DryRun {
		t.Error("DryRun should be true")
	}
}

func TestPolicies_ImportFromOpenAPIRejectsBothSpecAndURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called; both-set rejected client-side")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ImportFromOpenAPI(context.Background(), admin.OpenAPIImportOptions{
		AgentID: "a1",
		Spec:    "x",
		SpecURL: "https://example.com/openapi.json",
	})
	if err == nil || !strings.Contains(err.Error(), "exactly one of Spec or SpecURL") {
		t.Errorf("expected both-set rejection, got %v", err)
	}
}

func TestPolicies_ImportFromOpenAPIRejectsNeitherSpecNorURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called; neither-set rejected client-side")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ImportFromOpenAPI(context.Background(), admin.OpenAPIImportOptions{
		AgentID: "a1",
	})
	if err == nil || !strings.Contains(err.Error(), "exactly one of Spec or SpecURL") {
		t.Errorf("expected neither-set rejection, got %v", err)
	}
}

func TestPolicies_ImportFromOpenAPIDecodesMixedRuleKinds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"rules": [
				{"kind":"http","permit":true,"method":"GET","host":"h","path_like":"/*"},
				{"kind":"mcp_tool","permit":false,"tool":"x"},
				{"kind":"all_actions","permit":false}
			],
			"compiled_cedar":"",
			"endpoint_count": 0,
			"dry_run": true
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.ImportFromOpenAPI(context.Background(), admin.OpenAPIImportOptions{
		AgentID: "a1",
		Spec:    "x",
	})
	if err != nil {
		t.Fatalf("ImportFromOpenAPI: %v", err)
	}
	if len(res.Rules) != 3 {
		t.Fatalf("want 3 rules, got %d", len(res.Rules))
	}
	if _, ok := res.Rules[0].(admin.DeclarativeHTTPRule); !ok {
		t.Errorf("rules[0] type: %T", res.Rules[0])
	}
	if _, ok := res.Rules[1].(admin.DeclarativeMCPToolRule); !ok {
		t.Errorf("rules[1] type: %T", res.Rules[1])
	}
	if _, ok := res.Rules[2].(admin.DeclarativeAllActionsRule); !ok {
		t.Errorf("rules[2] type: %T", res.Rules[2])
	}
}

// ── Inline simulate (Sprint 2.1.8 / G41) ─────────────────────────────────

func TestPolicies_SimulateWithSource_PostsExpectedBody(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"outcome":"Allow","rule_id":"policy0","reason":null,"compiled":true}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.SimulateWithSource(
		context.Background(),
		"a1",
		"permit(principal, action, resource);",
		agentum.PolicySimulateInlineRequest{
			Action:   "http.get",
			Resource: "api.example.com",
		},
	)
	if err != nil {
		t.Fatalf("SimulateWithSource: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: want POST got %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/simulate") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["agent_id"] != "a1" {
		t.Errorf("agent_id: %v", gotBody["agent_id"])
	}
	if gotBody["action"] != "http.get" {
		t.Errorf("action: %v", gotBody["action"])
	}
	if gotBody["resource"] != "api.example.com" {
		t.Errorf("resource: %v", gotBody["resource"])
	}
	if gotBody["policy_source"] != "permit(principal, action, resource);" {
		t.Errorf("policy_source: %v", gotBody["policy_source"])
	}
	if res.Outcome != "Allow" {
		t.Errorf("Outcome: %v", res.Outcome)
	}
	if res.Compiled == nil || !*res.Compiled {
		t.Errorf("Compiled: %v", res.Compiled)
	}
}

func TestPolicies_SimulateWithSource_ForwardsContextAndUser(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"outcome":"Deny","rule_id":null,"reason":"forbid","compiled":true}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.SimulateWithSource(
		context.Background(),
		"a1",
		`forbid(principal, action, resource == Agentum::Resource::"api.example.com");`,
		agentum.PolicySimulateInlineRequest{
			Action:   "http.delete",
			Resource: "api.example.com",
			Context:  map[string]interface{}{"path": "/orders/1"},
			User: &agentum.SimulateUser{
				ID:    "u1",
				Email: "alice@corp.example",
				Trust: "verified",
			},
		},
	)
	if err != nil {
		t.Fatalf("SimulateWithSource: %v", err)
	}
	ctx, _ := gotBody["context"].(map[string]any)
	if ctx == nil || ctx["path"] != "/orders/1" {
		t.Errorf("context: %v", gotBody["context"])
	}
	user, _ := gotBody["user"].(map[string]any)
	if user == nil || user["id"] != "u1" || user["email"] != "alice@corp.example" || user["trust"] != "verified" {
		t.Errorf("user: %v", gotBody["user"])
	}
}

func TestPolicies_SimulateWithSource_RejectsEmptySource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called on client-side rejection")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)
	_, err := c.Policies.SimulateWithSource(context.Background(), "a1", "", agentum.PolicySimulateInlineRequest{
		Action:   "http.get",
		Resource: "api.example.com",
	})
	if err == nil {
		t.Fatal("expected error for empty cedarSource")
	}
	if !strings.Contains(err.Error(), "non-empty") {
		t.Errorf("err message: %v", err)
	}
}

func TestPolicies_SimulateWithSource_RejectsEmptyAgentID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called on client-side rejection")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)
	_, err := c.Policies.SimulateWithSource(context.Background(), "", "permit(principal, action, resource);", agentum.PolicySimulateInlineRequest{
		Action:   "http.get",
		Resource: "api.example.com",
	})
	if err == nil {
		t.Fatal("expected error for empty agentID")
	}
}

func TestPolicies_SimulateWithSource_Surfaces400ParseError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"policy parse error: unexpected token"}`))
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)
	_, err := c.Policies.SimulateWithSource(
		context.Background(),
		"a1",
		"not cedar at all",
		agentum.PolicySimulateInlineRequest{
			Action:   "http.get",
			Resource: "api.example.com",
		},
	)
	if err == nil {
		t.Fatal("expected 400 error")
	}
	if !strings.Contains(err.Error(), "unexpected token") {
		t.Errorf("err message: %v", err)
	}
}

// ── Proposals (Sprint 2.1.5) ─────────────────────────────────────────────

func TestPolicies_ProposeProposal_CedarSource(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p-1",
			"tenant_id": "t-1",
			"agent_id": "a-1",
			"proposed_by": "ops@example.com",
			"proposed_at": "2026-04-19T12:00:00Z",
			"status": "pending",
			"author_mode": "manual"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.ProposeProposal(context.Background(), agentum.CreateProposalRequest{
		AgentID:     "a-1",
		CedarSource: "permit(principal, action, resource);",
		Note:        "tighten scope",
	})
	if err != nil {
		t.Fatalf("ProposeProposal: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: want POST got %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/proposals") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["agent_id"] != "a-1" {
		t.Errorf("body.agent_id: %v", gotBody["agent_id"])
	}
	if _, hasSpec := gotBody["declarative_spec"]; hasSpec {
		t.Error("declarative_spec should be omitted when cedar_source is set")
	}
	if res.Status != agentum.ProposalStatusPending {
		t.Errorf("status: %q", res.Status)
	}
	if res.AuthorMode != "manual" {
		t.Errorf("author_mode: %q", res.AuthorMode)
	}
}

func TestPolicies_ProposeProposal_RejectsBoth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("server should not be called")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ProposeProposal(context.Background(), agentum.CreateProposalRequest{
		AgentID:         "a-1",
		CedarSource:     "permit(principal, action, resource);",
		DeclarativeSpec: map[string]any{"agent_id": "a-1", "rules": []any{}},
	})
	if err == nil {
		t.Fatal("expected error when both set")
	}
	var aerr *agentum.AgentumError
	if !errors.As(err, &aerr) {
		t.Errorf("want AgentumError, got %T", err)
	}
}

func TestPolicies_ProposeProposal_RejectsNeither(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("server should not be called")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ProposeProposal(context.Background(), agentum.CreateProposalRequest{
		AgentID: "a-1",
	})
	if err == nil {
		t.Fatal("expected error when neither set")
	}
}

func TestPolicies_ListProposals_ForwardsFilters(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"proposals": [], "total": 0}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ListProposals(context.Background(), &agentum.ListProposalsQuery{
		Status:  agentum.ProposalStatusPending,
		AgentID: "a-1",
	})
	if err != nil {
		t.Fatalf("ListProposals: %v", err)
	}
	if !strings.Contains(gotQuery, "status=pending") || !strings.Contains(gotQuery, "agent_id=a-1") {
		t.Errorf("query: %s", gotQuery)
	}
}

func TestPolicies_GetProposal(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{
			"proposal_id": "p-1", "tenant_id": "t-1", "agent_id": "a-1",
			"proposed_by": "ops@example.com", "proposed_at": "",
			"status": "pending"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	rec, err := c.Policies.GetProposal(context.Background(), "p-1")
	if err != nil {
		t.Fatalf("GetProposal: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/policies/proposals/p-1") {
		t.Errorf("path: %s", gotPath)
	}
	if rec.ProposalID != "p-1" {
		t.Errorf("ProposalID: %q", rec.ProposalID)
	}
}

func TestPolicies_ApproveProposal_WithNote(t *testing.T) {
	var (
		gotPath string
		gotBody map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p-1", "status": "approved",
			"reviewed_by": "admin@example.com", "reviewed_at": "",
			"applied_path": "/var/agentum/policies/a-1.cedar"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.ApproveProposal(context.Background(), "p-1", &agentum.ReviewProposalRequest{
		ReviewerNote: "LGTM",
	})
	if err != nil {
		t.Fatalf("ApproveProposal: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/policies/proposals/p-1/approve") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["reviewer_note"] != "LGTM" {
		t.Errorf("reviewer_note: %v", gotBody["reviewer_note"])
	}
	if res.Status != agentum.ProposalStatusApproved {
		t.Errorf("status: %q", res.Status)
	}
	if !strings.Contains(res.AppliedPath, "a-1.cedar") {
		t.Errorf("applied_path: %q", res.AppliedPath)
	}
}

func TestPolicies_ApproveProposal_NilBody(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = w.Write([]byte(`{
			"proposal_id": "p-1", "status": "approved",
			"reviewed_by": "admin@example.com", "reviewed_at": "",
			"applied_path": "/a-1.cedar"
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ApproveProposal(context.Background(), "p-1", nil)
	if err != nil {
		t.Fatalf("ApproveProposal(nil): %v", err)
	}
	if _, ok := gotBody["reviewer_note"]; ok {
		t.Error("reviewer_note should be omitted when empty")
	}
}

func TestPolicies_ApproveProposal_SelfApprovalSurfacesPermission(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"proposer cannot approve their own policy proposal"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.ApproveProposal(context.Background(), "p-1", nil)
	if err == nil {
		t.Fatal("expected permission error")
	}
	var perr *agentum.AgentumPermissionError
	if !errors.As(err, &perr) {
		t.Errorf("want AgentumPermissionError, got %T", err)
	}
}

func TestPolicies_RejectProposal(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{
			"proposal_id": "p-1", "status": "rejected",
			"reviewed_by": "admin@example.com", "reviewed_at": ""
		}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.RejectProposal(context.Background(), "p-1", &agentum.ReviewProposalRequest{
		ReviewerNote: "scope too broad",
	})
	if err != nil {
		t.Fatalf("RejectProposal: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/policies/proposals/p-1/reject") {
		t.Errorf("path: %s", gotPath)
	}
	if res.Status != agentum.ProposalStatusRejected {
		t.Errorf("status: %q", res.Status)
	}
}

func TestPolicies_WithdrawProposal(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			_ = json.Unmarshal(b, &gotBody)
		}
		_, _ = w.Write([]byte(`{"proposal_id": "p-1", "status": "withdrawn"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.WithdrawProposal(context.Background(), "p-1")
	if err != nil {
		t.Fatalf("WithdrawProposal: %v", err)
	}
	if gotMethod != "POST" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/policies/proposals/p-1/withdraw") {
		t.Errorf("path: %s", gotPath)
	}
	if len(gotBody) != 0 {
		t.Errorf("body: want empty, got %v", gotBody)
	}
	if res.Status != agentum.ProposalStatusWithdrawn {
		t.Errorf("status: %q", res.Status)
	}
}

func TestPolicies_GetProposal_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"policy_proposal not found: zz"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Policies.GetProposal(context.Background(), "zz")
	if err == nil {
		t.Fatal("expected error")
	}
	var nferr *agentum.AgentumNotFoundError
	if !errors.As(err, &nferr) {
		t.Errorf("want AgentumNotFoundError, got %T", err)
	}
}

