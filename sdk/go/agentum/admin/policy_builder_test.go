package admin_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum/admin"
)

func TestPolicyBuilder_ReturnedFromPoliciesBuilder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called at factory time")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	b := c.Policies.Builder("agent-1")
	if b == nil {
		t.Fatal("Builder returned nil")
	}
	if b.RuleCount() != 0 {
		t.Errorf("new builder: RuleCount = %d, want 0", b.RuleCount())
	}
}

func TestPolicyBuilder_PermitForbidHTTPWireShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	b := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{
			Method:   "GET",
			Host:     "api.example.com",
			PathLike: "/orders/*",
		}).
		ForbidHTTP(admin.HTTPRuleInput{
			Method: "DELETE",
			Host:   "api.example.com",
		})

	if b.RuleCount() != 2 {
		t.Fatalf("RuleCount = %d, want 2", b.RuleCount())
	}
	spec, err := b.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if spec.AgentID != "agent-1" {
		t.Errorf("AgentID = %q", spec.AgentID)
	}
	if len(spec.Rules) != 2 {
		t.Fatalf("Rules len = %d", len(spec.Rules))
	}
	// Confirm wire shape via JSON round-trip.
	bytes, _ := json.Marshal(spec)
	var raw map[string]any
	_ = json.Unmarshal(bytes, &raw)
	rules := raw["rules"].([]any)
	r0 := rules[0].(map[string]any)
	if r0["kind"] != "http" || r0["permit"] != true ||
		r0["method"] != "GET" || r0["path_like"] != "/orders/*" {
		t.Errorf("rule[0] wire: %+v", r0)
	}
	r1 := rules[1].(map[string]any)
	if r1["kind"] != "http" || r1["permit"] != false || r1["method"] != "DELETE" {
		t.Errorf("rule[1] wire: %+v", r1)
	}
}

func TestPolicyBuilder_PermitForbidMCPWireShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	spec, err := c.Policies.Builder("agent-1").
		PermitMCP(admin.MCPRuleInput{Server: "jira", Tool: "create_issue"}).
		ForbidMCP(admin.MCPRuleInput{Server: "github", Tool: "create_issue"}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	bytes, _ := json.Marshal(spec)
	var raw map[string]any
	_ = json.Unmarshal(bytes, &raw)
	rules := raw["rules"].([]any)
	r0 := rules[0].(map[string]any)
	if r0["kind"] != "mcp_tool" || r0["permit"] != true ||
		r0["server"] != "jira" || r0["tool"] != "create_issue" {
		t.Errorf("rule[0] wire: %+v", r0)
	}
	r1 := rules[1].(map[string]any)
	if r1["kind"] != "mcp_tool" || r1["permit"] != false || r1["server"] != "github" {
		t.Errorf("rule[1] wire: %+v", r1)
	}
}

func TestPolicyBuilder_WhenUserVariantsEmitInternalTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{
			Method:   "GET",
			Host:     "api.example.com",
			WhenUser: admin.UserEmailLike("*@example.com"),
		}).
		PermitHTTP(admin.HTTPRuleInput{
			Method:   "POST",
			Host:     "api.example.com",
			WhenUser: admin.UserAttributeEquals("role", "admin"),
		}).
		PermitMCP(admin.MCPRuleInput{
			Server:   "gmail",
			Tool:     "send",
			WhenUser: admin.UserTrustEquals("service"),
		}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	bytes, _ := json.Marshal(spec)
	var raw map[string]any
	_ = json.Unmarshal(bytes, &raw)
	rules := raw["rules"].([]any)

	wu0 := rules[0].(map[string]any)["when_user"].(map[string]any)
	if wu0["kind"] != "email_like" || wu0["pattern"] != "*@example.com" {
		t.Errorf("wu[0]: %+v", wu0)
	}
	wu1 := rules[1].(map[string]any)["when_user"].(map[string]any)
	if wu1["kind"] != "attribute_equals" || wu1["key"] != "role" || wu1["value"] != "admin" {
		t.Errorf("wu[1]: %+v", wu1)
	}
	wu2 := rules[2].(map[string]any)["when_user"].(map[string]any)
	if wu2["kind"] != "trust_equals" || wu2["trust"] != "service" {
		t.Errorf("wu[2]: %+v", wu2)
	}
}

func TestPolicyBuilder_InvalidMethodAggregatedInBuildAndApply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("Apply should short-circuit on validation error")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	b := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "FETCH", Host: "api.example.com"})
	_, err := b.Build()
	if err == nil {
		t.Fatal("Build should surface the invalid method error")
	}
	if !strings.Contains(err.Error(), "FETCH") {
		t.Errorf("error: %v", err)
	}
	_, err = b.Apply(context.Background())
	if err == nil {
		t.Fatal("Apply should short-circuit and return the same error")
	}
}

func TestPolicyBuilder_RejectsEmptyHostAndTool(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	// Server is optional since Task 1.4.4 — missing server must NOT raise.
	// Host (http) and tool (mcp) remain required.
	_, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: ""}).
		PermitMCP(admin.MCPRuleInput{Server: "y", Tool: ""}).
		Build()
	if err == nil {
		t.Fatal("expected aggregated validation errors")
	}
	msg := err.Error()
	for _, want := range []string{"host is required", "tool is required"} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected %q in error; got: %v", want, err)
		}
	}
}

// Task 1.4.4 — G23: omit Server to match ANY registered MCP server. The
// wire shape must elide the field rather than send "".
func TestPolicyBuilder_MCPServerOptional(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	spec, err := c.Policies.Builder("agent-1").
		ForbidMCP(admin.MCPRuleInput{Tool: "nuke_production"}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	bytes, _ := json.Marshal(spec)
	var raw map[string]any
	_ = json.Unmarshal(bytes, &raw)
	rules := raw["rules"].([]any)
	r0 := rules[0].(map[string]any)
	if r0["kind"] != "mcp_tool" || r0["permit"] != false ||
		r0["tool"] != "nuke_production" {
		t.Errorf("rule[0] wire: %+v", r0)
	}
	if _, present := r0["server"]; present {
		t.Errorf("server field must be omitted when not provided, got: %+v", r0)
	}
}

func TestPolicyBuilder_ResetClearsRulesAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	b := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "api.example.com"}).
		PermitHTTP(admin.HTTPRuleInput{Method: "BAD", Host: "api.example.com"})
	b.Reset()
	if b.RuleCount() != 0 {
		t.Errorf("Reset did not clear rules (%d)", b.RuleCount())
	}
	spec, err := b.Build()
	if err != nil {
		t.Fatalf("Build after reset: %v", err)
	}
	if len(spec.Rules) != 0 {
		t.Errorf("Rules after reset: %d", len(spec.Rules))
	}
}

func TestPolicyBuilder_ApplyPostsAndDecodes(t *testing.T) {
	var (
		gotPath string
		gotBody map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		_, _ = w.Write([]byte(`{"compiled_cedar":"permit(principal, action, resource);","applied_at":"2026-04-18T12:00:00Z","policy_id":"agent-1"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	res, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "api.example.com", PathLike: "/x"}).
		ForbidHTTP(admin.HTTPRuleInput{Method: "DELETE", Host: "api.example.com"}).
		Apply(context.Background())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/policies/declarative/agent-1") {
		t.Errorf("path: %s", gotPath)
	}
	if gotBody["agent_id"] != "agent-1" {
		t.Errorf("agent_id: %v", gotBody["agent_id"])
	}
	rules, _ := gotBody["rules"].([]any)
	if len(rules) != 2 {
		t.Errorf("rules len: %d", len(rules))
	}
	if res.PolicyID != "agent-1" || res.AppliedAt != "2026-04-18T12:00:00Z" {
		t.Errorf("response: %+v", res)
	}
}

// ── Task 1.4.6 — action wildcards + RBAC role shortcuts ─────────────────────

func TestPolicyBuilder_MethodWildcard_StaysOnWire_G30(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("network should not be hit for build()-only test")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "*", Host: "api.example.com"}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rule, ok := spec.Rules[0].(admin.DeclarativeHTTPRule)
	if !ok {
		t.Fatalf("expected HTTP rule, got %T", spec.Rules[0])
	}
	if rule.Method != "*" {
		t.Errorf("method: got %q want %q", rule.Method, "*")
	}
}

func TestPolicyBuilder_MethodWildcard_SerialisesAsStar_G30(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("network should not be hit")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "*", Host: "api.example.com"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(data), `"method":"*"`) {
		t.Errorf("expected wire `\"method\":\"*\"`; got %s", string(data))
	}
}

func TestPolicyBuilder_PermitAny_ForbidAny_EmitAllActionsRules_G30(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitAny(admin.AllActionsRuleInput{
			WhenUser: admin.UserAttributeEquals("role", "admin"),
		}).
		ForbidAny(admin.AllActionsRuleInput{
			WhenUser: admin.UserTrustEquals("trusted"),
		}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(spec.Rules) != 2 {
		t.Fatalf("rules len: %d", len(spec.Rules))
	}
	p, ok := spec.Rules[0].(admin.DeclarativeAllActionsRule)
	if !ok || !p.Permit || p.Kind != "all_actions" {
		t.Errorf("rule 0: %+v", spec.Rules[0])
	}
	f, ok := spec.Rules[1].(admin.DeclarativeAllActionsRule)
	if !ok || f.Permit || f.Kind != "all_actions" {
		t.Errorf("rule 1: %+v", spec.Rules[1])
	}
}

func TestPolicyBuilder_PermitAny_WithZeroInput_EmitsUnconditionalRule(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitAny(admin.AllActionsRuleInput{}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	r := spec.Rules[0].(admin.DeclarativeAllActionsRule)
	if !r.Permit || r.Kind != "all_actions" {
		t.Errorf("want kind=all_actions permit=true; got %+v", r)
	}
	if r.WhenUser != nil {
		t.Errorf("want nil WhenUser; got %#v", r.WhenUser)
	}
}

func TestPolicyBuilder_Role_AccumulatesIntoSpecRoles_G31(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		Role("admin", admin.RoleInput{Allow: admin.RolePatternAll()}).
		Role("developer", admin.RoleInput{
			Allow: admin.RolePatternPatterns(
				"http.get:*/*",
				"http.post:api.codeforge.io/api/repos/*/files",
			),
			Deny: admin.RolePatternPatterns(
				"http.post:api.codeforge.io/api/repos/*/prs/*/merge",
			),
		}).
		Role("viewer", admin.RoleInput{
			Allow: admin.RolePatternPatterns("http.get:*/*"),
		}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(spec.Roles) != 3 {
		t.Fatalf("roles len: %d", len(spec.Roles))
	}
	if !spec.Roles["admin"].Allow.All {
		t.Errorf("admin.Allow.All = false")
	}
	if got := spec.Roles["developer"].Allow.Patterns; len(got) != 2 {
		t.Errorf("developer.Allow.Patterns len: %d", len(got))
	}
	if got := spec.Roles["developer"].Deny.Patterns; len(got) != 1 {
		t.Errorf("developer.Deny.Patterns len: %d", len(got))
	}
}

func TestPolicyBuilder_Role_SameNameReplaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		Role("admin", admin.RoleInput{Allow: admin.RolePatternPatterns("http.get:a.example.com")}).
		Role("admin", admin.RoleInput{Allow: admin.RolePatternAll()}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Roles["admin"].Allow.All {
		t.Errorf("expected second Role() call to replace, got Patterns=%v", spec.Roles["admin"].Allow.Patterns)
	}
}

func TestPolicyBuilder_Role_RejectsEmptyName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	for _, name := range []string{"", "   "} {
		_, err := c.Policies.Builder("agent-1").
			Role(name, admin.RoleInput{Allow: admin.RolePatternAll()}).
			Build()
		if err == nil {
			t.Errorf("expected error for role name %q", name)
		}
	}
}

func TestPolicyBuilder_UserRoleField_SetsAndValidatesG31(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		Role("ops", admin.RoleInput{Allow: admin.RolePatternAll()}).
		UserRoleField("group").
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if spec.UserRoleField != "group" {
		t.Errorf("UserRoleField: got %q want %q", spec.UserRoleField, "group")
	}

	// Empty rejected.
	_, err = c.Policies.Builder("agent-1").UserRoleField("").Build()
	if err == nil {
		t.Errorf("expected error for empty UserRoleField")
	}
}

func TestPolicyBuilder_Reset_ClearsRulesRolesAndUserRoleField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	b := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "api.example.com"}).
		Role("admin", admin.RoleInput{Allow: admin.RolePatternAll()}).
		UserRoleField("group")
	if b.RuleCount() != 1 || b.RoleCount() != 1 {
		t.Fatalf("pre-reset: RuleCount=%d RoleCount=%d", b.RuleCount(), b.RoleCount())
	}
	b.Reset()
	if b.RuleCount() != 0 || b.RoleCount() != 0 {
		t.Errorf("post-reset: RuleCount=%d RoleCount=%d", b.RuleCount(), b.RoleCount())
	}
	spec, _ := b.Build()
	if len(spec.Rules) != 0 {
		t.Errorf("reset did not clear rules")
	}
	if len(spec.Roles) != 0 {
		t.Errorf("reset did not clear roles")
	}
	if spec.UserRoleField != "" {
		t.Errorf("reset did not clear UserRoleField")
	}
}

func TestPolicyBuilder_Build_OmitsRolesAndFieldWhenUnused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, _ := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "api.example.com"}).
		Build()
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(data)
	if strings.Contains(s, `"roles"`) {
		t.Errorf("roles should be omitted when empty; got %s", s)
	}
	if strings.Contains(s, `"user_role_field"`) {
		t.Errorf("user_role_field should be omitted when empty; got %s", s)
	}
}

// DoD scenario: CodeForge 3 roles. The wire shape that leaves the Go
// builder is byte-for-byte identical to what the Rust compiler consumes
// in crates/agentum-policy-dsl/tests/round_trip.rs::
// codeforge_dsl_matches_reference.
func TestPolicyBuilder_CodeForgeThreeRoleDoD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-codeforge").
		Role("admin", admin.RoleInput{Allow: admin.RolePatternAll()}).
		Role("developer", admin.RoleInput{
			Allow: admin.RolePatternPatterns(
				"http.get:*/*",
				"http.post:api.codeforge.io/api/repos/*/files",
			),
			Deny: admin.RolePatternPatterns(
				"http.post:api.codeforge.io/api/repos/*/prs/*/merge",
			),
		}).
		Role("viewer", admin.RoleInput{
			Allow: admin.RolePatternPatterns("http.get:*/*"),
		}).
		UserRoleField("role").
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(spec.Roles) != 3 {
		t.Fatalf("roles len: %d", len(spec.Roles))
	}
	if spec.UserRoleField != "role" {
		t.Errorf("UserRoleField: %q", spec.UserRoleField)
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	roles, ok := got["roles"].(map[string]any)
	if !ok {
		t.Fatalf("roles not an object: %T", got["roles"])
	}
	adminDef := roles["admin"].(map[string]any)
	if adminDef["allow"] != "*" {
		t.Errorf("admin.allow: got %v want %q", adminDef["allow"], "*")
	}
	devDef := roles["developer"].(map[string]any)
	allowList, _ := devDef["allow"].([]any)
	if len(allowList) != 2 {
		t.Errorf("developer.allow list len: %d", len(allowList))
	}
}

func TestDeclarativeRolePatternList_JSONRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		in   admin.DeclarativeRolePatternList
		want string
	}{
		{"wildcard", admin.DeclarativeRolePatternList{All: true}, `"*"`},
		{"nil patterns emit []", admin.DeclarativeRolePatternList{Patterns: nil}, `[]`},
		{
			"pattern list",
			admin.DeclarativeRolePatternList{Patterns: []string{"http.get:*", "http.post:a.b"}},
			`["http.get:*","http.post:a.b"]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(data) != tc.want {
				t.Errorf("marshal: got %s want %s", data, tc.want)
			}
			var back admin.DeclarativeRolePatternList
			if err := json.Unmarshal(data, &back); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if back.All != tc.in.All {
				t.Errorf("round-trip All: got %v want %v", back.All, tc.in.All)
			}
		})
	}
}

func TestDeclarativeRolePatternList_UnmarshalRejectsBadString(t *testing.T) {
	var p admin.DeclarativeRolePatternList
	if err := json.Unmarshal([]byte(`"**"`), &p); err == nil {
		t.Errorf("unmarshaling \"**\" should fail")
	}
	if err := json.Unmarshal([]byte(`"anything"`), &p); err == nil {
		t.Errorf("unmarshaling \"anything\" should fail")
	}
	if err := json.Unmarshal([]byte(`"*"`), &p); err != nil {
		t.Errorf("unmarshaling \"*\" should succeed: %v", err)
	}
	if err := json.Unmarshal([]byte(`["http.get:*"]`), &p); err != nil {
		t.Errorf("unmarshaling []string should succeed: %v", err)
	}
}

// ── Task 1.4.8 — G38: WhenContext (request body fields) ───────────────────

func TestPolicyBuilder_WhenContextFieldGreaterThan_AttachesToHTTPRule(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called for Build-only test")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{
			Method:      "POST",
			Host:        "claims.example.com",
			WhenUser:    admin.UserTrustEquals("verified"),
			WhenContext: admin.ContextFieldGreaterThan("amount", 10000),
		}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rule, ok := spec.Rules[0].(admin.DeclarativeHTTPRule)
	if !ok {
		t.Fatalf("want HTTPRule, got %T", spec.Rules[0])
	}
	gt, ok := rule.WhenContext.(admin.DeclarativeFieldGreaterThan)
	if !ok {
		t.Fatalf("want FieldGreaterThan, got %T", rule.WhenContext)
	}
	if gt.Field != "amount" || gt.Value != 10000 || gt.Kind != "field_greater_than" {
		t.Errorf("unexpected shape: %+v", gt)
	}
}

func TestPolicyBuilder_WhenContext_AllFourVariantsRoundTripJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called for Build-only test")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "a.example.com",
			WhenContext: admin.ContextFieldEquals("claim_type", "life")}).
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "b.example.com",
			WhenContext: admin.ContextFieldNotEquals("region", "sanctioned")}).
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "c.example.com",
			WhenContext: admin.ContextFieldGreaterThan("amount", 100)}).
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "d.example.com",
			WhenContext: admin.ContextFieldLessThan("delta", -500)}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	// Assert the wire-shape emits the `kind` discriminant for each variant
	// and preserves integer values for the numeric ones.
	for _, needle := range []string{
		`"kind":"field_equals"`, `"field":"claim_type"`, `"value":"life"`,
		`"kind":"field_not_equals"`, `"value":"sanctioned"`,
		`"kind":"field_greater_than"`, `"value":100`,
		`"kind":"field_less_than"`, `"value":-500`,
	} {
		if !strings.Contains(string(data), needle) {
			t.Errorf("wire shape missing %q\nJSON: %s", needle, data)
		}
	}
}

func TestPolicyBuilder_WhenContextOnMCPAndAllActions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called for Build-only test")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		ForbidMCP(admin.MCPRuleInput{
			Tool:        "transfer_funds",
			WhenContext: admin.ContextFieldGreaterThan("amount_usd", 100000),
		}).
		PermitAny(admin.AllActionsRuleInput{
			WhenUser:    admin.UserAttributeEquals("role", "junior"),
			WhenContext: admin.ContextFieldLessThan("amount", 1000),
		}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	mcp, ok := spec.Rules[0].(admin.DeclarativeMCPToolRule)
	if !ok {
		t.Fatalf("want MCP rule, got %T", spec.Rules[0])
	}
	if _, ok := mcp.WhenContext.(admin.DeclarativeFieldGreaterThan); !ok {
		t.Errorf("MCP rule WhenContext wrong type: %T", mcp.WhenContext)
	}
	if mcp.Permit {
		t.Errorf("MCP rule should be forbid")
	}
	all, ok := spec.Rules[1].(admin.DeclarativeAllActionsRule)
	if !ok {
		t.Fatalf("want AllActionsRule, got %T", spec.Rules[1])
	}
	lt, ok := all.WhenContext.(admin.DeclarativeFieldLessThan)
	if !ok {
		t.Fatalf("AllActions WhenContext wrong type: %T", all.WhenContext)
	}
	if lt.Field != "amount" || lt.Value != 1000 {
		t.Errorf("unexpected AllActions WhenContext: %+v", lt)
	}
}

func TestPolicyBuilder_WhenContext_OmittedElidesKeyFromWire(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called for Build-only test")
	}))
	defer srv.Close()
	c := newAdminForTest(t, srv)

	spec, err := c.Policies.Builder("agent-1").
		PermitHTTP(admin.HTTPRuleInput{Method: "GET", Host: "api.example.com"}).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(data), "when_context") {
		t.Errorf("omitted WhenContext should not appear on wire, got: %s", data)
	}
}
