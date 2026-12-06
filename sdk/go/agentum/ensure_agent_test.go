package agentum

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

// captureServer captures the last request body and headers for assertions.
type captureServer struct {
	server      *httptest.Server
	lastBody    []byte
	lastHeaders http.Header
	lastPath    string
	lastMethod  string
}

func newCaptureServer(t *testing.T, status int, respBody string) *captureServer {
	t.Helper()
	cs := &captureServer{}
	cs.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cs.lastBody = body
		cs.lastHeaders = r.Header.Clone()
		cs.lastPath = r.URL.Path
		cs.lastMethod = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(cs.server.Close)
	return cs
}

func TestEnsureAgent_Created201(t *testing.T) {
	cs := newCaptureServer(t, http.StatusCreated, `{
		"agent_id": "agt_abc123",
		"tenant_id": "tnt_xyz",
		"created": true,
		"default_policy_applied": true,
		"declared_tools_synced": true,
		"capabilities_synced": false,
		"mcp_servers_synced": false
	}`)

	res, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL,
		APIKey:  "ak_test",
		Name:    "go-agent",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.AgentID != "agt_abc123" {
		t.Errorf("AgentID = %q, want agt_abc123", res.AgentID)
	}
	if !res.Created {
		t.Errorf("Created = false, want true on 201")
	}
	if !res.DefaultPolicyApplied {
		t.Errorf("DefaultPolicyApplied = false, want true")
	}
	if cs.lastMethod != http.MethodPost {
		t.Errorf("method = %s, want POST", cs.lastMethod)
	}
	if cs.lastPath != "/api/v1/sdk/register" {
		t.Errorf("path = %s, want /api/v1/sdk/register", cs.lastPath)
	}
	if got := cs.lastHeaders.Get("X-Api-Key"); got != "ak_test" {
		t.Errorf("X-Api-Key = %q, want ak_test", got)
	}
	if got := cs.lastHeaders.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
}

func TestEnsureAgent_Existing200(t *testing.T) {
	cs := newCaptureServer(t, http.StatusOK, `{
		"agent_id": "agt_abc123",
		"tenant_id": "tnt_xyz",
		"created": false,
		"default_policy_applied": false,
		"declared_tools_synced": false,
		"capabilities_synced": false,
		"mcp_servers_synced": false
	}`)

	res, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL,
		APIKey:  "ak_test",
		Name:    "go-agent",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Created {
		t.Errorf("Created = true, want false on 200")
	}
}

func TestEnsureAgent_ServerError(t *testing.T) {
	cs := newCaptureServer(t, http.StatusInternalServerError, `{"error":"boom"}`)
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL,
		APIKey:  "ak_test",
		Name:    "go-agent",
	})
	if err == nil {
		t.Fatal("expected error on 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error %q does not include status 500", err.Error())
	}
}

func TestEnsureAgent_EmptyName(t *testing.T) {
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: "http://example.invalid",
		APIKey:  "ak_test",
		Name:    "   ",
	})
	if err == nil {
		t.Fatal("expected error for empty name")
	}
	if !strings.Contains(err.Error(), "name required") {
		t.Errorf("error %q does not include 'name required'", err.Error())
	}
}

func TestEnsureAgent_EmptyBaseURL(t *testing.T) {
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: "",
		APIKey:  "ak_test",
		Name:    "go-agent",
	})
	if err == nil || !strings.Contains(err.Error(), "base_url required") {
		t.Fatalf("expected base_url required, got %v", err)
	}
}

func TestEnsureAgent_EmptyAPIKey(t *testing.T) {
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: "http://example.invalid",
		APIKey:  "",
		Name:    "go-agent",
	})
	if err == nil || !strings.Contains(err.Error(), "api_key required") {
		t.Fatalf("expected api_key required, got %v", err)
	}
}

func TestEnsureAgent_RequestBodyWireFormat(t *testing.T) {
	cs := newCaptureServer(t, http.StatusCreated, `{
		"agent_id":"a","tenant_id":"t","created":true,
		"default_policy_applied":true,"declared_tools_synced":true,
		"capabilities_synced":true,"mcp_servers_synced":true
	}`)

	caps := &AgentCapabilities{
		WebSearch:   boolPtr(true),
		ExecuteCode: boolPtr(false),
		Memory:      boolPtr(true),
	}
	mcps := []AgentMCPServer{
		{
			ServerName: "github",
			Transport:  "http",
			Upstream:   "https://mcp.github.com",
			Tools:      []string{"list_repos", "create_issue"},
		},
	}

	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL:         cs.server.URL,
		APIKey:          "ak_test",
		Name:            "wire-agent",
		Framework:       "langgraph",
		Purpose:         "wire test",
		DeclaredTools:   []string{"search_web", " send_email ", ""},
		DataClasses:     []string{"PII", "PHI"},
		OwnerEmail:      "owner@example.com",
		Capabilities:    caps,
		MCPServers:      mcps,
		SharedUserModel: true,
		DefaultPolicy:   boolPtr(false),
	})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}

	// Decode the captured body as a generic map for shape assertions.
	var body map[string]any
	if err := json.Unmarshal(cs.lastBody, &body); err != nil {
		t.Fatalf("captured body is not JSON: %v\nbody=%s", err, cs.lastBody)
	}

	if body["name"] != "wire-agent" {
		t.Errorf("name = %v, want wire-agent", body["name"])
	}
	if body["framework"] != "langgraph" {
		t.Errorf("framework = %v, want langgraph", body["framework"])
	}
	if body["purpose"] != "wire test" {
		t.Errorf("purpose = %v, want wire test", body["purpose"])
	}
	if body["shared_user_model"] != true {
		t.Errorf("shared_user_model = %v, want true", body["shared_user_model"])
	}
	if body["default_policy"] != false {
		t.Errorf("default_policy = %v, want false", body["default_policy"])
	}
	if body["owner_email"] != "owner@example.com" {
		t.Errorf("owner_email = %v", body["owner_email"])
	}

	dt, ok := body["declared_tools"].([]any)
	if !ok {
		t.Fatalf("declared_tools missing or wrong type: %v", body["declared_tools"])
	}
	if len(dt) != 2 || dt[0] != "search_web" || dt[1] != "send_email" {
		t.Errorf("declared_tools = %v, want [search_web send_email] (trimmed, no empties)", dt)
	}

	dc, ok := body["data_classes"].([]any)
	if !ok || len(dc) != 2 {
		t.Errorf("data_classes = %v, want 2 entries", body["data_classes"])
	}

	capsBody, ok := body["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities missing: %v", body["capabilities"])
	}
	if capsBody["web_search"] != true {
		t.Errorf("capabilities.web_search = %v, want true", capsBody["web_search"])
	}
	if capsBody["execute_code"] != false {
		t.Errorf("capabilities.execute_code = %v, want false", capsBody["execute_code"])
	}
	if capsBody["memory"] != true {
		t.Errorf("capabilities.memory = %v, want true", capsBody["memory"])
	}
	if _, present := capsBody["file_search"]; present {
		t.Errorf("capabilities.file_search should be omitted when nil")
	}
	if _, present := capsBody["ocr"]; present {
		t.Errorf("capabilities.ocr should be omitted when nil")
	}

	mcpBody, ok := body["mcp_servers"].([]any)
	if !ok || len(mcpBody) != 1 {
		t.Fatalf("mcp_servers = %v, want 1 entry", body["mcp_servers"])
	}
	first, _ := mcpBody[0].(map[string]any)
	if first["server_name"] != "github" {
		t.Errorf("mcp_servers[0].server_name = %v", first["server_name"])
	}
	if first["transport"] != "http" {
		t.Errorf("mcp_servers[0].transport = %v", first["transport"])
	}
	if first["upstream"] != "https://mcp.github.com" {
		t.Errorf("mcp_servers[0].upstream = %v", first["upstream"])
	}
	tools, _ := first["tools"].([]any)
	if len(tools) != 2 || tools[0] != "list_repos" || tools[1] != "create_issue" {
		t.Errorf("mcp_servers[0].tools = %v", tools)
	}
}

func TestEnsureAgent_OmitsUnsetOptionalFields(t *testing.T) {
	cs := newCaptureServer(t, http.StatusCreated, `{
		"agent_id":"a","tenant_id":"t","created":true,
		"default_policy_applied":true,"declared_tools_synced":false,
		"capabilities_synced":false,"mcp_servers_synced":false
	}`)
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL,
		APIKey:  "ak_test",
		Name:    "minimal",
	})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(cs.lastBody, &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	for _, k := range []string{"default_policy", "declared_tools", "data_classes", "owner_email", "capabilities", "mcp_servers"} {
		if _, present := body[k]; present {
			t.Errorf("field %q should be omitted when unset, got %v", k, body[k])
		}
	}
	// Required fields use defaults.
	if body["framework"] != "agentum-go-sdk" {
		t.Errorf("framework default = %v, want agentum-go-sdk", body["framework"])
	}
	if body["purpose"] != "Agentum SDK auto-registered agent" {
		t.Errorf("purpose default = %v", body["purpose"])
	}
	if body["shared_user_model"] != false {
		t.Errorf("shared_user_model default = %v, want false", body["shared_user_model"])
	}
}

func TestEnsureAgent_TrailingSlashBaseURL(t *testing.T) {
	cs := newCaptureServer(t, http.StatusCreated, `{
		"agent_id":"a","tenant_id":"t","created":true,
		"default_policy_applied":true,"declared_tools_synced":false,
		"capabilities_synced":false,"mcp_servers_synced":false
	}`)
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL + "/",
		APIKey:  "ak_test",
		Name:    "trail",
	})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if cs.lastPath != "/api/v1/sdk/register" {
		t.Errorf("path = %s, want /api/v1/sdk/register (trailing slash should be normalised)", cs.lastPath)
	}
}

func TestEnsureAgent_MalformedResponse(t *testing.T) {
	cs := newCaptureServer(t, http.StatusOK, `{"created": true}`)
	_, err := EnsureAgent(context.Background(), EnsureAgentOptions{
		BaseURL: cs.server.URL,
		APIKey:  "ak_test",
		Name:    "x",
	})
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected malformed error, got %v", err)
	}
}

func TestEnsureAgentFromEnv(t *testing.T) {
	cs := newCaptureServer(t, http.StatusCreated, `{
		"agent_id":"agt_env","tenant_id":"tnt","created":true,
		"default_policy_applied":true,"declared_tools_synced":true,
		"capabilities_synced":false,"mcp_servers_synced":false
	}`)
	t.Setenv("AGENTUM_BASE_URL", cs.server.URL)
	t.Setenv("AGENTUM_API_KEY", "ak_env")
	t.Setenv("AGENTUM_AGENT_NAME", "env-agent")
	t.Setenv("AGENTUM_AGENT_FRAMEWORK", "custom")
	t.Setenv("AGENTUM_DECLARED_TOOLS", "a, b ,,c")

	res, err := EnsureAgentFromEnv(context.Background())
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if res.AgentID != "agt_env" {
		t.Errorf("AgentID = %q", res.AgentID)
	}
	var body map[string]any
	if err := json.Unmarshal(cs.lastBody, &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	tools, _ := body["declared_tools"].([]any)
	if len(tools) != 3 || tools[0] != "a" || tools[1] != "b" || tools[2] != "c" {
		t.Errorf("declared_tools = %v, want [a b c]", tools)
	}
	if body["framework"] != "custom" {
		t.Errorf("framework = %v, want custom", body["framework"])
	}
}
