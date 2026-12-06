package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentum/agentum-go/agentum"
	"github.com/agentum/agentum-go/agentum/admin"
)

// Bootstrap rejects an empty spec client-side (Agent.Name is required).
// Keeps the AgentumError return contract so callers can type-switch.
func TestAdmin_BootstrapRejectsEmptySpec(t *testing.T) {
	c := admin.NewAdminClient(admin.Config{BaseURL: "http://nowhere.invalid", Retries: 0, Timeout: time.Second})
	_, err := c.Bootstrap(context.Background(), admin.BootstrapSpec{})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "Agent.Name") {
		t.Errorf("message should mention the missing field: %q", err)
	}
	if _, ok := err.(*agentum.AgentumError); !ok {
		t.Errorf("expected *AgentumError, got %T", err)
	}
}

// Bootstrap sends snake_case to POST /admin/bootstrap and decodes the
// response into typed Go structs.
func TestAdmin_BootstrapRoundTrip(t *testing.T) {
	var sent map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/admin/bootstrap" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method: %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"agent": {"agent_id": "a-uuid", "name": "bot", "created": true},
			"mcp_servers": [{"server_id": "s1", "name": "mcp-a", "created": true}],
			"grants": [{"mcp_server_name": "mcp-a", "server_id": "s1", "allowed_tools": ["*"], "created": true}],
			"policy": {"policy_id": "a-uuid", "applied": true, "rule_count": 1},
			"api_keys": [{"id": "k1", "label": "ci", "role": "operator", "agent_scope": "a-uuid", "created": true, "plaintext_key": "ak_deadbeef"}]
		}`))
	}))
	defer ts.Close()

	c := admin.NewAdminClient(admin.Config{BaseURL: ts.URL, Retries: 0, Timeout: time.Second})
	spec := admin.BootstrapSpec{
		Agent: admin.BootstrapAgentSpec{
			Name:          "bot",
			OwnerEmail:    "o@x.com",
			Purpose:       "p",
			Framework:     "custom",
			DeclaredTools: []string{"greet"},
		},
		MCPServers: []admin.BootstrapMcpServer{
			{
				Name: "mcp-a",
				URL:  "https://mcp-a.example.com",
				Auth: &admin.BootstrapMcpAuth{Type: "bearer", Token: "t", HeaderName: "Authorization"},
			},
		},
		Grants: []admin.BootstrapGrant{
			{MCPServerName: "mcp-a", AllowedTools: []string{"*"}},
		},
		APIKeys: []admin.BootstrapAPIKey{
			{Role: "operator", Label: "ci", AgentScope: "__SELF__"},
		},
	}
	res, err := c.Bootstrap(context.Background(), spec)
	if err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}

	// Wire shape — the server sees snake_case.
	agent := sent["agent"].(map[string]any)
	if agent["owner_email"] != "o@x.com" {
		t.Errorf("agent.owner_email not mapped: %v", agent["owner_email"])
	}
	if agent["declared_tools"].([]any)[0] != "greet" {
		t.Errorf("declared_tools not mapped: %v", agent["declared_tools"])
	}
	mcp0 := sent["mcp_servers"].([]any)[0].(map[string]any)
	if mcp0["auth"].(map[string]any)["header_name"] != "Authorization" {
		t.Errorf("auth.header_name not mapped: %v", mcp0["auth"])
	}
	keys0 := sent["api_keys"].([]any)[0].(map[string]any)
	if keys0["agent_scope"] != "__SELF__" {
		t.Errorf("api_keys.agent_scope not mapped: %v", keys0["agent_scope"])
	}

	// Response decoded.
	if res.Agent.AgentID != "a-uuid" || !res.Agent.Created {
		t.Errorf("Agent result wrong: %+v", res.Agent)
	}
	if len(res.MCPServers) != 1 || res.MCPServers[0].ServerID != "s1" {
		t.Errorf("MCPServers wrong: %+v", res.MCPServers)
	}
	if res.Policy == nil || res.Policy.RuleCount != 1 {
		t.Errorf("Policy wrong: %+v", res.Policy)
	}
	if len(res.APIKeys) != 1 || res.APIKeys[0].PlaintextKey != "ak_deadbeef" {
		t.Errorf("APIKeys wrong: %+v", res.APIKeys)
	}
}

// Bootstrap rerun with created:false must NOT include a plaintext key.
func TestAdmin_BootstrapRerunOmitsPlaintext(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"agent": {"agent_id": "a-uuid", "name": "bot", "created": false},
			"mcp_servers": [],
			"grants": [],
			"api_keys": [{"id": "k1", "label": "ci", "role": "operator", "created": false}]
		}`))
	}))
	defer ts.Close()

	c := admin.NewAdminClient(admin.Config{BaseURL: ts.URL, Retries: 0, Timeout: time.Second})
	res, err := c.Bootstrap(context.Background(), admin.BootstrapSpec{
		Agent: admin.BootstrapAgentSpec{Name: "bot", OwnerEmail: "o@x.com", Purpose: "p", Framework: "custom"},
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if res.Agent.Created {
		t.Error("expected Agent.Created=false on rerun")
	}
	if res.APIKeys[0].PlaintextKey != "" {
		t.Errorf("expected empty PlaintextKey on created=false, got %q", res.APIKeys[0].PlaintextKey)
	}
}

func TestAdmin_CloseIsNoOp(t *testing.T) {
	c := admin.NewAdminClient(admin.Config{BaseURL: "http://x"})
	if err := c.Close(); err != nil {
		t.Errorf("Close should be no-op, got %v", err)
	}
	// Second Close is also fine.
	if err := c.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestAdmin_SubAPIsNonNil(t *testing.T) {
	c := admin.NewAdminClient(admin.Config{BaseURL: "http://x"})
	if c.Agents == nil || c.Policies == nil || c.Mcp == nil || c.APIKeys == nil {
		t.Errorf("sub-APIs should be populated: %+v", c)
	}
}
