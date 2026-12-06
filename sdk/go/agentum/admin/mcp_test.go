package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentum/agentum-go/agentum/admin"
)

func TestMcp_RegisterServer(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		_, _ = w.Write([]byte(`{"server_id":"s1","name":"stripe","url":"https://mcp.stripe.com","auth_type":"bearer","status":"active","has_api_key":true,"created_at":"2026-04-18T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.Mcp.RegisterServer(context.Background(), admin.RegisterMcpServerRequest{
		Name: "stripe", URL: "https://mcp.stripe.com", AuthType: "bearer", APIKey: "sk-test-...",
	})
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}
	if resp.ServerID != "s1" {
		t.Errorf("ServerID: %q", resp.ServerID)
	}
	if !resp.HasAPIKey {
		t.Error("HasAPIKey should be true")
	}
	if gotPayload["api_key"] != "sk-test-..." {
		t.Errorf("api_key not forwarded: %v", gotPayload["api_key"])
	}
}

func TestMcp_UpdateServer(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"server_id":"s1","name":"new","url":"https://mcp.stripe.com","auth_type":"none","status":"active","has_api_key":false,"created_at":"2026-04-18T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.Mcp.UpdateServer(context.Background(), "s1", admin.UpdateMcpServerRequest{Name: "new"})
	if err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	if gotMethod != "PUT" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/mcp/servers/s1") {
		t.Errorf("path: %s", gotPath)
	}
	if resp.Name != "new" {
		t.Errorf("Name: %q", resp.Name)
	}
}

func TestMcp_DeleteServer(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Mcp.DeleteServer(context.Background(), "s1"); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	if gotMethod != "DELETE" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/mcp/servers/s1") {
		t.Errorf("path: %s", gotPath)
	}
}

func TestMcp_GrantAccess(t *testing.T) {
	var gotPath string
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		_, _ = w.Write([]byte(`{"server_id":"s1","agent_id":"a1","allowed_tools":["search","fetch"],"created_at":"2026-04-18T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	grant, err := c.Mcp.GrantAccess(context.Background(), "s1", "a1", []string{"search", "fetch"})
	if err != nil {
		t.Fatalf("GrantAccess: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/mcp/servers/s1/access") {
		t.Errorf("path: %s", gotPath)
	}
	if gotPayload["agent_id"] != "a1" {
		t.Errorf("agent_id: %v", gotPayload["agent_id"])
	}
	tools, ok := gotPayload["allowed_tools"].([]any)
	if !ok || len(tools) != 2 {
		t.Errorf("allowed_tools: %v", gotPayload["allowed_tools"])
	}
	if grant.ServerID != "s1" || grant.AgentID != "a1" {
		t.Errorf("grant: %+v", grant)
	}
}

// ── Sprint 2.4.6 (G47) — external secrets manager binding ──

func TestMcp_RegisterWithExternalCredential_AwsSm(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		_, _ = w.Write([]byte(`{"server_id":"s-ext-1","name":"ext-aws","url":"https://mcp.example.com/api","auth_type":"bearer","status":"active","has_api_key":false,"credential_source":"aws_sm","credential_ref":"arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf","credential_cache_ttl_seconds":60,"has_external_credential":true,"created_at":"2026-04-20T00:00:00Z"}`))
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	resp, err := c.Mcp.RegisterWithExternalCredential(context.Background(), admin.RegisterMcpExternalCredentialInput{
		Name: "ext-aws",
		URL:  "https://mcp.example.com/api",
		Credential: admin.ExternalCredentialBinding{
			Source:          "aws_sm",
			Ref:             "arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf",
			CacheTTLSeconds: 60,
		},
	})
	if err != nil {
		t.Fatalf("RegisterWithExternalCredential: %v", err)
	}
	if !resp.HasExternalCredential {
		t.Error("HasExternalCredential should be true")
	}
	if resp.CredentialSource != "aws_sm" {
		t.Errorf("CredentialSource: %q", resp.CredentialSource)
	}
	if gotPayload["credential_source"] != "aws_sm" {
		t.Errorf("credential_source not forwarded: %v", gotPayload["credential_source"])
	}
	if gotPayload["credential_ref"] != "arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf" {
		t.Errorf("credential_ref not forwarded: %v", gotPayload["credential_ref"])
	}
	if gotPayload["auth_type"] != "bearer" {
		t.Errorf("default auth_type should be 'bearer', got: %v", gotPayload["auth_type"])
	}
	// The api_key field must not appear when external credential is used.
	if _, ok := gotPayload["api_key"]; ok {
		t.Errorf("api_key must not be forwarded when external credential is used")
	}
}

func TestMcp_RegisterWithExternalCredential_RejectsBadSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("server must not be called when source is invalid")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Mcp.RegisterWithExternalCredential(context.Background(), admin.RegisterMcpExternalCredentialInput{
		Name: "x",
		URL:  "https://x",
		Credential: admin.ExternalCredentialBinding{
			Source: "gcp_sm",
			Ref:    "projects/foo/secrets/bar",
		},
	})
	if err == nil {
		t.Fatal("expected error for unknown source token")
	}
	if !strings.Contains(err.Error(), "Credential.Source must be") {
		t.Errorf("error must mention Credential.Source: %v", err)
	}
}

func TestMcp_RegisterWithExternalCredential_RejectsEmptyRef(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("server must not be called when ref is empty")
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	_, err := c.Mcp.RegisterWithExternalCredential(context.Background(), admin.RegisterMcpExternalCredentialInput{
		Name: "x",
		URL:  "https://x",
		Credential: admin.ExternalCredentialBinding{
			Source: "hashicorp",
			Ref:    "  ",
		},
	})
	if err == nil {
		t.Fatal("expected error for empty ref")
	}
	if !strings.Contains(err.Error(), "Credential.Ref is required") {
		t.Errorf("error must mention Credential.Ref: %v", err)
	}
}

func TestMcp_RevokeAccess(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newAdminForTest(t, srv)
	if err := c.Mcp.RevokeAccess(context.Background(), "s1", "a1"); err != nil {
		t.Fatalf("RevokeAccess: %v", err)
	}
	if gotMethod != "DELETE" {
		t.Errorf("method: %s", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/mcp/servers/s1/access/a1") {
		t.Errorf("path: %s", gotPath)
	}
}
