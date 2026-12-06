package admin

import (
	"context"

	"github.com/agentum/agentum-go/agentum"
)

// AdminClient is the management-plane SDK surface. All admin verbs require
// Admin role or higher; scoped API keys are rejected for tenant-wide
// operations (register, mcp.registerServer, apiKeys.mint).
//
// The sub-APIs (Agents, Policies, Mcp, APIKeys) are exposed as exported
// fields so callers can write `admin.Agents.Register(...)` — mirroring the
// TS surface `admin.agents.register(...)`.
type AdminClient struct {
	Agents                *AgentsAPI
	Policies              *PoliciesAPI
	Mcp                   *McpAPI
	APIKeys               *APIKeysAPI
	Retention             *RetentionAPI
	TenantAuditKeys       *TenantAuditKeysAPI
	TenantClassifications *TenantClassificationsAPI
	DataSubjects          *DataSubjectsAPI

	http *httpClient
}

// NewAdminClient constructs an AdminClient. BaseURL is the only required
// field on cfg; unset durations and counts fall back to sensible defaults
// (see Config). Invalid CA bundles are deferred to the first request so
// this function cannot fail.
func NewAdminClient(cfg Config) *AdminClient {
	h := newHTTPClient(cfg)
	c := &AdminClient{http: h}
	c.Agents = &AgentsAPI{http: h}
	c.Policies = &PoliciesAPI{http: h}
	c.Mcp = &McpAPI{http: h}
	c.APIKeys = &APIKeysAPI{http: h}
	c.Retention = &RetentionAPI{http: h}
	c.TenantAuditKeys = &TenantAuditKeysAPI{http: h}
	c.TenantClassifications = &TenantClassificationsAPI{http: h}
	c.DataSubjects = &DataSubjectsAPI{http: h}
	return c
}

// SetToken updates the Bearer JWT used for requests.
func (c *AdminClient) SetToken(token string) {
	c.http.setToken(token)
}

// SetTokenRefreshFn installs a one-shot refresh callback invoked on HTTP
// 401. If the callback returns a non-empty token, the failing request is
// retried once with that token installed.
func (c *AdminClient) SetTokenRefreshFn(fn func(ctx context.Context) (string, error)) {
	c.http.setTokenRefreshFn(fn)
}

// Bootstrap atomically (idempotently) provisions an agent, its MCP servers
// and access grants, its declarative policy, and any API keys in one call.
//
// Sprint 1.6.1. Safe to re-run from Terraform / CI — each sub-resource is
// upserted by stable key (agent.Name, mcpServer.Name, apiKey.Label). Existing
// resources come back with Created==false; newly-minted API keys come back
// with PlaintextKey populated (one-shot — plaintext is never resurfaced).
func (c *AdminClient) Bootstrap(ctx context.Context, spec BootstrapSpec) (*BootstrapResult, error) {
	if spec.Agent.Name == "" {
		return nil, &agentum.AgentumError{
			Message: "AdminClient.Bootstrap: spec.Agent.Name is required",
		}
	}
	var result BootstrapResult
	if err := c.http.post(ctx, "admin/bootstrap", spec, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// Close releases any resources held by the client. Currently a no-op;
// exposed for symmetry with the parent Client.Close and to give callers a
// forward-compatible place to hang deferred cleanup.
func (c *AdminClient) Close() error {
	return nil
}
