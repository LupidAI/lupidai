package admin

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/agentum/agentum-go/agentum"
)

// AgentAdminClient is a scope-locked admin client for a single agent.
//
// Pairs with an API key whose agent_scope matches the AgentID passed to
// the constructor. Every method is pinned to that AgentID — there is no
// way to address a different agent through this client, which is the
// point of the separation:
//
//	c, err := admin.NewAgentAdminClient(admin.Config{
//	    BaseURL: "http://localhost:7071",
//	    APIKey:  os.Getenv("AGENTUM_SCOPED_KEY"),   // key.agent_scope == "a-uuid"
//	}, "a-uuid")
//	if err != nil { ... }
//	// Fail fast if the key's agent_scope doesn't match:
//	if _, err := c.Verify(ctx); err != nil { ... }
//	c.Policies.Put(ctx, "permit(principal, action, resource);")
//	c.Mcp.GrantAccess(ctx, "stripe-mcp", []string{"charge"})
//
// # Scope verification
//
// Construction is cheap (no network). Verification is lazy: the first
// scope-sensitive method call issues a GET /whoami and caches the result;
// on mismatch it returns *agentum.AgentumScopeMismatchError. Callers who
// want to fail fast can call Verify explicitly or use
// CreateAgentAdminClient which verifies eagerly.
//
// Verification is thread-safe and memoised — at most one /whoami
// round-trip per client instance. On error the cache is cleared so the
// caller can retry after fixing transient issues.
//
// # Type safety
//
// This client intentionally does NOT expose mcp.RegisterServer,
// agents.Register, or apiKeys.Mint — those are tenant-wide operations a
// scoped key cannot perform. A compile-time check catches the mistake;
// the server also rejects it at runtime (reject_scoped_key in
// middleware/auth.rs).
type AgentAdminClient struct {
	AgentID string

	Policies *AgentScopedPoliciesAPI
	Mcp      *AgentScopedMcpAPI
	Audit    *AgentScopedAuditAPI

	http *httpClient

	mu       sync.Mutex
	verified bool
	whoami   *WhoAmIResponse
}

// scopeEnsurer is a thin indirection so the sub-APIs can trigger lazy
// verification without holding a full client reference.
type scopeEnsurer func(ctx context.Context) error

// NewAgentAdminClient constructs a scope-locked client. agentID must be a
// non-empty string; otherwise a descriptive *agentum.AgentumError is
// returned. The API key's agent_scope is NOT verified at this point —
// the first scope-sensitive method call (or an explicit Verify / Create
// call) triggers the check.
func NewAgentAdminClient(cfg Config, agentID string) (*AgentAdminClient, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, &agentum.AgentumError{Message: "agentum: agentID must be a non-empty string"}
	}
	h := newHTTPClient(cfg)
	c := &AgentAdminClient{
		AgentID: agentID,
		http:    h,
	}
	ensure := func(ctx context.Context) error {
		_, err := c.Verify(ctx)
		return err
	}
	c.Policies = &AgentScopedPoliciesAPI{http: h, agentID: agentID, ensure: ensure}
	c.Mcp = &AgentScopedMcpAPI{http: h, agentID: agentID, ensure: ensure}
	c.Audit = &AgentScopedAuditAPI{http: h, agentID: agentID, ensure: ensure}
	return c, nil
}

// CreateAgentAdminClient constructs AND eagerly verifies in one call.
// Equivalent to NewAgentAdminClient followed by Verify; useful when you
// want to fail fast on a bad key before wiring the client into a request
// handler.
func CreateAgentAdminClient(ctx context.Context, cfg Config, agentID string) (*AgentAdminClient, error) {
	c, err := NewAgentAdminClient(cfg, agentID)
	if err != nil {
		return nil, err
	}
	if _, err := c.Verify(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// SetToken updates the Bearer JWT used for requests.
func (c *AgentAdminClient) SetToken(token string) {
	c.http.setToken(token)
}

// Verify confirms the API key's agent_scope matches c.AgentID. Cached:
// subsequent calls (including lazy checks inside the sub-APIs) reuse the
// memoised result. On error the cache is cleared so the caller can retry
// after fixing transient issues.
func (c *AgentAdminClient) Verify(ctx context.Context) (*WhoAmIResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verified && c.whoami != nil {
		return c.whoami, nil
	}
	var who WhoAmIResponse
	if err := c.http.get(ctx, "whoami", &who); err != nil {
		c.verified = false
		c.whoami = nil
		return nil, err
	}
	if who.AgentScope != c.AgentID {
		body, _ := json.Marshal(who)
		c.verified = false
		c.whoami = nil
		return nil, agentum.NewScopeMismatchError(c.AgentID, who.AgentScope, body)
	}
	c.verified = true
	c.whoami = &who
	return &who, nil
}

// Close releases any resources held by the client. Currently a no-op.
func (c *AgentAdminClient) Close() error {
	return nil
}

// ─── Sub-APIs ────────────────────────────────────────────────────────────

// AgentScopedPoliciesAPI is the policies sub-surface pinned to one agent.
type AgentScopedPoliciesAPI struct {
	http    *httpClient
	agentID string
	ensure  scopeEnsurer
}

// Put replaces the Cedar policy for this agent.
func (p *AgentScopedPoliciesAPI) Put(ctx context.Context, cedarSource string) error {
	if err := p.ensure(ctx); err != nil {
		return err
	}
	return p.http.put(
		ctx,
		"policies/"+p.agentID,
		map[string]string{"policy": cedarSource},
		nil,
	)
}

// Get fetches the Cedar policy for this agent.
func (p *AgentScopedPoliciesAPI) Get(ctx context.Context) (*AgentPolicyRecord, error) {
	if err := p.ensure(ctx); err != nil {
		return nil, err
	}
	var raw struct {
		AgentID string  `json:"agent_id"`
		Policy  *string `json:"policy"`
		Note    string  `json:"note"`
	}
	if err := p.http.get(ctx, "policies/"+p.agentID, &raw); err != nil {
		return nil, err
	}
	rec := &AgentPolicyRecord{Note: raw.Note}
	if raw.Policy != nil {
		rec.Source = *raw.Policy
	}
	return rec, nil
}

// Delete mirrors AdminClient.Policies.Delete — NotImplemented until the
// server exposes DELETE /policies/:agent_id.
func (p *AgentScopedPoliciesAPI) Delete(ctx context.Context) error {
	if err := p.ensure(ctx); err != nil {
		return err
	}
	return &agentum.AgentumError{
		Message: "AgentAdminClient.Policies.Delete is not implemented — " +
			"the server does not expose DELETE /policies/:agent_id yet",
	}
}

// ApplyDeclarative is a Sprint 1.4 placeholder. The spec's AgentID is
// auto-filled from the client's pinned agentID; any value the caller
// supplies is ignored.
func (p *AgentScopedPoliciesAPI) ApplyDeclarative(
	ctx context.Context,
	spec DeclarativePolicySpec,
) (*ApplyDeclarativeResponse, error) {
	if err := p.ensure(ctx); err != nil {
		return nil, err
	}
	_ = spec
	return nil, &agentum.AgentumError{
		Message: "AgentAdminClient.Policies.ApplyDeclarative is not implemented — " +
			"ships with Sprint 1.4 (agentum-policy-dsl)",
	}
}

// AgentScopedMcpAPI is the MCP-access sub-surface pinned to one agent.
// There is intentionally no RegisterServer — a scoped key cannot register
// tenant-wide MCP servers.
type AgentScopedMcpAPI struct {
	http    *httpClient
	agentID string
	ensure  scopeEnsurer
}

// GrantAccess grants this agent access to serverID. Pass ["*"] to allow
// all tools.
func (m *AgentScopedMcpAPI) GrantAccess(
	ctx context.Context,
	serverID string,
	allowedTools []string,
) (*McpAccessGrant, error) {
	if err := m.ensure(ctx); err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"agent_id":      m.agentID,
		"allowed_tools": allowedTools,
	}
	var out McpAccessGrant
	if err := m.http.post(ctx, "mcp/servers/"+serverID+"/access", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeAccess revokes this agent's access to serverID.
func (m *AgentScopedMcpAPI) RevokeAccess(ctx context.Context, serverID string) error {
	if err := m.ensure(ctx); err != nil {
		return err
	}
	return m.http.delete(ctx, "mcp/servers/"+serverID+"/access/"+m.agentID, nil)
}

// AgentScopedAuditAPI is the audit sub-surface pinned to one agent.
// The agent_id query parameter is injected automatically.
type AgentScopedAuditAPI struct {
	http    *httpClient
	agentID string
	ensure  scopeEnsurer
}

// List returns audit events for this agent. All filters optional.
func (a *AgentScopedAuditAPI) List(ctx context.Context, opts AgentAuditQuery) (*AuditListResponse, error) {
	if err := a.ensure(ctx); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("agent_id", a.agentID)
	if opts.EventType != "" {
		q.Set("event_type", opts.EventType)
	}
	if opts.From != "" {
		q.Set("from", opts.From)
	}
	if opts.To != "" {
		q.Set("to", opts.To)
	}
	if opts.UserEmail != "" {
		q.Set("user_email", opts.UserEmail)
	}
	if opts.UserTrust != "" {
		q.Set("user_trust", opts.UserTrust)
	}
	if opts.ResourceID != "" {
		q.Set("resource_id", opts.ResourceID)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Offset > 0 {
		q.Set("offset", strconv.Itoa(opts.Offset))
	}

	var out AuditListResponse
	if err := a.http.getQuery(ctx, "audit", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Search is a convenience wrapper: list events filtered by eventType.
//
// The server has no full-text audit search today — this is a narrow
// event_type filter, kept on the surface so a future full-text backend
// can slot in without changing the public API.
func (a *AgentScopedAuditAPI) Search(
	ctx context.Context,
	eventType string,
	opts AgentAuditQuery,
) ([]agentum.AuditEvent, error) {
	opts.EventType = eventType
	res, err := a.List(ctx, opts)
	if err != nil {
		return nil, err
	}
	return res.Events, nil
}
