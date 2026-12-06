package admin

import (
	"context"
	"fmt"
	"strings"
)

// McpAPI is AdminClient's MCP server and access-grant sub-surface.
//
// Wraps: POST /mcp/servers, PUT /mcp/servers/:id, DELETE /mcp/servers/:id,
// POST /mcp/servers/:server_id/access, DELETE /mcp/servers/:server_id/access/:agent_id.
type McpAPI struct {
	http *httpClient
}

// RegisterServer registers a new MCP server. Scoped keys are rejected.
func (m *McpAPI) RegisterServer(
	ctx context.Context,
	req RegisterMcpServerRequest,
) (*RegisterMcpServerResponse, error) {
	var out RegisterMcpServerResponse
	if err := m.http.post(ctx, "mcp/servers", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RegisterOAuthServer registers an MCP server that authenticates via
// OAuth 2.0 client-credentials (Sprint 2.4.3 — G29). The gateway
// fetches and auto-refreshes the bearer token; the agent never sees a
// 401 from an expired token.
//
// Returns an error before hitting the network if any of ClientID,
// ClientSecret, or TokenURL is empty.
func (m *McpAPI) RegisterOAuthServer(
	ctx context.Context,
	in RegisterMcpOAuthServerInput,
) (*RegisterMcpServerResponse, error) {
	if strings.TrimSpace(in.OAuth.ClientID) == "" {
		return nil, fmt.Errorf("RegisterOAuthServer: OAuth.ClientID is required")
	}
	if in.OAuth.ClientSecret == "" {
		return nil, fmt.Errorf("RegisterOAuthServer: OAuth.ClientSecret is required")
	}
	if strings.TrimSpace(in.OAuth.TokenURL) == "" {
		return nil, fmt.Errorf("RegisterOAuthServer: OAuth.TokenURL is required")
	}
	req := RegisterMcpServerRequest{
		Name:              in.Name,
		URL:               in.URL,
		Description:       in.Description,
		AuthType:          "oauth2_cc",
		AuthHeaderName:    in.AuthHeaderName,
		Status:            in.Status,
		OAuthClientID:     in.OAuth.ClientID,
		OAuthClientSecret: in.OAuth.ClientSecret,
		OAuthTokenURL:     in.OAuth.TokenURL,
		OAuthScopes:       in.OAuth.Scopes,
	}
	return m.RegisterServer(ctx, req)
}

// RegisterWithExternalCredential registers an MCP server whose credential
// is resolved at injection time from an external secrets manager (Sprint
// 2.4.6 — G47). Rotate the secret in the backend; the gateway picks up
// the new value within Credential.CacheTTLSeconds (default 300 s) without
// an Agentum API call or restart.
//
// Returns an error before hitting the network if Credential.Source is not
// one of the supported tokens, or Credential.Ref is empty.
func (m *McpAPI) RegisterWithExternalCredential(
	ctx context.Context,
	in RegisterMcpExternalCredentialInput,
) (*RegisterMcpServerResponse, error) {
	switch in.Credential.Source {
	case "aws_sm", "hashicorp", "azure_kv":
		// ok
	default:
		return nil, fmt.Errorf("RegisterWithExternalCredential: Credential.Source must be 'aws_sm', 'hashicorp', or 'azure_kv' (got %q)", in.Credential.Source)
	}
	if strings.TrimSpace(in.Credential.Ref) == "" {
		return nil, fmt.Errorf("RegisterWithExternalCredential: Credential.Ref is required")
	}
	authType := in.AuthType
	if authType == "" {
		authType = "bearer"
	}
	req := RegisterMcpServerRequest{
		Name:                      in.Name,
		URL:                       in.URL,
		Description:               in.Description,
		AuthType:                  authType,
		AuthHeaderName:            in.AuthHeaderName,
		Status:                    in.Status,
		CredentialSource:          in.Credential.Source,
		CredentialRef:             in.Credential.Ref,
		CredentialCacheTTLSeconds: in.Credential.CacheTTLSeconds,
	}
	return m.RegisterServer(ctx, req)
}

// UpdateServer patches a registered MCP server.
func (m *McpAPI) UpdateServer(
	ctx context.Context,
	id string,
	patch UpdateMcpServerRequest,
) (*RegisterMcpServerResponse, error) {
	var out RegisterMcpServerResponse
	if err := m.http.put(ctx, "mcp/servers/"+id, patch, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteServer removes an MCP server.
func (m *McpAPI) DeleteServer(ctx context.Context, id string) error {
	return m.http.delete(ctx, "mcp/servers/"+id, nil)
}

// GrantAccess grants agentID access to serverID. allowedTools is the list
// of tool names the agent may call; pass ["*"] to allow all.
func (m *McpAPI) GrantAccess(
	ctx context.Context,
	serverID, agentID string,
	allowedTools []string,
) (*McpAccessGrant, error) {
	body := map[string]interface{}{
		"agent_id":      agentID,
		"allowed_tools": allowedTools,
	}
	var out McpAccessGrant
	if err := m.http.post(ctx, "mcp/servers/"+serverID+"/access", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeAccess revokes agentID's access to serverID.
func (m *McpAPI) RevokeAccess(ctx context.Context, serverID, agentID string) error {
	return m.http.delete(ctx, "mcp/servers/"+serverID+"/access/"+agentID, nil)
}
