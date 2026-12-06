// Universal "register or get" primitive — the Go counterpart to the
// TypeScript `ensureAgent` and the Python `ensure_agent`. Calls
// `POST /api/v1/sdk/register` (idempotent on `(tenant_id, name)`) and
// returns `{AgentID, ...flags}`.
//
// The endpoint is idempotent: the same name in the same tenant always
// resolves to the same `agent_id`, regardless of how many times this is
// called. First-create returns 201, subsequent calls return 200 — both
// are treated as success.
//
//	res, err := agentum.EnsureAgent(ctx, agentum.EnsureAgentOptions{
//	    BaseURL:       "http://agentum:7071",
//	    APIKey:        os.Getenv("AGENTUM_API_KEY"),
//	    Name:          "my-go-agent",
//	    Framework:     "agentum-go-sdk",
//	    DeclaredTools: []string{"search_web", "send_email"},
//	})

package agentum

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// AgentCapabilities mirrors the optional capability flags accepted by the
// `/sdk/register` endpoint. Each field is a *bool so the caller can
// distinguish "not specified" (server default) from an explicit false.
// Fields are JSON-tagged with `omitempty` so unset capabilities are not
// transmitted on the wire.
type AgentCapabilities struct {
	WebSearch       *bool `json:"web_search,omitempty"`
	FileSearch      *bool `json:"file_search,omitempty"`
	ExecuteCode     *bool `json:"execute_code,omitempty"`
	ImageGeneration *bool `json:"image_generation,omitempty"`
	OCR             *bool `json:"ocr,omitempty"`
	Artifacts       *bool `json:"artifacts,omitempty"`
	Chain           *bool `json:"chain,omitempty"`
	Memory          *bool `json:"memory,omitempty"`
}

// AgentMCPServer describes a single MCP (Model Context Protocol) upstream
// the agent may invoke. The server diffs the supplied set against what's
// stored and patches in-place — call EnsureAgent with the latest set on
// every restart.
type AgentMCPServer struct {
	ServerName string   `json:"server_name"`
	Transport  string   `json:"transport"`
	Upstream   string   `json:"upstream"`
	Tools      []string `json:"tools"`
}

// EnsureAgentOptions configures a single EnsureAgent call. BaseURL,
// APIKey, and Name are required; the rest are optional and default to
// server-side defaults when unset.
type EnsureAgentOptions struct {
	// BaseURL is the Agentum API base, e.g. `http://agentum:7071`.
	BaseURL string
	// APIKey is the operator+ API key (`ak_*`) used as `X-Api-Key`.
	APIKey string
	// Name is the stable agent name. The same name in the same tenant
	// always resolves to the same agent_id.
	Name string
	// Framework is the framework label written on first-create. Defaults
	// to `"agentum-go-sdk"` when empty.
	Framework string
	// Purpose is a free-text description of the agent. Defaults to
	// `"Agentum SDK auto-registered agent"` when empty.
	Purpose string
	// DeclaredTools is the set of tool names the agent intends to call.
	// The server diffs and syncs this on every call.
	DeclaredTools []string
	// DataClasses are the data-classification labels the agent handles.
	DataClasses []string
	// OwnerEmail is the contact email for the human owner of the agent.
	OwnerEmail string
	// Capabilities are the optional capability flags. nil = use server
	// defaults; non-nil with sub-fields nil = leave that capability
	// unspecified.
	Capabilities *AgentCapabilities
	// MCPServers is the list of MCP upstreams the agent registers.
	MCPServers []AgentMCPServer
	// SharedUserModel is true for multi-user webapps where each end-user
	// gets a scoped session under the same agent. Defaults to false.
	SharedUserModel bool
	// DefaultPolicy controls the auto-applied default permit Cedar
	// policy on first-create. nil = server default (true); explicit
	// *false to skip (e.g. when bringing your own policy).
	DefaultPolicy *bool
	// HTTPClient is the HTTP client used for the request. When nil, a
	// fresh `*http.Client` with a 10-second timeout is created.
	HTTPClient *http.Client
}

// EnsureAgentResult is the parsed body of a successful `/sdk/register`
// response. AgentID and TenantID are always populated; the *Synced flags
// reflect whether the server applied the corresponding patch on this
// call.
type EnsureAgentResult struct {
	AgentID              string `json:"agent_id"`
	TenantID             string `json:"tenant_id"`
	Created              bool   `json:"created"`
	DefaultPolicyApplied bool   `json:"default_policy_applied"`
	DeclaredToolsSynced  bool   `json:"declared_tools_synced"`
	CapabilitiesSynced   bool   `json:"capabilities_synced"`
	MCPServersSynced     bool   `json:"mcp_servers_synced"`
}

// ensureAgentRequest is the on-wire JSON body for `/sdk/register`. We
// build it explicitly (rather than reusing a public struct) so we can
// preserve the exact field-presence semantics the server expects:
// declared_tools, data_classes, capabilities, mcp_servers, and
// default_policy are only emitted when the caller specified them.
type ensureAgentRequest struct {
	Name            string             `json:"name"`
	Framework       string             `json:"framework"`
	Purpose         string             `json:"purpose"`
	SharedUserModel bool               `json:"shared_user_model"`
	DefaultPolicy   *bool              `json:"default_policy,omitempty"`
	DeclaredTools   []string           `json:"declared_tools,omitempty"`
	DataClasses     []string           `json:"data_classes,omitempty"`
	OwnerEmail      string             `json:"owner_email,omitempty"`
	Capabilities    *AgentCapabilities `json:"capabilities,omitempty"`
	MCPServers      []AgentMCPServer   `json:"mcp_servers,omitempty"`
}

// EnsureAgent idempotently registers (or fetches) an agent by name.
//
// On success returns the parsed `/sdk/register` response. Returns a
// non-nil error if input validation fails, the request cannot be sent,
// the response status is not 200/201, or the response body is malformed.
func EnsureAgent(ctx context.Context, opts EnsureAgentOptions) (*EnsureAgentResult, error) {
	if strings.TrimSpace(opts.BaseURL) == "" {
		return nil, errors.New("ensure_agent: base_url required")
	}
	if strings.TrimSpace(opts.APIKey) == "" {
		return nil, errors.New("ensure_agent: api_key required")
	}
	if strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("ensure_agent: name required")
	}

	framework := opts.Framework
	if framework == "" {
		framework = "agentum-go-sdk"
	}
	purpose := opts.Purpose
	if purpose == "" {
		purpose = "Agentum SDK auto-registered agent"
	}

	body := ensureAgentRequest{
		Name:            opts.Name,
		Framework:       framework,
		Purpose:         purpose,
		SharedUserModel: opts.SharedUserModel,
		DefaultPolicy:   opts.DefaultPolicy,
		DeclaredTools:   cleanStrings(opts.DeclaredTools),
		DataClasses:     cleanStrings(opts.DataClasses),
		OwnerEmail:      strings.TrimSpace(opts.OwnerEmail),
		Capabilities:    opts.Capabilities,
		MCPServers:      opts.MCPServers,
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("ensure_agent: marshal request: %w", err)
	}

	url := strings.TrimRight(opts.BaseURL, "/") + "/api/v1/sdk/register"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("ensure_agent: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", opts.APIKey)

	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ensure_agent: post /sdk/register: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("ensure_agent: read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf(
			"ensure_agent: /sdk/register failed for name=%s: %d %s",
			opts.Name, resp.StatusCode, string(respBody),
		)
	}

	var result EnsureAgentResult
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("ensure_agent: decode response: %w (body=%s)", err, string(respBody))
	}
	if result.AgentID == "" || result.TenantID == "" {
		return nil, fmt.Errorf("ensure_agent: malformed response body: %s", string(respBody))
	}

	return &result, nil
}

// EnsureAgentFromEnv is a convenience wrapper that reads configuration
// from environment variables and invokes EnsureAgent:
//
//   - AGENTUM_BASE_URL       — required, the API base URL
//   - AGENTUM_API_KEY        — required, the operator+ API key
//   - AGENTUM_AGENT_NAME     — required, the stable agent name
//   - AGENTUM_DECLARED_TOOLS — optional, CSV of tool names
//   - AGENTUM_AGENT_FRAMEWORK — optional, framework label
//
// Suitable for CI jobs and bootstrap scripts that want a single
// register-or-get call with zero ceremony.
func EnsureAgentFromEnv(ctx context.Context) (*EnsureAgentResult, error) {
	opts := EnsureAgentOptions{
		BaseURL:   os.Getenv("AGENTUM_BASE_URL"),
		APIKey:    os.Getenv("AGENTUM_API_KEY"),
		Name:      os.Getenv("AGENTUM_AGENT_NAME"),
		Framework: os.Getenv("AGENTUM_AGENT_FRAMEWORK"),
	}
	if csv := os.Getenv("AGENTUM_DECLARED_TOOLS"); csv != "" {
		opts.DeclaredTools = cleanStrings(strings.Split(csv, ","))
	}
	return EnsureAgent(ctx, opts)
}

// cleanStrings trims whitespace from each element and drops empty
// strings. Returns nil for a nil/empty input slice so the JSON encoder
// omits the field entirely (matching the TS reference behaviour).
func cleanStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
