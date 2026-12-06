package admin

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"

	"github.com/agentum/agentum-go/agentum"
)

// AgentsAPI is AdminClient's agents sub-surface.
//
// Wraps: POST /agents, GET /agents, GET /agents/:id, POST /agents/:id/kill,
// POST /agents/:id/quarantine, POST /agents/:id/activate.
type AgentsAPI struct {
	http *httpClient
}

// Register registers a new agent. Requires Admin role; the server rejects
// scoped API keys (cross-agent operation). Missing framework / declared
// tools / data classes are filled in with stable defaults so callers don't
// have to do it themselves.
func (a *AgentsAPI) Register(
	ctx context.Context,
	req agentum.RegisterAgentRequest,
) (*agentum.RegisterAgentResponse, error) {
	if req.Framework == "" {
		req.Framework = "agentum-go-sdk"
	}
	if req.DeclaredTools == nil {
		req.DeclaredTools = []string{}
	}
	if req.DataClasses == nil {
		req.DataClasses = []string{}
	}
	var out agentum.RegisterAgentResponse
	if err := a.http.post(ctx, "agents", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns agents, optionally filtered. Handles both the raw-array and
// `{"agents":[...]}` response shapes the server has been seen to emit.
func (a *AgentsAPI) List(ctx context.Context, opts *agentum.ListAgentsOptions) ([]agentum.Agent, error) {
	q := url.Values{}
	if opts != nil {
		if opts.Status != "" {
			q.Set("status", opts.Status)
		}
		if opts.Team != "" {
			q.Set("team", opts.Team)
		}
		if opts.Search != "" {
			q.Set("search", opts.Search)
		}
		if opts.Limit > 0 {
			q.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.Offset > 0 {
			q.Set("offset", strconv.Itoa(opts.Offset))
		}
	}
	var raw json.RawMessage
	if err := a.http.getQuery(ctx, "agents", q, &raw); err != nil {
		return nil, err
	}
	return unwrapAgentList(raw)
}

// Get fetches a single agent by ID.
func (a *AgentsAPI) Get(ctx context.Context, agentID string) (*agentum.Agent, error) {
	var out agentum.Agent
	if err := a.http.get(ctx, "agents/"+agentID, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Kill triggers the kill-switch: revoke all credentials and move the agent
// to `decommissioned`. Scoped keys must match the target agent.
func (a *AgentsAPI) Kill(ctx context.Context, agentID string) error {
	return a.http.post(ctx, "agents/"+agentID+"/kill", nil, nil)
}

// Quarantine blocks runtime traffic for the agent pending investigation.
// Scoped keys must match the target agent.
func (a *AgentsAPI) Quarantine(ctx context.Context, agentID string) error {
	return a.http.post(ctx, "agents/"+agentID+"/quarantine", nil, nil)
}

// Restore re-activates a quarantined or suspended agent. Maps to
// POST /agents/:id/activate — the server has no `/restore` route; state
// transitions validate `quarantined → active` is allowed.
func (a *AgentsAPI) Restore(ctx context.Context, agentID string) error {
	return a.http.post(ctx, "agents/"+agentID+"/activate", nil, nil)
}

// unwrapAgentList accepts `[]Agent` or `{"agents":[...]}` or
// `{"items":[...]}` (paginated).
func unwrapAgentList(raw json.RawMessage) ([]agentum.Agent, error) {
	var arr []agentum.Agent
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var wrapper struct {
		Items  []agentum.Agent `json:"items"`
		Agents []agentum.Agent `json:"agents"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, &agentum.AgentumError{Message: "decode agents list: " + err.Error()}
	}
	if wrapper.Items != nil {
		return wrapper.Items, nil
	}
	return wrapper.Agents, nil
}
