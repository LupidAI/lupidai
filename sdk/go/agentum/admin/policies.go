package admin

import (
	"context"
	"fmt"
	"net/url"

	"github.com/agentum/agentum-go/agentum"
)

// PoliciesAPI is AdminClient's Cedar-policy sub-surface.
//
// Wraps: PUT /policies/:agent_id, GET /policies/:agent_id,
// POST /policies/reload, POST /policies/declarative/:agent_id.
// Delete is a forward-compat placeholder — callers can switch to it in
// one line once DELETE /policies/:agent_id lands server-side.
type PoliciesAPI struct {
	http *httpClient
}

// Put replaces the Cedar policy for an agent. Server expects the body
// shape {"policy": "..."}; the SDK accepts the Cedar source directly.
func (p *PoliciesAPI) Put(ctx context.Context, agentID, cedarSource string) error {
	return p.http.put(
		ctx,
		"policies/"+agentID,
		map[string]string{"policy": cedarSource},
		nil,
	)
}

// Get fetches the Cedar policy for an agent. Returns a record whose
// Source is the raw text (or empty when unset) plus an optional Note
// the server uses to flag "no policy has been written".
func (p *PoliciesAPI) Get(ctx context.Context, agentID string) (*AgentPolicyRecord, error) {
	var raw struct {
		AgentID string  `json:"agent_id"`
		Policy  *string `json:"policy"`
		Note    string  `json:"note"`
	}
	if err := p.http.get(ctx, "policies/"+agentID, &raw); err != nil {
		return nil, err
	}
	rec := &AgentPolicyRecord{Note: raw.Note}
	if raw.Policy != nil {
		rec.Source = *raw.Policy
	}
	return rec, nil
}

// Delete is a forward-compat placeholder. No DELETE /policies/:agent_id
// route exists yet — calling this method returns NotImplemented.
func (p *PoliciesAPI) Delete(ctx context.Context, agentID string) error {
	_ = ctx
	_ = agentID
	return &agentum.AgentumError{
		Message: "AdminClient.Policies.Delete is not implemented — " +
			"the server does not expose DELETE /policies/:agent_id yet",
	}
}

// ApplyDeclarative compiles a declarative spec to Cedar server-side and
// persists it atomically (compile + Cedar parse + disk write + hot reload).
// Returns the compiled Cedar source, the server-assigned timestamp, and
// the policy ID.
//
// The spec's AgentID must equal the path agentID; the SDK rejects
// mismatches client-side so the server's 400 path stays clean.
//
// Prefer the chainable PolicyBuilder (Builder(agentID)) for ergonomic
// construction; use this method when the spec is already materialised
// (e.g. loaded from a GitOps file).
func (p *PoliciesAPI) ApplyDeclarative(
	ctx context.Context,
	agentID string,
	spec DeclarativePolicySpec,
) (*ApplyDeclarativeResponse, error) {
	if spec.AgentID != agentID {
		return nil, &agentum.AgentumError{
			Message: fmt.Sprintf(
				"spec.AgentID %q does not match path agentID %q",
				spec.AgentID, agentID,
			),
		}
	}
	var resp ApplyDeclarativeResponse
	if err := p.http.post(ctx, "policies/declarative/"+agentID, spec, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Builder starts a chainable PolicyBuilder for agentID. Use
// PermitHTTP/ForbidHTTP/PermitMCP/ForbidMCP to stage rules, then Apply
// to compile server-side, or Build to inspect the wire spec.
func (p *PoliciesAPI) Builder(agentID string) *PolicyBuilder {
	return &PolicyBuilder{
		http:    p.http,
		agentID: agentID,
	}
}

// Reload asks the server to re-scan the on-disk Cedar policy directory
// and invalidate the decision cache. Requires Admin role.
func (p *PoliciesAPI) Reload(ctx context.Context) error {
	return p.http.post(ctx, "policies/reload", nil, nil)
}

// ImportFromOpenAPI generates Cedar rules from an OpenAPI 3.x or Swagger 2.0
// spec (Task 1.6.12 — G53).
//
// Exactly one of opts.Spec (inline) or opts.SpecURL (server fetch,
// SSRF-protected) must be set; both or neither returns an error without
// making a round-trip. Defaults to DryRun=true; callers must set
// opts.DryRun=false explicitly to persist — opting into a potentially
// disruptive policy change has to be deliberate.
//
// The returned result's Rules field is pre-decoded via DecodeDeclarativeRule;
// callers wanting the original JSON can read result.RawRules.
func (p *PoliciesAPI) ImportFromOpenAPI(
	ctx context.Context,
	opts OpenAPIImportOptions,
) (*OpenAPIImportResult, error) {
	if opts.AgentID == "" {
		return nil, &agentum.AgentumError{
			Message: "ImportFromOpenAPI: AgentID is required",
		}
	}
	hasSpec := len(opts.Spec) > 0
	hasURL := len(opts.SpecURL) > 0
	if hasSpec == hasURL {
		return nil, &agentum.AgentumError{
			Message: "ImportFromOpenAPI: supply exactly one of Spec or SpecURL",
		}
	}
	var res OpenAPIImportResult
	if err := p.http.post(ctx, "policies/import-openapi", opts, &res); err != nil {
		return nil, err
	}
	if err := res.DecodeRules(); err != nil {
		return nil, fmt.Errorf("ImportFromOpenAPI: %w", err)
	}
	return &res, nil
}

// SimulateWithSource dry-runs a proposed Cedar policy without deploying
// it (Task 2.1.8 / G41).
//
// CI pipelines call this in their PR-review step: pass the proposed
// Cedar source (or compiled_cedar output from ApplyDeclarative /
// PolicyBuilder) and assert the expected decision before merging.
//
// The server parses the source, evaluates the request against it, and
// returns the decision — nothing is written to disk and no hot reload
// is triggered. Requires Admin role.
func (p *PoliciesAPI) SimulateWithSource(
	ctx context.Context,
	agentID, cedarSource string,
	req agentum.PolicySimulateInlineRequest,
) (*agentum.PolicySimulateResponse, error) {
	if agentID == "" {
		return nil, &agentum.AgentumError{Message: "SimulateWithSource: agentID is required"}
	}
	if cedarSource == "" {
		return nil, &agentum.AgentumError{Message: "SimulateWithSource: cedarSource must be non-empty"}
	}
	body := struct {
		AgentID      string                 `json:"agent_id"`
		Action       string                 `json:"action"`
		Resource     string                 `json:"resource"`
		Context      map[string]interface{} `json:"context,omitempty"`
		User         *agentum.SimulateUser  `json:"user,omitempty"`
		PolicySource string                 `json:"policy_source"`
	}{
		AgentID:      agentID,
		Action:       req.Action,
		Resource:     req.Resource,
		Context:      req.Context,
		User:         req.User,
		PolicySource: cedarSource,
	}
	var out agentum.PolicySimulateResponse
	if err := p.http.post(ctx, "policies/simulate", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ── Policy proposals (Sprint 2.1.5) ──────────────────────────────────────────

// ProposeProposal creates a pending policy proposal. Callers MUST set
// exactly one of CedarSource or DeclarativeSpec; mismatches are rejected
// client-side so the server's 422 path stays clean.
//
// Admins can propose; the server also accepts Operator+ callers (the
// runtime SDK uses the same endpoint via Client.ProposePolicy).
func (p *PoliciesAPI) ProposeProposal(
	ctx context.Context,
	req agentum.CreateProposalRequest,
) (*agentum.CreateProposalResponse, error) {
	hasCedar := req.CedarSource != ""
	hasSpec := req.DeclarativeSpec != nil
	if hasCedar == hasSpec {
		return nil, &agentum.AgentumError{
			Message: "ProposeProposal: supply exactly one of CedarSource or DeclarativeSpec",
		}
	}
	var out agentum.CreateProposalResponse
	if err := p.http.post(ctx, "policies/proposals", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListProposals returns policy proposals visible to the caller.
// Tenant-scoped unless the caller is SuperAdmin; scoped-agent keys are
// further narrowed to their bound agent.
func (p *PoliciesAPI) ListProposals(
	ctx context.Context,
	q *agentum.ListProposalsQuery,
) (*agentum.ListProposalsResponse, error) {
	qs := url.Values{}
	if q != nil {
		if q.Status != "" {
			qs.Set("status", string(q.Status))
		}
		if q.AgentID != "" {
			qs.Set("agent_id", q.AgentID)
		}
	}
	var out agentum.ListProposalsResponse
	if err := p.http.getQuery(ctx, "policies/proposals", qs, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetProposal fetches a single proposal by id. 404 is surfaced as
// AgentumNotFoundError for cross-tenant / out-of-scope rows
// (existence-hiding, same precedent as admin_keys).
func (p *PoliciesAPI) GetProposal(
	ctx context.Context,
	proposalID string,
) (*agentum.PolicyProposal, error) {
	var out agentum.PolicyProposal
	if err := p.http.get(ctx, "policies/proposals/"+proposalID, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApproveProposal approves a pending proposal. Writes the compiled Cedar
// to {agent_id}.cedar, reloads the policy engine, and transitions the
// proposal to "approved". Anti-self-approval is enforced server-side
// (proposer's email must not equal the caller's) — returns
// AgentumPermissionError (403) on violation. Requires Admin role.
func (p *PoliciesAPI) ApproveProposal(
	ctx context.Context,
	proposalID string,
	req *agentum.ReviewProposalRequest,
) (*agentum.ApproveProposalResponse, error) {
	body := req
	if body == nil {
		body = &agentum.ReviewProposalRequest{}
	}
	var out agentum.ApproveProposalResponse
	if err := p.http.post(ctx, "policies/proposals/"+proposalID+"/approve", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RejectProposal rejects a pending proposal. Does NOT write to disk.
// Requires Admin role.
func (p *PoliciesAPI) RejectProposal(
	ctx context.Context,
	proposalID string,
	req *agentum.ReviewProposalRequest,
) (*agentum.RejectProposalResponse, error) {
	body := req
	if body == nil {
		body = &agentum.ReviewProposalRequest{}
	}
	var out agentum.RejectProposalResponse
	if err := p.http.post(ctx, "policies/proposals/"+proposalID+"/reject", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WithdrawProposal withdraws a pending proposal. Only the original
// proposer may withdraw — other operators (including other Admins) get
// 403. Only pending proposals can be withdrawn.
func (p *PoliciesAPI) WithdrawProposal(
	ctx context.Context,
	proposalID string,
) (*agentum.WithdrawProposalResponse, error) {
	var out agentum.WithdrawProposalResponse
	if err := p.http.post(ctx, "policies/proposals/"+proposalID+"/withdraw", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
