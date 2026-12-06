// Package agentum provides a Go client for the Agentum Agentic IAM platform.
//
// Quick start:
//
//	client := agentum.NewClient("http://localhost:7071")
//
//	agent, err := client.RegisterAgent(ctx, agentum.RegisterAgentRequest{
//	    Name:       "my-go-bot",
//	    OwnerEmail: "owner@example.com",
//	    Purpose:    "data processing",
//	    Framework:  "agentum-go-sdk",
//	})
//	if err != nil { ... }
//
//	client.SetToken(agent.SessionJWT)
//	allowed, err := client.IsAllowed(ctx, agent.AgentID, "http.get", "https://api.example.com")
package agentum

import "time"

// TrustLevel represents the trust classification of an agent.
type TrustLevel string

const (
	TrustLevelLow    TrustLevel = "low"
	TrustLevelMedium TrustLevel = "medium"
	TrustLevelHigh   TrustLevel = "high"
)

// AgentStatus represents the lifecycle state of an agent.
type AgentStatus string

const (
	AgentStatusProvisioning AgentStatus = "provisioning"
	AgentStatusActive       AgentStatus = "active"
	AgentStatusSuspended    AgentStatus = "suspended"
	AgentStatusKilled       AgentStatus = "killed"
)

// PolicyOutcome is the result of a Cedar policy evaluation.
type PolicyOutcome string

const (
	PolicyOutcomeAllow PolicyOutcome = "Allow"
	PolicyOutcomeDeny  PolicyOutcome = "Deny"
)

// AlertSeverity is the severity classification of a security alert.
type AlertSeverity string

const (
	AlertSeverityLow      AlertSeverity = "low"
	AlertSeverityMedium   AlertSeverity = "medium"
	AlertSeverityHigh     AlertSeverity = "high"
	AlertSeverityCritical AlertSeverity = "critical"
)

// ── Agent ─────────────────────────────────────────────────────────────────────

// RegisterAgentRequest is the payload for registering a new agent.
type RegisterAgentRequest struct {
	Name          string     `json:"name"`
	OwnerEmail    string     `json:"owner_email"`
	Purpose       string     `json:"purpose"`
	OwnerTeam     string     `json:"owner_team,omitempty"`
	Framework     string     `json:"framework,omitempty"`
	DeclaredTools []string   `json:"declared_tools,omitempty"`
	DataClasses   []string   `json:"data_classes,omitempty"`
	TrustLevel    TrustLevel `json:"trust_level,omitempty"`
}

// RegisterAgentResponse is returned on successful agent registration.
type RegisterAgentResponse struct {
	AgentID      string `json:"agent_id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	PublicKeyPEM string `json:"public_key_pem"`
	// SessionJWT is a short-lived Bearer token for the initial session.
	SessionJWT string `json:"session_jwt"`
	// TenantID identifies the tenant that owns the agent. Empty in
	// single-tenant deployments or when the server omits the field.
	TenantID string `json:"tenant_id,omitempty"`
}

// Agent is the full agent record returned by list/get endpoints.
type Agent struct {
	AgentID       string      `json:"agent_id"`
	Name          string      `json:"name"`
	OwnerEmail    string      `json:"owner_email"`
	OwnerTeam     *string     `json:"owner_team"`
	Purpose       string      `json:"purpose"`
	Framework     string      `json:"framework"`
	DeclaredTools []string    `json:"declared_tools"`
	DataClasses   []string    `json:"data_classes"`
	TrustLevel    TrustLevel  `json:"trust_level"`
	Status        AgentStatus `json:"status"`
	Version       int         `json:"version"`
	PublicKeyPEM  string      `json:"public_key_pem"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	LastActive    *time.Time  `json:"last_active"`
	// TenantID identifies the owning tenant. Empty in single-tenant mode.
	TenantID string `json:"tenant_id,omitempty"`
}

// UpdateAgentRequest contains mutable fields that can be patched.
type UpdateAgentRequest struct {
	OwnerEmail    *string    `json:"owner_email,omitempty"`
	OwnerTeam     *string    `json:"owner_team,omitempty"`
	Purpose       *string    `json:"purpose,omitempty"`
	Framework     *string    `json:"framework,omitempty"`
	DeclaredTools []string   `json:"declared_tools,omitempty"`
	DataClasses   []string   `json:"data_classes,omitempty"`
	TrustLevel    *TrustLevel `json:"trust_level,omitempty"`
}

// ListAgentsOptions are the optional filters for ListAgents.
type ListAgentsOptions struct {
	Status string
	Team   string
	Search string
	Limit  int
	Offset int
}

// ── Sessions ──────────────────────────────────────────────────────────────────

// Session represents an agent session.
type Session struct {
	SessionID string     `json:"session_id"`
	AgentID   string     `json:"agent_id"`
	JWT       string     `json:"jwt"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at"`
	Status    string     `json:"status"`
	// TenantID identifies the owning tenant. Empty in single-tenant mode.
	TenantID string `json:"tenant_id,omitempty"`
}

// StartSessionOptions configures optional parameters for StartSession.
type StartSessionOptions struct {
	// User optionally binds the session to an end-user identity.
	User *UserBinding
	// SourceIP optionally records the client IP that initiated the session.
	// Forwarded as `source_ip` in the StartSession request body.
	SourceIP string
}

// ── Policy ────────────────────────────────────────────────────────────────────

// PolicySimulateRequest is the payload for a Cedar policy simulation.
//
// Context and User are optional. When set, they populate the Cedar evaluation
// context so policy rules can discriminate on request metadata (e.g.
// `context.path`, `context.user.id`, `context.user.trust`). The server
// populates the same shape at runtime for gateway-intercepted traffic, so a
// rule written against `context.user.trust == "verified"` fires identically
// whether the caller is the gateway or the framework-middleware SDK.
type PolicySimulateRequest struct {
	AgentID  string                 `json:"agent_id"`
	Action   string                 `json:"action"`
	Resource string                 `json:"resource"`
	Context  map[string]interface{} `json:"context,omitempty"`
	User     *SimulateUser          `json:"user,omitempty"`
}

// SimulateUser is the optional end-user identity forwarded to
// SimulatePolicy for Cedar evaluation. The server serialises this into
// `context.user.{id,email,trust,attributes}`.
//
// Trust is narrowed to "trusted" | "verified" at the wire layer — service
// identities are handled via session-binding (UserBinding.Service) rather
// than forwarded on per-request simulates. See SDK_E2E_DESIGN_DECISIONS.md
// §D4.
type SimulateUser struct {
	ID         string            `json:"id"`
	Email      string            `json:"email,omitempty"`
	Trust      string            `json:"trust,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// PolicySimulateResponse is the result of a Cedar policy simulation.
//
// Compiled is Task 2.1.8 (G41) — true when the decision was produced by
// evaluating an inline policy_source supplied via
// AdminClient.Policies.SimulateWithSource. Absent on the deployed-policy
// path so pre-2.1.8 callers see no wire change.
type PolicySimulateResponse struct {
	Outcome  PolicyOutcome `json:"outcome"`
	RuleID   *string       `json:"rule_id"`
	Reason   *string       `json:"reason"`
	Advice   []string      `json:"advice,omitempty"`
	Compiled *bool         `json:"compiled,omitempty"`
}

// PolicySimulateInlineRequest is the payload for SimulateWithSource (Task
// 2.1.8 / G41). Same shape as PolicySimulateRequest minus AgentID and
// PolicySource (both provided as positional arguments on the method).
type PolicySimulateInlineRequest struct {
	Action   string                 `json:"action"`
	Resource string                 `json:"resource"`
	Context  map[string]interface{} `json:"context,omitempty"`
	User     *SimulateUser          `json:"user,omitempty"`
}

// ── Audit ─────────────────────────────────────────────────────────────────────

// AuditEvent represents a single entry in the audit log.
type AuditEvent struct {
	EventID   string                 `json:"event_id"`
	EventType string                 `json:"event_type"`
	Ts        time.Time              `json:"ts"`
	AgentID   *string                `json:"agent_id"`
	SessionID *string                `json:"session_id"`
	Actor     *string                `json:"actor"`
	Tool      *string                `json:"tool"`
	Resource  *string                `json:"resource"`
	Outcome   *string                `json:"outcome"`
	RiskScore float64                `json:"risk_score"`
	Detail    map[string]interface{} `json:"detail"`
}

// AuditIngestRequest is the payload for ingesting a custom audit event.
type AuditIngestRequest struct {
	AgentID   string                 `json:"agent_id"`
	SessionID string                 `json:"session_id"`
	EventType string                 `json:"event_type"`
	Outcome   string                 `json:"outcome,omitempty"`
	Tool      string                 `json:"tool,omitempty"`
	Resource  string                 `json:"resource,omitempty"`
	// ResourceID is a developer-supplied resource identifier (e.g.
	// patient_id, order_id) surfaced as a top-level indexed column on
	// audit_events. Sprint 1.1.1 / G40.
	ResourceID string                 `json:"resource_id,omitempty"`
	Detail     map[string]interface{} `json:"detail,omitempty"`
	// SourceIP optionally records the client IP that initiated the action.
	SourceIP string `json:"source_ip,omitempty"`
	// TraceID (Sprint 3.3) is the W3C trace id (32 lowercase hex chars)
	// correlating this event with the distributed trace that produced it.
	// The SDK auto-populates this from the active OpenTelemetry span (or a
	// minted fallback) when empty.
	TraceID string `json:"trace_id,omitempty"`
	// SpanID (Sprint 2.8.2.5) is the W3C span id (16 lowercase hex chars)
	// identifying the specific operation within a trace. Auto-populated
	// alongside TraceID from the same traceparent context.
	SpanID string `json:"span_id,omitempty"`
	// ParentSpanID (Sprint 2.8.2.5) is the parent span id (16 hex chars)
	// for nested operations. Root spans leave this empty. Framework
	// wrappers can override when creating child spans for sub-operations.
	ParentSpanID string `json:"parent_span_id,omitempty"`
}

// ── Alerts ────────────────────────────────────────────────────────────────────

// Alert is a security alert generated by the Agentum platform.
type Alert struct {
	AlertID   string                 `json:"alert_id"`
	Ts        time.Time              `json:"ts"`
	AgentID   *string                `json:"agent_id"`
	AlertType string                 `json:"alert_type"`
	Severity  AlertSeverity          `json:"severity"`
	Title     string                 `json:"title"`
	Detail    map[string]interface{} `json:"detail"`
	Acked     bool                   `json:"acked"`
	AckedBy   *string                `json:"acked_by"`
	AckedAt   *time.Time             `json:"acked_at"`
}

// ── Vault / Credentials ───────────────────────────────────────────────────────

// CredentialLease is an issued short-lived credential.
type CredentialLease struct {
	LeaseID     string    `json:"lease_id"`
	AgentID     string    `json:"agent_id"`
	ServiceName string    `json:"service_name"`
	Value       string    `json:"value"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// IssueCredentialRequest is the payload for issuing a vault credential.
type IssueCredentialRequest struct {
	AgentID     string `json:"agent_id"`
	ServiceName string `json:"service_name"`
}

// ── Shadow Agents ─────────────────────────────────────────────────────────────

// ShadowAgent is an unregistered agent detected by the gateway.
type ShadowAgent struct {
	ShadowID          string    `json:"shadow_id"`
	SourceIP          *string   `json:"source_ip"`
	DetectedFramework *string   `json:"detected_framework"`
	Endpoint          *string   `json:"endpoint"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
	RequestCount      int       `json:"request_count"`
	Promoted          bool      `json:"promoted"`
}

// ── MCP Servers ───────────────────────────────────────────────────────────────

// McpServer represents a registered MCP server.
type McpServer struct {
	ServerID    string    `json:"server_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	URL         string    `json:"url"`
	AuthType    string    `json:"auth_type"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ── Health ────────────────────────────────────────────────────────────────────

// HealthResponse is the API health payload.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
}

// ── HITL ──────────────────────────────────────────────────────────────────────

// HitlRequest represents a pending human-in-the-loop approval request.
type HitlRequest struct {
	RequestID      string     `json:"request_id"`
	AgentID        string     `json:"agent_id"`
	SessionID      *string    `json:"session_id"`
	Action         string     `json:"action"`
	Resource       string     `json:"resource"`
	Reason         *string    `json:"reason"`
	Status         string     `json:"status"`
	DecidedBy      *string    `json:"decided_by"`
	DecisionReason *string    `json:"decision_reason"`
	CreatedAt      time.Time  `json:"created_at"`
	DecidedAt      *time.Time `json:"decided_at"`
}

// HitlDecision is the payload for approving or denying a HITL request.
type HitlDecision struct {
	Decision string `json:"decision"` // "approve" or "deny"
	Reason   string `json:"reason,omitempty"`
}

// HitlDecisionResponse is the result of deciding on a HITL request.
type HitlDecisionResponse struct {
	RequestID      string     `json:"request_id"`
	Status         string     `json:"status"`
	DecidedBy      *string    `json:"decided_by"`
	DecisionReason *string    `json:"decision_reason"`
	DecidedAt      time.Time  `json:"decided_at"`
}

// ── Delegation ────────────────────────────────────────────────────────────────

// IssueDelegationRequest is the payload for issuing a delegation token.
type IssueDelegationRequest struct {
	DelegateID string   `json:"delegate_id"`
	Scope      []string `json:"scope"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

// DelegationResponse contains the issued delegation token.
type DelegationResponse struct {
	DelegationToken string    `json:"delegation_token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// DelegationVerifyResponse is the result of verifying a delegation token.
type DelegationVerifyResponse struct {
	Valid       bool      `json:"valid"`
	DelegatorID *string   `json:"delegator_id"`
	DelegateID  *string   `json:"delegate_id"`
	Scope       []string  `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at"`
}

// ── Policy proposals (Sprint 2.1.5) ──────────────────────────────────────────

// ProposalStatus is the lifecycle state of a Cedar policy proposal.
type ProposalStatus string

const (
	ProposalStatusPending   ProposalStatus = "pending"
	ProposalStatusApproved  ProposalStatus = "approved"
	ProposalStatusRejected  ProposalStatus = "rejected"
	ProposalStatusWithdrawn ProposalStatus = "withdrawn"
)

// CreateProposalRequest is the payload for POST /policies/proposals.
// Callers MUST set exactly one of CedarSource or DeclarativeSpec; the
// server returns 422 otherwise. Note is an optional reviewer hint
// stored alongside the pending row.
//
// DeclarativeSpec is typed as map[string]any to avoid pulling the admin
// package's DeclarativePolicySpec into the runtime client — the field is
// serialised verbatim (camelCase → snake_case at the DSL boundary is the
// caller's responsibility; use the admin PolicyBuilder when possible).
type CreateProposalRequest struct {
	AgentID         string         `json:"agent_id"`
	CedarSource     string         `json:"cedar_source,omitempty"`
	DeclarativeSpec map[string]any `json:"declarative_spec,omitempty"`
	Note            string         `json:"note,omitempty"`
}

// CreateProposalResponse is returned by POST /policies/proposals.
type CreateProposalResponse struct {
	ProposalID   string         `json:"proposal_id"`
	TenantID     string         `json:"tenant_id"`
	AgentID      string         `json:"agent_id"`
	ProposedBy   string         `json:"proposed_by"`
	ProposedAt   string         `json:"proposed_at"`
	Status       ProposalStatus `json:"status"`
	// AuthorMode is "manual" or "declarative" — surfaced at the top level
	// so dashboards can pick the right preview without sniffing payload
	// columns.
	AuthorMode   string `json:"author_mode"`
	ReviewerNote string `json:"reviewer_note,omitempty"`
}

// PolicyProposal mirrors routes/policy_proposals.rs::ProposalRecord.
// Exactly one of CedarSource / DeclarativeSpec is populated per row.
type PolicyProposal struct {
	ProposalID      string         `json:"proposal_id"`
	TenantID        string         `json:"tenant_id"`
	AgentID         string         `json:"agent_id"`
	ProposedBy      string         `json:"proposed_by"`
	ProposedAt      string         `json:"proposed_at"`
	CedarSource     string         `json:"cedar_source,omitempty"`
	DeclarativeSpec map[string]any `json:"declarative_spec,omitempty"`
	Status          ProposalStatus `json:"status"`
	ReviewedBy      string         `json:"reviewed_by,omitempty"`
	ReviewedAt      string         `json:"reviewed_at,omitempty"`
	ReviewerNote    string         `json:"reviewer_note,omitempty"`
}

// ListProposalsQuery narrows a GET /policies/proposals call.
type ListProposalsQuery struct {
	Status  ProposalStatus
	AgentID string
}

// ListProposalsResponse is returned by GET /policies/proposals.
type ListProposalsResponse struct {
	Proposals []PolicyProposal `json:"proposals"`
	Total     int              `json:"total"`
}

// ReviewProposalRequest is the optional body for approve / reject routes.
type ReviewProposalRequest struct {
	ReviewerNote string `json:"reviewer_note,omitempty"`
}

// ApproveProposalResponse is returned by POST /policies/proposals/:id/approve.
type ApproveProposalResponse struct {
	ProposalID  string         `json:"proposal_id"`
	Status      ProposalStatus `json:"status"`
	ReviewedBy  string         `json:"reviewed_by"`
	ReviewedAt  string         `json:"reviewed_at"`
	AppliedPath string         `json:"applied_path"`
}

// RejectProposalResponse is returned by POST /policies/proposals/:id/reject.
type RejectProposalResponse struct {
	ProposalID string         `json:"proposal_id"`
	Status     ProposalStatus `json:"status"`
	ReviewedBy string         `json:"reviewed_by"`
	ReviewedAt string         `json:"reviewed_at"`
}

// WithdrawProposalResponse is returned by POST /policies/proposals/:id/withdraw.
type WithdrawProposalResponse struct {
	ProposalID string         `json:"proposal_id"`
	Status     ProposalStatus `json:"status"`
}

// ── MITM proxy configuration (Sprint 2.3.1) ──────────────────────────────────

// MitmInstallCa describes how Agentum should trust its CA in the process.
type MitmInstallCa string

const (
	// MitmInstallEnvOnly writes the CA to disk and exposes it via
	// SSL_CERT_FILE / NODE_EXTRA_CA_CERTS-style env vars.  Default.
	MitmInstallEnvOnly MitmInstallCa = "env-only"
	// MitmInstallNever writes the CA to disk but does not mutate env.
	MitmInstallNever MitmInstallCa = "never"
	// MitmInstallSystem is reserved for future OS trust-store install.
	// Currently falls back to env-only with a log warning.
	MitmInstallSystem MitmInstallCa = "system"
)

// MitmProxyOptions configures (*Client).ConfigureMitmProxy.
//
// All fields are optional.  Zero values mean "use sensible defaults":
// enroll with the client's API key, write the CA to ~/.agentum/ca.pem,
// set HTTPS_PROXY / HTTP_PROXY / SSL_CERT_FILE, derive the proxy URL
// from the client's base URL at port 7070.
type MitmProxyOptions struct {
	// ProxyURL overrides the derived proxy URL. When set without
	// userinfo, the enrollment's proxy_token is injected as basic-auth.
	ProxyURL string
	// InstallCa controls CA trust. Defaults to MitmInstallEnvOnly.
	InstallCa MitmInstallCa
	// SetProcessEnv publishes HTTPS_PROXY + SSL_CERT_FILE. Defaults to true.
	// A pointer so the zero value means "unspecified → default true".
	SetProcessEnv *bool
	// CaPath is the file path to write the downloaded CA cert.
	// Defaults to ~/.agentum/ca.pem.
	CaPath string
	// APIKey overrides the client's configured management API key.
	APIKey string
	// Name is the agent display name used during enrollment.
	// Defaults to os.Args[0] base name.
	Name string
	// Purpose is a human-readable agent description shown in the dashboard.
	Purpose string
	// ProxyPort is the MITM gateway port used when ProxyURL is blank.
	// Defaults to 7070.
	ProxyPort int
}

// MitmProxyConfig is the result of (*Client).ConfigureMitmProxy.
//
// ProxyURL already contains the short-lived ProxyToken as basic-auth
// credentials, so most HTTP clients only need HTTPS_PROXY + a trusted CA
// path to route traffic through the gateway.
type MitmProxyConfig struct {
	AgentID             string
	SessionID           string
	SessionJWT          string
	ProxyToken          string
	ProxyTokenExpiresAt string
	ProxyURL            string
	CaPath              string
}
