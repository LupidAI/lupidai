// Package admin is the management-plane surface of the Agentum Go SDK.
//
// Import this package for admin verbs (agent registration, policy CRUD, MCP
// server management, API-key minting). The runtime-only surface lives in the
// parent "github.com/agentum/agentum-go/agentum" package; apps that never
// perform admin work can depend only on that package.
//
// Quick start:
//
//	import (
//	    "context"
//	    "github.com/agentum/agentum-go/agentum/admin"
//	)
//
//	c := admin.NewAdminClient(admin.Config{
//	    BaseURL: "http://localhost:7071",
//	    APIKey:  os.Getenv("AGENTUM_ADMIN_KEY"),
//	})
//	defer c.Close()
//
//	if err := c.Policies.Put(ctx, "agent-uuid", "permit(principal, action, resource);"); err != nil {
//	    log.Fatal(err)
//	}
package admin

import (
	"encoding/json"
	"fmt"

	"github.com/agentum/agentum-go/agentum"
)

// MintApiKeyRequest is the payload for APIKeysAPI.Mint.
type MintApiKeyRequest struct {
	Email         string   `json:"email"`
	Role          string   `json:"role"`
	TenantID      string   `json:"tenant_id,omitempty"`
	AgentScope    string   `json:"agent_scope,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	IPAllowCIDRs  []string `json:"ip_allow_cidrs,omitempty"`
	ScopeFeatures []string `json:"scope_features,omitempty"`
}

// MintApiKeyResponse is the result of APIKeysAPI.Mint.
//
// Plaintext is returned exactly once — there is no way to recover it later;
// store it in a secrets manager immediately.
type MintApiKeyResponse struct {
	ID         string `json:"id"`
	Plaintext  string `json:"plaintext"`
	TenantID   string `json:"tenant_id"`
	Email      string `json:"email"`
	Role       string `json:"role"`
	AgentScope string `json:"agent_scope,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// ApiKeyMetadata is one row returned by APIKeysAPI.List.
type ApiKeyMetadata struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	Email         string `json:"email"`
	Role          string `json:"role"`
	CreatedBy     string `json:"created_by,omitempty"`
	CreatedAt     string `json:"created_at"`
	RevokedAt     string `json:"revoked_at,omitempty"`
	LastUsedAt    string `json:"last_used_at,omitempty"`
	AgentScope    string `json:"agent_scope,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	IPAllowCIDRs  string `json:"ip_allow_cidrs,omitempty"`
	ScopeFeatures string `json:"scope_features,omitempty"`
	RotatedToID   string `json:"rotated_to_id,omitempty"`
	GraceUntil    string `json:"grace_until,omitempty"`
}

// RotateApiKeyResponse is the result of APIKeysAPI.Rotate.
//
// The SDK normalises the server's snake_case names to camel-case-ish field
// names that match the cross-SDK stable contract.
type RotateApiKeyResponse struct {
	NewKeyID      string
	NewPlaintext  string
	OldKeyID      string
	OldGraceUntil string
}

// RegisterMcpServerRequest is the payload for McpAPI.RegisterServer.
//
// For OAuth 2.0 client-credentials servers (Sprint 2.4.3, G29) set
// AuthType = "oauth2_cc" and populate OAuthClientID, OAuthClientSecret,
// OAuthTokenURL (plus optional OAuthScopes). Prefer
// McpAPI.RegisterOAuthServer for better ergonomics.
type RegisterMcpServerRequest struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	Description    string `json:"description,omitempty"`
	AuthType       string `json:"auth_type,omitempty"`
	AuthHeaderName string `json:"auth_header_name,omitempty"`
	APIKey         string `json:"api_key,omitempty"`
	Status         string `json:"status,omitempty"`

	// OAuth 2.0 client-credentials fields (Sprint 2.4.3 — G29).
	// Required together when AuthType == "oauth2_cc".
	OAuthClientID     string `json:"oauth_client_id,omitempty"`
	OAuthClientSecret string `json:"oauth_client_secret,omitempty"`
	OAuthTokenURL     string `json:"oauth_token_url,omitempty"`
	OAuthScopes       string `json:"oauth_scopes,omitempty"`

	// External secrets manager fields (Sprint 2.4.6 — G47). Set
	// CredentialSource to "aws_sm", "hashicorp", or "azure_kv" plus
	// CredentialRef to resolve the credential at injection time from a
	// customer-managed secrets backend rather than the static APIKey
	// field. Mutually exclusive with both APIKey and the OAuth fields.
	CredentialSource          string `json:"credential_source,omitempty"`
	CredentialRef             string `json:"credential_ref,omitempty"`
	CredentialCacheTTLSeconds int64  `json:"credential_cache_ttl_seconds,omitempty"`
}

// UpdateMcpServerRequest is the patch body for McpAPI.UpdateServer.
type UpdateMcpServerRequest struct {
	Name           string `json:"name,omitempty"`
	URL            string `json:"url,omitempty"`
	Description    string `json:"description,omitempty"`
	AuthType       string `json:"auth_type,omitempty"`
	AuthHeaderName string `json:"auth_header_name,omitempty"`
	APIKey         string `json:"api_key,omitempty"`
	Status         string `json:"status,omitempty"`
}

// RegisterMcpServerResponse is returned by McpAPI.RegisterServer and
// McpAPI.UpdateServer.
type RegisterMcpServerResponse struct {
	ServerID       string `json:"server_id"`
	Name           string `json:"name"`
	URL            string `json:"url"`
	AuthType       string `json:"auth_type"`
	Status         string `json:"status"`
	HasAPIKey      bool   `json:"has_api_key"`
	HasOAuthConfig bool   `json:"has_oauth_config,omitempty"`
	OAuthTokenURL  string `json:"oauth_token_url,omitempty"`
	OAuthScopes    string `json:"oauth_scopes,omitempty"`
	// Sprint 2.4.6 (G47): external secrets manager binding.
	// CredentialSource defaults to "static" for legacy servers.
	CredentialSource          string `json:"credential_source,omitempty"`
	CredentialRef             string `json:"credential_ref,omitempty"`
	CredentialCacheTTLSeconds int64  `json:"credential_cache_ttl_seconds,omitempty"`
	HasExternalCredential     bool   `json:"has_external_credential,omitempty"`
	CreatedAt                 string `json:"created_at"`
}

// RegisterMcpOAuthServerInput is the ergonomic input for
// McpAPI.RegisterOAuthServer (Sprint 2.4.3 — G29). Keeps OAuth parameters
// grouped under a single nested struct so the call site stays readable.
type RegisterMcpOAuthServerInput struct {
	Name           string
	URL            string
	Description    string
	AuthHeaderName string
	Status         string
	OAuth          OAuthClientCredentials
}

// OAuthClientCredentials is the RFC 6749 §4.4 parameter block.
type OAuthClientCredentials struct {
	ClientID     string
	ClientSecret string
	TokenURL     string
	// Scopes is a space-separated list, passed verbatim to the token
	// endpoint. Omit for IdPs that pick a default scope.
	Scopes string
}

// RegisterMcpExternalCredentialInput is the ergonomic input for
// McpAPI.RegisterWithExternalCredential (Sprint 2.4.6 — G47). The gateway
// resolves the credential at injection time from the named backend, so
// rotating the secret in the backend propagates without an Agentum API
// call or restart.
type RegisterMcpExternalCredentialInput struct {
	Name        string
	URL         string
	Description string
	// AuthType determines how the resolved value is injected into the
	// upstream HTTP request: "bearer" (default) wraps it as
	// "Bearer <value>", "header" / "" injects it verbatim into
	// AuthHeaderName.
	AuthType       string
	AuthHeaderName string
	Status         string
	Credential     ExternalCredentialBinding
}

// ExternalCredentialBinding addresses a secret in a customer-managed
// secrets backend.
type ExternalCredentialBinding struct {
	// Source must be one of "aws_sm", "hashicorp", or "azure_kv".
	Source string
	// Ref is backend-specific (AWS ARN/name, Vault path, Key Vault URL).
	Ref string
	// CacheTTLSeconds overrides the per-server cache TTL (default 300 s).
	// Values <= 0 fall back to the default.
	CacheTTLSeconds int64
}

// McpAccessGrant is the per-agent access grant returned by
// McpAPI.GrantAccess.
type McpAccessGrant struct {
	ServerID     string   `json:"server_id"`
	AgentID      string   `json:"agent_id"`
	AllowedTools []string `json:"allowed_tools"`
	CreatedAt    string   `json:"created_at"`
}

// WhoAmIResponse is the GET /whoami payload — the caller's resolved identity.
type WhoAmIResponse struct {
	Email         string   `json:"email"`
	Role          string   `json:"role"`
	TenantID      string   `json:"tenant_id"`
	AgentScope    string   `json:"agent_scope,omitempty"`
	ScopeFeatures []string `json:"scope_features,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
}

// AgentPolicyRecord is the Cedar policy associated with an agent.
type AgentPolicyRecord struct {
	// Source is the Cedar policy text, or empty when no policy has been
	// written for the agent.
	Source string
	// Note is populated when the server had no policy file, as a diagnostic
	// hint. Empty when a policy exists.
	Note string
}

// AgentAuditQuery is the filter set for AgentScopedAuditAPI.List.
//
// All fields are optional. From/To are RFC 3339 timestamps; UserTrust
// is one of "trusted" | "verified" | "service".
type AgentAuditQuery struct {
	EventType  string
	From       string
	To         string
	UserEmail  string
	UserTrust  string
	ResourceID string
	Limit      int
	Offset     int
}

// AuditListResponse is the envelope returned by GET /audit.
type AuditListResponse struct {
	Events    []agentum.AuditEvent `json:"events"`
	Total     int                  `json:"total"`
	PageCount int                  `json:"page_count"`
	Limit     int                  `json:"limit"`
	Offset    int                  `json:"offset"`
}

// DeclarativePolicySpec is the wire shape consumed by
// POST /policies/declarative/:agent_id. It compiles server-side to Cedar
// via the `agentum-policy-dsl` crate.
//
// Rules is a typed slice of DeclarativeRule; concrete values are
// DeclarativeHTTPRule or DeclarativeMCPToolRule. See PolicyBuilder for an
// ergonomic way to construct a spec.
type DeclarativePolicySpec struct {
	AgentID string            `json:"agent_id"`
	Rules   []DeclarativeRule `json:"rules"`
	// Roles is an optional RBAC shortcut section (Task 1.4.6 — G31). The
	// server expands each entry into concrete rules with an injected
	// `when_user` attribute-equals guard on `UserRoleField`. Omit (nil or
	// empty map) for policies that don't use the role shortcut.
	Roles map[string]DeclarativeRoleDefinition `json:"roles,omitempty"`
	// UserRoleField is the attribute key on `context.user.attributes` that
	// carries the caller's role string. Empty means "use the server
	// default (`role`)".
	UserRoleField string `json:"user_role_field,omitempty"`
}

// DeclarativeRoleDefinition is one role's allow / deny policy lists. Either
// list may be the wildcard sentinel (via RolePatternAll()) or a concrete
// pattern set (via RolePatternPatterns(...)). Pointer fields because a
// non-present list is semantically different from an explicitly-empty one.
type DeclarativeRoleDefinition struct {
	Allow *DeclarativeRolePatternList `json:"allow,omitempty"`
	Deny  *DeclarativeRolePatternList `json:"deny,omitempty"`
}

// DeclarativeRolePatternList is either:
//   - the wildcard sentinel "*" (All = true) — expands server-side to a
//     single AllActions rule, or
//   - a list of `<action>:<target>` pattern strings (Patterns).
//
// Because Go lacks sum types, the struct carries both representations; the
// custom JSON methods pick the right wire shape. Use the constructor
// functions RolePatternAll / RolePatternPatterns rather than setting fields
// directly.
type DeclarativeRolePatternList struct {
	All      bool
	Patterns []string
}

// RolePatternAll returns a role pattern list that compiles to a single
// god-mode rule (any action, any resource).
func RolePatternAll() *DeclarativeRolePatternList {
	return &DeclarativeRolePatternList{All: true}
}

// RolePatternPatterns returns a role pattern list from the supplied
// `<action>:<target>` strings. See templates.rs in the Rust DSL crate for
// the full pattern grammar.
func RolePatternPatterns(patterns ...string) *DeclarativeRolePatternList {
	return &DeclarativeRolePatternList{
		Patterns: append([]string(nil), patterns...),
	}
}

// MarshalJSON emits either the wildcard string "*" or the pattern array,
// matching the Rust DSL's custom Serialize impl and the TS type union
// (`"*" | string[]`).
func (p DeclarativeRolePatternList) MarshalJSON() ([]byte, error) {
	if p.All {
		return []byte(`"*"`), nil
	}
	if p.Patterns == nil {
		// An empty list still serialises as `[]` so the server sees an
		// explicit empty rather than `null`. Callers who want "absent"
		// should leave the parent pointer nil — that's what `omitempty`
		// on DeclarativeRoleDefinition.Allow/Deny is for.
		return []byte(`[]`), nil
	}
	return json.Marshal(p.Patterns)
}

// UnmarshalJSON accepts the string "*" or an array of pattern strings.
func (p *DeclarativeRolePatternList) UnmarshalJSON(data []byte) error {
	// Try string first.
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if s != "*" {
			return fmt.Errorf(
				"role pattern list string must be \"*\"; got %q", s,
			)
		}
		p.All = true
		p.Patterns = nil
		return nil
	}
	// Fall back to []string.
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf(
			"role pattern list must be \"*\" or []string; got: %s", data,
		)
	}
	p.All = false
	p.Patterns = list
	return nil
}

// DeclarativeAllActionsRule (Task 1.4.6 — G30) is the "god-mode" rule:
// matches any action against any resource. Typically paired with a
// WhenUser attribute-equals guard so it only applies to callers in a
// specific role.
type DeclarativeAllActionsRule struct {
	Kind        string                      `json:"kind"` // "all_actions"
	Permit      bool                        `json:"permit"`
	WhenUser    DeclarativeUserCondition    `json:"when_user,omitempty"`
	WhenContext DeclarativeContextCondition `json:"when_context,omitempty"`
}

func (DeclarativeAllActionsRule) isDeclarativeRule() {}

// DeclarativeRule is the marker interface implemented by
// DeclarativeHTTPRule and DeclarativeMCPToolRule. Go lacks sum types; the
// marker method is not called at runtime — it exists purely so the
// compiler will reject other types being passed as a rule.
//
// When decoded from JSON, callers should use
// DecodeDeclarativeRule to discriminate on the "kind" field.
type DeclarativeRule interface {
	isDeclarativeRule()
}

// DeclarativeHTTPRule authorises an outbound HTTP call. Kind is always
// "http" — omit it when constructing (the SDK sets it) or set it to "http"
// explicitly when decoding.
type DeclarativeHTTPRule struct {
	Kind        string                      `json:"kind"` // "http"
	Permit      bool                        `json:"permit"`
	Method      string                      `json:"method"` // GET | POST | PUT | DELETE | PATCH
	Host        string                      `json:"host"`
	PathLike    string                      `json:"path_like,omitempty"`
	WhenUser    DeclarativeUserCondition    `json:"when_user,omitempty"`
	WhenContext DeclarativeContextCondition `json:"when_context,omitempty"`
}

func (DeclarativeHTTPRule) isDeclarativeRule() {}

// DeclarativeMCPToolRule authorises an MCP tools/call invocation. Kind is
// always "mcp_tool".
//
// Server is optional (Task 1.4.4 — G23). When empty, the compiled Cedar
// matches ANY registered MCP server; when set, the server gates the rule
// via `context.mcp_server_name`. The `omitempty` tag means the zero value
// is elided from the wire shape (matching the Rust DSL's
// `Option<String>`).
type DeclarativeMCPToolRule struct {
	Kind        string                      `json:"kind"` // "mcp_tool"
	Permit      bool                        `json:"permit"`
	Server      string                      `json:"server,omitempty"`
	Tool        string                      `json:"tool"`
	WhenUser    DeclarativeUserCondition    `json:"when_user,omitempty"`
	WhenContext DeclarativeContextCondition `json:"when_context,omitempty"`
}

func (DeclarativeMCPToolRule) isDeclarativeRule() {}

// DecodeDeclarativeRule dispatches on the "kind" field of a JSON-encoded
// DeclarativeRule and returns the matching typed variant. Used by
// OpenAPIImportResult.DecodeRules and by any caller that receives a rule
// array from the server.
func DecodeDeclarativeRule(raw json.RawMessage) (DeclarativeRule, error) {
	var probe struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("probe kind: %w", err)
	}
	switch probe.Kind {
	case "http":
		var r DeclarativeHTTPRule
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("decode http rule: %w", err)
		}
		return r, nil
	case "mcp_tool":
		var r DeclarativeMCPToolRule
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("decode mcp_tool rule: %w", err)
		}
		return r, nil
	case "all_actions":
		var r DeclarativeAllActionsRule
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("decode all_actions rule: %w", err)
		}
		return r, nil
	default:
		return nil, fmt.Errorf("unknown rule kind %q", probe.Kind)
	}
}

// DeclarativeUserCondition is the marker interface for user-predicate
// variants used by WhenUser. Concrete types:
//   - DeclarativeEmailLike
//   - DeclarativeAttributeEquals
//   - DeclarativeTrustEquals
//
// Zero-value (nil) is valid and serialises as absent.
type DeclarativeUserCondition interface {
	isUserCondition()
}

// DeclarativeEmailLike → Cedar `context.user.email like "<pattern>"`.
type DeclarativeEmailLike struct {
	Kind    string `json:"kind"` // "email_like"
	Pattern string `json:"pattern"`
}

func (DeclarativeEmailLike) isUserCondition() {}

// DeclarativeAttributeEquals → Cedar `context.user.attributes["<key>"] == "<value>"`.
type DeclarativeAttributeEquals struct {
	Kind  string `json:"kind"` // "attribute_equals"
	Key   string `json:"key"`
	Value string `json:"value"`
}

func (DeclarativeAttributeEquals) isUserCondition() {}

// DeclarativeTrustEquals → Cedar `context.user.trust == "<trust>"`. Trust
// must be one of "trusted" | "verified" | "service".
type DeclarativeTrustEquals struct {
	Kind  string `json:"kind"` // "trust_equals"
	Trust string `json:"trust"`
}

func (DeclarativeTrustEquals) isUserCondition() {}

// DeclarativeContextCondition is the marker interface for the `when_context`
// predicate variants introduced in Task 1.4.8 (G38). Concrete types:
//   - DeclarativeFieldEquals
//   - DeclarativeFieldNotEquals
//   - DeclarativeFieldGreaterThan
//   - DeclarativeFieldLessThan
//
// The server evaluates these against `context.request_data`, which is a
// record of developer-extracted request-body fields the framework middleware
// surfaces via its `contextFromBody` callback. Zero-value (nil) is valid
// and serialises as absent.
//
// Cedar has no float type; the numeric variants use int64 (Cedar Long).
type DeclarativeContextCondition interface {
	isContextCondition()
}

// DeclarativeFieldEquals → Cedar `context.request_data["<field>"] == "<value>"`.
type DeclarativeFieldEquals struct {
	Kind  string `json:"kind"` // "field_equals"
	Field string `json:"field"`
	Value string `json:"value"`
}

func (DeclarativeFieldEquals) isContextCondition() {}

// DeclarativeFieldNotEquals → Cedar `context.request_data["<field>"] != "<value>"`.
type DeclarativeFieldNotEquals struct {
	Kind  string `json:"kind"` // "field_not_equals"
	Field string `json:"field"`
	Value string `json:"value"`
}

func (DeclarativeFieldNotEquals) isContextCondition() {}

// DeclarativeFieldGreaterThan → Cedar `context.request_data["<field>"] > <value>`.
// Value is a Cedar Long (signed 64-bit integer); Cedar rejects fractional
// numbers.
type DeclarativeFieldGreaterThan struct {
	Kind  string `json:"kind"` // "field_greater_than"
	Field string `json:"field"`
	Value int64  `json:"value"`
}

func (DeclarativeFieldGreaterThan) isContextCondition() {}

// DeclarativeFieldLessThan → Cedar `context.request_data["<field>"] < <value>`.
// Value is a Cedar Long (signed 64-bit integer); Cedar rejects fractional
// numbers.
type DeclarativeFieldLessThan struct {
	Kind  string `json:"kind"` // "field_less_than"
	Field string `json:"field"`
	Value int64  `json:"value"`
}

func (DeclarativeFieldLessThan) isContextCondition() {}

// ContextFieldEquals is a convenience constructor for DeclarativeFieldEquals.
func ContextFieldEquals(field, value string) DeclarativeFieldEquals {
	return DeclarativeFieldEquals{Kind: "field_equals", Field: field, Value: value}
}

// ContextFieldNotEquals is a convenience constructor for
// DeclarativeFieldNotEquals.
func ContextFieldNotEquals(field, value string) DeclarativeFieldNotEquals {
	return DeclarativeFieldNotEquals{Kind: "field_not_equals", Field: field, Value: value}
}

// ContextFieldGreaterThan is a convenience constructor for
// DeclarativeFieldGreaterThan.
func ContextFieldGreaterThan(field string, value int64) DeclarativeFieldGreaterThan {
	return DeclarativeFieldGreaterThan{Kind: "field_greater_than", Field: field, Value: value}
}

// ContextFieldLessThan is a convenience constructor for
// DeclarativeFieldLessThan.
func ContextFieldLessThan(field string, value int64) DeclarativeFieldLessThan {
	return DeclarativeFieldLessThan{Kind: "field_less_than", Field: field, Value: value}
}

// ApplyDeclarativeResponse is the server reply to
// POST /policies/declarative/:agent_id. Fields are snake_case on the
// wire; the Go struct keeps the canonical Go capitalisation.
type ApplyDeclarativeResponse struct {
	CompiledCedar string `json:"compiled_cedar"`
	AppliedAt     string `json:"applied_at"`
	PolicyID      string `json:"policy_id"`
}

// OpenAPIImportOptions is the input for PoliciesAPI.ImportFromOpenAPI (Task
// 1.6.12 — G53). Supply exactly one of Spec or SpecURL; supplying both or
// neither produces a client-side error before the round-trip.
//
// The server parses OpenAPI 3.x and Swagger 2.0, normalises path templates
// (`{id}` → `*`), groups contiguous paths sharing a two-segment prefix, and
// applies Overrides in order (first match wins). DryRun defaults to true —
// callers must explicitly set it to false to persist.
type OpenAPIImportOptions struct {
	AgentID       string            `json:"agent_id"`
	Spec          string            `json:"spec,omitempty"`
	SpecURL       string            `json:"spec_url,omitempty"`
	DefaultEffect string            `json:"default_effect,omitempty"`
	HostOverride  string            `json:"host_override,omitempty"`
	Overrides     []OpenAPIOverride `json:"overrides,omitempty"`
	DryRun        bool              `json:"dry_run"`
}

// OpenAPIOverride flips the effect on every generated rule whose method +
// path matches. PathPattern accepts either a bare glob (`"/admin/*"`) or the
// two-word form (`"DELETE /admin/*"`).
type OpenAPIOverride struct {
	PathPattern string `json:"path_pattern"`
	Effect      string `json:"effect"`
	Method      string `json:"method,omitempty"`
}

// OpenAPIImportResult is the server reply to POST /policies/import-openapi.
// Rules is the exact declarative rule list emitted; feed straight into
// PoliciesAPI.ApplyDeclarative to persist without recomputing. AppliedAt
// and PolicyID are populated only on DryRun=false responses.
type OpenAPIImportResult struct {
	Rules         []DeclarativeRule `json:"-"`
	RawRules      json.RawMessage   `json:"rules"`
	CompiledCedar string            `json:"compiled_cedar"`
	EndpointCount int               `json:"endpoint_count"`
	AppliedAt     string            `json:"applied_at,omitempty"`
	PolicyID      string            `json:"policy_id,omitempty"`
	DryRun        bool              `json:"dry_run"`
}

// DecodeRules decodes OpenAPIImportResult.RawRules into the typed Rules
// slice using the existing DeclarativeRule discriminator. Called
// automatically by PoliciesAPI.ImportFromOpenAPI before returning.
func (r *OpenAPIImportResult) DecodeRules() error {
	if len(r.RawRules) == 0 {
		r.Rules = nil
		return nil
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(r.RawRules, &raws); err != nil {
		return fmt.Errorf("decode rules envelope: %w", err)
	}
	out := make([]DeclarativeRule, 0, len(raws))
	for i, raw := range raws {
		rule, err := DecodeDeclarativeRule(raw)
		if err != nil {
			return fmt.Errorf("decode rules[%d]: %w", i, err)
		}
		out = append(out, rule)
	}
	r.Rules = out
	return nil
}

// BootstrapSpec is the Sprint 1.6.1 shape for atomic bulk onboarding.
// One call provisions a single agent plus its MCP servers, grants,
// declarative policies, and API keys. Loop for multi-agent fleets.
type BootstrapSpec struct {
	Agent      BootstrapAgentSpec      `json:"agent"`
	MCPServers []BootstrapMcpServer    `json:"mcp_servers,omitempty"`
	Grants     []BootstrapGrant        `json:"grants,omitempty"`
	Policies   map[string]interface{}  `json:"policies,omitempty"`
	APIKeys    []BootstrapAPIKey       `json:"api_keys,omitempty"`
}

// BootstrapAgentSpec is the agent section of a BootstrapSpec.
type BootstrapAgentSpec struct {
	Name           string   `json:"name"`
	OwnerEmail     string   `json:"owner_email"`
	Purpose        string   `json:"purpose"`
	Framework      string   `json:"framework"`
	OwnerTeam      string   `json:"owner_team,omitempty"`
	DeclaredTools  []string `json:"declared_tools,omitempty"`
	DataClasses    []string `json:"data_classes,omitempty"`
	PolicyProfile  string   `json:"policy_profile,omitempty"`
}

// BootstrapMcpServer is one MCP server registration / upsert.
type BootstrapMcpServer struct {
	Name        string                 `json:"name"`
	URL         string                 `json:"url"`
	Description string                 `json:"description,omitempty"`
	Auth        *BootstrapMcpAuth      `json:"auth,omitempty"`
	Status      string                 `json:"status,omitempty"`
}

// BootstrapMcpAuth wires the MCP server's auth knobs.
type BootstrapMcpAuth struct {
	Type       string `json:"type"`
	Token      string `json:"token,omitempty"`
	HeaderName string `json:"header_name,omitempty"`
}

// BootstrapGrant is one agent→server access grant.
type BootstrapGrant struct {
	MCPServerName string   `json:"mcp_server_name"`
	AllowedTools  []string `json:"allowed_tools,omitempty"`
}

// BootstrapAPIKey is one API key to mint under the just-bootstrapped agent.
// Labels are used for idempotent re-runs — callers that don't pass a label
// always mint a fresh key per call.
type BootstrapAPIKey struct {
	Role          string   `json:"role"`
	Label         string   `json:"label,omitempty"`
	AgentScope    string   `json:"agent_scope,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	IPAllowCIDRs  []string `json:"ip_allow_cidrs,omitempty"`
	ScopeFeatures []string `json:"scope_features,omitempty"`
	Email         string   `json:"email,omitempty"`
}

// BootstrapResult is the result of AdminClient.Bootstrap.
type BootstrapResult struct {
	Agent      BootstrapAgentResult       `json:"agent"`
	MCPServers []BootstrapMcpServerResult `json:"mcp_servers"`
	Grants     []BootstrapGrantResult     `json:"grants"`
	Policy     *BootstrapPolicyResult     `json:"policy,omitempty"`
	APIKeys    []BootstrapAPIKeyResult    `json:"api_keys"`
}

// BootstrapAgentResult identifies the agent provisioned or updated.
type BootstrapAgentResult struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	Created bool   `json:"created"`
}

// BootstrapMcpServerResult identifies one server row.
type BootstrapMcpServerResult struct {
	ServerID string `json:"server_id"`
	Name     string `json:"name"`
	Created  bool   `json:"created"`
}

// BootstrapGrantResult confirms an access grant.
type BootstrapGrantResult struct {
	MCPServerName string   `json:"mcp_server_name"`
	ServerID      string   `json:"server_id"`
	AllowedTools  []string `json:"allowed_tools"`
	Created       bool     `json:"created"`
}

// BootstrapPolicyResult confirms a declarative-policy apply.
type BootstrapPolicyResult struct {
	PolicyID  string `json:"policy_id"`
	Applied   bool   `json:"applied"`
	RuleCount int    `json:"rule_count"`
}

// BootstrapAPIKeyResult confirms an API key row.
// PlaintextKey is only populated when Created == true.
type BootstrapAPIKeyResult struct {
	ID            string `json:"id"`
	Label         string `json:"label,omitempty"`
	Role          string `json:"role"`
	AgentScope    string `json:"agent_scope,omitempty"`
	Created       bool   `json:"created"`
	PlaintextKey  string `json:"plaintext_key,omitempty"`
}

// Keep the agentum import alive for callers that transitively referenced
// agentum.RegisterAgentRequest via the prior BootstrapSpec shape.
var _ = agentum.RegisterAgentRequest{}
