package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// PolicyBuilder assembles a DeclarativePolicySpec one rule at a time and
// applies it server-side via POST /policies/declarative/:agent_id.
//
// Example:
//
//	result, err := admin.Policies.Builder("agent-1").
//	    PermitHTTP(HTTPRuleInput{Method: "GET", Host: "api.example.com", PathLike: "/orders/*"}).
//	    ForbidHTTP(HTTPRuleInput{Method: "DELETE", Host: "api.example.com"}).
//	    PermitMCP(MCPRuleInput{
//	        Server: "jira",
//	        Tool:   "create_issue",
//	        WhenUser: UserAttributeEquals("role", "admin"),
//	    }).
//	    Apply(ctx)
//
// Builder methods chain. Validation errors are deferred to Apply (and also
// surface in Build); the builder never panics. Calling Build on a builder
// whose inputs are malformed returns both the (partial) spec and an error.
type PolicyBuilder struct {
	http    *httpClient
	agentID string
	rules   []DeclarativeRule
	errs    []error
	// Role shortcut state (Task 1.4.6 — G31). Kept as a map so
	// re-declaring the same role name replaces the previous entry.
	roles            map[string]DeclarativeRoleDefinition
	userRoleFieldVal string // "" = unset
}

// HTTPRuleInput is the ergonomic, camelCase-translated input for
// PermitHTTP / ForbidHTTP. The builder handles the "http" discriminant.
type HTTPRuleInput struct {
	Method      string // required: GET | POST | PUT | DELETE | PATCH
	Host        string // required
	PathLike    string // optional
	WhenUser    DeclarativeUserCondition
	WhenContext DeclarativeContextCondition // optional (Task 1.4.8 — G38)
}

// MCPRuleInput is the ergonomic input for PermitMCP / ForbidMCP.
//
// Server is optional (Task 1.4.4 — G23). Leave empty (or set to "") to
// match ANY registered MCP server; set it to a registered server name to
// gate the rule via `context.mcp_server_name`.
type MCPRuleInput struct {
	Server      string // optional; empty means "any server"
	Tool        string // required
	WhenUser    DeclarativeUserCondition
	WhenContext DeclarativeContextCondition // optional (Task 1.4.8 — G38)
}

// validHTTPMethods is the set of wire strings accepted by PermitHTTP /
// ForbidHTTP. "*" is the Task 1.4.6 — G30 wildcard: the server expands it
// to `action in [http.get, ..., http.patch]` in a single compiled rule.
var validHTTPMethods = map[string]struct{}{
	"GET": {}, "POST": {}, "PUT": {}, "DELETE": {}, "PATCH": {}, "*": {},
}

// AllActionsRuleInput is the payload for PermitAny / ForbidAny (Task 1.4.6
// — G30). Pair WhenUser with an AttributeEquals guard unless you truly
// want an unconditional permit.
type AllActionsRuleInput struct {
	WhenUser    DeclarativeUserCondition
	WhenContext DeclarativeContextCondition // optional (Task 1.4.8 — G38)
}

// RoleInput is the payload for Role() (Task 1.4.6 — G31). Either field
// may be nil (absent on the wire), the wildcard via RolePatternAll(), or
// a pattern slice via RolePatternPatterns(...).
type RoleInput struct {
	Allow *DeclarativeRolePatternList
	Deny  *DeclarativeRolePatternList
}

// UserEmailLike is a convenience constructor for the EmailLike
// user-condition variant.
func UserEmailLike(pattern string) DeclarativeEmailLike {
	return DeclarativeEmailLike{Kind: "email_like", Pattern: pattern}
}

// UserAttributeEquals is a convenience constructor for the AttributeEquals
// user-condition variant.
func UserAttributeEquals(key, value string) DeclarativeAttributeEquals {
	return DeclarativeAttributeEquals{Kind: "attribute_equals", Key: key, Value: value}
}

// UserTrustEquals is a convenience constructor for the TrustEquals
// user-condition variant. Trust must be "trusted", "verified", or "service".
func UserTrustEquals(trust string) DeclarativeTrustEquals {
	return DeclarativeTrustEquals{Kind: "trust_equals", Trust: trust}
}

// PermitHTTP stages a permit HTTP rule.
func (b *PolicyBuilder) PermitHTTP(r HTTPRuleInput) *PolicyBuilder {
	return b.httpRule(true, r)
}

// ForbidHTTP stages a forbid HTTP rule.
func (b *PolicyBuilder) ForbidHTTP(r HTTPRuleInput) *PolicyBuilder {
	return b.httpRule(false, r)
}

// PermitMCP stages a permit MCP tools/call rule.
func (b *PolicyBuilder) PermitMCP(r MCPRuleInput) *PolicyBuilder {
	return b.mcpRule(true, r)
}

// ForbidMCP stages a forbid MCP tools/call rule.
func (b *PolicyBuilder) ForbidMCP(r MCPRuleInput) *PolicyBuilder {
	return b.mcpRule(false, r)
}

// PermitAny stages a permit god-mode rule (Task 1.4.6 — G30). Matches
// any action against any resource. Pair r.WhenUser with an attribute-
// equals guard unless you truly want an unconditional permit.
func (b *PolicyBuilder) PermitAny(r AllActionsRuleInput) *PolicyBuilder {
	return b.allActionsRule(true, r)
}

// ForbidAny stages a forbid god-mode rule (Task 1.4.6 — G30).
func (b *PolicyBuilder) ForbidAny(r AllActionsRuleInput) *PolicyBuilder {
	return b.allActionsRule(false, r)
}

// Role declares an RBAC role (Task 1.4.6 — G31). The server expands the
// role into concrete rules with an injected WhenUser attribute-equals
// guard on the caller's role attribute (see UserRoleField, default
// "role").
//
// Re-declaring the same name replaces the previous definition — matches
// Go map semantics and the TS/Python/Rust wire shape.
//
// Use RolePatternAll / RolePatternPatterns to build the Allow / Deny
// pointers.
func (b *PolicyBuilder) Role(name string, def RoleInput) *PolicyBuilder {
	if name == "" || strings.TrimSpace(name) == "" {
		b.errs = append(b.errs, errors.New("role name must be non-empty"))
		return b
	}
	if b.roles == nil {
		b.roles = make(map[string]DeclarativeRoleDefinition)
	}
	b.roles[name] = DeclarativeRoleDefinition{Allow: def.Allow, Deny: def.Deny}
	return b
}

// UserRoleField overrides the attribute key on context.user.attributes
// that holds the caller's role string. Defaults to "role" server-side
// when unset.
func (b *PolicyBuilder) UserRoleField(field string) *PolicyBuilder {
	if field == "" || strings.TrimSpace(field) == "" {
		b.errs = append(b.errs, errors.New("UserRoleField must be non-empty"))
		return b
	}
	b.userRoleFieldVal = field
	return b
}

// RuleCount returns the number of rules currently staged.
func (b *PolicyBuilder) RuleCount() int { return len(b.rules) }

// RoleCount returns the number of roles currently declared.
func (b *PolicyBuilder) RoleCount() int { return len(b.roles) }

// Reset discards staged rules, role definitions, the user-role-field
// override, and validation errors. The builder is reusable afterwards.
func (b *PolicyBuilder) Reset() *PolicyBuilder {
	b.rules = b.rules[:0]
	b.errs = b.errs[:0]
	for k := range b.roles {
		delete(b.roles, k)
	}
	b.userRoleFieldVal = ""
	return b
}

// Build returns the wire-shape DeclarativePolicySpec without sending. If
// any staged inputs were invalid, err is non-nil and aggregates all
// failures (use errors.Is / errors.As to unwrap individual issues).
func (b *PolicyBuilder) Build() (DeclarativePolicySpec, error) {
	rulesCopy := make([]DeclarativeRule, len(b.rules))
	copy(rulesCopy, b.rules)
	spec := DeclarativePolicySpec{
		AgentID: b.agentID,
		Rules:   rulesCopy,
	}
	if len(b.roles) > 0 {
		// Shallow-copy the map; DeclarativeRoleDefinition values are
		// structs whose pointer fields (Allow/Deny) reference
		// caller-owned constructors — those aren't mutated by the
		// builder, so a shallow copy is sufficient to keep Build
		// snapshots stable.
		rcopy := make(map[string]DeclarativeRoleDefinition, len(b.roles))
		for k, v := range b.roles {
			rcopy[k] = v
		}
		spec.Roles = rcopy
	}
	if b.userRoleFieldVal != "" {
		spec.UserRoleField = b.userRoleFieldVal
	}
	if len(b.errs) > 0 {
		return spec, errors.Join(b.errs...)
	}
	return spec, nil
}

// Apply compiles and applies the spec server-side. Emits
// POST /policies/declarative/:agent_id. Returns the compiled Cedar, the
// server-assigned timestamp, and the policy ID.
//
// If any staged input was invalid, Apply returns a joined error without
// hitting the network.
func (b *PolicyBuilder) Apply(ctx context.Context) (*ApplyDeclarativeResponse, error) {
	spec, err := b.Build()
	if err != nil {
		return nil, err
	}
	var resp ApplyDeclarativeResponse
	path := "policies/declarative/" + b.agentID
	if err := b.http.post(ctx, path, spec, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ── internals ──────────────────────────────────────────────────────────

func (b *PolicyBuilder) httpRule(permit bool, r HTTPRuleInput) *PolicyBuilder {
	// Preserve the wildcard "*" verbatim; upper-case every other input
	// so callers can pass "get" or "Post" interchangeably with "GET".
	method := r.Method
	if method != "*" {
		method = strings.ToUpper(method)
	}
	if _, ok := validHTTPMethods[method]; !ok {
		b.errs = append(b.errs, fmt.Errorf(
			"http rule: method must be one of GET/POST/PUT/DELETE/PATCH/*, got %q", r.Method))
		return b
	}
	if r.Host == "" {
		b.errs = append(b.errs, errors.New("http rule: host is required"))
		return b
	}
	rule := DeclarativeHTTPRule{
		Kind:   "http",
		Permit: permit,
		Method: method,
		Host:   r.Host,
	}
	if r.PathLike != "" {
		rule.PathLike = r.PathLike
	}
	if r.WhenUser != nil {
		rule.WhenUser = r.WhenUser
	}
	if r.WhenContext != nil {
		rule.WhenContext = r.WhenContext
	}
	b.rules = append(b.rules, rule)
	return b
}

func (b *PolicyBuilder) mcpRule(permit bool, r MCPRuleInput) *PolicyBuilder {
	if r.Tool == "" {
		b.errs = append(b.errs, errors.New("mcp rule: tool is required"))
		return b
	}
	// Server is optional (Task 1.4.4 — G23). Empty means "any registered
	// MCP server"; the DeclarativeMCPToolRule's `omitempty` tag elides the
	// field from the wire shape so the server treats it as None.
	rule := DeclarativeMCPToolRule{
		Kind:   "mcp_tool",
		Permit: permit,
		Server: r.Server,
		Tool:   r.Tool,
	}
	if r.WhenUser != nil {
		rule.WhenUser = r.WhenUser
	}
	if r.WhenContext != nil {
		rule.WhenContext = r.WhenContext
	}
	b.rules = append(b.rules, rule)
	return b
}

func (b *PolicyBuilder) allActionsRule(permit bool, r AllActionsRuleInput) *PolicyBuilder {
	rule := DeclarativeAllActionsRule{Kind: "all_actions", Permit: permit}
	if r.WhenUser != nil {
		rule.WhenUser = r.WhenUser
	}
	if r.WhenContext != nil {
		rule.WhenContext = r.WhenContext
	}
	b.rules = append(b.rules, rule)
	return b
}
