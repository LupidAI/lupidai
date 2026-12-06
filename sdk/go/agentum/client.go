package agentum

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClientOption is a functional option for configuring a Client.
type ClientOption func(*Client)

// WithToken sets the Bearer JWT on the client.
func WithToken(token string) ClientOption {
	return func(c *Client) { c.token = token }
}

// WithAPIKey sets the API key sent as X-API-Key for management API auth.
func WithAPIKey(key string) ClientOption {
	return func(c *Client) { c.apiKey = key }
}

// WithTenantID sets the tenant identifier sent as X-Tenant-ID on every
// request. When the control plane runs in multi-tenant mode, this header
// scopes the caller to the given tenant. Leave unset in single-tenant
// deployments.
func WithTenantID(tenantID string) ClientOption {
	return func(c *Client) { c.tenantID = tenantID }
}

// WithHTTPClient replaces the default http.Client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) { c.http = hc }
}

// WithTimeout sets the per-request timeout (default: 15s).
func WithTimeout(d time.Duration) ClientOption {
	return func(c *Client) { c.http.Timeout = d }
}

// WithUserAgent overrides the User-Agent header.
func WithUserAgent(ua string) ClientOption {
	return func(c *Client) { c.userAgent = ua }
}

// WithTLSInsecure disables TLS certificate verification on the default HTTP
// transport. Intended for local development only — production deployments
// must leave verification enabled (the default).
func WithTLSInsecure(insecure bool) ClientOption {
	return func(c *Client) {
		tr := ensureCustomTransport(c)
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = insecure
	}
}

// WithCABundle configures the HTTP transport to trust the CA certificates
// in the given PEM file in addition to the system roots.
func WithCABundle(path string) ClientOption {
	return func(c *Client) {
		pem, err := os.ReadFile(path)
		if err != nil {
			c.caBundleErr = fmt.Errorf("agentum: read CA bundle %q: %w", path, err)
			return
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			c.caBundleErr = fmt.Errorf("agentum: no PEM certificates found in %q", path)
			return
		}
		tr := ensureCustomTransport(c)
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.RootCAs = pool
	}
}

// WithAuditBufferSize sets the audit flusher channel capacity. Defaults to 1024.
func WithAuditBufferSize(n int) ClientOption {
	return func(c *Client) {
		if n > 0 {
			c.auditBufferSize = n
		}
	}
}

// WithAuditBatchSize sets the maximum audit batch size. Defaults to 50.
func WithAuditBatchSize(n int) ClientOption {
	return func(c *Client) {
		if n > 0 {
			c.auditBatchSize = n
		}
	}
}

// WithAuditErrorHandler registers a callback invoked when audit events are
// dropped or fail delivery after retries.
func WithAuditErrorHandler(fn func(events []AuditIngestRequest, err error)) ClientOption {
	return func(c *Client) { c.auditErrorHandler = fn }
}

// WithTokenRefreshHook registers a callback invoked when the audit flusher
// receives a 401 while posting events. If the hook returns a new token, the
// batch is retried once with that token.
func WithTokenRefreshHook(fn func(ctx context.Context) (string, error)) ClientOption {
	return func(c *Client) { c.tokenRefreshHook = fn }
}

// WithTracingProvider plumbs an explicit W3C trace-context source into
// the SDK. Every outbound call invokes provider.ActiveContext(); when it
// returns `(ctx, true)` the SDK injects `traceparent: 00-<traceID>-<spanID>-<flags>`
// on the request. When the provider returns `(_, false)` (or the option is
// omitted entirely), the SDK mints a random W3C trace id per request so
// every outbound call remains trace-able even without an OTel stack.
//
// See Sprint 3.3 — OpenTelemetry End-to-End.
func WithTracingProvider(p TracingProvider) ClientOption {
	return func(c *Client) { c.tracingProvider = p }
}

// ensureCustomTransport swaps the client's default transport for a clone of
// http.DefaultTransport that we can freely mutate without aliasing the global.
func ensureCustomTransport(c *Client) *http.Transport {
	if tr, ok := c.http.Transport.(*http.Transport); ok && c.transportOwned {
		return tr
	}
	base, _ := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	c.http.Transport = tr
	c.transportOwned = true
	return tr
}

// Client is the Agentum API client.
type Client struct {
	baseURL   string
	token     string
	apiKey    string
	tenantID  string
	userAgent string
	http      *http.Client
	// transportOwned is true when Client installed its own *http.Transport and
	// may safely mutate it (e.g. for TLS options or CloseIdleConnections).
	transportOwned bool
	// caBundleErr surfaces deferred CA-bundle load errors on first request.
	caBundleErr error

	// Audit flusher state.
	auditMu            sync.Mutex
	auditCh            chan AuditIngestRequest
	auditDone          chan struct{}
	auditBufferSize    int
	auditBatchSize     int
	auditErrorHandler  func(events []AuditIngestRequest, err error)
	tokenRefreshHook   func(ctx context.Context) (string, error)
	auditStarted       bool
	auditClosed        bool
	closeSignal        chan struct{}

	// Sprint 3.3 — optional caller-supplied W3C trace context provider.
	// `nil` means "mint a random trace id per request". Use
	// WithTracingProvider to plumb in a real OTel adapter.
	tracingProvider TracingProvider

	// Sprint 3.4 — client-side Cedar decision cache for SimulatePolicy.
	// Always non-nil (NewClient installs a default). Configure via
	// WithPolicyCache; clear via InvalidatePolicyCache.
	simulateCache *SimulateDecisionCache
}

// TenantID returns the currently configured tenant identifier, or the empty
// string if no tenant is set.
func (c *Client) TenantID() string { return c.tenantID }

// SetTenantID updates the tenant identifier sent as X-Tenant-ID. It returns
// the client for method chaining.
func (c *Client) SetTenantID(tenantID string) *Client {
	c.tenantID = tenantID
	return c
}

// NewClient creates a new Agentum API client targeting baseURL.
//
//	client := agentum.NewClient("http://localhost:7071")
func NewClient(baseURL string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:       strings.TrimRight(baseURL, "/"),
		userAgent:     "agentum-go-sdk/0.1.0",
		http:          &http.Client{Timeout: 15 * time.Second},
		simulateCache: NewSimulateDecisionCache(SimulateCacheOptions{}),
	}
	for _, o := range opts {
		o(c)
	}
	if c.simulateCache == nil {
		// Defensive: an option that did `c.simulateCache = nil` would
		// crash the hot path; fall back to the default.
		c.simulateCache = NewSimulateDecisionCache(SimulateCacheOptions{})
	}
	return c
}

// WithPolicyCache configures the client-side Cedar decision cache used
// by SimulatePolicy. Pass SimulateCacheOptions{Disabled: true} to turn
// caching off entirely (e.g. in CI pipelines that need a fresh decision
// on every probe).
//
// Default: enabled, 512 entries, server-driven TTL.
func WithPolicyCache(opts SimulateCacheOptions) ClientOption {
	return func(c *Client) {
		c.simulateCache = NewSimulateDecisionCache(opts)
	}
}

// SetToken updates the Bearer JWT used for authenticated requests.
// It returns the client for method chaining.
func (c *Client) SetToken(token string) *Client {
	c.token = token
	return c
}

// Token returns the currently configured Bearer token.
func (c *Client) Token() string { return c.token }

// ── Internal helpers ──────────────────────────────────────────────────────────

// tenantCtxKey is an unexported context key used to carry a per-request
// tenant-ID override through the stack. Used by AgentumSession to scope
// individual session requests to a tenant without mutating the shared client.
type tenantCtxKey struct{}

// withTenantOverride returns a context carrying a per-request X-Tenant-ID.
// When non-empty it takes precedence over the client's configured tenantID.
func withTenantOverride(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return context.WithValue(ctx, tenantCtxKey{}, tenantID)
}

// tenantFromContext returns the per-request override tenant ID, if any.
func tenantFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(tenantCtxKey{}).(string)
	return v
}

// redactPattern matches header or field names that commonly carry secrets.
var redactPattern = regexp.MustCompile(`(?i)(token|secret|password|api[-_ ]?key|authorization)`)

// redactHeaders returns a copy of h with secret-bearing values replaced by "***".
// Used when constructing error messages to avoid leaking Bearer tokens,
// API keys, or user-supplied secrets into logs.
func redactHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		if redactPattern.MatchString(k) {
			out[k] = []string{"***"}
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// redactString scrubs bearer tokens / api-key values from a free-form string.
var bearerRE = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-]+`)

func redactString(s string) string {
	return bearerRE.ReplaceAllString(s, "Bearer ***")
}

func (c *Client) apiURL(path string) string {
	return fmt.Sprintf("%s/api/v1/%s", c.baseURL, strings.TrimLeft(path, "/"))
}

func (c *Client) newRequest(ctx context.Context, method, path string, body interface{}) (*http.Request, error) {
	var buf io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("agentum: marshal request: %w", err)
		}
		buf = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.apiURL(path), buf)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if override := tenantFromContext(ctx); override != "" {
		req.Header.Set("X-Tenant-ID", override)
	} else if c.tenantID != "" {
		req.Header.Set("X-Tenant-ID", c.tenantID)
	}
	// Sprint 3.3 — W3C Trace Context propagation. Resolve once per
	// outbound call (not per retry; retries share the same logical
	// operation). Never overrides a caller-supplied traceparent.
	if req.Header.Get("traceparent") == "" {
		tp := ResolveTraceContext(c.tracingProvider)
		req.Header.Set("traceparent", FormatTraceparent(tp))
	}
	return req, nil
}

// CurrentTraceContext resolves the active W3C trace context for the
// next outbound request. Exposed so callers (notably the audit
// flusher) can stamp the same trace id on emitted audit events.
func (c *Client) CurrentTraceContext() TraceContext {
	return ResolveTraceContext(c.tracingProvider)
}

func (c *Client) do(req *http.Request, out interface{}) error {
	_, err := c.doWithHeaders(req, out)
	return err
}

// doWithHeaders is like do but also surfaces the response Headers.
// Used by SimulatePolicy so the decision cache can read Cache-Control
// and X-Agentum-Policy-Generation hints without breaking the body-only
// contract used by every other RPC.
func (c *Client) doWithHeaders(req *http.Request, out interface{}) (http.Header, error) {
	if c.caBundleErr != nil {
		return nil, c.caBundleErr
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentum: request failed: %w", errors.New(redactString(err.Error())))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.Header, fmt.Errorf("agentum: read body: %w", err)
	}

	if resp.StatusCode >= 300 {
		msg := string(body)
		var errBody struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &errBody) == nil && errBody.Error != "" {
			msg = errBody.Error
		}
		// 401 disambiguation — three distinct failure modes need three
		// distinct messages so developers don't burn time chasing the wrong
		// fix. The Go SDK does not auto-refresh JWTs in the central HTTP
		// path (tokenRefreshHook is only used by the audit flusher), so
		// these distinctions are about telling the caller what to do.
		if resp.StatusCode == http.StatusUnauthorized {
			switch {
			case c.apiKey != "":
				// X-API-Key was sent and rejected. The key is revoked,
				// expired, IP-blocked, or the agent_scope doesn't match
				// the addressed agent. Retrying won't help — the key
				// itself is the problem.
				msg = msg + " — API key was rejected. Possible causes: key revoked, expired, outside ip_allow_cidrs, or agent_scope mismatch. Mint a new key in the dashboard."
			case c.token != "" && c.tokenRefreshHook == nil:
				// Token-only client, no refresh path. Session has expired
				// and there's no key to mint a fresh one with.
				msg = msg + " — session token has likely expired. Configure WithAPIKey() (long-lived, agent-scoped) to enable automatic session refresh, or call Connect() again to mint a fresh session."
			}
		}
		return resp.Header, &AgentumError{
			StatusCode: resp.StatusCode,
			Message:    redactString(msg),
			Body:       body,
		}
	}

	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.Header, fmt.Errorf("agentum: decode response: %w", err)
		}
	}
	return resp.Header, nil
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out interface{}) error {
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if len(query) > 0 {
		req.URL.RawQuery = query.Encode()
	}
	return c.do(req, out)
}

func (c *Client) post(ctx context.Context, path string, body, out interface{}) error {
	req, err := c.newRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

func (c *Client) put(ctx context.Context, path string, body, out interface{}) error {
	req, err := c.newRequest(ctx, http.MethodPut, path, body)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

func (c *Client) patch(ctx context.Context, path string, body, out interface{}) error {
	req, err := c.newRequest(ctx, http.MethodPatch, path, body)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

func (c *Client) delete(ctx context.Context, path string, out interface{}) error {
	req, err := c.newRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

// ── Health ────────────────────────────────────────────────────────────────────

// Health checks that the Agentum API is reachable and healthy.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if override := tenantFromContext(ctx); override != "" {
		req.Header.Set("X-Tenant-ID", override)
	} else if c.tenantID != "" {
		req.Header.Set("X-Tenant-ID", c.tenantID)
	}
	// Sprint 3.3 — propagate W3C trace context even on the unauthenticated
	// health probe so operators can correlate liveness checks with the
	// surrounding request trace.
	if req.Header.Get("traceparent") == "" {
		tp := ResolveTraceContext(c.tracingProvider)
		req.Header.Set("traceparent", FormatTraceparent(tp))
	}
	var out HealthResponse
	return &out, c.do(req, &out)
}

// ── Agents ────────────────────────────────────────────────────────────────────

// RegisterAgent registers a new agent and returns its credentials.
func (c *Client) RegisterAgent(ctx context.Context, req RegisterAgentRequest) (*RegisterAgentResponse, error) {
	if req.Framework == "" {
		req.Framework = "agentum-go-sdk"
	}
	if req.DeclaredTools == nil {
		req.DeclaredTools = []string{}
	}
	if req.DataClasses == nil {
		req.DataClasses = []string{}
	}
	var out RegisterAgentResponse
	return &out, c.post(ctx, "agents", req, &out)
}

// GetAgent fetches the details of a single agent by ID.
func (c *Client) GetAgent(ctx context.Context, agentID string) (*Agent, error) {
	var out Agent
	return &out, c.get(ctx, "agents/"+agentID, nil, &out)
}

// ListAgents returns agents, optionally filtered.
func (c *Client) ListAgents(ctx context.Context, opts *ListAgentsOptions) ([]Agent, error) {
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

	// The API returns either a JSON array or {"agents":[...]}
	var raw json.RawMessage
	if err := c.get(ctx, "agents", q, &raw); err != nil {
		return nil, err
	}
	return unwrapAgentList(raw)
}

// unwrapAgentList handles both [] and {"agents":[]} response shapes.
func unwrapAgentList(raw json.RawMessage) ([]Agent, error) {
	var agents []Agent
	if err := json.Unmarshal(raw, &agents); err == nil {
		return agents, nil
	}
	var wrapper struct {
		Agents []Agent `json:"agents"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("agentum: decode agents list: %w", err)
	}
	return wrapper.Agents, nil
}

// UpdateAgent updates mutable fields of an agent.
func (c *Client) UpdateAgent(ctx context.Context, agentID string, req UpdateAgentRequest) (*Agent, error) {
	var out Agent
	return &out, c.put(ctx, "agents/"+agentID, req, &out)
}

// KillAgent triggers the kill-switch, revoking all credentials and quarantining the agent.
func (c *Client) KillAgent(ctx context.Context, agentID string) (*Agent, error) {
	var out Agent
	return &out, c.post(ctx, "agents/"+agentID+"/kill", nil, &out)
}

// ── Sessions ──────────────────────────────────────────────────────────────────

// StartSession starts a new session for the given agent.
func (c *Client) StartSession(ctx context.Context, agentID string) (*Session, error) {
	return c.StartSessionWithUser(ctx, agentID, nil)
}

// StartSessionWithUser is the user-binding-aware variant of StartSession.
// A nil user is equivalent to calling StartSession. See UserBinding for the
// two supported modes.
func (c *Client) StartSessionWithUser(
	ctx context.Context,
	agentID string,
	user *UserBinding,
) (*Session, error) {
	return c.StartSessionWithOptions(ctx, agentID, &StartSessionOptions{User: user})
}

// StartSessionWithOptions is the fully-configurable StartSession. See
// StartSessionOptions for supported fields.
func (c *Client) StartSessionWithOptions(
	ctx context.Context,
	agentID string,
	opts *StartSessionOptions,
) (*Session, error) {
	body := map[string]any{"agent_id": agentID}
	if opts != nil {
		if opts.User != nil {
			user := opts.User
			if user.VerifiedToken != "" {
				body["user_token"] = user.VerifiedToken
			} else if user.Service != "" {
				body["service"] = user.Service
				if user.Source != "" {
					body["service_source"] = user.Source
				}
			} else if user.ID != "" || user.Email != "" {
				inner := map[string]any{"id": user.ID, "email": user.Email}
				if len(user.Attributes) > 0 {
					inner["attributes"] = user.Attributes
				}
				body["user"] = inner
			}
		}
		if opts.SourceIP != "" {
			body["source_ip"] = opts.SourceIP
		}
	}
	var out Session
	return &out, c.post(ctx, "sessions", body, &out)
}

// EndSession ends an active session.
func (c *Client) EndSession(ctx context.Context, sessionID string) error {
	return c.post(ctx, "sessions/"+sessionID+"/end", nil, nil)
}

// GetSession fetches session details by ID.
func (c *Client) GetSession(ctx context.Context, sessionID string) (*Session, error) {
	var out Session
	return &out, c.get(ctx, "sessions/"+sessionID, nil, &out)
}

// ListSessions returns all sessions, optionally filtered by agent ID.
func (c *Client) ListSessions(ctx context.Context, agentID string) ([]Session, error) {
	q := url.Values{}
	if agentID != "" {
		q.Set("agent_id", agentID)
	}
	var raw json.RawMessage
	if err := c.get(ctx, "sessions", q, &raw); err != nil {
		return nil, err
	}
	var sessions []Session
	if err := json.Unmarshal(raw, &sessions); err == nil {
		return sessions, nil
	}
	var wrapper struct {
		Sessions []Session `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("agentum: decode sessions list: %w", err)
	}
	return wrapper.Sessions, nil
}

// ── Policy ────────────────────────────────────────────────────────────────────

// SimulatePolicy runs a Cedar policy evaluation and returns the outcome.
//
// Sprint 3.4 — identical requests are served from a client-side decision
// cache for the duration the server advertises via Cache-Control: max-age.
// Decisions carrying HITL advice and inline-simulate responses are never
// cached (the server pairs those with Cache-Control: no-store). Manual
// eviction via InvalidatePolicyCache().
func (c *Client) SimulatePolicy(ctx context.Context, req PolicySimulateRequest) (*PolicySimulateResponse, error) {
	cacheKey := SimulateCacheKey(
		req.AgentID,
		req.Action,
		req.Resource,
		StableStringify(req.User),
		StableStringify(req.Context),
	)
	if cached, ok := c.simulateCache.Get(cacheKey); ok {
		out := cached
		return &out, nil
	}

	httpReq, err := c.newRequest(ctx, http.MethodPost, "policies/simulate", req)
	if err != nil {
		return nil, err
	}
	var out PolicySimulateResponse
	headers, err := c.doWithHeaders(httpReq, &out)
	if err != nil {
		return nil, err
	}

	if headers != nil {
		c.simulateCache.ObserveGeneration(headers.Get("X-Agentum-Policy-Generation"))
		if len(out.Advice) == 0 {
			if ttlMs, ok := ParseMaxAgeMs(headers); ok && ttlMs > 0 {
				c.simulateCache.Put(cacheKey, out, time.Duration(ttlMs)*time.Millisecond)
			}
		}
	}

	return &out, nil
}

// InvalidatePolicyCache — Sprint 3.4 — drops every cached SimulatePolicy
// decision. Use after a dashboard policy edit, a deploy-time bundle sync,
// or any time the caller wants immediate consistency without waiting for
// the server's X-Agentum-Policy-Generation header to tick. No-op when
// the cache is disabled.
func (c *Client) InvalidatePolicyCache() {
	if c.simulateCache != nil {
		c.simulateCache.InvalidateAll()
	}
}

// IsAllowed returns true if Cedar policy allows action on resource for the given agent.
func (c *Client) IsAllowed(ctx context.Context, agentID, action, resource string) (bool, error) {
	resp, err := c.SimulatePolicy(ctx, PolicySimulateRequest{
		AgentID:  agentID,
		Action:   action,
		Resource: resource,
	})
	if err != nil {
		return false, err
	}
	return resp.Outcome == PolicyOutcomeAllow, nil
}

// ── Policy proposals (Sprint 2.1.5) ──────────────────────────────────────────

// ProposePolicy creates a pending policy proposal. Runtime-side entry point.
//
// Callers MUST set exactly one of req.CedarSource or req.DeclarativeSpec —
// the server returns 422 otherwise. The SDK rejects both/neither client-side
// so the server's 422 path stays clean.
//
// The proposal remains in "pending" until an Admin approves it via
// AdminClient.Policies.ApproveProposal. Nothing is written to
// {agent_id}.cedar until approval fires. Requires Operator+ role.
func (c *Client) ProposePolicy(ctx context.Context, req CreateProposalRequest) (*CreateProposalResponse, error) {
	hasCedar := strings.TrimSpace(req.CedarSource) != ""
	hasSpec := req.DeclarativeSpec != nil
	if hasCedar == hasSpec {
		return nil, &AgentumError{
			Message: "ProposePolicy: supply exactly one of CedarSource or DeclarativeSpec",
		}
	}
	var out CreateProposalResponse
	return &out, c.post(ctx, "policies/proposals", req, &out)
}

// ListPolicyProposals lists policy proposals visible to the caller.
// Tenant-scoped unless the caller is SuperAdmin; scoped-agent keys are
// further narrowed to their bound agent. Operator+ role.
func (c *Client) ListPolicyProposals(ctx context.Context, q *ListProposalsQuery) (*ListProposalsResponse, error) {
	qs := url.Values{}
	if q != nil {
		if q.Status != "" {
			qs.Set("status", string(q.Status))
		}
		if q.AgentID != "" {
			qs.Set("agent_id", q.AgentID)
		}
	}
	var out ListProposalsResponse
	return &out, c.get(ctx, "policies/proposals", qs, &out)
}

// GetPolicyProposal fetches a single proposal by id. 404 is surfaced as
// AgentumNotFoundError for cross-tenant / out-of-scope rows
// (existence-hiding, same precedent as admin_keys).
func (c *Client) GetPolicyProposal(ctx context.Context, proposalID string) (*PolicyProposal, error) {
	var out PolicyProposal
	return &out, c.get(ctx, "policies/proposals/"+proposalID, nil, &out)
}

// WithdrawPolicyProposal withdraws a pending proposal. Only the original
// proposer may withdraw — others receive 403. Only pending proposals can
// be withdrawn; a withdrawn/approved/rejected proposal returns 409.
func (c *Client) WithdrawPolicyProposal(ctx context.Context, proposalID string) (*WithdrawProposalResponse, error) {
	var out WithdrawProposalResponse
	return &out, c.post(ctx, "policies/proposals/"+proposalID+"/withdraw", map[string]any{}, &out)
}

// ── Audit ─────────────────────────────────────────────────────────────────────

// ListAudit fetches recent audit events.
func (c *Client) ListAudit(ctx context.Context, limit int) ([]AuditEvent, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var raw json.RawMessage
	if err := c.get(ctx, "audit", q, &raw); err != nil {
		return nil, err
	}

	var events []AuditEvent
	if err := json.Unmarshal(raw, &events); err == nil {
		return events, nil
	}
	var wrapper struct {
		Events []AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Events, nil
}

// IngestAuditEvent ingests a custom audit event.
// Best-effort: errors are returned but callers should handle them gracefully.
func (c *Client) IngestAuditEvent(ctx context.Context, req AuditIngestRequest) error {
	// Sprint 3.3 + 2.8.2.5 — stamp the active trace id, span id, and
	// parent span id on the event at emit time so buffered events keep
	// their original span context instead of picking up whatever span
	// is active at flush time. Callers who populated these fields
	// explicitly win (explicit trumps implicit).
	if req.TraceID == "" {
		ctx := c.CurrentTraceContext()
		req.TraceID = ctx.TraceID
		req.SpanID = ctx.SpanID
		// ParentSpanID is left empty for root spans. Framework wrappers
		// can override when creating child spans for sub-operations.
	}
	return c.post(ctx, "audit/ingest", req, nil)
}

// ── Alerts ────────────────────────────────────────────────────────────────────

// ListAlerts fetches security alerts.
func (c *Client) ListAlerts(ctx context.Context) ([]Alert, error) {
	var raw json.RawMessage
	if err := c.get(ctx, "alerts", nil, &raw); err != nil {
		return nil, err
	}
	var alerts []Alert
	if err := json.Unmarshal(raw, &alerts); err == nil {
		return alerts, nil
	}
	var wrapper struct {
		Alerts []Alert `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Alerts, nil
}

// AckAlert acknowledges a security alert.
func (c *Client) AckAlert(ctx context.Context, alertID, ackedBy string) (*Alert, error) {
	var out Alert
	body := map[string]string{"acked_by": ackedBy}
	return &out, c.post(ctx, "alerts/"+alertID+"/ack", body, &out)
}

// ── Vault / Credentials ───────────────────────────────────────────────────────

// IssueCredential issues a short-lived vault credential.
func (c *Client) IssueCredential(ctx context.Context, req IssueCredentialRequest) (*CredentialLease, error) {
	var out CredentialLease
	return &out, c.post(ctx, "vault/issue", req, &out)
}

// RevokeCredential revokes a vault credential lease before TTL expiry.
func (c *Client) RevokeCredential(ctx context.Context, leaseID string) error {
	return c.delete(ctx, "vault/leases/"+leaseID, nil)
}

// ── Shadow Agents ─────────────────────────────────────────────────────────────

// ListShadowAgents returns detected unregistered agents.
func (c *Client) ListShadowAgents(ctx context.Context) ([]ShadowAgent, error) {
	var raw json.RawMessage
	if err := c.get(ctx, "shadow", nil, &raw); err != nil {
		return nil, err
	}
	var shadows []ShadowAgent
	if err := json.Unmarshal(raw, &shadows); err == nil {
		return shadows, nil
	}
	var wrapper struct {
		ShadowAgents []ShadowAgent `json:"shadow_agents"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.ShadowAgents, nil
}

// PromoteShadowAgent promotes a shadow agent to a registered agent.
func (c *Client) PromoteShadowAgent(ctx context.Context, shadowID string, req RegisterAgentRequest) (*RegisterAgentResponse, error) {
	var out RegisterAgentResponse
	return &out, c.post(ctx, "shadow/"+shadowID+"/promote", req, &out)
}

// ── MCP Servers ───────────────────────────────────────────────────────────────

// ListMcpServers returns registered MCP servers.
func (c *Client) ListMcpServers(ctx context.Context) ([]McpServer, error) {
	var raw json.RawMessage
	if err := c.get(ctx, "mcp/servers", nil, &raw); err != nil {
		return nil, err
	}
	var servers []McpServer
	if err := json.Unmarshal(raw, &servers); err == nil {
		return servers, nil
	}
	var wrapper struct {
		Servers []McpServer `json:"servers"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Servers, nil
}

// ── HITL ──────────────────────────────────────────────────────────────────────

// ListHitlRequests returns all pending HITL approval requests.
func (c *Client) ListHitlRequests(ctx context.Context) ([]HitlRequest, error) {
	var raw json.RawMessage
	if err := c.get(ctx, "hitl/requests", nil, &raw); err != nil {
		return nil, err
	}
	var requests []HitlRequest
	if err := json.Unmarshal(raw, &requests); err == nil {
		return requests, nil
	}
	var wrapper struct {
		Requests []HitlRequest `json:"requests"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("agentum: decode hitl requests: %w", err)
	}
	return wrapper.Requests, nil
}

// GetHitlRequest fetches a single HITL approval request by ID.
func (c *Client) GetHitlRequest(ctx context.Context, requestID string) (*HitlRequest, error) {
	var out HitlRequest
	return &out, c.get(ctx, "hitl/requests/"+requestID, nil, &out)
}

// DecideHitlRequest approves or denies a pending HITL request.
func (c *Client) DecideHitlRequest(ctx context.Context, requestID string, decision HitlDecision) (*HitlDecisionResponse, error) {
	var out HitlDecisionResponse
	return &out, c.post(ctx, "hitl/requests/"+requestID+"/decide", decision, &out)
}

// CreateHitlAgentRequestInput describes the agent-side payload for the
// Sprint 1.5.6 /hitl/agent/requests route. Most callers should use
// AgentumSession.RequestApproval, which handles the polling loop.
type CreateHitlAgentRequestInput struct {
	Action            string                 `json:"action"`
	Resource          string                 `json:"resource"`
	Context           map[string]interface{} `json:"context,omitempty"`
	Reason            string                 `json:"reason,omitempty"`
	TimeoutSeconds    int                    `json:"timeout_seconds,omitempty"`
	RequiredApprovals int                    `json:"required_approvals,omitempty"`
}

// CreateHitlAgentRequestResponse is the response from POST /hitl/agent/requests.
type CreateHitlAgentRequestResponse struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"` // always "pending" on create
}

// HitlAgentRequest is the per-poll payload returned by GET /hitl/agent/requests/:id.
// Distinct from HitlRequest (the operator-facing shape) because this route
// surfaces decided_by as a list (single-element today, multi-element in
// Sprint 1.5.10).
type HitlAgentRequest struct {
	RequestID  string                 `json:"request_id"`
	AgentID    string                 `json:"agent_id"`
	Status     string                 `json:"status"` // pending|approved|denied|timeout
	Action     string                 `json:"action"`
	Resource   string                 `json:"resource"`
	Context    interface{}            `json:"context"`
	CreatedAt  string                 `json:"created_at"`
	DecidedAt  *string                `json:"decided_at"`
	DecidedBy  []string               `json:"decided_by"`
	Reason     *string                `json:"reason"`
	Extra      map[string]interface{} `json:"-"`
}

// CreateHitlAgentRequest creates an approval request via the agent-facing
// HITL route (Sprint 1.5.6). Authenticates with the session JWT — the
// server reads agent_id and tenant_id from the JWT, never from the body.
//
// rbac: requires the session JWT (Bearer token).
func (c *Client) CreateHitlAgentRequest(ctx context.Context, in CreateHitlAgentRequestInput) (*CreateHitlAgentRequestResponse, error) {
	var out CreateHitlAgentRequestResponse
	return &out, c.post(ctx, "hitl/agent/requests", in, &out)
}

// GetHitlAgentRequest fetches the current state of an agent-created HITL
// request. Cross-agent access is rejected with 404 (existence-hiding) — the
// JWT agent must own the request.
//
// rbac: requires the session JWT (Bearer token).
func (c *Client) GetHitlAgentRequest(ctx context.Context, requestID string) (*HitlAgentRequest, error) {
	var out HitlAgentRequest
	return &out, c.get(ctx, "hitl/agent/requests/"+requestID, nil, &out)
}

// ── Delegation ────────────────────────────────────────────────────────────────

// IssueDelegation issues a delegation token allowing one agent to act on behalf of another.
// agentID is the delegating agent (principal); req.DelegateID receives the delegation.
func (c *Client) IssueDelegation(ctx context.Context, agentID string, req IssueDelegationRequest) (*DelegationResponse, error) {
	var out DelegationResponse
	return &out, c.post(ctx, "agents/"+agentID+"/delegate", req, &out)
}

// VerifyDelegation verifies a delegation JWT token for a given agent.
func (c *Client) VerifyDelegation(ctx context.Context, agentID, token string) (*DelegationVerifyResponse, error) {
	q := url.Values{}
	q.Set("token", token)
	var out DelegationVerifyResponse
	return &out, c.get(ctx, "agents/"+agentID+"/delegate/verify", q, &out)
}

// ── Pagination ────────────────────────────────────────────────────────────────

// AgentIterator walks the paginated ListAgents endpoint one page at a time.
// Use Next to fetch the next page; it returns false when exhausted.
//
//	it := client.ListAgentsIterator(ctx, &agentum.ListAgentsOptions{Limit: 100})
//	for it.Next(ctx) {
//	    for _, a := range it.Page() { ... }
//	}
//	if err := it.Err(); err != nil { ... }
type AgentIterator struct {
	client  *Client
	opts    ListAgentsOptions
	offset  int
	page    []Agent
	err     error
	done    bool
	hasOpts bool
}

// ListAgentsIterator returns a stateful iterator over all agents matching the
// given filters. The server is paginated via the limit/offset parameters;
// when the limit is unset a default page size of 100 is used.
func (c *Client) ListAgentsIterator(_ context.Context, opts *ListAgentsOptions) *AgentIterator {
	it := &AgentIterator{client: c}
	if opts != nil {
		it.opts = *opts
		it.hasOpts = true
	}
	if it.opts.Limit <= 0 {
		it.opts.Limit = 100
	}
	it.offset = it.opts.Offset
	return it
}

// Next fetches the next page. Returns false when there are no more pages or
// when an error occurs (inspect Err).
func (it *AgentIterator) Next(ctx context.Context) bool {
	if it.done || it.err != nil {
		return false
	}
	pageOpts := it.opts
	pageOpts.Offset = it.offset
	agents, err := it.client.ListAgents(ctx, &pageOpts)
	if err != nil {
		it.err = err
		return false
	}
	it.page = agents
	if len(agents) < it.opts.Limit {
		it.done = true
	}
	it.offset += len(agents)
	return len(agents) > 0
}

// Page returns the agents fetched by the most recent Next() call.
func (it *AgentIterator) Page() []Agent { return it.page }

// Err returns the terminal error, if any.
func (it *AgentIterator) Err() error { return it.err }

// ── MITM proxy configuration (Sprint 2.3.1) ──────────────────────────────────

// ConfigureMitmProxy routes this process's outbound HTTP traffic through the
// Agentum MITM gateway in one call. Closes G15 (no configureMitmProxy() in
// full SDK).
//
// Enrolls with the gateway, downloads the gateway CA cert, writes it to
// ~/.agentum/ca.pem by default, and (unless opts.SetProcessEnv is a *bool
// pointing at false) sets HTTPS_PROXY / HTTP_PROXY / SSL_CERT_FILE on the
// process so any library respecting the standard proxy + CA env vars
// (net/http via http.ProxyFromEnvironment, stdlib tls via SSL_CERT_FILE,
// OpenAI SDK, etc.) transparently routes through the gateway.
//
// The returned ProxyToken is short-lived (1 h by default). Callers should
// invoke ConfigureMitmProxy again before expiry to refresh.
//
// Requires the client (or opts.APIKey) to carry a management API key.
//
// Example:
//
//	cfg, err := client.ConfigureMitmProxy(ctx, &agentum.MitmProxyOptions{
//	    Name:    "my-bot",
//	    Purpose: "call OpenAI",
//	})
//	if err != nil { ... }
//	// stdlib http.DefaultClient and anything using os.Getenv("HTTPS_PROXY")
//	// will now route through cfg.ProxyURL with cfg.CaPath trusted.
func (c *Client) ConfigureMitmProxy(ctx context.Context, opts *MitmProxyOptions) (*MitmProxyConfig, error) {
	if opts == nil {
		opts = &MitmProxyOptions{}
	}

	apiKey := opts.APIKey
	if apiKey == "" {
		apiKey = c.apiKey
	}
	if apiKey == "" {
		return nil, &AgentumError{
			Message: "ConfigureMitmProxy requires an API key. Pass opts.APIKey or construct the client with WithAPIKey().",
		}
	}

	name := opts.Name
	if name == "" {
		name = detectScriptName()
	}
	purpose := opts.Purpose
	if purpose == "" {
		purpose = "SDK-governed agent"
	}
	proxyPort := opts.ProxyPort
	if proxyPort == 0 {
		proxyPort = 7070
	}
	installCa := opts.InstallCa
	if installCa == "" {
		installCa = MitmInstallEnvOnly
	}
	setEnv := true
	if opts.SetProcessEnv != nil {
		setEnv = *opts.SetProcessEnv
	}

	// 1. Enroll with the gateway.
	enrollBody := map[string]any{
		"api_key":          apiKey,
		"name":             name,
		"purpose":          purpose,
		"platform":         goPlatform(),
		"launcher_version": "agentum-go-sdk-0.1.0",
		"deployment_mode":  "sdk-mitm",
	}
	enrollBytes, err := json.Marshal(enrollBody)
	if err != nil {
		return nil, fmt.Errorf("agentum: marshal enroll body: %w", err)
	}
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, c.baseURL+"/api/v1/launcher/enroll",
		bytes.NewReader(enrollBytes),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentum: enroll request failed: %w", err)
	}
	enrollRespBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return nil, &AgentumError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("invalid api_key: %s", redactString(string(enrollRespBody))),
			Body:       enrollRespBody,
		}
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, &AgentumError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("enrollment failed (%d): %s", resp.StatusCode, redactString(string(enrollRespBody))),
			Body:       enrollRespBody,
		}
	}
	var enroll struct {
		AgentID             string `json:"agent_id"`
		SessionID           string `json:"session_id"`
		SessionJWT          string `json:"session_jwt"`
		ProxyToken          string `json:"proxy_token"`
		ProxyTokenExpiresAt string `json:"proxy_token_expires_at"`
	}
	if err := json.Unmarshal(enrollRespBody, &enroll); err != nil {
		return nil, fmt.Errorf("agentum: decode enroll response: %w", err)
	}

	// 2. Fetch CA cert (public endpoint).
	caReq, err := http.NewRequestWithContext(
		ctx, http.MethodGet, c.baseURL+"/api/v1/gateway/ca-cert", nil,
	)
	if err != nil {
		return nil, err
	}
	caReq.Header.Set("User-Agent", c.userAgent)
	caResp, err := c.http.Do(caReq)
	if err != nil {
		return nil, fmt.Errorf("agentum: CA fetch failed: %w", err)
	}
	pem, _ := io.ReadAll(caResp.Body)
	caResp.Body.Close()
	if caResp.StatusCode != http.StatusOK {
		return nil, &AgentumError{
			StatusCode: caResp.StatusCode,
			Message:    fmt.Sprintf("failed to fetch CA cert: %d", caResp.StatusCode),
		}
	}
	if !strings.Contains(string(pem), "-----BEGIN CERTIFICATE-----") {
		return nil, &AgentumError{
			Message: "gateway returned invalid CA cert (not PEM)",
		}
	}

	// 3. Resolve proxy URL.
	var proxyURL string
	if opts.ProxyURL != "" {
		parsed, perr := url.Parse(opts.ProxyURL)
		if perr != nil || parsed.Scheme == "" {
			return nil, fmt.Errorf("agentum: invalid proxy URL %q: %w", opts.ProxyURL, perr)
		}
		if parsed.User == nil {
			parsed.User = url.UserPassword(enroll.ProxyToken, "x")
		}
		proxyURL = parsed.String()
	} else {
		baseParsed, perr := url.Parse(c.baseURL)
		if perr != nil || baseParsed.Hostname() == "" {
			return nil, fmt.Errorf("agentum: invalid base URL %q: %w", c.baseURL, perr)
		}
		proxyURL = fmt.Sprintf(
			"http://%s:x@%s:%d",
			url.QueryEscape(enroll.ProxyToken),
			baseParsed.Hostname(),
			proxyPort,
		)
	}

	// 4. Resolve CA path and persist PEM.
	caPath := opts.CaPath
	if caPath == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return nil, fmt.Errorf("agentum: locate home dir: %w", herr)
		}
		dir := filepath.Join(home, ".agentum")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("agentum: create CA dir: %w", err)
		}
		caPath = filepath.Join(dir, "ca.pem")
	} else {
		if err := os.MkdirAll(filepath.Dir(caPath), 0o755); err != nil {
			return nil, fmt.Errorf("agentum: create CA dir: %w", err)
		}
	}
	if err := os.WriteFile(caPath, pem, 0o644); err != nil {
		return nil, fmt.Errorf("agentum: write CA: %w", err)
	}

	if installCa == MitmInstallSystem {
		// OS trust-store install is non-trivial (requires sudo on Linux,
		// security add-trusted-cert on macOS, certutil on Windows). For
		// now log a warning to stderr and fall through to env-only.
		fmt.Fprintf(os.Stderr,
			"[agentum] ConfigureMitmProxy: install_ca=system is not yet implemented — "+
				"falling back to env-only. CA written to %s\n", caPath)
	}

	// 5. Optionally publish env vars.
	if setEnv && installCa != MitmInstallNever {
		_ = os.Setenv("HTTPS_PROXY", proxyURL)
		_ = os.Setenv("HTTP_PROXY", proxyURL)
		_ = os.Setenv("https_proxy", proxyURL)
		_ = os.Setenv("http_proxy", proxyURL)
		_ = os.Setenv("SSL_CERT_FILE", caPath)
	}

	return &MitmProxyConfig{
		AgentID:             enroll.AgentID,
		SessionID:           enroll.SessionID,
		SessionJWT:          enroll.SessionJWT,
		ProxyToken:          enroll.ProxyToken,
		ProxyTokenExpiresAt: enroll.ProxyTokenExpiresAt,
		ProxyURL:            proxyURL,
		CaPath:              caPath,
	}, nil
}

// detectScriptName returns a best-effort name for the current binary,
// used as the default agent name during MITM enrollment.
func detectScriptName() string {
	if len(os.Args) == 0 || os.Args[0] == "" {
		return "go-agent"
	}
	base := filepath.Base(os.Args[0])
	if base == "" || base == "." || base == "/" {
		return "go-agent"
	}
	return base
}

// goPlatform returns a "<os>-<arch>" string for enrollment metadata.
func goPlatform() string {
	return fmt.Sprintf("%s-%s", runtime.GOOS, runtime.GOARCH)
}
