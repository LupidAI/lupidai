package agentum

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// maxTime is used as a sentinel "never-expiring" expiry for malformed JWTs.
var maxTime = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// decodeJWTExpiry extracts the `exp` Unix timestamp from a JWT without
// verifying the signature.  Returns maxTime for malformed or missing claims.
func decodeJWTExpiry(jwt string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return maxTime
	}
	// Base64url decode with padding
	padded := parts[1]
	switch len(padded) % 4 {
	case 2:
		padded += "=="
	case 3:
		padded += "="
	}
	b, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
		return maxTime
	}
	var payload struct {
		Exp *int64 `json:"exp"`
	}
	if err := json.Unmarshal(b, &payload); err != nil || payload.Exp == nil {
		return maxTime
	}
	return time.Unix(*payload.Exp, 0)
}

// UserBinding binds a session to an end-user identity. Populate exactly one
// variant; the backend resolves conflicts by preferring VerifiedToken when
// both trusted and verified shapes are set (and logs a warning).
//
// Trusted mode (ID + Email): the SDK caller asserts the user identity; the
// API-key tenant boundary keeps the assertion scoped to the caller's tenant.
//
// Verified mode (VerifiedToken): the SDK forwards an end-user JWT that
// Agentum verifies against the tenant's configured IdP.
//
// Service mode (Service [+ Source]): the session is owned by a non-human
// identity (GitHub webhook, scheduled task, CI bot). Cedar policies gate on
// context.user.trust == "service" and context.user.id == <service-name>.
//
// See SDK_E2E_DESIGN_DECISIONS.md §D4.
type UserBinding struct {
	ID            string            `json:"id,omitempty"`
	Email         string            `json:"email,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`
	VerifiedToken string            `json:"-"` // forwarded as `user_token`, not `user`.
	// Service identifies a non-human session owner. When set, it is
	// forwarded as the top-level `service` field (not under `user`), and
	// Source is forwarded alongside as `service_source`.
	Service string `json:"-"`
	Source  string `json:"-"`
}

// ConnectOptions configures the behaviour of Client.Connect.
type ConnectOptions struct {
	// SkipPolicyCheck disables the best-effort Cedar policy probe that runs
	// after connect() completes. Set this if the agent intentionally has no
	// Cedar policy yet and you want to suppress the warning log.
	SkipPolicyCheck bool

	// RefreshThreshold is how long before JWT expiry to trigger auto-refresh.
	// Defaults to 60 seconds when zero.
	RefreshThreshold time.Duration

	// User optionally binds the resulting session to an end-user identity.
	// See UserBinding.
	User *UserBinding

	// SourceIP optionally records the client IP initiating the session. It is
	// forwarded as `source_ip` in the StartSession call and carried into
	// audit events emitted through the session.
	SourceIP string

	// TenantID, when non-empty, overrides the outer client's X-Tenant-ID
	// for every request issued through this session. Use this when a single
	// management client is shared across sessions for multiple tenants.
	TenantID string

	// OwnsClient marks the session as owning its underlying client. On
	// Close, the audit buffer is drained and the client's Close() is called.
	OwnsClient bool
}

// refreshFlight represents a single in-flight token refresh network call.
// Concurrent callers that arrive while a refresh is already in-flight wait on
// done and share the result rather than issuing their own network request.
type refreshFlight struct {
	done chan struct{} // closed by the refresher when the call completes
	err  error        // set by the refresher before closing done; safe to read after <-done
}

// AgentumSession is a live, authenticated agent session.
//
// Returned by Client.Connect and Client.ConnectExisting.  It wraps a
// session-scoped Client (pre-authenticated with the session JWT) and provides
// convenience methods that automatically inject AgentID / SessionID.
//
// Auto-refresh: when a RefreshFn is configured, Refresh is called automatically
// before IsAllowed and IngestAuditEvent when the JWT is within RefreshThreshold
// of expiry.
//
// Thread safety: mu protects all mutable fields. Refresh performs the network
// call outside the lock so that SessionID(), JWT(), and Close() are never
// blocked for the duration of a network round-trip. Concurrent Refresh callers
// coalesce onto a single in-flight request via refreshFlight.
type AgentumSession struct {
	// AgentID is the registered agent's ID.
	AgentID string
	// Client is the underlying API client pre-authenticated with the session JWT.
	Client *Client
	// TenantID, when non-empty, is sent as X-Tenant-ID on every request
	// issued by this session, overriding any tenant configured on Client.
	TenantID string
	// SourceIP is the client IP recorded on the initial StartSession and
	// carried into audit events emitted through this session.
	SourceIP string

	mu               sync.Mutex
	sessionID        string
	jwt              string
	expiresAt        time.Time
	refreshFn        func(ctx context.Context) (jwt, sessionID string, err error)
	refreshThreshold time.Duration
	closed           bool
	ownsClient       bool
	// inFlight is non-nil while a refresh network call is in progress.
	inFlight *refreshFlight
}

// withSessionTenant returns ctx augmented with the session's tenant override
// when set. Internal helper used by session methods to ensure per-request
// X-Tenant-ID scoping even when the underlying client is shared.
func (s *AgentumSession) withSessionTenant(ctx context.Context) context.Context {
	if s.TenantID == "" {
		return ctx
	}
	return withTenantOverride(ctx, s.TenantID)
}

// SessionID returns the current session ID.
func (s *AgentumSession) SessionID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

// JWT returns the current session JWT.
func (s *AgentumSession) JWT() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jwt
}

// ExpiresAt returns the UTC time at which the session JWT expires.
func (s *AgentumSession) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// IsExpired returns true if the session JWT has passed its exp timestamp.
// This is a local clock check — no network call is made.
func (s *AgentumSession) IsExpired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().After(s.expiresAt)
}

// IsNearExpiry returns true if the JWT will expire within RefreshThreshold.
func (s *AgentumSession) IsNearExpiry() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isNearExpiryLocked()
}

func (s *AgentumSession) isNearExpiryLocked() bool {
	threshold := s.refreshThreshold
	if threshold == 0 {
		threshold = 60 * time.Second
	}
	return time.Now().After(s.expiresAt.Add(-threshold))
}

// Refresh explicitly refreshes the session JWT.
//
// Thread-safe: the network call runs outside the lock so that SessionID(),
// JWT(), and Close() are never blocked for the duration of a network
// round-trip. Concurrent callers coalesce — if a refresh is already in-flight,
// the caller waits for it and shares the result rather than issuing a second
// request. If the JWT was already refreshed while waiting, the call returns
// early without making a network call.
//
// Returns an error if no RefreshFn was configured or if the network call fails.
func (s *AgentumSession) Refresh(ctx context.Context) error {
	if s.refreshFn == nil {
		return fmt.Errorf("agentum: AgentumSession has no RefreshFn configured")
	}

	s.mu.Lock()
	// Fast path: another goroutine already refreshed while we were waiting.
	if !s.isNearExpiryLocked() {
		s.mu.Unlock()
		return nil
	}
	// If a refresh is already in-flight, join it: release the lock and wait.
	if s.inFlight != nil {
		flight := s.inFlight
		s.mu.Unlock()
		select {
		case <-flight.done:
			return flight.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// We are the designated refresher. Register the flight so others join us.
	flight := &refreshFlight{done: make(chan struct{})}
	s.inFlight = flight
	s.mu.Unlock()

	// Network call runs entirely outside the lock.
	newJWT, newSessionID, err := s.refreshFn(ctx)

	// Update state and clear the flight record under the lock.
	s.mu.Lock()
	s.inFlight = nil
	if err == nil {
		s.jwt = newJWT
		s.sessionID = newSessionID
		s.expiresAt = decodeJWTExpiry(newJWT)
		s.Client.SetToken(newJWT)
	}
	s.mu.Unlock()

	// Publish the result to all waiters. Write err before closing so that the
	// Go memory model (close happens-before receive) guarantees waiters see it.
	flight.err = err
	close(flight.done)

	if err != nil {
		return fmt.Errorf("agentum: session refresh: %w", err)
	}
	return nil
}

func (s *AgentumSession) ensureFresh(ctx context.Context) {
	if s.refreshFn == nil {
		return
	}
	if err := s.Refresh(ctx); err != nil {
		// Refresh failure is logged but does not block the call.
		log.Printf("[agentum] session refresh failed: %v", err)
	}
}

// IsAllowed checks whether Cedar policy allows action on resource for this
// session's agent.  Auto-refreshes the JWT if a RefreshFn is configured and
// the JWT is near expiry.
func (s *AgentumSession) IsAllowed(ctx context.Context, action, resource string) (bool, error) {
	ctx = s.withSessionTenant(ctx)
	s.ensureFresh(ctx)
	return s.Client.IsAllowed(ctx, s.AgentID, action, resource)
}

// SimulatePolicyWithContext runs a Cedar simulation with optional request
// context and end-user identity forwarded into the evaluation context.
// Returns the full response so callers can inspect rule_id / reason — used by
// the framework Guard middleware to surface denial metadata.
func (s *AgentumSession) SimulatePolicyWithContext(
	ctx context.Context,
	action, resource string,
	cedarContext map[string]interface{},
	user *SimulateUser,
) (*PolicySimulateResponse, error) {
	ctx = s.withSessionTenant(ctx)
	s.ensureFresh(ctx)
	return s.Client.SimulatePolicy(ctx, PolicySimulateRequest{
		AgentID:  s.AgentID,
		Action:   action,
		Resource: resource,
		Context:  cedarContext,
		User:     user,
	})
}

// IngestAuditEvent ingests a custom audit event, automatically tagging it with
// AgentID and SessionID.
//
// Best-effort: refresh failures are logged but do not cause IngestAuditEvent
// to return an error.
func (s *AgentumSession) IngestAuditEvent(ctx context.Context, eventType string, detail map[string]interface{}) error {
	ctx = s.withSessionTenant(ctx)
	s.ensureFresh(ctx)
	return s.Client.IngestAuditEvent(ctx, AuditIngestRequest{
		AgentID:   s.AgentID,
		SessionID: s.SessionID(),
		EventType: eventType,
		Detail:    detail,
		SourceIP:  s.SourceIP,
	})
}

// EnqueueAuditEvent enqueues an audit event onto the client's durable buffered
// flusher. Unlike IngestAuditEvent this call is non-blocking and delivery is
// retried with exponential backoff. AgentID, SessionID, and SourceIP are
// stamped automatically.
func (s *AgentumSession) EnqueueAuditEvent(eventType string, detail map[string]interface{}) error {
	return s.Client.EnqueueAuditEvent(AuditIngestRequest{
		AgentID:   s.AgentID,
		SessionID: s.SessionID(),
		EventType: eventType,
		Detail:    detail,
		SourceIP:  s.SourceIP,
	})
}

// RequestApprovalOptions configures AgentumSession.RequestApproval.
type RequestApprovalOptions struct {
	// Action is the Cedar action being requested (e.g. "http.post"). Required.
	Action string
	// Resource is the Cedar resource being requested. Required.
	Resource string
	// Context is the optional Cedar context — surfaced to the dashboard
	// reviewer and stored with the audit event.
	Context map[string]interface{}
	// Reason is the human-readable explanation shown in the dashboard
	// approval queue. Recommended.
	Reason string
	// Timeout is the client-side deadline. Defaults to 60 seconds when zero.
	Timeout time.Duration
	// RequiredApprovals is the number of independent approvers required.
	// Defaults to 1. Multi-approver enforcement (>= 2) lands in Sprint 1.5.10
	// (G39); the field is accepted now so callers can opt in early.
	RequiredApprovals int
	// PollInterval is the cadence of GET polls during the wait. Defaults to
	// 1s. Bounded to [250ms, 10s].
	PollInterval time.Duration
}

// ApprovalResult is returned by AgentumSession.RequestApproval on approval.
// Denials and timeouts return *AgentumHitlDeniedError / *AgentumHitlTimeoutError
// respectively (typed errors compatible with errors.As).
//
// DecidedBy is always populated — single-approver returns []string{email},
// Sprint 1.5.10 multi-approver will return []string{email1, email2, ...}.
type ApprovalResult struct {
	Status    string // always "approved" — denials/timeouts return errors
	DecidedBy []string
	Reason    string
	RequestID string
}

// RequestApproval blocks on a human approval before proceeding (Sprint 1.5.6
// / G24). Creates an approval request server-side, then polls until the
// reviewer approves, denies, or the client-side Timeout elapses.
//
// Returns (*ApprovalResult, nil) on approval; returns
// (nil, *AgentumHitlDeniedError) on denial; returns
// (nil, *AgentumHitlTimeoutError) on client-side or server-side timeout.
//
// Session refresh safety: if the session JWT expires while polling, the
// underlying RefreshFn (when configured) mints a new session. The HITL gate
// is keyed by request_id (not session_id), so the approval still resolves
// correctly. The audit trail records the original session_id for traceability.
func (s *AgentumSession) RequestApproval(ctx context.Context, opts RequestApprovalOptions) (*ApprovalResult, error) {
	if opts.Action == "" || opts.Resource == "" {
		return nil, &AgentumError{
			StatusCode: 0,
			Message:    "RequestApproval: Action and Resource are required",
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	if poll < 250*time.Millisecond {
		poll = 250 * time.Millisecond
	}
	if poll > 10*time.Second {
		poll = 10 * time.Second
	}
	required := opts.RequiredApprovals
	if required <= 0 {
		required = 1
	}

	ctx = s.withSessionTenant(ctx)
	s.ensureFresh(ctx)

	// Server bounds [10, 3600]; we send ceil(timeout) + 5s buffer.
	serverTimeout := int(timeout/time.Second) + 5
	if serverTimeout < 10 {
		serverTimeout = 10
	}

	created, err := s.Client.CreateHitlAgentRequest(ctx, CreateHitlAgentRequestInput{
		Action:            opts.Action,
		Resource:          opts.Resource,
		Context:           opts.Context,
		Reason:            opts.Reason,
		TimeoutSeconds:    serverTimeout,
		RequiredApprovals: required,
	})
	if err != nil {
		return nil, fmt.Errorf("agentum: create approval request: %w", err)
	}
	requestID := created.RequestID

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		// Honour caller cancellation between polls.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.ensureFresh(ctx)
		polled, err := s.Client.GetHitlAgentRequest(ctx, requestID)
		if err != nil {
			return nil, fmt.Errorf("agentum: poll approval request %s: %w", requestID, err)
		}
		switch polled.Status {
		case "approved":
			reason := ""
			if polled.Reason != nil {
				reason = *polled.Reason
			}
			return &ApprovalResult{
				Status:    "approved",
				DecidedBy: append([]string(nil), polled.DecidedBy...),
				Reason:    reason,
				RequestID: requestID,
			}, nil
		case "denied":
			reason := ""
			if polled.Reason != nil {
				reason = *polled.Reason
			}
			return nil, &AgentumHitlDeniedError{
				AgentumError: &AgentumError{StatusCode: 403, Message: fmt.Sprintf("HITL request %s denied", requestID)},
				RequestID:    requestID,
				DecidedBy:    append([]string(nil), polled.DecidedBy...),
				Reason:       reason,
			}
		case "timeout":
			return nil, &AgentumHitlTimeoutError{
				AgentumError: &AgentumError{StatusCode: 408, Message: fmt.Sprintf("HITL request %s timed out (server-side)", requestID)},
				RequestID:    requestID,
				Timeout:      timeout,
			}
		}
		// pending — sleep and re-poll, but never past the user's deadline.
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		sleep := poll
		if sleep > remaining {
			sleep = remaining
		}
		select {
		case <-time.After(sleep):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, &AgentumHitlTimeoutError{
		AgentumError: &AgentumError{StatusCode: 408, Message: fmt.Sprintf("HITL request %s timed out after %s", requestID, timeout)},
		RequestID:    requestID,
		Timeout:      timeout,
	}
}

// Close ends the session on the server and clears the auth token from the
// underlying client.  Idempotent — subsequent calls are silent no-ops.
func (s *AgentumSession) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessID := s.sessionID
	s.mu.Unlock()

	ctx = s.withSessionTenant(ctx)
	err := s.Client.EndSession(ctx, sessID)
	s.Client.SetToken("")
	if s.ownsClient {
		// Drain audit buffer and release transport idle connections.
		_ = s.Client.Close()
	}
	if err != nil {
		return fmt.Errorf("agentum: close session: %w", err)
	}
	return nil
}

// ── High-level lifecycle ──────────────────────────────────────────────────────

// Connect registers a new agent, opens a tracked session, and returns an
// AgentumSession whose Client is pre-authenticated with the session JWT.
//
// Requires WithAPIKey to be set on the Client for management API auth.
//
// After connecting, a best-effort Cedar policy probe is run.  If no policy
// exists for the new agent a warning is logged via log.Printf.  Pass
// ConnectOptions{SkipPolicyCheck: true} to suppress this.
func (c *Client) Connect(ctx context.Context, req RegisterAgentRequest, opts *ConnectOptions) (*AgentumSession, error) {
	reg, err := c.RegisterAgent(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("agentum: connect register: %w", err)
	}

	// Use a temp client authenticated with the registration JWT to call StartSession.
	var (
		user       *UserBinding
		sourceIP   string
		tenantID   string
		ownsClient bool
	)
	if opts != nil {
		user = opts.User
		sourceIP = opts.SourceIP
		tenantID = opts.TenantID
		ownsClient = opts.OwnsClient
	}
	tempClient := c.forkWithToken(reg.SessionJWT)
	startCtx := withTenantOverride(ctx, tenantID)
	sess, err := tempClient.StartSessionWithOptions(startCtx, reg.AgentID, &StartSessionOptions{
		User:     user,
		SourceIP: sourceIP,
	})
	if err != nil {
		return nil, fmt.Errorf("agentum: connect start session: %w", err)
	}

	sessionClient := c.forkWithToken(sess.JWT)

	// Capture config for the refresh closure; never mutates c.
	baseURL := c.baseURL
	apiKey := c.apiKey
	agentID := reg.AgentID
	httpClient := c.http

	refreshFn := func(rctx context.Context) (string, string, error) {
		mgmt := NewClient(baseURL, WithAPIKey(apiKey), WithHTTPClient(httpClient))
		rctx = withTenantOverride(rctx, tenantID)
		s, err := mgmt.StartSessionWithOptions(rctx, agentID, &StartSessionOptions{
			User:     user,
			SourceIP: sourceIP,
		})
		if err != nil {
			return "", "", err
		}
		return s.JWT, s.SessionID, nil
	}

	threshold := time.Duration(0)
	if opts != nil {
		threshold = opts.RefreshThreshold
	}

	agentumSession := &AgentumSession{
		AgentID:          reg.AgentID,
		Client:           sessionClient,
		TenantID:         tenantID,
		SourceIP:         sourceIP,
		sessionID:        sess.SessionID,
		jwt:              sess.JWT,
		expiresAt:        decodeJWTExpiry(sess.JWT),
		refreshFn:        refreshFn,
		refreshThreshold: threshold,
		ownsClient:       ownsClient,
	}

	// Best-effort Cedar policy probe — warn if no Cedar policy is configured.
	// We call SimulatePolicy directly so we can distinguish a Deny with no
	// matching rule (= no policy) from a real network or auth error.
	skipCheck := opts != nil && opts.SkipPolicyCheck
	if !skipCheck {
		probe, err := agentumSession.Client.SimulatePolicy(agentumSession.withSessionTenant(ctx), PolicySimulateRequest{
			AgentID:  reg.AgentID,
			Action:   "__probe__",
			Resource: "__probe__",
		})
		if err == nil && probe.Outcome == PolicyOutcomeDeny && probe.RuleID == nil {
			log.Printf(
				"[agentum] Agent %s has no Cedar policy — "+
					"all IsAllowed() calls will return Deny until a policy is created.",
				reg.AgentID,
			)
		}
	}

	return agentumSession, nil
}

// ConnectExisting opens a new session for an agent that is already registered.
//
// Use this when you have an existing agentID and want a fresh session without
// going through the full registration flow.
func (c *Client) ConnectExisting(ctx context.Context, agentID string, opts *ConnectOptions) (*AgentumSession, error) {
	var (
		user       *UserBinding
		sourceIP   string
		tenantID   string
		ownsClient bool
	)
	if opts != nil {
		user = opts.User
		sourceIP = opts.SourceIP
		tenantID = opts.TenantID
		ownsClient = opts.OwnsClient
	}
	startCtx := withTenantOverride(ctx, tenantID)
	sess, err := c.StartSessionWithOptions(startCtx, agentID, &StartSessionOptions{
		User:     user,
		SourceIP: sourceIP,
	})
	if err != nil {
		return nil, fmt.Errorf("agentum: connect existing start session: %w", err)
	}

	sessionClient := c.forkWithToken(sess.JWT)

	baseURL := c.baseURL
	apiKey := c.apiKey
	httpClient := c.http

	refreshUser := user
	refreshFn := func(rctx context.Context) (string, string, error) {
		mgmt := NewClient(baseURL, WithAPIKey(apiKey), WithHTTPClient(httpClient))
		rctx = withTenantOverride(rctx, tenantID)
		s, err := mgmt.StartSessionWithOptions(rctx, agentID, &StartSessionOptions{
			User:     refreshUser,
			SourceIP: sourceIP,
		})
		if err != nil {
			return "", "", err
		}
		return s.JWT, s.SessionID, nil
	}

	threshold := time.Duration(0)
	if opts != nil {
		threshold = opts.RefreshThreshold
	}

	agentumSession := &AgentumSession{
		AgentID:          agentID,
		Client:           sessionClient,
		TenantID:         tenantID,
		SourceIP:         sourceIP,
		sessionID:        sess.SessionID,
		jwt:              sess.JWT,
		expiresAt:        decodeJWTExpiry(sess.JWT),
		refreshFn:        refreshFn,
		refreshThreshold: threshold,
		ownsClient:       ownsClient,
	}

	// Best-effort Cedar policy probe — warn if no Cedar policy is configured.
	skipCheck := opts != nil && opts.SkipPolicyCheck
	if !skipCheck {
		probe, err := agentumSession.Client.SimulatePolicy(agentumSession.withSessionTenant(ctx), PolicySimulateRequest{
			AgentID:  agentID,
			Action:   "__probe__",
			Resource: "__probe__",
		})
		if err == nil && probe.Outcome == PolicyOutcomeDeny && probe.RuleID == nil {
			log.Printf(
				"[agentum] Agent %s has no Cedar policy — "+
					"all IsAllowed() calls will return Deny until a policy is created.",
				agentID,
			)
		}
	}

	return agentumSession, nil
}

// forkWithToken creates an isolated copy of c with the given JWT token set.
// The new client shares the same baseURL, apiKey, and http.Client but has its
// own independent token state.
func (c *Client) forkWithToken(token string) *Client {
	child := NewClient(c.baseURL, WithAPIKey(c.apiKey), WithHTTPClient(c.http))
	child.SetToken(token)
	return child
}
