package admin

// Internal HTTP helper used by AdminClient sub-surfaces.
//
// Carries retry, per-attempt timeout, token-refresh-on-401, and typed-error
// mapping. Transport is intentionally duplicated from agentum.Client.do for
// now so admin flows can evolve independently; a future sprint should
// extract a shared transport and have both clients delegate to it.
//
// TODO: consolidate with agentum.Client.do once the parent gains retries.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agentum/agentum-go/agentum"
)

const (
	defaultTimeout    = 15 * time.Second
	defaultRetries    = 3
	defaultRetryDelay = 250 * time.Millisecond
	defaultUserAgent  = "agentum-go-admin/0.1.0"
)

var retryableStatuses = map[int]struct{}{
	429: {}, 502: {}, 503: {}, 504: {},
}

// Config parameterises AdminClient and AgentAdminClient.
//
// All fields except BaseURL are optional. Timeout, Retries, RetryDelay
// default to 15s / 3 / 250ms when zero.
type Config struct {
	BaseURL        string
	APIKey         string
	Token          string
	TenantID       string
	UserAgent      string
	Timeout        time.Duration
	Retries        int
	RetryDelay     time.Duration
	DefaultHeaders map[string]string
	// HTTPClient, when non-nil, overrides the default transport. Useful for
	// tests; production callers rarely need to set this.
	HTTPClient *http.Client
	// TokenRefreshFn is invoked at most once per request on HTTP 401. If it
	// returns a new Bearer token, the failing request is retried once with
	// that token; on error or empty string the 401 is surfaced unchanged.
	TokenRefreshFn func(ctx context.Context) (string, error)
	// TLSInsecure disables TLS verification on the default transport. For
	// local development only; ignored when HTTPClient is set.
	TLSInsecure bool
	// CABundle, when set, is the path to a PEM file whose certificates are
	// added to the system trust store. Ignored when HTTPClient is set.
	CABundle string
	// TracingProvider (Sprint 3.3) plumbs a W3C trace-context source into
	// the admin client. nil means "mint a random trace id per request".
	TracingProvider agentum.TracingProvider
}

// httpClient is the unexported transport used by every admin sub-surface.
type httpClient struct {
	baseURL    string
	userAgent  string
	apiKey     string
	tenantID   string
	extraHdrs  map[string]string
	http       *http.Client
	timeout    time.Duration
	retries    int
	retryDelay time.Duration

	mu             sync.RWMutex
	token          string
	tokenRefreshFn func(ctx context.Context) (string, error)

	// Sprint 3.3 — optional W3C trace-context provider.
	tracingProvider agentum.TracingProvider

	// Deferred error from TLS CA-bundle load; surfaced on first request.
	caBundleErr error

	// rand guards mrand so concurrent callers don't hammer the global
	// source; we don't need crypto-grade randomness for jitter.
	rand   *mrand.Rand
	randMu sync.Mutex
}

func newHTTPClient(cfg Config) *httpClient {
	ua := cfg.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	retries := cfg.Retries
	if retries <= 0 {
		retries = defaultRetries
	}
	delay := cfg.RetryDelay
	if delay <= 0 {
		delay = defaultRetryDelay
	}

	c := &httpClient{
		baseURL:        strings.TrimRight(cfg.BaseURL, "/"),
		userAgent:      ua,
		apiKey:         cfg.APIKey,
		tenantID:       cfg.TenantID,
		extraHdrs:      copyHeaders(cfg.DefaultHeaders),
		timeout:        timeout,
		retries:        retries,
		retryDelay:     delay,
		token:          cfg.Token,
		tokenRefreshFn:  cfg.TokenRefreshFn,
		tracingProvider: cfg.TracingProvider,
		rand:            mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}

	if cfg.HTTPClient != nil {
		c.http = cfg.HTTPClient
	} else {
		c.http = &http.Client{}
		if cfg.TLSInsecure || cfg.CABundle != "" {
			applyTLSConfig(c, cfg)
		}
	}
	return c
}

func copyHeaders(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func applyTLSConfig(c *httpClient, cfg Config) {
	base, _ := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	if cfg.TLSInsecure {
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	if cfg.CABundle != "" {
		pem, err := os.ReadFile(cfg.CABundle)
		if err != nil {
			c.caBundleErr = fmt.Errorf("agentum admin: read CA bundle %q: %w", cfg.CABundle, err)
		} else {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				c.caBundleErr = fmt.Errorf("agentum admin: no PEM certificates found in %q", cfg.CABundle)
			} else {
				tr.TLSClientConfig.RootCAs = pool
			}
		}
	}
	c.http.Transport = tr
}

// setToken updates the Bearer JWT.
func (c *httpClient) setToken(token string) {
	c.mu.Lock()
	c.token = token
	c.mu.Unlock()
}

// setTokenRefreshFn updates the 401 refresh callback.
func (c *httpClient) setTokenRefreshFn(fn func(ctx context.Context) (string, error)) {
	c.mu.Lock()
	c.tokenRefreshFn = fn
	c.mu.Unlock()
}

// requestOptions bundles per-request settings.
type requestOptions struct {
	body    interface{}
	query   url.Values
	headers map[string]string
}

func (c *httpClient) get(ctx context.Context, path string, out interface{}) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *httpClient) getQuery(ctx context.Context, path string, query url.Values, out interface{}) error {
	return c.do(ctx, http.MethodGet, path, &requestOptions{query: query}, out)
}

func (c *httpClient) post(ctx context.Context, path string, body, out interface{}) error {
	return c.do(ctx, http.MethodPost, path, &requestOptions{body: body}, out)
}

func (c *httpClient) put(ctx context.Context, path string, body, out interface{}) error {
	return c.do(ctx, http.MethodPut, path, &requestOptions{body: body}, out)
}

func (c *httpClient) delete(ctx context.Context, path string, out interface{}) error {
	return c.do(ctx, http.MethodDelete, path, nil, out)
}

func (c *httpClient) apiURL(path string) string {
	return fmt.Sprintf("%s/api/v1/%s", c.baseURL, strings.TrimLeft(path, "/"))
}

// buildHeaders composes the request headers, capturing the current token
// under the read lock so concurrent setToken calls don't race.
func (c *httpClient) buildHeaders(extra map[string]string) http.Header {
	h := http.Header{}
	h.Set("Accept", "application/json")
	h.Set("User-Agent", c.userAgent)

	c.mu.RLock()
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
	c.mu.RUnlock()

	if c.apiKey != "" {
		h.Set("X-API-Key", c.apiKey)
	}
	if c.tenantID != "" {
		h.Set("X-Tenant-ID", c.tenantID)
	}
	for k, v := range c.extraHdrs {
		h.Set(k, v)
	}
	for k, v := range extra {
		h.Set(k, v)
	}
	// Sprint 3.3 — W3C Trace Context. Never overrides a caller-supplied
	// traceparent in `extra`.
	if h.Get("traceparent") == "" {
		tp := agentum.ResolveTraceContext(c.tracingProvider)
		h.Set("traceparent", agentum.FormatTraceparent(tp))
	}
	return h
}

// do runs a single request with retries, timeout, and typed-error mapping.
func (c *httpClient) do(ctx context.Context, method, path string, opts *requestOptions, out interface{}) error {
	if c.caBundleErr != nil {
		return c.caBundleErr
	}
	if c.baseURL == "" {
		return &agentum.AgentumError{Message: "admin client: BaseURL is required"}
	}

	rawURL := c.apiURL(path)
	if opts != nil && len(opts.query) > 0 {
		sep := "?"
		if strings.Contains(rawURL, "?") {
			sep = "&"
		}
		rawURL += sep + opts.query.Encode()
	}

	var bodyBytes []byte
	if opts != nil && opts.body != nil {
		b, err := json.Marshal(opts.body)
		if err != nil {
			return &agentum.AgentumError{Message: "marshal request: " + err.Error()}
		}
		bodyBytes = b
	}

	var lastErr error
	var prevDelay time.Duration
	refreshedOnce := false

	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			delay := c.backoffDelay(attempt, prevDelay)
			prevDelay = delay
			if err := waitCtx(ctx, delay); err != nil {
				return err
			}
		}

		reqCtx, cancel := context.WithTimeout(ctx, c.timeout)

		var reqBody io.Reader
		if bodyBytes != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, rawURL, reqBody)
		if err != nil {
			cancel()
			return &agentum.AgentumError{Message: "build request: " + err.Error()}
		}
		hdrs := c.buildHeaders(nil)
		if opts != nil {
			for k, v := range opts.headers {
				hdrs.Set(k, v)
			}
		}
		if bodyBytes != nil {
			hdrs.Set("Content-Type", "application/json")
		}
		req.Header = hdrs

		resp, err := c.http.Do(req)
		if err != nil {
			// Distinguish outer-ctx cancel (surface unchanged) from
			// per-attempt timeout (AgentumError, don't retry) from real
			// network error (retry if budget remains).
			if ctx.Err() != nil {
				cancel()
				return ctx.Err()
			}
			if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
				cancel()
				return &agentum.AgentumError{
					Message: fmt.Sprintf("request timed out after %v: %s %s", c.timeout, method, path),
				}
			}
			cancel()
			if isRetryableNetErr(err) && attempt < c.retries {
				lastErr = &agentum.AgentumError{Message: "network error: " + err.Error()}
				continue
			}
			return &agentum.AgentumError{Message: "network error: " + err.Error()}
		}

		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if readErr != nil {
			return &agentum.AgentumError{StatusCode: resp.StatusCode, Message: "read body: " + readErr.Error()}
		}

		if resp.StatusCode >= 300 {
			msg := extractErrorMessage(respBody)
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}

			// One-shot token refresh on 401.
			if resp.StatusCode == 401 && !refreshedOnce && attempt < c.retries {
				c.mu.RLock()
				refreshFn := c.tokenRefreshFn
				c.mu.RUnlock()
				if refreshFn != nil {
					refreshedOnce = true
					if newTok, rerr := refreshFn(ctx); rerr == nil && newTok != "" {
						c.setToken(newTok)
						attempt-- // don't count this attempt
						continue
					}
				}
			}

			// Retryable 5xx / 429.
			if _, ok := retryableStatuses[resp.StatusCode]; ok && attempt < c.retries {
				if ra := resp.Header.Get("Retry-After"); ra != "" {
					if seconds, err := strconv.Atoi(ra); err == nil && seconds > 0 {
						if werr := waitCtx(ctx, time.Duration(seconds)*time.Second); werr != nil {
							return werr
						}
					}
				}
				lastErr = &agentum.AgentumError{StatusCode: resp.StatusCode, Message: msg, Body: respBody}
				continue
			}

			return mapTypedError(resp.StatusCode, msg, respBody, path)
		}

		if out != nil && resp.StatusCode != http.StatusNoContent && len(respBody) > 0 {
			if err := json.Unmarshal(respBody, out); err != nil {
				return &agentum.AgentumError{
					StatusCode: resp.StatusCode,
					Message:    "decode response: " + err.Error(),
					Body:       respBody,
				}
			}
		}
		return nil
	}

	if lastErr != nil {
		return lastErr
	}
	return &agentum.AgentumError{Message: "admin request failed: exhausted retries"}
}

// backoffDelay computes a decorrelated-jitter backoff matching
// client.ts::AdminHttpClient.backoffDelay: base + rand(hi - lo), where
// hi = min(cap, max(base*3, prev*3)), cap = base * 2^min(attempt, 10).
func (c *httpClient) backoffDelay(attempt int, prev time.Duration) time.Duration {
	base := c.retryDelay
	shift := attempt
	if shift > 10 {
		shift = 10
	}
	ceil := base << shift
	lo := base
	hi := base * 3
	if prev*3 > hi {
		hi = prev * 3
	}
	if hi > ceil {
		hi = ceil
	}
	if hi < lo {
		hi = lo
	}
	spread := hi - lo
	if spread <= 0 {
		return lo
	}
	c.randMu.Lock()
	j := c.rand.Int63n(int64(spread))
	c.randMu.Unlock()
	return lo + time.Duration(j)
}

// waitCtx sleeps d or returns when ctx is cancelled.
func waitCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// isRetryableNetErr returns true for transient network errors worth a retry.
// Context cancellation is NOT retryable — that's a caller-driven signal.
func isRetryableNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "broken pipe")
}

// extractErrorMessage pulls the {"error": "..."} field from a JSON body, or
// returns the body as a trimmed string if it isn't JSON.
func extractErrorMessage(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var env struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err == nil && env.Error != "" {
		return env.Error
	}
	return strings.TrimSpace(string(body))
}

// mapTypedError produces a typed error for recognised HTTP statuses,
// falling back to *agentum.AgentumError.
func mapTypedError(status int, msg string, body []byte, path string) error {
	base := &agentum.AgentumError{StatusCode: status, Message: msg, Body: body}
	switch status {
	case 401:
		return &agentum.AgentumAuthError{AgentumError: base}
	case 403:
		// Server tags role-gate failures with `code: "role_insufficient"`
		// plus `required` / `actual` so callers can separate missing-role
		// from policy-denied without string matching.
		if required, actual, ok := parseRoleInsufficient(body); ok {
			return agentum.NewRoleInsufficientError(required, actual, body)
		}
		return &agentum.AgentumPermissionError{AgentumError: base}
	case 404:
		return &agentum.AgentumNotFoundError{AgentumError: base, Path: path}
	case 409:
		return &agentum.AgentumConflictError{AgentumError: base}
	default:
		return base
	}
}

// parseRoleInsufficient returns (required, actual, true) iff body is a JSON
// object with `code: "role_insufficient"` and string `required`+`actual`.
func parseRoleInsufficient(body []byte) (string, string, bool) {
	if len(body) == 0 {
		return "", "", false
	}
	var env struct {
		Code     string `json:"code"`
		Required string `json:"required"`
		Actual   string `json:"actual"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", "", false
	}
	if env.Code != "role_insufficient" {
		return "", "", false
	}
	return env.Required, env.Actual, true
}
