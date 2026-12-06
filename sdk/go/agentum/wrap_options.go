// Shared configuration for the Go LLM-wrapping helpers (WrapOpenAI,
// WrapAnthropic). Mirrors the WrapOptions / wrap_options shapes from
// the TypeScript and Python SDKs so an Agentum customer migrating
// between languages can copy-paste the surrounding bootstrap.

package agentum

import (
	"errors"
	"net/http"
	"os"
	"strings"
)

// WrapOptions configures an LLM-wrap helper (WrapOpenAI / WrapAnthropic).
//
// AgentID and one of (BaseURL+APIKey) or CedarClient are required.
// Everything else has a sensible default.
type WrapOptions struct {
	// AgentID is the Agentum agent identifier to evaluate against. Use
	// EnsureAgent / EnsureAgentFromEnv to obtain one.
	AgentID string

	// BaseURL is the Agentum control-plane base, e.g.
	// `http://agentum:7071`. Ignored when CedarClient is supplied.
	BaseURL string
	// APIKey is the operator+ API key sent as `X-Api-Key`. Ignored
	// when CedarClient is supplied.
	APIKey string
	// HTTPClient is the HTTP client used by the auto-built CedarClient.
	HTTPClient *http.Client

	// CedarClient overrides the auto-built client. Use when you want to
	// share a single CedarClient (and its cache) across multiple wrappers.
	CedarClient *CedarClient

	// CacheSize bounds the LRU cache built when CedarClient is nil.
	// Defaults to 256.
	CacheSize int
	// CacheDisabled short-circuits the auto-built cache. Has no effect
	// when CedarClient is supplied (configure via NewCedarClient).
	CacheDisabled bool

	// FailOpen — when true, transport-level errors talking to the
	// Agentum control plane are treated as `allow`. Default false
	// (fail-closed: any error denies the tool call). Only set this in
	// dev environments where availability beats safety.
	FailOpen bool

	// DenyMessage is the synthetic assistant content surfaced to the
	// model when a tool call is denied. Defaults to a neutral
	// explanation that includes the rule_id when present.
	DenyMessage string

	// OnDecision is an optional observer fired once per evaluated tool
	// call (post-cache). Receives the normalized tool name, parsed
	// arguments, and the server response. Useful for emitting custom
	// metrics or audit events alongside Agentum's own audit log.
	OnDecision func(toolName string, arguments map[string]any, decision *EvaluateToolCallResponse)
}

// WrapOptionsFromEnv builds a WrapOptions from the canonical env vars
// shared with the Python and TypeScript SDKs:
//
//   - AGENTUM_BASE_URL   — required, the API base URL
//   - AGENTUM_API_KEY    — required, the operator+ API key
//   - AGENTUM_AGENT_ID   — agent id (preferred when known)
//   - AGENTUM_AGENT_NAME — fallback used to call EnsureAgent before
//     wrapping; the caller is responsible for resolving Name → ID via
//     EnsureAgent. WrapOptionsFromEnv does NOT contact the control
//     plane.
//
// Returns a non-nil error when AGENTUM_AGENT_ID is unset and neither
// BaseURL nor APIKey are reachable. Callers that prefer to resolve the
// agent ID dynamically should call EnsureAgentFromEnv themselves and
// then construct WrapOptions{AgentID: …} explicitly.
func WrapOptionsFromEnv() (opts WrapOptions, err error) {
	opts = WrapOptions{
		BaseURL: os.Getenv("AGENTUM_BASE_URL"),
		APIKey:  os.Getenv("AGENTUM_API_KEY"),
		AgentID: os.Getenv("AGENTUM_AGENT_ID"),
	}
	if strings.TrimSpace(opts.BaseURL) == "" {
		return opts, errors.New("WrapOptionsFromEnv: AGENTUM_BASE_URL not set")
	}
	if strings.TrimSpace(opts.APIKey) == "" {
		return opts, errors.New("WrapOptionsFromEnv: AGENTUM_API_KEY not set")
	}
	if strings.TrimSpace(opts.AgentID) == "" {
		return opts, errors.New(
			"WrapOptionsFromEnv: AGENTUM_AGENT_ID not set. " +
				"Call agentum.EnsureAgentFromEnv() to resolve a name → id, " +
				"then set WrapOptions.AgentID explicitly.",
		)
	}
	return opts, nil
}

// resolveCedarClient returns the configured CedarClient, building one
// from BaseURL/APIKey when omitted.
func (o *WrapOptions) resolveCedarClient() (client *CedarClient, err error) {
	if o.CedarClient != nil {
		return o.CedarClient, nil
	}
	return NewCedarClient(CedarClientOptions{
		BaseURL:       o.BaseURL,
		APIKey:        o.APIKey,
		HTTPClient:    o.HTTPClient,
		CacheSize:     o.CacheSize,
		CacheDisabled: o.CacheDisabled,
	})
}

// denyMessageFor returns the user-supplied DenyMessage with `{rule_id}`
// substituted, or a sensible default when DenyMessage is empty.
func (o *WrapOptions) denyMessageFor(toolName string, decision *EvaluateToolCallResponse) string {
	if o.DenyMessage != "" {
		out := o.DenyMessage
		if decision != nil {
			out = strings.ReplaceAll(out, "{rule_id}", decision.RuleID)
			out = strings.ReplaceAll(out, "{tool_name}", toolName)
			out = strings.ReplaceAll(out, "{reason}", decision.Reason)
		}
		return out
	}
	rule := ""
	reason := ""
	if decision != nil {
		rule = decision.RuleID
		reason = decision.Reason
	}
	switch {
	case rule != "" && reason != "":
		return "Tool call '" + toolName + "' was blocked by Agentum policy " + rule + ": " + reason
	case rule != "":
		return "Tool call '" + toolName + "' was blocked by Agentum policy " + rule + "."
	case reason != "":
		return "Tool call '" + toolName + "' was blocked by Agentum policy: " + reason
	default:
		return "Tool call '" + toolName + "' was blocked by Agentum policy."
	}
}
