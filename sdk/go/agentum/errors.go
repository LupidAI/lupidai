package agentum

import (
	"errors"
	"fmt"
	"time"
)

// AgentumError is the root of the SDK's error hierarchy. It captures the
// server's HTTP status, parsed error message, and raw response body.
//
// Typed sub-errors (AgentumAuthError, AgentumPermissionError,
// AgentumNotFoundError, AgentumConflictError, AgentumScopeMismatchError)
// embed *AgentumError and implement Unwrap so errors.As recognises both the
// concrete type and the generic root. The Is* predicate helpers below are
// errors.As-based, so they match wrapped errors too.
type AgentumError struct {
	StatusCode int
	Message    string
	Body       []byte
}

func (e *AgentumError) Error() string {
	if e == nil {
		return "agentum: <nil error>"
	}
	if e.StatusCode == 0 {
		if e.Message == "" {
			return "agentum: unknown error"
		}
		return "agentum: " + e.Message
	}
	return fmt.Sprintf("agentum: HTTP %d — %s", e.StatusCode, e.Message)
}

// AgentumAuthError signals HTTP 401 Unauthorized.
type AgentumAuthError struct{ *AgentumError }

func (e *AgentumAuthError) Error() string {
	if e == nil || e.AgentumError == nil {
		return "agentum: authentication failed"
	}
	return "agentum: authentication failed — " + e.Message
}

func (e *AgentumAuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumPermissionError signals HTTP 403 Forbidden.
type AgentumPermissionError struct{ *AgentumError }

func (e *AgentumPermissionError) Error() string {
	if e == nil || e.AgentumError == nil {
		return "agentum: permission denied"
	}
	return "agentum: permission denied — " + e.Message
}

func (e *AgentumPermissionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumRoleInsufficientError signals HTTP 403 Forbidden from a role-gate
// failure — the server tagged the response body with
// `code: "role_insufficient"` plus `required` / `actual` role strings.
// Distinct from a generic AgentumPermissionError so callers can separate
// "you need a higher role" (fix: mint an admin key) from "you're forbidden
// by policy" (fix: amend the Cedar policy). Embeds *AgentumPermissionError
// so errors.As(err, &*AgentumPermissionError{}) and IsForbidden both still
// match.
type AgentumRoleInsufficientError struct {
	*AgentumPermissionError
	Required string
	Actual   string
}

// NewRoleInsufficientError constructs a typed role-insufficient error with
// a stable message. body is the raw server response for diagnostics.
func NewRoleInsufficientError(required, actual string, body []byte) *AgentumRoleInsufficientError {
	msg := fmt.Sprintf("requires %s role, caller has %s", required, actual)
	return &AgentumRoleInsufficientError{
		AgentumPermissionError: &AgentumPermissionError{
			AgentumError: &AgentumError{StatusCode: 403, Message: msg, Body: body},
		},
		Required: required,
		Actual:   actual,
	}
}

func (e *AgentumRoleInsufficientError) Error() string {
	if e == nil || e.AgentumPermissionError == nil || e.AgentumError == nil {
		return "agentum: role insufficient"
	}
	return "agentum: " + e.Message
}

func (e *AgentumRoleInsufficientError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumPermissionError
}

// AgentumNotFoundError signals HTTP 404 Not Found. Path is the API path
// the caller attempted; useful when the server response body omits it.
type AgentumNotFoundError struct {
	*AgentumError
	Path string
}

func (e *AgentumNotFoundError) Error() string {
	if e == nil {
		return "agentum: not found"
	}
	if e.Path != "" {
		return "agentum: not found — " + e.Path
	}
	if e.AgentumError == nil {
		return "agentum: not found"
	}
	return "agentum: not found — " + e.Message
}

func (e *AgentumNotFoundError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumConflictError signals HTTP 409 Conflict.
type AgentumConflictError struct{ *AgentumError }

func (e *AgentumConflictError) Error() string {
	if e == nil || e.AgentumError == nil {
		return "agentum: conflict"
	}
	return "agentum: conflict — " + e.Message
}

func (e *AgentumConflictError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumScopeMismatchError is raised by AgentAdminClient when the API
// key's agent_scope (as reported by /whoami) does not match the agent_id
// the client was constructed with. Exposed as a typed error so callers can
// distinguish scope problems from generic permission errors.
type AgentumScopeMismatchError struct {
	*AgentumError
	Expected string
	// Actual is empty when the key has no agent_scope at all.
	Actual string
}

// NewScopeMismatchError constructs a typed scope-mismatch error with a
// stable message. body is the raw /whoami response for diagnostics.
func NewScopeMismatchError(expected, actual string, body []byte) *AgentumScopeMismatchError {
	var msg string
	if actual == "" {
		msg = fmt.Sprintf("API key is not scoped to any agent, expected scope %q", expected)
	} else {
		msg = fmt.Sprintf("API key is scoped to agent %q, expected %q", actual, expected)
	}
	return &AgentumScopeMismatchError{
		AgentumError: &AgentumError{StatusCode: 403, Message: msg, Body: body},
		Expected:     expected,
		Actual:       actual,
	}
}

func (e *AgentumScopeMismatchError) Error() string {
	if e == nil || e.AgentumError == nil {
		return "agentum: scope mismatch"
	}
	return "agentum: " + e.Message
}

func (e *AgentumScopeMismatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumHitlTimeoutError is raised by AgentumSession.RequestApproval when
// the approval request does not reach a terminal status within the caller's
// timeout window. The request remains live on the server until the
// server-side sweeper marks it timed-out.
type AgentumHitlTimeoutError struct {
	*AgentumError
	RequestID string
	Timeout   time.Duration
}

func (e *AgentumHitlTimeoutError) Error() string {
	if e == nil {
		return "agentum: hitl timeout"
	}
	return fmt.Sprintf(
		"agentum: HITL approval request %s timed out after %s",
		e.RequestID, e.Timeout,
	)
}

func (e *AgentumHitlTimeoutError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// AgentumHitlDeniedError is raised by AgentumSession.RequestApproval when
// the human reviewer denies the request. Carries the reviewer-supplied
// reason (when present) and the list of approvers who weighed in.
type AgentumHitlDeniedError struct {
	*AgentumError
	RequestID string
	DecidedBy []string
	Reason    string
}

func (e *AgentumHitlDeniedError) Error() string {
	if e == nil {
		return "agentum: hitl denied"
	}
	if e.Reason != "" {
		return fmt.Sprintf(
			"agentum: HITL approval request %s denied: %s",
			e.RequestID, e.Reason,
		)
	}
	return fmt.Sprintf("agentum: HITL approval request %s denied", e.RequestID)
}

func (e *AgentumHitlDeniedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.AgentumError
}

// IsNotFound reports whether err is, or wraps, a 404 Not Found response.
func IsNotFound(err error) bool {
	var ae *AgentumError
	return errors.As(err, &ae) && ae.StatusCode == 404
}

// IsUnauthorized reports whether err is, or wraps, a 401 Unauthorized response.
func IsUnauthorized(err error) bool {
	var ae *AgentumError
	return errors.As(err, &ae) && ae.StatusCode == 401
}

// IsForbidden reports whether err is, or wraps, a 403 Forbidden response.
func IsForbidden(err error) bool {
	var ae *AgentumError
	return errors.As(err, &ae) && ae.StatusCode == 403
}

// IsConflict reports whether err is, or wraps, a 409 Conflict response.
func IsConflict(err error) bool {
	var ae *AgentumError
	return errors.As(err, &ae) && ae.StatusCode == 409
}
