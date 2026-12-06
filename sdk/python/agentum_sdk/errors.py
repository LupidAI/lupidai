"""
Typed error hierarchy for the Agentum Python SDK.

Mirrors the TypeScript SDK's ``types.ts`` exports so callers using both
SDKs see identical class names and semantics:

    ``AgentumError``                base class, carries ``status`` + ``body``
    ``AgentumAuthError``            401 — invalid or missing credentials
    ``AgentumPermissionError``      403 — authenticated but not authorised
    ``AgentumNotFoundError``        404 — resource (or its existence) hidden
    ``AgentumConflictError``        409 — idempotency / state conflict
    ``AgentumScopeMismatchError``   403 — scoped key / agentId disagreement

Only the admin surface raises these today; the legacy ``AgentumClient``
still surfaces raw ``requests.HTTPError``. A future refactor can converge
on this hierarchy without a breaking change because these classes are
additive.
"""

from __future__ import annotations

from typing import Any, Optional


class AgentumError(Exception):
    """Base class for all SDK errors.

    Attributes:
        message: Human-readable error message.
        status:  HTTP status code (``None`` for non-HTTP errors such as
                 transport or timeout failures).
        body:    Parsed response body (redacted), or ``None``.
    """

    def __init__(
        self,
        message: str,
        status: Optional[int] = None,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.body = body

    def __repr__(self) -> str:  # pragma: no cover — debug aid
        return f"{type(self).__name__}(status={self.status}, message={self.message!r})"


class AgentumAuthError(AgentumError):
    """Raised on HTTP 401 — authentication failed."""

    def __init__(self, message: str, body: Any = None) -> None:
        super().__init__(message, 401, body)


class AgentumPermissionError(AgentumError):
    """Raised on HTTP 403 — authorised caller, insufficient role or scope."""

    def __init__(self, message: str, body: Any = None) -> None:
        super().__init__(message, 403, body)


class AgentumRoleInsufficientError(AgentumPermissionError):
    """Raised on HTTP 403 when the server's body carries
    ``code: "role_insufficient"``. Distinct from a policy-driven
    ``AgentumPermissionError`` so callers can distinguish "you need a higher
    role" (fix: mint an admin key) from "you're forbidden by policy" (fix:
    amend the Cedar policy). Carries the ``required`` / ``actual`` role
    strings verbatim.
    """

    def __init__(
        self,
        required: str,
        actual: str,
        body: Any = None,
    ) -> None:
        super().__init__(
            f"requires {required} role, caller has {actual}",
            body,
        )
        self.required = required
        self.actual = actual


class AgentumNotFoundError(AgentumError):
    """Raised on HTTP 404. Message is the requested path, not a generic label."""

    def __init__(self, path: str, body: Any = None) -> None:
        super().__init__(f"Not found: {path}", 404, body)
        self.path = path


class AgentumConflictError(AgentumError):
    """Raised on HTTP 409 — idempotency key reuse, lifecycle conflict, etc."""

    def __init__(self, message: str, body: Any = None) -> None:
        super().__init__(message, 409, body)


class AgentumHitlTimeoutError(AgentumError):
    """Raised by :meth:`AgentumSession.request_approval` when the server-side
    approval request does not reach a terminal status within the caller's
    ``timeout`` window. The request remains live on the server until the
    server-side sweeper marks it timed-out.
    """

    def __init__(
        self,
        request_id: str,
        timeout_seconds: float,
        body: Any = None,
    ) -> None:
        super().__init__(
            f"HITL approval request {request_id} timed out after {timeout_seconds}s",
            408,
            body,
        )
        self.request_id = request_id
        self.timeout_seconds = timeout_seconds


class AgentumHitlDeniedError(AgentumError):
    """Raised by :meth:`AgentumSession.request_approval` when the human
    reviewer denies the request. Carries the reviewer-supplied reason
    (when present).
    """

    def __init__(
        self,
        request_id: str,
        decided_by: list[str],
        reason: Optional[str] = None,
        body: Any = None,
    ) -> None:
        msg = (
            f"HITL approval request {request_id} denied: {reason}"
            if reason
            else f"HITL approval request {request_id} denied"
        )
        super().__init__(msg, 403, body)
        self.request_id = request_id
        self.decided_by = decided_by
        self.reason = reason


class AgentumScopeMismatchError(AgentumError):
    """Raised when an ``AgentumAgentAdminClient`` is constructed with an API
    key whose ``agent_scope`` does not match the ``agent_id`` passed at
    construction.

    Carried through eager ``verify()`` or lazy verification on the first
    scope-sensitive method call.
    """

    def __init__(
        self,
        expected: str,
        actual: Optional[str],
        body: Any = None,
    ) -> None:
        if actual is None:
            msg = f"API key is not scoped to any agent, expected scope {expected!r}"
        else:
            msg = f"API key is scoped to agent {actual!r}, expected {expected!r}"
        super().__init__(msg, 403, body)
        self.expected = expected
        self.actual = actual


__all__ = [
    "AgentumError",
    "AgentumAuthError",
    "AgentumPermissionError",
    "AgentumRoleInsufficientError",
    "AgentumNotFoundError",
    "AgentumConflictError",
    "AgentumScopeMismatchError",
    "AgentumHitlTimeoutError",
    "AgentumHitlDeniedError",
]
