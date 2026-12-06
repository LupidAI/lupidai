"""
Enhanced AgentumSession for the Agentum Python SDK.

Returned by :meth:`AgentumClient.connect` and :meth:`AgentumClient.connect_existing`.
Provides convenience methods that auto-inject ``agent_id`` / ``session_id`` so
callers never have to pass them explicitly.

Auto-refresh
------------
Pass ``refresh_fn`` at construction to enable automatic JWT renewal::

    def my_refresh():
        session = mgmt_client.start_session(agent_id)
        return session.jwt, session.session_id

    with client.connect(..., refresh_fn=my_refresh) as sess:
        allowed = sess.is_allowed("http.post", "https://api.example.com")
        # JWT is refreshed transparently when within 60 s of expiry.

Thread safety
-------------
:meth:`refresh` uses a :class:`threading.Lock` so that concurrent callers
coalesce onto a single in-flight refresh: the first thread that acquires the
lock performs the network call; subsequent threads wait, then return early
once they see the JWT is no longer near-expiry.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from .errors import AgentumError, AgentumHitlDeniedError, AgentumHitlTimeoutError

if TYPE_CHECKING:
    from .client import AgentumClient


@dataclass
class ApprovalResult:
    """Result returned by :meth:`AgentumSession.request_approval` on
    approval. Denials raise :class:`AgentumHitlDeniedError`; timeouts raise
    :class:`AgentumHitlTimeoutError`.

    ``decided_by`` is always a list — single-approver returns ``[email]``,
    Sprint 1.5.10 multi-approver will return ``[email1, email2, ...]``.
    """

    status: str  # always "approved" — denial/timeout raise instead
    decided_by: List[str]
    request_id: str
    reason: Optional[str] = None


def _decode_jwt_expiry(jwt: str) -> datetime:
    """Decode the ``exp`` claim from a JWT without verifying the signature.

    Returns a timezone-aware UTC datetime, or ``datetime.max`` (effectively
    never-expiring) if the claim is absent or the JWT is malformed.
    """
    try:
        parts = jwt.split(".")
        if len(parts) < 2:
            return datetime.max.replace(tzinfo=timezone.utc)
        # base64url → bytes (pad to multiple of 4)
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            return datetime.fromtimestamp(exp, tz=timezone.utc)
    except Exception:
        pass
    return datetime.max.replace(tzinfo=timezone.utc)


class AgentumSession:
    """A live, authenticated agent session.

    The client held here already has the session JWT set as its Bearer token.
    Call :meth:`close` (or use as a context manager) to end the session on the
    server when the agent is done.

    Attributes:
        client:                   The underlying :class:`AgentumClient`, pre-authenticated.
        agent_id:                 The registered agent's ID.
        session_id:               The active session ID (updated after :meth:`refresh`).
        jwt:                      The session JWT (updated after :meth:`refresh`).
        expires_at:               UTC datetime at which the session JWT expires.
        refresh_threshold_seconds How many seconds before expiry to trigger
                                  a proactive refresh. Defaults to ``60``.
    """

    def __init__(
        self,
        client: "AgentumClient",
        agent_id: str,
        session_id: str,
        jwt: str,
        refresh_fn: Optional[Callable[[], Tuple[str, str]]] = None,
        refresh_threshold_seconds: int = 60,
        *,
        owns_client: bool = False,
        mgmt_client: Optional["AgentumClient"] = None,
    ) -> None:
        self.client = client
        self.agent_id = agent_id
        self.session_id = session_id
        self.jwt = jwt
        self.expires_at: datetime = _decode_jwt_expiry(jwt)
        self._closed = False
        self._refresh_fn = refresh_fn
        self.refresh_threshold_seconds = refresh_threshold_seconds
        # ``_refresh_lock`` serializes JWT refresh only.  ``_close_lock``
        # serializes close-state transitions independently so a concurrent
        # ``close()`` is never blocked behind an in-flight network refresh.
        self._refresh_lock = threading.Lock()
        self._close_lock = threading.Lock()
        # Ownership flags: when True, ``close()`` also closes the underlying
        # forked client (drains its audit buffer, stops its flusher thread).
        # When False (user passed their own client), we never close it.
        self._owns_client = owns_client
        self._mgmt_client = mgmt_client

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def is_expired(self) -> bool:
        """Return ``True`` if the session JWT has passed its ``exp`` timestamp.

        This is a local clock check — no network call is made.
        """
        return datetime.now(tz=timezone.utc) >= self.expires_at

    def is_near_expiry(self) -> bool:
        """Return ``True`` if the JWT will expire within ``refresh_threshold_seconds``.

        Useful for manually deciding when to call :meth:`refresh`.
        This is a local clock check — no network call is made.
        """
        threshold = timedelta(seconds=self.refresh_threshold_seconds)
        return datetime.now(tz=timezone.utc) >= self.expires_at - threshold

    def refresh(self) -> None:
        """Explicitly refresh the session JWT by calling ``start_session`` again.

        Thread-safe: concurrent callers coalesce — only one network request is
        made at a time. If a refresh completes while another thread is waiting
        for the lock, the waiting thread returns early without issuing a second
        request (double-checked locking on ``is_near_expiry``).

        :raises RuntimeError: If no ``refresh_fn`` was provided at construction.
        """
        if self._refresh_fn is None:
            raise RuntimeError(
                "AgentumSession: no refresh_fn configured — cannot refresh"
            )
        with self._refresh_lock:
            # Double-check: a waiting thread may have already been refreshed
            # by the thread that held the lock before it.
            if not self.is_near_expiry():
                return
            new_jwt, new_session_id = self._refresh_fn()
            self.jwt = new_jwt
            self.session_id = new_session_id
            self.expires_at = _decode_jwt_expiry(new_jwt)
            self.client.set_token(new_jwt)

    def _ensure_fresh(self) -> None:
        """Auto-refresh the JWT if a refresh_fn is configured and expiry is near."""
        if self._refresh_fn is not None and self.is_near_expiry():
            self.refresh()

    def close(self) -> None:
        """End the session on the server, clear the session JWT, and release
        owned resources (forked client audit flusher + management client).

        Idempotent — concurrent and sequential duplicate calls are both safe.
        The ``_closed`` flag is set under ``_close_lock`` (separate from
        ``_refresh_lock``) so an in-flight refresh cannot block a concurrent
        close. Network I/O runs outside every lock.

        Resource ownership:

        - If ``owns_client=True`` (set by :meth:`AgentumClient.connect` /
          :meth:`AgentumClient.connect_existing`), the forked session client
          is ``close()``-ed here — draining its audit buffer and joining the
          background flusher daemon. This prevents a thread leak on repeated
          ``connect()`` calls.
        - A ``mgmt_client``, if provided, is also closed here.
        - If ``owns_client=False`` (caller constructed ``AgentumSession``
          directly around their own long-lived client), the client is left
          untouched — only the token is cleared.
        """
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            session_id = self.session_id
        # Network call outside the lock so a concurrent refresh is not blocked.
        try:
            self.client.end_session(session_id)
        finally:
            # Always clear the token — even if end_session raised — so a stale
            # JWT cannot be used by subsequent calls through this client.
            try:
                self.client.clear_token()
            except Exception:
                pass
            # Release owned resources. Drain+shutdown the forked client's
            # audit flusher to avoid leaking a daemon thread per connect().
            if self._owns_client:
                try:
                    self.client.close()
                except Exception:
                    pass
            if self._mgmt_client is not None:
                try:
                    self._mgmt_client.close()
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Convenience wrappers (auto-inject agent_id / session_id)
    # ------------------------------------------------------------------

    def is_allowed(self, action: str, resource: str) -> bool:
        """Return ``True`` if Cedar policy allows *action* on *resource*.

        Auto-refreshes the JWT if it is within ``refresh_threshold_seconds``
        of expiry. The ``agent_id`` is injected automatically from this session.

        Semantics on refresh failure: **fail-soft (deny-safe)**. If the
        session JWT is near expiry and refresh raises, this method logs the
        failure via ``warnings.warn`` and returns ``False`` (deny). This
        matches :meth:`ingest_audit_event`: both methods must never raise
        so that an expiring JWT cannot crash the caller's request path.
        Pair with an explicit :meth:`refresh` call to surface the error.
        """
        try:
            self._ensure_fresh()
        except Exception as exc:  # noqa: BLE001 — fail-soft deny
            import warnings as _w
            _w.warn(
                f"[agentum] is_allowed: token refresh failed ({exc!r}); "
                "returning deny-safe False",
                stacklevel=2,
            )
            return False
        return self.client.is_allowed(self.agent_id, action, resource)

    def ingest_audit_event(
        self,
        event_type: str,
        detail: Optional[dict] = None,
        *,
        outcome: str = "ok",
        tool: Optional[str] = None,
        resource: Optional[str] = None,
        resource_id: Optional[str] = None,
    ) -> None:
        """Ingest a custom audit event, auto-tagging it with this session's
        ``agent_id`` and ``session_id``.

        Best-effort — never raises. Refresh failure is silently swallowed so
        that audit events are always delivered even if the JWT cannot be renewed.

        Args:
            event_type:  A short event-type label, e.g. ``"tool.call"``.
            detail:      Optional dict of additional event details.
            outcome:     Outcome string (default ``"ok"``; use ``"deny"`` for blocks).
            tool:        Tool or action name.
            resource:    Resource (free-form string for human readers).
            resource_id: Structured resource identifier (e.g. ``patient_id``,
                ``order_id``). Surfaces as a top-level indexed column so
                compliance queries like "all actions on patient P-12345"
                work without JSON parsing. Sprint 1.1.1 / G40.
        """
        try:
            self._ensure_fresh()
        except Exception:
            # Refresh failure must not block audit ingestion.
            pass
        self.client.ingest_audit_event(
            agent_id=self.agent_id,
            session_id=self.session_id,
            event_type=event_type,
            detail=detail,
            outcome=outcome,
            tool=tool,
            resource=resource,
            resource_id=resource_id,
        )

    # ------------------------------------------------------------------
    # Human-in-the-Loop (Sprint 1.5.6 / G24)
    # ------------------------------------------------------------------

    def request_approval(
        self,
        *,
        action: str,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
        reason: Optional[str] = None,
        timeout: float = 60.0,
        required_approvals: int = 1,
        poll_interval: float = 1.0,
    ) -> ApprovalResult:
        """Block on a human approval before proceeding.

        Creates an approval request server-side, then polls until the reviewer
        approves, denies, or the client-side ``timeout`` (in seconds) elapses.
        Returns :class:`ApprovalResult` on approval; raises
        :class:`AgentumHitlDeniedError` on denial; raises
        :class:`AgentumHitlTimeoutError` on timeout.

        Args:
            action:             Cedar action being requested (e.g. ``"http.post"``).
            resource:           Cedar resource being requested.
            context:            Optional Cedar context — surfaced to the
                                 dashboard reviewer and stored with the audit
                                 event so the reviewer can see *why* the agent
                                 paused.
            reason:             Human-readable reason shown in the dashboard
                                 approval queue. Recommended.
            timeout:            Client-side deadline in seconds. Defaults to
                                 60s. The server-side sweeper has its own
                                 bounded timeout; the smaller of the two wins.
            required_approvals: Number of independent approvers required.
                                 Defaults to ``1``. Multi-approver
                                 enforcement (``>= 2``) lands in Sprint
                                 1.5.10 (G39); the field is accepted now.
            poll_interval:      Poll interval in seconds. Bounded to
                                 ``[0.25, 10.0]``.

        Refresh semantics: best-effort token refresh runs before the create
        request and before each poll; failures are not raised so a transient
        IdP outage during a long approval window does not abort the wait.
        """
        if not action or not resource:
            raise AgentumError("request_approval: action and resource are required")
        poll = max(0.25, min(poll_interval, 10.0))

        try:
            self._ensure_fresh()
        except Exception:
            pass  # let the create surface auth errors if the JWT is dead

        # Server bounds [10, 3600]; we send ceil(timeout) + 5s buffer so the
        # server-side entry outlives the client poll window.
        server_timeout = max(10, int(timeout) + 5)
        created = self.client.create_hitl_agent_request(
            action=action,
            resource=resource,
            context=context,
            reason=reason,
            timeout_seconds=server_timeout,
            required_approvals=required_approvals,
        )
        request_id = created["request_id"]

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self._ensure_fresh()
            except Exception:
                pass
            polled = self.client.get_hitl_agent_request(request_id)
            status = polled.get("status")
            if status == "approved":
                return ApprovalResult(
                    status="approved",
                    decided_by=list(polled.get("decided_by") or []),
                    request_id=request_id,
                    reason=polled.get("reason"),
                )
            if status == "denied":
                raise AgentumHitlDeniedError(
                    request_id=request_id,
                    decided_by=list(polled.get("decided_by") or []),
                    reason=polled.get("reason"),
                )
            if status == "timeout":
                raise AgentumHitlTimeoutError(request_id, timeout)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(poll, remaining))
        raise AgentumHitlTimeoutError(request_id, timeout)

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def __enter__(self) -> "AgentumSession":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
