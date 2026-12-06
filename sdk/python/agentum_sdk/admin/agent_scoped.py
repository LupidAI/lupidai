"""
``AgentumAgentAdminClient`` — scope-locked admin client for a single agent.

Pairs with an API key whose ``agent_scope`` matches the ``agent_id``
passed to the constructor. Every method is pinned to that ``agent_id``
— there is no way to address a different agent through this client,
which is the whole point of the separation:

```python
from agentum_sdk import AgentumAgentAdminClient

c = AgentumAgentAdminClient(
    base_url="http://localhost:7071",
    api_key=os.environ["AGENTUM_SCOPED_KEY"],   # key.agent_scope == "a-uuid"
    agent_id="a-uuid",
)
c.verify()                                      # fail fast if key is wrong
c.policies.put("permit(principal, action, resource);")
c.mcp.grant_access("stripe-mcp", ["charge"])
recent = c.audit.list(limit=50)
```

## Scope verification

Construction is cheap (no network) and verification is **lazy**: the
first scope-sensitive method call issues a ``GET /whoami`` and caches
the outcome. On mismatch, ``AgentumScopeMismatchError`` is raised.

Callers who want to fail fast can call ``verify()`` explicitly.
Verification is thread-safe and memoised — at most one ``/whoami``
round-trip per client instance; on error the cache is invalidated so the
caller can retry after fixing transient issues (e.g. network flap).

## Type safety

This class does **not** expose ``mcp.register_server()``,
``agents.register()``, or ``api_keys.mint()`` — those are tenant-wide
operations that a scoped key cannot perform. The runtime also rejects
them server-side (``reject_scoped_key`` in ``middleware/auth.rs``).
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

from ..errors import AgentumError, AgentumScopeMismatchError
from ..models import AuditEvent
from .http import _AdminHttpClient
from .models import (
    AgentPolicyRecord,
    AuditListResponse,
    McpAccessGrant,
    WhoAmIResponse,
)


class _AgentScopedPoliciesApi:
    def __init__(
        self,
        http: _AdminHttpClient,
        agent_id: str,
        ensure_verified: Callable[[], None],
    ) -> None:
        self._http = http
        self._agent_id = agent_id
        self._ensure_verified = ensure_verified

    def put(self, cedar_source: str) -> None:
        """Replace the Cedar policy for this agent. Body shape: ``{"policy": ...}``."""
        self._ensure_verified()
        self._http.put(
            f"policies/{self._agent_id}", body={"policy": cedar_source}
        )

    def get(self) -> AgentPolicyRecord:
        self._ensure_verified()
        d = self._http.get(f"policies/{self._agent_id}")
        if not isinstance(d, dict):
            return AgentPolicyRecord()
        return AgentPolicyRecord.from_server(d)

    def delete(self) -> None:
        """Mirrors ``AgentumAdminClient.policies.delete()``: raises until the
        server exposes ``DELETE /policies/:agent_id``."""
        self._ensure_verified()
        raise AgentumError(
            "AgentumAgentAdminClient.policies.delete() is not implemented — "
            "the server does not expose DELETE /policies/:agent_id yet",
        )

    def apply_declarative(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        """Sprint 1.4 placeholder — raises until ``agentum-policy-dsl`` ships.

        The spec's ``agent_id`` is auto-filled from the client's pinned
        ``agent_id``; any value the caller supplies is ignored.
        """
        _ = spec
        self._ensure_verified()
        raise AgentumError(
            "AgentumAgentAdminClient.policies.apply_declarative() is not "
            "implemented — ships with Sprint 1.4 (agentum-policy-dsl)",
        )


class _AgentScopedMcpApi:
    def __init__(
        self,
        http: _AdminHttpClient,
        agent_id: str,
        ensure_verified: Callable[[], None],
    ) -> None:
        self._http = http
        self._agent_id = agent_id
        self._ensure_verified = ensure_verified

    def grant_access(
        self, server_id: str, allowed_tools: List[str]
    ) -> McpAccessGrant:
        """Grant this agent access to *server_id*. Pass ``["*"]`` for all tools."""
        self._ensure_verified()
        d = self._http.post(
            f"mcp/servers/{server_id}/access",
            body={
                "agent_id": self._agent_id,
                "allowed_tools": list(allowed_tools),
            },
        )
        return McpAccessGrant.from_dict(d if isinstance(d, dict) else {})

    def revoke_access(self, server_id: str) -> None:
        """Revoke this agent's access to *server_id*."""
        self._ensure_verified()
        self._http.delete(f"mcp/servers/{server_id}/access/{self._agent_id}")


class _AgentScopedAuditApi:
    def __init__(
        self,
        http: _AdminHttpClient,
        agent_id: str,
        ensure_verified: Callable[[], None],
    ) -> None:
        self._http = http
        self._agent_id = agent_id
        self._ensure_verified = ensure_verified

    def list(
        self,
        *,
        event_type: Optional[str] = None,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        user_email: Optional[str] = None,
        user_trust: Optional[str] = None,
        resource_id: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> AuditListResponse:
        """Query audit events for this agent. ``agent_id`` is pinned by
        the client and cannot be overridden.

        ``from_`` has a trailing underscore to avoid clashing with the
        Python keyword.
        """
        self._ensure_verified()
        raw = self._http.get(
            "audit",
            query={
                "agent_id": self._agent_id,
                "event_type": event_type,
                "from": from_,
                "to": to,
                "user_email": user_email,
                "user_trust": user_trust,
                "resource_id": resource_id,
                "limit": limit,
                "offset": offset,
            },
        )
        return AuditListResponse.from_server(raw)

    def search(
        self,
        event_type: str,
        **opts: Any,
    ) -> List[AuditEvent]:
        """Convenience wrapper: list events filtered by *event_type*.

        The server has no full-text audit search today — this is a narrow
        ``event_type`` filter, matching the TS SDK's ``search(q)`` shape.
        """
        envelope = self.list(event_type=event_type, **opts)
        return [AuditEvent.from_dict(e) for e in envelope.events]


class AgentumAgentAdminClient:
    """Scope-locked admin client for a single agent."""

    def __init__(
        self,
        *,
        base_url: str,
        agent_id: str,
        api_key: Optional[str] = None,
        token: Optional[str] = None,
        tenant_id: Optional[str] = None,
        timeout: float = 15.0,
        retries: int = 3,
        retry_delay: float = 0.25,
        default_headers: Optional[Mapping[str, str]] = None,
        verify_ssl: Union[bool, str] = True,
        ca_bundle: Optional[str] = None,
        token_refresh_fn: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        if not agent_id or not isinstance(agent_id, str):
            raise AgentumError("Invalid agent_id: must be a non-empty string")
        self.agent_id = agent_id
        self._http = _AdminHttpClient(
            base_url=base_url,
            api_key=api_key,
            token=token,
            tenant_id=tenant_id,
            timeout=timeout,
            retries=retries,
            retry_delay=retry_delay,
            default_headers=default_headers,
            verify_ssl=verify_ssl,
            ca_bundle=ca_bundle,
            token_refresh_fn=token_refresh_fn,
        )

        self._verify_lock = threading.Lock()
        self._verified: bool = False
        self._whoami: Optional[WhoAmIResponse] = None

        ensure = self.verify
        self.policies = _AgentScopedPoliciesApi(self._http, agent_id, ensure)
        self.mcp = _AgentScopedMcpApi(self._http, agent_id, ensure)
        self.audit = _AgentScopedAuditApi(self._http, agent_id, ensure)

    # ── Factory ────────────────────────────────────────────────────────

    @classmethod
    def create(cls, **kwargs: Any) -> "AgentumAgentAdminClient":
        """Construct + eagerly ``verify()``. One-liner fail-fast init."""
        c = cls(**kwargs)
        c.verify()
        return c

    # ── Verification ───────────────────────────────────────────────────

    def verify(self) -> WhoAmIResponse:
        """Confirm the API key is scoped to ``self.agent_id``.

        Cached: subsequent calls (including lazy checks inside other
        methods) return the memoised result. On error the cache is
        cleared so callers can retry after fixing transient issues.

        Raises:
            AgentumScopeMismatchError: when ``whoami.agent_scope`` !=
                ``self.agent_id``.
            AgentumError (subclass): on any transport or auth failure.
        """
        if self._verified and self._whoami is not None:
            return self._whoami
        with self._verify_lock:
            if self._verified and self._whoami is not None:
                return self._whoami
            try:
                raw = self._http.get("whoami")
                if not isinstance(raw, dict):
                    raise AgentumError(
                        "whoami: malformed response (expected object, got "
                        f"{type(raw).__name__})",
                    )
                whoami = WhoAmIResponse.from_dict(raw)
                if whoami.agent_scope != self.agent_id:
                    raise AgentumScopeMismatchError(
                        expected=self.agent_id,
                        actual=whoami.agent_scope,
                        body=raw,
                    )
                self._whoami = whoami
                self._verified = True
                return whoami
            except BaseException:
                self._verified = False
                self._whoami = None
                raise

    # ── Lifecycle ──────────────────────────────────────────────────────

    def set_token(self, token: Optional[str]) -> None:
        self._http.set_token(token)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "AgentumAgentAdminClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
