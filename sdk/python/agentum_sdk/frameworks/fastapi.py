"""
FastAPI / Starlette middleware and per-route guard for Agentum.

This module provides two surfaces:

1. :class:`AgentumMiddleware` — Starlette ``BaseHTTPMiddleware`` that resolves
   agent identity, pools :class:`~agentum_sdk.session.AgentumSession` instances,
   attaches context (including resilience internals) to ``request.state.agentum``,
   and — in ``mode="enforce"`` — gates every request via the session's
   ``is_allowed`` helper. Back-compatible with pre-1.5.4 callers.

2. :func:`agentum_guard` — per-route Cedar policy enforcement that plugs into
   FastAPI's ``Depends(...)`` system. Honours the middleware's decision cache,
   circuit breaker, health monitor, and fail-mode policy (G48/G49/G50). Mirrors
   the TS ``@agentum/sdk/frameworks/express`` ``agentumGuard`` surface line-for-line.

Installation::

    pip install 'agentum-sdk[fastapi]'

Usage::

    from fastapi import FastAPI, Request, Depends
    from agentum_sdk import AgentumClient
    from agentum_sdk.frameworks.fastapi import (
        AgentumMiddleware, agentum_guard,
    )

    client = AgentumClient("http://localhost:8080", api_key="sk-...")
    app = FastAPI()

    app.add_middleware(
        AgentumMiddleware,
        client=client,
        resolve_agent=lambda req: {"agent_id": "ag-webapp"},
        user_from_request=lambda req: {"id": req.headers.get("x-user-id")},
        fail_mode="closed",
    )

    @app.get("/api/orders",
             dependencies=[Depends(agentum_guard("http.get", "api.example.com"))])
    async def list_orders(request: Request):
        return {"orders": []}
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, Optional

from agentum_sdk.client import AgentumClient
from agentum_sdk.session import AgentumSession

from . import _resilience
from ._resilience import (
    CircuitBreaker,
    DecisionCache,
    FailMode,
    GuardDecision,
    GuardInternals,
    HealthMonitor,
    SessionPool,
    build_circuit_breaker,
    build_decision_cache,
    build_health_monitor,
    emit_request_denied,
    escalate_hitl_if_needed,
    hash_context,
    simulate_and_decide,
)

# Back-compat: pre-1.5.4 internals exposed under their old names so existing
# tests in ``tests/test_fastapi_middleware.py`` keep importing cleanly.
_SessionPool = SessionPool

# ---------------------------------------------------------------------------
# Starlette / FastAPI import (deferred hard requirement)
# ---------------------------------------------------------------------------
try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response

    _STARLETTE_AVAILABLE = True
except ImportError:  # pragma: no cover — exercised via _require_starlette
    _STARLETTE_AVAILABLE = False
    BaseHTTPMiddleware = object  # type: ignore[assignment,misc]
    Request = Any  # type: ignore[assignment,misc]
    JSONResponse = Any  # type: ignore[assignment,misc]
    Response = Any  # type: ignore[assignment,misc]

try:
    from fastapi import HTTPException  # type: ignore

    _FASTAPI_AVAILABLE = True
except ImportError:  # pragma: no cover — only needed by agentum_guard
    _FASTAPI_AVAILABLE = False
    HTTPException = None  # type: ignore[assignment]


def _require_starlette() -> None:
    """Raise a descriptive ImportError if Starlette/FastAPI is unavailable."""
    if not _STARLETTE_AVAILABLE:
        raise ImportError(
            "agentum_sdk.frameworks.fastapi requires Starlette (bundled with "
            "FastAPI). Install the optional extra:\n"
            "    pip install 'agentum-sdk[fastapi]'\n"
            "or install the framework directly:\n"
            "    pip install fastapi starlette"
        )


def _require_fastapi() -> None:
    """Raise if ``fastapi`` (the package, not just Starlette) is missing."""
    if not _FASTAPI_AVAILABLE:
        raise ImportError(
            "agentum_sdk.frameworks.fastapi.agentum_guard requires FastAPI. "
            "Install with:  pip install 'agentum-sdk[fastapi]'"
        )


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

ResolveAgentFn = Callable[[Any], Dict[str, Any]]
"""Callable ``(Request) -> dict`` returning agent identity fields.

Accepted keys:

- ``agent_id``    — existing registered agent ID
- ``name``        — agent display name (used to auto-register)
- ``owner_email`` — owner e-mail (used to auto-register)
- ``purpose``     — purpose description (used to auto-register)
- ``tenant_id``   — optional tenant UUID
- ``source_ip``   — optional caller IP
"""

UserFromRequestFn = Callable[[Any], Optional[Dict[str, Any]]]
"""Callable ``(Request) -> Optional[dict]`` returning a user binding.

A truthy dict must contain ``id`` and should contain ``email``; ``trust`` is
optional (defaults server-side to ``"trusted"``). Returning ``None`` means the
request is unauthenticated — the middleware short-circuits with 401.
"""


class AgentumMiddleware(BaseHTTPMiddleware):
    """Starlette / FastAPI middleware.

    Args:
        app:                 The ASGI application (injected by Starlette).
        client:              Authenticated :class:`~agentum_sdk.AgentumClient`.
        resolve_agent:       Callable returning agent identity fields.
        user_from_request:   Optional callable returning the end-user identity
                             bound into this request's session and Cedar context.
                             Returning ``None`` short-circuits with a 401.
        mode:                ``"enforce"`` (default, legacy blanket gate) or
                             ``"observe"`` (log only). New code should keep
                             ``"enforce"`` off and use :func:`agentum_guard`
                             per route instead.
        max_pool_size:       Max pooled sessions. Default: 256.
        decision_cache:      ``{"enabled":bool, "max_size":int, "ttl_ms":int}``.
                             Defaults: enabled, 10_000, 15_000 ms.
        circuit_breaker:     ``{"enabled":bool, "failure_threshold":int,
                              "reset_timeout_ms":int}``. Defaults: enabled, 5,
                              30_000 ms.
        health_check:        ``{"enabled":bool, "interval_ms":int}``. Defaults:
                             enabled, 30_000 ms.
        fail_mode:           ``"closed"`` | ``"open"`` | ``"cached"``. Default: ``"closed"``.
        on_unauthenticated:  Optional callback ``(request) -> Response`` for
                             ``user_from_request() is None``. Default: 401 JSON.
    """

    # Class-level defaults so tests that build via ``__new__`` (bypassing
    # ``__init__``) and the legacy pre-1.5.4 signature both keep working.
    _user_from_request: Optional[UserFromRequestFn] = None
    _decision_cache: Optional[DecisionCache] = None
    _circuit_breaker: Optional[CircuitBreaker] = None
    _health_monitor: Optional[HealthMonitor] = None
    _fail_mode: str = "closed"
    _on_unauthenticated: Optional[Callable[[Any], Any]] = None

    def __init__(
        self,
        app: Any,
        *,
        client: AgentumClient,
        resolve_agent: ResolveAgentFn,
        mode: str = "enforce",
        max_pool_size: int = 256,
        user_from_request: Optional[UserFromRequestFn] = None,
        decision_cache: Optional[Dict[str, Any]] = None,
        circuit_breaker: Optional[Dict[str, Any]] = None,
        health_check: Optional[Dict[str, Any]] = None,
        fail_mode: FailMode = "closed",
        on_unauthenticated: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        _require_starlette()
        super().__init__(app)
        self._client = client
        self._resolve_agent = resolve_agent
        self._user_from_request = user_from_request
        self._mode = mode
        self._pool = SessionPool(max_pool_size)
        self._decision_cache = build_decision_cache(decision_cache)
        self._circuit_breaker = build_circuit_breaker(circuit_breaker)
        self._health_monitor = build_health_monitor(client, health_check)
        self._fail_mode: str = fail_mode
        self._on_unauthenticated = on_unauthenticated

    # ------------------------------------------------------------------ public

    @property
    def decision_cache(self) -> Optional[DecisionCache]:
        """Expose the cache so app code can call ``invalidate_all()`` on webhook receipt."""
        return self._decision_cache

    def close(self) -> None:
        """Tear down the health-monitor daemon + session pool. Call on shutdown."""
        if self._health_monitor is not None:
            self._health_monitor.stop()
        self._pool.close_all()

    # ------------------------------------------------------------------ session

    def _get_or_create_session(self, identity: Dict[str, Any]) -> AgentumSession:
        agent_id = identity.get("agent_id")
        name = identity.get("name", "fastapi-agent")
        tenant_id = identity.get("tenant_id")
        user_id = identity.get("__user_id__")
        pool_key = f"{agent_id or name}:{tenant_id or 'system'}:{user_id or 'anon'}"

        source_ip = identity.get("source_ip")

        def create() -> AgentumSession:
            extra: Dict[str, Any] = {}
            if tenant_id is not None:
                extra["tenant_id"] = tenant_id
            if source_ip is not None:
                extra["source_ip"] = source_ip
            if agent_id:
                return self._client.connect_existing(
                    agent_id, skip_policy_check=True, **extra,
                )
            return self._client.connect(
                name=name,
                owner_email=identity.get("owner_email", "fastapi@agentum.local"),
                purpose=identity.get("purpose", "fastapi-middleware"),
                skip_policy_check=True,
                **extra,
            )

        return self._pool.get_or_create(pool_key, create)

    async def dispatch(self, request: Request, call_next: Any) -> Response:  # type: ignore[override]
        # 1. Resolve agent identity
        try:
            identity: Dict[str, Any] = dict(self._resolve_agent(request) or {})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=500)

        # 2. Optional end-user resolution
        user: Optional[Dict[str, Any]] = None
        if self._user_from_request is not None:
            try:
                user = self._user_from_request(request)
            except Exception as exc:
                return JSONResponse({"error": f"user_resolution_failed: {exc}"}, status_code=500)
            if user is None:
                if self._on_unauthenticated is not None:
                    try:
                        return self._on_unauthenticated(request)
                    except Exception as exc:
                        return JSONResponse({"error": str(exc)}, status_code=500)
                return JSONResponse({"error": "unauthenticated"}, status_code=401)
            if user.get("id"):
                identity["__user_id__"] = str(user["id"])

        # 3. Acquire session
        try:
            session = self._get_or_create_session(identity)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=502)

        internals = GuardInternals(
            agent_id=session.agent_id,
            user=user,
            decision_cache=self._decision_cache,
            circuit_breaker=self._circuit_breaker,
            health_monitor=self._health_monitor,
            fail_mode=self._fail_mode,
        )

        request.state.agentum = {
            "session": session,
            "agent_id": session.agent_id,
            "session_id": session.session_id,
            "tenant_id": identity.get("tenant_id"),
            "user": user,
            "_internals": internals,
        }

        # 4. request_start audit (best-effort)
        try:
            session.ingest_audit_event(
                event_type="request_start",
                detail={"method": request.method, "path": str(request.url.path)},
            )
        except Exception:
            pass

        # 5. Legacy blanket enforce gate — superseded by agentum_guard
        if self._mode == "enforce":
            action = f"http.{request.method.lower()}"
            try:
                allowed = session.is_allowed(action, str(request.url.path))
            except Exception:
                allowed = False

            if not allowed:
                try:
                    session.ingest_audit_event(
                        event_type="request_denied",
                        detail={"action": action, "path": str(request.url.path)},
                    )
                except Exception:
                    pass
                return JSONResponse(
                    {"error": f"Agentum: request denied by policy ({action} {request.url.path})"},
                    status_code=403,
                )

        response = await call_next(request)

        # 6. request_end audit (best-effort)
        try:
            session.ingest_audit_event(
                event_type="request_end",
                detail={
                    "method": request.method,
                    "path": str(request.url.path),
                    "status": response.status_code,
                },
            )
        except Exception:
            pass

        return response


# ---------------------------------------------------------------------------
# Per-route guard — Depends-compatible factory
# ---------------------------------------------------------------------------


def agentum_guard(
    action: str,
    resource: str,
    *,
    path_like: Optional[Any] = None,
    context_extra: Optional[Callable[[Any], Dict[str, Any]]] = None,
    skip_cache: bool = False,
    fail_mode_override: Optional[FailMode] = None,
    on_deny: Optional[Callable[[GuardDecision, Any], Any]] = None,
    auto_escalate_hitl: bool = True,
    on_hitl_requested: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
) -> Callable[..., Any]:
    """Build a FastAPI ``Depends(...)``-compatible per-route guard.

    Usage::

        @app.get(
            "/api/orders",
            dependencies=[Depends(agentum_guard("http.get", "api.example.com"))],
        )
        async def list_orders():
            ...

    Args:
        action:             Cedar action, e.g. ``"http.get"`` or ``"mcp.list_tools"``.
        resource:           Cedar resource head, e.g. ``"api.example.com"``.
        path_like:          Static string or callable ``(Request) -> str`` that
                            overrides the Cedar ``context.path`` (defaults to
                            ``request.url.path``).
        context_extra:      Optional callable ``(Request) -> dict`` merged into
                            the Cedar context alongside ``path``.
        skip_cache:         ``True`` bypasses the decision cache for this route.
                            Use for safety-critical actions (lab orders, finance).
        fail_mode_override: Override the middleware's fail-mode for this route.
        on_deny:            Optional callable ``(GuardDecision, Request) -> Response``.
                            Default: raise :class:`fastapi.HTTPException` with 403.

    Returns:
        An **async** dependency that resolves with the :class:`GuardDecision`
        on Allow and raises (or calls *on_deny*) on Deny.
    """
    _require_fastapi()

    async def dependency(request: Request) -> GuardDecision:  # type: ignore[valid-type]
        ctx = getattr(request.state, "agentum", None)
        if not ctx or not ctx.get("_internals"):
            raise HTTPException(  # type: ignore[misc]
                status_code=500,
                detail={
                    "error": "agentum_middleware_missing",
                    "hint": "AgentumMiddleware must be installed before agentum_guard() is used",
                },
            )

        internals: GuardInternals = ctx["_internals"]
        session: AgentumSession = ctx["session"]

        if callable(path_like):
            path = path_like(request)
        elif path_like is not None:
            path = str(path_like)
        else:
            path = str(request.url.path)

        cedar_context: Dict[str, Any] = {"path": path}
        if context_extra is not None:
            try:
                extra = context_extra(request) or {}
            except Exception as exc:
                raise HTTPException(  # type: ignore[misc]
                    status_code=500,
                    detail={"error": "context_extra_failed", "message": str(exc)},
                )
            cedar_context.update(extra)

        decision = simulate_and_decide(
            session=session,
            internals=internals,
            action=action,
            resource=resource,
            cedar_context=cedar_context,
            skip_cache=skip_cache,
            fail_mode_override=fail_mode_override,
        )
        # Task 1.5.9 (G37) — escalate Deny+`require_hitl` via HITL before
        # returning 403. If human approves, decision flips to Allow.
        if not decision.allowed:
            decision = escalate_hitl_if_needed(
                session=session,
                action=action,
                resource=resource,
                decision=decision,
                on_hitl_requested=on_hitl_requested,
                auto_escalate=auto_escalate_hitl,
            )
        if decision.allowed:
            return decision

        emit_request_denied(session, action, resource, decision)

        if on_deny is not None:
            return on_deny(decision, request)

        raise HTTPException(  # type: ignore[misc]
            status_code=403,
            detail={
                "error": "forbidden",
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "source": decision.source,
            },
        )

    return dependency


# ---------------------------------------------------------------------------
# agentum_webhook_guard — inbound webhook authorization (Sprint 1.5.7 / G28)
# ---------------------------------------------------------------------------


# Module-level registry of service-session pools, keyed by the pool identity
# so repeated ``Depends(agentum_webhook_guard(...))`` calls in the same app
# share pooled sessions. Keyed by ``(client_id, agent_id, tenant_id,
# service_identity)``.
_WEBHOOK_POOLS: Dict[str, SessionPool] = {}
_WEBHOOK_POOLS_LOCK = threading.Lock()


def _reset_webhook_pools() -> None:
    """Test hook — drop all pooled webhook sessions. Not part of public API."""
    with _WEBHOOK_POOLS_LOCK:
        for pool in list(_WEBHOOK_POOLS.values()):
            try:
                pool.close_all()
            except Exception:
                pass
        _WEBHOOK_POOLS.clear()


def _get_webhook_pool(
    client: AgentumClient,
    agent_id: str,
    tenant_id: Optional[str],
    service_identity: str,
    max_pool_size: int,
) -> SessionPool:
    """Fetch or lazily create the service-session pool for this webhook guard."""
    key = f"{id(client)}:{agent_id}:{tenant_id or 'system'}:svc:{service_identity}"
    with _WEBHOOK_POOLS_LOCK:
        pool = _WEBHOOK_POOLS.get(key)
        if pool is None:
            pool = SessionPool(max_pool_size)
            _WEBHOOK_POOLS[key] = pool
    return pool


def agentum_webhook_guard(
    *,
    client: AgentumClient,
    agent_id: str,
    source: str,
    service_identity: str,
    service_source: Optional[str] = None,
    action: str = "webhook.receive",
    tenant_id: Optional[str] = None,
    max_pool_size: int = 16,
    on_deny: Optional[Callable[[Any, str], Any]] = None,
    on_error: Optional[Callable[[Any, Exception], Any]] = None,
) -> Callable[..., Any]:
    """FastAPI ``Depends(...)`` factory for inbound-webhook authorization.

    Mints (or reuses) a **service-identity** session — i.e. one whose
    :class:`UserBinding` is ``{service, source?}`` — and gates the request on
    ``session.is_allowed("webhook.receive", source)``. Cedar sees
    ``context.user.trust == "service"`` and ``context.user.id == service_identity``
    via the JWT claims populated at session mint.

    Usage::

        from fastapi import FastAPI, Request, Depends
        from agentum_sdk import AgentumClient
        from agentum_sdk.frameworks.fastapi import agentum_webhook_guard

        client = AgentumClient("http://localhost:7071", api_key="sk-...")
        app = FastAPI()

        @app.post(
            "/webhooks/github",
            dependencies=[Depends(agentum_webhook_guard(
                client=client,
                agent_id="ag-codeforge",
                source="github",
                service_identity="github-webhook",
            ))],
        )
        async def handle_github_webhook(request: Request):
            session = request.state.agentum["session"]
            # ... process webhook body
            return {"ok": True}

    Args:
        client:             Pre-configured :class:`AgentumClient` with ``api_key`` set.
        agent_id:           Pre-registered agent that owns this webhook endpoint.
        source:             Cedar resource head (e.g. ``"github"``, ``"stripe"``).
        service_identity:   Non-human principal name bound into the JWT.
        service_source:     Optional human-readable origin forwarded as the
                            ``service_source`` field on session start.
        action:             Cedar action string. Default: ``"webhook.receive"``.
        tenant_id:          Optional tenant UUID — forwarded as ``X-Tenant-ID``.
        max_pool_size:      Max pooled service sessions. Default: 16.
        on_deny:            Optional ``(Request, reason_str) -> Response``.
                            Default: raise :class:`fastapi.HTTPException` (403).
        on_error:           Optional ``(Request, Exception) -> Response`` for
                            session-mint / simulate failures. Default: raise 503.

    Returns:
        An **async** FastAPI dependency that sets ``request.state.agentum`` on
        allow and raises (or invokes *on_deny*) on deny.
    """
    _require_fastapi()

    if not source:
        raise ValueError("agentum_webhook_guard: `source` is required")
    if not service_identity:
        raise ValueError("agentum_webhook_guard: `service_identity` is required")
    if not agent_id:
        raise ValueError("agentum_webhook_guard: `agent_id` is required")

    pool = _get_webhook_pool(
        client=client,
        agent_id=agent_id,
        tenant_id=tenant_id,
        service_identity=service_identity,
        max_pool_size=max_pool_size,
    )

    pool_key = f"{agent_id}:{tenant_id or 'system'}:svc:{service_identity}"

    def _default_on_deny(request: Any, reason: str) -> None:
        raise HTTPException(  # type: ignore[misc]
            status_code=403,
            detail={
                "error": "forbidden",
                "reason": reason,
                "source": source,
            },
        )

    def _default_on_error(request: Any, exc: Exception) -> None:
        raise HTTPException(  # type: ignore[misc]
            status_code=503,
            detail={
                "error": "agentum_webhook_guard_error",
                "message": str(exc),
            },
        )

    deny_handler = on_deny or _default_on_deny
    error_handler = on_error or _default_on_error

    async def dependency(request: Request) -> AgentumSession:  # type: ignore[valid-type]
        # 1. Pool / mint the service session
        def _create_session() -> AgentumSession:
            user: Dict[str, Any] = {"service": service_identity}
            if service_source is not None:
                user["source"] = service_source
            kwargs: Dict[str, Any] = {"skip_policy_check": True, "user": user}
            if tenant_id is not None:
                kwargs["tenant_id"] = tenant_id
            return client.connect_existing(agent_id, **kwargs)

        try:
            session = pool.get_or_create(pool_key, _create_session)
        except Exception as exc:
            result = error_handler(request, exc)
            if result is not None:
                return result  # type: ignore[return-value]
            raise

        # 2. Cedar gate
        try:
            allowed = session.is_allowed(action, source)
        except Exception as exc:
            result = error_handler(request, exc)
            if result is not None:
                return result  # type: ignore[return-value]
            raise

        if not allowed:
            reason = f"Agentum: webhook {source} denied by policy ({action})"
            try:
                session.ingest_audit_event(
                    event_type="request_denied",
                    detail={
                        "action": action,
                        "resource": source,
                        "source": "webhook",
                        "service": service_identity,
                    },
                )
            except Exception:
                pass
            result = deny_handler(request, reason)
            # If the handler returned a Response instead of raising, surface it.
            return result  # type: ignore[return-value]

        # 3. Attach context for downstream handlers
        setattr(
            request.state,
            "agentum",
            {
                "session": session,
                "agent_id": session.agent_id,
                "session_id": session.session_id,
                "service": service_identity,
                "tenant_id": tenant_id,
            },
        )

        # 4. Audit the accepted inbound webhook (best-effort)
        try:
            detail: Dict[str, Any] = {
                "source": source,
                "service": service_identity,
                "method": request.method,
                "path": str(request.url.path),
            }
            if service_source is not None:
                detail["service_source"] = service_source
            session.ingest_audit_event(event_type="webhook_receive", detail=detail)
        except Exception:
            pass

        return session

    return dependency


__all__ = [
    "AgentumMiddleware",
    "agentum_guard",
    "agentum_webhook_guard",
    "GuardDecision",
    "GuardInternals",
    "DecisionCache",
    "CircuitBreaker",
    "HealthMonitor",
    "SessionPool",
    "hash_context",
    "ResolveAgentFn",
    "UserFromRequestFn",
]
