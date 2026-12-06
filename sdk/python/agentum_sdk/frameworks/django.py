"""
Django middleware and per-view guard for Agentum.

Two surfaces:

1. :class:`AgentumMiddleware` — modern (Django 1.10+) middleware class. Install
   in ``settings.MIDDLEWARE`` and configure via ``settings.AGENTUM``.
2. :func:`agentum_guard` — per-view decorator that consults Cedar via the
   per-request resilience pipeline (G48/G49/G50) attached by the middleware.

Installation::

    pip install 'agentum-sdk[django]'

Settings::

    from agentum_sdk import AgentumClient

    _agentum_client = AgentumClient("http://localhost:8080", api_key="sk-...")

    MIDDLEWARE = [
        # ... other middleware ...
        "agentum_sdk.frameworks.django.AgentumMiddleware",
    ]

    AGENTUM = {
        "client": _agentum_client,
        "resolve_agent": lambda req: {"agent_id": "ag-webapp"},
        # Optional:
        "user_from_request": lambda req: {"id": req.META.get("HTTP_X_USER_ID")},
        "fail_mode": "closed",
        "mode": "observe",  # "observe" | "enforce" (legacy blanket gate)
    }

Usage::

    from agentum_sdk.frameworks.django import agentum_guard

    @agentum_guard("http.get", "api.example.com")
    def list_orders(request):
        return JsonResponse({"orders": []})
"""

from __future__ import annotations

import json
import threading
from functools import wraps
from typing import Any, Callable, Dict, Optional

from agentum_sdk.client import AgentumClient
from agentum_sdk.session import AgentumSession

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
    hash_context,
    simulate_and_decide,
)

try:
    from django.conf import settings as django_settings  # type: ignore
    from django.http import JsonResponse  # type: ignore
    from django.utils.deprecation import MiddlewareMixin  # type: ignore

    _DJANGO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _DJANGO_AVAILABLE = False
    django_settings = None  # type: ignore[assignment]
    JsonResponse = None  # type: ignore[assignment]
    MiddlewareMixin = object  # type: ignore[assignment,misc]


def _require_django() -> None:
    if not _DJANGO_AVAILABLE:
        raise ImportError(
            "agentum_sdk.frameworks.django requires Django. Install with:\n"
            "    pip install 'agentum-sdk[django]'"
        )


# ---------------------------------------------------------------------------
# Module-level singleton registry
#
# Django instantiates each middleware exactly once per WSGI worker, but view
# decorators run out-of-band. The decorator reads the runtime from
# ``request.agentum["_internals"]``, which the middleware set at request time;
# we also keep a module-level reference so tests can reach the active middleware
# without walking Django internals.
# ---------------------------------------------------------------------------

_REGISTRY_LOCK = threading.Lock()
_ACTIVE_MIDDLEWARE: "Optional[AgentumMiddleware]" = None


def _set_active_middleware(mw: "Optional[AgentumMiddleware]") -> None:
    global _ACTIVE_MIDDLEWARE
    with _REGISTRY_LOCK:
        _ACTIVE_MIDDLEWARE = mw


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------


class AgentumMiddleware(MiddlewareMixin):  # type: ignore[misc]
    """Django middleware.

    Configure via ``settings.AGENTUM = { ... }``. Supported keys:

    - ``client``            — an :class:`~agentum_sdk.AgentumClient` (required).
    - ``resolve_agent``     — callable ``(request) -> dict`` (required).
    - ``user_from_request`` — optional ``(request) -> dict | None``.
    - ``mode``              — ``"observe"`` (default) or ``"enforce"``.
    - ``max_pool_size``     — int, default 256.
    - ``decision_cache``    — dict: ``{"enabled", "max_size", "ttl_ms"}``.
    - ``circuit_breaker``   — dict: ``{"enabled", "failure_threshold", "reset_timeout_ms"}``.
    - ``health_check``      — dict: ``{"enabled", "interval_ms"}``.
    - ``fail_mode``         — ``"closed"`` | ``"open"`` | ``"cached"``.
    - ``on_unauthenticated``— callable ``(request) -> HttpResponse``.
    """

    def __init__(self, get_response: Optional[Callable[[Any], Any]] = None) -> None:
        _require_django()
        # Django passes ``get_response`` in modern middleware construction.
        self.get_response = get_response

        cfg = getattr(django_settings, "AGENTUM", None) or {}
        if not cfg.get("client"):
            raise RuntimeError(
                "agentum_sdk.frameworks.django.AgentumMiddleware: "
                "settings.AGENTUM['client'] is required"
            )
        if not cfg.get("resolve_agent"):
            raise RuntimeError(
                "agentum_sdk.frameworks.django.AgentumMiddleware: "
                "settings.AGENTUM['resolve_agent'] is required"
            )

        self._client: AgentumClient = cfg["client"]
        self._resolve_agent: Callable[[Any], Dict[str, Any]] = cfg["resolve_agent"]
        self._user_from_request: Optional[Callable[[Any], Optional[Dict[str, Any]]]] = (
            cfg.get("user_from_request")
        )
        self._mode: str = cfg.get("mode", "observe")
        self._pool = SessionPool(int(cfg.get("max_pool_size", 256)))
        self._decision_cache = build_decision_cache(cfg.get("decision_cache"))
        self._circuit_breaker = build_circuit_breaker(cfg.get("circuit_breaker"))
        self._health_monitor = build_health_monitor(self._client, cfg.get("health_check"))
        self._fail_mode: str = cfg.get("fail_mode", "closed")
        self._on_unauthenticated: Optional[Callable[[Any], Any]] = cfg.get("on_unauthenticated")

        _set_active_middleware(self)

    # ------------------------------------------------------------------ public

    @property
    def decision_cache(self) -> Optional[DecisionCache]:
        return self._decision_cache

    def close(self) -> None:
        """Tear down health monitor + session pool. Call on worker shutdown."""
        if self._health_monitor is not None:
            self._health_monitor.stop()
        self._pool.close_all()

    # ------------------------------------------------------------------ session

    def _get_or_create_session(self, identity: Dict[str, Any]) -> AgentumSession:
        agent_id = identity.get("agent_id")
        name = identity.get("name", "django-agent")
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
                owner_email=identity.get("owner_email", "django@agentum.local"),
                purpose=identity.get("purpose", "django-middleware"),
                skip_policy_check=True,
                **extra,
            )

        return self._pool.get_or_create(pool_key, create)

    # ------------------------------------------------------------------ dispatch

    def __call__(self, request: Any) -> Any:
        # Resolve agent
        try:
            identity: Dict[str, Any] = dict(self._resolve_agent(request) or {})
        except Exception as exc:
            return JsonResponse({"error": str(exc)}, status=500)

        user: Optional[Dict[str, Any]] = None
        if self._user_from_request is not None:
            try:
                user = self._user_from_request(request)
            except Exception as exc:
                return JsonResponse({"error": f"user_resolution_failed: {exc}"}, status=500)
            if user is None:
                if self._on_unauthenticated is not None:
                    try:
                        return self._on_unauthenticated(request)
                    except Exception as exc:
                        return JsonResponse({"error": str(exc)}, status=500)
                return JsonResponse({"error": "unauthenticated"}, status=401)
            if user.get("id"):
                identity["__user_id__"] = str(user["id"])

        # Pool/mint session
        try:
            session = self._get_or_create_session(identity)
        except Exception as exc:
            return JsonResponse({"error": str(exc)}, status=502)

        internals = GuardInternals(
            agent_id=session.agent_id,
            user=user,
            decision_cache=self._decision_cache,
            circuit_breaker=self._circuit_breaker,
            health_monitor=self._health_monitor,
            fail_mode=self._fail_mode,
        )

        # Attach context (dict, not namespace, so decorators can ``.get()``).
        request.agentum = {
            "session": session,
            "agent_id": session.agent_id,
            "session_id": session.session_id,
            "tenant_id": identity.get("tenant_id"),
            "user": user,
            "_internals": internals,
        }

        # request_start audit (best-effort)
        try:
            session.ingest_audit_event(
                event_type="request_start",
                detail={"method": request.method, "path": request.path},
            )
        except Exception:
            pass

        # Legacy blanket enforce gate — use @agentum_guard per-view instead.
        if self._mode == "enforce":
            action = f"http.{request.method.lower()}"
            try:
                allowed = session.is_allowed(action, request.path)
            except Exception:
                allowed = False
            if not allowed:
                try:
                    session.ingest_audit_event(
                        event_type="request_denied",
                        detail={"action": action, "path": request.path},
                    )
                except Exception:
                    pass
                return JsonResponse(
                    {"error": f"Agentum: request denied by policy ({action} {request.path})"},
                    status=403,
                )

        response = self.get_response(request) if self.get_response is not None else None

        # request_end audit (best-effort)
        try:
            status = getattr(response, "status_code", None) if response is not None else None
            session.ingest_audit_event(
                event_type="request_end",
                detail={
                    "method": request.method,
                    "path": request.path,
                    "status": status,
                },
            )
        except Exception:
            pass

        return response


# ---------------------------------------------------------------------------
# Per-view guard decorator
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
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator that gates a Django view with a Cedar policy check.

    Reads ``request.agentum["_internals"]`` — which :class:`AgentumMiddleware`
    set on the request. If the middleware never ran, returns a 500 with a
    ``agentum_middleware_missing`` hint.

    Args match :func:`agentum_sdk.frameworks.fastapi.agentum_guard`. On Deny,
    raises a 403 :class:`~django.http.JsonResponse` by default — or calls
    *on_deny* if provided (which should return a :class:`HttpResponse`).
    """
    _require_django()

    def _decorator(view_func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_func)
        def _wrapped(request: Any, *args: Any, **kwargs: Any) -> Any:
            ctx = getattr(request, "agentum", None)
            if not ctx or not ctx.get("_internals"):
                return JsonResponse(
                    {
                        "error": "agentum_middleware_missing",
                        "hint": "AgentumMiddleware must be installed before @agentum_guard is used",
                    },
                    status=500,
                )

            internals: GuardInternals = ctx["_internals"]
            session: AgentumSession = ctx["session"]

            if callable(path_like):
                path = path_like(request)
            elif path_like is not None:
                path = str(path_like)
            else:
                path = request.path

            cedar_context: Dict[str, Any] = {"path": path}
            if context_extra is not None:
                try:
                    extra = context_extra(request) or {}
                except Exception as exc:
                    return JsonResponse(
                        {"error": "context_extra_failed", "message": str(exc)},
                        status=500,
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
            if decision.allowed:
                return view_func(request, *args, **kwargs)

            emit_request_denied(session, action, resource, decision)

            if on_deny is not None:
                return on_deny(decision, request)

            return JsonResponse(
                {
                    "error": "forbidden",
                    "rule_id": decision.rule_id,
                    "reason": decision.reason,
                    "source": decision.source,
                },
                status=403,
            )

        return _wrapped

    return _decorator


__all__ = [
    "AgentumMiddleware",
    "agentum_guard",
    "GuardDecision",
    "GuardInternals",
    "DecisionCache",
    "CircuitBreaker",
    "HealthMonitor",
    "SessionPool",
    "hash_context",
]
