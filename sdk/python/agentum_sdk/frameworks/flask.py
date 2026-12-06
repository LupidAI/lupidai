"""
Flask extension and per-view guard for Agentum.

Two surfaces:

1. :class:`AgentumExtension` — Flask extension wired via ``init_app(app)``.
   Registers ``before_request`` / ``after_request`` hooks that resolve the
   agent, pool sessions, attach context to :data:`flask.g.agentum`, and
   (optionally) apply a legacy blanket enforce gate.
2. :func:`agentum_guard` — per-view decorator that consults Cedar via the
   resilience pipeline (G48/G49/G50).

Installation::

    pip install 'agentum-sdk[flask]'

Usage::

    from flask import Flask, jsonify
    from agentum_sdk import AgentumClient
    from agentum_sdk.frameworks.flask import AgentumExtension, agentum_guard

    client = AgentumClient("http://localhost:8080", api_key="sk-...")
    app = Flask(__name__)
    agentum = AgentumExtension(
        client=client,
        resolve_agent=lambda req: {"agent_id": "ag-webapp"},
        user_from_request=lambda req: {"id": req.headers.get("x-user-id")},
    )
    agentum.init_app(app)

    @app.get("/api/orders")
    @agentum_guard("http.get", "api.example.com")
    def list_orders():
        return jsonify({"orders": []})
"""

from __future__ import annotations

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
    from flask import Flask, Response, g, jsonify, request as _flask_request  # type: ignore

    _FLASK_AVAILABLE = True
except ImportError:  # pragma: no cover
    _FLASK_AVAILABLE = False
    Flask = Any  # type: ignore[misc,assignment]
    Response = Any  # type: ignore[misc,assignment]
    g = None  # type: ignore[assignment]
    jsonify = None  # type: ignore[assignment]
    _flask_request = None  # type: ignore[assignment]


def _require_flask() -> None:
    if not _FLASK_AVAILABLE:
        raise ImportError(
            "agentum_sdk.frameworks.flask requires Flask. Install with:\n"
            "    pip install 'agentum-sdk[flask]'"
        )


# ---------------------------------------------------------------------------
# Extension
# ---------------------------------------------------------------------------


class AgentumExtension:
    """Flask extension.

    Construct at module scope and call :meth:`init_app` once your app is ready
    (to support the Flask factory pattern).

    Args:
        client:               :class:`~agentum_sdk.AgentumClient`. **Required.**
        resolve_agent:        Callable ``(request) -> dict`` returning agent
                              identity fields. **Required.**
        user_from_request:    Optional ``(request) -> dict | None``.
        mode:                 ``"observe"`` (default) or ``"enforce"``.
        max_pool_size:        int, default 256.
        decision_cache:       ``{"enabled", "max_size", "ttl_ms"}``.
        circuit_breaker:      ``{"enabled", "failure_threshold", "reset_timeout_ms"}``.
        health_check:         ``{"enabled", "interval_ms"}``.
        fail_mode:            ``"closed"`` | ``"open"`` | ``"cached"``.
        on_unauthenticated:   Optional ``(request) -> Response``.
    """

    def __init__(
        self,
        *,
        client: AgentumClient,
        resolve_agent: Callable[[Any], Dict[str, Any]],
        user_from_request: Optional[Callable[[Any], Optional[Dict[str, Any]]]] = None,
        mode: str = "observe",
        max_pool_size: int = 256,
        decision_cache: Optional[Dict[str, Any]] = None,
        circuit_breaker: Optional[Dict[str, Any]] = None,
        health_check: Optional[Dict[str, Any]] = None,
        fail_mode: FailMode = "closed",
        on_unauthenticated: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        _require_flask()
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
        return self._decision_cache

    def init_app(self, app: Any) -> None:
        """Register ``before_request`` / ``after_request`` hooks."""
        app.before_request(self._before)
        app.after_request(self._after)
        # Stash self on the app so the guard decorator can recover it without
        # a global singleton (supports multiple apps in one process).
        if not hasattr(app, "extensions"):
            app.extensions = {}
        app.extensions["agentum"] = self
        # Tear down on app teardown.
        app.teardown_appcontext(self._teardown)

    def close(self) -> None:
        """Tear down health monitor + session pool."""
        if self._health_monitor is not None:
            self._health_monitor.stop()
        self._pool.close_all()

    # ------------------------------------------------------------------ hooks

    def _get_or_create_session(self, identity: Dict[str, Any]) -> AgentumSession:
        agent_id = identity.get("agent_id")
        name = identity.get("name", "flask-agent")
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
                owner_email=identity.get("owner_email", "flask@agentum.local"),
                purpose=identity.get("purpose", "flask-extension"),
                skip_policy_check=True,
                **extra,
            )

        return self._pool.get_or_create(pool_key, create)

    def _before(self) -> Optional[Response]:
        req = _flask_request
        try:
            identity: Dict[str, Any] = dict(self._resolve_agent(req) or {})
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500  # type: ignore[return-value]

        user: Optional[Dict[str, Any]] = None
        if self._user_from_request is not None:
            try:
                user = self._user_from_request(req)
            except Exception as exc:
                return jsonify({"error": f"user_resolution_failed: {exc}"}), 500  # type: ignore[return-value]
            if user is None:
                if self._on_unauthenticated is not None:
                    try:
                        return self._on_unauthenticated(req)
                    except Exception as exc:
                        return jsonify({"error": str(exc)}), 500  # type: ignore[return-value]
                return jsonify({"error": "unauthenticated"}), 401  # type: ignore[return-value]
            if user.get("id"):
                identity["__user_id__"] = str(user["id"])

        try:
            session = self._get_or_create_session(identity)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 502  # type: ignore[return-value]

        internals = GuardInternals(
            agent_id=session.agent_id,
            user=user,
            decision_cache=self._decision_cache,
            circuit_breaker=self._circuit_breaker,
            health_monitor=self._health_monitor,
            fail_mode=self._fail_mode,
        )

        g.agentum = {  # type: ignore[attr-defined]
            "session": session,
            "agent_id": session.agent_id,
            "session_id": session.session_id,
            "tenant_id": identity.get("tenant_id"),
            "user": user,
            "_internals": internals,
        }

        try:
            session.ingest_audit_event(
                event_type="request_start",
                detail={"method": req.method, "path": req.path},
            )
        except Exception:
            pass

        if self._mode == "enforce":
            action = f"http.{req.method.lower()}"
            try:
                allowed = session.is_allowed(action, req.path)
            except Exception:
                allowed = False
            if not allowed:
                try:
                    session.ingest_audit_event(
                        event_type="request_denied",
                        detail={"action": action, "path": req.path},
                    )
                except Exception:
                    pass
                return jsonify(
                    {"error": f"Agentum: request denied by policy ({action} {req.path})"}
                ), 403  # type: ignore[return-value]
        return None

    def _after(self, response: Response) -> Response:
        ctx = getattr(g, "agentum", None)
        if ctx is not None:
            session = ctx.get("session")
            if session is not None:
                try:
                    session.ingest_audit_event(
                        event_type="request_end",
                        detail={
                            "method": _flask_request.method,
                            "path": _flask_request.path,
                            "status": getattr(response, "status_code", None),
                        },
                    )
                except Exception:
                    pass
        return response

    def _teardown(self, exc: Optional[BaseException]) -> None:
        # Leave session pooled — do not close per-request; pool eviction handles LRU.
        pass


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
    """Decorator that gates a Flask view with a Cedar policy check.

    Reads ``flask.g.agentum["_internals"]`` (set by :class:`AgentumExtension`).
    Returns a 500 JSON body if the extension was not registered.
    """
    _require_flask()

    def _decorator(view_func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_func)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            req = _flask_request
            ctx = getattr(g, "agentum", None)
            if not ctx or not ctx.get("_internals"):
                return jsonify(
                    {
                        "error": "agentum_middleware_missing",
                        "hint": "AgentumExtension must be init_app()-ed before @agentum_guard",
                    }
                ), 500

            internals: GuardInternals = ctx["_internals"]
            session: AgentumSession = ctx["session"]

            if callable(path_like):
                path = path_like(req)
            elif path_like is not None:
                path = str(path_like)
            else:
                path = req.path

            cedar_context: Dict[str, Any] = {"path": path}
            if context_extra is not None:
                try:
                    extra = context_extra(req) or {}
                except Exception as exc:
                    return jsonify(
                        {"error": "context_extra_failed", "message": str(exc)}
                    ), 500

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
                return view_func(*args, **kwargs)

            emit_request_denied(session, action, resource, decision)

            if on_deny is not None:
                return on_deny(decision, req)

            return jsonify(
                {
                    "error": "forbidden",
                    "rule_id": decision.rule_id,
                    "reason": decision.reason,
                    "source": decision.source,
                }
            ), 403

        return _wrapped

    return _decorator


__all__ = [
    "AgentumExtension",
    "agentum_guard",
    "GuardDecision",
    "GuardInternals",
    "DecisionCache",
    "CircuitBreaker",
    "HealthMonitor",
    "SessionPool",
    "hash_context",
]
