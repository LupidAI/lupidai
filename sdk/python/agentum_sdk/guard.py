"""
Framework-agnostic Cedar policy guard decorator.

The :func:`agentum_guard` decorator wraps any Python callable with a Cedar
policy check, emitting audit events on both allow and deny paths. Unlike
:func:`agentum_sdk.frameworks.langchain.enforce_all_tools` or the CrewAI
``agentum_tool`` decorator, it does not depend on any agent framework —
wrap plain functions, FastAPI dependencies, Flask view functions, etc.

Async callables are detected automatically (via :func:`inspect.iscoroutinefunction`)
and returned as an async wrapper; sync callables get a sync wrapper.

Example — framework-agnostic::

    from agentum_sdk.guard import agentum_guard

    @agentum_guard(session=session, action="mcp.tool.call", resource="drug_interaction")
    def check_drug_interaction(drug_a: str, drug_b: str) -> str:
        return external_api.check(drug_a, drug_b)

    check_drug_interaction("aspirin", "warfarin")  # raises PermissionError on deny

Example — client-based (no live session)::

    @agentum_guard(client=client, agent_id="agent-abc", action="tool:search")
    async def search(q: str) -> list[str]:
        ...
"""

from __future__ import annotations

import inspect
from functools import wraps
from typing import Any, Awaitable, Callable, Dict, Literal, Optional, TypeVar, Union, cast

from agentum_sdk.client import AgentumClient


OnDenyMode = Literal["throw", "return_error_string", "silent_skip"]

F = TypeVar("F", bound=Callable[..., Any])


def _emit(
    client: AgentumClient,
    agent_id: str,
    session_id: str,
    event_type: str,
    detail: Dict[str, Any],
    outcome: str = "ok",
) -> None:
    """Best-effort audit emission — never raises."""
    try:
        client.ingest_audit_event(
            agent_id=agent_id,
            session_id=session_id,
            event_type=event_type,
            outcome=outcome,
            detail=detail,
        )
    except Exception:
        pass


def agentum_guard(
    *,
    action: str,
    resource: str = "*",
    session: Optional[Any] = None,
    client: Optional[AgentumClient] = None,
    agent_id: str = "",
    session_id: str = "",
    on_deny: OnDenyMode = "throw",
) -> Callable[[F], F]:
    """Decorator adding an Agentum Cedar policy check to any callable.

    Either ``session`` (an :class:`~agentum_sdk.session.AgentumSession`) or
    both ``client`` and ``agent_id`` must be supplied.

    Args:
        action:     Cedar action string, e.g. ``"mcp.tool.call"`` or
                    ``"http.post"``.
        resource:   Cedar resource string (default ``"*"`` — any resource).
        session:    Live authenticated session. Preferred.
        client:     Authenticated :class:`~agentum_sdk.AgentumClient`. Required
                    when ``session`` is not provided.
        agent_id:   Agent ID. Required when ``session`` is not provided.
        session_id: Optional session ID for audit attribution.
        on_deny:    Behaviour on policy deny:

                      * ``"throw"``                — raise
                        :class:`PermissionError` (default).
                      * ``"return_error_string"``  — return ``"DENIED: …"``.
                      * ``"silent_skip"``          — return ``None``.

    Raises:
        PermissionError: If Cedar denies the action and
                         ``on_deny="throw"``.

    Example::

        @agentum_guard(session=session, action="http.post", resource="api.example.com")
        def call_api(payload: dict) -> dict:
            ...
    """
    if session is None and (client is None or not agent_id):
        raise ValueError(
            "agentum_guard: provide either `session` or both `client` and `agent_id`"
        )

    def _resolve() -> tuple[AgentumClient, str, str]:
        if session is not None:
            return (
                session.client,
                session.agent_id,
                getattr(session, "session_id", "") or session_id,
            )
        return (cast(AgentumClient, client), agent_id, session_id)

    def _is_allowed() -> bool:
        if session is not None:
            return session.is_allowed(action, resource)
        return cast(AgentumClient, client).is_allowed(agent_id, action, resource)

    def decorator(fn: F) -> F:
        is_async = inspect.iscoroutinefunction(fn)

        callable_name = getattr(fn, "__qualname__", fn.__name__)
        deny_detail = {
            "action": action,
            "resource": resource,
            "callable": callable_name,
            "tool": fn.__name__,
            "reason": "cedar_policy_denied",
            "on_deny": on_deny,
        }
        allow_detail = {
            "action": action,
            "resource": resource,
            "callable": callable_name,
            "tool": fn.__name__,
        }
        deny_msg = (
            f"PermissionError: Agentum policy denied: "
            f"action={action!r} resource={resource!r} "
            f"callable={fn.__name__!r}"
        )

        def _handle_deny(_client: AgentumClient, _agent_id: str, _session_id: str) -> Any:
            _emit(
                _client, _agent_id, _session_id,
                "mcp_tool_deny", deny_detail, outcome="deny",
            )
            if on_deny == "throw":
                raise PermissionError(deny_msg)
            if on_deny == "return_error_string":
                return f"DENIED: {deny_msg}"
            return None

        if is_async:

            @wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _client, _agent_id, _session_id = _resolve()
                if not _is_allowed():
                    return _handle_deny(_client, _agent_id, _session_id)

                result = await cast(Callable[..., Awaitable[Any]], fn)(*args, **kwargs)
                _emit(
                    _client, _agent_id, _session_id,
                    "mcp_tool_call", allow_detail,
                )
                return result

            return cast(F, async_wrapper)

        @wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _client, _agent_id, _session_id = _resolve()
            if not _is_allowed():
                return _handle_deny(_client, _agent_id, _session_id)

            result = fn(*args, **kwargs)
            _emit(
                _client, _agent_id, _session_id,
                "mcp_tool_call", allow_detail,
            )
            return result

        return cast(F, sync_wrapper)

    return decorator


__all__ = ["agentum_guard", "OnDenyMode"]
