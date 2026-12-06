"""
CrewAI integration for Agentum.

Provides:

1. :class:`AgentumLifecycleMixin` — a mixin for CrewAI ``Agent`` subclasses that
   registers the agent with Agentum, opens a session before the first tool call,
   and closes it when the agent is done.

2. :func:`agentum_tool` — decorator that wraps a plain Python function as a
   CrewAI-compatible tool *and* enforces an Agentum Cedar policy check before
   the function is executed.

3. :class:`AgentumPolicyTool` — a ready-made CrewAI ``BaseTool`` that lets the
   LLM explicitly check a policy before taking an action.

Installation requirements::

    pip install crewai agentum-sdk

Usage::

    from crewai import Agent, Task, Crew
    from agentum_sdk import AgentumClient
    from agentum_sdk.frameworks.crewai import AgentumLifecycleMixin, agentum_tool

    client = AgentumClient("http://localhost:8080")

    @agentum_tool(client=client, agent_id="agent-abc", action="tool:web_search")
    def web_search(query: str) -> str:
        ...

    class MyAgent(AgentumLifecycleMixin, Agent):
        pass

    agent = MyAgent(
        role="Researcher",
        goal="Find relevant data",
        backstory="...",
        agentum_client=client,
        agentum_agent_name="crew-researcher",
        agentum_owner_email="owner@example.com",
        agentum_purpose="research",
        tools=[web_search],
    )
"""

from __future__ import annotations

import atexit
import copy
import hashlib
import inspect
import time
from functools import wraps
from typing import Any, Callable, Dict, Iterable, List, Literal, Optional

from agentum_sdk.client import AgentumClient

# ---------------------------------------------------------------------------
# Optional CrewAI import
# ---------------------------------------------------------------------------
try:
    from crewai.tools import BaseTool as CrewBaseTool

    _CREWAI_AVAILABLE = True
except ImportError:
    _CREWAI_AVAILABLE = False

    class CrewBaseTool:  # type: ignore[no-reuse-declaration]
        pass


def _require_crewai() -> None:
    if not _CREWAI_AVAILABLE:
        raise ImportError(
            "CrewAI is required. Install it with: pip install crewai"
        )


# ---------------------------------------------------------------------------
# Policy-enforcing tool decorator
# ---------------------------------------------------------------------------


def _emit_crewai(client: AgentumClient, agent_id: str, session_id: str, event_type: str, details: Dict[str, Any]) -> None:
    """Best-effort audit emission for CrewAI — never raises."""
    try:
        client.ingest_audit_event(
            agent_id=agent_id,
            session_id=session_id,
            event_type=event_type,
            detail=details,
        )
    except Exception:
        pass


def agentum_tool(
    client: AgentumClient,
    agent_id: str,
    action: str,
    resource: str = "*",
    session_id: str = "",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator that adds an Agentum Cedar policy check before a CrewAI tool runs.

    Args:
        client:     Authenticated :class:`~agentum_sdk.AgentumClient`.
        agent_id:   The Agentum agent_id for the policy check.
        action:     Cedar action string, e.g. ``"tool:web_search"`` or ``"http.post"``.
        resource:   Cedar resource string (default ``"*"`` — any resource).
        session_id: Optional session ID for audit attribution.

    Raises:
        PermissionError: If the Cedar policy denies the action.

    Example::

        @agentum_tool(client=client, agent_id="abc", action="tool:search")
        def search(query: str) -> str:
            return requests.get(f"https://search.example.com?q={query}").text
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not client.is_allowed(agent_id, action, resource):
                _emit_crewai(client, agent_id, session_id, "policy_deny", {
                    "action": action, "resource": resource, "tool": fn.__name__,
                })
                raise PermissionError(
                    f"Agentum policy denied: agent={agent_id!r} action={action!r} resource={resource!r}"
                )
            _emit_crewai(client, agent_id, session_id, "tool_start", {
                "tool": fn.__name__, "action": action, "framework": "crewai",
            })
            try:
                result = fn(*args, **kwargs)
                _emit_crewai(client, agent_id, session_id, "tool_end", {
                    "tool": fn.__name__, "framework": "crewai",
                })
                return result
            except Exception as exc:
                _emit_crewai(client, agent_id, session_id, "tool_error", {
                    "tool": fn.__name__, "error": str(exc), "framework": "crewai",
                })
                raise

        # Preserve CrewAI tool metadata if present
        wrapper.__name__ = fn.__name__
        wrapper.__doc__ = fn.__doc__
        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Ready-made policy guard tool (for explicit LLM use)
# ---------------------------------------------------------------------------


class AgentumPolicyTool(CrewBaseTool):
    """CrewAI tool that lets the LLM check Agentum Cedar policy explicitly.

    Include in the agent's tool list so the LLM can confirm an action is
    allowed before executing it.

    Returns ``"ALLOWED"`` or ``"DENIED: <reason>"`` — never raises, so the
    LLM can decide how to handle a denial gracefully.
    """

    name: str = "agentum_policy_check"
    description: str = (
        "Check if an action on a resource is permitted by Agentum policy. "
        "Input: a JSON string with 'action' and 'resource' keys. "
        "Returns 'ALLOWED' or 'DENIED: <reason>'."
    )

    # Pydantic-compatible fields
    client: Any = None
    agent_id: str = ""

    def __init__(self, client: AgentumClient, agent_id: str, **kwargs: Any) -> None:
        _require_crewai()
        super().__init__(client=client, agent_id=agent_id, **kwargs)

    def _run(self, tool_input: str) -> str:
        import json as _json

        try:
            data = _json.loads(tool_input)
            action = data["action"]
            resource = data.get("resource", "*")
        except Exception as exc:
            return f"DENIED: invalid input — {exc}"

        try:
            allowed = self.client.is_allowed(self.agent_id, action, resource)
        except Exception as exc:
            return f"DENIED: policy check error — {exc}"

        if allowed:
            return "ALLOWED"
        return f"DENIED: Agentum policy denied action={action!r} resource={resource!r}"


# ---------------------------------------------------------------------------
# Lifecycle mixin
# ---------------------------------------------------------------------------


class AgentumLifecycleMixin:
    """Mixin for CrewAI ``Agent`` subclasses that manages Agentum lifecycle.

    On first tool execution, automatically registers the agent with Agentum and
    opens a session. On cleanup (or explicit :meth:`agentum_close`), ends the
    session.

    Constructor keyword arguments (consumed by the mixin, not passed to CrewAI):

    - ``agentum_client``      — authenticated :class:`~agentum_sdk.AgentumClient`
    - ``agentum_agent_name``  — display name for the Agentum agent record
    - ``agentum_owner_email`` — owner e-mail for registration
    - ``agentum_purpose``     — short description of what this agent does
    - ``agentum_agent_id``    — optional: skip registration, use an existing ID
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._agentum_client: Optional[AgentumClient] = kwargs.pop("agentum_client", None)
        self._agentum_name: str = kwargs.pop("agentum_agent_name", "crewai-agent")
        self._agentum_email: str = kwargs.pop("agentum_owner_email", "unknown@example.com")
        self._agentum_purpose: str = kwargs.pop("agentum_purpose", "crewai-task")
        self._agentum_agent_id: Optional[str] = kwargs.pop("agentum_agent_id", None)
        agentum_session = kwargs.pop("agentum_session", None)
        self._agentum_session_id: Optional[str] = None
        super().__init__(*args, **kwargs)
        if agentum_session is not None:
            self._agentum_client = agentum_session.client
            self._agentum_agent_id = agentum_session.agent_id
            self._agentum_session_id = agentum_session.session_id
        # Register atexit as a reliable backup for session cleanup.
        atexit.register(self.agentum_close)

    def _emit(self, event_type: str, details: Dict[str, Any]) -> None:
        """Best-effort audit event emission — never raises."""
        client = getattr(self, "_agentum_session_client", None) or self._agentum_client
        if client is None:
            return
        try:
            client.ingest_audit_event(
                agent_id=self._agentum_agent_id or "",
                session_id=self._agentum_session_id or "",
                event_type=event_type,
                detail=details,
            )
        except Exception:
            pass

    def _agentum_ensure_session(self) -> None:
        """Register + start a session if not already done."""
        if self._agentum_client is None or self._agentum_session_id is not None:
            return

        if self._agentum_agent_id is None:
            reg = self._agentum_client.register_agent(
                name=self._agentum_name,
                owner_email=self._agentum_email,
                purpose=self._agentum_purpose,
                framework="crewai",
            )
            # Support both typed model (raw=False, the default) and raw dict (raw=True).
            from agentum_sdk.models import RegisterAgentResponse
            if isinstance(reg, RegisterAgentResponse):
                self._agentum_agent_id = reg.agent_id
                initial_jwt = reg.session_jwt
            else:
                self._agentum_agent_id = reg["agent_id"]
                initial_jwt = reg["session_jwt"]
            # Fork an isolated client with the registration JWT — never mutate the
            # caller's shared _agentum_client.
            temp_client = self._agentum_client._fork_with_token(initial_jwt)
        else:
            temp_client = self._agentum_client

        sess = temp_client.start_session(self._agentum_agent_id)
        from agentum_sdk.models import Session as AgentumSession_
        if isinstance(sess, AgentumSession_):
            self._agentum_session_id = sess.session_id
            session_jwt = sess.jwt
        else:
            self._agentum_session_id = sess["session_id"]
            session_jwt = sess["jwt"]
        # Build an isolated session-scoped client for tool policy checks.
        self._agentum_session_client = self._agentum_client._fork_with_token(session_jwt)

    def agentum_close(self) -> None:
        """End the Agentum session. Call this when the crew task is complete."""
        # Remove the atexit registration so this instance is not kept alive by
        # the atexit registry after it has been explicitly closed.
        atexit.unregister(self.agentum_close)
        if self._agentum_client and self._agentum_session_id:
            try:
                self._agentum_client.end_session(self._agentum_session_id)
            except Exception:
                pass
            self._agentum_session_id = None
            session_client = getattr(self, "_agentum_session_client", None)
            if session_client is not None:
                session_client.clear_token()
                self._agentum_session_client = None

    def __del__(self) -> None:
        self.agentum_close()


# ---------------------------------------------------------------------------
# enforce_all_tools: batch-wrap every CrewAI tool with a Cedar policy check.
# ---------------------------------------------------------------------------


OnDenyMode = Literal["throw", "return_error_string", "silent_skip"]


def enforce_all_tools(
    tools: Iterable[Any],
    *,
    session: Optional[Any] = None,
    client: Optional[AgentumClient] = None,
    agent_id: str = "",
    session_id: str = "",
    action_prefix: str = "mcp.tool.call",
    resource_fn: Optional[Callable[[Any], str]] = None,
    on_deny: OnDenyMode = "throw",
) -> List[Any]:
    """Wrap every CrewAI tool in ``tools`` with a Cedar policy guard.

    Same contract as :func:`agentum_sdk.frameworks.langchain.enforce_all_tools`
    but targets CrewAI ``BaseTool._run``. Accepts either a live
    :class:`AgentumSession` or an explicit ``client`` + ``agent_id`` pair.
    Returns a NEW list; originals are untouched.
    """
    if session is not None:
        _client = session.client
        _agent_id = session.agent_id
        _session_id = getattr(session, "session_id", "") or session_id
    else:
        if client is None or not agent_id:
            raise ValueError(
                "enforce_all_tools: provide either `session` or both `client` and `agent_id`"
            )
        _client = client
        _agent_id = agent_id
        _session_id = session_id

    _resource_fn = resource_fn or (lambda t: getattr(t, "name", repr(t)))

    def _is_allowed(resource: str) -> bool:
        if session is not None:
            return session.is_allowed(action_prefix, resource)
        return _client.is_allowed(_agent_id, action_prefix, resource)

    guarded: List[Any] = []
    for tool in tools:
        resource = _resource_fn(tool)
        orig_run = getattr(tool, "_run", None)
        if not callable(orig_run):
            # Fall through unchanged — nothing to guard.
            guarded.append(tool)
            continue

        def _build_guard(
            original: Callable[..., Any],
            *,
            bound_tool: Any = tool,
            bound_resource: str = resource,
        ) -> Callable[..., Any]:
            def _sync_guard(*args: Any, **kwargs: Any) -> Any:
                if not _is_allowed(bound_resource):
                    _emit_crewai(_client, _agent_id, _session_id, "mcp_tool_deny", {
                        "tool": getattr(bound_tool, "name", ""),
                        "action": action_prefix,
                        "resource": bound_resource,
                        "framework": "crewai",
                        "on_deny": on_deny,
                    })
                    msg = (
                        f"PermissionError: Agentum policy denied: "
                        f"tool={getattr(bound_tool, 'name', '')!r} "
                        f"action={action_prefix!r} resource={bound_resource!r}"
                    )
                    if on_deny == "throw":
                        raise PermissionError(msg)
                    if on_deny == "return_error_string":
                        return f"DENIED: {msg}"
                    return ""

                result = original(*args, **kwargs)
                _emit_crewai(_client, _agent_id, _session_id, "mcp_tool_call", {
                    "tool": getattr(bound_tool, "name", ""),
                    "action": action_prefix,
                    "resource": bound_resource,
                    "framework": "crewai",
                    "result_preview": (
                        result[:200] if isinstance(result, str) else type(result).__name__
                    ),
                })
                return result

            return _sync_guard

        wrapped = copy.copy(tool)
        try:
            object.__setattr__(wrapped, "_run", _build_guard(orig_run))
        except (AttributeError, TypeError):
            cls = type(f"AgentumGuarded_{type(tool).__name__}", (type(tool),), {})
            cls._run = _build_guard(orig_run)  # type: ignore[attr-defined]
            wrapped = copy.copy(tool)
            wrapped.__class__ = cls

        guarded.append(wrapped)

    return guarded


# ---------------------------------------------------------------------------
# Sprint 2.8.3.2: Chain-of-thought reasoning capture for CrewAI
# ---------------------------------------------------------------------------


class AgentumReasoningCapture:
    """CrewAI step callback that emits AgentReasoningStep events when capture is enabled.

    Usage::

        from agentum_sdk.frameworks.crewai import AgentumReasoningCapture

        client = AgentumClient("http://localhost:8080")
        capture = AgentumReasoningCapture(
            client=client,
            agent_id="crew-agent-123",
            session_id="session-abc",
        )

        # Attach to CrewAI agent via step_callback parameter
        agent = Agent(
            role="Researcher",
            goal="Analyze data",
            step_callback=capture.on_step,
        )

    The callback polls ``client.capture_enabled()`` every 30s. When active, it
    emits events for each reasoning step with ``kind=thought`` (most steps),
    ``kind=tool_call`` (when executing a tool), ``kind=tool_result`` (when
    receiving tool output), or ``kind=observation`` (final reflection).
    """

    def __init__(
        self,
        client: AgentumClient,
        agent_id: str,
        session_id: str,
    ) -> None:
        self.client = client
        self.agent_id = agent_id
        self.session_id = session_id
        self._step_index = 0
        self._capture_enabled_cache: Optional[tuple[bool, float]] = None
        # Sprint 2.8.3.4 — Meta-event dedup cache: session_id → (last_emit_time, step_count_in_interval)
        self._meta_event_dedup_cache: Dict[str, tuple[float, int]] = {}

    def _capture_enabled(self) -> bool:
        """Check if conditional reasoning capture is active (30s cache)."""
        now = time.time()
        if self._capture_enabled_cache is not None:
            enabled, cached_at = self._capture_enabled_cache
            if now - cached_at < 30.0:
                return enabled
        # Poll the capture-enabled API
        try:
            enabled = self.client.capture_enabled(session_id=self.session_id)
            self._capture_enabled_cache = (enabled, now)
            return enabled
        except Exception:
            self._capture_enabled_cache = (False, now)
            return False

    def _emit_reasoning_step(
        self,
        kind: str,
        content: str,
        parent_step_index: Optional[int] = None,
        tool_name: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        """Emit an AgentReasoningStep event if capture is enabled."""
        if not self._capture_enabled():
            return

        content_masked = content[:10000] if content else ""
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest() if content else ""

        detail = {
            "schema_version": "1.0",
            "step_index": self._step_index,
            "kind": kind,
            "content_masked": content_masked,
            "content_sha256": content_sha256,
            "framework": "crewai",
        }
        if parent_step_index is not None:
            detail["parent_step_index"] = parent_step_index
        if tool_name is not None:
            detail["tool_name"] = tool_name
        if error is not None:
            detail["error"] = error

        # Map kind to appropriate event_type variant
        event_type_map = {
            "thought": "agent_reasoning_step",
            "plan": "agent_plan_step",
            "tool_call": "agent_reasoning_step",
            "tool_result": "agent_reasoning_step",
            "observation": "agent_observation",
        }
        event_type = event_type_map.get(kind, "agent_reasoning_step")

        _emit_crewai(self.client, self.agent_id, self.session_id, event_type, detail)
        self._step_index += 1

        # Sprint 2.8.3.4 — Emit meta-event recording that capture occurred (60s dedup)
        self._emit_capture_meta_event()

    def _emit_capture_meta_event(self) -> None:
        """Emit ReasoningCaptureRecorded meta-event (60s dedup per session)."""
        now = time.time()
        cache_key = self.session_id

        # Check dedup cache
        if cache_key in self._meta_event_dedup_cache:
            last_emit_time, step_count = self._meta_event_dedup_cache[cache_key]
            if now - last_emit_time < 60.0:
                # Within 60s window — increment step count, don't emit yet
                self._meta_event_dedup_cache[cache_key] = (last_emit_time, step_count + 1)
                return
            # 60s has elapsed — emit the accumulated count, reset
            detail = {
                "session_id": self.session_id,
                "step_count": step_count,
                "framework": "crewai",
            }
            _emit_crewai(self.client, self.agent_id, self.session_id, "reasoning_capture_recorded", detail)
            self._meta_event_dedup_cache[cache_key] = (now, 1)
        else:
            # First reasoning step in this session — schedule the meta-event
            self._meta_event_dedup_cache[cache_key] = (now, 1)

    def on_step(self, step_output: Any) -> None:
        """CrewAI step callback — emits reasoning step event for each agent step.

        Args:
            step_output: CrewAI step output object (has .output, .tool, .tool_input attrs).
        """
        # Detect kind based on step attributes
        if hasattr(step_output, "tool") and step_output.tool:
            kind = "tool_call"
            tool_name = step_output.tool
            content = f"Tool: {tool_name}\nInput: {getattr(step_output, 'tool_input', '')}"
        elif hasattr(step_output, "result"):
            kind = "tool_result"
            tool_name = getattr(step_output, "tool", None)
            content = f"Tool result: {getattr(step_output, 'result', '')}"
        else:
            kind = "thought"
            tool_name = None
            content = str(getattr(step_output, "output", step_output))

        self._emit_reasoning_step(kind=kind, content=content, tool_name=tool_name)
