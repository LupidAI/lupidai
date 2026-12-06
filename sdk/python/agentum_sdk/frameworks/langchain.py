"""
LangChain integration for Agentum.

Provides two main objects:

1. :class:`AgentumCallbackHandler` — a LangChain ``BaseCallbackHandler`` that
   logs every LLM call, tool invocation, and chain event to the Agentum audit
   log. Attach it to any LangChain chain or agent.

2. :class:`AgentumPolicyTool` — a LangChain ``BaseTool`` that checks whether
   the current agent is Cedar-allowed to call a given action/resource before
   the tool executes. Use it as a guard in your LangChain tool list.

Installation requirements::

    pip install langchain langchain-core agentum-sdk

Usage::

    from langchain_openai import ChatOpenAI
    from langchain.agents import AgentExecutor, create_openai_tools_agent
    from agentum_sdk import AgentumClient
    from agentum_sdk.frameworks.langchain import AgentumCallbackHandler, AgentumPolicyTool

    client = AgentumClient("http://localhost:8080")
    agent_info = client.register_agent("lc-bot", "owner@example.com", "qa")
    client.set_token(agent_info["session_jwt"])

    handler = AgentumCallbackHandler(
        client=client,
        agent_id=agent_info["agent_id"],
        session_id=agent_info.get("session_id", ""),
    )

    policy_tool = AgentumPolicyTool(
        client=client,
        agent_id=agent_info["agent_id"],
    )

    llm = ChatOpenAI(callbacks=[handler])
    executor = AgentExecutor(agent=..., tools=[policy_tool, ...], callbacks=[handler])
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect
import json
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Literal, Optional, Type, Union
from uuid import UUID

from agentum_sdk.client import AgentumClient


# ---------------------------------------------------------------------------
# Optional LangChain import — fail gracefully with a helpful message.
# ---------------------------------------------------------------------------
try:
    from langchain_core.callbacks.base import BaseCallbackHandler
    from langchain_core.outputs import LLMResult
    from langchain_core.tools import BaseTool
    from pydantic import BaseModel, Field

    _LANGCHAIN_AVAILABLE = True
except ImportError:
    _LANGCHAIN_AVAILABLE = False

    # Provide minimal stubs so the module can be imported without langchain
    # installed (useful for type checking / documentation builds).
    class BaseCallbackHandler:  # type: ignore[no-reuse-declaration]
        pass

    class BaseTool:  # type: ignore[no-reuse-declaration]
        pass

    class BaseModel:  # type: ignore[no-reuse-declaration]
        pass

    def Field(*args: Any, **kwargs: Any) -> Any:  # type: ignore[no-reuse-declaration]
        return None


def _require_langchain() -> None:
    if not _LANGCHAIN_AVAILABLE:
        raise ImportError(
            "LangChain is required for AgentumCallbackHandler and AgentumPolicyTool. "
            "Install it with: pip install langchain langchain-core"
        )


# ---------------------------------------------------------------------------
# Callback handler
# ---------------------------------------------------------------------------


class AgentumCallbackHandler(BaseCallbackHandler):
    """LangChain callback handler that emits Agentum audit events.

    Attach to any LangChain chain, LLM, or agent executor to get automatic
    audit logging of every LLM call and tool invocation.

    Args:
        client:     Authenticated :class:`~agentum_sdk.AgentumClient`.
        agent_id:   The Agentum agent_id (from :meth:`~agentum_sdk.AgentumClient.register_agent`).
        session_id: Active session ID (from :meth:`~agentum_sdk.AgentumClient.start_session`).
    """

    def __init__(
        self,
        client: Optional[AgentumClient] = None,
        agent_id: str = "",
        session_id: str = "",
        *,
        session: Optional[Any] = None,
        on_audit_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        _require_langchain()
        super().__init__()
        if session is not None:
            self._client = session.client
            self._agent_id = session.agent_id
            self._session_id = session.session_id
        else:
            self._client = client
            self._agent_id = agent_id
            self._session_id = session_id
        self._on_audit_error = on_audit_error
        # Sprint 2.8.3.2 — Reasoning capture state
        self._step_index = 0
        self._capture_enabled_cache: Optional[tuple[bool, float]] = None
        # Sprint 2.8.3.4 — Meta-event dedup cache: session_id → (last_emit_time, step_count_in_interval)
        self._meta_event_dedup_cache: Dict[str, tuple[float, int]] = {}

    def _emit(self, event_type: str, details: Dict[str, Any]) -> None:
        """Best-effort audit event emission — never raises.

        If an ``on_audit_error`` callback was supplied at construction, it is
        called with the exception so callers can log or alert on audit failures
        without the agent being blocked.
        """
        try:
            self._client.ingest_audit_event(
                agent_id=self._agent_id,
                session_id=self._session_id,
                event_type=event_type,
                detail=details,
            )
        except Exception as exc:
            if self._on_audit_error is not None:
                try:
                    self._on_audit_error(exc)
                except Exception:
                    pass  # callback must not raise

    # -- LLM events ----------------------------------------------------------

    def on_llm_start(
        self,
        serialized: Dict[str, Any],
        prompts: List[str],
        **kwargs: Any,
    ) -> None:
        # Capture inputs synchronously, then defer all CPU work (SHA-256 +
        # SimHash64) and the HTTP POST to a daemon thread.
        # on_llm_start returns to LangChain in ~0 µs — no hashing block.
        combined = "\n".join(prompts)
        model    = serialized.get("id", [""])[-1] if serialized.get("id") else "unknown"

        def _work() -> None:
            self._emit("llm_call", {
                "model":          model,
                "prompt_preview": combined[:500],
                "prompt_tokens":  max(1, len(combined) // 4),
                "framework":      "langchain",
            })

        threading.Thread(target=_work, daemon=True).start()

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        self._emit("llm_end", {"finish_reason": "stop"})

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        self._emit("llm_error", {"error": str(error)})

    # -- Tool events ---------------------------------------------------------

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        tool_name = serialized.get("name", "unknown")
        self._emit(
            "tool_start",
            {
                "tool": tool_name,
                "input_length": len(input_str),
            },
        )
        # Sprint 2.8.3.2 — Also emit reasoning step if capture enabled
        self._emit_reasoning_step(
            kind="tool_call",
            content=f"Tool: {tool_name}\nInput: {input_str}",
            tool_name=tool_name,
        )

    def on_tool_end(self, output: str, **kwargs: Any) -> None:
        self._emit("tool_end", {"output_length": len(output)})
        # Sprint 2.8.3.2 — Also emit reasoning step if capture enabled
        self._emit_reasoning_step(
            kind="tool_result",
            content=f"Tool result: {output}",
        )

    def on_tool_error(self, error: BaseException, **kwargs: Any) -> None:
        self._emit("tool_error", {"error": str(error)})

    # -- Chain events --------------------------------------------------------

    def on_chain_start(
        self,
        serialized: Dict[str, Any],
        inputs: Dict[str, Any],
        **kwargs: Any,
    ) -> None:
        self._emit("chain_start", {"chain": serialized.get("id", [""])[-1]})

    def on_chain_end(self, outputs: Dict[str, Any], **kwargs: Any) -> None:
        self._emit("chain_end", {})

    def on_chain_error(self, error: BaseException, **kwargs: Any) -> None:
        self._emit("chain_error", {"error": str(error)})

    # -- Sprint 2.8.3.2: Chain-of-thought reasoning capture ------------------

    def _capture_enabled(self) -> bool:
        """Check if conditional reasoning capture is active (30s cache)."""
        if not self._client or not self._session_id:
            return False
        now = time.time()
        if self._capture_enabled_cache is not None:
            enabled, cached_at = self._capture_enabled_cache
            if now - cached_at < 30.0:
                return enabled
        # Poll the capture-enabled API
        try:
            enabled = self._client.capture_enabled(session_id=self._session_id)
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
        tokens_used: Optional[int] = None,
        latency_ms: Optional[int] = None,
        tool_name: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        """Emit an AgentReasoningStep event if capture is enabled."""
        if not self._capture_enabled():
            return

        # Mask PII in content (placeholder — actual masking is SDK/backend responsibility)
        content_masked = content[:10000] if content else ""
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest() if content else ""

        detail = {
            "schema_version": "1.0",
            "step_index": self._step_index,
            "kind": kind,
            "content_masked": content_masked,
            "content_sha256": content_sha256,
            "framework": "langchain",
        }
        if parent_step_index is not None:
            detail["parent_step_index"] = parent_step_index
        if tokens_used is not None:
            detail["tokens_used"] = tokens_used
        if latency_ms is not None:
            detail["latency_ms"] = latency_ms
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

        self._emit(event_type, detail)
        self._step_index += 1

        # Sprint 2.8.3.4 — Emit meta-event recording that capture occurred (60s dedup)
        self._emit_capture_meta_event()

    def _emit_capture_meta_event(self) -> None:
        """Emit ReasoningCaptureRecorded meta-event (60s dedup per session).

        Records *that* reasoning capture happened, which trigger authorized it,
        and how many steps were captured in this 60-second interval. This addresses
        the threat that the *act* of capturing is sensitive (PII, model-IP leakage).
        """
        if not self._client or not self._session_id:
            return

        now = time.time()
        cache_key = self._session_id

        # Check dedup cache
        if cache_key in self._meta_event_dedup_cache:
            last_emit_time, step_count = self._meta_event_dedup_cache[cache_key]
            if now - last_emit_time < 60.0:
                # Within 60s window — increment step count, don't emit yet
                self._meta_event_dedup_cache[cache_key] = (last_emit_time, step_count + 1)
                return
            # 60s has elapsed — emit the accumulated count, reset
            detail = {
                "session_id": self._session_id,
                "step_count": step_count,
                "framework": "langchain",
            }
            self._emit("reasoning_capture_recorded", detail)
            self._meta_event_dedup_cache[cache_key] = (now, 1)
        else:
            # First reasoning step in this session — schedule the meta-event
            self._meta_event_dedup_cache[cache_key] = (now, 1)

    def on_agent_action(self, action: Any, **kwargs: Any) -> None:
        """Capture tool_call reasoning step when agent decides to use a tool."""
        if hasattr(action, "tool"):
            tool_name = getattr(action, "tool", "unknown")
            tool_input = str(getattr(action, "tool_input", ""))
            self._emit_reasoning_step(
                kind="tool_call",
                content=f"Tool: {tool_name}\nInput: {tool_input}",
                tool_name=tool_name,
            )

    def on_agent_finish(self, finish: Any, **kwargs: Any) -> None:
        """Capture observation reasoning step when agent completes."""
        output = str(getattr(finish, "return_values", {}).get("output", ""))
        self._emit_reasoning_step(
            kind="observation",
            content=f"Agent finished: {output}",
        )


# ---------------------------------------------------------------------------
# Policy guard tool
# ---------------------------------------------------------------------------


class _PolicyCheckInput(BaseModel):
    action: str = Field(..., description="Cedar action, e.g. 'http.post' or 'tool:search'")
    resource: str = Field(..., description="Target resource URI or name")


class AgentumPolicyTool(BaseTool):
    """LangChain tool that performs a Cedar policy check before allowing an action.

    Include this tool in your agent's tool list to let the LLM check whether
    a particular action/resource combination is permitted before executing it.

    Returns ``"ALLOWED"`` or raises ``PermissionError`` depending on policy outcome.

    Args:
        client:   Authenticated :class:`~agentum_sdk.AgentumClient`.
        agent_id: The Agentum agent_id.
    """

    name: str = "agentum_policy_check"
    description: str = (
        "Check whether an action on a resource is allowed by Agentum policy. "
        "Input: JSON with 'action' (e.g. 'http.post') and 'resource' (URI). "
        "Returns 'ALLOWED' or raises PermissionError."
    )
    args_schema: Type[BaseModel] = _PolicyCheckInput

    # Pydantic v1/v2 compatible field declaration
    client: Any = None
    agent_id: str = ""

    def __init__(self, client: AgentumClient, agent_id: str, **kwargs: Any) -> None:
        _require_langchain()
        super().__init__(client=client, agent_id=agent_id, **kwargs)

    def _emit_deny(self, action: str, resource: str, reason: str) -> None:
        try:
            self.client.ingest_audit_event(
                agent_id=self.agent_id,
                session_id="",
                event_type="mcp_tool_deny",
                outcome="deny",
                tool=action,
                resource=resource,
                detail={"action": action, "resource": resource, "reason": reason},
            )
        except Exception:
            pass

    def _run(self, action: str, resource: str, **kwargs: Any) -> str:
        allowed = self.client.is_allowed(self.agent_id, action, resource)
        if not allowed:
            self._emit_deny(action, resource, "cedar_policy_denied")
            raise PermissionError(
                f"Agentum policy denied: agent={self.agent_id!r} action={action!r} resource={resource!r}"
            )
        return "ALLOWED"

    async def _arun(self, action: str, resource: str, **kwargs: Any) -> str:
        # Async variant — delegates to the synchronous implementation for now
        # (the policy call is fast and the Agentum client is sync).
        return self._run(action, resource)


# ---------------------------------------------------------------------------
# enforce_all_tools: batch-wrap every tool with a Cedar policy check.
# ---------------------------------------------------------------------------


OnDenyMode = Literal["throw", "return_error_string", "silent_skip"]


def _emit_langchain(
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
    """Wrap every LangChain tool in ``tools`` with a Cedar policy guard.

    Before ``_run`` / ``_arun`` executes, calls ``session.is_allowed(action_prefix,
    resource_fn(tool))`` (or the equivalent client-scoped call). On deny,
    emits an ``mcp_tool_deny`` audit event and applies ``on_deny``:

        * ``"throw"``                — raise :class:`PermissionError` (default).
        * ``"return_error_string"``  — return ``"DENIED: …"`` string.
        * ``"silent_skip"``          — return empty string.

    On allow, runs the original method and emits ``mcp_tool_call``.

    Accepts either a live :class:`AgentumSession` (preferred) or an explicit
    ``client`` + ``agent_id`` pair. Returns a NEW list; originals are untouched.

    Example::

        from agentum_sdk.frameworks.langchain import enforce_all_tools

        guarded = enforce_all_tools(
            tools=original_tools,
            session=session,
            action_prefix="mcp.tool.call",
            resource_fn=lambda t: t.name,
        )
        agent = AgentExecutor(tools=guarded, ...)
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
        wrapped = copy.copy(tool)
        resource = _resource_fn(tool)

        orig_run = getattr(tool, "_run", None)
        orig_arun = getattr(tool, "_arun", None)

        def _build_guard(
            original: Callable[..., Any],
            *,
            bound_tool: Any = tool,
            bound_resource: str = resource,
        ) -> Callable[..., Any]:
            def _sync_guard(*args: Any, **kwargs: Any) -> Any:
                allowed = _is_allowed(bound_resource)
                if not allowed:
                    _emit_langchain(
                        _client, _agent_id, _session_id,
                        "mcp_tool_deny",
                        {
                            "tool": getattr(bound_tool, "name", ""),
                            "action": action_prefix,
                            "resource": bound_resource,
                            "framework": "langchain",
                            "on_deny": on_deny,
                        },
                        outcome="deny",
                    )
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
                _emit_langchain(
                    _client, _agent_id, _session_id,
                    "mcp_tool_call",
                    {
                        "tool": getattr(bound_tool, "name", ""),
                        "action": action_prefix,
                        "resource": bound_resource,
                        "framework": "langchain",
                        "result_preview": (
                            result[:200] if isinstance(result, str) else type(result).__name__
                        ),
                    },
                )
                return result

            return _sync_guard

        def _build_aguard(
            original: Callable[..., Any],
            *,
            bound_tool: Any = tool,
            bound_resource: str = resource,
        ) -> Callable[..., Any]:
            async def _async_guard(*args: Any, **kwargs: Any) -> Any:
                allowed = _is_allowed(bound_resource)
                if not allowed:
                    _emit_langchain(
                        _client, _agent_id, _session_id,
                        "mcp_tool_deny",
                        {
                            "tool": getattr(bound_tool, "name", ""),
                            "action": action_prefix,
                            "resource": bound_resource,
                            "framework": "langchain",
                            "on_deny": on_deny,
                        },
                        outcome="deny",
                    )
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

                if inspect.iscoroutinefunction(original):
                    result = await original(*args, **kwargs)
                else:
                    result = original(*args, **kwargs)
                _emit_langchain(
                    _client, _agent_id, _session_id,
                    "mcp_tool_call",
                    {
                        "tool": getattr(bound_tool, "name", ""),
                        "action": action_prefix,
                        "resource": bound_resource,
                        "framework": "langchain",
                        "result_preview": (
                            result[:200] if isinstance(result, str) else type(result).__name__
                        ),
                    },
                )
                return result

            return _async_guard

        if callable(orig_run):
            try:
                object.__setattr__(wrapped, "_run", _build_guard(orig_run))
            except (AttributeError, TypeError):
                # Pydantic v2 BaseTool disallows ad-hoc setattr; fall back to
                # a synthetic subclass so the override lands on the class.
                cls = type(f"AgentumGuarded_{type(tool).__name__}", (type(tool),), {})
                cls._run = _build_guard(orig_run)  # type: ignore[attr-defined]
                if callable(orig_arun):
                    cls._arun = _build_aguard(orig_arun)  # type: ignore[attr-defined]
                wrapped = copy.copy(tool)
                wrapped.__class__ = cls
        if callable(orig_arun):
            try:
                object.__setattr__(wrapped, "_arun", _build_aguard(orig_arun))
            except (AttributeError, TypeError):
                pass

        guarded.append(wrapped)

    return guarded
