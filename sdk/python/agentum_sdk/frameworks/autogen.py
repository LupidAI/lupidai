"""
AutoGen (pyautogen / autogen-agentchat) integration for Agentum.

Provides:

1. :class:`AgentumConversableAgent` — a ``ConversableAgent`` subclass that
   registers the agent with Agentum, manages a session for its lifetime, and
   enforces Cedar policy checks on every ``generate_reply`` call.

2. :class:`AgentumGroupChatManager` — a ``GroupChatManager`` subclass that
   logs every message exchange to the Agentum audit trail.

Installation requirements::

    pip install pyautogen agentum-sdk

Usage::

    from autogen import UserProxyAgent
    from agentum_sdk import AgentumClient
    from agentum_sdk.frameworks.autogen import AgentumConversableAgent

    client = AgentumClient("http://localhost:8080")

    assistant = AgentumConversableAgent(
        name="assistant",
        system_message="You are a helpful AI assistant.",
        llm_config={"config_list": [...]},
        agentum_client=client,
        agentum_owner_email="owner@example.com",
        agentum_purpose="qa-assistant",
        agentum_allowed_actions=["tool:python", "tool:search"],
    )

    user = UserProxyAgent(name="user", human_input_mode="NEVER")
    user.initiate_chat(assistant, message="Summarise the latest news.")
"""

from __future__ import annotations

import atexit
import hashlib
import time
from typing import Any, Dict, List, Optional, Union

from agentum_sdk.client import AgentumClient

# ---------------------------------------------------------------------------
# Optional AutoGen import
# ---------------------------------------------------------------------------
try:
    from autogen import ConversableAgent, GroupChatManager

    _AUTOGEN_AVAILABLE = True
except ImportError:
    _AUTOGEN_AVAILABLE = False

    class ConversableAgent:  # type: ignore[no-reuse-declaration]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

    class GroupChatManager:  # type: ignore[no-reuse-declaration]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass


def _require_autogen() -> None:
    if not _AUTOGEN_AVAILABLE:
        raise ImportError(
            "AutoGen is required. Install it with: pip install pyautogen"
        )


# ---------------------------------------------------------------------------
# Policy-enforcing ConversableAgent
# ---------------------------------------------------------------------------


class AgentumConversableAgent(ConversableAgent):
    """AutoGen ``ConversableAgent`` with Agentum IAM integration.

    Automatically registers with Agentum on first use and enforces Cedar
    policy checks on ``generate_reply`` calls. Sessions are closed when the
    agent object is garbage-collected or :meth:`agentum_close` is called.

    Extra constructor arguments (consumed by Agentum, not passed to AutoGen):

    - ``agentum_client``         — authenticated :class:`~agentum_sdk.AgentumClient`
    - ``agentum_owner_email``    — owner e-mail for Agentum registration
    - ``agentum_purpose``        — purpose description
    - ``agentum_agent_id``       — optional: skip registration, use existing ID
    - ``agentum_allowed_actions`` — list of Cedar actions this agent may perform
      (checked on every ``generate_reply``); empty list = no per-reply checks
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _require_autogen()

        self._agentum_client: Optional[AgentumClient] = kwargs.pop("agentum_client", None)
        self._agentum_email: str = kwargs.pop("agentum_owner_email", "unknown@example.com")
        self._agentum_purpose: str = kwargs.pop("agentum_purpose", "autogen-agent")
        self._agentum_agent_id: Optional[str] = kwargs.pop("agentum_agent_id", None)
        self._agentum_allowed_actions: List[str] = kwargs.pop("agentum_allowed_actions", [])
        agentum_session = kwargs.pop("agentum_session", None)
        self._agentum_session_id: Optional[str] = None

        super().__init__(*args, **kwargs)

        if agentum_session is not None:
            self._agentum_client = agentum_session.client
            self._agentum_agent_id = agentum_session.agent_id
            self._agentum_session_id = agentum_session.session_id
        else:
            # Eagerly register so the agent_id is known before first reply.
            self._agentum_ensure_session()

        # Register atexit as a reliable backup for session cleanup.
        atexit.register(self.agentum_close)

    # ------------------------------------------------------------------

    def _agentum_ensure_session(self) -> None:
        if self._agentum_client is None or self._agentum_session_id is not None:
            return

        if self._agentum_agent_id is None:
            reg = self._agentum_client.register_agent(
                name=getattr(self, "name", "autogen-agent"),
                owner_email=self._agentum_email,
                purpose=self._agentum_purpose,
                framework="autogen",
            )
            # Support both typed model (raw=False, the default) and raw dict (raw=True).
            from agentum_sdk.models import RegisterAgentResponse
            if isinstance(reg, RegisterAgentResponse):
                self._agentum_agent_id = reg.agent_id
                initial_jwt = reg.session_jwt
            else:
                self._agentum_agent_id = reg["agent_id"]
                initial_jwt = reg["session_jwt"]
            # Fork an isolated client with the registration JWT to call start_session.
            # Never mutate the caller's shared _agentum_client.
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
        # Build an isolated session-scoped client for policy checks and audit events.
        self._agentum_session_client = self._agentum_client._fork_with_token(session_jwt)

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
            pass  # audit must never block the agent

    def _agentum_check_policy(self, action: Optional[str] = None, resource: str = "*") -> None:
        """Raise ``PermissionError`` if the given action is denied by policy.

        If *action* is ``None``, checks only the first declared action (if any).
        Pass an explicit *action* to check a specific Cedar action.
        Uses the isolated session client so the shared management client is never
        called with a session JWT.
        """
        # Prefer the isolated session client; fall back to the management client.
        client = getattr(self, "_agentum_session_client", None) or self._agentum_client
        if not client or not self._agentum_agent_id:
            return
        check_action = action or (self._agentum_allowed_actions[0] if self._agentum_allowed_actions else None)
        if check_action is None:
            return
        if not client.is_allowed(self._agentum_agent_id, check_action, resource):
            raise PermissionError(
                f"Agentum policy denied: agent={self._agentum_agent_id!r} "
                f"action={check_action!r} resource={resource!r}"
            )

    def agentum_close(self) -> None:
        """End the Agentum session. Called automatically on object deletion."""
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

    # ------------------------------------------------------------------
    # Override generate_reply to inject policy enforcement
    # ------------------------------------------------------------------

    def generate_reply(
        self,
        messages: Optional[List[Dict[str, Any]]] = None,
        sender: Optional[Any] = None,
        **kwargs: Any,
    ) -> Union[str, Dict[str, Any], None]:
        """Generate a reply, enforcing Agentum policy and emitting audit events."""
        self._agentum_check_policy()
        sender_name = getattr(sender, "name", "unknown") if sender else "unknown"
        self._emit("tool_start", {
            "framework": "autogen",
            "sender": sender_name,
            "message_count": len(messages) if messages else 0,
        })
        try:
            result = super().generate_reply(messages=messages, sender=sender, **kwargs)
            self._emit("tool_end", {
                "framework": "autogen",
                "has_reply": result is not None,
            })
            return result
        except Exception as exc:
            self._emit("tool_error", {"framework": "autogen", "error": str(exc)})
            raise


# ---------------------------------------------------------------------------
# Audit-logging GroupChatManager
# ---------------------------------------------------------------------------


class AgentumGroupChatManager(GroupChatManager):
    """AutoGen ``GroupChatManager`` that logs every message to the Agentum audit log.

    Wrap any ``GroupChat`` with this manager to gain full conversation audit
    trails in the Agentum dashboard.

    Extra constructor arguments:

    - ``agentum_client``   — authenticated :class:`~agentum_sdk.AgentumClient`
    - ``agentum_agent_id`` — Agentum agent_id to attribute audit events to
    - ``agentum_session_id`` — active session_id (optional; omit to skip session attribution)
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _require_autogen()

        self._agentum_client: Optional[AgentumClient] = kwargs.pop("agentum_client", None)
        self._agentum_agent_id: str = kwargs.pop("agentum_agent_id", "groupchat")
        self._agentum_session_id: str = kwargs.pop("agentum_session_id", "")

        super().__init__(*args, **kwargs)

    def _emit(self, event_type: str, details: Dict[str, Any]) -> None:
        if self._agentum_client is None:
            return
        try:
            self._agentum_client.ingest_audit_event(
                agent_id=self._agentum_agent_id,
                session_id=self._agentum_session_id,
                event_type=event_type,
                detail=details,
            )
        except Exception:
            pass

    def run_chat(
        self,
        messages: Optional[List[Dict[str, Any]]] = None,
        sender: Optional[Any] = None,
        config: Optional[Any] = None,
    ) -> Any:
        self._emit(
            "groupchat_message",
            {
                "sender": getattr(sender, "name", "unknown"),
                "message_count": len(messages) if messages else 0,
            },
        )
        return super().run_chat(messages=messages, sender=sender, config=config)


# ---------------------------------------------------------------------------
# Sprint 2.8.3.2: Chain-of-thought reasoning capture for AutoGen
# ---------------------------------------------------------------------------


def _emit_autogen(client: AgentumClient, agent_id: str, session_id: str, event_type: str, details: Dict[str, Any]) -> None:
    """Best-effort audit emission for AutoGen — never raises."""
    try:
        client.ingest_audit_event(
            agent_id=agent_id,
            session_id=session_id,
            event_type=event_type,
            detail=details,
        )
    except Exception:
        pass


class AgentumReasoningHook:
    """AutoGen reply hook that emits AgentReasoningStep events when capture is enabled.

    Usage::

        from agentum_sdk.frameworks.autogen import AgentumReasoningHook

        client = AgentumClient("http://localhost:8080")
        hook = AgentumReasoningHook(
            client=client,
            agent_id="autogen-agent-123",
            session_id="session-abc",
        )

        # Register hook with AutoGen agent
        agent.register_reply(
            [ConversableAgent, None],
            reply_func=hook.on_reply,
            position=0,  # First in chain
        )

    The hook polls ``client.capture_enabled()`` every 30s. When active, it
    emits events for each message/reply with ``kind=thought`` (LLM reasoning),
    ``kind=tool_call`` (function calls), ``kind=tool_result`` (function results).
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
            "framework": "autogen",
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

        _emit_autogen(self.client, self.agent_id, self.session_id, event_type, detail)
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
                "framework": "autogen",
            }
            _emit_autogen(self.client, self.agent_id, self.session_id, "reasoning_capture_recorded", detail)
            self._meta_event_dedup_cache[cache_key] = (now, 1)
        else:
            # First reasoning step in this session — schedule the meta-event
            self._meta_event_dedup_cache[cache_key] = (now, 1)

    def on_reply(
        self,
        recipient: Any,
        messages: Optional[List[Dict[str, Any]]] = None,
        sender: Optional[Any] = None,
        config: Optional[Any] = None,
    ) -> tuple[bool, Optional[str]]:
        """AutoGen reply hook — emits reasoning step event for each reply.

        Returns:
            (False, None) to pass control to next hook in chain.
        """
        if not messages:
            return False, None

        # Analyze last message to determine kind
        last_msg = messages[-1] if messages else {}
        content = last_msg.get("content", "")
        function_call = last_msg.get("function_call")

        if function_call:
            kind = "tool_call"
            tool_name = function_call.get("name", "unknown")
            content_str = f"Function: {tool_name}\nArgs: {function_call.get('arguments', '')}"
        elif last_msg.get("role") == "function":
            kind = "tool_result"
            tool_name = last_msg.get("name")
            content_str = f"Function result: {content}"
        else:
            kind = "thought"
            tool_name = None
            content_str = str(content)

        self._emit_reasoning_step(kind=kind, content=content_str, tool_name=tool_name)

        # Return False to pass control to next hook
        return False, None
