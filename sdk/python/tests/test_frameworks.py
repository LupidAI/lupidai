"""Unit tests for framework wrappers — only stdlib unittest + unittest.mock."""

import unittest
from unittest.mock import MagicMock, patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk.client import AgentumClient
from agentum_sdk.frameworks import langchain as lc_mod
from agentum_sdk.frameworks.crewai import agentum_tool, AgentumLifecycleMixin
from agentum_sdk.frameworks.autogen import AgentumGroupChatManager


_LC = lc_mod._LANGCHAIN_AVAILABLE


def make_client(allow=True):
    client = MagicMock(spec=AgentumClient)
    client.is_allowed.return_value = allow
    client.ingest_audit_event.return_value = None
    return client


# ---- LangChain callback handler (skip if langchain not installed) -------

@unittest.skipUnless(_LC, "langchain not installed")
class TestAgentumCallbackHandler(unittest.TestCase):

    def test_emit_on_llm_start(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        client = make_client()
        h = AgentumCallbackHandler(client=client, agent_id="a1", session_id="s1")
        h.on_llm_start({"id": ["ChatOpenAI"]}, ["Hello"])
        client.ingest_audit_event.assert_called_once()
        _, call_kwargs = client.ingest_audit_event.call_args
        # Sprint B P1-4 normalised `llm_start` → canonical `llm_call`
        # (the only LLM-invocation event_type in VALID_EVENT_TYPES).
        self.assertEqual(call_kwargs["event_type"], "llm_call")
        self.assertEqual(call_kwargs["detail"]["model"], "ChatOpenAI")

    def test_emit_on_chain_start_chain_is_string(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        client = make_client()
        h = AgentumCallbackHandler(client=client, agent_id="a1", session_id="s1")
        h.on_chain_start({"id": ["some.module", "MyChain"]}, {})
        client.ingest_audit_event.assert_called_once()
        _, call_kwargs = client.ingest_audit_event.call_args
        self.assertEqual(call_kwargs["event_type"], "chain_start")
        self.assertEqual(call_kwargs["detail"]["chain"], "MyChain")

    def test_emit_on_tool_end(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        client = make_client()
        h = AgentumCallbackHandler(client=client, agent_id="a1", session_id="s1")
        h.on_tool_end("result")
        client.ingest_audit_event.assert_called_once()

    def test_emit_silently_on_api_error(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        client = make_client()
        client.ingest_audit_event.side_effect = RuntimeError("network down")
        h = AgentumCallbackHandler(client=client, agent_id="a1", session_id="s1")
        h.on_llm_start({"id": []}, ["Hi"])  # must not raise


@unittest.skipUnless(_LC, "langchain not installed")
class TestAgentumPolicyTool(unittest.TestCase):

    def test_allowed_returns_allowed(self):
        from agentum_sdk.frameworks.langchain import AgentumPolicyTool
        client = make_client(allow=True)
        tool = AgentumPolicyTool(client=client, agent_id="a1")
        self.assertEqual(tool._run(action="http.get", resource="https://api.example.com"), "ALLOWED")

    def test_denied_raises_permission_error(self):
        from agentum_sdk.frameworks.langchain import AgentumPolicyTool
        client = make_client(allow=False)
        tool = AgentumPolicyTool(client=client, agent_id="a1")
        with self.assertRaises(PermissionError):
            tool._run(action="http.delete", resource="https://api.example.com")


# ---- LangChain ImportError raised when langchain missing ----------------

@unittest.skipIf(_LC, "langchain IS installed — skip ImportError test")
class TestLangChainImportGuard(unittest.TestCase):

    def test_callback_handler_raises_import_error(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        with self.assertRaises(ImportError):
            AgentumCallbackHandler(client=MagicMock(), agent_id="a", session_id="s")

    def test_policy_tool_raises_import_error(self):
        from agentum_sdk.frameworks.langchain import AgentumPolicyTool
        with self.assertRaises(ImportError):
            AgentumPolicyTool(client=MagicMock(), agent_id="a")


# ---- CrewAI agentum_tool decorator -------------------------------------

class TestAgentumToolDecorator(unittest.TestCase):

    def test_allowed_executes_function(self):
        client = make_client(allow=True)

        @agentum_tool(client=client, agent_id="a1", action="tool:search")
        def search(query):
            return f"results for {query}"

        self.assertEqual(search("python"), "results for python")

    def test_denied_raises(self):
        client = make_client(allow=False)

        @agentum_tool(client=client, agent_id="a1", action="tool:delete")
        def dangerous():
            return "deleted"

        with self.assertRaises(PermissionError):
            dangerous()

    def test_preserves_function_name(self):
        client = make_client()

        @agentum_tool(client=client, agent_id="a1", action="tool:x")
        def my_function():
            pass

        self.assertEqual(my_function.__name__, "my_function")


# ---- CrewAI lifecycle mixin --------------------------------------------

class FakeAgent(AgentumLifecycleMixin):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class TestAgentumLifecycleMixin(unittest.TestCase):

    def test_registers_and_starts_session(self):
        client = MagicMock(spec=AgentumClient)
        client.register_agent.return_value = {"agent_id": "reg-1", "session_jwt": "init-jwt"}
        # _fork_with_token returns a fresh MagicMock; that child's start_session is called.
        forked_client = MagicMock(spec=AgentumClient)
        forked_client.start_session.return_value = {"session_id": "sess-1", "jwt": "sess-jwt"}
        client._fork_with_token.return_value = forked_client

        agent = FakeAgent(
            agentum_client=client,
            agentum_agent_name="bot",
            agentum_owner_email="o@x.com",
            agentum_purpose="test",
        )
        agent._agentum_ensure_session()

        client.register_agent.assert_called_once()
        # start_session must be called on the forked client, NOT on the shared client.
        forked_client.start_session.assert_called_once_with("reg-1")
        client.start_session.assert_not_called()
        # The shared client must never have set_token called (no mutation).
        client.set_token.assert_not_called()
        self.assertEqual(agent._agentum_session_id, "sess-1")

    def test_close_ends_session(self):
        client = MagicMock(spec=AgentumClient)
        agent = FakeAgent(agentum_client=client)
        agent._agentum_agent_id = "a1"
        agent._agentum_session_id = "s1"
        agent.agentum_close()
        client.end_session.assert_called_once_with("s1")
        self.assertIsNone(agent._agentum_session_id)

    def test_close_is_idempotent(self):
        client = MagicMock(spec=AgentumClient)
        agent = FakeAgent(agentum_client=client)
        agent.agentum_close()
        agent.agentum_close()


# ---- AutoGen AgentumGroupChatManager ----------------------------------------

class TestAgentumGroupChatManager(unittest.TestCase):
    """Tests for AgentumGroupChatManager._emit and run_chat audit integration."""

    def _make_manager(self, allow=True):
        """Build a manager with a mocked client, bypassing GroupChatManager.__init__."""
        client = MagicMock(spec=AgentumClient)
        client.is_allowed.return_value = allow
        client.ingest_audit_event.return_value = None
        mgr = AgentumGroupChatManager.__new__(AgentumGroupChatManager)
        mgr._agentum_client = client
        mgr._agentum_agent_id = "ag-gcm-1"
        mgr._agentum_session_id = "sess-gcm-1"
        return mgr, client

    def test_emit_calls_ingest_audit_event_with_correct_fields(self):
        mgr, client = self._make_manager()
        mgr._emit("groupchat_message", {"sender": "alice", "message_count": 3})
        client.ingest_audit_event.assert_called_once_with(
            agent_id="ag-gcm-1",
            session_id="sess-gcm-1",
            event_type="groupchat_message",
            detail={"sender": "alice", "message_count": 3},
        )

    def test_emit_does_not_use_private_post(self):
        """Confirms _emit uses the public ingest_audit_event, not the private _post."""
        mgr, client = self._make_manager()
        # _post should never be called
        mgr._emit("groupchat_message", {})
        self.assertFalse(hasattr(client, "_post") and client._post.called)

    def test_emit_silently_swallows_errors(self):
        mgr, client = self._make_manager()
        client.ingest_audit_event.side_effect = RuntimeError("network down")
        # Must not raise
        mgr._emit("groupchat_message", {})

    def test_emit_noop_when_no_client(self):
        mgr, _ = self._make_manager()
        mgr._agentum_client = None
        # Should be a silent no-op
        mgr._emit("groupchat_message", {})


# ---- AutoGen AgentumConversableAgent ----------------------------------------

class TestAgentumConversableAgentPolicy(unittest.TestCase):
    """Tests for _agentum_check_policy behaviour."""

    def _make_agent_stub(self, allowed_actions=None, is_allowed_return=True):
        """Create a minimal stub of AgentumConversableAgent without calling super().__init__."""
        from agentum_sdk.frameworks.autogen import AgentumConversableAgent
        obj = AgentumConversableAgent.__new__(AgentumConversableAgent)
        obj._agentum_client = MagicMock(spec=AgentumClient)
        obj._agentum_client.is_allowed.return_value = is_allowed_return
        obj._agentum_agent_id = "ag-conv-1"
        obj._agentum_allowed_actions = allowed_actions or []
        obj._agentum_session_id = "sess-conv-1"
        return obj

    def test_check_policy_no_actions_is_noop(self):
        agent = self._make_agent_stub(allowed_actions=[])
        # Should not call is_allowed and not raise
        agent._agentum_check_policy()
        agent._agentum_client.is_allowed.assert_not_called()

    def test_check_policy_checks_first_action_only(self):
        agent = self._make_agent_stub(allowed_actions=["tool:search", "tool:python"])
        agent._agentum_check_policy()
        # Only one call — to the first action
        agent._agentum_client.is_allowed.assert_called_once_with("ag-conv-1", "tool:search", "*")

    def test_check_policy_explicit_action_overrides_default(self):
        agent = self._make_agent_stub(allowed_actions=["tool:search"])
        agent._agentum_check_policy(action="tool:python")
        agent._agentum_client.is_allowed.assert_called_once_with("ag-conv-1", "tool:python", "*")

    def test_check_policy_raises_permission_error_when_denied(self):
        agent = self._make_agent_stub(allowed_actions=["tool:search"], is_allowed_return=False)
        with self.assertRaises(PermissionError):
            agent._agentum_check_policy()

    def test_check_policy_noop_when_no_client(self):
        agent = self._make_agent_stub(allowed_actions=["tool:search"])
        agent._agentum_client = None
        # Should not raise
        agent._agentum_check_policy()

    def test_atexit_registered_on_init(self):
        """atexit.register is called during __init__ as a backup cleanup."""
        from agentum_sdk.frameworks.autogen import AgentumConversableAgent
        with patch("atexit.register") as mock_register:
            with patch.object(AgentumConversableAgent, "_agentum_ensure_session"):
                with patch("agentum_sdk.frameworks.autogen._require_autogen"):
                    with patch("agentum_sdk.frameworks.autogen.ConversableAgent.__init__", return_value=None):
                        obj = AgentumConversableAgent.__new__(AgentumConversableAgent)
                        obj._agentum_client = None
                        obj._agentum_email = ""
                        obj._agentum_purpose = ""
                        obj._agentum_agent_id = None
                        obj._agentum_allowed_actions = []
                        obj._agentum_session_id = None
                        AgentumConversableAgent.__init__(obj, agentum_client=None)
        mock_register.assert_called_once_with(obj.agentum_close)


class TestSessionAwareFrameworkWrappers(unittest.TestCase):
    """Task 4.2.3: AgentumSession as alternative constructor input."""

    def _make_session(self, agent_id="ag-sess-1", session_id="sess-1"):
        session = MagicMock()
        session.client = MagicMock(spec=AgentumClient)
        session.agent_id = agent_id
        session.session_id = session_id
        return session

    def test_langchain_callback_handler_session_constructor(self):
        from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
        session = self._make_session("ag-lc-1", "sess-lc-1")
        with patch("agentum_sdk.frameworks.langchain._require_langchain"):
            with patch("agentum_sdk.frameworks.langchain.BaseCallbackHandler.__init__", return_value=None):
                handler = AgentumCallbackHandler.__new__(AgentumCallbackHandler)
                AgentumCallbackHandler.__init__(handler, session=session)
        self.assertIs(handler._client, session.client)
        self.assertEqual(handler._agent_id, "ag-lc-1")
        self.assertEqual(handler._session_id, "sess-lc-1")

    def test_crewai_lifecycle_mixin_session_constructor(self):
        from agentum_sdk.frameworks.crewai import AgentumLifecycleMixin
        session = self._make_session("ag-crew-1", "sess-crew-1")
        with patch("atexit.register"):
            mixin = AgentumLifecycleMixin.__new__(AgentumLifecycleMixin)
            AgentumLifecycleMixin.__init__(mixin, agentum_session=session)
        self.assertIs(mixin._agentum_client, session.client)
        self.assertEqual(mixin._agentum_agent_id, "ag-crew-1")
        self.assertEqual(mixin._agentum_session_id, "sess-crew-1")

    def test_autogen_conversable_agent_session_constructor(self):
        from agentum_sdk.frameworks.autogen import AgentumConversableAgent
        session = self._make_session("ag-auto-1", "sess-auto-1")
        with patch("atexit.register"):
            with patch.object(AgentumConversableAgent, "_agentum_ensure_session") as mock_ensure:
                with patch("agentum_sdk.frameworks.autogen._require_autogen"):
                    with patch("agentum_sdk.frameworks.autogen.ConversableAgent.__init__", return_value=None):
                        obj = AgentumConversableAgent.__new__(AgentumConversableAgent)
                        AgentumConversableAgent.__init__(obj, agentum_session=session)
        mock_ensure.assert_not_called()
        self.assertIs(obj._agentum_client, session.client)
        self.assertEqual(obj._agentum_agent_id, "ag-auto-1")
        self.assertEqual(obj._agentum_session_id, "sess-auto-1")


# ---- enforce_all_tools (1.5.12 / G51) ----------------------------------


class _FakeLCBaseTool:
    """Stand-in for a LangChain BaseTool — plain object with _run/_arun + name."""

    def __init__(self, name: str, return_value: str = "") -> None:
        self.name = name
        self.description = f"tool {name}"
        self._run_calls: list = []
        self._return = return_value or f"result:{name}"

    def _run(self, *args, **kwargs):
        self._run_calls.append((args, kwargs))
        return self._return

    async def _arun(self, *args, **kwargs):
        return self._run(*args, **kwargs)


class TestEnforceAllToolsLangchain(unittest.TestCase):

    def test_allows_five_tools_when_cedar_permits(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = make_client(allow=True)
        tools = [_FakeLCBaseTool(f"tool-{i}") for i in range(5)]
        guarded = enforce_all_tools(
            tools, client=client, agent_id="a1", action_prefix="mcp.tool.call"
        )
        results = [g._run("x") for g in guarded]
        self.assertEqual(results, [f"result:tool-{i}" for i in range(5)])

    def test_denied_tool_raises_permission_error_others_run(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.side_effect = lambda agent_id, action, resource: (
            resource != "tool-2"
        )
        client.ingest_audit_event.return_value = None

        tools = [_FakeLCBaseTool(f"tool-{i}") for i in range(5)]
        guarded = enforce_all_tools(
            tools, client=client, agent_id="a1", action_prefix="mcp.tool.call"
        )

        for i, g in enumerate(guarded):
            if i == 2:
                with self.assertRaises(PermissionError):
                    g._run("x")
            else:
                self.assertEqual(g._run("x"), f"result:tool-{i}")

        # Denied tool's original _run NOT called (we track via the *original* tool).
        self.assertEqual(tools[2]._run_calls, [])
        # Allowed tools were called.
        self.assertEqual(len(tools[0]._run_calls), 1)

    def test_on_deny_return_error_string(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = make_client(allow=False)
        tools = [_FakeLCBaseTool("tool-x")]
        guarded = enforce_all_tools(
            tools, client=client, agent_id="a1", on_deny="return_error_string"
        )
        result = guarded[0]._run("x")
        self.assertTrue(str(result).startswith("DENIED:"))
        # mcp_tool_deny audit event emitted.
        deny_calls = [
            c for c in client.ingest_audit_event.call_args_list
            if c.kwargs.get("event_type") == "mcp_tool_deny"
        ]
        self.assertEqual(len(deny_calls), 1)

    def test_on_deny_silent_skip(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = make_client(allow=False)
        tools = [_FakeLCBaseTool("tool-s")]
        guarded = enforce_all_tools(
            tools, client=client, agent_id="a1", on_deny="silent_skip"
        )
        self.assertEqual(guarded[0]._run("x"), "")

    def test_emits_mcp_tool_call_audit_on_allow(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = make_client(allow=True)
        tools = [_FakeLCBaseTool("ok-tool")]
        guarded = enforce_all_tools(
            tools, client=client, agent_id="a1"
        )
        guarded[0]._run("payload")
        call_events = [
            c for c in client.ingest_audit_event.call_args_list
            if c.kwargs.get("event_type") == "mcp_tool_call"
        ]
        self.assertEqual(len(call_events), 1)
        self.assertEqual(call_events[0].kwargs["detail"]["tool"], "ok-tool")
        self.assertEqual(call_events[0].kwargs["detail"]["framework"], "langchain")

    def test_session_input_resolves_client_and_ids(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        session = MagicMock()
        session.client = MagicMock(spec=AgentumClient)
        session.agent_id = "ag-sess"
        session.session_id = "sess-1"
        session.is_allowed.return_value = True
        session.client.ingest_audit_event.return_value = None

        tools = [_FakeLCBaseTool("t")]
        guarded = enforce_all_tools(tools, session=session)
        guarded[0]._run("x")
        session.is_allowed.assert_called_with("mcp.tool.call", "t")
        call_events = [
            c for c in session.client.ingest_audit_event.call_args_list
            if c.kwargs.get("event_type") == "mcp_tool_call"
        ]
        self.assertEqual(len(call_events), 1)
        self.assertEqual(call_events[0].kwargs["session_id"], "sess-1")

    def test_raises_when_neither_session_nor_client_agent_id(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        with self.assertRaises(ValueError):
            enforce_all_tools([], action_prefix="x")

    def test_original_tool_list_not_mutated(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = make_client(allow=True)
        tool = _FakeLCBaseTool("orig")
        original_func = tool._run.__func__  # noqa: B010
        enforce_all_tools([tool], client=client, agent_id="a1")
        # Original method binding unchanged (bound-method identity differs per access,
        # so we compare the underlying function identity).
        self.assertIs(tool._run.__func__, original_func)  # noqa: B010
        # And calling the original still runs the real body (no global patching).
        result = tool._run("x")
        self.assertEqual(result, "result:orig")

    def test_default_resource_fn_uses_name(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.return_value = True
        client.ingest_audit_event.return_value = None
        guarded = enforce_all_tools(
            [_FakeLCBaseTool("named-tool")], client=client, agent_id="a1"
        )
        guarded[0]._run("x")
        # The resource passed to is_allowed should be the tool name.
        client.is_allowed.assert_called_with("a1", "mcp.tool.call", "named-tool")

    def test_custom_resource_fn(self):
        from agentum_sdk.frameworks.langchain import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.return_value = True
        client.ingest_audit_event.return_value = None
        guarded = enforce_all_tools(
            [_FakeLCBaseTool("t")],
            client=client, agent_id="a1",
            resource_fn=lambda t: f"prefix:{t.name}",
        )
        guarded[0]._run("x")
        client.is_allowed.assert_called_with("a1", "mcp.tool.call", "prefix:t")


class _FakeCrewTool:
    """Stand-in for a CrewAI BaseTool — plain object with _run + name."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._run_calls: list = []

    def _run(self, query: str) -> str:
        self._run_calls.append(query)
        return f"crew:{self.name}:{query}"


class TestEnforceAllToolsCrewai(unittest.TestCase):

    def test_allows_and_denies_correctly(self):
        from agentum_sdk.frameworks.crewai import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.side_effect = lambda agent_id, action, resource: (
            resource != "blocked"
        )
        client.ingest_audit_event.return_value = None

        tools = [_FakeCrewTool("ok"), _FakeCrewTool("blocked")]
        guarded = enforce_all_tools(tools, client=client, agent_id="a1")

        self.assertEqual(guarded[0]._run("q"), "crew:ok:q")
        with self.assertRaises(PermissionError):
            guarded[1]._run("q")
        # Original blocked tool's _run not invoked.
        self.assertEqual(tools[1]._run_calls, [])

    def test_emits_mcp_tool_call_and_deny_events(self):
        from agentum_sdk.frameworks.crewai import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.side_effect = [True, False]
        client.ingest_audit_event.return_value = None

        guarded = enforce_all_tools(
            [_FakeCrewTool("t")] * 1 + [_FakeCrewTool("b")],
            client=client, agent_id="a1", on_deny="return_error_string"
        )
        guarded[0]._run("q")
        r2 = guarded[1]._run("q")
        self.assertTrue(str(r2).startswith("DENIED:"))

        call_events = [c.kwargs["event_type"] for c in client.ingest_audit_event.call_args_list]
        self.assertIn("mcp_tool_call", call_events)
        self.assertIn("mcp_tool_deny", call_events)

    def test_non_tool_objects_passed_through_unchanged(self):
        from agentum_sdk.frameworks.crewai import enforce_all_tools

        client = MagicMock(spec=AgentumClient)
        client.is_allowed.return_value = True
        client.ingest_audit_event.return_value = None

        class NotATool:
            name = "not-a-tool"

        obj = NotATool()
        guarded = enforce_all_tools([obj], client=client, agent_id="a1")
        self.assertIs(guarded[0], obj)


if __name__ == "__main__":
    unittest.main()
