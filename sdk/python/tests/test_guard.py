"""Unit tests for the framework-agnostic ``@agentum_guard`` decorator (1.5.12 / G51)."""

import asyncio
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk.client import AgentumClient
from agentum_sdk.guard import agentum_guard


def make_client(allow: bool = True) -> MagicMock:
    client = MagicMock(spec=AgentumClient)
    client.is_allowed.return_value = allow
    client.ingest_audit_event.return_value = None
    return client


class TestAgentumGuardSync(unittest.TestCase):

    def test_allowed_calls_function(self):
        client = make_client(allow=True)

        @agentum_guard(client=client, agent_id="a1", action="tool:search")
        def f(x: str) -> str:
            return f"hit:{x}"

        self.assertEqual(f("abc"), "hit:abc")

    def test_denied_throws_permission_error(self):
        client = make_client(allow=False)

        @agentum_guard(client=client, agent_id="a1", action="tool:delete")
        def dangerous() -> str:
            return "deleted"

        with self.assertRaises(PermissionError):
            dangerous()

    def test_denied_emits_mcp_tool_deny_audit_event(self):
        client = make_client(allow=False)

        @agentum_guard(client=client, agent_id="a1", action="http.post", resource="r1")
        def f() -> None:
            pass

        with self.assertRaises(PermissionError):
            f()

        deny = [
            c for c in client.ingest_audit_event.call_args_list
            if c.kwargs.get("event_type") == "mcp_tool_deny"
        ]
        self.assertEqual(len(deny), 1)
        self.assertEqual(deny[0].kwargs["detail"]["action"], "http.post")
        self.assertEqual(deny[0].kwargs["detail"]["resource"], "r1")

    def test_allowed_emits_mcp_tool_call_audit(self):
        client = make_client(allow=True)

        @agentum_guard(client=client, agent_id="a1", action="tool:x")
        def f() -> int:
            return 42

        self.assertEqual(f(), 42)
        calls = [
            c for c in client.ingest_audit_event.call_args_list
            if c.kwargs.get("event_type") == "mcp_tool_call"
        ]
        self.assertEqual(len(calls), 1)

    def test_on_deny_return_error_string(self):
        client = make_client(allow=False)

        @agentum_guard(
            client=client, agent_id="a1",
            action="tool:x",
            on_deny="return_error_string",
        )
        def f() -> str:
            return "ok"

        self.assertTrue(str(f()).startswith("DENIED:"))

    def test_on_deny_silent_skip_returns_none(self):
        client = make_client(allow=False)

        @agentum_guard(
            client=client, agent_id="a1",
            action="tool:x",
            on_deny="silent_skip",
        )
        def f() -> str:
            return "ok"

        self.assertIsNone(f())

    def test_session_input_resolves_client_and_id(self):
        session = MagicMock()
        session.client = MagicMock(spec=AgentumClient)
        session.agent_id = "sess-agent"
        session.session_id = "sess-1"
        session.is_allowed.return_value = True
        session.client.ingest_audit_event.return_value = None

        @agentum_guard(session=session, action="tool:x")
        def f() -> str:
            return "ok"

        self.assertEqual(f(), "ok")
        session.is_allowed.assert_called_with("tool:x", "*")
        # Allow-path emits to session.client, not the decorator-bound `client` kwarg.
        self.assertEqual(
            session.client.ingest_audit_event.call_args_list[0].kwargs["session_id"],
            "sess-1",
        )

    def test_raises_when_neither_session_nor_client(self):
        with self.assertRaises(ValueError):
            agentum_guard(action="x")  # no session, no client/agent_id

    def test_preserves_function_metadata(self):
        client = make_client(allow=True)

        @agentum_guard(client=client, agent_id="a1", action="tool:x")
        def documented_fn():
            """Doc text."""
            return 1

        self.assertEqual(documented_fn.__name__, "documented_fn")
        self.assertIn("Doc text.", documented_fn.__doc__ or "")


class TestAgentumGuardAsync(unittest.TestCase):

    def _run(self, coro):
        return asyncio.run(coro)

    def test_async_allowed_returns_value(self):
        client = make_client(allow=True)

        @agentum_guard(client=client, agent_id="a1", action="tool:x")
        async def f(n: int) -> int:
            return n * 2

        self.assertEqual(self._run(f(3)), 6)

    def test_async_denied_raises_permission_error(self):
        client = make_client(allow=False)

        @agentum_guard(client=client, agent_id="a1", action="tool:x")
        async def f() -> str:
            return "ok"

        with self.assertRaises(PermissionError):
            self._run(f())

    def test_async_detected_via_iscoroutinefunction(self):
        """Ensure the decorator returns an async wrapper for coroutine functions."""
        import inspect as _inspect
        client = make_client(allow=True)

        @agentum_guard(client=client, agent_id="a1", action="tool:x")
        async def f() -> None:
            pass

        self.assertTrue(_inspect.iscoroutinefunction(f))

    def test_async_on_deny_return_error_string(self):
        client = make_client(allow=False)

        @agentum_guard(
            client=client, agent_id="a1",
            action="tool:x",
            on_deny="return_error_string",
        )
        async def f() -> str:
            return "ok"

        self.assertTrue(str(self._run(f())).startswith("DENIED:"))


if __name__ == "__main__":
    unittest.main()
