"""Unit tests for ``AgentumAgentAdminClient`` — scope-locked admin surface.

Mirrors ``sdk/typescript/tests/agent-scoped.test.ts``.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from typing import Any, List
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import (
    AgentumAgentAdminClient,
    AgentumError,
    AgentumScopeMismatchError,
)
from agentum_sdk.admin.models import (
    AgentPolicyRecord,
    AuditListResponse,
    McpAccessGrant,
    WhoAmIResponse,
)
from agentum_sdk.models import AuditEvent


BASE = "http://localhost:7071"


def _resp(body: Any, status: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.headers = {"Content-Type": "application/json"}
    r.json.return_value = body
    r.text = json.dumps(body) if body is not None else ""
    return r


def _whoami(agent_scope: Any) -> dict:
    return {
        "email": "e@x.com",
        "role": "admin",
        "tenant_id": "t-1",
        "agent_scope": agent_scope,
        "scope_features": None,
        "expires_at": None,
    }


class TestConstruction(unittest.TestCase):
    def test_requires_agent_id(self) -> None:
        with self.assertRaises(AgentumError):
            AgentumAgentAdminClient(base_url=BASE, api_key="k", agent_id="")

    def test_sub_apis_wired(self) -> None:
        c = AgentumAgentAdminClient(base_url=BASE, api_key="k", agent_id="a-1")
        try:
            self.assertTrue(hasattr(c, "policies"))
            self.assertTrue(hasattr(c, "mcp"))
            self.assertTrue(hasattr(c, "audit"))
            self.assertEqual(c.agent_id, "a-1")
        finally:
            c.close()


class TestVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAgentAdminClient(
            base_url=BASE, api_key="k", agent_id="a-1"
        )

    def tearDown(self) -> None:
        self.c.close()

    def _patch(self, *responses: MagicMock):
        return patch.object(
            self.c._http._session, "request", side_effect=list(responses)
        )

    def test_verify_succeeds_on_match(self) -> None:
        with self._patch(_resp(_whoami("a-1"))):
            out = self.c.verify()
        self.assertIsInstance(out, WhoAmIResponse)
        self.assertEqual(out.agent_scope, "a-1")
        self.assertTrue(self.c._verified)

    def test_verify_raises_scope_mismatch(self) -> None:
        with self._patch(_resp(_whoami("a-2"))):
            with self.assertRaises(AgentumScopeMismatchError) as cm:
                self.c.verify()
        self.assertEqual(cm.exception.expected, "a-1")
        self.assertEqual(cm.exception.actual, "a-2")
        # Cache invalidated on failure.
        self.assertFalse(self.c._verified)

    def test_verify_raises_scope_mismatch_when_unscoped_key(self) -> None:
        with self._patch(_resp(_whoami(None))):
            with self.assertRaises(AgentumScopeMismatchError) as cm:
                self.c.verify()
        self.assertEqual(cm.exception.expected, "a-1")
        self.assertIsNone(cm.exception.actual)

    def test_verify_is_memoised(self) -> None:
        call_count = {"n": 0}

        def responder(*a, **kw):
            call_count["n"] += 1
            return _resp(_whoami("a-1"))

        with patch.object(
            self.c._http._session, "request", side_effect=responder
        ):
            self.c.verify()
            self.c.verify()
            self.c.verify()
        self.assertEqual(call_count["n"], 1)

    def test_verify_cache_invalidated_after_failure_allows_retry(self) -> None:
        # First call fails (scope mismatch), second call (with same verify())
        # after server repair should re-issue /whoami and succeed.
        with patch.object(
            self.c._http._session,
            "request",
            side_effect=[_resp(_whoami("a-2")), _resp(_whoami("a-1"))],
        ) as mock:
            with self.assertRaises(AgentumScopeMismatchError):
                self.c.verify()
            out = self.c.verify()
        self.assertEqual(out.agent_scope, "a-1")
        self.assertEqual(mock.call_count, 2)

    def test_create_factory_fails_fast(self) -> None:
        with patch(
            "agentum_sdk.admin.http._AdminHttpClient.get",
            return_value=_whoami("different-agent"),
        ):
            with self.assertRaises(AgentumScopeMismatchError):
                AgentumAgentAdminClient.create(
                    base_url=BASE, api_key="k", agent_id="a-1"
                )

    def test_verify_thread_safe_single_roundtrip(self) -> None:
        call_count = {"n": 0}

        def responder(*a, **kw):
            call_count["n"] += 1
            # Small delay so threads overlap at the lock.
            import time
            time.sleep(0.02)
            return _resp(_whoami("a-1"))

        with patch.object(
            self.c._http._session, "request", side_effect=responder
        ):
            threads = [threading.Thread(target=self.c.verify) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(call_count["n"], 1)


class TestScopedCalls(unittest.TestCase):
    """Once verified, scope-locked sub-APIs must pin the agent_id."""

    def setUp(self) -> None:
        self.c = AgentumAgentAdminClient(
            base_url=BASE, api_key="k", agent_id="a-1"
        )
        # Prime verification so test bodies focus on the scoped call.
        self.c._verified = True
        self.c._whoami = WhoAmIResponse.from_dict(_whoami("a-1"))

    def tearDown(self) -> None:
        self.c.close()

    def _patch(self, resp: MagicMock):
        return patch.object(
            self.c._http._session, "request", return_value=resp
        )

    def test_policies_put_pins_agent_id(self) -> None:
        with self._patch(_resp({})) as mock:
            self.c.policies.put("permit(principal, action, resource);")
        args = mock.call_args.args
        self.assertEqual(args[0], "PUT")
        self.assertTrue(args[1].endswith("/policies/a-1"))
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"policy": "permit(principal, action, resource);"})

    def test_policies_get_pins_agent_id(self) -> None:
        with self._patch(_resp({"agent_id": "a-1", "policy": "p"})):
            rec = self.c.policies.get()
        self.assertIsInstance(rec, AgentPolicyRecord)
        self.assertEqual(rec.source, "p")

    def test_policies_delete_raises_not_implemented(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.delete()

    def test_policies_apply_declarative_raises(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.apply_declarative({"rules": []})

    def test_mcp_grant_access_sends_pinned_agent_id(self) -> None:
        payload = {
            "server_id": "s-1",
            "agent_id": "a-1",
            "allowed_tools": ["charge"],
            "created_at": "t",
        }
        with self._patch(_resp(payload)) as mock:
            out = self.c.mcp.grant_access("s-1", ["charge"])
        self.assertIsInstance(out, McpAccessGrant)
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body["agent_id"], "a-1")
        self.assertEqual(body["allowed_tools"], ["charge"])

    def test_mcp_revoke_access_uses_pinned_agent_id(self) -> None:
        with self._patch(_resp({})) as mock:
            self.c.mcp.revoke_access("s-1")
        args = mock.call_args.args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/mcp/servers/s-1/access/a-1"))

    def test_audit_list_forwards_filters_and_pins_agent_id(self) -> None:
        envelope = {
            "events": [
                {
                    "event_type": "http.request",
                    "agent_id": "a-1",
                    "session_id": "s",
                    "detail": {},
                    "outcome": "ok",
                    "timestamp": "t",
                }
            ],
            "total": 1,
            "page_count": 1,
            "limit": 50,
            "offset": 0,
        }
        with self._patch(_resp(envelope)) as mock:
            out = self.c.audit.list(
                event_type="http.request",
                from_="2024-01-01",
                to="2024-02-01",
                user_email="u@x.com",
                limit=50,
            )
        self.assertIsInstance(out, AuditListResponse)
        self.assertEqual(out.total, 1)
        params = mock.call_args.kwargs["params"]
        self.assertEqual(params["agent_id"], "a-1")
        self.assertEqual(params["event_type"], "http.request")
        self.assertEqual(params["from"], "2024-01-01")
        self.assertEqual(params["to"], "2024-02-01")
        self.assertEqual(params["user_email"], "u@x.com")
        self.assertEqual(params["limit"], 50)
        self.assertNotIn("offset", params)

    def test_audit_search_wrapper_returns_typed_events(self) -> None:
        envelope = {
            "events": [
                {
                    "event_type": "policy.deny",
                    "agent_id": "a-1",
                    "session_id": "s",
                    "detail": {"reason": "cedar"},
                    "outcome": "deny",
                    "timestamp": "t",
                }
            ],
            "total": 1,
            "page_count": 1,
            "limit": 100,
            "offset": 0,
        }
        with self._patch(_resp(envelope)) as mock:
            events = self.c.audit.search("policy.deny")
        self.assertIsInstance(events, list)
        self.assertIsInstance(events[0], AuditEvent)
        params = mock.call_args.kwargs["params"]
        self.assertEqual(params["event_type"], "policy.deny")


class TestLazyVerification(unittest.TestCase):
    """Scope-sensitive methods must call /whoami before executing."""

    def test_lazy_verify_on_first_call(self) -> None:
        c = AgentumAgentAdminClient(
            base_url=BASE, api_key="k", agent_id="a-1"
        )
        try:
            # First call → /whoami, then /policies/a-1 PUT
            with patch.object(
                c._http._session,
                "request",
                side_effect=[_resp(_whoami("a-1")), _resp({})],
            ) as mock:
                c.policies.put("permit(principal, action, resource);")
            calls = mock.call_args_list
            self.assertEqual(len(calls), 2)
            self.assertTrue(calls[0].args[1].endswith("/whoami"))
            self.assertTrue(calls[1].args[1].endswith("/policies/a-1"))
        finally:
            c.close()

    def test_lazy_verify_scope_mismatch_blocks_call(self) -> None:
        c = AgentumAgentAdminClient(
            base_url=BASE, api_key="k", agent_id="a-1"
        )
        try:
            with patch.object(
                c._http._session,
                "request",
                side_effect=[_resp(_whoami("a-2"))],
            ):
                with self.assertRaises(AgentumScopeMismatchError):
                    c.policies.put("permit(principal, action, resource);")
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
