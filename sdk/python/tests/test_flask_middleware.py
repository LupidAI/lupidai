"""End-to-end tests for agentum_sdk.frameworks.flask.

Uses Flask's built-in ``app.test_client()`` to exercise the AgentumExtension +
agentum_guard decorator through a real request cycle.
"""

from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, jsonify  # noqa: E402

from agentum_sdk.client import AgentumClient  # noqa: E402
from agentum_sdk.frameworks.flask import (  # noqa: E402
    AgentumExtension,
    agentum_guard,
)
from agentum_sdk.session import AgentumSession  # noqa: E402


def _make_session():
    s = MagicMock(spec=AgentumSession)
    s.agent_id = "ag-1"
    s.session_id = "sess-1"
    s.is_expired.return_value = False
    s.ingest_audit_event.return_value = None
    s.close.return_value = None
    return s


def _make_api_client(outcome="Allow", raises=None):
    api = MagicMock(spec=AgentumClient)
    api.health.return_value = {"ok": True}
    api.ingest_audit_event.return_value = None
    if raises is not None:
        api.simulate_policy.side_effect = raises
    else:
        api.simulate_policy.return_value = {
            "outcome": outcome, "rule_id": "r1", "reason": None,
        }
    session = _make_session()
    session.client = api
    api.connect_existing.return_value = session
    api.connect.return_value = session
    return api, session


def _build_app(
    *,
    outcome="Allow",
    raises=None,
    fail_mode="closed",
    decision_cache=None,
    user_from_request=None,
    guard_kwargs=None,
    register_extension=True,
):
    api, session = _make_api_client(outcome=outcome, raises=raises)
    ext = AgentumExtension(
        client=api,
        resolve_agent=lambda req: {"agent_id": "ag-1"},
        user_from_request=user_from_request
        or (lambda req: {"id": "alice", "email": "alice@corp"}),
        mode="observe",
        fail_mode=fail_mode,
        decision_cache=decision_cache,
        circuit_breaker={"enabled": False},
        health_check={"enabled": False},
    )

    app = Flask(__name__)
    if register_extension:
        ext.init_app(app)

    @app.get("/orders")
    @agentum_guard("http.get", "api.example.com", **(guard_kwargs or {}))
    def list_orders():
        return jsonify({"orders": []})

    @app.get("/plain")
    def plain():
        return jsonify({"ok": True})

    return app, api, session, ext


class TestFlaskAllow(unittest.TestCase):
    def test_allow_returns_200(self):
        app, api, *_ = _build_app(outcome="Allow")
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"orders": []})
        api.simulate_policy.assert_called_once()


class TestFlaskDeny(unittest.TestCase):
    def test_deny_returns_403(self):
        app, *_ = _build_app(outcome="Deny")
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 403)
        body = r.get_json()
        self.assertEqual(body["error"], "forbidden")
        self.assertEqual(body["source"], "network")


class TestFlaskFailClosed(unittest.TestCase):
    def test_network_error_denies(self):
        app, *_ = _build_app(raises=RuntimeError("down"), fail_mode="closed")
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.get_json()["source"], "fail-closed")


class TestFlaskFailOpen(unittest.TestCase):
    def test_network_error_allows(self):
        app, *_ = _build_app(raises=RuntimeError("down"), fail_mode="open")
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 200)


class TestFlaskDecisionCache(unittest.TestCase):
    def test_second_call_hits_cache(self):
        app, api, *_ = _build_app(
            outcome="Allow",
            decision_cache={"max_size": 10, "ttl_ms": 60_000},
        )
        client = app.test_client()
        client.get("/orders")
        client.get("/orders")
        self.assertEqual(api.simulate_policy.call_count, 1)


class TestFlaskUnauth(unittest.TestCase):
    def test_unauth_returns_401(self):
        app, *_ = _build_app(user_from_request=lambda req: None)
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 401)


class TestFlaskContextExtra(unittest.TestCase):
    def test_context_extra_forwarded(self):
        app, api, *_ = _build_app(
            outcome="Allow",
            guard_kwargs={"context_extra": lambda req: {"request_data": {"amount": 500}}},
        )
        app.test_client().get("/orders")
        call = api.simulate_policy.call_args
        self.assertEqual(call.kwargs["context"]["request_data"], {"amount": 500})
        self.assertEqual(call.kwargs["user"]["id"], "alice")


class TestFlaskExtensionMissing(unittest.TestCase):
    def test_guard_without_extension_returns_500(self):
        app, *_ = _build_app(register_extension=False)
        r = app.test_client().get("/orders")
        self.assertEqual(r.status_code, 500)
        self.assertEqual(r.get_json()["error"], "agentum_middleware_missing")


class TestFlaskPlainRouteStillWorks(unittest.TestCase):
    def test_unguarded_route_bypasses_guard(self):
        app, api, *_ = _build_app(outcome="Deny")
        r = app.test_client().get("/plain")
        self.assertEqual(r.status_code, 200)
        # simulate_policy should NOT have been called for an unguarded route.
        api.simulate_policy.assert_not_called()


class TestFlaskRequestStartEndAudit(unittest.TestCase):
    """Verify before/after hooks emit the right audit events."""

    def test_allow_emits_request_start_and_end(self):
        app, _, session, _ = _build_app(outcome="Allow")
        app.test_client().get("/orders")
        events = [
            c.kwargs.get("event_type") for c in session.ingest_audit_event.call_args_list
        ]
        self.assertIn("request_start", events)
        self.assertIn("request_end", events)


if __name__ == "__main__":
    unittest.main()
