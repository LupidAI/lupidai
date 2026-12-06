"""Unit tests for AgentumMiddleware (FastAPI / Starlette integration).

Uses unittest + unittest.mock only — no network calls, no starlette/fastapi required
for the non-integration tests.
"""

import sys
import os
import unittest
from typing import Optional
from unittest.mock import MagicMock, patch, call

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk.client import AgentumClient
from agentum_sdk.session import AgentumSession


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_session(agent_id="ag-1", session_id="sess-1", expired=False, allowed=True):
    s = MagicMock(spec=AgentumSession)
    s.agent_id = agent_id
    s.session_id = session_id
    s.is_expired.return_value = expired
    s.is_allowed.return_value = allowed
    s.ingest_audit_event.return_value = None
    s.close.return_value = None
    return s


def _make_client(session=None):
    if session is None:
        session = _make_session()
    client = MagicMock(spec=AgentumClient)
    client.connect.return_value = session
    client.connect_existing.return_value = session
    return client, session


def _make_request(method="GET", path="/data", headers=None):
    req = MagicMock()
    req.method = method
    req.url.path = path
    req.headers = headers or {}
    req.state = MagicMock()
    return req


# ---------------------------------------------------------------------------
# SessionPool unit tests (tested via middleware behaviour)
# ---------------------------------------------------------------------------

class TestAgentumMiddlewareSessionPool(unittest.TestCase):
    """Tests for session pool reuse logic inside AgentumMiddleware."""

    def _build_middleware(self, client, resolve_agent, mode="observe", max_pool_size=256):
        """Instantiate AgentumMiddleware without Starlette's ASGI machinery."""
        from agentum_sdk.frameworks.fastapi import AgentumMiddleware
        mw = AgentumMiddleware.__new__(AgentumMiddleware)
        mw._client = client
        mw._resolve_agent = resolve_agent
        from agentum_sdk.frameworks.fastapi import _SessionPool
        mw._pool = _SessionPool(max_pool_size)
        mw._mode = mode
        return mw

    def test_get_or_create_calls_connect_existing_for_known_agent(self):
        client, session = _make_client()
        mw = self._build_middleware(client, lambda r: {"agent_id": "ag-42"})
        result = mw._get_or_create_session({"agent_id": "ag-42"})
        client.connect_existing.assert_called_once_with("ag-42", skip_policy_check=True)
        self.assertIs(result, session)

    def test_get_or_create_calls_connect_for_new_agent(self):
        client, session = _make_client()
        mw = self._build_middleware(client, lambda r: {})
        mw._get_or_create_session({"name": "new-bot", "owner_email": "o@x.com", "purpose": "test"})
        client.connect.assert_called_once_with(
            name="new-bot",
            owner_email="o@x.com",
            purpose="test",
            skip_policy_check=True,
        )

    def test_pool_reuses_session_on_second_call(self):
        client, session = _make_client()
        mw = self._build_middleware(client, lambda r: {"agent_id": "ag-1"})
        s1 = mw._get_or_create_session({"agent_id": "ag-1"})
        s2 = mw._get_or_create_session({"agent_id": "ag-1"})
        self.assertIs(s1, s2)
        client.connect_existing.assert_called_once()  # only once, not twice

    def test_pool_replaces_expired_session(self):
        expired = _make_session(expired=True)
        fresh = _make_session(agent_id="ag-fresh", session_id="sess-fresh")
        client = MagicMock(spec=AgentumClient)
        client.connect_existing.side_effect = [expired, fresh]

        mw = self._build_middleware(client, lambda r: {"agent_id": "ag-1"})
        mw._get_or_create_session({"agent_id": "ag-1"})  # gets expired
        result = mw._get_or_create_session({"agent_id": "ag-1"})  # should replace
        self.assertIs(result, fresh)
        self.assertEqual(client.connect_existing.call_count, 2)

    def test_lru_eviction_calls_close_on_oldest(self):
        sessions = [_make_session(agent_id=f"ag-{i}", session_id=f"sess-{i}") for i in range(3)]
        call_count = [0]

        def fake_connect_existing(agent_id, **kwargs):
            s = sessions[call_count[0]]
            call_count[0] += 1
            return s

        client = MagicMock(spec=AgentumClient)
        client.connect_existing.side_effect = fake_connect_existing

        mw = self._build_middleware(client, lambda r: {}, max_pool_size=2)
        mw._get_or_create_session({"agent_id": "ag-0"})
        mw._get_or_create_session({"agent_id": "ag-1"})
        mw._get_or_create_session({"agent_id": "ag-2"})  # evicts ag-0

        sessions[0].close.assert_called_once()

    def test_concurrent_requests_create_session_only_once(self):
        """Concurrent threads for the same agent_id must call connect_existing exactly once."""
        import threading
        import time

        session = _make_session()
        create_calls = [0]

        def fake_connect(agent_id, **kwargs):
            # Simulate a slow network call so other threads arrive and pile up
            create_calls[0] += 1
            time.sleep(0.05)
            return session

        client = MagicMock(spec=AgentumClient)
        client.connect_existing.side_effect = fake_connect

        mw = self._build_middleware(client, lambda r: {}, max_pool_size=256)

        results = []
        errors = []

        def call_create():
            try:
                s = mw._get_or_create_session({"agent_id": "ag-shared"})
                results.append(s)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=call_create) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 5)
        # connect_existing must have been called exactly once despite 5 threads
        self.assertEqual(create_calls[0], 1)


# ---------------------------------------------------------------------------
# dispatch() integration tests (mocking BaseHTTPMiddleware.dispatch)
# ---------------------------------------------------------------------------

class TestAgentumMiddlewareDispatch(unittest.IsolatedAsyncioTestCase):
    """Tests for the full dispatch() path using mocked starlette objects."""

    def _build_mw(self, client, resolve_agent, mode="observe"):
        from agentum_sdk.frameworks.fastapi import AgentumMiddleware, _SessionPool
        mw = AgentumMiddleware.__new__(AgentumMiddleware)
        mw._client = client
        mw._resolve_agent = resolve_agent
        mw._mode = mode
        mw._pool = _SessionPool(256)
        return mw

    async def _dispatch(self, mw, req, call_next=None):
        if call_next is None:
            async def call_next(r):
                resp = MagicMock()
                resp.status_code = 200
                return resp
        return await mw.dispatch(req, call_next)

    async def test_injects_agentum_context_into_request_state(self):
        client, session = _make_client(_make_session(agent_id="ag-1", session_id="sess-1"))
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"})
        req = _make_request()
        await self._dispatch(mw, req)
        self.assertEqual(req.state.agentum["agent_id"], "ag-1")
        self.assertEqual(req.state.agentum["session_id"], "sess-1")
        self.assertIs(req.state.agentum["session"], session)

    async def test_injects_tenant_id_when_present(self):
        client, _ = _make_client()
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1", "tenant_id": "t-abc"})
        req = _make_request()
        await self._dispatch(mw, req)
        self.assertEqual(req.state.agentum["tenant_id"], "t-abc")

    async def test_emits_request_start_audit_event(self):
        client, session = _make_client()
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"})
        req = _make_request(method="GET", path="/foo")
        await self._dispatch(mw, req)
        calls = session.ingest_audit_event.call_args_list
        start_calls = [c for c in calls if c.kwargs.get("event_type") == "request_start"]
        self.assertEqual(len(start_calls), 1)
        self.assertEqual(start_calls[0].kwargs["detail"]["method"], "GET")

    async def test_emits_request_end_audit_event(self):
        client, session = _make_client()
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"})
        await self._dispatch(mw, _make_request())
        calls = session.ingest_audit_event.call_args_list
        end_calls = [c for c in calls if c.kwargs.get("event_type") == "request_end"]
        self.assertEqual(len(end_calls), 1)

    async def test_observe_mode_never_blocks(self):
        session = _make_session(allowed=False)
        client, _ = _make_client(session)
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"}, mode="observe")
        req = _make_request()
        resp = await self._dispatch(mw, req)
        # 200-ish response from call_next, not a 403
        self.assertEqual(resp.status_code, 200)
        session.is_allowed.assert_not_called()

    async def test_enforce_mode_allows_when_policy_permits(self):
        session = _make_session(allowed=True)
        client, _ = _make_client(session)
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"}, mode="enforce")
        req = _make_request(method="GET", path="/ok")
        resp = await self._dispatch(mw, req)
        self.assertEqual(resp.status_code, 200)

    async def test_enforce_mode_returns_403_when_denied(self):
        session = _make_session(allowed=False)
        client, _ = _make_client(session)
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"}, mode="enforce")
        req = _make_request(method="DELETE", path="/protected")
        resp = await self._dispatch(mw, req)
        self.assertEqual(resp.status_code, 403)

    async def test_enforce_mode_emits_request_denied_audit_event(self):
        session = _make_session(allowed=False)
        client, _ = _make_client(session)
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"}, mode="enforce")
        await self._dispatch(mw, _make_request(method="POST", path="/restricted"))
        calls = session.ingest_audit_event.call_args_list
        denied_calls = [c for c in calls if c.kwargs.get("event_type") == "request_denied"]
        self.assertEqual(len(denied_calls), 1)

    async def test_enforce_mode_checks_correct_cedar_action(self):
        session = _make_session(allowed=True)
        client, _ = _make_client(session)
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"}, mode="enforce")
        await self._dispatch(mw, _make_request(method="PATCH", path="/update"))
        session.is_allowed.assert_called_once_with("http.patch", "/update")

    async def test_resolve_agent_error_returns_500(self):
        client, _ = _make_client()
        mw = self._build_mw(client, lambda r: (_ for _ in ()).throw(RuntimeError("bad")))
        resp = await self._dispatch(mw, _make_request())
        self.assertEqual(resp.status_code, 500)

    async def test_connect_failure_returns_502(self):
        client = MagicMock(spec=AgentumClient)
        client.connect_existing.side_effect = RuntimeError("network down")
        mw = self._build_mw(client, lambda r: {"agent_id": "ag-1"})
        resp = await self._dispatch(mw, _make_request())
        self.assertEqual(resp.status_code, 502)


# ---------------------------------------------------------------------------
# ImportError guard test
# ---------------------------------------------------------------------------

class TestFastAPIImportGuard(unittest.TestCase):

    @patch("agentum_sdk.frameworks.fastapi._STARLETTE_AVAILABLE", False)
    def test_raises_import_error_when_starlette_missing(self):
        from agentum_sdk.frameworks.fastapi import _require_starlette
        with self.assertRaises(ImportError):
            _require_starlette()


# ---------------------------------------------------------------------------
# agentum_guard Depends-compatible factory
# ---------------------------------------------------------------------------

class TestAgentumGuardFastAPI(unittest.IsolatedAsyncioTestCase):
    """End-to-end integration tests using the real FastAPI TestClient."""

    def _app_with_guard(
        self,
        *,
        outcome="Allow",
        raises=None,
        fail_mode="closed",
        decision_cache=None,
        user_from_request=None,
    ):
        from fastapi import FastAPI, Request, Depends
        from agentum_sdk.frameworks.fastapi import AgentumMiddleware, agentum_guard

        # Build an AgentumClient mock whose simulate_policy returns a dict.
        api_client = MagicMock(spec=AgentumClient)
        if raises is not None:
            api_client.simulate_policy.side_effect = raises
        else:
            api_client.simulate_policy.return_value = {
                "outcome": outcome, "rule_id": "r1", "reason": None,
            }
        api_client.ingest_audit_event.return_value = None
        api_client.health.return_value = {"ok": True}

        # Session is produced by connect_existing and holds the api client.
        session = _make_session()
        session.client = api_client

        def _connect_existing(agent_id, **kw):
            return session

        def _connect(**kw):
            return session

        api_client.connect_existing.side_effect = _connect_existing
        api_client.connect.side_effect = _connect

        app = FastAPI()
        app.add_middleware(
            AgentumMiddleware,
            client=api_client,
            resolve_agent=lambda req: {"agent_id": "ag-1"},
            user_from_request=user_from_request or (lambda req: {"id": "alice@corp", "email": "alice@corp"}),
            mode="observe",  # per-route guard only
            fail_mode=fail_mode,
            decision_cache=decision_cache,
            circuit_breaker={"enabled": False},  # simpler tests
            health_check={"enabled": False},
        )

        @app.get("/orders", dependencies=[Depends(agentum_guard("http.get", "api.example.com"))])
        async def list_orders():
            return {"orders": []}

        return app, api_client, session

    async def test_allow_lets_through(self):
        from fastapi.testclient import TestClient
        app, api_client, _ = self._app_with_guard(outcome="Allow")
        client = TestClient(app)
        r = client.get("/orders")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"orders": []})
        api_client.simulate_policy.assert_called_once()

    async def test_deny_returns_403(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_guard(outcome="Deny")
        client = TestClient(app)
        r = client.get("/orders")
        self.assertEqual(r.status_code, 403)
        body = r.json()
        self.assertEqual(body["detail"]["error"], "forbidden")
        self.assertEqual(body["detail"]["source"], "network")

    async def test_fail_closed_on_network_error(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_guard(raises=RuntimeError("down"), fail_mode="closed")
        client = TestClient(app)
        r = client.get("/orders")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"]["source"], "fail-closed")

    async def test_fail_open_on_network_error(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_guard(raises=RuntimeError("down"), fail_mode="open")
        client = TestClient(app)
        r = client.get("/orders")
        self.assertEqual(r.status_code, 200)

    async def test_cache_hit_skips_network(self):
        from fastapi.testclient import TestClient
        app, api_client, _ = self._app_with_guard(
            outcome="Allow", decision_cache={"max_size": 10, "ttl_ms": 60_000},
        )
        client = TestClient(app)
        r1 = client.get("/orders")
        r2 = client.get("/orders")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        # Only the first request hits the network; the second is served by the cache.
        self.assertEqual(api_client.simulate_policy.call_count, 1)

    async def test_middleware_missing_returns_500(self):
        from fastapi import FastAPI, Request, Depends
        from fastapi.testclient import TestClient
        from agentum_sdk.frameworks.fastapi import agentum_guard

        app = FastAPI()

        @app.get("/x", dependencies=[Depends(agentum_guard("http.get", "r"))])
        async def _view():
            return {"ok": True}

        client = TestClient(app)
        r = client.get("/x")
        self.assertEqual(r.status_code, 500)
        self.assertEqual(r.json()["detail"]["error"], "agentum_middleware_missing")

    async def test_unauth_returns_401(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_guard(
            user_from_request=lambda req: None,
        )
        client = TestClient(app)
        r = client.get("/orders")
        self.assertEqual(r.status_code, 401)

    async def test_context_extra_passed_to_simulate(self):
        from fastapi import FastAPI, Request, Depends
        from fastapi.testclient import TestClient
        from agentum_sdk.frameworks.fastapi import AgentumMiddleware, agentum_guard

        api_client = MagicMock(spec=AgentumClient)
        api_client.simulate_policy.return_value = {"outcome": "Allow", "rule_id": None, "reason": None}
        api_client.ingest_audit_event.return_value = None
        api_client.health.return_value = {"ok": True}
        session = _make_session()
        session.client = api_client
        api_client.connect_existing.return_value = session

        app = FastAPI()
        app.add_middleware(
            AgentumMiddleware,
            client=api_client,
            resolve_agent=lambda req: {"agent_id": "ag-1"},
            user_from_request=lambda req: {"id": "u1"},
            mode="observe",
            circuit_breaker={"enabled": False},
            health_check={"enabled": False},
        )

        @app.get(
            "/orders/{order_id}",
            dependencies=[Depends(agentum_guard(
                "http.get", "api.example.com",
                context_extra=lambda req: {"request_data": {"amount": 42}},
            ))],
        )
        async def _view(order_id: str):
            return {"id": order_id}

        client = TestClient(app)
        r = client.get("/orders/o1")
        self.assertEqual(r.status_code, 200)
        call = api_client.simulate_policy.call_args
        self.assertEqual(call.kwargs.get("context", {}).get("request_data"), {"amount": 42})
        self.assertEqual(call.kwargs.get("user", {}).get("id"), "u1")


# ---------------------------------------------------------------------------
# Task 1.5.9 (G37) — auto-HITL escalation on Deny+require_hitl
# ---------------------------------------------------------------------------


class TestAgentumGuardAutoHitl(unittest.IsolatedAsyncioTestCase):
    """Verifies that ``agentum_guard`` escalates Deny+``require_hitl`` via
    ``session.request_approval(...)`` and reverses to Allow on approval."""

    def _app(self, *, advice, approval_result=None, approval_exc=None, guard_kwargs=None):
        from fastapi import FastAPI, Depends
        from agentum_sdk.frameworks.fastapi import AgentumMiddleware, agentum_guard
        from agentum_sdk.session import ApprovalResult

        api_client = MagicMock(spec=AgentumClient)
        api_client.simulate_policy.return_value = {
            "outcome": "Deny",
            "rule_id": "r_hitl",
            "reason": "require physician approval",
            "advice": advice,
        }
        api_client.ingest_audit_event.return_value = None
        api_client.health.return_value = {"ok": True}

        session = _make_session()
        session.client = api_client
        mock_request = MagicMock()
        if approval_exc is not None:
            mock_request.side_effect = approval_exc
        else:
            mock_request.return_value = approval_result or ApprovalResult(
                status="approved",
                decided_by=["physician@med.example"],
                request_id="req-42",
            )
        session.request_approval = mock_request

        api_client.connect_existing.side_effect = lambda *a, **k: session
        api_client.connect.side_effect = lambda *a, **k: session

        app = FastAPI()
        app.add_middleware(
            AgentumMiddleware,
            client=api_client,
            resolve_agent=lambda req: {"agent_id": "ag-1"},
            user_from_request=lambda req: {"id": "alice@corp", "email": "alice@corp"},
            mode="observe",
            circuit_breaker={"enabled": False},
            health_check={"enabled": False},
        )

        gkw = guard_kwargs or {}

        @app.post(
            "/lab/orders",
            dependencies=[Depends(agentum_guard("http.post", "lab-api", **gkw))],
        )
        async def create_order():
            return {"ok": True}

        return app, session, mock_request

    async def test_advice_require_hitl_escalates_and_approval_allows(self):
        from fastapi.testclient import TestClient

        app, session, req_approval = self._app(
            advice=["require_hitl:approvals=1,timeout=300"],
        )
        client = TestClient(app)
        r = client.post("/lab/orders")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"ok": True})
        req_approval.assert_called_once()
        call = req_approval.call_args
        self.assertEqual(call.kwargs["action"], "http.post")
        self.assertEqual(call.kwargs["resource"], "lab-api")
        self.assertEqual(call.kwargs.get("required_approvals"), 1)
        self.assertEqual(call.kwargs.get("timeout"), 300.0)

    async def test_hitl_denial_falls_through_to_403_with_reason(self):
        from fastapi.testclient import TestClient
        from agentum_sdk.errors import AgentumHitlDeniedError

        app, _, _ = self._app(
            advice=["require_hitl"],
            approval_exc=AgentumHitlDeniedError(
                request_id="r", decided_by=["reviewer@example.com"], reason="unsafe",
            ),
        )
        client = TestClient(app)
        r = client.post("/lab/orders")
        self.assertEqual(r.status_code, 403)
        body = r.json()["detail"]
        self.assertEqual(body["source"], "hitl-denied")
        self.assertIn("hitl_denied_by:reviewer@example.com", body["reason"])

    async def test_hitl_timeout_falls_through_to_403(self):
        from fastapi.testclient import TestClient
        from agentum_sdk.errors import AgentumHitlTimeoutError

        app, _, _ = self._app(
            advice=["require_hitl"],
            approval_exc=AgentumHitlTimeoutError(request_id="r", timeout_seconds=60),
        )
        client = TestClient(app)
        r = client.post("/lab/orders")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"]["source"], "hitl-timeout")

    async def test_auto_escalate_hitl_false_keeps_plain_deny(self):
        from fastapi.testclient import TestClient

        app, _, req_approval = self._app(
            advice=["require_hitl"],
            guard_kwargs={"auto_escalate_hitl": False},
        )
        client = TestClient(app)
        r = client.post("/lab/orders")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"]["source"], "network")
        req_approval.assert_not_called()

    async def test_deny_without_require_hitl_advice_stays_plain_deny(self):
        from fastapi.testclient import TestClient

        app, _, req_approval = self._app(advice=["some_other_directive"])
        client = TestClient(app)
        r = client.post("/lab/orders")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"]["source"], "network")
        req_approval.assert_not_called()


# ---------------------------------------------------------------------------
# agentum_webhook_guard (Sprint 1.5.7 / G28)
# ---------------------------------------------------------------------------


class TestAgentumWebhookGuard(unittest.IsolatedAsyncioTestCase):
    """End-to-end tests for `agentum_webhook_guard` against FastAPI's TestClient.

    The session mint path is mocked via `client.connect_existing` so these tests
    do not require a running Agentum API.
    """

    def setUp(self):  # noqa: D401
        from agentum_sdk.frameworks.fastapi import _reset_webhook_pools
        _reset_webhook_pools()

    def _app_with_webhook_guard(
        self,
        *,
        allowed: bool = True,
        connect_raises: Optional[Exception] = None,
        is_allowed_raises: Optional[Exception] = None,
        source: str = "github",
        service_identity: str = "github-webhook",
        service_source: Optional[str] = None,
    ):
        """Build a FastAPI app with one webhook-guarded route."""
        from fastapi import FastAPI, Request, Depends
        from agentum_sdk.frameworks.fastapi import agentum_webhook_guard

        session = _make_session(allowed=allowed)
        if is_allowed_raises is not None:
            session.is_allowed.side_effect = is_allowed_raises
        api_client = MagicMock(spec=AgentumClient)
        if connect_raises is not None:
            api_client.connect_existing.side_effect = connect_raises
        else:
            api_client.connect_existing.return_value = session

        kwargs = {
            "client": api_client,
            "agent_id": "ag-1",
            "source": source,
            "service_identity": service_identity,
        }
        if service_source is not None:
            kwargs["service_source"] = service_source

        app = FastAPI()

        @app.post(
            "/webhooks/github",
            dependencies=[Depends(agentum_webhook_guard(**kwargs))],
        )
        async def receive(request: Request):
            # Downstream handler sees service session via request.state.agentum
            ctx = getattr(request.state, "agentum", None)
            return {
                "ok": True,
                "service": ctx["service"] if ctx else None,
                "agent_id": ctx["agent_id"] if ctx else None,
            }

        return app, api_client, session

    async def test_allow_invokes_handler_and_attaches_state(self):
        from fastapi.testclient import TestClient

        app, api_client, session = self._app_with_webhook_guard(
            allowed=True, service_source="main",
        )
        client = TestClient(app)
        r = client.post("/webhooks/github", json={"foo": "bar"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["service"], "github-webhook")
        self.assertEqual(body["agent_id"], "ag-1")

        # Service-session mint shape
        api_client.connect_existing.assert_called_once()
        call = api_client.connect_existing.call_args
        self.assertEqual(call.args[0], "ag-1")
        self.assertEqual(call.kwargs.get("user"), {
            "service": "github-webhook", "source": "main",
        })
        self.assertTrue(call.kwargs.get("skip_policy_check"))

        # Cedar gate shape
        session.is_allowed.assert_called_with("webhook.receive", "github")

    async def test_allow_emits_webhook_receive_audit(self):
        from fastapi.testclient import TestClient
        app, _, session = self._app_with_webhook_guard(allowed=True)
        client = TestClient(app)
        r = client.post("/webhooks/github")
        self.assertEqual(r.status_code, 200)

        # Audit call kwargs contain event_type=webhook_receive
        calls = [c for c in session.ingest_audit_event.call_args_list
                 if c.kwargs.get("event_type") == "webhook_receive"]
        self.assertEqual(len(calls), 1)
        detail = calls[0].kwargs.get("detail", {})
        self.assertEqual(detail.get("source"), "github")
        self.assertEqual(detail.get("service"), "github-webhook")

    async def test_deny_returns_403_and_emits_request_denied(self):
        from fastapi.testclient import TestClient
        app, _, session = self._app_with_webhook_guard(allowed=False)
        client = TestClient(app)
        r = client.post("/webhooks/github")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["detail"]["error"], "forbidden")

        denied = [c for c in session.ingest_audit_event.call_args_list
                  if c.kwargs.get("event_type") == "request_denied"]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0].kwargs["detail"]["source"], "webhook")

    async def test_error_on_session_mint_returns_503(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_webhook_guard(
            connect_raises=RuntimeError("network down"),
        )
        client = TestClient(app)
        r = client.post("/webhooks/github")
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.json()["detail"]["error"], "agentum_webhook_guard_error")

    async def test_error_on_is_allowed_returns_503(self):
        from fastapi.testclient import TestClient
        app, _, _ = self._app_with_webhook_guard(
            is_allowed_raises=RuntimeError("cedar 500"),
        )
        client = TestClient(app)
        r = client.post("/webhooks/github")
        self.assertEqual(r.status_code, 503)

    async def test_honours_custom_action(self):
        from fastapi import FastAPI, Request, Depends
        from fastapi.testclient import TestClient
        from agentum_sdk.frameworks.fastapi import agentum_webhook_guard

        session = _make_session(allowed=True)
        api_client = MagicMock(spec=AgentumClient)
        api_client.connect_existing.return_value = session

        app = FastAPI()

        @app.post(
            "/webhooks/github",
            dependencies=[Depends(agentum_webhook_guard(
                client=api_client,
                agent_id="ag-1",
                source="github",
                service_identity="github-webhook",
                action="webhook.github.push",
            ))],
        )
        async def _view():
            return {"ok": True}

        client = TestClient(app)
        r = client.post("/webhooks/github")
        self.assertEqual(r.status_code, 200)
        session.is_allowed.assert_called_with("webhook.github.push", "github")

    async def test_pool_reuses_session_across_requests(self):
        from fastapi.testclient import TestClient
        app, api_client, _ = self._app_with_webhook_guard(allowed=True)
        client = TestClient(app)
        for _ in range(3):
            r = client.post("/webhooks/github")
            self.assertEqual(r.status_code, 200)
        # Second + third requests reuse pooled session
        self.assertEqual(api_client.connect_existing.call_count, 1)


if __name__ == "__main__":
    unittest.main()
