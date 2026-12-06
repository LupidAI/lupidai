"""End-to-end tests for agentum_sdk.frameworks.django.

Configures a minimal in-process Django settings module, exercises the
AgentumMiddleware + agentum_guard decorator through Django's test client,
covers the fail-mode matrix (closed/open/cached), and verifies decision cache
short-circuits the network on repeat calls.
"""

from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ---------------------------------------------------------------------------
# Boot Django before any framework module import.
# ---------------------------------------------------------------------------

import django  # noqa: E402
from django.conf import settings as django_settings  # noqa: E402

if not django_settings.configured:
    django_settings.configure(
        DEBUG=False,
        ALLOWED_HOSTS=["*"],
        SECRET_KEY="test-only",
        ROOT_URLCONF=__name__,
        MIDDLEWARE=["agentum_sdk.frameworks.django.AgentumMiddleware"],
        DATABASES={},
        INSTALLED_APPS=[],
        AGENTUM={},  # overridden per-test via django_settings.AGENTUM = {...}
    )
    django.setup()

from django.http import JsonResponse  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.urls import path  # noqa: E402

from agentum_sdk.client import AgentumClient  # noqa: E402
from agentum_sdk.frameworks.django import AgentumMiddleware, agentum_guard  # noqa: E402
from agentum_sdk.session import AgentumSession  # noqa: E402


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _make_session(agent_id="ag-1", session_id="sess-1"):
    s = MagicMock(spec=AgentumSession)
    s.agent_id = agent_id
    s.session_id = session_id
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


# The test routes used by the URLConf below. We have to register them at module
# scope because ROOT_URLCONF = __name__.

@agentum_guard("http.get", "api.example.com")
def guarded_view(request):
    return JsonResponse({"ok": True})


def unguarded_view(request):
    return JsonResponse({"ok": True})


urlpatterns = [
    path("guarded", guarded_view),
    path("plain", unguarded_view),
]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class _BaseDjangoMiddlewareTest(unittest.TestCase):
    """Builds middleware + request factory with a controllable API client."""

    def _configure(
        self,
        *,
        outcome="Allow",
        raises=None,
        fail_mode="closed",
        decision_cache=None,
        user_from_request=None,
    ):
        api, session = _make_api_client(outcome=outcome, raises=raises)
        django_settings.AGENTUM = {
            "client": api,
            "resolve_agent": lambda req: {"agent_id": "ag-1"},
            "user_from_request": user_from_request
            or (lambda req: {"id": "alice", "email": "alice@corp"}),
            "mode": "observe",
            "fail_mode": fail_mode,
            "decision_cache": decision_cache,
            "circuit_breaker": {"enabled": False},
            "health_check": {"enabled": False},
        }
        # Instantiate the middleware directly with a get_response stub.
        mw = AgentumMiddleware(get_response=lambda req: guarded_view(req))
        return api, session, mw

    def _run(self, mw, path="/guarded"):
        factory = RequestFactory()
        req = factory.get(path)
        return mw(req)


class TestDjangoAllow(_BaseDjangoMiddlewareTest):
    def test_allow_returns_200(self):
        api, _, mw = self._configure(outcome="Allow")
        resp = self._run(mw)
        self.assertEqual(resp.status_code, 200)
        api.simulate_policy.assert_called_once()


class TestDjangoDeny(_BaseDjangoMiddlewareTest):
    def test_deny_returns_403(self):
        _, _, mw = self._configure(outcome="Deny")
        resp = self._run(mw)
        self.assertEqual(resp.status_code, 403)


class TestDjangoFailClosed(_BaseDjangoMiddlewareTest):
    def test_network_error_denies(self):
        _, _, mw = self._configure(raises=RuntimeError("down"), fail_mode="closed")
        resp = self._run(mw)
        self.assertEqual(resp.status_code, 403)


class TestDjangoFailOpen(_BaseDjangoMiddlewareTest):
    def test_network_error_allows(self):
        _, _, mw = self._configure(raises=RuntimeError("down"), fail_mode="open")
        resp = self._run(mw)
        self.assertEqual(resp.status_code, 200)


class TestDjangoDecisionCache(_BaseDjangoMiddlewareTest):
    def test_second_call_hits_cache(self):
        api, _, mw = self._configure(
            outcome="Allow",
            decision_cache={"max_size": 10, "ttl_ms": 60_000},
        )
        # First request: network call happens.
        self._run(mw)
        # Second request: identical cedar key ⇒ cache hit.
        self._run(mw)
        self.assertEqual(api.simulate_policy.call_count, 1)


class TestDjangoUnauth(_BaseDjangoMiddlewareTest):
    def test_unauth_user_returns_401(self):
        _, _, mw = self._configure(user_from_request=lambda req: None)
        resp = self._run(mw)
        self.assertEqual(resp.status_code, 401)


class TestDjangoMiddlewareMissing(unittest.TestCase):
    def test_direct_view_call_without_middleware_returns_500(self):
        factory = RequestFactory()
        req = factory.get("/guarded")
        # No agentum attribute on req.
        resp = guarded_view(req)
        self.assertEqual(resp.status_code, 500)
        import json
        body = json.loads(resp.content)
        self.assertEqual(body["error"], "agentum_middleware_missing")


class TestDjangoConfigValidation(unittest.TestCase):
    def test_missing_client_raises(self):
        django_settings.AGENTUM = {}
        with self.assertRaises(RuntimeError):
            AgentumMiddleware(get_response=lambda r: None)

    def test_missing_resolve_agent_raises(self):
        django_settings.AGENTUM = {"client": MagicMock()}
        with self.assertRaises(RuntimeError):
            AgentumMiddleware(get_response=lambda r: None)


class TestDjangoContextExtra(unittest.TestCase):
    """Verify that context_extra flows into simulate_policy kwargs."""

    def test_context_extra_forwarded(self):
        api, session = _make_api_client(outcome="Allow")
        django_settings.AGENTUM = {
            "client": api,
            "resolve_agent": lambda req: {"agent_id": "ag-1"},
            "user_from_request": lambda req: {"id": "u1"},
            "mode": "observe",
            "circuit_breaker": {"enabled": False},
            "health_check": {"enabled": False},
        }

        @agentum_guard(
            "http.get", "api.example.com",
            context_extra=lambda req: {"request_data": {"amount": 500}},
        )
        def _view(request):
            return JsonResponse({"ok": True})

        mw = AgentumMiddleware(get_response=lambda r: _view(r))
        factory = RequestFactory()
        req = factory.get("/x")
        mw(req)

        call = api.simulate_policy.call_args
        self.assertEqual(
            call.kwargs["context"]["request_data"], {"amount": 500}
        )
        self.assertEqual(call.kwargs["user"]["id"], "u1")


if __name__ == "__main__":
    unittest.main()
