"""Tests for the enhanced AgentumSession (Tasks 2.2.2 + 2.3.2)."""

import json
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, call, patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import AgentumClient, AgentumSession
from agentum_sdk.session import _decode_jwt_expiry

BASE = "http://localhost:8080"


# ── JWT helpers ───────────────────────────────────────────────────────────────

def _make_jwt(exp: int) -> str:
    """Build a minimal unsigned JWT with the given exp."""
    import base64
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    payload_bytes = json.dumps({"exp": exp}).encode()
    payload = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    return f"{header}.{payload}.fakesig"


FUTURE_JWT = _make_jwt(int(time.time()) + 3600)   # expires in 1 h
EXPIRED_JWT = _make_jwt(int(time.time()) - 3600)  # expired 1 h ago
NO_EXP_JWT = "header.e30K.sig"                    # payload = {}


def _near_expiry_jwt() -> str:
    """Fresh JWT that expires 30 s from *now*.

    Minted per call so the 30 s window is measured from test start, not
    module import. Without this, long test suites could drift past the 30 s
    mark before a test runs and silently change the threshold math.
    """
    return _make_jwt(int(time.time()) + 30)


def _mock_response(json_body, status=200):
    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.json.return_value = json_body
    r.text = json.dumps(json_body) if json_body else ""
    r.raise_for_status = MagicMock()
    return r


# ── _decode_jwt_expiry ────────────────────────────────────────────────────────

class TestDecodeJwtExpiry(unittest.TestCase):

    def test_decodes_future_exp(self):
        exp_ts = int(time.time()) + 3600
        jwt = _make_jwt(exp_ts)
        result = _decode_jwt_expiry(jwt)
        self.assertIsInstance(result, datetime)
        self.assertAlmostEqual(result.timestamp(), exp_ts, delta=1)
        self.assertIsNotNone(result.tzinfo)

    def test_decodes_past_exp(self):
        exp_ts = int(time.time()) - 3600
        jwt = _make_jwt(exp_ts)
        result = _decode_jwt_expiry(jwt)
        self.assertLess(result.timestamp(), time.time())

    def test_returns_max_for_missing_exp(self):
        result = _decode_jwt_expiry(NO_EXP_JWT)
        self.assertEqual(result, datetime.max.replace(tzinfo=timezone.utc))

    def test_returns_max_for_malformed_jwt(self):
        result = _decode_jwt_expiry("not.a.jwt.at.all.extra")
        # Should not raise; result should still be a datetime
        self.assertIsInstance(result, datetime)

    def test_returns_max_for_empty_string(self):
        result = _decode_jwt_expiry("")
        self.assertEqual(result, datetime.max.replace(tzinfo=timezone.utc))


# ── is_expired() ─────────────────────────────────────────────────────────────

class TestIsExpired(unittest.TestCase):

    def _make_session(self, jwt):
        c = AgentumClient(BASE)
        return AgentumSession(c, "ag-1", "s-1", jwt)

    def test_false_for_future_jwt(self):
        session = self._make_session(FUTURE_JWT)
        self.assertFalse(session.is_expired())

    def test_true_for_expired_jwt(self):
        session = self._make_session(EXPIRED_JWT)
        self.assertTrue(session.is_expired())

    def test_false_for_jwt_without_exp(self):
        session = self._make_session(NO_EXP_JWT)
        self.assertFalse(session.is_expired())

    def test_expires_at_is_datetime_with_timezone(self):
        session = self._make_session(FUTURE_JWT)
        self.assertIsInstance(session.expires_at, datetime)
        self.assertIsNotNone(session.expires_at.tzinfo)


# ── is_allowed() ─────────────────────────────────────────────────────────────

class TestIsAllowed(unittest.TestCase):

    def test_calls_client_with_session_agent_id(self):
        c = AgentumClient(BASE)
        session = AgentumSession(c, "ag-auto", "s-1", FUTURE_JWT)
        resp = _mock_response({"outcome": "Allow"})
        with patch.object(c._session, "post", return_value=resp) as mock_post:
            result = session.is_allowed("http.get", "https://api.example.com")
        self.assertTrue(result)
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["agent_id"], "ag-auto")
        self.assertEqual(body["action"], "http.get")
        self.assertEqual(body["resource"], "https://api.example.com")

    def test_returns_false_for_deny(self):
        c = AgentumClient(BASE)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        resp = _mock_response({"outcome": "Deny"})
        with patch.object(c._session, "post", return_value=resp):
            result = session.is_allowed("http.delete", "https://api.example.com")
        self.assertFalse(result)

    def test_does_not_require_passing_agent_id(self):
        """Verify the method signature accepts only action + resource."""
        c = AgentumClient(BASE)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        resp = _mock_response({"outcome": "Allow"})
        with patch.object(c._session, "post", return_value=resp):
            # This must compile + run without passing agent_id
            result = session.is_allowed("http.get", "https://api.example.com")
        self.assertTrue(result)


# ── ingest_audit_event() ──────────────────────────────────────────────────────

class TestIngestAuditEvent(unittest.TestCase):

    def test_auto_injects_agent_id_and_session_id(self):
        c = AgentumClient(BASE, disable_audit_buffer=True)
        session = AgentumSession(c, "ag-inject", "sess-inject", FUTURE_JWT)
        resp = _mock_response({})
        with patch.object(c._session, "post", return_value=resp) as mock_post:
            session.ingest_audit_event("tool_call")
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["agent_id"], "ag-inject")
        self.assertEqual(body["session_id"], "sess-inject")
        self.assertEqual(body["event_type"], "tool_call")

    def test_passes_optional_detail(self):
        c = AgentumClient(BASE, disable_audit_buffer=True)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        resp = _mock_response({})
        with patch.object(c._session, "post", return_value=resp) as mock_post:
            session.ingest_audit_event("llm_start", detail={"model": "gpt-4"})
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["detail"], {"model": "gpt-4"})

    def test_never_raises_on_network_error(self):
        c = AgentumClient(BASE, disable_audit_buffer=True)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with patch.object(c._session, "post", side_effect=RuntimeError("network down")):
            # Must not raise
            session.ingest_audit_event("tool_call")


# ── close() ───────────────────────────────────────────────────────────────────

class TestClose(unittest.TestCase):

    def test_calls_end_session(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-close", FUTURE_JWT)
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            session.close()
        called_url = mock_post.call_args[0][0]
        self.assertIn("sessions/sess-close/end", called_url)

    def test_clears_token_after_close(self):
        c = AgentumClient(BASE)
        c.set_token(FUTURE_JWT)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with patch.object(c._session, "post", return_value=end_resp):
            session.close()
        self.assertIsNone(c._token)
        self.assertNotIn("Authorization", c._session.headers)

    def test_is_idempotent(self):
        """Second close() must not fire another HTTP request."""
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            session.close()
            session.close()
        self.assertEqual(mock_post.call_count, 1)

    def test_concurrent_close_fires_end_session_exactly_once(self):
        """Concurrent close() calls from multiple threads must produce exactly
        one end_session network request (TOCTOU fix)."""
        import threading

        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "s-concurrent", FUTURE_JWT)
        call_count = []
        barrier = threading.Barrier(10)

        def _patched_post(url, *args, **kwargs):
            if "end" in url:
                call_count.append(1)
            return end_resp

        with patch.object(c._session, "post", side_effect=_patched_post):
            threads = [
                threading.Thread(target=lambda: (barrier.wait(), session.close()))
                for _ in range(10)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        self.assertEqual(
            sum(call_count),
            1,
            f"Expected exactly 1 end_session call, got {sum(call_count)} — TOCTOU race",
        )

    def test_clear_token_runs_even_when_end_session_raises(self):
        """clear_token() must be called even if end_session() raises (H-6 fix)."""
        c = AgentumClient(BASE)
        c.set_token(FUTURE_JWT)
        session = AgentumSession(c, "ag-1", "s-fail", FUTURE_JWT)

        def _raise(*args, **kwargs):
            raise ConnectionError("server down")

        with patch.object(c._session, "post", side_effect=_raise):
            with self.assertRaises(Exception):
                session.close()

        # Token must be cleared even though end_session raised.
        self.assertIsNone(c._token)
        self.assertNotIn("Authorization", c._session.headers)

    def test_context_manager_auto_closes(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-ctx", FUTURE_JWT)
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            with session:
                pass
        called_url = mock_post.call_args[0][0]
        self.assertIn("sessions/sess-ctx/end", called_url)

    def test_context_manager_closes_on_exception(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-err", FUTURE_JWT)
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            try:
                with session:
                    raise ValueError("agent error")
            except ValueError:
                pass
        called_url = mock_post.call_args[0][0]
        self.assertIn("sessions/sess-err/end", called_url)


# ── AgentumClient.connect_existing() ─────────────────────────────────────────

_SESS_PAYLOAD = {
    "session_id": "sess-existing",
    "agent_id": "ag-existing",
    "jwt": FUTURE_JWT,
    "started_at": "2024-01-01T00:00:00Z",
}


class TestConnectExisting(unittest.TestCase):

    def test_returns_agentum_session(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            session = c.connect_existing("ag-existing")
        self.assertIsInstance(session, AgentumSession)

    def test_session_has_correct_agent_id(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            session = c.connect_existing("ag-existing")
        self.assertEqual(session.agent_id, "ag-existing")

    def test_session_has_correct_session_id_and_jwt(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            session = c.connect_existing("ag-existing")
        self.assertEqual(session.session_id, "sess-existing")
        self.assertEqual(session.jwt, FUTURE_JWT)

    def test_does_not_mutate_outer_client_token(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            c.connect_existing("ag-existing")
        self.assertNotIn("Authorization", c._session.headers)

    def test_session_client_is_isolated(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            session = c.connect_existing("ag-existing")
        self.assertIsNot(session.client._session, c._session)

    def test_session_client_carries_jwt(self):
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp):
            session = c.connect_existing("ag-existing")
        self.assertEqual(
            session.client._session.headers.get("Authorization"),
            f"Bearer {FUTURE_JWT}",
        )

    def test_does_not_call_register_agent(self):
        """connect_existing must issue only one POST (startSession) when skip_policy_check=True."""
        c = AgentumClient(BASE, api_key="sk-key")
        resp = _mock_response(_SESS_PAYLOAD)
        with patch("requests.Session.post", return_value=resp) as mock_post:
            c.connect_existing("ag-existing", skip_policy_check=True)
        self.assertEqual(mock_post.call_count, 1)
        called_url = mock_post.call_args[0][0]
        self.assertIn("sessions", called_url)
        self.assertNotIn("agents", called_url)


# ── is_near_expiry() ──────────────────────────────────────────────────────────

class TestIsNearExpiry(unittest.TestCase):

    def _make_session(self, jwt, threshold=60):
        c = AgentumClient(BASE)
        return AgentumSession(c, "ag-1", "s-1", jwt,
                              refresh_threshold_seconds=threshold)

    def test_true_for_30s_jwt_with_60s_threshold(self):
        session = self._make_session(_near_expiry_jwt())
        self.assertTrue(session.is_near_expiry())

    def test_false_for_1h_jwt_with_60s_threshold(self):
        session = self._make_session(FUTURE_JWT)
        self.assertFalse(session.is_near_expiry())

    def test_respects_custom_threshold(self):
        # JWT expires in 30 s — with a 10 s threshold it should NOT be near-expiry
        session = self._make_session(_near_expiry_jwt(), threshold=10)
        self.assertFalse(session.is_near_expiry())

    def test_true_for_expired_jwt(self):
        session = self._make_session(EXPIRED_JWT)
        self.assertTrue(session.is_near_expiry())

    def test_false_for_no_exp_jwt(self):
        """JWT without exp claim is treated as never-expiring."""
        session = self._make_session(NO_EXP_JWT)
        self.assertFalse(session.is_near_expiry())


# ── refresh() ────────────────────────────────────────────────────────────────

REFRESHED_JWT = _make_jwt(int(time.time()) + 7200)  # fresh JWT valid for 2 h


class TestRefresh(unittest.TestCase):

    def _make_session(self, jwt=None, refresh_fn=None):
        if jwt is None:
            jwt = _near_expiry_jwt()
        c = AgentumClient(BASE)
        c.set_token(jwt)
        return AgentumSession(c, "ag-1", "s-1", jwt, refresh_fn=refresh_fn)

    def test_raises_without_refresh_fn(self):
        session = self._make_session()
        with self.assertRaises(RuntimeError, msg="no refresh_fn configured"):
            session.refresh()

    def test_updates_jwt_session_id_and_expires_at(self):
        new_jwt = REFRESHED_JWT
        new_sid = "s-refreshed"
        session = self._make_session(refresh_fn=lambda: (new_jwt, new_sid))
        session.refresh()
        self.assertEqual(session.jwt, new_jwt)
        self.assertEqual(session.session_id, new_sid)
        self.assertGreater(session.expires_at.timestamp(), time.time() + 3000)

    def test_updates_client_bearer_token(self):
        new_jwt = REFRESHED_JWT
        session = self._make_session(refresh_fn=lambda: (new_jwt, "s-new"))
        session.refresh()
        self.assertEqual(
            session.client._session.headers.get("Authorization"),
            f"Bearer {new_jwt}",
        )

    def test_double_check_skips_second_refresh(self):
        """After a successful refresh the JWT is no longer near-expiry;
        a second call inside a locked section must be a no-op."""
        call_count = {"n": 0}

        def refresh_fn():
            call_count["n"] += 1
            return REFRESHED_JWT, "s-new"

        session = self._make_session(refresh_fn=refresh_fn)
        session.refresh()
        # JWT is now REFRESHED_JWT (1 h away) — second call must not fire
        session.refresh()
        self.assertEqual(call_count["n"], 1)

    def test_thread_safety_coalesces_concurrent_refreshes(self):
        """Concurrent refresh() calls must result in exactly one network call."""
        call_count = {"n": 0}
        barrier = threading.Barrier(5)

        def refresh_fn():
            call_count["n"] += 1
            return REFRESHED_JWT, "s-concurrent"

        session = self._make_session(refresh_fn=refresh_fn)

        def worker():
            barrier.wait()  # all threads start simultaneously
            session.refresh()

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(call_count["n"], 1)


# ── auto-refresh in is_allowed() and ingest_audit_event() ────────────────────

class TestAutoRefresh(unittest.TestCase):

    def _make_session(self, jwt, refresh_fn=None):
        c = AgentumClient(BASE, disable_audit_buffer=True)
        return AgentumSession(c, "ag-1", "s-1", jwt, refresh_fn=refresh_fn)

    def test_is_allowed_triggers_refresh_when_near_expiry(self):
        refreshed = {"called": False}

        def refresh_fn():
            refreshed["called"] = True
            return REFRESHED_JWT, "s-new"

        session = self._make_session(_near_expiry_jwt(), refresh_fn=refresh_fn)
        resp = _mock_response({"outcome": "Allow"})
        with patch.object(session.client._session, "post", return_value=resp):
            session.is_allowed("http.get", "https://api.example.com")
        self.assertTrue(refreshed["called"])

    def test_is_allowed_does_not_refresh_when_not_near_expiry(self):
        refreshed = {"called": False}

        def refresh_fn():
            refreshed["called"] = True
            return REFRESHED_JWT, "s-new"

        session = self._make_session(FUTURE_JWT, refresh_fn=refresh_fn)
        resp = _mock_response({"outcome": "Allow"})
        with patch.object(session.client._session, "post", return_value=resp):
            session.is_allowed("http.get", "https://api.example.com")
        self.assertFalse(refreshed["called"])

    def test_ingest_audit_event_triggers_refresh_when_near_expiry(self):
        refreshed = {"called": False}

        def refresh_fn():
            refreshed["called"] = True
            return REFRESHED_JWT, "s-new"

        session = self._make_session(_near_expiry_jwt(), refresh_fn=refresh_fn)
        resp = _mock_response({})
        with patch.object(session.client._session, "post", return_value=resp):
            session.ingest_audit_event("tool_call")
        self.assertTrue(refreshed["called"])

    def test_ingest_audit_event_never_raises_even_if_refresh_fails(self):
        def bad_refresh_fn():
            raise RuntimeError("network down")

        session = self._make_session(_near_expiry_jwt(), refresh_fn=bad_refresh_fn)
        resp = _mock_response({})
        with patch.object(session.client._session, "post", return_value=resp):
            # Must not raise despite refresh failure
            session.ingest_audit_event("tool_call")

    def test_ingest_audit_event_still_sends_after_refresh_failure(self):
        def bad_refresh_fn():
            raise RuntimeError("refresh down")

        session = self._make_session(_near_expiry_jwt(), refresh_fn=bad_refresh_fn)
        resp = _mock_response({})
        with patch.object(session.client._session, "post", return_value=resp) as mock_post:
            session.ingest_audit_event("tool_call")
        # The audit POST must still have been made
        self.assertTrue(mock_post.called)


# ── request_approval() — Sprint 1.5.6 ────────────────────────────────────────


class TestRequestApproval(unittest.TestCase):
    """Cover the agent-facing HITL helper. Mocks the underlying client
    methods rather than the HTTP transport so the test focuses on the
    polling loop semantics, not the request shape (which is exercised by
    the server-side integration tests)."""

    def _patched_client(self, create_resp, poll_responses):
        c = AgentumClient(BASE)
        # patch.object the helpers — sequence of poll responses returned
        # one-per-call.
        poll_iter = iter(poll_responses)
        c.create_hitl_agent_request = MagicMock(return_value=create_resp)
        c.get_hitl_agent_request = MagicMock(side_effect=lambda _: next(poll_iter))
        return c

    def test_resolves_on_approval(self):
        c = self._patched_client(
            {"request_id": "req-1", "status": "pending"},
            [
                {
                    "request_id": "req-1",
                    "agent_id": "ag-1",
                    "status": "approved",
                    "decided_by": ["op@example.com"],
                    "reason": "ok",
                },
            ],
        )
        sess = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        result = sess.request_approval(
            action="http.post",
            resource="api.example.com",
            timeout=5.0,
            poll_interval=0.25,
        )
        self.assertEqual(result.status, "approved")
        self.assertEqual(result.decided_by, ["op@example.com"])
        self.assertEqual(result.reason, "ok")
        self.assertEqual(result.request_id, "req-1")

    def test_raises_denied_error_with_reason(self):
        from agentum_sdk import AgentumHitlDeniedError
        c = self._patched_client(
            {"request_id": "req-2", "status": "pending"},
            [
                {
                    "request_id": "req-2",
                    "agent_id": "ag-1",
                    "status": "denied",
                    "decided_by": ["admin@example.com"],
                    "reason": "too risky",
                },
            ],
        )
        sess = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with self.assertRaises(AgentumHitlDeniedError) as ctx:
            sess.request_approval(
                action="http.delete",
                resource="prod-db",
                timeout=5.0,
                poll_interval=0.25,
            )
        self.assertEqual(ctx.exception.request_id, "req-2")
        self.assertEqual(ctx.exception.decided_by, ["admin@example.com"])
        self.assertEqual(ctx.exception.reason, "too risky")

    def test_raises_timeout_error_when_deadline_elapses(self):
        from agentum_sdk import AgentumHitlTimeoutError
        pending = {
            "request_id": "req-3",
            "agent_id": "ag-1",
            "status": "pending",
            "decided_by": [],
            "reason": None,
        }
        c = self._patched_client(
            {"request_id": "req-3", "status": "pending"},
            [pending] * 50,
        )
        sess = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with self.assertRaises(AgentumHitlTimeoutError):
            sess.request_approval(
                action="http.post",
                resource="api.example.com",
                timeout=0.6,
                poll_interval=0.25,
            )

    def test_validates_inputs(self):
        from agentum_sdk.errors import AgentumError
        c = AgentumClient(BASE)
        sess = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        with self.assertRaises(AgentumError):
            sess.request_approval(action="", resource="x")
        with self.assertRaises(AgentumError):
            sess.request_approval(action="x", resource="")

    def test_forwards_reason_and_required_approvals(self):
        c = self._patched_client(
            {"request_id": "req-4", "status": "pending"},
            [
                {
                    "request_id": "req-4",
                    "agent_id": "ag-1",
                    "status": "approved",
                    "decided_by": ["op@example.com"],
                    "reason": None,
                },
            ],
        )
        sess = AgentumSession(c, "ag-1", "s-1", FUTURE_JWT)
        sess.request_approval(
            action="http.post",
            resource="api.example.com",
            reason="Agent wants to merge PR #42",
            required_approvals=2,
            timeout=5.0,
            poll_interval=0.25,
        )
        kwargs = c.create_hitl_agent_request.call_args.kwargs
        self.assertEqual(kwargs["action"], "http.post")
        self.assertEqual(kwargs["resource"], "api.example.com")
        self.assertEqual(kwargs["reason"], "Agent wants to merge PR #42")
        self.assertEqual(kwargs["required_approvals"], 2)
        # 5s timeout → server_timeout = max(10, 5+5) = 10
        self.assertEqual(kwargs["timeout_seconds"], 10)


if __name__ == "__main__":
    unittest.main()
