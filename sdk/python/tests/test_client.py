"""Unit tests for AgentumClient — uses only stdlib unittest + unittest.mock."""

import json
import time
import unittest
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import (
    AgentumClient,
    AgentumSession,
    Agent,
    Alert,
    AuditEvent,
    CredentialLease,
    HealthResponse,
    HitlRequest,
    McpServer,
    McpSession,
    Policy,
    PolicySimulateResponse,
    RegisterAgentResponse,
    Session,
    ShadowAgent,
    DelegationResponse,
    ComplianceReport,
)


BASE = "http://localhost:8080"


def _mock_response(json_body, status=200):
    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.json.return_value = json_body
    r.text = json.dumps(json_body)
    r.raise_for_status = MagicMock()
    return r


def _error_response(status):
    r = _mock_response({"error": "boom"}, status=status)
    r.raise_for_status.side_effect = Exception(f"http {status}")
    return r


class TestAgentumClient(unittest.TestCase):
    """Existing behaviour tests — run in raw=True mode so dict-access assertions hold."""

    def setUp(self):
        self.client = AgentumClient(BASE, timeout=5, raw=True)

    def _patch_post(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "post", return_value=resp)

    def _patch_get(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "get", return_value=resp)

    def _patch_delete(self, status=204):
        resp = _mock_response({}, status)
        return patch.object(self.client._session, "delete", return_value=resp)

    def _patch_put(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "put", return_value=resp)

    # ------------------------------------------------------------------
    # Existing tests (must continue to pass)
    # ------------------------------------------------------------------

    def test_register_agent(self):
        payload = {"agent_id": "a-1", "name": "test-bot", "status": "active",
                   "public_key_pem": "---PEM---", "session_jwt": "jwt.tok.en"}
        with self._patch_post(payload):
            result = self.client.register_agent("test-bot", "owner@example.com", "testing")
        self.assertEqual(result["agent_id"], "a-1")
        self.assertEqual(result["session_jwt"], "jwt.tok.en")

    def test_simulate_policy_allow(self):
        with self._patch_post({"outcome": "Allow", "rule_id": "r1", "reason": None}):
            result = self.client.simulate_policy("a-1", "http.get", "https://api.example.com")
        self.assertEqual(result["outcome"], "Allow")

    def test_is_allowed_true(self):
        with self._patch_post({"outcome": "Allow"}):
            self.assertTrue(self.client.is_allowed("a-1", "http.get", "https://api.example.com"))

    def test_is_allowed_false(self):
        with self._patch_post({"outcome": "Deny"}):
            self.assertFalse(self.client.is_allowed("a-1", "http.delete", "https://api.example.com"))

    def test_start_session(self):
        payload = {"session_id": "s-1", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload):
            sess = self.client.start_session("a-1")
        self.assertEqual(sess["session_id"], "s-1")

    def test_start_session_forwards_trusted_user(self):
        """User binding with {id, email} forwards as `user` (trusted mode)."""
        payload = {"session_id": "s-u", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            self.client.start_session(
                "a-1",
                user={"id": "u1", "email": "u@corp.example", "attributes": {"role": "admin"}},
            )
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["agent_id"], "a-1")
        self.assertEqual(body["user"], {"id": "u1", "email": "u@corp.example", "attributes": {"role": "admin"}})
        self.assertNotIn("user_token", body)

    def test_start_session_forwards_verified_token(self):
        """User binding with {token} forwards as `user_token` (verified mode)."""
        payload = {"session_id": "s-v", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            self.client.start_session("a-1", user={"token": "eyJ.verified.jwt"})
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["user_token"], "eyJ.verified.jwt")
        self.assertNotIn("user", body)

    def test_start_session_no_user_omits_both_keys(self):
        payload = {"session_id": "s", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            self.client.start_session("a-1")
        body = mock_post.call_args.kwargs["json"]
        self.assertNotIn("user", body)
        self.assertNotIn("user_token", body)
        self.assertNotIn("service", body)

    def test_start_session_forwards_service_identity(self):
        """User binding with {service, source} forwards as `service` + `service_source`."""
        payload = {"session_id": "s-svc", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            self.client.start_session(
                "a-1",
                user={"service": "github-webhook", "source": "github.com/acme/repo"},
            )
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["service"], "github-webhook")
        self.assertEqual(body["service_source"], "github.com/acme/repo")
        self.assertNotIn("user", body)
        self.assertNotIn("user_token", body)

    def test_start_session_service_only_omits_source(self):
        payload = {"session_id": "s-svc2", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            self.client.start_session("a-1", user={"service": "cron-nightly"})
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["service"], "cron-nightly")
        self.assertNotIn("service_source", body)

    def test_start_session_both_forms_warns_and_prefers_token(self):
        """Ambiguous `user` dict with both token and id/email should warn and
        forward as verified (matches backend resolution rule)."""
        import warnings as _warnings
        payload = {"session_id": "s", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload) as mock_post:
            with _warnings.catch_warnings(record=True) as captured:
                _warnings.simplefilter("always")
                self.client.start_session(
                    "a-1", user={"id": "u", "email": "e@x", "token": "tt"}
                )
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["user_token"], "tt")
        self.assertNotIn("user", body)
        self.assertTrue(any("both `token` and id/email" in str(w.message) for w in captured))

    def test_end_session_does_not_raise(self):
        with self._patch_post({}, status=204) as mock_post:
            self.client.end_session("s-1")
        self.assertIn("sessions/s-1/end", mock_post.call_args[0][0])

    def test_set_token_adds_auth_header(self):
        self.client.set_token("my-jwt")
        self.assertEqual(self.client._session.headers.get("Authorization"), "Bearer my-jwt")

    def test_clear_token_removes_header(self):
        self.client.set_token("tok")
        self.client.clear_token()
        self.assertNotIn("Authorization", self.client._session.headers)

    def test_health(self):
        with self._patch_get({"status": "ok"}):
            h = self.client.health()
        self.assertEqual(h["status"], "ok")

    def test_issue_credential(self):
        payload = {"lease_id": "l-1", "value": "s3cr3t", "expires_at": "2024-01-01T01:00:00Z"}
        with self._patch_post(payload):
            result = self.client.issue_credential("a-1", "stripe")
        self.assertEqual(result["lease_id"], "l-1")

    # ------------------------------------------------------------------
    # Bug-fix: revoke_credential now uses DELETE /vault/leases/:id
    # ------------------------------------------------------------------

    def test_revoke_credential_uses_delete(self):
        """revoke_credential must call DELETE, not POST."""
        with self._patch_delete() as mock_del:
            self.client.revoke_credential("lease-99")
        mock_del.assert_called_once()
        called_url = mock_del.call_args[0][0]
        self.assertIn("vault/leases/lease-99", called_url)

    def test_revoke_credential_does_not_call_post(self):
        with self._patch_delete():
            with patch.object(self.client._session, "post") as mock_post:
                self.client.revoke_credential("lease-99")
        mock_post.assert_not_called()

    # ------------------------------------------------------------------
    # Agent management — new methods
    # ------------------------------------------------------------------

    def test_update_agent(self):
        payload = {"agent_id": "a-1", "purpose": "new purpose", "status": "active"}
        with self._patch_put(payload) as mock_put:
            result = self.client.update_agent("a-1", purpose="new purpose")
        self.assertEqual(result["purpose"], "new purpose")
        called_url = mock_put.call_args[0][0]
        self.assertIn("agents/a-1", called_url)

    def test_update_agent_passes_kwargs_as_body(self):
        with self._patch_put({"agent_id": "a-1"}) as mock_put:
            self.client.update_agent("a-1", status="inactive", name="renamed")
        _, call_kwargs = mock_put.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body.get("status"), "inactive")
        self.assertEqual(body.get("name"), "renamed")

    # ------------------------------------------------------------------
    # Session management — list_sessions
    # ------------------------------------------------------------------

    def test_list_sessions_returns_list_response(self):
        payload = [{"session_id": "s-1"}, {"session_id": "s-2"}]
        with self._patch_get(payload):
            result = self.client.list_sessions()
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["session_id"], "s-1")

    def test_list_sessions_unwraps_dict_response(self):
        payload = {"sessions": [{"session_id": "s-3"}]}
        with self._patch_get(payload):
            result = self.client.list_sessions()
        self.assertEqual(result[0]["session_id"], "s-3")

    def test_list_sessions_with_limit(self):
        with self._patch_get([]) as mock_get:
            self.client.list_sessions(limit=5)
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params"), {"limit": 5})

    def test_get_session(self):
        payload = {"session_id": "s-1", "agent_id": "a-1"}
        with self._patch_get(payload) as mock_get:
            result = self.client.get_session("s-1")
        self.assertEqual(result["session_id"], "s-1")
        self.assertIn("sessions/s-1", mock_get.call_args[0][0])

    # ------------------------------------------------------------------
    # Audit — ingest_audit_event
    # ------------------------------------------------------------------

    def test_ingest_audit_event_calls_post(self):
        # Synchronous path asserts on the POST body directly.
        sync_client = AgentumClient(BASE, timeout=5, raw=True, disable_audit_buffer=True)
        with patch.object(sync_client._session, "post", return_value=_mock_response({})) as mock_post:
            sync_client.ingest_audit_event("a-1", "s-1", "tool_call", {"tool": "search"})
        mock_post.assert_called_once()
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["agent_id"], "a-1")
        self.assertEqual(body["event_type"], "tool_call")

    def test_ingest_audit_event_is_fire_and_forget(self):
        """ingest_audit_event must not raise on network error."""
        sync_client = AgentumClient(BASE, timeout=5, raw=True, disable_audit_buffer=True)
        with patch.object(sync_client._session, "post", side_effect=RuntimeError("down")):
            # Should not raise
            sync_client.ingest_audit_event("a-1", "s-1", "tool_call")

    def test_ingest_audit_event_detail_defaults_to_empty_dict(self):
        sync_client = AgentumClient(BASE, timeout=5, raw=True, disable_audit_buffer=True)
        with patch.object(sync_client._session, "post", return_value=_mock_response({})) as mock_post:
            sync_client.ingest_audit_event("a-1", "s-1", "heartbeat")
        _, call_kwargs = mock_post.call_args
        self.assertEqual(call_kwargs["json"]["detail"], {})

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def test_list_alerts_returns_list(self):
        payload = [{"alert_id": "al-1"}, {"alert_id": "al-2"}]
        with self._patch_get(payload):
            result = self.client.list_alerts()
        self.assertEqual(len(result), 2)

    def test_list_alerts_unwraps_dict_response(self):
        with self._patch_get({"alerts": [{"alert_id": "al-3"}]}):
            result = self.client.list_alerts()
        self.assertEqual(result[0]["alert_id"], "al-3")

    def test_list_alerts_with_limit(self):
        with self._patch_get([]) as mock_get:
            self.client.list_alerts(limit=10)
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params"), {"limit": 10})

    def test_ack_alert(self):
        payload = {"alert_id": "al-1", "acked": True}
        with self._patch_post(payload) as mock_post:
            result = self.client.ack_alert("al-1", acked_by="admin@example.com")
        self.assertTrue(result["acked"])
        called_url = mock_post.call_args[0][0]
        self.assertIn("alerts/al-1/ack", called_url)

    def test_ack_alert_without_acked_by(self):
        with self._patch_post({"alert_id": "al-1"}) as mock_post:
            self.client.ack_alert("al-1")
        _, call_kwargs = mock_post.call_args
        self.assertNotIn("acked_by", call_kwargs.get("json", {}))

    # ------------------------------------------------------------------
    # Shadow agents
    # ------------------------------------------------------------------

    def test_list_shadow_agents_returns_list(self):
        payload = [{"shadow_id": "sh-1"}]
        with self._patch_get(payload):
            result = self.client.list_shadow_agents()
        self.assertEqual(result[0]["shadow_id"], "sh-1")

    def test_list_shadow_agents_unwraps_dict(self):
        with self._patch_get({"shadow_agents": [{"shadow_id": "sh-2"}]}):
            result = self.client.list_shadow_agents()
        self.assertEqual(result[0]["shadow_id"], "sh-2")

    def test_promote_shadow_agent(self):
        payload = {"agent_id": "a-99", "name": "promoted-agent"}
        with self._patch_post(payload) as mock_post:
            result = self.client.promote_shadow_agent("sh-1")
        self.assertEqual(result["agent_id"], "a-99")
        called_url = mock_post.call_args[0][0]
        self.assertIn("shadow/sh-1/promote", called_url)
        # No kwargs supplied → no JSON body sent (back-compat).
        self.assertIsNone(mock_post.call_args.kwargs.get("json"))

    def test_promote_shadow_agent_forwards_body(self):
        """Parity with TypeScript ``promoteShadowAgent(id, req: RegisterAgentRequest)``.

        When promotion metadata is supplied, the client must POST a body
        matching the register-agent request shape (``name``, ``owner_email``,
        ``purpose``, etc.). Fields left as ``None`` must be omitted from the
        body so the server can apply its own defaults.
        """
        payload = {"agent_id": "a-77", "name": "my-bot"}
        with self._patch_post(payload) as mock_post:
            result = self.client.promote_shadow_agent(
                "sh-9",
                name="my-bot",
                owner_email="owner@example.com",
                purpose="promote it",
                framework="langchain",
                declared_tools=["http.get"],
                data_classes=["pii.email"],
                trust_level="medium",
            )
        self.assertEqual(result["agent_id"], "a-77")
        body = mock_post.call_args.kwargs["json"]
        self.assertEqual(body["name"], "my-bot")
        self.assertEqual(body["owner_email"], "owner@example.com")
        self.assertEqual(body["purpose"], "promote it")
        self.assertEqual(body["framework"], "langchain")
        self.assertEqual(body["declared_tools"], ["http.get"])
        self.assertEqual(body["data_classes"], ["pii.email"])
        self.assertEqual(body["trust_level"], "medium")
        # owner_team was not supplied → must not appear in the body.
        self.assertNotIn("owner_team", body)

    # ------------------------------------------------------------------
    # MCP
    # ------------------------------------------------------------------

    def test_list_mcp_servers(self):
        payload = [{"server_id": "mcp-1"}]
        with self._patch_get(payload):
            result = self.client.list_mcp_servers()
        self.assertEqual(result[0]["server_id"], "mcp-1")

    def test_list_mcp_servers_unwraps_dict(self):
        with self._patch_get({"servers": [{"server_id": "mcp-2"}]}):
            result = self.client.list_mcp_servers()
        self.assertEqual(result[0]["server_id"], "mcp-2")

    def test_get_mcp_server(self):
        payload = {"server_id": "mcp-1", "name": "stripe-mcp"}
        with self._patch_get(payload) as mock_get:
            result = self.client.get_mcp_server("mcp-1")
        self.assertEqual(result["server_id"], "mcp-1")
        called_url = mock_get.call_args[0][0]
        self.assertIn("mcp/servers/mcp-1", called_url)

    def test_list_mcp_sessions(self):
        payload = [{"session_id": "ms-1"}]
        with self._patch_get(payload):
            result = self.client.list_mcp_sessions()
        self.assertEqual(result[0]["session_id"], "ms-1")

    def test_list_mcp_sessions_unwraps_dict(self):
        with self._patch_get({"sessions": [{"session_id": "ms-2"}]}):
            result = self.client.list_mcp_sessions()
        self.assertEqual(result[0]["session_id"], "ms-2")

    # ------------------------------------------------------------------
    # HITL — correct routes (no POST /hitl/request)
    # ------------------------------------------------------------------

    def test_list_hitl_requests(self):
        payload = [{"request_id": "h-1", "status": "pending"}]
        with self._patch_get(payload) as mock_get:
            result = self.client.list_hitl_requests()
        self.assertEqual(result[0]["request_id"], "h-1")
        called_url = mock_get.call_args[0][0]
        self.assertIn("hitl/requests", called_url)

    def test_list_hitl_requests_unwraps_dict(self):
        with self._patch_get({"requests": [{"request_id": "h-2"}]}):
            result = self.client.list_hitl_requests()
        self.assertEqual(result[0]["request_id"], "h-2")

    def test_get_hitl_request(self):
        payload = {"request_id": "h-1", "status": "pending", "agent_id": "a-1"}
        with self._patch_get(payload) as mock_get:
            result = self.client.get_hitl_request("h-1")
        self.assertEqual(result["request_id"], "h-1")
        called_url = mock_get.call_args[0][0]
        self.assertIn("hitl/requests/h-1", called_url)

    def test_decide_hitl_request_approve(self):
        payload = {"request_id": "h-1", "status": "approved"}
        with self._patch_post(payload) as mock_post:
            result = self.client.decide_hitl_request("h-1", "approve")
        self.assertEqual(result["status"], "approved")
        called_url = mock_post.call_args[0][0]
        self.assertIn("hitl/requests/h-1/decide", called_url)

    def test_decide_hitl_request_with_reason(self):
        with self._patch_post({"request_id": "h-1"}) as mock_post:
            self.client.decide_hitl_request("h-1", "deny", reason="Policy violation")
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["decision"], "deny")
        self.assertEqual(body["reason"], "Policy violation")

    def test_decide_hitl_request_without_reason_omits_key(self):
        with self._patch_post({"request_id": "h-1"}) as mock_post:
            self.client.decide_hitl_request("h-1", "approve")
        _, call_kwargs = mock_post.call_args
        self.assertNotIn("reason", call_kwargs.get("json", {}))

    # ------------------------------------------------------------------
    # Delegation — correct routes (no POST /delegation/issue)
    # ------------------------------------------------------------------

    def test_issue_delegation(self):
        payload = {"token": "signed.jwt.here", "agent_id": "a-1", "delegate_id": "a-2"}
        with self._patch_post(payload) as mock_post:
            result = self.client.issue_delegation("a-1", "a-2", "tool:search")
        self.assertEqual(result["token"], "signed.jwt.here")
        called_url = mock_post.call_args[0][0]
        self.assertIn("agents/a-1/delegate", called_url)

    def test_issue_delegation_body_fields(self):
        with self._patch_post({}) as mock_post:
            self.client.issue_delegation("a-1", "a-2", "http.get")
        _, call_kwargs = mock_post.call_args
        body = call_kwargs.get("json", {})
        self.assertEqual(body["delegate_id"], "a-2")
        self.assertEqual(body["scope"], "http.get")

    def test_verify_delegation(self):
        payload = {"valid": True, "claims": {"agent_id": "a-1", "scope": "tool:search"}}
        with self._patch_get(payload) as mock_get:
            result = self.client.verify_delegation("a-1", "signed.jwt.here")
        self.assertTrue(result["valid"])
        called_url = mock_get.call_args[0][0]
        self.assertIn("agents/a-1/delegate/verify", called_url)

    def test_verify_delegation_passes_token_as_param(self):
        with self._patch_get({"valid": False}) as mock_get:
            self.client.verify_delegation("a-1", "my-token")
        _, call_kwargs = mock_get.call_args
        params = call_kwargs.get("params", {})
        self.assertEqual(params.get("token"), "my-token")

    # ------------------------------------------------------------------
    # Compliance
    # ------------------------------------------------------------------

    def test_list_compliance_report_returns_list(self):
        payload = [{"agent_id": "a-1", "compliant": True}]
        with self._patch_get(payload):
            result = self.client.list_compliance_report()
        self.assertEqual(result[0]["agent_id"], "a-1")

    def test_list_compliance_report_unwraps_dict(self):
        with self._patch_get({"report": [{"agent_id": "a-2", "compliant": False}]}):
            result = self.client.list_compliance_report()
        self.assertEqual(result[0]["agent_id"], "a-2")

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------

    def test_list_policies_returns_list(self):
        payload = [{"policy_id": "p-1", "effect": "Allow"}]
        with self._patch_get(payload):
            result = self.client.list_policies()
        self.assertEqual(result[0]["policy_id"], "p-1")

    def test_list_policies_unwraps_dict(self):
        with self._patch_get({"policies": [{"policy_id": "p-2"}]}):
            result = self.client.list_policies()
        self.assertEqual(result[0]["policy_id"], "p-2")

    # ------------------------------------------------------------------
    # Policy proposals (Sprint 2.1.5)
    # ------------------------------------------------------------------

    def test_propose_policy_cedar_source(self):
        payload = {
            "proposal_id": "p1",
            "tenant_id": "t1",
            "agent_id": "a1",
            "proposed_by": "dev@example.com",
            "proposed_at": "2026-04-19T12:00:00Z",
            "status": "pending",
            "author_mode": "manual",
        }
        with self._patch_post(payload) as mock_post:
            result = self.client.propose_policy(
                "a1",
                cedar_source="permit(principal, action, resource);",
                note="tighten scope",
            )
        self.assertEqual(result["status"], "pending")
        self.assertEqual(result["author_mode"], "manual")
        _, kwargs = mock_post.call_args
        self.assertEqual(kwargs["json"]["agent_id"], "a1")
        self.assertIn("permit", kwargs["json"]["cedar_source"])
        self.assertEqual(kwargs["json"]["note"], "tighten scope")

    def test_propose_policy_declarative_spec(self):
        payload = {
            "proposal_id": "p1",
            "tenant_id": "t1",
            "agent_id": "a1",
            "proposed_by": "dev@example.com",
            "proposed_at": "2026-04-19T12:00:00Z",
            "status": "pending",
            "author_mode": "declarative",
        }
        with self._patch_post(payload) as mock_post:
            self.client.propose_policy(
                "a1",
                declarative_spec={"agent_id": "a1", "rules": []},
            )
        _, kwargs = mock_post.call_args
        self.assertEqual(
            kwargs["json"]["declarative_spec"],
            {"agent_id": "a1", "rules": []},
        )
        self.assertNotIn("cedar_source", kwargs["json"])

    def test_propose_policy_rejects_both(self):
        with self.assertRaises(ValueError):
            self.client.propose_policy(
                "a1",
                cedar_source="permit(principal, action, resource);",
                declarative_spec={"agent_id": "a1", "rules": []},
            )

    def test_propose_policy_rejects_neither(self):
        with self.assertRaises(ValueError):
            self.client.propose_policy("a1")

    def test_list_policy_proposals_forwards_filters(self):
        payload = {"proposals": [], "total": 0}
        with self._patch_get(payload) as mock_get:
            self.client.list_policy_proposals(status="pending", agent_id="a1")
        _, kwargs = mock_get.call_args
        self.assertEqual(kwargs["params"], {"status": "pending", "agent_id": "a1"})

    def test_get_policy_proposal(self):
        payload = {
            "proposal_id": "p1",
            "tenant_id": "t1",
            "agent_id": "a1",
            "proposed_by": "dev@example.com",
            "proposed_at": "2026-04-19T12:00:00Z",
            "status": "pending",
        }
        with self._patch_get(payload):
            rec = self.client.get_policy_proposal("p1")
        self.assertEqual(rec["proposal_id"], "p1")

    def test_withdraw_policy_proposal(self):
        payload = {"proposal_id": "p1", "status": "withdrawn"}
        with self._patch_post(payload) as mock_post:
            res = self.client.withdraw_policy_proposal("p1")
        self.assertEqual(res["status"], "withdrawn")
        args, kwargs = mock_post.call_args
        self.assertTrue(args[0].endswith("/policies/proposals/p1/withdraw"))
        self.assertEqual(kwargs["json"], {})

    # ------------------------------------------------------------------
    # Vault — revoke_agent_credentials + list_vault_leases
    # ------------------------------------------------------------------

    def test_revoke_agent_credentials(self):
        payload = {"revoked": 3}
        with self._patch_post(payload) as mock_post:
            result = self.client.revoke_agent_credentials("a-1")
        self.assertEqual(result["revoked"], 3)
        called_url = mock_post.call_args[0][0]
        self.assertIn("vault/revoke-agent/a-1", called_url)

    def test_list_vault_leases_all(self):
        payload = [{"lease_id": "l-1"}, {"lease_id": "l-2"}]
        with self._patch_get(payload):
            result = self.client.list_vault_leases()
        self.assertEqual(len(result), 2)

    def test_list_vault_leases_unwraps_dict(self):
        with self._patch_get({"leases": [{"lease_id": "l-3"}]}):
            result = self.client.list_vault_leases()
        self.assertEqual(result[0]["lease_id"], "l-3")

    def test_list_vault_leases_filters_by_agent(self):
        with self._patch_get([]) as mock_get:
            self.client.list_vault_leases(agent_id="a-1")
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params"), {"agent_id": "a-1"})

    # ------------------------------------------------------------------
    # Client bugs / missing coverage
    # ------------------------------------------------------------------

    def test_list_agents_returns_list(self):
        payload = [{"agent_id": "a-1"}, {"agent_id": "a-2"}]
        with self._patch_get(payload):
            result = self.client.list_agents()
        self.assertEqual(len(result), 2)

    def test_list_agents_unwraps_dict(self):
        with self._patch_get({"agents": [{"agent_id": "a-3"}]}):
            result = self.client.list_agents()
        self.assertEqual(result[0]["agent_id"], "a-3")

    def test_list_agents_status_filter(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents(status="active")
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params", {}).get("status"), "active")

    def test_list_agents_team_filter(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents(team="engineering")
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params", {}).get("team"), "engineering")

    def test_list_agents_search_filter(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents(search="bot")
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params", {}).get("search"), "bot")

    def test_list_agents_limit_and_offset(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents(limit=10, offset=20)
        _, call_kwargs = mock_get.call_args
        params = call_kwargs.get("params", {})
        self.assertEqual(params.get("limit"), 10)
        self.assertEqual(params.get("offset"), 20)

    def test_list_agents_no_params_sends_no_params_kwarg(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents()
        _, call_kwargs = mock_get.call_args
        self.assertFalse(bool(call_kwargs.get("params", {})))

    def test_list_agents_none_values_excluded(self):
        with self._patch_get([]) as mock_get:
            self.client.list_agents(status="active", team=None)
        _, call_kwargs = mock_get.call_args
        params = call_kwargs.get("params", {})
        self.assertIn("status", params)
        self.assertNotIn("team", params)

    def test_get_agent(self):
        with self._patch_get({"agent_id": "a-1", "name": "bot"}) as mock_get:
            result = self.client.get_agent("a-1")
        self.assertEqual(result["agent_id"], "a-1")
        self.assertIn("agents/a-1", mock_get.call_args[0][0])

    def test_kill_agent(self):
        with self._patch_post({"agent_id": "a-1", "status": "killed"}) as mock_post:
            result = self.client.kill_agent("a-1")
        self.assertEqual(result["status"], "killed")
        self.assertIn("agents/a-1/kill", mock_post.call_args[0][0])

    def test_list_audit_returns_list(self):
        payload = [{"event_type": "tool_call"}, {"event_type": "llm_start"}]
        with self._patch_get(payload):
            result = self.client.list_audit()
        self.assertEqual(len(result), 2)

    def test_list_audit_unwraps_dict(self):
        with self._patch_get({"events": [{"event_type": "tool_call"}]}):
            result = self.client.list_audit()
        self.assertEqual(result[0]["event_type"], "tool_call")

    def test_list_audit_uses_params(self):
        with self._patch_get([]) as mock_get:
            self.client.list_audit(limit=25)
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params"), {"limit": 25})

    def test_list_audit_agent_id_filter(self):
        with self._patch_get([]) as mock_get:
            self.client.list_audit(limit=10, agent_id="agent-42")
        _, call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs.get("params"), {"limit": 10, "agent_id": "agent-42"})

    def test_list_audit_no_agent_id_omits_param(self):
        with self._patch_get([]) as mock_get:
            self.client.list_audit(limit=5)
        _, call_kwargs = mock_get.call_args
        self.assertNotIn("agent_id", call_kwargs.get("params", {}))

    def test_get_agent_raises_on_4xx(self):
        with patch.object(self.client._session, "get", return_value=_error_response(404)):
            with self.assertRaises(Exception):
                self.client.get_agent("missing-agent")

    def test_kill_agent_raises_on_5xx(self):
        with patch.object(self.client._session, "post", return_value=_error_response(500)):
            with self.assertRaises(Exception):
                self.client.kill_agent("a-1")

    # ------------------------------------------------------------------
    # URL construction
    # ------------------------------------------------------------------

    def test_url_helper_produces_correct_path(self):
        url = self.client._url("agents/a-1")
        self.assertEqual(url, "http://localhost:8080/api/v1/agents/a-1")

    def test_url_helper_strips_leading_slash(self):
        url = self.client._url("/agents/a-1")
        self.assertEqual(url, "http://localhost:8080/api/v1/agents/a-1")

    # ------------------------------------------------------------------
    # API key auth
    # ------------------------------------------------------------------

    def test_api_key_injects_x_api_key_header(self):
        c = AgentumClient(BASE, api_key="sk-test-key")
        self.assertEqual(c._session.headers.get("X-API-Key"), "sk-test-key")

    def test_api_key_and_token_can_coexist(self):
        c = AgentumClient(BASE, api_key="sk-mgmt")
        c.set_token("bearer-jwt")
        self.assertEqual(c._session.headers.get("X-API-Key"), "sk-mgmt")
        self.assertEqual(c._session.headers.get("Authorization"), "Bearer bearer-jwt")

    def test_no_api_key_means_no_header(self):
        c = AgentumClient(BASE)
        self.assertNotIn("X-API-Key", c._session.headers)

    # ------------------------------------------------------------------
    # connect()
    # ------------------------------------------------------------------

    _REG = {
        "agent_id": "ag-connect-1",
        "name": "connect-bot",
        "status": "active",
        "public_key_pem": "---PEM---",
        "session_jwt": "initial.session.jwt",
    }
    _SESS = {
        "session_id": "sess-connect-1",
        "agent_id": "ag-connect-1",
        "jwt": "tracked.session.jwt",
        "started_at": "2024-01-01T00:00:00Z",
    }

    def _two_post_responses(self):
        """Return a side_effect list for two sequential POST calls: register then startSession."""
        reg_resp = _mock_response(self._REG, status=201)
        sess_resp = _mock_response(self._SESS, status=200)
        end_resp = _mock_response({}, status=204)
        end_resp.raise_for_status = MagicMock()
        return [reg_resp, sess_resp, end_resp]

    def test_connect_returns_agentum_session(self):
        c = AgentumClient(BASE, api_key="sk-key")
        # Class-level patch: startSession is called on a forked client's session,
        # not on c._session, so patching at the class level intercepts both calls.
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            session = c.connect("connect-bot", "o@e.com", "test", skip_policy_check=True)
        self.assertIsInstance(session, AgentumSession)
        self.assertEqual(session.agent_id, "ag-connect-1")
        self.assertEqual(session.session_id, "sess-connect-1")
        self.assertEqual(session.jwt, "tracked.session.jwt")

    def test_connect_does_not_mutate_outer_client_token(self):
        # Mutating the shared client's token would corrupt other concurrent sessions.
        # After connect(), the management client must be completely unchanged.
        c = AgentumClient(BASE, api_key="sk-key")
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            c.connect("connect-bot", "o@e.com", "test", skip_policy_check=True)
        self.assertNotIn("Authorization", c._session.headers)

    def test_connect_session_client_carries_tracked_jwt(self):
        c = AgentumClient(BASE, api_key="sk-key")
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            session = c.connect("connect-bot", "o@e.com", "test", skip_policy_check=True)
        self.assertEqual(
            session.client._session.headers.get("Authorization"),
            "Bearer tracked.session.jwt",
        )

    def test_connect_session_client_is_isolated_from_outer_client(self):
        c = AgentumClient(BASE, api_key="sk-key")
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            session = c.connect("connect-bot", "o@e.com", "test", skip_policy_check=True)
        # The session client must be a different requests.Session instance.
        self.assertIsNot(session.client._session, c._session)

    def test_fork_with_token_creates_isolated_client(self):
        c = AgentumClient(BASE, api_key="sk-mgmt")
        c.set_token("parent-jwt")

        forked = c._fork_with_token("child-jwt")

        # Forked client has the new JWT.
        self.assertEqual(forked._session.headers.get("Authorization"), "Bearer child-jwt")
        # Original client is untouched.
        self.assertEqual(c._session.headers.get("Authorization"), "Bearer parent-jwt")
        # They use separate requests.Session instances.
        self.assertIsNot(forked._session, c._session)
        # API key is propagated.
        self.assertEqual(forked._session.headers.get("X-API-Key"), "sk-mgmt")

    def test_two_sequential_connects_have_independent_auth(self):
        c = AgentumClient(BASE, api_key="sk-key")
        REG2 = {**self._REG, "agent_id": "ag-connect-2", "session_jwt": "initial.jwt.B"}
        SESS2 = {**self._SESS, "session_id": "sess-connect-2", "agent_id": "ag-connect-2", "jwt": "tracked.jwt.B"}

        responses = [
            _mock_response(self._REG, status=201),
            _mock_response(self._SESS, status=200),
            _mock_response(REG2, status=201),
            _mock_response(SESS2, status=200),
        ]
        with patch("requests.Session.post", side_effect=responses):
            sessA = c.connect("agent-A", "a@e.com", "A", skip_policy_check=True)
            sessB = c.connect("agent-B", "b@e.com", "B", skip_policy_check=True)

        self.assertEqual(sessA.client._session.headers.get("Authorization"), "Bearer tracked.session.jwt")
        self.assertEqual(sessB.client._session.headers.get("Authorization"), "Bearer tracked.jwt.B")
        self.assertIsNot(sessA.client._session, sessB.client._session)
        # Outer management client has no token set.
        self.assertNotIn("Authorization", c._session.headers)

    def test_connect_calls_register_then_start_session_in_order(self):
        c = AgentumClient(BASE, api_key="sk-key")
        with patch("requests.Session.post", side_effect=self._two_post_responses()) as mock_post:
            c.connect("connect-bot", "o@e.com", "test", skip_policy_check=True)
        self.assertEqual(mock_post.call_count, 2)
        first_url = mock_post.call_args_list[0][0][0]
        second_url = mock_post.call_args_list[1][0][0]
        self.assertIn("agents", first_url)
        self.assertIn("sessions", second_url)

    # ------------------------------------------------------------------
    # AgentumSession
    # ------------------------------------------------------------------

    def test_agentum_session_close_calls_end_session(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-1", "jwt")
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            session.close()
        self.assertIn("sessions/sess-1/end", mock_post.call_args[0][0])

    def test_agentum_session_close_clears_token(self):
        c = AgentumClient(BASE)
        c.set_token("session.jwt")
        self.assertEqual(c._token, "session.jwt")
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-1", "session.jwt")
        with patch.object(c._session, "post", return_value=end_resp):
            session.close()
        self.assertIsNone(c._token)
        self.assertNotIn("Authorization", c._session.headers)

    def test_agentum_session_context_manager_ends_session_on_exit(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-ctx", "jwt")
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            with session:
                pass  # body runs normally
        self.assertIn("sessions/sess-ctx/end", mock_post.call_args[0][0])

    def test_agentum_session_context_manager_ends_session_on_exception(self):
        c = AgentumClient(BASE)
        end_resp = _mock_response({}, status=204)
        session = AgentumSession(c, "ag-1", "sess-err", "jwt")
        with patch.object(c._session, "post", return_value=end_resp) as mock_post:
            try:
                with session:
                    raise ValueError("agent error")
            except ValueError:
                pass
        self.assertIn("sessions/sess-err/end", mock_post.call_args[0][0])


class TestTypedModels(unittest.TestCase):
    """Verify that methods return typed model instances (default raw=False mode)."""

    def setUp(self):
        self.client = AgentumClient(BASE, timeout=5)  # raw=False by default

    def _patch_post(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "post", return_value=resp)

    def _patch_get(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "get", return_value=resp)

    def test_register_agent_returns_typed_model(self):
        payload = {"agent_id": "a-1", "name": "bot", "status": "active",
                   "public_key_pem": "---PEM---", "session_jwt": "jwt.tok.en"}
        with self._patch_post(payload):
            result = self.client.register_agent("bot", "o@e.com", "testing")
        self.assertIsInstance(result, RegisterAgentResponse)
        self.assertEqual(result.agent_id, "a-1")
        self.assertEqual(result.session_jwt, "jwt.tok.en")

    def test_get_agent_returns_typed_model(self):
        with self._patch_get({"agent_id": "a-1", "name": "bot", "status": "active"}):
            result = self.client.get_agent("a-1")
        self.assertIsInstance(result, Agent)
        self.assertEqual(result.agent_id, "a-1")
        self.assertEqual(result.name, "bot")

    def test_list_agents_returns_typed_list(self):
        payload = [{"agent_id": "a-1", "name": "bot1"}, {"agent_id": "a-2", "name": "bot2"}]
        with self._patch_get(payload):
            result = self.client.list_agents()
        self.assertEqual(len(result), 2)
        self.assertIsInstance(result[0], Agent)
        self.assertEqual(result[0].agent_id, "a-1")

    def test_update_agent_returns_typed_model(self):
        with self._patch_get({"agent_id": "a-1", "name": "bot", "purpose": "new"}):
            pass  # just confirming patch_put returns Agent
        resp = _mock_response({"agent_id": "a-1", "name": "bot", "purpose": "new"})
        with patch.object(self.client._session, "put", return_value=resp):
            result = self.client.update_agent("a-1", purpose="new")
        self.assertIsInstance(result, Agent)
        self.assertEqual(result.purpose, "new")

    def test_start_session_returns_typed_model(self):
        payload = {"session_id": "s-1", "agent_id": "a-1", "jwt": "tok", "started_at": "2024-01-01T00:00:00Z"}
        with self._patch_post(payload):
            result = self.client.start_session("a-1")
        self.assertIsInstance(result, Session)
        self.assertEqual(result.session_id, "s-1")
        self.assertEqual(result.jwt, "tok")

    def test_get_session_returns_typed_model(self):
        with self._patch_get({"session_id": "s-1", "agent_id": "a-1", "jwt": "tok", "started_at": ""}):
            result = self.client.get_session("s-1")
        self.assertIsInstance(result, Session)
        self.assertEqual(result.session_id, "s-1")

    def test_list_sessions_returns_typed_list(self):
        payload = [{"session_id": "s-1"}, {"session_id": "s-2"}]
        with self._patch_get(payload):
            result = self.client.list_sessions()
        self.assertIsInstance(result[0], Session)
        self.assertEqual(result[0].session_id, "s-1")

    def test_simulate_policy_returns_typed_model(self):
        with self._patch_post({"outcome": "Allow", "rule_id": "r1", "reason": None}):
            result = self.client.simulate_policy("a-1", "http.get", "https://api.example.com")
        self.assertIsInstance(result, PolicySimulateResponse)
        self.assertEqual(result.outcome, "Allow")
        self.assertEqual(result.rule_id, "r1")

    def test_is_allowed_works_with_typed_model(self):
        with self._patch_post({"outcome": "Allow"}):
            self.assertTrue(self.client.is_allowed("a-1", "http.get", "https://api.example.com"))
        with self._patch_post({"outcome": "Deny"}):
            self.assertFalse(self.client.is_allowed("a-1", "http.delete", "https://api.example.com"))

    def test_propose_policy_returns_typed_model(self):
        from agentum_sdk.models import CreateProposalResponse

        payload = {
            "proposal_id": "p1",
            "tenant_id": "t1",
            "agent_id": "a1",
            "proposed_by": "dev@example.com",
            "proposed_at": "",
            "status": "pending",
            "author_mode": "manual",
        }
        with self._patch_post(payload):
            res = self.client.propose_policy("a1", cedar_source="permit(principal, action, resource);")
        self.assertIsInstance(res, CreateProposalResponse)
        self.assertEqual(res.author_mode, "manual")

    def test_list_policy_proposals_returns_typed_model(self):
        from agentum_sdk.models import ListProposalsResponse, PolicyProposal

        payload = {
            "proposals": [
                {
                    "proposal_id": "p1",
                    "tenant_id": "t1",
                    "agent_id": "a1",
                    "proposed_by": "dev@example.com",
                    "proposed_at": "",
                    "status": "pending",
                }
            ],
            "total": 1,
        }
        with self._patch_get(payload):
            res = self.client.list_policy_proposals()
        self.assertIsInstance(res, ListProposalsResponse)
        self.assertEqual(res.total, 1)
        self.assertIsInstance(res.proposals[0], PolicyProposal)

    def test_list_audit_returns_typed_list(self):
        payload = [{"event_type": "tool_call", "agent_id": "a-1", "session_id": "s-1",
                    "detail": {"tool": "search"}, "outcome": "ok", "timestamp": ""}]
        with self._patch_get(payload):
            result = self.client.list_audit()
        self.assertIsInstance(result[0], AuditEvent)
        self.assertEqual(result[0].event_type, "tool_call")

    def test_issue_credential_returns_typed_model(self):
        payload = {"lease_id": "l-1", "value": "s3cr3t", "expires_at": "2024-01-01T01:00:00Z",
                   "agent_id": "a-1", "service_name": "stripe"}
        with self._patch_post(payload):
            result = self.client.issue_credential("a-1", "stripe")
        self.assertIsInstance(result, CredentialLease)
        self.assertEqual(result.lease_id, "l-1")

    def test_list_vault_leases_returns_typed_list(self):
        payload = [{"lease_id": "l-1", "value": "x", "expires_at": "", "agent_id": "a-1", "service_name": "s"}]
        with self._patch_get(payload):
            result = self.client.list_vault_leases()
        self.assertIsInstance(result[0], CredentialLease)

    def test_list_alerts_returns_typed_list(self):
        payload = [{"alert_id": "al-1", "level": "high", "message": "test", "acked": False, "timestamp": ""}]
        with self._patch_get(payload):
            result = self.client.list_alerts()
        self.assertIsInstance(result[0], Alert)
        self.assertEqual(result[0].alert_id, "al-1")

    def test_ack_alert_returns_typed_model(self):
        with self._patch_post({"alert_id": "al-1", "acked": True, "level": "high",
                                "message": "test", "timestamp": ""}):
            result = self.client.ack_alert("al-1")
        self.assertIsInstance(result, Alert)
        self.assertTrue(result.acked)

    def test_list_shadow_agents_returns_typed_list(self):
        payload = [{"shadow_id": "sh-1", "name": "unknown", "status": "detected",
                    "agent_id": "", "detected_at": ""}]
        with self._patch_get(payload):
            result = self.client.list_shadow_agents()
        self.assertIsInstance(result[0], ShadowAgent)
        self.assertEqual(result[0].shadow_id, "sh-1")

    def test_list_mcp_servers_returns_typed_list(self):
        payload = [{"server_id": "mcp-1", "name": "stripe-mcp", "url": "http://mcp", "status": "active"}]
        with self._patch_get(payload):
            result = self.client.list_mcp_servers()
        self.assertIsInstance(result[0], McpServer)
        self.assertEqual(result[0].server_id, "mcp-1")

    def test_get_mcp_server_returns_typed_model(self):
        with self._patch_get({"server_id": "mcp-1", "name": "s", "url": "u", "status": "active"}):
            result = self.client.get_mcp_server("mcp-1")
        self.assertIsInstance(result, McpServer)

    def test_list_mcp_sessions_returns_typed_list(self):
        payload = [{"session_id": "ms-1", "server_id": "mcp-1", "agent_id": "a-1", "started_at": ""}]
        with self._patch_get(payload):
            result = self.client.list_mcp_sessions()
        self.assertIsInstance(result[0], McpSession)

    def test_list_hitl_requests_returns_typed_list(self):
        payload = [{"request_id": "h-1", "status": "pending", "agent_id": "a-1", "action": "approve"}]
        with self._patch_get(payload):
            result = self.client.list_hitl_requests()
        self.assertIsInstance(result[0], HitlRequest)
        self.assertEqual(result[0].request_id, "h-1")

    def test_decide_hitl_request_returns_typed_model(self):
        with self._patch_post({"request_id": "h-1", "status": "approved", "agent_id": "a-1", "action": "approve"}):
            result = self.client.decide_hitl_request("h-1", "approve")
        self.assertIsInstance(result, HitlRequest)
        self.assertEqual(result.status, "approved")

    def test_issue_delegation_returns_typed_model(self):
        payload = {"token": "signed.jwt", "agent_id": "a-1", "delegate_id": "a-2", "scope": "tool:search"}
        with self._patch_post(payload):
            result = self.client.issue_delegation("a-1", "a-2", "tool:search")
        self.assertIsInstance(result, DelegationResponse)
        self.assertEqual(result.token, "signed.jwt")

    def test_verify_delegation_returns_typed_model(self):
        with self._patch_get({"valid": True, "token": "", "agent_id": "a-1",
                               "delegate_id": "", "scope": ""}):
            result = self.client.verify_delegation("a-1", "signed.jwt")
        self.assertIsInstance(result, DelegationResponse)
        self.assertTrue(result.valid)

    def test_list_compliance_report_returns_typed_list(self):
        payload = [{"agent_id": "a-1", "compliant": True, "issues": []}]
        with self._patch_get(payload):
            result = self.client.list_compliance_report()
        self.assertIsInstance(result[0], ComplianceReport)
        self.assertTrue(result[0].compliant)

    def test_health_returns_typed_model(self):
        with self._patch_get({"status": "ok"}):
            result = self.client.health()
        self.assertIsInstance(result, HealthResponse)
        self.assertEqual(result.status, "ok")

    def test_raw_true_returns_dict(self):
        raw_client = AgentumClient(BASE, raw=True)
        resp = _mock_response({"agent_id": "a-1", "name": "bot", "status": "active"})
        with patch.object(raw_client._session, "get", return_value=resp):
            result = raw_client.get_agent("a-1")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["agent_id"], "a-1")

    def test_model_from_dict_ignores_unknown_keys(self):
        """forward-compat: extra server fields must not raise."""
        d = {"agent_id": "a-1", "name": "bot", "status": "active", "future_field": "ignored"}
        agent = Agent.from_dict(d)
        self.assertEqual(agent.agent_id, "a-1")
        self.assertFalse(hasattr(agent, "future_field"))


class TestTenantIdSupport(unittest.TestCase):
    """Phase 2.5: tenant_id in response types and X-Tenant-ID header injection."""

    def test_agent_model_includes_tenant_id_field(self):
        d = {"agent_id": "a-1", "name": "bot", "status": "active", "tenant_id": "tid-123"}
        agent = Agent.from_dict(d)
        self.assertEqual(agent.tenant_id, "tid-123")

    def test_agent_model_tenant_id_defaults_to_none(self):
        d = {"agent_id": "a-1", "name": "bot", "status": "active"}
        agent = Agent.from_dict(d)
        self.assertIsNone(agent.tenant_id)

    def test_session_model_includes_tenant_id_field(self):
        from agentum_sdk import Session
        d = {"session_id": "s-1", "agent_id": "a-1", "jwt": "jwt", "started_at": "now", "tenant_id": "tid-456"}
        session = Session.from_dict(d)
        self.assertEqual(session.tenant_id, "tid-456")

    def test_x_tenant_id_header_injected_when_set(self):
        client = AgentumClient(BASE, tenant_id="my-tenant")
        self.assertEqual(client._session.headers.get("X-Tenant-ID"), "my-tenant")

    def test_x_tenant_id_header_absent_when_not_set(self):
        client = AgentumClient(BASE)
        self.assertNotIn("X-Tenant-ID", client._session.headers)

    def test_fork_propagates_tenant_id(self):
        client = AgentumClient(BASE, tenant_id="tenant-xyz")
        child = client._fork_with_token("tok")
        self.assertEqual(child._session.headers.get("X-Tenant-ID"), "tenant-xyz")


class TestRetryConfiguration(unittest.TestCase):
    """Verify that the retry adapter is mounted with the expected configuration."""

    def test_retry_adapter_mounted_on_http(self):
        client = AgentumClient(BASE, retries=5, retry_delay=1.0)
        from requests.adapters import HTTPAdapter
        adapter = client._session.get_adapter("http://localhost")
        self.assertIsInstance(adapter, HTTPAdapter)
        self.assertEqual(adapter.max_retries.total, 5)

    def test_retry_adapter_mounted_on_https(self):
        client = AgentumClient(BASE, retries=2, retry_delay=0.5)
        from requests.adapters import HTTPAdapter
        adapter = client._session.get_adapter("https://localhost")
        self.assertIsInstance(adapter, HTTPAdapter)
        self.assertEqual(adapter.max_retries.total, 2)

    def test_default_retries_is_three(self):
        client = AgentumClient(BASE)
        adapter = client._session.get_adapter("http://localhost")
        self.assertEqual(adapter.max_retries.total, 3)

    def test_status_forcelist_contains_transient_statuses(self):
        client = AgentumClient(BASE)
        adapter = client._session.get_adapter("http://localhost")
        for status in [429, 502, 503, 504]:
            self.assertIn(status, adapter.max_retries.status_forcelist)

    def test_post_is_in_allowed_methods(self):
        client = AgentumClient(BASE)
        adapter = client._session.get_adapter("http://localhost")
        self.assertIn("POST", adapter.max_retries.allowed_methods)

    def test_fork_preserves_retry_config(self):
        client = AgentumClient(BASE, retries=7, retry_delay=2.0)
        child = client._fork_with_token("tok")
        adapter = child._session.get_adapter("http://localhost")
        self.assertEqual(adapter.max_retries.total, 7)

    def test_zero_retries_disables_retry(self):
        client = AgentumClient(BASE, retries=0)
        adapter = client._session.get_adapter("http://localhost")
        self.assertEqual(adapter.max_retries.total, 0)


class TestCedarPolicyOnboardingWarning(unittest.TestCase):
    """Tests for the best-effort Cedar policy probe in connect() / connect_existing()."""

    _REG = {
        "agent_id": "ag-warn-1",
        "name": "warn-bot",
        "status": "active",
        "session_jwt": "initial.jwt",
        "framework": "agentum-python-sdk",
        "declared_tools": [],
        "data_classes": [],
        "public_key_pem": None,
    }
    _SESS = {
        "session_id": "sess-warn-1",
        "agent_id": "ag-warn-1",
        "jwt": "session.jwt",
        "started_at": "2024-01-01T00:00:00Z",
        "status": "active",
        "tenant_id": None,
    }

    def _two_post_responses(self):
        return [
            _mock_response(self._REG, status=201),
            _mock_response(self._SESS, status=200),
        ]

    def test_connect_emits_warning_when_no_policy_configured(self):
        """A UserWarning is emitted when simulate_policy returns Deny with no rule_id."""
        from agentum_sdk.models import PolicySimulateResponse
        c = AgentumClient(BASE, api_key="sk-key")
        no_policy_response = PolicySimulateResponse(outcome="Deny", rule_id=None)
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            with patch.object(AgentumClient, "simulate_policy", return_value=no_policy_response):
                with self.assertWarns(UserWarning) as cm:
                    c.connect("warn-bot", "o@e.com", "test")
        self.assertIn("no Cedar policy", str(cm.warning))
        self.assertIn("ag-warn-1", str(cm.warning))

    def test_connect_no_warning_when_policy_denies_with_rule(self):
        """No warning when simulate_policy returns Deny but a matching rule exists."""
        import warnings as _warnings
        from agentum_sdk.models import PolicySimulateResponse
        c = AgentumClient(BASE, api_key="sk-key")
        deny_with_rule = PolicySimulateResponse(outcome="Deny", rule_id="rule-123")
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            with patch.object(AgentumClient, "simulate_policy", return_value=deny_with_rule):
                with _warnings.catch_warnings(record=True) as caught:
                    _warnings.simplefilter("always")
                    c.connect("warn-bot", "o@e.com", "test")
        agentum_warnings = [w for w in caught if "Cedar" in str(w.message)]
        self.assertEqual(len(agentum_warnings), 0)

    def test_connect_no_warning_on_network_error(self):
        """Network errors from simulate_policy are silently swallowed — no warning."""
        import warnings as _warnings
        c = AgentumClient(BASE, api_key="sk-key")
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            with patch.object(AgentumClient, "simulate_policy", side_effect=Exception("network down")):
                with _warnings.catch_warnings(record=True) as caught:
                    _warnings.simplefilter("always")
                    c.connect("warn-bot", "o@e.com", "test")
        agentum_warnings = [w for w in caught if "Cedar" in str(w.message)]
        self.assertEqual(len(agentum_warnings), 0)

    def test_connect_skip_policy_check_suppresses_warning(self):
        """skip_policy_check=True disables the probe entirely — no warning."""
        import warnings as _warnings
        from agentum_sdk.models import PolicySimulateResponse
        c = AgentumClient(BASE, api_key="sk-key")
        no_policy_response = PolicySimulateResponse(outcome="Deny", rule_id=None)
        with patch("requests.Session.post", side_effect=self._two_post_responses()):
            with patch.object(AgentumClient, "simulate_policy", return_value=no_policy_response):
                with _warnings.catch_warnings(record=True) as caught:
                    _warnings.simplefilter("always")
                    c.connect("warn-bot", "o@e.com", "test", skip_policy_check=True)
        agentum_warnings = [w for w in caught if "Cedar" in str(w.message)]
        self.assertEqual(len(agentum_warnings), 0)


class TestAuditBuffer(unittest.TestCase):
    """Tests for the A7 durable audit buffer."""

    def _make_client(self, **kwargs) -> AgentumClient:
        defaults = dict(
            timeout=5,
            raw=True,
            audit_flush_interval=0.05,
            audit_flush_batch_size=10,
            audit_max_backoff=0.2,
        )
        defaults.update(kwargs)
        return AgentumClient(BASE, **defaults)

    def test_buffers_and_flushes_in_background(self):
        client = self._make_client()
        with patch.object(client._session, "post", return_value=_mock_response({})) as mock_post:
            client.ingest_audit_event("a1", "s1", "e1")
            client.ingest_audit_event("a1", "s1", "e2")
            # Wait for background flush.
            remaining = client.flush_audit_buffer(timeout=2.0)
            self.assertEqual(remaining, 0)
            # Give the thread a brief moment to finish the POSTs after get().
            time.sleep(0.1)
        self.assertEqual(mock_post.call_count, 2)
        client.close(timeout=1.0)

    def test_overflow_drops_oldest_and_invokes_callback(self):
        errors: List[Dict[str, Any]] = []
        client = self._make_client(
            audit_buffer_size=2,
            on_audit_error=lambda info: errors.append(dict(info)),
        )
        # Stop the background thread from draining so we can observe overflow.
        client._audit_shutdown.set()
        client.ingest_audit_event("a1", "s1", "e1")
        client.ingest_audit_event("a1", "s1", "e2")
        client.ingest_audit_event("a1", "s1", "e3")
        self.assertEqual(client.audit_buffer_length(), 2)
        self.assertTrue(any(e.get("reason") == "overflow" for e in errors))
        client._audit_shutdown.clear()
        client.close(timeout=0.2)

    def test_retry_after_transient_failure_preserves_events(self):
        errors: List[Dict[str, Any]] = []
        client = self._make_client(
            on_audit_error=lambda info: errors.append(dict(info)),
            audit_flush_interval=0.05,
            audit_max_backoff=0.05,
        )
        call_count = {"n": 0}

        def flaky_post(*args, **kwargs):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("transient")
            return _mock_response({})

        with patch.object(client._session, "post", side_effect=flaky_post):
            client.ingest_audit_event("a1", "s1", "ev-1")
            client.ingest_audit_event("a1", "s1", "ev-2")
            # Wait for retry to succeed.
            deadline = time.monotonic() + 3.0
            while client.audit_buffer_length() > 0 and time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.05)
        self.assertEqual(client.audit_buffer_length(), 0)
        # Attempt 1 failed (1 POST), retry delivered both events: total >= 3.
        self.assertGreaterEqual(call_count["n"], 3)
        self.assertTrue(any(e.get("reason") == "ingest_failed" for e in errors))
        client.close(timeout=1.0)

    def test_close_drains_pending_events(self):
        client = self._make_client()
        # Pause the background thread so close() must do the in-line drain.
        client._audit_shutdown.set()
        if client._audit_thread is not None:
            client._audit_thread.join(timeout=0.5)
        with patch.object(client._session, "post", return_value=_mock_response({})) as mock_post:
            client.ingest_audit_event("a1", "s1", "pending-1")
            client.ingest_audit_event("a1", "s1", "pending-2")
            # Re-arm shutdown flag so close() behaves normally.
            client._audit_shutdown.clear()
            client.close(timeout=2.0)
        self.assertEqual(mock_post.call_count, 2)
        self.assertEqual(client.audit_buffer_length(), 0)

    def test_close_drops_survivors_when_server_unreachable(self):
        errors: List[Dict[str, Any]] = []
        client = self._make_client(
            on_audit_error=lambda info: errors.append(dict(info)),
        )
        client._audit_shutdown.set()
        if client._audit_thread is not None:
            client._audit_thread.join(timeout=0.5)
        with patch.object(client._session, "post", side_effect=RuntimeError("down")):
            client.ingest_audit_event("a1", "s1", "doomed")
            client._audit_shutdown.clear()
            client.close(timeout=0.5)
        self.assertTrue(any(e.get("reason") == "dropped_on_close" for e in errors))

    def test_post_close_drops_events(self):
        errors: List[Dict[str, Any]] = []
        client = self._make_client(
            on_audit_error=lambda info: errors.append(dict(info)),
        )
        client.close(timeout=0.5)
        client.ingest_audit_event("a1", "s1", "late")
        self.assertTrue(any(e.get("reason") == "dropped_on_close" for e in errors))
        self.assertEqual(client.audit_buffer_length(), 0)


class TestGetBlockedHashes(unittest.TestCase):
    """Unit tests for AgentumClient.get_blocked_hashes() — the public wrapper
    that PromptBlocklistCache.refresh() must call instead of the missing .get()."""

    def setUp(self):
        self.client = AgentumClient(BASE, timeout=5, raw=True)

    def _patch_get(self, payload, status=200):
        resp = _mock_response(payload, status)
        return patch.object(self.client._session, "get", return_value=resp)

    def test_get_blocked_hashes_returns_hash_list(self):
        hashes = ["abc123", "def456", "789ghi"]
        with self._patch_get({"hashes": hashes}) as mock_get:
            result = self.client.get_blocked_hashes()
        self.assertEqual(result, hashes)
        called_url = mock_get.call_args[0][0]
        self.assertIn("prompt-blocklist/hashes", called_url)

    def test_get_blocked_hashes_returns_empty_list_when_key_absent(self):
        """Server response without 'hashes' key must not raise — graceful degradation."""
        with self._patch_get({}):
            result = self.client.get_blocked_hashes()
        self.assertEqual(result, [])

    def test_get_blocked_hashes_raises_on_http_error(self):
        """HTTP errors must propagate so callers can handle them (non-suppressed)."""
        err_resp = _error_response(500)
        with patch.object(self.client._session, "get", return_value=err_resp):
            with self.assertRaises(Exception):
                self.client.get_blocked_hashes()

    def test_get_blocked_hashes_hits_correct_api_path(self):
        with self._patch_get({"hashes": []}) as mock_get:
            self.client.get_blocked_hashes()
        called_url = mock_get.call_args[0][0]
        self.assertEqual(called_url, "http://localhost:8080/api/v1/prompt-blocklist/hashes")

    def test_get_blocked_hashes_returns_list_type(self):
        with self._patch_get({"hashes": ["h1"]}):
            result = self.client.get_blocked_hashes()
        self.assertIsInstance(result, list)


class TestPromptBlocklistCache(unittest.TestCase):
    """Unit tests for PromptBlocklistCache.refresh() — verifies the AttributeError
    fix: cache must call client.get_blocked_hashes(), not the nonexistent client.get()."""

    def _make_client(self, hashes=None, fail=False):
        """Return a mock AgentumClient whose get_blocked_hashes() is controllable."""
        client = MagicMock(spec=AgentumClient)
        if fail:
            client.get_blocked_hashes.side_effect = RuntimeError("network error")
        else:
            client.get_blocked_hashes.return_value = hashes or []
        return client

    def test_refresh_calls_get_blocked_hashes_not_get(self):
        """The fix: refresh() must call get_blocked_hashes(), not the missing get()."""
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        client = self._make_client(["h1", "h2"])
        cache = PromptBlocklistCache()
        cache.refresh(client)
        client.get_blocked_hashes.assert_called_once()
        # Ensure the old broken call path is not used.
        self.assertFalse(hasattr(client, "get") and client.get.called,
                         "refresh() must not call client.get() — that method doesn't exist")

    def test_refresh_populates_hashes(self):
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        client = self._make_client(["sha256-aaa", "sha256-bbb"])
        cache = PromptBlocklistCache()
        cache.refresh(client)
        self.assertTrue(cache.is_blocked("sha256-aaa"))
        self.assertTrue(cache.is_blocked("sha256-bbb"))
        self.assertFalse(cache.is_blocked("sha256-ccc"))

    def test_refresh_is_nonfatal_on_network_error(self):
        """A failing get_blocked_hashes() must not raise — stale cache is kept."""
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        client = self._make_client(fail=True)
        cache = PromptBlocklistCache()
        # Must not raise
        cache.refresh(client)
        self.assertEqual(cache.size, 0)

    def test_refresh_skipped_within_ttl(self):
        """refresh() must be a no-op if called again before the TTL expires."""
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        client = self._make_client(["h1"])
        cache = PromptBlocklistCache()
        cache.refresh(client)
        cache.refresh(client)   # second call within TTL
        # get_blocked_hashes() called only once (first call)
        self.assertEqual(client.get_blocked_hashes.call_count, 1)

    def test_refresh_triggers_again_after_ttl_expires(self):
        """After the TTL lapses, the next refresh() must fetch again."""
        import time
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache, _TTL_SECONDS
        client = self._make_client(["h1"])
        cache = PromptBlocklistCache()
        cache.refresh(client)
        # Simulate TTL expiry by backdating _last_updated.
        cache._last_updated = time.monotonic() - _TTL_SECONDS - 1
        cache.refresh(client)
        self.assertEqual(client.get_blocked_hashes.call_count, 2)

    def test_stale_cache_preserved_after_failed_refresh(self):
        """If a refresh fails, the hashes from the previous successful refresh survive."""
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache, _TTL_SECONDS
        import time

        good_client = self._make_client(["stale-hash"])
        bad_client = self._make_client(fail=True)

        cache = PromptBlocklistCache()
        cache.refresh(good_client)
        self.assertTrue(cache.is_blocked("stale-hash"))

        # Expire TTL then trigger a failing refresh.
        cache._last_updated = time.monotonic() - _TTL_SECONDS - 1
        cache.refresh(bad_client)

        # Stale hash must still be present — non-fatal means keep what you had.
        self.assertTrue(cache.is_blocked("stale-hash"))

    def test_is_blocked_returns_false_on_empty_cache(self):
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        cache = PromptBlocklistCache()
        self.assertFalse(cache.is_blocked("any-hash"))

    def test_size_reflects_number_of_cached_hashes(self):
        from agentum_sdk.prompt_blocklist import PromptBlocklistCache
        client = self._make_client(["h1", "h2", "h3"])
        cache = PromptBlocklistCache()
        self.assertEqual(cache.size, 0)
        cache.refresh(client)
        self.assertEqual(cache.size, 3)


class TestConfigureMitmProxy(unittest.TestCase):
    """Sprint 2.3.1 — configure_mitm_proxy end-to-end wiring."""

    PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    ENROLL = {
        "agent_id": "ag-mitm-1",
        "session_id": "sess-mitm-1",
        "session_jwt": "mitm.session.jwt",
        "proxy_token": "proxy-token-xyz",
        "proxy_token_expires_at": "2099-01-01T00:00:00Z",
    }

    ENV_KEYS = (
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
    )

    def setUp(self):
        self._env_snapshot = {k: os.environ.get(k) for k in self.ENV_KEYS}

    def tearDown(self):
        for k, v in self._env_snapshot.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _mock_requests(self):
        """Patch both requests.post (enrollment) and requests.get (CA cert)."""

        def fake_post(url, *args, **kwargs):
            assert url.endswith("/api/v1/launcher/enroll"), url
            return _mock_response(self.ENROLL, status=201)

        def fake_get(url, *args, **kwargs):
            assert url.endswith("/api/v1/gateway/ca-cert"), url
            resp = MagicMock()
            resp.status_code = 200
            resp.text = self.PEM
            return resp

        return patch.multiple(
            "agentum_sdk.client.requests",
            post=MagicMock(side_effect=fake_post),
            get=MagicMock(side_effect=fake_get),
        )

    def _tmp_ca(self):
        import tempfile
        return tempfile.mktemp(prefix="agentum-test-", suffix=".pem")

    def test_returns_resolved_config_and_writes_ca(self):
        client = AgentumClient(BASE, api_key="sk-key")
        ca_path = self._tmp_ca()
        try:
            with self._mock_requests():
                cfg = client.configure_mitm_proxy(ca_path=ca_path, name="bot")
            self.assertEqual(cfg.agent_id, "ag-mitm-1")
            self.assertEqual(cfg.session_id, "sess-mitm-1")
            self.assertEqual(cfg.proxy_token, "proxy-token-xyz")
            self.assertEqual(cfg.ca_path, ca_path)
            self.assertIn("proxy-token-xyz:x@localhost:7070", cfg.proxy_url)
            with open(ca_path) as f:
                self.assertIn("BEGIN CERTIFICATE", f.read())
        finally:
            if os.path.exists(ca_path):
                os.unlink(ca_path)

    def test_sets_process_env_by_default(self):
        client = AgentumClient(BASE, api_key="sk-key")
        ca_path = self._tmp_ca()
        try:
            with self._mock_requests():
                cfg = client.configure_mitm_proxy(ca_path=ca_path)
            self.assertEqual(os.environ.get("HTTPS_PROXY"), cfg.proxy_url)
            self.assertEqual(os.environ.get("HTTP_PROXY"), cfg.proxy_url)
            self.assertEqual(os.environ.get("SSL_CERT_FILE"), ca_path)
            self.assertEqual(os.environ.get("REQUESTS_CA_BUNDLE"), ca_path)
        finally:
            if os.path.exists(ca_path):
                os.unlink(ca_path)

    def test_respects_set_process_env_false(self):
        os.environ.pop("HTTPS_PROXY", None)
        client = AgentumClient(BASE, api_key="sk-key")
        ca_path = self._tmp_ca()
        try:
            with self._mock_requests():
                client.configure_mitm_proxy(ca_path=ca_path, set_process_env=False)
            self.assertIsNone(os.environ.get("HTTPS_PROXY"))
        finally:
            if os.path.exists(ca_path):
                os.unlink(ca_path)

    def test_explicit_proxy_url_injects_token_as_basic_auth(self):
        client = AgentumClient(BASE, api_key="sk-key")
        ca_path = self._tmp_ca()
        try:
            with self._mock_requests():
                cfg = client.configure_mitm_proxy(
                    ca_path=ca_path, proxy_url="http://proxy.internal:9000"
                )
            from urllib.parse import urlparse as _urlparse
            parsed = _urlparse(cfg.proxy_url)
            self.assertEqual(parsed.hostname, "proxy.internal")
            self.assertEqual(parsed.port, 9000)
            self.assertEqual(parsed.username, "proxy-token-xyz")
            self.assertEqual(parsed.password, "x")
        finally:
            if os.path.exists(ca_path):
                os.unlink(ca_path)

    def test_missing_api_key_raises(self):
        client = AgentumClient(BASE)
        with self.assertRaises(RuntimeError) as cm:
            client.configure_mitm_proxy()
        self.assertIn("API key", str(cm.exception))

    def test_system_install_warns_and_falls_back(self):
        import warnings as _warnings

        client = AgentumClient(BASE, api_key="sk-key")
        ca_path = self._tmp_ca()
        try:
            with self._mock_requests():
                with _warnings.catch_warnings(record=True) as caught:
                    _warnings.simplefilter("always")
                    cfg = client.configure_mitm_proxy(ca_path=ca_path, install_ca="system")
            self.assertTrue(any("not yet implemented" in str(w.message) for w in caught))
            # Still writes CA and sets env — behaviour matches env-only fallback.
            self.assertEqual(os.environ.get("HTTPS_PROXY"), cfg.proxy_url)
        finally:
            if os.path.exists(ca_path):
                os.unlink(ca_path)


if __name__ == "__main__":
    unittest.main()
