"""Unit tests for ``AgentumAdminClient`` — stdlib unittest + unittest.mock.

Mirrors ``sdk/typescript/tests/admin.test.ts``:
- request shapes (body, query)
- header composition (X-API-Key, X-Tenant-ID, Bearer token)
- response normalisation (snake_case → typed dataclass)
- typed error mapping (401 / 403 / 404 / 409 → subclasses)
- retry + one-shot 401 token refresh
- stub methods (delete, apply_declarative, bootstrap) raise AgentumError
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import (
    AgentumAdminClient,
    AgentumAuthError,
    AgentumConflictError,
    AgentumError,
    AgentumNotFoundError,
    AgentumPermissionError,
    AgentumRoleInsufficientError,
)
from agentum_sdk.admin.models import (
    ApiKeyMetadata,
    McpAccessGrant,
    MintApiKeyResponse,
    RegisterMcpServerResponse,
    RotateApiKeyResponse,
)
from agentum_sdk.models import Agent, RegisterAgentResponse


BASE = "http://localhost:7071"


def _resp(body: Any, status: int = 200, content_type: str = "application/json") -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.headers = {"Content-Type": content_type}
    r.json.return_value = body
    r.text = json.dumps(body) if body is not None else ""
    return r


class TestAdminClientConstruction(unittest.TestCase):
    def test_requires_base_url(self) -> None:
        with self.assertRaises(AgentumError):
            AgentumAdminClient(base_url="")

    def test_rejects_bad_scheme(self) -> None:
        with self.assertRaises(AgentumError):
            AgentumAdminClient(base_url="ftp://example.com")

    def test_sub_apis_wired(self) -> None:
        c = AgentumAdminClient(base_url=BASE, api_key="k")
        try:
            self.assertTrue(hasattr(c, "agents"))
            self.assertTrue(hasattr(c, "policies"))
            self.assertTrue(hasattr(c, "mcp"))
            self.assertTrue(hasattr(c, "api_keys"))
        finally:
            c.close()


class TestAdminRequestShape(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAdminClient(
            base_url=BASE, api_key="admin-key", tenant_id="t-1"
        )

    def tearDown(self) -> None:
        self.c.close()

    def _patch_request(self, response: MagicMock):
        return patch.object(
            self.c._http._session, "request", return_value=response
        )

    def test_register_agent_posts_expected_body(self) -> None:
        payload = {
            "agent_id": "a-1",
            "name": "bot",
            "status": "active",
            "public_key_pem": "PEM",
            "session_jwt": "jwt",
            "framework": "agentum-python-sdk",
        }
        with self._patch_request(_resp(payload)) as mock:
            out = self.c.agents.register(
                name="bot",
                owner_email="o@x.com",
                purpose="test",
                declared_tools=["http.get"],
            )
        self.assertIsInstance(out, RegisterAgentResponse)
        self.assertEqual(out.agent_id, "a-1")
        args, kwargs = mock.call_args
        self.assertEqual(args[0], "POST")
        self.assertEqual(args[1], f"{BASE}/api/v1/agents")
        body = kwargs["json"]
        self.assertEqual(body["name"], "bot")
        self.assertEqual(body["owner_email"], "o@x.com")
        self.assertEqual(body["purpose"], "test")
        self.assertEqual(body["framework"], "agentum-python-sdk")
        self.assertEqual(body["declared_tools"], ["http.get"])
        self.assertEqual(body["data_classes"], [])

    def test_headers_compose_api_key_tenant_token(self) -> None:
        self.c.set_token("bearer-tok")
        with self._patch_request(_resp({})) as mock:
            self.c.agents.kill("a-1")
        headers = mock.call_args.kwargs["headers"]
        self.assertEqual(headers["X-API-Key"], "admin-key")
        self.assertEqual(headers["X-Tenant-ID"], "t-1")
        self.assertEqual(headers["Authorization"], "Bearer bearer-tok")

    def test_list_agents_forwards_query_drops_none(self) -> None:
        with self._patch_request(_resp([{"agent_id": "a-1", "name": "x"}])) as mock:
            result = self.c.agents.list(limit=25, search="bot")
        self.assertIsInstance(result, list)
        self.assertIsInstance(result[0], Agent)
        params = mock.call_args.kwargs["params"]
        self.assertEqual(params, {"limit": 25, "search": "bot"})

    def test_list_agents_handles_envelope(self) -> None:
        with self._patch_request(_resp({"agents": [{"agent_id": "a-1"}]})):
            r = self.c.agents.list()
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0].agent_id, "a-1")

    def test_policies_put_sends_wrapped_body(self) -> None:
        with self._patch_request(_resp({})) as mock:
            self.c.policies.put("a-1", "permit(principal, action, resource);")
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"policy": "permit(principal, action, resource);"})

    def test_policies_get_normalises_to_source(self) -> None:
        with self._patch_request(
            _resp({"agent_id": "a-1", "policy": "permit(...);", "note": "seeded"})
        ):
            rec = self.c.policies.get("a-1")
        self.assertEqual(rec.source, "permit(...);")
        self.assertEqual(rec.note, "seeded")

    def test_policies_delete_raises(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.delete("a-1")

    def test_policies_apply_declarative_posts_wire_spec(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "compiled_cedar": "permit(principal, action, resource);",
                    "applied_at": "2026-04-18T12:00:00Z",
                    "policy_id": "a-1",
                }
            )
        ) as mock:
            res = self.c.policies.apply_declarative(
                "a-1",
                {
                    "agent_id": "a-1",
                    "rules": [
                        {
                            "kind": "http",
                            "permit": True,
                            "method": "GET",
                            "host": "api.example.com",
                            "path_like": "/orders/*",
                        }
                    ],
                },
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/declarative/a-1"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["agent_id"], "a-1")
        self.assertEqual(res.policy_id, "a-1")
        self.assertEqual(res.applied_at, "2026-04-18T12:00:00Z")
        self.assertIn("permit", res.compiled_cedar)

    def test_policies_apply_declarative_rejects_id_mismatch(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.apply_declarative("a-1", {"agent_id": "a-2", "rules": []})

    def test_policies_apply_declarative_rejects_non_mapping_spec(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.apply_declarative("a-1", [])  # type: ignore[arg-type]

    def test_policies_reload_posts(self) -> None:
        with self._patch_request(_resp({})) as mock:
            self.c.policies.reload()
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/reload"))

    def test_policies_import_from_openapi_posts_inline_spec(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "rules": [
                        {
                            "kind": "http",
                            "permit": True,
                            "method": "GET",
                            "host": "api.example.com",
                            "path_like": "/v1/orders/*",
                        }
                    ],
                    "compiled_cedar": "permit(...);",
                    "endpoint_count": 5,
                    "dry_run": True,
                }
            )
        ) as mock:
            res = self.c.policies.import_from_openapi(
                agent_id="a-1",
                spec='{"openapi": "3.0.0", "paths": {}}',
                default_effect="permit",
                host_override="api.example.com",
                overrides=[{"path_pattern": "/admin/*", "effect": "forbid"}],
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/import-openapi"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["agent_id"], "a-1")
        self.assertIn("spec", sent)
        self.assertNotIn("spec_url", sent)
        self.assertEqual(sent["host_override"], "api.example.com")
        self.assertEqual(sent["overrides"], [{"path_pattern": "/admin/*", "effect": "forbid"}])
        self.assertTrue(sent["dry_run"])
        self.assertEqual(res.endpoint_count, 5)
        self.assertEqual(len(res.rules), 1)
        self.assertTrue(res.dry_run)

    def test_policies_import_from_openapi_accepts_camelCase_overrides(self) -> None:
        with self._patch_request(
            _resp(
                {"rules": [], "compiled_cedar": "", "endpoint_count": 0, "dry_run": True}
            )
        ) as mock:
            self.c.policies.import_from_openapi(
                agent_id="a-1",
                spec_url="https://example.com/openapi.json",
                overrides=[{"pathPattern": "/admin/*", "effect": "forbid"}],
            )
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["overrides"][0]["path_pattern"], "/admin/*")
        self.assertEqual(sent["spec_url"], "https://example.com/openapi.json")
        self.assertNotIn("spec", sent)

    def test_policies_import_from_openapi_rejects_both_spec_and_url(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.import_from_openapi(
                agent_id="a-1", spec="x", spec_url="https://example.com/openapi.json"
            )

    def test_policies_import_from_openapi_rejects_neither_spec_nor_url(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.import_from_openapi(agent_id="a-1")

    def test_policies_import_from_openapi_rejects_bad_override(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.import_from_openapi(
                agent_id="a-1",
                spec="x",
                overrides=[{"path_pattern": "", "effect": "forbid"}],
            )
        with self.assertRaises(AgentumError):
            self.c.policies.import_from_openapi(
                agent_id="a-1",
                spec="x",
                overrides=[{"path_pattern": "/a", "effect": "allow"}],  # type: ignore[list-item]
            )

    # ── Inline simulate (Sprint 2.1.8 / G41) ───────────────────────────

    def test_policies_simulate_with_source_posts_expected_body(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "outcome": "Allow",
                    "rule_id": "policy0",
                    "reason": None,
                    "compiled": True,
                }
            )
        ) as mock:
            res = self.c.policies.simulate_with_source(
                "a-1",
                "permit(principal, action, resource);",
                action="http.get",
                resource="api.example.com",
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/simulate"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["agent_id"], "a-1")
        self.assertEqual(sent["action"], "http.get")
        self.assertEqual(sent["resource"], "api.example.com")
        self.assertEqual(sent["policy_source"], "permit(principal, action, resource);")
        self.assertEqual(res.outcome, "Allow")
        self.assertTrue(res.compiled)

    def test_policies_simulate_with_source_forwards_context_and_user(self) -> None:
        with self._patch_request(
            _resp({"outcome": "Deny", "rule_id": None, "reason": "forbid", "compiled": True})
        ) as mock:
            self.c.policies.simulate_with_source(
                "a-1",
                "forbid(principal, action, resource);",
                action="http.delete",
                resource="api.example.com",
                context={"path": "/orders/1"},
                user={"id": "u1", "email": "alice@corp.example", "trust": "verified"},
            )
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["context"], {"path": "/orders/1"})
        self.assertEqual(
            sent["user"],
            {"id": "u1", "email": "alice@corp.example", "trust": "verified"},
        )

    def test_policies_simulate_with_source_rejects_empty_source(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.simulate_with_source(
                "a-1", "   ", action="http.get", resource="api.example.com"
            )

    def test_policies_simulate_with_source_rejects_missing_agent_id(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.simulate_with_source(
                "", "permit(principal, action, resource);",
                action="http.get", resource="api.example.com",
            )

    # ── Proposals (Sprint 2.1.5) ───────────────────────────────────────

    def test_propose_proposal_cedar_source(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "tenant_id": "t-1",
                    "agent_id": "a-1",
                    "proposed_by": "ops@example.com",
                    "proposed_at": "2026-04-19T12:00:00Z",
                    "status": "pending",
                    "author_mode": "manual",
                }
            )
        ) as mock:
            res = self.c.policies.propose_proposal(
                "a-1",
                cedar_source="permit(principal, action, resource);",
                note="tighten scope",
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/proposals"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["agent_id"], "a-1")
        self.assertIn("permit", sent["cedar_source"])
        self.assertEqual(sent["note"], "tighten scope")
        self.assertEqual(res.status, "pending")
        self.assertEqual(res.author_mode, "manual")

    def test_propose_proposal_declarative_spec(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "tenant_id": "t-1",
                    "agent_id": "a-1",
                    "proposed_by": "ops@example.com",
                    "proposed_at": "",
                    "status": "pending",
                    "author_mode": "declarative",
                }
            )
        ) as mock:
            self.c.policies.propose_proposal(
                "a-1", declarative_spec={"agent_id": "a-1", "rules": []}
            )
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["declarative_spec"], {"agent_id": "a-1", "rules": []})
        self.assertNotIn("cedar_source", sent)

    def test_propose_proposal_rejects_both(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.propose_proposal(
                "a-1",
                cedar_source="permit(principal, action, resource);",
                declarative_spec={"agent_id": "a-1", "rules": []},
            )

    def test_propose_proposal_rejects_neither(self) -> None:
        with self.assertRaises(AgentumError):
            self.c.policies.propose_proposal("a-1")

    def test_list_proposals_forwards_filters(self) -> None:
        with self._patch_request(_resp({"proposals": [], "total": 0})) as mock:
            self.c.policies.list_proposals(status="pending", agent_id="a-1")
        args = mock.call_args.args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/policies/proposals"))
        # _AdminHttpClient serialises the query kwarg as requests `params`.
        params = mock.call_args.kwargs.get("params")
        self.assertEqual(params, {"status": "pending", "agent_id": "a-1"})

    def test_get_proposal_returns_typed_model(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "tenant_id": "t-1",
                    "agent_id": "a-1",
                    "proposed_by": "ops@example.com",
                    "proposed_at": "",
                    "status": "pending",
                }
            )
        ):
            rec = self.c.policies.get_proposal("p-1")
        self.assertEqual(rec.proposal_id, "p-1")
        self.assertEqual(rec.status, "pending")

    def test_approve_proposal_posts_reviewer_note(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "status": "approved",
                    "reviewed_by": "admin@example.com",
                    "reviewed_at": "",
                    "applied_path": "/var/agentum/policies/a-1.cedar",
                }
            )
        ) as mock:
            res = self.c.policies.approve_proposal("p-1", reviewer_note="LGTM")
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/proposals/p-1/approve"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent, {"reviewer_note": "LGTM"})
        self.assertEqual(res.status, "approved")
        self.assertIn("a-1.cedar", res.applied_path)

    def test_approve_proposal_omits_note_when_absent(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "status": "approved",
                    "reviewed_by": "admin@example.com",
                    "reviewed_at": "",
                    "applied_path": "/a-1.cedar",
                }
            )
        ) as mock:
            self.c.policies.approve_proposal("p-1")
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent, {})

    def test_approve_proposal_surfaces_self_approval_as_permission(self) -> None:
        with self._patch_request(
            _resp(
                {"error": "proposer cannot approve their own policy proposal"},
                status=403,
            )
        ):
            with self.assertRaises(AgentumPermissionError):
                self.c.policies.approve_proposal("p-1")

    def test_reject_proposal_posts_note(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "proposal_id": "p-1",
                    "status": "rejected",
                    "reviewed_by": "admin@example.com",
                    "reviewed_at": "",
                }
            )
        ) as mock:
            res = self.c.policies.reject_proposal("p-1", reviewer_note="scope too broad")
        args = mock.call_args.args
        self.assertTrue(args[1].endswith("/policies/proposals/p-1/reject"))
        self.assertEqual(res.status, "rejected")

    def test_withdraw_proposal_posts_empty(self) -> None:
        with self._patch_request(
            _resp({"proposal_id": "p-1", "status": "withdrawn"})
        ) as mock:
            res = self.c.policies.withdraw_proposal("p-1")
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/proposals/p-1/withdraw"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent, {})
        self.assertEqual(res.status, "withdrawn")

    def test_get_proposal_surfaces_404_as_not_found(self) -> None:
        with self._patch_request(
            _resp({"error": "policy_proposal not found: zz"}, status=404)
        ):
            with self.assertRaises(AgentumNotFoundError):
                self.c.policies.get_proposal("zz")

    def test_mcp_register_server_omits_none(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "server_id": "s-1",
                    "name": "n",
                    "url": "http://x",
                    "auth_type": "none",
                    "status": "active",
                    "has_api_key": False,
                    "created_at": "2024-01-01T00:00:00Z",
                }
            )
        ) as mock:
            out = self.c.mcp.register_server(name="n", url="http://x")
        self.assertIsInstance(out, RegisterMcpServerResponse)
        body = mock.call_args.kwargs["json"]
        # Only explicit fields sent — no None padding.
        self.assertEqual(set(body.keys()), {"name", "url"})

    def test_mcp_register_with_external_credential_aws_sm(self) -> None:
        """Sprint 2.4.6 (G47): external secrets manager binding.

        Helper marshals camelCase ``credential`` group into snake_case wire
        fields and surfaces ``credential_source`` / ``has_external_credential``
        on the response model.
        """
        server_body = {
            "server_id": "s-ext-1",
            "name": "ext-aws",
            "url": "http://x",
            "auth_type": "bearer",
            "status": "active",
            "has_api_key": False,
            "credential_source": "aws_sm",
            "credential_ref": "arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf",
            "credential_cache_ttl_seconds": 60,
            "has_external_credential": True,
            "created_at": "2026-04-20T00:00:00Z",
        }
        with self._patch_request(_resp(server_body)) as mock:
            out = self.c.mcp.register_with_external_credential(
                name="ext-aws",
                url="http://x",
                source="aws_sm",
                ref="arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf",
                cache_ttl_seconds=60,
            )
        self.assertIsInstance(out, RegisterMcpServerResponse)
        self.assertEqual(out.credential_source, "aws_sm")
        self.assertTrue(out.has_external_credential)
        body = mock.call_args.kwargs["json"]
        # The wire body collapses credential.* into the flat snake_case shape.
        self.assertEqual(body["credential_source"], "aws_sm")
        self.assertEqual(
            body["credential_ref"],
            "arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf",
        )
        self.assertEqual(body["credential_cache_ttl_seconds"], 60)
        self.assertEqual(body["auth_type"], "bearer")
        # No leftover api_key in the body.
        self.assertNotIn("api_key", body)

    def test_mcp_register_with_external_credential_rejects_empty_ref(self) -> None:
        with self.assertRaisesRegex(ValueError, "ref is required"):
            self.c.mcp.register_with_external_credential(
                name="x", url="http://x", source="aws_sm", ref="  "
            )

    def test_mcp_register_with_external_credential_rejects_bad_source(self) -> None:
        with self.assertRaisesRegex(ValueError, "source must be"):
            self.c.mcp.register_with_external_credential(
                name="x",
                url="http://x",
                source="gcp_sm",  # not yet supported
                ref="projects/foo/secrets/bar",
            )

    def test_mcp_grant_access_shape(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "server_id": "s-1",
                    "agent_id": "a-1",
                    "allowed_tools": ["charge"],
                    "created_at": "t",
                }
            )
        ) as mock:
            out = self.c.mcp.grant_access("s-1", "a-1", ["charge"])
        self.assertIsInstance(out, McpAccessGrant)
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"agent_id": "a-1", "allowed_tools": ["charge"]})

    def test_api_keys_mint_normalises_plaintext(self) -> None:
        server_body = {
            "id": "key-1",
            "tenant_id": "t-1",
            "email": "e",
            "role": "admin",
            "agent_scope": None,
            "expires_at": None,
            "created_at": "2024-01-01T00:00:00Z",
            "plaintext_key": "ak_abc",
        }
        with self._patch_request(_resp(server_body)) as mock:
            out = self.c.api_keys.mint(email="e", role="admin")
        self.assertIsInstance(out, MintApiKeyResponse)
        self.assertEqual(out.plaintext, "ak_abc")
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"email": "e", "role": "admin"})

    def test_api_keys_rotate_normalises_snake_fields(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "new_key_id": "key-2",
                    "new_key_plaintext": "ak_xyz",
                    "old_key_id": "key-1",
                    "old_key_grace_until": "2026-05-01T00:00:00Z",
                }
            )
        ) as mock:
            out = self.c.api_keys.rotate("key-1", grace_seconds=3600)
        self.assertIsInstance(out, RotateApiKeyResponse)
        self.assertEqual(out.new_key_id, "key-2")
        self.assertEqual(out.new_plaintext, "ak_xyz")
        self.assertEqual(out.old_key_id, "key-1")
        self.assertEqual(out.old_grace_until, "2026-05-01T00:00:00Z")
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"grace_seconds": 3600})

    def test_api_keys_list_handles_array_or_envelope(self) -> None:
        with self._patch_request(_resp([{"id": "key-1", "email": "e"}])):
            rows = self.c.api_keys.list()
        self.assertEqual(len(rows), 1)
        self.assertIsInstance(rows[0], ApiKeyMetadata)

        with self._patch_request(_resp({"keys": [{"id": "key-2"}], "total": 1})):
            rows = self.c.api_keys.list()
        self.assertEqual(rows[0].id, "key-2")

    def test_api_keys_revoke_issues_delete(self) -> None:
        with self._patch_request(_resp({})) as mock:
            self.c.api_keys.revoke("key-1")
        args = mock.call_args.args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/tenant/api-keys/key-1"))

    def test_tenant_audit_keys_rotate_posts_and_normalises(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "dek_version": 2,
                    "rotated_at": "2026-04-20T00:00:00Z",
                }
            )
        ) as mock:
            out = self.c.tenant_audit_keys.rotate("t-1")
        self.assertEqual(out.tenant_id, "t-1")
        self.assertEqual(out.dek_version, 2)
        self.assertEqual(out.rotated_at, "2026-04-20T00:00:00Z")
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(
            args[1].endswith("/admin/tenant-audit-keys/t-1/rotate")
        )

    def test_tenant_audit_keys_rotate_rejects_empty_id(self) -> None:
        with self._patch_request(_resp({})) as mock:
            with self.assertRaises(AgentumError):
                self.c.tenant_audit_keys.rotate("")
        mock.assert_not_called()

    # ── Sprint 2.5.2.2 — tenant classifications ─────────────────────────

    def test_classifications_create_posts_wire_body(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "id": "r1",
                    "tenant_id": "t-1",
                    "label": "PHI:MRN",
                    "pattern": r"\bMRN-\d{8}\b",
                    "field_paths": [],
                    "sensitivity": "phi",
                    "created_at": "2026-04-20T00:00:00Z",
                    "updated_at": "2026-04-20T00:00:00Z",
                }
            )
        ) as mock:
            rec = self.c.tenant_classifications.create(
                "t-1",
                label="PHI:MRN",
                pattern=r"\bMRN-\d{8}\b",
                sensitivity="phi",
            )
        self.assertEqual(rec.tenant_id, "t-1")
        self.assertEqual(rec.label, "PHI:MRN")
        self.assertEqual(rec.sensitivity, "phi")
        self.assertEqual(rec.field_paths, [])
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/admin/tenant-classifications/t-1"))
        body = mock.call_args.kwargs["json"]
        self.assertEqual(
            body,
            {
                "label": "PHI:MRN",
                "pattern": r"\bMRN-\d{8}\b",
                "sensitivity": "phi",
            },
        )

    def test_classifications_create_rejects_noop_rule(self) -> None:
        with self._patch_request(_resp({})) as mock:
            with self.assertRaises(AgentumError):
                self.c.tenant_classifications.create("t-1", label="BAD")
        mock.assert_not_called()

    def test_classifications_create_rejects_unknown_sensitivity(self) -> None:
        with self._patch_request(_resp({})) as mock:
            with self.assertRaises(AgentumError):
                self.c.tenant_classifications.create(
                    "t-1",
                    label="X",
                    pattern="abc",
                    sensitivity="super-sensitive",
                )
        mock.assert_not_called()

    def test_classifications_create_accepts_path_only(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "id": "r2",
                    "tenant_id": "t-1",
                    "label": "LEGAL:PRIV",
                    "pattern": None,
                    "field_paths": ["detail.legal_memo"],
                    "sensitivity": "secret",
                    "created_at": "2026-04-20T00:00:00Z",
                    "updated_at": "2026-04-20T00:00:00Z",
                }
            )
        ) as mock:
            rec = self.c.tenant_classifications.create(
                "t-1",
                label="LEGAL:PRIV",
                field_paths=["detail.legal_memo"],
                sensitivity="secret",
            )
        self.assertIsNone(rec.pattern)
        self.assertEqual(rec.field_paths, ["detail.legal_memo"])
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body["field_paths"], ["detail.legal_memo"])
        self.assertNotIn("pattern", body)

    def test_classifications_list_parses(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "count": 2,
                    "classifications": [
                        {
                            "id": "r1",
                            "tenant_id": "t-1",
                            "label": "PHI:MRN",
                            "pattern": r"\bMRN-\d{8}\b",
                            "field_paths": [],
                            "sensitivity": "phi",
                            "created_at": "2026-04-20T00:00:00Z",
                            "updated_at": "2026-04-20T00:00:00Z",
                        },
                        {
                            "id": "r2",
                            "tenant_id": "t-1",
                            "label": "LEGAL:PRIV",
                            "pattern": None,
                            "field_paths": ["detail.legal_memo"],
                            "sensitivity": "secret",
                            "created_at": "2026-04-20T00:00:00Z",
                            "updated_at": "2026-04-20T00:00:00Z",
                        },
                    ],
                }
            )
        ):
            out = self.c.tenant_classifications.list("t-1")
        self.assertEqual(out.count, 2)
        self.assertEqual(len(out.classifications), 2)
        self.assertEqual(out.classifications[0].label, "PHI:MRN")
        self.assertIsNone(out.classifications[1].pattern)

    def test_classifications_update_omits_unspecified_fields(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "id": "r1",
                    "tenant_id": "t-1",
                    "label": "PHI:MRN",
                    "pattern": None,
                    "field_paths": ["detail.mrn"],
                    "sensitivity": "phi",
                    "created_at": "2026-04-20T00:00:00Z",
                    "updated_at": "2026-04-20T00:00:01Z",
                }
            )
        ) as mock:
            self.c.tenant_classifications.update(
                "t-1",
                "r1",
                pattern=None,  # explicit clear
                field_paths=["detail.mrn"],
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "PUT")
        body = mock.call_args.kwargs["json"]
        self.assertEqual(body, {"pattern": None, "field_paths": ["detail.mrn"]})
        self.assertNotIn("label", body)
        self.assertNotIn("sensitivity", body)

    def test_classifications_delete_issues_delete(self) -> None:
        with self._patch_request(_resp({}, status=204)) as mock:
            self.c.tenant_classifications.delete("t-1", "r1")
        args = mock.call_args.args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(
            args[1].endswith("/admin/tenant-classifications/t-1/r1")
        )

    def test_classifications_test_dry_run_parses(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "matches": [
                        {
                            "field_path": "detail.patient",
                            "labels": ["PHI:MRN"],
                            "sensitivity": "phi",
                        }
                    ],
                }
            )
        ):
            out = self.c.tenant_classifications.test(
                "t-1", {"patient": "MRN-12345678"}
            )
        self.assertEqual(len(out.matches), 1)
        self.assertEqual(out.matches[0].field_path, "detail.patient")
        self.assertEqual(out.matches[0].labels, ["PHI:MRN"])
        self.assertEqual(out.matches[0].sensitivity, "phi")

    # ── Sprint 2.5.3.1 — tiered retention engine ────────────────────────

    def test_retention_status_parses_and_uses_get(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "effective_hot_days": 365,
                    "effective_cold_days": 2555,
                    "hot_event_count": 42,
                    "cold_file_count": 3,
                    "cold_bytes_on_disk": 12345,
                    "cold_dir": "/retention/t-1",
                    "next_run_at": "2026-04-21T02:00:00Z",
                }
            )
        ) as mock:
            s = self.c.retention.status()
        self.assertEqual(s.tenant_id, "t-1")
        self.assertEqual(s.effective_hot_days, 365)
        self.assertEqual(s.effective_cold_days, 2555)
        self.assertEqual(s.hot_event_count, 42)
        args = mock.call_args.args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/retention/status"))

    def test_retention_status_passes_tenant_query_for_superadmin(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-2",
                    "effective_hot_days": 90,
                    "effective_cold_days": 90,
                    "hot_event_count": 0,
                    "cold_file_count": 0,
                    "cold_bytes_on_disk": 0,
                    "cold_dir": "/retention/t-2",
                    "next_run_at": "2026-04-21T02:00:00Z",
                }
            )
        ) as mock:
            self.c.retention.status("t-2")
        params = mock.call_args.kwargs.get("params", {})
        self.assertEqual(params.get("tenant_id"), "t-2")

    def test_retention_run_now_posts_and_parses_outcome(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "hot_to_cold_events": 100,
                    "hot_to_cold_bytes": 5000,
                    "hot_to_cold_files": 2,
                    "cold_deleted_files": 1,
                    "cold_deleted_bytes": 300,
                }
            )
        ) as mock:
            o = self.c.retention.run_now()
        self.assertEqual(o.hot_to_cold_events, 100)
        self.assertEqual(o.hot_to_cold_files, 2)
        self.assertEqual(o.cold_deleted_files, 1)
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")

    def test_retention_scan_cold_encodes_datetime_and_limit(self) -> None:
        from datetime import datetime, timezone as _tz

        with self._patch_request(
            _resp(
                {
                    "tenant_id": "t-1",
                    "from": "2025-01-01T00:00:00Z",
                    "to": "2025-12-31T23:59:59Z",
                    "limit": 100,
                    "count": 1,
                    "events": [{"event_id": "e1", "event_type": "policy_allow"}],
                }
            )
        ) as mock:
            r = self.c.retention.scan_cold(
                from_ts=datetime(2025, 1, 1, tzinfo=_tz.utc),
                to_ts=datetime(2025, 12, 31, 23, 59, 59, tzinfo=_tz.utc),
                limit=100,
            )
        self.assertEqual(r.count, 1)
        self.assertEqual(len(r.events), 1)
        params = mock.call_args.kwargs.get("params", {})
        self.assertIn("from", params)
        self.assertIn("to", params)
        self.assertEqual(params.get("limit"), 100)

    # ── Sprint 2.5.3.2 — Data subject access & export (DSAR) ────────────

    def test_data_subjects_export_posts_snake_case_and_normalises(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "subject_type": "user",
                    "subject_hmac": "hmac-sha256:deadbeef",
                    "tenant_id": "t-1",
                    "exported_at": "2026-04-20T10:00:00Z",
                    "audit_events": [{"event_id": "e1"}],
                    "sessions": [
                        {
                            "session_id": "s1",
                            "agent_id": "a1",
                            "source_ip": "10.0.0.1",
                            "started_at": "2026-04-20T09:00:00Z",
                            "ended_at": None,
                            "status": "active",
                        }
                    ],
                    "hitl_requests": [
                        {
                            "request_id": "h1",
                            "agent_id": "a1",
                            "session_id": None,
                            "tool": "release_report",
                            "resource": "report.pdf",
                            "reason": None,
                            "requested_at": "2026-04-20T08:00:00Z",
                            "timeout_at": "2026-04-20T09:00:00Z",
                            "status": "approved",
                            "decided_by": "alice@example.com",
                            "decided_at": "2026-04-20T08:30:00Z",
                            "comment": "lgtm",
                        }
                    ],
                }
            )
        ) as mock:
            bundle = self.c.data_subjects.export(
                subject_type="user",
                subject_id="alice@example.com",
            )
        self.assertEqual(bundle.subject_type, "user")
        self.assertEqual(bundle.subject_hmac, "hmac-sha256:deadbeef")
        self.assertEqual(bundle.tenant_id, "t-1")
        self.assertEqual(len(bundle.sessions), 1)
        self.assertEqual(bundle.sessions[0].source_ip, "10.0.0.1")
        self.assertIsNone(bundle.sessions[0].ended_at)
        self.assertEqual(bundle.hitl_requests[0].decided_by, "alice@example.com")
        self.assertIsNone(bundle.hitl_requests[0].reason)
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/data-subjects/export"))
        payload = mock.call_args.kwargs.get("json")
        self.assertEqual(
            payload,
            {"subject_type": "user", "subject_id": "alice@example.com"},
        )

    def test_data_subjects_export_includes_tenant_when_set(self) -> None:
        with self._patch_request(
            _resp(
                {
                    "subject_type": "agent",
                    "subject_hmac": "hmac-sha256:cafe",
                    "tenant_id": "t-other",
                    "exported_at": "2026-04-20T10:00:00Z",
                    "audit_events": [],
                    "sessions": [],
                    "hitl_requests": [],
                }
            )
        ) as mock:
            self.c.data_subjects.export(
                subject_type="agent",
                subject_id="agent-uuid",
                tenant_id="t-other",
            )
        payload = mock.call_args.kwargs.get("json")
        self.assertEqual(
            payload,
            {
                "subject_type": "agent",
                "subject_id": "agent-uuid",
                "tenant_id": "t-other",
            },
        )

    def test_data_subjects_export_rejects_empty_subject_id(self) -> None:
        with self._patch_request(_resp({})) as mock:
            with self.assertRaises(AgentumError):
                self.c.data_subjects.export(subject_type="user", subject_id="")
        mock.assert_not_called()

    def test_data_subjects_export_rejects_bad_subject_type(self) -> None:
        with self._patch_request(_resp({})) as mock:
            with self.assertRaises(AgentumError):
                self.c.data_subjects.export(
                    subject_type="bogus",  # type: ignore[arg-type]
                    subject_id="alice",
                )
        mock.assert_not_called()


class TestAdminErrorMapping(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAdminClient(
            base_url=BASE, api_key="k", retries=0  # disable retries for fast error tests
        )

    def tearDown(self) -> None:
        self.c.close()

    def _patch(self, resp: MagicMock):
        return patch.object(self.c._http._session, "request", return_value=resp)

    def test_401_raises_auth_error(self) -> None:
        with self._patch(_resp({"error": "unauthorised"}, status=401)):
            with self.assertRaises(AgentumAuthError):
                self.c.agents.get("a-1")

    def test_403_raises_permission_error(self) -> None:
        with self._patch(_resp({"error": "forbidden"}, status=403)):
            with self.assertRaises(AgentumPermissionError):
                self.c.agents.kill("a-1")

    def test_403_role_insufficient_raises_typed_subclass(self) -> None:
        body = {
            "error": "requires admin role, caller has operator",
            "code": "role_insufficient",
            "required": "admin",
            "actual": "operator",
        }
        with self._patch(_resp(body, status=403)):
            with self.assertRaises(AgentumRoleInsufficientError) as cm:
                self.c.agents.kill("a-1")
        # Typed subclass of AgentumPermissionError — generic 403 catchers still match.
        self.assertIsInstance(cm.exception, AgentumPermissionError)
        self.assertEqual(cm.exception.required, "admin")
        self.assertEqual(cm.exception.actual, "operator")
        self.assertEqual(cm.exception.status, 403)

    def test_404_raises_notfound_with_path(self) -> None:
        with self._patch(_resp({"error": "missing"}, status=404)):
            with self.assertRaises(AgentumNotFoundError) as cm:
                self.c.agents.get("a-99")
        self.assertIn("agents/a-99", cm.exception.path)

    def test_409_raises_conflict_error(self) -> None:
        with self._patch(_resp({"error": "conflict"}, status=409)):
            with self.assertRaises(AgentumConflictError):
                self.c.agents.register(
                    name="dup", owner_email="o@x.com", purpose="p"
                )

    def test_500_raises_base_error_with_status(self) -> None:
        with self._patch(_resp({"error": "boom"}, status=500)):
            with self.assertRaises(AgentumError) as cm:
                self.c.agents.get("a-1")
        self.assertEqual(cm.exception.status, 500)

    def test_error_body_redacted(self) -> None:
        with self._patch(
            _resp(
                {"error": "no", "Authorization": "Bearer sk_abc", "token": "xyz"},
                status=403,
            )
        ):
            with self.assertRaises(AgentumPermissionError) as cm:
                self.c.agents.kill("a-1")
        body = cm.exception.body
        self.assertEqual(body["Authorization"], "***REDACTED***")
        self.assertEqual(body["token"], "***REDACTED***")


class TestAdminTokenRefresh(unittest.TestCase):
    def test_401_one_shot_refresh(self) -> None:
        refresh_calls: List[int] = []

        def refresh() -> str:
            refresh_calls.append(1)
            return "new-tok"

        c = AgentumAdminClient(
            base_url=BASE,
            api_key="k",
            token="stale",
            token_refresh_fn=refresh,
            retries=0,
        )
        try:
            # First call returns 401, second returns 200.
            first = _resp({"error": "expired"}, status=401)
            second = _resp([])
            with patch.object(
                c._http._session, "request", side_effect=[first, second]
            ) as mock:
                r = c.agents.list()
            self.assertEqual(r, [])
            self.assertEqual(len(refresh_calls), 1)
            # Second request must carry the fresh token.
            second_headers = mock.call_args_list[1].kwargs["headers"]
            self.assertEqual(second_headers["Authorization"], "Bearer new-tok")
        finally:
            c.close()

    def test_bootstrap_camelcase_spec_maps_to_snake_case_wire(self) -> None:
        c = AgentumAdminClient(base_url=BASE, api_key="k")
        try:
            wire_response = {
                "agent": {
                    "agent_id": "a-uuid",
                    "name": "bot",
                    "created": True,
                },
                "mcp_servers": [
                    {"server_id": "s1", "name": "mcp-a", "created": True}
                ],
                "grants": [
                    {
                        "mcp_server_name": "mcp-a",
                        "server_id": "s1",
                        "allowed_tools": ["*"],
                        "created": True,
                    }
                ],
                "policy": {
                    "policy_id": "a-uuid",
                    "applied": True,
                    "rule_count": 1,
                },
                "api_keys": [
                    {
                        "id": "k1",
                        "label": "ci",
                        "role": "operator",
                        "agent_scope": "a-uuid",
                        "created": True,
                        "plaintext_key": "ak_deadbeef",
                    }
                ],
            }
            with patch.object(c._http._session, "request") as mock:
                mock.return_value = _resp(wire_response)
                result = c.bootstrap(
                    {
                        "agent": {
                            "name": "bot",
                            "ownerEmail": "o@x.com",
                            "purpose": "p",
                            "framework": "custom",
                            "declaredTools": ["greet"],
                        },
                        "mcpServers": [
                            {
                                "name": "mcp-a",
                                "url": "https://mcp-a.example.com",
                                "auth": {"type": "bearer", "token": "t", "headerName": "Authorization"},
                            }
                        ],
                        "grants": [
                            {"mcpServerName": "mcp-a", "allowedTools": ["*"]}
                        ],
                        "apiKeys": [
                            {
                                "role": "operator",
                                "label": "ci",
                                "agentScope": "__SELF__",
                            }
                        ],
                    }
                )
                call = mock.call_args
                # session.request(method, url, json=..., ...) → positional
                self.assertTrue(call.args[1].endswith("/admin/bootstrap"))
                sent = call.kwargs["json"]
                self.assertEqual(sent["agent"]["owner_email"], "o@x.com")
                self.assertEqual(sent["agent"]["declared_tools"], ["greet"])
                self.assertEqual(sent["mcp_servers"][0]["auth"]["header_name"], "Authorization")
                self.assertEqual(sent["grants"][0]["mcp_server_name"], "mcp-a")
                self.assertEqual(sent["api_keys"][0]["agent_scope"], "__SELF__")

                self.assertEqual(result["agent"]["agent_id"], "a-uuid")
                self.assertTrue(result["agent"]["created"])
                self.assertEqual(result["api_keys"][0]["plaintext_key"], "ak_deadbeef")
        finally:
            c.close()

    def test_bootstrap_accepts_snake_case_passthrough(self) -> None:
        c = AgentumAdminClient(base_url=BASE, api_key="k")
        try:
            wire_response = {
                "agent": {"agent_id": "a-uuid", "name": "bot", "created": False},
                "mcp_servers": [],
                "grants": [],
                "api_keys": [],
            }
            with patch.object(c._http._session, "request") as mock:
                mock.return_value = _resp(wire_response)
                c.bootstrap(
                    {
                        "agent": {
                            "name": "bot",
                            "owner_email": "o@x.com",
                            "purpose": "p",
                            "framework": "custom",
                        }
                    }
                )
                sent = mock.call_args.kwargs["json"]
                self.assertEqual(sent["agent"]["owner_email"], "o@x.com")
        finally:
            c.close()

    def test_bootstrap_rejects_missing_agent(self) -> None:
        c = AgentumAdminClient(base_url=BASE, api_key="k")
        try:
            with self.assertRaises(AgentumError):
                c.bootstrap({"mcp_servers": []})
        finally:
            c.close()


class TestAdminContextManager(unittest.TestCase):
    def test_enter_exit_closes(self) -> None:
        with AgentumAdminClient(base_url=BASE, api_key="k") as c:
            self.assertIsNotNone(c.agents)
        # close is idempotent
        c.close()


if __name__ == "__main__":
    unittest.main()
