"""Unit tests for ``agentum_sdk.admin.PolicyBuilder`` (Sprint 1.4.3)."""

from __future__ import annotations

import json
import os
import sys
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import AgentumAdminClient, PolicyBuilder

BASE = "http://localhost:7071"


def _resp(body: Any, status: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.headers = {"Content-Type": "application/json"}
    r.json.return_value = body
    r.text = json.dumps(body)
    return r


class TestPolicyBuilderFactory(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAdminClient(base_url=BASE, api_key="ak", retries=0)

    def test_returns_policy_builder(self) -> None:
        b = self.c.policies.builder("agent-1")
        self.assertIsInstance(b, PolicyBuilder)

    def test_rejects_empty_agent_id(self) -> None:
        with self.assertRaises(ValueError):
            self.c.policies.builder("")


class TestPolicyBuilderStaging(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAdminClient(base_url=BASE, api_key="ak", retries=0)

    def test_permit_forbid_http_produce_wire_rules_in_order(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(method="GET", host="api.example.com", path_like="/orders/*")
            .forbid_http(method="DELETE", host="api.example.com")
            .build()
        )
        self.assertEqual(spec["agent_id"], "agent-1")
        self.assertEqual(len(spec["rules"]), 2)
        self.assertEqual(
            spec["rules"][0],
            {
                "kind": "http",
                "permit": True,
                "method": "GET",
                "host": "api.example.com",
                "path_like": "/orders/*",
            },
        )
        self.assertEqual(
            spec["rules"][1],
            {
                "kind": "http",
                "permit": False,
                "method": "DELETE",
                "host": "api.example.com",
            },
        )

    def test_permit_forbid_mcp_emit_mcp_tool_kind(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_mcp(server="jira", tool="create_issue")
            .forbid_mcp(server="github", tool="create_issue")
            .build()
        )
        self.assertEqual(
            spec["rules"],
            [
                {"kind": "mcp_tool", "permit": True, "server": "jira", "tool": "create_issue"},
                {"kind": "mcp_tool", "permit": False, "server": "github", "tool": "create_issue"},
            ],
        )

    def test_mcp_rule_without_server_omits_field(self) -> None:
        """Task 1.4.4 — G23: omit the server field to match ANY server."""
        spec = (
            self.c.policies.builder("agent-1")
            .forbid_mcp(tool="nuke_production")
            .build()
        )
        self.assertEqual(
            spec["rules"],
            [{"kind": "mcp_tool", "permit": False, "tool": "nuke_production"}],
        )
        self.assertNotIn("server", spec["rules"][0])

    def test_mcp_rule_with_empty_server_treated_as_absent(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_mcp(server="", tool="send")
            .build()
        )
        self.assertNotIn("server", spec["rules"][0])

    def test_method_lowercase_is_uppercased(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(method="get", host="api.example.com")
            .build()
        )
        self.assertEqual(spec["rules"][0]["method"], "GET")

    def test_invalid_method_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.c.policies.builder("agent-1").permit_http(
                method="FETCH", host="api.example.com"
            )

    def test_when_user_external_tagging_normalised(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(
                method="GET",
                host="api.example.com",
                when_user={"email_like": "*@example.com"},
            )
            .permit_http(
                method="POST",
                host="api.example.com",
                when_user={"attribute_equals": {"key": "role", "value": "admin"}},
            )
            .permit_mcp(
                server="gmail",
                tool="send",
                when_user={"trust_equals": "service"},
            )
            .build()
        )
        self.assertEqual(
            spec["rules"][0]["when_user"],
            {"kind": "email_like", "pattern": "*@example.com"},
        )
        self.assertEqual(
            spec["rules"][1]["when_user"],
            {"kind": "attribute_equals", "key": "role", "value": "admin"},
        )
        self.assertEqual(
            spec["rules"][2]["when_user"],
            {"kind": "trust_equals", "trust": "service"},
        )

    def test_when_user_wire_shape_passthrough(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(
                method="GET",
                host="api.example.com",
                when_user={"kind": "email_like", "pattern": "*@example.com"},
            )
            .build()
        )
        self.assertEqual(
            spec["rules"][0]["when_user"],
            {"kind": "email_like", "pattern": "*@example.com"},
        )

    def test_when_user_invalid_trust_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.c.policies.builder("agent-1").permit_http(
                method="GET",
                host="api.example.com",
                when_user={"trust_equals": "admin"},  # not a valid wire value
            )

    def test_when_user_missing_required_keys_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.c.policies.builder("agent-1").permit_http(
                method="GET",
                host="api.example.com",
                when_user={"attribute_equals": {"key": "role"}},  # missing value
            )

    def test_when_user_unknown_discriminant_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.c.policies.builder("agent-1").permit_http(
                method="GET",
                host="api.example.com",
                when_user={"something_else": "x"},
            )

    def test_rule_count_and_reset(self) -> None:
        b = (
            self.c.policies.builder("agent-1")
            .permit_http(method="GET", host="a")
            .permit_http(method="POST", host="a")
        )
        self.assertEqual(b.rule_count, 2)
        b.reset()
        self.assertEqual(b.rule_count, 0)
        self.assertEqual(b.build()["rules"], [])

    def test_build_returns_defensive_copy(self) -> None:
        b = self.c.policies.builder("agent-1").permit_http(
            method="GET", host="api.example.com"
        )
        spec = b.build()
        spec["rules"].append({"kind": "http", "permit": True, "method": "POST", "host": "hacked"})
        spec2 = b.build()
        self.assertEqual(len(spec2["rules"]), 1)


class TestPolicyBuilderApply(unittest.TestCase):
    def setUp(self) -> None:
        self.c = AgentumAdminClient(base_url=BASE, api_key="ak", retries=0)

    def test_apply_posts_spec_and_decodes_response(self) -> None:
        server_body = {
            "compiled_cedar": "permit(principal, action, resource);",
            "applied_at": "2026-04-18T12:00:00Z",
            "policy_id": "agent-1",
        }
        with patch.object(
            self.c._http._session,  # type: ignore[attr-defined]
            "request",
            return_value=_resp(server_body),
        ) as mock:
            res = (
                self.c.policies.builder("agent-1")
                .permit_http(method="GET", host="api.example.com", path_like="/x")
                .forbid_http(method="DELETE", host="api.example.com")
                .apply()
            )
        args = mock.call_args.args
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/policies/declarative/agent-1"))
        sent = mock.call_args.kwargs["json"]
        self.assertEqual(sent["agent_id"], "agent-1")
        self.assertEqual(len(sent["rules"]), 2)
        self.assertEqual(res.compiled_cedar, server_body["compiled_cedar"])
        self.assertEqual(res.applied_at, server_body["applied_at"])
        self.assertEqual(res.policy_id, "agent-1")


# ── Task 1.4.6 — action wildcards + RBAC role shortcuts ─────────────────────


class TestPolicyBuilder146(unittest.TestCase):
    """Task 1.4.6 — action wildcard (G30) + RBAC role shortcut (G31)."""

    def setUp(self) -> None:
        self.c = AgentumAdminClient(base_url=BASE, api_key="ak", retries=0)

    def test_method_wildcard_stays_on_wire(self) -> None:
        # G30: ``method="*"`` round-trips as-is so the server can expand.
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(method="*", host="api.example.com")
            .build()
        )
        self.assertEqual(
            spec["rules"],
            [
                {
                    "kind": "http",
                    "permit": True,
                    "method": "*",
                    "host": "api.example.com",
                }
            ],
        )

    def test_method_wildcard_lowercase_star_also_accepted(self) -> None:
        # Accept the already-uppercase wildcard untouched (no `str.upper()` lift).
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(method="*", host="*")
            .build()
        )
        self.assertEqual(spec["rules"][0]["method"], "*")

    def test_permit_any_and_forbid_any_emit_all_actions_rules(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_any(
                when_user={"attribute_equals": {"key": "role", "value": "admin"}}
            )
            .forbid_any(when_user={"trust_equals": "trusted"})
            .build()
        )
        self.assertEqual(
            spec["rules"],
            [
                {
                    "kind": "all_actions",
                    "permit": True,
                    "when_user": {
                        "kind": "attribute_equals",
                        "key": "role",
                        "value": "admin",
                    },
                },
                {
                    "kind": "all_actions",
                    "permit": False,
                    "when_user": {"kind": "trust_equals", "trust": "trusted"},
                },
            ],
        )

    def test_permit_any_with_no_guard_is_unconditional(self) -> None:
        spec = self.c.policies.builder("agent-1").permit_any().build()
        self.assertEqual(spec["rules"], [{"kind": "all_actions", "permit": True}])

    def test_role_accumulates_into_spec_roles(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .role("admin", allow="*")
            .role(
                "developer",
                allow=[
                    "http.get:*/*",
                    "http.post:api.codeforge.io/api/repos/*/files",
                ],
                deny=["http.post:api.codeforge.io/api/repos/*/prs/*/merge"],
            )
            .role("viewer", allow=["http.get:*/*"])
            .build()
        )
        self.assertEqual(
            spec["roles"],
            {
                "admin": {"allow": "*"},
                "developer": {
                    "allow": [
                        "http.get:*/*",
                        "http.post:api.codeforge.io/api/repos/*/files",
                    ],
                    "deny": ["http.post:api.codeforge.io/api/repos/*/prs/*/merge"],
                },
                "viewer": {"allow": ["http.get:*/*"]},
            },
        )

    def test_role_same_name_replaces(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .role("admin", allow=["http.get:a.example.com"])
            .role("admin", allow="*")
            .build()
        )
        self.assertEqual(spec["roles"], {"admin": {"allow": "*"}})

    def test_role_rejects_empty_name(self) -> None:
        for bad in ("", "   "):
            with self.assertRaises(ValueError):
                self.c.policies.builder("a").role(bad, allow="*")

    def test_role_rejects_invalid_pattern_shape(self) -> None:
        # Strings other than "*" are rejected.
        with self.assertRaises(ValueError):
            self.c.policies.builder("a").role("admin", allow="**")
        # Non-string, non-list shapes are rejected.
        with self.assertRaises(ValueError):
            self.c.policies.builder("a").role("admin", allow={"bad": "shape"})  # type: ignore[arg-type]
        # Empty strings inside the list are rejected.
        with self.assertRaises(ValueError):
            self.c.policies.builder("a").role("admin", allow=["", "http.get:*"])

    def test_user_role_field_sets_and_rejects_empty(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .role("ops", allow="*")
            .user_role_field("group")
            .build()
        )
        self.assertEqual(spec["user_role_field"], "group")
        with self.assertRaises(ValueError):
            self.c.policies.builder("a").user_role_field("")

    def test_reset_clears_rules_roles_and_user_role_field(self) -> None:
        b = (
            self.c.policies.builder("agent-1")
            .permit_http(method="GET", host="api.example.com")
            .role("admin", allow="*")
            .user_role_field("group")
        )
        self.assertEqual(b.rule_count, 1)
        self.assertEqual(b.role_count, 1)
        b.reset()
        self.assertEqual(b.rule_count, 0)
        self.assertEqual(b.role_count, 0)
        spec = b.build()
        self.assertEqual(spec["rules"], [])
        self.assertNotIn("roles", spec)
        self.assertNotIn("user_role_field", spec)

    def test_build_omits_roles_and_field_when_unused(self) -> None:
        spec = (
            self.c.policies.builder("agent-1")
            .permit_http(method="GET", host="api.example.com")
            .build()
        )
        self.assertNotIn("roles", spec)
        self.assertNotIn("user_role_field", spec)

    def test_build_deep_clones_roles(self) -> None:
        b = self.c.policies.builder("agent-1").role("admin", allow="*")
        spec1 = b.build()
        b.role("admin", allow=["http.get:x.example.com"])
        spec2 = b.build()
        self.assertEqual(spec1["roles"], {"admin": {"allow": "*"}})
        self.assertEqual(
            spec2["roles"], {"admin": {"allow": ["http.get:x.example.com"]}}
        )

    def test_codeforge_three_role_dod_roundtrip(self) -> None:
        # Mirrors
        # sdk/typescript/tests/policy-builder.test.ts::"CodeForge 3-role DoD scenario"
        # and the Rust round_trip::codeforge_dsl_matches_reference
        # fixture. The spec that leaves the Python builder is byte-for-byte
        # the same shape that server-side Rust compiles.
        spec = (
            self.c.policies.builder("agent-codeforge")
            .role("admin", allow="*")
            .role(
                "developer",
                allow=[
                    "http.get:*/*",
                    "http.post:api.codeforge.io/api/repos/*/files",
                ],
                deny=["http.post:api.codeforge.io/api/repos/*/prs/*/merge"],
            )
            .role("viewer", allow=["http.get:*/*"])
            .user_role_field("role")
            .build()
        )
        self.assertEqual(spec["agent_id"], "agent-codeforge")
        self.assertEqual(spec["rules"], [])
        self.assertEqual(
            sorted(spec["roles"].keys()), ["admin", "developer", "viewer"]
        )
        self.assertEqual(spec["user_role_field"], "role")


class TestPolicyBuilder148(unittest.TestCase):
    """Task 1.4.8 — G38: ``when_context`` (request body fields)."""

    def setUp(self) -> None:
        self.admin = AgentumAdminClient(base_url=BASE, api_key="ak", retries=0)

    def test_field_greater_than_normalises_to_wire_shape(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .permit_http(
                method="POST",
                host="claims.example.com",
                when_user={"trust_equals": "verified"},
                when_context={"field_greater_than": {"field": "amount", "value": 10000}},
            )
            .build()
        )
        rule = spec["rules"][0]
        self.assertEqual(rule["kind"], "http")
        self.assertEqual(
            rule["when_context"],
            {"kind": "field_greater_than", "field": "amount", "value": 10000},
        )
        self.assertEqual(
            rule["when_user"], {"kind": "trust_equals", "trust": "verified"}
        )

    def test_all_four_variants_accepted(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .permit_http(
                method="GET", host="a", when_context={"field_equals": {"field": "t", "value": "life"}}
            )
            .permit_http(
                method="GET", host="b", when_context={"field_not_equals": {"field": "r", "value": "no"}}
            )
            .permit_http(
                method="GET", host="c", when_context={"field_greater_than": {"field": "a", "value": 100}}
            )
            .permit_http(
                method="GET", host="d", when_context={"field_less_than": {"field": "d", "value": -500}}
            )
            .build()
        )
        kinds = [r["when_context"]["kind"] for r in spec["rules"]]
        self.assertEqual(
            kinds,
            [
                "field_equals",
                "field_not_equals",
                "field_greater_than",
                "field_less_than",
            ],
        )
        self.assertEqual(spec["rules"][3]["when_context"]["value"], -500)

    def test_wire_shape_passthrough_accepted(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .permit_mcp(
                tool="transfer_funds",
                when_context={
                    "kind": "field_greater_than",
                    "field": "amount_usd",
                    "value": 100000,
                },
            )
            .build()
        )
        self.assertEqual(
            spec["rules"][0]["when_context"],
            {"kind": "field_greater_than", "field": "amount_usd", "value": 100000},
        )

    def test_permit_any_with_when_context(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .permit_any(
                when_user={"attribute_equals": {"key": "role", "value": "junior"}},
                when_context={"field_less_than": {"field": "amount", "value": 1000}},
            )
            .build()
        )
        rule = spec["rules"][0]
        self.assertEqual(rule["kind"], "all_actions")
        self.assertEqual(rule["when_context"]["field"], "amount")
        self.assertEqual(rule["when_context"]["value"], 1000)

    def test_non_integer_value_rejected_for_numeric_variants(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_greater_than": {"field": "amount", "value": 10.5}},
            )
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_less_than": {"field": "amount", "value": "500"}},
            )
        # Booleans must not silently become 0/1 despite being ints in Python.
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_greater_than": {"field": "amount", "value": True}},
            )

    def test_non_string_value_rejected_for_equality_variants(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_equals": {"field": "claim_type", "value": 123}},
            )

    def test_empty_or_missing_field_rejected(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_equals": {"field": "   ", "value": "x"}},
            )
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_equals": {"value": "x"}},
            )

    def test_unknown_discriminant_rejected(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaises(ValueError):
            b.permit_http(
                method="POST",
                host="api.example.com",
                when_context={"field_starts_with": {"field": "x", "value": "y"}},
            )

    def test_omitted_when_context_no_key_on_wire(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .permit_http(method="GET", host="api.example.com")
            .build()
        )
        self.assertNotIn("when_context", spec["rules"][0])


# ─────────────────────────────────────────────────────────────────────────
# Task 1.5.9 (G37) — require_approval + approval_config
# ─────────────────────────────────────────────────────────────────────────


class RequireApprovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.admin = AgentumAdminClient(base_url="http://localhost:7071")

    def test_forbid_http_with_require_approval_emits_wire_field(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .forbid_http(
                method="POST",
                host="lab-api",
                path_like="/orders*",
                require_approval=True,
            )
            .build()
        )
        self.assertEqual(
            spec["rules"][0],
            {
                "kind": "http",
                "permit": False,
                "method": "POST",
                "host": "lab-api",
                "path_like": "/orders*",
                "require_approval": True,
            },
        )

    def test_forbid_http_with_approval_config_emits_snake_case(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .forbid_http(
                method="POST",
                host="lab-api",
                require_approval=True,
                approval_config={"required_approvals": 2, "timeout_seconds": 600},
            )
            .build()
        )
        rule = spec["rules"][0]
        self.assertTrue(rule.get("require_approval"))
        self.assertEqual(
            rule["approval_config"],
            {"required_approvals": 2, "timeout_seconds": 600},
        )

    def test_approval_config_without_require_approval_raises(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaisesRegex(ValueError, "require_approval is False"):
            b.forbid_http(
                method="POST",
                host="lab-api",
                approval_config={"required_approvals": 1},
            )

    def test_negative_required_approvals_raises(self) -> None:
        b = self.admin.policies.builder("agent-1")
        with self.assertRaisesRegex(ValueError, "positive int"):
            b.forbid_http(
                method="POST",
                host="lab-api",
                require_approval=True,
                approval_config={"required_approvals": 0},
            )

    def test_forbid_mcp_and_forbid_any_support_require_approval(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .forbid_mcp(
                server="stripe",
                tool="charges.create",
                require_approval=True,
            )
            .forbid_any(
                require_approval=True,
                approval_config={"required_approvals": 1, "timeout_seconds": 300},
            )
            .build()
        )
        self.assertEqual(
            spec["rules"],
            [
                {
                    "kind": "mcp_tool",
                    "permit": False,
                    "server": "stripe",
                    "tool": "charges.create",
                    "require_approval": True,
                },
                {
                    "kind": "all_actions",
                    "permit": False,
                    "require_approval": True,
                    "approval_config": {
                        "required_approvals": 1,
                        "timeout_seconds": 300,
                    },
                },
            ],
        )

    def test_permit_http_has_no_require_approval_kwarg(self) -> None:
        """permit_* helpers must not accept require_approval (keyword-only signature)."""
        b = self.admin.policies.builder("agent-1")
        with self.assertRaises(TypeError):
            b.permit_http(  # type: ignore[call-arg]
                method="POST",
                host="lab-api",
                require_approval=True,
            )

    def test_forbid_http_without_flag_omits_field(self) -> None:
        spec = (
            self.admin.policies.builder("agent-1")
            .forbid_http(method="DELETE", host="api.example.com")
            .build()
        )
        self.assertNotIn("require_approval", spec["rules"][0])
        self.assertNotIn("approval_config", spec["rules"][0])


class ParseHitlAdviceTests(unittest.TestCase):
    def test_none_for_no_advice(self) -> None:
        from agentum_sdk import parse_hitl_advice

        self.assertIsNone(parse_hitl_advice(None))
        self.assertIsNone(parse_hitl_advice([]))
        self.assertIsNone(parse_hitl_advice(["log_reason"]))

    def test_bare_require_hitl(self) -> None:
        from agentum_sdk import parse_hitl_advice

        parsed = parse_hitl_advice(["require_hitl"])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertIsNone(parsed.required_approvals)
        self.assertIsNone(parsed.timeout_seconds)

    def test_parameterised_require_hitl(self) -> None:
        from agentum_sdk import parse_hitl_advice

        parsed = parse_hitl_advice(["require_hitl:approvals=2,timeout=600"])
        assert parsed is not None
        self.assertEqual(parsed.required_approvals, 2)
        self.assertEqual(parsed.timeout_seconds, 600)

    def test_skips_non_hitl_prefixes(self) -> None:
        from agentum_sdk import parse_hitl_advice

        parsed = parse_hitl_advice(["other", "require_hitl:timeout=60"])
        assert parsed is not None
        self.assertIsNone(parsed.required_approvals)
        self.assertEqual(parsed.timeout_seconds, 60)


if __name__ == "__main__":
    unittest.main()
