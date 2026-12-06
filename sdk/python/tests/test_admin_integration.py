"""Live end-to-end integration tests for the admin-plane SDK.

Gated on ``AGENTUM_INTEGRATION=1`` so normal CI (which has no live server
handy) doesn't break. Run locally with the dev stack up::

    docker-compose up -d
    AGENTUM_INTEGRATION=1 \
    AGENTUM_OPERATOR_SECRET=$(grep ^AGENTUM_OPERATOR_SECRET_HEX .env | cut -d= -f2) \
    .venv/bin/python -m pytest tests/test_admin_integration.py -v

The suite bootstraps a real SuperAdmin API key by signing an
``X-Agentum-Operator`` header (same HMAC scheme ``scripts/mint-admin-key.sh``
uses), then exercises every admin-surface verb against the running
server.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
import time
import uuid
from typing import Optional

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import (
    AgentumAdminClient,
    AgentumAgentAdminClient,
    AgentumPermissionError,
    AgentumScopeMismatchError,
)
from agentum_sdk.admin.models import MintApiKeyResponse


INTEGRATION_ENABLED = os.environ.get("AGENTUM_INTEGRATION") == "1"

if not INTEGRATION_ENABLED:
    pytest.skip(
        "live integration tests disabled — set AGENTUM_INTEGRATION=1 to run",
        allow_module_level=True,
    )

BASE_URL = os.environ.get("AGENTUM_API_URL", "http://localhost:7071")
OPERATOR_SECRET = os.environ.get("AGENTUM_OPERATOR_SECRET")
OPERATOR_EMAIL = os.environ.get("AGENTUM_OPERATOR_EMAIL", "bootstrap@agentum.local")
SYSTEM_TENANT = os.environ.get(
    "AGENTUM_TENANT_ID", "00000000-0000-0000-0000-000000000001"
)

if not OPERATOR_SECRET:
    pytest.skip(
        "AGENTUM_OPERATOR_SECRET env var missing — cannot bootstrap SuperAdmin key",
        allow_module_level=True,
    )


def _operator_header(email: str = OPERATOR_EMAIL, tenant: str = SYSTEM_TENANT) -> str:
    """Build the same HMAC-signed header ``scripts/mint-admin-key.sh`` uses."""
    window = int(time.time()) // 300
    payload = f"{email}|superadmin|{tenant}|{window}"
    secret_bytes = bytes.fromhex(OPERATOR_SECRET)  # type: ignore[arg-type]
    digest = hmac.new(secret_bytes, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{digest}"


def _mint_via_operator_header(
    *, email: str, role: str, agent_scope: Optional[str] = None
) -> MintApiKeyResponse:
    """Bootstrap an API key directly against ``POST /admin/api-keys`` using
    the operator-header short-circuit. Returns the parsed plaintext."""
    body: dict = {"email": email, "role": role}
    if agent_scope is not None:
        body["agent_scope"] = agent_scope
    resp = requests.post(
        f"{BASE_URL}/api/v1/admin/api-keys",
        json=body,
        headers={
            "Content-Type": "application/json",
            "X-Agentum-Operator": _operator_header(),
        },
        timeout=15,
    )
    resp.raise_for_status()
    return MintApiKeyResponse.from_server(resp.json())


@pytest.fixture(scope="module")
def superadmin_key() -> str:
    """Mint a fresh SuperAdmin key scoped to the system tenant."""
    key = _mint_via_operator_header(
        email=f"sdk-e2e-{uuid.uuid4().hex[:8]}@test.local",
        role="superadmin",
    )
    return key.plaintext


@pytest.fixture(scope="module")
def admin(superadmin_key: str):
    c = AgentumAdminClient(base_url=BASE_URL, api_key=superadmin_key)
    yield c
    c.close()


# ── Agent lifecycle end-to-end ──────────────────────────────────────────


def test_agent_register_get_list(admin: AgentumAdminClient) -> None:
    name = f"e2e-bot-{uuid.uuid4().hex[:6]}"
    reg = admin.agents.register(
        name=name,
        owner_email="e2e@test.local",
        purpose="integration test",
    )
    assert reg.agent_id
    fetched = admin.agents.get(reg.agent_id)
    assert fetched.agent_id == reg.agent_id

    all_agents = admin.agents.list(limit=200)
    assert any(a.agent_id == reg.agent_id for a in all_agents)


def test_agent_quarantine_then_restore(admin: AgentumAdminClient) -> None:
    name = f"e2e-quarantine-{uuid.uuid4().hex[:6]}"
    reg = admin.agents.register(
        name=name,
        owner_email="e2e@test.local",
        purpose="quarantine lifecycle",
    )
    admin.agents.quarantine(reg.agent_id)
    admin.agents.restore(reg.agent_id)


# ── Policies end-to-end ─────────────────────────────────────────────────


def test_policy_put_get_reload(admin: AgentumAdminClient) -> None:
    name = f"e2e-policy-{uuid.uuid4().hex[:6]}"
    reg = admin.agents.register(
        name=name, owner_email="e2e@test.local", purpose="policy e2e"
    )
    cedar = "permit(principal, action, resource);"
    admin.policies.put(reg.agent_id, cedar)
    rec = admin.policies.get(reg.agent_id)
    assert rec.source is not None
    assert "permit" in rec.source
    admin.policies.reload()


# ── API keys end-to-end ─────────────────────────────────────────────────


def test_api_key_mint_rotate_revoke(admin: AgentumAdminClient) -> None:
    email = f"rot-{uuid.uuid4().hex[:8]}@test.local"
    minted = admin.api_keys.mint(email=email, role="operator")
    assert minted.plaintext.startswith("ak_") or len(minted.plaintext) >= 16

    rotated = admin.api_keys.rotate(minted.id, grace_seconds=300)
    assert rotated.new_key_id and rotated.new_key_id != minted.id
    assert rotated.old_key_id == minted.id

    admin.api_keys.revoke(rotated.new_key_id)


def test_api_keys_list_contains_minted(admin: AgentumAdminClient) -> None:
    email = f"list-{uuid.uuid4().hex[:8]}@test.local"
    minted = admin.api_keys.mint(email=email, role="viewer")
    rows = admin.api_keys.list()
    assert any(r.id == minted.id for r in rows)


# ── MCP end-to-end ──────────────────────────────────────────────────────


def test_mcp_server_lifecycle(admin: AgentumAdminClient) -> None:
    name = f"e2e-mcp-{uuid.uuid4().hex[:6]}"
    srv = admin.mcp.register_server(
        name=name,
        url="http://mcp.test.invalid:9999",
        description="e2e-only — never contacted",
    )
    assert srv.server_id

    reg = admin.agents.register(
        name=f"mcp-agent-{uuid.uuid4().hex[:6]}",
        owner_email="e2e@test.local",
        purpose="mcp e2e",
    )
    admin.mcp.grant_access(srv.server_id, reg.agent_id, ["*"])
    admin.mcp.revoke_access(srv.server_id, reg.agent_id)
    admin.mcp.delete_server(srv.server_id)


# ── Scoped agent admin client end-to-end ────────────────────────────────


def test_agent_scoped_verify_and_policy(admin: AgentumAdminClient) -> None:
    reg = admin.agents.register(
        name=f"scoped-{uuid.uuid4().hex[:6]}",
        owner_email="e2e@test.local",
        purpose="scoped e2e",
    )
    scoped = admin.api_keys.mint(
        email=f"scoped-{uuid.uuid4().hex[:8]}@test.local",
        role="admin",
        agent_scope=reg.agent_id,
    )
    c = AgentumAgentAdminClient(
        base_url=BASE_URL,
        api_key=scoped.plaintext,
        agent_id=reg.agent_id,
    )
    try:
        who = c.verify()
        assert who.agent_scope == reg.agent_id

        c.policies.put("permit(principal, action, resource);")
        got = c.policies.get()
        assert got.source and "permit" in got.source
    finally:
        c.close()
        admin.api_keys.revoke(scoped.id)


def test_agent_scoped_rejects_wrong_agent(admin: AgentumAdminClient) -> None:
    reg = admin.agents.register(
        name=f"scoped-mismatch-{uuid.uuid4().hex[:6]}",
        owner_email="e2e@test.local",
        purpose="scope mismatch e2e",
    )
    scoped = admin.api_keys.mint(
        email=f"mismatch-{uuid.uuid4().hex[:8]}@test.local",
        role="admin",
        agent_scope=reg.agent_id,
    )
    # Use the key with a DIFFERENT agent_id — verify() must raise.
    c = AgentumAgentAdminClient(
        base_url=BASE_URL,
        api_key=scoped.plaintext,
        agent_id="a-99999999-0000-0000-0000-000000000000",
    )
    try:
        with pytest.raises(AgentumScopeMismatchError):
            c.verify()
    finally:
        c.close()
        admin.api_keys.revoke(scoped.id)


def test_agent_scoped_key_cannot_register_agent(admin: AgentumAdminClient) -> None:
    """Scoped keys must be server-rejected for cross-agent verbs (reject_scoped_key)."""
    reg = admin.agents.register(
        name=f"no-escalation-{uuid.uuid4().hex[:6]}",
        owner_email="e2e@test.local",
        purpose="scope escalation e2e",
    )
    scoped = admin.api_keys.mint(
        email=f"escalate-{uuid.uuid4().hex[:8]}@test.local",
        role="admin",
        agent_scope=reg.agent_id,
    )
    escalated = AgentumAdminClient(base_url=BASE_URL, api_key=scoped.plaintext)
    try:
        with pytest.raises(AgentumPermissionError):
            escalated.agents.register(
                name="should-fail",
                owner_email="x@y.z",
                purpose="should be rejected",
            )
    finally:
        escalated.close()
        admin.api_keys.revoke(scoped.id)


# ── Whoami direct test (skipped through admin client) ───────────────────


def test_whoami_echoes_identity(admin: AgentumAdminClient) -> None:
    """The admin client doesn't expose /whoami directly, but the agent-scoped
    client does. A superadmin unscoped key must report agent_scope == None."""
    # Mint an admin (not superadmin) unscoped key so agent_scope is None.
    k = admin.api_keys.mint(
        email=f"whoami-{uuid.uuid4().hex[:8]}@test.local",
        role="admin",
    )
    try:
        # Use the AgentumAgentAdminClient plumbing but expect a scope-mismatch
        # raise when we ask for a specific agentId — that confirms /whoami ran
        # AND the key is unscoped.
        c = AgentumAgentAdminClient(
            base_url=BASE_URL,
            api_key=k.plaintext,
            agent_id="a-00000000-0000-0000-0000-000000000000",
        )
        try:
            with pytest.raises(AgentumScopeMismatchError) as cm:
                c.verify()
            assert cm.value.actual is None
        finally:
            c.close()
    finally:
        admin.api_keys.revoke(k.id)
