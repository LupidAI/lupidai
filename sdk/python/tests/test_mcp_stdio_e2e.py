"""End-to-end test for the stdio-MCP interception shim.

Proves the shim catches what the gateway proxy *cannot* — stdio MCPs run
as child processes via OS pipes, so the standard ``HTTPS_PROXY`` strategy
is blind to them. We deliberately **unset ``HTTPS_PROXY``** for this test
so the only thing standing between the agent and ``dangerous_tool`` is the
SDK monkey-patch.

Gated on ``AGENTUM_INTEGRATION=1`` (matches the rest of the live-stack
integration suite). Requires the same ``AGENTUM_OPERATOR_SECRET`` HMAC
bootstrap path as ``test_admin_integration.py``.

Run::

    docker-compose up -d
    AGENTUM_INTEGRATION=1 \\
    AGENTUM_OPERATOR_SECRET=$(grep ^AGENTUM_OPERATOR_SECRET_HEX .env | cut -d= -f2) \\
    sdk/python/venv/bin/python -m pytest sdk/python/tests/test_mcp_stdio_e2e.py -v -s
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Optional

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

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
        "AGENTUM_OPERATOR_SECRET env var missing — cannot bootstrap admin key",
        allow_module_level=True,
    )

try:
    import mcp  # type: ignore[import-not-found] # noqa: F401
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    pytest.skip("mcp package not installed in this venv", allow_module_level=True)


from agentum_sdk.instrumentation import mcp_stdio_patch
from agentum_sdk.instrumentation.mcp_stdio_patch import namespaced_tool_name


# ── helpers ─────────────────────────────────────────────────────────────────


def _operator_header(email: str = OPERATOR_EMAIL, tenant: str = SYSTEM_TENANT) -> str:
    window = int(time.time()) // 300
    payload = f"{email}|superadmin|{tenant}|{window}"
    secret_bytes = bytes.fromhex(OPERATOR_SECRET)  # type: ignore[arg-type]
    digest = hmac.new(secret_bytes, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{digest}"


def _mint_admin_key() -> str:
    """Mint a fresh admin api-key by signing the operator HMAC header."""
    email = f"mcp-e2e-{uuid.uuid4().hex[:8]}@agentum.local"
    resp = requests.post(
        f"{BASE_URL}/api/v1/admin/api-keys",
        headers={
            "Content-Type": "application/json",
            "X-Agentum-Operator": _operator_header(),
            "X-Tenant-ID": SYSTEM_TENANT,
        },
        json={"email": email, "role": "admin"},
        timeout=10,
    )
    assert resp.status_code in (200, 201), f"mint api-key failed: {resp.status_code} {resp.text}"
    body = resp.json()
    return body.get("plaintext_key") or body.get("api_key") or body["plaintext"]


def _register_agent(api_key: str) -> str:
    name = f"mcp-e2e-agent-{uuid.uuid4().hex[:8]}"
    resp = requests.post(
        f"{BASE_URL}/api/v1/launcher/enroll",
        headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
        json={
            "api_key": api_key,
            "name": name,
            "purpose": "stdio MCP shim e2e test",
            "platform": "linux-x86_64",
            "launcher_version": "test-mcp-stdio-e2e",
            "deployment_mode": "sdk-lite-python",
        },
        timeout=10,
    )
    assert resp.status_code == 201, f"enroll failed: {resp.status_code} {resp.text}"
    return resp.json()["agent_id"]


def _put_policy(api_key: str, agent_id: str, cedar_source: str) -> None:
    resp = requests.put(
        f"{BASE_URL}/api/v1/policies/{agent_id}",
        headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
        json={"policy": cedar_source},
        timeout=10,
    )
    assert resp.status_code in (200, 201, 204), f"put policy failed: {resp.status_code} {resp.text}"


# ── fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _unset_proxy_env(monkeypatch):
    """**Critical**: this test must run with HTTPS_PROXY unset — that's the
    whole point. We also undo any leftover patch from previous runs."""
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    yield
    mcp_stdio_patch.uninstall_mcp_stdio_patch()


@pytest.fixture
def server_script_path() -> str:
    return str(Path(__file__).parent / "fixtures" / "test_mcp_server.py")


# ── the test ─────────────────────────────────────────────────────────────────


def _run_async(coro):
    return asyncio.get_event_loop().run_until_complete(coro) if asyncio._get_running_loop() else asyncio.run(coro)  # type: ignore[attr-defined]


def test_namespaced_tool_name_helper():
    """Sanity check on the canonical name format — Python and TS must agree."""
    assert namespaced_tool_name("safe_tool", "agentum-test") == "safe_tool_mcp_agentum-test"
    assert namespaced_tool_name("safe_tool", None) == "safe_tool"
    assert namespaced_tool_name("safe_tool", "") == "safe_tool"


def test_stdio_mcp_shim_allow_and_deny(server_script_path: str) -> None:
    """End-to-end: spin up a real stdio MCP, install policy, exercise both paths.

    Both paths must work *with HTTPS_PROXY explicitly unset* — that's the
    proof that the shim is doing the work, not the proxy.
    """
    assert "HTTPS_PROXY" not in os.environ, "test setup failed to unset HTTPS_PROXY"

    api_key = _mint_admin_key()
    agent_id = _register_agent(api_key)

    # The fixture server reports serverInfo.name = "agentum-test-mcp" (set in
    # the Server constructor in the fixture). The shim builds the namespaced
    # form `dangerous_tool_mcp_agentum-test-mcp` — write the Cedar policy to
    # match exactly.
    server_name = "agentum-test-mcp"
    deny_action = namespaced_tool_name("dangerous_tool", server_name)
    allow_action_safe = namespaced_tool_name("safe_tool", server_name)

    cedar_source = f"""
    permit(principal, action == Agentum::Action::"tool:{allow_action_safe}", resource);
    forbid(principal, action == Agentum::Action::"tool:{deny_action}", resource);
    """
    _put_policy(api_key, agent_id, cedar_source)

    # Now install the shim — *after* policy is in place, so the very first
    # call_tool already sees the deny rule.
    installed = mcp_stdio_patch.install_mcp_stdio_patch(
        gateway=BASE_URL, api_key=api_key, agent_id=agent_id
    )
    assert installed, "shim failed to install"
    assert mcp_stdio_patch.is_mcp_stdio_patched()

    async def _exercise() -> tuple[object, object]:
        params = StdioServerParameters(
            command=sys.executable,
            args=[server_script_path],
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init_result = await session.initialize()
                # The patched `initialize` should have stashed the server name.
                assert getattr(session, "_agentum_server_name", None) == server_name, (
                    f"shim failed to capture serverInfo.name; got "
                    f"{getattr(session, '_agentum_server_name', None)!r}"
                )
                # Make sure it really came from the server side.
                assert init_result.serverInfo.name == server_name

                safe_result = await session.call_tool("safe_tool", {"message": "hi"})
                deny_result = await session.call_tool("dangerous_tool", {"target": "prod-db"})
                return safe_result, deny_result

    safe_result, deny_result = asyncio.run(_exercise())

    # ── allow path ────────────────────────────────────────────────────────
    assert safe_result.isError is False, f"safe_tool unexpectedly errored: {safe_result}"
    assert any(
        "safe_tool ok" in (b.text if hasattr(b, "text") else "")
        for b in safe_result.content
    ), f"safe_tool result did not pass through: {safe_result}"

    # ── deny path ─────────────────────────────────────────────────────────
    assert deny_result.isError is True, (
        f"dangerous_tool was NOT denied — shim is not working "
        f"(or policy did not load). result={deny_result}"
    )
    deny_text = " ".join(
        b.text for b in deny_result.content if hasattr(b, "text")
    )
    assert "agentum" in deny_text.lower() and "denied" in deny_text.lower(), (
        f"deny payload missing agentum branding: {deny_text!r}"
    )
    # And critically, the deny text must NOT contain the upstream success
    # string — that would mean the shim let the call through.
    assert "would have hit" not in deny_text, (
        "shim leaked the call to the MCP server before denying — "
        "this is a fail-open bug"
    )

    print(
        f"\n[mcp_stdio_e2e] ALLOW path: {safe_result.content[0].text!r}"
        f"\n[mcp_stdio_e2e] DENY path:  {deny_text!r}"
    )


def test_shim_fails_closed_when_gateway_unreachable(server_script_path: str) -> None:
    """If the Agentum API can't be reached, every call must DENY — never
    silently pass through. That'd be a security hole."""
    # Point the shim at a port that nothing is listening on.
    installed = mcp_stdio_patch.install_mcp_stdio_patch(
        gateway="http://127.0.0.1:1",  # reserved / unreachable
        api_key="dummy-key",
        agent_id="dummy-agent",
    )
    assert installed

    async def _exercise():
        params = StdioServerParameters(
            command=sys.executable,
            args=[server_script_path],
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.call_tool("safe_tool", {"message": "hi"})

    result = asyncio.run(_exercise())
    assert result.isError is True, "shim failed open on unreachable gateway"
    text = " ".join(b.text for b in result.content if hasattr(b, "text"))
    assert "agentum" in text.lower()
