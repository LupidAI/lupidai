"""Unit tests for ensure_agent — the Python mirror of TS `ensureAgent`.

Uses ``responses`` for the sync path and ``httpx.MockTransport`` for the
async path so the wire payload is asserted byte-for-byte against the
contract documented in `agentum_sdk/ensure_agent.py`.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import httpx
import pytest
import responses

from agentum_sdk import (
    AgentumRegistrationError,
    EnsureAgentResult,
    ensure_agent,
    ensure_agent_async,
    ensure_agent_from_env,
)

BASE = "http://agentum.test"
REGISTER_URL = f"{BASE}/api/v1/sdk/register"
API_KEY = "ak_test_key"


# ---------------------------------------------------------------------------
# Sync — `responses`-backed tests
# ---------------------------------------------------------------------------


@responses.activate
def test_first_call_returns_created_true() -> None:
    """A 201 from the server lifts to ``created=True`` and all sync flags."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "11111111-1111-1111-1111-111111111111",
            "tenant_id": "22222222-2222-2222-2222-222222222222",
            "created": True,
            "default_policy_applied": True,
            "declared_tools_synced": True,
            "capabilities_synced": True,
            "mcp_servers_synced": False,
        },
        status=201,
    )

    result = ensure_agent(
        base_url=BASE,
        api_key=API_KEY,
        name="my-agent",
        declared_tools=["search", "send_email"],
    )

    assert isinstance(result, EnsureAgentResult)
    assert result.agent_id == "11111111-1111-1111-1111-111111111111"
    assert result.tenant_id == "22222222-2222-2222-2222-222222222222"
    assert result.created is True
    assert result.default_policy_applied is True
    assert result.declared_tools_synced is True
    assert result.capabilities_synced is True
    assert result.mcp_servers_synced is False


@responses.activate
def test_second_call_returns_created_false() -> None:
    """A 200 (existing agent) lifts to ``created=False``."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "11111111-1111-1111-1111-111111111111",
            "tenant_id": "22222222-2222-2222-2222-222222222222",
            "created": False,
            "default_policy_applied": False,
            "declared_tools_synced": False,
            "capabilities_synced": False,
            "mcp_servers_synced": False,
        },
        status=200,
    )

    result = ensure_agent(
        base_url=BASE,
        api_key=API_KEY,
        name="my-agent",
    )

    assert result.created is False
    assert result.default_policy_applied is False
    assert result.declared_tools_synced is False


@responses.activate
def test_5xx_raises_typed_error() -> None:
    """Non-2xx surfaces as :class:`AgentumRegistrationError` with status+body."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={"error": "boom"},
        status=503,
    )

    with pytest.raises(AgentumRegistrationError) as excinfo:
        ensure_agent(base_url=BASE, api_key=API_KEY, name="my-agent")

    err = excinfo.value
    assert err.status == 503
    assert err.body == {"error": "boom"}
    assert "503" in err.message


@responses.activate
def test_4xx_raises_typed_error_with_text_body() -> None:
    """Non-JSON error bodies are preserved verbatim on the exception."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        body="bad request: name too long",
        status=400,
    )

    with pytest.raises(AgentumRegistrationError) as excinfo:
        ensure_agent(base_url=BASE, api_key=API_KEY, name="my-agent")
    assert excinfo.value.status == 400
    assert excinfo.value.body == "bad request: name too long"


@responses.activate
def test_malformed_body_raises() -> None:
    """A 200 without ``agent_id`` is treated as a server bug, not success."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={"created": True},
        status=200,
    )

    with pytest.raises(AgentumRegistrationError):
        ensure_agent(base_url=BASE, api_key=API_KEY, name="my-agent")


def test_empty_name_raises_value_error() -> None:
    with pytest.raises(ValueError, match="name is required"):
        ensure_agent(base_url=BASE, api_key=API_KEY, name="")


def test_whitespace_name_raises_value_error() -> None:
    with pytest.raises(ValueError, match="name is required"):
        ensure_agent(base_url=BASE, api_key=API_KEY, name="   ")


def test_empty_base_url_raises_value_error() -> None:
    with pytest.raises(ValueError, match="base_url is required"):
        ensure_agent(base_url="", api_key=API_KEY, name="x")


def test_empty_api_key_raises_value_error() -> None:
    with pytest.raises(ValueError, match="api_key is required"):
        ensure_agent(base_url=BASE, api_key="", name="x")


@responses.activate
def test_full_request_body_round_trip() -> None:
    """Every documented field round-trips byte-for-byte through the wire body."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "a",
            "tenant_id": "t",
            "created": True,
            "default_policy_applied": True,
            "declared_tools_synced": True,
            "capabilities_synced": True,
            "mcp_servers_synced": True,
        },
        status=201,
    )

    capabilities = {
        "web_search": True,
        "file_search": False,
        "execute_code": False,
        "image_generation": False,
        "ocr": False,
        "artifacts": True,
        "chain": False,
        "memory": False,
    }
    mcp_servers = [
        {
            "server_name": "firecrawl-mcp",
            "transport": "stdio",
            "upstream": "api.firecrawl.dev",
            "tools": ["scrape_mcp_firecrawl-mcp"],
        }
    ]

    ensure_agent(
        base_url=BASE + "/",  # trailing slash should be stripped
        api_key=API_KEY,
        name="my-agent",
        framework="langgraph",
        purpose="canary",
        declared_tools="tool1, tool2 ,tool3",  # CSV with whitespace
        data_classes=["pii", "phi"],
        capabilities=capabilities,
        mcp_servers=mcp_servers,
        owner_email="owner@example.com",
        shared_user_model=True,
        default_policy=False,
    )

    assert len(responses.calls) == 1
    call = responses.calls[0]
    assert call.request.url == REGISTER_URL
    assert call.request.headers["X-Api-Key"] == API_KEY
    assert call.request.headers["Content-Type"] == "application/json"

    body = json.loads(call.request.body)
    assert body == {
        "name": "my-agent",
        "framework": "langgraph",
        "purpose": "canary",
        "shared_user_model": True,
        "default_policy": False,
        "declared_tools": ["tool1", "tool2", "tool3"],
        "data_classes": ["pii", "phi"],
        "capabilities": capabilities,
        "mcp_servers": mcp_servers,
        "owner_email": "owner@example.com",
    }


@responses.activate
def test_minimal_request_body_omits_optional_fields() -> None:
    """Optional fields stay off the wire when the caller doesn't pass them."""
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "a",
            "tenant_id": "t",
            "created": True,
            "default_policy_applied": True,
            "declared_tools_synced": False,
            "capabilities_synced": False,
            "mcp_servers_synced": False,
        },
        status=201,
    )

    ensure_agent(base_url=BASE, api_key=API_KEY, name="my-agent")

    body = json.loads(responses.calls[0].request.body)
    assert body == {
        "name": "my-agent",
        "framework": "agentum-sdk",
        "purpose": "Agentum SDK auto-registered agent",
        "shared_user_model": False,
        "default_policy": True,
    }
    assert "declared_tools" not in body
    assert "capabilities" not in body
    assert "mcp_servers" not in body
    assert "data_classes" not in body
    assert "owner_email" not in body


# ---------------------------------------------------------------------------
# from_env
# ---------------------------------------------------------------------------


@responses.activate
def test_from_env_pulls_required_fields() -> None:
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "a",
            "tenant_id": "t",
            "created": True,
            "default_policy_applied": True,
            "declared_tools_synced": True,
            "capabilities_synced": False,
            "mcp_servers_synced": False,
        },
        status=201,
    )

    env = {
        "AGENTUM_BASE_URL": BASE,
        "AGENTUM_API_KEY": API_KEY,
        "AGENTUM_AGENT_NAME": "from-env-agent",
        "AGENTUM_AGENT_FRAMEWORK": "crewai",
        "AGENTUM_DECLARED_TOOLS": "alpha, beta ,gamma",
    }

    result = ensure_agent_from_env(env=env)
    assert result.agent_id == "a"

    body = json.loads(responses.calls[0].request.body)
    assert body["name"] == "from-env-agent"
    assert body["framework"] == "crewai"
    assert body["declared_tools"] == ["alpha", "beta", "gamma"]


def test_from_env_missing_required_raises() -> None:
    with pytest.raises(ValueError):
        ensure_agent_from_env(env={"AGENTUM_API_KEY": "ak", "AGENTUM_AGENT_NAME": "n"})


@responses.activate
def test_from_env_overrides_take_precedence() -> None:
    responses.add(
        responses.POST,
        REGISTER_URL,
        json={
            "agent_id": "a",
            "tenant_id": "t",
            "created": False,
            "default_policy_applied": False,
            "declared_tools_synced": False,
            "capabilities_synced": False,
            "mcp_servers_synced": False,
        },
        status=200,
    )

    env = {
        "AGENTUM_BASE_URL": BASE,
        "AGENTUM_API_KEY": API_KEY,
        "AGENTUM_AGENT_NAME": "env-name",
    }
    ensure_agent_from_env(env=env, name="override-name", framework="langgraph")
    body = json.loads(responses.calls[0].request.body)
    assert body["name"] == "override-name"
    assert body["framework"] == "langgraph"


# ---------------------------------------------------------------------------
# Async — httpx.MockTransport
# ---------------------------------------------------------------------------


def _async_handler(expected_body_assertions=None, status=201, payload=None):
    payload = payload or {
        "agent_id": "aid",
        "tenant_id": "tid",
        "created": True,
        "default_policy_applied": True,
        "declared_tools_synced": True,
        "capabilities_synced": False,
        "mcp_servers_synced": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/sdk/register"
        assert request.headers["x-api-key"] == API_KEY
        if expected_body_assertions is not None:
            expected_body_assertions(json.loads(request.content))
        return httpx.Response(status, json=payload)

    return handler


def test_async_first_call_created_true() -> None:
    transport = httpx.MockTransport(_async_handler())

    async def run() -> EnsureAgentResult:
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            return await ensure_agent_async(
                base_url=BASE,
                api_key=API_KEY,
                name="async-agent",
                declared_tools=["t1"],
                client=client,
            )

    result = asyncio.run(run())
    assert result.created is True
    assert result.agent_id == "aid"


def test_async_5xx_raises() -> None:
    transport = httpx.MockTransport(
        _async_handler(status=500, payload={"error": "boom"})
    )

    async def run() -> None:
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            await ensure_agent_async(
                base_url=BASE,
                api_key=API_KEY,
                name="async-agent",
                client=client,
            )

    with pytest.raises(AgentumRegistrationError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.status == 500


def test_async_full_body_round_trip() -> None:
    captured: dict = {}

    def assert_body(body: dict) -> None:
        captured.update(body)

    transport = httpx.MockTransport(_async_handler(expected_body_assertions=assert_body))

    async def run() -> None:
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            await ensure_agent_async(
                base_url=BASE,
                api_key=API_KEY,
                name="async-agent",
                framework="autogen",
                declared_tools=["a", "b"],
                capabilities={"web_search": True},
                shared_user_model=True,
                default_policy=False,
                client=client,
            )

    asyncio.run(run())
    assert captured["name"] == "async-agent"
    assert captured["framework"] == "autogen"
    assert captured["declared_tools"] == ["a", "b"]
    assert captured["capabilities"] == {"web_search": True}
    assert captured["shared_user_model"] is True
    assert captured["default_policy"] is False


def test_async_empty_name_raises() -> None:
    async def run() -> None:
        await ensure_agent_async(base_url=BASE, api_key=API_KEY, name="")

    with pytest.raises(ValueError):
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
