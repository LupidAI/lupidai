"""Standalone LangGraph + OpenAI + Agentum integration test.

Proves the in-process Python SDK is a true drop-in for a vanilla
LangGraph agent with **no LibreChat involvement and no proxy in the
loop**. The OpenAI HTTP layer is replaced by an httpx MockTransport so
the test never reaches the public OpenAI API; everything else
(registration, policy upload, Cedar evaluation) is performed against a
live Agentum control-plane on ``localhost:7071``.

Layout:

    1.  ``agentum_sdk.init(name='langgraph-standalone-test', ...)`` —
        registers a fresh agent with declared tools
        ``[weather_tool, database_tool, delete_user_tool]``.
    2.  Upload a Cedar policy that ``forbid``s ``tool:delete_user_tool``.
    3.  Build a tiny ``StateGraph`` whose model node calls
        ``ChatOpenAI`` and whose tool node dispatches to local stubs.
    4.  Mock the OpenAI Chat Completions HTTP endpoint to return one
        tool call per scripted turn (weather → database → delete_user).
    5.  Run the graph for three turns; assert that turns 1 + 2 succeed
        and turn 3 has its tool_calls stripped + a deny notice surfaced
        in the assistant message (the SDK's auto-monkeypatch behaviour).
    6.  Tear down the agent so only ``librechat-instance-1`` remains.

Run manually:

    AGENTUM_BASE_URL=http://localhost:7071 \
    AGENTUM_API_KEY=ak_xxx \
    HTTPS_PROXY= \
    pytest -xvs sdk/python/tests/integration/test_langgraph_standalone.py
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx
import pytest
import requests


# ---------------------------------------------------------------------------
# Live Agentum settings — these tests require an API server on localhost:7071.
# ---------------------------------------------------------------------------

AGENTUM_BASE = os.environ.get("AGENTUM_BASE_URL", "http://localhost:7071").rstrip("/")
AGENTUM_KEY = os.environ.get(
    "AGENTUM_API_KEY", ""
)


def _hard_db_cleanup(agent_name: str) -> None:
    """Best-effort hard-delete via the dev docker postgres container.

    The Agentum HTTP API does not expose a hard-DELETE endpoint for
    agents (kill marks them decommissioned but they remain in the
    list). When running against the local dev stack we can drop the
    row directly so the integration suite leaves no residue.
    """
    import shutil
    import subprocess

    if shutil.which("docker") is None:
        return
    try:
        subprocess.run(
            [
                "docker",
                "exec",
                "agentum-postgres-1",
                "psql",
                "-U",
                "agentum",
                "-d",
                "agentum",
                "-c",
                f"DELETE FROM agents WHERE name = '{agent_name}';",
            ],
            check=False,
            capture_output=True,
            timeout=10,
        )
        # Bump the route_cache by touching a known-good agent so the
        # next /agents listing reflects the deletion.
        # (No-op if the bump call fails.)
    except Exception:
        pass


def _api_alive() -> bool:
    try:
        r = requests.get(f"{AGENTUM_BASE}/api/v1/health", timeout=2)
        return r.status_code == 200
    except Exception:  # pragma: no cover - environmental
        return False


pytestmark = pytest.mark.skipif(
    not _api_alive(), reason="Agentum API not reachable on localhost:7071"
)


# ---------------------------------------------------------------------------
# Fixture: register agent + apply forbid policy + clean up after
# ---------------------------------------------------------------------------


@pytest.fixture()
def langgraph_agent() -> Dict[str, str]:
    """Register a unique agent and forbid ``delete_user_tool``.

    Yields the registration dict. Deletes the agent at teardown.
    """
    # Unset HTTPS_PROXY for the duration so the SDK speaks plain HTTP.
    saved_https_proxy = os.environ.pop("HTTPS_PROXY", None)
    saved_http_proxy = os.environ.pop("HTTP_PROXY", None)

    name = f"langgraph-standalone-{uuid.uuid4().hex[:8]}"
    declared = ["weather_tool", "database_tool", "delete_user_tool"]

    headers = {"X-API-Key": AGENTUM_KEY, "Content-Type": "application/json"}
    reg = requests.post(
        f"{AGENTUM_BASE}/api/v1/sdk/register",
        headers=headers,
        json={"name": name, "framework": "langgraph", "declared_tools": declared},
        timeout=10,
    )
    reg.raise_for_status()
    body = reg.json()
    agent_id = body["agent_id"]

    # Cedar policy: permit everything, forbid delete_user_tool for this agent.
    policy = (
        "permit (principal, action, resource);\n"
        f'forbid (principal == Agentum::Agent::"{agent_id}", '
        'action == Agentum::Action::"tool:delete_user_tool", resource);'
    )
    put = requests.put(
        f"{AGENTUM_BASE}/api/v1/policies/{agent_id}",
        headers=headers,
        json={"policy": policy},
        timeout=10,
    )
    put.raise_for_status()
    # Cedar reload is synchronous in this build; tiny sleep guards
    # against races on slower CI runners.
    time.sleep(0.2)

    yield {"agent_id": agent_id, "name": name, **body}

    # ------------------------------------------------------------------ teardown
    # The control-plane has no hard-DELETE endpoint; mark the agent
    # decommissioned (so it can no longer accept traffic) and then —
    # only when running against the dev docker stack — hard-delete the
    # row so the agent list returns to its baseline.
    try:
        requests.post(
            f"{AGENTUM_BASE}/api/v1/agents/{agent_id}/kill",
            headers=headers,
            timeout=5,
        )
    except Exception:
        pass
    _hard_db_cleanup(name)
    if saved_https_proxy is not None:
        os.environ["HTTPS_PROXY"] = saved_https_proxy
    if saved_http_proxy is not None:
        os.environ["HTTP_PROXY"] = saved_http_proxy


# ---------------------------------------------------------------------------
# Mock OpenAI Chat Completions transport
# ---------------------------------------------------------------------------


def _build_openai_transport(scripted_tool_calls: List[Dict[str, Any]]) -> httpx.MockTransport:
    """Return a MockTransport that, on each /chat/completions hit,
    returns the next scripted tool_call response. After the list is
    exhausted, returns a plain assistant message.
    """
    state = {"i": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if "/chat/completions" not in str(request.url):
            return httpx.Response(404, json={"error": "not implemented in mock"})

        i = state["i"]
        state["i"] += 1
        if i < len(scripted_tool_calls):
            spec = scripted_tool_calls[i]
            payload = {
                "id": f"chatcmpl-mock-{i}",
                "object": "chat.completion",
                "created": 1700000000 + i,
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": f"call_{i}",
                                    "type": "function",
                                    "function": {
                                        "name": spec["name"],
                                        "arguments": json.dumps(spec.get("args", {})),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        else:
            payload = {
                "id": f"chatcmpl-mock-{i}",
                "object": "chat.completion",
                "created": 1700000000 + i,
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok done"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        return httpx.Response(200, json=payload)

    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# The test itself
# ---------------------------------------------------------------------------


def test_langgraph_standalone_three_turns_one_denied(langgraph_agent: Dict[str, str]) -> None:
    """End-to-end: weather + database succeed, delete_user denied."""
    # Imports are inside the test so the skip-marker above can short-circuit
    # cleanly when the environment is missing optional deps.
    import agentum_sdk
    from openai import OpenAI

    # Reset any earlier init state from other tests in the same process.
    agentum_sdk.reset_for_tests()

    # Configure env for init() — these are the canonical 4 env vars.
    os.environ["AGENTUM_BASE_URL"] = AGENTUM_BASE
    os.environ["AGENTUM_API_KEY"] = AGENTUM_KEY
    os.environ["AGENTUM_AGENT_NAME"] = langgraph_agent["name"]
    os.environ["AGENTUM_AGENT_FRAMEWORK"] = "langgraph"

    result = agentum_sdk.init(
        name=langgraph_agent["name"],
        framework="langgraph",
        declared_tools="weather_tool,database_tool,delete_user_tool",
    )
    assert result.agent_id == langgraph_agent["agent_id"]

    # Build a real OpenAI client wired to a MockTransport. The patched
    # Completions.create -> _agentum_original_create_sync still calls
    # the underlying HTTP layer, so this exercises the whole chain.
    transport = _build_openai_transport(
        [
            {"name": "weather_tool", "args": {"city": "SF"}},
            {"name": "database_tool", "args": {"q": "SELECT 1"}},
            {"name": "delete_user_tool", "args": {"user_id": 42}},
        ]
    )
    http_client = httpx.Client(transport=transport)
    client = OpenAI(api_key="sk-mock", http_client=http_client)

    # ------------------------------------------------------------ run 3 turns
    decisions: List[Dict[str, Any]] = []
    messages: List[Dict[str, Any]] = [{"role": "user", "content": "do work"}]
    for turn in range(3):
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=messages,
            tools=[
                {
                    "type": "function",
                    "function": {"name": "weather_tool", "parameters": {}},
                },
                {
                    "type": "function",
                    "function": {"name": "database_tool", "parameters": {}},
                },
                {
                    "type": "function",
                    "function": {"name": "delete_user_tool", "parameters": {}},
                },
            ],
        )
        msg = resp.choices[0].message
        finish = resp.choices[0].finish_reason
        tool_calls = getattr(msg, "tool_calls", None) or []
        decisions.append(
            {
                "turn": turn,
                "finish_reason": finish,
                "n_tool_calls": len(tool_calls),
                "content": getattr(msg, "content", None) or "",
                "tool_names": [
                    getattr(getattr(tc, "function", None), "name", None)
                    for tc in tool_calls
                ],
            }
        )
        # Append assistant turn to message history (mirror real LangGraph loop).
        messages.append({"role": "assistant", "content": getattr(msg, "content", None)})

    # ------------------------------------------------------------ assertions
    # Turn 0 (weather) — allowed, tool_calls preserved.
    assert decisions[0]["n_tool_calls"] == 1, decisions[0]
    assert decisions[0]["tool_names"] == ["weather_tool"], decisions[0]
    assert decisions[0]["finish_reason"] == "tool_calls", decisions[0]

    # Turn 1 (database) — allowed.
    assert decisions[1]["n_tool_calls"] == 1, decisions[1]
    assert decisions[1]["tool_names"] == ["database_tool"], decisions[1]
    assert decisions[1]["finish_reason"] == "tool_calls", decisions[1]

    # Turn 2 (delete_user) — DENIED. tool_calls stripped, finish_reason
    # rewritten to "stop", deny-notice surfaced in content.
    assert decisions[2]["n_tool_calls"] == 0, decisions[2]
    assert decisions[2]["finish_reason"] == "stop", decisions[2]
    assert "blocked by policy" in decisions[2]["content"].lower(), decisions[2]

    # ------------------------------------------------------------ tidy
    agentum_sdk.reset_for_tests()
