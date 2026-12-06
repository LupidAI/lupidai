"""Tests for ``agentum_sdk.init`` and the auto-monkeypatch layer.

These tests do not hit any real network — every HTTP call to the
Agentum API is intercepted by the ``responses`` library, and OpenAI /
Anthropic SDK calls are intercepted at the Python level by replacing
``_agentum_original_create`` (saved by the patch) with stubs.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, Iterator, List
from unittest import mock

import pytest
import responses

import agentum_sdk
from agentum_sdk import init as agentum_init
from agentum_sdk.evaluation import (
    clear_cache,
    clear_config,
    evaluate_tool_call,
    get_config,
)
from agentum_sdk.instrumentation import openai_patch, anthropic_patch


BASE_URL = "http://agentum.test:7071"
API_KEY = "ak_test_operator"
AGENT_NAME = "unit-test-agent"


@pytest.fixture(autouse=True)
def _reset_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Wipe init state, env vars, decision cache, and patches between tests."""
    monkeypatch.setenv("AGENTUM_BASE_URL", BASE_URL)
    monkeypatch.setenv("AGENTUM_API_KEY", API_KEY)
    monkeypatch.setenv("AGENTUM_AGENT_NAME", AGENT_NAME)
    monkeypatch.setenv("AGENTUM_AGENT_FRAMEWORK", "unit-test")
    agentum_sdk.reset_for_tests()
    clear_cache()
    yield
    agentum_sdk.reset_for_tests()
    clear_cache()


def _register_response() -> Dict[str, Any]:
    return {
        "agent_id": "agent-123",
        "tenant_id": "tenant-1",
        "created": False,
        "default_policy_applied": False,
        "declared_tools_synced": False,
    }


@responses.activate
def test_init_is_idempotent() -> None:
    responses.post(
        f"{BASE_URL}/api/v1/sdk/register",
        json=_register_response(),
        status=200,
    )
    first = agentum_init()
    second = agentum_init()
    assert first.agent_id == "agent-123"
    assert first is second  # idempotent — same dataclass returned
    assert agentum_sdk.is_initialised()


@responses.activate
def test_openai_patch_pass_through_on_allow() -> None:
    """Allow decision → response is returned untouched."""
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={"decision": "allow", "ttl_ms": 15_000},
        status=200,
    )
    agentum_init()

    from openai.resources.chat.completions import Completions

    assert getattr(Completions, "_agentum_patched", False) is True

    fake_message = mock.MagicMock()
    fake_message.tool_calls = [
        mock.MagicMock(
            id="call_1",
            type="function",
            function=mock.MagicMock(name="search", arguments='{"q":"hello"}'),
        )
    ]
    # MagicMock's auto-name attribute clashes with .function.name; force it.
    fake_message.tool_calls[0].function.name = "search_web"
    fake_message.content = ""
    fake_choice = mock.MagicMock(message=fake_message, finish_reason="tool_calls")
    fake_response = mock.MagicMock(choices=[fake_choice])

    original = Completions._agentum_original_create_sync  # type: ignore[attr-defined]
    with mock.patch.object(
        Completions,
        "_agentum_original_create_sync",
        return_value=fake_response,
    ):
        # Re-bind so the patched method picks up the mocked original.
        Completions.create = openai_patch.install.__wrapped__ if False else Completions.create  # type: ignore[assignment]
        result = Completions.create(mock.MagicMock())  # type: ignore[arg-type]

    # tool_calls preserved (allow path).
    assert result.choices[0].message.tool_calls is not None
    _ = original  # keep ref


@responses.activate
def test_openai_patch_rewrites_on_deny() -> None:
    """Deny decision → tool_calls dropped, content gets a polite refusal."""
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={
            "decision": "deny",
            "rule_id": "rule-block-search",
            "reason": "search disallowed",
            "ttl_ms": 15_000,
        },
        status=200,
    )
    agentum_init()

    from openai.resources.chat.completions import Completions

    fake_call = mock.MagicMock(id="c1", type="function")
    fake_call.function = mock.MagicMock(arguments='{"q":"x"}')
    fake_call.function.name = "search_web"

    fake_message = mock.MagicMock(tool_calls=[fake_call], content="")
    fake_choice = mock.MagicMock(message=fake_message, finish_reason="tool_calls")
    fake_response = mock.MagicMock(choices=[fake_choice])

    with mock.patch.object(
        Completions,
        "_agentum_original_create_sync",
        return_value=fake_response,
    ):
        result = Completions.create(mock.MagicMock())  # type: ignore[arg-type]

    assert result.choices[0].message.tool_calls in (None, [])
    assert "blocked by policy" in result.choices[0].message.content
    assert result.choices[0].finish_reason == "stop"


@responses.activate
def test_openai_streaming_tool_calls_accumulate_across_chunks() -> None:
    """Streaming chunks are accumulated by index then evaluated on finish."""
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={"decision": "deny", "reason": "no", "ttl_ms": 1000},
        status=200,
    )
    agentum_init()

    # Build chunks: name first, then arguments split into 3 fragments,
    # then the finish-reason chunk. Each chunk is a plain dict — the
    # patch reads via dict-or-attribute access.
    chunks: List[Dict[str, Any]] = [
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_x",
                                "function": {"name": "exec_shell", "arguments": ""},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": '{"cmd":'}}
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": '"rm '}}
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {"index": 0, "function": {"arguments": '-rf /"}'}}
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
    ]

    # Force the patch to treat our list as a stream by stubbing _is_stream.
    from agentum_sdk.instrumentation import openai_patch as op

    with mock.patch.object(op, "_is_stream", return_value=True):
        from openai.resources.chat.completions import Completions

        with mock.patch.object(
            Completions, "_agentum_original_create_sync", return_value=iter(chunks)
        ):
            out = list(Completions.create(mock.MagicMock()))  # type: ignore[arg-type]

    # Last forwarded chunk should have finish_reason "stop" because the
    # only call was denied, and its delta should carry the deny notice.
    last = out[-1]
    assert last["choices"][0]["finish_reason"] == "stop"
    assert "blocked by policy" in (last["choices"][0]["delta"]["content"] or "")


@responses.activate
def test_anthropic_patch_rewrites_on_deny() -> None:
    """Non-streaming Anthropic tool_use blocks are removed on deny."""
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={"decision": "deny", "reason": "nope", "ttl_ms": 0},
        status=200,
    )
    agentum_init()

    from anthropic.resources.messages import Messages

    fake_block = {
        "type": "tool_use",
        "name": "delete_database",
        "input": {"db": "prod"},
        "id": "tu_1",
    }
    fake_response = mock.MagicMock(content=[fake_block], stop_reason="tool_use")

    with mock.patch.object(
        Messages, "_agentum_original_create_sync", return_value=fake_response
    ):
        out = Messages.create(mock.MagicMock())  # type: ignore[arg-type]

    types = [b.get("type") if isinstance(b, dict) else getattr(b, "type", None) for b in out.content]
    assert "tool_use" not in types
    assert "text" in types
    assert out.stop_reason == "end_turn"


@responses.activate
def test_anthropic_streaming_tool_use_accumulates() -> None:
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={"decision": "allow", "ttl_ms": 1000},
        status=200,
    )
    agentum_init()

    events = [
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "tool_use",
                "id": "tu_42",
                "name": "search",
                "input": {},
            },
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": '{"q":'},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": '"hello"}'},
        },
        {"type": "content_block_stop", "index": 0},
    ]

    from anthropic.resources.messages import Messages

    with mock.patch.object(
        Messages, "_agentum_original_create_sync", return_value=iter(events)
    ):
        out = list(Messages.create(mock.MagicMock(), stream=True))  # type: ignore[call-arg]

    # On allow we replay start + delta + original stop = 3 events.
    types = [e.get("type") if isinstance(e, dict) else getattr(e, "type", None) for e in out]
    assert types == ["content_block_start", "content_block_delta", "content_block_stop"]


@responses.activate
def test_cedar_client_caches_decisions() -> None:
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    eval_resp = responses.post(
        f"{BASE_URL}/api/v1/sdk/evaluate-tool-call",
        json={"decision": "allow", "ttl_ms": 60_000},
        status=200,
    )
    agentum_init()

    d1 = evaluate_tool_call("search", {"q": "x"})
    d2 = evaluate_tool_call("search", {"q": "x"})
    d3 = evaluate_tool_call("search", {"q": "x"})

    assert d1.allowed and d2.allowed and d3.allowed
    # Only one HTTP call despite three evaluations.
    assert eval_resp.call_count == 1


@responses.activate
def test_unpatch_restores_originals() -> None:
    responses.post(f"{BASE_URL}/api/v1/sdk/register", json=_register_response(), status=200)
    agentum_init()

    from openai.resources.chat.completions import Completions
    from anthropic.resources.messages import Messages

    assert getattr(Completions, "_agentum_patched", False) is True
    assert getattr(Messages, "_agentum_patched", False) is True

    agentum_sdk.reset_for_tests()

    assert getattr(Completions, "_agentum_patched", False) is False
    assert getattr(Messages, "_agentum_patched", False) is False
    assert get_config() is None
