"""Sprint 3.3 — W3C Trace Context propagation tests."""

from __future__ import annotations

import re
from typing import Any, Dict, List

import pytest
import requests

from agentum_sdk import AgentumClient
from agentum_sdk.admin import AgentumAdminClient
from agentum_sdk.tracing import (
    TraceContext,
    format_traceparent,
    mint_trace_context,
    parse_traceparent,
    resolve_trace_context,
)

TRACEPARENT_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


def test_mint_trace_context_returns_valid_shape() -> None:
    ctx = mint_trace_context()
    assert len(ctx.trace_id) == 32
    assert len(ctx.span_id) == 16
    assert ctx.flags == "01"
    assert set(ctx.trace_id) != {"0"}
    assert set(ctx.span_id) != {"0"}


def test_format_parse_round_trip() -> None:
    ctx = mint_trace_context()
    header = format_traceparent(ctx)
    assert TRACEPARENT_RE.match(header)
    parsed = parse_traceparent(header)
    assert parsed is not None
    assert parsed.trace_id == ctx.trace_id
    assert parsed.span_id == ctx.span_id
    assert parsed.flags == ctx.flags


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "",
        "garbage",
        "00-short-b7ad6b7169203331-01",
        "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        "00-00000000000000000000000000000000-b7ad6b7169203331-01",
        "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
    ],
)
def test_parse_traceparent_rejects_malformed(bad: Any) -> None:
    assert parse_traceparent(bad) is None


class _FixedProvider:
    def __init__(self, ctx: TraceContext) -> None:
        self._ctx = ctx

    def get_active_context(self) -> TraceContext:
        return self._ctx


class _NullProvider:
    def get_active_context(self) -> Any:
        return None


def test_resolve_prefers_provider() -> None:
    fixed = TraceContext(
        trace_id="feedface00000000000000000000dead",
        span_id="1111222233334444",
        flags="01",
    )
    got = resolve_trace_context(_FixedProvider(fixed))
    assert got.trace_id == fixed.trace_id


def test_resolve_falls_back_when_provider_returns_none() -> None:
    got = resolve_trace_context(_NullProvider())
    assert len(got.trace_id) == 32


# ── Integration: client attaches traceparent ────────────────────────────────


class _StubAdapter(requests.adapters.HTTPAdapter):
    """requests adapter that captures outbound headers + body and echoes 200."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: List[Dict[str, Any]] = []

    def send(
        self,
        request: requests.PreparedRequest,
        **kwargs: Any,
    ) -> requests.Response:
        body = request.body
        if isinstance(body, (bytes, bytearray)):
            body = body.decode()
        self.calls.append(
            {
                "url": request.url,
                "headers": dict(request.headers),
                "body": body,
            }
        )
        resp = requests.Response()
        resp.status_code = 200
        resp._content = b'{"ok": true}'
        resp.headers["Content-Type"] = "application/json"
        resp.url = request.url or ""
        return resp


def _install_stub(client: AgentumClient) -> _StubAdapter:
    stub = _StubAdapter()
    # Session adapters are keyed by URL prefix; mounting on "" catches all.
    client._session.mount("http://", stub)
    client._session.mount("https://", stub)
    return stub


def test_agentum_client_attaches_traceparent_on_outbound_calls() -> None:
    client = AgentumClient(
        base_url="http://localhost:7071",
        api_key="ak_test",
    )
    stub = _install_stub(client)
    client.health()
    assert len(stub.calls) == 1
    assert TRACEPARENT_RE.match(stub.calls[0]["headers"]["traceparent"])


def test_agentum_client_provider_wins_over_minter() -> None:
    fixed = TraceContext(
        trace_id="0af7651916cd43dd8448eb211c80319c",
        span_id="b7ad6b7169203331",
        flags="01",
    )
    client = AgentumClient(
        base_url="http://localhost:7071",
        api_key="ak_test",
        tracing_provider=_FixedProvider(fixed),
    )
    stub = _install_stub(client)
    client.health()
    assert (
        stub.calls[0]["headers"]["traceparent"]
        == format_traceparent(fixed)
    )


def test_ingest_audit_event_stamps_trace_id_with_sync_mode() -> None:
    fixed = TraceContext(
        trace_id="11111111111111111111111111111111",
        span_id="2222222222222222",
        flags="01",
    )
    client = AgentumClient(
        base_url="http://localhost:7071",
        api_key="ak_test",
        disable_audit_buffer=True,  # synchronous POST
        tracing_provider=_FixedProvider(fixed),
    )
    stub = _install_stub(client)
    client.ingest_audit_event(
        agent_id="agent-a",
        session_id="sess-a",
        event_type="tool_call",
    )
    import json as _json

    assert len(stub.calls) == 1
    payload = _json.loads(stub.calls[0]["body"])
    assert payload["trace_id"] == fixed.trace_id


def test_admin_client_attaches_traceparent() -> None:
    admin = AgentumAdminClient(
        base_url="http://localhost:7071",
        api_key="ak_test",
    )
    # Admin client uses its own Session; mount same stub semantics on it.
    stub = _StubAdapter()
    admin._http._session.mount("http://", stub)
    admin._http._session.mount("https://", stub)
    try:
        admin.agents.list()
    except Exception:
        # The stub returns `{"ok": true}`; admin agents.list() expects a
        # specific shape and may decode-fail. We only care that the
        # request went out with a traceparent attached.
        pass
    assert len(stub.calls) >= 1
    assert TRACEPARENT_RE.match(stub.calls[0]["headers"]["traceparent"])
