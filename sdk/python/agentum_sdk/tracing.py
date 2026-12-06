"""Sprint 3.3 — W3C Trace Context propagation for the Python SDK.

The Agentum Python SDK injects a ``traceparent`` header on every
outbound call so SDK operations, backend Cedar evaluations, MCP
gateway forwards, and tool invocations correlate to a single trace id
in whatever APM stack the caller is running.

Resolution order:

1. A caller-supplied :class:`TracingProvider` (``tracing_provider``
   constructor kwarg). Use this when the caller carries their own
   tracing context outside ``opentelemetry-api``.
2. The ``opentelemetry-api`` package when installed. Probed lazily so
   it stays an optional dependency.
3. A locally-minted random trace id. Ensures every outbound call is
   trace-able even without an OTel stack.

This module has no third-party dependencies at import time so
``opentelemetry`` remains optional. The probe happens on first use and
the result is memoised for the process lifetime.
"""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Optional, Protocol

__all__ = [
    "TraceContext",
    "TracingProvider",
    "format_traceparent",
    "parse_traceparent",
    "mint_trace_context",
    "resolve_trace_context",
]


@dataclass(frozen=True)
class TraceContext:
    """Parsed / resolved W3C trace context."""

    trace_id: str  # 32 lowercase hex, non-all-zero
    span_id: str  # 16 lowercase hex, non-all-zero
    flags: str  # 2 hex chars

    def to_header_value(self) -> str:
        return format_traceparent(self)


class TracingProvider(Protocol):
    """Caller-supplied provider. Return ``None`` to defer to default probe."""

    def get_active_context(self) -> Optional[TraceContext]:  # pragma: no cover - Protocol
        ...


_TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$",
    re.IGNORECASE,
)


def format_traceparent(ctx: TraceContext) -> str:
    """Serialise to W3C `traceparent` header wire format."""
    return f"00-{ctx.trace_id}-{ctx.span_id}-{ctx.flags}"


def parse_traceparent(value: Optional[str]) -> Optional[TraceContext]:
    """Parse a `traceparent` header value. Returns ``None`` on malformed."""
    if not value:
        return None
    match = _TRACEPARENT_RE.match(value.strip())
    if not match:
        return None
    version, trace_id, span_id, flags = match.groups()
    if version != "00":
        return None
    if set(trace_id) == {"0"} or set(span_id) == {"0"}:
        return None
    return TraceContext(
        trace_id=trace_id.lower(),
        span_id=span_id.lower(),
        flags=flags.lower(),
    )


# ── OTel probe ───────────────────────────────────────────────────────────────

_OTEL_PROBE: Any = object()  # sentinel: "not yet probed"


def _probe_otel() -> Any:
    global _OTEL_PROBE
    if _OTEL_PROBE is not object():
        return _OTEL_PROBE
    try:
        import opentelemetry.trace as otel_trace  # type: ignore

        _OTEL_PROBE = otel_trace
    except Exception:
        _OTEL_PROBE = None
    return _OTEL_PROBE


def _read_otel_context() -> Optional[TraceContext]:
    otel = _probe_otel()
    if otel is None:
        return None
    try:
        span = otel.get_current_span()
        if span is None:
            return None
        sc = span.get_span_context()
        if sc is None or not getattr(sc, "is_valid", False):
            return None
        trace_id_int = getattr(sc, "trace_id", 0)
        span_id_int = getattr(sc, "span_id", 0)
        flags_int = int(getattr(sc, "trace_flags", 0))
        if trace_id_int == 0 or span_id_int == 0:
            return None
        return TraceContext(
            trace_id=f"{trace_id_int:032x}",
            span_id=f"{span_id_int:016x}",
            flags=f"{flags_int & 0xff:02x}",
        )
    except Exception:
        return None


# ── Fallback minter ──────────────────────────────────────────────────────────


def _non_zero_hex(nbytes: int) -> str:
    for _ in range(4):
        value = secrets.token_hex(nbytes)
        if set(value) != {"0"}:
            return value
    # Statistically unreachable; keep a guaranteed-non-zero fallback.
    return "1" + "0" * (nbytes * 2 - 1)


def mint_trace_context() -> TraceContext:
    """Mint a fresh random W3C trace context.

    ``flags`` defaults to ``01`` (sampled) so the downstream collector
    records it. Callers that want unsampled traces should wire a real
    OTel provider.
    """
    return TraceContext(
        trace_id=_non_zero_hex(16),
        span_id=_non_zero_hex(8),
        flags="01",
    )


# ── Resolver ─────────────────────────────────────────────────────────────────


def resolve_trace_context(
    provider: Optional[TracingProvider] = None,
) -> TraceContext:
    """Resolve the trace context for the next outbound request."""
    if provider is not None:
        try:
            ctx = provider.get_active_context()
            if ctx is not None:
                return ctx
        except Exception:
            pass
    otel_ctx = _read_otel_context()
    if otel_ctx is not None:
        return otel_ctx
    return mint_trace_context()


def _reset_probe_for_tests() -> None:
    """Test hook — reset the memoised OTel probe."""
    global _OTEL_PROBE
    _OTEL_PROBE = object()


# Suppress unused-import complaints from static checkers in environments
# without the optional dep.
_ = Callable, os
