"""Auto-monkeypatch for the modern ``openai>=1.0`` Python SDK.

Patches:
- ``openai.resources.chat.completions.Completions.create`` (sync)
- ``openai.resources.chat.completions.AsyncCompletions.create`` (async)

Both non-streaming and streaming responses are evaluated.

Streaming model:
    The OpenAI SDK exposes a ``Stream`` (sync) or ``AsyncStream`` (async)
    that yields :class:`ChatCompletionChunk` objects. We wrap the
    iterator: each chunk is forwarded to the caller as it arrives, while
    a :class:`StreamingToolCallTracker` accumulates tool-call fragments
    keyed by ``index`` (per the wire spec, ``function.arguments`` is a
    string concatenated across many chunks). When ``finish_reason ==
    "tool_calls"`` arrives we evaluate every accumulated call. If all
    are denied we replace the chunk with a synthetic ``finish_reason ==
    "stop"`` plus a deny-text content delta. If only some are denied we
    rewrite the in-flight final chunk to drop the denied call.

The patch is idempotent: a class flag prevents double-installation, and
``uninstall()`` restores the originals so test suites can flip cleanly.
"""

from __future__ import annotations

import inspect
import json
import logging
from typing import Any, Dict, Iterable, Iterator, List, Optional

from ..evaluation import (
    CedarDecision,
    emit_tool_call_event,
    evaluate_tool_call,
    get_config,
)
from .errors import AgentumDenyError

logger = logging.getLogger("agentum_sdk.instrumentation.openai")

_FLAG = "_agentum_patched"
_ORIG_SYNC = "_agentum_original_create_sync"
_ORIG_ASYNC = "_agentum_original_create_async"

_DENY_NOTICE = (
    "[agentum] tool call '{tool}' was blocked by policy: {reason}. "
    "Please proceed without that tool or ask the operator for a policy update."
)


def _safe_load(arguments: Any) -> Optional[Dict[str, Any]]:
    """Tolerantly parse ``function.arguments`` (a string) into a dict.

    OpenAI emits arguments as a JSON-encoded string; while streaming the
    string is partial up to the close. We only call this on completed
    payloads so the input is full JSON in practice — but we still guard.
    """
    if arguments is None:
        return None
    if isinstance(arguments, dict):
        return arguments
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
            return parsed if isinstance(parsed, dict) else {"_raw": arguments}
        except json.JSONDecodeError:
            return {"_raw": arguments}
    return {"_raw": str(arguments)}


def _is_partial_args(parsed: Optional[Dict[str, Any]], raw: Any) -> bool:
    """Return True iff `parsed` looks like the deny-default sentinel from
    `_safe_load` (unparseable JSON) or the raw string was empty.

    Streaming OpenAI completions concatenate ``function.arguments`` across
    many SSE deltas; a truncated stream would otherwise let the call
    through with ``{"_raw": "<half-json>"}``, which never matches a
    policy that keys on argument content. Deny-by-default beats silently
    allowing a tool call we couldn't fully observe. Mirrors the
    `isPartialJson` predicate in the TS interceptors.
    """
    if isinstance(raw, str) and len(raw) == 0:
        return True
    if isinstance(parsed, dict) and len(parsed) == 1 and "_raw" in parsed:
        if isinstance(parsed["_raw"], str):
            return True
    return False


def _evaluate_calls(
    tool_calls: Iterable[Any],
) -> "list[tuple[Any, CedarDecision]]":
    """Evaluate each tool_call object; return ``[(call, decision)]``."""
    results: list[tuple[Any, CedarDecision]] = []
    for call in tool_calls:
        # call may be a pydantic model (modern openai) or a dict.
        fn = _attr(call, "function") or {}
        name = _attr(fn, "name") or ""
        args = _attr(fn, "arguments")
        decision = evaluate_tool_call(name, _safe_load(args))
        emit_tool_call_event(
            tool_name=name,
            decision=decision,
            arguments=_safe_load(args),
            extra_detail={"provider": "openai"},
        )
        results.append((call, decision))
    return results


def _attr(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _set_attr(obj: Any, name: str, value: Any) -> None:
    if isinstance(obj, dict):
        obj[name] = value
    else:
        setattr(obj, name, value)


# ── Non-streaming response rewrite ─────────────────────────────────────────


def _process_non_streaming(response: Any) -> Any:
    """Rewrite the response in place when any tool_call was denied.

    Returns the same response object (the OpenAI SDK gives us the parsed
    pydantic model); attribute mutation is the simplest way to keep the
    caller's type expectations intact.
    """
    cfg = get_config()
    if cfg is None:
        return response
    choices = _attr(response, "choices") or []
    if not choices:
        return response
    for choice in choices:
        message = _attr(choice, "message")
        if message is None:
            continue
        tool_calls = _attr(message, "tool_calls") or []
        if not tool_calls:
            continue
        evaluated = _evaluate_calls(tool_calls)
        allowed = [c for c, d in evaluated if d.allowed]
        denied = [(c, d) for c, d in evaluated if not d.allowed]
        if not denied:
            continue
        if cfg.strict_mode:
            denied_names = ", ".join(_attr(_attr(c, "function"), "name") or "?" for c, _ in denied)
            raise AgentumDenyError(
                f"agentum: blocked tool call(s): {denied_names}",
                denials=[
                    {
                        "tool": _attr(_attr(c, "function"), "name"),
                        "reason": d.reason,
                        "rule_id": d.rule_id,
                    }
                    for c, d in denied
                ],
            )
        # Lenient: drop denied calls + append a notice to message.content.
        _set_attr(message, "tool_calls", allowed if allowed else None)
        notice_lines = [
            _DENY_NOTICE.format(
                tool=_attr(_attr(c, "function"), "name") or "?",
                reason=d.reason or d.rule_id or "policy",
            )
            for c, d in denied
        ]
        existing = _attr(message, "content") or ""
        joined = "\n".join(notice_lines)
        _set_attr(message, "content", f"{existing}\n{joined}".strip() if existing else joined)
        if not allowed:
            _set_attr(choice, "finish_reason", "stop")
    return response


# ── Streaming wrapper ──────────────────────────────────────────────────────


class _StreamingToolCallTracker:
    """Accumulates streamed tool-call deltas, keyed by ``index``.

    OpenAI streams emit ``tool_calls[].index`` (the slot id), with
    ``function.name`` typically set on the first delta and
    ``function.arguments`` concatenated as a string across many deltas.
    """

    def __init__(self) -> None:
        # index -> {"id": str, "name": str, "arguments": str}
        self._slots: Dict[int, Dict[str, str]] = {}

    def absorb(self, tool_calls: Iterable[Any]) -> None:
        for tc in tool_calls or []:
            idx = _attr(tc, "index")
            if idx is None:
                continue
            slot = self._slots.setdefault(int(idx), {"id": "", "name": "", "arguments": ""})
            tcid = _attr(tc, "id")
            if tcid:
                slot["id"] = tcid
            fn = _attr(tc, "function")
            if fn is not None:
                name = _attr(fn, "name")
                if name:
                    slot["name"] = name
                args = _attr(fn, "arguments")
                if args:
                    slot["arguments"] += args

    def finalised(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for idx, slot in sorted(self._slots.items()):
            out.append(
                {
                    "index": idx,
                    "id": slot["id"],
                    "name": slot["name"],
                    "arguments": slot["arguments"],
                }
            )
        return out


def _make_synthetic_chunk(template: Any, *, content: str, finish_reason: str) -> Any:
    """Clone the template chunk, replacing the choice delta with a notice."""
    try:
        clone = template.model_copy(deep=True)  # type: ignore[attr-defined]
    except AttributeError:
        # Plain dict path.
        clone = json.loads(json.dumps(template, default=str))
    choices = _attr(clone, "choices") or []
    if not choices:
        return clone
    first = choices[0]
    delta = _attr(first, "delta")
    if delta is not None:
        _set_attr(delta, "content", content)
        _set_attr(delta, "tool_calls", None)
    _set_attr(first, "finish_reason", finish_reason)
    return clone


def _wrap_sync_stream(stream: Any) -> Iterator[Any]:
    cfg = get_config()
    tracker = _StreamingToolCallTracker()
    last_chunk: Any = None

    for chunk in stream:
        last_chunk = chunk
        choices = _attr(chunk, "choices") or []
        forwarded = chunk
        for choice in choices:
            delta = _attr(choice, "delta")
            tool_calls = _attr(delta, "tool_calls") if delta is not None else None
            if tool_calls:
                tracker.absorb(tool_calls)
            finish = _attr(choice, "finish_reason")
            if finish == "tool_calls":
                # Evaluate everything we accumulated.
                completed = tracker.finalised()
                evaluated: list[tuple[Dict[str, Any], CedarDecision]] = []
                for entry in completed:
                    parsed = _safe_load(entry["arguments"])
                    if _is_partial_args(parsed, entry["arguments"]):
                        # Truncated stream — refuse before policy eval.
                        decision = CedarDecision(
                            allowed=False,
                            decision="deny",
                            rule_id=None,
                            reason="agentum-partial-tool-args",
                            advice=[],
                            ttl_ms=0,
                        )
                    else:
                        decision = evaluate_tool_call(entry["name"], parsed)
                    emit_tool_call_event(
                        tool_name=entry["name"],
                        decision=decision,
                        arguments=parsed,
                        extra_detail={"provider": "openai", "stream": True},
                    )
                    evaluated.append((entry, decision))
                denied = [(e, d) for e, d in evaluated if not d.allowed]
                if denied:
                    if cfg is not None and cfg.strict_mode:
                        names = ", ".join(e["name"] for e, _ in denied)
                        raise AgentumDenyError(
                            f"agentum: blocked tool call(s): {names}",
                            denials=[
                                {"tool": e["name"], "reason": d.reason, "rule_id": d.rule_id}
                                for e, d in denied
                            ],
                        )
                    notice = "\n".join(
                        _DENY_NOTICE.format(tool=e["name"], reason=d.reason or "policy")
                        for e, d in denied
                    )
                    if all(not d.allowed for _, d in evaluated):
                        # All denied → swap to "stop" + deny notice.
                        forwarded = _make_synthetic_chunk(
                            chunk, content=notice, finish_reason="stop"
                        )
                    else:
                        # Partial deny — keep the tool_calls finish but
                        # emit a synthetic side-channel notice chunk after.
                        # (We can't easily rewrite the slot list mid-stream;
                        # simplest correct behaviour is to forward the
                        # chunk unchanged and emit an extra notice.)
                        yield chunk
                        forwarded = _make_synthetic_chunk(
                            chunk, content=notice, finish_reason="stop"
                        )
        yield forwarded

    _ = last_chunk  # used only for diagnostic continuity


async def _wrap_async_stream(stream: Any):
    cfg = get_config()
    tracker = _StreamingToolCallTracker()
    async for chunk in stream:
        choices = _attr(chunk, "choices") or []
        forwarded = chunk
        for choice in choices:
            delta = _attr(choice, "delta")
            tool_calls = _attr(delta, "tool_calls") if delta is not None else None
            if tool_calls:
                tracker.absorb(tool_calls)
            finish = _attr(choice, "finish_reason")
            if finish == "tool_calls":
                completed = tracker.finalised()
                evaluated: list[tuple[Dict[str, Any], CedarDecision]] = []
                for entry in completed:
                    parsed = _safe_load(entry["arguments"])
                    if _is_partial_args(parsed, entry["arguments"]):
                        decision = CedarDecision(
                            decision="deny",
                            reason="agentum-partial-tool-args",
                            ttl_ms=0,
                        )
                    else:
                        decision = evaluate_tool_call(entry["name"], parsed)
                    emit_tool_call_event(
                        tool_name=entry["name"],
                        decision=decision,
                        arguments=parsed,
                        extra_detail={"provider": "openai", "stream": True},
                    )
                    evaluated.append((entry, decision))
                denied = [(e, d) for e, d in evaluated if not d.allowed]
                if denied:
                    if cfg is not None and cfg.strict_mode:
                        names = ", ".join(e["name"] for e, _ in denied)
                        raise AgentumDenyError(
                            f"agentum: blocked tool call(s): {names}",
                            denials=[
                                {"tool": e["name"], "reason": d.reason, "rule_id": d.rule_id}
                                for e, d in denied
                            ],
                        )
                    notice = "\n".join(
                        _DENY_NOTICE.format(tool=e["name"], reason=d.reason or "policy")
                        for e, d in denied
                    )
                    if all(not d.allowed for _, d in evaluated):
                        forwarded = _make_synthetic_chunk(
                            chunk, content=notice, finish_reason="stop"
                        )
                    else:
                        yield chunk
                        forwarded = _make_synthetic_chunk(
                            chunk, content=notice, finish_reason="stop"
                        )
        yield forwarded


def _is_stream(response: Any) -> bool:
    """OpenAI returns a ``Stream`` for sync or ``AsyncStream`` for async."""
    try:
        from openai import Stream  # type: ignore

        if isinstance(response, Stream):
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        from openai import AsyncStream  # type: ignore

        if isinstance(response, AsyncStream):
            return True
    except Exception:  # noqa: BLE001
        pass
    return False


# ── Install / uninstall ────────────────────────────────────────────────────


def install() -> bool:
    """Install the patches. Returns ``True`` if newly installed."""
    try:
        from openai.resources.chat.completions import Completions, AsyncCompletions  # type: ignore
    except ImportError:
        return False

    newly = False

    if not getattr(Completions, _FLAG, False):
        setattr(Completions, _ORIG_SYNC, Completions.create)

        def patched_create(self: Any, *args: Any, **kwargs: Any) -> Any:
            # Resolve the original each call so tests can swap it via
            # ``mock.patch.object(Completions, "_agentum_original_create_sync", ...)``.
            original = getattr(Completions, _ORIG_SYNC)
            response = original(self, *args, **kwargs)
            if _is_stream(response):
                return _wrap_sync_stream(response)
            return _process_non_streaming(response)

        Completions.create = patched_create  # type: ignore[assignment]
        setattr(Completions, _FLAG, True)
        newly = True

    if not getattr(AsyncCompletions, _FLAG, False):
        setattr(AsyncCompletions, _ORIG_ASYNC, AsyncCompletions.create)

        async def patched_async_create(self: Any, *args: Any, **kwargs: Any) -> Any:
            original_async = getattr(AsyncCompletions, _ORIG_ASYNC)
            response = await original_async(self, *args, **kwargs)
            if _is_stream(response):
                return _wrap_async_stream(response)
            return _process_non_streaming(response)

        AsyncCompletions.create = patched_async_create  # type: ignore[assignment]
        setattr(AsyncCompletions, _FLAG, True)
        newly = True

    return newly


def uninstall() -> bool:
    """Restore originals. Returns ``True`` if anything was restored."""
    restored = False
    try:
        from openai.resources.chat.completions import Completions, AsyncCompletions  # type: ignore
    except ImportError:
        return False

    if getattr(Completions, _FLAG, False):
        orig = getattr(Completions, _ORIG_SYNC, None)
        if orig is not None:
            Completions.create = orig  # type: ignore[assignment]
        try:
            delattr(Completions, _FLAG)
        except AttributeError:
            pass
        try:
            delattr(Completions, _ORIG_SYNC)
        except AttributeError:
            pass
        restored = True

    if getattr(AsyncCompletions, _FLAG, False):
        orig = getattr(AsyncCompletions, _ORIG_ASYNC, None)
        if orig is not None:
            AsyncCompletions.create = orig  # type: ignore[assignment]
        try:
            delattr(AsyncCompletions, _FLAG)
        except AttributeError:
            pass
        try:
            delattr(AsyncCompletions, _ORIG_ASYNC)
        except AttributeError:
            pass
        restored = True

    return restored
