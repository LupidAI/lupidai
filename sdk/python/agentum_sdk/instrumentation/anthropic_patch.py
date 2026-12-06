"""Auto-monkeypatch for the modern ``anthropic>=0.18`` Python SDK.

Patches:
- ``anthropic.resources.messages.Messages.create`` (sync)
- ``anthropic.resources.messages.AsyncMessages.create`` (async)

Streaming model:
    Anthropic SSE uses named events. ``content_block_start`` opens a
    block (``type == "tool_use"`` is the interesting one); each
    ``content_block_delta`` with ``delta.type == "input_json_delta"``
    appends a ``partial_json`` fragment; ``content_block_stop`` closes
    the block, at which point the buffered JSON parses to the tool-use
    arguments. We evaluate every closed ``tool_use`` against Cedar.

    On deny, we forward a synthetic ``text``-block event sequence to
    the caller (open + delta with the deny notice + stop) and inject
    a ``message_stop`` to terminate the run cleanly. The denied
    ``tool_use`` open/delta/stop are dropped from the forwarded
    sequence so downstream parsers never see the disallowed call.

The patch is idempotent: a class flag prevents double-installation;
``uninstall()`` restores the originals.
"""

from __future__ import annotations

import json
import logging
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional

from ..evaluation import (
    CedarDecision,
    emit_tool_call_event,
    evaluate_tool_call,
    get_config,
)
from .errors import AgentumDenyError

logger = logging.getLogger("agentum_sdk.instrumentation.anthropic")

_FLAG = "_agentum_patched"
_ORIG_SYNC = "_agentum_original_create_sync"
_ORIG_ASYNC = "_agentum_original_create_async"

_DENY_NOTICE = (
    "[agentum] tool use '{tool}' was blocked by policy: {reason}. "
    "Please proceed without that tool."
)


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
    cfg = get_config()
    if cfg is None:
        return response
    content = _attr(response, "content") or []
    if not content:
        return response
    keep: List[Any] = []
    notices: List[str] = []
    denials: List[Dict[str, Any]] = []
    rewrote = False
    for block in content:
        block_type = _attr(block, "type")
        if block_type != "tool_use":
            keep.append(block)
            continue
        name = _attr(block, "name") or ""
        args = _attr(block, "input") or {}
        decision = evaluate_tool_call(name, args if isinstance(args, dict) else None)
        emit_tool_call_event(
            tool_name=name,
            decision=decision,
            arguments=args if isinstance(args, dict) else None,
            extra_detail={"provider": "anthropic"},
        )
        if decision.allowed:
            keep.append(block)
            continue
        rewrote = True
        notices.append(
            _DENY_NOTICE.format(tool=name, reason=decision.reason or decision.rule_id or "policy")
        )
        denials.append({"tool": name, "reason": decision.reason, "rule_id": decision.rule_id})

    if not rewrote:
        return response
    if cfg.strict_mode:
        denied_names = ", ".join(d["tool"] or "?" for d in denials)
        raise AgentumDenyError(
            f"agentum: blocked tool use(s): {denied_names}",
            denials=denials,
        )

    notice_text = "\n".join(notices)
    # Build a synthetic text block matching the response's class hierarchy.
    synthetic = _make_text_block(response, notice_text)
    if synthetic is not None:
        keep.append(synthetic)
    _set_attr(response, "content", keep)
    # If every original block was tool_use and all denied, also flip
    # ``stop_reason`` from ``"tool_use"`` to ``"end_turn"`` so callers
    # don't keep looping for tool results that won't arrive.
    if _attr(response, "stop_reason") == "tool_use":
        if not any(_attr(b, "type") == "tool_use" for b in keep):
            _set_attr(response, "stop_reason", "end_turn")
    return response


def _make_text_block(response: Any, text: str) -> Optional[Any]:
    """Best-effort construction of a ``TextBlock`` matching the response type.

    Falls back to a plain dict when the SDK's class can't be located —
    most callers iterate ``content`` looking at ``.type`` and ``.text``,
    which works for both shapes.
    """
    try:
        from anthropic.types import TextBlock  # type: ignore

        return TextBlock(type="text", text=text, citations=None)  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001
        return {"type": "text", "text": text}


# ── Streaming wrapper ──────────────────────────────────────────────────────


class _ToolUseTracker:
    """Tracks open ``tool_use`` blocks by index across SSE events."""

    def __init__(self) -> None:
        self._slots: Dict[int, Dict[str, Any]] = {}

    def open(self, index: int, name: str, tool_id: str) -> None:
        self._slots[index] = {"id": tool_id, "name": name, "json": ""}

    def append_json(self, index: int, partial: str) -> None:
        slot = self._slots.get(index)
        if slot is None:
            return
        slot["json"] += partial or ""

    def close(self, index: int) -> Optional[Dict[str, Any]]:
        return self._slots.pop(index, None)

    def is_tool_slot(self, index: int) -> bool:
        return index in self._slots


def _evaluate_closed_tool(slot: Dict[str, Any]) -> CedarDecision:
    args: Optional[Dict[str, Any]] = None
    raw = slot.get("json") or ""
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                args = parsed
        except json.JSONDecodeError:
            args = None
    decision = evaluate_tool_call(slot.get("name") or "", args)
    emit_tool_call_event(
        tool_name=slot.get("name") or "",
        decision=decision,
        arguments=args,
        extra_detail={"provider": "anthropic", "stream": True},
    )
    return decision


def _ev_type(event: Any) -> Optional[str]:
    return _attr(event, "type")


def _ev_index(event: Any) -> Optional[int]:
    idx = _attr(event, "index")
    if idx is None:
        return None
    try:
        return int(idx)
    except (TypeError, ValueError):
        return None


def _wrap_sync_stream(stream: Any) -> Iterator[Any]:
    cfg = get_config()
    tracker = _ToolUseTracker()
    pending_drop: Dict[int, CedarDecision] = {}

    for event in stream:
        etype = _ev_type(event)
        if etype == "content_block_start":
            block = _attr(event, "content_block") or {}
            if _attr(block, "type") == "tool_use":
                idx = _ev_index(event)
                if idx is not None:
                    tracker.open(
                        idx,
                        name=_attr(block, "name") or "",
                        tool_id=_attr(block, "id") or "",
                    )
                    # Defer forwarding until we know allow vs deny.
                    pending_drop[idx] = CedarDecision(decision="allow")
                    pending_drop.pop(idx, None)
                    # We still forward the start event optimistically; if the
                    # call ends up denied, the wrapper emits a synthetic stop
                    # immediately afterwards. For simplicity we suppress the
                    # entire tool_use sequence by buffering it.
                    pending_drop[idx] = CedarDecision(decision="allow", ttl_ms=0)
                    continue  # do NOT yield yet
            yield event
            continue

        if etype == "content_block_delta":
            idx = _ev_index(event)
            delta = _attr(event, "delta") or {}
            if (
                idx is not None
                and tracker.is_tool_slot(idx)
                and _attr(delta, "type") == "input_json_delta"
            ):
                tracker.append_json(idx, _attr(delta, "partial_json") or "")
                continue  # buffered
            yield event
            continue

        if etype == "content_block_stop":
            idx = _ev_index(event)
            if idx is not None and tracker.is_tool_slot(idx):
                slot = tracker.close(idx)
                if slot is None:
                    yield event
                    continue
                decision = _evaluate_closed_tool(slot)
                if decision.allowed:
                    # Replay the buffered tool_use start + delta + stop.
                    yield from _replay_tool_use(slot, idx)
                    yield event
                else:
                    if cfg is not None and cfg.strict_mode:
                        raise AgentumDenyError(
                            f"agentum: blocked tool use '{slot.get('name')}'",
                            denials=[
                                {
                                    "tool": slot.get("name"),
                                    "reason": decision.reason,
                                    "rule_id": decision.rule_id,
                                }
                            ],
                        )
                    # Replace tool_use with a synthetic text block at the
                    # same index so message ordering is preserved.
                    yield from _synthetic_text_block(
                        idx,
                        _DENY_NOTICE.format(
                            tool=slot.get("name") or "?",
                            reason=decision.reason or "policy",
                        ),
                    )
                continue
            yield event
            continue

        yield event


async def _wrap_async_stream(stream: Any) -> AsyncIterator[Any]:
    cfg = get_config()
    tracker = _ToolUseTracker()

    async for event in stream:
        etype = _ev_type(event)
        if etype == "content_block_start":
            block = _attr(event, "content_block") or {}
            if _attr(block, "type") == "tool_use":
                idx = _ev_index(event)
                if idx is not None:
                    tracker.open(
                        idx,
                        name=_attr(block, "name") or "",
                        tool_id=_attr(block, "id") or "",
                    )
                    continue
            yield event
            continue
        if etype == "content_block_delta":
            idx = _ev_index(event)
            delta = _attr(event, "delta") or {}
            if (
                idx is not None
                and tracker.is_tool_slot(idx)
                and _attr(delta, "type") == "input_json_delta"
            ):
                tracker.append_json(idx, _attr(delta, "partial_json") or "")
                continue
            yield event
            continue
        if etype == "content_block_stop":
            idx = _ev_index(event)
            if idx is not None and tracker.is_tool_slot(idx):
                slot = tracker.close(idx)
                if slot is None:
                    yield event
                    continue
                decision = _evaluate_closed_tool(slot)
                if decision.allowed:
                    for replay in _replay_tool_use(slot, idx):
                        yield replay
                    yield event
                else:
                    if cfg is not None and cfg.strict_mode:
                        raise AgentumDenyError(
                            f"agentum: blocked tool use '{slot.get('name')}'",
                            denials=[
                                {
                                    "tool": slot.get("name"),
                                    "reason": decision.reason,
                                    "rule_id": decision.rule_id,
                                }
                            ],
                        )
                    for synth in _synthetic_text_block(
                        idx,
                        _DENY_NOTICE.format(
                            tool=slot.get("name") or "?",
                            reason=decision.reason or "policy",
                        ),
                    ):
                        yield synth
                continue
            yield event
            continue
        yield event


def _replay_tool_use(slot: Dict[str, Any], index: int) -> Iterator[Any]:
    """Emit synthetic events that recreate an allowed tool_use sequence."""
    # We use plain dict events — Anthropic clients consuming the iterator
    # access fields via attribute or key indistinctly. The pydantic-class
    # path is preserved when the user opts NOT to deny.
    yield {
        "type": "content_block_start",
        "index": index,
        "content_block": {
            "type": "tool_use",
            "id": slot.get("id", ""),
            "name": slot.get("name", ""),
            "input": {},
        },
    }
    raw = slot.get("json") or ""
    if raw:
        yield {
            "type": "content_block_delta",
            "index": index,
            "delta": {"type": "input_json_delta", "partial_json": raw},
        }


def _synthetic_text_block(index: int, text: str) -> Iterator[Dict[str, Any]]:
    yield {
        "type": "content_block_start",
        "index": index,
        "content_block": {"type": "text", "text": ""},
    }
    yield {
        "type": "content_block_delta",
        "index": index,
        "delta": {"type": "text_delta", "text": text},
    }
    yield {
        "type": "content_block_stop",
        "index": index,
    }


def _is_async_stream(response: Any) -> bool:
    return hasattr(response, "__aiter__")


def _is_sync_stream(response: Any) -> bool:
    if hasattr(response, "__aiter__"):
        return False
    return hasattr(response, "__iter__") and not isinstance(response, (str, bytes))


# ── Install / uninstall ────────────────────────────────────────────────────


def install() -> bool:
    try:
        from anthropic.resources.messages import Messages, AsyncMessages  # type: ignore
    except ImportError:
        return False

    newly = False

    if not getattr(Messages, _FLAG, False):
        setattr(Messages, _ORIG_SYNC, Messages.create)

        def patched_create(self: Any, *args: Any, **kwargs: Any) -> Any:
            original = getattr(Messages, _ORIG_SYNC)
            response = original(self, *args, **kwargs)
            if kwargs.get("stream") and _is_sync_stream(response):
                return _wrap_sync_stream(response)
            return _process_non_streaming(response)

        Messages.create = patched_create  # type: ignore[assignment]
        setattr(Messages, _FLAG, True)
        newly = True

    if not getattr(AsyncMessages, _FLAG, False):
        setattr(AsyncMessages, _ORIG_ASYNC, AsyncMessages.create)

        async def patched_async_create(self: Any, *args: Any, **kwargs: Any) -> Any:
            original_async = getattr(AsyncMessages, _ORIG_ASYNC)
            response = await original_async(self, *args, **kwargs)
            if kwargs.get("stream") and _is_async_stream(response):
                return _wrap_async_stream(response)
            return _process_non_streaming(response)

        AsyncMessages.create = patched_async_create  # type: ignore[assignment]
        setattr(AsyncMessages, _FLAG, True)
        newly = True

    return newly


def uninstall() -> bool:
    restored = False
    try:
        from anthropic.resources.messages import Messages, AsyncMessages  # type: ignore
    except ImportError:
        return False

    if getattr(Messages, _FLAG, False):
        orig = getattr(Messages, _ORIG_SYNC, None)
        if orig is not None:
            Messages.create = orig  # type: ignore[assignment]
        for attr in (_FLAG, _ORIG_SYNC):
            try:
                delattr(Messages, attr)
            except AttributeError:
                pass
        restored = True
    if getattr(AsyncMessages, _FLAG, False):
        orig = getattr(AsyncMessages, _ORIG_ASYNC, None)
        if orig is not None:
            AsyncMessages.create = orig  # type: ignore[assignment]
        for attr in (_FLAG, _ORIG_ASYNC):
            try:
                delattr(AsyncMessages, attr)
            except AttributeError:
                pass
        restored = True
    return restored
