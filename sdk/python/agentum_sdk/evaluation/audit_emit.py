"""Best-effort, non-blocking audit emission for tool-call decisions.

Every successful or denied tool-call evaluation produces an audit event
shipped to ``POST /api/v1/audit/batch`` in the background. Errors are
swallowed — audit must never break the agent.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from typing import Any, Dict, Optional

import requests

from .config import RuntimeConfig, get_config
from .cedar_client import CedarDecision

logger = logging.getLogger("agentum_sdk.audit")

_QUEUE_MAX = 1024
_FLUSH_INTERVAL_S = 0.5
_BATCH_MAX = 32

_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=_QUEUE_MAX)
_thread_lock = threading.Lock()
_thread: Optional[threading.Thread] = None
_stop_flag = threading.Event()


def emit_tool_call_event(
    *,
    tool_name: str,
    decision: CedarDecision,
    arguments: Optional[Dict[str, Any]] = None,
    extra_detail: Optional[Dict[str, Any]] = None,
) -> None:
    """Enqueue a ``tool_call_allowed`` / ``tool_call_denied`` event.

    Drops on full queue, drops on missing config — never raises.
    """
    cfg = get_config()
    if cfg is None:
        return
    event_type = "tool_call_allowed" if decision.allowed else "tool_call_denied"
    detail: Dict[str, Any] = {
        "tool_name": tool_name,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "advice": decision.advice,
    }
    if arguments is not None:
        # Truncate to avoid pathological payloads.
        try:
            arg_blob = json.dumps(arguments, default=str)[:4096]
            detail["arguments_preview"] = arg_blob
        except (TypeError, ValueError):
            pass
    if extra_detail:
        detail.update(extra_detail)
    payload: Dict[str, Any] = {
        "event_type": event_type,
        "agent_id": cfg.agent_id,
        "session_id": cfg.agent_id,  # SDK-mode: no per-call session yet
        "tool": tool_name,
        "resource": "*",
        "outcome": "allow" if decision.allowed else "deny",
        "detail": detail,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        _queue.put_nowait(payload)
    except queue.Full:
        return
    _ensure_thread()


def _ensure_thread() -> None:
    global _thread
    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            return
        _stop_flag.clear()
        _thread = threading.Thread(
            target=_flush_loop,
            name="agentum-sdk-audit-flusher",
            daemon=True,
        )
        _thread.start()


def _flush_loop() -> None:
    while not _stop_flag.is_set():
        batch: list[Dict[str, Any]] = []
        try:
            first = _queue.get(timeout=_FLUSH_INTERVAL_S)
            batch.append(first)
        except queue.Empty:
            continue
        # Drain a bit more without blocking.
        for _ in range(_BATCH_MAX - 1):
            try:
                batch.append(_queue.get_nowait())
            except queue.Empty:
                break
        _ship(batch)


def _ship(events: list[Dict[str, Any]]) -> None:
    cfg = get_config()
    if cfg is None or not events:
        return
    url = f"{cfg.base_url.rstrip('/')}{cfg.audit_path}"
    body = {"events": events}
    headers = {"Content-Type": "application/json", "X-Api-Key": cfg.api_key}
    try:
        requests.post(
            url,
            data=json.dumps(body, default=str),
            headers=headers,
            timeout=2.0,
        )
    except Exception as exc:  # noqa: BLE001 - audit must never raise
        logger.debug("[agentum] audit batch ship failed: %s", exc)
