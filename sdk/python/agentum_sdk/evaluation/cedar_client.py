"""Cedar evaluation client for ``POST /api/v1/sdk/evaluate-tool-call``.

Sync-only HTTP client (the auto-patch layer calls it from inside the
agent's execution thread, including from inside an awaited streaming
generator — keeping it sync sidesteps event-loop entanglement and
lets the same code path run in both sync and async contexts).

The client maintains a per-process LRU cache keyed by ``(tool_name,
args_hash)`` with a per-entry TTL that comes from the server response
(``ttl_ms``). The cache is bounded to 512 entries — sufficient for any
realistic agent run while preventing pathological growth on adversarial
tool-name spam.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

import requests

from ..errors import AgentumError
from .config import RuntimeConfig, get_config

logger = logging.getLogger("agentum_sdk.cedar")

_CACHE_MAX = 512
_DEFAULT_TTL_MS = 15_000


@dataclass(frozen=True)
class CedarDecision:
    """Typed representation of an evaluate-tool-call response."""

    decision: str  # "allow" or "deny"
    rule_id: Optional[str] = None
    reason: Optional[str] = None
    advice: List[str] = field(default_factory=list)
    ttl_ms: int = _DEFAULT_TTL_MS

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


class EvaluationError(AgentumError):
    """Raised when the evaluate endpoint returns a fatal error in fail-closed
    mode. In fail-open mode this exception is swallowed and the call is
    treated as ``allow``.
    """


# (cache_key) -> (CedarDecision, expires_at_monotonic_seconds)
_cache: "OrderedDict[str, tuple[CedarDecision, float]]" = OrderedDict()
_cache_lock = threading.Lock()


def _stable_args_hash(arguments: Optional[Mapping[str, Any]]) -> str:
    """Deterministic hash of the arguments object used for cache keying.

    Mirrors the gateway's argument-hashing intent (any two semantically
    equivalent argument JSONs share a slot) — uses :func:`json.dumps`
    with ``sort_keys=True`` to canonicalise ordering.
    """
    if not arguments:
        return "0"
    try:
        encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        encoded = repr(arguments)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _cache_get(key: str) -> Optional[CedarDecision]:
    now = time.monotonic()
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        decision, expires_at = entry
        if expires_at < now:
            _cache.pop(key, None)
            return None
        # LRU bump.
        _cache.move_to_end(key)
        return decision


def _cache_put(key: str, decision: CedarDecision) -> None:
    expires_at = time.monotonic() + max(decision.ttl_ms, 0) / 1000.0
    with _cache_lock:
        _cache[key] = (decision, expires_at)
        _cache.move_to_end(key)
        while len(_cache) > _CACHE_MAX:
            _cache.popitem(last=False)


def clear_cache() -> None:
    """Clear the per-process decision cache. Used by tests."""
    with _cache_lock:
        _cache.clear()


def _decision_from_payload(payload: Dict[str, Any]) -> CedarDecision:
    return CedarDecision(
        decision=str(payload.get("decision", "deny")).lower(),
        rule_id=payload.get("rule_id"),
        reason=payload.get("reason"),
        advice=list(payload.get("advice") or []),
        ttl_ms=int(payload.get("ttl_ms") or _DEFAULT_TTL_MS),
    )


def evaluate_tool_call(
    tool_name: str,
    arguments: Optional[Mapping[str, Any]] = None,
    *,
    config: Optional[RuntimeConfig] = None,
) -> CedarDecision:
    """Evaluate a single tool call against the active Cedar policy set.

    Args:
        tool_name:  The tool name (matches the Cedar action ``tool:<name>``).
        arguments:  Optional tool arguments. Hashed for cache keying and
                    passed verbatim to the server for context-aware policy.
        config:     Optional explicit config; defaults to the process
                    singleton populated by :func:`agentum_sdk.init`.

    Returns:
        A :class:`CedarDecision`. When :func:`init` has not been called
        and no explicit config is supplied, returns a synthetic
        ``allow`` decision (the SDK is in a no-op pass-through state).
    """
    cfg = config or get_config()
    if cfg is None:
        # No init() call → no governance. Pass-through.
        return CedarDecision(decision="allow", reason="agentum-not-initialised", ttl_ms=0)

    cache_key = f"{cfg.agent_id}:{tool_name}:{_stable_args_hash(arguments)}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    url = f"{cfg.base_url.rstrip('/')}{cfg.eval_path}"
    body: Dict[str, Any] = {
        "agent_id": cfg.agent_id,
        "tool_name": tool_name,
    }
    if arguments:
        body["arguments"] = dict(arguments)

    headers = {"Content-Type": "application/json", "X-Api-Key": cfg.api_key}

    try:
        resp = requests.post(
            url,
            data=json.dumps(body, default=str),
            headers=headers,
            timeout=cfg.request_timeout_s,
        )
    except requests.RequestException as exc:
        return _handle_failure(cfg, tool_name, f"transport: {exc}")

    if resp.status_code >= 500:
        return _handle_failure(cfg, tool_name, f"server {resp.status_code}: {resp.text[:200]}")

    if resp.status_code >= 400:
        # 4xx is a deterministic deny — the call is malformed or auth is
        # bad. Fail-closed regardless of the fail_open setting.
        logger.warning(
            "[agentum] evaluate-tool-call rejected tool=%s status=%s body=%s",
            tool_name,
            resp.status_code,
            resp.text[:200],
        )
        return CedarDecision(
            decision="deny",
            reason=f"evaluate-tool-call returned {resp.status_code}",
            ttl_ms=0,
        )

    try:
        payload = resp.json()
    except ValueError:
        return _handle_failure(cfg, tool_name, "non-JSON body")

    decision = _decision_from_payload(payload)
    if decision.ttl_ms > 0:
        _cache_put(cache_key, decision)
    return decision


def _handle_failure(cfg: RuntimeConfig, tool_name: str, why: str) -> CedarDecision:
    if cfg.fail_open:
        logger.warning(
            "[agentum] evaluate-tool-call failed (%s) — fail-open allow tool=%s",
            why,
            tool_name,
        )
        return CedarDecision(decision="allow", reason=f"fail-open: {why}", ttl_ms=0)
    logger.warning(
        "[agentum] evaluate-tool-call failed (%s) — fail-closed deny tool=%s",
        why,
        tool_name,
    )
    return CedarDecision(
        decision="deny",
        reason=f"evaluate-tool-call unavailable: {why}",
        ttl_ms=0,
    )
