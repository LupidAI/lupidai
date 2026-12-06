"""Sprint 3.4 — client-side Cedar decision cache for ``simulate_policy``.

Keyed by ``(agent_id, action, resource, user_hash, context_hash)``.  TTL
comes from the server-advertised ``Cache-Control: max-age=N`` header (with
``X-Agentum-Cache-Max-Age`` as the vendor-specific fallback).  The server
returns ``Cache-Control: no-store`` on inline simulate and on any decision
that carries HITL ``advice`` — those are never cached.

The cache additionally clears itself whenever the server's
``X-Agentum-Policy-Generation`` header increments, so policy reloads and
proposal approvals propagate without manual eviction.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Generic, Mapping, Optional, TypeVar

V = TypeVar("V")

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


def stable_stringify(value: Any) -> str:
    """Deterministic JSON encoding with sorted dict keys.

    Matches the TS ``stableStringify`` contract so callers that probe the
    server from both SDKs hash contexts identically.  ``None`` serialises
    as the four-character string ``"null"``; dict keys are sorted;
    arrays preserve order.
    """
    if value is None:
        return "null"
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class SimulateDecisionCache(Generic[V]):
    """Minimal TTL + LRU-on-overflow cache.

    Thread-safe: a single :class:`threading.Lock` guards mutation.  Hot
    path is a ``OrderedDict.move_to_end`` so contention is negligible.
    """

    def __init__(self, *, enabled: bool = True, max_size: int = 512) -> None:
        self.enabled = bool(enabled)
        self._max_size = max(1, int(max_size))
        self._entries: "OrderedDict[str, tuple[V, float]]" = OrderedDict()
        self._generation: int = 0
        self._lock = threading.Lock()

    @staticmethod
    def key(
        agent_id: str,
        action: str,
        resource: str,
        user_hash: str,
        context_hash: str,
    ) -> str:
        # ``|`` is the one ASCII char Cedar identifiers cannot contain, so
        # separator collisions are impossible even with path-like resources.
        return f"{agent_id}|{action}|{resource}|{user_hash}|{context_hash}"

    def get(self, key: str) -> Optional[V]:
        if not self.enabled:
            return None
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            value, expires_at = entry
            if expires_at <= time.monotonic():
                self._entries.pop(key, None)
                return None
            # LRU bump: re-insertion at the tail.
            self._entries.move_to_end(key)
            return value

    def put(self, key: str, value: V, ttl_ms: int) -> None:
        """Insert with TTL.  ``ttl_ms <= 0`` is a no-op."""
        if not self.enabled or ttl_ms <= 0:
            return
        expires_at = time.monotonic() + (ttl_ms / 1000.0)
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
                self._entries[key] = (value, expires_at)
                return
            if len(self._entries) >= self._max_size:
                self._entries.popitem(last=False)
            self._entries[key] = (value, expires_at)

    def invalidate_all(self) -> None:
        with self._lock:
            self._entries.clear()

    def observe_generation(self, header_value: Any) -> None:
        """Drop every entry when the server's generation increments.

        No-op on a missing header (legacy server), unparseable value, or
        the first observation.  Defensive against non-string inputs
        because legacy unit tests pass ``MagicMock`` where the server
        would normally pass a decimal string.
        """
        if header_value is None:
            return
        if not isinstance(header_value, (str, int)):
            return
        try:
            parsed = int(header_value)
        except (TypeError, ValueError):
            return
        if parsed <= 0:
            return
        with self._lock:
            if parsed != self._generation:
                if self._generation != 0:
                    self._entries.clear()
                self._generation = parsed

    @property
    def size(self) -> int:  # pragma: no cover — introspection for tests
        with self._lock:
            return len(self._entries)


def parse_max_age_ms(headers: Any) -> Optional[int]:
    """Parse ``Cache-Control: max-age`` / ``X-Agentum-Cache-Max-Age``.

    ``0`` means "do not cache" (``no-store`` / ``max-age=0``); ``None``
    means "no hint — caller falls back to a library default".  Requests
    returns case-preserving headers and a case-insensitive ``get``;
    we probe both and defensively coerce each return value to ``str``
    so pathological mocks (``MagicMock`` headers in legacy unit tests)
    don't break the simulate call path.
    """
    def _coerce(v: Any) -> Optional[str]:
        if v is None:
            return None
        if isinstance(v, str):
            return v
        # Defensive: MagicMock / other placeholders → treat as missing.
        try:
            return str(v) if isinstance(v, (bytes, bytearray, int, float)) else None
        except Exception:
            return None

    def _get(name: str) -> Optional[str]:
        try:
            if hasattr(headers, "get"):
                v = headers.get(name)
                coerced = _coerce(v)
                if coerced is not None:
                    return coerced
            if hasattr(headers, "items"):
                for k, v in headers.items():
                    if isinstance(k, str) and k.lower() == name.lower():
                        return _coerce(v)
        except Exception:
            return None
        return None

    vendor = _get("x-agentum-cache-max-age")
    if vendor is not None:
        try:
            seconds = float(vendor)
        except (TypeError, ValueError):
            seconds = -1.0
        if seconds >= 0:
            return int(round(seconds * 1000))

    cc = _get("cache-control")
    if not cc:
        return None
    lower = cc.lower()
    if "no-store" in lower or "no-cache" in lower:
        return 0
    match = _MAX_AGE_RE.search(lower)
    if match:
        try:
            seconds = int(match.group(1))
            if seconds >= 0:
                return seconds * 1000
        except (TypeError, ValueError):
            pass
    return None


__all__ = [
    "SimulateDecisionCache",
    "parse_max_age_ms",
    "stable_stringify",
]
