"""Prompt blocklist cache for SDK-side pre-flight checks.

Downloads the SHA-256 hash list from ``/prompt-blocklist/hashes`` and caches
it locally as a Python ``set`` for O(1) lookups. Refreshes every 60 seconds.
Non-fatal: a stale cache is better than blocking the agent on network failure.

Zero gateway latency impact — all work happens in the SDK process before
the HTTP POST to ``/audit/ingest``.

Scope of this module
--------------------
This file does **only exact-match SHA-256 lookups**. *Fuzzy / near-duplicate*
detection (SimHash64 over normalized prompts) is intentionally implemented in
the framework wrappers — :mod:`agentum_sdk.frameworks.langchain`,
``frameworks/openai.ts`` and ``frameworks/langchain.ts`` in the TypeScript
SDK — and on the server side in ``crates/agentum-api/src/prompt_dedup.rs``.
The split is correct: framework wrappers see the full prompt context (system,
user, function-results) needed to fingerprint, while this cache only needs
the canonical hash. REVIEW.md ISS-029 noted that earlier PROGRESS.md wording
made this look like a hole in the SDK; documenting it here as the
authoritative explanation.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Set

if TYPE_CHECKING:
    from agentum_sdk.client import AgentumClient

_TTL_SECONDS = 60


class PromptBlocklistCache:
    """Local in-memory cache of blocked prompt SHA-256 hashes.

    Call :meth:`refresh` before each LLM invocation to keep the cache
    up-to-date. The actual network fetch is rate-limited by the TTL so
    refresh() is effectively a no-op on most calls.
    """

    def __init__(self) -> None:
        self._hashes: Set[str] = set()
        self._last_updated: float = 0.0

    def refresh(self, client: "AgentumClient") -> None:
        """Refresh the hash list from the server if the TTL has elapsed."""
        if time.monotonic() - self._last_updated < _TTL_SECONDS:
            return
        try:
            self._hashes = set(client.get_blocked_hashes())
            self._last_updated = time.monotonic()
        except Exception:
            pass  # non-fatal — keep stale cache

    def is_blocked(self, prompt_hash: str) -> bool:
        """O(1) check — runs entirely in the SDK process."""
        return prompt_hash in self._hashes

    @property
    def size(self) -> int:
        """Number of hashes currently cached (for diagnostics)."""
        return len(self._hashes)
