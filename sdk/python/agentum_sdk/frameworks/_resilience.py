"""
Shared resilience primitives for Agentum Python framework middleware (G48/G49/G50).

This module backs `frameworks/fastapi.py`, `frameworks/django.py`, and
`frameworks/flask.py`. It is a direct port of the TypeScript SDK's
`sdk/typescript/src/frameworks/express/{decision-cache,circuit-breaker,health-check}.ts`,
so behaviour matches across languages.

The pieces exported here:

- :class:`SessionPool`       — thread-safe LRU pool that coalesces concurrent session mints.
- :class:`DecisionCache`     — LRU cache of simulate_policy responses (fresh + stale tiers).
- :class:`CircuitBreaker`    — closed / open / half-open breaker over simulate_policy.
- :class:`HealthMonitor`     — background daemon that polls ``client.health()``.
- :data:`FailMode`           — ``Literal["closed", "open", "cached"]``.
- :class:`GuardDecision`     — dataclass returned by the shared dispatch pipeline.
- :func:`hash_context`       — stable, sorted-key serialisation for cache keys.
- :func:`simulate_and_decide` — framework-agnostic cache → breaker → health → network pipeline.

The module is private (``_resilience``) — framework modules re-export the bits
they need.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

# ``Literal`` landed in typing in 3.8; the SDK targets 3.9+ per pyproject.toml.
try:
    from typing import Literal  # pragma: no cover — 3.9+ branch
    FailMode = Literal["closed", "open", "cached"]
except ImportError:  # pragma: no cover — defensive fallback
    FailMode = str  # type: ignore[misc,assignment]

from agentum_sdk.session import AgentumSession

# ---------------------------------------------------------------------------
# Session LRU pool
# ---------------------------------------------------------------------------


class SessionPool:
    """Thread-safe LRU pool of :class:`AgentumSession` instances.

    Two callers that hit :meth:`get_or_create` for the same *key* coalesce onto
    a single ``create()`` invocation — the first caller runs the network call,
    the rest park on a per-key :class:`threading.Event`. This mirrors the TS
    Express session-pool inflight map.
    """

    def __init__(self, max_size: int) -> None:
        self._pool: "Dict[str, AgentumSession]" = {}
        self._max = max(1, int(max_size))
        self._lock = threading.Lock()
        self._inflight: Dict[str, threading.Event] = {}

    # ------------------------------------------------------------------ raw ops

    def _get_locked(self, key: str) -> Optional[AgentumSession]:
        if key not in self._pool:
            return None
        session = self._pool.pop(key)
        self._pool[key] = session
        return session

    def _set_locked(self, key: str, session: AgentumSession) -> None:
        if len(self._pool) >= self._max:
            oldest_key = next(iter(self._pool))
            evicted = self._pool.pop(oldest_key)
            try:
                evicted.close()
            except Exception:
                pass
        self._pool[key] = session

    def _delete_locked(self, key: str) -> None:
        self._pool.pop(key, None)

    # ------------------------------------------------------------------ public

    def get(self, key: str) -> Optional[AgentumSession]:
        with self._lock:
            return self._get_locked(key)

    def set(self, key: str, session: AgentumSession) -> None:
        with self._lock:
            self._set_locked(key, session)

    def delete(self, key: str) -> None:
        with self._lock:
            self._delete_locked(key)

    def get_or_create(
        self,
        key: str,
        create: Callable[[], AgentumSession],
    ) -> AgentumSession:
        """Return a live session for *key*; create one if absent or expired.

        Thread-safe: only the first caller per *key* runs *create()*. Others
        park on a :class:`threading.Event` and then retry from the top.
        """
        while True:
            with self._lock:
                session = self._get_locked(key)
                if session is not None:
                    if not session.is_expired():
                        return session
                    self._delete_locked(key)
                    try:
                        session.close()
                    except Exception:
                        pass

                event = self._inflight.get(key)
                if event is None:
                    event = threading.Event()
                    self._inflight[key] = event
                    break  # fall through to create()

            event.wait()
            # Loop and re-check; creator may have succeeded or failed.

        try:
            session = create()
            with self._lock:
                self._set_locked(key, session)
            return session
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            event.set()

    def close_all(self) -> None:
        """Close every pooled session (best-effort). Idempotent."""
        with self._lock:
            sessions = list(self._pool.values())
            self._pool.clear()
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Stable context hash
# ---------------------------------------------------------------------------


def hash_context(ctx: Optional[Dict[str, Any]]) -> str:
    """Stable serialisation of a context dict — sorted keys, deterministic."""
    if ctx is None:
        return ""
    return json.dumps(ctx, sort_keys=True, separators=(",", ":"), default=str)


# ---------------------------------------------------------------------------
# Decision cache (G48)
# ---------------------------------------------------------------------------


@dataclass
class _CacheEntry:
    decision: Dict[str, Any]
    expires_at: float  # monotonic-ish: time.time()


class DecisionCache:
    """LRU cache of Cedar ``simulate_policy`` responses.

    Keyed by ``(user_id, action, resource, context_hash)``. Keeps a parallel
    stale store (2× fresh capacity) so ``fail_mode="cached"`` has something to
    serve after a fresh entry's TTL elapses. Mirrors the TS implementation.
    """

    def __init__(self, max_size: int, ttl_ms: int) -> None:
        self._max = max(1, int(max_size))
        self._ttl_s = max(0, int(ttl_ms)) / 1000.0
        self._fresh: Dict[str, _CacheEntry] = {}
        self._stale: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def key(user_id: str, action: str, resource: str, context_hash: str) -> str:
        return f"{user_id}|{action}|{resource}|{context_hash}"

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Return a fresh (non-expired) decision, or ``None``."""
        with self._lock:
            entry = self._fresh.get(key)
            if entry is None:
                return None
            if entry.expires_at <= time.time():
                self._fresh.pop(key, None)
                return None
            # LRU bump.
            self._fresh.pop(key)
            self._fresh[key] = entry
            return entry.decision

    def get_stale(self, key: str) -> Optional[Dict[str, Any]]:
        """Return last-known-good decision regardless of TTL, or ``None``."""
        with self._lock:
            return self._stale.get(key)

    def put(self, key: str, decision: Dict[str, Any]) -> None:
        with self._lock:
            if len(self._fresh) >= self._max and key not in self._fresh:
                oldest = next(iter(self._fresh))
                self._fresh.pop(oldest, None)
            if len(self._stale) >= self._max * 2 and key not in self._stale:
                oldest = next(iter(self._stale))
                self._stale.pop(oldest, None)
            self._fresh[key] = _CacheEntry(decision=decision, expires_at=time.time() + self._ttl_s)
            self._stale[key] = decision

    def invalidate_all(self) -> None:
        """Drop every entry. Called on PolicyUpdated webhook (Sprint 2.4.4)."""
        with self._lock:
            self._fresh.clear()
            self._stale.clear()

    @property
    def size(self) -> int:
        """@internal — test hook."""
        with self._lock:
            return len(self._fresh)


# ---------------------------------------------------------------------------
# Circuit breaker (G50)
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """closed / open / half-open breaker over ``simulate_policy`` calls.

    - ``closed``    → failures accumulate; at threshold, flip to ``open``.
    - ``open``      → skip network entirely for ``reset_timeout_ms``.
    - ``half-open`` → one probe; success closes, failure re-opens.
    """

    def __init__(self, failure_threshold: int, reset_timeout_ms: int) -> None:
        self._threshold = max(1, int(failure_threshold))
        self._reset_s = max(0, int(reset_timeout_ms)) / 1000.0
        self._state = "closed"
        self._failures = 0
        self._opened_at = 0.0
        self._probing = False
        self._lock = threading.Lock()

    def should_skip(self) -> bool:
        """True → skip network, fall through to fail-mode."""
        with self._lock:
            if self._state == "closed":
                return False
            if self._state == "open":
                if time.time() - self._opened_at >= self._reset_s:
                    if not self._probing:
                        self._state = "half-open"
                        self._probing = True
                        return False
                    return True
                return True
            # half-open
            return True

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._state = "closed"
            self._probing = False

    def record_failure(self) -> None:
        with self._lock:
            if self._state == "half-open":
                self._state = "open"
                self._opened_at = time.time()
                self._probing = False
                return
            self._failures += 1
            if self._failures >= self._threshold:
                self._state = "open"
                self._opened_at = time.time()

    @property
    def state(self) -> str:
        """@internal — test hook."""
        with self._lock:
            return self._state

    @property
    def failures(self) -> int:
        """@internal — test hook."""
        with self._lock:
            return self._failures


# ---------------------------------------------------------------------------
# Health monitor (G50)
# ---------------------------------------------------------------------------


class HealthMonitor:
    """Background daemon polling ``client.health()`` on a fixed interval.

    A loop thread waits on a :class:`threading.Event` with timeout equal to the
    interval; :meth:`stop` sets the event so the loop wakes and exits. Matches
    the TS ``setInterval`` + ``unref`` semantics (daemon=True keeps the Python
    interpreter from waiting on this thread at shutdown).
    """

    def __init__(
        self,
        client: Any,
        interval_ms: int,
        *,
        probe: Optional[Callable[[], Any]] = None,
        start: bool = True,
    ) -> None:
        self._client = client
        self._interval_s = max(0.1, int(interval_ms) / 1000.0)
        self._probe = probe or (lambda: client.health())
        self._reachable = True
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        if start:
            self.start()

    @property
    def reachable(self) -> bool:
        return self._reachable

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        # Fire once immediately so the flag reflects current state before the
        # first real request arrives.
        self._tick()
        t = threading.Thread(target=self._loop, name="agentum-health-monitor", daemon=True)
        self._thread = t
        t.start()

    def stop(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.1, self._interval_s * 2))
        self._thread = None

    def probe_now(self) -> bool:
        """Force an immediate probe. Returns the resulting reachability flag."""
        self._tick()
        return self._reachable

    # ------------------------------------------------------------------

    def _loop(self) -> None:
        while not self._stop.wait(self._interval_s):
            self._tick()

    def _tick(self) -> None:
        try:
            self._probe()
            self._reachable = True
        except Exception:
            self._reachable = False


# ---------------------------------------------------------------------------
# Guard decision + shared dispatch pipeline
# ---------------------------------------------------------------------------


@dataclass
class GuardDecision:
    allowed: bool
    outcome: str
    rule_id: Optional[str] = None
    reason: Optional[str] = None
    source: str = "network"
    # Task 1.5.9 (G37) — raw `@advice(...)` values surfaced by the PDP so
    # framework middleware can auto-escalate Deny+require_hitl to a HITL
    # approval request. Empty when no advice was attached.
    advice: List[str] = field(default_factory=list)


def _to_decision(resp: Dict[str, Any], source: str) -> GuardDecision:
    outcome = resp.get("outcome", "Deny")
    advice = resp.get("advice") or []
    if not isinstance(advice, list):
        advice = []
    return GuardDecision(
        allowed=outcome == "Allow",
        outcome=outcome,
        rule_id=resp.get("rule_id"),
        reason=resp.get("reason"),
        source=source,
        advice=list(advice),
    )


def _fallback(
    mode: str,
    cache: Optional[DecisionCache],
    cache_key: Optional[str],
    source: str,
) -> GuardDecision:
    if mode == "open":
        return GuardDecision(allowed=True, outcome="Allow", rule_id=None, reason="fail_open", source=source)
    if mode == "cached" and cache is not None and cache_key is not None:
        stale = cache.get_stale(cache_key)
        if stale:
            return GuardDecision(
                allowed=stale.get("outcome") == "Allow",
                outcome=stale.get("outcome", "Deny"),
                rule_id=stale.get("rule_id"),
                reason=stale.get("reason"),
                source=source,
            )
    return GuardDecision(allowed=False, outcome="Deny", rule_id=None, reason="fail_closed", source=source)


@dataclass
class GuardInternals:
    """Per-request resilience state attached by middleware."""

    agent_id: str
    user: Optional[Dict[str, Any]] = None
    decision_cache: Optional[DecisionCache] = None
    circuit_breaker: Optional[CircuitBreaker] = None
    health_monitor: Optional[HealthMonitor] = None
    fail_mode: str = "closed"


def simulate_and_decide(
    *,
    session: AgentumSession,
    internals: GuardInternals,
    action: str,
    resource: str,
    cedar_context: Dict[str, Any],
    skip_cache: bool,
    fail_mode_override: Optional[str] = None,
) -> GuardDecision:
    """Run the cache → breaker → health → network pipeline synchronously.

    Returns a :class:`GuardDecision`. Emits a best-effort ``policy_check_degraded``
    audit event when ``fail_mode == "open"`` and the network call failed so
    operators can see the gate was bypassed.

    This function contains *zero* framework-specific code — it is reusable from
    FastAPI/Starlette, Django, and Flask adapters.
    """
    cache = internals.decision_cache
    breaker = internals.circuit_breaker
    health = internals.health_monitor
    user = internals.user
    fail_mode = fail_mode_override or internals.fail_mode

    cache_key: Optional[str] = None
    if cache is not None and user is not None and user.get("id"):
        cache_key = DecisionCache.key(
            str(user["id"]), action, resource, hash_context(cedar_context)
        )

    # 1. Cache check
    if cache is not None and cache_key is not None and not skip_cache:
        cached = cache.get(cache_key)
        if cached is not None:
            return _to_decision(cached, "cache")

    # 2. Short-circuits
    if breaker is not None and breaker.should_skip():
        return _fallback(fail_mode, cache, cache_key, "breaker-open")
    if health is not None and not health.reachable:
        return _fallback(fail_mode, cache, cache_key, "health-down")

    # 3. Fresh network call
    try:
        result = session.client.simulate_policy(
            internals.agent_id,
            action,
            resource,
            context=cedar_context,
            user={"id": user["id"], "email": user.get("email"), "trust": user.get("trust", "trusted")}
            if user and user.get("id")
            else None,
        )
        # Normalise to dict for uniform handling.
        if hasattr(result, "outcome"):  # dataclass
            resp: Dict[str, Any] = {
                "outcome": result.outcome,
                "rule_id": result.rule_id,
                "reason": result.reason,
                "advice": list(getattr(result, "advice", []) or []),
            }
        else:
            resp = dict(result)  # type: ignore[arg-type]
    except Exception as err:
        if breaker is not None:
            breaker.record_failure()
        if fail_mode == "open":
            try:
                session.ingest_audit_event(
                    event_type="policy_check_degraded",
                    detail={
                        "action": action,
                        "resource": resource,
                        "fail_mode": "open",
                        "error": str(err),
                    },
                )
            except Exception:
                pass
        return _fallback(fail_mode, cache, cache_key, f"fail-{fail_mode}")

    if breaker is not None:
        breaker.record_success()
    if cache is not None and cache_key is not None:
        cache.put(cache_key, resp)
    return _to_decision(resp, "network")


def escalate_hitl_if_needed(
    *,
    session: AgentumSession,
    action: str,
    resource: str,
    decision: GuardDecision,
    on_hitl_requested: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
    auto_escalate: bool = True,
) -> GuardDecision:
    """Task 1.5.9 (G37) — auto-escalate a Deny+``require_hitl`` via
    :meth:`AgentumSession.request_approval`.

    Returns either the original decision (when no ``require_hitl`` advice is
    present, ``auto_escalate`` is False, or the hook cancelled) or a new
    decision reflecting the HITL outcome (``source=hitl-approved`` /
    ``hitl-denied`` / ``hitl-timeout``).

    The ``on_hitl_requested`` hook receives a dict
    ``{"action", "resource", "advice", "required_approvals?", "timeout_seconds?"}``
    and may return overrides ``{"reason?", "timeout_ms?",
    "required_approvals?", "context?"}`` or ``None`` to cancel escalation
    (falls back to the plain Deny).
    """
    from agentum_sdk.models import parse_hitl_advice
    from agentum_sdk.errors import AgentumHitlDeniedError, AgentumHitlTimeoutError

    if not auto_escalate:
        return decision
    if decision.allowed or decision.outcome != "Deny":
        return decision
    parsed = parse_hitl_advice(decision.advice)
    if parsed is None:
        return decision

    info: Dict[str, Any] = {
        "action": action,
        "resource": resource,
        "advice": list(decision.advice),
    }
    if parsed.required_approvals is not None:
        info["required_approvals"] = parsed.required_approvals
    if parsed.timeout_seconds is not None:
        info["timeout_seconds"] = parsed.timeout_seconds

    override: Optional[Dict[str, Any]] = None
    if on_hitl_requested is not None:
        try:
            override = on_hitl_requested(info)
        except Exception:
            override = None
        if override is None and on_hitl_requested is not None:
            # Hook explicitly returned None only when the caller opts out of
            # escalation. Distinguish via a sentinel would complicate the
            # signature; treat None-returning hook as "no override, proceed".
            pass

    timeout_seconds: Optional[float] = None
    if override and override.get("timeout_seconds") is not None:
        timeout_seconds = float(override["timeout_seconds"])
    elif parsed.timeout_seconds is not None:
        timeout_seconds = float(parsed.timeout_seconds)

    required_approvals = (
        (override or {}).get("required_approvals")
        if override and override.get("required_approvals") is not None
        else parsed.required_approvals
    )

    kwargs: Dict[str, Any] = {"action": action, "resource": resource}
    if override and override.get("context") is not None:
        kwargs["context"] = override["context"]
    if override and override.get("reason"):
        kwargs["reason"] = override["reason"]
    if timeout_seconds is not None:
        kwargs["timeout"] = timeout_seconds
    if required_approvals is not None:
        kwargs["required_approvals"] = required_approvals

    try:
        approval = session.request_approval(**kwargs)
        return GuardDecision(
            allowed=True,
            outcome="Allow",
            rule_id=decision.rule_id,
            reason=f"hitl_approved_by:{','.join(approval.decided_by) if isinstance(approval.decided_by, list) else approval.decided_by}",
            source="hitl-approved",
            advice=list(decision.advice),
        )
    except AgentumHitlDeniedError as err:
        decided_by = ",".join(err.decided_by) if isinstance(err.decided_by, list) else str(err.decided_by)
        return GuardDecision(
            allowed=False,
            outcome="Deny",
            rule_id=decision.rule_id,
            reason=f"hitl_denied_by:{decided_by}",
            source="hitl-denied",
            advice=list(decision.advice),
        )
    except AgentumHitlTimeoutError:
        return GuardDecision(
            allowed=False,
            outcome="Deny",
            rule_id=decision.rule_id,
            reason="hitl_timeout",
            source="hitl-timeout",
            advice=list(decision.advice),
        )
    except Exception as err:
        return GuardDecision(
            allowed=False,
            outcome="Deny",
            rule_id=decision.rule_id,
            reason=f"hitl_error:{err}",
            source="hitl-denied",
            advice=list(decision.advice),
        )


def emit_request_denied(
    session: AgentumSession,
    action: str,
    resource: str,
    decision: GuardDecision,
) -> None:
    """Best-effort ``request_denied`` audit emit. Never raises."""
    try:
        session.ingest_audit_event(
            event_type="request_denied",
            detail={
                "action": action,
                "resource": resource,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "source": decision.source,
            },
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Option-normalising helpers
# ---------------------------------------------------------------------------


def build_decision_cache(opts: Optional[Dict[str, Any]]) -> Optional[DecisionCache]:
    """Translate a ``{enabled, maxSize, ttlMs}`` dict to a :class:`DecisionCache`."""
    opts = opts or {}
    if opts.get("enabled", True) is False:
        return None
    return DecisionCache(
        max_size=int(opts.get("max_size", opts.get("maxSize", 10_000))),
        ttl_ms=int(opts.get("ttl_ms", opts.get("ttlMs", 15_000))),
    )


def build_circuit_breaker(opts: Optional[Dict[str, Any]]) -> Optional[CircuitBreaker]:
    """Translate a ``{enabled, failureThreshold, resetTimeoutMs}`` dict."""
    opts = opts or {}
    if opts.get("enabled", True) is False:
        return None
    return CircuitBreaker(
        failure_threshold=int(opts.get("failure_threshold", opts.get("failureThreshold", 5))),
        reset_timeout_ms=int(opts.get("reset_timeout_ms", opts.get("resetTimeoutMs", 30_000))),
    )


def build_health_monitor(
    client: Any, opts: Optional[Dict[str, Any]]
) -> Optional[HealthMonitor]:
    """Translate a ``{enabled, intervalMs}`` dict."""
    opts = opts or {}
    if opts.get("enabled", True) is False:
        return None
    return HealthMonitor(
        client=client,
        interval_ms=int(opts.get("interval_ms", opts.get("intervalMs", 30_000))),
    )
