"""Unit tests for the shared resilience primitives (G48/G49/G50).

Exercises DecisionCache, CircuitBreaker, HealthMonitor, SessionPool, and the
framework-agnostic simulate_and_decide pipeline.
"""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk.frameworks import _resilience as R
from agentum_sdk.frameworks._resilience import (
    CircuitBreaker,
    DecisionCache,
    GuardInternals,
    HealthMonitor,
    SessionPool,
    hash_context,
    simulate_and_decide,
)


# ---------------------------------------------------------------------------
# DecisionCache
# ---------------------------------------------------------------------------


class TestHashContext(unittest.TestCase):
    def test_empty_and_none_are_stable(self):
        self.assertEqual(hash_context(None), "")
        self.assertEqual(hash_context({}), "{}")

    def test_key_order_independent(self):
        a = hash_context({"path": "/x", "method": "GET"})
        b = hash_context({"method": "GET", "path": "/x"})
        self.assertEqual(a, b)

    def test_value_included(self):
        self.assertNotEqual(
            hash_context({"path": "/x"}), hash_context({"path": "/y"})
        )


class TestDecisionCache(unittest.TestCase):
    def _cache(self, max_size=10, ttl_ms=60_000):
        return DecisionCache(max_size=max_size, ttl_ms=ttl_ms)

    def test_roundtrip(self):
        c = self._cache()
        key = DecisionCache.key("u1", "http.get", "api.example.com", "")
        d = {"outcome": "Allow", "rule_id": "r1", "reason": None}
        c.put(key, d)
        self.assertEqual(c.get(key), d)

    def test_miss_on_unknown_key(self):
        c = self._cache()
        self.assertIsNone(c.get("missing"))

    def test_expiry_drops_fresh_but_keeps_stale(self):
        c = DecisionCache(max_size=10, ttl_ms=10)  # 10 ms TTL
        key = DecisionCache.key("u1", "a", "r", "")
        d = {"outcome": "Allow", "rule_id": None, "reason": None}
        c.put(key, d)
        time.sleep(0.05)  # well past TTL
        self.assertIsNone(c.get(key))
        self.assertEqual(c.get_stale(key), d)

    def test_lru_eviction(self):
        c = DecisionCache(max_size=2, ttl_ms=60_000)
        c.put("k1", {"outcome": "Allow"})
        c.put("k2", {"outcome": "Allow"})
        # access k1 to make k2 the LRU
        c.get("k1")
        c.put("k3", {"outcome": "Allow"})
        self.assertIsNone(c.get("k2"))
        self.assertIsNotNone(c.get("k1"))
        self.assertIsNotNone(c.get("k3"))

    def test_invalidate_all(self):
        c = self._cache()
        c.put("k1", {"outcome": "Allow"})
        c.put("k2", {"outcome": "Deny"})
        c.invalidate_all()
        self.assertIsNone(c.get("k1"))
        self.assertIsNone(c.get_stale("k1"))


# ---------------------------------------------------------------------------
# CircuitBreaker
# ---------------------------------------------------------------------------


class TestCircuitBreaker(unittest.TestCase):
    def test_starts_closed(self):
        b = CircuitBreaker(3, 100)
        self.assertEqual(b.state, "closed")
        self.assertFalse(b.should_skip())

    def test_opens_after_threshold(self):
        b = CircuitBreaker(3, 1000)
        for _ in range(3):
            b.record_failure()
        self.assertEqual(b.state, "open")
        self.assertTrue(b.should_skip())

    def test_success_resets(self):
        b = CircuitBreaker(3, 1000)
        b.record_failure()
        b.record_failure()
        b.record_success()
        self.assertEqual(b.failures, 0)
        self.assertEqual(b.state, "closed")

    def test_half_open_probe_then_close_on_success(self):
        b = CircuitBreaker(1, 10)  # opens on first fail, resets after 10 ms
        b.record_failure()
        self.assertEqual(b.state, "open")
        time.sleep(0.05)
        # First caller probes — should_skip returns False and flips half-open.
        self.assertFalse(b.should_skip())
        # Concurrent caller sees the probe in flight.
        self.assertTrue(b.should_skip())
        b.record_success()
        self.assertEqual(b.state, "closed")

    def test_half_open_probe_failure_reopens(self):
        b = CircuitBreaker(1, 10)
        b.record_failure()
        time.sleep(0.05)
        self.assertFalse(b.should_skip())  # probe allowed
        b.record_failure()  # probe failed
        self.assertEqual(b.state, "open")


# ---------------------------------------------------------------------------
# HealthMonitor
# ---------------------------------------------------------------------------


class TestHealthMonitor(unittest.TestCase):
    def test_probe_success_sets_reachable(self):
        client = MagicMock()
        client.health.return_value = {"ok": True}
        hm = HealthMonitor(client, interval_ms=60_000, start=False)
        self.assertTrue(hm.probe_now())
        hm.stop()

    def test_probe_failure_clears_reachable(self):
        client = MagicMock()
        client.health.side_effect = RuntimeError("down")
        hm = HealthMonitor(client, interval_ms=60_000, start=False)
        self.assertFalse(hm.probe_now())
        self.assertFalse(hm.reachable)
        hm.stop()

    def test_stop_is_idempotent(self):
        client = MagicMock()
        hm = HealthMonitor(client, interval_ms=60_000, start=False)
        hm.stop()
        hm.stop()  # must not raise

    def test_start_stop_background(self):
        client = MagicMock()
        client.health.return_value = {"ok": True}
        hm = HealthMonitor(client, interval_ms=100, start=True)
        time.sleep(0.05)
        self.assertTrue(hm.reachable)
        hm.stop()


# ---------------------------------------------------------------------------
# SessionPool
# ---------------------------------------------------------------------------


def _fake_session(expired=False):
    s = MagicMock()
    s.is_expired.return_value = expired
    s.close.return_value = None
    return s


class TestSessionPool(unittest.TestCase):
    def test_get_or_create_calls_factory_once(self):
        pool = SessionPool(10)
        session = _fake_session()
        calls = [0]

        def factory():
            calls[0] += 1
            return session

        pool.get_or_create("k", factory)
        pool.get_or_create("k", factory)
        self.assertEqual(calls[0], 1)

    def test_replaces_expired(self):
        pool = SessionPool(10)
        s1 = _fake_session(expired=True)
        s2 = _fake_session(expired=False)
        seq = [s1, s2]

        def factory():
            return seq.pop(0)

        pool.get_or_create("k", factory)
        result = pool.get_or_create("k", factory)
        self.assertIs(result, s2)

    def test_lru_eviction_closes_oldest(self):
        pool = SessionPool(2)
        s1, s2, s3 = _fake_session(), _fake_session(), _fake_session()
        seq = [s1, s2, s3]

        def factory():
            return seq.pop(0)

        pool.get_or_create("k1", factory)
        pool.get_or_create("k2", factory)
        pool.get_or_create("k3", factory)  # evicts k1
        s1.close.assert_called_once()

    def test_concurrent_get_or_create_coalesces(self):
        pool = SessionPool(10)
        create_count = [0]
        session = _fake_session()

        def factory():
            create_count[0] += 1
            time.sleep(0.05)
            return session

        threads = [
            threading.Thread(target=lambda: pool.get_or_create("k", factory))
            for _ in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(create_count[0], 1)


# ---------------------------------------------------------------------------
# simulate_and_decide pipeline
# ---------------------------------------------------------------------------


def _fake_internals(fail_mode="closed", cache=None, breaker=None, health=None, user=None):
    return GuardInternals(
        agent_id="ag-1",
        user=user or {"id": "u1", "email": "u@x.com"},
        decision_cache=cache,
        circuit_breaker=breaker,
        health_monitor=health,
        fail_mode=fail_mode,
    )


def _fake_session_with_client(outcome="Allow", raises=None):
    client = MagicMock()
    if raises is not None:
        client.simulate_policy.side_effect = raises
    else:
        client.simulate_policy.return_value = {
            "outcome": outcome,
            "rule_id": "r1",
            "reason": None,
        }
    session = MagicMock()
    session.client = client
    session.agent_id = "ag-1"
    return session, client


class TestSimulateAndDecide(unittest.TestCase):
    def test_network_allow(self):
        session, client = _fake_session_with_client(outcome="Allow")
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.source, "network")
        client.simulate_policy.assert_called_once()

    def test_cache_hit_skips_network(self):
        cache = DecisionCache(10, 60_000)
        internals = _fake_internals(cache=cache)
        key = DecisionCache.key("u1", "http.get", "api.example.com", hash_context({"path": "/x"}))
        cache.put(key, {"outcome": "Allow"})

        session, client = _fake_session_with_client()
        d = simulate_and_decide(
            session=session,
            internals=internals,
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.source, "cache")
        client.simulate_policy.assert_not_called()

    def test_skip_cache_forces_network(self):
        cache = DecisionCache(10, 60_000)
        internals = _fake_internals(cache=cache)
        key = DecisionCache.key("u1", "http.get", "api.example.com", hash_context({"path": "/x"}))
        cache.put(key, {"outcome": "Deny"})

        session, client = _fake_session_with_client(outcome="Allow")
        d = simulate_and_decide(
            session=session,
            internals=internals,
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=True,
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.source, "network")
        client.simulate_policy.assert_called_once()

    def test_fail_closed_denies_on_network_error(self):
        session, _ = _fake_session_with_client(raises=RuntimeError("server down"))
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(fail_mode="closed"),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.source, "fail-closed")

    def test_fail_open_allows_on_network_error(self):
        session, _ = _fake_session_with_client(raises=RuntimeError("server down"))
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(fail_mode="open"),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.source, "fail-open")
        # Open fail emits a degraded audit event.
        session.ingest_audit_event.assert_called()

    def test_fail_cached_serves_stale_hit(self):
        cache = DecisionCache(10, 1)
        key = DecisionCache.key("u1", "http.get", "api.example.com", hash_context({"path": "/x"}))
        cache.put(key, {"outcome": "Allow", "rule_id": "stale-rule"})
        time.sleep(0.01)  # ensure fresh expires

        session, _ = _fake_session_with_client(raises=RuntimeError("server down"))
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(fail_mode="cached", cache=cache),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.rule_id, "stale-rule")
        self.assertEqual(d.source, "fail-cached")

    def test_fail_cached_falls_back_to_closed_when_no_stale(self):
        cache = DecisionCache(10, 60_000)
        session, _ = _fake_session_with_client(raises=RuntimeError("server down"))
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(fail_mode="cached", cache=cache),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.source, "fail-cached")

    def test_breaker_open_short_circuits(self):
        breaker = CircuitBreaker(1, 60_000)
        breaker.record_failure()  # opens
        session, client = _fake_session_with_client()
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(breaker=breaker),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.source, "breaker-open")
        client.simulate_policy.assert_not_called()

    def test_health_down_short_circuits(self):
        client = MagicMock()
        client.health.side_effect = RuntimeError("down")
        health = HealthMonitor(client, interval_ms=60_000, start=False)
        health.probe_now()  # sets reachable=False
        self.assertFalse(health.reachable)

        session, api_client = _fake_session_with_client()
        d = simulate_and_decide(
            session=session,
            internals=_fake_internals(health=health),
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.source, "health-down")
        api_client.simulate_policy.assert_not_called()
        health.stop()

    def test_no_user_no_cache_key_no_cache_consulted(self):
        cache = DecisionCache(10, 60_000)
        internals = GuardInternals(
            agent_id="ag-1",
            user=None,
            decision_cache=cache,
            fail_mode="closed",
        )
        session, client = _fake_session_with_client(outcome="Allow")
        d = simulate_and_decide(
            session=session,
            internals=internals,
            action="http.get",
            resource="api.example.com",
            cedar_context={"path": "/x"},
            skip_cache=False,
        )
        self.assertTrue(d.allowed)
        # Network was consulted (no user ⇒ no cache key ⇒ no cache hit possible).
        client.simulate_policy.assert_called_once()
        # And nothing is written to cache either.
        self.assertEqual(cache.size, 0)


if __name__ == "__main__":
    unittest.main()
