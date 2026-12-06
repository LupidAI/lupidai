"""Sprint 3.4 — client-side Cedar decision cache + invalidate_policy_cache()."""

import os
import sys
import time
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import (
    AgentumClient,
    SimulateDecisionCache,
    parse_max_age_ms,
    stable_stringify,
)


BASE = "http://localhost:8080"


def _headered_response(
    body: Dict[str, Any],
    *,
    max_age: Optional[int] = None,
    generation: Optional[str] = None,
    no_store: bool = False,
    status: int = 200,
) -> MagicMock:
    headers: Dict[str, str] = {"content-type": "application/json"}
    if no_store:
        headers["cache-control"] = "no-store"
        headers["x-agentum-cache-max-age"] = "0"
    elif max_age is not None:
        headers["cache-control"] = f"public, max-age={max_age}"
        headers["x-agentum-cache-max-age"] = str(max_age)
    if generation is not None:
        headers["X-Agentum-Policy-Generation"] = generation

    r = MagicMock()
    r.status_code = status
    r.ok = status < 400
    r.json.return_value = body
    r.headers = headers
    r.raise_for_status = MagicMock()
    return r


class TestSimulateDecisionCacheUnit(unittest.TestCase):
    def test_round_trips_within_ttl(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache(max_size=4)
        key = SimulateDecisionCache.key("a", "b", "c", "", "")
        cache.put(key, "hit", ttl_ms=50_000)
        self.assertEqual(cache.get(key), "hit")

    def test_evicts_after_ttl_expiry(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache(max_size=4)
        key = SimulateDecisionCache.key("a", "b", "c", "", "")
        cache.put(key, "hit", ttl_ms=10)
        time.sleep(0.05)
        self.assertIsNone(cache.get(key))

    def test_disabled_cache_is_noop(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache(enabled=False)
        key = SimulateDecisionCache.key("a", "b", "c", "", "")
        cache.put(key, "x", ttl_ms=10_000)
        self.assertIsNone(cache.get(key))

    def test_lru_evicts_oldest_insert_at_capacity(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache(max_size=2)
        cache.put("k1", "a", ttl_ms=10_000)
        cache.put("k2", "b", ttl_ms=10_000)
        cache.put("k3", "c", ttl_ms=10_000)
        self.assertIsNone(cache.get("k1"))
        self.assertEqual(cache.get("k2"), "b")
        self.assertEqual(cache.get("k3"), "c")

    def test_observe_generation_drops_on_bump(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache()
        cache.observe_generation("3")
        cache.put("k", "v", ttl_ms=10_000)
        cache.observe_generation("3")  # unchanged → keep
        self.assertEqual(cache.get("k"), "v")
        cache.observe_generation("4")  # bump → drop everything
        self.assertIsNone(cache.get("k"))

    def test_observe_generation_rejects_bad_input(self) -> None:
        cache: SimulateDecisionCache[str] = SimulateDecisionCache()
        cache.observe_generation("7")
        cache.put("k", "v", ttl_ms=10_000)
        cache.observe_generation(None)
        cache.observe_generation("garbage")  # type: ignore[arg-type]
        cache.observe_generation("-5")
        cache.observe_generation(MagicMock())  # type: ignore[arg-type]
        self.assertEqual(cache.get("k"), "v")

    def test_stable_stringify_is_key_order_independent(self) -> None:
        self.assertEqual(
            stable_stringify({"b": 1, "a": 2}),
            stable_stringify({"a": 2, "b": 1}),
        )
        self.assertEqual(stable_stringify([3, 1, 2]), "[3,1,2]")
        self.assertEqual(stable_stringify(None), "null")

    def test_parse_max_age_prefers_vendor_header(self) -> None:
        h = {"cache-control": "max-age=30", "x-agentum-cache-max-age": "15"}
        self.assertEqual(parse_max_age_ms(h), 15_000)

    def test_parse_max_age_reads_cache_control(self) -> None:
        self.assertEqual(
            parse_max_age_ms({"cache-control": "public, max-age=7"}), 7_000
        )

    def test_parse_max_age_no_store_is_zero(self) -> None:
        self.assertEqual(parse_max_age_ms({"cache-control": "no-store"}), 0)

    def test_parse_max_age_missing_returns_none(self) -> None:
        self.assertIsNone(parse_max_age_ms({}))

    def test_parse_max_age_defends_against_non_string_values(self) -> None:
        # MagicMock-ish headers should never cause a raise.
        self.assertIsNone(parse_max_age_ms(MagicMock()))


class TestAgentumClientSimulateCache(unittest.TestCase):
    def setUp(self) -> None:
        self.client = AgentumClient(BASE, timeout=5, raw=True, retries=0)

    def test_serves_second_call_from_cache(self) -> None:
        resp = _headered_response(
            {"outcome": "Allow", "rule_id": None, "reason": None},
            max_age=30,
            generation="1",
        )
        with patch.object(self.client._session, "post", return_value=resp) as mocked:
            first = self.client.simulate_policy("a1", "http.get", "/x")
            second = self.client.simulate_policy("a1", "http.get", "/x")
            self.assertEqual(first, second)
            self.assertEqual(mocked.call_count, 1)

    def test_refetches_on_generation_bump(self) -> None:
        responses: List[MagicMock] = [
            _headered_response({"outcome": "Allow"}, max_age=30, generation="1"),
            _headered_response({"outcome": "Deny"}, max_age=30, generation="2"),
            _headered_response(
                {"outcome": "Deny", "reason": "post-bump"}, max_age=30, generation="2"
            ),
        ]
        with patch.object(
            self.client._session, "post", side_effect=responses
        ) as mocked:
            first = self.client.simulate_policy("a1", "http.get", "/x")
            _ = self.client.simulate_policy("a1", "http.get", "/y")  # bump
            third = self.client.simulate_policy("a1", "http.get", "/x")
            self.assertEqual(first["outcome"], "Allow")
            self.assertEqual(third["outcome"], "Deny")
            self.assertEqual(third.get("reason"), "post-bump")
            self.assertEqual(mocked.call_count, 3)

    def test_bypasses_cache_on_no_store(self) -> None:
        responses = [
            _headered_response({"outcome": "Allow"}, no_store=True, generation="1"),
            _headered_response(
                {"outcome": "Deny", "reason": "not cached"},
                no_store=True,
                generation="1",
            ),
        ]
        with patch.object(
            self.client._session, "post", side_effect=responses
        ) as mocked:
            a = self.client.simulate_policy("a1", "http.get", "/x")
            b = self.client.simulate_policy("a1", "http.get", "/x")
            self.assertEqual(a["outcome"], "Allow")
            self.assertEqual(b["outcome"], "Deny")
            self.assertEqual(mocked.call_count, 2)

    def test_bypasses_cache_on_hitl_advice(self) -> None:
        responses = [
            _headered_response(
                {
                    "outcome": "Deny",
                    "rule_id": "r",
                    "advice": ["require_hitl"],
                },
                no_store=True,
                generation="1",
            ),
            _headered_response(
                {"outcome": "Allow", "reason": "post-hitl"},
                max_age=30,
                generation="1",
            ),
        ]
        with patch.object(self.client._session, "post", side_effect=responses):
            first = self.client.simulate_policy("a1", "http.post", "/sensitive")
            second = self.client.simulate_policy("a1", "http.post", "/sensitive")
            self.assertIn("require_hitl", first["advice"])
            self.assertEqual(second["outcome"], "Allow")

    def test_invalidate_policy_cache_drops_everything(self) -> None:
        responses = [
            _headered_response({"outcome": "Allow"}, max_age=30, generation="1"),
            _headered_response(
                {"outcome": "Deny", "reason": "post-invalidate"},
                max_age=30,
                generation="1",
            ),
        ]
        with patch.object(
            self.client._session, "post", side_effect=responses
        ) as mocked:
            first = self.client.simulate_policy("a1", "http.get", "/x")
            self.client.invalidate_policy_cache()
            second = self.client.simulate_policy("a1", "http.get", "/x")
            self.assertEqual(first["outcome"], "Allow")
            self.assertEqual(second["outcome"], "Deny")
            self.assertEqual(mocked.call_count, 2)

    def test_user_identity_separates_cache_entries(self) -> None:
        responses = [
            _headered_response(
                {"outcome": "Allow", "reason": "alice"}, max_age=30, generation="1"
            ),
            _headered_response(
                {"outcome": "Deny", "reason": "bob"}, max_age=30, generation="1"
            ),
        ]
        with patch.object(
            self.client._session, "post", side_effect=responses
        ) as mocked:
            alice = self.client.simulate_policy(
                "a1", "http.get", "/x", user={"id": "u-alice", "email": "a@x"}
            )
            bob = self.client.simulate_policy(
                "a1", "http.get", "/x", user={"id": "u-bob", "email": "b@x"}
            )
            self.assertEqual(alice["outcome"], "Allow")
            self.assertEqual(bob["outcome"], "Deny")
            self.assertEqual(mocked.call_count, 2)

    def test_cache_disabled_by_constructor(self) -> None:
        c = AgentumClient(
            BASE, timeout=5, raw=True, retries=0, policy_cache_enabled=False
        )
        responses = [
            _headered_response({"outcome": "Allow"}, max_age=30, generation="1"),
            _headered_response(
                {"outcome": "Deny", "reason": "no-cache"},
                max_age=30,
                generation="1",
            ),
        ]
        with patch.object(
            c._session, "post", side_effect=responses
        ) as mocked:
            c.simulate_policy("a1", "http.get", "/x")
            c.simulate_policy("a1", "http.get", "/x")
            self.assertEqual(mocked.call_count, 2)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
