"""End-to-end loopback integration tests against a real in-process HTTPServer.

These tests spin up ``http.server.HTTPServer`` bound to ``127.0.0.1:0`` in a
background thread and run the SDK against it through the real
``requests`` + ``urllib3`` stack. They exercise the wire-level behaviour that
is otherwise mocked away in :mod:`tests.test_client`:

- ``X-Tenant-ID`` is attached per-request when a session is forked with a
  caller-supplied tenant override.
- ``urllib3`` Retry driver backs off and retries transient ``503`` responses.
- The audit-buffer flusher refreshes the bearer JWT on a ``401`` and replays
  the in-flight batch once the refresh succeeds.
- ``source_ip`` passed to ``start_session`` lands on the wire in the request body.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import AgentumClient


# ---------------------------------------------------------------------------
# Tiny test server
# ---------------------------------------------------------------------------

class _Recorder:
    """Thread-safe request recorder shared between handler and test assertions."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        # path -> callable(handler, body_bytes) -> (status, body_dict, extra_headers)
        self.routes: Dict[str, Callable[..., Tuple[int, Dict[str, Any], Dict[str, str]]]] = {}

    def record(self, entry: Dict[str, Any]) -> None:
        with self.lock:
            self.requests.append(entry)

    def paths(self) -> List[str]:
        with self.lock:
            return [r["path"] for r in self.requests]

    def route(self, path: str, handler: Callable[..., Tuple[int, Dict[str, Any], Dict[str, str]]]) -> None:
        self.routes[path] = handler


def _make_handler(recorder: _Recorder):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any, **kwargs: Any) -> None:  # silence stderr noise
            return

        def _do(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body_bytes = self.rfile.read(length) if length else b""
            try:
                body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception:
                body = {"_raw": body_bytes.decode("utf-8", "replace")}
            recorder.record({
                "method": method,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            })
            handler = recorder.routes.get(self.path)
            if handler is None:
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"not found"}')
                return
            status, payload, extra = handler(self, body)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode("utf-8"))

        def do_GET(self) -> None:
            self._do("GET")

        def do_POST(self) -> None:
            self._do("POST")

        def do_PUT(self) -> None:
            self._do("PUT")

        def do_DELETE(self) -> None:
            self._do("DELETE")

    return _Handler


class _LoopbackServer:
    """Context-manager wrapper around a one-thread HTTPServer."""

    def __init__(self) -> None:
        self.recorder = _Recorder()
        self.server = HTTPServer(("127.0.0.1", 0), _make_handler(self.recorder))
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            name="agentum-test-loopback",
            daemon=True,
        )

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> "_LoopbackServer":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestLoopbackIntegration(unittest.TestCase):

    # ------------------------------------------------------------------ (a)

    def test_x_tenant_id_is_attached_per_request_when_overridden(self):
        with _LoopbackServer() as srv:
            srv.recorder.route(
                "/api/v1/policies/simulate",
                lambda h, body: (200, {"outcome": "Allow", "rule_id": "r1"}, {}),
            )

            outer = AgentumClient(srv.base_url, api_key="sk-outer", tenant_id="tenant-outer")
            forked = outer._fork_with_token("jwt-xyz", tenant_id="tenant-per-request")
            try:
                forked.is_allowed("ag-1", "http.get", "https://x")
            finally:
                forked.close()
                outer.close()

            # Last recorded request is the policy simulate
            sim_reqs = [r for r in srv.recorder.requests if r["path"] == "/api/v1/policies/simulate"]
            self.assertEqual(len(sim_reqs), 1)
            self.assertEqual(sim_reqs[0]["headers"].get("x-tenant-id"), "tenant-per-request")
            self.assertEqual(sim_reqs[0]["headers"].get("authorization"), "Bearer jwt-xyz")

    # ------------------------------------------------------------------ (b)

    def test_retry_backoff_triggers_on_live_503(self):
        with _LoopbackServer() as srv:
            counter = {"n": 0}

            def simulate(h, body):
                counter["n"] += 1
                if counter["n"] < 3:
                    return 503, {"error": "overloaded"}, {"Retry-After": "0"}
                return 200, {"outcome": "Allow"}, {}

            srv.recorder.route("/api/v1/policies/simulate", simulate)

            client = AgentumClient(
                srv.base_url,
                api_key="sk-1",
                retries=5,
                retry_delay=0.01,
            )
            try:
                self.assertTrue(client.is_allowed("ag-1", "http.get", "https://x"))
            finally:
                client.close()
            self.assertGreaterEqual(counter["n"], 3)

    # ------------------------------------------------------------------ (c)

    def test_audit_buffer_survives_401_refresh_200(self):
        with _LoopbackServer() as srv:
            # Management endpoint used by the token-refresh hook.
            srv.recorder.route(
                "/api/v1/sessions",
                lambda h, body: (
                    200,
                    {"session_id": "s-refreshed", "agent_id": body.get("agent_id", "ag-1"),
                     "jwt": "jwt-fresh", "started_at": ""},
                    {},
                ),
            )

            state = {"calls": 0}

            def ingest(h, body):
                state["calls"] += 1
                # First call: 401 to force refresh.  Subsequent: 200.
                if state["calls"] == 1:
                    return 401, {"error": "expired"}, {}
                return 200, {"ok": True}, {}

            srv.recorder.route("/api/v1/audit/ingest", ingest)

            client = AgentumClient(
                srv.base_url,
                api_key="sk-1",
                audit_flush_interval=0.05,
                audit_flush_batch_size=10,
            )
            client.set_token("jwt-stale")

            # Install a refresh hook that hits the real /sessions endpoint.
            def refresh() -> Optional[str]:
                s = client.start_session("ag-1")
                return s.jwt if hasattr(s, "jwt") else s.get("jwt")

            # Use a separate unauthenticated mgmt path: we reuse the same
            # client for simplicity — the ``sessions`` route ignores auth.
            client.set_token_refresh_fn(refresh)

            try:
                client.ingest_audit_event("ag-1", "sess-1", "tool_call", {"k": "v"})
                # Wait for the flusher to drain.
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and state["calls"] < 2:
                    time.sleep(0.02)
            finally:
                client.close(timeout=2.0)

            self.assertGreaterEqual(state["calls"], 2)
            ingest_reqs = [r for r in srv.recorder.requests if r["path"] == "/api/v1/audit/ingest"]
            # Final request must carry the refreshed bearer.
            self.assertEqual(ingest_reqs[-1]["headers"].get("authorization"), "Bearer jwt-fresh")

    # ------------------------------------------------------------------ (d)

    def test_source_ip_is_forwarded_to_start_session(self):
        with _LoopbackServer() as srv:
            captured = {}

            def sessions(h, body):
                captured.update(body)
                return (
                    200,
                    {"session_id": "s-1", "agent_id": body.get("agent_id", "ag-1"),
                     "jwt": "jwt-1", "started_at": ""},
                    {},
                )

            srv.recorder.route("/api/v1/sessions", sessions)

            client = AgentumClient(srv.base_url, api_key="sk-1")
            try:
                client.start_session("ag-1", source_ip="203.0.113.7")
            finally:
                client.close()

            self.assertEqual(captured.get("source_ip"), "203.0.113.7")
            self.assertEqual(captured.get("agent_id"), "ag-1")


if __name__ == "__main__":
    unittest.main()
