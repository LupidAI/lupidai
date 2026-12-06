"""
Internal HTTP transport used by the admin-plane sub-APIs.

Mirrors the semantics of the TS SDK's ``admin/http.ts``:

- Retries on 429 / 502 / 503 / 504 and on ``ECONNRESET``-class transport
  errors (via urllib3's Retry adapter).
- Decorrelated-jitter exponential backoff (``requests``/urllib3 backoff).
- One-shot token-refresh on 401 when a refresh callback is installed.
- Typed error mapping: 401 → ``AgentumAuthError``, 403 →
  ``AgentumPermissionError``, 404 → ``AgentumNotFoundError``, 409 →
  ``AgentumConflictError``, otherwise ``AgentumError``.
- Response bodies redacted before being attached to errors (re-uses
  ``client._redact`` so tokens / Authorization headers never leak).

Transport is intentionally duplicated from ``client.AgentumClient`` for
now — a future sprint should extract a shared transport and have both
clients delegate to it.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, Mapping, Optional, Union

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ..errors import (
    AgentumAuthError,
    AgentumConflictError,
    AgentumError,
    AgentumNotFoundError,
    AgentumPermissionError,
    AgentumRoleInsufficientError,
)

# Reused from the legacy AgentumClient — same redaction rules, no forking.
from ..client import _redact  # noqa: WPS450 — deliberate cross-module reuse
from ..tracing import format_traceparent, resolve_trace_context

_RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})


class _AdminHttpClient:
    """Thread-safe HTTP transport for admin-plane calls.

    Not exported — callers use ``AgentumAdminClient`` and its sub-APIs.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: Optional[str] = None,
        token: Optional[str] = None,
        tenant_id: Optional[str] = None,
        timeout: float = 15.0,
        retries: int = 3,
        retry_delay: float = 0.25,
        default_headers: Optional[Mapping[str, str]] = None,
        verify_ssl: Union[bool, str] = True,
        ca_bundle: Optional[str] = None,
        token_refresh_fn: Optional[Callable[[], Optional[str]]] = None,
        tracing_provider: Optional[Any] = None,
    ) -> None:
        if not base_url or not isinstance(base_url, str):
            raise AgentumError("Invalid base_url: must be a non-empty string")
        if not (base_url.startswith("http://") or base_url.startswith("https://")):
            raise AgentumError(
                f"Invalid base_url {base_url!r}: must start with http:// or https://"
            )

        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._api_key = api_key
        self._token = token
        self._tenant_id = tenant_id
        self._default_headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if default_headers:
            self._default_headers.update(default_headers)
        self._auth_lock = threading.Lock()
        self._token_refresh_fn = token_refresh_fn
        self._tracing_provider = tracing_provider

        self._session = requests.Session()
        self._session.verify = ca_bundle if ca_bundle is not None else verify_ssl

        # `read=0` disables retries on read-timeout for all methods.  A POST
        # that times out reading the response may still have been processed
        # server-side; retrying would re-submit the request and can bubble as
        # a 409 (duplicate create), corrupt state on non-idempotent handlers,
        # or double-charge on payment-style endpoints.  Connect failures are
        # still retried (server never got the request, safe to re-send), and
        # 429/5xx status retries honour the server's explicit "try again"
        # signal via `status_forcelist`.  Callers who need to recover from a
        # slow/unresponsive server should add request-level retries themselves.
        retry_cfg = Retry(
            total=retries,
            read=0,
            backoff_factor=retry_delay,
            status_forcelist=sorted(_RETRYABLE_STATUSES),
            allowed_methods=frozenset(
                ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]
            ),
            raise_on_status=False,
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry_cfg)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    # ── Auth ────────────────────────────────────────────────────────────

    def set_token(self, token: Optional[str]) -> None:
        with self._auth_lock:
            self._token = token

    def clear_token(self) -> None:
        self.set_token(None)

    def set_token_refresh_fn(
        self, fn: Optional[Callable[[], Optional[str]]]
    ) -> None:
        self._token_refresh_fn = fn

    # ── URL + headers ──────────────────────────────────────────────────

    def _url(self, path: str) -> str:
        return f"{self._base}/api/v1/{path.lstrip('/')}"

    def _build_headers(
        self, extra: Optional[Mapping[str, str]] = None
    ) -> Dict[str, str]:
        h: Dict[str, str] = dict(self._default_headers)
        if self._api_key:
            h["X-API-Key"] = self._api_key
        if self._tenant_id:
            h["X-Tenant-ID"] = self._tenant_id
        with self._auth_lock:
            if self._token:
                h["Authorization"] = f"Bearer {self._token}"
        # Sprint 3.3 — attach W3C `traceparent` unless the caller
        # explicitly supplied one in `extra` (case-insensitive check).
        if not extra or not any(k.lower() == "traceparent" for k in extra.keys()):
            try:
                h["traceparent"] = format_traceparent(
                    resolve_trace_context(self._tracing_provider)
                )
            except Exception:
                pass
        if extra:
            h.update(extra)
        return h

    # ── Core request ───────────────────────────────────────────────────

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        query: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        url = self._url(path)
        params: Optional[Dict[str, Any]] = None
        if query:
            params = {k: v for k, v in query.items() if v is not None}
            if not params:
                params = None

        def _send() -> requests.Response:
            return self._session.request(
                method.upper(),
                url,
                json=body if body is not None else None,
                params=params,
                headers=self._build_headers(headers),
                timeout=self._timeout,
            )

        try:
            resp = _send()
        except requests.exceptions.RequestException as err:  # network / timeout
            raise AgentumError(f"Network error: {err}") from err

        # One-shot 401 refresh.
        if (
            resp.status_code == 401
            and self._token_refresh_fn is not None
        ):
            try:
                fresh = self._token_refresh_fn()
            except Exception:  # noqa: BLE001 — refresh is best-effort
                fresh = None
            if fresh:
                self.set_token(fresh)
                try:
                    resp = _send()
                except requests.exceptions.RequestException as err:
                    raise AgentumError(f"Network error: {err}") from err

        return self._handle_response(resp, path)

    def _handle_response(self, resp: requests.Response, path: str) -> Any:
        parsed: Any = None
        ctype = resp.headers.get("Content-Type", "")
        if "application/json" in ctype and resp.status_code != 204:
            try:
                parsed = resp.json()
            except ValueError:
                parsed = None

        if resp.ok:
            return parsed

        redacted = _redact(parsed) if parsed is not None else None
        msg: str
        if isinstance(parsed, Mapping) and "error" in parsed:
            msg = str(parsed["error"])
        else:
            msg = f"HTTP {resp.status_code}"

        status = resp.status_code
        if status == 401:
            raise AgentumAuthError(msg, redacted)
        if status == 403:
            # Server tags role-gate failures with `code: "role_insufficient"`
            # plus `required`/`actual` so callers can distinguish missing-role
            # from policy-denied without string matching.
            if (
                isinstance(redacted, Mapping)
                and redacted.get("code") == "role_insufficient"
            ):
                required = redacted.get("required")
                actual = redacted.get("actual")
                raise AgentumRoleInsufficientError(
                    str(required) if isinstance(required, str) else "",
                    str(actual) if isinstance(actual, str) else "",
                    redacted,
                )
            raise AgentumPermissionError(msg, redacted)
        if status == 404:
            raise AgentumNotFoundError(path, redacted)
        if status == 409:
            raise AgentumConflictError(msg, redacted)
        raise AgentumError(msg, status, redacted)

    # ── Convenience wrappers ───────────────────────────────────────────

    def get(self, path: str, query: Optional[Mapping[str, Any]] = None) -> Any:
        return self.request("GET", path, query=query)

    def post(self, path: str, body: Any = None) -> Any:
        return self.request("POST", path, body=body)

    def put(self, path: str, body: Any = None) -> Any:
        return self.request("PUT", path, body=body)

    def delete(self, path: str, body: Any = None) -> Any:
        return self.request("DELETE", path, body=body)

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:  # noqa: BLE001 — never fail on teardown
            pass
