"""
Agentum SDK-Lite: Zero-config governance for Python agents.

Usage::

    import agentum_sdk
    agentum_sdk.init(gateway="http://localhost:7071", api_key="your-key")
    # All httpx/requests/openai calls are now governed.

Or with explicit wrapping::

    import agentum_sdk
    agentum_sdk.init(gateway="http://localhost:7071", api_key="your-key")
    import httpx
    client = agentum_sdk.wrap(httpx.Client())
"""

from __future__ import annotations

import os
import platform
import threading
from dataclasses import dataclass
from typing import Any, Optional

import requests as _requests


@dataclass
class Enrollment:
    """Result of a successful enrollment with the Agentum gateway."""

    agent_id: str
    session_id: str
    session_jwt: str
    proxy_token: str
    proxy_token_expires_at: str
    proxy_url: str
    ca_path: str


_enrollment: Optional[Enrollment] = None
_lock = threading.Lock()


def init(
    gateway: Optional[str] = None,
    api_key: Optional[str] = None,
    name: Optional[str] = None,
    purpose: str = "SDK-Lite governed agent",
    auto_patch: bool = True,
) -> Enrollment:
    """
    Initialize Agentum governance for all outbound HTTP calls.

    Args:
        gateway: Gateway API URL (e.g. ``http://localhost:7071``).
                 Defaults to ``AGENTUM_GATEWAY`` env var.
        api_key: Operator API key. Defaults to ``AGENTUM_API_KEY`` env var.
        name:    Agent name. Defaults to the calling script filename.
        purpose: Agent purpose description.
        auto_patch: If True, monkeypatch httpx and requests automatically.

    Returns:
        Enrollment result with proxy_url and ca_path.

    Raises:
        ValueError: If api_key is not provided and AGENTUM_API_KEY is not set.
        RuntimeError: If enrollment fails.
    """
    global _enrollment
    with _lock:
        if _enrollment is not None:
            return _enrollment

        gateway = gateway or os.environ.get("AGENTUM_GATEWAY", "http://localhost:7071")
        api_key = api_key or os.environ.get("AGENTUM_API_KEY")
        name = name or _detect_script_name()

        if not api_key:
            raise ValueError(
                "api_key is required. Pass it directly or set AGENTUM_API_KEY."
            )

        # Enroll with the gateway.
        enrollment = _enroll(gateway, api_key, name, purpose)

        # Fetch CA certificate.
        ca_path = _fetch_ca_cert(gateway)

        # Build proxy URL in the format: http://token:x@host:port
        proxy_url = f"http://{enrollment['proxy_token']}:x@127.0.0.1:7070"

        _enrollment = Enrollment(
            agent_id=enrollment["agent_id"],
            session_id=enrollment["session_id"],
            session_jwt=enrollment["session_jwt"],
            proxy_token=enrollment["proxy_token"],
            proxy_token_expires_at=enrollment["proxy_token_expires_at"],
            proxy_url=proxy_url,
            ca_path=ca_path,
        )

        if auto_patch:
            _patch_httpx(_enrollment.proxy_url, _enrollment.ca_path)
            _patch_requests(_enrollment.proxy_url, _enrollment.ca_path)

        return _enrollment


def wrap(client: Any) -> Any:
    """
    Wrap a specific HTTP client instance to route through Agentum.

    Supports: httpx.Client, httpx.AsyncClient, requests.Session.

    Args:
        client: An HTTP client instance to wrap.

    Returns:
        The same client instance, configured to use the Agentum proxy.

    Raises:
        RuntimeError: If ``init()`` has not been called yet.
    """
    if _enrollment is None:
        raise RuntimeError("Call agentum_sdk.init() before agentum_sdk.wrap()")

    proxy_url = _enrollment.proxy_url
    ca_path = _enrollment.ca_path

    try:
        import httpx

        if isinstance(client, httpx.Client):
            client._transport = httpx.HTTPTransport(
                proxy=proxy_url, verify=ca_path
            )
            return client
        if isinstance(client, httpx.AsyncClient):
            client._transport = httpx.AsyncHTTPTransport(
                proxy=proxy_url, verify=ca_path
            )
            return client
    except ImportError:
        pass

    if isinstance(client, _requests.Session):
        client.proxies = {"http": proxy_url, "https": proxy_url}
        client.verify = ca_path
        return client

    # Best effort for OpenAI / Anthropic clients: set env vars and return.
    os.environ["HTTPS_PROXY"] = proxy_url
    os.environ["SSL_CERT_FILE"] = ca_path
    return client


# ── Internal helpers ─────────────────────────────────────────────────────────


def _enroll(gateway: str, api_key: str, name: str, purpose: str) -> dict:
    """Call POST /api/v1/launcher/enroll."""
    resp = _requests.post(
        f"{gateway}/api/v1/launcher/enroll",
        headers={"X-Api-Key": api_key},
        json={
            "api_key": api_key,
            "name": name,
            "purpose": purpose,
            "platform": f"{platform.system().lower()}-{platform.machine()}",
            "launcher_version": "sdk-lite-python-0.1.0",
            "deployment_mode": "sdk-lite-python",
        },
        timeout=10,
    )
    if resp.status_code == 201:
        return resp.json()
    if resp.status_code == 403:
        raise RuntimeError(f"Invalid API key: {resp.text}")
    raise RuntimeError(f"Enrollment failed ({resp.status_code}): {resp.text}")


def _fetch_ca_cert(gateway: str) -> str:
    """Fetch the gateway CA certificate and save to ~/.agentum/ca.pem."""
    resp = _requests.get(f"{gateway}/api/v1/gateway/ca-cert", timeout=10)
    if resp.status_code != 200:
        raise RuntimeError(f"Failed to fetch CA cert: {resp.status_code}")

    pem = resp.text
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise RuntimeError("Gateway returned invalid CA cert (not PEM)")

    ca_dir = os.path.join(os.path.expanduser("~"), ".agentum")
    os.makedirs(ca_dir, exist_ok=True)
    ca_path = os.path.join(ca_dir, "ca.pem")
    with open(ca_path, "w") as f:
        f.write(pem)
    return ca_path


def _patch_httpx(proxy_url: str, ca_path: str) -> None:
    """Monkeypatch httpx.Client and httpx.AsyncClient."""
    try:
        import httpx

        _original_client_init = httpx.Client.__init__
        _original_async_init = httpx.AsyncClient.__init__

        def patched_client_init(self, *args, **kwargs):
            kwargs.setdefault("proxy", proxy_url)
            kwargs.setdefault("verify", ca_path)
            _original_client_init(self, *args, **kwargs)

        def patched_async_init(self, *args, **kwargs):
            kwargs.setdefault("proxy", proxy_url)
            kwargs.setdefault("verify", ca_path)
            _original_async_init(self, *args, **kwargs)

        httpx.Client.__init__ = patched_client_init
        httpx.AsyncClient.__init__ = patched_async_init
    except ImportError:
        pass  # httpx not installed — skip


def _patch_requests(proxy_url: str, ca_path: str) -> None:
    """Monkeypatch requests.Session.send."""
    _original_send = _requests.Session.send

    def patched_send(self, request, **kwargs):
        if not self.proxies:
            self.proxies = {"http": proxy_url, "https": proxy_url}
        if not self.verify:
            self.verify = ca_path
        return _original_send(self, request, **kwargs)

    _requests.Session.send = patched_send


def _detect_script_name() -> str:
    """Best-effort detection of the calling script's filename."""
    import inspect

    for frame_info in inspect.stack():
        if frame_info.filename != __file__ and not frame_info.filename.startswith("<"):
            return os.path.basename(frame_info.filename).replace(".py", "")
    return "python-agent"
