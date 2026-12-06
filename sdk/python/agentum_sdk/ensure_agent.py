"""
Universal "register or get" primitive — the Python mirror of the TypeScript
SDK's ``ensureAgent``.

``ensure_agent(...)`` calls ``POST /api/v1/sdk/register`` (idempotent on
``(tenant_id, name)``) and returns an :class:`EnsureAgentResult`. The same
``name`` in the same tenant always resolves to the same ``agent_id``,
regardless of how many times the function is called — making it safe to
invoke on every process start (server boot, CI job, notebook kernel, etc.).

The endpoint is framework-agnostic: it powers FastAPI / Flask / Django
auto-registration middleware, LangGraph + CrewAI orchestration runtimes,
and the ``agentum onboard`` CLI alike. Choose whichever fits the caller's
lifecycle.

Quick start::

    from agentum_sdk import ensure_agent

    result = ensure_agent(
        base_url=os.environ["AGENTUM_BASE_URL"],
        api_key=os.environ["AGENTUM_API_KEY"],
        name="my-langgraph-agent",
        framework="langgraph",
        declared_tools=["search_web", "send_email"],
    )
    print(result.agent_id)

Or pull config from the environment::

    result = ensure_agent_from_env()

Both sync and async variants are provided. The async variant uses ``httpx``
when available; the sync variant uses ``requests`` (already a hard dep).
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Union

import requests

from .errors import AgentumError

logger = logging.getLogger("agentum_sdk.ensure_agent")

_REGISTER_PATH = "/api/v1/sdk/register"
_DEFAULT_FRAMEWORK = "agentum-sdk"
_DEFAULT_PURPOSE = "Agentum SDK auto-registered agent"


class AgentumRegistrationError(AgentumError):
    """Raised when ``POST /api/v1/sdk/register`` returns a non-2xx status.

    Carries the HTTP status code and (best-effort parsed) response body so
    callers can implement bespoke retry / fail-loud policies. Subclass of
    :class:`agentum_sdk.errors.AgentumError` so existing handlers that catch
    the SDK's base error type continue to work.
    """

    def __init__(self, message: str, status: Optional[int] = None, body: Any = None) -> None:
        super().__init__(message, status, body)


@dataclass(frozen=True)
class EnsureAgentResult:
    """Server response from ``POST /api/v1/sdk/register``.

    Field names match the JSON wire contract verbatim (snake_case) so a
    caller serialising the dataclass back to JSON round-trips losslessly.
    """

    agent_id: str
    """Server-assigned UUID. Stable across calls for the same ``name``."""

    tenant_id: str
    """Tenant the agent belongs to (derived from the API key)."""

    created: bool
    """``True`` iff this call inserted the row. ``False`` on every
    subsequent call for the same ``(tenant_id, name)``."""

    default_policy_applied: bool
    """``True`` iff the default permit Cedar policy was written on this call."""

    declared_tools_synced: bool
    """``True`` iff ``declared_tools`` were updated on this call (because
    the caller-supplied set differed from the stored set)."""

    capabilities_synced: bool = False
    """``True`` iff ``capabilities`` were updated on this call."""

    mcp_servers_synced: bool = False
    """``True`` iff ``mcp_servers`` were updated on this call."""


def _parse_declared_tools(
    raw: Union[str, Sequence[str], None],
) -> Optional[List[str]]:
    """Normalise the ``declared_tools`` argument to a clean ``list[str]``.

    Accepts a CSV string or any iterable of strings. ``None`` (the default)
    means "do not include the field on the wire" — the server then leaves
    the stored set untouched.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        return [s.strip() for s in raw.split(",") if s.strip()]
    return [s.strip() for s in raw if s and s.strip()]


def _build_request_body(
    *,
    name: str,
    framework: str,
    purpose: str,
    declared_tools: Union[str, Sequence[str], None],
    data_classes: Optional[Sequence[str]],
    capabilities: Optional[Mapping[str, Any]],
    mcp_servers: Optional[Sequence[Mapping[str, Any]]],
    owner_email: Optional[str],
    shared_user_model: bool,
    default_policy: bool,
) -> Dict[str, Any]:
    """Assemble the JSON body. Optional fields are omitted when ``None`` so
    the server can distinguish "not supplied" from "supplied as empty"."""
    body: Dict[str, Any] = {
        "name": name,
        "framework": framework,
        "purpose": purpose,
        "shared_user_model": shared_user_model,
        "default_policy": default_policy,
    }
    tools = _parse_declared_tools(declared_tools)
    if tools is not None:
        body["declared_tools"] = tools
    if data_classes is not None:
        body["data_classes"] = [s for s in data_classes if s]
    if capabilities is not None:
        body["capabilities"] = dict(capabilities)
    if mcp_servers is not None:
        body["mcp_servers"] = [dict(s) for s in mcp_servers]
    if owner_email is not None:
        body["owner_email"] = owner_email
    return body


def _validate_inputs(base_url: str, api_key: str, name: str) -> None:
    if not base_url or not base_url.strip():
        raise ValueError("ensure_agent: base_url is required")
    if not api_key or not api_key.strip():
        raise ValueError("ensure_agent: api_key is required")
    if not name or not name.strip():
        raise ValueError("ensure_agent: name is required")


def _register_url(base_url: str) -> str:
    return f"{base_url.rstrip('/')}{_REGISTER_PATH}"


def _coerce_response(status: int, payload: Any) -> EnsureAgentResult:
    """Validate the response payload and lift it into a typed result.

    Raises :class:`AgentumRegistrationError` on malformed bodies — a missing
    ``agent_id`` / ``tenant_id`` makes the response useless to callers.
    """
    if not isinstance(payload, dict):
        raise AgentumRegistrationError(
            f"ensure_agent: /sdk/register returned non-object body: {payload!r}",
            status=status,
            body=payload,
        )
    agent_id = payload.get("agent_id")
    tenant_id = payload.get("tenant_id")
    if not agent_id or not tenant_id:
        raise AgentumRegistrationError(
            f"ensure_agent: /sdk/register returned malformed body: {json.dumps(payload)}",
            status=status,
            body=payload,
        )
    return EnsureAgentResult(
        agent_id=str(agent_id),
        tenant_id=str(tenant_id),
        created=bool(payload.get("created", False)),
        default_policy_applied=bool(payload.get("default_policy_applied", False)),
        declared_tools_synced=bool(payload.get("declared_tools_synced", False)),
        capabilities_synced=bool(payload.get("capabilities_synced", False)),
        mcp_servers_synced=bool(payload.get("mcp_servers_synced", False)),
    )


def _raise_for_failure(status: int, name: str, raw_text: str) -> None:
    """Lift a non-2xx response into a typed :class:`AgentumRegistrationError`,
    parsing the body as JSON when possible.
    """
    body: Any
    try:
        body = json.loads(raw_text) if raw_text else None
    except (ValueError, TypeError):
        body = raw_text
    raise AgentumRegistrationError(
        f"ensure_agent: /sdk/register failed for name={name}: {status} {raw_text}",
        status=status,
        body=body,
    )


def ensure_agent(
    *,
    base_url: str,
    api_key: str,
    name: str,
    framework: str = _DEFAULT_FRAMEWORK,
    purpose: str = _DEFAULT_PURPOSE,
    declared_tools: Union[str, Sequence[str], None] = None,
    data_classes: Optional[Sequence[str]] = None,
    capabilities: Optional[Mapping[str, Any]] = None,
    mcp_servers: Optional[Sequence[Mapping[str, Any]]] = None,
    owner_email: Optional[str] = None,
    shared_user_model: bool = False,
    default_policy: bool = True,
    timeout: float = 10.0,
    session: Optional[requests.Session] = None,
) -> EnsureAgentResult:
    """Idempotently register or fetch an agent by name (synchronous).

    See module docstring for the contract. Both ``200`` (existing agent)
    and ``201`` (newly created) are treated as success.

    Args:
        base_url: Agentum API base, e.g. ``"http://agentum:7071"``. The
            ``/api/v1/sdk/register`` path is appended automatically.
        api_key: Operator+ API key (``ak_*``). Sent via ``X-Api-Key``.
        name: Stable agent name. Same name + tenant always resolves to the
            same ``agent_id``.
        framework: Framework label written on first-create. Defaults to
            ``"agentum-sdk"``.
        purpose: Free-text purpose. Defaults to a sensible string.
        declared_tools: Tool names the agent declares. CSV string or
            sequence; ``None`` means "don't touch the stored set".
        data_classes: Data classifications the agent is allowed to touch
            (e.g. ``["pii", "phi"]``). ``None`` omits the field.
        capabilities: Optional capability flag map (``web_search``,
            ``file_search``, ``execute_code``, ``image_generation``,
            ``ocr``, ``artifacts``, ``chain``, ``memory``).
        mcp_servers: Optional MCP server descriptors. Each must be a mapping
            with at least ``server_name`` + ``transport`` + ``upstream``;
            ``tools`` should already be in wire-format (suffix
            ``_mcp_<server>``).
        owner_email: Optional owner email for first-create.
        shared_user_model: Multi-user webapp mode. Defaults to ``False``.
        default_policy: Whether to apply the auto-permit Cedar policy on
            first-create. Defaults to ``True``.
        timeout: HTTP timeout in seconds. Defaults to 10.
        session: Optional pre-configured ``requests.Session`` for connection
            pooling, custom adapters, or test injection.

    Returns:
        :class:`EnsureAgentResult`.

    Raises:
        ValueError: If ``base_url``, ``api_key`` or ``name`` is empty.
        AgentumRegistrationError: On non-2xx status or malformed body.
        requests.RequestException: On transport error (connection refused,
            DNS, timeout).
    """
    _validate_inputs(base_url, api_key, name)

    body = _build_request_body(
        name=name,
        framework=framework,
        purpose=purpose,
        declared_tools=declared_tools,
        data_classes=data_classes,
        capabilities=capabilities,
        mcp_servers=mcp_servers,
        owner_email=owner_email,
        shared_user_model=shared_user_model,
        default_policy=default_policy,
    )

    headers = {
        "Content-Type": "application/json",
        "X-Api-Key": api_key,
    }

    http = session or requests
    resp = http.post(
        _register_url(base_url),
        data=json.dumps(body),
        headers=headers,
        timeout=timeout,
    )

    if resp.status_code not in (200, 201):
        _raise_for_failure(resp.status_code, name, resp.text)

    try:
        payload = resp.json()
    except ValueError as exc:
        raise AgentumRegistrationError(
            f"ensure_agent: /sdk/register returned non-JSON body: {resp.text!r}",
            status=resp.status_code,
            body=resp.text,
        ) from exc

    result = _coerce_response(resp.status_code, payload)
    logger.info(
        "[agentum] ensure_agent resolved name=%s -> agent_id=%s "
        "(created=%s, default_policy_applied=%s, declared_tools_synced=%s, "
        "capabilities_synced=%s, mcp_servers_synced=%s)",
        name,
        result.agent_id,
        result.created,
        result.default_policy_applied,
        result.declared_tools_synced,
        result.capabilities_synced,
        result.mcp_servers_synced,
    )
    return result


async def ensure_agent_async(
    *,
    base_url: str,
    api_key: str,
    name: str,
    framework: str = _DEFAULT_FRAMEWORK,
    purpose: str = _DEFAULT_PURPOSE,
    declared_tools: Union[str, Sequence[str], None] = None,
    data_classes: Optional[Sequence[str]] = None,
    capabilities: Optional[Mapping[str, Any]] = None,
    mcp_servers: Optional[Sequence[Mapping[str, Any]]] = None,
    owner_email: Optional[str] = None,
    shared_user_model: bool = False,
    default_policy: bool = True,
    timeout: float = 10.0,
    client: Optional[Any] = None,
) -> EnsureAgentResult:
    """Async variant of :func:`ensure_agent`. Identical contract.

    Uses ``httpx.AsyncClient`` under the hood. Pass ``client`` to share a
    pre-configured client (recommended for hot paths and tests using
    ``MockTransport``); otherwise a one-shot client is created and closed
    around the call.

    Raises:
        ImportError: If ``httpx`` is not installed and no ``client`` is
            supplied. Install with ``pip install httpx`` or
            ``pip install 'agentum-sdk[dev]'``.
    """
    _validate_inputs(base_url, api_key, name)

    body = _build_request_body(
        name=name,
        framework=framework,
        purpose=purpose,
        declared_tools=declared_tools,
        data_classes=data_classes,
        capabilities=capabilities,
        mcp_servers=mcp_servers,
        owner_email=owner_email,
        shared_user_model=shared_user_model,
        default_policy=default_policy,
    )
    headers = {
        "Content-Type": "application/json",
        "X-Api-Key": api_key,
    }
    url = _register_url(base_url)

    if client is None:
        try:
            import httpx  # type: ignore
        except ImportError as exc:  # pragma: no cover - dev-only path
            raise ImportError(
                "ensure_agent_async requires httpx. "
                "Install with `pip install httpx` or pass a pre-configured client."
            ) from exc
        async with httpx.AsyncClient(timeout=timeout) as owned:
            resp = await owned.post(url, content=json.dumps(body), headers=headers)
    else:
        resp = await client.post(url, content=json.dumps(body), headers=headers)

    status = resp.status_code
    text = resp.text
    if status not in (200, 201):
        _raise_for_failure(status, name, text)

    try:
        payload = resp.json()
    except (ValueError, json.JSONDecodeError) as exc:
        raise AgentumRegistrationError(
            f"ensure_agent: /sdk/register returned non-JSON body: {text!r}",
            status=status,
            body=text,
        ) from exc

    result = _coerce_response(status, payload)
    logger.info(
        "[agentum] ensure_agent_async resolved name=%s -> agent_id=%s "
        "(created=%s, default_policy_applied=%s, declared_tools_synced=%s, "
        "capabilities_synced=%s, mcp_servers_synced=%s)",
        name,
        result.agent_id,
        result.created,
        result.default_policy_applied,
        result.declared_tools_synced,
        result.capabilities_synced,
        result.mcp_servers_synced,
    )
    return result


def _csv_env(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    items = [s.strip() for s in value.split(",") if s.strip()]
    return items or None


def ensure_agent_from_env(
    *,
    env: Optional[Mapping[str, str]] = None,
    timeout: float = 10.0,
    session: Optional[requests.Session] = None,
    **overrides: Any,
) -> EnsureAgentResult:
    """Construct an :func:`ensure_agent` call from process environment.

    Reads:
        - ``AGENTUM_BASE_URL`` (required)
        - ``AGENTUM_API_KEY`` (required)
        - ``AGENTUM_AGENT_NAME`` (required)
        - ``AGENTUM_AGENT_FRAMEWORK`` (optional, defaults to ``agentum-sdk``)
        - ``AGENTUM_DECLARED_TOOLS`` (optional, CSV)

    Any keyword in ``overrides`` overrides the environment-derived value
    and is forwarded straight to :func:`ensure_agent`. Useful for "env-first
    with programmatic last-mile tweaks" call sites such as a FastAPI startup
    hook or a CLI flag stack.

    Raises:
        ValueError: If any of the three required env vars is missing/empty.
    """
    src: Mapping[str, str] = env if env is not None else os.environ

    base_url = overrides.pop("base_url", None) or src.get("AGENTUM_BASE_URL", "")
    api_key = overrides.pop("api_key", None) or src.get("AGENTUM_API_KEY", "")
    name = overrides.pop("name", None) or src.get("AGENTUM_AGENT_NAME", "")

    framework = overrides.pop(
        "framework",
        src.get("AGENTUM_AGENT_FRAMEWORK", _DEFAULT_FRAMEWORK),
    )

    if "declared_tools" in overrides:
        declared_tools = overrides.pop("declared_tools")
    else:
        declared_tools = _csv_env(src.get("AGENTUM_DECLARED_TOOLS"))

    return ensure_agent(
        base_url=base_url,
        api_key=api_key,
        name=name,
        framework=framework,
        declared_tools=declared_tools,
        timeout=timeout,
        session=session,
        **overrides,
    )


__all__ = [
    "AgentumRegistrationError",
    "EnsureAgentResult",
    "ensure_agent",
    "ensure_agent_async",
    "ensure_agent_from_env",
]
