"""
Core HTTP client for the Agentum REST API.

All framework wrappers delegate to this class.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import queue
import sys
import threading
import time
import warnings
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Literal, Mapping, Optional, Union
from urllib.parse import quote, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .simulate_cache import (
    SimulateDecisionCache,
    parse_max_age_ms,
    stable_stringify,
)
from .tracing import (
    TraceContext,
    TracingProvider,
    format_traceparent,
    resolve_trace_context,
)

logger = logging.getLogger("agentum_sdk.audit_buffer")


def _install_traceparent_on_session(
    session: requests.Session,
    provider_getter: Callable[[], Optional[Any]],
) -> None:
    """Sprint 3.3 — monkey-patch ``session.prepare_request`` to attach a
    W3C ``traceparent`` header to every outbound call unless one is
    already set.

    A ``prepare_request`` wrapper runs after the caller's own ``headers``
    have been merged in but before the request hits the wire — the
    correct interception point for "don't override explicit callers".
    """
    original_prepare = session.prepare_request

    def prepare_with_traceparent(request: requests.Request) -> requests.PreparedRequest:
        prepared = original_prepare(request)
        if "traceparent" not in {h.lower() for h in prepared.headers.keys()}:
            ctx = resolve_trace_context(provider_getter())
            prepared.headers["traceparent"] = format_traceparent(ctx)
        return prepared

    session.prepare_request = prepare_with_traceparent  # type: ignore[method-assign]


_REDACT_KEY_SUBSTRINGS = ("token", "secret", "password")
_REDACT_EXACT_KEYS = ("authorization", "x-api-key", "api_key", "apikey")
_REDACTED = "***REDACTED***"


def _redact(obj: Any) -> Any:
    """Deep-copy *obj* replacing any sensitive values with ``***REDACTED***``.

    Redacts:
    - keys containing ``token``, ``secret``, or ``password`` (case-insensitive)
    - exact keys ``Authorization``, ``X-API-Key``, ``api_key``, ``apikey``

    Safe to call on arbitrary nested dicts/lists/tuples. Non-container values
    pass through untouched. Never raises.
    """
    try:
        if isinstance(obj, Mapping):
            out: Dict[Any, Any] = {}
            for k, v in obj.items():
                ks = str(k).lower()
                if ks in _REDACT_EXACT_KEYS or any(s in ks for s in _REDACT_KEY_SUBSTRINGS):
                    out[k] = _REDACTED
                else:
                    out[k] = _redact(v)
            return out
        if isinstance(obj, list):
            return [_redact(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(_redact(v) for v in obj)
        return obj
    except Exception:
        return obj


def _redact_error_message(msg: str) -> str:
    """Scrub a flat error/exception string of obvious bearer tokens or API keys.

    Defense-in-depth: ``requests`` typically prints response bodies into
    errors, which can include the echoed ``Authorization`` header. This
    regex-free scrubber does a conservative substring match.
    """
    try:
        lowered = msg.lower()
        for needle in ("bearer ", "authorization", "x-api-key", "api_key", "token"):
            if needle in lowered:
                return _REDACTED
        return msg
    except Exception:
        return _REDACTED


def _default_audit_error_handler(info: Mapping[str, Any]) -> None:
    """Default ``on_audit_error`` callback: structured single-line JSON log.

    Emits a warning-level record so operators can grep or ingest it without
    parsing free-form text. Pass ``on_audit_error=lambda info: None`` to
    silence the handler entirely.
    """
    payload: Dict[str, Any] = {
        "level": "warn",
        "source": "agentum-sdk",
        "component": "audit-buffer",
    }
    payload.update(_redact(dict(info)))
    logger.warning(json.dumps(payload, default=str))


@dataclass
class MitmProxyConfig:
    """Result of :meth:`AgentumClient.configure_mitm_proxy` (Sprint 2.3.1).

    All fields are present on success. ``proxy_url`` already contains the
    short-lived ``proxy_token`` as basic-auth credentials, so most HTTP
    clients only need ``HTTPS_PROXY`` + a trusted CA path to route
    through the gateway.
    """

    agent_id: str
    session_id: str
    session_jwt: str
    proxy_token: str
    proxy_token_expires_at: str
    proxy_url: str
    ca_path: str


def _detect_script_name() -> str:
    """Best-effort detection of the calling script's name, used when no
    explicit ``name`` is passed to :meth:`AgentumClient.configure_mitm_proxy`."""
    try:
        argv0 = sys.argv[0] if sys.argv else ""
        if not argv0:
            return "python-agent"
        base = os.path.basename(argv0)
        stem, _ext = os.path.splitext(base)
        return stem or base or "python-agent"
    except Exception:
        return "python-agent"

from .models import (
    Agent,
    Alert,
    ApproveProposalResponse,
    AuditEvent,
    ComplianceReport,
    CreateProposalResponse,
    CredentialLease,
    DelegationResponse,
    HealthResponse,
    HitlRequest,
    ListProposalsResponse,
    McpServer,
    McpSession,
    Policy,
    PolicyProposal,
    PolicySimulateResponse,
    RegisterAgentResponse,
    RejectProposalResponse,
    Session,
    ShadowAgent,
    WithdrawProposalResponse,
)
from .session import AgentumSession


class AgentumClient:
    """Thin synchronous HTTP wrapper around the Agentum v1 REST API.

    Args:
        base_url: Root URL of the Agentum API server, e.g. ``http://localhost:8080``.
        timeout:  Per-request timeout in seconds (default: 10).
        api_key:  API key for management API authentication (sent as ``X-API-Key``
                  header). Required when calling management endpoints without the
                  dashboard proxy.
        raw:      When ``True``, all methods return raw ``dict``/``list`` responses
                  instead of typed model instances (backward-compatible mode).
    """

    def __init__(
        self,
        base_url: str,
        timeout: int = 10,
        api_key: Optional[str] = None,
        raw: bool = False,
        retries: int = 3,
        retry_delay: float = 0.25,
        tenant_id: Optional[str] = None,
        *,
        audit_buffer_size: int = 1000,
        audit_flush_interval: float = 2.0,
        audit_flush_batch_size: int = 100,
        audit_max_backoff: float = 60.0,
        on_audit_error: Optional[Callable[[Mapping[str, Any]], None]] = None,
        disable_audit_buffer: bool = False,
        verify_ssl: Union[bool, str] = True,
        ca_bundle: Optional[str] = None,
        tracing_provider: Optional[Any] = None,
        policy_cache_enabled: bool = True,
        policy_cache_max_size: int = 512,
    ) -> None:
        """
        Args:
            on_audit_error: Optional callback invoked when audit event delivery fails.
                Signature: ``on_audit_error(exc, event_dict)``.
                Default: silent (errors are swallowed). Use this to route failures
                to your own observability pipeline (e.g. Sentry, structlog, etc.)::

                    client = AgentumClient(
                        "http://localhost:7071",
                        on_audit_error=lambda e, ev: logger.error("Audit failed", exc_info=e),
                    )
        """
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._raw = raw
        self._token: Optional[str] = None
        self._token_lock = threading.Lock()
        self._on_audit_error = on_audit_error
        self._session = requests.Session()
        # Sprint 3.3 — optional user-supplied tracing provider. ``None``
        # means "probe opentelemetry-api on first use, else mint a
        # random trace id". Wired into the session via a `prepare_request`
        # hook below so every outbound call picks up a traceparent.
        self._tracing_provider = tracing_provider
        # Retain for forking — mirrors constructor args verbatim so a forked
        # child carries identical config.
        self._retries = retries
        self._retry_delay = retry_delay
        self._audit_config = {
            "audit_buffer_size": audit_buffer_size,
            "audit_flush_interval": audit_flush_interval,
            "audit_flush_batch_size": audit_flush_batch_size,
            "audit_max_backoff": audit_max_backoff,
            "on_audit_error": on_audit_error,
            "disable_audit_buffer": disable_audit_buffer,
        }
        # TLS configuration. ``ca_bundle`` overrides ``verify_ssl`` when set;
        # requests resolves ``verify`` as bool or path-to-CA-bundle.
        self._verify_ssl = verify_ssl
        self._ca_bundle = ca_bundle
        self._session.verify = ca_bundle if ca_bundle is not None else verify_ssl
        # Auth mutation lock — guards concurrent set_token/clear_token.
        self._auth_lock = threading.Lock()
        # Optional callback used by the audit flusher to refresh the bearer
        # JWT on a 401 and retry the batch once. Set via
        # :meth:`set_token_refresh_fn`. Must be side-effect-free on success.
        self._token_refresh_fn: Optional[Callable[[], Optional[str]]] = None

        # Mount retry adapter for transient server errors and rate-limits.
        # backoff_factor drives exponential delays: delay = retry_delay * 2^(n-1).
        # `read=0` disables read-timeout retries: a POST that times out reading
        # the response may still have been processed server-side, so retrying
        # can bubble as a 409 (duplicate create) or corrupt state on
        # non-idempotent handlers.  Connect failures still retry (server never
        # got the request), and 429/5xx status retries honour the server's
        # explicit "try again" signal via `status_forcelist`.
        retry_cfg = Retry(
            total=retries,
            read=0,
            backoff_factor=retry_delay,
            status_forcelist=[429, 502, 503, 504],
            allowed_methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"],
            raise_on_status=False,
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry_cfg)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

        if api_key:
            self._session.headers.update({"X-API-Key": api_key})
        if tenant_id:
            self._session.headers.update({"X-Tenant-ID": tenant_id})

        # Sprint 3.3 — install a PreparedRequest hook that attaches a
        # fresh W3C `traceparent` header to every outbound call that
        # doesn't already carry one. Using `session.hooks['response']`
        # fires too late — headers are already on the wire. Instead we
        # wrap the request adapter's send() via a `PreparedRequest`
        # mutation pass monkey-patched onto `prepare_request`.
        _install_traceparent_on_session(self._session, self._get_trace_provider)

        # ── Audit buffer (A7) ─────────────────────────────────────────
        self._audit_buffer_size = max(1, audit_buffer_size)
        self._audit_flush_interval = max(0.05, audit_flush_interval)
        self._audit_flush_batch_size = max(1, audit_flush_batch_size)
        self._audit_max_backoff = max(self._audit_flush_interval, audit_max_backoff)
        self._audit_buffer_enabled = not disable_audit_buffer
        self._on_audit_error: Callable[[Mapping[str, Any]], None] = (
            on_audit_error if on_audit_error is not None else _default_audit_error_handler
        )
        self._audit_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(
            maxsize=self._audit_buffer_size
        )
        self._audit_lock = threading.Lock()
        self._audit_shutdown = threading.Event()
        self._audit_wake = threading.Event()
        self._audit_thread: Optional[threading.Thread] = None
        self._audit_closed = False

        # Sprint 3.4 — client-side Cedar decision cache.  Keyed by the
        # full simulate request (agent + action + resource + user +
        # context); TTL comes from the server's ``Cache-Control: max-age``
        # header; automatically invalidated when the server's
        # ``X-Agentum-Policy-Generation`` counter increments.
        self._simulate_cache: SimulateDecisionCache[Dict[str, Any]] = (
            SimulateDecisionCache(
                enabled=policy_cache_enabled,
                max_size=policy_cache_max_size,
            )
        )

    # ------------------------------------------------------------------
    # Auth helpers
    # ------------------------------------------------------------------

    def set_token(self, token: str) -> None:
        """Set the Bearer JWT used for authenticated API calls.

        Thread-safe: concurrent mutations of the Authorization header on a
        single client are serialized via ``self._auth_lock`` so concurrent
        agents in CrewAI / AutoGen thread pools don't race.
        """
        with self._auth_lock:
            self._token = token
            self._session.headers.update({"Authorization": f"Bearer {token}"})

    def clear_token(self) -> None:
        """Remove the Bearer JWT (unauthenticated mode).

        Thread-safe: serialized with :meth:`set_token` via ``self._auth_lock``.
        """
        with self._auth_lock:
            self._token = None
            self._session.headers.pop("Authorization", None)

    def set_token_refresh_fn(
        self, fn: Optional[Callable[[], Optional[str]]]
    ) -> None:
        """Install a callback the audit flusher may invoke on a 401.

        The callback should perform a fresh ``start_session`` (or equivalent)
        and return the new Bearer JWT, or ``None`` if refresh failed. The
        flusher updates ``Authorization`` via :meth:`set_token` on success and
        retries the current batch once. On continued failure the batch is
        dropped and ``on_audit_error`` is invoked.
        """
        self._token_refresh_fn = fn

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _url(self, path: str) -> str:
        return f"{self._base}/api/v1/{path.lstrip('/')}"

    def _get_trace_provider(self) -> Optional[TracingProvider]:
        return self._tracing_provider

    def current_trace_context(self) -> TraceContext:
        """Sprint 3.3 — resolve the active W3C trace context for the next
        outbound request. Exposed so the audit buffer can stamp the same
        trace id on emitted events.
        """
        return resolve_trace_context(self._tracing_provider)

    def _get(self, path: str, **kwargs: Any) -> Dict[str, Any]:
        resp = self._session.get(self._url(path), timeout=self._timeout, **kwargs)
        resp.raise_for_status()
        return resp.json()

    def _post(self, path: str, json: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        resp = self._session.post(self._url(path), json=json, timeout=self._timeout, **kwargs)
        resp.raise_for_status()
        return resp.json()

    def _post_with_response(
        self, path: str, json: Optional[Dict[str, Any]] = None, **kwargs: Any
    ) -> tuple[Dict[str, Any], Mapping[str, str]]:
        """Sprint 3.4 — like :meth:`_post` but also returns response headers.

        Used by ``simulate_policy`` so SDK-side callers can read the server's
        ``Cache-Control`` / ``X-Agentum-Policy-Generation`` hints without
        breaking the existing body-only contract everywhere else.
        """
        resp = self._session.post(
            self._url(path), json=json, timeout=self._timeout, **kwargs
        )
        resp.raise_for_status()
        return resp.json(), resp.headers

    def _delete(self, path: str, **kwargs: Any) -> None:
        resp = self._session.delete(self._url(path), timeout=self._timeout, **kwargs)
        resp.raise_for_status()

    def _put(self, path: str, json: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        resp = self._session.put(self._url(path), json=json, timeout=self._timeout, **kwargs)
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Agent management
    # ------------------------------------------------------------------

    def register_agent(
        self,
        name: str,
        owner_email: str,
        purpose: str,
        framework: str = "agentum-python-sdk",
        declared_tools: Optional[List[str]] = None,
        data_classes: Optional[List[str]] = None,
    ) -> Union[RegisterAgentResponse, Dict[str, Any]]:
        """Register a new agent and return its details + initial session JWT.

        Requires ``admin`` role. ``operator`` role is **not** sufficient.
        Use ``start_session`` (requires ``operator``) for subsequent session creation.
        """
        d = self._post(
            "agents",
            json={
                "name": name,
                "owner_email": owner_email,
                "purpose": purpose,
                "framework": framework,
                "declared_tools": declared_tools or [],
                "data_classes": data_classes or [],
            },
        )
        return d if self._raw else RegisterAgentResponse.from_dict(d)

    def get_agent(self, agent_id: str) -> Union[Agent, Dict[str, Any]]:
        """Fetch details for a single agent."""
        d = self._get(f"agents/{agent_id}")
        return d if self._raw else Agent.from_dict(d)

    def list_agents(
        self,
        status: Optional[str] = None,
        team: Optional[str] = None,
        search: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> Union[List[Agent], List[Dict[str, Any]]]:
        """Return registered agents, optionally filtered.

        Args:
            status: Filter by agent status (e.g. ``"active"``, ``"suspended"``).
            team:   Filter by owner team.
            search: Free-text search against name/email.
            limit:  Maximum number of results.
            offset: Pagination offset.
        """
        params: Dict[str, Any] = {}
        if status is not None:
            params["status"] = status
        if team is not None:
            params["team"] = team
        if search is not None:
            params["search"] = search
        if limit is not None:
            params["limit"] = limit
        if offset is not None:
            params["offset"] = offset
        result = self._get("agents", params=params) if params else self._get("agents")
        items = result if isinstance(result, list) else result.get("agents", [])
        return items if self._raw else [Agent.from_dict(x) for x in items]

    def iter_agents(
        self,
        *,
        status: Optional[str] = None,
        team: Optional[str] = None,
        search: Optional[str] = None,
        page_size: int = 100,
    ) -> Iterator[Union[Agent, Dict[str, Any]]]:
        """Yield registered agents page-by-page until the server is exhausted.

        Walks the ``offset``/``limit`` pagination endpoint transparently so
        callers can iterate over arbitrarily large tenants without loading
        everything into memory. A page returning fewer than ``page_size``
        entries terminates the iteration.

        Args:
            status:    Optional status filter (forwarded to the server).
            team:      Optional owner-team filter.
            search:    Optional free-text search string.
            page_size: Page size per request (default 100). Must be >= 1.

        Yields:
            :class:`Agent` instances (or dicts in ``raw=True`` mode).
        """
        if page_size < 1:
            raise ValueError("iter_agents: page_size must be >= 1")
        offset = 0
        while True:
            page = self.list_agents(
                status=status,
                team=team,
                search=search,
                limit=page_size,
                offset=offset,
            )
            if not page:
                return
            for a in page:
                yield a
            if len(page) < page_size:
                return
            offset += len(page)

    def update_agent(self, agent_id: str, **kwargs: Any) -> Union[Agent, Dict[str, Any]]:
        """Update fields on an existing agent record.

        Pass any subset of agent fields as keyword arguments, e.g.::

            client.update_agent("a-1", purpose="updated purpose", status="active")

        Returns the updated agent.
        """
        d = self._put(f"agents/{agent_id}", json=kwargs)
        return d if self._raw else Agent.from_dict(d)

    def kill_agent(self, agent_id: str) -> Union[Agent, Dict[str, Any]]:
        """Trigger the kill-switch for an agent (revoke all credentials, quarantine)."""
        d = self._post(f"agents/{agent_id}/kill")
        return d if self._raw else Agent.from_dict(d)

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def start_session(
        self,
        agent_id: str,
        user: Optional[Dict[str, Any]] = None,
        source_ip: Optional[str] = None,
    ) -> Union[Session, Dict[str, Any]]:
        """Start a new session. Returns a ``Session`` (or dict in raw mode).

        ``user`` optionally binds the session to an end-user identity. Pass
        one of:

        * ``{"id": ..., "email": ..., "attributes": {...}}`` — trusted mode;
          Agentum accepts the assertion against the caller's tenant. Use this
          when your webapp has already authenticated the user.
        * ``{"token": "<jwt>"}`` — verified mode; Agentum verifies the JWT
          against the tenant's configured IdP.
        * ``{"service": "<name>", "source": "<origin>"}`` — service mode; the
          session is owned by a non-human identity (GitHub webhook, CI bot,
          scheduled task). Cedar policies gate on
          ``context.user.trust == "service"``.

        See ``SDK_E2E_DESIGN_DECISIONS.md`` §D4.
        """
        body: Dict[str, Any] = {"agent_id": agent_id}
        if source_ip is not None:
            body["source_ip"] = source_ip
        if user is not None:
            if "token" in user and len(user) == 1:
                body["user_token"] = user["token"]
            elif "token" in user:
                # Both forms present — honour the server's resolution rule
                # (verified wins) but warn locally so callers notice.
                warnings.warn(
                    "[agentum] `user` has both `token` and id/email shape set; "
                    "forwarding as verified (token) per backend resolution rule",
                    stacklevel=2,
                )
                body["user_token"] = user["token"]
            elif "service" in user:
                body["service"] = user["service"]
                source = user.get("source")
                if source:
                    body["service_source"] = source
            else:
                body["user"] = user
        d = self._post("sessions", json=body)
        return d if self._raw else Session.from_dict(d)

    def end_session(self, session_id: str) -> None:
        """End an active session."""
        resp = self._session.post(self._url(f"sessions/{session_id}/end"), timeout=self._timeout)
        resp.raise_for_status()

    def get_session(self, session_id: str) -> Union[Session, Dict[str, Any]]:
        """Return session details."""
        d = self._get(f"sessions/{session_id}")
        return d if self._raw else Session.from_dict(d)

    def list_sessions(self, limit: Optional[int] = None) -> Union[List[Session], List[Dict[str, Any]]]:
        """Return all sessions, optionally capped at *limit* results.

        Args:
            limit: Maximum number of sessions to return (omit for server default).
        """
        params = {"limit": limit} if limit is not None else None
        result = self._get("sessions", params=params)
        items = result if isinstance(result, list) else result.get("sessions", [])
        return items if self._raw else [Session.from_dict(x) for x in items]

    # ------------------------------------------------------------------
    # Policy
    # ------------------------------------------------------------------

    def simulate_policy(
        self,
        agent_id: str,
        action: str,
        resource: str,
        *,
        context: Optional[Dict[str, Any]] = None,
        user: Optional[Dict[str, Any]] = None,
    ) -> Union[PolicySimulateResponse, Dict[str, Any]]:
        """Simulate a Cedar policy decision without performing the action.

        Optional *context* populates ``context.*`` attributes in Cedar (e.g.
        the request path, ``mcp_server_name``, or ``request_data`` body fields
        used by the DSL's ``when_context`` conditions). Optional *user* binds
        an end-user identity under ``context.user`` (``{id, email, trust}``)
        for policies that gate on the caller — matching the shape the gateway
        produces at runtime.

        Sprint 3.4 — identical requests hit a client-side decision cache for
        the duration advertised by the server (``Cache-Control: max-age``).
        Decisions carrying HITL advice and inline-simulate responses are
        never cached. Manual eviction via :meth:`invalidate_policy_cache`.
        """
        payload: Dict[str, Any] = {
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
        }
        if context is not None:
            payload["context"] = context
        if user is not None:
            payload["user"] = user

        cache_key = SimulateDecisionCache.key(
            agent_id,
            action,
            resource,
            stable_stringify(user),
            stable_stringify(context),
        )
        cached = self._simulate_cache.get(cache_key)
        if cached is not None:
            return cached if self._raw else PolicySimulateResponse.from_dict(cached)

        d, headers = self._post_with_response("policies/simulate", json=payload)

        # Fold the generation header into the cache.  A change wipes every
        # cached decision — gives us reload/update eviction without a
        # webhook dependency.  Tolerates mocked headers that raise.
        try:
            gen = headers.get("X-Agentum-Policy-Generation")
        except Exception:
            gen = None
        self._simulate_cache.observe_generation(gen)

        # HITL advice on a Deny must bypass the cache so the next call can
        # re-trigger the approval escalation.  The server pairs this with
        # ``Cache-Control: no-store``; the explicit guard here is defence
        # in depth.
        advice = d.get("advice") if isinstance(d, dict) else None
        has_advice = isinstance(advice, list) and len(advice) > 0
        if not has_advice:
            ttl_ms = parse_max_age_ms(headers) or 0
            self._simulate_cache.put(cache_key, d, ttl_ms)

        return d if self._raw else PolicySimulateResponse.from_dict(d)

    def invalidate_policy_cache(self) -> None:
        """Sprint 3.4 — drop every cached :meth:`simulate_policy` decision.

        Use after a dashboard policy edit, a deploy-time bundle sync, or
        anywhere the caller wants immediate consistency without waiting
        for the server's ``X-Agentum-Policy-Generation`` header to tick.
        No-op when the cache is disabled.
        """
        self._simulate_cache.invalidate_all()

    def is_allowed(
        self,
        agent_id: str,
        action: str,
        resource: str,
        *,
        context: Optional[Dict[str, Any]] = None,
        user: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Return ``True`` if the Cedar policy allows *action* on *resource*.

        *context* and *user* are forwarded to :meth:`simulate_policy` — see
        that method for semantics.
        """
        result = self.simulate_policy(
            agent_id, action, resource, context=context, user=user
        )
        if isinstance(result, PolicySimulateResponse):
            return result.outcome == "Allow"
        return result.get("outcome") == "Allow"

    def list_policies(self) -> Union[List[Policy], List[Dict[str, Any]]]:
        """Return all Cedar policies."""
        result = self._get("policies")
        items = result if isinstance(result, list) else result.get("policies", [])
        return items if self._raw else [Policy.from_dict(x) for x in items]

    # ------------------------------------------------------------------
    # Policy proposals (Sprint 2.1.5)
    # ------------------------------------------------------------------

    def propose_policy(
        self,
        agent_id: str,
        *,
        cedar_source: Optional[str] = None,
        declarative_spec: Optional[Mapping[str, Any]] = None,
        note: Optional[str] = None,
    ) -> Union[CreateProposalResponse, Dict[str, Any]]:
        """Create a pending policy proposal. Runtime-side entry point.

        Exactly one of *cedar_source* or *declarative_spec* must be set;
        passing both or neither raises :class:`ValueError` client-side so
        the server's 422 path stays clean. Operator+ role required.

        The proposal remains ``pending`` until an Admin approves it via
        :meth:`AgentumAdminClient.policies.approve_proposal` (anti-self-
        approval is enforced server-side). Nothing is written to
        ``{agent_id}.cedar`` until approval fires.
        """
        has_cedar = isinstance(cedar_source, str) and cedar_source.strip() != ""
        has_spec = declarative_spec is not None
        if has_cedar == has_spec:
            raise ValueError(
                "propose_policy: supply exactly one of cedar_source or declarative_spec"
            )
        body: Dict[str, Any] = {"agent_id": agent_id}
        if has_cedar:
            body["cedar_source"] = cedar_source
        if has_spec:
            body["declarative_spec"] = dict(declarative_spec)  # type: ignore[arg-type]
        if note is not None:
            body["note"] = note
        d = self._post("policies/proposals", json=body)
        return d if self._raw else CreateProposalResponse.from_dict(d)

    def list_policy_proposals(
        self,
        *,
        status: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> Union[ListProposalsResponse, Dict[str, Any]]:
        """List policy proposals visible to the caller.

        Tenant-scoped unless the caller is SuperAdmin; scoped-agent keys
        are further narrowed to their bound agent. Operator+ role.
        """
        params: Dict[str, Any] = {}
        if status is not None:
            params["status"] = status
        if agent_id is not None:
            params["agent_id"] = agent_id
        d = self._get("policies/proposals", params=params)
        if self._raw:
            return d
        return ListProposalsResponse.from_dict(d if isinstance(d, dict) else {})

    def get_policy_proposal(
        self, proposal_id: str
    ) -> Union[PolicyProposal, Dict[str, Any]]:
        """Fetch a single proposal by id. 404 for cross-tenant / out-of-scope rows."""
        d = self._get(f"policies/proposals/{proposal_id}")
        return d if self._raw else PolicyProposal.from_dict(d)

    def withdraw_policy_proposal(
        self, proposal_id: str
    ) -> Union[WithdrawProposalResponse, Dict[str, Any]]:
        """Withdraw a proposal. Only the original proposer may withdraw — others get 403."""
        d = self._post(f"policies/proposals/{proposal_id}/withdraw", json={})
        return d if self._raw else WithdrawProposalResponse.from_dict(d)

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def list_audit(
        self,
        limit: int = 100,
        agent_id: Optional[str] = None,
    ) -> Union[List[AuditEvent], List[Dict[str, Any]]]:
        """Return recent audit events.

        Args:
            limit:    Maximum number of events to return (default 100).
            agent_id: When provided, restrict results to events for this agent.
        """
        params: Dict[str, Any] = {"limit": limit}
        if agent_id is not None:
            params["agent_id"] = agent_id
        result = self._get("audit", params=params)
        items = result if isinstance(result, list) else result.get("events", [])
        return items if self._raw else [AuditEvent.from_dict(x) for x in items]

    def ingest_audit_event(
        self,
        agent_id: str,
        session_id: str,
        event_type: str,
        detail: Optional[Dict[str, Any]] = None,
        outcome: str = "ok",
        tool: Optional[str] = None,
        resource: Optional[str] = None,
        resource_id: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        """Durable fire-and-forget audit event ingestion.

        By default, events are enqueued onto an in-process ring buffer and
        flushed asynchronously by a daemon thread with exponential-backoff
        retry on transient failures. When the buffer is full the oldest
        event is dropped and ``on_audit_error`` is invoked with
        ``reason="overflow"``. Audit must never break the agent — this
        method never raises.

        Pass ``disable_audit_buffer=True`` to the constructor to restore
        the pre-A7 synchronous best-effort behaviour.

        Semantics on token-refresh failure: **fail-soft**. The caller (for
        example :class:`~agentum_sdk.AgentumSession`) may swallow refresh
        errors; this method still enqueues the event so the audit buffer
        can retry with a fresh JWT on its next flush cycle (see the 401
        refresh hook installed by ``AgentumSession``).

        Args:
            agent_id:   The agent to attribute the event to.
            session_id: The active session ID.
            event_type: A short event-type label, e.g. ``"tool_call"``.
            detail:     Optional dict of additional event details.
            outcome:    Outcome string (default ``"ok"``; use ``"deny"`` for blocks).
            tool:       Tool or action name.
            resource:   Resource being accessed.
        """
        if detail is None and "details" in kwargs:
            warnings.warn(
                "ingest_audit_event: `details=` is deprecated; "
                "use `detail=` (structured object).",
                DeprecationWarning,
                stacklevel=2,
            )
            legacy = kwargs.pop("details")
            if isinstance(legacy, dict):
                detail = legacy
            elif legacy in (None, ""):
                detail = None
            else:
                detail = {"message": str(legacy)}
        if kwargs:
            raise TypeError(
                f"ingest_audit_event: unexpected kwargs {list(kwargs)}"
            )
        payload: Dict[str, Any] = {
            "agent_id": agent_id,
            "session_id": session_id,
            "event_type": event_type,
            "detail": detail or {},
            "outcome": outcome,
        }
        if tool is not None:
            payload["tool"] = tool
        if resource is not None:
            payload["resource"] = resource
        if resource_id is not None:
            payload["resource_id"] = resource_id
        # Sprint 3.3 + 2.8.2.5 — stamp the active trace id, span id, and
        # parent span id on the event at emit time so buffered events keep
        # their original span context instead of picking up whatever span
        # is active at flush time. Parent span id is None for root spans.
        try:
            ctx = self.current_trace_context()
            payload["trace_id"] = ctx.trace_id
            payload["span_id"] = ctx.span_id
            # Parent span id requires SDK-level span tracking which isn't
            # implemented yet — SDKs emit events from the same span they
            # were created in. Set to None for now; framework wrappers
            # (LangChain, CrewAI) can override when they create child spans.
            # payload["parent_span_id"] = None
        except Exception:
            pass
        if not self._audit_buffer_enabled:
            try:
                self._post("audit/ingest", json=payload)
            except Exception:
                pass
            return
        if self._audit_closed:
            self._invoke_audit_error({"reason": "dropped_on_close", "dropped": 1})
            return
        self._enqueue_audit_event(payload)
        self._ensure_audit_thread()

    def _enqueue_audit_event(self, payload: Dict[str, Any]) -> None:
        """Thread-safe drop-oldest enqueue."""
        while True:
            try:
                self._audit_queue.put_nowait(payload)
                return
            except queue.Full:
                # Drop oldest to make room, preserving most-recent signal.
                try:
                    self._audit_queue.get_nowait()
                except queue.Empty:
                    # Race: another consumer drained it. Loop and retry put.
                    continue
                self._invoke_audit_error(
                    {
                        "reason": "overflow",
                        "dropped": 1,
                        "buffered_remaining": self._audit_queue.qsize(),
                    }
                )
                # Loop once more to put the new payload.

    def _ensure_audit_thread(self) -> None:
        if self._audit_closed:
            return
        with self._audit_lock:
            if self._audit_thread is not None and self._audit_thread.is_alive():
                return
            self._audit_thread = threading.Thread(
                target=self._audit_flush_loop,
                name="agentum-audit-flusher",
                daemon=True,
            )
            self._audit_thread.start()

    def _ingest_audit_with_refresh(self, ev: Dict[str, Any]) -> None:
        """POST a single audit event; on 401 invoke ``_token_refresh_fn`` and
        retry exactly once.

        Raises on any non-2xx status after the (optional) single retry so the
        flusher's existing error-handling path can re-queue the remainder with
        exponential backoff.
        """
        url = self._url("audit/ingest")
        resp = self._session.post(url, json=ev, timeout=self._timeout)
        if resp.status_code == 401 and self._token_refresh_fn is not None:
            new_token: Optional[str] = None
            try:
                new_token = self._token_refresh_fn()
            except Exception as refresh_err:  # noqa: BLE001
                self._invoke_audit_error(
                    {"reason": "token_refresh_failed", "error": str(refresh_err)}
                )
                new_token = None
            if new_token:
                self.set_token(new_token)
                resp = self._session.post(url, json=ev, timeout=self._timeout)
        resp.raise_for_status()

    def _audit_flush_loop(self) -> None:
        backoff = 0.0
        while not self._audit_shutdown.is_set():
            # Block waiting for the first event or a wake/shutdown signal.
            try:
                first = self._audit_queue.get(timeout=self._audit_flush_interval)
            except queue.Empty:
                continue

            batch: List[Dict[str, Any]] = [first]
            while len(batch) < self._audit_flush_batch_size:
                try:
                    batch.append(self._audit_queue.get_nowait())
                except queue.Empty:
                    break

            sent = 0
            try:
                for ev in batch:
                    self._ingest_audit_with_refresh(ev)
                    sent += 1
                backoff = 0.0
            except Exception as err:  # noqa: BLE001 — audit must never break
                remainder = batch[sent:]
                # Re-insert remainder at the head by draining-and-rebuilding.
                with self._audit_lock:
                    pending: List[Dict[str, Any]] = []
                    try:
                        while True:
                            pending.append(self._audit_queue.get_nowait())
                    except queue.Empty:
                        pass
                    for item in remainder + pending:
                        try:
                            self._audit_queue.put_nowait(item)
                        except queue.Full:
                            self._invoke_audit_error(
                                {"reason": "overflow", "dropped": 1}
                            )
                backoff = min(
                    self._audit_max_backoff,
                    backoff * 2.0 if backoff > 0 else self._audit_flush_interval,
                )
                self._invoke_audit_error(
                    {
                        "reason": "ingest_failed",
                        "error": _redact_error_message(str(err)),
                        "buffered_remaining": self._audit_queue.qsize(),
                    }
                )
                # Sleep the backoff window, but wake early on shutdown.
                self._audit_shutdown.wait(timeout=backoff)

    def flush_audit_buffer(self, timeout: float = 5.0) -> int:
        """Block until the audit buffer is empty or *timeout* elapses.

        Returns the number of events still buffered when the call returns.
        Intended for tests and explicit pre-shutdown drains; normal
        operation does not require calling this.
        """
        deadline = time.monotonic() + timeout
        while self._audit_queue.qsize() > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        return self._audit_queue.qsize()

    def close(self, timeout: float = 5.0) -> None:
        """Drain the audit buffer and stop the background flusher.

        After ``close()`` returns, further ``ingest_audit_event`` calls
        drop the event and invoke ``on_audit_error`` with
        ``reason="dropped_on_close"``. Best-effort: any events still
        buffered after a final drain attempt are reported and dropped.
        """
        if self._audit_closed:
            return
        self._audit_closed = True
        # Attempt an in-line final drain so tests observe synchronous
        # delivery without having to wait on the background thread.
        deadline = time.monotonic() + timeout
        drained_locally = 0
        while time.monotonic() < deadline:
            try:
                ev = self._audit_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._post("audit/ingest", json=ev)
                drained_locally += 1
            except Exception:
                # Put it back and stop trying — the survivors are dropped below.
                try:
                    self._audit_queue.put_nowait(ev)
                except queue.Full:
                    pass
                break
        # Signal + join the background thread (it may be mid-backoff).
        self._audit_shutdown.set()
        thread = self._audit_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        # Report + drop any survivors.
        survivors = 0
        try:
            while True:
                self._audit_queue.get_nowait()
                survivors += 1
        except queue.Empty:
            pass
        if survivors > 0:
            self._invoke_audit_error(
                {"reason": "dropped_on_close", "dropped": survivors}
            )

    def _invoke_audit_error(self, info: Mapping[str, Any]) -> None:
        try:
            self._on_audit_error(info)
        except Exception:  # noqa: BLE001 — never let an error handler crash us
            pass

    def audit_buffer_length(self) -> int:
        """Return the current in-memory audit buffer size (tests + ops)."""
        return self._audit_queue.qsize()

    # ------------------------------------------------------------------
    # Vault credentials
    # ------------------------------------------------------------------

    def issue_credential(self, agent_id: str, service_name: str) -> Union[CredentialLease, Dict[str, Any]]:
        """Issue a short-lived vault credential for *agent_id* / *service_name*."""
        d = self._post("vault/issue", json={"agent_id": agent_id, "service_name": service_name})
        return d if self._raw else CredentialLease.from_dict(d)

    def revoke_credential(self, lease_id: str) -> None:
        """Revoke a vault lease by its ID.

        Uses ``DELETE /vault/leases/:lease_id`` as required by the API.
        """
        self._delete(f"vault/leases/{lease_id}")

    def revoke_agent_credentials(self, agent_id: str) -> Dict[str, Any]:
        """Revoke all vault credentials for *agent_id*.

        Returns the server response dict (typically ``{"revoked": <count>}``).
        Returned as a plain dict in both raw and typed modes since the response
        shape is a simple counter, not a domain model.
        """
        return self._post(f"vault/revoke-agent/{agent_id}")

    def list_vault_leases(self, agent_id: Optional[str] = None) -> Union[List[CredentialLease], List[Dict[str, Any]]]:
        """Return vault leases, optionally filtered to a specific agent.

        Args:
            agent_id: If provided, only leases belonging to this agent are returned.
        """
        params = {"agent_id": agent_id} if agent_id is not None else None
        result = self._get("vault/leases", params=params)
        items = result if isinstance(result, list) else result.get("leases", [])
        return items if self._raw else [CredentialLease.from_dict(x) for x in items]

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def list_alerts(self, limit: Optional[int] = None) -> Union[List[Alert], List[Dict[str, Any]]]:
        """Return active alerts, optionally capped at *limit* results.

        Args:
            limit: Maximum number of alerts to return (omit for server default).
        """
        params = {"limit": limit} if limit is not None else None
        result = self._get("alerts", params=params)
        items = result if isinstance(result, list) else result.get("alerts", [])
        return items if self._raw else [Alert.from_dict(x) for x in items]

    def ack_alert(self, alert_id: str, acked_by: Optional[str] = None) -> Union[Alert, Dict[str, Any]]:
        """Acknowledge an alert.

        Args:
            alert_id: The alert to acknowledge.
            acked_by: Optional identifier of the user/system acknowledging the alert.
        """
        body: Dict[str, Any] = {}
        if acked_by is not None:
            body["acked_by"] = acked_by
        d = self._post(f"alerts/{alert_id}/ack", json=body)
        return d if self._raw else Alert.from_dict(d)

    # ------------------------------------------------------------------
    # Shadow agents
    # ------------------------------------------------------------------

    def list_shadow_agents(self) -> Union[List[ShadowAgent], List[Dict[str, Any]]]:
        """Return all shadow agents detected by the platform."""
        result = self._get("shadow")
        items = result if isinstance(result, list) else result.get("shadow_agents", [])
        return items if self._raw else [ShadowAgent.from_dict(x) for x in items]

    def promote_shadow_agent(
        self,
        shadow_id: str,
        *,
        name: Optional[str] = None,
        owner_email: Optional[str] = None,
        purpose: Optional[str] = None,
        owner_team: Optional[str] = None,
        framework: Optional[str] = None,
        declared_tools: Optional[List[str]] = None,
        data_classes: Optional[List[str]] = None,
        trust_level: Optional[str] = None,
    ) -> Union[Agent, Dict[str, Any]]:
        """Promote a shadow agent to a fully registered agent.

        Accepts the same optional fields as :meth:`register_agent` so callers
        can override detected metadata when promoting. Fields whose value is
        ``None`` are omitted from the body; the server applies defaults for
        any missing field.

        Matches the TypeScript SDK contract
        ``promoteShadowAgent(shadowId, req: RegisterAgentRequest)``.

        Args:
            shadow_id:      The shadow agent ID to promote.
            name:           Override the agent name.
            owner_email:    Owner email.
            purpose:        Human-readable purpose string.
            owner_team:     Optional team name.
            framework:      Detected framework; e.g. ``"langchain"``.
            declared_tools: Tool names the agent declares.
            data_classes:   Data-class scopes the agent touches.
            trust_level:    ``"low" | "medium" | "high"``.
        """
        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if owner_email is not None:
            body["owner_email"] = owner_email
        if purpose is not None:
            body["purpose"] = purpose
        if owner_team is not None:
            body["owner_team"] = owner_team
        if framework is not None:
            body["framework"] = framework
        if declared_tools is not None:
            body["declared_tools"] = declared_tools
        if data_classes is not None:
            body["data_classes"] = data_classes
        if trust_level is not None:
            body["trust_level"] = trust_level

        d = self._post(
            f"shadow/{shadow_id}/promote",
            json=body if body else None,
        )
        return d if self._raw else Agent.from_dict(d)

    # ------------------------------------------------------------------
    # MCP (Model Context Protocol)
    # ------------------------------------------------------------------

    def list_mcp_servers(self) -> Union[List[McpServer], List[Dict[str, Any]]]:
        """Return all registered MCP servers."""
        result = self._get("mcp/servers")
        items = result if isinstance(result, list) else result.get("servers", [])
        return items if self._raw else [McpServer.from_dict(x) for x in items]

    def get_mcp_server(self, server_id: str) -> Union[McpServer, Dict[str, Any]]:
        """Fetch details for a single MCP server."""
        d = self._get(f"mcp/servers/{server_id}")
        return d if self._raw else McpServer.from_dict(d)

    def list_mcp_sessions(self) -> Union[List[McpSession], List[Dict[str, Any]]]:
        """Return all active MCP sessions."""
        result = self._get("mcp/sessions")
        items = result if isinstance(result, list) else result.get("sessions", [])
        return items if self._raw else [McpSession.from_dict(x) for x in items]

    # ------------------------------------------------------------------
    # Human-in-the-loop (HITL)
    # ------------------------------------------------------------------

    def list_hitl_requests(self) -> Union[List[HitlRequest], List[Dict[str, Any]]]:
        """Return all pending HITL approval requests."""
        result = self._get("hitl/requests")
        items = result if isinstance(result, list) else result.get("requests", [])
        return items if self._raw else [HitlRequest.from_dict(x) for x in items]

    def get_hitl_request(self, request_id: str) -> Union[HitlRequest, Dict[str, Any]]:
        """Fetch a single HITL request by ID."""
        d = self._get(f"hitl/requests/{request_id}")
        return d if self._raw else HitlRequest.from_dict(d)

    def decide_hitl_request(
        self,
        request_id: str,
        decision: str,
        reason: Optional[str] = None,
    ) -> Union[HitlRequest, Dict[str, Any]]:
        """Submit a human decision on a HITL request.

        Args:
            request_id: The HITL request to decide on.
            decision:   ``"approve"`` or ``"deny"``.
            reason:     Optional free-text reason for the decision.
        """
        body: Dict[str, Any] = {"decision": decision}
        if reason is not None:
            body["reason"] = reason
        d = self._post(f"hitl/requests/{request_id}/decide", json=body)
        return d if self._raw else HitlRequest.from_dict(d)

    def create_hitl_agent_request(
        self,
        *,
        action: str,
        resource: str,
        context: Optional[Any] = None,
        reason: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        required_approvals: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Create an approval request via the agent-facing HITL route
        (Sprint 1.5.6). Authenticates with the session JWT — the server reads
        ``agent_id`` and ``tenant_id`` from the JWT, never from the body.

        Most callers want :meth:`AgentumSession.request_approval` instead,
        which handles the polling loop and timeout semantics.

        :rbac: Requires the session JWT (Bearer token).
        """
        body: Dict[str, Any] = {"action": action, "resource": resource}
        if context is not None:
            body["context"] = context
        if reason is not None:
            body["reason"] = reason
        if timeout_seconds is not None:
            body["timeout_seconds"] = timeout_seconds
        if required_approvals is not None:
            body["required_approvals"] = required_approvals
        return self._post("hitl/agent/requests", json=body)

    def get_hitl_agent_request(self, request_id: str) -> Dict[str, Any]:
        """Fetch the current state of an agent-created HITL request.

        Cross-agent access is rejected with 404 (existence-hiding) — the JWT
        agent must own the request.

        :rbac: Requires the session JWT (Bearer token).
        """
        return self._get(f"hitl/agent/requests/{request_id}")

    # ------------------------------------------------------------------
    # Delegation
    # ------------------------------------------------------------------

    def issue_delegation(
        self,
        agent_id: str,
        delegate_id: str,
        scope: str,
    ) -> Union[DelegationResponse, Dict[str, Any]]:
        """Issue a delegation token allowing *delegate_id* to act on behalf of *agent_id*.

        Args:
            agent_id:    The principal agent granting the delegation.
            delegate_id: The agent that will act as delegate.
            scope:       Cedar action scope for the delegation, e.g. ``"tool:search"``.
        """
        d = self._post(
            f"agents/{agent_id}/delegate",
            json={"delegate_id": delegate_id, "scope": scope},
        )
        return d if self._raw else DelegationResponse.from_dict(d)

    def verify_delegation(self, agent_id: str, token: str) -> Union[DelegationResponse, Dict[str, Any]]:
        """Verify a delegation JWT for *agent_id*.

        Args:
            agent_id: The principal agent the delegation was issued for.
            token:    The signed delegation JWT to verify.
        """
        d = self._get(f"agents/{agent_id}/delegate/verify", params={"token": token})
        return d if self._raw else DelegationResponse.from_dict(d)

    # ------------------------------------------------------------------
    # Compliance
    # ------------------------------------------------------------------

    def list_compliance_report(self) -> Union[List[ComplianceReport], List[Dict[str, Any]]]:
        """Return the compliance report for all agents."""
        result = self._get("compliance/report")
        items = result if isinstance(result, list) else result.get("report", [])
        return items if self._raw else [ComplianceReport.from_dict(x) for x in items]

    # ------------------------------------------------------------------
    # Prompt blocklist
    # ------------------------------------------------------------------

    def get_blocked_hashes(self) -> List[str]:
        """Return the current set of blocked prompt SHA-256 hashes from the server.

        Used by :class:`~agentum_sdk.prompt_blocklist.PromptBlocklistCache` to
        refresh its local cache.  Returns an empty list if the server returns no
        ``hashes`` key (graceful degradation).
        """
        result = self._get("prompt-blocklist/hashes")
        return result.get("hashes", [])

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    def health(self) -> Union[HealthResponse, Dict[str, Any]]:
        """Return the API health payload."""
        resp = self._session.get(f"{self._base}/health", timeout=self._timeout)
        resp.raise_for_status()
        d = resp.json()
        return d if self._raw else HealthResponse.from_dict(d)

    # ------------------------------------------------------------------
    # Chain-of-thought capture (Sprint 2.8.3.1)
    # ------------------------------------------------------------------

    def capture_enabled(self, session_id: Optional[str] = None) -> bool:
        """Check if conditional chain-of-thought capture is active for this session.

        Sprint 2.8.3.1 — Framework wrappers (LangChain callbacks, CrewAI hooks,
        AutoGen observers) poll this method every 30s. When ``True``, they emit
        ``AgentReasoningStep`` / ``AgentPlanStep`` / ``AgentObservation`` events
        containing intermediate reasoning traces (thoughts, tool calls, observations).

        Capture is OFF by default. Operators explicitly enable it via the audit
        console (``POST /api/v1/audit/capture``) for debugging or compliance
        investigations. Payloads are 10–50× normal event sizes and carry heightened
        PII risk (model IP, raw prompts, tool results).

        Args:
            session_id: Session UUID to check. If ``None``, checks tenant-wide capture.
                        Pattern: ``session_id="abc-123"`` queries ``scope=session:abc-123``.

        Returns:
            ``True`` if at least one active trigger exists for the scope, ``False`` otherwise.
            Cache TTL is 30 seconds (instance-level, not thread-safe — framework wrappers
            call this from event-loop contexts where thread-safety is not required).

        Example::

            client.set_session_id("abc-123")
            if client.capture_enabled():
                # Emit reasoning step event with chain-of-thought payload
                client.audit_event(
                    event_type="agent_reasoning_step",
                    agent_id="my-agent",
                    detail={"kind": "thought", "content_masked": "analyzing query..."},
                )
        """
        if not hasattr(self, '_capture_cache'):
            self._capture_cache: Dict[str, tuple[bool, float]] = {}

        # Determine scope from session_id or fall back to tenant-wide
        if session_id:
            scope = f"session:{session_id}"
        else:
            scope = "tenant"

        # Check cache (30-second TTL)
        now = time.time()
        if scope in self._capture_cache:
            result, cached_at = self._capture_cache[scope]
            if now - cached_at < 30.0:
                return result

        # Query API: GET /api/v1/audit/capture?scope=...
        try:
            resp = self._get(f"audit/capture?scope={quote(scope)}")
            triggers = resp.get("triggers", [])
            # Active if any non-released trigger exists for this scope
            enabled = len(triggers) > 0
            self._capture_cache[scope] = (enabled, now)
            return enabled
        except Exception as e:
            # Graceful degradation: if capture-check fails, default to OFF
            # (capture is opt-in, so false-negative is safer than false-positive)
            logger.debug(f"Capture check for {scope} failed: {e}")
            self._capture_cache[scope] = (False, now)
            return False

    # ------------------------------------------------------------------
    # High-level lifecycle
    # ------------------------------------------------------------------

    def _fork_with_token(
        self,
        token: str,
        tenant_id: Optional[str] = None,
    ) -> "AgentumClient":
        """Return an isolated copy of this client with *token* as its Bearer JWT.

        Creates a fresh :class:`requests.Session` so the forked client's auth
        state is completely independent of this instance.  Used internally by
        :meth:`connect` so each session never shares auth state with the caller
        or with other concurrent sessions.

        Args:
            token:     Bearer JWT to install on the forked client.
            tenant_id: When provided, overrides the parent client's
                       ``X-Tenant-ID`` header on the forked client so each
                       request from the fork carries the caller's resolved
                       tenant (used by the FastAPI middleware for per-request
                       multi-tenancy).
        """
        api_key = self._session.headers.get("X-API-Key")
        effective_tenant = (
            tenant_id if tenant_id is not None else self._session.headers.get("X-Tenant-ID")
        )
        child = AgentumClient(
            self._base,
            self._timeout,
            api_key=api_key,
            raw=self._raw,
            retries=self._retries,
            retry_delay=self._retry_delay,
            tenant_id=effective_tenant,
            audit_buffer_size=self._audit_config["audit_buffer_size"],
            audit_flush_interval=self._audit_config["audit_flush_interval"],
            audit_flush_batch_size=self._audit_config["audit_flush_batch_size"],
            audit_max_backoff=self._audit_config["audit_max_backoff"],
            on_audit_error=self._audit_config["on_audit_error"],
            disable_audit_buffer=self._audit_config["disable_audit_buffer"],
            verify_ssl=self._verify_ssl,
            ca_bundle=self._ca_bundle,
        )
        child.set_token(token)
        return child

    def connect(
        self,
        name: str,
        owner_email: str,
        purpose: str,
        framework: str = "agentum-python-sdk",
        declared_tools: Optional[List[str]] = None,
        data_classes: Optional[List[str]] = None,
        skip_policy_check: bool = False,
        user: Optional[Dict[str, Any]] = None,
        tenant_id: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> "AgentumSession":
        """One-shot onboarding: register an agent, open a tracked session, and
        return an :class:`AgentumSession` whose client is pre-authenticated.

        Requires ``api_key`` to be set at construction (for management API auth).

        Returns an :class:`AgentumSession` that can be used as a context manager::

            with client.connect("my-bot", "owner@example.com", "data processing") as session:
                allowed = session.client.is_allowed(session.agent_id, "http.post", "https://api.example.com")

        The session is ended automatically on context manager exit.

        .. note::
            This method never mutates ``self``'s auth state.  Each returned
            session owns its own isolated :class:`requests.Session` so
            concurrent or sequential calls to :meth:`connect` are safe.
        """
        registration = self.register_agent(
            name=name,
            owner_email=owner_email,
            purpose=purpose,
            framework=framework,
            declared_tools=declared_tools,
            data_classes=data_classes,
        )
        # Temporary isolated client — carries the registration JWT for startSession.
        # We deliberately do NOT call self.set_token() here; that would corrupt
        # the headers of any other concurrent or subsequent session sharing this client.
        reg_jwt = registration.session_jwt if isinstance(registration, RegisterAgentResponse) else registration["session_jwt"]
        reg_agent_id = registration.agent_id if isinstance(registration, RegisterAgentResponse) else registration["agent_id"]

        temp_client = self._fork_with_token(reg_jwt, tenant_id=tenant_id)
        try:
            session = temp_client.start_session(reg_agent_id, user=user, source_ip=source_ip)
        finally:
            # Temporary client is only used for the one bootstrap call; close
            # it eagerly so its audit flusher thread (if any) does not leak.
            try:
                temp_client.close()
            except Exception:
                pass

        # Each AgentumSession owns its own client with the final session JWT.
        sess_jwt = session.jwt if isinstance(session, Session) else session["jwt"]
        sess_id = session.session_id if isinstance(session, Session) else session["session_id"]

        session_client = self._fork_with_token(sess_jwt, tenant_id=tenant_id)

        # Single long-lived management client shared across all refresh
        # invocations.  Owned by the AgentumSession and closed on its close().
        mgmt_client = AgentumClient(
            self._base,
            self._timeout,
            api_key=self._session.headers.get("X-API-Key"),
            raw=self._raw,
            retries=self._retries,
            retry_delay=self._retry_delay,
            tenant_id=tenant_id if tenant_id is not None else self._session.headers.get("X-Tenant-ID"),
            disable_audit_buffer=True,  # mgmt client never ingests audit
            verify_ssl=self._verify_ssl,
            ca_bundle=self._ca_bundle,
        )
        _agent_id = reg_agent_id
        _refresh_user = user
        _refresh_source_ip = source_ip

        def _refresh_fn() -> tuple:
            s = mgmt_client.start_session(
                _agent_id, user=_refresh_user, source_ip=_refresh_source_ip
            )
            return (
                (s.jwt, s.session_id)
                if isinstance(s, Session)
                else (s["jwt"], s["session_id"])
            )

        # Audit flusher 401 hook: mint a fresh JWT for this agent when the
        # server rejects the current bearer.  Returns the new token or None.
        def _token_refresh_hook() -> Optional[str]:
            try:
                new_jwt, _new_sid = _refresh_fn()
                return new_jwt
            except Exception:
                return None

        session_client.set_token_refresh_fn(_token_refresh_hook)

        agentum_session = AgentumSession(
            session_client,
            reg_agent_id,
            sess_id,
            sess_jwt,
            refresh_fn=_refresh_fn,
            owns_client=True,
            mgmt_client=mgmt_client,
        )

        # Best-effort Cedar policy probe — warns if no policy is configured yet.
        # We call simulate_policy directly so we can distinguish a Deny with no
        # matching rule (= no policy) from a real network error.
        if not skip_policy_check:
            try:
                probe = session_client.simulate_policy(reg_agent_id, "__probe__", "__probe__")
                no_rule = (
                    (isinstance(probe, PolicySimulateResponse) and probe.outcome == "Deny" and not probe.rule_id)
                    or (isinstance(probe, dict) and probe.get("outcome") == "Deny" and not probe.get("rule_id"))
                )
                if no_rule:
                    warnings.warn(
                        f"[agentum] Agent {reg_agent_id} has no Cedar policy — "
                        "all is_allowed() calls will return Deny until a policy is created.",
                        stacklevel=2,
                    )
            except Exception:
                pass  # Network/auth errors are a separate problem, not a missing-policy signal.

        return agentum_session

    def connect_existing(
        self,
        agent_id: str,
        skip_policy_check: bool = False,
        user: Optional[Dict[str, Any]] = None,
        tenant_id: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> "AgentumSession":
        """Open a new session for an agent that is already registered.

        Use this when you have an existing *agent_id* and want a fresh session
        without going through the full registration flow.

        Requires ``api_key`` to be set at construction (for management API auth).

        Returns an :class:`AgentumSession` that can be used as a context manager::

            with client.connect_existing("existing-agent-id") as session:
                allowed = session.is_allowed("http.post", "https://api.example.com")

        .. note::
            Like :meth:`connect`, this method never mutates ``self``'s auth state.
        """
        # Single long-lived management client for both the initial
        # ``start_session`` and subsequent refreshes.  Owned by the
        # AgentumSession and closed on its close().
        effective_tenant = (
            tenant_id if tenant_id is not None else self._session.headers.get("X-Tenant-ID")
        )
        mgmt_client = AgentumClient(
            self._base,
            self._timeout,
            api_key=self._session.headers.get("X-API-Key"),
            raw=self._raw,
            retries=self._retries,
            retry_delay=self._retry_delay,
            tenant_id=effective_tenant,
            disable_audit_buffer=True,  # mgmt client never ingests audit
            verify_ssl=self._verify_ssl,
            ca_bundle=self._ca_bundle,
        )
        session = mgmt_client.start_session(agent_id, user=user, source_ip=source_ip)

        sess_jwt = session.jwt if isinstance(session, Session) else session["jwt"]
        sess_id = session.session_id if isinstance(session, Session) else session["session_id"]

        session_client = self._fork_with_token(sess_jwt, tenant_id=tenant_id)

        _agent_id = agent_id
        _refresh_user = user
        _refresh_source_ip = source_ip

        def _refresh_fn() -> tuple:
            s = mgmt_client.start_session(
                _agent_id, user=_refresh_user, source_ip=_refresh_source_ip
            )
            return (
                (s.jwt, s.session_id)
                if isinstance(s, Session)
                else (s["jwt"], s["session_id"])
            )

        def _token_refresh_hook() -> Optional[str]:
            try:
                new_jwt, _new_sid = _refresh_fn()
                return new_jwt
            except Exception:
                return None

        session_client.set_token_refresh_fn(_token_refresh_hook)

        agentum_session = AgentumSession(
            session_client,
            agent_id,
            sess_id,
            sess_jwt,
            refresh_fn=_refresh_fn,
            owns_client=True,
            mgmt_client=mgmt_client,
        )

        # Best-effort Cedar policy probe — warns if no policy is configured yet.
        if not skip_policy_check:
            try:
                probe = session_client.simulate_policy(agent_id, "__probe__", "__probe__")
                no_rule = (
                    (isinstance(probe, PolicySimulateResponse) and probe.outcome == "Deny" and not probe.rule_id)
                    or (isinstance(probe, dict) and probe.get("outcome") == "Deny" and not probe.get("rule_id"))
                )
                if no_rule:
                    warnings.warn(
                        f"[agentum] Agent {agent_id} has no Cedar policy — "
                        "all is_allowed() calls will return Deny until a policy is created.",
                        stacklevel=2,
                    )
            except Exception:
                pass  # Network/auth errors are a separate problem, not a missing-policy signal.

        return agentum_session

    # ------------------------------------------------------------------
    # MITM proxy configuration (Sprint 2.3.1)
    # ------------------------------------------------------------------

    def configure_mitm_proxy(
        self,
        *,
        proxy_url: Optional[str] = None,
        install_ca: Literal["system", "env-only", "never"] = "env-only",
        set_process_env: bool = True,
        ca_path: Optional[str] = None,
        api_key: Optional[str] = None,
        name: Optional[str] = None,
        purpose: str = "SDK-governed agent",
        proxy_port: int = 7070,
    ) -> "MitmProxyConfig":
        """Route this process's outbound HTTP traffic through the Agentum MITM gateway.

        Closes G15 (no ``configure_mitm_proxy()`` helper in the full SDK;
        only ``agentum_sdk.lite.init`` exposed it before).

        Enrolls with the gateway, downloads the gateway CA cert, and (by
        default) sets ``HTTPS_PROXY`` / ``HTTP_PROXY`` / ``SSL_CERT_FILE`` /
        ``REQUESTS_CA_BUNDLE`` env vars so any library that respects the
        standard proxy + CA env vars — ``requests``, ``httpx``, OpenAI,
        Anthropic — transparently routes through the gateway.

        The returned ``proxy_token`` is short-lived (1 h by default). Call
        again before expiry to refresh.

        Args:
            proxy_url: Full proxy URL override. Defaults to the client's
                base URL host at port 7070, with the enrollment's
                ``proxy_token`` injected as basic-auth credentials.
            install_ca: ``"env-only"`` (default) writes the CA to disk and
                exposes it via env vars; ``"never"`` writes but does not
                touch env vars; ``"system"`` is reserved for future OS
                trust-store install — currently falls back to ``env-only``
                with a warning.
            set_process_env: When ``True`` (default), mutate
                ``os.environ`` so libraries that respect ``HTTPS_PROXY``
                pick up the proxy. Ignored when ``install_ca="never"``.
            ca_path: Path to write the downloaded CA cert. Defaults to
                ``~/.agentum/ca.pem``.
            api_key: Management API key used for enrollment. Defaults to
                the key configured on this client.
            name: Agent display name. Defaults to the calling script name.
            purpose: Human-readable purpose shown in the dashboard.
            proxy_port: Port for the MITM gateway when deriving
                ``proxy_url``.  Ignored when ``proxy_url`` is explicit.

        Returns:
            A :class:`MitmProxyConfig` carrying the resolved
            ``proxy_url``, ``ca_path``, agent/session ids, session JWT and
            proxy-token TTL.

        Raises:
            RuntimeError: When no API key is configured, enrollment
                fails, or the CA download fails.

        Example::

            client = AgentumClient("http://localhost:7071", api_key="sk-...")
            client.configure_mitm_proxy(name="my-bot", purpose="call OpenAI")
            # All subsequent httpx / requests / OpenAI SDK calls now route
            # through the gateway with the CA trusted.
        """
        resolved_key = api_key or self._session.headers.get("X-API-Key")
        if not resolved_key:
            raise RuntimeError(
                "configure_mitm_proxy requires an API key. Pass api_key or "
                "construct AgentumClient with api_key=."
            )

        resolved_name = name or _detect_script_name()

        # 1. Enroll with the gateway.
        enroll_resp = requests.post(
            f"{self._base}/api/v1/launcher/enroll",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Api-Key": resolved_key,
            },
            json={
                "api_key": resolved_key,
                "name": resolved_name,
                "purpose": purpose,
                "platform": f"{platform.system().lower()}-{platform.machine()}",
                "launcher_version": "agentum-python-sdk-0.1.0",
                "deployment_mode": "sdk-mitm",
            },
            timeout=self._timeout,
        )
        if enroll_resp.status_code == 403:
            raise RuntimeError(f"Invalid API key: {enroll_resp.text}")
        if enroll_resp.status_code != 201:
            raise RuntimeError(
                f"Enrollment failed ({enroll_resp.status_code}): {enroll_resp.text}"
            )
        enroll = enroll_resp.json()

        # 2. Fetch CA cert.
        ca_resp = requests.get(
            f"{self._base}/api/v1/gateway/ca-cert", timeout=self._timeout
        )
        if ca_resp.status_code != 200:
            raise RuntimeError(f"Failed to fetch CA cert: {ca_resp.status_code}")
        pem = ca_resp.text
        if "-----BEGIN CERTIFICATE-----" not in pem:
            raise RuntimeError("Gateway returned invalid CA cert (not PEM)")

        # 3. Resolve proxy URL.
        proxy_token = enroll["proxy_token"]
        if proxy_url:
            parsed = urlparse(proxy_url)
            if not parsed.scheme:
                raise RuntimeError(f"Invalid proxy_url '{proxy_url}': missing scheme")
            if not parsed.username:
                netloc = f"{quote(proxy_token, safe='')}:x@{parsed.hostname}"
                if parsed.port:
                    netloc += f":{parsed.port}"
                resolved_url = urlunparse(parsed._replace(netloc=netloc))
            else:
                resolved_url = proxy_url
        else:
            base = urlparse(self._base)
            resolved_url = (
                f"http://{quote(proxy_token, safe='')}:x@{base.hostname}:{proxy_port}"
            )

        # 4. Resolve CA path and persist the PEM.
        if ca_path:
            parent = os.path.dirname(ca_path) or "."
            os.makedirs(parent, exist_ok=True)
            resolved_ca_path = ca_path
        else:
            ca_dir = os.path.join(os.path.expanduser("~"), ".agentum")
            os.makedirs(ca_dir, exist_ok=True)
            resolved_ca_path = os.path.join(ca_dir, "ca.pem")
        with open(resolved_ca_path, "w") as f:
            f.write(pem)

        if install_ca == "system":
            warnings.warn(
                "[agentum] configure_mitm_proxy: install_ca='system' is not "
                "yet implemented — falling back to env-only. CA written to "
                f"{resolved_ca_path}",
                stacklevel=2,
            )

        # 5. Optionally publish env vars.
        if set_process_env and install_ca != "never":
            os.environ["HTTPS_PROXY"] = resolved_url
            os.environ["HTTP_PROXY"] = resolved_url
            os.environ["https_proxy"] = resolved_url
            os.environ["http_proxy"] = resolved_url
            os.environ["SSL_CERT_FILE"] = resolved_ca_path
            os.environ["REQUESTS_CA_BUNDLE"] = resolved_ca_path

        return MitmProxyConfig(
            agent_id=enroll["agent_id"],
            session_id=enroll["session_id"],
            session_jwt=enroll["session_jwt"],
            proxy_token=proxy_token,
            proxy_token_expires_at=enroll["proxy_token_expires_at"],
            proxy_url=resolved_url,
            ca_path=resolved_ca_path,
        )
