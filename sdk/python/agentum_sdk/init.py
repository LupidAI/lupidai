"""Top-level ``agentum_sdk.init()`` drop-in entry point.

Auto-monkeypatches the OpenAI and Anthropic Python SDKs at import time so
every chat / messages call routes through the Agentum Cedar policy
engine before its tool calls reach the world. Designed to coexist with
the manual ``frameworks.langchain``, ``frameworks.crewai``, etc.
wrappers — those paths still work; this layer adds a zero-touch fallback
for code that uses the raw OpenAI / Anthropic clients directly.

Usage::

    import agentum_sdk
    agentum_sdk.init()                # reads env, fail-soft on deny
    agentum_sdk.init(strict_mode=True) # raises DenyError on deny

The function is idempotent — a second call is a no-op. The resolved
:class:`agentum_sdk.EnsureAgentResult` is returned on every call so
callers can introspect the agent_id / tenant_id without re-deriving.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Optional

from .ensure_agent import EnsureAgentResult, ensure_agent_from_env
from .evaluation import RuntimeConfig, get_config, set_config, clear_config
from .instrumentation import install_all, uninstall_all

logger = logging.getLogger("agentum_sdk.init")

_init_lock = threading.RLock()
_init_state: Optional[EnsureAgentResult] = None
_installed_patches: list[str] = []


def init(
    *,
    strict_mode: bool = False,
    fail_open: bool = False,
    request_timeout_s: float = 0.2,
    observe_timeout_s: float = 2.0,
    observe_max_retries: int = 1,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    name: Optional[str] = None,
    framework: Optional[str] = None,
    declared_tools: Optional[str] = None,
) -> EnsureAgentResult:
    """Initialise zero-touch Cedar governance for the current process.

    Reads the following env vars (overridable by the matching kwargs):

    - ``AGENTUM_BASE_URL``        — Agentum API base, e.g. ``http://agentum:7071``.
    - ``AGENTUM_API_KEY``          — Operator+ API key (``ak_*``).
    - ``AGENTUM_AGENT_NAME``       — Stable agent name.
    - ``AGENTUM_AGENT_FRAMEWORK``  — Optional framework label.
    - ``AGENTUM_DECLARED_TOOLS``   — Optional CSV of tool names to declare.

    Behaviour:

    - Calls :func:`ensure_agent_from_env` to resolve ``agent_id``.
    - Stores a process-wide :class:`RuntimeConfig` consumed by every
      auto-monkeypatch.
    - Installs the OpenAI + Anthropic patches (silently skipped if the
      package is not importable).
    - Idempotent — ``init()`` twice is a no-op.

    Args:
        strict_mode:     If ``True``, a Cedar deny raises ``AgentumDenyError``
                         instead of rewriting the response in place.
        fail_open:       If ``True``, transport / 5xx errors against the
                         evaluate endpoint are treated as ``"allow"``. Default
                         is fail-closed (matches gateway semantics).
        request_timeout_s: HTTP timeout for evaluate-tool-call. Defaults to 0.2.
        base_url, api_key, name, framework, declared_tools:
                         Override the corresponding env var.

    Returns:
        :class:`EnsureAgentResult`.
    """
    global _init_state, _installed_patches
    with _init_lock:
        if _init_state is not None:
            # Idempotent — already initialised.
            return _init_state

        # Pre-init bypass detection. Our prototype patches modify the
        # `Completions` / `Messages` classes at install time. Any client
        # instance constructed BEFORE init() has already captured the
        # unpatched method reference and will silently bypass governance
        # for its lifetime. Walk sys.modules for the LLM packages and warn
        # loudly so operators notice — far better than silent foot-gun.
        _warn_on_pre_init_imports()

        overrides: dict[str, object] = {}
        if base_url is not None:
            overrides["base_url"] = base_url
        if api_key is not None:
            overrides["api_key"] = api_key
        if name is not None:
            overrides["name"] = name
        if framework is not None:
            overrides["framework"] = framework
        if declared_tools is not None:
            overrides["declared_tools"] = declared_tools

        result = ensure_agent_from_env(**overrides)

        # Resolve effective base_url / api_key the same way ensure_agent_from_env
        # does so the runtime config matches what the registration call used.
        effective_base = (
            base_url
            or os.environ.get("AGENTUM_BASE_URL")
            or ""
        )
        effective_key = (
            api_key
            or os.environ.get("AGENTUM_API_KEY")
            or ""
        )
        effective_name = (
            name
            or os.environ.get("AGENTUM_AGENT_NAME")
            or ""
        )

        cfg = RuntimeConfig(
            base_url=effective_base,
            api_key=effective_key,
            agent_id=result.agent_id,
            agent_name=effective_name,
            tenant_id=result.tenant_id,
            strict_mode=strict_mode,
            fail_open=fail_open,
            request_timeout_s=request_timeout_s,
            observe_timeout_s=observe_timeout_s,
            observe_max_retries=observe_max_retries,
        )
        set_config(cfg)

        _installed_patches = install_all(
            gateway=effective_base,
            api_key=effective_key,
            agent_id=result.agent_id,
        )
        logger.info(
            "[agentum] init complete agent_id=%s tenant_id=%s patches=%s strict=%s",
            result.agent_id,
            result.tenant_id,
            _installed_patches,
            strict_mode,
        )
        _init_state = result
        return result


def is_initialised() -> bool:
    """Return ``True`` iff :func:`init` has run successfully in this process."""
    return _init_state is not None


def installed_patches() -> list[str]:
    """Return the list of monkeypatches installed by the most recent :func:`init`."""
    return list(_installed_patches)


def _warn_on_pre_init_imports() -> None:
    """Warn if `openai` / `anthropic` / `mcp` were imported before init().

    We can't safely retro-patch existing instances — different SDK versions
    bind methods differently and rewriting `__class__` of live objects is a
    much bigger commitment than we want to make. The pragmatic fix is to
    surface the issue: most foot-gun cases are caught by a single warning
    line during process boot, and real bypass is loud rather than silent.

    Best-effort. Never raises. Skips silently if `sys` isn't available
    (which only happens in environments where logging works either).
    """
    import sys

    risky = [name for name in ("openai", "anthropic") if name in sys.modules]
    if risky:
        logger.warning(
            "[agentum] WARNING: %s was imported BEFORE agentum_sdk.init(). "
            "Client instances constructed before init() will BYPASS "
            "governance — they captured the unpatched method reference at "
            "construction time. Move agentum_sdk.init() to the very top of "
            "your entrypoint, before any `OpenAI()` / `Anthropic()` "
            "instantiation. Detected: %s",
            " / ".join(risky),
            risky,
        )


def reset_for_tests() -> None:
    """Tear down everything :func:`init` set up. Tests only.

    Safe to call when :func:`init` has not run.
    """
    global _init_state, _installed_patches
    with _init_lock:
        uninstall_all()
        clear_config()
        _init_state = None
        _installed_patches = []


__all__ = ["init", "is_initialised", "installed_patches", "reset_for_tests"]
