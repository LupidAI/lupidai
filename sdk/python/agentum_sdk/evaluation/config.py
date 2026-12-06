"""Process-wide runtime config singleton.

Populated once by :func:`agentum_sdk.init` and read on every Cedar
evaluation by the auto-monkeypatch layer.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class RuntimeConfig:
    """Immutable bundle of everything the SDK auto-instrumentation needs.

    Attributes:
        base_url:      Agentum API base, e.g. ``"http://agentum:7071"``.
        api_key:       Operator+ API key (``ak_*``).
        agent_id:      Resolved agent UUID (from :func:`ensure_agent`).
        agent_name:    Human-readable agent label.
        tenant_id:     Tenant the agent belongs to.
        strict_mode:   When ``True``, a Cedar deny raises ``DenyError``.
                       When ``False`` (default), the response is rewritten
                       in place so the calling code sees a polite refusal
                       message and the run continues.
        fail_open:     When ``True``, a transport / 5xx error from the
                       evaluate endpoint is treated as ``"allow"``. Default
                       ``False`` (fail-closed) — matches gateway semantics.
        request_timeout_s: HTTP timeout for evaluate-tool-call. Default 0.2s.
        eval_path:     Path of the evaluate endpoint, exposed for tests.
    """

    base_url: str
    api_key: str
    agent_id: str
    agent_name: str
    tenant_id: str
    strict_mode: bool = False
    fail_open: bool = False
    request_timeout_s: float = 0.2
    eval_path: str = "/api/v1/sdk/evaluate-tool-call"
    audit_path: str = "/api/v1/audit/batch"
    # Timeout (seconds) for observe-prompt + audit-event POSTs from the
    # SDK side. Previously hardcoded to 1.5s (TS) / 5s (Python mcp shim) —
    # both inconsistent and unconfigurable. 2.0 is a moderate default
    # that absorbs a slow control-plane without stalling the agent.
    observe_timeout_s: float = 2.0
    # Max retries for observe-prompt / audit on transient failure
    # (network error / 5xx). 1 retry covers typical network blips
    # without doubling load on a control-plane that's already struggling.
    observe_max_retries: int = 1


_lock = threading.RLock()
_config: Optional[RuntimeConfig] = None


def set_config(cfg: RuntimeConfig) -> None:
    """Install the process-wide config. Idempotent."""
    global _config
    with _lock:
        _config = cfg


def get_config() -> Optional[RuntimeConfig]:
    """Return the active config or ``None`` if :func:`init` has not run."""
    with _lock:
        return _config


def clear_config() -> None:
    """Drop the active config. Used by tests for clean teardown."""
    global _config
    with _lock:
        _config = None
