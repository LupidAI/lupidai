"""SDK-side Cedar evaluation client + process config singleton.

Used by the auto-monkeypatch layer (`agentum_sdk.instrumentation.*`) to ask
the Agentum API ``POST /api/v1/sdk/evaluate-tool-call`` whether a given
agent is allowed to invoke a given tool with given arguments.

Holds a single process-wide :class:`RuntimeConfig` populated by
:func:`agentum_sdk.init`.
"""

from .config import RuntimeConfig, get_config, set_config, clear_config
from .cedar_client import (
    CedarDecision,
    EvaluationError,
    evaluate_tool_call,
    clear_cache,
)
from .audit_emit import emit_tool_call_event

__all__ = [
    "RuntimeConfig",
    "get_config",
    "set_config",
    "clear_config",
    "CedarDecision",
    "EvaluationError",
    "evaluate_tool_call",
    "clear_cache",
    "emit_tool_call_event",
]
