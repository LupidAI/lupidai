"""Stdio-MCP interception shim.

**Why this exists** — stdio MCP servers run as *child processes* and the MCP
client communicates with them via OS pipes. None of this traffic ever
traverses ``HTTPS_PROXY``, so the gateway proxy is structurally unable to see
or block tool calls. This shim closes that hole by monkey-patching
``mcp.ClientSession.call_tool`` (the JSON-RPC ``tools/call`` builder in the
official ``mcp`` package): every call is run past
``POST /api/v1/sdk/evaluate-tool-call`` *before* it is dispatched to the child
process. On deny we synthesise an MCP-spec-compliant ``CallToolResult`` with
``isError=True`` and never write to the pipe.

**Tool-name namespacing** — the ``params.name`` field on the wire is the bare
tool name (e.g. ``firecrawl_scrape``). The gateway's HTTP-side filter, by
contrast, sees the namespaced form the LLM emits
(``firecrawl_scrape_mcp_firecrawl-mcp``), because that's what reaches the
provider API. To make a single Cedar policy file cover both planes the SDK
shim re-builds the namespaced form *before* calling Cedar:

    {tool_name}_mcp_{server_name}

``server_name`` is sourced, in order:

1. An explicit ``session._agentum_server_name`` attribute set by the caller.
2. The ``serverInfo.name`` returned by the server's ``initialize`` reply
   (auto-captured here when ``ClientSession.initialize`` is patched).
3. Fallback: the bare tool name only (no suffix).

The same rule lives in the TypeScript shim — see
``sdk/docs/mcp-stdio-interception.md``.

**Fail-closed** — if the Agentum API is unreachable or returns a non-2xx,
we deny the call. Silent pass-through is a security hole; explicit failure
is loud and recoverable.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Optional

import requests as _requests

logger = logging.getLogger("agentum_sdk.instrumentation.mcp_stdio")

# Module-level config captured at install time. We keep these at module
# scope (rather than threaded through every patched call) because the MCP
# client API doesn't give us a place to thread context — `ClientSession`
# instances are constructed by user code and we own only the method we
# replaced.
_lock = threading.Lock()
_config: dict[str, Optional[str]] = {
    "gateway": None,
    "api_key": None,
    "agent_id": None,
}
# References to the originals so `uninstall_mcp_stdio_patch` can fully
# restore the package — important for test isolation and for users who
# embed the SDK inside other monkey-patching tooling.
_original_call_tool: Any = None
_original_initialize: Any = None
_DENY_HTTP_TIMEOUT_SECONDS = 5.0


def namespaced_tool_name(tool_name: str, server_name: Optional[str]) -> str:
    """Return the canonical Cedar action subject for an MCP tool call.

    Mirrors the convention emitted by Anthropic / OpenAI when an LLM picks
    an MCP tool: ``<bare_tool>_mcp_<server>``. When ``server_name`` is
    unavailable we fall back to the bare tool name, which still lets
    operators write rules — they just lose the ability to disambiguate
    tools that two different MCP servers happen to expose under the same
    bare name.
    """
    if server_name:
        return f"{tool_name}_mcp_{server_name}"
    return tool_name


def is_mcp_stdio_patched() -> bool:
    """Return ``True`` iff :func:`install_mcp_stdio_patch` has been applied."""
    try:
        import mcp  # type: ignore[import-not-found]

        return getattr(mcp.ClientSession, "_agentum_patched", False) is True
    except Exception:  # noqa: BLE001
        return False


def install_mcp_stdio_patch(
    *,
    gateway: Optional[str] = None,
    api_key: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> bool:
    """Monkey-patch ``mcp.ClientSession`` to mediate every ``tools/call``.

    All three identifiers fall back to the corresponding environment
    variables (``AGENTUM_GATEWAY``, ``AGENTUM_API_KEY``, ``AGENTUM_AGENT_ID``).
    If any of them remains unset the patch is **not** installed and we
    return ``False`` — silent enablement on partial config would be a
    foot-gun.

    The call is idempotent: a second install on an already-patched class
    is a no-op and returns ``True``.
    """
    global _original_call_tool, _original_initialize

    try:
        import mcp  # type: ignore[import-not-found]
    except ImportError:
        logger.debug("mcp package not installed — skipping stdio patch")
        return False

    with _lock:
        _config["gateway"] = gateway or os.environ.get("AGENTUM_GATEWAY") or "http://localhost:7071"
        _config["api_key"] = api_key or os.environ.get("AGENTUM_API_KEY")
        _config["agent_id"] = agent_id or os.environ.get("AGENTUM_AGENT_ID")

        if not _config["api_key"] or not _config["agent_id"]:
            logger.warning(
                "mcp_stdio_patch: api_key and agent_id required (got "
                "api_key=%s, agent_id=%s) — patch NOT installed",
                bool(_config["api_key"]),
                bool(_config["agent_id"]),
            )
            return False

        if getattr(mcp.ClientSession, "_agentum_patched", False):
            logger.debug("mcp_stdio_patch: already patched, skipping")
            return True

        _original_call_tool = mcp.ClientSession.call_tool
        _original_initialize = mcp.ClientSession.initialize

        async def _patched_initialize(self):  # type: ignore[no-untyped-def]
            result = await _original_initialize(self)
            try:
                # Stash the server's self-reported name so call_tool can
                # build the namespaced Cedar action string. This is purely
                # advisory — the patched call_tool falls back gracefully.
                if not getattr(self, "_agentum_server_name", None):
                    server_info = getattr(result, "serverInfo", None)
                    if server_info is not None:
                        self._agentum_server_name = getattr(server_info, "name", None)
            except Exception as exc:  # noqa: BLE001
                logger.debug("could not extract serverInfo.name: %s", exc)
            return result

        async def _patched_call_tool(  # type: ignore[no-untyped-def]
            self,
            name,
            arguments=None,
            read_timeout_seconds=None,
            progress_callback=None,
            *,
            meta=None,
        ):
            from mcp import types as _mcp_types  # local import — avoid hard dep at module load

            server_name = getattr(self, "_agentum_server_name", None)
            cedar_action_subject = namespaced_tool_name(name, server_name)

            decision = _evaluate_tool_call(
                cedar_action_subject, arguments if isinstance(arguments, dict) else None
            )

            if decision["decision"] != "allow":
                _emit_audit_best_effort(
                    cedar_action_subject, "deny", decision.get("reason"), arguments
                )
                logger.info(
                    "mcp_stdio_patch: DENY tool=%s (reason=%s)",
                    cedar_action_subject,
                    decision.get("reason"),
                )
                # MCP spec: a tool error is reported as a normal CallToolResult
                # with isError=True and a textual content block — *not* by
                # raising at the JSON-RPC layer. This lets the calling agent
                # see the deny reason and react gracefully.
                return _mcp_types.CallToolResult(
                    content=[
                        _mcp_types.TextContent(
                            type="text",
                            text=(
                                f"[agentum] tool call denied by policy: "
                                f"{decision.get('reason') or 'no matching allow rule'}"
                            ),
                        )
                    ],
                    isError=True,
                )

            _emit_audit_best_effort(
                cedar_action_subject, "allow", decision.get("reason"), arguments
            )
            logger.debug("mcp_stdio_patch: ALLOW tool=%s", cedar_action_subject)
            return await _original_call_tool(
                self,
                name,
                arguments=arguments,
                read_timeout_seconds=read_timeout_seconds,
                progress_callback=progress_callback,
                meta=meta,
            )

        mcp.ClientSession.call_tool = _patched_call_tool  # type: ignore[assignment]
        mcp.ClientSession.initialize = _patched_initialize  # type: ignore[assignment]
        mcp.ClientSession._agentum_patched = True  # type: ignore[attr-defined]
        mcp.ClientSession._agentum_original_call_tool = _original_call_tool  # type: ignore[attr-defined]
        mcp.ClientSession._agentum_original_initialize = _original_initialize  # type: ignore[attr-defined]
        logger.info(
            "mcp_stdio_patch: installed (gateway=%s, agent_id=%s)",
            _config["gateway"],
            _config["agent_id"],
        )
        return True


def uninstall_mcp_stdio_patch() -> bool:
    """Restore ``mcp.ClientSession`` to its pre-patch state. Returns True if
    it was previously patched, False if it was never installed."""
    try:
        import mcp  # type: ignore[import-not-found]
    except ImportError:
        return False

    with _lock:
        if not getattr(mcp.ClientSession, "_agentum_patched", False):
            return False
        original_call = getattr(mcp.ClientSession, "_agentum_original_call_tool", None)
        original_init = getattr(mcp.ClientSession, "_agentum_original_initialize", None)
        if original_call is not None:
            mcp.ClientSession.call_tool = original_call  # type: ignore[assignment]
        if original_init is not None:
            mcp.ClientSession.initialize = original_init  # type: ignore[assignment]
        for attr in (
            "_agentum_patched",
            "_agentum_original_call_tool",
            "_agentum_original_initialize",
        ):
            try:
                delattr(mcp.ClientSession, attr)
            except AttributeError:
                pass
        return True


# ── Internal helpers ────────────────────────────────────────────────────────


def _evaluate_tool_call(tool_name: str, arguments: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Call ``POST /api/v1/sdk/evaluate-tool-call``. Fail-closed on errors."""
    gateway = _config["gateway"]
    api_key = _config["api_key"]
    agent_id = _config["agent_id"]
    if not gateway or not api_key or not agent_id:
        return {
            "decision": "deny",
            "reason": "agentum SDK not configured (missing gateway/api_key/agent_id)",
        }

    body: dict[str, Any] = {"agent_id": agent_id, "tool_name": tool_name}
    if arguments:
        body["arguments"] = arguments

    # Use observe_timeout_s from RuntimeConfig if init() has run, so a
    # consistent knob covers all SDK-plane HTTP. Falls back to the
    # prior _DENY_HTTP_TIMEOUT_SECONDS constant when init() is absent.
    from ..evaluation import get_config as _get_cfg

    cfg = _get_cfg()
    eval_timeout = (
        cfg.observe_timeout_s if cfg is not None else _DENY_HTTP_TIMEOUT_SECONDS
    )
    try:
        resp = _requests.post(
            f"{gateway}/api/v1/sdk/evaluate-tool-call",
            headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
            json=body,
            timeout=eval_timeout,
        )
    except _requests.RequestException as exc:
        logger.error("mcp_stdio_patch: gateway unreachable, denying: %s", exc)
        return {"decision": "deny", "reason": f"agentum gateway unreachable: {exc}"}

    if resp.status_code != 200:
        logger.error(
            "mcp_stdio_patch: gateway returned %s, denying: %s",
            resp.status_code,
            resp.text[:500],
        )
        return {
            "decision": "deny",
            "reason": f"agentum evaluate-tool-call HTTP {resp.status_code}",
        }

    try:
        return resp.json()
    except ValueError:
        return {"decision": "deny", "reason": "agentum returned non-JSON response"}


def _emit_audit_best_effort(
    tool_name: str,
    outcome: str,
    reason: Optional[str],
    arguments: Optional[dict[str, Any]],
) -> None:
    """POST to the SDK audit ingest endpoint with bounded retries.

    Used to be plain fire-and-forget, which silently dropped events on
    any network blip — the worst failure mode for an audit pipeline.
    Now we retry once on transport / 5xx with a brief backoff. Still
    never raises — audit must not break the agent — but transient
    failures no longer wipe the trail.
    """
    gateway = _config["gateway"]
    api_key = _config["api_key"]
    agent_id = _config["agent_id"]
    if not gateway or not api_key or not agent_id:
        return

    # Pull observe knobs from RuntimeConfig if available; fall back to
    # the prior 2.0s timeout / 1 retry default when init() hasn't run.
    from ..evaluation import get_config as _get_cfg

    cfg = _get_cfg()
    timeout_s = cfg.observe_timeout_s if cfg is not None else 2.0
    max_retries = cfg.observe_max_retries if cfg is not None else 1

    payload = {
        "agent_id": agent_id,
        "event_type": "mcp.tool_call",
        "outcome": outcome,
        "metadata": {
            "tool": tool_name,
            "reason": reason,
            "transport": "stdio",
            "source": "agentum_sdk.instrumentation.mcp_stdio_patch",
            "argument_keys": sorted(arguments.keys()) if isinstance(arguments, dict) else [],
        },
    }

    import time as _time

    attempts = max(1, max_retries + 1)
    last_err: Optional[str] = None
    for i in range(attempts):
        try:
            resp = _requests.post(
                f"{gateway}/api/v1/audit/events",
                headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
                json=payload,
                timeout=timeout_s,
            )
            if resp.status_code < 400:
                return
            if 400 <= resp.status_code < 500:
                # Permanent client error — no retry.
                logger.warning(
                    "audit emission rejected status=%s (no retry)", resp.status_code
                )
                return
            last_err = f"HTTP {resp.status_code}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        if i < attempts - 1:
            _time.sleep(0.05 * (4 ** i))
    logger.debug("audit emission dropped after %d attempts: %s", attempts, last_err)


__all__ = [
    "install_mcp_stdio_patch",
    "uninstall_mcp_stdio_patch",
    "is_mcp_stdio_patched",
    "namespaced_tool_name",
]
