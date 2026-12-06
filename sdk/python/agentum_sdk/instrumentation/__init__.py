"""Auto-monkeypatch instrumentation for popular agent runtimes.

The modules in this package install (and uninstall) Cedar-mediated guards on
the SDKs the agent code already imports — no per-call wrapper is required.
The :func:`agentum_sdk.init` entry point in :mod:`agentum_sdk.init_module`
wires them up at process start.

Public surface:

- :func:`install_all`  — best-effort install of every available patch.
- :func:`uninstall_all` — restore originals for tests / clean reload.
"""

from __future__ import annotations

import logging
from typing import List

logger = logging.getLogger("agentum_sdk.instrumentation")


def install_all(
    *,
    gateway: str | None = None,
    api_key: str | None = None,
    agent_id: str | None = None,
) -> List[str]:
    """Install every available monkeypatch. Returns the list of names installed.

    The MCP-stdio shim (sub-module :mod:`mcp_stdio_patch`) is the only patch
    here that does **not** rely on HTTPS_PROXY interception — it monkeypatches
    ``mcp.ClientSession.call_tool`` so stdio MCP servers (which never traverse
    HTTPS_PROXY) are still mediated by Cedar. Pass the trio of identifiers
    needed to talk to ``POST /api/v1/sdk/evaluate-tool-call``; the patch will
    silently skip with a warning if any are missing.
    """
    installed: List[str] = []
    try:
        from . import openai_patch  # type: ignore[import-not-found]

        if openai_patch.install():  # type: ignore[attr-defined]
            installed.append("openai")
    except Exception as exc:  # noqa: BLE001
        logger.debug("openai patch skipped: %s", exc)
    try:
        from . import anthropic_patch  # type: ignore[import-not-found]

        if anthropic_patch.install():  # type: ignore[attr-defined]
            installed.append("anthropic")
    except Exception as exc:  # noqa: BLE001
        logger.debug("anthropic patch skipped: %s", exc)
    try:
        from . import mcp_stdio_patch

        if mcp_stdio_patch.install_mcp_stdio_patch(
            gateway=gateway, api_key=api_key, agent_id=agent_id
        ):
            installed.append("mcp_stdio")
    except Exception as exc:  # noqa: BLE001
        logger.debug("mcp_stdio patch skipped: %s", exc)
    try:
        # Closes the biggest coverage gap in Python: agents that talk to
        # LLM endpoints through `httpx` directly (LiteLLM, Bedrock,
        # OpenRouter via custom code) bypass the openai/anthropic
        # prototype patches because they never go through those classes.
        # Patching httpx.Client.send / httpx.AsyncClient.send catches
        # them at the transport boundary.
        from . import httpx_patch

        if httpx_patch.install():
            installed.append("httpx")
    except Exception as exc:  # noqa: BLE001
        logger.debug("httpx patch skipped: %s", exc)
    return installed


def uninstall_all() -> List[str]:
    """Restore every monkeypatch. Returns the list of names removed."""
    removed: List[str] = []
    try:
        from . import openai_patch  # type: ignore[import-not-found]

        if openai_patch.uninstall():  # type: ignore[attr-defined]
            removed.append("openai")
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import anthropic_patch  # type: ignore[import-not-found]

        if anthropic_patch.uninstall():  # type: ignore[attr-defined]
            removed.append("anthropic")
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import mcp_stdio_patch

        if mcp_stdio_patch.uninstall_mcp_stdio_patch():
            removed.append("mcp_stdio")
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import httpx_patch

        if httpx_patch.uninstall():
            removed.append("httpx")
    except Exception:  # noqa: BLE001
        pass
    return removed


__all__ = ["install_all", "uninstall_all"]
