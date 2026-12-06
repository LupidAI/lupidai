"""Auto-monkeypatch for ``httpx`` (sync + async).

**Why this exists** — the OpenAI Python SDK uses ``httpx`` as its HTTP
backend, so patching ``openai.resources.chat.completions.Completions``
already covers OpenAI traffic. The gap is **direct** ``httpx`` usage:

- LiteLLM dispatching to Bedrock / Vertex / OpenRouter via ``httpx``.
- Custom code POSTing to ``api.openai.com`` / ``api.anthropic.com``
  through ``httpx.Client`` instead of the official SDK.
- Frameworks (LangGraph, LlamaIndex, custom) that bypass the official
  SDKs and talk to LLM endpoints directly.

Without this patch, those code paths bypass agentum entirely — the
prototype patches on ``Completions`` / ``Messages`` never see the
request because it doesn't go through the patched class.

We patch the transport boundary — ``httpx.Client.send`` and
``httpx.AsyncClient.send`` — because every higher-level method
(``.post``, ``.get``, etc.) routes through ``send``. One patch covers
sync + async, GET / POST, streaming + non-streaming.

**Coverage model:**

- **Non-LLM hosts** — early skip via ``HostRegistry``-style hostname
  match. Zero overhead on hot paths.
- **LLM hosts** — observe the prompt before dispatch (best-effort POST
  to ``/sdk/observe-prompt``); evaluate any declared request-side
  ``tool_calls`` against Cedar; on deny, return a synthetic
  ``httpx.Response`` shaped like a refusal from the upstream provider
  without ever hitting the network. Response-side tool-call rewriting
  is **not** attempted here — that's still the job of the SDK-specific
  ``openai_patch`` / ``anthropic_patch`` modules, because those have
  the typed pydantic response objects to mutate. ``httpx_patch`` covers
  the request side only — which is what closes the bypass hole.

**Failure model:**

- Wrapper never raises out. Internal errors are logged and we fall
  through to the original ``send``.
- Fail-closed on tool-call evaluation timeout matches the rest of the
  SDK (gateway proxy, openai_patch, etc.).
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..evaluation import (
    CedarDecision,
    emit_tool_call_event,
    evaluate_tool_call,
    get_config,
)

logger = logging.getLogger("agentum_sdk.instrumentation.httpx")

_FLAG = "_agentum_patched"
_ORIG_SYNC = "_agentum_original_send_sync"
_ORIG_ASYNC = "_agentum_original_send_async"
_lock = threading.Lock()

# Hostname allowlist — keep narrow on purpose. Patching every httpx
# request would slow down non-LLM HTTP traffic for no gain. Operators
# add custom LLM endpoints via ``register_llm_hosts``.
_DEFAULT_LLM_HOSTS: set[str] = {
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",  # Gemini
    "api.cohere.ai",
    "api.cohere.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.perplexity.ai",
    "api.deepseek.com",
    "openrouter.ai",
    "api.openrouter.ai",
}
_LLM_HOSTS: set[str] = set(_DEFAULT_LLM_HOSTS)


def register_llm_hosts(*hosts: str) -> None:
    """Add hostnames to the LLM allowlist for httpx interception.

    Idempotent. Lowercases each entry. Use for self-hosted endpoints
    or LLM gateways not in the default list.
    """
    with _lock:
        for h in hosts:
            if h:
                _LLM_HOSTS.add(h.lower())


def _is_llm_host(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return False
    return host in _LLM_HOSTS


# ── shape detection ────────────────────────────────────────────────────────
#
# Mirror of the TS ``classifyUrl`` heuristics — match by URL path so
# that a request to ``api.openai.com/v1/chat/completions`` is parsed
# under the OpenAI request-body shape and ``api.anthropic.com/v1/messages``
# under the Anthropic shape. Anything we can't classify is forwarded
# untouched (we still skip eval rather than guess).


def _classify(url: str) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(provider, shape)`` or ``(None, None)``."""
    try:
        parsed = urlparse(url)
    except Exception:  # noqa: BLE001
        return None, None
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if host == "api.openai.com" or host.endswith(".openai.com") or host == "openrouter.ai":
        if "/chat/completions" in path:
            return "openai", "openai-chat"
        if "/responses" in path:
            return "openai", "openai-responses"
    if host == "api.anthropic.com" or host.endswith(".anthropic.com"):
        if "/messages" in path:
            return "anthropic", "anthropic-messages"
    return None, None


def _extract_request_tool_calls(
    shape: str, body: Dict[str, Any]
) -> List[Tuple[str, Any]]:
    """Pull declared tool_calls from a request body so we can refuse
    *before* the agent's tool execution leaks side effects upstream.
    Mirror of ``extractRequestToolCalls`` in fetch-interceptor.ts.
    """
    out: List[Tuple[str, Any]] = []
    messages = body.get("messages")
    if not isinstance(messages, list):
        return out
    if shape in ("openai-chat", "openai-responses"):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            tcs = msg.get("tool_calls")
            if not isinstance(tcs, list):
                continue
            for tc in tcs:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if not isinstance(fn, dict):
                    continue
                name = fn.get("name")
                if not isinstance(name, str):
                    continue
                args = fn.get("arguments")
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {"_raw": args}
                out.append((name, args))
        return out
    if shape == "anthropic-messages":
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                    out.append((block["name"], block.get("input")))
        return out
    return out


# ── observe + audit (best-effort with retry, mirrors mcp_stdio_patch) ──────


def _post_observe_prompt(
    body: Dict[str, Any], provider: str, request_id: str
) -> None:
    """Best-effort observe-prompt POST. Bounded retries on transient failure."""
    cfg = get_config()
    if cfg is None:
        return

    import requests as _requests
    import time as _time
    import uuid as _uuid

    model = body.get("model") if isinstance(body.get("model"), str) else "unknown"
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    # Truncate to 8KB / message — same cap as the TS interceptor.
    max_bytes = 8 * 1024
    obs_messages: List[Dict[str, Any]] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role", "user"))
        content = m.get("content")
        if isinstance(content, list):
            text = "\n".join(
                c.get("text", "") if isinstance(c, dict) else str(c) for c in content
            )
        else:
            text = content if isinstance(content, str) else json.dumps(content, default=str)
        encoded = text.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
        msg_obj: Dict[str, Any] = {"role": role, "content": encoded}
        if len(text.encode("utf-8")) > max_bytes:
            msg_obj["truncated"] = True
        obs_messages.append(msg_obj)

    payload = {
        "agent_id": cfg.agent_id,
        "request_id": request_id,
        "provider": provider,
        "model": model,
        "params": {
            k: body[k]
            for k in ("temperature", "max_tokens", "top_p", "stream")
            if k in body
        },
        "messages": obs_messages,
        "tools_advertised": body.get("tools", []),
        "session_id": None,
        "user_id": None,
        "client_ts": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime()),
    }
    url = f"{cfg.base_url.rstrip('/')}/api/v1/sdk/observe-prompt"
    headers = {"X-Api-Key": cfg.api_key, "Content-Type": "application/json"}

    attempts = max(1, cfg.observe_max_retries + 1)
    last_err: Optional[str] = None
    for i in range(attempts):
        try:
            resp = _requests.post(url, headers=headers, json=payload, timeout=cfg.observe_timeout_s)
            if resp.status_code < 400:
                return
            if 400 <= resp.status_code < 500:
                logger.warning(
                    "[agentum] httpx observe-prompt rejected status=%s", resp.status_code
                )
                return
            last_err = f"HTTP {resp.status_code}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        if i < attempts - 1:
            _time.sleep(0.05 * (4 ** i))
    logger.debug("[agentum] httpx observe-prompt dropped after %d: %s", attempts, last_err)
    _ = _uuid  # silence unused in environments without uuid usage


# ── synthetic deny response (httpx.Response shaped) ────────────────────────


def _synthetic_deny(provider: str, tool_name: str, reason: Optional[str]) -> Any:
    """Build an ``httpx.Response`` with provider-shaped refusal JSON.

    Returned to the caller so the surrounding LLM-client code parses
    a "normal" response and propagates the deny notice as a refusal
    message rather than crashing on missing fields.
    """
    import httpx  # type: ignore[import-not-found]
    import time as _time

    notice = (
        f"[agentum] tool call '{tool_name}' was blocked by policy: "
        f"{reason or 'no matching allow rule'}."
    )
    if provider == "anthropic":
        body = {
            "id": f"msg_agentum_deny_{int(_time.time() * 1000)}",
            "type": "message",
            "role": "assistant",
            "model": "agentum-policy",
            "content": [{"type": "text", "text": notice}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }
    else:
        body = {
            "id": f"chatcmpl-agentum-deny-{int(_time.time() * 1000)}",
            "object": "chat.completion",
            "created": int(_time.time()),
            "model": "agentum-policy",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": notice},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
    return httpx.Response(
        status_code=200,
        headers={
            "content-type": "application/json",
            "x-agentum-policy": "sdk-denied",
        },
        content=json.dumps(body).encode("utf-8"),
    )


# ── core preflight (shared by sync + async wrappers) ───────────────────────


def _preflight(request: Any) -> Optional[Any]:
    """Run observe + tool-call evaluation. Returns a synthetic deny
    Response when policy denies; ``None`` to forward the original.

    Errors during preflight log and return ``None`` (forward) — the
    governance posture intentionally matches the rest of the SDK:
    fail-open on infrastructure errors, fail-closed on policy denies.
    """
    cfg = get_config()
    if cfg is None:
        return None

    try:
        url = str(request.url)
    except Exception:  # noqa: BLE001
        return None
    if not _is_llm_host(url):
        return None
    provider, shape = _classify(url)
    if shape is None:
        return None

    # Read request body — httpx exposes .read() returning bytes.
    try:
        raw = request.read()
    except Exception:  # noqa: BLE001
        raw = b""
    body: Dict[str, Any] = {}
    if raw:
        try:
            decoded = raw.decode("utf-8")
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                body = parsed
        except Exception:  # noqa: BLE001
            pass

    # Observe (best-effort, retried).
    if body:
        import uuid as _uuid

        request_id = str(_uuid.uuid4())
        try:
            _post_observe_prompt(body, provider or "other", request_id)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[agentum] httpx observe failed: %s", exc)

    # Evaluate request-side tool_calls.
    if not body or shape is None:
        return None
    declared = _extract_request_tool_calls(shape, body)
    for name, args in declared:
        # Deny-default on partial / unparseable args (mirrors openai_patch).
        if isinstance(args, dict) and len(args) == 1 and "_raw" in args:
            return _synthetic_deny(provider or "openai", name, "agentum-partial-tool-args")
        try:
            decision = evaluate_tool_call(name, args if isinstance(args, dict) else None)
        except Exception as exc:  # noqa: BLE001
            logger.warning("[agentum] httpx preflight eval failed: %s", exc)
            return None
        emit_tool_call_event(
            tool_name=name,
            decision=decision,
            arguments=args if isinstance(args, dict) else None,
            extra_detail={"provider": provider or "other", "transport": "httpx"},
        )
        if not decision.allowed:
            return _synthetic_deny(provider or "openai", name, decision.reason)
    return None


# ── install / uninstall ────────────────────────────────────────────────────


def install() -> bool:
    """Install patches on ``httpx.Client`` + ``httpx.AsyncClient``.

    Returns ``True`` if newly installed, ``False`` if httpx isn't
    available or already patched.
    """
    try:
        import httpx  # type: ignore[import-not-found]
    except ImportError:
        return False

    newly = False

    if not getattr(httpx.Client, _FLAG, False):
        setattr(httpx.Client, _ORIG_SYNC, httpx.Client.send)

        def patched_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                deny = _preflight(request)
                if deny is not None:
                    return deny
            except Exception as exc:  # noqa: BLE001
                logger.debug("[agentum] httpx sync preflight error: %s", exc)
            original = getattr(httpx.Client, _ORIG_SYNC)
            return original(self, request, *args, **kwargs)

        httpx.Client.send = patched_send  # type: ignore[assignment]
        setattr(httpx.Client, _FLAG, True)
        newly = True

    if not getattr(httpx.AsyncClient, _FLAG, False):
        setattr(httpx.AsyncClient, _ORIG_ASYNC, httpx.AsyncClient.send)

        async def patched_async_send(
            self: Any, request: Any, *args: Any, **kwargs: Any
        ) -> Any:
            try:
                deny = _preflight(request)
                if deny is not None:
                    return deny
            except Exception as exc:  # noqa: BLE001
                logger.debug("[agentum] httpx async preflight error: %s", exc)
            original = getattr(httpx.AsyncClient, _ORIG_ASYNC)
            return await original(self, request, *args, **kwargs)

        httpx.AsyncClient.send = patched_async_send  # type: ignore[assignment]
        setattr(httpx.AsyncClient, _FLAG, True)
        newly = True

    return newly


def uninstall() -> bool:
    """Restore originals."""
    restored = False
    try:
        import httpx  # type: ignore[import-not-found]
    except ImportError:
        return False

    if getattr(httpx.Client, _FLAG, False):
        orig = getattr(httpx.Client, _ORIG_SYNC, None)
        if orig is not None:
            httpx.Client.send = orig  # type: ignore[assignment]
        for attr in (_FLAG, _ORIG_SYNC):
            try:
                delattr(httpx.Client, attr)
            except AttributeError:
                pass
        restored = True

    if getattr(httpx.AsyncClient, _FLAG, False):
        orig = getattr(httpx.AsyncClient, _ORIG_ASYNC, None)
        if orig is not None:
            httpx.AsyncClient.send = orig  # type: ignore[assignment]
        for attr in (_FLAG, _ORIG_ASYNC):
            try:
                delattr(httpx.AsyncClient, attr)
            except AttributeError:
                pass
        restored = True

    return restored


__all__ = ["install", "uninstall", "register_llm_hosts"]
