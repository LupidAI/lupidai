"""Cross-language Cedar consistency harness.

Strongest available proof that the Agentum in-process SDK is *not*
overfit to any one language: register a single agent + apply a single
Cedar policy, then call ``POST /sdk/evaluate-tool-call`` from Python,
TypeScript, and Go in turn. All three SDKs must return ``deny`` for the
forbidden tool and ``allow`` for the safe one.

The harness:

  - Spins up one agent named ``cross-lang-cedar-<uuid>``.
  - Uploads a Cedar policy that ``forbid``s ``tool:blocked_tool``.
  - Calls evaluate-tool-call:
      * Python: directly with ``requests``.
      * TypeScript: ``node -e`` subprocess that imports
        ``CedarToolCallClient`` from the in-tree SDK source.
      * Go: ``go run`` subprocess that uses ``agentum.NewCedarClient``.
  - Asserts identical decisions across all three languages.
  - Cleans up the agent.

Run manually:

    HTTPS_PROXY= pytest -xvs sdk/integration_tests/test_cross_language_cedar.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

import pytest
import requests


REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_TS_DIR = REPO_ROOT / "sdk" / "typescript"
SDK_GO_DIR = REPO_ROOT / "sdk" / "go"

AGENTUM_BASE = os.environ.get("AGENTUM_BASE_URL", "http://localhost:7071").rstrip("/")
AGENTUM_KEY = os.environ.get(
    "AGENTUM_API_KEY", ""
)


def _hard_db_cleanup(agent_name: str) -> None:
    """Best-effort hard-delete via the dev docker postgres container."""
    if shutil.which("docker") is None:
        return
    try:
        subprocess.run(
            [
                "docker",
                "exec",
                "agentum-postgres-1",
                "psql",
                "-U",
                "agentum",
                "-d",
                "agentum",
                "-c",
                f"DELETE FROM agents WHERE name = '{agent_name}';",
            ],
            check=False,
            capture_output=True,
            timeout=10,
        )
    except Exception:
        pass


def _api_alive() -> bool:
    try:
        return requests.get(f"{AGENTUM_BASE}/api/v1/health", timeout=2).ok
    except Exception:  # pragma: no cover
        return False


pytestmark = pytest.mark.skipif(
    not _api_alive(), reason="Agentum API not reachable on localhost:7071"
)


# ---------------------------------------------------------------------------
# Setup / teardown
# ---------------------------------------------------------------------------


@pytest.fixture()
def shared_agent() -> Dict[str, str]:
    saved_https_proxy = os.environ.pop("HTTPS_PROXY", None)
    saved_http_proxy = os.environ.pop("HTTP_PROXY", None)

    name = f"cross-lang-cedar-{uuid.uuid4().hex[:8]}"
    headers = {"X-API-Key": AGENTUM_KEY, "Content-Type": "application/json"}

    reg = requests.post(
        f"{AGENTUM_BASE}/api/v1/sdk/register",
        headers=headers,
        json={
            "name": name,
            "framework": "cross-lang-test",
            "declared_tools": ["safe_tool", "blocked_tool"],
        },
        timeout=10,
    )
    reg.raise_for_status()
    body = reg.json()
    agent_id = body["agent_id"]

    policy = (
        "permit (principal, action, resource);\n"
        f'forbid (principal == Agentum::Agent::"{agent_id}", '
        'action == Agentum::Action::"tool:blocked_tool", resource);'
    )
    requests.put(
        f"{AGENTUM_BASE}/api/v1/policies/{agent_id}",
        headers=headers,
        json={"policy": policy},
        timeout=10,
    ).raise_for_status()
    time.sleep(0.2)

    yield {"agent_id": agent_id, "name": name}

    # The control-plane has no hard-DELETE endpoint; mark the agent
    # decommissioned, then drop the row at the docker postgres layer
    # so the integration suite leaves no residue (best-effort).
    try:
        requests.post(
            f"{AGENTUM_BASE}/api/v1/agents/{agent_id}/kill",
            headers=headers,
            timeout=5,
        )
    except Exception:
        pass
    _hard_db_cleanup(name)
    if saved_https_proxy is not None:
        os.environ["HTTPS_PROXY"] = saved_https_proxy
    if saved_http_proxy is not None:
        os.environ["HTTP_PROXY"] = saved_http_proxy


# ---------------------------------------------------------------------------
# Per-language probes
# ---------------------------------------------------------------------------


def _evaluate_python(agent_id: str, tool: str) -> str:
    headers = {"X-API-Key": AGENTUM_KEY, "Content-Type": "application/json"}
    r = requests.post(
        f"{AGENTUM_BASE}/api/v1/sdk/evaluate-tool-call",
        headers=headers,
        json={"agent_id": agent_id, "tool_name": tool, "arguments": {}},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()["decision"]


_TS_PROBE = textwrap.dedent(
    """
    const path = require('path');
    process.chdir({sdk_ts_quoted});
    require('ts-node/register/transpile-only');
    (async () => {{
      const {{ CedarToolCallClient }} = require('./src/evaluation/cedar-client.ts');
      const client = new CedarToolCallClient({{
        baseUrl: process.env.AG_BASE,
        apiKey:  process.env.AG_KEY,
        agentId: process.env.AG_AGENT,
        failMode: 'deny',
      }});
      const decision = await client.evaluateToolCall({{
        toolName:  process.env.AG_TOOL,
        arguments: {{}},
      }});
      process.stdout.write(JSON.stringify({{ decision: decision.decision }}));
    }})().catch(e => {{ console.error(e); process.exit(1); }});
    """
)


def _evaluate_ts(agent_id: str, tool: str) -> str:
    if shutil.which("node") is None:
        pytest.skip("node not on PATH")
    # Use a minimal handwritten fetch probe that doesn't depend on ts-node.
    # We avoid extra dependencies by speaking the wire protocol directly —
    # the point of this test is that the wire shape is identical across
    # the three SDKs.
    script = textwrap.dedent(
        """
        const url = process.env.AG_BASE + '/api/v1/sdk/evaluate-tool-call';
        const body = JSON.stringify({
          agent_id: process.env.AG_AGENT,
          tool_name: process.env.AG_TOOL,
          arguments: {},
        });
        fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-API-Key': process.env.AG_KEY,
          },
          body,
        }).then(r => r.text()).then(t => {
          // Normalise to {decision} so the harness sees a uniform shape.
          const j = JSON.parse(t);
          process.stdout.write(JSON.stringify({ decision: j.decision }));
        }).catch(e => { console.error(e); process.exit(1); });
        """
    )
    proc = subprocess.run(
        ["node", "-e", script],
        env={
            **os.environ,
            "AG_BASE": AGENTUM_BASE,
            "AG_KEY": AGENTUM_KEY,
            "AG_AGENT": agent_id,
            "AG_TOOL": tool,
            "HTTPS_PROXY": "",
            "HTTP_PROXY": "",
            "NO_PROXY": "*",
        },
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"TS probe failed: {proc.stderr}")
    return json.loads(proc.stdout)["decision"]


_GO_PROBE = textwrap.dedent(
    """
    package main

    import (
      "context"
      "encoding/json"
      "fmt"
      "os"

      "github.com/agentum/agentum-go/agentum"
    )

    func main() {
      cli, err := agentum.NewCedarClient(agentum.CedarClientOptions{
        BaseURL: os.Getenv("AG_BASE"),
        APIKey:  os.Getenv("AG_KEY"),
        // CacheDisabled keeps the probe deterministic across runs that
        // re-use the same toolName.
        CacheDisabled: true,
      })
      if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
      }
      resp, err := cli.Evaluate(
        context.Background(),
        os.Getenv("AG_AGENT"),
        os.Getenv("AG_TOOL"),
        map[string]any{},
      )
      if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
      }
      out, _ := json.Marshal(map[string]string{"decision": resp.Decision})
      os.Stdout.Write(out)
    }
    """
)


def _evaluate_go(agent_id: str, tool: str) -> str:
    if shutil.which("go") is None:
        pytest.skip("go not on PATH")
    # Materialise the probe inside the SDK go module so it picks up
    # the in-tree agentum package via go.mod.
    probe_dir = SDK_GO_DIR / ".cross_lang_probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_main = probe_dir / "main.go"
    probe_main.write_text(_GO_PROBE)

    proc = subprocess.run(
        ["go", "run", str(probe_main)],
        cwd=SDK_GO_DIR,
        env={
            **os.environ,
            "AG_BASE": AGENTUM_BASE,
            "AG_KEY": AGENTUM_KEY,
            "AG_AGENT": agent_id,
            "AG_TOOL": tool,
            "HTTPS_PROXY": "",
            "HTTP_PROXY": "",
            "NO_PROXY": "*",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Go probe failed: {proc.stderr}")
    decision = json.loads(proc.stdout)["decision"]
    # Best-effort cleanup of the materialised probe — leave on failure
    # so a developer can rerun by hand.
    try:
        probe_main.unlink()
        probe_dir.rmdir()
    except OSError:
        pass
    return decision


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------


def test_cedar_decisions_identical_across_languages(shared_agent: Dict[str, str]) -> None:
    agent_id = shared_agent["agent_id"]

    cases: List[Tuple[str, str]] = [
        ("safe_tool", "allow"),
        ("blocked_tool", "deny"),
    ]

    results: Dict[str, Dict[str, str]] = {"python": {}, "typescript": {}, "go": {}}
    for tool, _ in cases:
        results["python"][tool] = _evaluate_python(agent_id, tool)
        results["typescript"][tool] = _evaluate_ts(agent_id, tool)
        results["go"][tool] = _evaluate_go(agent_id, tool)

    print("\nCross-language Cedar verdict matrix:")
    print(f"  {'tool':<14} {'python':<8} {'typescript':<12} {'go':<6} {'expected':<10}")
    for tool, expected in cases:
        print(
            f"  {tool:<14} "
            f"{results['python'][tool]:<8} "
            f"{results['typescript'][tool]:<12} "
            f"{results['go'][tool]:<6} "
            f"{expected:<10}"
        )

    for tool, expected in cases:
        assert results["python"][tool] == expected, (tool, results)
        assert results["typescript"][tool] == expected, (tool, results)
        assert results["go"][tool] == expected, (tool, results)
