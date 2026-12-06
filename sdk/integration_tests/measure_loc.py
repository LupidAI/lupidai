"""Customer-side LOC + env-var measurement for the Agentum drop-ins.

Walks through the canonical "drop-in" snippet for each language and
counts:

  * Code lines a customer must add to their own application source.
  * Environment variables they must set.

The aim is to confirm that a typical Agentum integration is <5 LOC and
4 env vars in every language.

Doubles as a pytest test (`test_drop_in_is_under_five_loc`) and a
runnable script that prints the comparison table:

    python sdk/integration_tests/measure_loc.py
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import List


CANONICAL_ENV_VARS = (
    "AGENTUM_BASE_URL",
    "AGENTUM_API_KEY",
    "AGENTUM_AGENT_NAME",
    "AGENTUM_AGENT_FRAMEWORK",
)


@dataclass
class DropIn:
    language: str
    snippet: str
    env_vars: List[str] = field(default_factory=lambda: list(CANONICAL_ENV_VARS))

    def loc(self) -> int:
        """Non-blank, non-comment lines."""
        n = 0
        for raw in self.snippet.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#") or line.startswith("//"):
                continue
            n += 1
        return n


# ---------------------------------------------------------------------------
# Canonical drop-ins  (must match the README of each SDK)
# ---------------------------------------------------------------------------

PYTHON_DROP_IN = DropIn(
    language="python",
    snippet=(
        "import agentum_sdk\n"
        "agentum_sdk.init()\n"
    ),
)

TYPESCRIPT_DROP_IN = DropIn(
    language="typescript",
    snippet=(
        "import agentum from '@agentum/sdk';\n"
        "await agentum.init();\n"
    ),
)

GO_DROP_IN = DropIn(
    language="go",
    snippet=(
        'opts, err := agentum.WrapOptionsFromEnv()\n'
        'if err != nil { return err }\n'
        'wrapped, err := agentum.WrapOpenAI(client, opts)\n'
        'if err != nil { return err }\n'
    ),
    # Go needs AGENTUM_AGENT_ID instead of AGENTUM_AGENT_NAME because
    # `WrapOptionsFromEnv` skips agent registration (the customer is
    # expected to have called EnsureAgent earlier in startup).
    env_vars=[
        "AGENTUM_BASE_URL",
        "AGENTUM_API_KEY",
        "AGENTUM_AGENT_ID",
        "AGENTUM_AGENT_FRAMEWORK",
    ],
)

ALL_DROP_INS = [PYTHON_DROP_IN, TYPESCRIPT_DROP_IN, GO_DROP_IN]


def render_table() -> str:
    rows = [
        f"{'language':<12} {'LOC':>4}   {'env vars':>8}   note",
        "-" * 60,
    ]
    for d in ALL_DROP_INS:
        note = ", ".join(d.env_vars)
        rows.append(f"{d.language:<12} {d.loc():>4}   {len(d.env_vars):>8}   {note}")
    return "\n".join(rows)


# ---------------------------------------------------------------------------
# Pytest entry point
# ---------------------------------------------------------------------------


def test_drop_in_is_under_five_loc() -> None:
    for d in ALL_DROP_INS:
        assert d.loc() < 5, f"{d.language} drop-in is {d.loc()} LOC, expected <5"
        assert (
            len(d.env_vars) <= 4
        ), f"{d.language} requires {len(d.env_vars)} env vars, expected <=4"


if __name__ == "__main__":
    print("Agentum drop-in customer footprint")
    print()
    print(render_table())
    print()
    failed = False
    for d in ALL_DROP_INS:
        if d.loc() >= 5:
            print(f"  FAIL  {d.language} LOC = {d.loc()}")
            failed = True
        if len(d.env_vars) > 4:
            print(f"  FAIL  {d.language} env vars = {len(d.env_vars)}")
            failed = True
    if failed:
        sys.exit(1)
    print("All drop-ins are <5 LOC and <=4 env vars.")
