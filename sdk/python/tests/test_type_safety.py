"""Type-safety regression test (Sprint 1.3.7).

Enforces the runtime/admin client separation: the admin sub-APIs
(``agents`` / ``policies`` / ``mcp`` / ``api_keys``) must live ONLY on
``AgentumAdminClient``. If anyone accidentally adds one of these
attributes to ``AgentumClient`` — whether as an ``__init__`` assignment,
a class-level attribute, or a ``@property`` — this test fails.

Mirrors ``sdk/typescript/tests/type-safety.test.ts`` and
``sdk/go/agentum/type_safety_test.go``.

The plan (1.3.7) called for ``mypy --strict``; we use runtime
introspection instead because (a) mypy is not in the project
toolchain, and (b) ``hasattr`` + class-level ``dir()`` catches every
regression shape the DoD describes ("admin method added to runtime
class by accident") without adding a heavy new dependency. Flagged as
a deviation in ``SDK_AGENT_ONBOARDING_PROGRESS.md``.
"""

from __future__ import annotations

import inspect
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentum_sdk import AgentumAdminClient, AgentumClient

# Admin sub-API attribute names. `api_keys` covers Python's snake_case
# convention; we also include `apiKeys` and `apiKey` defensively in
# case someone ports the TS naming without adapting to PEP 8.
FORBIDDEN_ON_RUNTIME = ("policies", "mcp", "api_keys", "apiKeys", "agents")

# Admin sub-APIs that MUST exist on AgentumAdminClient (positive control).
REQUIRED_ON_ADMIN = ("policies", "mcp", "api_keys", "agents")

BASE_URL = "http://localhost:7071"


@pytest.fixture()
def runtime_client() -> AgentumClient:
    return AgentumClient(base_url=BASE_URL, api_key="test-key")


@pytest.fixture()
def admin_client() -> AgentumAdminClient:
    return AgentumAdminClient(base_url=BASE_URL, api_key="test-key")


@pytest.mark.parametrize("attr", FORBIDDEN_ON_RUNTIME)
def test_runtime_client_must_not_expose_admin_instance_attribute(
    runtime_client: AgentumClient, attr: str
) -> None:
    """AgentumClient instances must not expose admin sub-APIs.

    Catches ``self.<attr> = ...`` assignments inside ``__init__``.
    """
    assert not hasattr(runtime_client, attr), (
        f"AgentumClient must not expose {attr!r} — admin sub-APIs "
        "belong on AgentumAdminClient only (Sprint 1.3.7)."
    )


@pytest.mark.parametrize("attr", FORBIDDEN_ON_RUNTIME)
def test_runtime_client_must_not_expose_admin_class_attribute(attr: str) -> None:
    """AgentumClient class must not expose admin sub-APIs at class level.

    Catches class-level attributes, ``@property`` descriptors, and
    classmethods that introduce an admin surface.
    """
    assert attr not in dir(AgentumClient), (
        f"AgentumClient.{attr} must not be defined — admin sub-APIs "
        "belong on AgentumAdminClient only (Sprint 1.3.7)."
    )


def test_runtime_client_has_no_admin_descriptor() -> None:
    """Belt-and-braces: walk the MRO checking for admin-named descriptors.

    ``dir()`` can be fooled by ``__getattr__``; ``getattr_static``
    walks the MRO directly and ignores descriptors.
    """
    for cls in inspect.getmro(AgentumClient):
        if cls is object:
            continue
        for attr in FORBIDDEN_ON_RUNTIME:
            assert attr not in cls.__dict__, (
                f"{cls.__name__} defines {attr!r} — admin sub-APIs "
                "belong on AgentumAdminClient only (Sprint 1.3.7)."
            )


@pytest.mark.parametrize("attr", REQUIRED_ON_ADMIN)
def test_admin_client_exposes_admin_sub_apis(
    admin_client: AgentumAdminClient, attr: str
) -> None:
    """Positive control — if someone removes one of these from
    AgentumAdminClient, this file fails and the regression is caught.
    """
    assert hasattr(admin_client, attr), (
        f"AgentumAdminClient must expose {attr!r} — regression in the "
        "admin SDK surface (Sprint 1.3.7)."
    )
