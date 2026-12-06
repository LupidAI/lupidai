"""Runnable FastAPI example — gated order API.

Install::

    pip install 'agentum-sdk[fastapi]' uvicorn

Run::

    export AGENTUM_BASE_URL=http://localhost:7070
    export AGENTUM_API_KEY=sk-...
    export AGENTUM_AGENT_ID=ag-webapp
    uvicorn examples.fastapi_webapp:app --reload --port 3100

Then::

    curl -H 'x-user-id: alice@corp' http://localhost:3100/api/orders
    curl -H 'x-user-id: alice@corp' -X DELETE http://localhost:3100/api/orders/42

Compare ``examples/webapp-agent/src/server.ts`` (pre-1.5.1, ~220 LOC) with
this file (~70 LOC): ~70% reduction in gating boilerplate.
"""

from __future__ import annotations

import os

from fastapi import Depends, FastAPI, Request

from agentum_sdk import AgentumClient
from agentum_sdk.frameworks.fastapi import AgentumMiddleware, agentum_guard

BASE_URL = os.environ.get("AGENTUM_BASE_URL", "http://localhost:7070")
API_KEY = os.environ["AGENTUM_API_KEY"]
AGENT_ID = os.environ.get("AGENTUM_AGENT_ID", "ag-webapp")

# Demo user directory — in production this is a JWT / cookie / session lookup.
USERS = {
    "alice@corp": {"id": "alice@corp", "email": "alice@corp", "trust": "verified"},
    "bob@corp": {"id": "bob@corp", "email": "bob@corp", "trust": "trusted"},
}


def user_from_request(request: Request):
    uid = request.headers.get("x-user-id")
    return USERS.get(uid) if uid else None


client = AgentumClient(BASE_URL, api_key=API_KEY)
app = FastAPI(title="agentum-fastapi-example")

app.add_middleware(
    AgentumMiddleware,
    client=client,
    resolve_agent=lambda req: {"agent_id": AGENT_ID},
    user_from_request=user_from_request,
    mode="observe",  # per-route guard handles enforcement
    fail_mode="closed",
    decision_cache={"max_size": 1000, "ttl_ms": 15_000},
)


@app.get(
    "/api/orders",
    dependencies=[Depends(agentum_guard("http.get", "api.example.com", path_like="/orders"))],
)
async def list_orders() -> dict:
    return {"orders": [{"id": 1, "item": "widget"}]}


@app.delete(
    "/api/orders/{order_id}",
    dependencies=[
        Depends(
            agentum_guard(
                "http.delete",
                "api.example.com",
                # Safety-critical: force a fresh Cedar call even if cached.
                skip_cache=True,
                path_like=lambda req: f"/orders/{req.path_params['order_id']}",
            )
        )
    ],
)
async def delete_order(order_id: str) -> dict:
    return {"deleted": order_id}


@app.on_event("shutdown")
async def _shutdown() -> None:
    # Middleware has its own close() method; call if you need explicit teardown.
    pass
