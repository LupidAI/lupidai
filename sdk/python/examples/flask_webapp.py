"""Runnable Flask example — gated order API.

Install::

    pip install 'agentum-sdk[flask]'

Run::

    export AGENTUM_BASE_URL=http://localhost:7070
    export AGENTUM_API_KEY=sk-...
    export AGENTUM_AGENT_ID=ag-webapp
    python examples/flask_webapp.py

Then::

    curl -H 'x-user-id: alice@corp' http://localhost:3100/api/orders
    curl -H 'x-user-id: alice@corp' -X DELETE http://localhost:3100/api/orders/42
"""

from __future__ import annotations

import os

from flask import Flask, jsonify, request

from agentum_sdk import AgentumClient
from agentum_sdk.frameworks.flask import AgentumExtension, agentum_guard

BASE_URL = os.environ.get("AGENTUM_BASE_URL", "http://localhost:7070")
API_KEY = os.environ["AGENTUM_API_KEY"]
AGENT_ID = os.environ.get("AGENTUM_AGENT_ID", "ag-webapp")

USERS = {
    "alice@corp": {"id": "alice@corp", "email": "alice@corp", "trust": "verified"},
    "bob@corp": {"id": "bob@corp", "email": "bob@corp", "trust": "trusted"},
}


def user_from_request(req):
    uid = req.headers.get("x-user-id")
    return USERS.get(uid) if uid else None


client = AgentumClient(BASE_URL, api_key=API_KEY)
ext = AgentumExtension(
    client=client,
    resolve_agent=lambda req: {"agent_id": AGENT_ID},
    user_from_request=user_from_request,
    mode="observe",
    fail_mode="closed",
    decision_cache={"max_size": 1000, "ttl_ms": 15_000},
)

app = Flask(__name__)
ext.init_app(app)


@app.get("/api/orders")
@agentum_guard("http.get", "api.example.com", path_like="/orders")
def list_orders():
    return jsonify({"orders": [{"id": 1, "item": "widget"}]})


@app.delete("/api/orders/<order_id>")
@agentum_guard(
    "http.delete",
    "api.example.com",
    skip_cache=True,
    path_like=lambda req: req.path,
)
def delete_order(order_id):
    return jsonify({"deleted": order_id})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=3100)
