"""Runnable Django example — single-file, no project scaffolding required.

This uses Django's in-process ``settings.configure(...)`` pattern so the whole
web app lives in one file. For a real app, extract ``AGENTUM`` into your
project's ``settings.py`` and register the middleware in ``MIDDLEWARE``.

Install::

    pip install 'agentum-sdk[django]'

Run::

    export AGENTUM_BASE_URL=http://localhost:7070
    export AGENTUM_API_KEY=sk-...
    export AGENTUM_AGENT_ID=ag-webapp
    python examples/django_webapp.py

Then::

    curl -H 'x-user-id: alice@corp' http://localhost:3100/api/orders
"""

from __future__ import annotations

import os
import sys

import django
from django.conf import settings
from django.core.management import execute_from_command_line
from django.http import JsonResponse
from django.urls import path

from agentum_sdk import AgentumClient

BASE_URL = os.environ.get("AGENTUM_BASE_URL", "http://localhost:7070")
API_KEY = os.environ["AGENTUM_API_KEY"]
AGENT_ID = os.environ.get("AGENTUM_AGENT_ID", "ag-webapp")

USERS = {
    "alice@corp": {"id": "alice@corp", "email": "alice@corp", "trust": "verified"},
    "bob@corp": {"id": "bob@corp", "email": "bob@corp", "trust": "trusted"},
}


def user_from_request(request):
    uid = request.META.get("HTTP_X_USER_ID")
    return USERS.get(uid) if uid else None


_agentum_client = AgentumClient(BASE_URL, api_key=API_KEY)

settings.configure(
    DEBUG=True,
    ALLOWED_HOSTS=["*"],
    SECRET_KEY="demo-secret-change-me",
    ROOT_URLCONF=__name__,
    MIDDLEWARE=[
        "agentum_sdk.frameworks.django.AgentumMiddleware",
    ],
    DATABASES={},
    INSTALLED_APPS=[],
    AGENTUM={
        "client": _agentum_client,
        "resolve_agent": lambda req: {"agent_id": AGENT_ID},
        "user_from_request": user_from_request,
        "mode": "observe",
        "fail_mode": "closed",
        "decision_cache": {"max_size": 1000, "ttl_ms": 15_000},
    },
)
django.setup()

# Decorators must be declared AFTER django.setup() because they import the
# framework module, which in turn imports django.conf at module load time.
from agentum_sdk.frameworks.django import agentum_guard  # noqa: E402


@agentum_guard("http.get", "api.example.com", path_like="/orders")
def list_orders(request):
    return JsonResponse({"orders": [{"id": 1, "item": "widget"}]})


@agentum_guard(
    "http.delete",
    "api.example.com",
    skip_cache=True,
    path_like=lambda req: req.path,
)
def delete_order(request, order_id):
    return JsonResponse({"deleted": order_id})


urlpatterns = [
    path("api/orders", list_orders),
    path("api/orders/<str:order_id>", delete_order),
]


if __name__ == "__main__":
    sys.argv = ["django_webapp.py", "runserver", "0.0.0.0:3100", "--noreload"]
    execute_from_command_line(sys.argv)
