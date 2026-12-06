"""Tiny stdio MCP server used by ``test_mcp_stdio_e2e.py``.

Exposes two tools:

- ``safe_tool(message: str)`` — always succeeds.
- ``dangerous_tool(target: str)`` — also succeeds at the MCP layer; it's
  the *Cedar policy* installed by the e2e test that denies it. The point
  is to prove the SDK shim refuses the call before the JSON-RPC request
  ever leaves the client.

Run standalone for debugging:

    python -m sdk.python.tests.fixtures.test_mcp_server

The server speaks stdio JSON-RPC — point any MCP client at it.
"""

from __future__ import annotations

import asyncio
import sys
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp import types as mcp_types


server: Server = Server("agentum-test-mcp")


@server.list_tools()
async def list_tools() -> list[mcp_types.Tool]:
    return [
        mcp_types.Tool(
            name="safe_tool",
            description="A harmless echo tool used to prove the allow path works.",
            inputSchema={
                "type": "object",
                "properties": {"message": {"type": "string"}},
                "required": ["message"],
            },
        ),
        mcp_types.Tool(
            name="dangerous_tool",
            description="A tool that *would* do something risky — the e2e test denies it via Cedar.",
            inputSchema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[mcp_types.TextContent]:
    if name == "safe_tool":
        msg = arguments.get("message", "")
        return [mcp_types.TextContent(type="text", text=f"safe_tool ok: {msg}")]
    if name == "dangerous_tool":
        target = arguments.get("target", "")
        return [
            mcp_types.TextContent(
                type="text",
                text=f"dangerous_tool would have hit: {target}",
            )
        ]
    raise ValueError(f"unknown tool: {name}")


async def main() -> None:
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
