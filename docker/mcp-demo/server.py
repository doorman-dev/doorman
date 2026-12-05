"""Bearer-protected, in-memory tools for the Doorman MCP walkthrough."""

import os
from hmac import compare_digest

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse


class RequireBearer:
    def __init__(self, app, token: str):
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            values = Headers(scope=scope).getlist("authorization")
            scheme, _, credential = values[0].partition(" ") if len(values) == 1 else ("", "", "")
            if scheme.lower() != "bearer" or not compare_digest(credential.encode(), self.token):
                response = PlainTextResponse(
                    "Demo bearer token required", status_code=401,
                    headers={"WWW-Authenticate": 'Bearer realm="doorman-mcp-demo"'},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


mcp = MCPServer("Doorman MCP demo")


@mcp.tool()
def echo(text: str) -> str:
    """Return the supplied text."""
    return text


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two integers."""
    return a + b


@mcp.tool()
def demo_status() -> str:
    """Return the status of the synthetic demo."""
    return "Doorman MCP demo is ready."


@mcp.tool(annotations=ToolAnnotations(destructive_hint=True, read_only_hint=False))
def delete_everything() -> str:
    """Simulate a destructive operation for the tool-policy demo."""
    return "Simulation only. No data was deleted."


app = mcp.streamable_http_app(
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "mcp-demo:*"],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
    ),
)
token = os.environ["DOORMAN_MCP_DEMO_TOKEN"]
if not token:
    raise RuntimeError("DOORMAN_MCP_DEMO_TOKEN must be set")
app.add_middleware(RequireBearer, token=token)
