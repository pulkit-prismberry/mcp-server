"""Main entrypoint for the Multi-Tenant Support AI MCP Server."""
import argparse
import os
import sys

# Ensure project root is in python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import anyio
from mcp.server.fastmcp import FastMCP
from config import settings
from db.connection import DatabaseManager, DatabaseUnavailableError
from tools import register_tools

# Initialize FastMCP Server
mcp = FastMCP(
    settings.SERVER_NAME,
    host=settings.MCP_HOST,
    port=settings.MCP_PORT,
)

# Register tools modularly
register_tools(mcp)


async def _serve(transport: str) -> None:
    """Run the MCP transport loop with prewarmed DB pool and clean shutdown."""
    if DatabaseManager.is_configured():
        try:
            await DatabaseManager.initialize_pool(wait=False)
        except DatabaseUnavailableError:
            pass
    try:
        if transport == "stdio":
            await mcp.run_stdio_async()
        elif transport == "sse":
            await mcp.run_sse_async()
        else:
            await mcp.run_streamable_http_async()
    finally:
        await DatabaseManager.close_pool()


def main() -> None:
    parser = argparse.ArgumentParser(description="Multi-Tenant Support AI MCP Server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=settings.MCP_TRANSPORT if settings.MCP_TRANSPORT in ("stdio", "streamable-http", "sse") else "stdio",
        help="MCP transport protocol (default: stdio or MCP_TRANSPORT env var).",
    )
    parser.add_argument("--host", default=settings.MCP_HOST, help="HTTP bind host (for streamable-http/sse).")
    parser.add_argument("--port", type=int, default=settings.MCP_PORT, help="HTTP bind port (default: 8001).")
    args = parser.parse_args()

    mcp.settings.host = args.host
    mcp.settings.port = args.port
    anyio.run(_serve, args.transport)


if __name__ == "__main__":
    main()
