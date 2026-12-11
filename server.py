"""Main entrypoint for the Multi-Tenant Support AI MCP Server (Contract v4.1)."""
import argparse
import logging
import os
import sys
from typing import Any, Awaitable, Callable, Optional

# Ensure project root is in Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
import uvicorn

from config import require_internal_service_key, settings
from db.connection import DatabaseManager, DatabaseUnavailableError
from tools import register_tools
from utils.auth import AuthVerificationError, verify_internal_service_key
from utils.responses import error_response

logger = logging.getLogger(__name__)

_LOCAL_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BIND_HOSTS = frozenset({"0.0.0.0", "::", ""})


def _parse_csv(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _expand_host_patterns(entry: str) -> list[str]:
    """Ensure bare hostnames also accept port-suffixed Host headers unless explicitly scoped."""
    clean = entry.strip()
    if not clean:
        return []
    if clean.endswith(":*"):
        base = clean[:-2]
        return [clean, base] if base else [clean]
    if ":" in clean and not (clean.startswith("[") and clean.endswith("]")):
        return [clean]
    return [clean, f"{clean}:*"]


def build_transport_security_settings(
    host: str,
    *,
    allowed_hosts_raw: Optional[str] = None,
    allowed_origins_raw: Optional[str] = None,
) -> TransportSecuritySettings:
    """Construct DNS-rebinding TransportSecuritySettings BEFORE FastMCP instantiation."""
    raw_hosts = settings.MCP_ALLOWED_HOSTS if allowed_hosts_raw is None else allowed_hosts_raw
    raw_origins = settings.MCP_ALLOWED_ORIGINS if allowed_origins_raw is None else allowed_origins_raw

    configured_hosts = _parse_csv(raw_hosts)
    if "*" in configured_hosts:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    allowed_hosts: list[str] = []
    for default_host in ("127.0.0.1", "localhost", "[::1]"):
        for pattern in _expand_host_patterns(default_host):
            if pattern not in allowed_hosts:
                allowed_hosts.append(pattern)

    normalized_host = (host or "").strip()
    if normalized_host in ("0.0.0.0", "::"):
        for pattern in _expand_host_patterns("0.0.0.0"):
            if pattern not in allowed_hosts:
                allowed_hosts.append(pattern)
    elif normalized_host and normalized_host not in _LOCAL_BIND_HOSTS:
        formatted = f"[{normalized_host}]" if ":" in normalized_host and not normalized_host.startswith("[") else normalized_host
        for pattern in _expand_host_patterns(formatted):
            if pattern not in allowed_hosts:
                allowed_hosts.append(pattern)

    for entry in configured_hosts:
        for pattern in _expand_host_patterns(entry):
            if pattern not in allowed_hosts:
                allowed_hosts.append(pattern)

    configured_origins = _parse_csv(raw_origins)
    allowed_origins: list[str] = [
        "http://127.0.0.1",
        "http://127.0.0.1:*",
        "http://localhost",
        "http://localhost:*",
        "http://[::1]",
        "http://[::1]:*",
    ]
    if normalized_host and normalized_host not in _LOCAL_BIND_HOSTS and normalized_host not in _WILDCARD_BIND_HOSTS:
        origin_host = f"[{normalized_host}]" if ":" in normalized_host and not normalized_host.startswith("[") else normalized_host
        for origin in (f"http://{origin_host}", f"http://{origin_host}:*", f"https://{origin_host}", f"https://{origin_host}:*"):
            if origin not in allowed_origins:
                allowed_origins.append(origin)
    for origin in configured_origins:
        if origin not in allowed_origins:
            allowed_origins.append(origin)

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


class _ServiceAuthHTTPMiddleware:
    """Fail-closed ASGI middleware enforcing X-Internal-Service-Key on HTTP MCP endpoints.

    Lifespan events pass directly through so FastMCP StreamableHTTPSessionManager runs cleanly.
    """

    def __init__(self, app: Callable[[dict[str, Any], Any, Any], Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        provided_key: Optional[str] = None
        for raw_name, raw_value in scope.get("headers") or ():
            if raw_name.lower() == b"x-internal-service-key":
                provided_key = raw_value.decode("latin-1").strip()
                break

        try:
            verify_internal_service_key(provided_key)
        except AuthVerificationError as exc:
            status_code = 403 if exc.code == "FORBIDDEN" else 401
            response = JSONResponse(
                content=error_response(exc.code, exc.message),
                status_code=status_code,
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


def create_mcp_server(
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    transport_security: Optional[TransportSecuritySettings] = None,
) -> FastMCP:
    """Instantiate FastMCP with host, port, and DNS-rebinding security configured at init time."""
    resolved_host = (settings.MCP_HOST if host is None else host).strip() or "127.0.0.1"
    resolved_port = int(settings.MCP_PORT if port is None else port)
    resolved_security = transport_security or build_transport_security_settings(resolved_host)

    server = FastMCP(
        settings.SERVER_NAME,
        host=resolved_host,
        port=resolved_port,
        streamable_http_path="/mcp",
        transport_security=resolved_security,
    )
    register_tools(server)
    return server


def create_http_app(server: FastMCP, transport: str = "streamable-http") -> Any:
    """Build the ASGI HTTP app wrapped in fail-closed service authentication."""
    inner_app = server.sse_app() if transport == "sse" else server.streamable_http_app()
    return _ServiceAuthHTTPMiddleware(inner_app)


# Module-level server & ASGI app instances for external ASGI servers and unit tests
mcp = create_mcp_server()
http_app = create_http_app(mcp, transport="streamable-http")


async def _serve(server: FastMCP, transport: str) -> None:
    """Run the MCP transport loop with prewarmed DB pool and clean shutdown."""
    if DatabaseManager.is_configured():
        try:
            await DatabaseManager.initialize_pool(wait=False)
        except DatabaseUnavailableError:
            pass
    try:
        if transport == "stdio":
            await server.run_stdio_async()
        else:
            asgi_app = create_http_app(server, transport=transport)
            config = uvicorn.Config(
                asgi_app,
                host=server.settings.host,
                port=server.settings.port,
                log_level=server.settings.log_level.lower(),
            )
            uvicorn_server = uvicorn.Server(config)
            await uvicorn_server.serve()
    finally:
        await DatabaseManager.close_pool()


def main() -> None:
    default_transport = (
        settings.MCP_TRANSPORT
        if settings.MCP_TRANSPORT in ("stdio", "streamable-http", "sse")
        else "streamable-http"
    )
    parser = argparse.ArgumentParser(description="Multi-Tenant Support AI MCP Server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=default_transport,
        help="MCP transport protocol (default: streamable-http / MCP_TRANSPORT env var).",
    )
    parser.add_argument("--host", default=settings.MCP_HOST, help="HTTP bind host (for streamable-http/sse).")
    parser.add_argument("--port", type=int, default=settings.MCP_PORT, help="HTTP bind port (default: 8001).")
    args = parser.parse_args()

    if settings.ENVIRONMENT == "production":
        require_internal_service_key()
    elif not (settings.INTERNAL_SERVICE_KEY or "").strip():
        logger.warning(
            "INTERNAL_SERVICE_KEY is not configured; MCP will reject all requests fail-closed until configured."
        )

    runtime_server = create_mcp_server(host=args.host, port=args.port)
    anyio.run(_serve, runtime_server, args.transport)


if __name__ == "__main__":
    main()
