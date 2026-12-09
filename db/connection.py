"""Async PostgreSQL connection management with RLS tenant context and SSL support."""
from __future__ import annotations

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg
from psycopg.rows import dict_row

from config import BASE_DIR, settings

logger = logging.getLogger(__name__)


class DatabaseUnavailableError(Exception):
    """Raised when PostgreSQL is unconfigured, unreachable, or times out."""

    def __init__(self, message: str, code: str = "SERVICE_UNAVAILABLE"):
        super().__init__(message)
        self.code = code
        self.message = message


def build_conninfo(
    database_url: Optional[str] = None,
    *,
    ssl_mode: Optional[str] = None,
    ssl_root_cert: Optional[str] = None,
) -> str:
    """Normalize PostgreSQL DSN (RDS/Neon/local) and resolve relative SSL root cert paths."""
    raw = (database_url if database_url is not None else settings.DATABASE_URL).strip()
    if not raw:
        raise DatabaseUnavailableError("DATABASE_URL is not configured for direct database access.")

    for prefix in ("postgresql+asyncpg://", "postgresql+psycopg://", "postgresql+psycopg2://"):
        if raw.startswith(prefix):
            raw = "postgresql://" + raw[len(prefix) :]
            break
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]

    parts = urlsplit(raw)
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))

    effective_ssl_mode = (ssl_mode if ssl_mode is not None else settings.DB_SSL_MODE).strip()
    if effective_ssl_mode and "sslmode" not in query_items:
        query_items["sslmode"] = effective_ssl_mode

    effective_root_cert = (ssl_root_cert if ssl_root_cert is not None else settings.DB_SSL_ROOT_CERT).strip()
    if effective_root_cert and "sslrootcert" not in query_items:
        query_items["sslrootcert"] = effective_root_cert

    # Resolve relative sslrootcert paths against BASE_DIR (mcp-server/) when invoked from another CWD.
    if "sslrootcert" in query_items and query_items["sslrootcert"]:
        cert_path = Path(query_items["sslrootcert"])
        if not cert_path.is_absolute() and not cert_path.exists():
            candidate = BASE_DIR / cert_path
            if candidate.exists():
                query_items["sslrootcert"] = str(candidate)

    rebuilt_query = urlencode(query_items)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, rebuilt_query, parts.fragment))


class DatabaseManager:
    """Central PostgreSQL async connection manager for direct DB queries (no Backend API)."""

    _connection_factory: Optional[Callable[[], Any]] = None

    @classmethod
    def set_connection_factory(cls, factory: Optional[Callable[[], Any]]) -> None:
        """Inject a custom async connection factory (used exclusively in offline unit tests)."""
        cls._connection_factory = factory

    @classmethod
    def get_connection_factory(cls) -> Optional[Callable[[], Any]]:
        """Return currently configured custom DB connection factory, if any."""
        return cls._connection_factory

    @classmethod
    def is_configured(cls) -> bool:
        """Return True if either a test DB connection factory or DATABASE_URL is configured."""
        return cls._connection_factory is not None or bool((settings.DATABASE_URL or "").strip())

    @classmethod
    @asynccontextmanager
    async def session(cls, org_id: Optional[str] = None) -> AsyncIterator[Any]:
        """Yield an async DB cursor inside a transaction with optional `app.current_org_id` RLS set."""
        if cls._connection_factory is not None:
            conn_cm = cls._connection_factory()
            async with conn_cm as conn:
                async with conn.transaction():
                    async with conn.cursor() as cur:
                        if org_id is not None:
                            await cur.execute(
                                "SELECT set_config('app.current_org_id', %s, true)",
                                (str(org_id),),
                            )
                        yield cur
            return

        conninfo = build_conninfo()
        try:
            conn = await psycopg.AsyncConnection.connect(
                conninfo,
                connect_timeout=int(settings.DB_CONNECT_TIMEOUT),
                row_factory=dict_row,
            )
        except (psycopg.OperationalError, psycopg.InterfaceError, TimeoutError, OSError) as exc:
            logger.warning("PostgreSQL connection error: %s", exc)
            raise DatabaseUnavailableError(f"Database connection failed: {exc}") from exc
        except psycopg.Error as exc:
            logger.warning("PostgreSQL connection configuration error: %s", exc)
            raise DatabaseUnavailableError(f"Database unavailable: {exc}") from exc

        try:
            async with conn:
                async with conn.transaction():
                    async with conn.cursor() as cur:
                        if org_id is not None:
                            await cur.execute(
                                "SELECT set_config('app.current_org_id', %s, true)",
                                (str(org_id),),
                            )
                        yield cur
        except DatabaseUnavailableError:
            raise
        except (psycopg.OperationalError, psycopg.InterfaceError, TimeoutError, OSError) as exc:
            logger.warning("PostgreSQL execution transport error: %s", exc)
            raise DatabaseUnavailableError(f"Database connection interrupted: {exc}") from exc

    @classmethod
    async def check_readiness(cls) -> dict[str, Any]:
        """Verify direct PostgreSQL connectivity using `SELECT 1`."""
        try:
            async with cls.session() as cur:
                await cur.execute("SELECT 1 AS ok")
                row = await cur.fetchone()
                if row and (row.get("ok") == 1 if isinstance(row, dict) else row[0] == 1):
                    return {"status": "ready", "database": "connected"}
                return {"status": "unavailable", "database": "unexpected probe response"}
        except Exception as exc:
            return {"status": "unavailable", "database": f"unreachable: {exc}"}
