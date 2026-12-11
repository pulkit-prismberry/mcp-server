"""Async PostgreSQL connection pooling with RLS tenant context and SSL support."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
from pathlib import Path
from time import perf_counter
from typing import Any, AsyncIterator, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool, PoolClosed, PoolTimeout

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
    """Pooled async PostgreSQL connection manager for direct DB queries with per-tx RLS."""

    _connection_factory: Optional[Callable[[], Any]] = None
    _pool: Optional[AsyncConnectionPool] = None
    _pool_loop: Optional[asyncio.AbstractEventLoop] = None
    _pool_conninfo: Optional[str] = None
    _pool_lock: Optional[asyncio.Lock] = None
    _pool_lock_loop: Optional[asyncio.AbstractEventLoop] = None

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
    def _get_loop_lock(cls) -> asyncio.Lock:
        """Return an asyncio.Lock bound cleanly to the current running event loop."""
        loop = asyncio.get_running_loop()
        if (
            cls._pool_lock is None
            or cls._pool_lock_loop is None
            or cls._pool_lock_loop is not loop
            or cls._pool_lock_loop.is_closed()
        ):
            cls._pool_lock = asyncio.Lock()
            cls._pool_lock_loop = loop
        return cls._pool_lock

    @classmethod
    async def _close_pool_instance(
        cls,
        pool: Optional[AsyncConnectionPool],
        pool_loop: Optional[asyncio.AbstractEventLoop],
        current_loop: asyncio.AbstractEventLoop,
    ) -> None:
        if pool is None or pool.closed:
            return
        if pool_loop is current_loop:
            await pool.close()

    @classmethod
    async def _get_pool(cls, *, wait: bool = True) -> AsyncConnectionPool:
        """Lazily initialize the shared AsyncConnectionPool on the active event loop."""
        loop = asyncio.get_running_loop()
        conninfo = build_conninfo()
        if (
            cls._pool is not None
            and cls._pool_loop is loop
            and cls._pool_conninfo == conninfo
            and not cls._pool.closed
        ):
            return cls._pool

        async with cls._get_loop_lock():
            conninfo = build_conninfo()
            if (
                cls._pool is not None
                and cls._pool_loop is loop
                and cls._pool_conninfo == conninfo
                and not cls._pool.closed
            ):
                return cls._pool

            stale_pool = cls._pool
            stale_loop = cls._pool_loop
            cls._pool = None
            cls._pool_loop = None
            cls._pool_conninfo = None
            await cls._close_pool_instance(stale_pool, stale_loop, loop)

            timeout = max(1.0, float(settings.DB_CONNECT_TIMEOUT))
            max_size = max(1, int(settings.DB_POOL_SIZE))
            min_size = max(1, min(int(settings.DB_POOL_MIN_SIZE), max_size))

            pool = AsyncConnectionPool(
                conninfo=conninfo,
                kwargs={"connect_timeout": max(1, int(timeout)), "row_factory": dict_row},
                min_size=min_size,
                max_size=max_size,
                timeout=timeout,
                max_idle=300,
                max_lifetime=1800,
                open=False,
            )
            try:
                await pool.open(wait=wait, timeout=timeout)
            except BaseException:
                await pool.close()
                raise

            cls._pool = pool
            cls._pool_loop = loop
            cls._pool_conninfo = conninfo
            return pool

    @classmethod
    async def initialize_pool(cls, *, wait: bool = False) -> None:
        """Startup hook to prewarm the connection pool before serving MCP tool calls."""
        if cls._connection_factory is not None:
            return
        try:
            await cls._get_pool(wait=wait)
        except DatabaseUnavailableError:
            raise
        except (PoolTimeout, PoolClosed, psycopg.Error, TimeoutError, OSError) as exc:
            logger.warning("PostgreSQL pool initialization failed (%s)", type(exc).__name__)
            raise DatabaseUnavailableError(f"Database pool initialization failed: {exc}") from exc

    @classmethod
    async def close_pool(cls) -> None:
        """Gracefully close the active pool on shutdown on the same event loop."""
        loop = asyncio.get_running_loop()
        async with cls._get_loop_lock():
            pool = cls._pool
            pool_loop = cls._pool_loop
            cls._pool = None
            cls._pool_loop = None
            cls._pool_conninfo = None
        await cls._close_pool_instance(pool, pool_loop, loop)

    @classmethod
    @asynccontextmanager
    async def session(cls, org_id: Optional[str] = None) -> AsyncIterator[Any]:
        """Borrow a pooled connection for one transaction with local `app.current_org_id` RLS set."""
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

        start = perf_counter()
        try:
            pool = await cls._get_pool(wait=True)
            async with pool.connection() as conn:
                acquired = perf_counter()
                async with conn.transaction():
                    async with conn.cursor() as cur:
                        if org_id is not None:
                            await cur.execute(
                                "SELECT set_config('app.current_org_id', %s, true)",
                                (str(org_id),),
                            )
                        context_ready = perf_counter()
                        yield cur
                        body_done = perf_counter()
            end = perf_counter()
            logger.info(
                "DB session: acquire=%.2fms setup=%.2fms work=%.2fms cleanup=%.2fms total=%.2fms",
                (acquired - start) * 1000,
                (context_ready - acquired) * 1000,
                (body_done - context_ready) * 1000,
                (end - body_done) * 1000,
                (end - start) * 1000,
            )
        except DatabaseUnavailableError:
            raise
        except (PoolTimeout, PoolClosed, psycopg.OperationalError, psycopg.InterfaceError, TimeoutError, OSError) as exc:
            logger.warning("PostgreSQL session unavailable (%s): %s", type(exc).__name__, exc)
            raise DatabaseUnavailableError(f"Database connection failed: {exc}") from exc
        except psycopg.DataError:
            raise
        except psycopg.IntegrityError:
            raise
        except psycopg.ProgrammingError:
            raise
        except psycopg.Error as exc:
            logger.warning("PostgreSQL execution error (%s): %s", type(exc).__name__, exc)
            raise DatabaseUnavailableError(f"Database unavailable: {exc}") from exc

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
            logger.warning("PostgreSQL readiness failed (%s)", type(exc).__name__)
            return {"status": "unavailable", "database": f"unreachable: {exc}"}
