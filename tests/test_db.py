"""Unit tests for direct PostgreSQL connection pooling, SSL/DSN handling, and HTTP server startup."""
import asyncio
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from psycopg_pool import PoolTimeout

from config import settings
from db.connection import DatabaseManager, DatabaseUnavailableError, build_conninfo
from db.ticket_repository import TicketRepository
from tests.mock_db import (
    CHARLIE_TICKET_ID,
    build_mock_db,
)
from data.mock_identities import BOB_CONTEXT, CHARLIE_CONTEXT


def _reset_db_manager() -> None:
    DatabaseManager.set_connection_factory(None)
    DatabaseManager._pool = None
    DatabaseManager._pool_loop = None
    DatabaseManager._pool_conninfo = None
    DatabaseManager._pool_lock = None
    DatabaseManager._pool_lock_loop = None


class _FakeAsyncPool:
    def __init__(self, conn_factory, *, fail_open_exc=None, fail_conn_exc=None) -> None:
        self._conn_factory = conn_factory
        self._fail_open_exc = fail_open_exc
        self._fail_conn_exc = fail_conn_exc
        self.closed = False
        self.open_calls: list[dict[str, object]] = []
        self.close_calls = 0

    async def open(self, wait: bool = False, timeout: float = 30.0) -> None:
        self.open_calls.append({"wait": wait, "timeout": timeout})
        if self._fail_open_exc is not None:
            raise self._fail_open_exc

    async def close(self) -> None:
        self.closed = True
        self.close_calls += 1

    def connection(self):
        fail_exc = self._fail_conn_exc
        factory = self._conn_factory

        class _Ctx:
            async def __aenter__(self):
                if fail_exc is not None:
                    raise fail_exc
                return factory()

            async def __aexit__(self, exc_type, exc, tb):
                return None

        return _Ctx()


class TestDatabaseConnection(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        _reset_db_manager()

    def test_pool_defaults_follow_contracts_v4_1(self):
        self.assertEqual(settings.DB_POOL_MIN_SIZE, 1)
        self.assertEqual(settings.DB_POOL_SIZE, 5)

    def test_no_direct_sql_refund_method_exists_on_repository(self):
        self.assertFalse(hasattr(TicketRepository, "issue_refund"))

    def test_build_conninfo_normalizes_driver_prefix_and_ssl_params(self):
        neon_url = "postgresql://neondb_owner:secret@host.neon.tech/neondb?sslmode=require&channel_binding=require"
        self.assertEqual(build_conninfo(neon_url), neon_url)

        asyncpg_url = "postgresql+asyncpg://postgres:pw@db.example.com:5432/support_ai_db"
        rebuilt = build_conninfo(asyncpg_url, ssl_mode="verify-full", ssl_root_cert="./global-bundle.pem")
        self.assertTrue(rebuilt.startswith("postgresql://postgres:pw@db.example.com:5432/support_ai_db"))
        self.assertIn("sslmode=verify-full", rebuilt)
        self.assertIn("sslrootcert=", rebuilt)
        self.assertIn("global-bundle.pem", rebuilt)

    def test_build_conninfo_raises_service_unavailable_when_missing(self):
        with self.assertRaises(DatabaseUnavailableError) as ctx:
            build_conninfo("")
        self.assertEqual(ctx.exception.code, "SERVICE_UNAVAILABLE")

    def test_build_conninfo_resolves_relative_cert_from_base_dir(self):
        with patch("db.connection.BASE_DIR", Path("/tmp")), patch.object(Path, "exists", side_effect=[False, True]):
            url = build_conninfo("postgresql://u:p@host:5432/db?sslmode=verify-full&sslrootcert=./global-bundle.pem")
        self.assertIn("sslrootcert=%2Ftmp%2Fglobal-bundle.pem", url)

    async def test_readiness_and_rls_session_setup(self):
        factory, state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

        ready = await DatabaseManager.check_readiness()
        self.assertEqual(ready, {"status": "ready", "database": "connected"})

        res = await TicketRepository.get_ticket(
            CHARLIE_TICKET_ID,
            org_id=CHARLIE_CONTEXT["org_id"],
            customer_id=CHARLIE_CONTEXT["customer_id"],
            is_staff_read=False,
        )
        self.assertTrue(res["success"])
        self.assertIn(CHARLIE_CONTEXT["org_id"], state.rls_org_history)

    async def test_unreachable_database_returns_service_unavailable(self):
        def failing_factory():
            raise DatabaseUnavailableError("Database connection failed: Connection refused")

        DatabaseManager.set_connection_factory(failing_factory)
        res = await TicketRepository.get_ticket(
            CHARLIE_TICKET_ID,
            org_id=BOB_CONTEXT["org_id"],
            customer_id=None,
            is_staff_read=True,
        )
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "SERVICE_UNAVAILABLE")

        ready = await DatabaseManager.check_readiness()
        self.assertEqual(ready["status"], "unavailable")

    async def test_pool_reuses_single_instance_and_closes_cleanly(self):
        factory, state = build_mock_db()
        fake_pool = _FakeAsyncPool(factory)
        fake_settings = SimpleNamespace(
            DATABASE_URL="postgresql://app_user:pw@localhost:5432/support_ai_db?sslmode=require",
            DB_SSL_MODE="",
            DB_SSL_ROOT_CERT="",
            DB_CONNECT_TIMEOUT=10.0,
            DB_POOL_MIN_SIZE=1,
            DB_POOL_SIZE=5,
        )

        with patch("db.connection.settings", fake_settings), patch(
            "db.connection.AsyncConnectionPool",
            return_value=fake_pool,
        ) as pool_cls:
            await DatabaseManager.initialize_pool(wait=False)
            async with DatabaseManager.session(org_id=CHARLIE_CONTEXT["org_id"]) as cur:
                await cur.execute("SELECT 1 AS ok")
            async with DatabaseManager.session(org_id=BOB_CONTEXT["org_id"]) as cur:
                await cur.execute("SELECT 1 AS ok")

            self.assertEqual(pool_cls.call_count, 1)
            _, kwargs = pool_cls.call_args
            self.assertEqual(kwargs["min_size"], 1)
            self.assertEqual(kwargs["max_size"], 5)
            self.assertEqual(fake_pool.open_calls, [{"wait": False, "timeout": 10.0}])
            self.assertEqual(
                state.rls_org_history,
                [CHARLIE_CONTEXT["org_id"], BOB_CONTEXT["org_id"]],
            )

            await DatabaseManager.close_pool()
            self.assertEqual(fake_pool.close_calls, 1)
            self.assertIsNone(DatabaseManager._pool)

    async def test_pool_timeout_maps_to_service_unavailable(self):
        factory, _ = build_mock_db()
        fake_pool = _FakeAsyncPool(factory, fail_conn_exc=PoolTimeout("Pool exhausted"))
        fake_settings = SimpleNamespace(
            DATABASE_URL="postgresql://app_user:pw@localhost:5432/support_ai_db",
            DB_SSL_MODE="",
            DB_SSL_ROOT_CERT="",
            DB_CONNECT_TIMEOUT=5.0,
            DB_POOL_MIN_SIZE=1,
            DB_POOL_SIZE=5,
        )

        with patch("db.connection.settings", fake_settings), patch(
            "db.connection.AsyncConnectionPool",
            return_value=fake_pool,
        ):
            with self.assertRaises(DatabaseUnavailableError) as ctx:
                async with DatabaseManager.session(org_id=CHARLIE_CONTEXT["org_id"]):
                    pass
            self.assertEqual(ctx.exception.code, "SERVICE_UNAVAILABLE")

    async def test_initialize_pool_failure_closes_and_raises(self):
        factory, _ = build_mock_db()
        fake_pool = _FakeAsyncPool(factory, fail_open_exc=PoolTimeout("Connect timeout"))
        fake_settings = SimpleNamespace(
            DATABASE_URL="postgresql://app_user:pw@localhost:5432/support_ai_db",
            DB_SSL_MODE="",
            DB_SSL_ROOT_CERT="",
            DB_CONNECT_TIMEOUT=2.0,
            DB_POOL_MIN_SIZE=1,
            DB_POOL_SIZE=5,
        )

        with patch("db.connection.settings", fake_settings), patch(
            "db.connection.AsyncConnectionPool",
            return_value=fake_pool,
        ):
            with self.assertRaises(DatabaseUnavailableError) as ctx:
                await DatabaseManager.initialize_pool(wait=True)
            self.assertEqual(ctx.exception.code, "SERVICE_UNAVAILABLE")
            self.assertEqual(fake_pool.close_calls, 1)
            self.assertIsNone(DatabaseManager._pool)

    def test_pool_safe_across_multiple_event_loops(self):
        factory, state = build_mock_db()
        fake_settings = SimpleNamespace(
            DATABASE_URL="postgresql://app_user:pw@localhost:5432/support_ai_db",
            DB_SSL_MODE="",
            DB_SSL_ROOT_CERT="",
            DB_CONNECT_TIMEOUT=5.0,
            DB_POOL_MIN_SIZE=1,
            DB_POOL_SIZE=5,
        )

        async def run_once():
            async with DatabaseManager.session(org_id=CHARLIE_CONTEXT["org_id"]) as cur:
                await cur.execute("SELECT 1 AS ok")

        with patch("db.connection.settings", fake_settings), patch(
            "db.connection.AsyncConnectionPool",
            side_effect=lambda *args, **kwargs: _FakeAsyncPool(factory),
        ) as pool_cls:
            asyncio.run(run_once())
            asyncio.run(run_once())
            self.assertEqual(pool_cls.call_count, 2)
            self.assertEqual(len(state.rls_org_history), 2)

    async def test_server_serve_prewarms_and_closes_pool(self):
        import server

        events: list[str] = []
        runtime_server = server.create_mcp_server(host="0.0.0.0", port=8001)
        self.assertEqual(runtime_server.settings.host, "0.0.0.0")
        self.assertEqual(runtime_server.settings.port, 8001)
        self.assertTrue(runtime_server.settings.transport_security.enable_dns_rebinding_protection)
        self.assertIn("0.0.0.0:*", runtime_server.settings.transport_security.allowed_hosts)
        self.assertIn("localhost:*", runtime_server.settings.transport_security.allowed_hosts)

        async def fake_init(*, wait: bool = False):
            events.append(f"init:{wait}")

        async def fake_run_stdio():
            events.append("stdio")

        async def fake_close():
            events.append("close")

        with patch.object(server.DatabaseManager, "is_configured", return_value=True), patch.object(
            server.DatabaseManager, "initialize_pool", side_effect=fake_init
        ), patch.object(
            server.DatabaseManager, "close_pool", side_effect=fake_close
        ), patch.object(
            runtime_server, "run_stdio_async", side_effect=fake_run_stdio
        ):
            await server._serve(runtime_server, "stdio")

        self.assertEqual(events, ["init:False", "stdio", "close"])


if __name__ == "__main__":
    unittest.main()
