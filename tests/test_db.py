"""Unit tests for direct PostgreSQL connection management, SSL/DSN handling, and repository SQL."""
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from db.connection import DatabaseManager, DatabaseUnavailableError, build_conninfo
from db.ticket_repository import TicketRepository
from tests.mock_db import (
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    build_mock_db,
)
from data.mock_identities import ALICE_CONTEXT, BOB_CONTEXT, CHARLIE_CONTEXT
from utils.auth import generate_approval_hmac


class TestDatabaseConnection(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    def test_build_conninfo_normalizes_driver_prefix_and_ssl_params(self):
        neon_url = "postgresql://neondb_owner:secret@host.neon.tech/neondb?sslmode=require&channel_binding=require"
        self.assertEqual(build_conninfo(neon_url), neon_url)

        asyncpg_url = "postgresql+asyncpg://postgres:pw@db.example.com:5432/support_ai_db"
        rebuilt = build_conninfo(asyncpg_url, ssl_mode="verify-full", ssl_root_cert="./global-bundle.pem")
        self.assertTrue(rebuilt.startswith("postgresql://postgres:pw@db.example.com:5432/support_ai_db"))
        self.assertIn("sslmode=verify-full", rebuilt)
        self.assertIn("sslrootcert=.%2Fglobal-bundle.pem", rebuilt)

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

    async def test_refund_audit_replay_survives_across_connections(self):
        factory, state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

        token = generate_approval_hmac(
            CHARLIE_INVOICE_ID,
            150.00,
            ALICE_CONTEXT["org_id"],
            ALICE_CONTEXT["user_id"],
        )
        from decimal import Decimal

        first = await TicketRepository.issue_refund(
            CHARLIE_INVOICE_ID,
            amount=Decimal("150.00"),
            reason="Direct SQL refund test",
            idempotency_key="idemp-direct-db-1",
            approval_token=token,
            org_id=ALICE_CONTEXT["org_id"],
            actor_id=ALICE_CONTEXT["user_id"],
        )
        self.assertTrue(first["success"], first)
        self.assertEqual(len(state.audit_logs), 1)
        self.assertEqual(state.audit_logs[0]["action"], "refund.issue")

        # Attempting reuse with a different idempotency_key is blocked by durable audit_logs check
        replay = await TicketRepository.issue_refund(
            CHARLIE_INVOICE_ID,
            amount=Decimal("150.00"),
            reason="Token replay attempt",
            idempotency_key="idemp-direct-db-2",
            approval_token=token,
            org_id=ALICE_CONTEXT["org_id"],
            actor_id=ALICE_CONTEXT["user_id"],
        )
        self.assertFalse(replay["success"])
        self.assertEqual(replay["error"]["code"], "FORBIDDEN")


if __name__ == "__main__":
    unittest.main()
