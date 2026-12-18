"""Unit tests for direct PostgreSQL TicketService with v4.1 fail-closed service auth."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import BOB_CONTEXT
from db.connection import DatabaseManager
from services.ticket_service import TicketService
from tests.mock_db import CHARLIE_TICKET_ID, build_mock_db

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


class TestTicketService(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_get_existing(self):
        res = await TicketService.get_ticket(
            CHARLIE_TICKET_ID,
            user_context=BOB_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["id"], CHARLIE_TICKET_ID)

    async def test_get_nonexistent(self):
        res = await TicketService.get_ticket(
            "99999999-9999-9999-9999-999999999999",
            user_context=BOB_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_search_tickets_with_category(self):
        res = await TicketService.search_tickets(
            category="billing",
            user_context=BOB_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertTrue(res.get("success"))
        items = res["data"]["items"]
        self.assertGreaterEqual(len(items), 1)
        self.assertEqual(items[0]["category"], "billing")

    async def test_fail_closed_service_key_required(self):
        res_missing = await TicketService.get_ticket(
            CHARLIE_TICKET_ID,
            user_context=BOB_CONTEXT,
        )
        self.assertFalse(res_missing["success"])
        self.assertEqual(res_missing["error"]["code"], "UNAUTHORIZED")

        res_wrong = await TicketService.get_ticket(
            CHARLIE_TICKET_ID,
            user_context=BOB_CONTEXT,
            internal_service_key="wrong-key",
        )
        self.assertFalse(res_wrong["success"])
        self.assertEqual(res_wrong["error"]["code"], "FORBIDDEN")


if __name__ == "__main__":
    unittest.main()
