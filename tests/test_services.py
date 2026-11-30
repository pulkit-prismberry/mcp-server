"""Unit tests for async REST TicketService backed by httpx.MockTransport."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import BOB_CONTEXT
from services.backend_client import BackendHttpClient
from services.ticket_service import TicketService
from tests.mock_backend import CHARLIE_TICKET_ID, build_mock_transport
from utils.auth import generate_jwt


class TestTicketService(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        transport, _ = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_get_existing(self):
        res = await TicketService.get_ticket(CHARLIE_TICKET_ID, session_token=self.bob_token)
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["id"], CHARLIE_TICKET_ID)

    async def test_get_nonexistent(self):
        res = await TicketService.get_ticket("99999999-9999-9999-9999-999999999999", session_token=self.bob_token)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_search_tickets_with_category(self):
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", AUTH_ME_URL="", AUTH_VERIFY_URL="", REQUIRE_AUTH_CONTEXT=True)):
            res = await TicketService.search_tickets(category="billing", session_token=self.bob_token)
        self.assertTrue(res.get("success"))
        self.assertGreaterEqual(len(res["data"]), 1)
        self.assertEqual(res["data"][0]["category"], "billing")


if __name__ == "__main__":
    unittest.main()
