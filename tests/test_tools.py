"""Unit tests for the 6 canonical MCP tools delegating via REST (httpx.MockTransport)."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import BOB_CONTEXT
from services.backend_client import BackendHttpClient
from tests.mock_backend import CHARLIE_TICKET_ID, build_mock_transport
from tools.tickets import (
    create_ticket,
    get_ticket_details,
    search_tickets,
    update_ticket_status,
)
from utils.auth import generate_jwt


class TestGetTicketDetails(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        transport, _ = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_get_existing_ticket(self):
        result = await get_ticket_details(CHARLIE_TICKET_ID, session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["data"]["id"], CHARLIE_TICKET_ID)

    async def test_ticket_not_found(self):
        result = await get_ticket_details("99999999-9999-9999-9999-999999999999", session_token=self.bob_token)
        self.assertFalse(result["success"])
        self.assertIsNone(result["data"])
        self.assertEqual(result["error"]["code"], "NOT_FOUND")

    async def test_validation_error_zero(self):
        result = await get_ticket_details(0, session_token=self.bob_token)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")

    async def test_validation_error_negative(self):
        result = await get_ticket_details(-5, session_token=self.bob_token)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


class TestSearchTickets(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        transport, _ = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_search_all_default(self):
        result = await search_tickets(session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertIsInstance(result["data"], list)

    async def test_search_by_query_matching(self):
        result = await search_tickets(query="subscription", session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)

    async def test_search_by_query_non_matching(self):
        result = await search_tickets(query="nonexistent_xyz_phrase", session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertEqual(len(result["data"]), 0)

    async def test_search_by_status_and_category(self):
        result = await search_tickets(status="open", category="billing", session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)
        for ticket in result["data"]:
            self.assertEqual(ticket["status"].lower(), "open")
            self.assertEqual(ticket["category"].lower(), "billing")


class TestCreateAndModifyTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        transport, self.state = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_create_ticket_success(self):
        result = await create_ticket(
            title="Cannot connect to API",
            description="API endpoint returning 504 gateway timeout.",
            category="technical",
            priority="urgent",
            session_token=self.bob_token,
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["category"], "technical")
        self.assertEqual(result["data"]["priority"], "urgent")

    async def test_update_status_success(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        result = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", session_token=self.bob_token)
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["status"], "in_progress")

    async def test_update_status_invalid_status(self):
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", AUTH_ME_URL="", AUTH_VERIFY_URL="", REQUIRE_AUTH_CONTEXT=True)):
            result = await update_ticket_status(CHARLIE_TICKET_ID, "flying_in_space", session_token=self.bob_token)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


if __name__ == "__main__":
    unittest.main()
