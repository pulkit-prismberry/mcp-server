"""Unit tests for the 6 canonical MCP tools executing directly against PostgreSQL."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import BOB_CONTEXT, CHARLIE_CONTEXT
from db.connection import DatabaseManager
from tests.mock_db import CHARLIE_TICKET_ID, build_mock_db
from tools.tickets import (
    create_ticket,
    get_ticket_details,
    search_tickets,
    update_ticket_status,
)
from utils.auth import generate_jwt, make_auth_context


class TestGetTicketDetails(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_get_existing_ticket(self):
        result = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["data"]["id"], CHARLIE_TICKET_ID)

    async def test_ticket_not_found(self):
        result = await get_ticket_details("99999999-9999-9999-9999-999999999999", ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertIsNone(result["data"])
        self.assertEqual(result["error"]["code"], "NOT_FOUND")

    async def test_validation_error_zero(self):
        result = await get_ticket_details(0, ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")

    async def test_validation_error_negative(self):
        result = await get_ticket_details(-5, ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


class TestSearchTickets(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_search_all_default(self):
        result = await search_tickets(ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertIsInstance(result["data"], list)

    async def test_search_by_query_matching(self):
        result = await search_tickets(query="subscription", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)

    async def test_search_by_query_non_matching(self):
        result = await search_tickets(query="nonexistent_xyz_phrase", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertEqual(len(result["data"]), 0)

    async def test_search_by_status_and_category(self):
        result = await search_tickets(status="open", category="billing", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)
        for ticket in result["data"]:
            self.assertEqual(ticket["status"].lower(), "open")
            self.assertEqual(ticket["category"].lower(), "billing")


class TestCreateAndModifyTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_create_ticket_success(self):
        result = await create_ticket(
            title="Cannot connect to API",
            description="API endpoint returning 504 gateway timeout.",
            category="technical",
            priority="urgent",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            ctx=self.ctx,
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["category"], "technical")
        self.assertEqual(result["data"]["priority"], "urgent")

        missing_cust = await create_ticket(
            title="Missing customer id",
            description="Staff caller must provide a valid customer UUID.",
            category="technical",
            ctx=self.ctx,
        )
        self.assertFalse(missing_cust["success"])
        self.assertEqual(missing_cust["error"]["code"], "VALIDATION_ERROR")

    async def test_update_status_success(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        result = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["status"], "in_progress")

    async def test_update_status_invalid_status(self):
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            result = await update_ticket_status(CHARLIE_TICKET_ID, "flying_in_space", ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


if __name__ == "__main__":
    unittest.main()
