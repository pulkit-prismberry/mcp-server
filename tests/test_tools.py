"""Unit tests for the 6 canonical MCP tools executing directly against PostgreSQL."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import ALICE_CONTEXT, BOB_CONTEXT, CHARLIE_CONTEXT, DAVE_CONTEXT
from db.connection import DatabaseManager
from tests.mock_db import CHARLIE_TICKET_ID, OTHER_ORG_A_TICKET_ID, build_mock_db
from tools.tickets import (
    add_internal_note,
    add_ticket_message,
    create_ticket,
    get_internal_notes,
    get_ticket_details,
    search_tickets,
    update_ticket_status,
)
from utils.auth import _REQUEST_IDEMPOTENCY_KEY, generate_jwt, make_auth_context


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


class TestContractV41ToolsAndIdempotency(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_get_internal_notes_rbac_and_chronological_order(self):
        denied = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")

        cross_org = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.dave_ctx)
        self.assertFalse(cross_org["success"])
        self.assertEqual(cross_org["error"]["code"], "NOT_FOUND")

        n1 = await add_internal_note(CHARLIE_TICKET_ID, "First staff note", ctx=self.bob_ctx)
        n2 = await add_internal_note(CHARLIE_TICKET_ID, "Second staff note", ctx=self.alice_ctx)
        self.assertTrue(n1["success"] and n2["success"])

        notes_res = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(notes_res["success"])
        self.assertEqual([n["note"] for n in notes_res["data"]], ["First staff note", "Second staff note"])

    async def test_add_ticket_message_rbac_and_ticket_details_messages(self):
        # End_Customer posts own message -> defaults to customer & sets sender_id=user_id
        c_msg = await add_ticket_message(CHARLIE_TICKET_ID, "Customer follow-up", ctx=self.charlie_ctx)
        self.assertTrue(c_msg["success"], c_msg)
        self.assertEqual(c_msg["data"]["sender_type"], "customer")
        self.assertEqual(c_msg["data"]["sender_id"], CHARLIE_CONTEXT["user_id"])
        self.assertIsNone(self.state.tickets[CHARLIE_TICKET_ID]["first_response_at"])

        # End_Customer cannot spoof support_agent/ai_agent/system sender_type
        spoof_sender = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Spoofed staff msg",
            sender_type="support_agent",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(spoof_sender["success"])
        self.assertEqual(spoof_sender["error"]["code"], "FORBIDDEN")

        # End_Customer cannot post to another Org A customer's ticket
        other_ticket = await add_ticket_message(OTHER_ORG_A_TICKET_ID, "Snooping", ctx=self.charlie_ctx)
        self.assertFalse(other_ticket["success"])
        self.assertEqual(other_ticket["error"]["code"], "NOT_FOUND")

        # Staff posting ai_agent -> sender_id=None and sets first_response_at
        ai_msg = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Automated AI triage reply",
            sender_type="ai_agent",
            ctx=self.bob_ctx,
        )
        self.assertTrue(ai_msg["success"], ai_msg)
        self.assertEqual(ai_msg["data"]["sender_type"], "ai_agent")
        self.assertIsNone(ai_msg["data"]["sender_id"])
        self.assertIsNotNone(self.state.tickets[CHARLIE_TICKET_ID]["first_response_at"])

        # Private note stays excluded from get_ticket_details public messages
        await add_internal_note(CHARLIE_TICKET_ID, "Private whisper", ctx=self.bob_ctx)
        details = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(details["success"], details)
        bodies = [m["body"] for m in details["data"]["messages"]]
        self.assertEqual(bodies, ["Customer follow-up", "Automated AI triage reply"])

    async def test_mutating_tools_operation_idempotency_replay(self):
        before_tickets = len(self.state.tickets)
        t1 = await create_ticket(
            title="Idempotent create",
            description="Testing duplicate delivery protection.",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="job-1:create-1",
            ctx=self.bob_ctx,
        )
        t2 = await create_ticket(
            title="Idempotent create",
            description="Testing duplicate delivery protection.",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="job-1:create-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(t1["success"] and t2["success"])
        self.assertEqual(t1["data"]["id"], t2["data"]["id"])
        self.assertEqual(len(self.state.tickets), before_tickets + 1)

        n1 = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Idempotent staff note",
            idempotency_key="job-1:note-1",
            ctx=self.bob_ctx,
        )
        n2 = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Idempotent staff note",
            idempotency_key="job-1:note-1",
            ctx=self.bob_ctx,
        )
        self.assertEqual(n1["data"]["id"], n2["data"]["id"])
        self.assertEqual(len(self.state.notes), 1)

        meta_ctx = make_auth_context(context=BOB_CONTEXT, idempotency_key="job-1:msg-meta")
        m1 = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Idempotent staff reply",
            sender_type="support_agent",
            ctx=meta_ctx,
        )
        m2 = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Idempotent staff reply",
            sender_type="support_agent",
            ctx=meta_ctx,
        )
        self.assertEqual(m1["data"]["id"], m2["data"]["id"])
        self.assertEqual(len(self.state.ticket_messages), 1)
        self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())

        # Replaying status transition does not fail with CONFLICT (in_progress -> in_progress)
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        s1 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            idempotency_key="job-1:status-1",
            ctx=self.bob_ctx,
        )
        s2 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            idempotency_key="job-1:status-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(s1["success"] and s2["success"])
        self.assertEqual(s1["data"]["status"], "in_progress")
        self.assertEqual(s2["data"]["status"], "in_progress")


if __name__ == "__main__":
    unittest.main()
