"""Comprehensive contract regression tests for Direct PostgreSQL MCP & Backend Refunds."""
import json
import unittest
from unittest.mock import MagicMock, patch

import httpx

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
)
from db.connection import DatabaseManager
from tests.mock_db import (
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    ORG_B_CUSTOMER_ID,
    OTHER_ORG_A_TICKET_ID,
    build_mock_db,
)
from tools.tickets import (
    add_internal_note,
    check_health,
    create_ticket,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestContractV23Identities(unittest.TestCase):
    def test_deterministic_identities(self):
        self.assertEqual(CHARLIE_CONTEXT["user_id"], "ccccccc1-1111-1111-1111-111111111111")
        self.assertEqual(CHARLIE_CONTEXT["customer_id"], "ccccccc2-2222-2222-2222-222222222222")
        self.assertIsNone(ALICE_CONTEXT["customer_id"])
        self.assertIsNone(BOB_CONTEXT["customer_id"])
        self.assertIsNone(DAVE_CONTEXT["customer_id"])


class TestContractV23HealthProbe(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_health_probe(self):
        health = await check_health()
        self.assertEqual(health["status"], "available")
        self.assertEqual(health["database"], "connected")
        self.assertEqual(health["version"], "4.1.0")


class TestContractV23Tool1GetTicketDetails(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_charlie_views_own_ticket(self):
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

    async def test_charlie_cannot_view_other_ticket(self):
        res = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=self.charlie_ctx)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_dave_cannot_view_org_a_ticket(self):
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.dave_ctx)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_bob_views_any_org_a_ticket(self):
        res1 = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        res2 = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(res1.get("success"))
        self.assertTrue(res2.get("success"))


class TestContractV23Tool2SearchTickets(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_substring_search_matching(self):
        res = await search_tickets(query="renewal", ctx=self.bob_ctx)
        self.assertTrue(res.get("success"))
        self.assertGreaterEqual(len(res["data"]["items"]), 1)

    async def test_charlie_searches_strictly_own_tickets(self):
        res = await search_tickets(query="authentication", ctx=self.charlie_ctx)
        self.assertTrue(res.get("success"))
        self.assertEqual(len(res["data"]["items"]), 0)


class TestContractV23Tool3CreateTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_customer_creation_auto_binds_customer_id(self):
        res = await create_ticket(
            title="Customer Mobile Bug",
            description="App crashes on checkout screen.",
            category="technical",
            customer_id="malicious_spoofed_id",
            ctx=self.charlie_ctx,
        )
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])
        self.assertEqual(res["data"]["status"], "open")

    async def test_staff_creation_with_valid_customer(self):
        res = await create_ticket(
            title="Manual Staff Ticket",
            description="Created by Bob on behalf of Charlie.",
            category="billing",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            ctx=self.bob_ctx,
        )
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

    async def test_staff_creation_with_cross_tenant_customer_fails(self):
        res = await create_ticket(
            title="Invalid Cross-Tenant Ticket",
            description="Attempt to assign Org B customer.",
            category="billing",
            customer_id=ORG_B_CUSTOMER_ID,
            ctx=self.bob_ctx,
        )
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "NOT_FOUND")


class TestContractV23Tool4UpdateTicketStatus(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_staff_follows_valid_lifecycle_with_resolution(self):
        res1 = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.bob_ctx)
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["status"], "in_progress")

        res2 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "resolved",
            resolution="Root cause fixed and verified.",
            ctx=self.bob_ctx,
        )
        self.assertTrue(res2.get("success"))
        self.assertEqual(res2["data"]["status"], "resolved")
        self.assertEqual(res2["data"]["resolution"], "Root cause fixed and verified.")

    async def test_invalid_lifecycle_transition_returns_conflict(self):
        self.state.tickets[OTHER_ORG_A_TICKET_ID]["status"] = "closed"
        res = await update_ticket_status(OTHER_ORG_A_TICKET_ID, "resolved", ctx=self.bob_ctx)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "CONFLICT")

    async def test_customer_can_only_close_resolved_ticket(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "resolved"
        res = await update_ticket_status(CHARLIE_TICKET_ID, "closed", ctx=self.charlie_ctx)
        self.assertTrue(res.get("success"))
        self.assertEqual(res["data"]["status"], "closed")

    async def test_customer_cannot_move_closed_ticket(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "closed"
        res = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.charlie_ctx)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "FORBIDDEN")


class TestContractV23Tool5AddInternalNote(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_customer_forbidden(self):
        res = await add_internal_note(CHARLIE_TICKET_ID, "Customer note attempt", ctx=self.charlie_ctx)
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "FORBIDDEN")

    async def test_staff_note_output_shape(self):
        res = await add_internal_note(CHARLIE_TICKET_ID, "Staff investigation note.", ctx=self.bob_ctx)
        self.assertTrue(res.get("success"))
        data = res["data"]
        self.assertIn("id", data)
        self.assertIn("ticket_id", data)
        self.assertIn("org_id", data)
        self.assertIn("author_id", data)
        self.assertEqual(data["note"], "Staff investigation note.")
        self.assertIn("created_at", data)


class TestContractV23Tool6IssueRefund(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_customer_forbidden_on_refund(self):
        res = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Customer request",
            idempotency_key="idemp_charlie_refund",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "FORBIDDEN")

    async def test_high_value_refund_without_token_requires_approval(self):
        res = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="250.00",
            reason="Overcharge on subscription",
            idempotency_key="idemp_alice_no_tok",
            approval_token=None,
            ctx=self.alice_ctx,
        )
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "REQUIRES_APPROVAL")

    async def test_high_value_refund_with_valid_token_and_backend_error_forwarding(self):
        consumed_tokens: set[str] = set()

        def backend_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body["amount"] == "999.00":
                return httpx.Response(
                    400,
                    json={"detail": {"code": "EXCEEDS_BALANCE", "message": "Exceeds remaining balance"}},
                )
            tok = body.get("approval_token")
            if tok in consumed_tokens:
                return httpx.Response(403, json={"detail": "Approval token has already been consumed."})
            if tok:
                consumed_tokens.add(tok)
            return httpx.Response(
                200,
                json={
                    "invoice_id": CHARLIE_INVOICE_ID,
                    "amount": body["amount"],
                    "status": "partially_refunded",
                    "refunded_amount": body["amount"],
                    "remaining_balance": "350.00",
                    "idempotency_key": body["idempotency_key"],
                },
            )

        real_async_client = httpx.AsyncClient
        mock_billing_settings = MagicMock(
            BACKEND_URL="http://backend.local",
            INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY,
            INTERNAL_SERVICE_ID="mcp-service",
            BACKEND_TIMEOUT=5.0,
        )
        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(backend_handler), **kw),
        ):
            res1 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount=150.00,
                reason="Customer overcharge",
                idempotency_key="idemp_single_use_first",
                approval_token="backend-token-1",
                ctx=self.bob_ctx,
            )
            self.assertTrue(res1.get("success"), res1)
            self.assertEqual(res1["data"]["status"], "partially_refunded")
            self.assertEqual(res1["data"]["refunded_amount"], "150.00")

            res2 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount=150.00,
                reason="Attempting reuse of consumed token",
                idempotency_key="idemp_single_use_second",
                approval_token="backend-token-1",
                ctx=self.bob_ctx,
            )
            self.assertFalse(res2.get("success"))
            self.assertEqual(res2["error"]["code"], "FORBIDDEN")
            self.assertIn("consumed", res2["error"]["message"])

            res3 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="999.00",
                reason="Too large",
                idempotency_key="idemp_too_large",
                approval_token="backend-token-999",
                ctx=self.alice_ctx,
            )
            self.assertFalse(res3.get("success"))
            self.assertEqual(res3["error"]["code"], "EXCEEDS_BALANCE")


if __name__ == "__main__":
    unittest.main()
