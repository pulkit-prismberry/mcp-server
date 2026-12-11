"""Comprehensive unit test suite for Contract v2.3 / v3.1 (Direct PostgreSQL MCP)."""
import unittest
from unittest.mock import MagicMock, patch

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
from utils.auth import (
    decode_raw_jwt_claims,
    generate_approval_token,
    generate_jwt,
    make_auth_context,
    update_live_user_role,
    verify_jwt,
)


class TestContractV23IdentitiesAndJWT(unittest.TestCase):
    def test_deterministic_identities(self):
        self.assertEqual(CHARLIE_CONTEXT["user_id"], "ccccccc1-1111-1111-1111-111111111111")
        self.assertEqual(CHARLIE_CONTEXT["customer_id"], "ccccccc2-2222-2222-2222-222222222222")
        self.assertIsNone(ALICE_CONTEXT["customer_id"])
        self.assertIsNone(BOB_CONTEXT["customer_id"])
        self.assertIsNone(DAVE_CONTEXT["customer_id"])

    def test_jwt_claims_and_pinned_hs256(self):
        token = generate_jwt(CHARLIE_CONTEXT)
        verified = verify_jwt(token)
        self.assertEqual(verified["user_id"], CHARLIE_CONTEXT["user_id"])
        self.assertEqual(verified["customer_id"], CHARLIE_CONTEXT["customer_id"])
        self.assertEqual(verified["org_id"], CHARLIE_CONTEXT["org_id"])
        self.assertEqual(verified["role"], "End_Customer")

    def test_lean_token_claims_structure(self):
        """Verify token is lean: role, org_id, and permissions are NOT baked into JWT (Section 2.B)."""
        token = generate_jwt(ALICE_CONTEXT, lean=True)
        raw_claims = decode_raw_jwt_claims(token)
        self.assertEqual(raw_claims["sub"], ALICE_CONTEXT["user_id"])
        self.assertEqual(raw_claims["user_id"], ALICE_CONTEXT["user_id"])
        self.assertIn("exp", raw_claims)
        self.assertEqual(raw_claims["iss"], "support-ai-backend")
        self.assertEqual(raw_claims["aud"], "support-ai-services")
        self.assertNotIn("role", raw_claims)
        self.assertNotIn("org_id", raw_claims)
        self.assertNotIn("permissions", raw_claims)

    def test_dynamic_live_resolution_and_instant_revocation(self):
        """Verify dynamic resolution and instant permission revocation (Section 2.B & 2.D)."""
        alice_uuid = ALICE_CONTEXT["user_id"]
        token = generate_jwt(ALICE_CONTEXT, lean=True)

        verified = verify_jwt(token)
        self.assertEqual(verified["role"], "Org_Admin")
        self.assertIn("*", verified["permissions"])

        try:
            update_live_user_role(alice_uuid, new_role="Auditor", new_permissions=["tickets:read"])
            updated_verified = verify_jwt(token)
            self.assertEqual(updated_verified["role"], "Auditor")
            self.assertEqual(updated_verified["permissions"], ["tickets:read"])
        finally:
            update_live_user_role(alice_uuid, new_role="Org_Admin", new_permissions=["*"])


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
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.dave_tok = generate_jwt(DAVE_CONTEXT, lean=True)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)
        self.dave_ctx = make_auth_context(self.dave_tok)

    def tearDown(self) -> None:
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
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_substring_search_matching(self):
        res = await search_tickets(query="renewal", ctx=self.bob_ctx)
        self.assertTrue(res.get("success"))
        self.assertGreaterEqual(len(res["data"]), 1)

    async def test_charlie_searches_strictly_own_tickets(self):
        res = await search_tickets(query="authentication", ctx=self.charlie_ctx)
        self.assertTrue(res.get("success"))
        self.assertEqual(len(res["data"]), 0)


class TestContractV23Tool3CreateTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)

    def tearDown(self) -> None:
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
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_staff_follows_valid_lifecycle(self):
        res1 = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.bob_ctx)
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["status"], "in_progress")

        res2 = await update_ticket_status(CHARLIE_TICKET_ID, "resolved", ctx=self.bob_ctx)
        self.assertTrue(res2.get("success"))
        self.assertEqual(res2["data"]["status"], "resolved")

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
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)

    def tearDown(self) -> None:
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
        self.alice_tok = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.alice_ctx = make_auth_context(self.alice_tok)
        self.bob_ctx = make_auth_context(self.bob_tok)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_customer_forbidden_on_refund(self):
        res = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Customer request",
            idempotency_key="idemp_charlie_refund",
            ctx=make_auth_context(generate_jwt(CHARLIE_CONTEXT, lean=True)),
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

    async def test_high_value_refund_with_valid_token_and_single_use(self):
        amount = 150.00
        org_id = ALICE_CONTEXT["org_id"]
        token = generate_approval_token(CHARLIE_INVOICE_ID, amount, org_id, approver_id=ALICE_CONTEXT["user_id"])

        res1 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount=amount,
            reason="Customer overcharge",
            idempotency_key="idemp_single_use_first",
            approval_token=token,
            ctx=self.alice_ctx,
        )
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["status"], "partially_refunded")
        self.assertEqual(res1["data"]["refunded_amount"], "150.00")

        res2 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount=amount,
            reason="Attempting reuse of consumed token",
            idempotency_key="idemp_single_use_second",
            approval_token=token,
            ctx=self.alice_ctx,
        )
        self.assertFalse(res2.get("success"))
        self.assertEqual(res2["error"]["code"], "FORBIDDEN")
        self.assertIn("consumed", res2["error"]["message"])

    async def test_refund_exceeding_balance_returns_bad_request(self):
        token = generate_approval_token(
            CHARLIE_INVOICE_ID,
            999.00,
            ALICE_CONTEXT["org_id"],
            approver_id=ALICE_CONTEXT["user_id"],
        )
        res = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="999.00",
            reason="Too large",
            idempotency_key="idemp_too_large",
            approval_token=token,
            ctx=self.alice_ctx,
        )
        self.assertFalse(res.get("success"))
        self.assertEqual(res["error"]["code"], "BAD_REQUEST")


if __name__ == "__main__":
    unittest.main()
