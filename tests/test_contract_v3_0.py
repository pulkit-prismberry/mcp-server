"""Comprehensive unit test suite for Team Contract v3.0/v3.1 (Direct PostgreSQL MCP)."""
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
    check_liveness,
    check_readiness,
    create_ticket,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import (
    decode_raw_jwt_claims,
    generate_approval_hmac,
    generate_jwt,
    has_permission,
    make_auth_context,
    resolve_auth_me,
    update_live_user_role,
    verify_jwt,
)


class TestContractV30IdentitiesAndAuth(unittest.TestCase):
    """Tests Section 1 & Section 2: Deterministic Identities, Lean Tokens, /api/v1/auth/me."""

    def test_deterministic_identities_and_metadata(self):
        self.assertEqual(ALICE_CONTEXT["user_id"], "aaaaaaa1-1111-1111-1111-111111111111")
        self.assertEqual(ALICE_CONTEXT["org_id"], "11111111-1111-1111-1111-111111111111")
        self.assertIsNone(ALICE_CONTEXT["customer_id"])
        self.assertEqual(ALICE_CONTEXT["role"], "Org_Admin")
        self.assertEqual(ALICE_CONTEXT["permissions"], ["*"])
        self.assertIn("admin_only", ALICE_CONTEXT["authorized_kb_tiers"])

        self.assertEqual(BOB_CONTEXT["user_id"], "bbbbbbb1-1111-1111-1111-111111111111")
        self.assertIsNone(BOB_CONTEXT["customer_id"])
        self.assertIn("ticket.read:org", BOB_CONTEXT["permissions"])
        self.assertIn("ticket.note:write", BOB_CONTEXT["permissions"])

        self.assertEqual(CHARLIE_CONTEXT["user_id"], "ccccccc1-1111-1111-1111-111111111111")
        self.assertEqual(CHARLIE_CONTEXT["customer_id"], "ccccccc2-2222-2222-2222-222222222222")
        self.assertIn("ticket.read:own", CHARLIE_CONTEXT["permissions"])
        self.assertEqual(CHARLIE_CONTEXT["authorized_kb_tiers"], ["public"])

        self.assertEqual(DAVE_CONTEXT["user_id"], "ddddddd2-2222-2222-2222-222222222222")
        self.assertEqual(DAVE_CONTEXT["org_id"], "22222222-2222-2222-2222-222222222222")

    def test_lean_jwt_claims_structure(self):
        """Verify token is lean: role, org_id, and permissions are NOT baked into JWT (Section 2.B)."""
        token = generate_jwt(ALICE_CONTEXT, lean=True)
        raw_claims = decode_raw_jwt_claims(token)
        self.assertEqual(raw_claims["sub"], ALICE_CONTEXT["user_id"])
        self.assertEqual(raw_claims["user_id"], ALICE_CONTEXT["user_id"])
        self.assertEqual(raw_claims["iss"], "support-ai-backend")
        self.assertEqual(raw_claims["aud"], "support-ai-services")
        self.assertIn("exp", raw_claims)
        self.assertIn("iat", raw_claims)
        self.assertNotIn("role", raw_claims)
        self.assertNotIn("org_id", raw_claims)
        self.assertNotIn("permissions", raw_claims)

    def test_dynamic_live_resolution_and_instant_revocation(self):
        """Verify dynamic resolution and zero-lag permission revocation (Section 2.B & 2.C)."""
        alice_uuid = ALICE_CONTEXT["user_id"]
        token = generate_jwt(ALICE_CONTEXT, lean=True)

        verified = verify_jwt(token)
        self.assertEqual(verified["role"], "Org_Admin")
        self.assertIn("*", verified["permissions"])

        try:
            update_live_user_role(alice_uuid, new_role="Auditor", new_permissions=["ticket.read:org"])
            updated_verified = verify_jwt(token)
            self.assertEqual(updated_verified["role"], "Auditor")
            self.assertEqual(updated_verified["permissions"], ["ticket.read:org"])
        finally:
            update_live_user_role(alice_uuid, new_role="Org_Admin", new_permissions=["*"])

    def test_auth_me_endpoint_resolution(self):
        """Verify GET /api/v1/auth/me resolution schema and disabled user handling (Contract v3.1 Section 2.C)."""
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            status_code, me_data = resolve_auth_me("alice")
        self.assertEqual(status_code, 200)
        self.assertEqual(me_data["id"], ALICE_CONTEXT["user_id"])
        self.assertEqual(me_data["user_id"], ALICE_CONTEXT["user_id"])
        self.assertEqual(me_data["email"], "alice@orga.com")
        self.assertEqual(me_data["full_name"], "Alice Admin")
        self.assertEqual(me_data["org_id"], ALICE_CONTEXT["org_id"])
        self.assertIsNone(me_data["customer_id"])
        self.assertEqual(me_data["role"], "Org_Admin")
        self.assertEqual(me_data["permissions"], ["*"])
        self.assertEqual(me_data["authorized_kb_tiers"], ["public", "internal_staff", "admin_only"])

        disabled_context = dict(ALICE_CONTEXT)
        disabled_context["is_active"] = False
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            status_code, err_data = resolve_auth_me(disabled_context)
        self.assertEqual(status_code, 401)
        self.assertEqual(err_data["error"]["code"], "UNAUTHORIZED")
        self.assertEqual(err_data["error"]["message"], "Account is disabled")


class TestContractV30HealthProbes(unittest.IsolatedAsyncioTestCase):
    """Tests Section 3.C: Liveness vs Readiness Probes."""

    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    def test_liveness_probe(self):
        live = check_liveness()
        self.assertEqual(live, {"status": "alive"})

    async def test_readiness_probe(self):
        ready = await check_readiness()
        self.assertEqual(ready["status"], "ready")

    async def test_legacy_health_probe(self):
        health = await check_health()
        self.assertEqual(health["status"], "available")
        self.assertEqual(health["database"], "connected")
        self.assertEqual(health["version"], "4.1.0")


class TestContractV30RBACAndCanonicalPermissions(unittest.TestCase):
    """Tests Section 4: Canonical Permission Catalog enforcement."""

    def test_has_permission_checks_permissions_not_roles(self):
        auditor_user = {
            "user_id": "cust-auditor-1111",
            "role": "Custom_Auditor",
            "permissions": ["refund.issue"],
        }
        self.assertTrue(has_permission(auditor_user, "refund.issue"))
        self.assertFalse(has_permission(auditor_user, "ticket.note:write"))

        admin_user = {"role": "Custom_Role", "permissions": ["*"]}
        self.assertTrue(has_permission(admin_user, "ticket.read:org"))
        self.assertTrue(has_permission(admin_user, "refund.issue"))


class TestContractV30The6CanonicalTools(unittest.IsolatedAsyncioTestCase):
    """Tests Section 6: The 6 Canonical MCP Tools and Negative Test Matrix directly against PostgreSQL."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.alice_tok = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_tok = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.dave_tok = generate_jwt(DAVE_CONTEXT, lean=True)
        self.alice_ctx = make_auth_context(self.alice_tok)
        self.bob_ctx = make_auth_context(self.bob_tok)
        self.charlie_ctx = make_auth_context(self.charlie_tok)
        self.dave_ctx = make_auth_context(self.dave_tok)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_tool1_get_ticket_details(self):
        res1 = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        res2 = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=self.charlie_ctx)
        self.assertFalse(res2.get("success"))
        self.assertEqual(res2["error"]["code"], "NOT_FOUND")

        res3 = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.dave_ctx)
        self.assertFalse(res3.get("success"))
        self.assertEqual(res3["error"]["code"], "NOT_FOUND")

        res4 = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(res4.get("success"))

    async def test_tool2_search_tickets(self):
        res1 = await search_tickets(query="renewal", category="billing", ctx=self.bob_ctx)
        self.assertTrue(res1.get("success"))
        self.assertGreaterEqual(len(res1["data"]), 1)

        res2 = await search_tickets(query="authentication", ctx=self.charlie_ctx)
        self.assertTrue(res2.get("success"))
        self.assertEqual(len(res2["data"]), 0)

    async def test_tool3_create_ticket(self):
        res1 = await create_ticket(
            title="Customer Mobile Bug",
            description="App crashes on checkout screen.",
            category="technical",
            customer_id="spoofed_id",
            ctx=self.charlie_ctx,
        )
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])
        self.assertEqual(res1["data"]["status"], "open")

        res2 = await create_ticket(
            title="Cross-tenant assignment",
            description="Assigning to Org B customer.",
            category="billing",
            customer_id=ORG_B_CUSTOMER_ID,
            ctx=self.bob_ctx,
        )
        self.assertFalse(res2.get("success"))
        self.assertEqual(res2["error"]["code"], "NOT_FOUND")

    async def test_tool4_update_ticket_status(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "resolved"
        res1 = await update_ticket_status(CHARLIE_TICKET_ID, "closed", ctx=self.charlie_ctx)
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["status"], "closed")

        res2 = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.charlie_ctx)
        self.assertFalse(res2.get("success"))
        self.assertEqual(res2["error"]["code"], "FORBIDDEN")

        res3 = await update_ticket_status(OTHER_ORG_A_TICKET_ID, "closed", ctx=self.charlie_ctx)
        self.assertFalse(res3.get("success"))
        self.assertEqual(res3["error"]["code"], "NOT_FOUND")

        self.state.tickets[OTHER_ORG_A_TICKET_ID]["status"] = "closed"
        res4 = await update_ticket_status(OTHER_ORG_A_TICKET_ID, "resolved", ctx=self.bob_ctx)
        self.assertFalse(res4.get("success"))
        self.assertEqual(res4["error"]["code"], "CONFLICT")

    async def test_tool5_add_internal_note(self):
        res1 = await add_internal_note(CHARLIE_TICKET_ID, "Customer forbidden note", ctx=self.charlie_ctx)
        self.assertFalse(res1.get("success"))
        self.assertEqual(res1["error"]["code"], "FORBIDDEN")

        res2 = await add_internal_note(CHARLIE_TICKET_ID, "Staff investigation note.", ctx=self.bob_ctx)
        self.assertTrue(res2.get("success"))
        data = res2["data"]
        self.assertIn("id", data)
        self.assertIn("ticket_id", data)
        self.assertIn("org_id", data)
        self.assertIn("author_id", data)
        self.assertEqual(data["note"], "Staff investigation note.")

    async def test_tool6_issue_refund(self):
        res1 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Customer request",
            idempotency_key="idemp_charlie_refund_v3",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(res1.get("success"))
        self.assertEqual(res1["error"]["code"], "FORBIDDEN")

        res2 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="250.00",
            reason="Large unapproved refund",
            idempotency_key="idemp_alice_unapproved_v3",
            approval_token=None,
            ctx=self.alice_ctx,
        )
        self.assertFalse(res2.get("success"))
        self.assertEqual(res2["error"]["code"], "REQUIRES_APPROVAL")

        hmac_token = generate_approval_hmac(
            invoice_id=CHARLIE_INVOICE_ID,
            amount=150.00,
            org_id=ALICE_CONTEXT["org_id"],
            approver_id=ALICE_CONTEXT["user_id"],
        )
        res3 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="150.00",
            reason="Approved refund via HMAC token",
            idempotency_key="idemp_alice_hmac_v3",
            approval_token=hmac_token,
            ctx=self.alice_ctx,
        )
        self.assertTrue(res3.get("success"))
        self.assertEqual(res3["data"]["status"], "partially_refunded")

        res3_cached = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="150.00",
            reason="Approved refund via HMAC token",
            idempotency_key="idemp_alice_hmac_v3",
            approval_token=hmac_token,
            ctx=self.alice_ctx,
        )
        self.assertTrue(res3_cached.get("success"))
        self.assertEqual(res3_cached["data"]["idempotency_key"], "idemp_alice_hmac_v3")

        res4 = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="150.00",
            reason="Attempting reuse of consumed token",
            idempotency_key="idemp_alice_replayed_token_v3",
            approval_token=hmac_token,
            ctx=self.alice_ctx,
        )
        self.assertFalse(res4.get("success"))
        self.assertEqual(res4["error"]["code"], "FORBIDDEN")
        self.assertIn("consumed", res4["error"]["message"])


if __name__ == "__main__":
    unittest.main()
