"""Comprehensive unit test suite for Team Contract v4.1 (Direct PostgreSQL + Backend Refunds)."""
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
    check_liveness,
    check_readiness,
    create_ticket,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import has_permission, make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestContractV30IdentitiesAndAuth(unittest.TestCase):
    """Tests Section 1: Deterministic Identities and Zero-JWT Propagation Contract."""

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


class TestContractV30HealthProbes(unittest.IsolatedAsyncioTestCase):
    """Tests Liveness, Readiness, and Health Probes."""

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


class TestContractV30TheCanonicalTools(unittest.IsolatedAsyncioTestCase):
    """Tests Canonical MCP Tools and Negative Test Matrix against PostgreSQL & Backend Refunds."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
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
        self.assertGreaterEqual(len(res1["data"]["items"]), 1)

        res2 = await search_tickets(query="authentication", ctx=self.charlie_ctx)
        self.assertTrue(res2.get("success"))
        self.assertEqual(len(res2["data"]["items"]), 0)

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
        res1 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "closed",
            resolution="Confirmed with customer.",
            ctx=self.charlie_ctx,
        )
        self.assertTrue(res1.get("success"))
        self.assertEqual(res1["data"]["status"], "closed")
        self.assertEqual(res1["data"]["resolution"], "Confirmed with customer.")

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

    async def test_tool6_issue_refund_delegation_and_idempotency(self):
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

        idemp_cache: dict[str, dict] = {}
        consumed_tokens: set[str] = set()

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            idemp = body["idempotency_key"]
            tok = body.get("approval_token")
            if idemp in idemp_cache:
                return httpx.Response(200, json=idemp_cache[idemp])
            if tok in consumed_tokens:
                return httpx.Response(403, json={"detail": "Approval token has already been consumed."})
            if tok:
                consumed_tokens.add(tok)
            payload = {
                "invoice_id": CHARLIE_INVOICE_ID,
                "amount": body["amount"],
                "status": "partially_refunded",
                "refunded_amount": body["amount"],
                "remaining_balance": "350.00",
                "idempotency_key": idemp,
            }
            idemp_cache[idemp] = payload
            return httpx.Response(200, json=payload)

        real_async_client = httpx.AsyncClient
        mock_billing_settings = MagicMock(
            BACKEND_URL="http://backend.local",
            INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY,
            INTERNAL_SERVICE_ID="mcp-service",
            BACKEND_TIMEOUT=5.0,
        )
        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(handler), **kw),
        ):
            res3 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="150.00",
                reason="Approved refund via backend token",
                idempotency_key="idemp_alice_hmac_v3",
                approval_token="backend-token-v41",
                ctx=self.bob_ctx,
            )
            self.assertTrue(res3.get("success"), res3)
            self.assertEqual(res3["data"]["status"], "partially_refunded")

            res3_cached = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="150.00",
                reason="Approved refund via backend token",
                idempotency_key="idemp_alice_hmac_v3",
                approval_token="backend-token-v41",
                ctx=self.bob_ctx,
            )
            self.assertTrue(res3_cached.get("success"))
            self.assertEqual(res3_cached["data"]["idempotency_key"], "idemp_alice_hmac_v3")

            res4 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="150.00",
                reason="Attempting reuse of consumed token",
                idempotency_key="idemp_alice_replayed_token_v3",
                approval_token="backend-token-v41",
                ctx=self.bob_ctx,
            )
            self.assertFalse(res4.get("success"))
            self.assertEqual(res4["error"]["code"], "FORBIDDEN")
            self.assertIn("consumed", res4["error"]["message"])


if __name__ == "__main__":
    unittest.main()
