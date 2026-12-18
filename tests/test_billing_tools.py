"""Unit tests for read-only billing MCP tools: list_invoices and get_invoice_details."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
)
from db.connection import DatabaseManager, DatabaseUnavailableError
from tests.mock_db import (
    CHARLIE_CUSTOMER_ID,
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    EVE_INVOICE_ID,
    OTHER_ORG_A_CUSTOMER_ID,
    OTHER_ORG_A_INVOICE_ID,
    build_mock_db,
)
from tools.billing import get_invoice_details, list_invoices
from utils.auth import make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings_mock() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestBillingReadTools(unittest.IsolatedAsyncioTestCase):
    """Verify RBAC, tenant/customer isolation, filters, and envelopes for invoice reads."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings_mock())
        self._auth_patch.start()
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_list_invoices_staff_and_filters(self):
        all_org_a = await list_invoices(ctx=self.bob_ctx)
        self.assertTrue(all_org_a["success"])
        items = all_org_a["data"]["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(all_org_a["data"]["total_count"], 2)
        returned_ids = {inv["id"] for inv in items}
        self.assertEqual(returned_ids, {CHARLIE_INVOICE_ID, OTHER_ORG_A_INVOICE_ID})
        self.assertNotIn(EVE_INVOICE_ID, returned_ids)

        filtered_customer = await list_invoices(customer_id=OTHER_ORG_A_CUSTOMER_ID, ctx=self.alice_ctx)
        self.assertTrue(filtered_customer["success"])
        fc_items = filtered_customer["data"]["items"]
        self.assertEqual([inv["id"] for inv in fc_items], [OTHER_ORG_A_INVOICE_ID])
        self.assertEqual(fc_items[0]["remaining_balance"], "200.00")
        self.assertTrue(fc_items[0]["refund_eligible"])

        filtered_ticket = await list_invoices(ticket_id=CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(filtered_ticket["success"])
        self.assertEqual([inv["id"] for inv in filtered_ticket["data"]["items"]], [CHARLIE_INVOICE_ID])

        filtered_status_prod = await list_invoices(
            status="partially_refunded",
            product_name="Gateway",
            ctx=self.bob_ctx,
        )
        self.assertTrue(filtered_status_prod["success"])
        self.assertEqual([inv["id"] for inv in filtered_status_prod["data"]["items"]], [OTHER_ORG_A_INVOICE_ID])

    async def test_list_invoices_customer_self_scoped_and_blocks_foreign_customer_filter(self):
        own = await list_invoices(ctx=self.charlie_ctx)
        self.assertTrue(own["success"])
        self.assertEqual([inv["id"] for inv in own["data"]["items"]], [CHARLIE_INVOICE_ID])

        own_explicit = await list_invoices(customer_id=CHARLIE_CUSTOMER_ID, ctx=self.charlie_ctx)
        self.assertTrue(own_explicit["success"])
        self.assertEqual([inv["id"] for inv in own_explicit["data"]["items"]], [CHARLIE_INVOICE_ID])

        forbidden = await list_invoices(customer_id=OTHER_ORG_A_CUSTOMER_ID, ctx=self.charlie_ctx)
        self.assertFalse(forbidden["success"])
        self.assertEqual(forbidden["error"]["code"], "FORBIDDEN")

    async def test_list_invoices_validation_and_rbac_pre_db(self):
        bad_status = await list_invoices(status="bogus_status", ctx=self.bob_ctx)
        self.assertFalse(bad_status["success"])
        self.assertEqual(bad_status["error"]["code"], "VALIDATION_ERROR")

        bad_cid = await list_invoices(customer_id="not-a-uuid", ctx=self.bob_ctx)
        self.assertFalse(bad_cid["success"])
        self.assertEqual(bad_cid["error"]["code"], "VALIDATION_ERROR")

        no_auth = await list_invoices()
        self.assertFalse(no_auth["success"])
        self.assertEqual(no_auth["error"]["code"], "UNAUTHORIZED")

        no_perms_ctx = make_auth_context(
            context={
                "user_id": "99999999-9999-9999-9999-999999999999",
                "org_id": ALICE_CONTEXT["org_id"],
                "role": "Guest",
                "permissions": [],
                "is_active": True,
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        denied = await list_invoices(ctx=no_perms_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(denied["error"]["details"]["tool"], "list_invoices")
        self.assertEqual(self.state.executed_queries, [])

    async def test_get_invoice_details_scoping_and_errors(self):
        charlie_own = await get_invoice_details(CHARLIE_INVOICE_ID, ctx=self.charlie_ctx)
        self.assertTrue(charlie_own["success"])
        self.assertEqual(charlie_own["data"]["id"], CHARLIE_INVOICE_ID)
        self.assertEqual(charlie_own["data"]["remaining_balance"], "500.00")
        self.assertTrue(charlie_own["data"]["refund_eligible"])

        charlie_other = await get_invoice_details(OTHER_ORG_A_INVOICE_ID, ctx=self.charlie_ctx)
        self.assertFalse(charlie_other["success"])
        self.assertEqual(charlie_other["error"]["code"], "NOT_FOUND")

        cross_org = await get_invoice_details(CHARLIE_INVOICE_ID, ctx=self.dave_ctx)
        self.assertFalse(cross_org["success"])
        self.assertEqual(cross_org["error"]["code"], "NOT_FOUND")

        bob_other = await get_invoice_details(OTHER_ORG_A_INVOICE_ID, ctx=self.bob_ctx)
        self.assertTrue(bob_other["success"])
        self.assertEqual(bob_other["data"]["remaining_balance"], "200.00")

        bad_uuid = await get_invoice_details("bad-uuid", ctx=self.bob_ctx)
        self.assertFalse(bad_uuid["success"])
        self.assertEqual(bad_uuid["error"]["code"], "VALIDATION_ERROR")

    async def test_db_unavailable_maps_to_service_unavailable(self):
        def failing_factory():
            raise DatabaseUnavailableError("PostgreSQL unreachable")

        DatabaseManager.set_connection_factory(failing_factory)
        res_list = await list_invoices(ctx=self.bob_ctx)
        self.assertFalse(res_list["success"])
        self.assertEqual(res_list["error"]["code"], "SERVICE_UNAVAILABLE")

        res_get = await get_invoice_details(CHARLIE_INVOICE_ID, ctx=self.bob_ctx)
        self.assertFalse(res_get["success"])
        self.assertEqual(res_get["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
