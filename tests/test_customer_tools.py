"""Unit tests for read-only customer CRM MCP tools: search_customers and get_customer_profile."""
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
    ORG_B_CUSTOMER_ID,
    OTHER_ORG_A_CUSTOMER_ID,
    build_mock_db,
)
from tools.customers import get_customer_profile, search_customers
from utils.auth import make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings_mock() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestCustomerTools(unittest.IsolatedAsyncioTestCase):
    """Verify RBAC, PII isolation, tenant scoping, and filters for customer CRM reads."""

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

    async def test_search_customers_staff_filters_and_org_isolation(self):
        all_org_a = await search_customers(ctx=self.bob_ctx)
        self.assertTrue(all_org_a["success"])
        returned_ids = {c["id"] for c in all_org_a["data"]["items"]}
        self.assertEqual(returned_ids, {CHARLIE_CUSTOMER_ID, OTHER_ORG_A_CUSTOMER_ID})
        self.assertNotIn(ORG_B_CUSTOMER_ID, returned_ids)

        by_name = await search_customers(query="Priya", ctx=self.alice_ctx)
        self.assertTrue(by_name["success"])
        self.assertEqual([c["id"] for c in by_name["data"]["items"]], [OTHER_ORG_A_CUSTOMER_ID])

        by_email = await search_customers(query="charlie@customer.com", ctx=self.bob_ctx)
        self.assertTrue(by_email["success"])
        self.assertEqual([c["id"] for c in by_email["data"]["items"]], [CHARLIE_CUSTOMER_ID])

        by_phone = await search_customers(query="555-0199", ctx=self.bob_ctx)
        self.assertTrue(by_phone["success"])
        self.assertEqual([c["id"] for c in by_phone["data"]["items"]], [OTHER_ORG_A_CUSTOMER_ID])

        paginated = await search_customers(limit=1, offset=1, ctx=self.bob_ctx)
        self.assertTrue(paginated["success"])
        self.assertEqual(len(paginated["data"]["items"]), 1)

    async def test_search_customers_strictly_blocked_for_end_customer_before_db(self):
        denied = await search_customers(query="Priya", ctx=self.charlie_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(denied["error"]["details"]["tool"], "search_customers")
        self.assertEqual(denied["error"]["details"]["required_permissions"], ["ticket.read:org"])
        self.assertEqual(self.state.executed_queries, [])

        no_auth = await search_customers(query="Priya")
        self.assertFalse(no_auth["success"])
        self.assertEqual(no_auth["error"]["code"], "UNAUTHORIZED")

    async def test_get_customer_profile_staff_customer_and_cross_tenant(self):
        staff_missing_id = await get_customer_profile(ctx=self.bob_ctx)
        self.assertFalse(staff_missing_id["success"])
        self.assertEqual(staff_missing_id["error"]["code"], "VALIDATION_ERROR")

        staff_bad_uuid = await get_customer_profile(customer_id="not-a-uuid", ctx=self.bob_ctx)
        self.assertFalse(staff_bad_uuid["success"])
        self.assertEqual(staff_bad_uuid["error"]["code"], "VALIDATION_ERROR")

        staff_ok = await get_customer_profile(customer_id=OTHER_ORG_A_CUSTOMER_ID, ctx=self.bob_ctx)
        self.assertTrue(staff_ok["success"])
        self.assertEqual(staff_ok["data"]["id"], OTHER_ORG_A_CUSTOMER_ID)
        self.assertEqual(staff_ok["data"]["email"], "priya@orga-client.com")

        staff_cross_org = await get_customer_profile(customer_id=ORG_B_CUSTOMER_ID, ctx=self.alice_ctx)
        self.assertFalse(staff_cross_org["success"])
        self.assertEqual(staff_cross_org["error"]["code"], "NOT_FOUND")

        charlie_self_default = await get_customer_profile(ctx=self.charlie_ctx)
        self.assertTrue(charlie_self_default["success"])
        self.assertEqual(charlie_self_default["data"]["id"], CHARLIE_CUSTOMER_ID)
        self.assertEqual(charlie_self_default["data"]["metadata"], {"tier": "enterprise", "region": "us-east"})

        charlie_self_explicit = await get_customer_profile(customer_id=CHARLIE_CUSTOMER_ID, ctx=self.charlie_ctx)
        self.assertTrue(charlie_self_explicit["success"])
        self.assertEqual(charlie_self_explicit["data"]["id"], CHARLIE_CUSTOMER_ID)

        charlie_foreign = await get_customer_profile(customer_id=OTHER_ORG_A_CUSTOMER_ID, ctx=self.charlie_ctx)
        self.assertFalse(charlie_foreign["success"])
        self.assertEqual(charlie_foreign["error"]["code"], "FORBIDDEN")

    async def test_get_customer_profile_missing_link_rbac_and_db_unavailable(self):
        unlinked_customer_ctx = make_auth_context(
            context={
                "user_id": "ccccccc9-9999-9999-9999-999999999999",
                "org_id": CHARLIE_CONTEXT["org_id"],
                "customer_id": None,
                "role": "End_Customer",
                "permissions": ["ticket.read:own"],
                "is_active": True,
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        unlinked = await get_customer_profile(ctx=unlinked_customer_ctx)
        self.assertFalse(unlinked["success"])
        self.assertEqual(unlinked["error"]["code"], "NOT_FOUND")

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
        denied = await get_customer_profile(ctx=no_perms_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(self.state.executed_queries, [])

        def failing_factory():
            raise DatabaseUnavailableError("PostgreSQL unreachable")

        DatabaseManager.set_connection_factory(failing_factory)
        res_search = await search_customers(ctx=self.bob_ctx)
        self.assertEqual(res_search["error"]["code"], "SERVICE_UNAVAILABLE")

        res_profile = await get_customer_profile(customer_id=CHARLIE_CUSTOMER_ID, ctx=self.bob_ctx)
        self.assertEqual(res_profile["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
