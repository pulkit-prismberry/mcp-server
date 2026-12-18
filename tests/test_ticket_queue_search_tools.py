"""Unit tests for get_assigned_tickets and expanded search_tickets filters."""
from datetime import datetime, timezone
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
    CHARLIE_TICKET_ID,
    DAVE_TICKET_ID,
    OTHER_ORG_A_CUSTOMER_ID,
    OTHER_ORG_A_TICKET_ID,
    build_mock_db,
)
from tools.tickets import get_assigned_tickets, search_tickets
from utils.auth import make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings_mock() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestTicketQueueAndExpandedSearchTools(unittest.IsolatedAsyncioTestCase):
    """Verify RBAC, validation, tenant isolation, and queue/search filters."""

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

    async def test_get_assigned_tickets_rbac_validation_and_queues(self):
        unauth = await get_assigned_tickets()
        self.assertFalse(unauth["success"])
        self.assertEqual(unauth["error"]["code"], "UNAUTHORIZED")

        customer_denied = await get_assigned_tickets(ctx=self.charlie_ctx)
        self.assertFalse(customer_denied["success"])
        self.assertEqual(customer_denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(customer_denied["error"]["details"]["tool"], "get_assigned_tickets")
        self.assertEqual(customer_denied["error"]["details"]["required_permissions"], ["ticket.read:org"])

        bad_status = await get_assigned_tickets(status="bogus", ctx=self.bob_ctx)
        self.assertEqual(bad_status["error"]["code"], "VALIDATION_ERROR")

        bad_priority = await get_assigned_tickets(priority="extreme", ctx=self.bob_ctx)
        self.assertEqual(bad_priority["error"]["code"], "VALIDATION_ERROR")

        bad_agent = await get_assigned_tickets(agent_id="not-a-uuid", ctx=self.bob_ctx)
        self.assertEqual(bad_agent["error"]["code"], "VALIDATION_ERROR")
        self.assertEqual(self.state.executed_queries, [])

        # Default caller queue: Bob sees CHARLIE_TICKET_ID; Alice has 0 assigned
        bob_mine = await get_assigned_tickets(ctx=self.bob_ctx)
        self.assertTrue(bob_mine["success"], bob_mine)
        self.assertEqual([t["id"] for t in bob_mine["data"]["items"]], [CHARLIE_TICKET_ID])

        alice_mine = await get_assigned_tickets(ctx=self.alice_ctx)
        self.assertTrue(alice_mine["success"])
        self.assertEqual(alice_mine["data"]["items"], [])

        # Staff querying another agent in same org vs cross-org agent
        alice_looks_at_bob = await get_assigned_tickets(agent_id=BOB_CONTEXT["user_id"], ctx=self.alice_ctx)
        self.assertTrue(alice_looks_at_bob["success"])
        self.assertEqual([t["id"] for t in alice_looks_at_bob["data"]["items"]], [CHARLIE_TICKET_ID])

        cross_org_agent = await get_assigned_tickets(agent_id=DAVE_CONTEXT["user_id"], ctx=self.alice_ctx)
        self.assertTrue(cross_org_agent["success"])
        self.assertEqual(cross_org_agent["data"]["items"], [])

        # unassigned_only overrides agent_id and scopes to caller's org
        org_a_unassigned = await get_assigned_tickets(
            agent_id=BOB_CONTEXT["user_id"],
            unassigned_only=True,
            status="in_progress",
            priority="urgent",
            category="TECHNICAL",
            ctx=self.alice_ctx,
        )
        self.assertTrue(org_a_unassigned["success"])
        self.assertEqual([t["id"] for t in org_a_unassigned["data"]["items"]], [OTHER_ORG_A_TICKET_ID])

        org_b_unassigned = await get_assigned_tickets(unassigned_only=True, ctx=self.dave_ctx)
        self.assertTrue(org_b_unassigned["success"])
        self.assertEqual([t["id"] for t in org_b_unassigned["data"]["items"]], [DAVE_TICKET_ID])

    async def test_search_tickets_expanded_filters_and_scoping(self):
        self.state.tickets[CHARLIE_TICKET_ID]["created_at"] = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
        self.state.tickets[OTHER_ORG_A_TICKET_ID]["created_at"] = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc)

        # Staff filters: customer_id, assigned_to_me, assigned_agent_id, unassigned_only, channel, product_name, dates
        by_cust = await search_tickets(customer_id=OTHER_ORG_A_CUSTOMER_ID, ctx=self.alice_ctx)
        self.assertTrue(by_cust["success"])
        self.assertEqual([t["id"] for t in by_cust["data"]["items"]], [OTHER_ORG_A_TICKET_ID])

        by_me = await search_tickets(assigned_to_me=True, ctx=self.bob_ctx)
        self.assertTrue(by_me["success"])
        self.assertEqual([t["id"] for t in by_me["data"]["items"]], [CHARLIE_TICKET_ID])

        by_agent = await search_tickets(assigned_agent_id=BOB_CONTEXT["user_id"], ctx=self.alice_ctx)
        self.assertTrue(by_agent["success"])
        self.assertEqual([t["id"] for t in by_agent["data"]["items"]], [CHARLIE_TICKET_ID])

        by_unassigned = await search_tickets(unassigned_only=True, ctx=self.bob_ctx)
        self.assertTrue(by_unassigned["success"])
        self.assertEqual([t["id"] for t in by_unassigned["data"]["items"]], [OTHER_ORG_A_TICKET_ID])

        by_channel_prod = await search_tickets(
            channel="EMAIL",
            product_name="gateway",
            ctx=self.bob_ctx,
        )
        self.assertTrue(by_channel_prod["success"])
        self.assertEqual([t["id"] for t in by_channel_prod["data"]["items"]], [OTHER_ORG_A_TICKET_ID])

        after_only = await search_tickets(created_after="2026-11-18T00:00:00Z", ctx=self.alice_ctx)
        self.assertTrue(after_only["success"])
        self.assertEqual([t["id"] for t in after_only["data"]["items"]], [CHARLIE_TICKET_ID])

        before_only = await search_tickets(created_before="2026-11-18", ctx=self.alice_ctx)
        self.assertTrue(before_only["success"])
        self.assertEqual([t["id"] for t in before_only["data"]["items"]], [OTHER_ORG_A_TICKET_ID])

        # Customer allowed to filter own tickets by channel/product/dates/own customer_id
        charlie_self = await search_tickets(
            customer_id=CHARLIE_CUSTOMER_ID,
            channel="web",
            product_name="copilot",
            ctx=self.charlie_ctx,
        )
        self.assertTrue(charlie_self["success"])
        self.assertEqual([t["id"] for t in charlie_self["data"]["items"]], [CHARLIE_TICKET_ID])

    async def test_search_tickets_blocks_customer_staff_filters_and_validates_inputs(self):
        # Customer cannot use staff queue filters or query another customer_id
        for kwargs in (
            {"assigned_to_me": True},
            {"unassigned_only": True},
            {"assigned_agent_id": BOB_CONTEXT["user_id"]},
            {"customer_id": OTHER_ORG_A_CUSTOMER_ID},
        ):
            res = await search_tickets(ctx=self.charlie_ctx, **kwargs)
            self.assertFalse(res["success"], f"Expected FORBIDDEN for customer kwargs={kwargs}")
            self.assertEqual(res["error"]["code"], "FORBIDDEN")

        # Validation errors rejected before DB
        for bad_kwargs in (
            {"unassigned_only": True, "assigned_to_me": True},
            {"unassigned_only": True, "assigned_agent_id": BOB_CONTEXT["user_id"]},
            {"customer_id": "not-a-uuid"},
            {"assigned_agent_id": "not-a-uuid"},
            {"channel": "fax"},
            {"created_after": "not-a-date"},
            {"created_before": "2026-99-99"},
            {"created_after": "2026-12-10T00:00:00Z", "created_before": "2026-12-01T00:00:00Z"},
        ):
            res = await search_tickets(ctx=self.bob_ctx, **bad_kwargs)
            self.assertFalse(res["success"], f"Expected VALIDATION_ERROR for kwargs={bad_kwargs}")
            self.assertEqual(res["error"]["code"], "VALIDATION_ERROR")

        self.assertEqual(self.state.executed_queries, [])

    async def test_db_unavailable_maps_to_service_unavailable(self):
        def failing_factory():
            raise DatabaseUnavailableError("PostgreSQL unreachable")

        DatabaseManager.set_connection_factory(failing_factory)
        res_assigned = await get_assigned_tickets(ctx=self.bob_ctx)
        self.assertEqual(res_assigned["error"]["code"], "SERVICE_UNAVAILABLE")

        res_search = await search_tickets(channel="web", ctx=self.bob_ctx)
        self.assertEqual(res_search["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
