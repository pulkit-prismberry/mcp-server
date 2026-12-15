"""Unit tests for the staff-only queue analytics and SLA summary tool: get_ticket_summary."""
from datetime import datetime, timedelta, timezone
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
    OTHER_ORG_A_TICKET_ID,
    build_mock_db,
)
from tools.tickets import get_ticket_summary
from utils.auth import make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings_mock() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


class TestGetTicketSummaryTool(unittest.IsolatedAsyncioTestCase):
    """Verify RBAC, validation, SLA math, filters, and tenant isolation for get_ticket_summary."""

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

    async def test_auth_and_rbac_strictly_block_customer_and_guest_before_db(self):
        unauth = await get_ticket_summary()
        self.assertFalse(unauth["success"])
        self.assertEqual(unauth["error"]["code"], "UNAUTHORIZED")

        customer_denied = await get_ticket_summary(ctx=self.charlie_ctx)
        self.assertFalse(customer_denied["success"])
        self.assertEqual(customer_denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(customer_denied["error"]["details"]["tool"], "get_ticket_summary")
        self.assertEqual(customer_denied["error"]["details"]["required_permissions"], ["ticket.read:org"])

        guest_ctx = make_auth_context(
            context={
                "user_id": "99999999-9999-9999-9999-999999999999",
                "org_id": ALICE_CONTEXT["org_id"],
                "role": "Guest",
                "permissions": [],
                "is_active": True,
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        guest_denied = await get_ticket_summary(ctx=guest_ctx)
        self.assertFalse(guest_denied["success"])
        self.assertEqual(guest_denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(self.state.executed_queries, [])

    async def test_input_validation_errors_before_db(self):
        for bad_days in (0, -3, 366, True):
            res = await get_ticket_summary(days=bad_days, ctx=self.bob_ctx)
            self.assertFalse(res["success"], f"Expected validation error for days={bad_days}")
            self.assertEqual(res["error"]["code"], "VALIDATION_ERROR")

        bad_cat = await get_ticket_summary(category="nonexistent", ctx=self.bob_ctx)
        self.assertEqual(bad_cat["error"]["code"], "VALIDATION_ERROR")

        bad_pri = await get_ticket_summary(priority="critical", ctx=self.bob_ctx)
        self.assertEqual(bad_pri["error"]["code"], "VALIDATION_ERROR")

        bad_chan = await get_ticket_summary(channel="carrier_pigeon", ctx=self.bob_ctx)
        self.assertEqual(bad_chan["error"]["code"], "VALIDATION_ERROR")

        bad_agent = await get_ticket_summary(assigned_agent_id="not-a-uuid", ctx=self.bob_ctx)
        self.assertEqual(bad_agent["error"]["code"], "VALIDATION_ERROR")

        self.assertEqual(self.state.executed_queries, [])

    async def test_org_summary_breakdowns_sla_averages_and_tenant_isolation(self):
        now = datetime.now(timezone.utc)
        t1 = self.state.tickets[CHARLIE_TICKET_ID]
        t1["created_at"] = now - timedelta(days=2)
        t1["first_response_at"] = t1["created_at"] + timedelta(minutes=15)
        t1["resolved_at"] = t1["created_at"] + timedelta(minutes=120)
        t1["csat_rating"] = 5

        t2 = self.state.tickets[OTHER_ORG_A_TICKET_ID]
        t2["created_at"] = now - timedelta(days=10)
        t2["first_response_at"] = t2["created_at"] + timedelta(minutes=45)
        t2["resolved_at"] = None
        t2["csat_rating"] = 4

        # Extra recent resolved ticket in Org A
        recent_id = "aaaaaaa4-4444-4444-4444-444444444444"
        self.state.tickets[recent_id] = {
            "id": recent_id,
            "org_id": ALICE_CONTEXT["org_id"],
            "customer_id": CHARLIE_CUSTOMER_ID,
            "assigned_agent_id": BOB_CONTEXT["user_id"],
            "title": "Recent chat issue",
            "description": "Resolved fast.",
            "status": "resolved",
            "priority": "medium",
            "category": "account",
            "channel": "chat",
            "product_name": "Analytics Platform",
            "csat_rating": 4,
            "resolution": "Reset session.",
            "first_response_at": now - timedelta(days=1) + timedelta(minutes=30),
            "resolved_at": now - timedelta(days=1) + timedelta(minutes=60),
            "created_at": now - timedelta(days=1),
            "updated_at": now,
        }

        org_a_summary = await get_ticket_summary(ctx=self.alice_ctx)
        self.assertTrue(org_a_summary["success"], org_a_summary)
        data = org_a_summary["data"]
        self.assertEqual(data["org_id"], ALICE_CONTEXT["org_id"])
        self.assertEqual(data["total_tickets"], 3)
        self.assertEqual(data["unassigned_count"], 1)
        self.assertEqual(data["by_status"], {"open": 1, "in_progress": 1, "resolved": 1})
        self.assertEqual(data["by_priority"], {"high": 1, "urgent": 1, "medium": 1})
        self.assertEqual(data["by_category"], {"billing": 1, "technical": 1, "account": 1})
        self.assertEqual(data["by_channel"], {"web": 1, "email": 1, "chat": 1})
        # CSAT avg: (5 + 4 + 4) / 3 = 4.33; First resp avg: (15 + 45 + 30) / 3 = 30.00; Resolution avg: (120 + 60) / 2 = 90.00
        self.assertEqual(data["avg_csat_rating"], "4.33")
        self.assertEqual(data["avg_first_response_minutes"], "30.00")
        self.assertEqual(data["avg_resolution_minutes"], "90.00")

        # Org B admin sees strictly Org B ticket (count=1), never Org A tickets
        org_b_summary = await get_ticket_summary(ctx=self.dave_ctx)
        self.assertTrue(org_b_summary["success"])
        self.assertEqual(org_b_summary["data"]["org_id"], DAVE_CONTEXT["org_id"])
        self.assertEqual(org_b_summary["data"]["total_tickets"], 1)
        self.assertEqual(org_b_summary["data"]["unassigned_count"], 1)

    async def test_filters_assigned_to_me_and_empty_dataset(self):
        now = datetime.now(timezone.utc)
        self.state.tickets[CHARLIE_TICKET_ID]["created_at"] = now - timedelta(days=2)
        self.state.tickets[OTHER_ORG_A_TICKET_ID]["created_at"] = now - timedelta(days=20)

        last_7_days = await get_ticket_summary(days=7, ctx=self.bob_ctx)
        self.assertTrue(last_7_days["success"])
        self.assertEqual(last_7_days["data"]["total_tickets"], 1)
        self.assertEqual(last_7_days["data"]["filters"]["days"], 7)

        filtered_combo = await get_ticket_summary(
            category="TECHNICAL",
            priority="URGENT",
            channel="EMAIL",
            ctx=self.bob_ctx,
        )
        self.assertTrue(filtered_combo["success"])
        self.assertEqual(filtered_combo["data"]["total_tickets"], 1)
        self.assertEqual(filtered_combo["data"]["by_category"], {"technical": 1})

        # assigned_to_me overrides any supplied assigned_agent_id
        mine = await get_ticket_summary(
            assigned_to_me=True,
            assigned_agent_id=ALICE_CONTEXT["user_id"],
            ctx=self.bob_ctx,
        )
        self.assertTrue(mine["success"])
        self.assertEqual(mine["data"]["total_tickets"], 1)
        self.assertEqual(mine["data"]["unassigned_count"], 0)
        self.assertEqual(mine["data"]["filters"]["assigned_agent_id"], BOB_CONTEXT["user_id"])

        # assigned_to_me ignores even malformed assigned_agent_id, while empty match returns safe zeros & nulls
        empty_alice = await get_ticket_summary(assigned_to_me=True, ctx=self.alice_ctx)
        self.assertTrue(empty_alice["success"])
        self.assertEqual(empty_alice["data"]["total_tickets"], 0)
        self.assertEqual(empty_alice["data"]["unassigned_count"], 0)
        self.assertEqual(empty_alice["data"]["by_status"], {})
        self.assertEqual(empty_alice["data"]["by_priority"], {})
        self.assertEqual(empty_alice["data"]["by_category"], {})
        self.assertEqual(empty_alice["data"]["by_channel"], {})
        self.assertIsNone(empty_alice["data"]["avg_csat_rating"])
        self.assertIsNone(empty_alice["data"]["avg_first_response_minutes"])
        self.assertIsNone(empty_alice["data"]["avg_resolution_minutes"])

    async def test_db_unavailable_maps_to_service_unavailable(self):
        def failing_factory():
            raise DatabaseUnavailableError("PostgreSQL unreachable")

        DatabaseManager.set_connection_factory(failing_factory)
        res = await get_ticket_summary(ctx=self.bob_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
