"""Security & Functional Regression Tests for MCP Server (F01 Cross-Tenant, F03 Notes, F13 Duplicate/Rate Limit)."""

from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from db.ticket_repository import TicketRepository
from tools.tickets import get_internal_notes, get_ticket_details
from utils.auth import make_auth_context

ORG_A = "11111111-1111-1111-1111-111111111111"
ORG_B = "22222222-2222-2222-2222-222222222222"
_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _make_cursor(fetchone_vals=None, fetchall_vals=None):
    cur = MagicMock()
    cur.execute = AsyncMock()
    cur.fetchone = AsyncMock(side_effect=list(fetchone_vals or [None]))
    cur.fetchall = AsyncMock(side_effect=list(fetchall_vals or [[]]))
    return cur


class _FakeDBSession:
    def __init__(self, cur):
        self.cur = cur

    async def __aenter__(self):
        return self.cur

    async def __aexit__(self, exc_type, exc, tb):
        return False


class TestMCPSecurityRemediation(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()

    async def test_f01_wildcard_admin_strictly_scoped_to_own_org(self):
        """Even wildcard admin (*) caller passes own org_id to DB session, never foreign org."""
        ctx_org_b_admin = make_auth_context(
            context={
                "user_id": "ddddddd1-2222-2222-2222-222222222222",
                "org_id": ORG_B,
                "customer_id": None,
                "role": "Org_Admin",
                "permissions": ["*", "ticket.read:org", "refund.approve"],
                "authorized_kb_tiers": ["public", "internal_staff", "admin_only"],
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        cur = _make_cursor(fetchone_vals=[None])
        with patch("db.ticket_repository.DatabaseManager.session", return_value=_FakeDBSession(cur)) as sess_mock:
            res = await get_ticket_details(
                ticket_id="769a2504-7c6c-5950-88f9-6382cfeafd12",
                ctx=ctx_org_b_admin,
            )

        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "NOT_FOUND")
        sess_mock.assert_called_once_with(org_id=ORG_B)

    async def test_f03_customer_denied_internal_notes_while_staff_gets_full_body(self):
        """Customers get FORBIDDEN on get_internal_notes; staff retrieve full note text."""
        cust_ctx = make_auth_context(
            context={
                "user_id": "ccccccc1-1111-1111-1111-111111111111",
                "org_id": ORG_A,
                "customer_id": "ccccccc2-2222-2222-2222-222222222222",
                "role": "End_Customer",
                "permissions": ["ticket.read:own"],
                "authorized_kb_tiers": ["public"],
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        denied = await get_internal_notes(
            ticket_id="769a2504-7c6c-5950-88f9-6382cfeafd12",
            ctx=cust_ctx,
        )
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")

        staff_ctx = make_auth_context(
            context={
                "user_id": "bbbbbbb1-1111-1111-1111-111111111111",
                "org_id": ORG_A,
                "customer_id": None,
                "role": "Support_Agent",
                "permissions": ["ticket.read:org", "ticket.note:read"],
                "authorized_kb_tiers": ["public", "internal_staff"],
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        note_rows = [
            {
                "id": "80653e37-5719-5fc3-bad5-6f244aa612ab",
                "ticket_id": "769a2504-7c6c-5950-88f9-6382cfeafd12",
                "org_id": ORG_A,
                "author_id": "bbbbbbb1-1111-1111-1111-111111111111",
                "note": "Verified customer license within 7-day refund window.",
                "created_at": "2026-12-18T10:00:00Z",
            }
        ]
        cur = _make_cursor(
            fetchone_vals=[
                {"id": "769a2504-7c6c-5950-88f9-6382cfeafd12"},
                {"total_count": 1},
            ],
            fetchall_vals=[note_rows],
        )
        with patch("db.ticket_repository.DatabaseManager.session", return_value=_FakeDBSession(cur)):
            res = await get_internal_notes(
                ticket_id="769a2504-7c6c-5950-88f9-6382cfeafd12",
                ctx=staff_ctx,
            )
        self.assertTrue(res["success"])
        self.assertEqual(len(res["data"]["items"]), 1)
        self.assertEqual(res["data"]["total_count"], 1)
        self.assertIn("7-day refund window", res["data"]["items"][0]["note"])

    async def test_f13_create_ticket_blocks_duplicate_active_title(self):
        """Duplicate active ticket title for same customer returns CONFLICT with existing_ticket_id."""
        cur = _make_cursor(fetchone_vals=[None, {"id": "12345678-1111-1111-1111-111111111111"}])
        with patch("db.ticket_repository.DatabaseManager.session", return_value=_FakeDBSession(cur)):
            res = await TicketRepository.create_ticket(
                org_id=ORG_A,
                can_write_org=False,
                caller_customer_id="ccccccc2-2222-2222-2222-222222222222",
                target_customer_id=None,
                title="API Gateway 502 outage",
                description="Seeing 502s since 10am UTC.",
                category="technical",
                priority="high",
                channel="chat",
                product_name="API Gateway Pro",
                actor_id="ccccccc1-1111-1111-1111-111111111111",
                idempotency_key="idem-dup-001",
            )
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "CONFLICT")
        self.assertEqual(
            res["error"]["details"]["existing_ticket_id"],
            "12345678-1111-1111-1111-111111111111",
        )


if __name__ == "__main__":
    unittest.main()
