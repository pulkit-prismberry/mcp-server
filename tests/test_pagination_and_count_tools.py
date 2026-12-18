"""Tests for MCP cursor-based keyset pagination, security validation, and count_tickets tool."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import MagicMock, patch
import uuid

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
)
from db.connection import DatabaseManager
from tests.mock_db import CHARLIE_CUSTOMER_ID, ORG_A_ID, OTHER_ORG_A_CUSTOMER_ID, build_mock_db
from tools.tickets import count_tickets, get_ticket_summary, search_tickets
from utils.auth import make_auth_context
from utils.pagination import compute_scope_hash, encode_cursor, SortColumnSpec

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _seed_extra_tickets(state, count: int) -> list[str]:
    base_time = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    state.tickets.clear()
    created_ids: list[str] = []
    for idx in range(count):
        tid = str(uuid.UUID(int=idx + 1000))
        ts = base_time - timedelta(minutes=idx if idx % 3 != 0 else (idx - (idx % 3)))
        state.tickets[tid] = {
            "id": tid,
            "org_id": ORG_A_ID,
            "customer_id": CHARLIE_CUSTOMER_ID if idx % 2 == 0 else OTHER_ORG_A_CUSTOMER_ID,
            "assigned_agent_id": BOB_CONTEXT["user_id"] if idx % 4 == 0 else None,
            "title": f"Synthetic ticket #{idx}",
            "description": f"Generated ticket description number {idx}.",
            "status": "open" if idx % 3 != 2 else "resolved",
            "priority": "high" if idx % 4 == 0 else ("urgent" if idx % 5 == 0 else "medium"),
            "category": "billing" if idx % 2 == 0 else "technical",
            "channel": "web",
            "product_name": "AI Assistant Copilot",
            "csat_rating": None,
            "resolution": None,
            "first_response_at": None,
            "resolved_at": None,
            "created_at": ts,
            "updated_at": ts,
        }
        created_ids.append(tid)
    return created_ids


class TestMCPPaginationAndCountTools(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._cfg_patch = patch(
            "utils.pagination.app_config.settings",
            MagicMock(
                ENVIRONMENT="test",
                INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY,
                DEFAULT_PAGE_SIZE=10,
                MAX_PAGE_SIZE=50,
                PAGINATION_CURSOR_TTL_SECONDS=3600,
                PAGINATION_COUNT_STATEMENT_TIMEOUT_MS=1500,
            ),
        )
        self._auth_patch.start()
        self._cfg_patch.start()
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._cfg_patch.stop()
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_boundary_dataset_sizes_no_duplicates_or_skips(self):
        for total in (0, 1, 9, 10, 11, 25):
            _seed_extra_tickets(self.state, total)
            seen: list[str] = []
            cursor = None
            prev_cursors: list[str] = []

            while True:
                res = await search_tickets(page_size=10, cursor=cursor, ctx=self.bob_ctx)
                self.assertTrue(res["success"], res)
                page = res["data"]
                self.assertEqual(page["total_count"], total)
                self.assertEqual(page["page_size"], 10)
                self.assertEqual(page["returned_count"], len(page["items"]))
                if total == 0:
                    self.assertEqual(page["items"], [])
                    self.assertFalse(page["has_next"])
                    self.assertFalse(page["has_previous"])
                    break

                seen.extend(item["id"] for item in page["items"])
                if page["previous_cursor"]:
                    prev_cursors.append(page["previous_cursor"])
                if not page["has_next"]:
                    break
                cursor = page["next_cursor"]

            self.assertEqual(len(seen), total)
            self.assertEqual(len(set(seen)), total)

            if total == 25:
                back = await search_tickets(page_size=10, cursor=prev_cursors[-1], ctx=self.bob_ctx)
                self.assertTrue(back["success"])
                self.assertEqual([x["id"] for x in back["data"]["items"]], seen[10:20])
                self.assertTrue(back["data"]["has_previous"])
                self.assertTrue(back["data"]["has_next"])

    async def test_cursor_tampering_expiry_filter_sort_and_cross_tenant_blocked(self):
        _seed_extra_tickets(self.state, 15)
        page1 = await search_tickets(status="open", page_size=5, ctx=self.bob_ctx)
        self.assertTrue(page1["success"])
        cur = page1["data"]["next_cursor"]
        self.assertIsNotNone(cur)

        tampered = cur[:-4] + ("AAAA" if not cur.endswith("AAAA") else "BBBB")
        self.assertEqual(
            (await search_tickets(status="open", page_size=5, cursor=tampered, ctx=self.bob_ctx))["error"]["code"],
            "INVALID_CURSOR",
        )
        self.assertEqual(
            (await search_tickets(status="resolved", page_size=5, cursor=cur, ctx=self.bob_ctx))["error"]["code"],
            "INVALID_CURSOR",
        )
        self.assertEqual(
            (await search_tickets(status="open", sort_order="created_at_asc", page_size=5, cursor=cur, ctx=self.bob_ctx))["error"]["code"],
            "INVALID_CURSOR",
        )
        self.assertEqual(
            (await search_tickets(status="open", page_size=5, cursor=cur, ctx=self.dave_ctx))["error"]["code"],
            "FORBIDDEN",
        )
        self.assertEqual(
            (await search_tickets(status="open", page_size=5, cursor=cur, ctx=self.alice_ctx))["error"]["code"],
            "FORBIDDEN",
        )
        # Role revocation / scope change invalidates cursor
        demoted_bob_ctx = make_auth_context(
            context={
                **BOB_CONTEXT,
                "permissions": ["ticket.read:own"],
                "customer_id": None,
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertEqual(
            (await search_tickets(status="open", page_size=5, cursor=cur, ctx=demoted_bob_ctx))["error"]["code"],
            "FORBIDDEN",
        )

        # Expired cursor rejected cleanly
        expired_cur = encode_cursor(
            resource="tickets",
            org_id=ORG_A_ID,
            user_id=BOB_CONTEXT["user_id"],
            scope_hash=compute_scope_hash(
                org_id=ORG_A_ID,
                user_id=BOB_CONTEXT["user_id"],
                permissions=["ticket.read:org"],
                scope_tags=("org",),
            ),
            direction="next",
            keys=[datetime.now(timezone.utc), str(uuid.uuid4())],
            specs=[
                SortColumnSpec("created_at", "created_at", True, "datetime"),
                SortColumnSpec("id", "id", True, "uuid"),
            ],
            sort_order="created_at_desc",
            filter_hash="0" * 16,
        )
        with patch("utils.pagination.time.time", return_value=datetime(2099, 1, 1, tzinfo=timezone.utc).timestamp()):
            exp_res = await search_tickets(page_size=5, cursor=expired_cur, ctx=self.bob_ctx)
        self.assertEqual(exp_res["error"]["code"], "EXPIRED_CURSOR")

    async def test_count_tickets_and_summary_status_filter_respect_rbac(self):
        _seed_extra_tickets(self.state, 12)
        bob_count = await count_tickets(status="open", include_breakdown=True, ctx=self.bob_ctx)
        self.assertTrue(bob_count["success"], bob_count)
        self.assertEqual(bob_count["data"]["scope"], "org")
        self.assertEqual(bob_count["data"]["total_count"], 8)
        self.assertEqual(bob_count["data"]["by_status"]["open"], 8)

        # Charlie counts strictly own tickets (even indices -> 6 total; open among even -> idx 0, 4, 6, 10 -> 4 open)
        charlie_count = await count_tickets(status="open", include_breakdown=True, ctx=self.charlie_ctx)
        self.assertTrue(charlie_count["success"], charlie_count)
        self.assertEqual(charlie_count["data"]["scope"], "own")
        self.assertEqual(charlie_count["data"]["total_count"], 4)

        summary_open = await get_ticket_summary(status="open", ctx=self.bob_ctx)
        self.assertTrue(summary_open["success"], summary_open)
        self.assertEqual(summary_open["data"]["total_tickets"], 8)
        self.assertEqual(summary_open["data"]["filters"]["status"], "open")
