"""Unit tests for the 8 canonical MCP tools (direct PostgreSQL + Backend-only refunds)."""
import hashlib
import hmac
import json
import unittest
from unittest.mock import MagicMock, patch

import httpx

from data.mock_identities import ALICE_CONTEXT, BOB_CONTEXT, CHARLIE_CONTEXT, DAVE_CONTEXT
from db.connection import DatabaseManager
from tests.mock_db import CHARLIE_INVOICE_ID, CHARLIE_TICKET_ID, OTHER_ORG_A_TICKET_ID, build_mock_db
from tools.tickets import (
    add_internal_note,
    add_ticket_message,
    create_ticket,
    get_internal_notes,
    get_ticket_details,
    get_ticket_messages,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import _REQUEST_IDEMPOTENCY_KEY, make_auth_context

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings_mock() -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY)


def _billing_settings_mock(
    *,
    backend_url: str = "http://backend.local",
    service_key: str = _TEST_SERVICE_KEY,
    service_id: str = "mcp-service",
) -> MagicMock:
    return MagicMock(
        BACKEND_URL=backend_url,
        INTERNAL_SERVICE_KEY=service_key,
        INTERNAL_SERVICE_ID=service_id,
        BACKEND_TIMEOUT=5.0,
    )


class TestGetTicketDetails(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings_mock())
        self._auth_patch.start()
        self.ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_get_existing_ticket(self):
        result = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["data"]["id"], CHARLIE_TICKET_ID)

    async def test_ticket_not_found(self):
        result = await get_ticket_details("99999999-9999-9999-9999-999999999999", ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertIsNone(result["data"])
        self.assertEqual(result["error"]["code"], "NOT_FOUND")

    async def test_validation_error_zero(self):
        result = await get_ticket_details(0, ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")

    async def test_validation_error_negative(self):
        result = await get_ticket_details(-5, ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


class TestSearchTickets(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings_mock())
        self._auth_patch.start()
        self.ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_search_all_default(self):
        result = await search_tickets(ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertIsInstance(result["data"]["items"], list)

    async def test_search_by_query_matching(self):
        result = await search_tickets(query="subscription", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]["items"]), 1)

    async def test_search_by_query_non_matching(self):
        result = await search_tickets(query="nonexistent_xyz_phrase", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertEqual(len(result["data"]["items"]), 0)

    async def test_search_by_status_and_category(self):
        result = await search_tickets(status="open", category="billing", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]["items"]), 1)
        for ticket in result["data"]["items"]:
            self.assertEqual(ticket["status"].lower(), "open")
            self.assertEqual(ticket["category"].lower(), "billing")


class TestCreateAndModifyTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings_mock())
        self._auth_patch.start()
        self.ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_create_ticket_success(self):
        result = await create_ticket(
            title="Cannot connect to API",
            description="API endpoint returning 504 gateway timeout.",
            category="technical",
            priority="urgent",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            ctx=self.ctx,
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["category"], "technical")
        self.assertEqual(result["data"]["priority"], "urgent")
        self.assertEqual(result["data"]["channel"], "chat")

        explicit_web = await create_ticket(
            title="Web portal ticket",
            description="Explicitly passed web channel remains supported.",
            category="billing",
            channel="web",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            ctx=self.ctx,
        )
        self.assertTrue(explicit_web["success"])
        self.assertEqual(explicit_web["data"]["channel"], "web")

        missing_cust = await create_ticket(
            title="Missing customer id",
            description="Staff caller must provide a valid customer UUID.",
            category="technical",
            ctx=self.ctx,
        )
        self.assertFalse(missing_cust["success"])
        self.assertEqual(missing_cust["error"]["code"], "VALIDATION_ERROR")

    async def test_update_status_uses_resolution_contract_field(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        result = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "resolved",
            resolution="Applied billing credit and verified subscription sync.",
            ctx=self.ctx,
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["status"], "resolved")
        self.assertEqual(
            result["data"]["resolution"],
            "Applied billing credit and verified subscription sync.",
        )

    async def test_update_status_invalid_status(self):
        result = await update_ticket_status(CHARLIE_TICKET_ID, "flying_in_space", ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")

    async def test_create_ticket_round_robin_and_availability(self):
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        # Org A has Alice (aaaaaaa1...) and Bob (bbbbbbb1...) ordered by users.id ASC
        t1 = await create_ticket(
            title="Round robin ticket 1",
            description="Testing automatic round-robin assignment #1",
            category="technical",
            ctx=charlie_ctx,
        )
        t2 = await create_ticket(
            title="Round robin ticket 2",
            description="Testing automatic round-robin assignment #2",
            category="billing",
            ctx=charlie_ctx,
        )
        t3 = await create_ticket(
            title="Round robin ticket 3",
            description="Testing automatic round-robin wraps cleanly",
            category="technical",
            ctx=charlie_ctx,
        )
        self.assertTrue(t1["success"])
        self.assertTrue(t2["success"])
        self.assertTrue(t3["success"])
        self.assertEqual(t1["data"]["assigned_agent_id"], ALICE_CONTEXT["user_id"])
        self.assertEqual(t2["data"]["assigned_agent_id"], BOB_CONTEXT["user_id"])
        self.assertEqual(t3["data"]["assigned_agent_id"], ALICE_CONTEXT["user_id"])

        # Mark Alice unavailable; next ticket must go to Bob
        self.state.users[ALICE_CONTEXT["user_id"]]["is_available"] = False
        t4 = await create_ticket(
            title="Round robin ticket 4",
            description="Unavailable agents are skipped cleanly",
            category="technical",
            ctx=charlie_ctx,
        )
        self.assertTrue(t4["success"])
        self.assertEqual(t4["data"]["assigned_agent_id"], BOB_CONTEXT["user_id"])


class TestContractV41ToolsAndIdempotency(unittest.IsolatedAsyncioTestCase):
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

    async def test_get_internal_notes_rbac_and_chronological_order(self):
        denied = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")

        cross_org = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.dave_ctx)
        self.assertFalse(cross_org["success"])
        self.assertEqual(cross_org["error"]["code"], "NOT_FOUND")

        n1 = await add_internal_note(CHARLIE_TICKET_ID, "First staff note", ctx=self.bob_ctx)
        n2 = await add_internal_note(CHARLIE_TICKET_ID, "Second staff note", ctx=self.alice_ctx)
        self.assertTrue(n1["success"] and n2["success"])

        notes_res = await get_internal_notes(CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(notes_res["success"])
        self.assertEqual([n["note"] for n in notes_res["data"]["items"]], ["First staff note", "Second staff note"])

    async def test_add_ticket_message_rbac_and_ticket_details_messages(self):
        c_msg = await add_ticket_message(CHARLIE_TICKET_ID, "Customer follow-up", ctx=self.charlie_ctx)
        self.assertTrue(c_msg["success"], c_msg)
        self.assertEqual(c_msg["data"]["sender_type"], "customer")
        self.assertEqual(c_msg["data"]["sender_id"], CHARLIE_CONTEXT["user_id"])
        self.assertIsNone(self.state.tickets[CHARLIE_TICKET_ID]["first_response_at"])

        spoof_sender = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Spoofed staff msg",
            sender_type="support_agent",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(spoof_sender["success"])
        self.assertEqual(spoof_sender["error"]["code"], "FORBIDDEN")

        spoof_ai = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Direct non-escalation AI spoof",
            sender_type="ai_agent",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(spoof_ai["success"])
        self.assertEqual(spoof_ai["error"]["code"], "FORBIDDEN")

        esc_ai = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Escalation transcript AI turn",
            sender_type="ai_agent",
            idempotency_key="job-123:escalation:msg:1",
            ctx=self.charlie_ctx,
        )
        self.assertTrue(esc_ai["success"], esc_ai)
        self.assertEqual(esc_ai["data"]["sender_type"], "ai_agent")
        self.assertIsNone(esc_ai["data"]["sender_id"])

        other_ticket = await add_ticket_message(OTHER_ORG_A_TICKET_ID, "Snooping", ctx=self.charlie_ctx)
        self.assertFalse(other_ticket["success"])
        self.assertEqual(other_ticket["error"]["code"], "NOT_FOUND")

        ai_msg = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Automated AI triage reply",
            sender_type="ai_agent",
            ctx=self.bob_ctx,
        )
        self.assertTrue(ai_msg["success"], ai_msg)
        self.assertEqual(ai_msg["data"]["sender_type"], "ai_agent")
        self.assertIsNone(ai_msg["data"]["sender_id"])
        self.assertIsNotNone(self.state.tickets[CHARLIE_TICKET_ID]["first_response_at"])

        await add_internal_note(CHARLIE_TICKET_ID, "Private whisper", ctx=self.bob_ctx)
        details = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(details["success"], details)
        bodies = [m["body"] for m in details["data"]["messages"]]
        self.assertEqual(
            bodies,
            [
                "Customer follow-up",
                "Escalation transcript AI turn",
                "Automated AI triage reply",
            ],
        )

    async def test_mutating_tools_operation_idempotency_replay(self):
        before_tickets = len(self.state.tickets)
        t1 = await create_ticket(
            title="Idempotent create",
            description="Testing duplicate delivery protection.",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="job-1:create-1",
            ctx=self.bob_ctx,
        )
        t2 = await create_ticket(
            title="Idempotent create",
            description="Testing duplicate delivery protection.",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="job-1:create-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(t1["success"] and t2["success"])
        self.assertEqual(t1["data"]["id"], t2["data"]["id"])
        self.assertEqual(len(self.state.tickets), before_tickets + 1)

        n1 = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Idempotent staff note",
            idempotency_key="job-1:note-1",
            ctx=self.bob_ctx,
        )
        n2 = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Idempotent staff note",
            idempotency_key="job-1:note-1",
            ctx=self.bob_ctx,
        )
        self.assertEqual(n1["data"]["id"], n2["data"]["id"])
        self.assertEqual(len(self.state.notes), 1)

        meta_ctx = make_auth_context(
            context=BOB_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
            idempotency_key="job-1:msg-meta",
        )
        m1 = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Idempotent staff reply",
            sender_type="support_agent",
            ctx=meta_ctx,
        )
        m2 = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Idempotent staff reply",
            sender_type="support_agent",
            ctx=meta_ctx,
        )
        self.assertEqual(m1["data"]["id"], m2["data"]["id"])
        self.assertEqual(len(self.state.ticket_messages), 1)
        self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())

        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        s1 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            idempotency_key="job-1:status-1",
            ctx=self.bob_ctx,
        )
        s2 = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            idempotency_key="job-1:status-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(s1["success"] and s2["success"])
        self.assertEqual(s1["data"]["status"], "in_progress")
        self.assertEqual(s2["data"]["status"], "in_progress")

    async def test_mutating_tools_idempotency_conflict_on_different_parameters(self):
        # 1. create_ticket: same key + different parameters -> CONFLICT
        c_ok = await create_ticket(
            title="Original idempotent ticket",
            description="Initial ticket payload description.",
            category="billing",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="idemp-conflict-create-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(c_ok["success"], c_ok)
        ticket_count = len(self.state.tickets)

        c_conflict = await create_ticket(
            title="Different ticket title",
            description="Initial ticket payload description.",
            category="billing",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            idempotency_key="idemp-conflict-create-1",
            ctx=self.bob_ctx,
        )
        self.assertFalse(c_conflict["success"])
        self.assertEqual(c_conflict["error"]["code"], "CONFLICT")
        self.assertEqual(len(self.state.tickets), ticket_count)

        # 2. update_ticket_status: ticket A resolved, then reused key for ticket B closed -> CONFLICT
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        self.state.tickets[OTHER_ORG_A_TICKET_ID]["status"] = "open"
        u_ok = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "resolved",
            resolution="Resolved ticket A",
            idempotency_key="idemp-conflict-status-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(u_ok["success"], u_ok)

        u_replay = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "resolved",
            resolution="Resolved ticket A",
            idempotency_key="idemp-conflict-status-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(u_replay["success"])
        self.assertEqual(u_replay["data"]["id"], CHARLIE_TICKET_ID)

        u_conflict = await update_ticket_status(
            OTHER_ORG_A_TICKET_ID,
            "closed",
            idempotency_key="idemp-conflict-status-1",
            ctx=self.bob_ctx,
        )
        self.assertFalse(u_conflict["success"])
        self.assertEqual(u_conflict["error"]["code"], "CONFLICT")
        self.assertEqual(self.state.tickets[OTHER_ORG_A_TICKET_ID]["status"], "open")

        # 3. add_internal_note: same key + different note -> CONFLICT
        n_ok = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Original internal note",
            idempotency_key="idemp-conflict-note-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(n_ok["success"], n_ok)
        notes_count = len(self.state.notes)

        n_conflict = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Mutated internal note",
            idempotency_key="idemp-conflict-note-1",
            ctx=self.bob_ctx,
        )
        self.assertFalse(n_conflict["success"])
        self.assertEqual(n_conflict["error"]["code"], "CONFLICT")
        self.assertEqual(len(self.state.notes), notes_count)

        # 4. add_ticket_message: same key + different body/sender_type -> CONFLICT
        m_ok = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Original message body",
            sender_type="support_agent",
            idempotency_key="idemp-conflict-msg-1",
            ctx=self.bob_ctx,
        )
        self.assertTrue(m_ok["success"], m_ok)
        msg_count = len(self.state.ticket_messages)

        m_conflict = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Different message body",
            sender_type="support_agent",
            idempotency_key="idemp-conflict-msg-1",
            ctx=self.bob_ctx,
        )
        self.assertFalse(m_conflict["success"])
        self.assertEqual(m_conflict["error"]["code"], "CONFLICT")
        self.assertEqual(len(self.state.ticket_messages), msg_count)

    async def test_get_ticket_messages_scoping_pagination_and_privacy(self):
        from data.mock_identities import DAVE_CONTEXT
        from db.connection import DatabaseUnavailableError

        # 1. Fail-closed auth & RBAC before DB
        unauth = await get_ticket_messages(CHARLIE_TICKET_ID)
        self.assertFalse(unauth["success"])
        self.assertEqual(unauth["error"]["code"], "UNAUTHORIZED")
        self.assertEqual(self.state.executed_queries, [])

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
        denied = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=no_perms_ctx)
        self.assertFalse(denied["success"])
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")
        self.assertEqual(denied["error"]["details"]["tool"], "get_ticket_messages")
        self.assertEqual(self.state.executed_queries, [])

        # 2. Invalid UUID rejected before DB
        bad_uuid = await get_ticket_messages("not-a-uuid", ctx=self.charlie_ctx)
        self.assertFalse(bad_uuid["success"])
        self.assertEqual(bad_uuid["error"]["code"], "VALIDATION_ERROR")
        self.assertEqual(self.state.executed_queries, [])

        # 3. Seed 3 public messages + 1 internal note on Charlie's ticket, plus 1 on another customer's ticket
        await add_ticket_message(CHARLIE_TICKET_ID, "First customer message", sender_type="customer", ctx=self.charlie_ctx)
        await add_ticket_message(CHARLIE_TICKET_ID, "Second staff reply", sender_type="support_agent", ctx=self.bob_ctx)
        await add_ticket_message(CHARLIE_TICKET_ID, "Third AI follow-up", sender_type="ai_agent", ctx=self.bob_ctx)
        await add_internal_note(CHARLIE_TICKET_ID, "Strictly private internal note", ctx=self.bob_ctx)
        await add_ticket_message(OTHER_ORG_A_TICKET_ID, "Priya foreign message", sender_type="support_agent", ctx=self.bob_ctx)

        # Charlie sees only chronological public messages (never internal notes)
        charlie_msgs = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(charlie_msgs["success"], charlie_msgs)
        self.assertEqual(
            [m["body"] for m in charlie_msgs["data"]["items"]],
            ["First customer message", "Second staff reply", "Third AI follow-up"],
        )
        self.assertEqual(
            [m["sender_type"] for m in charlie_msgs["data"]["items"]],
            ["customer", "support_agent", "ai_agent"],
        )

        # Pagination slices cleanly (both cursor and legacy offset compatibility)
        page1 = await get_ticket_messages(CHARLIE_TICKET_ID, limit=2, offset=0, ctx=self.charlie_ctx)
        self.assertTrue(page1["success"])
        self.assertEqual([m["body"] for m in page1["data"]["items"]], ["First customer message", "Second staff reply"])
        self.assertTrue(page1["data"]["has_next"])
        self.assertIsNotNone(page1["data"]["next_cursor"])

        page2_cursor = await get_ticket_messages(
            CHARLIE_TICKET_ID,
            limit=2,
            cursor=page1["data"]["next_cursor"],
            ctx=self.charlie_ctx,
        )
        self.assertTrue(page2_cursor["success"], page2_cursor)
        self.assertEqual([m["body"] for m in page2_cursor["data"]["items"]], ["Third AI follow-up"])
        self.assertFalse(page2_cursor["data"]["has_next"])
        self.assertTrue(page2_cursor["data"]["has_previous"])

        page2 = await get_ticket_messages(CHARLIE_TICKET_ID, limit=2, offset=2, ctx=self.charlie_ctx)
        self.assertTrue(page2["success"])
        self.assertEqual([m["body"] for m in page2["data"]["items"]], ["Third AI follow-up"])

        page_empty = await get_ticket_messages(CHARLIE_TICKET_ID, limit=10, offset=5, ctx=self.charlie_ctx)
        self.assertTrue(page_empty["success"])
        self.assertEqual(page_empty["data"]["items"], [])

        # Staff (ticket.read:org) reads any ticket in same org
        staff_charlie = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(staff_charlie["success"])
        self.assertEqual(len(staff_charlie["data"]["items"]), 3)

        staff_other = await get_ticket_messages(OTHER_ORG_A_TICKET_ID, ctx=self.bob_ctx)
        self.assertTrue(staff_other["success"])
        self.assertEqual([m["body"] for m in staff_other["data"]["items"]], ["Priya foreign message"])

        # Same-org foreign ticket, unlinked customer, and cross-org caller -> NOT_FOUND
        charlie_foreign = await get_ticket_messages(OTHER_ORG_A_TICKET_ID, ctx=self.charlie_ctx)
        self.assertFalse(charlie_foreign["success"])
        self.assertEqual(charlie_foreign["error"]["code"], "NOT_FOUND")

        unlinked_ctx = make_auth_context(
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
        unlinked = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=unlinked_ctx)
        self.assertFalse(unlinked["success"])
        self.assertEqual(unlinked["error"]["code"], "NOT_FOUND")

        dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        cross_org = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=dave_ctx)
        self.assertFalse(cross_org["success"])
        self.assertEqual(cross_org["error"]["code"], "NOT_FOUND")

        # 4. DB unavailability maps to SERVICE_UNAVAILABLE
        def failing_factory():
            raise DatabaseUnavailableError("PostgreSQL unreachable")

        DatabaseManager.set_connection_factory(failing_factory)
        unavailable = await get_ticket_messages(CHARLIE_TICKET_ID, ctx=self.bob_ctx)
        self.assertFalse(unavailable["success"])
        self.assertEqual(unavailable["error"]["code"], "SERVICE_UNAVAILABLE")


class TestContractV41BillingRefunds(unittest.IsolatedAsyncioTestCase):
    """Verify Backend-only HMAC-signed refund delegation and idempotency key consumption."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings_mock())
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_backend_hmac_signing_approval_forwarding_and_zero_sql(self):
        seen_requests: list[tuple[str, dict[str, str], dict]] = []
        idemp_cache: dict[str, dict] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            raw_body = request.content
            headers = dict(request.headers)
            body_json = json.loads(raw_body.decode("utf-8"))
            seen_requests.append((str(request.url), headers, body_json))

            service_id = headers["x-service-id"]
            ts = headers["x-timestamp"]
            body_hash = hashlib.sha256(raw_body).hexdigest()
            canonical = f"{service_id}:{ts}:POST:{request.url.path}:{body_hash}"
            expected_sig = hmac.new(
                _TEST_SERVICE_KEY.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(headers["x-service-signature"], expected_sig):
                return httpx.Response(401, json={"detail": "Invalid internal service signature"})

            idemp = body_json["idempotency_key"]
            if idemp in idemp_cache:
                return httpx.Response(200, json={**idemp_cache[idemp], "idempotent_replay": True})

            resp_data = {
                "refund_id": "refund-backend-001",
                "invoice_id": CHARLIE_INVOICE_ID,
                "amount": body_json["amount"],
                "status": "partially_refunded",
                "refunded_amount": body_json["amount"],
                "remaining_balance": "450.00",
                "idempotency_key": idemp,
                "approval_token_forwarded": bool(body_json.get("approval_token")),
                "message": "Refund executed by Backend financial authority",
            }
            idemp_cache[idemp] = resp_data
            return httpx.Response(200, json=resp_data)

        real_async_client = httpx.AsyncClient
        transport = httpx.MockTransport(handler)
        mock_billing_settings = _billing_settings_mock()
        alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=transport, **kw),
        ):
            # 1. <= $100 delegates via HMAC-signed POST without any Bearer token or local SQL
            res_small = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="Autonomous billing adjustment",
                idempotency_key="idemp-hmac-001",
                ctx=alice_ctx,
            )
            self.assertTrue(res_small["success"], res_small)
            self.assertEqual(res_small["data"]["refunded_amount"], "50.00")
            self.assertEqual(
                seen_requests[-1][0],
                f"http://backend.local/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund",
            )
            self.assertNotIn("authorization", seen_requests[-1][1])
            self.assertEqual(seen_requests[-1][1]["x-service-id"], "mcp-service")
            self.assertEqual(seen_requests[-1][2]["actor_id"], ALICE_CONTEXT["user_id"])
            self.assertEqual(seen_requests[-1][2]["org_id"], ALICE_CONTEXT["org_id"])
            self.assertEqual(self.state.executed_queries, [])

            # 2. > $100 without approval_token returns REQUIRES_APPROVAL without hitting Backend
            req_count_before = len(seen_requests)
            res_hitl = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="250.00",
                reason="Over limit without approval token",
                idempotency_key="idemp-hitl-no-tok",
                ctx=alice_ctx,
            )
            self.assertFalse(res_hitl["success"])
            self.assertEqual(res_hitl["error"]["code"], "REQUIRES_APPROVAL")
            self.assertEqual(len(seen_requests), req_count_before)

            # 3. > $100 WITH approval_token forwards cleanly to Backend /internal/invoices/{id}/refund
            res_approved = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="250.00",
                reason="Admin-approved high-value refund",
                idempotency_key="idemp-hitl-with-tok",
                approval_token="backend-issued-approval-tok-xyz",
                ctx=make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY),
            )
            self.assertTrue(res_approved["success"], res_approved)
            self.assertEqual(seen_requests[-1][2]["approval_token"], "backend-issued-approval-tok-xyz")
            self.assertEqual(self.state.executed_queries, [])

            # 4. Out-of-band _REQUEST_IDEMPOTENCY_KEY from _meta and Idempotency-Key HTTP header
            oob_meta_ctx = make_auth_context(
                context=BOB_CONTEXT,
                internal_service_key=_TEST_SERVICE_KEY,
                idempotency_key="idemp-oob-meta-1",
            )
            res_oob1 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="30.00",
                reason="Out of band idempotency meta",
                ctx=oob_meta_ctx,
            )
            res_oob2 = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="30.00",
                reason="Out of band idempotency meta",
                ctx=oob_meta_ctx,
            )
            self.assertTrue(res_oob1["success"] and res_oob2["success"])
            self.assertEqual(seen_requests[-1][2]["idempotency_key"], "idemp-oob-meta-1")
            self.assertTrue(res_oob2["data"]["idempotent_replay"])

            oob_hdr_ctx = make_auth_context(
                headers={
                    "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                    "X-User-Context": json.dumps(BOB_CONTEXT),
                    "Idempotency-Key": "idemp-oob-hdr-1",
                },
            )
            res_hdr = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="20.00",
                reason="Out of band HTTP header",
                ctx=oob_hdr_ctx,
            )
            self.assertTrue(res_hdr["success"], res_hdr)
            self.assertEqual(seen_requests[-1][2]["idempotency_key"], "idemp-oob-hdr-1")
            self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())

            # 5. Missing idempotency_key (both arg and out-of-band) -> VALIDATION_ERROR
            res_no_idemp = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="20.00",
                reason="Missing idempotency",
                ctx=alice_ctx,
            )
            self.assertFalse(res_no_idemp["success"])
            self.assertEqual(res_no_idemp["error"]["code"], "VALIDATION_ERROR")

    async def test_backend_unavailable_404_and_missing_url_never_fall_back_to_sql(self):
        real_async_client = httpx.AsyncClient
        mock_billing_settings = _billing_settings_mock()
        alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

        def not_found_route(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"detail": "Not Found"})

        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(not_found_route), **kw),
        ):
            res_unavail = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="Route not deployed yet",
                idempotency_key="idemp-route-404",
                ctx=alice_ctx,
            )
            self.assertFalse(res_unavail["success"])
            self.assertEqual(res_unavail["error"]["code"], "SERVICE_UNAVAILABLE")

        def connect_err(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(connect_err), **kw),
        ):
            res_net = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="Backend down",
                idempotency_key="idemp-net-err",
                ctx=alice_ctx,
            )
            self.assertFalse(res_net["success"])
            self.assertEqual(res_net["error"]["code"], "SERVICE_UNAVAILABLE")

        with patch("services.billing_client.settings", _billing_settings_mock(backend_url="")):
            res_missing_url = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="No URL configured",
                idempotency_key="idemp-no-url",
                ctx=alice_ctx,
            )
            self.assertFalse(res_missing_url["success"])
            self.assertEqual(res_missing_url["error"]["code"], "SERVICE_UNAVAILABLE")

        self.assertEqual(self.state.executed_queries, [])

    async def test_billing_client_http_error_mappings_and_timeout(self):
        real_async_client = httpx.AsyncClient
        mock_billing_settings = _billing_settings_mock()
        alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

        cases = [
            (400, {}, {"detail": "Insufficient refundable balance"}, "BAD_REQUEST"),
            (
                400,
                {},
                {"detail": {"code": "REQUIRES_APPROVAL", "message": "Needs admin approval"}},
                "REQUIRES_APPROVAL",
            ),
            (422, {}, {"detail": "Unprocessable amount precision"}, "VALIDATION_ERROR"),
            (429, {"Retry-After": "30"}, {"detail": "Too many refund requests"}, "RATE_LIMITED"),
            (500, {}, {"detail": "Internal database panic"}, "INTERNAL_ERROR"),
            (502, {}, {"detail": "Bad Gateway"}, "SERVICE_UNAVAILABLE"),
            (503, {}, {"detail": "Service temporarily unavailable"}, "SERVICE_UNAVAILABLE"),
        ]

        for idx, (status_code, resp_headers, body_json, expected_code) in enumerate(cases):
            def _make_handler(sc: int, hdrs: dict[str, str], payload: dict):
                return lambda _req: httpx.Response(sc, headers=hdrs, json=payload)

            mock_transport = httpx.MockTransport(_make_handler(status_code, resp_headers, body_json))
            with patch("services.billing_client.settings", mock_billing_settings), patch(
                "services.billing_client.httpx.AsyncClient",
                side_effect=lambda **kw: real_async_client(transport=mock_transport, **kw),
            ):
                res = await issue_refund(
                    invoice_id=CHARLIE_INVOICE_ID,
                    amount="25.00",
                    reason="HTTP error mapping test",
                    idempotency_key=f"idemp-http-map-{idx}",
                    ctx=alice_ctx,
                )
            self.assertFalse(res["success"], f"Expected failure for HTTP {status_code}")
            self.assertEqual(res["error"]["code"], expected_code, f"Mismatch for HTTP {status_code}: {res}")
            if status_code == 429:
                self.assertEqual(res["error"]["details"]["retryable"], True)
                self.assertEqual(res["error"]["details"]["retry_after"], "30")

        def read_timeout(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("Backend read timed out")

        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(read_timeout), **kw),
        ):
            res_timeout = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="25.00",
                reason="Timeout mapping test",
                idempotency_key="idemp-http-timeout",
                ctx=alice_ctx,
            )
        self.assertFalse(res_timeout["success"])
        self.assertEqual(res_timeout["error"]["code"], "SERVICE_UNAVAILABLE")
        self.assertIn("timed out", res_timeout["error"]["message"].lower())
        self.assertEqual(self.state.executed_queries, [])

    async def test_sign_internal_headers_and_call_backend_refund_helpers(self):
        import os
        from services.billing_client import call_backend_refund, sign_internal_headers

        raw = b'{"actor_id":"a","org_id":"o","amount":"10.00"}'
        headers = sign_internal_headers(
            service_id="mcp-service",
            method="POST",
            path=f"/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund",
            raw_body=raw,
            secret=_TEST_SERVICE_KEY,
        )
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["X-Service-Id"], "mcp-service")
        expected_canonical = (
            f"mcp-service:{headers['X-Timestamp']}:POST:"
            f"/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund:"
            f"{hashlib.sha256(raw).hexdigest()}"
        )
        expected_sig = hmac.new(
            _TEST_SERVICE_KEY.encode("utf-8"),
            expected_canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(headers["X-Service-Signature"], expected_sig)

        captured: list[tuple[str, dict[str, str], bytes]] = []

        def ok_or_fail_handler(request: httpx.Request) -> httpx.Response:
            captured.append((str(request.url), dict(request.headers), request.content))
            if request.headers["x-service-signature"] != expected_sig and b'"amount":"999.99"' in request.content:
                return httpx.Response(400, json={"detail": "Exceeds balance"})
            return httpx.Response(200, json={"refund_id": "ref-direct-1", "status": "refunded"})

        real_async_client = httpx.AsyncClient
        with patch.dict(os.environ, {"INTERNAL_SERVICE_KEY": _TEST_SERVICE_KEY}), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(ok_or_fail_handler), **kw),
        ):
            res = await call_backend_refund(
                backend_base_url="http://support_ai_backend:8000/",
                invoice_id=CHARLIE_INVOICE_ID,
                actor_id=ALICE_CONTEXT["user_id"],
                org_id=ALICE_CONTEXT["org_id"],
                amount="50.00",
                reason="Direct helper call",
                idempotency_key="idemp-direct-helper-1",
            )
            self.assertEqual(res["refund_id"], "ref-direct-1")
            sent_url, sent_headers, sent_body = captured[-1]
            self.assertEqual(
                sent_url,
                f"http://support_ai_backend:8000/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund",
            )
            self.assertEqual(sent_headers["x-service-id"], "mcp-service")
            sent_canonical = (
                f"mcp-service:{sent_headers['x-timestamp']}:POST:"
                f"/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund:"
                f"{hashlib.sha256(sent_body).hexdigest()}"
            )
            expected_sent_sig = hmac.new(
                _TEST_SERVICE_KEY.encode("utf-8"),
                sent_canonical.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(sent_headers["x-service-signature"], expected_sent_sig)

            with self.assertRaises(httpx.HTTPStatusError):
                await call_backend_refund(
                    backend_base_url="http://support_ai_backend:8000",
                    invoice_id=CHARLIE_INVOICE_ID,
                    actor_id=ALICE_CONTEXT["user_id"],
                    org_id=ALICE_CONTEXT["org_id"],
                    amount="999.99",
                    reason="Raises on 400",
                    idempotency_key="idemp-direct-helper-err",
                )


if __name__ == "__main__":
    unittest.main()
