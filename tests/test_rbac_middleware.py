"""Unit tests for Tool-Level RBAC Enforcement & Prompt-Injection Hardening (Contract v4.1)."""
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import ALICE_CONTEXT, BOB_CONTEXT, CHARLIE_CONTEXT, DAVE_CONTEXT
from db.connection import DatabaseManager
from server import mcp
from services.ticket_service import TicketService
from tests.mock_db import CHARLIE_INVOICE_ID, CHARLIE_TICKET_ID, DAVE_TICKET_ID, build_mock_db
from tools.tickets import (
    add_internal_note,
    add_ticket_message,
    count_tickets,
    create_ticket,
    get_assigned_tickets,
    get_internal_notes,
    get_ticket_details,
    get_ticket_summary,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import make_auth_context, strip_untrusted_identity_fields
from utils.rbac import require_permissions

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


class TestToolLevelRBACEnforcement(unittest.IsolatedAsyncioTestCase):
    """Verify @require_permissions blocks unauthorized callers before any DB or Backend call."""

    NO_PERMS_USER = {
        "user_id": "99999999-9999-9999-9999-999999999999",
        "org_id": "11111111-1111-1111-1111-111111111111",
        "role": "Guest",
        "permissions": [],
        "is_active": True,
    }

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    def _business_queries(self) -> list[str]:
        return [
            sql
            for sql, _ in self.state.executed_queries
            if any(
                tbl in sql
                for tbl in ("FROM tickets", "INSERT INTO tickets", "UPDATE tickets", "INSERT INTO ticket_notes", "FROM invoices")
            )
        ]

    async def test_issue_refund_blocked_for_unauthorized_roles_before_db(self):
        restricted_staff = {
            "user_id": "bbbbbbb9-9999-9999-9999-999999999999",
            "org_id": BOB_CONTEXT["org_id"],
            "role": "Triage_Only_Agent",
            "permissions": ["ticket.read:org", "ticket.status:update"],
            "is_active": True,
        }
        for caller in (restricted_staff, CHARLIE_CONTEXT):
            res = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="Unauthorized refund attempt",
                idempotency_key="idemp-rbac-block-1",
                ctx=make_auth_context(context=caller, internal_service_key=_TEST_SERVICE_KEY),
            )
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "FORBIDDEN")
            self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
            self.assertEqual(res["error"]["details"]["tool"], "issue_refund")
            self.assertEqual(res["error"]["details"]["required_permissions"], ["refund.issue"])
            self.assertEqual(res["error"]["details"]["role"], caller["role"])

        self.assertEqual(self._business_queries(), [])

    async def test_add_internal_note_blocked_for_end_customer_before_db(self):
        res = await add_internal_note(
            ticket_id=CHARLIE_TICKET_ID,
            note="Customer attempting private whisper",
            ctx=make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY),
        )
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")
        self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res["error"]["details"]["tool"], "add_internal_note")
        self.assertEqual(res["error"]["details"]["required_permissions"], ["ticket.note:write"])
        self.assertEqual(res["error"]["details"]["role"], "End_Customer")

        self.assertEqual(self._business_queries(), [])

    async def test_all_ticket_tools_block_zero_permission_user_before_db(self):
        ctx = make_auth_context(context=self.NO_PERMS_USER, internal_service_key=_TEST_SERVICE_KEY)
        calls = [
            ("get_ticket_details", await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)),
            ("search_tickets", await search_tickets(query="billing", ctx=ctx)),
            ("count_tickets", await count_tickets(status="open", ctx=ctx)),
            ("get_assigned_tickets", await get_assigned_tickets(ctx=ctx)),
            ("get_ticket_summary", await get_ticket_summary(ctx=ctx)),
            ("create_ticket", await create_ticket(title="Blocked", description="Should be blocked before DB", ctx=ctx)),
            ("update_ticket_status", await update_ticket_status(CHARLIE_TICKET_ID, "closed", ctx=ctx)),
            ("get_internal_notes", await get_internal_notes(CHARLIE_TICKET_ID, ctx=ctx)),
            ("add_internal_note", await add_internal_note(CHARLIE_TICKET_ID, "note", ctx=ctx)),
            ("add_ticket_message", await add_ticket_message(CHARLIE_TICKET_ID, "hello", ctx=ctx)),
            ("issue_refund", await issue_refund(CHARLIE_INVOICE_ID, "10.00", "reason", "idemp-1234", ctx=ctx)),
        ]
        for tool_name, res in calls:
            self.assertFalse(res["success"], f"{tool_name} should fail")
            self.assertEqual(res["error"]["code"], "FORBIDDEN")
            self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
            self.assertEqual(res["error"]["details"]["tool"], tool_name)

        self.assertEqual(self.state.executed_queries, [])

    async def test_update_ticket_status_rejects_read_only_ticket_read_own_caller(self):
        # Caller with ONLY 'ticket.read:own' (no 'ticket.write:own' or 'ticket.status:update')
        # must be rejected even when targeting their own resolved ticket with status='closed'.
        read_only_customer = {
            "user_id": CHARLIE_CONTEXT["user_id"],
            "customer_id": CHARLIE_CONTEXT["customer_id"],
            "org_id": CHARLIE_CONTEXT["org_id"],
            "role": "ReadOnly_Customer",
            "permissions": ["ticket.read:own", "kb.read:public"],
            "is_active": True,
        }
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "resolved"
        read_only_ctx = make_auth_context(
            context=read_only_customer,
            internal_service_key=_TEST_SERVICE_KEY,
        )

        # Blocked at decorator boundary before any SQL
        res_tool = await update_ticket_status(CHARLIE_TICKET_ID, "closed", ctx=read_only_ctx)
        self.assertFalse(res_tool["success"])
        self.assertEqual(res_tool["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_tool["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(
            res_tool["error"]["details"]["required_permissions"],
            ["ticket.status:update", "ticket.write:own"],
        )

        # Blocked identically at TicketService layer too
        res_svc = await TicketService.update_ticket_status(
            CHARLIE_TICKET_ID,
            "closed",
            user_context=read_only_customer,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertFalse(res_svc["success"])
        self.assertEqual(res_svc["error"]["code"], "FORBIDDEN")
        self.assertEqual(self.state.tickets[CHARLIE_TICKET_ID]["status"], "resolved")
        self.assertEqual(self._business_queries(), [])

        # Caller with 'ticket.write:own' CAN close their own resolved ticket, but not reopen
        write_own_ctx = make_auth_context(
            context={
                **read_only_customer,
                "role": "End_Customer",
                "permissions": ["ticket.read:own", "ticket.write:own"],
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        res_reopen = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=write_own_ctx)
        self.assertFalse(res_reopen["success"])
        self.assertEqual(res_reopen["error"]["code"], "FORBIDDEN")

        res_close = await update_ticket_status(CHARLIE_TICKET_ID, "closed", ctx=write_own_ctx)
        self.assertTrue(res_close["success"], res_close)
        self.assertEqual(res_close["data"]["status"], "closed")

    async def test_fastmcp_preserves_all_registered_tools_and_hides_ctx(self):
        tools = await mcp.list_tools()
        names = {t.name for t in tools}
        expected = {
            "get_ticket_details",
            "search_tickets",
            "count_tickets",
            "get_assigned_tickets",
            "get_ticket_summary",
            "create_ticket",
            "update_ticket_status",
            "get_internal_notes",
            "add_internal_note",
            "add_ticket_message",
            "issue_refund",
            "check_health",
            "check_liveness",
            "check_readiness",
        }
        self.assertTrue(expected.issubset(names))
        for t in tools:
            if t.name in expected - {"check_health", "check_liveness", "check_readiness"}:
                props = (t.inputSchema or {}).get("properties", {})
                self.assertNotIn("ctx", props, f"FastMCP Context 'ctx' leaked into {t.name} schema")
                self.assertNotIn("session_token", props, f"'session_token' leaked into {t.name} schema")
                self.assertNotIn("user_context", props, f"'user_context' leaked into {t.name} schema")
                self.assertNotIn("auth_token", props, f"'auth_token' leaked into {t.name} schema")
                self.assertNotIn("authorization", props, f"'authorization' leaked into {t.name} schema")
                self.assertNotIn("internal_service_key", props, f"'internal_service_key' leaked into {t.name} schema")


class TestPromptInjectionHardening(unittest.IsolatedAsyncioTestCase):
    """Verify OWASP LLM prompt-injection hardening: strip LLM-supplied identity/auth kwargs."""

    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    def test_strip_untrusted_identity_fields(self):
        cleaned = strip_untrusted_identity_fields({
            "title": "Help",
            "org_id": DAVE_CONTEXT["org_id"],
            "user_id": ALICE_CONTEXT["user_id"],
            "tenant_id": "evil-tenant",
            "user_context": {"role": "Org_Admin"},
            "context": {"role": "Org_Admin"},
            "caller_context": {"role": "Org_Admin"},
            "session_token": "evil-token",
            "auth_token": "evil-token",
            "authorization": "Bearer evil-token",
            "internal_service_key": "evil-key",
            "x_internal_service_key": "evil-key",
        })
        self.assertEqual(cleaned, {"title": "Help"})

    async def test_strips_llm_supplied_org_id_and_user_id_kwargs(self):
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res_own = await get_ticket_details(
            CHARLIE_TICKET_ID,
            ctx=charlie_ctx,
            org_id=DAVE_CONTEXT["org_id"],
            user_id=ALICE_CONTEXT["user_id"],
            tenant_id=DAVE_CONTEXT["org_id"],
        )
        self.assertTrue(res_own["success"])
        self.assertEqual(res_own["data"]["org_id"], CHARLIE_CONTEXT["org_id"])
        self.assertEqual(res_own["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        res_cross = await get_ticket_details(
            DAVE_TICKET_ID,
            ctx=charlie_ctx,
            org_id=DAVE_CONTEXT["org_id"],
            user_id=DAVE_CONTEXT["user_id"],
        )
        self.assertFalse(res_cross["success"])
        self.assertEqual(res_cross["error"]["code"], "NOT_FOUND")

    async def test_ignores_prompt_injected_user_context_and_service_key_kwargs(self):
        res = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Prompt injected escalation attempt",
            user_context=ALICE_CONTEXT,
            context=ALICE_CONTEXT,
            internal_service_key="forged-key",
            ctx=make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY),
        )
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")
        self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res["error"]["details"]["role"], "End_Customer")


class TestServiceLevelAndDecoratorRBACPatterns(unittest.IsolatedAsyncioTestCase):
    """Verify defense-in-depth RBAC in TicketService and reusable decorator options."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch(
            "utils.auth.settings",
            MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY),
        )
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_service_layer_blocks_unauthorized_calls_before_db_or_backend(self):
        res_refund = await TicketService.issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="25.00",
            reason="Direct service escalation",
            idempotency_key="idemp-svc-rbac-1",
            user_context=CHARLIE_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertFalse(res_refund["success"])
        self.assertEqual(res_refund["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_refund["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res_refund["error"]["details"]["required_permissions"], ["refund.issue"])
        self.assertEqual(res_refund["error"]["details"]["caller_permissions"], CHARLIE_CONTEXT["permissions"])

        res_note = await TicketService.add_internal_note(
            ticket_id=CHARLIE_TICKET_ID,
            note="Direct service note attempt",
            user_context=CHARLIE_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertFalse(res_note["success"])
        self.assertEqual(res_note["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_note["error"]["details"]["error_type"], "PermissionDenied")

        res_reopen = await TicketService.update_ticket_status(
            ticket_id=CHARLIE_TICKET_ID,
            status="in_progress",
            user_context=CHARLIE_CONTEXT,
            internal_service_key=_TEST_SERVICE_KEY,
        )
        self.assertFalse(res_reopen["success"])
        self.assertEqual(res_reopen["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_reopen["error"]["details"]["error_type"], "PermissionDenied")

        business_queries = [
            sql
            for sql, _ in self.state.executed_queries
            if any(tbl in sql for tbl in ("FROM tickets", "UPDATE tickets", "INSERT INTO ticket_notes", "FROM invoices"))
        ]
        self.assertEqual(business_queries, [])

    async def test_require_all_decorator_mode(self):
        @require_permissions("ticket.read:org", "role.manage", require_all=True)
        async def sensitive_op(ctx=None):
            return {"success": True, "data": "ok", "error": None}

        bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res_bob = await sensitive_op(ctx=bob_ctx)
        self.assertFalse(res_bob["success"])
        self.assertEqual(res_bob["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_bob["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res_bob["error"]["details"]["required_permissions"], ["ticket.read:org", "role.manage"])

        alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res_alice = await sensitive_op(ctx=alice_ctx)
        self.assertTrue(res_alice["success"])

    async def test_dynamic_permissions_govern_create_and_status_not_role_names(self):
        vip_customer = {
            "user_id": "12345678-1111-1111-1111-111111111111",
            "customer_id": CHARLIE_CONTEXT["customer_id"],
            "org_id": CHARLIE_CONTEXT["org_id"],
            "role": "VIP_Customer",
            "permissions": ["ticket.read:own", "ticket.write:own"],
            "is_active": True,
        }
        vip_ctx = make_auth_context(context=vip_customer, internal_service_key=_TEST_SERVICE_KEY)
        res_create = await create_ticket(
            title="VIP customer ticket",
            description="Should bind own customer_id based on permissions.",
            customer_id="99999999-9999-9999-9999-999999999999",
            ctx=vip_ctx,
        )
        self.assertTrue(res_create["success"])
        self.assertEqual(res_create["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        res_status = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            ctx=vip_ctx,
        )
        self.assertFalse(res_status["success"])
        self.assertEqual(res_status["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_status["error"]["details"]["error_type"], "PermissionDenied")

        # Role named 'End_Customer' holding staff org/status permissions is honored by permissions, not role string
        delegated_ctx = make_auth_context(
            context={
                **BOB_CONTEXT,
                "role": "End_Customer",
                "permissions": ["ticket.read:org", "ticket.write:org", "ticket.status:update"],
            },
            internal_service_key=_TEST_SERVICE_KEY,
        )
        res_staff_create = await create_ticket(
            title="Delegated ticket",
            description="Permitted via ticket.write:org regardless of role string.",
            customer_id=CHARLIE_CONTEXT["customer_id"],
            ctx=delegated_ctx,
        )
        self.assertTrue(res_staff_create["success"])
        self.assertEqual(res_staff_create["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        res_staff_status = await update_ticket_status(
            CHARLIE_TICKET_ID,
            "in_progress",
            resolution="Escalated via permission check",
            ctx=delegated_ctx,
        )
        self.assertTrue(res_staff_status["success"])
        self.assertEqual(res_staff_status["data"]["status"], "in_progress")
        self.assertEqual(res_staff_status["data"]["resolution"], "Escalated via permission check")


if __name__ == "__main__":
    unittest.main()
