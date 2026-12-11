"""Unit tests for Tool-Level RBAC Enforcement & Prompt-Injection Hardening prior to Backend HTTP calls."""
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
    create_ticket,
    get_internal_notes,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import generate_jwt, make_auth_context, strip_untrusted_identity_fields
from utils.rbac import _resolve_forward_token, require_permissions


class TestToolLevelRBACEnforcement(unittest.IsolatedAsyncioTestCase):
    """Verify @require_permissions blocks unauthorized callers before any Backend business HTTP call."""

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

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    def _business_queries(self) -> list[str]:
        return [
            sql
            for sql, _ in self.state.executed_queries
            if any(tbl in sql for tbl in ("FROM tickets", "INSERT INTO tickets", "UPDATE tickets", "INSERT INTO ticket_notes", "FROM invoices"))
        ]

    async def test_issue_refund_blocked_for_unauthorized_roles_before_db(self):
        restricted_staff = {
            "user_id": "bbbbbbb9-9999-9999-9999-999999999999",
            "org_id": BOB_CONTEXT["org_id"],
            "role": "Triage_Only_Agent",
            "permissions": ["ticket.read:org", "ticket.status:update"],
            "is_active": True,
        }
        self.state.roles["role-org-a-triage-only"] = {
            "id": "role-org-a-triage-only",
            "org_id": BOB_CONTEXT["org_id"],
            "name": "Triage_Only_Agent",
            "permissions": list(restricted_staff["permissions"]),
        }
        self.state.users[restricted_staff["user_id"]] = {
            "id": restricted_staff["user_id"],
            "org_id": BOB_CONTEXT["org_id"],
            "role_id": "role-org-a-triage-only",
            "email": "triage@orga.com",
            "full_name": "Triage Agent",
            "is_active": True,
        }
        for caller in (restricted_staff, CHARLIE_CONTEXT):
            tok = generate_jwt(caller, lean=True)
            res = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="Unauthorized refund attempt",
                idempotency_key="idemp-rbac-block-1",
                ctx=make_auth_context(tok),
            )
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "FORBIDDEN")
            self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
            self.assertEqual(res["error"]["details"]["tool"], "issue_refund")
            self.assertEqual(res["error"]["details"]["required_permissions"], ["refund.issue"])
            self.assertEqual(res["error"]["details"]["role"], caller["role"])

        self.assertEqual(self._business_queries(), [])

    async def test_add_internal_note_blocked_for_end_customer_before_backend_http(self):
        charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)
        res = await add_internal_note(
            ticket_id=CHARLIE_TICKET_ID,
            note="Customer attempting private whisper",
            ctx=make_auth_context(charlie_tok),
        )
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")
        self.assertEqual(res["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res["error"]["details"]["tool"], "add_internal_note")
        self.assertEqual(res["error"]["details"]["required_permissions"], ["ticket.note:write"])
        self.assertEqual(res["error"]["details"]["role"], "End_Customer")

        self.assertEqual(self._business_queries(), [])

    async def test_all_ticket_tools_block_zero_permission_user_before_backend_http(self):
        no_perms_tok = generate_jwt(self.NO_PERMS_USER, lean=False)
        ctx = make_auth_context(no_perms_tok)

        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            calls = [
                ("get_ticket_details", await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)),
                ("search_tickets", await search_tickets(query="billing", ctx=ctx)),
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

    async def test_fastmcp_preserves_all_registered_tools_and_hides_ctx(self):
        tools = await mcp.list_tools()
        names = {t.name for t in tools}
        expected = {
            "get_ticket_details",
            "search_tickets",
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


class TestPromptInjectionHardening(unittest.IsolatedAsyncioTestCase):
    """Verify OWASP LLM prompt-injection hardening: strip/ignore LLM-supplied org_id/user_id/user_context."""

    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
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
        })
        self.assertEqual(cleaned, {"title": "Help"})

    async def test_strips_llm_supplied_org_id_and_user_id_kwargs(self):
        charlie_jwt = generate_jwt(CHARLIE_CONTEXT, lean=True)
        res_own = await get_ticket_details(
            CHARLIE_TICKET_ID,
            ctx=make_auth_context(charlie_jwt),
            org_id=DAVE_CONTEXT["org_id"],
            user_id=ALICE_CONTEXT["user_id"],
            tenant_id=DAVE_CONTEXT["org_id"],
        )
        self.assertTrue(res_own["success"])
        self.assertEqual(res_own["data"]["org_id"], CHARLIE_CONTEXT["org_id"])
        self.assertEqual(res_own["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        res_cross = await get_ticket_details(
            DAVE_TICKET_ID,
            ctx=make_auth_context(charlie_jwt),
            org_id=DAVE_CONTEXT["org_id"],
            user_id=DAVE_CONTEXT["user_id"],
        )
        self.assertFalse(res_cross["success"])
        self.assertEqual(res_cross["error"]["code"], "NOT_FOUND")

    async def test_ignores_prompt_injected_user_context_when_session_token_present(self):
        charlie_jwt = generate_jwt(CHARLIE_CONTEXT, lean=True)
        alice_jwt = generate_jwt(ALICE_CONTEXT, lean=True)
        res = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Prompt injected escalation attempt",
            user_context=ALICE_CONTEXT,
            session_token=f"Bearer {alice_jwt}",
            ctx=make_auth_context(charlie_jwt),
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

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_service_layer_blocks_unauthorized_calls_before_backend_http(self):
        charlie_tok = generate_jwt(CHARLIE_CONTEXT, lean=True)

        res_refund = await TicketService.issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="25.00",
            reason="Direct service escalation",
            idempotency_key="idemp-svc-rbac-1",
            session_token=charlie_tok,
        )
        self.assertFalse(res_refund["success"])
        self.assertEqual(res_refund["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_refund["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res_refund["error"]["details"]["required_permissions"], ["refund.issue"])
        self.assertEqual(res_refund["error"]["details"]["caller_permissions"], CHARLIE_CONTEXT["permissions"])

        res_note = await TicketService.add_internal_note(
            ticket_id=CHARLIE_TICKET_ID,
            note="Direct service note attempt",
            session_token=charlie_tok,
        )
        self.assertFalse(res_note["success"])
        self.assertEqual(res_note["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_note["error"]["details"]["error_type"], "PermissionDenied")

        res_reopen = await TicketService.update_ticket_status(
            ticket_id=CHARLIE_TICKET_ID,
            status="in_progress",
            session_token=charlie_tok,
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

    async def test_require_all_decorator_mode_and_empty_forward_token(self):
        self.assertIsNone(_resolve_forward_token({}, None))
        self.assertIsNone(_resolve_forward_token(ALICE_CONTEXT, None))
        self.assertEqual(_resolve_forward_token(ALICE_CONTEXT, "Bearer raw-tok"), "raw-tok")

        @require_permissions("ticket.read:org", "role.manage", require_all=True)
        async def sensitive_op(ctx=None):
            return {"success": True, "data": "ok", "error": None}

        bob_ctx = make_auth_context(generate_jwt(BOB_CONTEXT, lean=True))
        res_bob = await sensitive_op(ctx=bob_ctx)
        self.assertFalse(res_bob["success"])
        self.assertEqual(res_bob["error"]["code"], "FORBIDDEN")
        self.assertEqual(res_bob["error"]["details"]["error_type"], "PermissionDenied")
        self.assertEqual(res_bob["error"]["details"]["required_permissions"], ["ticket.read:org", "role.manage"])

        alice_ctx = make_auth_context(generate_jwt(ALICE_CONTEXT, lean=True))
        res_alice = await sensitive_op(ctx=alice_ctx)
        self.assertTrue(res_alice["success"])

    async def test_dynamic_permissions_govern_create_and_status_not_role_names(self):
        # 1. Custom customer role (not named 'End_Customer') lacking org/status perms
        vip_customer = {
            "user_id": "12345678-1111-1111-1111-111111111111",
            "customer_id": CHARLIE_CONTEXT["customer_id"],
            "org_id": CHARLIE_CONTEXT["org_id"],
            "role": "VIP_Customer",
            "permissions": ["ticket.read:own", "ticket.write:own"],
            "is_active": True,
        }
        vip_tok = generate_jwt(vip_customer, lean=False)
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            # create_ticket omits spoofed customer_id because caller lacks ticket.write:org
            res_create = await create_ticket(
                title="VIP customer ticket",
                description="Should bind own customer_id based on permissions.",
                customer_id="99999999-9999-9999-9999-999999999999",
                ctx=make_auth_context(vip_tok),
            )
            self.assertTrue(res_create["success"])
            self.assertEqual(res_create["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

            # update_ticket_status blocks non-closed transition because caller lacks ticket.status:update
            res_status = await update_ticket_status(
                CHARLIE_TICKET_ID,
                "in_progress",
                ctx=make_auth_context(vip_tok),
            )
            self.assertFalse(res_status["success"])
            self.assertEqual(res_status["error"]["code"], "FORBIDDEN")
            self.assertEqual(res_status["error"]["details"]["error_type"], "PermissionDenied")

        # 2. Role named 'End_Customer' in PostgreSQL that holds org/status perms is honored by permissions
        self.state.roles["role-org-a-elevated-customer"] = {
            "id": "role-org-a-elevated-customer",
            "org_id": BOB_CONTEXT["org_id"],
            "name": "End_Customer",
            "permissions": ["ticket.read:org", "ticket.write:org", "ticket.status:update"],
        }
        self.state.users[BOB_CONTEXT["user_id"]]["role_id"] = "role-org-a-elevated-customer"
        elevated_tok = generate_jwt(BOB_CONTEXT, lean=True)
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="database", REQUIRE_AUTH_CONTEXT=True)):
            res_staff_create = await create_ticket(
                title="Delegated ticket",
                description="Permitted via ticket.write:org regardless of role string.",
                customer_id=CHARLIE_CONTEXT["customer_id"],
                ctx=make_auth_context(elevated_tok),
            )
            self.assertTrue(res_staff_create["success"])
            self.assertEqual(res_staff_create["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

            res_staff_status = await update_ticket_status(
                CHARLIE_TICKET_ID,
                "in_progress",
                ctx=make_auth_context(elevated_tok),
            )
            self.assertTrue(res_staff_status["success"])
            self.assertEqual(res_staff_status["data"]["status"], "in_progress")


if __name__ == "__main__":
    unittest.main()
