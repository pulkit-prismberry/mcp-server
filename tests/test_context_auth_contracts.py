"""Contract tests verifying exclusion of auth parameters from tool schemas,

Context-based metadata auth propagation, concurrent isolation, and ContextVar cleanup.
"""
import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
)
from server import mcp
from services.backend_client import BackendHttpClient
from tests.mock_backend import (
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    DAVE_TICKET_ID,
    OTHER_ORG_A_TICKET_ID,
    build_mock_transport,
)
from tools.tickets import (
    add_internal_note,
    create_ticket,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import (
    _REQUEST_BEARER_TOKEN,
    _REQUEST_VERIFIED_CTX,
    generate_approval_hmac,
    generate_jwt,
    make_auth_context,
)

CANONICAL_TOOL_NAMES = [
    "get_ticket_details",
    "search_tickets",
    "create_ticket",
    "update_ticket_status",
    "add_internal_note",
    "issue_refund",
]

FORBIDDEN_SCHEMA_FIELDS = {
    "session_token",
    "user_context",
    "auth_token",
    "authorization",
    "ctx",
}


class TestToolSchemaCleanliness(unittest.IsolatedAsyncioTestCase):
    """Verify tool schemas strictly exclude authentication and identity parameters."""

    async def test_all_canonical_tool_schemas_exclude_auth_and_identity_parameters(self):
        """Points 1 & 2: Ensure session_token, user_context, auth_token, authorization, ctx are absent."""
        tools = await mcp.list_tools()
        tools_by_name = {t.name: t for t in tools}

        for tool_name in CANONICAL_TOOL_NAMES:
            self.assertIn(tool_name, tools_by_name, f"Canonical tool '{tool_name}' not registered")
            tool = tools_by_name[tool_name]
            properties = (tool.inputSchema or {}).get("properties", {})

            for forbidden in FORBIDDEN_SCHEMA_FIELDS:
                self.assertNotIn(
                    forbidden,
                    properties,
                    f"Forbidden field '{forbidden}' found in schema for tool '{tool_name}'",
                )


class TestContextMetadataAuthentication(unittest.IsolatedAsyncioTestCase):
    """Verify metadata authentication through ctx, rejection of missing/invalid auth, and delegation."""

    def setUp(self) -> None:
        transport, self.state = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_metadata_authentication_works_through_ctx_request_context_meta(self):
        """Point 3: Metadata auth works via FastMCP Context request_context.meta."""
        ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"authorization": f"Bearer {self.charlie_token}"},
                request=None,
            )
        )
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
        self.assertTrue(res["success"])
        self.assertEqual(res["data"]["id"], CHARLIE_TICKET_ID)

        # Verify BackendHttpClient forwarded the Bearer token in the Authorization header
        ticket_reqs = [r for r in self.state.requests if f"/api/v1/tickets/{CHARLIE_TICKET_ID}" in r.url.path]
        self.assertEqual(len(ticket_reqs), 1)
        self.assertEqual(ticket_reqs[0].headers.get("authorization"), f"Bearer {self.charlie_token}")

    async def test_missing_authentication_is_rejected(self):
        """Point 4: Missing authentication (no ctx, or empty meta) is rejected with UNAUTHORIZED."""
        # No ctx provided
        res1 = await get_ticket_details(CHARLIE_TICKET_ID)
        self.assertFalse(res1["success"])
        self.assertEqual(res1["error"]["code"], "UNAUTHORIZED")

        # Empty meta in ctx
        empty_ctx = SimpleNamespace(request_context=SimpleNamespace(meta={}, request=None))
        res2 = await get_ticket_details(CHARLIE_TICKET_ID, ctx=empty_ctx)
        self.assertFalse(res2["success"])
        self.assertEqual(res2["error"]["code"], "UNAUTHORIZED")

        # Prompt-injected session_token without valid ctx
        res3 = await get_ticket_details(CHARLIE_TICKET_ID, session_token=f"Bearer {self.charlie_token}")
        self.assertFalse(res3["success"])
        self.assertEqual(res3["error"]["code"], "UNAUTHORIZED")

    async def test_invalid_authentication_is_rejected(self):
        """Point 5: Invalid authentication (corrupt JWT or invalid scheme) is rejected with UNAUTHORIZED."""
        bad_ctx = make_auth_context("invalid.jwt.token.here")
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "UNAUTHORIZED")


class TestConcurrencyAndIsolation(unittest.IsolatedAsyncioTestCase):
    """Verify concurrent requests with different fake tokens remain isolated."""

    def setUp(self) -> None:
        transport, self.state = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_concurrent_requests_with_different_fake_tokens_remain_isolated(self):
        """Point 6: 3 concurrent requests (Alice, Bob, Charlie) maintain strict per-request isolation."""
        alice_ctx = make_auth_context(self.alice_token)
        bob_ctx = make_auth_context(self.bob_token)
        charlie_ctx = make_auth_context(self.charlie_token)

        async def call_charlie():
            await asyncio.sleep(0.01)
            return await get_ticket_details(CHARLIE_TICKET_ID, ctx=charlie_ctx)

        async def call_bob():
            await asyncio.sleep(0.01)
            return await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=bob_ctx)

        async def call_alice():
            await asyncio.sleep(0.01)
            return await search_tickets(query="billing", ctx=alice_ctx)

        res_charlie, res_bob, res_alice = await asyncio.gather(
            call_charlie(),
            call_bob(),
            call_alice(),
        )

        self.assertTrue(res_charlie["success"])
        self.assertEqual(res_charlie["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

        self.assertTrue(res_bob["success"])
        self.assertEqual(res_bob["data"]["id"], OTHER_ORG_A_TICKET_ID)

        self.assertTrue(res_alice["success"])
        self.assertIsInstance(res_alice["data"], list)


class TestContextVarLifecycleAndExceptions(unittest.IsolatedAsyncioTestCase):
    """Verify ContextVars reset cleanly even after tool exceptions or errors."""

    def setUp(self) -> None:
        transport, _ = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_contextvars_reset_after_successful_invocation(self):
        """Point 7a: ContextVars reset to None after normal execution."""
        ctx = make_auth_context(self.bob_token)
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
        self.assertTrue(res["success"])

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_BEARER_TOKEN.get())

    async def test_contextvars_reset_after_permission_denied(self):
        """Point 7b: ContextVars reset to None after permission denied error."""
        charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)
        ctx = make_auth_context(charlie_token)

        # Charlie attempting staff internal note -> FORBIDDEN
        res = await add_internal_note(CHARLIE_TICKET_ID, "Unauthorized note", ctx=ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_BEARER_TOKEN.get())

    async def test_contextvars_reset_after_unhandled_exception(self):
        """Point 7c: ContextVars reset to None even if tool body raises unhandled exception."""
        ctx = make_auth_context(self.bob_token)

        with patch("services.ticket_service.TicketService.get_ticket", side_effect=RuntimeError("Simulated failure")):
            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "INTERNAL_ERROR")

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_BEARER_TOKEN.get())


class TestRBACAndTenantIsolation(unittest.IsolatedAsyncioTestCase):
    """Verify Points 8 & 9: Existing Backend delegation, RBAC, and tenant isolation behavior remains intact."""

    def setUp(self) -> None:
        transport, self.state = build_mock_transport()
        BackendHttpClient.set_transport(transport)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.dave_token = generate_jwt(DAVE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_cross_tenant_access_blocked(self):
        """Dave (Org B) cannot view Charlie's ticket (Org A)."""
        dave_ctx = make_auth_context(self.dave_token)
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=dave_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_customer_cannot_view_other_tickets_in_same_org(self):
        """Charlie (Customer) cannot view another customer's ticket in Org A."""
        charlie_ctx = make_auth_context(self.charlie_token)
        res = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=charlie_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_role_based_action_refund_permissions(self):
        """Bob (Support Agent) cannot issue refund; Alice (Org Admin) can with approval token."""
        bob_ctx = make_auth_context(self.bob_token)
        res_bob = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Customer credit",
            idempotency_key="idemp_rbac_check_1",
            ctx=bob_ctx,
        )
        self.assertFalse(res_bob["success"])
        self.assertEqual(res_bob["error"]["code"], "FORBIDDEN")

        alice_ctx = make_auth_context(self.alice_token)
        hmac_tok = generate_approval_hmac(
            invoice_id=CHARLIE_INVOICE_ID,
            amount=125.00,
            org_id=ALICE_CONTEXT["org_id"],
            approver_id=ALICE_CONTEXT["user_id"],
        )
        res_alice = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="125.00",
            reason="Approved refund",
            idempotency_key="idemp_rbac_check_2",
            approval_token=hmac_tok,
            ctx=alice_ctx,
        )
        self.assertTrue(res_alice["success"])
        self.assertEqual(res_alice["data"]["status"], "partially_refunded")


if __name__ == "__main__":
    unittest.main()
