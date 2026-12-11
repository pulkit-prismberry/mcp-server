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
from db.connection import DatabaseManager
from server import mcp
from tests.mock_db import (
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    DAVE_TICKET_ID,
    OTHER_ORG_A_TICKET_ID,
    build_mock_db,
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
    "get_internal_notes",
    "add_internal_note",
    "add_ticket_message",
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
    """Verify metadata authentication through ctx, rejection of missing/invalid auth, and direct DB execution."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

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

        # Verify direct PostgreSQL RLS context was applied
        self.assertIn(CHARLIE_CONTEXT["org_id"], self.state.rls_org_history)
        ticket_queries = [sql for sql, _ in self.state.executed_queries if "FROM tickets WHERE id = %s" in sql]
        self.assertEqual(len(ticket_queries), 1)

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
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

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
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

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
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.alice_token = generate_jwt(ALICE_CONTEXT, lean=True)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.charlie_token = generate_jwt(CHARLIE_CONTEXT, lean=True)
        self.dave_token = generate_jwt(DAVE_CONTEXT, lean=True)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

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
        """Customer and restricted staff lacking refund.issue get FORBIDDEN; Bob/Alice with perm succeed."""
        charlie_ctx = make_auth_context(self.charlie_token)
        res_charlie = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Unauthorized customer refund",
            idempotency_key="idemp_rbac_check_1",
            ctx=charlie_ctx,
        )
        self.assertFalse(res_charlie["success"])
        self.assertEqual(res_charlie["error"]["code"], "FORBIDDEN")

        bob_ctx = make_auth_context(self.bob_token)
        res_bob = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Support agent small refund",
            idempotency_key="idemp_rbac_check_bob",
            ctx=bob_ctx,
        )
        self.assertTrue(res_bob["success"], res_bob)
        self.assertEqual(res_bob["data"]["refunded_amount"], "50.00")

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


class TestV41ZeroJWTContextPropagation(unittest.IsolatedAsyncioTestCase):
    """Verify CONTRACTS v4.1 zero-JWT pre-resolved context via MCP _meta / HTTP headers."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_meta_context_succeeds_with_zero_jwt_and_zero_auth_sql(self):
        ctx = make_auth_context(context=CHARLIE_CONTEXT)
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)

        self.assertTrue(res["success"], res)
        self.assertEqual(res["data"]["id"], CHARLIE_TICKET_ID)
        self.assertIn(CHARLIE_CONTEXT["org_id"], self.state.rls_org_history)

        auth_queries = [
            sql
            for sql, _ in self.state.executed_queries
            if any(tbl in sql for tbl in ("FROM users", "FROM roles", "FROM role_permissions"))
        ]
        self.assertEqual(auth_queries, [])
        self.assertIsNone(_REQUEST_BEARER_TOKEN.get())
        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())

    async def test_meta_context_enforces_rbac_and_customer_ownership(self):
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT)
        dave_ctx = make_auth_context(context=DAVE_CONTEXT)

        res_other_cust = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=charlie_ctx)
        self.assertFalse(res_other_cust["success"])
        self.assertEqual(res_other_cust["error"]["code"], "NOT_FOUND")

        res_note = await add_internal_note(CHARLIE_TICKET_ID, "Blocked customer whisper", ctx=charlie_ctx)
        self.assertFalse(res_note["success"])
        self.assertEqual(res_note["error"]["code"], "FORBIDDEN")

        res_cross_org = await get_ticket_details(CHARLIE_TICKET_ID, ctx=dave_ctx)
        self.assertFalse(res_cross_org["success"])
        self.assertEqual(res_cross_org["error"]["code"], "NOT_FOUND")

    async def test_meta_context_rejects_invalid_and_prompt_injected_payloads(self):
        bad_json_ctx = SimpleNamespace(request_context=SimpleNamespace(meta={"context": "{bad json"}, request=None))
        res_bad_json = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_json_ctx)
        self.assertFalse(res_bad_json["success"])
        self.assertEqual(res_bad_json["error"]["code"], "UNAUTHORIZED")

        bad_uuid_ctx = make_auth_context(
            context={**CHARLIE_CONTEXT, "org_id": "not-a-uuid"}
        )
        res_bad_uuid = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_uuid_ctx)
        self.assertFalse(res_bad_uuid["success"])
        self.assertEqual(res_bad_uuid["error"]["code"], "UNAUTHORIZED")

        missing_perms_ctx = make_auth_context(
            context={
                "user_id": ALICE_CONTEXT["user_id"],
                "org_id": ALICE_CONTEXT["org_id"],
                "role": "Org_Admin",
            }
        )
        res_no_perms = await get_ticket_details(CHARLIE_TICKET_ID, ctx=missing_perms_ctx)
        self.assertFalse(res_no_perms["success"])
        self.assertEqual(res_no_perms["error"]["code"], "UNAUTHORIZED")

        disabled_ctx = make_auth_context(context={**CHARLIE_CONTEXT, "is_active": False})
        res_disabled = await get_ticket_details(CHARLIE_TICKET_ID, ctx=disabled_ctx)
        self.assertFalse(res_disabled["success"])
        self.assertEqual(res_disabled["error"]["code"], "UNAUTHORIZED")

        res_kwarg_spoof = await get_ticket_details(CHARLIE_TICKET_ID, context=ALICE_CONTEXT, caller_context=ALICE_CONTEXT)
        self.assertFalse(res_kwarg_spoof["success"])
        self.assertEqual(res_kwarg_spoof["error"]["code"], "UNAUTHORIZED")

        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT)
        res_escalate = await add_internal_note(
            CHARLIE_TICKET_ID,
            "Escalation via context kwarg",
            context=ALICE_CONTEXT,
            ctx=charlie_ctx,
        )
        self.assertFalse(res_escalate["success"])
        self.assertEqual(res_escalate["error"]["code"], "FORBIDDEN")

    async def test_meta_context_respects_internal_service_key_and_toggle(self):
        unkeyed_ctx = make_auth_context(context=BOB_CONTEXT)
        with patch("utils.auth.settings") as mock_settings:
            mock_settings.ALLOW_META_CONTEXT = True
            mock_settings.INTERNAL_SERVICE_KEY = "svc-secret-123"
            mock_settings.VERIFY_TOKEN_MODE = "database"
            mock_settings.REQUIRE_AUTH_CONTEXT = True

            res_missing = await get_ticket_details(CHARLIE_TICKET_ID, ctx=unkeyed_ctx)
            self.assertFalse(res_missing["success"])
            self.assertEqual(res_missing["error"]["code"], "UNAUTHORIZED")

            bad_key_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key="wrong-key")
            res_wrong = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_key_ctx)
            self.assertFalse(res_wrong["success"])
            self.assertEqual(res_wrong["error"]["code"], "UNAUTHORIZED")

            good_key_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key="svc-secret-123")
            res_ok = await get_ticket_details(CHARLIE_TICKET_ID, ctx=good_key_ctx)
            self.assertTrue(res_ok["success"], res_ok)

            mock_settings.ALLOW_META_CONTEXT = False
            res_disabled = await get_ticket_details(CHARLIE_TICKET_ID, ctx=good_key_ctx)
            self.assertFalse(res_disabled["success"])
            self.assertEqual(res_disabled["error"]["code"], "UNAUTHORIZED")

    async def test_streamable_http_x_user_context_header_propagation(self):
        import json
        import httpx
        from mcp.server.fastmcp import FastMCP
        from tools import register_tools

        http_mcp = FastMCP("HTTP Context Test", host="127.0.0.1", port=8001)
        register_tools(http_mcp)
        asgi_app = http_mcp.streamable_http_app()

        base_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        v41_headers = {
            **base_headers,
            "X-User-Context": json.dumps(CHARLIE_CONTEXT),
            "X-Internal-Service-Key": "svc-http-secret",
        }

        with patch("utils.auth.settings") as mock_settings:
            mock_settings.ALLOW_META_CONTEXT = True
            mock_settings.INTERNAL_SERVICE_KEY = "svc-http-secret"
            mock_settings.VERIFY_TOKEN_MODE = "database"
            mock_settings.REQUIRE_AUTH_CONTEXT = True

            async with http_mcp.session_manager.run():
                transport = httpx.ASGITransport(app=asgi_app)
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
                    init_resp = await client.post(
                        "/mcp",
                        headers=v41_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "v41-test", "version": "1.0"},
                            },
                        },
                    )
                    self.assertEqual(init_resp.status_code, 200)
                    sid = init_resp.headers.get("mcp-session-id")
                    self.assertTrue(sid)

                    await client.post(
                        "/mcp",
                        headers={**v41_headers, "mcp-session-id": sid},
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )

                    ok_resp = await client.post(
                        "/mcp",
                        headers={**v41_headers, "mcp-session-id": sid},
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "get_ticket_details", "arguments": {"ticket_id": CHARLIE_TICKET_ID}},
                        },
                    )
                    self.assertEqual(ok_resp.status_code, 200)
                    data_lines = [line[6:] for line in ok_resp.text.splitlines() if line.startswith("data: ")]
                    rpc_payload = json.loads(data_lines[-1]) if data_lines else ok_resp.json()
                    tool_result = json.loads(rpc_payload["result"]["content"][0]["text"])
                    self.assertTrue(tool_result["success"], tool_result)
                    self.assertEqual(tool_result["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])


if __name__ == "__main__":
    unittest.main()
