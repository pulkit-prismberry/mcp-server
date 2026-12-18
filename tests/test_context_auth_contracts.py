"""Contract tests verifying tool schema cleanliness, v4.1 context propagation, concurrency, and ContextVars."""
import asyncio
import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import httpx

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
)
from db.connection import DatabaseManager
from server import create_http_app, create_mcp_server, mcp
from tests.mock_db import (
    CHARLIE_INVOICE_ID,
    CHARLIE_TICKET_ID,
    OTHER_ORG_A_TICKET_ID,
    build_mock_db,
)
from tools.tickets import (
    add_internal_note,
    get_ticket_details,
    issue_refund,
    search_tickets,
)
from utils.auth import (
    _REQUEST_IDEMPOTENCY_KEY,
    _REQUEST_VERIFIED_CTX,
    make_auth_context,
)

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"

CANONICAL_TOOL_NAMES = [
    "get_ticket_details",
    "search_tickets",
    "count_tickets",
    "get_assigned_tickets",
    "get_ticket_summary",
    "create_ticket",
    "update_ticket_status",
    "get_ticket_messages",
    "get_internal_notes",
    "add_internal_note",
    "add_ticket_message",
    "issue_refund",
    "list_invoices",
    "get_invoice_details",
    "search_customers",
    "get_customer_profile",
]

FORBIDDEN_SCHEMA_FIELDS = {
    "session_token",
    "user_context",
    "auth_token",
    "authorization",
    "internal_service_key",
    "x_internal_service_key",
    "ctx",
}


def _auth_settings(key: str = _TEST_SERVICE_KEY, *, allow_meta: bool = True) -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=allow_meta, INTERNAL_SERVICE_KEY=key)


class TestToolSchemaCleanliness(unittest.IsolatedAsyncioTestCase):
    """Verify tool schemas strictly exclude auth fields and match v4.1 contract parameters."""

    async def test_all_canonical_tool_schemas_exclude_auth_and_match_contract(self):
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

        # Contract 1.6 checks
        update_props = (tools_by_name["update_ticket_status"].inputSchema or {}).get("properties", {})
        self.assertIn("resolution", update_props)
        self.assertNotIn("reason", update_props)

        create_props = (tools_by_name["create_ticket"].inputSchema or {}).get("properties", {})
        self.assertEqual(create_props["channel"]["default"], "chat")

        refund_schema = tools_by_name["issue_refund"].inputSchema or {}
        self.assertIn("idempotency_key", refund_schema.get("properties", {}))
        self.assertNotIn("idempotency_key", refund_schema.get("required", []))


class TestContextMetadataAuthentication(unittest.IsolatedAsyncioTestCase):
    """Verify v4.1 metadata authentication through ctx and fail-closed rejection."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_metadata_authentication_works_through_ctx_request_context_meta(self):
        ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"internal_service_key": _TEST_SERVICE_KEY, "context": CHARLIE_CONTEXT},
                request=None,
            )
        )
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
        self.assertTrue(res["success"])
        self.assertEqual(res["data"]["id"], CHARLIE_TICKET_ID)

        self.assertIn(CHARLIE_CONTEXT["org_id"], self.state.rls_org_history)
        ticket_queries = [sql for sql, _ in self.state.executed_queries if "FROM tickets WHERE id = %s" in sql]
        self.assertEqual(len(ticket_queries), 1)

    async def test_missing_authentication_is_rejected(self):
        res1 = await get_ticket_details(CHARLIE_TICKET_ID)
        self.assertFalse(res1["success"])
        self.assertEqual(res1["error"]["code"], "UNAUTHORIZED")

        empty_ctx = SimpleNamespace(request_context=SimpleNamespace(meta={}, request=None))
        res2 = await get_ticket_details(CHARLIE_TICKET_ID, ctx=empty_ctx)
        self.assertFalse(res2["success"])
        self.assertEqual(res2["error"]["code"], "UNAUTHORIZED")

        res3 = await get_ticket_details(CHARLIE_TICKET_ID, user_context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        self.assertFalse(res3["success"])
        self.assertEqual(res3["error"]["code"], "UNAUTHORIZED")

    async def test_invalid_authentication_is_rejected(self):
        wrong_key = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key="bad-key")
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=wrong_key)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")


class TestConcurrencyAndIsolation(unittest.IsolatedAsyncioTestCase):
    """Verify concurrent requests with different propagated contexts remain isolated."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_concurrent_requests_with_different_contexts_remain_isolated(self):
        alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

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
        self.assertIsInstance(res_alice["data"]["items"], list)


class TestContextVarLifecycleAndExceptions(unittest.IsolatedAsyncioTestCase):
    """Verify ContextVars reset cleanly even after tool exceptions or errors."""

    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_contextvars_reset_after_successful_invocation(self):
        ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY, idempotency_key="k-1")
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
        self.assertTrue(res["success"])

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())

    async def test_contextvars_reset_after_permission_denied(self):
        ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res = await add_internal_note(CHARLIE_TICKET_ID, "Unauthorized note", ctx=ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())

    async def test_contextvars_reset_after_unhandled_exception(self):
        ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)

        with patch("services.ticket_service.TicketService.get_ticket", side_effect=RuntimeError("Simulated failure")):
            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=ctx)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "INTERNAL_ERROR")

        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())
        self.assertIsNone(_REQUEST_IDEMPOTENCY_KEY.get())


class TestRBACAndTenantIsolation(unittest.IsolatedAsyncioTestCase):
    """Verify tenant isolation, RBAC, and Backend refund delegation integrity."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self._auth_patch = patch("utils.auth.settings", _auth_settings())
        self._auth_patch.start()

    def tearDown(self) -> None:
        self._auth_patch.stop()
        DatabaseManager.set_connection_factory(None)

    async def test_cross_tenant_access_blocked(self):
        dave_ctx = make_auth_context(context=DAVE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=dave_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_customer_cannot_view_other_tickets_in_same_org(self):
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res = await get_ticket_details(OTHER_ORG_A_TICKET_ID, ctx=charlie_ctx)
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "NOT_FOUND")

    async def test_role_based_action_refund_permissions(self):
        charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        res_charlie = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="50.00",
            reason="Unauthorized customer refund",
            idempotency_key="idemp_rbac_check_1",
            ctx=charlie_ctx,
        )
        self.assertFalse(res_charlie["success"])
        self.assertEqual(res_charlie["error"]["code"], "FORBIDDEN")

        def mock_backend(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "invoice_id": CHARLIE_INVOICE_ID,
                    "amount": body["amount"],
                    "status": "partially_refunded",
                    "refunded_amount": body["amount"],
                    "remaining_balance": "375.00",
                    "idempotency_key": body["idempotency_key"],
                },
            )

        real_async_client = httpx.AsyncClient
        mock_billing_settings = MagicMock(
            BACKEND_URL="http://backend.local",
            INTERNAL_SERVICE_KEY=_TEST_SERVICE_KEY,
            INTERNAL_SERVICE_ID="mcp-service",
            BACKEND_TIMEOUT=5.0,
        )
        with patch("services.billing_client.settings", mock_billing_settings), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(mock_backend), **kw),
        ):
            bob_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
            res_bob = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="Support agent small refund",
                idempotency_key="idemp_rbac_check_bob",
                ctx=bob_ctx,
            )
            self.assertTrue(res_bob["success"], res_bob)
            self.assertEqual(res_bob["data"]["refunded_amount"], "50.00")

            alice_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
            res_alice = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="125.00",
                reason="Approved refund",
                idempotency_key="idemp_rbac_check_2",
                approval_token="backend-signed-approval-token",
                ctx=alice_ctx,
            )
            self.assertTrue(res_alice["success"], res_alice)
            self.assertEqual(res_alice["data"]["status"], "partially_refunded")


class TestV41ZeroJWTContextPropagation(unittest.IsolatedAsyncioTestCase):
    """Verify CONTRACTS v4.1 fail-closed zero-JWT context propagation over STDIO & Streamable HTTP."""

    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_meta_context_succeeds_with_zero_jwt_and_zero_auth_sql(self):
        ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
        with patch("utils.auth.settings", _auth_settings()):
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
        self.assertIsNone(_REQUEST_VERIFIED_CTX.get())

    async def test_meta_context_rejects_invalid_and_prompt_injected_payloads(self):
        with patch("utils.auth.settings", _auth_settings()):
            bad_json_ctx = make_auth_context(internal_service_key=_TEST_SERVICE_KEY, meta={"context": "{bad json"})
            res_bad_json = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_json_ctx)
            self.assertFalse(res_bad_json["success"])
            self.assertEqual(res_bad_json["error"]["code"], "UNAUTHORIZED")

            bad_uuid_ctx = make_auth_context(
                context={**CHARLIE_CONTEXT, "org_id": "not-a-uuid"},
                internal_service_key=_TEST_SERVICE_KEY,
            )
            res_bad_uuid = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_uuid_ctx)
            self.assertFalse(res_bad_uuid["success"])
            self.assertEqual(res_bad_uuid["error"]["code"], "UNAUTHORIZED")

            missing_perms_ctx = make_auth_context(
                context={
                    "user_id": ALICE_CONTEXT["user_id"],
                    "org_id": ALICE_CONTEXT["org_id"],
                    "role": "Org_Admin",
                },
                internal_service_key=_TEST_SERVICE_KEY,
            )
            res_no_perms = await get_ticket_details(CHARLIE_TICKET_ID, ctx=missing_perms_ctx)
            self.assertFalse(res_no_perms["success"])
            self.assertEqual(res_no_perms["error"]["code"], "UNAUTHORIZED")

            disabled_ctx = make_auth_context(
                context={**CHARLIE_CONTEXT, "is_active": False},
                internal_service_key=_TEST_SERVICE_KEY,
            )
            res_disabled = await get_ticket_details(CHARLIE_TICKET_ID, ctx=disabled_ctx)
            self.assertFalse(res_disabled["success"])
            self.assertEqual(res_disabled["error"]["code"], "UNAUTHORIZED")

            res_kwarg_spoof = await get_ticket_details(
                CHARLIE_TICKET_ID,
                context=ALICE_CONTEXT,
                caller_context=ALICE_CONTEXT,
                internal_service_key=_TEST_SERVICE_KEY,
            )
            self.assertFalse(res_kwarg_spoof["success"])
            self.assertEqual(res_kwarg_spoof["error"]["code"], "UNAUTHORIZED")

            charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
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
            mock_settings.REQUIRE_AUTH_CONTEXT = True

            res_missing = await get_ticket_details(CHARLIE_TICKET_ID, ctx=unkeyed_ctx)
            self.assertFalse(res_missing["success"])
            self.assertEqual(res_missing["error"]["code"], "UNAUTHORIZED")

            bad_key_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key="wrong-key")
            res_wrong = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_key_ctx)
            self.assertFalse(res_wrong["success"])
            self.assertEqual(res_wrong["error"]["code"], "FORBIDDEN")

            good_key_ctx = make_auth_context(context=BOB_CONTEXT, internal_service_key="svc-secret-123")
            res_ok = await get_ticket_details(CHARLIE_TICKET_ID, ctx=good_key_ctx)
            self.assertTrue(res_ok["success"], res_ok)

            mock_settings.ALLOW_META_CONTEXT = False
            res_disabled = await get_ticket_details(CHARLIE_TICKET_ID, ctx=good_key_ctx)
            self.assertFalse(res_disabled["success"])
            self.assertEqual(res_disabled["error"]["code"], "UNAUTHORIZED")

    async def test_streamable_http_x_user_context_header_propagation(self):
        http_mcp = create_mcp_server(host="127.0.0.1", port=8001)
        asgi_app = create_http_app(http_mcp, transport="streamable-http")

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
            mock_settings.REQUIRE_AUTH_CONTEXT = True

            async with http_mcp.session_manager.run():
                transport = httpx.ASGITransport(app=asgi_app)
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
                    # Forged Org_Admin in _meta without HTTP header is rejected at ASGI middleware (401)
                    forged_resp = await client.post(
                        "/mcp",
                        headers=base_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "forged", "version": "1.0"},
                                "_meta": {"context": ALICE_CONTEXT, "internal_service_key": "svc-http-secret"},
                            },
                        },
                    )
                    self.assertEqual(forged_resp.status_code, 401)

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
