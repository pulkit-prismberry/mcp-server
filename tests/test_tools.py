"""Unit tests for the 6 canonical MCP tools executing directly against PostgreSQL."""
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
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import _REQUEST_IDEMPOTENCY_KEY, generate_jwt, make_auth_context


class TestGetTicketDetails(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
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
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_search_all_default(self):
        result = await search_tickets(ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertIsInstance(result["data"], list)

    async def test_search_by_query_matching(self):
        result = await search_tickets(query="subscription", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)

    async def test_search_by_query_non_matching(self):
        result = await search_tickets(query="nonexistent_xyz_phrase", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertEqual(len(result["data"]), 0)

    async def test_search_by_status_and_category(self):
        result = await search_tickets(status="open", category="billing", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertGreaterEqual(len(result["data"]), 1)
        for ticket in result["data"]:
            self.assertEqual(ticket["status"].lower(), "open")
            self.assertEqual(ticket["category"].lower(), "billing")


class TestCreateAndModifyTicket(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.bob_token = generate_jwt(BOB_CONTEXT, lean=True)
        self.ctx = make_auth_context(self.bob_token)

    def tearDown(self) -> None:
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

        missing_cust = await create_ticket(
            title="Missing customer id",
            description="Staff caller must provide a valid customer UUID.",
            category="technical",
            ctx=self.ctx,
        )
        self.assertFalse(missing_cust["success"])
        self.assertEqual(missing_cust["error"]["code"], "VALIDATION_ERROR")

    async def test_update_status_success(self):
        self.state.tickets[CHARLIE_TICKET_ID]["status"] = "open"
        result = await update_ticket_status(CHARLIE_TICKET_ID, "in_progress", ctx=self.ctx)
        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["status"], "in_progress")

    async def test_update_status_invalid_status(self):
        with patch("utils.auth.settings", MagicMock(VERIFY_TOKEN_MODE="local", REQUIRE_AUTH_CONTEXT=True)):
            result = await update_ticket_status(CHARLIE_TICKET_ID, "flying_in_space", ctx=self.ctx)
        self.assertFalse(result["success"])
        self.assertEqual(result["error"]["code"], "VALIDATION_ERROR")


class TestContractV41ToolsAndIdempotency(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)
        self.alice_ctx = make_auth_context(context=ALICE_CONTEXT)
        self.bob_ctx = make_auth_context(context=BOB_CONTEXT)
        self.charlie_ctx = make_auth_context(context=CHARLIE_CONTEXT)
        self.dave_ctx = make_auth_context(context=DAVE_CONTEXT)

    def tearDown(self) -> None:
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
        self.assertEqual([n["note"] for n in notes_res["data"]], ["First staff note", "Second staff note"])

    async def test_add_ticket_message_rbac_and_ticket_details_messages(self):
        # End_Customer posts own message -> defaults to customer & sets sender_id=user_id
        c_msg = await add_ticket_message(CHARLIE_TICKET_ID, "Customer follow-up", ctx=self.charlie_ctx)
        self.assertTrue(c_msg["success"], c_msg)
        self.assertEqual(c_msg["data"]["sender_type"], "customer")
        self.assertEqual(c_msg["data"]["sender_id"], CHARLIE_CONTEXT["user_id"])
        self.assertIsNone(self.state.tickets[CHARLIE_TICKET_ID]["first_response_at"])

        # End_Customer cannot spoof support_agent/ai_agent/system sender_type
        spoof_sender = await add_ticket_message(
            CHARLIE_TICKET_ID,
            "Spoofed staff msg",
            sender_type="support_agent",
            ctx=self.charlie_ctx,
        )
        self.assertFalse(spoof_sender["success"])
        self.assertEqual(spoof_sender["error"]["code"], "FORBIDDEN")

        # End_Customer cannot post to another Org A customer's ticket
        other_ticket = await add_ticket_message(OTHER_ORG_A_TICKET_ID, "Snooping", ctx=self.charlie_ctx)
        self.assertFalse(other_ticket["success"])
        self.assertEqual(other_ticket["error"]["code"], "NOT_FOUND")

        # Staff posting ai_agent -> sender_id=None and sets first_response_at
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

        # Private note stays excluded from get_ticket_details public messages
        await add_internal_note(CHARLIE_TICKET_ID, "Private whisper", ctx=self.bob_ctx)
        details = await get_ticket_details(CHARLIE_TICKET_ID, ctx=self.charlie_ctx)
        self.assertTrue(details["success"], details)
        bodies = [m["body"] for m in details["data"]["messages"]]
        self.assertEqual(bodies, ["Customer follow-up", "Automated AI triage reply"])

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

        meta_ctx = make_auth_context(context=BOB_CONTEXT, idempotency_key="job-1:msg-meta")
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

        # Replaying status transition does not fail with CONFLICT (in_progress -> in_progress)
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


class TestContractV41BillingRefunds(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        factory, self.state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    async def test_live_db_refund_rejects_stale_context_on_revoked_perm_or_disabled_user(self):
        # Revoke refund.issue in DB while stale v4.1 queued context still claims refund.issue
        self.state.roles["role-org-a-agent"]["permissions"] = [
            p for p in self.state.roles["role-org-a-agent"]["permissions"] if p != "refund.issue"
        ]
        stale_bob_ctx = make_auth_context(
            context={**BOB_CONTEXT, "permissions": ["ticket.read:org", "refund.issue"]}
        )
        res_revoked = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="25.00",
            reason="Stale queued refund check",
            idempotency_key="idemp-live-revoke-1",
            ctx=stale_bob_ctx,
        )
        self.assertFalse(res_revoked["success"])
        self.assertEqual(res_revoked["error"]["code"], "FORBIDDEN")
        self.assertIn("live", res_revoked["error"]["message"].lower())

        # Grant refund.issue in DB -> now succeeds; then disable Alice in DB -> UNAUTHORIZED
        self.state.roles["role-org-a-agent"]["permissions"].append("refund.issue")
        res_ok = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="25.00",
            reason="Live DB perm granted",
            idempotency_key="idemp-live-grant-1",
            ctx=stale_bob_ctx,
        )
        self.assertTrue(res_ok["success"], res_ok)

        self.state.users[ALICE_CONTEXT["user_id"]]["is_active"] = False
        stale_alice_ctx = make_auth_context(context=ALICE_CONTEXT)
        res_disabled = await issue_refund(
            invoice_id=CHARLIE_INVOICE_ID,
            amount="25.00",
            reason="Disabled admin stale ctx",
            idempotency_key="idemp-live-disabled-1",
            ctx=stale_alice_ctx,
        )
        self.assertFalse(res_disabled["success"])
        self.assertEqual(res_disabled["error"]["code"], "UNAUTHORIZED")

    async def test_backend_mode_v41_internal_and_jwt_delegation(self):
        seen_requests: list[tuple[str, dict[str, str], dict]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            import json

            seen_requests.append(
                (str(request.url), dict(request.headers), json.loads(request.content.decode()))
            )
            if request.url.path.startswith("/api/v1/internal/"):
                if request.headers.get("x-internal-service-key") != "svc-bill-secret":
                    return httpx.Response(403, json={"error": {"code": "FORBIDDEN", "message": "Invalid service key"}})
            return httpx.Response(
                200,
                json={
                    "invoice_id": CHARLIE_INVOICE_ID,
                    "amount": "50.00",
                    "status": "partially_refunded",
                    "refunded_amount": "50.00",
                    "remaining_balance": "450.00",
                    "idempotency_key": "idemp-backend-1",
                    "audit_log_id": "99999999-9999-9999-9999-999999999999",
                    "message": "Refund executed successfully",
                },
            )

        real_async_client = httpx.AsyncClient
        transport = httpx.MockTransport(handler)
        mock_settings = MagicMock(
            REFUND_EXECUTION_MODE="backend",
            BACKEND_URL="http://backend.local",
            INTERNAL_SERVICE_KEY="svc-bill-secret",
            BACKEND_TIMEOUT=5.0,
        )

        # 1. Zero-JWT <= $100 uses /api/v1/internal/invoices/{id}/refund
        alice_v41_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key="svc-bill-secret")
        with patch("services.ticket_service.settings", mock_settings), patch(
            "services.billing_client.settings", mock_settings
        ), patch("utils.auth.settings", MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY="svc-bill-secret")), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=transport, **kw),
        ):
            res_internal = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="Autonomous billing adjustment",
                idempotency_key="idemp-backend-1",
                ctx=alice_v41_ctx,
            )
            self.assertTrue(res_internal["success"], res_internal)
            self.assertEqual(res_internal["data"]["refunded_amount"], "50.00")
            self.assertEqual(
                seen_requests[-1][0],
                f"http://backend.local/api/v1/internal/invoices/{CHARLIE_INVOICE_ID}/refund",
            )
            self.assertEqual(seen_requests[-1][1]["x-actor-id"], ALICE_CONTEXT["user_id"])
            self.assertEqual(seen_requests[-1][1]["x-org-id"], ALICE_CONTEXT["org_id"])
            self.assertEqual(self.state.executed_queries, [])

            # 2. > $100 in zero-JWT mode returns REQUIRES_APPROVAL without hitting HTTP or DB
            count_before = len(seen_requests)
            res_hitl = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="250.00",
                reason="Over limit without Admin UI",
                idempotency_key="idemp-backend-hitl",
                ctx=alice_v41_ctx,
            )
            self.assertFalse(res_hitl["success"])
            self.assertEqual(res_hitl["error"]["code"], "REQUIRES_APPROVAL")
            self.assertEqual(len(seen_requests), count_before)

            # 3. Bearer JWT path calls /api/v1/invoices/{id}/refund directly
            alice_jwt = generate_jwt(ALICE_CONTEXT, lean=True)
            res_jwt = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="50.00",
                reason="JWT delegated refund",
                idempotency_key="idemp-backend-jwt",
                ctx=make_auth_context(alice_jwt),
            )
            self.assertTrue(res_jwt["success"], res_jwt)
            self.assertEqual(
                seen_requests[-1][0],
                f"http://backend.local/api/v1/invoices/{CHARLIE_INVOICE_ID}/refund",
            )
            self.assertEqual(seen_requests[-1][1]["authorization"], f"Bearer {alice_jwt}")

    async def test_backend_mode_error_translation_and_missing_config(self):
        real_async_client = httpx.AsyncClient
        mock_settings = MagicMock(
            REFUND_EXECUTION_MODE="backend",
            BACKEND_URL="http://backend.local",
            INTERNAL_SERVICE_KEY="svc-bill-secret",
            BACKEND_TIMEOUT=5.0,
        )
        alice_v41_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key="svc-bill-secret")

        def not_found_route(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"error": {"code": "NOT_FOUND", "message": "Not Found"}})

        with patch("services.ticket_service.settings", mock_settings), patch(
            "services.billing_client.settings", mock_settings
        ), patch("utils.auth.settings", MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY="svc-bill-secret")), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(not_found_route), **kw),
        ):
            res_unavail = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="Route not deployed yet",
                idempotency_key="idemp-route-404",
                ctx=alice_v41_ctx,
            )
            self.assertFalse(res_unavail["success"])
            self.assertEqual(res_unavail["error"]["code"], "SERVICE_UNAVAILABLE")

        def connect_err(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        with patch("services.ticket_service.settings", mock_settings), patch(
            "services.billing_client.settings", mock_settings
        ), patch("utils.auth.settings", MagicMock(ALLOW_META_CONTEXT=True, INTERNAL_SERVICE_KEY="svc-bill-secret")), patch(
            "services.billing_client.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(connect_err), **kw),
        ):
            res_net = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="Backend down",
                idempotency_key="idemp-net-err",
                ctx=alice_v41_ctx,
            )
            self.assertFalse(res_net["success"])
            self.assertEqual(res_net["error"]["code"], "SERVICE_UNAVAILABLE")

        no_url_settings = MagicMock(REFUND_EXECUTION_MODE="backend", BACKEND_URL="")
        with patch("services.ticket_service.settings", no_url_settings):
            res_missing_url = await issue_refund(
                invoice_id=CHARLIE_INVOICE_ID,
                amount="40.00",
                reason="No URL configured",
                idempotency_key="idemp-no-url",
                ctx=make_auth_context(context=ALICE_CONTEXT),
            )
            self.assertFalse(res_missing_url["success"])
            self.assertEqual(res_missing_url["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
