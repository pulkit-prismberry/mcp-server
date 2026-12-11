"""Unit & HTTP ASGI tests for fail-closed service authentication, zero-JWT v4.1 propagation, and Streamable HTTP startup."""
import asyncio
import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import httpx

import config
from data.mock_identities import ALICE_CONTEXT, CHARLIE_CONTEXT
from db.connection import DatabaseManager
from server import build_transport_security_settings, create_http_app, create_mcp_server
from tests.mock_db import CHARLIE_INVOICE_ID, CHARLIE_TICKET_ID, build_mock_db
from tools.tickets import (
    add_internal_note,
    create_ticket,
    get_ticket_details,
    issue_refund,
    search_tickets,
    update_ticket_status,
)
from utils.auth import (
    AuthVerificationError,
    extract_context_from_mcp_context,
    extract_idempotency_key_from_mcp_context,
    extract_internal_service_key_from_mcp_context,
    make_auth_context,
    resolve_verified_user_context_async,
    verify_internal_service_key,
)

_TEST_SERVICE_KEY = "test-svc-key-32-chars-minimum-123"


def _auth_settings(key: str = _TEST_SERVICE_KEY, *, allow_meta: bool = True) -> MagicMock:
    return MagicMock(ALLOW_META_CONTEXT=allow_meta, INTERNAL_SERVICE_KEY=key)


class TestFailClosedServiceAuthentication(unittest.IsolatedAsyncioTestCase):
    """Verify Audit 1.1 & 1.2: fail-closed service auth and complete removal of user JWT authority."""

    def setUp(self) -> None:
        factory, self.db_state = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    def test_default_transport_is_streamable_http_and_prod_requires_service_key(self):
        self.assertEqual(config.Settings().MCP_TRANSPORT, "streamable-http")
        with patch.object(config, "settings", MagicMock(INTERNAL_SERVICE_KEY="")):
            with self.assertRaises(RuntimeError):
                config.require_internal_service_key()
        with patch.object(config, "settings", MagicMock(INTERNAL_SERVICE_KEY="secret-xyz")):
            self.assertEqual(config.require_internal_service_key(), "secret-xyz")

    async def test_empty_expected_service_key_fails_closed(self):
        forged_admin_ctx = make_auth_context(
            context=ALICE_CONTEXT,
            internal_service_key="anything",
        )
        with patch("utils.auth.settings", _auth_settings(key="")):
            with self.assertRaises(AuthVerificationError) as err:
                verify_internal_service_key("anything")
            self.assertEqual(err.exception.code, "UNAUTHORIZED")

            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=forged_admin_ctx)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "UNAUTHORIZED")

    async def test_missing_and_wrong_service_key_reject_forged_org_admin(self):
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            missing_ctx = make_auth_context(context=ALICE_CONTEXT)
            res_missing = await get_ticket_details(CHARLIE_TICKET_ID, ctx=missing_ctx)
            self.assertFalse(res_missing["success"])
            self.assertEqual(res_missing["error"]["code"], "UNAUTHORIZED")

            wrong_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key="wrong-key")
            res_wrong = await get_ticket_details(CHARLIE_TICKET_ID, ctx=wrong_ctx)
            self.assertFalse(res_wrong["success"])
            self.assertEqual(res_wrong["error"]["code"], "FORBIDDEN")

            # Valid key with valid context succeeds without touching auth tables
            valid_ctx = make_auth_context(context=ALICE_CONTEXT, internal_service_key=_TEST_SERVICE_KEY)
            res_ok = await get_ticket_details(CHARLIE_TICKET_ID, ctx=valid_ctx)
            self.assertTrue(res_ok["success"], res_ok)

    async def test_meta_cannot_bypass_http_header_service_auth(self):
        # HTTP transport present (`request.headers` is `{}` without X-Internal-Service-Key)
        # even if attacker sneaks valid key + Org_Admin context into _meta.
        bypass_attempt = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"internal_service_key": _TEST_SERVICE_KEY, "context": ALICE_CONTEXT},
                request=SimpleNamespace(headers={"X-User-Context": json.dumps(CHARLIE_CONTEXT)}),
            )
        )
        self.assertIsNone(extract_internal_service_key_from_mcp_context(bypass_attempt))
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bypass_attempt)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "UNAUTHORIZED")

        # HTTP request with valid X-Internal-Service-Key succeeds cleanly
        http_ok = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"idempotency_key": "hdr-meta-idemp"},
                request=SimpleNamespace(
                    headers={
                        "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                        "X-User-Context": json.dumps(CHARLIE_CONTEXT),
                    }
                ),
            )
        )
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            res_ok = await get_ticket_details(CHARLIE_TICKET_ID, ctx=http_ok)
            self.assertTrue(res_ok["success"], res_ok)
            self.assertEqual(res_ok["data"]["customer_id"], CHARLIE_CONTEXT["customer_id"])

    async def test_service_auth_runs_before_context_parsing(self):
        # Even when user context is malformed JSON, missing/wrong service key fails first
        bad_json_no_key = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"context": "{not-valid-json"},
                request=None,
            )
        )
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_json_no_key)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "UNAUTHORIZED")
            self.assertIn("Missing internal service key", res["error"]["message"])

        bad_json_wrong_key = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"internal_service_key": "wrong", "context": "{not-valid-json"},
                request=None,
            )
        )
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            res_wrong = await get_ticket_details(CHARLIE_TICKET_ID, ctx=bad_json_wrong_key)
            self.assertFalse(res_wrong["success"])
            self.assertEqual(res_wrong["error"]["code"], "FORBIDDEN")

    async def test_raw_bearer_jwt_without_propagated_context_is_rejected(self):
        jwt_only_ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig"},
                request=SimpleNamespace(
                    headers={
                        "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig",
                    }
                ),
            )
        )
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            res = await get_ticket_details(CHARLIE_TICKET_ID, ctx=jwt_only_ctx)
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "UNAUTHORIZED")

        # Direct resolution requires both service key and user_context (no session_token arg)
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            resolved = await resolve_verified_user_context_async(
                user_context=CHARLIE_CONTEXT,
                internal_service_key=_TEST_SERVICE_KEY,
            )
            self.assertEqual(resolved["user_id"], CHARLIE_CONTEXT["user_id"])

    async def test_all_tools_reject_missing_service_auth_with_401(self):
        with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
            calls = [
                await get_ticket_details(CHARLIE_TICKET_ID),
                await search_tickets(query="renewal"),
                await create_ticket(title="No Auth Ticket", description="Should fail with 401."),
                await update_ticket_status(CHARLIE_TICKET_ID, "in_progress"),
                await add_internal_note(CHARLIE_TICKET_ID, "No auth note"),
                await issue_refund(CHARLIE_INVOICE_ID, "10.00", "No auth refund", "idemp_no_auth"),
            ]
        for res in calls:
            self.assertFalse(res["success"])
            self.assertEqual(res["error"]["code"], "UNAUTHORIZED")

    def test_extract_context_and_idempotency_from_headers_and_meta(self):
        http_ctx = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"context": ALICE_CONTEXT, "idempotency_key": "meta-key-001"},
                request=SimpleNamespace(
                    headers={
                        "X-User-Context": json.dumps(CHARLIE_CONTEXT),
                        "Idempotency-Key": "hdr-key-001",
                    }
                ),
            )
        )
        # HTTP header takes precedence over _meta
        extracted = extract_context_from_mcp_context(http_ctx)
        self.assertEqual(extracted["user_id"], CHARLIE_CONTEXT["user_id"])
        self.assertEqual(extract_idempotency_key_from_mcp_context(http_ctx), "hdr-key-001")


class TestStreamableHTTPMiddlewareAndHostSecurity(unittest.IsolatedAsyncioTestCase):
    """Verify Audit 1.3: /mcp endpoint auth middleware, Host DNS-rebinding security, and lifespan."""

    def setUp(self) -> None:
        factory, _ = build_mock_db()
        DatabaseManager.set_connection_factory(factory)

    def tearDown(self) -> None:
        DatabaseManager.set_connection_factory(None)

    def test_build_transport_security_settings_configures_custom_hosts_before_init(self):
        sec = build_transport_security_settings(
            "0.0.0.0",
            allowed_hosts_raw="localhost:*,127.0.0.1:*,mcp-server:*",
        )
        self.assertTrue(sec.enable_dns_rebinding_protection)
        self.assertIn("mcp-server:*", sec.allowed_hosts)
        self.assertIn("mcp-server", sec.allowed_hosts)
        self.assertIn("0.0.0.0:*", sec.allowed_hosts)

        srv = create_mcp_server(host="0.0.0.0", port=8001, transport_security=sec)
        self.assertEqual(srv.settings.host, "0.0.0.0")
        self.assertEqual(srv.settings.streamable_http_path, "/mcp")
        self.assertEqual(srv.settings.transport_security, sec)

    async def test_http_app_enforces_service_auth_and_host_rebinding(self):
        srv = create_mcp_server(host="127.0.0.1", port=8001)
        asgi_app = create_http_app(srv, transport="streamable-http")
        init_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "audit-test", "version": "1.0"},
            },
        }
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }

        async with srv.session_manager.run():
            transport = httpx.ASGITransport(app=asgi_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
                # 1. Missing X-Internal-Service-Key -> 401
                r_missing = await client.post("/mcp", headers=headers, json=init_body)
                self.assertEqual(r_missing.status_code, 401)
                self.assertEqual(r_missing.json()["error"]["code"], "UNAUTHORIZED")

                # 2. Empty server INTERNAL_SERVICE_KEY -> fail-closed 401 even when caller sends a header
                with patch("server.verify_internal_service_key", side_effect=AuthVerificationError("not configured", "UNAUTHORIZED")):
                    r_empty_cfg = await client.post(
                        "/mcp",
                        headers={**headers, "X-Internal-Service-Key": "any"},
                        json=init_body,
                    )
                    self.assertEqual(r_empty_cfg.status_code, 401)

                with patch("utils.auth.settings", _auth_settings(key=_TEST_SERVICE_KEY)):
                    # 3. Wrong X-Internal-Service-Key -> 403 FORBIDDEN
                    r_wrong = await client.post(
                        "/mcp",
                        headers={**headers, "X-Internal-Service-Key": "wrong-secret"},
                        json=init_body,
                    )
                    self.assertEqual(r_wrong.status_code, 403)
                    self.assertEqual(r_wrong.json()["error"]["code"], "FORBIDDEN")

                    # 4. Invalid Host header (DNS rebinding attempt) with valid service key -> 421
                    r_bad_host = await client.post(
                        "/mcp",
                        headers={
                            **headers,
                            "Host": "evil.attacker.example:8001",
                            "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                        },
                        json=init_body,
                    )
                    self.assertEqual(r_bad_host.status_code, 421)

                    # 5. Valid Host + X-Internal-Service-Key + X-User-Context -> full initialize, call, and close
                    ok_headers = {
                        **headers,
                        "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                        "X-User-Context": json.dumps(CHARLIE_CONTEXT),
                    }
                    r_init = await client.post("/mcp", headers=ok_headers, json=init_body)
                    self.assertEqual(r_init.status_code, 200)
                    sid = r_init.headers.get("mcp-session-id")
                    self.assertTrue(sid)

                    await client.post(
                        "/mcp",
                        headers={**ok_headers, "mcp-session-id": sid},
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    r_call = await client.post(
                        "/mcp",
                        headers={**ok_headers, "mcp-session-id": sid},
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "get_ticket_details",
                                "arguments": {"ticket_id": CHARLIE_TICKET_ID},
                            },
                        },
                    )
                    self.assertEqual(r_call.status_code, 200)
                    data_lines = [line[6:] for line in r_call.text.splitlines() if line.startswith("data: ")]
                    rpc_payload = json.loads(data_lines[-1]) if data_lines else r_call.json()
                    tool_res = json.loads(rpc_payload["result"]["content"][0]["text"])
                    self.assertTrue(tool_res["success"], tool_res)
                    self.assertEqual(tool_res["data"]["id"], CHARLIE_TICKET_ID)

                    # Session close cleanly
                    r_del = await client.delete(
                        "/mcp",
                        headers={
                            "X-Internal-Service-Key": _TEST_SERVICE_KEY,
                            "mcp-session-id": sid,
                        },
                    )
                    self.assertIn(r_del.status_code, (200, 204))

    async def test_http_middleware_forwards_lifespan_events(self):
        srv = create_mcp_server(host="127.0.0.1", port=8001)
        asgi_app = create_http_app(srv, transport="streamable-http")

        incoming: asyncio.Queue = asyncio.Queue()
        await incoming.put({"type": "lifespan.startup"})
        await incoming.put({"type": "lifespan.shutdown"})
        sent: list[dict] = []

        async def receive():
            return await incoming.get()

        async def send(msg: dict):
            sent.append(msg)

        await asgi_app({"type": "lifespan"}, receive, send)
        types = [m["type"] for m in sent]
        self.assertEqual(types, ["lifespan.startup.complete", "lifespan.shutdown.complete"])


if __name__ == "__main__":
    unittest.main()
