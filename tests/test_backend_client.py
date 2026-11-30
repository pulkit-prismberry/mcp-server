"""Unit tests for BackendHttpClient using httpx.MockTransport."""
import unittest

import httpx

from services.backend_client import BackendHttpClient


class TestBackendHttpClient(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        BackendHttpClient.set_transport(None)

    async def test_forwards_bearer_token_and_returns_success_envelope(self):
        captured: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["auth"] = request.headers.get("Authorization", "")
            captured["url"] = str(request.url)
            return httpx.Response(200, json={"id": "t-1", "status": "open"})

        BackendHttpClient.set_transport(httpx.MockTransport(handler))
        res = await BackendHttpClient.get(
            "/api/v1/tickets",
            token="Bearer my-jwt-token",
            params={"category": "billing", "unused": None},
        )
        self.assertTrue(res["success"])
        self.assertEqual(res["data"]["id"], "t-1")
        self.assertEqual(captured["auth"], "Bearer my-jwt-token")
        self.assertIn("category=billing", captured["url"])
        self.assertNotIn("unused", captured["url"])

    async def test_preserves_backend_error_envelope(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                403,
                json={
                    "error": {
                        "code": "FORBIDDEN",
                        "message": "Refund exceeding $100.00 requires an approved HITL token.",
                        "details": None,
                    }
                },
            )

        BackendHttpClient.set_transport(httpx.MockTransport(handler))
        res = await BackendHttpClient.post("/api/v1/invoices/inv-1/refund", token="tok", json_body={})
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "FORBIDDEN")
        self.assertIn("HITL token", res["error"]["message"])

    async def test_connect_error_returns_service_unavailable(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        BackendHttpClient.set_transport(httpx.MockTransport(handler))
        res = await BackendHttpClient.get("/api/v1/tickets/123", token="tok")
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "SERVICE_UNAVAILABLE")

    async def test_timeout_returns_service_unavailable(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("Read timed out")

        BackendHttpClient.set_transport(httpx.MockTransport(handler))
        res = await BackendHttpClient.get("/api/v1/tickets/123", token="tok")
        self.assertFalse(res["success"])
        self.assertEqual(res["error"]["code"], "SERVICE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
