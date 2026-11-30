"""Async HTTP client delegating all MCP business operations to support_ai-backend REST APIs."""
from __future__ import annotations

import logging
from typing import Any, Optional

import httpx

from config import settings
from utils.responses import error_response, success_response

logger = logging.getLogger(__name__)

_STATUS_TO_CODE: dict[int, str] = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    503: "SERVICE_UNAVAILABLE",
}


class BackendHttpClient:
    """Reusable async httpx client for communicating with support_ai-backend."""

    _mock_transport: Optional[httpx.AsyncBaseTransport] = None

    @classmethod
    def set_transport(cls, transport: Optional[httpx.AsyncBaseTransport]) -> None:
        """Inject a custom httpx transport (e.g., httpx.MockTransport for offline tests)."""
        cls._mock_transport = transport

    @classmethod
    def get_transport(cls) -> Optional[httpx.AsyncBaseTransport]:
        """Return currently configured custom httpx transport, if any."""
        return cls._mock_transport

    @classmethod
    def _build_client(
        cls,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> httpx.AsyncClient:
        resolved_base = (base_url or settings.BACKEND_URL).rstrip("/")
        resolved_timeout = timeout if timeout is not None else settings.BACKEND_TIMEOUT
        kwargs: dict[str, Any] = {
            "base_url": resolved_base,
            "timeout": resolved_timeout,
        }
        if cls._mock_transport is not None:
            kwargs["transport"] = cls._mock_transport
        return httpx.AsyncClient(**kwargs)

    @staticmethod
    def _format_auth_header(token: Optional[str]) -> dict[str, str]:
        if not token or not str(token).strip():
            return {}
        raw = str(token).strip()
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()
        return {"Authorization": f"Bearer {raw}"} if raw else {}

    @staticmethod
    def _extract_error(response: httpx.Response) -> dict[str, Any]:
        default_code = _STATUS_TO_CODE.get(response.status_code, "INTERNAL_ERROR")
        if response.status_code >= 500 and response.status_code != 500:
            default_code = "SERVICE_UNAVAILABLE"

        try:
            body = response.json()
        except Exception:
            return error_response(
                default_code,
                f"Backend request failed with HTTP {response.status_code}.",
            )

        if isinstance(body, dict):
            err_obj = body.get("error")
            if isinstance(err_obj, dict):
                return error_response(
                    code=str(err_obj.get("code") or default_code),
                    message=str(err_obj.get("message") or f"Backend error ({response.status_code})."),
                    details=err_obj.get("details"),
                )
            detail = body.get("detail")
            if isinstance(detail, dict):
                return error_response(
                    code=str(detail.get("code") or default_code),
                    message=str(detail.get("message") or f"Backend error ({response.status_code})."),
                    details=detail.get("details"),
                )
            if isinstance(detail, str):
                return error_response(default_code, detail)

        return error_response(
            default_code,
            f"Backend request failed with HTTP {response.status_code}.",
        )

    @classmethod
    async def request(
        cls,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Execute an HTTP request against Backend and return standardized MCP envelope."""
        headers = cls._format_auth_header(token)
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}

        try:
            async with cls._build_client(base_url=base_url, timeout=timeout) as client:
                response = await client.request(
                    method=method,
                    url=path,
                    headers=headers,
                    params=clean_params or None,
                    json=json_body,
                )
        except httpx.TimeoutException as exc:
            logger.warning("Backend HTTP timeout on %s %s: %s", method, path, exc)
            return error_response("SERVICE_UNAVAILABLE", f"Backend request timed out: {exc}")
        except httpx.HTTPError as exc:
            logger.warning("Backend HTTP connection error on %s %s: %s", method, path, exc)
            return error_response("SERVICE_UNAVAILABLE", f"Backend service unreachable: {exc}")

        if 200 <= response.status_code < 300:
            try:
                data = response.json()
            except Exception as exc:
                return error_response("INTERNAL_ERROR", f"Malformed JSON response from Backend: {exc}")
            return success_response(data)

        return cls._extract_error(response)

    @classmethod
    async def get(
        cls,
        path: str,
        *,
        token: Optional[str] = None,
        params: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        return await cls.request("GET", path, token=token, params=params)

    @classmethod
    async def post(
        cls,
        path: str,
        *,
        token: Optional[str] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        return await cls.request("POST", path, token=token, json_body=json_body)

    @classmethod
    async def patch(
        cls,
        path: str,
        *,
        token: Optional[str] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        return await cls.request("PATCH", path, token=token, json_body=json_body)

    @classmethod
    async def check_readiness(cls) -> dict[str, Any]:
        """Probe Backend readiness (`GET /health/ready`)."""
        try:
            async with cls._build_client(timeout=settings.VERIFY_TOKEN_TIMEOUT) as client:
                response = await client.get("/health/ready")
                if response.status_code == 200:
                    body = response.json()
                    if isinstance(body, dict):
                        return body
                    return {"status": "ready"}
                return {"status": "unavailable", "backend_status": response.status_code}
        except Exception as exc:
            return {"status": "unavailable", "backend": f"unreachable: {exc}"}
