"""HTTP delegation client for CONTRACTS v4.1 backend-only refund execution."""
from __future__ import annotations

from decimal import Decimal
import logging
from typing import Any, Optional
import uuid

import httpx

from config import settings
from utils.responses import error_response, success_response

logger = logging.getLogger(__name__)

HITL_APPROVAL_THRESHOLD = Decimal("100.00")

_STATUS_CODE_MAP: dict[int, str] = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    503: "SERVICE_UNAVAILABLE",
}


def _extract_backend_error(resp: httpx.Response, *, is_internal_route: bool) -> dict[str, Any]:
    """Translate HTTP error responses from support_ai-backend into the canonical MCP error envelope."""
    default_code = _STATUS_CODE_MAP.get(resp.status_code, "INTERNAL_ERROR")
    default_msg = f"Backend refund request failed with HTTP {resp.status_code}."
    details: Any = None

    try:
        payload = resp.json()
    except ValueError:
        payload = None

    if isinstance(payload, dict):
        err_obj = payload.get("error")
        if isinstance(err_obj, dict):
            code = str(err_obj.get("code") or default_code)
            msg = str(err_obj.get("message") or default_msg)
            details = err_obj.get("details")
            if is_internal_route and resp.status_code == 404 and msg.strip().lower() == "not found":
                code = "SERVICE_UNAVAILABLE"
                msg = (
                    "Backend internal refund endpoint (/api/v1/internal/invoices/{invoice_id}/refund) "
                    "is not available on the configured backend."
                )
            return error_response(code, msg, details=details)

        detail = payload.get("detail")
        if isinstance(detail, dict):
            return error_response(
                str(detail.get("code") or default_code),
                str(detail.get("message") or default_msg),
                details=detail.get("details"),
            )
        if detail is not None:
            return error_response(default_code, str(detail))

    return error_response(default_code, default_msg)


async def execute_refund_on_backend(
    *,
    invoice_id: str,
    amount: Decimal,
    reason: str,
    idempotency_key: str,
    approval_token: Optional[str],
    org_id: str,
    actor_id: str,
    bearer_token: Optional[str],
    backend_url: Optional[str] = None,
    internal_service_key: Optional[str] = None,
    timeout: Optional[float] = None,
) -> dict[str, Any]:
    """Execute issue_refund via support_ai-backend with live backend authorization."""
    try:
        parsed_inv = str(uuid.UUID(str(invoice_id).strip()))
    except ValueError:
        return error_response("VALIDATION_ERROR", "Invalid UUID format for 'invoice_id'.")

    req_amount = amount.quantize(Decimal("0.01"))
    if req_amount > HITL_APPROVAL_THRESHOLD and not approval_token:
        return error_response(
            "REQUIRES_APPROVAL",
            (
                f"Refund amount ${req_amount} exceeds threshold $100.00 and requires "
                "Org_Admin approval on Backend UI (/api/v1/invoices/{invoice_id}/approve-refund)."
            ),
        )

    raw_url = backend_url if backend_url is not None else getattr(settings, "BACKEND_URL", "")
    base_url = raw_url.strip().rstrip("/") if isinstance(raw_url, str) else ""
    if not base_url:
        return error_response(
            "SERVICE_UNAVAILABLE",
            "BACKEND_URL is not configured for backend refund execution.",
        )

    raw_key = (
        internal_service_key
        if internal_service_key is not None
        else getattr(settings, "INTERNAL_SERVICE_KEY", "")
    )
    service_key = raw_key.strip() if isinstance(raw_key, str) else ""

    raw_timeout = timeout if timeout is not None else getattr(settings, "BACKEND_TIMEOUT", 15.0)
    req_timeout = float(raw_timeout) if isinstance(raw_timeout, (int, float)) else 15.0

    is_internal_route = False
    if bearer_token and bearer_token.strip():
        url = f"{base_url}/api/v1/invoices/{parsed_inv}/refund"
        headers = {"Authorization": f"Bearer {bearer_token.strip()}"}
        body: dict[str, Any] = {
            "amount": str(req_amount),
            "reason": reason,
            "idempotency_key": idempotency_key,
            "approval_token": approval_token,
        }
    elif service_key:
        if req_amount > HITL_APPROVAL_THRESHOLD:
            return error_response(
                "REQUIRES_APPROVAL",
                (
                    f"Refund amount ${req_amount} exceeds $100.00 HITL limit; "
                    "execute directly via Backend Admin UI (/api/v1/invoices/{invoice_id}/refund)."
                ),
            )
        is_internal_route = True
        url = f"{base_url}/api/v1/internal/invoices/{parsed_inv}/refund"
        headers = {
            "X-Internal-Service-Key": service_key,
            "X-Actor-Id": str(actor_id),
            "X-Org-Id": str(org_id),
        }
        body = {
            "amount": str(req_amount),
            "reason": reason,
            "idempotency_key": idempotency_key,
            "approval_token": approval_token,
            "actor_id": str(actor_id),
            "org_id": str(org_id),
        }
    else:
        return error_response(
            "UNAUTHORIZED",
            "Backend refund execution requires either a Bearer session token or configured INTERNAL_SERVICE_KEY.",
        )

    try:
        async with httpx.AsyncClient(timeout=req_timeout) as client:
            resp = await client.post(url, json=body, headers=headers)
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        logger.warning("Backend refund request transport failure (%s)", type(exc).__name__)
        return error_response("SERVICE_UNAVAILABLE", f"Backend billing service unreachable: {exc}")

    if 200 <= resp.status_code < 300:
        try:
            data = resp.json()
        except ValueError:
            return error_response("INTERNAL_ERROR", "Backend returned non-JSON response on refund execution.")
        return success_response(data)

    return _extract_backend_error(resp, is_internal_route=is_internal_route)
