"""Internal HMAC-signed billing client delegating refunds exclusively to Backend (Contract v4.1)."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Optional
from urllib.parse import urlsplit
import uuid

import httpx

from config import settings
from utils.responses import error_response, success_response

logger = logging.getLogger(__name__)

HITL_APPROVAL_THRESHOLD = Decimal("100.00")


def compute_body_sha256(body: bytes) -> str:
    """Return lowercase hex SHA-256 digest matching Backend build_internal_signature."""
    return hashlib.sha256(body).hexdigest()


def build_internal_signature(
    *,
    service_id: str,
    timestamp: int,
    method: str,
    path: str,
    body: bytes,
    secret: str,
) -> str:
    """Compute Backend v4.1 HMAC-SHA256 internal service signature."""
    canonical = f"{service_id}:{timestamp}:{method.upper()}:{path}:{compute_body_sha256(body)}"
    return hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_internal_headers(
    *,
    service_id: str,
    method: str,
    path: str,
    raw_body: bytes,
    secret: str,
    timestamp: Optional[int] = None,
) -> dict[str, str]:
    """Generate X-Service-Id, X-Timestamp, and X-Service-Signature (CONTRACTS.md v4.1)."""
    ts_int = int(time.time()) if timestamp is None else int(timestamp)
    signature = build_internal_signature(
        service_id=service_id,
        timestamp=ts_int,
        method=method,
        path=path,
        body=raw_body,
        secret=secret,
    )
    return {
        "Content-Type": "application/json",
        "X-Service-Id": service_id,
        "X-Timestamp": str(ts_int),
        "X-Service-Signature": signature,
    }


def sign_internal_request_headers(
    *,
    method: str,
    url_path: str,
    raw_body: bytes,
    service_id: Optional[str] = None,
    service_key: Optional[str] = None,
    timestamp: Optional[int] = None,
) -> dict[str, str]:
    """Build signed service-to-service headers matching Backend internal auth."""
    resolved_service_id = (service_id or getattr(settings, "INTERNAL_SERVICE_ID", "mcp-service") or "mcp-service").strip()
    resolved_secret = (service_key if service_key is not None else getattr(settings, "INTERNAL_SERVICE_KEY", "")).strip()
    if not resolved_secret:
        raise ValueError("INTERNAL_SERVICE_KEY is required to sign internal billing backend requests.")

    return sign_internal_headers(
        service_id=resolved_service_id,
        method=method,
        path=url_path,
        raw_body=raw_body,
        secret=resolved_secret,
        timestamp=timestamp,
    )


async def call_backend_refund(
    *,
    backend_base_url: str,
    invoice_id: str,
    actor_id: str,
    org_id: str,
    amount: str,
    reason: str,
    idempotency_key: str,
    approval_token: str | None = None,
    service_id: Optional[str] = None,
    secret: Optional[str] = None,
    timeout: float = 10.0,
    http_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Send an HMAC-SHA256 signed POST /api/v1/internal/invoices/{id}/refund request to Backend."""
    resolved_base = backend_base_url.rstrip("/")
    path = f"/api/v1/internal/invoices/{invoice_id}/refund"
    # Preserve optional subpath prefix (if any) in signed URL path
    url_path = urlsplit(f"{resolved_base}{path}").path or path
    payload = {
        "actor_id": actor_id,
        "org_id": org_id,
        "amount": amount,
        "reason": reason,
        "idempotency_key": idempotency_key,
        "approval_token": approval_token,
    }
    # IMPORTANT: Sign the exact bytes sent in `content=raw_body`
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    resolved_secret = (
        secret
        if secret is not None
        else (os.environ.get("INTERNAL_SERVICE_KEY") or getattr(settings, "INTERNAL_SERVICE_KEY", "")).strip()
    )
    if not resolved_secret:
        raise KeyError("INTERNAL_SERVICE_KEY is required to sign internal billing backend requests.")

    resolved_service_id = (service_id or getattr(settings, "INTERNAL_SERVICE_ID", "mcp-service") or "mcp-service").strip()
    headers = sign_internal_headers(
        service_id=resolved_service_id,
        method="POST",
        path=url_path,
        raw_body=raw_body,
        secret=resolved_secret,
    )
    client_kwargs: dict[str, Any] = {"timeout": timeout}
    if http_transport is not None:
        client_kwargs["transport"] = http_transport
    async with httpx.AsyncClient(**client_kwargs) as client:
        resp = await client.post(
            f"{resolved_base}{path}",
            content=raw_body,
            headers=headers,
        )
        resp.raise_for_status()
        return resp.json()


def _parse_backend_error_response(resp: httpx.Response) -> dict[str, Any]:
    """Translate Backend HTTP errors into canonical Contract v4.1 MCP error envelopes."""
    try:
        body = resp.json()
    except ValueError:
        body = {"detail": resp.text or f"HTTP {resp.status_code}"}

    detail = body.get("detail") if isinstance(body, dict) else body
    err_code: Optional[str] = None
    msg = f"Billing backend returned HTTP {resp.status_code}"
    details_payload: Optional[Any] = None

    if isinstance(detail, dict):
        raw_code = detail.get("code")
        err_code = str(raw_code).strip() if raw_code else None
        msg = str(detail.get("message") or detail.get("detail") or msg)
        details_payload = {k: v for k, v in detail.items() if k not in {"code", "message"}} or None
    elif isinstance(body, dict) and isinstance(body.get("error"), dict):
        err_obj = body["error"]
        raw_code = err_obj.get("code")
        err_code = str(raw_code).strip() if raw_code else None
        msg = str(err_obj.get("message") or msg)
        details_payload = err_obj.get("details")
    elif detail is not None:
        msg = str(detail)

    if resp.status_code == 404:
        # Generic FastAPI 404 ("Not Found") means the internal route itself is missing.
        if msg.strip().lower() == "not found":
            return error_response(
                "SERVICE_UNAVAILABLE",
                "Billing backend internal refund endpoint is unavailable (404 Not Found).",
            )
        return error_response(err_code or "NOT_FOUND", msg, details=details_payload)
    if resp.status_code == 400:
        return error_response(err_code or "BAD_REQUEST", msg, details=details_payload)
    if resp.status_code == 401:
        return error_response(err_code or "UNAUTHORIZED", msg, details=details_payload)
    if resp.status_code == 403:
        return error_response(err_code or "FORBIDDEN", msg, details=details_payload)
    if resp.status_code == 409:
        return error_response(err_code or "CONFLICT", msg, details=details_payload)
    if resp.status_code == 422:
        return error_response(err_code or "VALIDATION_ERROR", msg, details=details_payload)
    if resp.status_code == 429:
        retry_after = resp.headers.get("Retry-After")
        rate_details: dict[str, Any] = dict(details_payload) if isinstance(details_payload, dict) else {}
        if details_payload is not None and not isinstance(details_payload, dict):
            rate_details["detail"] = details_payload
        rate_details["retryable"] = True
        if retry_after and retry_after.strip():
            rate_details["retry_after"] = retry_after.strip()
        return error_response(err_code or "RATE_LIMITED", msg, details=rate_details)
    if resp.status_code == 500:
        return error_response(err_code or "INTERNAL_ERROR", msg, details=details_payload)
    return error_response(err_code or "SERVICE_UNAVAILABLE", msg, details=details_payload)


async def execute_refund_on_backend(
    *,
    invoice_id: str,
    amount: Any,
    reason: str,
    idempotency_key: str,
    approval_token: Optional[str],
    actor_id: str,
    org_id: str,
    http_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Delegate refund authorization and financial ledger mutation exclusively to Backend."""
    try:
        parsed_inv = str(uuid.UUID(str(invoice_id).strip()))
    except (ValueError, AttributeError):
        return error_response("VALIDATION_ERROR", "Invalid UUID format for 'invoice_id'.")

    try:
        parsed_actor = str(uuid.UUID(str(actor_id).strip()))
        parsed_org = str(uuid.UUID(str(org_id).strip()))
    except (ValueError, AttributeError):
        return error_response("UNAUTHORIZED", "Authenticated caller context has invalid actor_id or org_id.")

    try:
        req_amount = Decimal(str(amount)).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        return error_response("VALIDATION_ERROR", "Invalid monetary amount format.")
    if req_amount <= Decimal("0.00"):
        return error_response("VALIDATION_ERROR", "Refund amount must be greater than zero.")

    clean_reason = reason.strip() if isinstance(reason, str) else ""
    if len(clean_reason) < 3:
        return error_response("VALIDATION_ERROR", "Refund reason must be at least 3 characters.")

    clean_idemp = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    if len(clean_idemp) < 8:
        return error_response("VALIDATION_ERROR", "idempotency_key must be at least 8 characters.")

    clean_approval = approval_token.strip() if isinstance(approval_token, str) and approval_token.strip() else None

    if req_amount > HITL_APPROVAL_THRESHOLD and not clean_approval:
        return error_response(
            "REQUIRES_APPROVAL",
            f"Refund of ${req_amount:.2f} exceeds the ${HITL_APPROVAL_THRESHOLD:.2f} HITL threshold. "
            "An approval_token generated by a distinct Org_Admin/Billing_Admin is required.",
            details={
                "invoice_id": parsed_inv,
                "amount": f"{req_amount:.2f}",
                "threshold": f"{HITL_APPROVAL_THRESHOLD:.2f}",
                "requires_approval": True,
            },
        )

    base_url = (getattr(settings, "BACKEND_URL", "") or "").strip().rstrip("/")
    if not base_url:
        return error_response(
            "SERVICE_UNAVAILABLE",
            "Billing backend URL (BACKEND_URL) is not configured. Refunds require Backend financial authority.",
        )

    service_key = (getattr(settings, "INTERNAL_SERVICE_KEY", "") or "").strip()
    if not service_key:
        return error_response(
            "SERVICE_UNAVAILABLE",
            "INTERNAL_SERVICE_KEY is not configured; cannot authenticate internal refund request to Backend.",
        )

    url = f"{base_url}/api/v1/internal/invoices/{parsed_inv}/refund"
    url_path = urlsplit(url).path
    payload_dict: dict[str, Any] = {
        "actor_id": parsed_actor,
        "org_id": parsed_org,
        "amount": f"{req_amount:.2f}",
        "reason": clean_reason,
        "idempotency_key": clean_idemp,
        "approval_token": clean_approval,
    }
    raw_body = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    headers = sign_internal_request_headers(
        method="POST",
        url_path=url_path,
        raw_body=raw_body,
        service_key=service_key,
    )

    timeout = float(getattr(settings, "BACKEND_TIMEOUT", 15.0) or 15.0)
    client_kwargs: dict[str, Any] = {"timeout": timeout}
    if http_transport is not None:
        client_kwargs["transport"] = http_transport
    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(url, content=raw_body, headers=headers)
    except httpx.TimeoutException:
        return error_response(
            "SERVICE_UNAVAILABLE",
            "Billing backend service timed out while processing refund.",
        )
    except httpx.RequestError as exc:
        logger.warning("Billing backend request failed: %s", type(exc).__name__)
        return error_response(
            "SERVICE_UNAVAILABLE",
            f"Billing backend service is unreachable ({type(exc).__name__}).",
        )

    if resp.status_code in (200, 201):
        try:
            body = resp.json()
        except ValueError:
            return error_response("INTERNAL_ERROR", "Invalid JSON returned from billing backend.")
        if isinstance(body, dict) and isinstance(body.get("success"), bool):
            return body
        return success_response(body)

    return _parse_backend_error_response(resp)
