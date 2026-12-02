"""Service layer delegating all 6 canonical MCP tools to support_ai-backend REST APIs."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import logging
from typing import Any, Optional

from services.backend_client import BackendHttpClient
from utils.auth import (
    AuthVerificationError,
    generate_jwt,
    get_request_bearer_token,
    has_permission,
    normalize_bearer_token,
    resolve_verified_user_context_async,
)
from utils.rbac import enforce_permissions
from utils.responses import error_response

logger = logging.getLogger(__name__)

VALID_STATUSES = {"open", "in_progress", "resolved", "closed"}
VALID_CATEGORIES = {"billing", "technical", "account", "general", "product", "security"}
VALID_PRIORITIES = {"low", "medium", "high", "urgent"}
VALID_CHANNELS = {"web", "chat", "email", "phone"}


async def _resolve_caller_and_token(
    user_context: Optional[Any],
    session_token: Optional[str] = None,
) -> tuple[Optional[dict[str, Any]], Optional[str], Optional[dict[str, Any]]]:
    """Resolve verified caller context and bearer token to forward to Backend REST APIs."""
    try:
        ctx = await resolve_verified_user_context_async(
            user_context=user_context,
            session_token=session_token,
        )
    except AuthVerificationError as exc:
        return None, None, error_response(exc.code, exc.message)

    forward_token = (
        normalize_bearer_token(session_token)
        or get_request_bearer_token()
        or (generate_jwt(ctx, lean=True) if ctx.get("user_id") else None)
    )
    if not forward_token:
        return None, None, error_response(
            "UNAUTHORIZED",
            "A verified Bearer session token is required.",
        )

    return ctx, forward_token, None


class TicketService:
    """Async REST service delegating canonical MCP tool operations to support_ai-backend."""

    # -----------------------------------------------------------------------
    # Tool 1: get_ticket_details -> GET /api/v1/tickets/{ticket_id}
    # -----------------------------------------------------------------------

    @classmethod
    async def get_ticket(
        cls,
        ticket_id: Any,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve ticket details from Backend REST API."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.read:org", "ticket.read:own", tool_name="get_ticket_details")
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        return await BackendHttpClient.get(f"/api/v1/tickets/{tid}", token=token)

    # -----------------------------------------------------------------------
    # Tool 2: search_tickets -> GET /api/v1/tickets
    # -----------------------------------------------------------------------

    @classmethod
    async def search_tickets(
        cls,
        query: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Search tickets via Backend GET /api/v1/tickets."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.read:org", "ticket.read:own", tool_name="search_tickets")
        if denied is not None:
            return denied

        params: dict[str, Any] = {
            "query": query.strip() if isinstance(query, str) and query.strip() else None,
            "status": status.strip().lower() if isinstance(status, str) and status.strip() else None,
            "priority": priority.strip().lower() if isinstance(priority, str) and priority.strip() else None,
            "category": category.strip().lower() if isinstance(category, str) and category.strip() else None,
            "limit": limit,
            "offset": offset,
        }
        return await BackendHttpClient.get("/api/v1/tickets", token=token, params=params)

    # -----------------------------------------------------------------------
    # Tool 3: create_ticket -> POST /api/v1/tickets
    # -----------------------------------------------------------------------

    @classmethod
    async def create_ticket(
        cls,
        title: str,
        description: str,
        category: str = "general",
        priority: str = "medium",
        customer_id: Optional[str] = None,
        channel: str = "web",
        product_name: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create a new support ticket via Backend POST /api/v1/tickets."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.write:org", "ticket.write:own", tool_name="create_ticket")
        if denied is not None:
            return denied

        norm_category = category.strip().lower()
        if norm_category not in VALID_CATEGORIES:
            return error_response(
                "VALIDATION_ERROR",
                f"Invalid category. Must be one of: {', '.join(sorted(VALID_CATEGORIES))}",
            )

        norm_priority = priority.strip().lower()
        if norm_priority not in VALID_PRIORITIES:
            return error_response(
                "VALIDATION_ERROR",
                f"Invalid priority. Must be one of: {', '.join(sorted(VALID_PRIORITIES))}",
            )

        norm_channel = (channel or "web").strip().lower()
        if norm_channel not in VALID_CHANNELS:
            return error_response(
                "VALIDATION_ERROR",
                f"Invalid channel. Must be one of: {', '.join(sorted(VALID_CHANNELS))}",
            )

        payload: dict[str, Any] = {
            "title": title.strip(),
            "description": description.strip(),
            "category": norm_category,
            "priority": norm_priority,
            "channel": norm_channel,
        }
        if product_name and str(product_name).strip():
            payload["product_name"] = str(product_name).strip()

        # Customer callers never forward customer_id; Backend binds own customer_id from token.
        if has_permission(ctx, "ticket.write:org") and ctx.get("role") != "End_Customer":
            if customer_id and str(customer_id).strip():
                payload["customer_id"] = str(customer_id).strip()

        return await BackendHttpClient.post("/api/v1/tickets", token=token, json_body=payload)

    # -----------------------------------------------------------------------
    # Tool 4: update_ticket_status -> PATCH /api/v1/tickets/{ticket_id}/status
    # -----------------------------------------------------------------------

    @classmethod
    async def update_ticket_status(
        cls,
        ticket_id: Any,
        status: str,
        reason: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Update ticket lifecycle status via Backend PATCH /api/v1/tickets/{ticket_id}/status."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.status:update",
            "ticket.read:own",
            "ticket.write:own",
            tool_name="update_ticket_status",
        )
        if denied is not None:
            return denied

        norm_status = status.strip().lower()
        if norm_status not in VALID_STATUSES:
            return error_response(
                "VALIDATION_ERROR",
                f"Invalid status '{status}'. Must be one of: {', '.join(sorted(VALID_STATUSES))}",
            )

        if (not has_permission(ctx, "ticket.status:update") or ctx.get("role") == "End_Customer") and norm_status != "closed":
            return enforce_permissions(
                ctx,
                "ticket.status:update",
                tool_name="update_ticket_status",
                message="Customers may only close their own resolved tickets.",
            )

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        payload: dict[str, Any] = {"status": norm_status}
        if reason is not None and str(reason).strip():
            payload["resolution"] = str(reason).strip()

        return await BackendHttpClient.patch(
            f"/api/v1/tickets/{tid}/status",
            token=token,
            json_body=payload,
        )

    # -----------------------------------------------------------------------
    # Tool 5: add_internal_note -> POST /api/v1/tickets/{ticket_id}/notes
    # -----------------------------------------------------------------------

    @classmethod
    async def add_internal_note(
        cls,
        ticket_id: Any,
        note: str,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Add staff-only internal note via Backend POST /api/v1/tickets/{ticket_id}/notes."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.note:write",
            tool_name="add_internal_note",
            message="Only staff with 'ticket.note:write' permission can add internal notes.",
        )
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        clean_note = note.strip()
        if not clean_note:
            return error_response("VALIDATION_ERROR", "Note body cannot be empty.")

        return await BackendHttpClient.post(
            f"/api/v1/tickets/{tid}/notes",
            token=token,
            json_body={"note": clean_note},
        )

    # -----------------------------------------------------------------------
    # Tool 6: issue_refund -> POST /api/v1/invoices/{invoice_id}/refund
    # -----------------------------------------------------------------------

    @classmethod
    async def issue_refund(
        cls,
        invoice_id: str,
        amount: Any,
        reason: str,
        idempotency_key: str,
        approval_token: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Execute refund via Backend POST /api/v1/invoices/{invoice_id}/refund."""
        ctx, token, auth_err = await _resolve_caller_and_token(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "refund.issue",
            tool_name="issue_refund",
            message="Only users with 'refund.issue' permission can execute refunds.",
        )
        if denied is not None:
            return denied

        inv_id = str(invoice_id).strip()
        if not inv_id:
            return error_response("VALIDATION_ERROR", "Invoice ID is required.")

        try:
            dec_amount = Decimal(str(amount))
            if dec_amount <= Decimal("0.00"):
                return error_response("VALIDATION_ERROR", "Refund amount must be greater than zero.")
        except (InvalidOperation, ValueError, TypeError):
            return error_response("VALIDATION_ERROR", "Invalid numeric amount.")

        formatted_amount = f"{dec_amount.quantize(Decimal('0.01'))}"
        payload: dict[str, Any] = {
            "amount": formatted_amount,
            "reason": reason.strip(),
            "idempotency_key": idempotency_key.strip(),
        }
        if approval_token and str(approval_token).strip():
            payload["approval_token"] = str(approval_token).strip()

        return await BackendHttpClient.post(
            f"/api/v1/invoices/{inv_id}/refund",
            token=token,
            json_body=payload,
        )

    # -----------------------------------------------------------------------
    # Service Health Probes (Section 3.C)
    # -----------------------------------------------------------------------

    @classmethod
    def check_liveness(cls) -> dict[str, Any]:
        """Process liveness probe returning {'status': 'alive'}."""
        return {"status": "alive"}

    @classmethod
    async def check_readiness(cls) -> dict[str, Any]:
        """Dependency readiness probe checking Backend `/health/ready`."""
        return await BackendHttpClient.check_readiness()

    @classmethod
    async def check_health(cls) -> dict[str, Any]:
        """Health probe reporting Backend REST connectivity."""
        readiness = await BackendHttpClient.check_readiness()
        is_ready = readiness.get("status") == "ready"
        return {
            "status": "available" if is_ready else "unavailable",
            "backend": "connected" if is_ready else "unreachable",
            "version": "2.0.0",
        }
