"""Service layer executing all canonical MCP tools directly against PostgreSQL."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import logging
from typing import Any, Optional

from config import settings
from db.connection import DatabaseManager
from db.ticket_repository import TicketRepository
from services.billing_client import execute_refund_on_backend
from utils.auth import (
    AuthVerificationError,
    get_request_bearer_token,
    get_request_idempotency_key,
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
VALID_SENDER_TYPES = {"customer", "support_agent", "ai_agent", "system"}


def _resolve_idempotency_key(idempotency_key: Optional[str]) -> Optional[str]:
    if isinstance(idempotency_key, str) and idempotency_key.strip():
        return idempotency_key.strip()
    return get_request_idempotency_key()


async def _resolve_caller(
    user_context: Optional[Any],
    session_token: Optional[str] = None,
) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """Resolve and verify caller identity & permissions for direct database execution."""
    try:
        ctx = await resolve_verified_user_context_async(
            user_context=user_context,
            session_token=session_token,
        )
    except AuthVerificationError as exc:
        return None, error_response(exc.code, exc.message)

    return ctx, None


class TicketService:
    """Async service enforcing domain validation & RBAC before direct PostgreSQL queries."""

    # -----------------------------------------------------------------------
    # Tool 1: get_ticket_details
    # -----------------------------------------------------------------------

    @classmethod
    async def get_ticket(
        cls,
        ticket_id: Any,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve ticket details directly from PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.read:org", "ticket.read:own", tool_name="get_ticket_details")
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        return await TicketRepository.get_ticket(
            tid,
            org_id=ctx["org_id"],
            customer_id=ctx.get("customer_id"),
            is_staff_read=has_permission(ctx, "ticket.read:org"),
        )

    # -----------------------------------------------------------------------
    # Tool 2: search_tickets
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
        """Search tickets directly in PostgreSQL using ILIKE and RBAC scoping."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.read:org", "ticket.read:own", tool_name="search_tickets")
        if denied is not None:
            return denied

        return await TicketRepository.search_tickets(
            org_id=ctx["org_id"],
            customer_id=ctx.get("customer_id"),
            is_staff_read=has_permission(ctx, "ticket.read:org"),
            query=query.strip() if isinstance(query, str) and query.strip() else None,
            status=status.strip().lower() if isinstance(status, str) and status.strip() else None,
            priority=priority.strip().lower() if isinstance(priority, str) and priority.strip() else None,
            category=category.strip().lower() if isinstance(category, str) and category.strip() else None,
            limit=limit,
            offset=offset,
        )

    # -----------------------------------------------------------------------
    # Tool 3: create_ticket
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
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create a new support ticket directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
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

        clean_product = str(product_name).strip() if product_name and str(product_name).strip() else None

        return await TicketRepository.create_ticket(
            org_id=ctx["org_id"],
            can_write_org=has_permission(ctx, "ticket.write:org"),
            caller_customer_id=ctx.get("customer_id"),
            target_customer_id=customer_id,
            title=title.strip(),
            description=description.strip(),
            category=norm_category,
            priority=norm_priority,
            channel=norm_channel,
            product_name=clean_product,
            actor_id=ctx["user_id"],
            idempotency_key=_resolve_idempotency_key(idempotency_key),
        )

    # -----------------------------------------------------------------------
    # Tool 4: update_ticket_status
    # -----------------------------------------------------------------------

    @classmethod
    async def update_ticket_status(
        cls,
        ticket_id: Any,
        status: str,
        reason: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Update ticket lifecycle status directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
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

        can_update_status = has_permission(ctx, "ticket.status:update")
        if not can_update_status and norm_status != "closed":
            return enforce_permissions(
                ctx,
                "ticket.status:update",
                tool_name="update_ticket_status",
                message="Callers without 'ticket.status:update' may only close their own resolved tickets.",
            )

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        resolution = str(reason).strip() if reason is not None and str(reason).strip() else None

        return await TicketRepository.update_ticket_status(
            tid,
            target_status=norm_status,
            resolution=resolution,
            org_id=ctx["org_id"],
            can_update_status=can_update_status,
            caller_customer_id=ctx.get("customer_id"),
            actor_id=ctx["user_id"],
            idempotency_key=_resolve_idempotency_key(idempotency_key),
        )

    # -----------------------------------------------------------------------
    # Tool 5: get_internal_notes
    # -----------------------------------------------------------------------

    @classmethod
    async def get_internal_notes(
        cls,
        ticket_id: Any,
        limit: int = 50,
        offset: int = 0,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve staff-only internal notes for a ticket directly from PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.note:read",
            tool_name="get_internal_notes",
            message="Only staff with 'ticket.note:read' permission can read internal notes.",
        )
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        return await TicketRepository.get_internal_notes(
            tid,
            org_id=ctx["org_id"],
            limit=limit,
            offset=offset,
        )

    # -----------------------------------------------------------------------
    # Tool 6: add_internal_note
    # -----------------------------------------------------------------------

    @classmethod
    async def add_internal_note(
        cls,
        ticket_id: Any,
        note: str,
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Add staff-only internal note directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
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

        return await TicketRepository.add_internal_note(
            tid,
            note=clean_note,
            org_id=ctx["org_id"],
            author_id=ctx["user_id"],
            idempotency_key=_resolve_idempotency_key(idempotency_key),
        )

    # -----------------------------------------------------------------------
    # Tool 7: add_ticket_message
    # -----------------------------------------------------------------------

    @classmethod
    async def add_ticket_message(
        cls,
        ticket_id: Any,
        body: str,
        sender_type: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        session_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """Post a public ticket dialogue message directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.write:org",
            "ticket.write:own",
            tool_name="add_ticket_message",
        )
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        clean_body = body.strip() if isinstance(body, str) else ""
        if not clean_body:
            return error_response("VALIDATION_ERROR", "Message body cannot be empty.")

        is_staff_write = has_permission(ctx, "ticket.write:org") or has_permission(ctx, "ticket.status:update")
        if sender_type is not None and str(sender_type).strip():
            norm_sender = str(sender_type).strip().lower()
        else:
            norm_sender = "support_agent" if is_staff_write else "customer"

        if norm_sender not in VALID_SENDER_TYPES:
            return error_response(
                "VALIDATION_ERROR",
                f"Invalid sender_type '{sender_type}'. Must be one of: {', '.join(sorted(VALID_SENDER_TYPES))}",
            )

        if not is_staff_write and norm_sender != "customer":
            return error_response("FORBIDDEN", "Customers may only post 'customer' messages on their own tickets.")

        sender_id = None if norm_sender in {"ai_agent", "system"} else ctx["user_id"]
        is_staff_access = is_staff_write or has_permission(ctx, "ticket.read:org")

        return await TicketRepository.add_ticket_message(
            tid,
            body=clean_body,
            sender_type=norm_sender,
            sender_id=sender_id,
            actor_id=ctx["user_id"],
            org_id=ctx["org_id"],
            is_staff_access=is_staff_access,
            caller_customer_id=ctx.get("customer_id"),
            idempotency_key=_resolve_idempotency_key(idempotency_key),
        )

    # -----------------------------------------------------------------------
    # Tool 6: issue_refund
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
        """Execute refund via support_ai-backend when configured, or live-verified DB fallback."""
        ctx, auth_err = await _resolve_caller(user_context, session_token)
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

        clean_reason = reason.strip() if isinstance(reason, str) else ""
        if len(clean_reason) < 3:
            return error_response("VALIDATION_ERROR", "Refund reason must be at least 3 characters.")

        clean_idemp = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
        if not clean_idemp:
            return error_response("VALIDATION_ERROR", "idempotency_key is required.")

        clean_token = str(approval_token).strip() if approval_token and str(approval_token).strip() else None

        raw_mode = getattr(settings, "REFUND_EXECUTION_MODE", "auto")
        mode = raw_mode.strip().lower() if isinstance(raw_mode, str) and raw_mode.strip() else "auto"
        if mode not in ("auto", "backend", "database"):
            mode = "auto"

        raw_backend_url = getattr(settings, "BACKEND_URL", "")
        backend_url = raw_backend_url.strip().rstrip("/") if isinstance(raw_backend_url, str) and raw_backend_url.strip() else ""

        use_backend = (mode == "backend") or (mode == "auto" and bool(backend_url))
        if use_backend:
            bearer_token = normalize_bearer_token(session_token) or get_request_bearer_token()
            return await execute_refund_on_backend(
                invoice_id=inv_id,
                amount=dec_amount,
                reason=clean_reason,
                idempotency_key=clean_idemp,
                approval_token=clean_token,
                org_id=ctx["org_id"],
                actor_id=ctx["user_id"],
                bearer_token=bearer_token,
                backend_url=backend_url or None,
            )

        return await TicketRepository.issue_refund(
            inv_id,
            amount=dec_amount,
            reason=clean_reason,
            idempotency_key=clean_idemp,
            approval_token=clean_token,
            org_id=ctx["org_id"],
            actor_id=ctx["user_id"],
        )

    # -----------------------------------------------------------------------
    # Service Health Probes
    # -----------------------------------------------------------------------

    @classmethod
    def check_liveness(cls) -> dict[str, Any]:
        """Process liveness probe returning {'status': 'alive'}."""
        return {"status": "alive"}

    @classmethod
    async def check_readiness(cls) -> dict[str, Any]:
        """Dependency readiness probe verifying direct PostgreSQL connectivity."""
        return await DatabaseManager.check_readiness()

    @classmethod
    async def check_health(cls) -> dict[str, Any]:
        """Health probe reporting direct PostgreSQL database connectivity."""
        readiness = await DatabaseManager.check_readiness()
        is_ready = readiness.get("status") == "ready"
        return {
            "status": "available" if is_ready else "unavailable",
            "database": "connected" if is_ready else "unreachable",
            "version": "2.0.0",
        }
