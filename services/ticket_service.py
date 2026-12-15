"""Service layer executing ticket MCP tools in PostgreSQL and refunds exclusively via Backend."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import logging
from typing import Any, Optional

from db.connection import DatabaseManager
from db.helpers import parse_iso_datetime, parse_uuid
from db.ticket_repository import TicketRepository
from services.billing_client import execute_refund_on_backend
from services.common import resolve_caller as _resolve_caller
from utils.auth import (
    get_request_idempotency_key,
    has_permission,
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
    out_of_band = get_request_idempotency_key()
    if isinstance(out_of_band, str) and out_of_band.strip():
        return out_of_band.strip()
    return None


class TicketService:
    """Async service enforcing domain validation & RBAC before DB or Backend execution."""

    # -----------------------------------------------------------------------
    # Tool 1: get_ticket_details
    # -----------------------------------------------------------------------

    @classmethod
    async def get_ticket(
        cls,
        ticket_id: Any,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve ticket details directly from PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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
        customer_id: Optional[str] = None,
        assigned_to_me: bool = False,
        assigned_agent_id: Optional[str] = None,
        unassigned_only: bool = False,
        channel: Optional[str] = None,
        product_name: Optional[str] = None,
        created_after: Optional[str] = None,
        created_before: Optional[str] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Search tickets directly in PostgreSQL using ILIKE, queue filters, and RBAC scoping."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(ctx, "ticket.read:org", "ticket.read:own", tool_name="search_tickets")
        if denied is not None:
            return denied

        is_staff_read = has_permission(ctx, "ticket.read:org")
        raw_cid = customer_id.strip() if isinstance(customer_id, str) and customer_id.strip() else None
        raw_aid = assigned_agent_id.strip() if isinstance(assigned_agent_id, str) and assigned_agent_id.strip() else None

        filter_customer_id: Optional[str] = None
        effective_agent_id: Optional[str] = None

        if not is_staff_read:
            if assigned_to_me or unassigned_only or raw_aid is not None:
                return error_response(
                    "FORBIDDEN",
                    "Only staff with 'ticket.read:org' permission can filter tickets by assignee queue.",
                )
            if raw_cid is not None:
                parsed_cid, cid_err = parse_uuid(raw_cid, field_name="customer_id")
                if cid_err:
                    return cid_err
                caller_cid = ctx.get("customer_id")
                if not caller_cid or parsed_cid != str(caller_cid):
                    return error_response(
                        "FORBIDDEN",
                        "Customers can only search their own tickets.",
                    )
        else:
            if raw_cid is not None:
                filter_customer_id, cid_err = parse_uuid(raw_cid, field_name="customer_id")
                if cid_err:
                    return cid_err
            if unassigned_only and (assigned_to_me or raw_aid is not None):
                return error_response(
                    "VALIDATION_ERROR",
                    "Cannot combine 'unassigned_only' with 'assigned_to_me' or 'assigned_agent_id'.",
                )
            if assigned_to_me:
                effective_agent_id = str(ctx["user_id"])
            elif raw_aid is not None:
                effective_agent_id, aid_err = parse_uuid(raw_aid, field_name="assigned_agent_id")
                if aid_err:
                    return aid_err

        norm_channel: Optional[str] = None
        if isinstance(channel, str) and channel.strip():
            norm_channel = channel.strip().lower()
            if norm_channel not in VALID_CHANNELS:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid channel. Must be one of: {', '.join(sorted(VALID_CHANNELS))}",
                )

        parsed_after = None
        if isinstance(created_after, str) and created_after.strip():
            parsed_after, after_err = parse_iso_datetime(created_after, field_name="created_after")
            if after_err:
                return after_err

        parsed_before = None
        if isinstance(created_before, str) and created_before.strip():
            parsed_before, before_err = parse_iso_datetime(created_before, field_name="created_before")
            if before_err:
                return before_err

        if parsed_after is not None and parsed_before is not None and parsed_after > parsed_before:
            return error_response(
                "VALIDATION_ERROR",
                "'created_after' must not be later than 'created_before'.",
            )

        return await TicketRepository.search_tickets(
            org_id=ctx["org_id"],
            customer_id=ctx.get("customer_id"),
            is_staff_read=is_staff_read,
            query=query.strip() if isinstance(query, str) and query.strip() else None,
            status=status.strip().lower() if isinstance(status, str) and status.strip() else None,
            priority=priority.strip().lower() if isinstance(priority, str) and priority.strip() else None,
            category=category.strip().lower() if isinstance(category, str) and category.strip() else None,
            filter_customer_id=filter_customer_id,
            assigned_agent_id=effective_agent_id,
            unassigned_only=bool(unassigned_only) if is_staff_read else False,
            channel=norm_channel,
            product_name=product_name.strip() if isinstance(product_name, str) and product_name.strip() else None,
            created_after=parsed_after,
            created_before=parsed_before,
            limit=limit,
            offset=offset,
        )

    # -----------------------------------------------------------------------
    # Tool 2b: get_assigned_tickets
    # -----------------------------------------------------------------------

    @classmethod
    async def get_assigned_tickets(
        cls,
        agent_id: Optional[str] = None,
        unassigned_only: bool = False,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve tickets assigned to a staff agent or the unassigned backlog queue."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            tool_name="get_assigned_tickets",
            message="Only staff with 'ticket.read:org' permission can query assigned agent queues.",
        )
        if denied is not None:
            return denied

        norm_status: Optional[str] = None
        if isinstance(status, str) and status.strip():
            norm_status = status.strip().lower()
            if norm_status not in VALID_STATUSES:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid status '{status}'. Must be one of: {', '.join(sorted(VALID_STATUSES))}",
                )

        norm_priority: Optional[str] = None
        if isinstance(priority, str) and priority.strip():
            norm_priority = priority.strip().lower()
            if norm_priority not in VALID_PRIORITIES:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid priority '{priority}'. Must be one of: {', '.join(sorted(VALID_PRIORITIES))}",
                )

        effective_agent_id: Optional[str] = None
        if not unassigned_only:
            raw_aid = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
            if raw_aid is not None:
                effective_agent_id, aid_err = parse_uuid(raw_aid, field_name="agent_id")
                if aid_err:
                    return aid_err
            else:
                effective_agent_id = str(ctx["user_id"])

        return await TicketRepository.search_tickets(
            org_id=ctx["org_id"],
            customer_id=ctx.get("customer_id"),
            is_staff_read=True,
            status=norm_status,
            priority=norm_priority,
            category=category.strip().lower() if isinstance(category, str) and category.strip() else None,
            assigned_agent_id=effective_agent_id,
            unassigned_only=bool(unassigned_only),
            limit=limit,
            offset=offset,
        )

    # -----------------------------------------------------------------------
    # Tool 2a: get_ticket_summary
    # -----------------------------------------------------------------------

    @classmethod
    async def get_ticket_summary(
        cls,
        days: Optional[int] = None,
        category: Optional[str] = None,
        priority: Optional[str] = None,
        channel: Optional[str] = None,
        assigned_to_me: bool = False,
        assigned_agent_id: Optional[str] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return organization queue breakdowns, CSAT average, and live SLA timings (staff-only)."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            tool_name="get_ticket_summary",
            message="Only staff with 'ticket.read:org' permission can view organization queue and SLA metrics.",
        )
        if denied is not None:
            return denied

        if days is not None:
            if isinstance(days, bool) or not isinstance(days, int) or days < 1 or days > 365:
                return error_response("VALIDATION_ERROR", "'days' must be an integer between 1 and 365.")

        norm_category: Optional[str] = None
        if isinstance(category, str) and category.strip():
            norm_category = category.strip().lower()
            if norm_category not in VALID_CATEGORIES:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid category. Must be one of: {', '.join(sorted(VALID_CATEGORIES))}",
                )

        norm_priority: Optional[str] = None
        if isinstance(priority, str) and priority.strip():
            norm_priority = priority.strip().lower()
            if norm_priority not in VALID_PRIORITIES:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid priority. Must be one of: {', '.join(sorted(VALID_PRIORITIES))}",
                )

        norm_channel: Optional[str] = None
        if isinstance(channel, str) and channel.strip():
            norm_channel = channel.strip().lower()
            if norm_channel not in VALID_CHANNELS:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid channel. Must be one of: {', '.join(sorted(VALID_CHANNELS))}",
                )

        effective_agent_id: Optional[str] = (
            str(ctx["user_id"])
            if assigned_to_me
            else (str(assigned_agent_id).strip() if isinstance(assigned_agent_id, str) and assigned_agent_id.strip() else None)
        )

        return await TicketRepository.get_ticket_summary(
            org_id=ctx["org_id"],
            days=days,
            category=norm_category,
            priority=norm_priority,
            channel=norm_channel,
            assigned_agent_id=effective_agent_id,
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
        channel: str = "chat",
        product_name: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create a new support ticket directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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

        norm_channel = (channel or "chat").strip().lower()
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
        resolution: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Update ticket lifecycle status directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.status:update",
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

        clean_resolution = str(resolution).strip() if resolution is not None and str(resolution).strip() else None

        return await TicketRepository.update_ticket_status(
            tid,
            target_status=norm_status,
            resolution=clean_resolution,
            org_id=ctx["org_id"],
            can_update_status=can_update_status,
            caller_customer_id=ctx.get("customer_id"),
            actor_id=ctx["user_id"],
            idempotency_key=_resolve_idempotency_key(idempotency_key),
        )

    # -----------------------------------------------------------------------
    # Tool 5a: get_ticket_messages
    # -----------------------------------------------------------------------

    @classmethod
    async def get_ticket_messages(
        cls,
        ticket_id: Any,
        limit: int = 50,
        offset: int = 0,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve public conversation messages for a ticket directly from PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            "ticket.read:own",
            tool_name="get_ticket_messages",
        )
        if denied is not None:
            return denied

        tid = str(ticket_id).strip()
        if not tid:
            return error_response("VALIDATION_ERROR", "Ticket ID is required.")

        return await TicketRepository.get_ticket_messages(
            tid,
            org_id=ctx["org_id"],
            customer_id=ctx.get("customer_id"),
            is_staff_read=has_permission(ctx, "ticket.read:org"),
            limit=limit,
            offset=offset,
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
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve staff-only internal notes for a ticket directly from PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Add staff-only internal note directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Post a public ticket dialogue message directly in PostgreSQL."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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

        if not is_staff_write:
            resolved_idemp = _resolve_idempotency_key(idempotency_key)
            is_escalation_handoff = bool(
                norm_sender == "ai_agent"
                and resolved_idemp
                and ":escalation:msg:" in resolved_idemp
            )
            if norm_sender != "customer" and not is_escalation_handoff:
                return error_response(
                    "FORBIDDEN",
                    "Customers may only post 'customer' messages on their own tickets.",
                )
        else:
            resolved_idemp = _resolve_idempotency_key(idempotency_key)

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
            idempotency_key=resolved_idemp,
        )

    # -----------------------------------------------------------------------
    # Tool 8: issue_refund (strictly delegated to Backend financial authority)
    # -----------------------------------------------------------------------

    @classmethod
    async def issue_refund(
        cls,
        invoice_id: str,
        amount: Any,
        reason: str,
        idempotency_key: Optional[str] = None,
        approval_token: Optional[str] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Delegate refund authorization and ledger mutation exclusively to Backend."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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

        resolved_idemp = _resolve_idempotency_key(idempotency_key)
        clean_idemp = resolved_idemp.strip() if isinstance(resolved_idemp, str) else ""
        if len(clean_idemp) < 8:
            return error_response(
                "VALIDATION_ERROR",
                "idempotency_key must be at least 8 characters (via parameter, Idempotency-Key header, or _meta).",
            )

        clean_token = str(approval_token).strip() if approval_token and str(approval_token).strip() else None

        return await execute_refund_on_backend(
            invoice_id=inv_id,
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
            "version": "4.1.0",
        }
