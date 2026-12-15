"""Canonical MCP Tools querying PostgreSQL directly and delegating refunds to Backend (Contract v4.1)."""
from typing import Annotated, Any, Optional, Union
from mcp.server.fastmcp import Context
from pydantic import Field

from services.ticket_service import TicketService
from utils.rbac import require_permissions
from utils.responses import error_response


@require_permissions("ticket.read:org", "ticket.read:own")
async def get_ticket_details(
    ticket_id: Annotated[Union[str, int], Field(description="Ticket unique identifier (UUID).")],
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve complete ticket details directly from PostgreSQL."""
    try:
        try:
            int_id = int(ticket_id)
            if int_id <= 0:
                return error_response("VALIDATION_ERROR", "Ticket ID must be greater than zero.")
        except (ValueError, TypeError):
            pass

        return await TicketService.get_ticket(ticket_id)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve ticket: {exc}")


@require_permissions("ticket.read:org", "ticket.read:own")
async def search_tickets(
    query: Annotated[Optional[str], Field(default=None, description="Search term matched against title and description.")] = None,
    status: Annotated[Optional[str], Field(default=None, description="Optional ticket status filter ('open', 'in_progress', 'resolved', 'closed').")] = None,
    priority: Annotated[Optional[str], Field(default=None, description="Optional priority filter ('low', 'medium', 'high', 'urgent').")] = None,
    category: Annotated[Optional[str], Field(default=None, description="Optional category filter.")] = None,
    limit: Annotated[Optional[int], Field(default=10, ge=1, le=50, description="Max results to return (default: 10).")] = 10,
    offset: Annotated[Optional[int], Field(default=0, ge=0, description="Pagination offset.")] = 0,
    customer_id: Annotated[Optional[str], Field(default=None, description="Optional customer UUID filter (staff with ticket.read:org only).")] = None,
    assigned_to_me: Annotated[Optional[bool], Field(default=False, description="If true, filter to caller's assigned tickets (staff only).")] = False,
    assigned_agent_id: Annotated[Optional[str], Field(default=None, description="Optional assigned staff user UUID filter (staff only).")] = None,
    unassigned_only: Annotated[Optional[bool], Field(default=False, description="If true, return only unassigned tickets (staff only).")] = False,
    channel: Annotated[Optional[str], Field(default=None, description="Optional intake channel filter ('chat', 'web', 'email', 'phone').")] = None,
    product_name: Annotated[Optional[str], Field(default=None, description="Optional product name substring filter (case-insensitive).")] = None,
    created_after: Annotated[Optional[str], Field(default=None, description="Optional ISO-8601 lower bound on ticket creation timestamp.")] = None,
    created_before: Annotated[Optional[str], Field(default=None, description="Optional ISO-8601 upper bound on ticket creation timestamp.")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Search tickets within caller scope directly from PostgreSQL (returns list[dict] in data)."""
    try:
        return await TicketService.search_tickets(
            query=query,
            status=status,
            priority=priority,
            category=category,
            limit=limit or 10,
            offset=offset or 0,
            customer_id=customer_id,
            assigned_to_me=bool(assigned_to_me),
            assigned_agent_id=assigned_agent_id,
            unassigned_only=bool(unassigned_only),
            channel=channel,
            product_name=product_name,
            created_after=created_after,
            created_before=created_before,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to search tickets: {exc}")


@require_permissions(
    "ticket.read:org",
    message="Only staff with 'ticket.read:org' permission can query assigned agent queues.",
)
async def get_assigned_tickets(
    agent_id: Annotated[
        Optional[str],
        Field(default=None, description="Target staff user UUID (defaults to authenticated caller when omitted and unassigned_only is false)."),
    ] = None,
    unassigned_only: Annotated[
        Optional[bool],
        Field(default=False, description="If true, overrides agent_id and returns unassigned backlog tickets."),
    ] = False,
    status: Annotated[
        Optional[str],
        Field(default=None, description="Optional ticket status filter ('open', 'in_progress', 'resolved', 'closed')."),
    ] = None,
    priority: Annotated[
        Optional[str],
        Field(default=None, description="Optional priority filter ('low', 'medium', 'high', 'urgent')."),
    ] = None,
    category: Annotated[
        Optional[str],
        Field(default=None, description="Optional category filter."),
    ] = None,
    limit: Annotated[
        Optional[int],
        Field(default=10, ge=1, le=50, description="Max results to return (default: 10)."),
    ] = 10,
    offset: Annotated[
        Optional[int],
        Field(default=0, ge=0, description="Pagination offset."),
    ] = 0,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve tickets assigned to a staff agent or the unassigned organization queue."""
    try:
        return await TicketService.get_assigned_tickets(
            agent_id=agent_id,
            unassigned_only=bool(unassigned_only),
            status=status,
            priority=priority,
            category=category,
            limit=limit or 10,
            offset=offset or 0,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve assigned tickets: {exc}")


@require_permissions(
    "ticket.read:org",
    message="Only staff with 'ticket.read:org' permission can view organization queue and SLA metrics.",
)
async def get_ticket_summary(
    days: Annotated[
        Optional[int],
        Field(default=None, ge=1, le=365, description="Optional rolling lookback window in days (1-365)."),
    ] = None,
    category: Annotated[
        Optional[str],
        Field(default=None, description="Optional category filter ('billing', 'technical', 'account', 'general', 'product', 'security')."),
    ] = None,
    priority: Annotated[
        Optional[str],
        Field(default=None, description="Optional priority filter ('low', 'medium', 'high', 'urgent')."),
    ] = None,
    channel: Annotated[
        Optional[str],
        Field(default=None, description="Optional intake channel filter ('chat', 'web', 'email', 'phone')."),
    ] = None,
    assigned_to_me: Annotated[
        Optional[bool],
        Field(default=False, description="If true, scope metrics to tickets assigned to the authenticated caller."),
    ] = False,
    assigned_agent_id: Annotated[
        Optional[str],
        Field(default=None, description="Optional staff user UUID filter (ignored when assigned_to_me is true)."),
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve organization queue breakdowns, CSAT average, and live SLA timing metrics (staff-only)."""
    try:
        return await TicketService.get_ticket_summary(
            days=days,
            category=category,
            priority=priority,
            channel=channel,
            assigned_to_me=bool(assigned_to_me),
            assigned_agent_id=assigned_agent_id,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to compute ticket summary: {exc}")


@require_permissions("ticket.write:org", "ticket.write:own")
async def create_ticket(
    title: Annotated[Optional[str], Field(default=None, description="Ticket title / headline.")] = None,
    subject: Annotated[Optional[str], Field(default=None, description="Ticket subject alias.")] = None,
    description: Annotated[str, Field(min_length=5, description="Detailed explanation of the issue.")] = "",
    category: Annotated[str, Field(default="general", description="Issue category: 'billing', 'technical', 'account', 'general', 'product', 'security'.")] = "general",
    priority: Annotated[Optional[str], Field(default="medium", description="Urgency: 'low', 'medium', 'high', 'urgent'.")] = "medium",
    customer_id: Annotated[Optional[str], Field(default=None, description="Target customer UUID (required for staff with ticket.write:org; self-bound for End_Customer).")] = None,
    channel: Annotated[Optional[str], Field(default="chat", description="Intake channel: 'chat', 'web', 'email', 'phone'.")] = "chat",
    product_name: Annotated[Optional[str], Field(default=None, description="Optional product name context.")] = None,
    invoice_id: Annotated[Optional[str], Field(default=None, description="Deprecated compatibility field.")] = None,
    idempotency_key: Annotated[Optional[str], Field(default=None, description="Optional idempotency key for safe retries.")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Create a new support ticket directly in PostgreSQL."""
    try:
        ticket_title = (title or subject or "").strip()
        if len(ticket_title) < 3:
            return error_response("VALIDATION_ERROR", "Ticket title must be at least 3 characters.")

        return await TicketService.create_ticket(
            title=ticket_title,
            description=description,
            category=category,
            priority=priority or "medium",
            customer_id=customer_id,
            channel=channel or "chat",
            product_name=product_name,
            idempotency_key=idempotency_key,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to create ticket: {exc}")


@require_permissions("ticket.status:update", "ticket.write:own")
async def update_ticket_status(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    status: Annotated[str, Field(description="New status ('open', 'in_progress', 'resolved', 'closed').")],
    resolution: Annotated[Optional[str], Field(default=None, description="Optional resolution summary or status transition explanation.")] = None,
    idempotency_key: Annotated[Optional[str], Field(default=None, description="Optional idempotency key for safe retries.")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Update ticket status directly in PostgreSQL."""
    try:
        return await TicketService.update_ticket_status(
            ticket_id=ticket_id,
            status=status,
            resolution=resolution,
            idempotency_key=idempotency_key,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to update ticket status: {exc}")


@require_permissions("ticket.read:org", "ticket.read:own")
async def get_ticket_messages(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    limit: Annotated[Optional[int], Field(default=50, ge=1, le=100, description="Max public messages to return (default: 50).")] = 50,
    offset: Annotated[Optional[int], Field(default=0, ge=0, description="Pagination offset.")] = 0,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve public conversation messages for a ticket directly from PostgreSQL."""
    try:
        return await TicketService.get_ticket_messages(
            ticket_id=ticket_id,
            limit=limit or 50,
            offset=offset or 0,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve ticket messages: {exc}")


@require_permissions(
    "ticket.note:read",
    message="Only staff with 'ticket.note:read' permission can read internal notes.",
)
async def get_internal_notes(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    limit: Annotated[Optional[int], Field(default=50, ge=1, le=100, description="Max notes to return (default: 50).")] = 50,
    offset: Annotated[Optional[int], Field(default=0, ge=0, description="Pagination offset.")] = 0,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve staff-only internal notes directly from PostgreSQL."""
    try:
        return await TicketService.get_internal_notes(
            ticket_id=ticket_id,
            limit=limit or 50,
            offset=offset or 0,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve internal notes: {exc}")


@require_permissions(
    "ticket.note:write",
    message="Only staff with 'ticket.note:write' permission can add internal notes.",
)
async def add_internal_note(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    note: Annotated[str, Field(min_length=1, max_length=10000, description="Internal staff-only note text.")],
    idempotency_key: Annotated[Optional[str], Field(default=None, description="Optional idempotency key for safe retries.")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Add a staff-only internal note directly in PostgreSQL."""
    try:
        return await TicketService.add_internal_note(
            ticket_id=ticket_id,
            note=note,
            idempotency_key=idempotency_key,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to add internal note: {exc}")


@require_permissions("ticket.write:org", "ticket.write:own")
async def add_ticket_message(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    body: Annotated[str, Field(min_length=1, max_length=10000, description="Public dialogue message body.")],
    sender_type: Annotated[Optional[str], Field(default=None, description="Sender type: 'customer', 'support_agent', 'ai_agent', or 'system'.")] = None,
    idempotency_key: Annotated[Optional[str], Field(default=None, description="Optional idempotency key for safe retries.")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Post a public conversation message to a ticket directly in PostgreSQL."""
    try:
        return await TicketService.add_ticket_message(
            ticket_id=ticket_id,
            body=body,
            sender_type=sender_type,
            idempotency_key=idempotency_key,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to add ticket message: {exc}")


@require_permissions(
    "refund.issue",
    message="Only users with 'refund.issue' permission can execute refunds.",
)
async def issue_refund(
    invoice_id: Annotated[str, Field(description="Invoice UUID to refund.")],
    amount: Annotated[Union[str, float], Field(description="Amount to refund (e.g. '250.00').")],
    reason: Annotated[str, Field(min_length=3, description="Business justification for refund.")],
    idempotency_key: Annotated[Optional[str], Field(default=None, description="Globally unique idempotency key (min 8 chars; may also come from Idempotency-Key header or _meta).")] = None,
    approval_token: Annotated[Optional[str], Field(default=None, description="Admin approval token (required if amount > 100.00).")] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Execute invoice refund exclusively via the authenticated Backend billing authority."""
    try:
        return await TicketService.issue_refund(
            invoice_id=invoice_id,
            amount=amount,
            reason=reason,
            idempotency_key=idempotency_key,
            approval_token=approval_token,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to execute refund: {exc}")


async def check_health() -> dict[str, Any]:
    """Service Health Probe reporting direct PostgreSQL connectivity."""
    return await TicketService.check_health()


def check_liveness() -> dict[str, Any]:
    """Liveness probe returning {'status': 'alive'}."""
    return TicketService.check_liveness()


async def check_readiness() -> dict[str, Any]:
    """Readiness probe verifying direct PostgreSQL connectivity."""
    return await TicketService.check_readiness()


def register_ticket_tools(mcp: Any) -> None:
    """Register all Contract v4.1 canonical tools and probes with the FastMCP server instance."""
    mcp.tool()(get_ticket_details)
    mcp.tool()(search_tickets)
    mcp.tool()(get_assigned_tickets)
    mcp.tool()(get_ticket_summary)
    mcp.tool()(create_ticket)
    mcp.tool()(update_ticket_status)
    mcp.tool()(get_ticket_messages)
    mcp.tool()(get_internal_notes)
    mcp.tool()(add_internal_note)
    mcp.tool()(add_ticket_message)
    mcp.tool()(issue_refund)
    mcp.tool()(check_health)
    mcp.tool()(check_liveness)
    mcp.tool()(check_readiness)
