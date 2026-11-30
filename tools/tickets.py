"""The 6 Canonical MCP Tools delegating via REST to support_ai-backend (Contract v3.0 Locked)."""
from typing import Annotated, Any, Optional, Union
from mcp.server.fastmcp import Context
from pydantic import Field

from services.ticket_service import TicketService
from utils.auth import extract_token_from_mcp_context
from utils.rbac import require_permissions
from utils.responses import error_response


@require_permissions("ticket.read:org", "ticket.read:own")
async def get_ticket_details(
    ticket_id: Annotated[Union[str, int], Field(description="Ticket unique identifier (UUID).")],
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve complete ticket details via Backend GET /api/v1/tickets/{ticket_id}."""
    try:
        try:
            int_id = int(ticket_id)
            if int_id <= 0:
                return error_response("VALIDATION_ERROR", "Ticket ID must be greater than zero.")
        except (ValueError, TypeError):
            pass

        effective_token = session_token or extract_token_from_mcp_context(ctx)
        return await TicketService.get_ticket(ticket_id, user_context, session_token=effective_token)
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
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Search tickets within caller scope via Backend GET /api/v1/tickets."""
    try:
        return await TicketService.search_tickets(
            query=query,
            status=status,
            priority=priority,
            category=category,
            limit=limit or 10,
            offset=offset or 0,
            user_context=user_context,
            session_token=session_token or extract_token_from_mcp_context(ctx),
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to search tickets: {exc}")


@require_permissions("ticket.write:org", "ticket.write:own")
async def create_ticket(
    title: Annotated[Optional[str], Field(default=None, description="Ticket title / headline.")] = None,
    subject: Annotated[Optional[str], Field(default=None, description="Ticket subject alias.")] = None,
    description: Annotated[str, Field(min_length=5, description="Detailed explanation of the issue.")] = "",
    category: Annotated[str, Field(default="general", description="Issue category: 'billing', 'technical', 'account', 'general', 'product', 'security'.")] = "general",
    priority: Annotated[Optional[str], Field(default="medium", description="Urgency: 'low', 'medium', 'high', 'urgent'.")] = "medium",
    customer_id: Annotated[Optional[str], Field(default=None, description="Target customer UUID (staff only).")] = None,
    channel: Annotated[Optional[str], Field(default="web", description="Intake channel: 'web', 'chat', 'email', 'phone'.")] = "web",
    product_name: Annotated[Optional[str], Field(default=None, description="Optional product name context.")] = None,
    invoice_id: Annotated[Optional[str], Field(default=None, description="Deprecated compatibility field.")] = None,
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Create a new support ticket via Backend POST /api/v1/tickets."""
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
            channel=channel or "web",
            product_name=product_name,
            user_context=user_context,
            session_token=session_token or extract_token_from_mcp_context(ctx),
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to create ticket: {exc}")


@require_permissions("ticket.status:update", "ticket.read:own", "ticket.write:own")
async def update_ticket_status(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    status: Annotated[str, Field(description="New status ('open', 'in_progress', 'resolved', 'closed').")],
    reason: Annotated[Optional[str], Field(default=None, description="Optional resolution/transition explanation.")] = None,
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Update ticket status via Backend PATCH /api/v1/tickets/{ticket_id}/status."""
    try:
        return await TicketService.update_ticket_status(
            ticket_id=ticket_id,
            status=status,
            reason=reason,
            user_context=user_context,
            session_token=session_token or extract_token_from_mcp_context(ctx),
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to update ticket status: {exc}")


@require_permissions(
    "ticket.note:write",
    message="Only staff with 'ticket.note:write' permission can add internal notes.",
)
async def add_internal_note(
    ticket_id: Annotated[Union[str, int], Field(description="Target ticket UUID.")],
    note: Annotated[str, Field(min_length=1, max_length=10000, description="Internal staff-only note text.")],
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Add a staff-only internal note via Backend POST /api/v1/tickets/{ticket_id}/notes."""
    try:
        return await TicketService.add_internal_note(
            ticket_id=ticket_id,
            note=note,
            user_context=user_context,
            session_token=session_token or extract_token_from_mcp_context(ctx),
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to add internal note: {exc}")


@require_permissions(
    "refund.issue",
    message="Only users with 'refund.issue' permission can execute refunds.",
)
async def issue_refund(
    invoice_id: Annotated[str, Field(description="Invoice UUID to refund.")],
    amount: Annotated[Union[str, float], Field(description="Amount to refund (e.g. '250.00').")],
    reason: Annotated[str, Field(min_length=3, description="Business justification for refund.")],
    idempotency_key: Annotated[str, Field(min_length=8, description="Globally unique idempotency key.")],
    approval_token: Annotated[Optional[str], Field(default=None, description="Admin approval token (required if amount > 100.00).")] = None,
    user_context: Annotated[
        Optional[Union[dict[str, Any], str]],
        Field(default=None, description="Local test caller context (ignored in remote mode or when session token is present).")
    ] = None,
    session_token: Annotated[
        Optional[str],
        Field(default=None, description="Verified session bearer token forwarded to Backend.")
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Execute refund via Backend POST /api/v1/invoices/{invoice_id}/refund."""
    try:
        return await TicketService.issue_refund(
            invoice_id=invoice_id,
            amount=amount,
            reason=reason,
            idempotency_key=idempotency_key,
            approval_token=approval_token,
            user_context=user_context,
            session_token=session_token or extract_token_from_mcp_context(ctx),
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to execute refund: {exc}")


async def check_health() -> dict[str, Any]:
    """Service Health Probe reporting Backend REST connectivity."""
    return await TicketService.check_health()


def check_liveness() -> dict[str, Any]:
    """Liveness probe returning {'status': 'alive'}."""
    return TicketService.check_liveness()


async def check_readiness() -> dict[str, Any]:
    """Readiness probe verifying Backend `/health/ready`."""
    return await TicketService.check_readiness()


def register_ticket_tools(mcp: Any) -> None:
    """Register all Contract v3.0 Locked canonical tools with the FastMCP server instance."""
    mcp.tool()(get_ticket_details)
    mcp.tool()(search_tickets)
    mcp.tool()(create_ticket)
    mcp.tool()(update_ticket_status)
    mcp.tool()(add_internal_note)
    mcp.tool()(issue_refund)
    mcp.tool()(check_health)
    mcp.tool()(check_liveness)
    mcp.tool()(check_readiness)
