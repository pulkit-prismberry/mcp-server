"""Read-only billing & invoice MCP tools querying PostgreSQL directly within tenant RLS."""
from typing import Annotated, Any, Optional

from mcp.server.fastmcp import Context
from pydantic import Field

from services.billing_service import BillingService
from utils.rbac import require_permissions
from utils.responses import error_response


@require_permissions("ticket.read:org", "refund.issue", "ticket.read:own")
async def list_invoices(
    customer_id: Annotated[
        Optional[str],
        Field(default=None, description="Optional customer UUID filter (staff only; customers always see their own invoices)."),
    ] = None,
    ticket_id: Annotated[
        Optional[str],
        Field(default=None, description="Optional ticket UUID filter."),
    ] = None,
    status: Annotated[
        Optional[str],
        Field(default=None, description="Optional status filter ('paid', 'pending', 'refunded', 'partially_refunded')."),
    ] = None,
    product_name: Annotated[
        Optional[str],
        Field(default=None, description="Optional product name substring filter."),
    ] = None,
    limit: Annotated[
        Optional[int],
        Field(default=10, ge=1, le=50, description="Maximum invoices to return (default: 10)."),
    ] = 10,
    offset: Annotated[
        Optional[int],
        Field(default=0, ge=0, description="Pagination offset."),
    ] = 0,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """List billing or customer invoices within caller scope directly from PostgreSQL."""
    try:
        return await BillingService.list_invoices(
            customer_id=customer_id,
            ticket_id=ticket_id,
            status=status,
            product_name=product_name,
            limit=limit or 10,
            offset=offset or 0,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to list invoices: {exc}")


@require_permissions("ticket.read:org", "refund.issue", "ticket.read:own")
async def get_invoice_details(
    invoice_id: Annotated[str, Field(description="Invoice unique identifier (UUID).")],
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve complete invoice details and remaining refundable balance directly from PostgreSQL."""
    try:
        return await BillingService.get_invoice_details(invoice_id)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve invoice details: {exc}")


def register_billing_tools(mcp: Any) -> None:
    """Register read-only invoice MCP tools with the FastMCP server instance."""
    mcp.tool()(list_invoices)
    mcp.tool()(get_invoice_details)
