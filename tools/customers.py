"""Read-only customer CRM MCP tools querying PostgreSQL directly within tenant RLS."""
from typing import Annotated, Any, Optional

from mcp.server.fastmcp import Context
from pydantic import Field

from services.customer_service import CustomerService
from utils.rbac import require_permissions
from utils.responses import error_response


@require_permissions(
    "ticket.read:org",
    message="Only staff with 'ticket.read:org' permission can search customer profiles.",
)
async def search_customers(
    query: Annotated[
        Optional[str],
        Field(default=None, description="Search string matched against customer full name, email, or phone."),
    ] = None,
    limit: Annotated[
        Optional[int],
        Field(default=10, ge=1, le=50, description="Maximum customer profiles to return (default: 10)."),
    ] = 10,
    offset: Annotated[
        Optional[int],
        Field(default=0, ge=0, description="Pagination offset."),
    ] = 0,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Search customer profiles within caller organization directly from PostgreSQL (staff-only)."""
    try:
        return await CustomerService.search_customers(
            query=query,
            limit=limit or 10,
            offset=offset or 0,
        )
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to search customers: {exc}")


@require_permissions("ticket.read:org", "ticket.read:own")
async def get_customer_profile(
    customer_id: Annotated[
        Optional[str],
        Field(
            default=None,
            description="Target customer UUID (required for staff; optional self-lookup for customers).",
        ),
    ] = None,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Retrieve a customer CRM profile within caller organization/ownership boundaries."""
    try:
        return await CustomerService.get_customer_profile(customer_id)
    except Exception as exc:
        return error_response("INTERNAL_ERROR", f"Failed to retrieve customer profile: {exc}")


def register_customer_tools(mcp: Any) -> None:
    """Register customer CRM MCP tools with the FastMCP server instance."""
    mcp.tool()(search_customers)
    mcp.tool()(get_customer_profile)
