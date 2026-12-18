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
    sort_order: Annotated[
        Optional[str],
        Field(default="created_at_desc", description="created_at_desc | created_at_asc | name_asc"),
    ] = "created_at_desc",
    cursor: Annotated[
        Optional[str],
        Field(default=None, description="Opaque keyset pagination cursor."),
    ] = None,
    page_size: Annotated[
        Optional[int],
        Field(default=None, ge=1, description="Maximum customer profiles per page (default: 10)."),
    ] = None,
    limit: Annotated[
        Optional[int],
        Field(default=None, ge=1, description="Alias for page_size (default: 10)."),
    ] = None,
    offset: Annotated[
        Optional[int],
        Field(default=0, ge=0, description="Deprecated offset parameter."),
    ] = 0,
    include_total: Annotated[
        Optional[bool],
        Field(default=True, description="Include bounded total_count metadata."),
    ] = True,
    ctx: Optional[Context] = None,
) -> dict[str, Any]:
    """Search customer profiles within caller organization using cursor-based keyset pagination (staff-only)."""
    try:
        return await CustomerService.search_customers(
            query=query,
            sort_order=sort_order or "created_at_desc",
            cursor=cursor,
            page_size=page_size,
            limit=limit,
            offset=offset or 0,
            include_total=True if include_total is None else bool(include_total),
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
