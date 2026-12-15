"""Service layer executing customer CRM search and profile queries via PostgreSQL."""
from __future__ import annotations

from typing import Any, Optional

from db.customer_repository import CustomerRepository
from services.common import resolve_caller
from utils.auth import has_permission
from utils.rbac import enforce_permissions


class CustomerService:
    """Async service enforcing RBAC and scoping for customer MCP tools."""

    @classmethod
    async def search_customers(
        cls,
        query: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Search customers within the caller's organization (staff-only)."""
        ctx, auth_err = await resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            tool_name="search_customers",
            message="Only staff with 'ticket.read:org' permission can search customer profiles.",
        )
        if denied is not None:
            return denied

        clean_query = query.strip() if isinstance(query, str) and query.strip() else None
        return await CustomerRepository.search_customers(
            org_id=ctx["org_id"],
            query=clean_query,
            limit=limit,
            offset=offset,
        )

    @classmethod
    async def get_customer_profile(
        cls,
        customer_id: Optional[Any] = None,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve a customer profile within organization/ownership boundaries."""
        ctx, auth_err = await resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            "ticket.read:own",
            tool_name="get_customer_profile",
        )
        if denied is not None:
            return denied

        return await CustomerRepository.get_customer_profile(
            customer_id,
            org_id=ctx["org_id"],
            caller_customer_id=ctx.get("customer_id"),
            is_staff_read=has_permission(ctx, "ticket.read:org"),
        )
