"""Service layer executing read-only billing and invoice queries via PostgreSQL."""
from __future__ import annotations

from typing import Any, Optional

from db.billing_repository import BillingRepository
from services.common import resolve_caller
from utils.auth import has_permission
from utils.rbac import enforce_permissions
from utils.responses import error_response

VALID_INVOICE_STATUSES = {"paid", "pending", "refunded", "partially_refunded"}


class BillingService:
    """Async service enforcing RBAC and validation for read-only billing MCP tools."""

    @classmethod
    async def list_invoices(
        cls,
        customer_id: Optional[str] = None,
        ticket_id: Optional[str] = None,
        status: Optional[str] = None,
        product_name: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """List invoices within caller organization/customer ownership scope."""
        ctx, auth_err = await resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            "refund.issue",
            "ticket.read:own",
            tool_name="list_invoices",
        )
        if denied is not None:
            return denied

        clean_status: Optional[str] = None
        if isinstance(status, str) and status.strip():
            clean_status = status.strip().lower()
            if clean_status not in VALID_INVOICE_STATUSES:
                return error_response(
                    "VALIDATION_ERROR",
                    f"Invalid invoice status '{status}'. Must be one of: {', '.join(sorted(VALID_INVOICE_STATUSES))}",
                )

        clean_product = product_name.strip() if isinstance(product_name, str) and product_name.strip() else None
        is_billing_staff = has_permission(ctx, "ticket.read:org") or has_permission(ctx, "refund.issue")

        return await BillingRepository.list_invoices(
            org_id=ctx["org_id"],
            caller_customer_id=ctx.get("customer_id"),
            is_billing_staff=is_billing_staff,
            customer_id=customer_id,
            ticket_id=ticket_id,
            status=clean_status,
            product_name=clean_product,
            limit=limit,
            offset=offset,
        )

    @classmethod
    async def get_invoice_details(
        cls,
        invoice_id: Any,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve invoice details within caller organization/customer ownership scope."""
        ctx, auth_err = await resolve_caller(user_context, internal_service_key)
        if auth_err:
            return auth_err

        denied = enforce_permissions(
            ctx,
            "ticket.read:org",
            "refund.issue",
            "ticket.read:own",
            tool_name="get_invoice_details",
        )
        if denied is not None:
            return denied

        is_billing_staff = has_permission(ctx, "ticket.read:org") or has_permission(ctx, "refund.issue")
        return await BillingRepository.get_invoice_details(
            invoice_id,
            org_id=ctx["org_id"],
            caller_customer_id=ctx.get("customer_id"),
            is_billing_staff=is_billing_staff,
        )
