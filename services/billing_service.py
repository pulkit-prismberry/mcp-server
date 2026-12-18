"""Service layer executing read-only billing and invoice queries via PostgreSQL."""
from __future__ import annotations

from typing import Any, Optional

from db.billing_repository import BillingRepository
from services.common import resolve_caller as _resolve_caller
from utils.auth import has_permission
from utils.pagination import build_ctx_scope_hash
from utils.rbac import enforce_permissions
from utils.responses import error_response

VALID_INVOICE_STATUSES = {"paid", "pending", "refunded", "partially_refunded"}
_BILLING_SCOPE_PERMS = (
    "*",
    "ticket.read:org",
    "refund.issue",
    "refund.approve",
    "billing.read:org",
    "billing.read:own",
)


class BillingService:
    """Async service enforcing RBAC and validation for read-only billing MCP tools."""

    @classmethod
    async def list_invoices(
        cls,
        customer_id: Optional[str] = None,
        ticket_id: Optional[str] = None,
        status: Optional[str] = None,
        product_name: Optional[str] = None,
        sort_order: str = "created_at_desc",
        cursor: Optional[str] = None,
        page_size: Optional[int] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        include_total: bool = True,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """List invoices within caller organization/customer ownership scope."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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
        scope_hash = build_ctx_scope_hash(
            ctx,
            relevant_permissions=_BILLING_SCOPE_PERMS,
            customer_id_override=None if is_billing_staff else ctx.get("customer_id"),
        )

        return await BillingRepository.list_invoices(
            org_id=ctx["org_id"],
            user_id=str(ctx["user_id"]),
            scope_hash=scope_hash,
            caller_customer_id=ctx.get("customer_id"),
            is_billing_staff=is_billing_staff,
            customer_id=customer_id,
            ticket_id=ticket_id,
            status=clean_status,
            product_name=clean_product,
            sort_order=sort_order,
            cursor=cursor,
            page_size=page_size,
            limit=limit,
            offset=offset,
            include_total=include_total,
        )

    @classmethod
    async def get_invoice_details(
        cls,
        invoice_id: Any,
        user_context: Optional[Any] = None,
        internal_service_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve invoice details within caller organization/customer ownership scope."""
        ctx, auth_err = await _resolve_caller(user_context, internal_service_key)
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
