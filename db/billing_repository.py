"""Direct PostgreSQL repository for read-only billing and invoice MCP tools."""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Optional

from db.connection import DatabaseManager, DatabaseUnavailableError
from db.helpers import parse_uuid, serialize_row
from utils.pagination import (
    CursorValidationError,
    SortColumnSpec,
    canonicalize_filters,
    compute_filter_hash,
    decode_and_verify_cursor,
    execute_keyset_paginated_query,
    paginated_envelope,
    resolve_page_size,
    validate_sort_order,
)
from utils.responses import error_response, success_response

_INVOICE_COLUMNS = (
    "id, org_id, customer_id, ticket_id, product_name, amount, currency, "
    "status, refunded_amount, created_at, updated_at"
)

_INVOICE_SORT_SPECS: dict[str, list[SortColumnSpec]] = {
    "created_at_desc": [
        SortColumnSpec("created_at", "created_at", descending=True, kind="datetime"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
    "created_at_asc": [
        SortColumnSpec("created_at", "created_at", descending=False, kind="datetime"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
    "amount_desc": [
        SortColumnSpec("amount", "amount", descending=True, kind="decimal"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
    "amount_asc": [
        SortColumnSpec("amount", "amount", descending=False, kind="decimal"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
}


def _serialize_invoice(row: dict[str, Any]) -> dict[str, Any]:
    amount = Decimal(str(row.get("amount") or "0.00")).quantize(Decimal("0.01"))
    refunded = Decimal(str(row.get("refunded_amount") or "0.00")).quantize(Decimal("0.01"))
    remaining = max(Decimal("0.00"), amount - refunded).quantize(Decimal("0.01"))
    serialized = serialize_row(row)
    serialized["remaining_balance"] = f"{remaining}"
    serialized["refund_eligible"] = remaining > Decimal("0.00")
    return serialized


class BillingRepository:
    """Async PostgreSQL repository executing read-only invoice queries within tenant RLS."""

    @classmethod
    async def list_invoices(
        cls,
        *,
        org_id: str,
        user_id: str,
        scope_hash: str,
        caller_customer_id: Optional[str],
        is_billing_staff: bool,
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
    ) -> dict[str, Any]:
        resolved_size, size_err = resolve_page_size(page_size, limit=limit)
        if size_err:
            return size_err
        validated_sort, sort_err = validate_sort_order(sort_order, _INVOICE_SORT_SPECS)
        if sort_err:
            return sort_err

        parsed_cid: Optional[str] = None
        if customer_id is not None and str(customer_id).strip():
            parsed_cid, cid_err = parse_uuid(customer_id, field_name="customer_id")
            if cid_err:
                return cid_err

        parsed_tid: Optional[str] = None
        if ticket_id is not None and str(ticket_id).strip():
            parsed_tid, tid_err = parse_uuid(ticket_id, field_name="ticket_id")
            if tid_err:
                return tid_err

        applied_filters = canonicalize_filters(
            {
                "customer_id": parsed_cid if is_billing_staff else None,
                "status": status.strip().lower() if isinstance(status, str) and status.strip() else None,
                "ticket_id": parsed_tid,
                "query": product_name,
            }
        )

        if not is_billing_staff:
            if parsed_cid and (not caller_customer_id or parsed_cid != str(caller_customer_id)):
                return error_response(
                    "FORBIDDEN",
                    "Customers can only view their own invoices.",
                )
            if not caller_customer_id:
                if cursor is not None and cursor.strip():
                    try:
                        decode_and_verify_cursor(
                            cursor,
                            expected_resource="invoices",
                            org_id=org_id,
                            user_id=user_id,
                            expected_scope_hash=scope_hash,
                            expected_sort_order=validated_sort,
                            expected_filter_hash=compute_filter_hash(applied_filters),
                            specs=_INVOICE_SORT_SPECS[validated_sort],
                        )
                    except CursorValidationError as exc:
                        return error_response(exc.code, exc.message)
                return paginated_envelope(
                    items=[],
                    total_count=0,
                    page_size=resolved_size,
                    has_next=False,
                    has_previous=False,
                    next_cursor=None,
                    previous_cursor=None,
                    applied_filters=applied_filters,
                    sort_order=validated_sort,
                )
            effective_customer_id: Optional[str] = str(caller_customer_id)
        else:
            effective_customer_id = parsed_cid

        bounded_offset = max(0, int(offset or 0))
        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        if effective_customer_id:
            conditions.append("customer_id = %s")
            params.append(effective_customer_id)
        if parsed_tid:
            conditions.append("ticket_id = %s")
            params.append(parsed_tid)
        if status and str(status).strip():
            conditions.append("LOWER(status) = %s")
            params.append(str(status).strip().lower())
        if product_name and str(product_name).strip():
            conditions.append("product_name ILIKE %s")
            params.append(f"%{str(product_name).strip()}%")

        where_sql = " AND ".join(conditions)

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                return await execute_keyset_paginated_query(
                    cur=cur,
                    table_name="invoices",
                    select_columns=_INVOICE_COLUMNS,
                    where_sql=where_sql,
                    base_params=params,
                    resource="invoices",
                    org_id=org_id,
                    user_id=user_id,
                    scope_hash=scope_hash,
                    sort_order=validated_sort,
                    sort_specs=_INVOICE_SORT_SPECS[validated_sort],
                    applied_filters=applied_filters,
                    page_size=resolved_size,
                    cursor=cursor,
                    legacy_offset=bounded_offset,
                    include_total=include_total,
                    serializer=_serialize_invoice,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

    @classmethod
    async def get_invoice_details(
        cls,
        invoice_id: Any,
        *,
        org_id: str,
        caller_customer_id: Optional[str],
        is_billing_staff: bool,
    ) -> dict[str, Any]:
        parsed_iid, iid_err = parse_uuid(invoice_id, field_name="invoice_id")
        if iid_err:
            return iid_err

        if not is_billing_staff and not caller_customer_id:
            return error_response("NOT_FOUND", "Invoice not found")

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                if is_billing_staff:
                    await cur.execute(
                        f"SELECT {_INVOICE_COLUMNS} FROM invoices WHERE id = %s AND org_id = %s",
                        (parsed_iid, org_id),
                    )
                else:
                    await cur.execute(
                        f"SELECT {_INVOICE_COLUMNS} FROM invoices WHERE id = %s AND org_id = %s AND customer_id = %s",
                        (parsed_iid, org_id, str(caller_customer_id)),
                    )
                row = await cur.fetchone()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        if not row:
            return error_response("NOT_FOUND", "Invoice not found")

        return success_response(_serialize_invoice(row))
