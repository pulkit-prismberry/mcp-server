"""Direct PostgreSQL repository for read-only billing and invoice MCP tools."""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Optional

from db.connection import DatabaseManager, DatabaseUnavailableError
from db.helpers import parse_uuid, serialize_row
from utils.responses import error_response, success_response

_INVOICE_COLUMNS = (
    "id, org_id, customer_id, ticket_id, product_name, amount, currency, "
    "status, refunded_amount, created_at, updated_at"
)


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
        caller_customer_id: Optional[str],
        is_billing_staff: bool,
        customer_id: Optional[str] = None,
        ticket_id: Optional[str] = None,
        status: Optional[str] = None,
        product_name: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> dict[str, Any]:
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

        if not is_billing_staff:
            if parsed_cid and (not caller_customer_id or parsed_cid != str(caller_customer_id)):
                return error_response(
                    "FORBIDDEN",
                    "Customers can only view their own invoices.",
                )
            if not caller_customer_id:
                return success_response([])
            effective_customer_id: Optional[str] = str(caller_customer_id)
        else:
            effective_customer_id = parsed_cid

        bounded_limit = max(1, min(int(limit or 10), 50))
        bounded_offset = max(0, int(offset or 0))

        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        if effective_customer_id:
            conditions.append("customer_id = %s")
            params.append(effective_customer_id)
        if parsed_tid:
            conditions.append("ticket_id = %s")
            params.append(parsed_tid)
        if status:
            conditions.append("LOWER(status) = %s")
            params.append(status.strip().lower())
        if product_name:
            conditions.append("product_name ILIKE %s")
            params.append(f"%{product_name.strip()}%")

        where_sql = " AND ".join(conditions)
        sql = (
            f"SELECT {_INVOICE_COLUMNS} FROM invoices "
            f"WHERE {where_sql} "
            f"ORDER BY created_at DESC LIMIT %s OFFSET %s"
        )
        params.extend([bounded_limit, bounded_offset])

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                await cur.execute(sql, tuple(params))
                rows = await cur.fetchall()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response([_serialize_invoice(r) for r in rows])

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
