"""Direct PostgreSQL repository for customer CRM search and profile MCP tools."""
from __future__ import annotations

from typing import Any, Optional

from db.connection import DatabaseManager, DatabaseUnavailableError
from db.helpers import parse_uuid, serialize_row
from utils.responses import error_response, success_response

_CUSTOMER_COLUMNS = (
    "id, org_id, user_id, full_name, email, phone, age, gender, metadata, created_at, updated_at"
)


def _serialize_customer(row: dict[str, Any]) -> dict[str, Any]:
    serialized = serialize_row(row)
    if serialized.get("metadata") is None:
        serialized["metadata"] = {}
    return serialized


class CustomerRepository:
    """Async PostgreSQL repository executing customer profile queries within tenant RLS."""

    @classmethod
    async def search_customers(
        cls,
        *,
        org_id: str,
        query: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> dict[str, Any]:
        bounded_limit = max(1, min(int(limit or 10), 50))
        bounded_offset = max(0, int(offset or 0))

        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        if query:
            pattern = f"%{query.strip()}%"
            conditions.append("(full_name ILIKE %s OR email ILIKE %s OR phone ILIKE %s)")
            params.extend([pattern, pattern, pattern])

        where_sql = " AND ".join(conditions)
        sql = (
            f"SELECT {_CUSTOMER_COLUMNS} FROM customers "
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

        return success_response([_serialize_customer(r) for r in rows])

    @classmethod
    async def get_customer_profile(
        cls,
        customer_id: Optional[Any] = None,
        *,
        org_id: str,
        caller_customer_id: Optional[str],
        is_staff_read: bool,
    ) -> dict[str, Any]:
        parsed_cid: Optional[str] = None
        if customer_id is not None and str(customer_id).strip():
            parsed_cid, cid_err = parse_uuid(customer_id, field_name="customer_id")
            if cid_err:
                return cid_err

        if is_staff_read:
            if not parsed_cid:
                return error_response(
                    "VALIDATION_ERROR",
                    "Staff callers must specify 'customer_id'.",
                )
            target_cid = parsed_cid
        else:
            if parsed_cid and (not caller_customer_id or parsed_cid != str(caller_customer_id)):
                return error_response(
                    "FORBIDDEN",
                    "Customers can only access their own customer profile.",
                )
            if not caller_customer_id:
                return error_response("NOT_FOUND", "No customer profile linked to this user account")
            target_cid = str(caller_customer_id)

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                await cur.execute(
                    f"SELECT {_CUSTOMER_COLUMNS} FROM customers WHERE id = %s AND org_id = %s",
                    (target_cid, org_id),
                )
                row = await cur.fetchone()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        if not row:
            return error_response("NOT_FOUND", "Customer not found in this organization")

        return success_response(_serialize_customer(row))
