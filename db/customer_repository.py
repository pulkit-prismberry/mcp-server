"""Direct PostgreSQL repository for customer CRM search and profile MCP tools."""
from __future__ import annotations

from typing import Any, Optional

from db.connection import DatabaseManager, DatabaseUnavailableError
from db.helpers import parse_uuid, serialize_row
from utils.pagination import (
    SortColumnSpec,
    canonicalize_filters,
    execute_keyset_paginated_query,
    resolve_page_size,
    validate_sort_order,
)
from utils.responses import error_response, success_response

_CUSTOMER_COLUMNS = (
    "id, org_id, user_id, full_name, email, phone, age, gender, metadata, created_at, updated_at"
)

_CUSTOMER_SORT_SPECS: dict[str, list[SortColumnSpec]] = {
    "created_at_desc": [
        SortColumnSpec("created_at", "created_at", descending=True, kind="datetime"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
    "created_at_asc": [
        SortColumnSpec("created_at", "created_at", descending=False, kind="datetime"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
    "name_asc": [
        SortColumnSpec("full_name", "full_name", descending=False, kind="str"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
}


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
        user_id: str,
        scope_hash: str,
        query: Optional[str] = None,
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
        validated_sort, sort_err = validate_sort_order(sort_order, _CUSTOMER_SORT_SPECS)
        if sort_err:
            return sort_err

        bounded_offset = max(0, int(offset or 0))
        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        clean_query = query.strip() if isinstance(query, str) and query.strip() else None
        if clean_query:
            pattern = f"%{clean_query}%"
            conditions.append("(full_name ILIKE %s OR email ILIKE %s OR phone ILIKE %s)")
            params.extend([pattern, pattern, pattern])

        where_sql = " AND ".join(conditions)
        applied_filters = canonicalize_filters({"query": clean_query})

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                return await execute_keyset_paginated_query(
                    cur=cur,
                    table_name="customers",
                    select_columns=_CUSTOMER_COLUMNS,
                    where_sql=where_sql,
                    base_params=params,
                    resource="customers",
                    org_id=org_id,
                    user_id=user_id,
                    scope_hash=scope_hash,
                    sort_order=validated_sort,
                    sort_specs=_CUSTOMER_SORT_SPECS[validated_sort],
                    applied_filters=applied_filters,
                    page_size=resolved_size,
                    cursor=cursor,
                    legacy_offset=bounded_offset,
                    include_total=include_total,
                    serializer=_serialize_customer,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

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
