"""Direct PostgreSQL repository implementing the canonical MCP tools against support_ai_db."""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import hashlib
import json
from typing import Any, Optional
import uuid

from db.connection import DatabaseManager, DatabaseUnavailableError
from db.helpers import (
    parse_uuid as _parse_uuid,
    serialize_row as _serialize_row,
    serialize_value as _serialize_value,
)
from utils.pagination import (
    CursorValidationError,
    SortColumnSpec,
    canonicalize_filters,
    compute_filter_hash,
    decode_and_verify_cursor,
    execute_keyset_paginated_query,
    paginated_envelope,
    resolve_page_size,
    run_bounded_sql_count,
    validate_sort_order,
)
from utils.responses import error_response, success_response

VALID_TRANSITIONS: dict[str, set[str]] = {
    "open": {"in_progress", "resolved", "closed"},
    "in_progress": {"resolved", "closed", "open"},
    "resolved": {"closed", "in_progress"},
    "closed": {"in_progress"},
}


_TICKET_COLUMNS = (
    "id, org_id, customer_id, assigned_agent_id, title, description, status, "
    "priority, category, channel, product_name, csat_rating, resolution, "
    "first_response_at, resolved_at, created_at, updated_at"
)

_TICKET_MESSAGES_AGG_SQL = (
    "COALESCE(("
    "SELECT json_agg(json_build_object("
    "'id', m.id, "
    "'org_id', m.org_id, "
    "'ticket_id', m.ticket_id, "
    "'sender_type', m.sender_type, "
    "'sender_id', m.sender_id, "
    "'body', m.body, "
    "'created_at', m.created_at"
    ") ORDER BY m.created_at ASC) "
    "FROM ticket_messages m "
    "WHERE m.ticket_id = tickets.id AND m.org_id = tickets.org_id"
    "), '[]'::json) AS messages"
)


def _parse_count_map(value: Any) -> dict[str, int]:
    """Normalize PostgreSQL json_object_agg breakdown maps into {str: int} dicts."""
    if value is None:
        return {}
    raw = json.loads(value) if isinstance(value, str) else value
    if not isinstance(raw, dict):
        return {}
    return {str(k): int(v) for k, v in raw.items()}


async def _auto_pick_agent_id_in_tx(cur: Any, *, org_id: str) -> Optional[str]:
    """
    Transactionally pick the next eligible available staff agent for `org_id`
    using the organization's `org_routing_settings` and `org_routing_state` cursor.
    """
    await cur.execute(
        "INSERT INTO org_routing_settings (org_id) VALUES (%s) ON CONFLICT (org_id) DO NOTHING",
        (org_id,),
    )
    await cur.execute(
        "SELECT auto_assign_enabled, strategy FROM org_routing_settings WHERE org_id = %s",
        (org_id,),
    )
    settings_row = await cur.fetchone()
    if settings_row and not settings_row.get("auto_assign_enabled", True):
        return None
    strategy = (settings_row or {}).get("strategy") or "round_robin"

    await cur.execute(
        """
        SELECT u.id, u.max_active_tickets,
               COALESCE(t.cnt, 0) AS active_count
        FROM users u
        LEFT JOIN customers c ON c.user_id = u.id
        LEFT JOIN (
            SELECT assigned_agent_id, COUNT(*)::int AS cnt
            FROM tickets
            WHERE org_id = %s
              AND status IN ('open', 'in_progress')
              AND assigned_agent_id IS NOT NULL
            GROUP BY assigned_agent_id
        ) t ON t.assigned_agent_id = u.id
        WHERE u.org_id = %s
          AND u.is_active = TRUE
          AND u.is_available = TRUE
          AND c.id IS NULL
          AND EXISTS (
              SELECT 1
              FROM role_permissions rp
              JOIN permissions p ON p.id = rp.permission_id
              WHERE rp.role_id = u.role_id
                AND p.slug IN ('ticket.write:org', '*')
          )
          AND (u.max_active_tickets IS NULL OR COALESCE(t.cnt, 0) < u.max_active_tickets)
        ORDER BY u.id ASC
        """,
        (org_id, org_id),
    )
    candidates = await cur.fetchall()
    if not candidates:
        return None

    if strategy == "least_loaded":
        chosen = min(candidates, key=lambda r: (int(r["active_count"]), str(r["id"])))
        return str(chosen["id"])

    await cur.execute(
        "INSERT INTO org_routing_state (org_id) VALUES (%s) ON CONFLICT (org_id) DO NOTHING",
        (org_id,),
    )
    await cur.execute(
        "SELECT last_assigned_agent_id FROM org_routing_state WHERE org_id = %s FOR UPDATE",
        (org_id,),
    )
    state_row = await cur.fetchone()
    last_id = str(state_row["last_assigned_agent_id"]) if state_row and state_row.get("last_assigned_agent_id") else None

    ordered_ids = [str(r["id"]) for r in candidates]
    if last_id is None:
        chosen_id = ordered_ids[0]
    elif last_id in ordered_ids:
        chosen_id = ordered_ids[(ordered_ids.index(last_id) + 1) % len(ordered_ids)]
    else:
        chosen_id = next((uid for uid in ordered_ids if uid > last_id), ordered_ids[0])

    await cur.execute(
        """
        UPDATE org_routing_state
        SET last_assigned_agent_id = %s, updated_at = NOW()
        WHERE org_id = %s
        """,
        (chosen_id, org_id),
    )
    return chosen_id


def _compute_request_hash(params: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of canonical sorted compact JSON mutation parameters."""
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _acquire_idempotency_replay(
    cur: Any,
    *,
    org_id: str,
    action: str,
    idempotency_key: Optional[str],
    request_hash: Optional[str] = None,
) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """Serialize concurrent retries per idempotency_key, verify parameter hash, and return replay or CONFLICT."""
    if not idempotency_key:
        return None, None

    await cur.execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s))",
        (f"{org_id}:{action}:{idempotency_key}",),
    )
    await cur.execute(
        """
        SELECT details
        FROM audit_logs
        WHERE org_id = %s
          AND action = %s
          AND details->>'idempotency_key' = %s
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (org_id, action, idempotency_key),
    )
    existing = await cur.fetchone()
    if not existing:
        return None, None
    details = existing.get("details") or {}
    if isinstance(details, str):
        details = json.loads(details)

    stored_hash = details.get("request_hash")
    if request_hash is not None and stored_hash != request_hash:
        return None, error_response(
            "CONFLICT",
            f"Idempotency key '{idempotency_key}' was already used with different request parameters.",
            details={"idempotency_key": idempotency_key, "action": action},
        )

    response_payload = details.get("response")
    if isinstance(response_payload, dict):
        return dict(response_payload), None
    return None, error_response(
        "CONFLICT",
        f"Idempotency key '{idempotency_key}' has an invalid or conflicting prior record.",
        details={"idempotency_key": idempotency_key, "action": action},
    )


async def _record_idempotency_result(
    cur: Any,
    *,
    org_id: str,
    actor_id: Optional[str],
    action: str,
    resource_type: str,
    resource_id: str,
    idempotency_key: Optional[str],
    result_data: dict[str, Any],
    request_hash: Optional[str] = None,
) -> None:
    """Persist durable idempotency result and canonical parameter hash into audit_logs."""
    if not idempotency_key:
        return

    audit_id = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "idempotency_key": idempotency_key,
        "response": result_data,
    }
    if request_hash is not None:
        payload["request_hash"] = request_hash
    await cur.execute(
        f"""
        INSERT INTO audit_logs (
            id, org_id, actor_id, action, resource_type, resource_id, details, created_at
        )
        VALUES (%s, %s, %s, '{action}', '{resource_type}', %s, %s::jsonb, NOW())
        """,
        (audit_id, org_id, actor_id, resource_id, json.dumps(payload)),
    )


_TICKET_SORT_SPECS: dict[str, list[SortColumnSpec]] = {
    "created_at_desc": [
        SortColumnSpec("created_at", "created_at", descending=True, kind="datetime"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
    "created_at_asc": [
        SortColumnSpec("created_at", "created_at", descending=False, kind="datetime"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
    "updated_at_desc": [
        SortColumnSpec("updated_at", "updated_at", descending=True, kind="datetime"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
    "updated_at_asc": [
        SortColumnSpec("updated_at", "updated_at", descending=False, kind="datetime"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
}

_MESSAGE_SORT_SPECS: dict[str, list[SortColumnSpec]] = {
    "created_at_asc": [
        SortColumnSpec("created_at", "created_at", descending=False, kind="datetime"),
        SortColumnSpec("id", "id", descending=False, kind="uuid"),
    ],
    "created_at_desc": [
        SortColumnSpec("created_at", "created_at", descending=True, kind="datetime"),
        SortColumnSpec("id", "id", descending=True, kind="uuid"),
    ],
}


def _build_ticket_filter_clauses(
    *,
    org_id: str,
    customer_id: Optional[str],
    is_staff_read: bool,
    query: Optional[str] = None,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    category: Optional[str] = None,
    filter_customer_id: Optional[str] = None,
    assigned_agent_id: Optional[str] = None,
    unassigned_only: bool = False,
    channel: Optional[str] = None,
    product_name: Optional[str] = None,
    created_after: Optional[datetime] = None,
    created_before: Optional[datetime] = None,
) -> tuple[list[str], list[Any], dict[str, Any]]:
    """Build parameterized WHERE clauses + canonical applied_filters for tickets."""
    conditions = ["org_id = %s"]
    params: list[Any] = [org_id]

    if not is_staff_read:
        conditions.append("customer_id = %s")
        params.append(customer_id)
    else:
        if filter_customer_id:
            conditions.append("customer_id = %s")
            params.append(filter_customer_id)
        if unassigned_only:
            conditions.append("assigned_agent_id IS NULL")
        elif assigned_agent_id:
            conditions.append("assigned_agent_id = %s")
            params.append(assigned_agent_id)

    norm_status = status.strip().lower() if isinstance(status, str) and status.strip() else None
    norm_priority = priority.strip().lower() if isinstance(priority, str) and priority.strip() else None
    norm_category = category.strip().lower() if isinstance(category, str) and category.strip() else None
    norm_channel = channel.strip().lower() if isinstance(channel, str) and channel.strip() else None
    clean_product = product_name.strip() if isinstance(product_name, str) and product_name.strip() else None
    clean_query = query.strip() if isinstance(query, str) and query.strip() else None

    if norm_status:
        conditions.append("LOWER(status) = %s")
        params.append(norm_status)
    if norm_priority:
        conditions.append("LOWER(priority) = %s")
        params.append(norm_priority)
    if norm_category:
        conditions.append("LOWER(category) = %s")
        params.append(norm_category)
    if norm_channel:
        conditions.append("LOWER(channel) = %s")
        params.append(norm_channel)
    if clean_product:
        conditions.append("product_name ILIKE %s")
        params.append(f"%{clean_product}%")
    if created_after is not None:
        conditions.append("created_at >= %s")
        params.append(created_after)
    if created_before is not None:
        conditions.append("created_at <= %s")
        params.append(created_before)
    if clean_query:
        pattern = f"%{clean_query}%"
        conditions.append("(title ILIKE %s OR description ILIKE %s)")
        params.extend([pattern, pattern])

    applied_filters = canonicalize_filters(
        {
            "query": clean_query,
            "status": norm_status,
            "priority": norm_priority,
            "category": norm_category,
            "customer_id": filter_customer_id if is_staff_read else None,
            "assigned_agent_id": None if unassigned_only else (assigned_agent_id if is_staff_read else None),
            "unassigned": True if (is_staff_read and unassigned_only) else None,
            "channel": norm_channel,
            "product_name": clean_product,
            "created_after": created_after,
            "created_before": created_before,
        }
    )
    return conditions, params, applied_filters


class TicketRepository:
    """Async PostgreSQL repository executing all ticket, message, note, and refund SQL queries directly."""

    @classmethod
    async def get_ticket(
        cls,
        ticket_id: Any,
        *,
        org_id: str,
        customer_id: Optional[str],
        is_staff_read: bool,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                if is_staff_read:
                    await cur.execute(
                        f"SELECT {_TICKET_COLUMNS}, {_TICKET_MESSAGES_AGG_SQL} FROM tickets WHERE id = %s AND org_id = %s",
                        (parsed_tid, org_id),
                    )
                else:
                    if not customer_id:
                        return error_response("NOT_FOUND", "Ticket not found")
                    await cur.execute(
                        f"SELECT {_TICKET_COLUMNS}, {_TICKET_MESSAGES_AGG_SQL} FROM tickets WHERE id = %s AND org_id = %s AND customer_id = %s",
                        (parsed_tid, org_id, customer_id),
                    )
                row = await cur.fetchone()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        if not row:
            return error_response("NOT_FOUND", "Ticket not found")
        serialized = _serialize_row(row)
        serialized["messages"] = list(serialized.get("messages") or [])
        return success_response(serialized)

    @classmethod
    async def search_tickets(
        cls,
        *,
        org_id: str,
        user_id: str,
        scope_hash: str,
        customer_id: Optional[str],
        is_staff_read: bool,
        query: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        category: Optional[str] = None,
        filter_customer_id: Optional[str] = None,
        assigned_agent_id: Optional[str] = None,
        unassigned_only: bool = False,
        channel: Optional[str] = None,
        product_name: Optional[str] = None,
        created_after: Optional[datetime] = None,
        created_before: Optional[datetime] = None,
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
        validated_sort, sort_err = validate_sort_order(sort_order, _TICKET_SORT_SPECS)
        if sort_err:
            return sort_err

        conditions, base_params, applied_filters = _build_ticket_filter_clauses(
            org_id=org_id,
            customer_id=customer_id,
            is_staff_read=is_staff_read,
            query=query,
            status=status,
            priority=priority,
            category=category,
            filter_customer_id=filter_customer_id,
            assigned_agent_id=assigned_agent_id,
            unassigned_only=unassigned_only,
            channel=channel,
            product_name=product_name,
            created_after=created_after,
            created_before=created_before,
        )

        if not is_staff_read and not customer_id:
            if cursor is not None and cursor.strip():
                try:
                    decode_and_verify_cursor(
                        cursor,
                        expected_resource="tickets",
                        org_id=org_id,
                        user_id=user_id,
                        expected_scope_hash=scope_hash,
                        expected_sort_order=validated_sort,
                        expected_filter_hash=compute_filter_hash(applied_filters),
                        specs=_TICKET_SORT_SPECS[validated_sort],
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

        bounded_offset = max(0, int(offset or 0))
        where_sql = " AND ".join(conditions)

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                result = await execute_keyset_paginated_query(
                    cur=cur,
                    table_name="tickets",
                    select_columns=_TICKET_COLUMNS,
                    where_sql=where_sql,
                    base_params=base_params,
                    resource="tickets",
                    org_id=org_id,
                    user_id=user_id,
                    scope_hash=scope_hash,
                    sort_order=validated_sort,
                    sort_specs=_TICKET_SORT_SPECS[validated_sort],
                    applied_filters=applied_filters,
                    page_size=resolved_size,
                    cursor=cursor,
                    legacy_offset=bounded_offset,
                    include_total=include_total,
                    serializer=_serialize_row,
                )
                if result.get("success") and is_staff_read:
                    items = result["data"].get("items") or []
                    cust_ids = sorted({str(it["customer_id"]) for it in items if it.get("customer_id")})
                    if cust_ids:
                        placeholders = ", ".join(["%s"] * len(cust_ids))
                        await cur.execute(
                            f"SELECT id, full_name, email FROM customers WHERE org_id = %s AND id IN ({placeholders})",
                            tuple([org_id, *cust_ids]),
                        )
                        crows = await cur.fetchall()
                        cmap = {str(c["id"]): c for c in crows}
                        for it in items:
                            cinfo = cmap.get(str(it.get("customer_id")))
                            if cinfo:
                                it["customer_name"] = cinfo.get("full_name")
                                it["customer_email"] = cinfo.get("email")
                return result
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

    @classmethod
    async def count_tickets(
        cls,
        *,
        org_id: str,
        customer_id: Optional[str],
        is_staff_read: bool,
        query: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        category: Optional[str] = None,
        filter_customer_id: Optional[str] = None,
        assigned_agent_id: Optional[str] = None,
        unassigned_only: bool = False,
        channel: Optional[str] = None,
        product_name: Optional[str] = None,
        created_after: Optional[datetime] = None,
        created_before: Optional[datetime] = None,
        include_breakdown: bool = False,
    ) -> dict[str, Any]:
        """Execute authorized SQL COUNT(*) and optional aggregate breakdowns without loading rows."""
        conditions, params, applied_filters = _build_ticket_filter_clauses(
            org_id=org_id,
            customer_id=customer_id,
            is_staff_read=is_staff_read,
            query=query,
            status=status,
            priority=priority,
            category=category,
            filter_customer_id=filter_customer_id,
            assigned_agent_id=assigned_agent_id,
            unassigned_only=unassigned_only,
            channel=channel,
            product_name=product_name,
            created_after=created_after,
            created_before=created_before,
        )
        scope_label = "org" if is_staff_read else "own"
        if not is_staff_read and not customer_id:
            payload: dict[str, Any] = {
                "total_count": 0,
                "exact": True,
                "applied_filters": applied_filters,
                "scope": scope_label,
            }
            if include_breakdown:
                payload.update({"by_status": {}, "by_priority": {}, "by_category": {}, "by_channel": {}})
            return success_response(payload)

        where_sql = " AND ".join(conditions)
        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                total_count = await run_bounded_sql_count(
                    cur,
                    f"SELECT COUNT(*) AS total_count FROM tickets WHERE {where_sql}",
                    params,
                )
                payload = {
                    "total_count": total_count,
                    "exact": total_count is not None,
                    "applied_filters": applied_filters,
                    "scope": scope_label,
                }
                if include_breakdown:
                    agg_sql = f"""
                    WITH filtered AS (
                        SELECT status, priority, category, channel
                        FROM tickets WHERE {where_sql}
                    )
                    SELECT
                        COALESCE((SELECT json_object_agg(k, cnt) FROM (SELECT COALESCE(LOWER(status), 'unknown') AS k, COUNT(*)::int AS cnt FROM filtered GROUP BY COALESCE(LOWER(status), 'unknown')) s), '{{}}'::json) AS by_status,
                        COALESCE((SELECT json_object_agg(k, cnt) FROM (SELECT COALESCE(LOWER(priority), 'unknown') AS k, COUNT(*)::int AS cnt FROM filtered GROUP BY COALESCE(LOWER(priority), 'unknown')) p), '{{}}'::json) AS by_priority,
                        COALESCE((SELECT json_object_agg(k, cnt) FROM (SELECT COALESCE(LOWER(category), 'unknown') AS k, COUNT(*)::int AS cnt FROM filtered GROUP BY COALESCE(LOWER(category), 'unknown')) c), '{{}}'::json) AS by_category,
                        COALESCE((SELECT json_object_agg(k, cnt) FROM (SELECT COALESCE(LOWER(channel), 'unknown') AS k, COUNT(*)::int AS cnt FROM filtered GROUP BY COALESCE(LOWER(channel), 'unknown')) ch), '{{}}'::json) AS by_channel
                    """
                    await cur.execute(agg_sql, tuple(params))
                    agg_row = await cur.fetchone() or {}
                    payload["by_status"] = _parse_count_map(agg_row.get("by_status"))
                    payload["by_priority"] = _parse_count_map(agg_row.get("by_priority"))
                    payload["by_category"] = _parse_count_map(agg_row.get("by_category"))
                    payload["by_channel"] = _parse_count_map(agg_row.get("by_channel"))
                return success_response(payload)
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

    @classmethod
    async def get_ticket_summary(
        cls,
        *,
        org_id: str,
        days: Optional[int] = None,
        status: Optional[str] = None,
        category: Optional[str] = None,
        priority: Optional[str] = None,
        channel: Optional[str] = None,
        assigned_agent_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Compute organization queue counts, breakdowns, CSAT average, and live SLA timings."""
        parsed_aid: Optional[str] = None
        if assigned_agent_id is not None and str(assigned_agent_id).strip():
            parsed_aid, aid_err = _parse_uuid(assigned_agent_id, field_name="assigned_agent_id")
            if aid_err:
                return aid_err

        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        if days is not None:
            conditions.append("created_at >= NOW() - make_interval(days => %s)")
            params.append(int(days))
        if status:
            conditions.append("LOWER(status) = %s")
            params.append(status.strip().lower())
        if category:
            conditions.append("LOWER(category) = %s")
            params.append(category.strip().lower())
        if priority:
            conditions.append("LOWER(priority) = %s")
            params.append(priority.strip().lower())
        if channel:
            conditions.append("LOWER(channel) = %s")
            params.append(channel.strip().lower())
        if parsed_aid:
            conditions.append("assigned_agent_id = %s")
            params.append(parsed_aid)

        where_sql = " AND ".join(conditions)
        sql = f"""
        WITH filtered AS (
            SELECT
                status,
                priority,
                category,
                channel,
                assigned_agent_id,
                csat_rating,
                first_response_at,
                resolved_at,
                created_at
            FROM tickets
            WHERE {where_sql}
        ),
        summary AS (
            SELECT
                COUNT(*)::int AS total_tickets,
                COUNT(*) FILTER (WHERE assigned_agent_id IS NULL)::int AS unassigned_count,
                ROUND(AVG(csat_rating)::numeric, 2) AS avg_csat_rating,
                ROUND(
                    (AVG(EXTRACT(EPOCH FROM (first_response_at - created_at)) / 60.0)
                        FILTER (WHERE first_response_at IS NOT NULL))::numeric,
                    2
                ) AS avg_first_response_minutes,
                ROUND(
                    (AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 60.0)
                        FILTER (WHERE resolved_at IS NOT NULL))::numeric,
                    2
                ) AS avg_resolution_minutes
            FROM filtered
        ),
        status_agg AS (
            SELECT COALESCE(json_object_agg(k, cnt), '{{}}'::json) AS val
            FROM (
                SELECT COALESCE(LOWER(status), 'unknown') AS k, COUNT(*)::int AS cnt
                FROM filtered
                GROUP BY COALESCE(LOWER(status), 'unknown')
            ) s
        ),
        priority_agg AS (
            SELECT COALESCE(json_object_agg(k, cnt), '{{}}'::json) AS val
            FROM (
                SELECT COALESCE(LOWER(priority), 'unknown') AS k, COUNT(*)::int AS cnt
                FROM filtered
                GROUP BY COALESCE(LOWER(priority), 'unknown')
            ) p
        ),
        category_agg AS (
            SELECT COALESCE(json_object_agg(k, cnt), '{{}}'::json) AS val
            FROM (
                SELECT COALESCE(LOWER(category), 'unknown') AS k, COUNT(*)::int AS cnt
                FROM filtered
                GROUP BY COALESCE(LOWER(category), 'unknown')
            ) c
        ),
        channel_agg AS (
            SELECT COALESCE(json_object_agg(k, cnt), '{{}}'::json) AS val
            FROM (
                SELECT COALESCE(LOWER(channel), 'unknown') AS k, COUNT(*)::int AS cnt
                FROM filtered
                GROUP BY COALESCE(LOWER(channel), 'unknown')
            ) ch
        )
        SELECT
            s.total_tickets,
            s.unassigned_count,
            s.avg_csat_rating,
            s.avg_first_response_minutes,
            s.avg_resolution_minutes,
            st.val AS by_status,
            pr.val AS by_priority,
            ca.val AS by_category,
            ch.val AS by_channel
        FROM summary s
        CROSS JOIN status_agg st
        CROSS JOIN priority_agg pr
        CROSS JOIN category_agg ca
        CROSS JOIN channel_agg ch
        """

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                await cur.execute(sql, tuple(params))
                row = await cur.fetchone()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        row_data = row or {}
        return success_response(
            {
                "org_id": org_id,
                "filters": {
                    "days": int(days) if days is not None else None,
                    "status": status.strip().lower() if status else None,
                    "category": category.strip().lower() if category else None,
                    "priority": priority.strip().lower() if priority else None,
                    "channel": channel.strip().lower() if channel else None,
                    "assigned_agent_id": parsed_aid,
                },
                "total_tickets": int(row_data.get("total_tickets") or 0),
                "unassigned_count": int(row_data.get("unassigned_count") or 0),
                "by_status": _parse_count_map(row_data.get("by_status")),
                "by_priority": _parse_count_map(row_data.get("by_priority")),
                "by_category": _parse_count_map(row_data.get("by_category")),
                "by_channel": _parse_count_map(row_data.get("by_channel")),
                "avg_csat_rating": _serialize_value(row_data.get("avg_csat_rating")),
                "avg_first_response_minutes": _serialize_value(row_data.get("avg_first_response_minutes")),
                "avg_resolution_minutes": _serialize_value(row_data.get("avg_resolution_minutes")),
            }
        )

    @classmethod
    async def create_ticket(
        cls,
        *,
        org_id: str,
        can_write_org: bool,
        caller_customer_id: Optional[str],
        target_customer_id: Optional[str],
        title: str,
        description: str,
        category: str,
        priority: str,
        channel: str,
        product_name: Optional[str],
        actor_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        raw_target = (
            str(target_customer_id).strip()
            if target_customer_id is not None and str(target_customer_id).strip()
            else None
        )
        if can_write_org and raw_target:
            try:
                normalized_target_cust: Optional[str] = str(uuid.UUID(raw_target))
            except ValueError:
                normalized_target_cust = raw_target
        else:
            normalized_target_cust = str(caller_customer_id) if (not can_write_org and caller_customer_id) else None

        req_hash = _compute_request_hash(
            {
                "action": "mcp.ticket.create",
                "org_id": org_id,
                "can_write_org": can_write_org,
                "customer_id": normalized_target_cust,
                "title": title,
                "description": description,
                "category": category,
                "priority": priority,
                "channel": channel,
                "product_name": product_name,
            }
        )

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay, replay_err = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket.create",
                    idempotency_key=idempotency_key,
                    request_hash=req_hash,
                )
                if replay_err is not None:
                    return replay_err
                if replay is not None:
                    return success_response(replay)

                if can_write_org:
                    if not target_customer_id or not str(target_customer_id).strip():
                        return error_response(
                            "VALIDATION_ERROR",
                            "Staff callers must specify 'customer_id'.",
                        )
                    try:
                        resolved_cust_id = str(uuid.UUID(str(target_customer_id).strip()))
                    except ValueError:
                        return error_response("NOT_FOUND", "Customer not found in this organization")

                    await cur.execute(
                        "SELECT id FROM customers WHERE id = %s AND org_id = %s",
                        (resolved_cust_id, org_id),
                    )
                    if not await cur.fetchone():
                        return error_response("NOT_FOUND", "Customer not found in this organization")
                else:
                    if not caller_customer_id:
                        return error_response("FORBIDDEN", "Caller has no linked customer profile")
                    resolved_cust_id = str(caller_customer_id)

                await cur.execute(
                    """
                    SELECT id FROM tickets
                    WHERE org_id = %s
                      AND customer_id = %s
                      AND status IN ('open', 'in_progress')
                      AND LOWER(TRIM(title)) = LOWER(TRIM(%s))
                    LIMIT 1
                    """,
                    (org_id, resolved_cust_id, title),
                )
                duplicate_row = await cur.fetchone()
                if duplicate_row is not None:
                    dup_id = str(duplicate_row["id"] if isinstance(duplicate_row, dict) else duplicate_row[0])
                    return error_response(
                        "CONFLICT",
                        f"An active ticket with this title already exists ({dup_id}).",
                        details={"existing_ticket_id": dup_id},
                    )

                if not can_write_org:
                    await cur.execute(
                        """
                        SELECT COUNT(*) AS recent_count FROM tickets
                        WHERE org_id = %s
                          AND customer_id = %s
                          AND created_at >= NOW() - INTERVAL '60 seconds'
                        """,
                        (org_id, resolved_cust_id),
                    )
                    cnt_row = await cur.fetchone()
                    recent_cnt = int((cnt_row["recent_count"] if isinstance(cnt_row, dict) else cnt_row[0]) or 0)
                    if recent_cnt >= 10:
                        return error_response(
                            "RATE_LIMITED",
                            "Too many tickets created in a short window. Please reuse an existing ticket or wait briefly.",
                        )

                assigned_agent_id = await _auto_pick_agent_id_in_tx(cur, org_id=org_id)
                new_id = str(uuid.uuid4())
                await cur.execute(
                    f"""
                    INSERT INTO tickets (
                        id, org_id, customer_id, assigned_agent_id, title, description, category,
                        priority, channel, product_name, status, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', NOW(), NOW())
                    RETURNING {_TICKET_COLUMNS}
                    """,
                    (
                        new_id,
                        org_id,
                        resolved_cust_id,
                        assigned_agent_id,
                        title,
                        description,
                        category,
                        priority,
                        channel,
                        product_name,
                    ),
                )
                created = await cur.fetchone()
                serialized = _serialize_row(created)
                if assigned_agent_id is not None:
                    await cur.execute(
                        """
                        INSERT INTO audit_logs (id, org_id, actor_id, action, resource_type, resource_id, details, created_at)
                        VALUES (%s, %s, %s, 'ticket.auto_assigned', 'tickets', %s, %s::jsonb, NOW())
                        """,
                        (
                            str(uuid.uuid4()),
                            org_id,
                            actor_id,
                            serialized["id"],
                            json.dumps({"assigned_agent_id": assigned_agent_id, "source": "mcp.create_ticket"}),
                        ),
                    )
                await _record_idempotency_result(
                    cur,
                    org_id=org_id,
                    actor_id=actor_id,
                    action="mcp.ticket.create",
                    resource_type="tickets",
                    resource_id=serialized["id"],
                    idempotency_key=idempotency_key,
                    result_data=serialized,
                    request_hash=req_hash,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

    @classmethod
    async def update_ticket_status(
        cls,
        ticket_id: Any,
        *,
        target_status: str,
        resolution: Optional[str],
        org_id: str,
        can_update_status: bool,
        caller_customer_id: Optional[str],
        actor_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        req_hash = _compute_request_hash(
            {
                "action": "mcp.ticket.status_update",
                "org_id": org_id,
                "ticket_id": parsed_tid,
                "status": target_status,
                "resolution": resolution,
            }
        )

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay, replay_err = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket.status_update",
                    idempotency_key=idempotency_key,
                    request_hash=req_hash,
                )
                if replay_err is not None:
                    return replay_err
                if replay is not None:
                    return success_response(replay)

                await cur.execute(
                    f"SELECT {_TICKET_COLUMNS} FROM tickets WHERE id = %s AND org_id = %s FOR UPDATE",
                    (parsed_tid, org_id),
                )
                ticket = await cur.fetchone()
                if not ticket:
                    return error_response("NOT_FOUND", "Ticket not found")

                current_status = str(ticket["status"]).lower()
                if not can_update_status:
                    is_own_ticket = (
                        caller_customer_id is not None
                        and str(ticket["customer_id"]) == str(caller_customer_id)
                    )
                    if not is_own_ticket:
                        return error_response("NOT_FOUND", "Ticket not found")
                    if not (current_status == "resolved" and target_status == "closed"):
                        return error_response("FORBIDDEN", "Customers can only close resolved tickets")
                else:
                    allowed = VALID_TRANSITIONS.get(current_status, set())
                    if target_status not in allowed:
                        return error_response(
                            "CONFLICT",
                            f"Invalid status transition from '{current_status}' to '{target_status}'",
                        )

                await cur.execute(
                    f"""
                    UPDATE tickets
                    SET status = %s,
                        resolution = COALESCE(%s, resolution),
                        resolved_at = CASE
                            WHEN %s = 'resolved' AND resolved_at IS NULL THEN NOW()
                            ELSE resolved_at
                        END,
                        updated_at = NOW()
                    WHERE id = %s AND org_id = %s
                    RETURNING {_TICKET_COLUMNS}
                    """,
                    (target_status, resolution, target_status, parsed_tid, org_id),
                )
                updated = await cur.fetchone()
                serialized = _serialize_row(updated)
                await _record_idempotency_result(
                    cur,
                    org_id=org_id,
                    actor_id=actor_id,
                    action="mcp.ticket.status_update",
                    resource_type="tickets",
                    resource_id=parsed_tid,
                    idempotency_key=idempotency_key,
                    result_data=serialized,
                    request_hash=req_hash,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

    @classmethod
    async def get_ticket_messages(
        cls,
        ticket_id: Any,
        *,
        org_id: str,
        user_id: str,
        scope_hash: str,
        customer_id: Optional[str],
        is_staff_read: bool,
        sort_order: str = "created_at_asc",
        cursor: Optional[str] = None,
        page_size: Optional[int] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        include_total: bool = True,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        if not is_staff_read and not customer_id:
            return error_response("NOT_FOUND", "Ticket not found")

        resolved_size, size_err = resolve_page_size(page_size, limit=limit)
        if size_err:
            return size_err
        validated_sort, sort_err = validate_sort_order(
            sort_order,
            _MESSAGE_SORT_SPECS,
            default="created_at_asc",
        )
        if sort_err:
            return sort_err

        bounded_offset = max(0, int(offset or 0))

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                if is_staff_read:
                    await cur.execute(
                        "SELECT id FROM tickets WHERE id = %s AND org_id = %s",
                        (parsed_tid, org_id),
                    )
                else:
                    await cur.execute(
                        "SELECT id FROM tickets WHERE id = %s AND org_id = %s AND customer_id = %s",
                        (parsed_tid, org_id, str(customer_id)),
                    )
                if not await cur.fetchone():
                    return error_response("NOT_FOUND", "Ticket not found")

                return await execute_keyset_paginated_query(
                    cur=cur,
                    table_name="ticket_messages",
                    select_columns="id, org_id, ticket_id, sender_type, sender_id, body, created_at",
                    where_sql="ticket_id = %s AND org_id = %s",
                    base_params=[parsed_tid, org_id],
                    resource="ticket_messages",
                    org_id=org_id,
                    user_id=user_id,
                    scope_hash=scope_hash,
                    sort_order=validated_sort,
                    sort_specs=_MESSAGE_SORT_SPECS[validated_sort],
                    applied_filters={"ticket_id": parsed_tid},
                    page_size=resolved_size,
                    cursor=cursor,
                    legacy_offset=bounded_offset,
                    include_total=include_total,
                    serializer=_serialize_row,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

    @classmethod
    async def get_internal_notes(
        cls,
        ticket_id: Any,
        *,
        org_id: str,
        user_id: str,
        scope_hash: str,
        sort_order: str = "created_at_asc",
        cursor: Optional[str] = None,
        page_size: Optional[int] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        include_total: bool = True,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        resolved_size, size_err = resolve_page_size(page_size, limit=limit)
        if size_err:
            return size_err
        validated_sort, sort_err = validate_sort_order(
            sort_order,
            _MESSAGE_SORT_SPECS,
            default="created_at_asc",
        )
        if sort_err:
            return sort_err

        bounded_offset = max(0, int(offset or 0))

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                await cur.execute(
                    "SELECT id FROM tickets WHERE id = %s AND org_id = %s",
                    (parsed_tid, org_id),
                )
                if not await cur.fetchone():
                    return error_response("NOT_FOUND", "Ticket not found")

                return await execute_keyset_paginated_query(
                    cur=cur,
                    table_name="ticket_notes",
                    select_columns="id, ticket_id, org_id, author_id, note, created_at",
                    where_sql="ticket_id = %s AND org_id = %s",
                    base_params=[parsed_tid, org_id],
                    resource="ticket_notes",
                    org_id=org_id,
                    user_id=user_id,
                    scope_hash=scope_hash,
                    sort_order=validated_sort,
                    sort_specs=_MESSAGE_SORT_SPECS[validated_sort],
                    applied_filters={"ticket_id": parsed_tid},
                    page_size=resolved_size,
                    cursor=cursor,
                    legacy_offset=bounded_offset,
                    include_total=include_total,
                    serializer=_serialize_row,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

    @classmethod
    async def add_internal_note(
        cls,
        ticket_id: Any,
        *,
        note: str,
        org_id: str,
        author_id: str,
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        req_hash = _compute_request_hash(
            {
                "action": "mcp.ticket_note.create",
                "org_id": org_id,
                "ticket_id": parsed_tid,
                "note": note,
            }
        )

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay, replay_err = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket_note.create",
                    idempotency_key=idempotency_key,
                    request_hash=req_hash,
                )
                if replay_err is not None:
                    return replay_err
                if replay is not None:
                    return success_response(replay)

                await cur.execute(
                    "SELECT id FROM tickets WHERE id = %s AND org_id = %s",
                    (parsed_tid, org_id),
                )
                if not await cur.fetchone():
                    return error_response("NOT_FOUND", "Ticket not found")

                note_id = str(uuid.uuid4())
                await cur.execute(
                    """
                    INSERT INTO ticket_notes (id, org_id, ticket_id, author_id, note, created_at)
                    VALUES (%s, %s, %s, %s, %s, NOW())
                    RETURNING id, ticket_id, org_id, author_id, note, created_at
                    """,
                    (note_id, org_id, parsed_tid, author_id, note),
                )
                created = await cur.fetchone()
                serialized = _serialize_row(created)
                await _record_idempotency_result(
                    cur,
                    org_id=org_id,
                    actor_id=author_id,
                    action="mcp.ticket_note.create",
                    resource_type="ticket_notes",
                    resource_id=serialized["id"],
                    idempotency_key=idempotency_key,
                    result_data=serialized,
                    request_hash=req_hash,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

    @classmethod
    async def add_ticket_message(
        cls,
        ticket_id: Any,
        *,
        body: str,
        sender_type: str,
        sender_id: Optional[str],
        actor_id: Optional[str],
        org_id: str,
        is_staff_access: bool,
        caller_customer_id: Optional[str],
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        req_hash = _compute_request_hash(
            {
                "action": "mcp.ticket_message.create",
                "org_id": org_id,
                "ticket_id": parsed_tid,
                "body": body,
                "sender_type": sender_type,
            }
        )

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay, replay_err = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket_message.create",
                    idempotency_key=idempotency_key,
                    request_hash=req_hash,
                )
                if replay_err is not None:
                    return replay_err
                if replay is not None:
                    return success_response(replay)

                if is_staff_access:
                    await cur.execute(
                        "SELECT id, first_response_at FROM tickets WHERE id = %s AND org_id = %s",
                        (parsed_tid, org_id),
                    )
                else:
                    if not caller_customer_id:
                        return error_response("NOT_FOUND", "Ticket not found")
                    await cur.execute(
                        "SELECT id, first_response_at FROM tickets WHERE id = %s AND org_id = %s AND customer_id = %s",
                        (parsed_tid, org_id, caller_customer_id),
                    )
                ticket = await cur.fetchone()
                if not ticket:
                    return error_response("NOT_FOUND", "Ticket not found")

                msg_id = str(uuid.uuid4())
                await cur.execute(
                    """
                    INSERT INTO ticket_messages (id, org_id, ticket_id, sender_type, sender_id, body, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, NOW())
                    RETURNING id, org_id, ticket_id, sender_type, sender_id, body, created_at
                    """,
                    (msg_id, org_id, parsed_tid, sender_type, sender_id, body),
                )
                created = await cur.fetchone()

                if sender_type in {"support_agent", "ai_agent"} and not ticket.get("first_response_at"):
                    await cur.execute(
                        """
                        UPDATE tickets
                        SET first_response_at = COALESCE(first_response_at, NOW()),
                            updated_at = NOW()
                        WHERE id = %s AND org_id = %s
                        """,
                        (parsed_tid, org_id),
                    )

                serialized = _serialize_row(created)
                await _record_idempotency_result(
                    cur,
                    org_id=org_id,
                    actor_id=actor_id,
                    action="mcp.ticket_message.create",
                    resource_type="ticket_messages",
                    resource_id=serialized["id"],
                    idempotency_key=idempotency_key,
                    result_data=serialized,
                    request_hash=req_hash,
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

