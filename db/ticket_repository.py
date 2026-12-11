"""Direct PostgreSQL repository implementing the canonical MCP tools against support_ai_db."""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import json
from typing import Any, Optional
import uuid

from db.connection import DatabaseManager, DatabaseUnavailableError
from utils.responses import error_response, success_response

VALID_TRANSITIONS: dict[str, set[str]] = {
    "open": {"in_progress", "resolved", "closed"},
    "in_progress": {"resolved", "closed", "open"},
    "resolved": {"closed", "in_progress"},
    "closed": {"in_progress"},
}

HITL_APPROVAL_THRESHOLD = Decimal("100.00")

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


def _serialize_value(val: Any) -> Any:
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, Decimal):
        return f"{val.quantize(Decimal('0.01'))}"
    if isinstance(val, list):
        return [_serialize_row(item) if isinstance(item, dict) else _serialize_value(item) for item in val]
    if isinstance(val, dict):
        return _serialize_row(val)
    return val


def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {k: _serialize_value(v) for k, v in row.items()}


def _parse_uuid(value: Any, *, field_name: str) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    raw = str(value).strip() if value is not None else ""
    if not raw:
        return None, error_response("VALIDATION_ERROR", f"{field_name} is required.")
    try:
        return str(uuid.UUID(raw)), None
    except ValueError:
        return None, error_response("VALIDATION_ERROR", f"Invalid UUID format for '{field_name}'.")


def _extract_audit_idempotency_replay(
    audit_row: dict[str, Any],
    *,
    requested_invoice_id: str,
    requested_amount: Decimal,
    idempotency_key: str,
) -> dict[str, Any]:
    details = audit_row.get("details") or {}
    if isinstance(details, str):
        details = json.loads(details)
    return {
        "invoice_id": _serialize_value(audit_row.get("resource_id")) or requested_invoice_id,
        "amount": str(details.get("amount", f"{requested_amount.quantize(Decimal('0.01'))}")),
        "status": details.get("new_status", "refunded"),
        "refunded_amount": str(details.get("new_refunded_amount", "0.00")),
        "remaining_balance": str(details.get("remaining_balance", "0.00")),
        "idempotency_key": idempotency_key,
        "audit_log_id": _serialize_value(audit_row.get("id")),
        "message": "Refund operation previously processed (idempotent replay)",
    }


async def _acquire_idempotency_replay(
    cur: Any,
    *,
    org_id: str,
    action: str,
    idempotency_key: Optional[str],
) -> Optional[dict[str, Any]]:
    """Serialize concurrent retries per idempotency_key and return cached response if already committed."""
    if not idempotency_key:
        return None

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
        LIMIT 1
        """,
        (org_id, action, idempotency_key),
    )
    existing = await cur.fetchone()
    if not existing:
        return None
    details = existing.get("details") or {}
    if isinstance(details, str):
        details = json.loads(details)
    response_payload = details.get("response")
    return dict(response_payload) if isinstance(response_payload, dict) else None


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
) -> None:
    """Persist durable idempotency result into audit_logs inside the active DB transaction."""
    if not idempotency_key:
        return

    audit_id = str(uuid.uuid4())
    payload = {"idempotency_key": idempotency_key, "response": result_data}
    await cur.execute(
        f"""
        INSERT INTO audit_logs (
            id, org_id, actor_id, action, resource_type, resource_id, details, created_at
        )
        VALUES (%s, %s, %s, '{action}', '{resource_type}', %s, %s::jsonb, NOW())
        """,
        (audit_id, org_id, actor_id, resource_id, json.dumps(payload)),
    )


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
        customer_id: Optional[str],
        is_staff_read: bool,
        query: Optional[str] = None,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not is_staff_read and not customer_id:
            return success_response([])

        bounded_limit = max(1, min(int(limit or 10), 50))
        bounded_offset = max(0, int(offset or 0))

        conditions = ["org_id = %s"]
        params: list[Any] = [org_id]

        if not is_staff_read:
            conditions.append("customer_id = %s")
            params.append(customer_id)

        if status:
            conditions.append("LOWER(status) = %s")
            params.append(status.strip().lower())
        if priority:
            conditions.append("LOWER(priority) = %s")
            params.append(priority.strip().lower())
        if category:
            conditions.append("LOWER(category) = %s")
            params.append(category.strip().lower())
        if query:
            pattern = f"%{query.strip()}%"
            conditions.append("(title ILIKE %s OR description ILIKE %s)")
            params.extend([pattern, pattern])

        where_sql = " AND ".join(conditions)
        sql = (
            f"SELECT {_TICKET_COLUMNS} FROM tickets "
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

        return success_response([_serialize_row(r) for r in rows])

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
        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket.create",
                    idempotency_key=idempotency_key,
                )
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

                new_id = str(uuid.uuid4())
                await cur.execute(
                    f"""
                    INSERT INTO tickets (
                        id, org_id, customer_id, title, description, category,
                        priority, channel, product_name, status, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', NOW(), NOW())
                    RETURNING {_TICKET_COLUMNS}
                    """,
                    (
                        new_id,
                        org_id,
                        resolved_cust_id,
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
                await _record_idempotency_result(
                    cur,
                    org_id=org_id,
                    actor_id=actor_id,
                    action="mcp.ticket.create",
                    resource_type="tickets",
                    resource_id=serialized["id"],
                    idempotency_key=idempotency_key,
                    result_data=serialized,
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

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket.status_update",
                    idempotency_key=idempotency_key,
                )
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
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

    @classmethod
    async def get_internal_notes(
        cls,
        ticket_id: Any,
        *,
        org_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        parsed_tid, tid_err = _parse_uuid(ticket_id, field_name="ticket_id")
        if tid_err:
            return tid_err

        bounded_limit = max(1, min(int(limit or 50), 100))
        bounded_offset = max(0, int(offset or 0))

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                await cur.execute(
                    "SELECT id FROM tickets WHERE id = %s AND org_id = %s",
                    (parsed_tid, org_id),
                )
                if not await cur.fetchone():
                    return error_response("NOT_FOUND", "Ticket not found")

                await cur.execute(
                    """
                    SELECT id, ticket_id, org_id, author_id, note, created_at
                    FROM ticket_notes
                    WHERE ticket_id = %s AND org_id = %s
                    ORDER BY created_at ASC
                    LIMIT %s OFFSET %s
                    """,
                    (parsed_tid, org_id, bounded_limit, bounded_offset),
                )
                rows = await cur.fetchall()
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response([_serialize_row(r) for r in rows])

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

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket_note.create",
                    idempotency_key=idempotency_key,
                )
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

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                replay = await _acquire_idempotency_replay(
                    cur,
                    org_id=org_id,
                    action="mcp.ticket_message.create",
                    idempotency_key=idempotency_key,
                )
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
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(serialized)

    @classmethod
    async def issue_refund(
        cls,
        invoice_id: Any,
        *,
        amount: Decimal,
        reason: str,
        idempotency_key: str,
        approval_token: Optional[str],
        org_id: str,
        actor_id: str,
    ) -> dict[str, Any]:
        from utils.auth import extract_approval_signature, verify_and_consume_approval_token

        parsed_inv_id, inv_err = _parse_uuid(invoice_id, field_name="invoice_id")
        if inv_err:
            return inv_err

        req_amount = amount.quantize(Decimal("0.01"))

        try:
            async with DatabaseManager.session(org_id=org_id) as cur:
                # 0. CONTRACTS v4.1 live authorization re-check (never trust stale queued context)
                await cur.execute(
                    "SELECT id, org_id, role_id, is_active FROM users WHERE id = %s",
                    (actor_id,),
                )
                actor_row = await cur.fetchone()
                if not actor_row or str(actor_row.get("org_id")) != str(org_id):
                    return error_response("UNAUTHORIZED", "Account not found in organization")
                if not actor_row.get("is_active", False):
                    return error_response("UNAUTHORIZED", "Account is disabled")

                await cur.execute(
                    """
                    SELECT p.slug
                    FROM role_permissions rp
                    JOIN permissions p ON p.id = rp.permission_id
                    WHERE rp.role_id = %s
                    """,
                    (str(actor_row["role_id"]),),
                )
                live_perms = {str(r["slug"]) for r in await cur.fetchall()}
                if "*" not in live_perms and "refund.issue" not in live_perms:
                    return error_response("FORBIDDEN", "Caller lacks live 'refund.issue' permission.")

                # 1. Idempotency check FIRST in durable audit_logs
                await cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"{org_id}:refund.issue:{idempotency_key}",),
                )
                await cur.execute(
                    """
                    SELECT id, resource_id, details
                    FROM audit_logs
                    WHERE org_id = %s
                      AND action = 'refund.issue'
                      AND details->>'idempotency_key' = %s
                    LIMIT 1
                    """,
                    (org_id, idempotency_key),
                )
                existing_audit = await cur.fetchone()
                if existing_audit:
                    return success_response(
                        _extract_audit_idempotency_replay(
                            existing_audit,
                            requested_invoice_id=parsed_inv_id,
                            requested_amount=req_amount,
                            idempotency_key=idempotency_key,
                        )
                    )

                # 2. Row-level lock on target invoice (atomic against concurrent refunds)
                await cur.execute(
                    """
                    SELECT id, org_id, customer_id, amount, refunded_amount, status
                    FROM invoices
                    WHERE id = %s AND org_id = %s
                    FOR UPDATE
                    """,
                    (parsed_inv_id, org_id),
                )
                invoice = await cur.fetchone()
                if not invoice:
                    return error_response("NOT_FOUND", "Invoice not found")

                inv_amount = Decimal(str(invoice["amount"])).quantize(Decimal("0.01"))
                inv_refunded = Decimal(str(invoice["refunded_amount"])).quantize(Decimal("0.01"))
                remaining_balance = (inv_amount - inv_refunded).quantize(Decimal("0.01"))

                # 3. Balance check (Contract v3.1 Section 6.6 step 4)
                if req_amount <= Decimal("0.00"):
                    return error_response("BAD_REQUEST", "Refund amount must be strictly greater than zero")
                if req_amount > remaining_balance:
                    return error_response(
                        "BAD_REQUEST",
                        f"Refund amount {req_amount} exceeds remaining unrefunded balance {remaining_balance}",
                    )

                # 4. HITL check for amount > 100.00 (Contract v3.1 Section 6.6 & Section 8)
                approval_signature: Optional[str] = None
                if req_amount > HITL_APPROVAL_THRESHOLD:
                    if not approval_token or not str(approval_token).strip():
                        return error_response(
                            "REQUIRES_APPROVAL",
                            f"Refund amount ${req_amount} exceeds threshold $100.00 and requires an admin approval token",
                        )

                    sig_candidate = extract_approval_signature(approval_token)
                    if sig_candidate:
                        await cur.execute(
                            """
                            SELECT id
                            FROM audit_logs
                            WHERE org_id = %s
                              AND action = 'refund.issue'
                              AND details->>'approval_signature' = %s
                            LIMIT 1
                            """,
                            (org_id, sig_candidate),
                        )
                        if await cur.fetchone():
                            return error_response("FORBIDDEN", "Approval token has already been consumed.")

                    ok, err_msg = verify_and_consume_approval_token(
                        approval_token,
                        expected_invoice_id=parsed_inv_id,
                        expected_amount=float(req_amount),
                        expected_org_id=org_id,
                        consume=False,
                    )
                    if not ok:
                        return error_response("FORBIDDEN", err_msg or "Invalid approval token")
                    approval_signature = sig_candidate

                # 5. Atomic update + durable audit log
                new_refunded = (inv_refunded + req_amount).quantize(Decimal("0.01"))
                new_remaining = (inv_amount - new_refunded).quantize(Decimal("0.01"))
                new_status = "refunded" if new_refunded >= inv_amount else "partially_refunded"

                await cur.execute(
                    """
                    UPDATE invoices
                    SET refunded_amount = %s, status = %s, updated_at = NOW()
                    WHERE id = %s AND org_id = %s
                    """,
                    (new_refunded, new_status, parsed_inv_id, org_id),
                )

                audit_id = str(uuid.uuid4())
                audit_details = {
                    "amount": str(req_amount),
                    "reason": reason,
                    "idempotency_key": idempotency_key,
                    "approval_signature": approval_signature,
                    "new_refunded_amount": str(new_refunded),
                    "new_status": new_status,
                    "remaining_balance": str(new_remaining),
                }
                await cur.execute(
                    """
                    INSERT INTO audit_logs (
                        id, org_id, actor_id, action, resource_type, resource_id, details, created_at
                    )
                    VALUES (%s, %s, %s, 'refund.issue', 'invoices', %s, %s::jsonb, NOW())
                    """,
                    (audit_id, org_id, actor_id, parsed_inv_id, json.dumps(audit_details)),
                )
        except DatabaseUnavailableError as exc:
            return error_response(exc.code, exc.message)

        return success_response(
            {
                "invoice_id": parsed_inv_id,
                "amount": str(req_amount),
                "status": new_status,
                "refunded_amount": str(new_refunded),
                "remaining_balance": str(new_remaining),
                "idempotency_key": idempotency_key,
                "audit_log_id": audit_id,
                "message": "Refund executed successfully",
            }
        )
