"""Reusable cursor-based keyset pagination & HMAC cursor validation for MCP PostgreSQL tools."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Callable, Optional, Sequence
import uuid

import config as app_config
from utils.responses import error_response, success_response

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SortColumnSpec:
    """Single SQL sort column specification."""

    sql_expr: str
    row_key: str
    descending: bool = True
    kind: str = "datetime"  # datetime | uuid | decimal | int | str


class CursorValidationError(Exception):
    """Raised when a pagination cursor fails integrity, expiry, filter, or scope verification."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _get_cursor_signing_key() -> bytes:
    secret = (getattr(app_config.settings, "INTERNAL_SERVICE_KEY", "") or "").strip()
    if not secret:
        if getattr(app_config.settings, "ENVIRONMENT", "development") == "production":
            raise RuntimeError("INTERNAL_SERVICE_KEY must be configured in production")
        secret = "dev-internal-service-key-change-in-production"
    return hashlib.sha256(f"pagination-cursor-v1:{secret}".encode("utf-8")).digest()


def resolve_page_size(
    page_size: Optional[int] = None,
    *,
    limit: Optional[int] = None,
    default_size: Optional[int] = None,
) -> tuple[Optional[int], Optional[dict[str, Any]]]:
    """Resolve `page_size` or `limit` against configurable MAX_PAGE_SIZE bounds."""
    default_val = int(default_size or getattr(app_config.settings, "DEFAULT_PAGE_SIZE", 10))
    max_val = int(getattr(app_config.settings, "MAX_PAGE_SIZE", 50))

    if page_size is not None and limit is not None and int(page_size) != int(limit):
        return None, error_response(
            "VALIDATION_ERROR",
            "Provide matching values or only one of 'page_size' and 'limit'.",
        )
    chosen = page_size if page_size is not None else limit
    if chosen is None:
        chosen = default_val
    if isinstance(chosen, bool) or not isinstance(chosen, int):
        try:
            if isinstance(chosen, bool):
                raise ValueError("bool")
            chosen = int(chosen)
        except (ValueError, TypeError):
            return None, error_response("VALIDATION_ERROR", "'page_size' must be an integer.")
    if chosen < 1 or chosen > max_val:
        return None, error_response(
            "VALIDATION_ERROR",
            f"page_size must be between 1 and {max_val}.",
        )
    return int(chosen), None


def validate_sort_order(
    sort_order: Optional[str],
    allowed: dict[str, list[SortColumnSpec]],
    *,
    default: str = "created_at_desc",
) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    """Validate requested sort_order against allowed resource sort specifications."""
    chosen = (sort_order or default).strip()
    if chosen not in allowed:
        return None, error_response(
            "VALIDATION_ERROR",
            f"Unsupported sort_order '{chosen}'. Allowed values: {', '.join(sorted(allowed.keys()))}",
        )
    return chosen, None


def _normalize_filter_value(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (list, tuple, set)):
        return sorted(str(v) for v in value if v is not None)
    if isinstance(value, str):
        return value.strip()
    return value


def canonicalize_filters(raw_filters: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Produce canonical filter dictionary omitting None or empty values."""
    if not raw_filters:
        return {}
    cleaned: dict[str, Any] = {}
    for key in sorted(raw_filters.keys()):
        val = raw_filters[key]
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, (list, tuple, set)) and len(val) == 0:
            continue
        cleaned[key] = _normalize_filter_value(val)
    return cleaned


def compute_filter_hash(applied_filters: dict[str, Any]) -> str:
    canonical = json.dumps(
        canonicalize_filters(applied_filters),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def compute_scope_hash(
    *,
    org_id: str,
    user_id: str,
    customer_id: Optional[str] = None,
    permissions: Sequence[str] = (),
    scope_tags: Sequence[str] = (),
) -> str:
    """Canonical scope fingerprint matching support_ai-backend cursor scope binding."""
    perm_list = ["*"] if "*" in permissions else sorted({str(p) for p in permissions if p})
    payload = {
        "o": str(org_id),
        "u": str(user_id),
        "c": str(customer_id) if customer_id else "",
        "p": perm_list,
        "x": sorted({str(t) for t in scope_tags if t}),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def build_ctx_scope_hash(
    ctx: dict[str, Any],
    *,
    relevant_permissions: Sequence[str],
    customer_id_override: Optional[str] = None,
    extra_tags: Sequence[str] = (),
) -> str:
    raw_perms = [str(p) for p in (ctx.get("permissions") or [])]
    if "*" in raw_perms:
        perms = ["*"]
    else:
        allowed_set = set(relevant_permissions)
        perms = [p for p in raw_perms if p in allowed_set]
    return compute_scope_hash(
        org_id=str(ctx["org_id"]),
        user_id=str(ctx["user_id"]),
        customer_id=customer_id_override,
        permissions=perms,
        scope_tags=extra_tags,
    )


def _serialize_cursor_key(value: Any, kind: str) -> Any:
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Decimal):
        return str(value)
    if kind == "int" and value is not None:
        return int(value)
    if kind == "datetime" and isinstance(value, str):
        dt = datetime.fromisoformat(value)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    return str(value) if value is not None else ""


def _deserialize_cursor_key(raw: Any, kind: str) -> Any:
    try:
        if kind == "datetime":
            dt = datetime.fromisoformat(str(raw))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        if kind == "uuid":
            return str(uuid.UUID(str(raw)))
        if kind == "decimal":
            return Decimal(str(raw))
        if kind == "int":
            return int(raw)
        return str(raw)
    except (ValueError, TypeError) as exc:
        raise CursorValidationError("INVALID_CURSOR", "Malformed cursor key value.") from exc


def encode_cursor(
    *,
    resource: str,
    org_id: str,
    user_id: str,
    scope_hash: str,
    direction: str,
    keys: Sequence[Any],
    specs: Sequence[SortColumnSpec],
    sort_order: str,
    filter_hash: str,
    total_count: Optional[int] = None,
) -> str:
    ttl = int(getattr(app_config.settings, "PAGINATION_CURSOR_TTL_SECONDS", 3600))
    payload = {
        "v": 1,
        "res": resource,
        "org": str(org_id),
        "usr": str(user_id),
        "scp": scope_hash,
        "dir": direction,
        "k": [_serialize_cursor_key(v, spec.kind) for v, spec in zip(keys, specs)],
        "ord": sort_order,
        "fhash": filter_hash,
        "tc": total_count,
        "exp": int(time.time()) + ttl,
    }
    raw_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(_get_cursor_signing_key(), raw_bytes, hashlib.sha256).digest()
    return f"{_b64url_encode(raw_bytes)}.{_b64url_encode(sig)}"


def decode_and_verify_cursor(
    token: str,
    *,
    expected_resource: str,
    org_id: str,
    user_id: str,
    expected_scope_hash: str,
    expected_sort_order: str,
    expected_filter_hash: str,
    specs: Sequence[SortColumnSpec],
) -> tuple[str, list[Any], Optional[int]]:
    raw_token = (token or "").strip()
    if "." not in raw_token or len(raw_token) > 4096:
        raise CursorValidationError("INVALID_CURSOR", "Malformed pagination cursor.")

    payload_b64, sig_b64 = raw_token.split(".", 1)
    try:
        raw_bytes = _b64url_decode(payload_b64)
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise CursorValidationError("INVALID_CURSOR", "Malformed pagination cursor encoding.") from exc

    expected_sig = hmac.new(_get_cursor_signing_key(), raw_bytes, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise CursorValidationError("INVALID_CURSOR", "Invalid pagination cursor signature.")

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise CursorValidationError("INVALID_CURSOR", "Corrupted pagination cursor payload.") from exc

    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise CursorValidationError("INVALID_CURSOR", "Unsupported pagination cursor version.")

    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        raise CursorValidationError("EXPIRED_CURSOR", "Pagination cursor has expired. Please refresh.")

    if str(payload.get("org", "")) != str(org_id):
        raise CursorValidationError("FORBIDDEN", "Pagination cursor does not belong to your organization.")

    if str(payload.get("usr", "")) != str(user_id):
        raise CursorValidationError("FORBIDDEN", "Pagination cursor does not belong to your session.")

    if str(payload.get("scp", "")) != str(expected_scope_hash):
        raise CursorValidationError(
            "FORBIDDEN",
            "Permissions or access scope changed since cursor creation.",
        )

    if str(payload.get("res", "")) != str(expected_resource):
        raise CursorValidationError("INVALID_CURSOR", "Pagination cursor resource mismatch.")

    if str(payload.get("ord", "")) != str(expected_sort_order):
        raise CursorValidationError("INVALID_CURSOR", "Sort order changed; pagination cursor invalidated.")

    if str(payload.get("fhash", "")) != str(expected_filter_hash):
        raise CursorValidationError("INVALID_CURSOR", "Filters changed; pagination cursor invalidated.")

    direction = payload.get("dir")
    if direction not in ("next", "prev"):
        raise CursorValidationError("INVALID_CURSOR", "Invalid pagination cursor direction.")

    raw_keys = payload.get("k")
    if not isinstance(raw_keys, list) or len(raw_keys) != len(specs):
        raise CursorValidationError("INVALID_CURSOR", "Invalid pagination cursor key structure.")

    keys = [_deserialize_cursor_key(val, spec.kind) for val, spec in zip(raw_keys, specs)]
    cached_total = payload.get("tc")
    if cached_total is not None and not isinstance(cached_total, int):
        cached_total = None
    return direction, keys, cached_total


def build_sql_keyset_clause(
    specs: Sequence[SortColumnSpec],
    key_values: Sequence[Any],
    *,
    reverse: bool = False,
) -> tuple[str, list[Any]]:
    """Build SQL tuple comparison predicate `(col1, col2) < (%s, %s)` for PostgreSQL."""
    effective_desc = [not s.descending if reverse else s.descending for s in specs]
    if len(set(effective_desc)) == 1:
        op = "<" if effective_desc[0] else ">"
        col_list = ", ".join(s.sql_expr for s in specs)
        placeholders = ", ".join(["%s"] * len(specs))
        return f"({col_list}) {op} ({placeholders})", list(key_values)

    clauses: list[str] = []
    params: list[Any] = []
    for i, spec in enumerate(specs):
        eq_parts = [f"{specs[j].sql_expr} = %s" for j in range(i)]
        op = "<" if effective_desc[i] else ">"
        eq_parts.append(f"{spec.sql_expr} {op} %s")
        clauses.append("(" + " AND ".join(eq_parts) + ")")
        params.extend(list(key_values[: i + 1]))
    return "(" + " OR ".join(clauses) + ")", params


async def run_bounded_sql_count(
    cur: Any,
    count_sql: str,
    count_params: Sequence[Any],
) -> Optional[int]:
    """Execute bounded COUNT(*) inside a SAVEPOINT so timeout returns None cleanly."""
    timeout_ms = int(getattr(app_config.settings, "PAGINATION_COUNT_STATEMENT_TIMEOUT_MS", 1500))
    try:
        await cur.execute("SAVEPOINT mcp_count_sp")
        if timeout_ms > 0:
            await cur.execute(f"SET LOCAL statement_timeout = {timeout_ms}")
        await cur.execute(count_sql, tuple(count_params))
        row = await cur.fetchone()
        if timeout_ms > 0:
            await cur.execute("RESET statement_timeout")
        await cur.execute("RELEASE SAVEPOINT mcp_count_sp")
        if row is None:
            return 0
        if isinstance(row, dict):
            val = row.get("total_count", row.get("count", next(iter(row.values()), 0)))
        else:
            val = row[0]
        return int(val) if val is not None else 0
    except Exception as exc:
        logger.warning("MCP bounded total_count failed safely: %s", type(exc).__name__)
        try:
            await cur.execute("ROLLBACK TO SAVEPOINT mcp_count_sp")
            await cur.execute("RELEASE SAVEPOINT mcp_count_sp")
        except Exception:
            pass
        return None


def paginated_envelope(
    *,
    items: list[dict[str, Any]],
    total_count: Optional[int],
    page_size: int,
    has_next: bool,
    has_previous: bool,
    next_cursor: Optional[str],
    previous_cursor: Optional[str],
    applied_filters: dict[str, Any],
    sort_order: str,
) -> dict[str, Any]:
    """Wrap paginated list data inside canonical MCP success_response."""
    return success_response(
        {
            "items": items,
            "total_count": total_count,
            "page_size": page_size,
            "returned_count": len(items),
            "has_next": has_next,
            "has_previous": has_previous,
            "next_cursor": next_cursor,
            "previous_cursor": previous_cursor,
            "applied_filters": applied_filters,
            "sort_order": sort_order,
        }
    )


async def execute_keyset_paginated_query(
    *,
    cur: Any,
    table_name: str,
    select_columns: str,
    where_sql: str,
    base_params: list[Any],
    resource: str,
    org_id: str,
    user_id: str,
    scope_hash: str,
    sort_order: str,
    sort_specs: list[SortColumnSpec],
    applied_filters: dict[str, Any],
    page_size: int,
    cursor: Optional[str] = None,
    legacy_offset: int = 0,
    include_total: bool = True,
    serializer: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Run keyset paginated SELECT, optional bounded COUNT, and cursor emission on an open cursor."""
    normalized_filters = canonicalize_filters(applied_filters)
    filter_hash = compute_filter_hash(normalized_filters)

    cursor_dir: Optional[str] = None
    cursor_keys: Optional[list[Any]] = None
    cursor_total: Optional[int] = None

    if cursor is not None and cursor.strip():
        try:
            cursor_dir, cursor_keys, cursor_total = decode_and_verify_cursor(
                cursor,
                expected_resource=resource,
                org_id=org_id,
                user_id=user_id,
                expected_scope_hash=scope_hash,
                expected_sort_order=sort_order,
                expected_filter_hash=filter_hash,
                specs=sort_specs,
            )
        except CursorValidationError as exc:
            return error_response(exc.code, exc.message)

    total_count: Optional[int] = None
    if include_total:
        if cursor_keys is not None and cursor_total is not None:
            total_count = cursor_total
        else:
            count_sql = f"SELECT COUNT(*) AS total_count FROM {table_name} WHERE {where_sql}"
            total_count = await run_bounded_sql_count(cur, count_sql, base_params)

    going_prev = cursor_dir == "prev"
    data_conditions = [where_sql]
    data_params = list(base_params)
    if cursor_keys is not None:
        ks_sql, ks_params = build_sql_keyset_clause(sort_specs, cursor_keys, reverse=going_prev)
        data_conditions.append(ks_sql)
        data_params.extend(ks_params)

    order_parts = []
    for spec in sort_specs:
        want_desc = not spec.descending if going_prev else spec.descending
        order_parts.append(f"{spec.sql_expr} {'DESC' if want_desc else 'ASC'}")
    order_sql = ", ".join(order_parts)

    data_where_sql = " AND ".join(data_conditions)
    use_legacy_offset = cursor_keys is None and legacy_offset > 0
    if use_legacy_offset:
        sql = (
            f"SELECT {select_columns} FROM {table_name} "
            f"WHERE {data_where_sql} ORDER BY {order_sql} LIMIT %s OFFSET %s"
        )
        data_params.extend([page_size + 1, legacy_offset])
    else:
        sql = (
            f"SELECT {select_columns} FROM {table_name} "
            f"WHERE {data_where_sql} ORDER BY {order_sql} LIMIT %s"
        )
        data_params.append(page_size + 1)

    await cur.execute(sql, tuple(data_params))
    fetched = await cur.fetchall()
    has_more_in_dir = len(fetched) > page_size
    page_rows = list(fetched[:page_size])
    if going_prev:
        page_rows.reverse()

    if not page_rows:
        return paginated_envelope(
            items=[],
            total_count=total_count,
            page_size=page_size,
            has_next=False,
            has_previous=False,
            next_cursor=None,
            previous_cursor=None,
            applied_filters=normalized_filters,
            sort_order=sort_order,
        )

    first_keys = [page_rows[0][s.row_key] for s in sort_specs]
    last_keys = [page_rows[-1][s.row_key] for s in sort_specs]

    if cursor_keys is None:
        has_previous = use_legacy_offset
        has_next = has_more_in_dir
    elif going_prev:
        has_previous = has_more_in_dir
        after_sql, after_params = build_sql_keyset_clause(sort_specs, last_keys, reverse=False)
        await cur.execute(
            f"SELECT 1 FROM {table_name} WHERE {where_sql} AND {after_sql} LIMIT 1",
            tuple(base_params + after_params),
        )
        has_next = (await cur.fetchone()) is not None
    else:
        has_next = has_more_in_dir
        before_sql, before_params = build_sql_keyset_clause(sort_specs, first_keys, reverse=True)
        await cur.execute(
            f"SELECT 1 FROM {table_name} WHERE {where_sql} AND {before_sql} LIMIT 1",
            tuple(base_params + before_params),
        )
        has_previous = (await cur.fetchone()) is not None

    next_cursor = (
        encode_cursor(
            resource=resource,
            org_id=org_id,
            user_id=user_id,
            scope_hash=scope_hash,
            direction="next",
            keys=last_keys,
            specs=sort_specs,
            sort_order=sort_order,
            filter_hash=filter_hash,
            total_count=total_count,
        )
        if has_next
        else None
    )
    previous_cursor = (
        encode_cursor(
            resource=resource,
            org_id=org_id,
            user_id=user_id,
            scope_hash=scope_hash,
            direction="prev",
            keys=first_keys,
            specs=sort_specs,
            sort_order=sort_order,
            filter_hash=filter_hash,
            total_count=total_count,
        )
        if has_previous
        else None
    )

    return paginated_envelope(
        items=[serializer(r) for r in page_rows],
        total_count=total_count,
        page_size=page_size,
        has_next=has_next,
        has_previous=has_previous,
        next_cursor=next_cursor,
        previous_cursor=previous_cursor,
        applied_filters=normalized_filters,
        sort_order=sort_order,
    )
