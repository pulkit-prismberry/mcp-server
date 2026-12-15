"""Shared PostgreSQL serialization and UUID validation helpers for repositories."""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Optional
import uuid

from utils.responses import error_response


def serialize_value(val: Any) -> Any:
    """Serialize UUID, datetime, Decimal, and nested collections for JSON tool envelopes."""
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, datetime):
        return val.isoformat()
    if isinstance(val, Decimal):
        return f"{val.quantize(Decimal('0.01'))}"
    if isinstance(val, list):
        return [serialize_row(item) if isinstance(item, dict) else serialize_value(item) for item in val]
    if isinstance(val, dict):
        return serialize_row(val)
    return val


def serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Serialize all values in a database row dictionary."""
    return {k: serialize_value(v) for k, v in row.items()}


def parse_uuid(value: Any, *, field_name: str) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    """Parse and normalize a required UUID argument, returning a VALIDATION_ERROR envelope if invalid."""
    raw = str(value).strip() if value is not None else ""
    if not raw:
        return None, error_response("VALIDATION_ERROR", f"{field_name} is required.")
    try:
        return str(uuid.UUID(raw)), None
    except ValueError:
        return None, error_response("VALIDATION_ERROR", f"Invalid UUID format for '{field_name}'.")


def parse_iso_datetime(
    value: Any,
    *,
    field_name: str,
) -> tuple[Optional[datetime], Optional[dict[str, Any]]]:
    """Parse an ISO-8601 datetime string into a UTC-aware datetime object."""
    raw = str(value).strip() if value is not None else ""
    if not raw:
        return None, error_response("VALIDATION_ERROR", f"{field_name} cannot be empty.")
    normalized = f"{raw[:-1]}+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None, error_response(
            "VALIDATION_ERROR",
            f"Invalid ISO-8601 datetime format for '{field_name}'.",
        )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt, None
