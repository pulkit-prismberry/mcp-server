"""Shared caller resolution and authorization helpers for service layer classes."""
from __future__ import annotations

from typing import Any, Optional

from utils.auth import AuthVerificationError, resolve_verified_user_context_async
from utils.responses import error_response


async def resolve_caller(
    user_context: Optional[Any],
    internal_service_key: Optional[str] = None,
) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """Resolve and verify internal service auth + propagated caller context."""
    try:
        ctx = await resolve_verified_user_context_async(
            user_context=user_context,
            internal_service_key=internal_service_key,
        )
    except AuthVerificationError as exc:
        return None, error_response(exc.code, exc.message)

    return ctx, None
