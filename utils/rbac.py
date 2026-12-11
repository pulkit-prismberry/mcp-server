"""Tool-level fail-closed service auth & RBAC hardening middleware enforcing Contract v4.1."""
from functools import wraps
import inspect
import logging
from typing import Any, Callable, Optional

from utils.auth import (
    _REQUEST_IDEMPOTENCY_KEY,
    _REQUEST_VERIFIED_CTX,
    UNTRUSTED_LLM_IDENTITY_FIELDS,
    AuthVerificationError,
    extract_context_from_mcp_context,
    extract_idempotency_key_from_mcp_context,
    extract_internal_service_key_from_mcp_context,
    has_permission,
    resolve_verified_user_context_async,
    verify_internal_service_key,
)
from utils.responses import error_response

logger = logging.getLogger(__name__)


class PermissionDeniedError(Exception):
    """Structured exception raised when an authenticated caller lacks required permissions."""

    def __init__(
        self,
        message: str,
        required_permissions: tuple[str, ...],
        tool_name: str,
        role: Optional[str] = None,
        caller_permissions: Optional[list[str]] = None,
    ):
        super().__init__(message)
        self.code = "FORBIDDEN"
        self.message = message
        self.details = {
            "error_type": "PermissionDenied",
            "tool": tool_name,
            "required_permissions": list(required_permissions),
            "caller_permissions": list(caller_permissions or []),
            "role": role,
        }

    def to_response(self) -> dict[str, Any]:
        """Serialize into the Contract v4.1 error envelope."""
        return error_response(self.code, self.message, details=self.details)


def enforce_permissions(
    verified_ctx: dict[str, Any],
    *required_permissions: str,
    tool_name: str,
    require_all: bool = False,
    message: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Verify caller holds required canonical permissions; return structured PermissionDenied envelope if not."""
    if not required_permissions:
        return None

    matcher = all if require_all else any
    if matcher(has_permission(verified_ctx, perm) for perm in required_permissions):
        return None

    role = verified_ctx.get("role")
    caller_perms = list(verified_ctx.get("permissions") or [])
    err_msg = message or (
        f"Permission denied for '{tool_name}'. "
        f"Requires {'all' if require_all else 'one'} of: {', '.join(required_permissions)}."
    )
    logger.warning(
        "RBAC PermissionDenied on '%s' for role='%s' (required=%s).",
        tool_name,
        role,
        list(required_permissions),
    )
    return PermissionDeniedError(
        message=err_msg,
        required_permissions=required_permissions,
        tool_name=tool_name,
        role=role,
        caller_permissions=caller_perms,
    ).to_response()


async def _prepare_verified_request(
    func_name: str,
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[dict[str, Any], Optional[str]]:
    """Strip LLM identity kwargs, verify internal service key FIRST, then validate user context."""
    stripped_keys = [k for k in UNTRUSTED_LLM_IDENTITY_FIELDS if k in kwargs]
    if stripped_keys:
        logger.warning(
            "Prompt-injection hardening: stripped untrusted identity argument(s) %s from tool '%s'.",
            stripped_keys,
            func_name,
        )
        for key in stripped_keys:
            kwargs.pop(key, None)

    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    ctx = bound.arguments.get("ctx")

    # 1. Authenticate internal service FIRST (fail-closed) before parsing/validating user context
    service_key = extract_internal_service_key_from_mcp_context(ctx)
    verify_internal_service_key(service_key)

    # 2. Only after service authentication succeeds, extract and validate propagated user context
    propagated_context = extract_context_from_mcp_context(ctx)
    verified_ctx = await resolve_verified_user_context_async(
        propagated_context=propagated_context,
        internal_service_key=service_key,
    )
    idempotency_key = extract_idempotency_key_from_mcp_context(ctx)
    return verified_ctx, idempotency_key


def require_permissions(
    *required_permissions: str,
    require_all: bool = False,
    message: Optional[str] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing service auth + canonical permissions before tool execution."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(func)

        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    verified_ctx, idempotency_key = await _prepare_verified_request(
                        func.__name__, sig, args, kwargs
                    )
                except AuthVerificationError as exc:
                    return error_response(exc.code, exc.message)

                denied = enforce_permissions(
                    verified_ctx,
                    *required_permissions,
                    tool_name=func.__name__,
                    require_all=require_all,
                    message=message,
                )
                if denied is not None:
                    return denied

                ctx_reset = _REQUEST_VERIFIED_CTX.set(verified_ctx)
                idemp_reset = _REQUEST_IDEMPOTENCY_KEY.set(idempotency_key)
                try:
                    return await func(*args, **kwargs)
                finally:
                    _REQUEST_IDEMPOTENCY_KEY.reset(idemp_reset)
                    _REQUEST_VERIFIED_CTX.reset(ctx_reset)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            raise TypeError(f"Tool '{func.__name__}' decorated with @require_permissions must be async.")

        return sync_wrapper

    return decorator
