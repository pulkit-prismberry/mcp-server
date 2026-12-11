"""Tool-level RBAC & prompt-injection hardening middleware enforcing Contract v4.1 prior to DB execution."""
from functools import wraps
import inspect
import logging
from typing import Any, Callable, Optional

from utils.auth import (
    _REQUEST_BEARER_TOKEN,
    _REQUEST_IDEMPOTENCY_KEY,
    _REQUEST_VERIFIED_CTX,
    UNTRUSTED_LLM_IDENTITY_FIELDS,
    AuthVerificationError,
    extract_context_from_mcp_context,
    extract_idempotency_key_from_mcp_context,
    extract_internal_service_key_from_mcp_context,
    extract_token_from_mcp_context,
    has_permission,
    normalize_bearer_token,
    resolve_verified_user_context,
    resolve_verified_user_context_async,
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
        """Serialize into the Contract v3.0 error envelope."""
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


def _prepare_request(
    func_name: str,
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Optional[Any], Optional[str], Optional[str], Optional[str]]:
    """Strip LLM-injected identity kwargs and extract out-of-band auth inputs from Context."""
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
    arguments = bound.arguments

    ctx = arguments.get("ctx")
    propagated_context = extract_context_from_mcp_context(ctx)
    effective_token = extract_token_from_mcp_context(ctx)
    service_key = extract_internal_service_key_from_mcp_context(ctx)
    idempotency_key = extract_idempotency_key_from_mcp_context(ctx)

    # Caller-supplied kwargs are never trusted; auth comes strictly from out-of-band Context metadata/headers
    return propagated_context, effective_token, service_key, idempotency_key


def _resolve_forward_token(verified_ctx: dict[str, Any], effective_token: Optional[str]) -> Optional[str]:
    """Return normalized incoming Bearer token if present (never mint synthetic JWTs in v4.1 direct-DB mode)."""
    _ = verified_ctx
    return normalize_bearer_token(effective_token)


def require_permissions(
    *required_permissions: str,
    require_all: bool = False,
    message: Optional[str] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing authentication and canonical permissions before tool & DB execution.

    Supports both async and sync tools while preserving function signatures via `functools.wraps`
    so FastMCP schema generation and `Context` injection continue to work seamlessly.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(func)

        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    propagated_context, effective_token, service_key, idempotency_key = _prepare_request(
                        func.__name__, sig, args, kwargs
                    )
                    verified_ctx = await resolve_verified_user_context_async(
                        session_token=effective_token,
                        propagated_context=propagated_context,
                        internal_service_key=service_key,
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

                forward_token = _resolve_forward_token(verified_ctx, effective_token)
                ctx_reset = _REQUEST_VERIFIED_CTX.set(verified_ctx)
                tok_reset = _REQUEST_BEARER_TOKEN.set(forward_token)
                idemp_reset = _REQUEST_IDEMPOTENCY_KEY.set(idempotency_key)
                try:
                    return await func(*args, **kwargs)
                finally:
                    _REQUEST_IDEMPOTENCY_KEY.reset(idemp_reset)
                    _REQUEST_BEARER_TOKEN.reset(tok_reset)
                    _REQUEST_VERIFIED_CTX.reset(ctx_reset)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                propagated_context, effective_token, service_key, idempotency_key = _prepare_request(
                    func.__name__, sig, args, kwargs
                )
                verified_ctx = resolve_verified_user_context(
                    session_token=effective_token,
                    propagated_context=propagated_context,
                    internal_service_key=service_key,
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

            forward_token = _resolve_forward_token(verified_ctx, effective_token)
            ctx_reset = _REQUEST_VERIFIED_CTX.set(verified_ctx)
            tok_reset = _REQUEST_BEARER_TOKEN.set(forward_token)
            idemp_reset = _REQUEST_IDEMPOTENCY_KEY.set(idempotency_key)
            try:
                return func(*args, **kwargs)
            finally:
                _REQUEST_IDEMPOTENCY_KEY.reset(idemp_reset)
                _REQUEST_BEARER_TOKEN.reset(tok_reset)
                _REQUEST_VERIFIED_CTX.reset(ctx_reset)

        return sync_wrapper

    return decorator
