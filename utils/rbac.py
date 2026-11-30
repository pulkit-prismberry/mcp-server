"""Tool-level RBAC & prompt-injection hardening middleware enforcing Contract v3.0 prior to Backend calls."""
from functools import wraps
import inspect
import logging
from typing import Any, Callable, Optional

from utils.auth import (
    _REQUEST_BEARER_TOKEN,
    _REQUEST_VERIFIED_CTX,
    UNTRUSTED_LLM_IDENTITY_FIELDS,
    AuthVerificationError,
    extract_token_from_mcp_context,
    generate_jwt,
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
    ):
        super().__init__(message)
        self.code = "FORBIDDEN"
        self.message = message
        self.details = {
            "error_type": "PermissionDenied",
            "tool": tool_name,
            "required_permissions": list(required_permissions),
            "role": role,
        }

    def to_response(self) -> dict[str, Any]:
        """Serialize into the Contract v3.0 error envelope."""
        return error_response(self.code, self.message, details=self.details)


def _prepare_request(
    func_name: str,
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Optional[Any], Optional[str]]:
    """Strip LLM-injected identity kwargs and extract verified auth inputs."""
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

    session_token = arguments.get("session_token")
    ctx = arguments.get("ctx")
    effective_token = session_token or extract_token_from_mcp_context(ctx)

    # Ignore any LLM-supplied user_context when a verified session token is present.
    user_context = None if effective_token else arguments.get("user_context")
    if effective_token and arguments.get("user_context") is not None:
        logger.warning(
            "Prompt-injection hardening: ignored untrusted 'user_context' because a verified session token is present in '%s'.",
            func_name,
        )
        if "user_context" in kwargs:
            kwargs["user_context"] = None

    return user_context, effective_token


def _resolve_forward_token(verified_ctx: dict[str, Any], effective_token: Optional[str]) -> Optional[str]:
    """Return raw bearer token to forward to Backend, or mint a test JWT in offline local mode."""
    normalized = normalize_bearer_token(effective_token)
    if normalized:
        return normalized
    if verified_ctx.get("user_id"):
        return generate_jwt(verified_ctx, lean=True)
    return None


def require_permissions(
    *required_permissions: str,
    message: Optional[str] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing authentication and canonical permissions before tool & Backend execution.

    Supports both async and sync tools while preserving function signatures via `functools.wraps`
    so FastMCP schema generation and `Context` injection continue to work seamlessly.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(func)

        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user_context, effective_token = _prepare_request(func.__name__, sig, args, kwargs)

                try:
                    verified_ctx = await resolve_verified_user_context_async(
                        user_context=user_context,
                        session_token=effective_token,
                    )
                except AuthVerificationError as exc:
                    return error_response(exc.code, exc.message)

                if required_permissions and not any(
                    has_permission(verified_ctx, perm) for perm in required_permissions
                ):
                    err_msg = message or (
                        f"Permission denied for '{func.__name__}'. "
                        f"Requires one of: {', '.join(required_permissions)}."
                    )
                    return PermissionDeniedError(
                        message=err_msg,
                        required_permissions=required_permissions,
                        tool_name=func.__name__,
                        role=verified_ctx.get("role"),
                    ).to_response()

                forward_token = _resolve_forward_token(verified_ctx, effective_token)
                ctx_reset = _REQUEST_VERIFIED_CTX.set(verified_ctx)
                tok_reset = _REQUEST_BEARER_TOKEN.set(forward_token)
                try:
                    return await func(*args, **kwargs)
                finally:
                    _REQUEST_BEARER_TOKEN.reset(tok_reset)
                    _REQUEST_VERIFIED_CTX.reset(ctx_reset)

            return async_wrapper

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user_context, effective_token = _prepare_request(func.__name__, sig, args, kwargs)

            try:
                verified_ctx = resolve_verified_user_context(
                    user_context=user_context,
                    session_token=effective_token,
                )
            except AuthVerificationError as exc:
                return error_response(exc.code, exc.message)

            if required_permissions and not any(
                has_permission(verified_ctx, perm) for perm in required_permissions
            ):
                err_msg = message or (
                    f"Permission denied for '{func.__name__}'. "
                    f"Requires one of: {', '.join(required_permissions)}."
                )
                return PermissionDeniedError(
                    message=err_msg,
                    required_permissions=required_permissions,
                    tool_name=func.__name__,
                    role=verified_ctx.get("role"),
                ).to_response()

            forward_token = _resolve_forward_token(verified_ctx, effective_token)
            ctx_reset = _REQUEST_VERIFIED_CTX.set(verified_ctx)
            tok_reset = _REQUEST_BEARER_TOKEN.set(forward_token)
            try:
                return func(*args, **kwargs)
            finally:
                _REQUEST_BEARER_TOKEN.reset(tok_reset)
                _REQUEST_VERIFIED_CTX.reset(ctx_reset)

        return sync_wrapper

    return decorator
