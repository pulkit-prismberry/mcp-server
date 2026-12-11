"""Fail-closed service authentication, zero-JWT v4.1 context propagation, and RBAC helpers."""
from collections.abc import Mapping
from contextvars import ContextVar
import hmac
import json
from typing import Any, Optional
import uuid

from config import settings
from data.mock_identities import IDENTITIES_BY_USER_ID

_REQUEST_VERIFIED_CTX: ContextVar[Optional[dict[str, Any]]] = ContextVar(
    "_REQUEST_VERIFIED_CTX",
    default=None,
)

_REQUEST_IDEMPOTENCY_KEY: ContextVar[Optional[str]] = ContextVar(
    "_REQUEST_IDEMPOTENCY_KEY",
    default=None,
)

UNTRUSTED_LLM_IDENTITY_FIELDS: frozenset[str] = frozenset(
    {
        "org_id",
        "user_id",
        "tenant_id",
        "user_context",
        "context",
        "caller_context",
        "session_token",
        "auth_token",
        "authorization",
        "internal_service_key",
        "x_internal_service_key",
        "permissions",
        "role",
        "authorized_kb_tiers",
    }
)


def strip_untrusted_identity_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of payload with any LLM-supplied tenant/user/auth fields removed."""
    return {k: v for k, v in payload.items() if k not in UNTRUSTED_LLM_IDENTITY_FIELDS}


def get_request_idempotency_key() -> Optional[str]:
    """Return the out-of-band idempotency key from MCP metadata/headers, if any."""
    return _REQUEST_IDEMPOTENCY_KEY.get()


# ---------------------------------------------------------------------------
# Canonical Permission Catalog & Permission Checks
# ---------------------------------------------------------------------------

CANONICAL_PERMISSIONS = {
    "ticket.read:own",
    "ticket.read:org",
    "ticket.write:own",
    "ticket.write:org",
    "ticket.status:update",
    "ticket.note:read",
    "ticket.note:write",
    "refund.issue",
    "refund.approve",
    "kb.read:public",
    "kb.read:internal_staff",
    "kb.read:admin_only",
    "role.manage",
    "*",
}


def has_permission(user_context: Optional[dict[str, Any]], required_permission: str) -> bool:
    """Check if the caller context holds the required canonical permission or wildcard '*'."""
    if not user_context:
        return False

    perms = user_context.get("permissions") or []
    if "*" in perms:
        return True
    if required_permission in perms:
        return True

    legacy_map = {
        "tickets:read": ["ticket.read:org", "ticket.read:own"],
        "tickets:update": ["ticket.status:update"],
        "notes:create": ["ticket.note:write"],
        "tickets:read_own": ["ticket.read:own"],
        "tickets:create": ["ticket.write:own"],
        "tickets:close_own": ["ticket.status:close_own"],
    }
    for perm in perms:
        if required_permission in legacy_map.get(perm, []):
            return True

    return False


def get_identity_by_uuid(user_id: str) -> Optional[dict[str, Any]]:
    """Look up deterministic local test identity profile by user UUID."""
    if not user_id:
        return None
    return IDENTITIES_BY_USER_ID.get(str(user_id).strip())


class AuthVerificationError(Exception):
    """Raised when internal service authentication or caller context validation fails."""

    def __init__(self, message: str, code: str = "UNAUTHORIZED"):
        super().__init__(message)
        self.code = code
        self.message = message


def _resolve_kb_tiers(permissions: list[str]) -> list[str]:
    """Compute authorized KB tiers from canonical permissions."""
    if "*" in permissions:
        return ["public", "internal_staff", "admin_only"]
    tiers: list[str] = []
    if "kb.read:public" in permissions:
        tiers.append("public")
    if "kb.read:internal_staff" in permissions:
        tiers.append("internal_staff")
    if "kb.read:admin_only" in permissions:
        tiers.append("admin_only")
    return tiers or ["public"]


def _normalize_optional_uuid(raw_value: Any, *, field_name: str) -> str:
    if raw_value is None or not str(raw_value).strip():
        raise AuthVerificationError(f"Caller context missing required UUID '{field_name}'.", code="UNAUTHORIZED")
    try:
        return str(uuid.UUID(str(raw_value).strip()))
    except ValueError as exc:
        raise AuthVerificationError(
            f"Caller context contains invalid UUID '{field_name}'.",
            code="UNAUTHORIZED",
        ) from exc


def _validate_verified_context(ctx: dict[str, Any]) -> dict[str, Any]:
    """Ensure verified context has consistent id/user_id, org_id, role and is active."""
    if not isinstance(ctx, dict):
        raise AuthVerificationError("Verified auth payload must be a JSON object.")

    if ctx.get("is_active") is False:
        raise AuthVerificationError("Account is disabled")

    raw_id = ctx.get("id")
    raw_user_id = ctx.get("user_id")
    if raw_id and raw_user_id and str(raw_id) != str(raw_user_id):
        raise AuthVerificationError("Verified user context has mismatched id and user_id claims.")

    user_id = raw_user_id or ctx.get("sub") or raw_id
    org_id = ctx.get("org_id")
    role = ctx.get("role")

    if not user_id or not org_id or not role:
        raise AuthVerificationError(
            "Verified user context is missing required claims (user_id, org_id, role)."
        )

    normalized = dict(ctx)
    normalized["id"] = str(user_id)
    normalized["user_id"] = str(user_id)
    normalized["org_id"] = str(org_id)
    normalized["role"] = str(role)
    normalized.setdefault("permissions", [])
    normalized.setdefault("authorized_kb_tiers", ["public"])
    normalized.setdefault("is_active", True)
    return normalized


def validate_propagated_user_context(raw_ctx: Any) -> dict[str, Any]:
    """Validate and normalize a pre-resolved v4.1 caller context after service authentication."""
    if not isinstance(raw_ctx, Mapping):
        raise AuthVerificationError("Propagated caller context must be a JSON object.", code="UNAUTHORIZED")

    raw_dict = dict(raw_ctx)
    if raw_dict.get("is_active") is False:
        raise AuthVerificationError("Account is disabled", code="UNAUTHORIZED")

    raw_id = raw_dict.get("id")
    raw_user_id = raw_dict.get("user_id")
    if raw_id and raw_user_id and str(raw_id) != str(raw_user_id):
        raise AuthVerificationError("Verified user context has mismatched id and user_id claims.", code="UNAUTHORIZED")

    user_uuid = _normalize_optional_uuid(raw_user_id or raw_dict.get("sub") or raw_id, field_name="user_id")
    org_uuid = _normalize_optional_uuid(raw_dict.get("org_id"), field_name="org_id")

    raw_cust = raw_dict.get("customer_id")
    customer_uuid: Optional[str] = None
    if raw_cust is not None and str(raw_cust).strip():
        customer_uuid = _normalize_optional_uuid(raw_cust, field_name="customer_id")

    role = raw_dict.get("role")
    if not isinstance(role, str) or not role.strip():
        raise AuthVerificationError("Verified user context is missing required claim 'role'.", code="UNAUTHORIZED")

    raw_perms = raw_dict.get("permissions")
    if not isinstance(raw_perms, (list, tuple)) or not all(isinstance(p, str) for p in raw_perms):
        raise AuthVerificationError("Caller context 'permissions' must be a list of strings.", code="UNAUTHORIZED")
    permissions = [p.strip() for p in raw_perms if p.strip()]

    raw_tiers = raw_dict.get("authorized_kb_tiers")
    if raw_tiers is None:
        tiers = _resolve_kb_tiers(permissions)
    elif isinstance(raw_tiers, (list, tuple)) and all(isinstance(t, str) for t in raw_tiers):
        tiers = [t.strip() for t in raw_tiers if t.strip()]
    else:
        raise AuthVerificationError(
            "Caller context 'authorized_kb_tiers' must be a list of strings.",
            code="UNAUTHORIZED",
        )

    return _validate_verified_context(
        {
            "id": user_uuid,
            "user_id": user_uuid,
            "email": raw_dict.get("email"),
            "full_name": raw_dict.get("full_name"),
            "org_id": org_uuid,
            "customer_id": customer_uuid,
            "role": role.strip(),
            "permissions": permissions,
            "authorized_kb_tiers": tiers,
            "is_active": True,
        }
    )


def verify_internal_service_key(provided_key: Optional[str]) -> None:
    """Enforce fail-closed internal service authentication before accepting any propagated context."""
    raw_allow = getattr(settings, "ALLOW_META_CONTEXT", True)
    allow_meta = raw_allow if isinstance(raw_allow, bool) else True
    if not allow_meta:
        raise AuthVerificationError("Out-of-band caller context propagation is disabled.", code="UNAUTHORIZED")

    raw_expected = getattr(settings, "INTERNAL_SERVICE_KEY", "")
    expected_key = raw_expected.strip() if isinstance(raw_expected, str) else ""
    if not expected_key:
        raise AuthVerificationError(
            "Internal service authentication key is not configured.",
            code="UNAUTHORIZED",
        )

    provided = provided_key.strip() if isinstance(provided_key, str) else ""
    if not provided:
        raise AuthVerificationError("Missing internal service key.", code="UNAUTHORIZED")

    if not hmac.compare_digest(expected_key.encode("utf-8"), provided.encode("utf-8")):
        raise AuthVerificationError("Invalid internal service key.", code="FORBIDDEN")


def resolve_verified_user_context(
    user_context: Optional[Any] = None,
    *,
    propagated_context: Optional[Any] = None,
    internal_service_key: Optional[str] = None,
) -> dict[str, Any]:
    """Resolve v4.1 caller context fail-closed: verify internal service key first, then user context."""
    cached_ctx = _REQUEST_VERIFIED_CTX.get()
    if cached_ctx is not None:
        return cached_ctx

    verify_internal_service_key(internal_service_key)

    candidate = propagated_context if propagated_context is not None else user_context
    if candidate is None:
        raise AuthVerificationError(
            "Verified propagated user context (X-User-Context or _meta.context) is required.",
            code="UNAUTHORIZED",
        )

    return validate_propagated_user_context(candidate)


async def resolve_verified_user_context_async(
    user_context: Optional[Any] = None,
    *,
    propagated_context: Optional[Any] = None,
    internal_service_key: Optional[str] = None,
) -> dict[str, Any]:
    """Async resolution of v4.1 caller context after fail-closed service authentication."""
    return resolve_verified_user_context(
        user_context=user_context,
        propagated_context=propagated_context,
        internal_service_key=internal_service_key,
    )


def _extract_meta_and_headers(ctx: Optional[Any]) -> tuple[Optional[Any], Optional[Any]]:
    """Unwrap FastMCP request_context.meta and HTTP request.headers without touching env vars."""
    if ctx is None:
        return None, None

    try:
        req_ctx = getattr(ctx, "request_context", None)
    except Exception:
        req_ctx = None

    if req_ctx is None:
        if hasattr(ctx, "meta") or hasattr(ctx, "request"):
            req_ctx = ctx
        elif isinstance(ctx, dict):
            req_ctx = ctx.get("request_context") or ctx

    if req_ctx is None:
        return None, None

    meta = req_ctx.get("meta") if isinstance(req_ctx, dict) else getattr(req_ctx, "meta", None)
    http_req = req_ctx.get("request") if isinstance(req_ctx, dict) else getattr(req_ctx, "request", None)
    headers = None
    if http_req is not None:
        headers = http_req.get("headers") if isinstance(http_req, dict) else getattr(http_req, "headers", None)
    return meta, headers


def _lookup_container_value(container: Any, keys: tuple[str, ...]) -> Any:
    """Read the first non-None value matching keys from a Mapping, object, or Pydantic model_extra."""
    if container is None:
        return None
    for key in keys:
        val = container.get(key) if (isinstance(container, Mapping) or hasattr(container, "get")) else getattr(container, key, None)
        if val is not None:
            return val
    extra = getattr(container, "model_extra", None)
    if isinstance(extra, Mapping):
        for key in keys:
            val = extra.get(key)
            if val is not None:
                return val
    return None


def extract_context_from_mcp_context(ctx: Optional[Any]) -> Optional[dict[str, Any]]:
    """Extract pre-resolved v4.1 caller context dict from HTTP X-User-Context header or MCP _meta."""
    meta, headers = _extract_meta_and_headers(ctx)
    raw = None
    # Over HTTP transports, HTTP header takes precedence over JSON-RPC metadata
    if headers is not None:
        raw = _lookup_container_value(headers, ("x-user-context", "X-User-Context"))
    if raw is None and meta is not None:
        raw = _lookup_container_value(meta, ("context", "caller_context"))

    if raw is None:
        return None
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AuthVerificationError("Caller context payload is not valid JSON.", code="UNAUTHORIZED") from exc
        if not isinstance(parsed, Mapping):
            raise AuthVerificationError("Caller context payload must decode to a JSON object.", code="UNAUTHORIZED")
        return dict(parsed)

    raise AuthVerificationError("Propagated caller context has unsupported type.", code="UNAUTHORIZED")


def _extract_string_from_mcp_context(
    ctx: Optional[Any],
    *,
    meta_keys: tuple[str, ...],
    header_keys: tuple[str, ...],
) -> Optional[str]:
    """Extract the first non-empty string value from HTTP headers or MCP Context _meta."""
    meta, headers = _extract_meta_and_headers(ctx)
    if headers is not None:
        val = _lookup_container_value(headers, header_keys)
        if isinstance(val, str) and val.strip():
            return val.strip()
    if meta is not None:
        val = _lookup_container_value(meta, meta_keys)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def extract_internal_service_key_from_mcp_context(ctx: Optional[Any]) -> Optional[str]:
    """Extract internal service key strictly from HTTP header on HTTP requests, or _meta on STDIO.

    When an HTTP request context is present (`headers is not None`), `_meta` cannot override or
    bypass missing/invalid `X-Internal-Service-Key` HTTP headers.
    """
    meta, headers = _extract_meta_and_headers(ctx)
    if headers is not None:
        val = _lookup_container_value(headers, ("x-internal-service-key", "X-Internal-Service-Key"))
        return val.strip() if isinstance(val, str) and val.strip() else None

    if meta is not None:
        val = _lookup_container_value(
            meta,
            ("internal_service_key", "x_internal_service_key", "x-internal-service-key", "X-Internal-Service-Key"),
        )
        return val.strip() if isinstance(val, str) and val.strip() else None
    return None


def extract_idempotency_key_from_mcp_context(ctx: Optional[Any]) -> Optional[str]:
    """Extract optional operation idempotency key from HTTP headers or MCP Context _meta."""
    return _extract_string_from_mcp_context(
        ctx,
        meta_keys=("idempotency_key", "x-idempotency-key", "X-Idempotency-Key"),
        header_keys=("idempotency-key", "Idempotency-Key", "x-idempotency-key", "X-Idempotency-Key"),
    )


def make_auth_context(
    *,
    context: Optional[dict[str, Any]] = None,
    internal_service_key: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    meta: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
) -> Any:
    """Create a mock Context object for unit tests with v4.1 service-key + context propagation."""
    from types import SimpleNamespace

    auth_meta = dict(meta) if meta else {}
    if context is not None and "context" not in auth_meta:
        auth_meta["context"] = dict(context)
    if internal_service_key is not None and "internal_service_key" not in auth_meta:
        auth_meta["internal_service_key"] = internal_service_key
    if idempotency_key is not None and "idempotency_key" not in auth_meta:
        auth_meta["idempotency_key"] = idempotency_key

    http_req = SimpleNamespace(headers=dict(headers)) if headers is not None else None
    return SimpleNamespace(
        request_context=SimpleNamespace(
            meta=auth_meta,
            request=http_req,
        )
    )
