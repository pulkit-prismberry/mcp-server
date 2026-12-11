"""Authentication utilities, deterministic test identities, and zero-trust context/token helpers (Contract v4.1)."""
from collections.abc import Mapping
from contextvars import ContextVar
import asyncio
import hashlib
import hmac
import json
import os
import time
from typing import Any, Optional
import uuid
import jwt
import psycopg
from psycopg.rows import dict_row

from config import settings
from data.mock_identities import BOB_CONTEXT, IDENTITIES, IDENTITIES_BY_USER_ID
from db.connection import DatabaseManager, DatabaseUnavailableError, build_conninfo

_REQUEST_VERIFIED_CTX: ContextVar[Optional[dict[str, Any]]] = ContextVar(
    "_REQUEST_VERIFIED_CTX",
    default=None,
)

_REQUEST_BEARER_TOKEN: ContextVar[Optional[str]] = ContextVar(
    "_REQUEST_BEARER_TOKEN",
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
    }
)


def strip_untrusted_identity_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of payload with any LLM-supplied tenant/user identity fields removed."""
    return {k: v for k, v in payload.items() if k not in UNTRUSTED_LLM_IDENTITY_FIELDS}


def get_request_bearer_token() -> Optional[str]:
    """Return the verified bearer token for the current tool execution context."""
    return _REQUEST_BEARER_TOKEN.get()


def get_request_idempotency_key() -> Optional[str]:
    """Return the out-of-band idempotency key from MCP metadata/headers, if any."""
    return _REQUEST_IDEMPOTENCY_KEY.get()


def normalize_bearer_token(token: Optional[str]) -> Optional[str]:
    """Strip optional 'Bearer ' prefix and whitespace from a token string."""
    if not token or not isinstance(token, str):
        return None
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    return raw or None


# ---------------------------------------------------------------------------
# Section 4: Canonical Permission Catalog & Authorization (Contract v3.0)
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
    "kb.read:public",
    "kb.read:internal_staff",
    "kb.read:admin_only",
    "role.manage",
    "*",
}


def has_permission(user_context: Optional[dict[str, Any]], required_permission: str) -> bool:
    """Check if the user has the required permission or administrative wildcard '*' (Contract v3.0 Section 4.A).
    
    Code authorization checks permissions, never role names directly.
    """
    if not user_context:
        return False

    perms = user_context.get("permissions") or []
    if "*" in perms:
        return True
    if required_permission in perms:
        return True

    # Legacy permission alias mapping (still permission-based, never role-name-based)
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
    """Look up authoritative user identity profile strictly by user UUID."""
    if not user_id:
        return None
    return IDENTITIES_BY_USER_ID.get(str(user_id).strip())


AUTH_ME_PATH = "/api/v1/auth/me"
ROLES_BASE_PATH = "/api/v1/roles"
USER_CACHE_KEY_PREFIX = "cache:user"
_LIVE_USER_CACHE: dict[str, dict[str, Any]] = {}


def get_user_cache_key(user_id: str) -> str:
    """Return canonical Redis cache key for resolved user context (Contract v3.1 Section 2.C)."""
    return f"{USER_CACHE_KEY_PREFIX}:{str(user_id).strip()}"


def invalidate_live_user_cache(user_id: str) -> bool:
    """Immediately delete `cache:user:{user_id}` from local user cache on role/permission edits."""
    if not user_id:
        return False
    return _LIVE_USER_CACHE.pop(get_user_cache_key(user_id), None) is not None


def get_live_user_context(user_id: str) -> Optional[dict[str, Any]]:
    """Dynamically resolve live user context using `cache:user:{user_id}` cache-aside for offline tests."""
    if not user_id:
        return None
    cache_key = get_user_cache_key(user_id)
    cached = _LIVE_USER_CACHE.get(cache_key)
    if cached is not None:
        return dict(cached)
    identity = get_identity_by_uuid(user_id)
    if identity is not None:
        snapshot = dict(identity)
        resolved_id = snapshot.get("user_id") or snapshot.get("id")
        snapshot["id"] = str(resolved_id) if resolved_id else None
        snapshot["user_id"] = str(resolved_id) if resolved_id else None
        _LIVE_USER_CACHE[cache_key] = snapshot
        return dict(snapshot)
    return None


def update_live_user_role(
    user_id: str,
    new_role: str,
    new_permissions: Optional[list[str]] = None,
) -> None:
    """Update role/permissions (simulating `/api/v1/roles`) and immediately delete `cache:user:{user_id}`."""
    uid = str(user_id).strip()
    if uid in IDENTITIES_BY_USER_ID:
        IDENTITIES_BY_USER_ID[uid]["role"] = new_role
        if new_permissions is not None:
            IDENTITIES_BY_USER_ID[uid]["permissions"] = new_permissions
    invalidate_live_user_cache(uid)


# JWT Configuration (loaded from config.settings / .env)
JWT_SECRET_KEY = settings.JWT_SECRET_KEY
JWT_ALGORITHM = settings.JWT_ALGORITHM
JWT_ISSUER = settings.JWT_ISSUER
JWT_AUDIENCE = settings.JWT_AUDIENCE

# In-memory single-use approval token tracking (Contract Section 6.6)
CONSUMED_APPROVAL_TOKENS: set[str] = set()


def generate_jwt(user_context: dict[str, Any], exp_seconds: int = 3600, lean: bool = True) -> str:
    """Generate a compliant Lean JWT bearer token (Contract v3.0 Section 2.B).

    The lean token carries only verified identity (user_id), leaving role, org_id,
    and permissions to be dynamically resolved per request from the live database.
    """
    now = int(time.time())
    user_id = user_context.get("user_id") or user_context.get("sub") or user_context.get("id")
    if lean:
        payload = {
            "sub": str(user_id),
            "user_id": str(user_id),
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "exp": now + exp_seconds,
        }
    else:
        payload = {
            "sub": str(user_id),
            "user_id": str(user_id),
            "customer_id": user_context.get("customer_id"),
            "email": user_context.get("email"),
            "full_name": user_context.get("full_name"),
            "org_id": user_context.get("org_id"),
            "role": user_context.get("role"),
            "permissions": user_context.get("permissions", []),
            "authorized_kb_tiers": user_context.get("authorized_kb_tiers", ["public"]),
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "exp": now + exp_seconds,
        }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_raw_jwt_claims(token: str) -> dict[str, Any]:
    """Decode raw token claims with strictly pinned HS256 algorithm without DB enrichment."""
    return jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=["HS256"],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
    )


def verify_jwt(token: str) -> dict[str, Any]:
    """Statelessly verify bearer token with strictly pinned HS256 algorithm and dynamically resolve context (Section 2.B & 2.D)."""
    payload = decode_raw_jwt_claims(token)
    user_id = payload.get("user_id") or payload.get("sub")

    # Dynamic Live Resolution (Section 2.B & 2.C)
    live_ctx = get_live_user_context(str(user_id))
    if live_ctx:
        return {
            "id": str(user_id),
            "user_id": str(user_id),
            "customer_id": live_ctx.get("customer_id"),
            "org_id": live_ctx.get("org_id"),
            "role": live_ctx.get("role"),
            "permissions": live_ctx.get("permissions", []),
            "authorized_kb_tiers": live_ctx.get("authorized_kb_tiers", ["public"]),
            "full_name": live_ctx.get("full_name"),
            "email": live_ctx.get("email"),
            "is_active": live_ctx.get("is_active", True),
        }

    # Fallback to token claims if present (for backward compatibility)
    return {
        "id": str(user_id),
        "user_id": str(user_id),
        "customer_id": payload.get("customer_id"),
        "org_id": payload.get("org_id"),
        "role": payload.get("role"),
        "permissions": payload.get("permissions", []),
        "authorized_kb_tiers": payload.get("authorized_kb_tiers", ["public"]),
        "full_name": payload.get("full_name"),
        "email": payload.get("email"),
        "is_active": payload.get("is_active", True),
    }


def resolve_auth_me(user_context_or_id: Any) -> tuple[int, dict[str, Any]]:
    """User Context Resolution (`GET /api/v1/auth/me`) as defined in Contract v3.1 Section 2.C.

    Returns tuple (status_code, response_dict) including both `id` and `user_id`.
    If user is disabled (is_active=False), returns 401 UNAUTHORIZED.
    """
    try:
        ctx = normalize_user_context(user_context_or_id)
    except AuthVerificationError as exc:
        return 401, {
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": None,
            }
        }

    if not ctx.get("is_active", True):
        return 401, {
            "error": {
                "code": "UNAUTHORIZED",
                "message": "Account is disabled",
                "details": None,
            }
        }

    return 200, {
        "id": ctx["user_id"],
        "user_id": ctx["user_id"],
        "email": ctx.get("email"),
        "full_name": ctx.get("full_name", ctx.get("email", "").split("@")[0].capitalize()),
        "org_id": ctx["org_id"],
        "customer_id": ctx.get("customer_id"),
        "role": ctx.get("role"),
        "permissions": ctx.get("permissions", []),
        "authorized_kb_tiers": ctx.get("authorized_kb_tiers", ["public"]),
    }


# ---------------------------------------------------------------------------
# MCP-2.1: Session Token Verification via /verify-token & Local Lean JWT
# ---------------------------------------------------------------------------

class AuthVerificationError(Exception):
    """Raised when a session token fails /verify-token or JWT verification."""

    def __init__(self, message: str, code: str = "UNAUTHORIZED"):
        super().__init__(message)
        self.code = code
        self.message = message


def _validate_verified_context(ctx: dict[str, Any]) -> dict[str, Any]:
    """Ensure verified context has consistent id/user_id, org_id, role and is active."""
    if not isinstance(ctx, dict):
        raise AuthVerificationError("Verified auth payload must be a JSON object.")

    if ctx.get("is_active") is False:
        raise AuthVerificationError("Account is disabled")

    raw_id = ctx.get("id")
    raw_user_id = ctx.get("user_id")
    if raw_id and raw_user_id and str(raw_id) != str(raw_user_id):
        raise AuthVerificationError(
            "Verified user context has mismatched id and user_id claims."
        )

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


def _is_database_auth_mode(mode: Optional[str] = None) -> bool:
    """Return True when auth should resolve Lean JWTs directly from PostgreSQL."""
    resolved = (mode or settings.VERIFY_TOKEN_MODE or "auto").strip().lower()
    if resolved in ("database", "db", "remote"):
        return True
    if resolved == "local":
        return False
    return DatabaseManager.is_configured()


def _decode_lean_jwt_user_id(raw_token: str) -> str:
    """Decode pinned HS256 JWT and extract validated UUID user_id claim."""
    try:
        payload = decode_raw_jwt_claims(raw_token)
    except jwt.ExpiredSignatureError as exc:
        raise AuthVerificationError("Session token has expired.", code="UNAUTHORIZED") from exc
    except Exception as exc:
        raise AuthVerificationError(f"Invalid session token: {exc}", code="UNAUTHORIZED") from exc

    raw_uid = payload.get("user_id") or payload.get("sub")
    if not raw_uid:
        raise AuthVerificationError("Token missing user identity claim.", code="UNAUTHORIZED")
    try:
        return str(uuid.UUID(str(raw_uid)))
    except ValueError as exc:
        raise AuthVerificationError("Token contains malformed user identifier.", code="UNAUTHORIZED") from exc


async def verify_token_via_database_async(token: str) -> dict[str, Any]:
    """Resolve and verify caller context directly from PostgreSQL (users/roles/permissions/customers)."""
    raw_token = normalize_bearer_token(token)
    if not raw_token:
        raise AuthVerificationError("Missing session token.")

    user_uuid = _decode_lean_jwt_user_id(raw_token)

    try:
        async with DatabaseManager.session() as cur:
            # Phase 1: Look up account identity & org_id (users table has no RLS)
            await cur.execute(
                """
                SELECT id, org_id, role_id, email, full_name, is_active
                FROM users
                WHERE id = %s
                """,
                (user_uuid,),
            )
            user_row = await cur.fetchone()
            if not user_row:
                raise AuthVerificationError("User account not found", code="UNAUTHORIZED")
            if not user_row.get("is_active", False):
                raise AuthVerificationError("Account is disabled", code="UNAUTHORIZED")

            org_id = str(user_row["org_id"])
            role_id = str(user_row["role_id"])

            # Phase 2: Set transaction-local RLS context before reading roles/role_permissions/customers
            await cur.execute(
                "SELECT set_config('app.current_org_id', %s, true)",
                (org_id,),
            )

            await cur.execute("SELECT id, name FROM roles WHERE id = %s", (role_id,))
            role_row = await cur.fetchone()
            if not role_row:
                raise AuthVerificationError("User has no role assigned", code="UNAUTHORIZED")

            await cur.execute(
                """
                SELECT p.slug
                FROM role_permissions rp
                JOIN permissions p ON p.id = rp.permission_id
                WHERE rp.role_id = %s
                """,
                (role_id,),
            )
            perm_rows = await cur.fetchall()
            permissions = [str(r["slug"]) for r in perm_rows]

            await cur.execute(
                "SELECT id FROM customers WHERE user_id = %s AND org_id = %s LIMIT 1",
                (user_uuid, org_id),
            )
            cust_row = await cur.fetchone()
            customer_id = str(cust_row["id"]) if cust_row else None
    except AuthVerificationError:
        raise
    except DatabaseUnavailableError as exc:
        raise AuthVerificationError(exc.message, code="SERVICE_UNAVAILABLE") from exc

    return _validate_verified_context(
        {
            "id": user_uuid,
            "user_id": user_uuid,
            "email": user_row.get("email"),
            "full_name": user_row.get("full_name"),
            "org_id": org_id,
            "customer_id": customer_id,
            "role": role_row["name"],
            "permissions": permissions,
            "authorized_kb_tiers": _resolve_kb_tiers(permissions),
            "is_active": True,
        }
    )


def verify_token_via_database(token: str) -> dict[str, Any]:
    """Synchronously resolve and verify caller context directly from PostgreSQL."""
    if DatabaseManager.get_connection_factory() is not None:
        return asyncio.run(verify_token_via_database_async(token))

    raw_token = normalize_bearer_token(token)
    if not raw_token:
        raise AuthVerificationError("Missing session token.")

    user_uuid = _decode_lean_jwt_user_id(raw_token)
    conninfo = build_conninfo()
    try:
        with psycopg.connect(
            conninfo,
            connect_timeout=int(settings.DB_CONNECT_TIMEOUT),
            row_factory=dict_row,
        ) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, org_id, role_id, email, full_name, is_active FROM users WHERE id = %s",
                        (user_uuid,),
                    )
                    user_row = cur.fetchone()
                    if not user_row:
                        raise AuthVerificationError("User account not found", code="UNAUTHORIZED")
                    if not user_row.get("is_active", False):
                        raise AuthVerificationError("Account is disabled", code="UNAUTHORIZED")

                    org_id = str(user_row["org_id"])
                    role_id = str(user_row["role_id"])
                    cur.execute("SELECT set_config('app.current_org_id', %s, true)", (org_id,))

                    cur.execute("SELECT id, name FROM roles WHERE id = %s", (role_id,))
                    role_row = cur.fetchone()
                    if not role_row:
                        raise AuthVerificationError("User has no role assigned", code="UNAUTHORIZED")

                    cur.execute(
                        """
                        SELECT p.slug
                        FROM role_permissions rp
                        JOIN permissions p ON p.id = rp.permission_id
                        WHERE rp.role_id = %s
                        """,
                        (role_id,),
                    )
                    permissions = [str(r["slug"]) for r in cur.fetchall()]

                    cur.execute(
                        "SELECT id FROM customers WHERE user_id = %s AND org_id = %s LIMIT 1",
                        (user_uuid, org_id),
                    )
                    cust_row = cur.fetchone()
                    customer_id = str(cust_row["id"]) if cust_row else None
    except AuthVerificationError:
        raise
    except (psycopg.OperationalError, psycopg.InterfaceError, TimeoutError, OSError, psycopg.Error) as exc:
        raise AuthVerificationError(f"Database auth verification failed: {exc}", code="SERVICE_UNAVAILABLE") from exc

    return _validate_verified_context(
        {
            "id": user_uuid,
            "user_id": user_uuid,
            "email": user_row.get("email"),
            "full_name": user_row.get("full_name"),
            "org_id": org_id,
            "customer_id": customer_id,
            "role": role_row["name"],
            "permissions": permissions,
            "authorized_kb_tiers": _resolve_kb_tiers(permissions),
            "is_active": True,
        }
    )


def verify_session_token(
    token: str,
    mode: Optional[str] = None,
) -> dict[str, Any]:
    """Verify a session token and return a validated user context (database or local test mode)."""
    raw_token = normalize_bearer_token(token)
    if not raw_token:
        raise AuthVerificationError("Missing session token.")

    if _is_database_auth_mode(mode):
        return verify_token_via_database(raw_token)

    try:
        ctx = verify_jwt(raw_token)
    except jwt.ExpiredSignatureError as exc:
        raise AuthVerificationError("Session token has expired.") from exc
    except Exception as exc:
        raise AuthVerificationError(f"Invalid session token: {exc}") from exc

    return _validate_verified_context(ctx)


async def verify_session_token_async(
    token: str,
    mode: Optional[str] = None,
) -> dict[str, Any]:
    """Async session token verification supporting direct PostgreSQL resolution and local Lean JWT."""
    raw_token = normalize_bearer_token(token)
    if not raw_token:
        raise AuthVerificationError("Missing session token.")

    if _is_database_auth_mode(mode):
        return await verify_token_via_database_async(raw_token)

    try:
        ctx = verify_jwt(raw_token)
    except jwt.ExpiredSignatureError as exc:
        raise AuthVerificationError("Session token has expired.") from exc
    except Exception as exc:
        raise AuthVerificationError(f"Invalid session token: {exc}") from exc

    return _validate_verified_context(ctx)


# ---------------------------------------------------------------------------
# Section 6.6: HITL Approval Tokens (HMAC-SHA256 & JWT Support)
# ---------------------------------------------------------------------------

def generate_approval_token(
    invoice_id: str,
    amount: float,
    org_id: str,
    approver_id: str,
    ttl_seconds: int = 900,
) -> str:
    """Mint an admin approval token binding invoice, amount, org, and approver (15-min TTL) (Section 6.6).
    
    Generates a dual-compatible token (JWT signed with HS256).
    """
    if not approver_id or not str(approver_id).strip():
        raise ValueError("approver_id is required to mint an approval token.")
    now = int(time.time())
    payload = {
        "invoice_id": str(invoice_id),
        "amount": round(float(amount), 2),
        "org_id": str(org_id),
        "approver_id": str(approver_id),
        "iat": now,
        "exp": now + ttl_seconds,
        "iss": JWT_ISSUER,
        "aud": "refund-approval",
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def generate_approval_hmac(
    invoice_id: str,
    amount: float,
    org_id: str,
    approver_id: str,
    ttl_seconds: int = 900,
) -> str:
    """Mint signed single-use HMAC token: token = f"{payload}:{HMAC_SHA256(...)}" (Section 6.6)."""
    if not approver_id or not str(approver_id).strip():
        raise ValueError("approver_id is required to mint an approval HMAC.")
    expires_at = int(time.time()) + ttl_seconds
    formatted_amount = f"{round(float(amount), 2):.2f}"
    payload_str = f"{invoice_id}:{formatted_amount}:{org_id}:{approver_id}:{expires_at}"
    sig = hmac.new(
        JWT_SECRET_KEY.encode("utf-8"),
        payload_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_str}:{sig}"


def _token_sha256(token_str: str) -> str:
    return hashlib.sha256(token_str.encode("utf-8")).hexdigest()


def _is_approval_token_consumed(token_str: str, sig_or_hash: Optional[str] = None, org_id: Optional[str] = None) -> bool:
    if token_str in CONSUMED_APPROVAL_TOKENS:
        return True
    key = sig_or_hash or _token_sha256(token_str)
    return key in CONSUMED_APPROVAL_TOKENS


def _mark_approval_token_consumed(token_str: str, sig_or_hash: Optional[str] = None) -> None:
    CONSUMED_APPROVAL_TOKENS.add(token_str)
    if sig_or_hash:
        CONSUMED_APPROVAL_TOKENS.add(sig_or_hash)


def extract_approval_signature(token: Optional[str]) -> Optional[str]:
    """Extract the signature or SHA-256 hash stored in `audit_logs.details['approval_signature']`."""
    if not token or not str(token).strip():
        return None
    token_str = str(token).strip()
    if not token_str.startswith("ey"):
        dot_parts = token_str.split(".")
        if len(dot_parts) == 3:
            return dot_parts[2]
        colon_parts = token_str.split(":")
        if len(colon_parts) == 6:
            return colon_parts[5]
    return _token_sha256(token_str)


def verify_and_consume_approval_token(
    token: str,
    expected_invoice_id: str,
    expected_amount: float,
    expected_org_id: str,
    *,
    consume: bool = True,
) -> tuple[bool, Optional[str]]:
    """Verify approval token signature, payload bindings, TTL, and optionally record single-use."""
    if not token or not str(token).strip():
        return False, "Approval token is required."

    token_str = str(token).strip()
    sig_key = extract_approval_signature(token_str)
    if consume and _is_approval_token_consumed(token_str, sig_or_hash=sig_key, org_id=expected_org_id):
        return False, "Approval token has already been consumed."

    # Path A: support_ai-backend 3-part dot format: f"{expires_at}.{approver_id}.{signature}"
    if "." in token_str and not token_str.startswith("ey"):
        dot_parts = token_str.split(".")
        if len(dot_parts) == 3:
            exp_str, approver_id, provided_sig = dot_parts
            now = int(time.time())
            try:
                expires_at = int(exp_str)
                if now > expires_at:
                    return False, "Approval token has expired (15-minute TTL exceeded)."
            except ValueError:
                return False, "Invalid expiry in approval token."

            amt_candidates = {f"{round(float(expected_amount), 2):.2f}", str(expected_amount)}
            matched = False
            for amt_str in amt_candidates:
                payload_str = f"{expected_invoice_id}:{amt_str}:{expected_org_id}:{approver_id}:{expires_at}"
                expected_sig = hmac.new(
                    JWT_SECRET_KEY.encode("utf-8"),
                    payload_str.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if hmac.compare_digest(expected_sig, provided_sig):
                    matched = True
                    break

            if not matched:
                return False, "Invalid approval token signature or payload mismatch."

            if consume:
                _mark_approval_token_consumed(token_str, sig_or_hash=provided_sig)
            return True, None

    # Path B: Raw HMAC format: f"{invoice_id}:{amount}:{org_id}:{approver_id}:{expires_at}:{sig}"
    if ":" in token_str and not token_str.startswith("ey"):
        parts = token_str.split(":")
        if len(parts) == 6:
            inv_id, amt_str, o_id, approver_id, exp_str, provided_sig = parts
            now = int(time.time())
            try:
                expires_at = int(exp_str)
                if now > expires_at:
                    return False, "Approval token has expired (15-minute TTL exceeded)."
            except ValueError:
                return False, "Invalid expiry in approval token."

            payload_str = f"{inv_id}:{amt_str}:{o_id}:{approver_id}:{exp_str}"
            expected_sig = hmac.new(
                JWT_SECRET_KEY.encode("utf-8"),
                payload_str.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()

            if not hmac.compare_digest(expected_sig, provided_sig):
                return False, "Invalid approval token signature."

            if str(inv_id) != str(expected_invoice_id):
                return False, "Approval token is not bound to this invoice ID."

            try:
                if round(float(amt_str), 2) != round(float(expected_amount), 2):
                    return False, "Approval token amount mismatch."
            except ValueError:
                return False, "Invalid amount in approval token."

            if str(o_id) != str(expected_org_id):
                return False, "Approval token organization mismatch."

            if consume:
                _mark_approval_token_consumed(token_str, sig_or_hash=provided_sig)
            return True, None

    # Path C: JWT format (aud="refund-approval")
    try:
        payload = jwt.decode(
            token_str,
            JWT_SECRET_KEY,
            algorithms=["HS256"],
            issuer=JWT_ISSUER,
            audience="refund-approval",
        )
    except jwt.ExpiredSignatureError:
        return False, "Approval token has expired (15-minute TTL exceeded)."
    except Exception as exc:
        return False, f"Invalid approval token: {exc}"

    if str(payload.get("invoice_id")) != str(expected_invoice_id):
        return False, "Approval token is not bound to this invoice ID."

    if round(float(payload.get("amount", 0)), 2) != round(float(expected_amount), 2):
        return False, "Approval token amount mismatch."

    if str(payload.get("org_id")) != str(expected_org_id):
        return False, "Approval token organization mismatch."

    if consume:
        _mark_approval_token_consumed(token_str, sig_or_hash=sig_key)
    return True, None


def normalize_user_context(context: Optional[Any] = None) -> dict[str, Any]:
    """Normalize user context; defaults to Bob (Support Agent, Org A) only when REQUIRE_AUTH_CONTEXT is False."""
    if not context:
        if settings.REQUIRE_AUTH_CONTEXT:
            raise AuthVerificationError(
                "Authenticated user session context (user_id, org_id, role) is required.",
                code="UNAUTHORIZED",
            )
        return dict(BOB_CONTEXT)

    if isinstance(context, str):
        raw = context.strip()
        lower = raw.lower()
        if lower.startswith("bearer ") or raw.count(".") == 2:
            return verify_session_token(raw)
        if lower in IDENTITIES:
            return _validate_verified_context(dict(IDENTITIES[lower]))
        if raw in IDENTITIES_BY_USER_ID:
            return _validate_verified_context(dict(IDENTITIES_BY_USER_ID[raw]))
        raise AuthVerificationError("Unrecognized user context or session token.")

    if isinstance(context, dict):
        # If a session token is embedded inside the dict, verify it strictly
        embedded_token = context.get("session_token") or context.get("access_token") or context.get("token")
        if isinstance(embedded_token, str) and embedded_token.strip():
            return verify_session_token(embedded_token)

        # Check alias shortcuts
        for k in ("alias", "user", "name", "identity", "persona"):
            val = context.get(k)
            if isinstance(val, str) and val.lower().strip() in IDENTITIES:
                return _validate_verified_context(dict(IDENTITIES[val.lower().strip()]))

        # If user_id UUID is known in authoritative store, enrich with authoritative identity
        uid = context.get("user_id") or context.get("sub") or context.get("id")
        if uid and str(uid).strip() in IDENTITIES_BY_USER_ID:
            base = dict(IDENTITIES_BY_USER_ID[str(uid).strip()])
            # allow local overrides if explicitly provided
            for override_key in ("customer_id", "email", "full_name", "is_active", "role", "permissions"):
                if override_key in context and context[override_key] is not None:
                    base[override_key] = context[override_key]
            return _validate_verified_context(base)

        return _validate_verified_context(context)

    raise AuthVerificationError("Invalid user context format.")


def _normalize_optional_uuid(raw_value: Any, *, field_name: str) -> str:
    if raw_value is None or not str(raw_value).strip():
        raise AuthVerificationError(f"Caller context missing required UUID '{field_name}'.", code="UNAUTHORIZED")
    try:
        return str(uuid.UUID(str(raw_value).strip()))
    except ValueError as exc:
        raise AuthVerificationError(f"Caller context contains invalid UUID '{field_name}'.", code="UNAUTHORIZED") from exc


def validate_propagated_user_context(raw_ctx: Any) -> dict[str, Any]:
    """Validate and normalize a pre-resolved v4.1 caller context passed out-of-band."""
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
        raise AuthVerificationError("Caller context 'authorized_kb_tiers' must be a list of strings.", code="UNAUTHORIZED")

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


def _check_propagated_context_allowed(internal_service_key: Optional[str]) -> None:
    raw_allow = getattr(settings, "ALLOW_META_CONTEXT", True)
    allow_meta = raw_allow if isinstance(raw_allow, bool) else True
    if not allow_meta:
        raise AuthVerificationError("Out-of-band caller context propagation is disabled.", code="UNAUTHORIZED")

    raw_expected = getattr(settings, "INTERNAL_SERVICE_KEY", "")
    expected_key = raw_expected.strip() if isinstance(raw_expected, str) else ""
    if expected_key:
        provided = internal_service_key.strip() if isinstance(internal_service_key, str) else ""
        if not provided or not hmac.compare_digest(expected_key.encode("utf-8"), provided.encode("utf-8")):
            raise AuthVerificationError("Invalid or missing internal service key.", code="UNAUTHORIZED")


def resolve_verified_user_context(
    user_context: Optional[Any] = None,
    session_token: Optional[str] = None,
    *,
    propagated_context: Optional[Any] = None,
    internal_service_key: Optional[str] = None,
) -> dict[str, Any]:
    """Resolve caller context from ContextVar, v4.1 propagated metadata, or Bearer JWT."""
    cached_ctx = _REQUEST_VERIFIED_CTX.get()
    if cached_ctx is not None:
        return cached_ctx

    if propagated_context is not None:
        _check_propagated_context_allowed(internal_service_key)
        return validate_propagated_user_context(propagated_context)

    if session_token is not None and str(session_token).strip():
        return verify_session_token(str(session_token))

    if _is_database_auth_mode():
        raise AuthVerificationError(
            "A verified Bearer session token (via MCP _meta or Authorization header) is required.",
            code="UNAUTHORIZED",
        )

    return normalize_user_context(user_context)


async def resolve_verified_user_context_async(
    user_context: Optional[Any] = None,
    session_token: Optional[str] = None,
    *,
    propagated_context: Optional[Any] = None,
    internal_service_key: Optional[str] = None,
) -> dict[str, Any]:
    """Async resolution of caller context from ContextVar, v4.1 propagated metadata, or Bearer JWT."""
    cached_ctx = _REQUEST_VERIFIED_CTX.get()
    if cached_ctx is not None:
        return cached_ctx

    if propagated_context is not None:
        _check_propagated_context_allowed(internal_service_key)
        return validate_propagated_user_context(propagated_context)

    if session_token is not None and str(session_token).strip():
        return await verify_session_token_async(str(session_token))

    if _is_database_auth_mode():
        raise AuthVerificationError(
            "A verified Bearer session token (via MCP _meta or Authorization header) is required.",
            code="UNAUTHORIZED",
        )

    return normalize_user_context(user_context)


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


def extract_token_from_mcp_context(ctx: Optional[Any]) -> Optional[str]:
    """Extract an agent-injected Bearer / session token from FastMCP Context _meta or HTTP headers.

    Security invariant: Process-wide environment variables are NEVER used for request authentication.
    """
    meta, headers = _extract_meta_and_headers(ctx)
    token_keys = ("authorization", "Authorization", "session_token", "access_token", "token")
    if meta is not None:
        for key in token_keys:
            val = _lookup_container_value(meta, (key,))
            if isinstance(val, str) and val.strip():
                return val.strip()

    if headers is not None:
        for hdr in ("authorization", "Authorization", "x-session-token"):
            val = _lookup_container_value(headers, (hdr,))
            if isinstance(val, str) and val.strip():
                return val.strip()

    return None


def extract_context_from_mcp_context(ctx: Optional[Any]) -> Optional[dict[str, Any]]:
    """Extract pre-resolved v4.1 caller context dict from FastMCP Context _meta or HTTP headers."""
    meta, headers = _extract_meta_and_headers(ctx)
    raw = None
    if meta is not None:
        raw = _lookup_container_value(meta, ("context", "user_context", "caller_context"))
    if raw is None and headers is not None:
        raw = _lookup_container_value(headers, ("x-user-context", "X-User-Context"))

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
    """Extract the first non-empty string value from MCP Context _meta or HTTP headers."""
    meta, headers = _extract_meta_and_headers(ctx)
    if meta is not None:
        val = _lookup_container_value(meta, meta_keys)
        if isinstance(val, str) and val.strip():
            return val.strip()
    if headers is not None:
        val = _lookup_container_value(headers, header_keys)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def extract_internal_service_key_from_mcp_context(ctx: Optional[Any]) -> Optional[str]:
    """Extract optional X-Internal-Service-Key from FastMCP Context _meta or HTTP headers."""
    return _extract_string_from_mcp_context(
        ctx,
        meta_keys=("internal_service_key", "x_internal_service_key", "x-internal-service-key", "X-Internal-Service-Key"),
        header_keys=("x-internal-service-key", "X-Internal-Service-Key"),
    )


def extract_idempotency_key_from_mcp_context(ctx: Optional[Any]) -> Optional[str]:
    """Extract optional operation idempotency key from FastMCP Context _meta or HTTP headers."""
    return _extract_string_from_mcp_context(
        ctx,
        meta_keys=("idempotency_key", "x-idempotency-key", "X-Idempotency-Key"),
        header_keys=("idempotency-key", "Idempotency-Key", "x-idempotency-key", "X-Idempotency-Key"),
    )


def make_auth_context(
    token: Optional[str] = None,
    *,
    context: Optional[dict[str, Any]] = None,
    internal_service_key: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    meta: Optional[dict[str, Any]] = None,
) -> Any:
    """Create a mock Context-like object for testing Bearer JWT or v4.1 meta context propagation."""
    from types import SimpleNamespace

    auth_meta = dict(meta) if meta else {}
    if token and "authorization" not in auth_meta and "Authorization" not in auth_meta:
        normalized = normalize_bearer_token(token)
        auth_meta["authorization"] = f"Bearer {normalized}" if normalized else token
    if context is not None and "context" not in auth_meta:
        auth_meta["context"] = dict(context)
    if internal_service_key is not None and "internal_service_key" not in auth_meta:
        auth_meta["internal_service_key"] = internal_service_key
    if idempotency_key is not None and "idempotency_key" not in auth_meta:
        auth_meta["idempotency_key"] = idempotency_key

    return SimpleNamespace(
        request_context=SimpleNamespace(
            meta=auth_meta,
            request=None,
        )
    )
