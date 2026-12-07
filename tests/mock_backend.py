"""Stateful httpx.MockTransport simulating support_ai-backend REST APIs for offline unit tests."""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from typing import Any, Optional
import uuid

import httpx

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
    IDENTITIES_BY_USER_ID,
)
from utils.auth import (
    get_user_cache_key,
    has_permission,
    verify_and_consume_approval_token,
    verify_jwt,
)

ORG_A_ID = ALICE_CONTEXT["org_id"]
ORG_B_ID = DAVE_CONTEXT["org_id"]
CHARLIE_CUSTOMER_ID = CHARLIE_CONTEXT["customer_id"]
OTHER_ORG_A_CUSTOMER_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ORG_B_CUSTOMER_ID = "eeeeeee2-2222-2222-2222-222222222222"

CHARLIE_TICKET_ID = "769a2504-7c6c-5950-88f9-6382cfeafd12"
OTHER_ORG_A_TICKET_ID = "33bf10d3-0d0a-566e-b08c-73698f084744"
DAVE_TICKET_ID = "ddddddd3-3333-3333-3333-333333333333"

CHARLIE_INVOICE_ID = "3b62e5dd-bf14-5ab9-bb03-6abd9fe3395f"
EVE_INVOICE_ID = "586d03f0-d8ff-5065-880e-f9be808a4cbd"

VALID_TRANSITIONS: dict[str, set[str]] = {
    "open": {"in_progress", "closed"},
    "in_progress": {"resolved", "closed"},
    "resolved": {"closed", "in_progress"},
    "closed": {"in_progress"},
}


class MockBackendState:
    """In-memory state backing MockTransport so tests stay isolated per test case."""

    def __init__(self) -> None:
        now = "2026-11-20T10:00:00+00:00"
        self.requests: list[httpx.Request] = []
        self.opaque_tokens: dict[str, dict[str, Any]] = {}
        self.customers: dict[str, dict[str, Any]] = {
            CHARLIE_CUSTOMER_ID: {"id": CHARLIE_CUSTOMER_ID, "org_id": ORG_A_ID},
            OTHER_ORG_A_CUSTOMER_ID: {"id": OTHER_ORG_A_CUSTOMER_ID, "org_id": ORG_A_ID},
            ORG_B_CUSTOMER_ID: {"id": ORG_B_CUSTOMER_ID, "org_id": ORG_B_ID},
        }
        self.tickets: dict[str, dict[str, Any]] = {
            CHARLIE_TICKET_ID: {
                "id": CHARLIE_TICKET_ID,
                "org_id": ORG_A_ID,
                "customer_id": CHARLIE_CUSTOMER_ID,
                "assigned_agent_id": BOB_CONTEXT["user_id"],
                "title": "Refund request for AI Assistant Copilot annual subscription",
                "description": "Subscription renewal overcharge on annual Copilot billing.",
                "status": "open",
                "priority": "high",
                "category": "billing",
                "channel": "web",
                "product_name": "AI Assistant Copilot",
                "csat_rating": None,
                "resolution": None,
                "first_response_at": None,
                "resolved_at": None,
                "created_at": now,
                "updated_at": now,
            },
            OTHER_ORG_A_TICKET_ID: {
                "id": OTHER_ORG_A_TICKET_ID,
                "org_id": ORG_A_ID,
                "customer_id": OTHER_ORG_A_CUSTOMER_ID,
                "assigned_agent_id": None,
                "title": "SSO authentication failure",
                "description": "Internal identity provider SAML authentication failure.",
                "status": "in_progress",
                "priority": "urgent",
                "category": "technical",
                "channel": "email",
                "product_name": "API Gateway Pro",
                "csat_rating": None,
                "resolution": None,
                "first_response_at": None,
                "resolved_at": None,
                "created_at": now,
                "updated_at": now,
            },
            DAVE_TICKET_ID: {
                "id": DAVE_TICKET_ID,
                "org_id": ORG_B_ID,
                "customer_id": ORG_B_CUSTOMER_ID,
                "assigned_agent_id": None,
                "title": "Org B Confidential Database Outage",
                "description": "Org B internal database connectivity interrupted.",
                "status": "open",
                "priority": "urgent",
                "category": "technical",
                "channel": "chat",
                "product_name": "Database Cluster",
                "csat_rating": None,
                "resolution": None,
                "first_response_at": None,
                "resolved_at": None,
                "created_at": now,
                "updated_at": now,
            },
        }
        self.invoices: dict[str, dict[str, Any]] = {
            CHARLIE_INVOICE_ID: {
                "id": CHARLIE_INVOICE_ID,
                "org_id": ORG_A_ID,
                "customer_id": CHARLIE_CUSTOMER_ID,
                "amount": Decimal("500.00"),
                "refunded_amount": Decimal("0.00"),
                "status": "paid",
            },
            EVE_INVOICE_ID: {
                "id": EVE_INVOICE_ID,
                "org_id": ORG_B_ID,
                "customer_id": ORG_B_CUSTOMER_ID,
                "amount": Decimal("300.00"),
                "refunded_amount": Decimal("0.00"),
                "status": "paid",
            },
        }
        self.notes: list[dict[str, Any]] = []
        self.refund_idempotency: dict[tuple[str, str], dict[str, Any]] = {}
        self.user_context_cache: dict[str, dict[str, Any]] = {}
        self.user_role_overrides: dict[str, dict[str, Any]] = {}
        self.roles: dict[str, dict[str, Any]] = {
            "role-org-a-admin": {
                "id": "role-org-a-admin",
                "org_id": ORG_A_ID,
                "name": "Org_Admin",
                "permissions": list(ALICE_CONTEXT["permissions"]),
            },
            "role-org-a-agent": {
                "id": "role-org-a-agent",
                "org_id": ORG_A_ID,
                "name": "Support_Agent",
                "permissions": list(BOB_CONTEXT["permissions"]),
            },
            "role-org-a-customer": {
                "id": "role-org-a-customer",
                "org_id": ORG_A_ID,
                "name": "End_Customer",
                "permissions": list(CHARLIE_CONTEXT["permissions"]),
            },
            "role-org-b-admin": {
                "id": "role-org-b-admin",
                "org_id": ORG_B_ID,
                "name": "Org_Admin",
                "permissions": list(DAVE_CONTEXT["permissions"]),
            },
        }

    def invalidate_user_cache(self, user_id: str) -> None:
        """Delete `cache:user:{user_id}` from simulated Redis cache (Contract v3.1 Section 2.C)."""
        self.user_context_cache.pop(get_user_cache_key(user_id), None)


def _err(status_code: int, code: str, message: str, details: Optional[Any] = None) -> httpx.Response:
    return httpx.Response(
        status_code,
        json={"error": {"code": code, "message": message, "details": details}},
    )


def _authenticate(request: httpx.Request, state: MockBackendState) -> Optional[dict[str, Any]]:
    auth_hdr = request.headers.get("Authorization", "")
    if not auth_hdr.lower().startswith("bearer "):
        return None
    token = auth_hdr[7:].strip()
    if token in state.opaque_tokens:
        ctx = dict(state.opaque_tokens[token])
        ctx["_is_opaque"] = True
        return ctx if ctx.get("is_active", True) else None
    try:
        ctx = verify_jwt(token)
        if not ctx.get("is_active", True):
            return None
        override = state.user_role_overrides.get(ctx["user_id"])
        if override:
            ctx = dict(ctx)
            ctx.update(override)
        return ctx
    except Exception:
        return None


def build_mock_transport(state: Optional[MockBackendState] = None) -> tuple[httpx.MockTransport, MockBackendState]:
    """Create an httpx.MockTransport simulating support_ai-backend REST endpoints."""
    st = state or MockBackendState()

    def handler(request: httpx.Request) -> httpx.Response:
        st.requests.append(request)
        path = request.url.path
        method = request.method.upper()

        if path == "/health/live" and method == "GET":
            return httpx.Response(200, json={"status": "alive"})
        if path == "/health/ready" and method == "GET":
            return httpx.Response(200, json={"status": "ready"})

        caller = _authenticate(request, st)
        if not caller:
            return _err(401, "UNAUTHORIZED", "Invalid or expired token")

        if path == "/api/v1/auth/me" and method == "GET":
            if caller.get("_is_opaque"):
                return httpx.Response(
                    200,
                    json={
                        "id": caller["user_id"],
                        "user_id": caller["user_id"],
                        "email": caller.get("email"),
                        "full_name": caller.get("full_name"),
                        "org_id": caller["org_id"],
                        "customer_id": caller.get("customer_id"),
                        "role": caller["role"],
                        "permissions": caller.get("permissions", []),
                        "authorized_kb_tiers": caller.get("authorized_kb_tiers", ["public"]),
                    },
                )
            cache_key = get_user_cache_key(caller["user_id"])
            cached_me = st.user_context_cache.get(cache_key)
            if cached_me is None:
                cached_me = {
                    "id": caller["user_id"],
                    "user_id": caller["user_id"],
                    "email": caller.get("email"),
                    "full_name": caller.get("full_name"),
                    "org_id": caller["org_id"],
                    "customer_id": caller.get("customer_id"),
                    "role": caller["role"],
                    "permissions": list(caller.get("permissions", [])),
                    "authorized_kb_tiers": list(caller.get("authorized_kb_tiers", ["public"])),
                }
                st.user_context_cache[cache_key] = cached_me
            return httpx.Response(200, json=dict(cached_me))

        # PATCH / PUT /api/v1/roles/{role_id} -> invalidate `cache:user:{user_id}` for affected users
        if path.startswith("/api/v1/roles/") and method in ("PATCH", "PUT") and path.count("/") == 4:
            if not has_permission(caller, "role.manage"):
                return _err(403, "FORBIDDEN", "Missing role.manage permission")
            role_id = path.rsplit("/", 1)[-1]
            role_rec = st.roles.get(role_id)
            if not role_rec or role_rec["org_id"] != caller["org_id"]:
                return _err(404, "NOT_FOUND", "Role not found")
            body = json.loads(request.content.decode("utf-8"))
            old_name = role_rec["name"]
            if "name" in body and body["name"]:
                role_rec["name"] = body["name"]
            if "permissions" in body and isinstance(body["permissions"], list):
                role_rec["permissions"] = list(body["permissions"])

            invalidated_keys: list[str] = []
            for uid, ident in IDENTITIES_BY_USER_ID.items():
                current_role = st.user_role_overrides.get(uid, {}).get("role", ident.get("role"))
                if ident.get("org_id") == caller["org_id"] and current_role in (old_name, role_rec["name"]):
                    st.user_role_overrides[uid] = {
                        "role": role_rec["name"],
                        "permissions": list(role_rec["permissions"]),
                    }
                    st.invalidate_user_cache(uid)
                    invalidated_keys.append(get_user_cache_key(uid))
            return httpx.Response(
                200,
                json={**role_rec, "invalidated_cache_keys": invalidated_keys},
            )

        # GET /api/v1/tickets
        if path == "/api/v1/tickets" and method == "GET":
            params = request.url.params
            q = (params.get("query") or "").lower()
            status_f = (params.get("status") or "").lower()
            priority_f = (params.get("priority") or "").lower()
            category_f = (params.get("category") or "").lower()
            limit = int(params.get("limit") or 10)
            offset = int(params.get("offset") or 0)

            is_staff = has_permission(caller, "ticket.read:org")
            matches = []
            for t in st.tickets.values():
                if t["org_id"] != caller["org_id"]:
                    continue
                if not is_staff and t["customer_id"] != caller.get("customer_id"):
                    continue
                if q and q not in t["title"].lower() and q not in t["description"].lower():
                    continue
                if status_f and t["status"].lower() != status_f:
                    continue
                if priority_f and t["priority"].lower() != priority_f:
                    continue
                if category_f and t["category"].lower() != category_f:
                    continue
                matches.append(dict(t))
            return httpx.Response(200, json=matches[offset : offset + limit])

        # POST /api/v1/tickets
        if path == "/api/v1/tickets" and method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            is_staff = has_permission(caller, "ticket.write:org") or has_permission(caller, "*")
            if is_staff:
                cust_id = body.get("customer_id")
                if cust_id:
                    cust = st.customers.get(cust_id)
                    if not cust or cust["org_id"] != caller["org_id"]:
                        return _err(404, "NOT_FOUND", "Customer not found in this organization")
                else:
                    cust_id = caller.get("customer_id") or caller["user_id"]
            else:
                cust_id = caller.get("customer_id")
                if not cust_id:
                    return _err(403, "FORBIDDEN", "Caller has no linked customer profile")

            now = datetime.now(timezone.utc).isoformat()
            new_id = str(uuid.uuid4())
            ticket = {
                "id": new_id,
                "org_id": caller["org_id"],
                "customer_id": cust_id,
                "assigned_agent_id": None,
                "title": body["title"],
                "description": body["description"],
                "status": "open",
                "priority": body.get("priority", "medium"),
                "category": body["category"],
                "channel": body.get("channel", "web"),
                "product_name": body.get("product_name"),
                "csat_rating": None,
                "resolution": None,
                "first_response_at": None,
                "resolved_at": None,
                "created_at": now,
                "updated_at": now,
            }
            st.tickets[new_id] = ticket
            return httpx.Response(201, json=ticket)

        # GET /api/v1/tickets/{ticket_id}
        if path.startswith("/api/v1/tickets/") and method == "GET" and path.count("/") == 4:
            tid = path.rsplit("/", 1)[-1]
            ticket = st.tickets.get(tid)
            if not ticket or ticket["org_id"] != caller["org_id"]:
                return _err(404, "NOT_FOUND", "Ticket not found")
            if not has_permission(caller, "ticket.read:org") and ticket["customer_id"] != caller.get("customer_id"):
                return _err(404, "NOT_FOUND", "Ticket not found")
            return httpx.Response(200, json=dict(ticket))

        # PATCH /api/v1/tickets/{ticket_id}/status
        if path.startswith("/api/v1/tickets/") and path.endswith("/status") and method == "PATCH":
            tid = path.split("/")[4]
            ticket = st.tickets.get(tid)
            if not ticket or ticket["org_id"] != caller["org_id"]:
                return _err(404, "NOT_FOUND", "Ticket not found")
            body = json.loads(request.content.decode("utf-8"))
            target = body["status"].lower()
            is_staff = has_permission(caller, "ticket.status:update") or has_permission(caller, "*")

            if not is_staff:
                if ticket["customer_id"] != caller.get("customer_id"):
                    return _err(404, "NOT_FOUND", "Ticket not found")
                if not (ticket["status"] == "resolved" and target == "closed"):
                    return _err(403, "FORBIDDEN", "Customers can only close resolved tickets")
            else:
                if target not in VALID_TRANSITIONS.get(ticket["status"], set()):
                    return _err(409, "CONFLICT", f"Invalid status transition from '{ticket['status']}' to '{target}'")

            ticket["status"] = target
            if body.get("resolution"):
                ticket["resolution"] = body["resolution"]
            ticket["updated_at"] = datetime.now(timezone.utc).isoformat()
            return httpx.Response(200, json=dict(ticket))

        # POST /api/v1/tickets/{ticket_id}/notes
        if path.startswith("/api/v1/tickets/") and path.endswith("/notes") and method == "POST":
            if not has_permission(caller, "ticket.note:write"):
                return _err(403, "FORBIDDEN", "Missing ticket.note:write")
            tid = path.split("/")[4]
            ticket = st.tickets.get(tid)
            if not ticket or ticket["org_id"] != caller["org_id"]:
                return _err(404, "NOT_FOUND", "Ticket not found")
            body = json.loads(request.content.decode("utf-8"))
            note = {
                "id": str(uuid.uuid4()),
                "ticket_id": tid,
                "org_id": caller["org_id"],
                "author_id": caller["user_id"],
                "note": body["note"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            st.notes.append(note)
            return httpx.Response(201, json=note)

        # POST /api/v1/invoices/{invoice_id}/refund
        if path.startswith("/api/v1/invoices/") and path.endswith("/refund") and method == "POST":
            if not has_permission(caller, "refund.issue"):
                return _err(403, "FORBIDDEN", "Only users with 'refund.issue' permission can execute refunds.")
            inv_id = path.split("/")[4]
            body = json.loads(request.content.decode("utf-8"))
            idemp_key = body["idempotency_key"]
            cached = st.refund_idempotency.get((caller["org_id"], idemp_key))
            if cached:
                return httpx.Response(200, json=cached)

            inv = st.invoices.get(inv_id)
            if not inv or inv["org_id"] != caller["org_id"]:
                return _err(404, "NOT_FOUND", "Invoice not found")

            amt = Decimal(str(body["amount"]))
            if amt > Decimal("100.00"):
                approval_tok = body.get("approval_token")
                if not approval_tok:
                    return _err(403, "FORBIDDEN", "Refunds exceeding $100.00 require a valid approval_token.")
                ok, err_msg = verify_and_consume_approval_token(
                    approval_tok,
                    expected_invoice_id=inv_id,
                    expected_amount=float(amt),
                    expected_org_id=caller["org_id"],
                )
                if not ok:
                    return _err(403, "FORBIDDEN", err_msg or "Invalid approval token")

            remaining = inv["amount"] - inv["refunded_amount"]
            if amt > remaining:
                return _err(409, "CONFLICT", f"Refund amount {amt} exceeds remaining balance {remaining}")

            inv["refunded_amount"] += amt
            new_remaining = inv["amount"] - inv["refunded_amount"]
            inv["status"] = "refunded" if new_remaining <= Decimal("0.00") else "partially_refunded"
            resp = {
                "invoice_id": inv_id,
                "amount": str(amt),
                "status": inv["status"],
                "refunded_amount": str(inv["refunded_amount"]),
                "remaining_balance": str(new_remaining),
                "idempotency_key": idemp_key,
                "audit_log_id": str(uuid.uuid4()),
                "message": "Refund executed successfully",
            }
            st.refund_idempotency[(caller["org_id"], idemp_key)] = resp
            return httpx.Response(200, json=resp)

        return _err(404, "NOT_FOUND", f"Unhandled mock route: {method} {path}")

    return httpx.MockTransport(handler), st
