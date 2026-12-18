"""In-memory async PostgreSQL simulator for offline MCP unit & contract tests."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import re
from typing import Any, Optional
import uuid

from data.mock_identities import (
    ALICE_CONTEXT,
    BOB_CONTEXT,
    CHARLIE_CONTEXT,
    DAVE_CONTEXT,
    EVE_CONTEXT,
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
OTHER_ORG_A_INVOICE_ID = "99999999-aaaa-4444-8888-111111111111"
EVE_INVOICE_ID = "586d03f0-d8ff-5065-880e-f9be808a4cbd"


class MockPostgresState:
    """Isolated in-memory database state mirroring support_ai_db schema + RLS policies."""

    def __init__(self) -> None:
        now = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
        self.executed_queries: list[tuple[str, tuple[Any, ...]]] = []
        self.rls_org_history: list[str] = []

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
            "role-org-b-customer": {
                "id": "role-org-b-customer",
                "org_id": ORG_B_ID,
                "name": "End_Customer",
                "permissions": list(EVE_CONTEXT["permissions"]),
            },
        }

        self.users: dict[str, dict[str, Any]] = {
            ALICE_CONTEXT["user_id"]: {
                "id": ALICE_CONTEXT["user_id"],
                "org_id": ORG_A_ID,
                "role_id": "role-org-a-admin",
                "email": ALICE_CONTEXT["email"],
                "full_name": ALICE_CONTEXT["full_name"],
                "is_active": True,
                "is_available": True,
                "max_active_tickets": None,
            },
            BOB_CONTEXT["user_id"]: {
                "id": BOB_CONTEXT["user_id"],
                "org_id": ORG_A_ID,
                "role_id": "role-org-a-agent",
                "email": BOB_CONTEXT["email"],
                "full_name": BOB_CONTEXT["full_name"],
                "is_active": True,
                "is_available": True,
                "max_active_tickets": None,
            },
            CHARLIE_CONTEXT["user_id"]: {
                "id": CHARLIE_CONTEXT["user_id"],
                "org_id": ORG_A_ID,
                "role_id": "role-org-a-customer",
                "email": CHARLIE_CONTEXT["email"],
                "full_name": CHARLIE_CONTEXT["full_name"],
                "is_active": True,
                "is_available": True,
                "max_active_tickets": None,
            },
            DAVE_CONTEXT["user_id"]: {
                "id": DAVE_CONTEXT["user_id"],
                "org_id": ORG_B_ID,
                "role_id": "role-org-b-admin",
                "email": DAVE_CONTEXT["email"],
                "full_name": DAVE_CONTEXT["full_name"],
                "is_active": True,
                "is_available": True,
                "max_active_tickets": None,
            },
            EVE_CONTEXT["user_id"]: {
                "id": EVE_CONTEXT["user_id"],
                "org_id": ORG_B_ID,
                "role_id": "role-org-b-customer",
                "email": EVE_CONTEXT["email"],
                "full_name": EVE_CONTEXT["full_name"],
                "is_active": True,
                "is_available": True,
                "max_active_tickets": None,
            },
        }

        self.customers: dict[str, dict[str, Any]] = {
            CHARLIE_CUSTOMER_ID: {
                "id": CHARLIE_CUSTOMER_ID,
                "org_id": ORG_A_ID,
                "user_id": CHARLIE_CONTEXT["user_id"],
                "full_name": CHARLIE_CONTEXT["full_name"],
                "email": CHARLIE_CONTEXT["email"],
                "phone": "+1-555-0101",
                "age": 29,
                "gender": "non-binary",
                "metadata": {"tier": "enterprise", "region": "us-east"},
                "created_at": now,
                "updated_at": now,
            },
            OTHER_ORG_A_CUSTOMER_ID: {
                "id": OTHER_ORG_A_CUSTOMER_ID,
                "org_id": ORG_A_ID,
                "user_id": None,
                "full_name": "Priya Patel",
                "email": "priya@orga-client.com",
                "phone": "+1-555-0199",
                "age": 34,
                "gender": "female",
                "metadata": {"tier": "growth"},
                "created_at": datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc),
                "updated_at": now,
            },
            ORG_B_CUSTOMER_ID: {
                "id": ORG_B_CUSTOMER_ID,
                "org_id": ORG_B_ID,
                "user_id": EVE_CONTEXT["user_id"],
                "full_name": EVE_CONTEXT["full_name"],
                "email": EVE_CONTEXT["email"],
                "phone": "+1-555-0202",
                "age": 31,
                "gender": "female",
                "metadata": {"tier": "pro"},
                "created_at": now,
                "updated_at": now,
            },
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
                "ticket_id": CHARLIE_TICKET_ID,
                "product_name": "AI Assistant Copilot",
                "amount": Decimal("500.00"),
                "currency": "USD",
                "refunded_amount": Decimal("0.00"),
                "status": "paid",
                "created_at": now,
                "updated_at": now,
            },
            OTHER_ORG_A_INVOICE_ID: {
                "id": OTHER_ORG_A_INVOICE_ID,
                "org_id": ORG_A_ID,
                "customer_id": OTHER_ORG_A_CUSTOMER_ID,
                "ticket_id": OTHER_ORG_A_TICKET_ID,
                "product_name": "API Gateway Pro",
                "amount": Decimal("250.00"),
                "currency": "USD",
                "refunded_amount": Decimal("50.00"),
                "status": "partially_refunded",
                "created_at": datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc),
                "updated_at": now,
            },
            EVE_INVOICE_ID: {
                "id": EVE_INVOICE_ID,
                "org_id": ORG_B_ID,
                "customer_id": ORG_B_CUSTOMER_ID,
                "ticket_id": DAVE_TICKET_ID,
                "product_name": "Database Cluster",
                "amount": Decimal("300.00"),
                "currency": "USD",
                "refunded_amount": Decimal("0.00"),
                "status": "paid",
                "created_at": now,
                "updated_at": now,
            },
        }

        self.ticket_messages: list[dict[str, Any]] = []
        self.notes: list[dict[str, Any]] = []
        self.audit_logs: list[dict[str, Any]] = []
        self.org_routing_settings: dict[str, dict[str, Any]] = {}
        self.org_routing_state: dict[str, dict[str, Any]] = {}


class _MockTransaction:
    def __init__(self, conn: MockAsyncConnection) -> None:
        self._conn = conn
        self._snapshot: Optional[dict[str, Any]] = None

    async def __aenter__(self) -> _MockTransaction:
        st = self._conn.state
        self._snapshot = {
            "tickets": copy.deepcopy(st.tickets),
            "invoices": copy.deepcopy(st.invoices),
            "ticket_messages": copy.deepcopy(st.ticket_messages),
            "notes": copy.deepcopy(st.notes),
            "audit_logs": copy.deepcopy(st.audit_logs),
            "org_routing_settings": copy.deepcopy(st.org_routing_settings),
            "org_routing_state": copy.deepcopy(st.org_routing_state),
        }
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None and self._snapshot is not None:
            st = self._conn.state
            st.tickets = self._snapshot["tickets"]
            st.invoices = self._snapshot["invoices"]
            st.ticket_messages = self._snapshot["ticket_messages"]
            st.notes = self._snapshot["notes"]
            st.audit_logs = self._snapshot["audit_logs"]
            st.org_routing_settings = self._snapshot["org_routing_settings"]
            st.org_routing_state = self._snapshot["org_routing_state"]
        self._conn.rls_org_id = None


class _MockCursor:
    def __init__(self, conn: MockAsyncConnection) -> None:
        self._conn = conn
        self._rows: list[dict[str, Any]] = []
        self._idx = 0

    async def __aenter__(self) -> _MockCursor:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def fetchone(self) -> Optional[dict[str, Any]]:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return dict(row)

    async def fetchall(self) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self._rows[self._idx :]]
        self._idx = len(self._rows)
        return rows

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        st = self._conn.state
        norm_sql = " ".join(sql.split())
        st.executed_queries.append((norm_sql, tuple(params or ())))
        self._rows = []
        self._idx = 0

        if (
            norm_sql.startswith("SAVEPOINT ")
            or norm_sql.startswith("RELEASE SAVEPOINT ")
            or norm_sql.startswith("ROLLBACK TO SAVEPOINT ")
            or norm_sql.startswith("SET LOCAL statement_timeout")
            or norm_sql == "RESET statement_timeout"
        ):
            self._rows = []
            return

        if norm_sql == "SELECT 1 AS ok":
            self._rows = [{"ok": 1}]
            return

        if norm_sql.startswith("SELECT set_config('app.current_org_id'"):
            self._conn.rls_org_id = str(params[0]) if params else None
            if self._conn.rls_org_id:
                st.rls_org_history.append(self._conn.rls_org_id)
            self._rows = [{"set_config": self._conn.rls_org_id}]
            return

        if norm_sql.startswith("SELECT pg_advisory_xact_lock("):
            self._rows = [{"pg_advisory_xact_lock": ""}]
            return

        # Auth queries
        if "FROM users WHERE id = %s" in norm_sql:
            uid = str(params[0])
            user = st.users.get(uid)
            self._rows = [dict(user)] if user else []
            return

        if "FROM roles WHERE id = %s" in norm_sql:
            rid = str(params[0])
            role = st.roles.get(rid)
            if role and (self._conn.rls_org_id is None or role["org_id"] == self._conn.rls_org_id):
                self._rows = [{"id": role["id"], "name": role["name"]}]
            return

        if "FROM users u LEFT JOIN customers c" in norm_sql:
            oid = str(params[0])
            cust_user_ids = {c.get("user_id") for c in st.customers.values() if c.get("user_id")}
            eligible: list[dict[str, Any]] = []
            for u in st.users.values():
                if u["org_id"] != oid or not u.get("is_active", True) or not u.get("is_available", True):
                    continue
                if u["id"] in cust_user_ids:
                    continue
                role = st.roles.get(u["role_id"], {})
                perms = set(role.get("permissions", []))
                if not ({"ticket.write:org", "*"} & perms):
                    continue
                active_cnt = sum(
                    1
                    for t in st.tickets.values()
                    if t["org_id"] == oid
                    and t["status"] in ("open", "in_progress")
                    and t.get("assigned_agent_id") == u["id"]
                )
                max_t = u.get("max_active_tickets")
                if max_t is None or active_cnt < int(max_t):
                    eligible.append(
                        {
                            "id": u["id"],
                            "max_active_tickets": max_t,
                            "active_count": active_cnt,
                        }
                    )
            eligible.sort(key=lambda r: str(r["id"]))
            self._rows = eligible
            return

        if "FROM role_permissions rp JOIN permissions p" in norm_sql:
            rid = str(params[0])
            role = st.roles.get(rid)
            if role and (self._conn.rls_org_id is None or role["org_id"] == self._conn.rls_org_id):
                self._rows = [{"slug": s} for s in role["permissions"]]
            return

        if "FROM customers WHERE user_id = %s AND org_id = %s" in norm_sql:
            uid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            for c in st.customers.values():
                if c.get("user_id") == uid and c["org_id"] == oid:
                    self._rows = [{"id": c["id"]}]
                    return
            return

        if "SELECT id, full_name, email FROM customers WHERE org_id = %s AND id IN (" in norm_sql:
            oid = str(params[0])
            wanted_ids = {str(x) for x in params[1:]}
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            self._rows = [
                {
                    "id": c["id"],
                    "full_name": c["full_name"],
                    "email": c["email"],
                }
                for c in st.customers.values()
                if c["org_id"] == oid and c["id"] in wanted_ids
            ]
            return

        if "FROM customers WHERE id = %s AND org_id = %s" in norm_sql:
            cid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            c = st.customers.get(cid)
            if c and c["org_id"] == oid:
                self._rows = [dict(c)]
            return

        if (
            ("FROM customers WHERE " in norm_sql)
            and (
                "SELECT COUNT(*) AS total_count FROM customers WHERE" in norm_sql
                or "SELECT 1 FROM customers WHERE" in norm_sql
                or "ORDER BY " in norm_sql
            )
            and "id = %s AND org_id = %s" not in norm_sql
            and "user_id = %s AND org_id = %s" not in norm_sql
        ):
            idx = 0
            oid = str(params[idx]); idx += 1
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            query_term = None
            if "(full_name ILIKE %s OR email ILIKE %s OR phone ILIKE %s)" in norm_sql:
                query_term = str(params[idx]).strip("%").lower()
                idx += 3

            matches = []
            for c in st.customers.values():
                if c["org_id"] != oid:
                    continue
                if query_term is not None:
                    haystack = " ".join(
                        str(c.get(f) or "").lower()
                        for f in ("full_name", "email", "phone")
                    )
                    if query_term not in haystack:
                        continue
                matches.append(dict(c))

            if norm_sql.startswith("SELECT COUNT(*) AS total_count FROM customers"):
                self._rows = [{"total_count": len(matches)}]
                return

            ks_match = re.search(r"\((\w+), (\w+)\) ([<>]) \(%s, %s\)", norm_sql)
            if ks_match:
                c1, c2, op = ks_match.group(1), ks_match.group(2), ks_match.group(3)
                k1, k2 = params[idx], params[idx + 1]
                idx += 2
                matches = [
                    r for r in matches
                    if (((r.get(c1), str(r.get(c2))) < (k1, str(k2))) if op == "<" else ((r.get(c1), str(r.get(c2))) > (k1, str(k2))))
                ]

            if norm_sql.startswith("SELECT 1 FROM customers"):
                self._rows = [{"?column?": 1}] if matches else []
                return

            if "ORDER BY full_name ASC" in norm_sql:
                matches.sort(key=lambda r: (str(r.get("full_name") or ""), str(r["id"])))
            elif "ORDER BY created_at ASC" in norm_sql:
                matches.sort(key=lambda r: (r.get("created_at") or r["updated_at"], str(r["id"])))
            else:
                matches.sort(key=lambda r: (r.get("created_at") or r["updated_at"], str(r["id"])), reverse=True)

            limit = int(params[idx]); idx += 1
            offset = int(params[idx]) if idx < len(params) else 0
            self._rows = matches[offset : offset + limit]
            return

        # Tickets queries (summary + breakdown CTEs)
        if norm_sql.startswith("WITH filtered AS") and "AS by_priority" in norm_sql and "AS by_status" in norm_sql and "total_tickets" not in norm_sql:
            idx = 0
            oid = str(params[idx]); idx += 1
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            cust_filter = None
            if "customer_id = %s" in norm_sql:
                cust_filter = str(params[idx]); idx += 1
            unassigned_only = "assigned_agent_id IS NULL" in norm_sql
            agent_filter = None
            if not unassigned_only and "assigned_agent_id = %s" in norm_sql:
                agent_filter = str(params[idx]); idx += 1
            status_filter = str(params[idx]).lower() if "LOWER(status) = %s" in norm_sql else None
            if status_filter is not None: idx += 1
            priority_filter = str(params[idx]).lower() if "LOWER(priority) = %s" in norm_sql else None
            if priority_filter is not None: idx += 1
            category_filter = str(params[idx]).lower() if "LOWER(category) = %s" in norm_sql else None
            if category_filter is not None: idx += 1
            channel_filter = str(params[idx]).lower() if "LOWER(channel) = %s" in norm_sql else None
            if channel_filter is not None: idx += 1
            product_term = str(params[idx]).strip("%").lower() if "product_name ILIKE %s" in norm_sql else None
            if product_term is not None: idx += 1
            created_after = params[idx] if "created_at >= %s" in norm_sql else None
            if created_after is not None: idx += 1
            created_before = params[idx] if "created_at <= %s" in norm_sql else None
            if created_before is not None: idx += 1
            query_term = None
            if "(title ILIKE %s OR description ILIKE %s)" in norm_sql:
                query_term = str(params[idx]).strip("%").lower()
                idx += 2

            by_status: dict[str, int] = {}
            by_priority: dict[str, int] = {}
            by_category: dict[str, int] = {}
            by_channel: dict[str, int] = {}
            for t in st.tickets.values():
                if t["org_id"] != oid: continue
                if cust_filter is not None and t["customer_id"] != cust_filter: continue
                if unassigned_only and t.get("assigned_agent_id") is not None: continue
                if agent_filter is not None and t.get("assigned_agent_id") != agent_filter: continue
                if status_filter is not None and t["status"].lower() != status_filter: continue
                if priority_filter is not None and t["priority"].lower() != priority_filter: continue
                if category_filter is not None and t["category"].lower() != category_filter: continue
                if channel_filter is not None and str(t.get("channel") or "").lower() != channel_filter: continue
                if product_term is not None and product_term not in str(t.get("product_name") or "").lower(): continue
                if created_after is not None and t["created_at"] < created_after: continue
                if created_before is not None and t["created_at"] > created_before: continue
                if query_term is not None and query_term not in t["title"].lower() and query_term not in t["description"].lower(): continue
                s_k = str(t.get("status") or "unknown").lower()
                p_k = str(t.get("priority") or "unknown").lower()
                c_k = str(t.get("category") or "unknown").lower()
                ch_k = str(t.get("channel") or "unknown").lower()
                by_status[s_k] = by_status.get(s_k, 0) + 1
                by_priority[p_k] = by_priority.get(p_k, 0) + 1
                by_category[c_k] = by_category.get(c_k, 0) + 1
                by_channel[ch_k] = by_channel.get(ch_k, 0) + 1
            self._rows = [{
                "by_status": by_status,
                "by_priority": by_priority,
                "by_category": by_category,
                "by_channel": by_channel,
            }]
            return

        if norm_sql.startswith("WITH filtered AS") and "AS by_status" in norm_sql:
            idx = 0
            oid = str(params[idx]); idx += 1
            cutoff = None
            if "make_interval(days => %s)" in norm_sql:
                cutoff = datetime.now(timezone.utc) - timedelta(days=int(params[idx])); idx += 1
            status_filter = None
            if "LOWER(status) = %s" in norm_sql:
                status_filter = str(params[idx]).lower(); idx += 1
            cat_filter = None
            if "LOWER(category) = %s" in norm_sql:
                cat_filter = str(params[idx]).lower(); idx += 1
            pri_filter = None
            if "LOWER(priority) = %s" in norm_sql:
                pri_filter = str(params[idx]).lower(); idx += 1
            chan_filter = None
            if "LOWER(channel) = %s" in norm_sql:
                chan_filter = str(params[idx]).lower(); idx += 1
            aid_filter = None
            if "assigned_agent_id = %s" in norm_sql:
                aid_filter = str(params[idx]); idx += 1

            rls_ok = not self._conn.rls_org_id or self._conn.rls_org_id == oid
            matches = []
            if rls_ok:
                for t in st.tickets.values():
                    if t["org_id"] != oid:
                        continue
                    if cutoff is not None and t["created_at"] < cutoff:
                        continue
                    if status_filter is not None and str(t.get("status") or "").lower() != status_filter:
                        continue
                    if cat_filter is not None and str(t.get("category") or "").lower() != cat_filter:
                        continue
                    if pri_filter is not None and str(t.get("priority") or "").lower() != pri_filter:
                        continue
                    if chan_filter is not None and str(t.get("channel") or "").lower() != chan_filter:
                        continue
                    if aid_filter is not None and t.get("assigned_agent_id") != aid_filter:
                        continue
                    matches.append(t)

            by_status: dict[str, int] = {}
            by_priority: dict[str, int] = {}
            by_category: dict[str, int] = {}
            by_channel: dict[str, int] = {}
            csat_vals: list[int] = []
            first_resp_mins: list[float] = []
            res_mins: list[float] = []
            unassigned = 0

            for t in matches:
                if not t.get("assigned_agent_id"):
                    unassigned += 1
                s_k = str(t.get("status") or "unknown").lower()
                p_k = str(t.get("priority") or "unknown").lower()
                c_k = str(t.get("category") or "unknown").lower()
                ch_k = str(t.get("channel") or "unknown").lower()
                by_status[s_k] = by_status.get(s_k, 0) + 1
                by_priority[p_k] = by_priority.get(p_k, 0) + 1
                by_category[c_k] = by_category.get(c_k, 0) + 1
                by_channel[ch_k] = by_channel.get(ch_k, 0) + 1
                if t.get("csat_rating") is not None:
                    csat_vals.append(int(t["csat_rating"]))
                if t.get("first_response_at") is not None and t.get("created_at") is not None:
                    first_resp_mins.append(
                        (t["first_response_at"] - t["created_at"]).total_seconds() / 60.0
                    )
                if t.get("resolved_at") is not None and t.get("created_at") is not None:
                    res_mins.append(
                        (t["resolved_at"] - t["created_at"]).total_seconds() / 60.0
                    )

            def _avg_dec(vals: list[float] | list[int]) -> Optional[Decimal]:
                if not vals:
                    return None
                avg_val = sum(Decimal(str(v)) for v in vals) / Decimal(len(vals))
                return avg_val.quantize(Decimal("0.01"))

            self._rows = [
                {
                    "total_tickets": len(matches),
                    "unassigned_count": unassigned,
                    "avg_csat_rating": _avg_dec(csat_vals),
                    "avg_first_response_minutes": _avg_dec(first_resp_mins),
                    "avg_resolution_minutes": _avg_dec(res_mins),
                    "by_status": by_status,
                    "by_priority": by_priority,
                    "by_category": by_category,
                    "by_channel": by_channel,
                }
            ]
            return

        if "SELECT id FROM tickets WHERE id = %s AND org_id = %s AND customer_id = %s" in norm_sql:
            tid, oid, cid = str(params[0]), str(params[1]), str(params[2])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(tid)
            if t and t["org_id"] == oid and t["customer_id"] == cid:
                self._rows = [{"id": t["id"]}]
            return

        if "SELECT id FROM tickets WHERE id = %s AND org_id = %s" in norm_sql:
            tid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(tid)
            if t and t["org_id"] == oid:
                self._rows = [{"id": t["id"]}]
            return

        def _ticket_with_messages(ticket_obj: dict[str, Any]) -> dict[str, Any]:
            rec = dict(ticket_obj)
            if "AS messages" in norm_sql:
                msgs = [
                    dict(m)
                    for m in st.ticket_messages
                    if m["ticket_id"] == ticket_obj["id"] and m["org_id"] == ticket_obj["org_id"]
                ]
                msgs.sort(key=lambda m: m["created_at"])
                rec["messages"] = msgs
            return rec

        if "FROM tickets WHERE id = %s AND org_id = %s AND customer_id = %s" in norm_sql:
            tid, oid, cid = str(params[0]), str(params[1]), str(params[2])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(tid)
            if t and t["org_id"] == oid and t["customer_id"] == cid:
                self._rows = [_ticket_with_messages(t)]
            return

        if "FROM tickets WHERE id = %s AND org_id = %s" in norm_sql:
            tid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(tid)
            if t and t["org_id"] == oid:
                self._rows = [_ticket_with_messages(t)]
            return

        if (
            "FROM tickets WHERE " in norm_sql
            and "id = %s AND org_id = %s" not in norm_sql
            and (
                norm_sql.startswith("SELECT COUNT(*) AS total_count FROM tickets")
                or norm_sql.startswith("SELECT 1 FROM tickets")
                or "ORDER BY " in norm_sql
            )
        ):
            idx = 0
            oid = str(params[idx]); idx += 1
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            cust_filter = None
            if "customer_id = %s" in norm_sql:
                cust_filter = str(params[idx]); idx += 1
            unassigned_only = "assigned_agent_id IS NULL" in norm_sql
            agent_filter = None
            if not unassigned_only and "assigned_agent_id = %s" in norm_sql:
                agent_filter = str(params[idx]); idx += 1
            status_filter = None
            if "LOWER(status) = %s" in norm_sql:
                status_filter = str(params[idx]).lower(); idx += 1
            priority_filter = None
            if "LOWER(priority) = %s" in norm_sql:
                priority_filter = str(params[idx]).lower(); idx += 1
            category_filter = None
            if "LOWER(category) = %s" in norm_sql:
                category_filter = str(params[idx]).lower(); idx += 1
            channel_filter = None
            if "LOWER(channel) = %s" in norm_sql:
                channel_filter = str(params[idx]).lower(); idx += 1
            product_term = None
            if "product_name ILIKE %s" in norm_sql:
                product_term = str(params[idx]).strip("%").lower(); idx += 1
            created_after = None
            if "created_at >= %s" in norm_sql:
                created_after = params[idx]; idx += 1
            created_before = None
            if "created_at <= %s" in norm_sql:
                created_before = params[idx]; idx += 1
            query_term = None
            if "(title ILIKE %s OR description ILIKE %s)" in norm_sql:
                raw_pat = str(params[idx])
                idx += 2
                query_term = raw_pat.strip("%").lower()

            matches = []
            for t in st.tickets.values():
                if t["org_id"] != oid:
                    continue
                if cust_filter is not None and t["customer_id"] != cust_filter:
                    continue
                if unassigned_only and t.get("assigned_agent_id") is not None:
                    continue
                if agent_filter is not None and t.get("assigned_agent_id") != agent_filter:
                    continue
                if status_filter is not None and t["status"].lower() != status_filter:
                    continue
                if priority_filter is not None and t["priority"].lower() != priority_filter:
                    continue
                if category_filter is not None and t["category"].lower() != category_filter:
                    continue
                if channel_filter is not None and str(t.get("channel") or "").lower() != channel_filter:
                    continue
                if product_term is not None and product_term not in str(t.get("product_name") or "").lower():
                    continue
                if created_after is not None and t["created_at"] < created_after:
                    continue
                if created_before is not None and t["created_at"] > created_before:
                    continue
                if query_term is not None:
                    if query_term not in t["title"].lower() and query_term not in t["description"].lower():
                        continue
                matches.append(dict(t))

            if norm_sql.startswith("SELECT COUNT(*) AS total_count FROM tickets"):
                self._rows = [{"total_count": len(matches)}]
                return

            ks_match = re.search(r"\((\w+), (\w+)\) ([<>]) \(%s, %s\)", norm_sql)
            if ks_match:
                c1, c2, op = ks_match.group(1), ks_match.group(2), ks_match.group(3)
                k1, k2 = params[idx], params[idx + 1]
                idx += 2
                matches = [
                    r for r in matches
                    if (((r.get(c1), str(r.get(c2))) < (k1, str(k2))) if op == "<" else ((r.get(c1), str(r.get(c2))) > (k1, str(k2))))
                ]

            if norm_sql.startswith("SELECT 1 FROM tickets"):
                self._rows = [{"?column?": 1}] if matches else []
                return

            if "ORDER BY updated_at ASC" in norm_sql:
                matches.sort(key=lambda r: (r["updated_at"], str(r["id"])))
            elif "ORDER BY updated_at DESC" in norm_sql:
                matches.sort(key=lambda r: (r["updated_at"], str(r["id"])), reverse=True)
            elif "ORDER BY created_at ASC" in norm_sql:
                matches.sort(key=lambda r: (r["created_at"], str(r["id"])))
            else:
                matches.sort(key=lambda r: (r["created_at"], str(r["id"])), reverse=True)

            limit = int(params[idx]); idx += 1
            offset = int(params[idx]) if idx < len(params) else 0
            self._rows = matches[offset : offset + limit]
            return

        if norm_sql.startswith("INSERT INTO org_routing_settings "):
            oid = str(params[0])
            if oid not in st.org_routing_settings:
                st.org_routing_settings[oid] = {
                    "org_id": oid,
                    "auto_assign_enabled": True,
                    "strategy": "round_robin",
                    "assign_on_escalation_only": False,
                }
            return

        if "FROM org_routing_settings WHERE org_id = %s" in norm_sql:
            oid = str(params[0])
            row = st.org_routing_settings.get(oid)
            self._rows = [dict(row)] if row else []
            return

        if norm_sql.startswith("INSERT INTO org_routing_state "):
            oid = str(params[0])
            if oid not in st.org_routing_state:
                st.org_routing_state[oid] = {"org_id": oid, "last_assigned_agent_id": None}
            return

        if "FROM org_routing_state WHERE org_id = %s" in norm_sql:
            oid = str(params[0])
            row = st.org_routing_state.get(oid)
            self._rows = [dict(row)] if row else []
            return

        if norm_sql.startswith("UPDATE org_routing_state SET last_assigned_agent_id = %s"):
            agent_id, oid = str(params[0]), str(params[1])
            if oid in st.org_routing_state:
                st.org_routing_state[oid]["last_assigned_agent_id"] = agent_id
            return

        if "FROM tickets WHERE org_id = %s AND customer_id = %s AND status IN ('open', 'in_progress') AND LOWER(TRIM(title)) = LOWER(TRIM(%s))" in norm_sql:
            oid, cid, title_val = str(params[0]), str(params[1]), str(params[2]).strip().lower()
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            for t in st.tickets.values():
                if (
                    t["org_id"] == oid
                    and t["customer_id"] == cid
                    and t["status"] in ("open", "in_progress")
                    and str(t.get("title") or "").strip().lower() == title_val
                ):
                    self._rows = [{"id": t["id"]}]
                    return
            self._rows = []
            return

        if "SELECT COUNT(*) AS recent_count FROM tickets" in norm_sql:
            oid, cid = str(params[0]), str(params[1])
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)
            cnt = sum(
                1
                for t in st.tickets.values()
                if t["org_id"] == oid and t["customer_id"] == cid and t["created_at"] >= cutoff
            )
            self._rows = [{"recent_count": cnt}]
            return

        if norm_sql.startswith("INSERT INTO tickets "):
            new_id, oid, cid, assigned_agent_id, title, desc, cat, prio, channel, prod = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                raise RuntimeError("RLS violation on tickets insert")
            now = datetime.now(timezone.utc)
            ticket = {
                "id": str(new_id),
                "org_id": str(oid),
                "customer_id": str(cid),
                "assigned_agent_id": str(assigned_agent_id) if assigned_agent_id is not None else None,
                "title": title,
                "description": desc,
                "status": "open",
                "priority": prio,
                "category": cat,
                "channel": channel,
                "product_name": prod,
                "csat_rating": None,
                "resolution": None,
                "first_response_at": None,
                "resolved_at": None,
                "created_at": now,
                "updated_at": now,
            }
            st.tickets[ticket["id"]] = ticket
            self._rows = [dict(ticket)]
            return

        if norm_sql.startswith("UPDATE tickets SET status = %s"):
            target_status, resolution, _target_again, tid, oid = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(str(tid))
            if t and t["org_id"] == str(oid):
                now = datetime.now(timezone.utc)
                t["status"] = target_status
                if resolution is not None:
                    t["resolution"] = resolution
                if target_status == "resolved" and t["resolved_at"] is None:
                    t["resolved_at"] = now
                t["updated_at"] = now
                self._rows = [dict(t)]
            return

        if norm_sql.startswith("UPDATE tickets SET first_response_at = "):
            tid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            t = st.tickets.get(tid)
            if t and t["org_id"] == oid:
                now = datetime.now(timezone.utc)
                if t["first_response_at"] is None:
                    t["first_response_at"] = now
                t["updated_at"] = now
            return

        if "FROM ticket_messages WHERE ticket_id = %s AND org_id = %s" in norm_sql:
            tid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            matches = [
                dict(m) for m in st.ticket_messages if m["ticket_id"] == tid and m["org_id"] == oid
            ]
            if norm_sql.startswith("SELECT COUNT(*) AS total_count FROM ticket_messages"):
                self._rows = [{"total_count": len(matches)}]
                return
            idx = 2
            ks_match = re.search(r"\((\w+), (\w+)\) ([<>]) \(%s, %s\)", norm_sql)
            if ks_match:
                c1, c2, op = ks_match.group(1), ks_match.group(2), ks_match.group(3)
                k1, k2 = params[idx], params[idx + 1]
                idx += 2
                matches = [
                    r for r in matches
                    if (((r.get(c1), str(r.get(c2))) < (k1, str(k2))) if op == "<" else ((r.get(c1), str(r.get(c2))) > (k1, str(k2))))
                ]
            if norm_sql.startswith("SELECT 1 FROM ticket_messages"):
                self._rows = [{"?column?": 1}] if matches else []
                return
            if "ORDER BY created_at DESC" in norm_sql:
                matches.sort(key=lambda m: (m["created_at"], str(m["id"])), reverse=True)
            else:
                matches.sort(key=lambda m: (m["created_at"], str(m["id"])))
            limit = int(params[idx]); idx += 1
            offset = int(params[idx]) if idx < len(params) else 0
            self._rows = matches[offset : offset + limit]
            return

        if "FROM ticket_notes WHERE ticket_id = %s AND org_id = %s" in norm_sql:
            tid, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            matches = [
                dict(n) for n in st.notes if n["ticket_id"] == tid and n["org_id"] == oid
            ]
            if norm_sql.startswith("SELECT COUNT(*) AS total_count FROM ticket_notes"):
                self._rows = [{"total_count": len(matches)}]
                return
            idx = 2
            ks_match = re.search(r"\((\w+), (\w+)\) ([<>]) \(%s, %s\)", norm_sql)
            if ks_match:
                c1, c2, op = ks_match.group(1), ks_match.group(2), ks_match.group(3)
                k1, k2 = params[idx], params[idx + 1]
                idx += 2
                matches = [
                    r for r in matches
                    if (((r.get(c1), str(r.get(c2))) < (k1, str(k2))) if op == "<" else ((r.get(c1), str(r.get(c2))) > (k1, str(k2))))
                ]
            if norm_sql.startswith("SELECT 1 FROM ticket_notes"):
                self._rows = [{"?column?": 1}] if matches else []
                return
            if "ORDER BY created_at DESC" in norm_sql:
                matches.sort(key=lambda n: (n["created_at"], str(n["id"])), reverse=True)
            else:
                matches.sort(key=lambda n: (n["created_at"], str(n["id"])))
            limit = int(params[idx]); idx += 1
            offset = int(params[idx]) if idx < len(params) else 0
            self._rows = matches[offset : offset + limit]
            return

        if norm_sql.startswith("INSERT INTO ticket_notes "):
            note_id, oid, tid, author_id, note_text = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                raise RuntimeError("RLS violation on ticket_notes insert")
            now = datetime.now(timezone.utc)
            rec = {
                "id": str(note_id),
                "ticket_id": str(tid),
                "org_id": str(oid),
                "author_id": str(author_id),
                "note": note_text,
                "created_at": now,
            }
            st.notes.append(rec)
            self._rows = [dict(rec)]
            return

        if norm_sql.startswith("INSERT INTO ticket_messages "):
            msg_id, oid, tid, sender_type, sender_id, body = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                raise RuntimeError("RLS violation on ticket_messages insert")
            now = datetime.now(timezone.utc)
            rec = {
                "id": str(msg_id),
                "org_id": str(oid),
                "ticket_id": str(tid),
                "sender_type": str(sender_type),
                "sender_id": str(sender_id) if sender_id is not None else None,
                "body": body,
                "created_at": now,
            }
            st.ticket_messages.append(rec)
            self._rows = [dict(rec)]
            return

        # Audit log idempotency / approval replay checks
        if "FROM audit_logs" in norm_sql and "details->>'idempotency_key' = %s" in norm_sql:
            if len(params) == 3:
                oid, action_val, idemp = str(params[0]), str(params[1]), str(params[2])
            else:
                oid, idemp = str(params[0]), str(params[1])
                action_val = "refund.issue"
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            for entry in st.audit_logs:
                if (
                    entry["org_id"] == oid
                    and entry["action"] == action_val
                    and (entry.get("details") or {}).get("idempotency_key") == idemp
                ):
                    self._rows = [dict(entry)]
                    return
            return

        if "FROM audit_logs" in norm_sql and "details->>'approval_signature' = %s" in norm_sql:
            oid, sig = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            for entry in st.audit_logs:
                if (
                    entry["org_id"] == oid
                    and entry["action"] == "refund.issue"
                    and (entry.get("details") or {}).get("approval_signature") == sig
                ):
                    self._rows = [{"id": entry["id"]}]
                    return
            return

        # Invoices queries
        if "FROM invoices WHERE id = %s AND org_id = %s AND customer_id = %s" in norm_sql:
            inv_id, oid, cid = str(params[0]), str(params[1]), str(params[2])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            inv = st.invoices.get(inv_id)
            if inv and inv["org_id"] == oid and inv["customer_id"] == cid:
                self._rows = [dict(inv)]
            return

        if "FROM invoices WHERE id = %s AND org_id = %s" in norm_sql:
            inv_id, oid = str(params[0]), str(params[1])
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            inv = st.invoices.get(inv_id)
            if inv and inv["org_id"] == oid:
                self._rows = [dict(inv)]
            return

        if (
            "FROM invoices WHERE " in norm_sql
            and "id = %s AND org_id = %s" not in norm_sql
            and (
                norm_sql.startswith("SELECT COUNT(*) AS total_count FROM invoices")
                or norm_sql.startswith("SELECT 1 FROM invoices")
                or "ORDER BY " in norm_sql
            )
        ):
            idx = 0
            oid = str(params[idx]); idx += 1
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            cust_filter = None
            if "customer_id = %s" in norm_sql:
                cust_filter = str(params[idx]); idx += 1
            ticket_filter = None
            if "ticket_id = %s" in norm_sql:
                ticket_filter = str(params[idx]); idx += 1
            status_filter = None
            if "LOWER(status) = %s" in norm_sql:
                status_filter = str(params[idx]).lower(); idx += 1
            product_term = None
            if "product_name ILIKE %s" in norm_sql:
                product_term = str(params[idx]).strip("%").lower(); idx += 1

            matches = []
            for inv in st.invoices.values():
                if inv["org_id"] != oid:
                    continue
                if cust_filter is not None and inv["customer_id"] != cust_filter:
                    continue
                if ticket_filter is not None and inv.get("ticket_id") != ticket_filter:
                    continue
                if status_filter is not None and str(inv["status"]).lower() != status_filter:
                    continue
                if product_term is not None and product_term not in str(inv.get("product_name") or "").lower():
                    continue
                matches.append(dict(inv))

            if norm_sql.startswith("SELECT COUNT(*) AS total_count FROM invoices"):
                self._rows = [{"total_count": len(matches)}]
                return

            ks_match = re.search(r"\((\w+), (\w+)\) ([<>]) \(%s, %s\)", norm_sql)
            if ks_match:
                c1, c2, op = ks_match.group(1), ks_match.group(2), ks_match.group(3)
                k1, k2 = params[idx], params[idx + 1]
                idx += 2
                matches = [
                    r for r in matches
                    if (((r.get(c1), str(r.get(c2))) < (k1, str(k2))) if op == "<" else ((r.get(c1), str(r.get(c2))) > (k1, str(k2))))
                ]

            if norm_sql.startswith("SELECT 1 FROM invoices"):
                self._rows = [{"?column?": 1}] if matches else []
                return

            if "ORDER BY amount ASC" in norm_sql:
                matches.sort(key=lambda r: (Decimal(str(r["amount"])), str(r["id"])))
            elif "ORDER BY amount DESC" in norm_sql:
                matches.sort(key=lambda r: (Decimal(str(r["amount"])), str(r["id"])), reverse=True)
            elif "ORDER BY created_at ASC" in norm_sql:
                matches.sort(key=lambda r: (r.get("created_at") or r["updated_at"], str(r["id"])))
            else:
                matches.sort(key=lambda r: (r.get("created_at") or r["updated_at"], str(r["id"])), reverse=True)

            limit = int(params[idx]); idx += 1
            offset = int(params[idx]) if idx < len(params) else 0
            self._rows = matches[offset : offset + limit]
            return

        if norm_sql.startswith("UPDATE invoices SET refunded_amount = %s"):
            new_ref, new_status, inv_id, oid = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                return
            inv = st.invoices.get(str(inv_id))
            if inv and inv["org_id"] == str(oid):
                inv["refunded_amount"] = Decimal(str(new_ref))
                inv["status"] = new_status
                inv["updated_at"] = datetime.now(timezone.utc)
            return

        if norm_sql.startswith("INSERT INTO audit_logs "):
            audit_id, oid, actor_id, res_id, details_json = params
            if self._conn.rls_org_id and self._conn.rls_org_id != oid:
                raise RuntimeError("RLS violation on audit_logs insert")
            m = re.search(r"VALUES\s*\([^,]+,\s*[^,]+,\s*[^,]+,\s*'([^']+)'\s*,\s*'([^']+)'", norm_sql)
            action_name = m.group(1) if m else "refund.issue"
            resource_type = m.group(2) if m else "invoices"
            details = json.loads(details_json) if isinstance(details_json, str) else dict(details_json)
            entry = {
                "id": str(audit_id),
                "org_id": str(oid),
                "actor_id": str(actor_id) if actor_id is not None else None,
                "action": action_name,
                "resource_type": resource_type,
                "resource_id": str(res_id) if res_id is not None else None,
                "details": details,
                "created_at": datetime.now(timezone.utc),
            }
            st.audit_logs.append(entry)
            return

        raise NotImplementedError(f"Unhandled mock SQL: {norm_sql}")


class MockAsyncConnection:
    def __init__(self, state: MockPostgresState) -> None:
        self.state = state
        self.rls_org_id: Optional[str] = None

    async def __aenter__(self) -> MockAsyncConnection:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def transaction(self) -> _MockTransaction:
        return _MockTransaction(self)

    def cursor(self) -> _MockCursor:
        return _MockCursor(self)


def build_mock_db(state: Optional[MockPostgresState] = None) -> tuple[Any, MockPostgresState]:
    """Create a connection factory backed by an isolated in-memory MockPostgresState."""
    st = state or MockPostgresState()

    def factory() -> MockAsyncConnection:
        return MockAsyncConnection(st)

    return factory, st
