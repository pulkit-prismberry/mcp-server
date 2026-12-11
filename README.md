# Multi-Tenant Support AI - MCP Server

A Model Context Protocol (MCP) server built with `FastMCP` (`mcp>=1.3.0`) providing AI agents and MCP Inspectors with **8 canonical business tools + 3 health probes** over **PostgreSQL (`app_user` + `FORCE ROW LEVEL SECURITY`)**, conforming to **Team Contract v4.1** ([CONTRACTS.md](CONTRACTS.md)).

## Key Architecture Highlights (`v4.1`)

- **Pooled Direct PostgreSQL (`db/connection.py`):** Uses `psycopg_pool.AsyncConnectionPool` bounded to `DB_POOL_MIN_SIZE=1` and `DB_POOL_SIZE=5` (AWS RDS connection budget), prewarmed/closed cleanly around the server loop ([server.py](server.py)), executing transaction-local `SELECT set_config('app.current_org_id', %s, true)` as non-superuser `app_user`.
- **Zero-JWT `v4.1` Meta `context` + JWT Compatibility (`utils/auth.py`, `utils/rbac.py`):** Accepts pre-resolved caller context out-of-band via MCP `_meta["context"]` or HTTP `X-User-Context` (optionally gated by `INTERNAL_SERVICE_KEY`) with zero extra DB auth queries, while preserving Lean HS256 JWT verification (`Authorization: Bearer <jwt>`) for Inspector and legacy orchestrator callers.
- **Prompt-Injection Hardening & Python RBAC:** Auth fields never appear in LLM tool schemas; `@require_permissions` strips injected identity kwargs (`org_id`, `user_id`, `tenant_id`, `user_context`, `context`, `caller_context`, `session_token`, `auth_token`, `authorization`) and enforces canonical permissions + `customer_id` ownership in Python before any SQL executes.
- **Operation-Level Idempotency (`audit_logs` + `pg_advisory_xact_lock`):** `create_ticket`, `update_ticket_status`, `add_internal_note`, and `add_ticket_message` accept `idempotency_key` (as tool argument or via MCP `_meta["idempotency_key"]` / HTTP `Idempotency-Key`) for safe retry replay.
- **Hybrid Financial Authority (`issue_refund`):** Delegates refunds to `support_ai-backend` (`POST /api/v1/internal/invoices/{id}/refund` or `/api/v1/invoices/{id}/refund`) when `BACKEND_URL` is configured (`REFUND_EXECUTION_MODE=auto|backend`), or enforces **live** `users.is_active` + `role_permissions` re-checks inside the DB fallback transaction.

---

## Project Structure

```text
mcp-server/
├── CHANGELOG.md           # Release history (including v4.1.0 milestones)
├── CONTRACTS.md           # Team Contract v4.1 Locked specification
├── DEVELOPER_NOTES.md     # Deep technical & architectural developer notes
├── MCP_TOOLS_CATALOG.md   # Detailed MCP tools, RBAC & SQL catalog
├── config.py              # Central environment settings & pool/backend toggles
├── server.py              # FastMCP server entrypoint (stdio / streamable-http / sse)
├── db/
│   ├── connection.py      # AsyncConnectionPool, build_conninfo, RLS session & readiness
│   └── ticket_repository.py # Parameterized PostgreSQL queries + advisory idempotency
├── services/
│   ├── billing_client.py  # v4.1 HTTP delegation client for Backend refund authority
│   └── ticket_service.py  # Domain validation, defense-in-depth RBAC & routing
├── tools/
│   ├── __init__.py        # Tool registration & exports (11 registered tools)
│   └── tickets.py         # FastMCP tool definitions with clean schemas
├── utils/
│   ├── auth.py            # v4.1 meta context validation, JWT verification & HMAC tokens
│   ├── rbac.py            # @require_permissions middleware & ContextVar isolation
│   └── responses.py       # Canonical success_response / error_response envelopes
├── data/
│   └── mock_identities.py # Seeded Alice, Bob, Charlie, Dave, Eve test contexts
├── scripts/
│   └── test_mcp_client.py # End-to-end stdio verification script against live RDS
└── tests/                 # 119 offline unit & HTTP transport tests (tests/mock_db.py)
```

---

## Getting Started

### 1. Install Dependencies

```bash
python -m venv .venv
./.venv/bin/pip install -r requirements.txt
# Or with uv:
uv pip install --python .venv/bin/python -r requirements.txt
```

### 2. Configure Environment & AWS RDS SSL Cert

```bash
cp .env.example .env
curl -o global-bundle.pem https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
```

Configure `.env` with non-superuser `app_user` (never `postgres` in runtime):

```env
DATABASE_URL=postgresql://app_user:<PASSWORD>@<RDS_HOST>:5432/support_ai_db?sslmode=verify-full&sslrootcert=./global-bundle.pem
DB_CONNECT_TIMEOUT=10.0
DB_POOL_MIN_SIZE=1
DB_POOL_SIZE=5

VERIFY_TOKEN_MODE=database
REQUIRE_AUTH_CONTEXT=true
ALLOW_META_CONTEXT=true
INTERNAL_SERVICE_KEY=

BACKEND_URL=
BACKEND_TIMEOUT=15.0
REFUND_EXECUTION_MODE=auto
```

---

## Running the MCP Server & Testing with Inspector

### Stdio Transport (Default for Orchestrators)
```bash
./.venv/bin/python server.py
```

### Streamable HTTP Transport (for MCPJam Inspector / ModelContextProtocol Inspector)
```bash
./.venv/bin/python server.py --transport streamable-http --host 127.0.0.1 --port 8001
```

Connect your inspector (`npx @mcpjam/inspector@latest` or `npx @modelcontextprotocol/inspector`) to `http://127.0.0.1:8001/mcp` and pass **`X-User-Context`** as a custom HTTP header:

- **Charlie (`End_Customer`, Org A):**
  ```json
  {"user_id":"ccccccc1-1111-1111-1111-111111111111","org_id":"11111111-1111-1111-1111-111111111111","customer_id":"ccccccc2-2222-2222-2222-222222222222","role":"End_Customer","permissions":["ticket.read:own","ticket.write:own","kb.read:public"]}
  ```
- **Bob (`Support_Agent`, Org A):**
  ```json
  {"user_id":"bbbbbbb1-1111-1111-1111-111111111111","org_id":"11111111-1111-1111-1111-111111111111","customer_id":null,"role":"Support_Agent","permissions":["ticket.read:org","ticket.write:org","ticket.status:update","ticket.note:read","ticket.note:write","refund.issue","kb.read:public","kb.read:internal_staff"]}
  ```
- **Alice (`Org_Admin`, Org A):**
  ```json
  {"user_id":"aaaaaaa1-1111-1111-1111-111111111111","org_id":"11111111-1111-1111-1111-111111111111","customer_id":null,"role":"Org_Admin","permissions":["*"]}
  ```

---

## Registered MCP Tools (11 Total)

| Tool | Type | Required Permission (`any`) | Behavior & Scope |
|---|---|---|---|
| `get_ticket_details` | Read | `ticket.read:org` \| `ticket.read:own` | Returns ticket fields + chronological public `messages` (`ticket_notes` excluded). |
| `search_tickets` | Read | `ticket.read:org` \| `ticket.read:own` | Case-insensitive `ILIKE` search with `status`, `priority`, `category`, pagination. |
| `create_ticket` | Write | `ticket.write:org` \| `ticket.write:own` | Staff requires org `customer_id`; customer auto-binds self. Supports `idempotency_key`. |
| `update_ticket_status` | Write | `ticket.status:update` \| `ticket.read:own` \| `ticket.write:own` | Staff state machine (`CONFLICT` on invalid); customer may only close own `resolved` ticket. Supports `idempotency_key`. |
| `get_internal_notes` | Read | `ticket.note:read` | Staff-only private notes ordered by `created_at ASC` (`End_Customer` -> `403`). |
| `add_internal_note` | Write | `ticket.note:write` | Inserts staff whisper with `author_id = user_id`. Supports `idempotency_key`. |
| `add_ticket_message` | Write | `ticket.write:org` \| `ticket.write:own` | Posts public dialogue (`customer`, `support_agent`, `ai_agent`, `system`). Updates `first_response_at` on staff/AI reply. Supports `idempotency_key`. |
| `issue_refund` | Write | `refund.issue` | Delegates to `support_ai-backend` when `BACKEND_URL` is configured, else re-checks live DB `is_active` & `refund.issue`; requires HITL (`> $100`). |
| `check_health` | Probe | None | Dependency probe returning `status`, `database`, and `version` (`"4.1.0"`). |
| `check_liveness` | Probe | None | Process liveness probe (`{"status": "alive"}`). |
| `check_readiness` | Probe | None | Verifies direct PostgreSQL pool connectivity (`SELECT 1`). |

---

## Verification

```bash
# Offline unit & contract suite (119 tests, mocked PG pool & HTTP transport)
./.venv/bin/python -m unittest discover -v tests

# Live end-to-end stdio verification against configured PostgreSQL/RDS
./.venv/bin/python scripts/test_mcp_client.py
```
