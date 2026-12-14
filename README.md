# Multi-Tenant Support AI - MCP Server

A Model Context Protocol (MCP) server built with `FastMCP` (`mcp>=1.3.0`) providing AI agents and MCP Inspectors with **8 canonical business tools + 3 health probes**, conforming to **Team Contract v4.1** ([CONTRACTS.md](CONTRACTS.md)).

## Key Architecture Highlights (`v4.1`)

- **Streamable HTTP Default (`/mcp`) with Pre-Init Security (`server.py`):** Defaults to `streamable-http` (`POST`/`GET`/`DELETE /mcp`) with `--transport stdio` preserved for local CLI development. Configures `host`, `port`, and `TransportSecuritySettings` (DNS-rebinding `allowed_hosts`/`allowed_origins`) *before* `FastMCP(...)` instantiation and wraps HTTP endpoints in fail-closed `_ServiceAuthHTTPMiddleware`.
- **Fail-Closed Service Auth & Zero-JWT Context Propagation (`utils/auth.py`, `utils/rbac.py`):** Backend is the sole user JWT authority; MCP has **zero** `PyJWT` / `JWT_SECRET_KEY` user-token validation paths. Every caller MUST present a matching non-empty `INTERNAL_SERVICE_KEY` (`X-Internal-Service-Key` over HTTP or `meta.internal_service_key` on STDIO; `_meta` can never bypass HTTP header checks) plus pre-resolved `UserContext` (`X-User-Context` or `meta.context`). Missing/empty expected keys reject `401 UNAUTHORIZED`; mismatched keys reject `403 FORBIDDEN`.
- **Pooled Direct PostgreSQL (`db/connection.py`):** Uses `psycopg_pool.AsyncConnectionPool` bounded to `DB_POOL_MIN_SIZE=1` and `DB_POOL_SIZE=5`, executing transaction-local `SELECT set_config('app.current_org_id', %s, true)` as non-superuser `app_user` (`FORCE ROW LEVEL SECURITY`).
- **Prompt-Injection Hardening & Python RBAC:** Auth fields never appear in LLM tool schemas; `@require_permissions` strips injected identity/auth kwargs (`org_id`, `user_id`, `tenant_id`, `user_context`, `context`, `caller_context`, `session_token`, `auth_token`, `authorization`, `internal_service_key`, `x_internal_service_key`, `permissions`, `role`, `authorized_kb_tiers`) and enforces canonical permissions + `customer_id` ownership before DB or Backend calls.
- **Backend-Only Financial Authority (`issue_refund` via `services/billing_client.py`):** Refunds never execute locally in SQL. `issue_refund` delegates strictly to `POST {BACKEND_URL}/api/v1/internal/invoices/{invoice_id}/refund` using Backend `0f5dc1e` timestamped HMAC-SHA256 headers (`X-Service-Id`, `X-Timestamp`, `X-Service-Signature`), enforces `idempotency_key` (arg or out-of-band `_REQUEST_IDEMPOTENCY_KEY` via `Idempotency-Key` / `_meta.idempotency_key`, min 8 chars), returns `REQUIRES_APPROVAL` for `> $100.00` without `approval_token` (or forwards `approval_token` to Backend), and returns `SERVICE_UNAVAILABLE` if Backend is unconfigured or unreachable.

---

## Project Structure

```text
mcp-server/
├── CHANGELOG.md           # Release history (including v4.1.0 security & contract hardening)
├── CONTRACTS.md           # Team Contract v4.1 Locked specification
├── DEVELOPER_NOTES.md     # Technical & architectural developer notes
├── MCP_TOOLS_CATALOG.md   # Detailed MCP tools, RBAC & SQL/HTTP catalog
├── pyproject.toml         # PEP 621 dependencies (psycopg, psycopg-pool, mcp, httpx) & pytest config
├── uv.lock                # Locked reproducible dependency graph
├── config.py              # Central environment settings & fail-closed INTERNAL_SERVICE_KEY helper
├── server.py              # FastMCP entrypoint (streamable-http /mcp default, --transport stdio)
├── db/
│   ├── connection.py      # AsyncConnectionPool, build_conninfo, RLS session & readiness
│   └── ticket_repository.py # Parameterized PostgreSQL queries + advisory idempotency (tickets/notes/messages)
├── services/
│   ├── billing_client.py  # HMAC-SHA256 client delegating refunds strictly to Backend
│   └── ticket_service.py  # Domain validation, defense-in-depth RBAC & service routing
├── tools/
│   ├── __init__.py        # Tool registration & exports (11 registered tools)
│   └── tickets.py         # FastMCP tool definitions with clean v4.1 schemas
├── utils/
│   ├── auth.py            # Fail-closed internal service key verification & caller context parsing
│   ├── rbac.py            # @require_permissions middleware & ContextVar isolation
│   └── responses.py       # Canonical success_response / error_response envelopes
├── data/
│   └── mock_identities.py # Seeded Alice, Bob, Charlie, Dave, Eve test contexts
├── scripts/
│   └── test_mcp_client.py # End-to-end stdio smoke script against configured PostgreSQL
└── tests/                 # Offline unit, security & HTTP transport tests (tests/mock_db.py)
```

---

## Getting Started

### 1. Install Dependencies (`uv` / `pyproject.toml`)

```bash
uv sync --locked
# Or using pip into .venv:
python -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

### 2. Configure Environment & AWS RDS SSL Cert

```bash
cp .env.example .env
curl -o global-bundle.pem https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
```

Configure `.env` with non-superuser `app_user` (never `postgres` in runtime) and a strong shared `INTERNAL_SERVICE_KEY`:

```env
ENVIRONMENT=development
DATABASE_URL=postgresql://app_user:<PASSWORD>@<RDS_HOST>:5432/support_ai_db?sslmode=verify-full&sslrootcert=./global-bundle.pem
DB_CONNECT_TIMEOUT=10.0
DB_POOL_MIN_SIZE=1
DB_POOL_SIZE=5

REQUIRE_AUTH_CONTEXT=true
ALLOW_META_CONTEXT=true
INTERNAL_SERVICE_KEY=CHANGE_ME_MIN_32_CHARS
INTERNAL_SERVICE_ID=mcp-service

BACKEND_URL=http://localhost:8000
BACKEND_TIMEOUT=15.0

MCP_TRANSPORT=streamable-http
MCP_HOST=127.0.0.1
MCP_PORT=8001
```

---

## Running the MCP Server & Testing with Inspector

### Streamable HTTP Transport (Production Default at `/mcp`)
```bash
uv run --no-sync python server.py --host 127.0.0.1 --port 8001
# Or explicit container/LAN binding with custom allowlisted hosts:
MCP_ALLOWED_HOSTS="localhost:*,127.0.0.1:*,mcp-server:*" ./.venv/bin/python server.py --host 0.0.0.0 --port 8001
```

Connect your inspector (`npx @mcpjam/inspector@latest` or `npx @modelcontextprotocol/inspector`) to `http://127.0.0.1:8001/mcp` and pass **both** custom HTTP headers:
- `X-Internal-Service-Key`: `<same secret as INTERNAL_SERVICE_KEY>`
- `X-User-Context`: one of the JSON caller contexts below:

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

### Local STDIO Mode (Explicit Local Dev Option)
```bash
./.venv/bin/python server.py --transport stdio
```

---

## Registered MCP Tools (11 Total)

| Tool | Type | Required Permission (`any`) | Behavior & Scope |
|---|---|---|---|
| `get_ticket_details` | Read | `ticket.read:org` \| `ticket.read:own` | Returns ticket fields + chronological public `messages` (`ticket_notes` excluded). |
| `search_tickets` | Read | `ticket.read:org` \| `ticket.read:own` | Case-insensitive `ILIKE` search returning `list[dict]` in `data` (`status`, `priority`, `category`, pagination). |
| `create_ticket` | Write | `ticket.write:org` \| `ticket.write:own` | Staff escalation requires valid org `customer_id`; customer auto-binds self. Supports `idempotency_key`. |
| `update_ticket_status` | Write | `ticket.status:update` \| `ticket.write:own` | Accepts standardized `resolution` field; staff state machine (`CONFLICT` on invalid); customer may only close own `resolved` ticket. Supports `idempotency_key` (with parameter-hash conflict detection). |
| `get_internal_notes` | Read | `ticket.note:read` | Staff-only private notes ordered by `created_at ASC` (`End_Customer` -> `403`). |
| `add_internal_note` | Write | `ticket.note:write` | Inserts staff whisper with `author_id = user_id`. Supports `idempotency_key`. |
| `add_ticket_message` | Write | `ticket.write:org` \| `ticket.write:own` | Posts public dialogue (`customer`, `support_agent`, `ai_agent`, `system`). Updates `first_response_at` on staff/AI reply. Supports `idempotency_key`. |
| `issue_refund` | Write | `refund.issue` | Strictly delegates via HMAC-SHA256 `POST /api/v1/internal/invoices/{id}/refund` on Backend (zero SQL fallback); requires `idempotency_key` (`>= 8` chars or `_REQUEST_IDEMPOTENCY_KEY`) and HITL `approval_token` for `> $100`. |
| `check_health` | Probe | None | Dependency probe returning `status`, `database`, and `version` (`"4.1.0"`). |
| `check_liveness` | Probe | None | Process liveness probe (`{"status": "alive"}`). |
| `check_readiness` | Probe | None | Verifies direct PostgreSQL pool connectivity (`SELECT 1`). |

---

## Verification

```bash
# Offline unit, security & HTTP transport suite (mocked PG pool & Backend transport)
uv run --no-sync python -m pytest -v

# Live end-to-end stdio smoke check against configured PostgreSQL/RDS
uv run --no-sync python scripts/test_mcp_client.py
```
