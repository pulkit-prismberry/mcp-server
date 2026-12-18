"""Configuration settings for the MCP server and direct PostgreSQL execution (Contract v4.1)."""
import os
from dataclasses import dataclass
from pathlib import Path

# Load .env file if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Settings:
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development").strip().lower()
    SERVER_NAME: str = os.getenv("MCP_SERVER_NAME", "Multi-Tenant Support AI")
    DATA_DIR: Path = BASE_DIR / "data"

    # MCP Server Transport (CONTRACTS v4.1 defaults to streamable-http /mcp; stdio is local dev fallback)
    MCP_TRANSPORT: str = os.getenv("MCP_TRANSPORT", "streamable-http").strip().lower()
    MCP_HOST: str = os.getenv("MCP_HOST", "127.0.0.1")
    MCP_PORT: int = int(os.getenv("MCP_PORT", "8001"))
    MCP_ALLOWED_HOSTS: str = os.getenv("MCP_ALLOWED_HOSTS", "").strip()
    MCP_ALLOWED_ORIGINS: str = os.getenv("MCP_ALLOWED_ORIGINS", "").strip()

    # Direct PostgreSQL Database Integration (AWS RDS / Neon / Local PostgreSQL)
    USE_RDS: bool = os.getenv("USE_RDS", "true").strip().lower() not in ("false", "0", "no")
    LOCAL_DATABASE_URL: str = os.getenv(
        "LOCAL_DATABASE_URL",
        "postgresql://app_user:app_pass@localhost:5433/support_ai_db?sslmode=disable",
    )
    DATABASE_URL: str = (
        os.getenv("DATABASE_URL", "")
        if os.getenv("USE_RDS", "true").strip().lower() not in ("false", "0", "no")
        else os.getenv(
            "LOCAL_DATABASE_URL",
            "postgresql://app_user:app_pass@localhost:5433/support_ai_db?sslmode=disable",
        )
    )
    DB_SSL_MODE: str = (
        os.getenv("DB_SSL_MODE", "")
        if os.getenv("USE_RDS", "true").strip().lower() not in ("false", "0", "no")
        else os.getenv("LOCAL_DB_SSL_MODE", "disable")
    )
    DB_SSL_ROOT_CERT: str = os.getenv("DB_SSL_ROOT_CERT", "")
    DB_CONNECT_TIMEOUT: float = float(os.getenv("DB_CONNECT_TIMEOUT", "10.0"))
    # CONTRACTS v4.1 RDS pool budget: keep per-service pool bounded (DB_POOL_SIZE=5)
    DB_POOL_MIN_SIZE: int = max(1, int(os.getenv("DB_POOL_MIN_SIZE", "1")))
    DB_POOL_SIZE: int = max(1, int(os.getenv("DB_POOL_SIZE", "5")))

    # Fail-closed v4.1 service authentication & propagated caller context (Backend is sole JWT authority)
    REQUIRE_AUTH_CONTEXT: bool = True
    ALLOW_META_CONTEXT: bool = os.getenv("ALLOW_META_CONTEXT", "true").lower() in ("true", "1", "yes")
    INTERNAL_SERVICE_KEY: str = os.getenv("INTERNAL_SERVICE_KEY", "").strip()
    INTERNAL_SERVICE_ID: str = os.getenv("INTERNAL_SERVICE_ID", "mcp-service").strip() or "mcp-service"

    # CONTRACTS v4.1 Backend Financial Authority (`issue_refund` delegates strictly to Backend)
    BACKEND_URL: str = os.getenv("BACKEND_URL", "").strip().rstrip("/")
    BACKEND_TIMEOUT: float = float(os.getenv("BACKEND_TIMEOUT", "15.0"))

    # Cursor-Based Keyset Pagination Controls
    DEFAULT_PAGE_SIZE: int = max(1, int(os.getenv("DEFAULT_PAGE_SIZE", "10")))
    MAX_PAGE_SIZE: int = max(1, int(os.getenv("MAX_PAGE_SIZE", "50")))
    PAGINATION_CURSOR_TTL_SECONDS: int = max(60, int(os.getenv("PAGINATION_CURSOR_TTL_SECONDS", "3600")))
    PAGINATION_COUNT_STATEMENT_TIMEOUT_MS: int = max(100, int(os.getenv("PAGINATION_COUNT_STATEMENT_TIMEOUT_MS", "1500")))


def require_internal_service_key() -> str:
    """Return configured non-empty INTERNAL_SERVICE_KEY or raise RuntimeError (fail-closed)."""
    key = (settings.INTERNAL_SERVICE_KEY or "").strip()
    if not key:
        raise RuntimeError(
            "INTERNAL_SERVICE_KEY must be set to a non-empty secret before starting MCP in production."
        )
    return key


settings = Settings()
