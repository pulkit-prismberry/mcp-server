"""Configuration settings for the MCP server and direct PostgreSQL execution."""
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
    SERVER_NAME: str = os.getenv("MCP_SERVER_NAME", "Multi-Tenant Support AI")
    DATA_DIR: Path = BASE_DIR / "data"

    # MCP Server Transport (stdio default; streamable-http / sse for GUI Inspectors & HTTP clients)
    MCP_TRANSPORT: str = os.getenv("MCP_TRANSPORT", "stdio").strip().lower()
    MCP_HOST: str = os.getenv("MCP_HOST", "127.0.0.1")
    MCP_PORT: int = int(os.getenv("MCP_PORT", "8001"))

    # Direct PostgreSQL Database Integration (AWS RDS / Neon / Local PostgreSQL)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "")
    DB_SSL_MODE: str = os.getenv("DB_SSL_MODE", "")
    DB_SSL_ROOT_CERT: str = os.getenv("DB_SSL_ROOT_CERT", "")
    DB_CONNECT_TIMEOUT: float = float(os.getenv("DB_CONNECT_TIMEOUT", "10.0"))
    # CONTRACTS v4.1 RDS pool budget: keep per-service pool bounded (DB_POOL_SIZE=5)
    DB_POOL_MIN_SIZE: int = max(1, int(os.getenv("DB_POOL_MIN_SIZE", "1")))
    DB_POOL_SIZE: int = max(1, int(os.getenv("DB_POOL_SIZE", "5")))

    # Token / Context verification mode: 'auto' | 'database' | 'local' ('remote'/'db' map to 'database')
    VERIFY_TOKEN_MODE: str = os.getenv("VERIFY_TOKEN_MODE", "auto").lower()
    REQUIRE_AUTH_CONTEXT: bool = os.getenv("REQUIRE_AUTH_CONTEXT", "true").lower() in ("true", "1", "yes")
    # CONTRACTS v4.1: accept pre-resolved caller context propagated via MCP _meta / X-User-Context
    ALLOW_META_CONTEXT: bool = os.getenv("ALLOW_META_CONTEXT", "true").lower() in ("true", "1", "yes")
    INTERNAL_SERVICE_KEY: str = os.getenv("INTERNAL_SERVICE_KEY", "").strip()

    # CONTRACTS v4.1 Hybrid Billing Authority (`issue_refund` delegation to support_ai-backend)
    BACKEND_URL: str = os.getenv("BACKEND_URL", "").strip().rstrip("/")
    BACKEND_TIMEOUT: float = float(os.getenv("BACKEND_TIMEOUT", "15.0"))
    # 'auto' (use Backend HTTP when BACKEND_URL is set, else DB fallback) | 'backend' | 'database'
    REFUND_EXECUTION_MODE: str = os.getenv("REFUND_EXECUTION_MODE", "auto").strip().lower()

    # JWT Settings (HS256 pinned)
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "dev-secret-key-change-in-production-min-32-chars")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_ISSUER: str = os.getenv("JWT_ISSUER", "support-ai-backend")
    JWT_AUDIENCE: str = os.getenv("JWT_AUDIENCE", "support-ai-services")


settings = Settings()
