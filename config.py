"""Configuration settings for the MCP server and support_ai-backend HTTP integration."""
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

    # Support AI Backend REST API Integration
    BACKEND_URL: str = os.getenv("BACKEND_URL", "http://localhost:8000")
    BACKEND_TIMEOUT: float = float(os.getenv("BACKEND_TIMEOUT", "10.0"))

    # Contract v3.1 Section 2.C: User Context Resolution (GET /api/v1/auth/me)
    AUTH_ME_URL: str = os.getenv("AUTH_ME_URL", "")
    AUTH_VERIFY_URL: str = os.getenv("AUTH_VERIFY_URL", "")
    VERIFY_TOKEN_MODE: str = os.getenv("VERIFY_TOKEN_MODE", "auto").lower()
    VERIFY_TOKEN_TIMEOUT: float = float(os.getenv("VERIFY_TOKEN_TIMEOUT", "5.0"))
    REQUIRE_AUTH_CONTEXT: bool = os.getenv("REQUIRE_AUTH_CONTEXT", "true").lower() in ("true", "1", "yes")

    # JWT Settings (aligned with support_ai-backend)
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "dev-secret-key-change-in-production-min-32-chars")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_ISSUER: str = os.getenv("JWT_ISSUER", "support-ai-backend")
    JWT_AUDIENCE: str = os.getenv("JWT_AUDIENCE", "support-ai-services")


settings = Settings()
