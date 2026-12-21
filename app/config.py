from __future__ import annotations

from functools import lru_cache
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded strictly from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Database
    DATABASE_URL: str = "sqlite:///./licensing.db"

    # Secrets (must be overridden in production)
    LICENSE_PEPPER: str = ""
    SESSION_SIGNING_SECRET: str = ""
    API_HMAC_SECRET: str = ""
    ADMIN_API_KEY: str = ""

    # Security & Session Policy
    SESSION_TTL_SECONDS: int = 300
    REPLAY_WINDOW_SECONDS: int = 60
    RATE_LIMIT_REQUESTS: int = 30
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    REQUIRE_CLIENT_HMAC: bool = True

    # API Server
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000

    # Discord Bot
    DISCORD_BOT_TOKEN: str = ""
    DISCORD_GUILD_ID: int = 0
    DISCORD_ADMIN_IDS: str = ""

    # Discord Login Monitoring & OAuth2
    DISCORD_WEBHOOK_URL: str = ""
    DISCORD_CLIENT_ID: str = ""
    DISCORD_CLIENT_SECRET: str = ""
    DISCORD_OAUTH_REDIRECT_URI: str = "http://127.0.0.1:8000/api/v1/oauth/discord/callback"
    TRUSTED_PROXY_IPS: str = "127.0.0.1,::1"
    WEBHOOK_MAX_RETRIES: int = 3
    WEBHOOK_TIMEOUT_SECONDS: float = 5.0
    ACTIVITY_LOG_RETENTION_DAYS: int = 30

    # GitHub Database Backup
    GITHUB_BACKUP_TOKEN: str = ""
    GITHUB_BACKUP_REPO: str = ""
    GITHUB_BACKUP_BRANCH: str = "main"
    GITHUB_BACKUP_PATH: str = "backup.json"

    @field_validator("SESSION_TTL_SECONDS", "REPLAY_WINDOW_SECONDS", "RATE_LIMIT_REQUESTS", "RATE_LIMIT_WINDOW_SECONDS", "ACTIVITY_LOG_RETENTION_DAYS")
    @classmethod
    def _positive_int(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("Configuration value must be positive.")
        return v

    def admin_id_set(self) -> set[int]:
        """Parse comma-separated DISCORD_ADMIN_IDS into a set of integers."""
        if not self.DISCORD_ADMIN_IDS.strip():
            return set()
        result: set[int] = set()
        for part in self.DISCORD_ADMIN_IDS.split(","):
            cleaned = part.strip()
            if cleaned:
                result.add(int(cleaned))
        return result


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
