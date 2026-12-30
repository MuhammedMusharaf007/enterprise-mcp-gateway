"""Configuration management and secret redaction for Enterprise MCP Gateway."""

import re
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

GatewayMode = Literal["mock", "live"]
UserRole = Literal["viewer", "oncall_engineer", "admin"]
ChaosFaultSource = Literal["none", "telemetry_db", "github", "runbooks"]
ChaosFaultType = Literal[
    "none", "rate_limit", "timeout", "auth_error", "server_error", "slow_query"
]

_REPO_ROOT = Path(__file__).resolve().parents[2]

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]+\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\b(?:secret|ntn)_[A-Za-z0-9_-]+\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (
        re.compile(
            r"(?i)\b(postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://([^:/\s@]+):([^@\s]+)@"
        ),
        r"\1://\2:[REDACTED]@",
    ),
    (
        re.compile(r"(?i)\b(password|passwd|api[_-]?key|access_token)=([^\s&;\"']+)"),
        r"\1=[REDACTED]",
    ),
]


class GatewaySettings(BaseSettings):
    """Typed environment settings for the Enterprise MCP Gateway."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    gateway_mode: GatewayMode = "mock"
    user_role: UserRole = "oncall_engineer"
    connector_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    retry_max_attempts: int = Field(default=2, ge=0, le=5)
    retry_base_delay_seconds: float = Field(default=0.25, ge=0.0, le=5.0)
    retry_jitter_seconds: float = Field(default=0.05, ge=0.0, le=1.0)
    circuit_breaker_failure_threshold: int = Field(default=3, ge=1, le=20)
    circuit_breaker_cooldown_seconds: float = Field(default=30.0, gt=0.0, le=600.0)
    chaos_fault_source: ChaosFaultSource = "none"
    chaos_fault_type: ChaosFaultType = "none"
    chaos_slow_query_seconds: float = Field(default=0.35, ge=0.0, le=10.0)
    postgres_dsn: str = ""
    github_token: str = ""
    github_repo: str = "acme-corp/commerce-platform"
    github_allowed_repos: str = ""
    notion_api_key: str = ""
    notion_database_id: str = ""
    fixtures_dir: Path = Field(default_factory=lambda: _REPO_ROOT / "data" / "fixtures")
    telemetry_db_path: Path | None = None
    mock_latency_ms: int = Field(default=15, ge=0, le=2000)
    max_payload_bytes: int = Field(default=9500, ge=1024, le=102400)
    audit_log_path: Path = Field(default_factory=lambda: _REPO_ROOT / "logs" / "audit.jsonl")

    def resolved_telemetry_db_path(self) -> Path:
        """Return explicit telemetry DB path if set, otherwise default fixture DB path."""
        if self.telemetry_db_path is not None:
            return self.telemetry_db_path
        return self.fixtures_dir / "telemetry.db"

    def get_allowed_github_repos(self) -> set[str]:
        """Return the normalized allowlist of GitHub repositories (owner/repo)."""
        allowed: set[str] = set()
        if self.github_repo.strip():
            allowed.add(self.github_repo.strip())
        for entry in self.github_allowed_repos.split(","):
            cleaned = entry.strip()
            if cleaned:
                allowed.add(cleaned)
        return allowed


def get_settings() -> GatewaySettings:
    """Load current gateway settings from environment and optional .env file."""
    return GatewaySettings()


def redact_secrets(text: str, settings: GatewaySettings | None = None) -> str:
    """Redact configured secret values and common credential patterns from text."""
    if not text:
        return text

    redacted = text
    if settings is not None:
        secret_values = [
            settings.postgres_dsn,
            settings.github_token,
            settings.notion_api_key,
        ]
        for secret in sorted(
            (s.strip() for s in secret_values if s and s.strip()),
            key=len,
            reverse=True,
        ):
            redacted = redacted.replace(secret, "[REDACTED]")

    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)

    return redacted
