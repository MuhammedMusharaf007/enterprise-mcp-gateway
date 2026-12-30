"""Structured JSONL audit logging with secret redaction and traceback scrubbing."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.models import GatewayResponse, GatewayStatus, IncidentInvestigationResult

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "dsn",
        "github_token",
        "notion_api_key",
        "passwd",
        "password",
        "postgres_dsn",
        "secret",
        "set-cookie",
        "token",
    }
)
_TRACEBACK_START_PATTERN = re.compile(r"Traceback \(most recent call last\):.*", re.DOTALL)
_FRAME_LINE_PATTERN = re.compile(r"(?m)^\s*File \"[^\"]+\", line \d+.*$")


class AuditLogEntry(BaseModel):
    """Single structured JSONL audit record written per tool call."""

    timestamp: str
    user_role: str
    tool_name: str
    sanitized_args: dict[str, Any]
    decision: Literal["allow", "deny"]
    status: GatewayStatus
    latency_ms: int
    payload_bytes: int
    degraded: bool
    failed_sources: list[str]
    source_statuses: dict[str, str]
    warnings_count: int
    reason: str | None = None


def _scrub_string(
    value: str,
    settings: GatewaySettings | None = None,
    max_chars: int = 200,
) -> str:
    """Redact secrets, strip traceback content, collapse whitespace, and cap length."""
    cleaned = _TRACEBACK_START_PATTERN.sub("[TRACEBACK_REMOVED]", value)
    cleaned = _FRAME_LINE_PATTERN.sub("[FRAME_REMOVED]", cleaned)
    cleaned = redact_secrets(cleaned, settings=settings)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if max_chars > 0 and len(cleaned) > max_chars:
        if max_chars <= 3:
            return cleaned[:max_chars]
        return cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def _sanitize_value(
    value: Any,
    settings: GatewaySettings | None,
    max_value_chars: int,
) -> Any:
    if isinstance(value, str):
        return _scrub_string(value, settings=settings, max_chars=max_value_chars)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.strip().lower() in _SENSITIVE_KEY_NAMES:
                result[key_str] = "[REDACTED]"
            else:
                result[key_str] = _sanitize_value(item, settings, max_value_chars)
        return result
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, settings, max_value_chars) for item in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _scrub_string(str(value), settings=settings, max_chars=max_value_chars)


def sanitize_arguments(
    arguments: dict[str, Any],
    settings: GatewaySettings | None = None,
    max_value_chars: int = 200,
) -> dict[str, Any]:
    """Recursively redact secrets, strip traceback lines, and truncate argument strings."""
    if not isinstance(arguments, dict):
        return {"value": _sanitize_value(arguments, settings, max_value_chars)}
    return _sanitize_value(arguments, settings, max_value_chars)


class AuditLogger:
    """Append-only structured JSONL audit logger."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings

    def log_entry(self, entry: AuditLogEntry) -> AuditLogEntry:
        """Validate, redact, and append a single AuditLogEntry line to audit_log_path."""
        sanitized_entry = entry.model_copy(
            update={
                "sanitized_args": sanitize_arguments(entry.sanitized_args, self.settings),
                "reason": (
                    _scrub_string(entry.reason, self.settings, max_chars=300)
                    if entry.reason is not None
                    else None
                ),
            }
        )
        raw_json = sanitized_entry.model_dump_json()
        safe_json = redact_secrets(raw_json, self.settings)
        final_entry = (
            AuditLogEntry.model_validate_json(safe_json)
            if safe_json != raw_json
            else sanitized_entry
        )

        log_path = self.settings.audit_log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{safe_json}\n")
        return final_entry

    def log_tool_call(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        response: GatewayResponse,
        decision: Literal["allow", "deny"] = "allow",
        reason: str | None = None,
    ) -> AuditLogEntry:
        """Build and append an AuditLogEntry from a tool call and GatewayResponse."""
        payload_bytes = len(response.model_dump_json().encode("utf-8"))
        source_statuses = {src: status.state for src, status in response.source_statuses.items()}

        failed_sources: list[str] = []
        if isinstance(response.data, IncidentInvestigationResult):
            for src in response.data.failed_sources:
                if src not in failed_sources:
                    failed_sources.append(src)
        for src, state in source_statuses.items():
            if state in ("error", "open_circuit", "degraded") and src not in failed_sources:
                failed_sources.append(src)

        entry = AuditLogEntry(
            timestamp=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            user_role=self.settings.user_role,
            tool_name=tool_name,
            sanitized_args=sanitize_arguments(arguments, self.settings),
            decision=decision,
            status=response.status,
            latency_ms=response.latency_ms,
            payload_bytes=payload_bytes,
            degraded=response.status == "degraded",
            failed_sources=failed_sources,
            source_statuses=source_statuses,
            warnings_count=len(response.warnings),
            reason=reason,
        )
        return self.log_entry(entry)

    def read_entries(self, limit: int | None = None) -> list[AuditLogEntry]:
        """Read parsed AuditLogEntry rows from the JSONL audit log."""
        log_path = self.settings.audit_log_path
        if not log_path.exists():
            return []

        entries: list[AuditLogEntry] = []
        with log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    entries.append(AuditLogEntry.model_validate_json(stripped))

        if limit is None:
            return entries
        if limit <= 0:
            return []
        return entries[-limit:]
