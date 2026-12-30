"""Read-only telemetry database connector (SQLite mock + PostgreSQL live)."""

from __future__ import annotations

import asyncio
import math
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import aiosqlite
import psycopg

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    BaseConnector,
    TransientConnectorError,
    ValidationConnectorError,
)
from mcp_gateway.models import (
    ConnectorHealthRecord,
    MetricRecord,
    QueryIncidentMetricsInput,
    TelemetryData,
    TelemetrySummary,
)

SOURCE_NAME = "telemetry_db"
MAX_QUERY_LIMIT = 50
MAX_ERROR_CHARS = 300

FORBIDDEN_SQL_TOKENS: tuple[str, ...] = (";", "--", "/*", "*/")
FORBIDDEN_SQL_KEYWORDS: tuple[str, ...] = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "EXEC",
    "UNION",
    "GRANT",
    "REVOKE",
    "COPY",
)

_SELECT_START_RE = re.compile(r"^SELECT\b", re.IGNORECASE)
_FORBIDDEN_SQL_KEYWORD_RE = re.compile(
    r"\b(" + "|".join(FORBIDDEN_SQL_KEYWORDS) + r")\b",
    re.IGNORECASE,
)
_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}\Z")

_SQLITE_METRICS_SQL = (
    "SELECT id, service_name, recorded_at, p50_ms, p95_ms, p99_ms, "
    "error_rate_pct, request_rate_rps, sla_breached, region, deployment_sha, notes "
    "FROM incident_metrics "
    "WHERE service_name = ? AND recorded_at >= ? "
    "ORDER BY recorded_at DESC, id DESC "
    "LIMIT ?"
)

_POSTGRES_METRICS_SQL = (
    "SELECT id, service_name, recorded_at, p50_ms, p95_ms, p99_ms, "
    "error_rate_pct, request_rate_rps, sla_breached, region, deployment_sha, notes "
    "FROM incident_metrics "
    "WHERE service_name = %s AND recorded_at >= %s "
    "ORDER BY recorded_at DESC, id DESC "
    "LIMIT %s"
)

_SQLITE_HEALTH_SQL = "SELECT 1 FROM incident_metrics LIMIT 1"
_POSTGRES_HEALTH_SQL = "SELECT 1"

_AUTH_SQLSTATES = frozenset({"28000", "28P01", "42501"})
_AUTH_ERROR_MARKERS = (
    "password authentication failed",
    "authentication failed",
    "no password supplied",
    "permission denied",
)


def validate_read_only_sql(sql: str) -> None:
    """Reject any SQL string that is not a single read-only SELECT statement."""
    if not isinstance(sql, str):
        raise ValidationConnectorError(
            source=SOURCE_NAME,
            error_code="SQL_GUARD_REJECTED",
            message="SQL query must be a string.",
        )

    stripped = sql.lstrip()
    if not stripped or not _SELECT_START_RE.match(stripped):
        raise ValidationConnectorError(
            source=SOURCE_NAME,
            error_code="SQL_GUARD_REJECTED",
            message="Only read-only SELECT statements are permitted.",
        )

    for token in FORBIDDEN_SQL_TOKENS:
        if token in stripped:
            raise ValidationConnectorError(
                source=SOURCE_NAME,
                error_code="SQL_GUARD_REJECTED",
                message=f"Forbidden SQL token detected: {token!r}.",
            )

    match = _FORBIDDEN_SQL_KEYWORD_RE.search(stripped)
    if match is not None:
        keyword = match.group(1).upper()
        raise ValidationConnectorError(
            source=SOURCE_NAME,
            error_code="SQL_GUARD_REJECTED",
            message=f"Forbidden SQL keyword detected: {keyword}.",
        )


def validate_service_name(service_name: str) -> str:
    """Strip and strictly validate a service identifier to prevent injection."""
    if not isinstance(service_name, str):
        raise ValidationConnectorError(
            source=SOURCE_NAME,
            error_code="INVALID_SERVICE_NAME",
            message="service_name must be a string.",
        )

    cleaned = service_name.strip()
    if not _SERVICE_NAME_RE.fullmatch(cleaned):
        preview = redact_secrets(cleaned[:64])
        raise ValidationConnectorError(
            source=SOURCE_NAME,
            error_code="INVALID_SERVICE_NAME",
            message=(
                f"Invalid service_name {preview!r}; must match "
                "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$."
            ),
        )
    return cleaned


def _sanitize_error(message: str, settings: GatewaySettings) -> str:
    """Redact credentials and truncate error text to a safe length."""
    redacted = redact_secrets(message, settings).strip()
    if len(redacted) > MAX_ERROR_CHARS:
        return redacted[: MAX_ERROR_CHARS - 3] + "..."
    return redacted or "Unknown telemetry database error."


def _is_postgres_auth_error(exc: BaseException) -> bool:
    """Detect PostgreSQL authentication and authorization failures."""
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate in _AUTH_SQLSTATES:
        return True
    exc_name = type(exc).__name__.lower()
    if "invalidpassword" in exc_name or "insufficientprivilege" in exc_name:
        return True
    lowered = str(exc).lower()
    return any(marker in lowered for marker in _AUTH_ERROR_MARKERS)


def _format_recorded_at(value: Any) -> str:
    """Normalize SQLite TEXT or Postgres TIMESTAMPTZ values to ISO-8601 UTC."""
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


def _row_to_metric_record(row: Any) -> MetricRecord:
    """Convert a database result row into a typed MetricRecord."""
    return MetricRecord(
        id=int(row[0]),
        service_name=str(row[1]),
        recorded_at=_format_recorded_at(row[2]),
        p50_ms=float(row[3]),
        p95_ms=float(row[4]),
        p99_ms=float(row[5]),
        error_rate_pct=float(row[6]),
        request_rate_rps=float(row[7]),
        sla_breached=bool(row[8]),
        region=str(row[9]),
        deployment_sha=str(row[10]) if row[10] is not None else None,
        notes=str(row[11]) if row[11] is not None else None,
    )


def _build_summary(metrics: list[MetricRecord]) -> TelemetrySummary:
    """Aggregate summary statistics from newest-first MetricRecord rows."""
    if not metrics:
        return TelemetrySummary(
            record_count=0,
            max_p99_ms=None,
            avg_error_rate_pct=None,
            sla_breach_count=0,
            latest_deployment_sha=None,
        )

    latest_sha = next((m.deployment_sha for m in metrics if m.deployment_sha), None)
    return TelemetrySummary(
        record_count=len(metrics),
        max_p99_ms=max(m.p99_ms for m in metrics),
        avg_error_rate_pct=round(sum(m.error_rate_pct for m in metrics) / len(metrics), 3),
        sla_breach_count=sum(1 for m in metrics if m.sla_breached),
        latest_deployment_sha=latest_sha,
    )


class TelemetryDBConnector(BaseConnector):
    """Dual-mode read-only connector for incident latency and SLA telemetry."""

    source_name: ClassVar[str] = SOURCE_NAME

    def __init__(self, settings: GatewaySettings) -> None:
        super().__init__(settings)

    def _connect_timeout_seconds(self) -> int:
        return max(1, math.ceil(self.settings.connector_timeout_seconds))

    async def query_incident_metrics(self, req: QueryIncidentMetricsInput) -> TelemetryData:
        """Fetch recent incident metrics for a single service in read-only mode."""
        service_name = validate_service_name(req.service_name)
        limit = max(1, min(req.limit, MAX_QUERY_LIMIT))
        cutoff = (datetime.now(UTC) - timedelta(hours=req.window_hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        if self.settings.gateway_mode == "mock":
            rows = await self._query_sqlite(service_name, cutoff, limit + 1)
        else:
            rows = await self._query_postgres(service_name, cutoff, limit + 1)

        truncated = len(rows) > limit
        metrics = [_row_to_metric_record(row) for row in rows[:limit]]
        summary = _build_summary(metrics)
        self.record_success()

        return TelemetryData(
            service_name=service_name,
            window_hours=req.window_hours,
            limit_applied=limit,
            truncated=truncated,
            summary=summary,
            metrics=metrics,
        )

    async def _query_sqlite(
        self, service_name: str, cutoff_iso: str, fetch_limit: int
    ) -> list[Any]:
        validate_read_only_sql(_SQLITE_METRICS_SQL)

        if self.settings.mock_latency_ms > 0:
            await asyncio.sleep(self.settings.mock_latency_ms / 1000)

        db_path = self.settings.resolved_telemetry_db_path()
        if not db_path.is_file():
            safe_msg = _sanitize_error(
                f"Telemetry SQLite database not found at {db_path.name}.",
                self.settings,
            )
            self.record_failure(safe_msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="DB_UNAVAILABLE",
                message=safe_msg,
            )

        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        try:
            async with aiosqlite.connect(
                uri,
                uri=True,
                timeout=self.settings.connector_timeout_seconds,
            ) as conn:
                async with conn.execute(
                    _SQLITE_METRICS_SQL,
                    (service_name, cutoff_iso, fetch_limit),
                ) as cursor:
                    return list(await cursor.fetchall())
        except TimeoutError as exc:
            safe_msg = _sanitize_error(f"SQLite query timed out: {exc}", self.settings)
            self.record_failure(safe_msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="QUERY_TIMEOUT",
                message=safe_msg,
            ) from exc
        except (aiosqlite.Error, sqlite3.Error, OSError) as exc:
            safe_msg = _sanitize_error(f"SQLite query failed: {exc}", self.settings)
            self.record_failure(safe_msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="SQLITE_QUERY_ERROR",
                message=safe_msg,
            ) from exc

    async def _query_postgres(
        self, service_name: str, cutoff_iso: str, fetch_limit: int
    ) -> list[Any]:
        if not self.settings.postgres_dsn:
            msg = "POSTGRES_DSN is not configured for live mode."
            self.record_failure(msg)
            raise AuthConnectorError(
                source=self.source_name,
                error_code="MISSING_DSN",
                message=msg,
            )

        validate_read_only_sql(_POSTGRES_METRICS_SQL)
        connect_timeout = self._connect_timeout_seconds()

        try:
            async with await psycopg.AsyncConnection.connect(
                self.settings.postgres_dsn,
                connect_timeout=connect_timeout,
            ) as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SET TRANSACTION READ ONLY")
                    await cur.execute(
                        _POSTGRES_METRICS_SQL,
                        (service_name, cutoff_iso, fetch_limit),
                    )
                    return list(await cur.fetchall())
        except TimeoutError as exc:
            safe_msg = _sanitize_error(f"PostgreSQL query timed out: {exc}", self.settings)
            self.record_failure(safe_msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="POSTGRES_TIMEOUT",
                message=safe_msg,
            ) from exc
        except (psycopg.Error, OSError) as exc:
            safe_msg = _sanitize_error(f"PostgreSQL error: {exc}", self.settings)
            self.record_failure(safe_msg)
            if _is_postgres_auth_error(exc):
                raise AuthConnectorError(
                    source=self.source_name,
                    error_code="POSTGRES_AUTH_ERROR",
                    message=safe_msg,
                ) from exc
            raise TransientConnectorError(
                source=self.source_name,
                error_code="POSTGRES_TRANSIENT_ERROR",
                message=safe_msg,
            ) from exc
        except Exception as exc:
            safe_msg = _sanitize_error(f"PostgreSQL connector failure: {exc}", self.settings)
            self.record_failure(safe_msg)
            if _is_postgres_auth_error(exc):
                raise AuthConnectorError(
                    source=self.source_name,
                    error_code="POSTGRES_AUTH_ERROR",
                    message=safe_msg,
                ) from exc
            raise TransientConnectorError(
                source=self.source_name,
                error_code="POSTGRES_QUERY_ERROR",
                message=safe_msg,
            ) from exc

    async def health_check(self) -> ConnectorHealthRecord:
        """Check connectivity to the active telemetry backend without raising."""
        start = time.perf_counter()
        healthy = False
        error_msg: str | None = None

        try:
            if self.settings.gateway_mode == "mock":
                validate_read_only_sql(_SQLITE_HEALTH_SQL)
                db_path = self.settings.resolved_telemetry_db_path()
                if not db_path.is_file():
                    error_msg = _sanitize_error(
                        f"Telemetry SQLite database not found at {db_path.name}.",
                        self.settings,
                    )
                    self.record_failure(error_msg)
                else:
                    uri = f"{db_path.resolve().as_uri()}?mode=ro"
                    async with aiosqlite.connect(
                        uri,
                        uri=True,
                        timeout=self.settings.connector_timeout_seconds,
                    ) as conn:
                        async with conn.execute(_SQLITE_HEALTH_SQL) as cursor:
                            await cursor.fetchone()
                    healthy = True
                    self.record_success()
            else:
                if not self.settings.postgres_dsn:
                    error_msg = "POSTGRES_DSN is not configured for live mode."
                    self.record_failure(error_msg)
                else:
                    validate_read_only_sql(_POSTGRES_HEALTH_SQL)
                    connect_timeout = self._connect_timeout_seconds()
                    async with await psycopg.AsyncConnection.connect(
                        self.settings.postgres_dsn,
                        connect_timeout=connect_timeout,
                    ) as conn:
                        async with conn.cursor() as cur:
                            await cur.execute("SET TRANSACTION READ ONLY")
                            await cur.execute(_POSTGRES_HEALTH_SQL)
                            await cur.fetchone()
                    healthy = True
                    self.record_success()
        except Exception as exc:
            error_msg = _sanitize_error(f"Health check failed: {exc}", self.settings)
            self.record_failure(error_msg)

        latency_ms = int((time.perf_counter() - start) * 1000)
        return ConnectorHealthRecord(
            source=self.source_name,
            mode=self.settings.gateway_mode,
            healthy=healthy,
            circuit_state=self._circuit_state,
            recent_failure_count=self._recent_failure_count,
            last_error=None if healthy else error_msg,
            latency_ms=latency_ms,
        )
