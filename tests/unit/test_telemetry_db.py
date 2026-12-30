"""Unit tests for the read-only TelemetryDBConnector and SQL guards."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import aiosqlite
import psycopg
import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    TransientConnectorError,
    ValidationConnectorError,
)
from mcp_gateway.connectors.telemetry_db import (
    TelemetryDBConnector,
    validate_read_only_sql,
    validate_service_name,
)
from mcp_gateway.models import QueryIncidentMetricsInput


class _FakeAsyncCursor:
    def __init__(self, rows: list[tuple[object, ...]], executed: list[tuple[str, object]]) -> None:
        self._rows = rows
        self._executed = executed

    async def __aenter__(self) -> _FakeAsyncCursor:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    async def execute(self, query: str, params: object = None) -> None:
        self._executed.append((query, params))

    async def fetchall(self) -> list[tuple[object, ...]]:
        return self._rows

    async def fetchone(self) -> tuple[object, ...] | None:
        return self._rows[0] if self._rows else None


class _FakeAsyncConnection:
    def __init__(self, rows: list[tuple[object, ...]], executed: list[tuple[str, object]]) -> None:
        self._rows = rows
        self._executed = executed

    async def __aenter__(self) -> _FakeAsyncConnection:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    def cursor(self) -> _FakeAsyncCursor:
        return _FakeAsyncCursor(self._rows, self._executed)


async def test_mock_query_checkout_api_returns_spike(mock_settings: GatewaySettings) -> None:
    connector = TelemetryDBConnector(mock_settings)
    result = await connector.query_incident_metrics(
        QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=20)
    )

    assert result.service_name == "checkout-api"
    assert result.window_hours == 24
    assert result.limit_applied == 20
    assert result.summary.record_count == len(result.metrics)
    assert result.summary.record_count > 0
    assert result.summary.max_p99_ms is not None
    assert result.summary.max_p99_ms > 1800
    assert result.summary.sla_breach_count > 0
    assert result.summary.avg_error_rate_pct is not None
    assert result.summary.latest_deployment_sha == "f9e8d7c"
    assert result.metrics[0].recorded_at >= result.metrics[-1].recorded_at


async def test_mock_query_unknown_service_returns_empty(mock_settings: GatewaySettings) -> None:
    connector = TelemetryDBConnector(mock_settings)
    result = await connector.query_incident_metrics(
        QueryIncidentMetricsInput(service_name="nonexistent-svc", window_hours=24, limit=10)
    )

    assert result.service_name == "nonexistent-svc"
    assert result.metrics == []
    assert result.truncated is False
    assert result.summary.record_count == 0
    assert result.summary.max_p99_ms is None
    assert result.summary.avg_error_rate_pct is None
    assert result.summary.sla_breach_count == 0
    assert result.summary.latest_deployment_sha is None


async def test_mock_query_limit_truncation_and_clamping(
    tmp_path: Path, mock_settings: GatewaySettings
) -> None:
    db_path = tmp_path / "many_rows.db"
    now = datetime.now(UTC)
    async with aiosqlite.connect(db_path) as conn:
        await conn.execute(
            """
            CREATE TABLE incident_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service_name TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                p50_ms REAL NOT NULL,
                p95_ms REAL NOT NULL,
                p99_ms REAL NOT NULL,
                error_rate_pct REAL NOT NULL,
                request_rate_rps REAL NOT NULL,
                sla_breached INTEGER NOT NULL,
                region TEXT NOT NULL,
                deployment_sha TEXT,
                notes TEXT
            )
            """
        )
        rows = [
            (
                "loadtest-api",
                (now - timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                50.0,
                120.0,
                220.0 + i,
                0.5,
                100.0,
                0,
                "us-east-1",
                "abc1234",
                f"sample {i}",
            )
            for i in range(55)
        ]
        await conn.executemany(
            """
            INSERT INTO incident_metrics (
                service_name, recorded_at, p50_ms, p95_ms, p99_ms,
                error_rate_pct, request_rate_rps, sla_breached, region,
                deployment_sha, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        await conn.commit()

    settings = mock_settings.model_copy(update={"telemetry_db_path": db_path})
    connector = TelemetryDBConnector(settings)

    small_page = await connector.query_incident_metrics(
        QueryIncidentMetricsInput(service_name="loadtest-api", window_hours=24, limit=2)
    )
    assert small_page.limit_applied == 2
    assert small_page.truncated is True
    assert len(small_page.metrics) == 2

    clamped_req = QueryIncidentMetricsInput.model_construct(
        service_name="loadtest-api",
        window_hours=24,
        limit=200,
    )
    clamped = await connector.query_incident_metrics(clamped_req)
    assert clamped.limit_applied == 50
    assert clamped.truncated is True
    assert len(clamped.metrics) == 50


async def test_mock_query_missing_db_raises_transient(
    tmp_path: Path, mock_settings: GatewaySettings
) -> None:
    missing_db = tmp_path / "does_not_exist.db"
    settings = mock_settings.model_copy(update={"telemetry_db_path": missing_db})
    connector = TelemetryDBConnector(settings)

    with pytest.raises(TransientConnectorError) as exc_info:
        await connector.query_incident_metrics(
            QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=10)
        )

    assert exc_info.value.source == "telemetry_db"
    assert exc_info.value.error_code == "DB_UNAVAILABLE"


def test_validate_read_only_sql_accepts_clean_select() -> None:
    validate_read_only_sql("SELECT id, service_name FROM incident_metrics LIMIT 10")
    validate_read_only_sql("  select count(*) from incident_metrics where p99_ms > 1000")


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   ",
        "SELECTION id FROM incident_metrics",
        "DROP TABLE incident_metrics",
        "DELETE FROM incident_metrics WHERE id = 1",
        "INSERT INTO incident_metrics (service_name) VALUES ('x')",
        "UPDATE incident_metrics SET p99_ms = 0",
        "ALTER TABLE incident_metrics ADD COLUMN x TEXT",
        "CREATE TABLE evil (id INT)",
        "TRUNCATE TABLE incident_metrics",
        "REPLACE INTO incident_metrics VALUES (1)",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "DETACH DATABASE x",
        "PRAGMA table_info(incident_metrics)",
        "SELECT * FROM incident_metrics; DROP TABLE incident_metrics",
        "SELECT * FROM incident_metrics -- comment",
        "SELECT * FROM incident_metrics /* block comment */",
        "SELECT * FROM incident_metrics UNION SELECT * FROM sqlite_master",
        "SELECT EXEC('ls')",
        "SELECT * FROM incident_metrics GRANT ALL",
        "SELECT * FROM incident_metrics REVOKE ALL",
        "SELECT * FROM incident_metrics COPY TO '/tmp/out'",
    ],
)
def test_validate_read_only_sql_rejects_unsafe_queries(bad_sql: str) -> None:
    with pytest.raises(ValidationConnectorError) as exc_info:
        validate_read_only_sql(bad_sql)

    assert exc_info.value.source == "telemetry_db"
    assert exc_info.value.error_code == "SQL_GUARD_REJECTED"


@pytest.mark.parametrize(
    "valid_name",
    [
        "checkout-api",
        "payment_service.v2",
        "auth0",
        "a",
        "  checkout-api  ",
    ],
)
def test_validate_service_name_accepts_valid_names(valid_name: str) -> None:
    assert validate_service_name(valid_name) == valid_name.strip()


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "-leading-dash",
        "checkout-api; DROP TABLE incident_metrics",
        "checkout-api' OR '1'='1",
        "checkout-api -- comment",
        "checkout/api",
        "checkout-api\nevil",
        "a" * 101,
    ],
)
def test_validate_service_name_rejects_injection_payloads(bad_name: str) -> None:
    with pytest.raises(ValidationConnectorError) as exc_info:
        validate_service_name(bad_name)

    assert exc_info.value.source == "telemetry_db"
    assert exc_info.value.error_code == "INVALID_SERVICE_NAME"


async def test_live_mode_missing_dsn_raises_auth_error(mock_settings: GatewaySettings) -> None:
    settings = mock_settings.model_copy(update={"gateway_mode": "live", "postgres_dsn": ""})
    connector = TelemetryDBConnector(settings)

    with pytest.raises(AuthConnectorError) as exc_info:
        await connector.query_incident_metrics(
            QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=10)
        )

    assert exc_info.value.source == "telemetry_db"
    assert exc_info.value.error_code == "MISSING_DSN"


async def test_live_mode_postgres_success(mock_settings: GatewaySettings) -> None:
    dsn = "postgresql://readonly:supersecret@db.internal:5432/telemetry"
    settings = mock_settings.model_copy(update={"gateway_mode": "live", "postgres_dsn": dsn})
    connector = TelemetryDBConnector(settings)

    recorded_dt = datetime.now(UTC).replace(microsecond=0)
    fake_rows: list[tuple[object, ...]] = [
        (
            42,
            "checkout-api",
            recorded_dt,
            48.5,
            190.2,
            2150.0,
            6.25,
            410.0,
            1,
            "us-east-1",
            "f9e8d7c",
            "latency spike post-deploy",
        )
    ]
    executed: list[tuple[str, object]] = []

    async def fake_connect(conninfo: str, connect_timeout: int) -> _FakeAsyncConnection:
        assert conninfo == dsn
        assert connect_timeout >= 1
        return _FakeAsyncConnection(fake_rows, executed)

    with patch.object(psycopg.AsyncConnection, "connect", side_effect=fake_connect):
        result = await connector.query_incident_metrics(
            QueryIncidentMetricsInput(service_name="checkout-api", window_hours=12, limit=5)
        )

    assert executed[0] == ("SET TRANSACTION READ ONLY", None)
    assert "FROM incident_metrics" in executed[1][0]
    assert executed[1][1] is not None
    assert result.summary.record_count == 1
    assert result.summary.max_p99_ms == 2150.0
    assert result.summary.avg_error_rate_pct == 6.25
    assert result.summary.sla_breach_count == 1
    assert result.summary.latest_deployment_sha == "f9e8d7c"
    assert result.metrics[0].recorded_at == recorded_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert result.metrics[0].sla_breached is True


async def test_live_mode_postgres_error_redacts_secrets(mock_settings: GatewaySettings) -> None:
    dsn = "postgresql://readonly:topsecretpw123@db.internal:5432/telemetry"
    settings = mock_settings.model_copy(update={"gateway_mode": "live", "postgres_dsn": dsn})
    connector = TelemetryDBConnector(settings)

    async def failing_connect(conninfo: str, connect_timeout: int) -> _FakeAsyncConnection:
        raise psycopg.OperationalError(f"connection failed for {conninfo}")

    with patch.object(psycopg.AsyncConnection, "connect", side_effect=failing_connect):
        with pytest.raises(TransientConnectorError) as exc_info:
            await connector.query_incident_metrics(
                QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=10)
            )

    assert "topsecretpw123" not in exc_info.value.message
    assert dsn not in exc_info.value.message
    assert exc_info.value.source == "telemetry_db"


async def test_live_mode_postgres_auth_error_redacts_secrets(
    mock_settings: GatewaySettings,
) -> None:
    dsn = "postgresql://readonly:topsecretpw123@db.internal:5432/telemetry"
    settings = mock_settings.model_copy(update={"gateway_mode": "live", "postgres_dsn": dsn})
    connector = TelemetryDBConnector(settings)

    async def auth_failing_connect(conninfo: str, connect_timeout: int) -> _FakeAsyncConnection:
        raise psycopg.OperationalError(f"password authentication failed for {conninfo}")

    with patch.object(psycopg.AsyncConnection, "connect", side_effect=auth_failing_connect):
        with pytest.raises(AuthConnectorError) as exc_info:
            await connector.query_incident_metrics(
                QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=10)
            )

    assert "topsecretpw123" not in exc_info.value.message
    assert dsn not in exc_info.value.message
    assert exc_info.value.error_code == "POSTGRES_AUTH_ERROR"


async def test_health_check_mock_and_missing_db(
    tmp_path: Path, mock_settings: GatewaySettings
) -> None:
    connector = TelemetryDBConnector(mock_settings)
    health = await connector.health_check()

    assert health.source == "telemetry_db"
    assert health.mode == "mock"
    assert health.healthy is True
    assert health.circuit_state == "closed"
    assert health.recent_failure_count == 0
    assert health.last_error is None
    assert health.latency_ms >= 0

    missing_settings = mock_settings.model_copy(
        update={"telemetry_db_path": tmp_path / "missing.db"}
    )
    missing_connector = TelemetryDBConnector(missing_settings)
    unhealthy = await missing_connector.health_check()

    assert unhealthy.healthy is False
    assert unhealthy.recent_failure_count == 1
    assert unhealthy.last_error is not None


async def test_health_check_live_missing_dsn(mock_settings: GatewaySettings) -> None:
    settings = mock_settings.model_copy(update={"gateway_mode": "live", "postgres_dsn": ""})
    connector = TelemetryDBConnector(settings)
    health = await connector.health_check()

    assert health.source == "telemetry_db"
    assert health.mode == "live"
    assert health.healthy is False
    assert health.recent_failure_count == 1
    assert health.last_error == "POSTGRES_DSN is not configured for live mode."
