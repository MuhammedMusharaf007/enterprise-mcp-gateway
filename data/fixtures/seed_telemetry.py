"""Deterministic SQLite fixture seeder for telemetry incident metrics."""

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "telemetry.db"

_SCHEMA_SQL = """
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
);
"""

_INDEX_SQL = """
CREATE INDEX idx_incident_metrics_service_time
ON incident_metrics (service_name, recorded_at DESC);
"""


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_seed_rows(now: datetime) -> list[tuple[object, ...]]:
    rows: list[tuple[object, ...]] = []

    # Older checkout-api records outside the 24h window (for window_hours filtering checks)
    for hours_ago, p99, rps in [(60, 212.0, 410.0), (48, 224.5, 428.0), (36, 218.2, 435.0)]:
        rows.append(
            (
                "checkout-api",
                _iso_utc(now - timedelta(hours=hours_ago)),
                41.0,
                122.0,
                p99,
                0.14,
                rps,
                0,
                "us-east-1",
                "a1b2c3d",
                "Steady pre-release baseline outside 24h window.",
            )
        )

    # checkout-api healthy baseline within 24h window (12 rows, 22h..3h ago)
    for idx in range(12):
        hours_ago = 22 - idx * 1.6
        region = "us-east-1" if idx % 2 == 0 else "eu-west-1"
        rows.append(
            (
                "checkout-api",
                _iso_utc(now - timedelta(hours=hours_ago)),
                round(42.0 + (idx % 4) * 2.1, 1),
                round(126.0 + (idx % 5) * 4.5, 1),
                round(215.0 + (idx % 6) * 11.4, 1),
                round(0.12 + (idx % 4) * 0.05, 2),
                round(460.0 + idx * 9.5, 1),
                0,
                region,
                "a1b2c3d",
                "Normal checkout latency within SLA target (p99 < 400ms).",
            )
        )

    # checkout-api regression after deployment f9e8d7c in last 2 hours (12 rows)
    spike_series = [
        (115, 68.0, 310.0, 620.4, 0.92, 540.0, 0, "Canary rollout of commit f9e8d7c started."),
        (105, 84.0, 495.0, 980.2, 1.45, 558.0, 1, "SLA breach: p99 rising post-deploy f9e8d7c."),
        (95, 112.0, 740.0, 1420.6, 2.31, 571.0, 1, "DB connection pool wait time elevated."),
        (85, 134.0, 920.0, 1845.3, 3.18, 565.0, 1, "SEV1 threshold crossed: p99 > 1800ms."),
        (75, 149.0, 1080.0, 2110.8, 4.02, 552.0, 1, "Tax lookup N+1 queries saturating pool."),
        (65, 162.0, 1210.0, 2384.5, 5.14, 544.0, 1, "Cart pricing batch retry amplification."),
        (55, 171.0, 1295.0, 2492.1, 6.27, 536.0, 1, "Peak p99 regression tied to f9e8d7c."),
        (45, 165.0, 1240.0, 2315.4, 5.48, 539.0, 1, "Client timeouts rising in us-east-1."),
        (35, 158.0, 1185.0, 2248.9, 4.92, 547.0, 1, "Investigation active; PR #486 open."),
        (25, 151.0, 1120.0, 2136.0, 4.41, 551.0, 1, "Read replicas healthy; primary CPU pinned."),
        (15, 144.0, 1045.0, 1988.7, 3.89, 554.0, 1, "SLA breach persisting awaiting rollback."),
        (5, 139.0, 1012.0, 1912.4, 3.64, 559.0, 1, "Latest reading: f9e8d7c still active."),
    ]
    for idx, (mins_ago, p50, p95, p99, err_rate, rps, breached, note) in enumerate(spike_series):
        region = "us-east-1" if idx % 2 == 0 else "eu-west-1"
        rows.append(
            (
                "checkout-api",
                _iso_utc(now - timedelta(minutes=mins_ago)),
                p50,
                p95,
                p99,
                err_rate,
                rps,
                breached,
                region,
                "f9e8d7c",
                note,
            )
        )

    # payment-service records within 24h window (8 rows)
    payment_series = [
        (1200, 52.0, 148.0, 240.2, 0.22, 310.0, 0, "us-east-1", "Normal settlement latency."),
        (960, 54.0, 154.0, 255.8, 0.25, 318.0, 0, "eu-west-1", "Steady gateway performance."),
        (720, 58.0, 170.0, 289.4, 0.31, 326.0, 0, "us-east-1", "Within SLA bounds."),
        (480, 74.0, 290.0, 540.6, 0.88, 342.0, 0, "us-east-1", "Brief processor jitter."),
        (360, 92.0, 415.0, 785.2, 1.42, 338.0, 1, "eu-west-1", "Transient timeout spike."),
        (180, 61.0, 182.0, 312.5, 0.39, 329.0, 0, "us-east-1", "Recovered after retry tune."),
        (90, 56.0, 162.0, 268.0, 0.28, 321.0, 0, "eu-west-1", "Stable after backoff update."),
        (20, 55.0, 158.0, 261.3, 0.24, 325.0, 0, "us-east-1", "Healthy idempotent capture."),
    ]
    for mins_ago, p50, p95, p99, err_rate, rps, breached, region, note in payment_series:
        rows.append(
            (
                "payment-service",
                _iso_utc(now - timedelta(minutes=mins_ago)),
                p50,
                p95,
                p99,
                err_rate,
                rps,
                breached,
                region,
                "b4c5d6e",
                note,
            )
        )

    # auth-service records within 24h window (8 rows)
    auth_series = [
        (1320, 18.0, 54.0, 96.2, 0.05, 890.0, 0, "us-east-1", "Token validation nominal."),
        (1080, 19.0, 56.0, 99.8, 0.06, 912.0, 0, "eu-west-1", "JWKS cache hit rate 99.7%."),
        (840, 20.0, 59.0, 108.4, 0.08, 925.0, 0, "us-east-1", "Normal OAuth traffic."),
        (600, 21.0, 62.0, 115.1, 0.09, 940.0, 0, "eu-west-1", "Token refresh steady."),
        (360, 22.0, 66.0, 124.7, 0.11, 955.0, 0, "us-east-1", "Slight JWKS refresh lag."),
        (180, 23.0, 70.0, 132.5, 0.14, 962.0, 0, "eu-west-1", "Monitoring issue #481."),
        (60, 20.0, 61.0, 112.9, 0.09, 948.0, 0, "us-east-1", "Cache TTL warmed."),
        (10, 19.0, 58.0, 104.3, 0.07, 935.0, 0, "eu-west-1", "All auth checks healthy."),
    ]
    for mins_ago, p50, p95, p99, err_rate, rps, breached, region, note in auth_series:
        rows.append(
            (
                "auth-service",
                _iso_utc(now - timedelta(minutes=mins_ago)),
                p50,
                p95,
                p99,
                err_rate,
                rps,
                breached,
                region,
                "c7d8e9f",
                note,
            )
        )

    return rows


def seed_database(db_path: Path = DEFAULT_DB_PATH) -> int:
    """Create and deterministically populate incident_metrics at db_path."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    now = datetime.now(UTC)
    rows = _build_seed_rows(now)

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("DROP TABLE IF EXISTS incident_metrics")
        conn.execute(_SCHEMA_SQL)
        conn.execute(_INDEX_SQL)
        conn.executemany(
            """
            INSERT INTO incident_metrics (
                service_name,
                recorded_at,
                p50_ms,
                p95_ms,
                p99_ms,
                error_rate_pct,
                request_rate_rps,
                sla_breached,
                region,
                deployment_sha,
                notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    return len(rows)


def main() -> None:
    count = seed_database(DEFAULT_DB_PATH)
    print(f"Seeded {count} telemetry rows into {DEFAULT_DB_PATH}")


if __name__ == "__main__":
    main()
