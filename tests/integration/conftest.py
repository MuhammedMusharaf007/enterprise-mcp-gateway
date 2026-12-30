"""Shared fixtures for Enterprise MCP Gateway chaos and integration tests."""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from pathlib import Path

import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.resilience.chaos import clear_chaos_override

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "data" / "fixtures"


def _load_seed_database():
    seed_script = FIXTURES_DIR / "seed_telemetry.py"
    spec = importlib.util.spec_from_file_location("seed_telemetry_integration", seed_script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load seed script at {seed_script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.seed_database


class FakeClock:
    """Deterministic monotonic clock helper for circuit-breaker cooldown tests."""

    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def _reset_global_chaos_override() -> Iterator[None]:
    clear_chaos_override()
    yield
    clear_chaos_override()


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def integration_settings(tmp_path: Path) -> GatewaySettings:
    seed_database = _load_seed_database()
    db_path = tmp_path / "telemetry.db"
    seed_database(db_path)
    return GatewaySettings(
        gateway_mode="mock",
        user_role="oncall_engineer",
        fixtures_dir=FIXTURES_DIR,
        telemetry_db_path=db_path,
        mock_latency_ms=0,
        connector_timeout_seconds=1.0,
        retry_max_attempts=2,
        retry_base_delay_seconds=0.0,
        retry_jitter_seconds=0.0,
        circuit_breaker_failure_threshold=3,
        circuit_breaker_cooldown_seconds=30.0,
        chaos_slow_query_seconds=0.06,
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
    )
