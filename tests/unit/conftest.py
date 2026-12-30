"""Shared pytest fixtures for Enterprise MCP Gateway unit tests."""

import importlib.util
from pathlib import Path

import pytest

from mcp_gateway.config import GatewaySettings

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "data" / "fixtures"


def _load_seed_database():
    seed_script = FIXTURES_DIR / "seed_telemetry.py"
    spec = importlib.util.spec_from_file_location("seed_telemetry", seed_script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load seed script from {seed_script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.seed_database


@pytest.fixture
def mock_settings(tmp_path: Path) -> GatewaySettings:
    """Provide isolated deterministic mock settings backed by a temp seeded SQLite DB."""
    seed_database = _load_seed_database()
    db_path = tmp_path / "telemetry.db"
    seed_database(db_path)

    return GatewaySettings(
        gateway_mode="mock",
        user_role="oncall_engineer",
        connector_timeout_seconds=3.0,
        chaos_fault_source="none",
        chaos_fault_type="none",
        postgres_dsn="",
        github_token="",
        github_repo="acme-corp/commerce-platform",
        github_allowed_repos="",
        notion_api_key="",
        notion_database_id="",
        fixtures_dir=FIXTURES_DIR,
        telemetry_db_path=db_path,
        mock_latency_ms=0,
        max_payload_bytes=9500,
        audit_log_path=tmp_path / "audit.jsonl",
    )
