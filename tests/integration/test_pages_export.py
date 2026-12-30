"""Integration tests for GitHub Pages static snapshot export and subpath safety."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DOCS_DIR = _REPO_ROOT / "docs"
_EXPORTER_PATH = _REPO_ROOT / "scripts" / "export_pages_data.py"


def _load_exporter_module() -> Any:
    spec = importlib.util.spec_from_file_location("export_pages_data", _EXPORTER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def test_export_pages_snapshot_is_complete_and_sanitized(tmp_path: Path) -> None:
    exporter = _load_exporter_module()
    out_path = tmp_path / "snapshot.json"
    snapshot = await exporter.export_pages_snapshot(output_path=out_path)

    assert out_path.exists()
    raw = out_path.read_text(encoding="utf-8")
    parsed = json.loads(raw)

    assert parsed["eval_report"]["summary"]["total_cases"] == 15
    assert parsed["eval_report"]["summary"]["passed_cases"] == 15
    assert parsed["eval_report"]["summary"]["overall_pass_rate"] == 100.0
    assert len(parsed["tools"]) == 6
    assert len(parsed["demo_acts"]) == 4

    for key in (
        "healthy:investigate_incident:oncall_engineer",
        "chaos:investigate_incident:github:rate_limit",
        "chaos:investigate_incident:github:open_circuit",
        "rbac_denied:create_incident_ticket:viewer",
        "security:sqli_blocked",
    ):
        assert key in snapshot["scenarios"], f"Missing scenario {key}"

    assert parsed["scenarios"]["chaos:investigate_incident:github:rate_limit"]["response"][
        "status"
    ] == "degraded"
    assert parsed["scenarios"]["rbac_denied:create_incident_ticket:viewer"]["response"][
        "status"
    ] == "denied"

    assert "Traceback (most recent call last)" not in raw
    assert 'File "' not in raw
    assert not re.search(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}\b", raw)
    assert not re.search(r"\bntn_[A-Za-z0-9_-]{8,}\b", raw)
    assert not re.search(r"\bAIza[0-9A-Za-z_-]{20,}\b", raw)


def test_github_pages_static_assets_use_relative_paths() -> None:
    required = [
        _DOCS_DIR / ".nojekyll",
        _DOCS_DIR / "index.html",
        _DOCS_DIR / "styles.css",
        _DOCS_DIR / "app.js",
        _DOCS_DIR / "data" / "snapshot.json",
    ]
    for path in required:
        assert path.exists(), f"Missing Pages asset: {path}"

    html = (_DOCS_DIR / "index.html").read_text(encoding="utf-8")
    js = (_DOCS_DIR / "app.js").read_text(encoding="utf-8")

    assert 'href="./styles.css"' in html
    assert 'src="./app.js"' in html
    assert "./data/snapshot.json" in js

    for bad_prefix in ('href="/styles.css"', 'src="/app.js"', '"/data/snapshot.json"'):
        assert bad_prefix not in html
        assert bad_prefix not in js
