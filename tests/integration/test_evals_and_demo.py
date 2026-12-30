"""Integration tests for the 15-case eval harness and reproducible demo runner."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from evals.run_evals import EvalReport, run_eval_suite
from mcp_gateway.governance.audit import AuditLogEntry

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_PATH = REPO_ROOT / "evals" / "cases.json"
RUN_EVALS_SCRIPT = REPO_ROOT / "evals" / "run_evals.py"
RUN_DEMO_SCRIPT = REPO_ROOT / "scripts" / "run_demo.py"


def test_cases_json_has_fifteen_balanced_cases() -> None:
    payload = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    assert payload["version"] == "1.0"
    cases = payload["cases"]
    assert len(cases) == 15

    counts = Counter(case["category"] for case in cases)
    assert counts == {"normal": 5, "fault_injection": 5, "security": 5}
    assert len({case["id"] for case in cases}) == 15


async def test_run_eval_suite_achieves_full_pass_rate() -> None:
    report = await run_eval_suite(CASES_PATH)
    summary = report.summary

    assert summary.total_cases == 15
    assert summary.passed_cases == 15
    assert summary.overall_pass_rate == 100.0
    assert summary.degradation_accuracy == 100.0
    assert summary.security_block_rate == 100.0
    assert summary.p50_latency_ms >= 0.0
    assert summary.p95_latency_ms >= summary.p50_latency_ms
    assert all(result.passed for result in report.results)


def test_evals_cli_updates_only_readme_markers_and_writes_json(tmp_path: Path) -> None:
    prefix = "# Header Sentinel\n\nKeep this intro intact.\n\n"
    suffix = "\n\n## Footer Sentinel\n\nKeep this footer intact.\n"
    readme_path = tmp_path / "README.md"
    readme_path.write_text(
        f"{prefix}<!-- EVAL_BENCHMARK_START -->\n"
        f"old placeholder\n"
        f"<!-- EVAL_BENCHMARK_END -->{suffix}",
        encoding="utf-8",
    )
    json_out = tmp_path / "eval_report.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(RUN_EVALS_SCRIPT),
            "--cases",
            str(CASES_PATH),
            "--update-readme",
            str(readme_path),
            "--json-out",
            str(json_out),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

    updated = readme_path.read_text(encoding="utf-8")
    assert updated.startswith(f"{prefix}<!-- EVAL_BENCHMARK_START -->")
    assert updated.endswith(f"<!-- EVAL_BENCHMARK_END -->{suffix}")
    assert "old placeholder" not in updated
    assert "15/15" in updated or "100.0%" in updated

    report = EvalReport.model_validate_json(json_out.read_text(encoding="utf-8"))
    assert report.summary.total_cases == 15
    assert report.summary.passed_cases == 15


def test_run_demo_fast_executes_four_acts_and_writes_clean_audit_log(tmp_path: Path) -> None:
    audit_path = tmp_path / "logs" / "demo_audit.jsonl"

    proc = subprocess.run(
        [
            sys.executable,
            str(RUN_DEMO_SCRIPT),
            "--fast",
            "--audit-log",
            str(audit_path),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

    output = proc.stdout
    lowered = output.lower()
    assert "ok" in lowered
    assert "degraded" in lowered
    assert "denied" in lowered
    assert "github" in lowered
    assert "viewer" in lowered
    assert "Traceback" not in output
    assert 'File "' not in output
    assert "ghp_" not in output
    assert "ntn_" not in output

    assert audit_path.exists()
    raw_lines = [
        line for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(raw_lines) == 3

    entries = [AuditLogEntry.model_validate_json(line) for line in raw_lines]
    assert entries[0].status == "ok"
    assert entries[0].decision == "allow"
    assert entries[1].status == "degraded"
    assert entries[1].degraded is True
    assert entries[1].failed_sources == ["github"]
    assert entries[2].status == "denied"
    assert entries[2].decision == "deny"
    assert entries[2].user_role == "viewer"

    audit_raw = audit_path.read_text(encoding="utf-8")
    assert "Traceback" not in audit_raw
    assert 'File "' not in audit_raw
    assert "ghp_" not in audit_raw
    assert "ntn_" not in audit_raw
