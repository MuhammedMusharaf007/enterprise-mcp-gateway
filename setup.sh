#!/usr/bin/env bash
set -euo pipefail

uv sync
uv run python data/fixtures/seed_telemetry.py
uv run ruff check .
uv run pytest
