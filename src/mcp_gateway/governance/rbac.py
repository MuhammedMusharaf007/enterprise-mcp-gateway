"""Deterministic RBAC policy matrix and unsafe-argument guardrails."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

from mcp_gateway.config import GatewaySettings, UserRole, redact_secrets

READ_TOOLS: tuple[str, ...] = (
    "query_incident_metrics",
    "search_github_issues",
    "fetch_runbook",
    "investigate_incident",
    "check_connector_health",
)
WRITE_TOOLS: tuple[str, ...] = ("create_incident_ticket",)

TOOL_PERMISSIONS: dict[str, tuple[UserRole, ...]] = {
    "query_incident_metrics": ("viewer", "oncall_engineer", "admin"),
    "search_github_issues": ("viewer", "oncall_engineer", "admin"),
    "fetch_runbook": ("viewer", "oncall_engineer", "admin"),
    "investigate_incident": ("viewer", "oncall_engineer", "admin"),
    "check_connector_health": ("viewer", "oncall_engineer", "admin"),
    "create_incident_ticket": ("oncall_engineer", "admin"),
}

_KNOWN_ROLES: frozenset[str] = frozenset({"viewer", "oncall_engineer", "admin"})
_SQL_GUARDED_TOOLS: frozenset[str] = frozenset({"query_incident_metrics", "investigate_incident"})
_SQL_GUARDED_FIELDS: frozenset[str] = frozenset({"service_name", "query"})
_SQL_INJECTION_PATTERN = re.compile(
    r"(?:;|--|/\*|\*/|\b(?:DROP|DELETE|INSERT|UPDATE|ALTER|TRUNCATE|UNION|EXEC|PRAGMA)\b)",
    re.IGNORECASE,
)
_REPO_SYNTAX_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$")
_MAX_STRING_ARG_CHARS = 2000


class RBACDecision(BaseModel):
    """Result of evaluating a role against a tool permission policy."""

    allowed: bool
    tool_name: str
    role: str
    required_roles: list[str]
    reason: str


class RBACPolicy:
    """Fail-closed role-based access control evaluator for MCP tools."""

    def __init__(self, permissions: dict[str, tuple[UserRole, ...]] | None = None) -> None:
        self._permissions = dict(TOOL_PERMISSIONS if permissions is None else permissions)

    def check(self, role: str, tool_name: str) -> RBACDecision:
        """Check whether the given role may invoke the given tool."""
        role_norm = role.strip() if isinstance(role, str) else ""
        tool_norm = tool_name.strip() if isinstance(tool_name, str) else ""

        if tool_norm not in self._permissions:
            return RBACDecision(
                allowed=False,
                tool_name=tool_norm,
                role=role_norm,
                required_roles=[],
                reason=f"Tool '{tool_norm}' is not registered in the RBAC policy (fail-closed).",
            )

        required_roles = list(self._permissions[tool_norm])
        if role_norm not in _KNOWN_ROLES:
            return RBACDecision(
                allowed=False,
                tool_name=tool_norm,
                role=role_norm,
                required_roles=required_roles,
                reason=f"Unknown role '{role_norm}' denied for tool '{tool_norm}' (fail-closed).",
            )

        if role_norm not in required_roles:
            allowed_list = ", ".join(required_roles)
            return RBACDecision(
                allowed=False,
                tool_name=tool_norm,
                role=role_norm,
                required_roles=required_roles,
                reason=(
                    f"Role '{role_norm}' is not permitted to invoke '{tool_norm}'. "
                    f"Required roles: {allowed_list}."
                ),
            )

        return RBACDecision(
            allowed=True,
            tool_name=tool_norm,
            role=role_norm,
            required_roles=required_roles,
            reason=f"Role '{role_norm}' is permitted to invoke '{tool_norm}'.",
        )


def evaluate_rbac(role: str, tool_name: str) -> RBACDecision:
    """Evaluate a role against the default RBAC policy matrix."""
    return RBACPolicy().check(role, tool_name)


def _find_oversized_string(value: Any, path: str = "arguments") -> str | None:
    """Return the first argument path containing a string over the length limit."""
    if isinstance(value, str):
        if len(value) > _MAX_STRING_ARG_CHARS:
            return path
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            found = _find_oversized_string(item, f"{path}.{key}")
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            found = _find_oversized_string(item, f"{path}[{idx}]")
            if found is not None:
                return found
    return None


def validate_unsafe_arguments(
    tool_name: str,
    arguments: dict[str, Any],
    settings: GatewaySettings,
) -> tuple[bool, str | None]:
    """Validate tool arguments for SQL injection, disallowed repos, and oversized strings."""
    if not isinstance(arguments, dict):
        return False, "Tool arguments must be a dictionary."

    oversized_path = _find_oversized_string(arguments)
    if oversized_path is not None:
        return (
            False,
            f"Argument '{oversized_path}' exceeds maximum length of "
            f"{_MAX_STRING_ARG_CHARS} characters.",
        )

    tool_norm = tool_name.strip()
    if tool_norm in _SQL_GUARDED_TOOLS:
        for field in _SQL_GUARDED_FIELDS:
            raw_val = arguments.get(field)
            if isinstance(raw_val, str) and _SQL_INJECTION_PATTERN.search(raw_val):
                return (
                    False,
                    f"Rejected unsafe SQL pattern in argument '{field}' for tool '{tool_norm}'.",
                )

    raw_repo = arguments.get("repo")
    if isinstance(raw_repo, str) and raw_repo.strip():
        candidate = raw_repo.strip()
        allowed_repos = {entry.strip().lower() for entry in settings.get_allowed_github_repos()}
        valid_syntax = (
            bool(_REPO_SYNTAX_PATTERN.match(candidate))
            and ".." not in candidate
            and not any(part.endswith(".") for part in candidate.split("/"))
        )
        if not valid_syntax or candidate.lower() not in allowed_repos:
            safe_repo = redact_secrets(candidate, settings)
            return (
                False,
                f"Repository '{safe_repo}' is not in the configured GitHub allowlist.",
            )

    return True, None
