"""GitHub issues and pull requests connector (mock fixtures + live REST API)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Any, ClassVar

import httpx

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    BaseConnector,
    ConnectorException,
    NotFoundConnectorError,
    TransientConnectorError,
    ValidationConnectorError,
)
from mcp_gateway.models import (
    ConnectorHealthRecord,
    GitHubIssueRecord,
    GitHubSearchData,
    SearchGitHubIssuesInput,
)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
DEFAULT_SUMMARY_MAX_CHARS = 350
_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$")
_FENCED_DIFF_PATTERN = re.compile(
    r"(?ms)^(?P<fence>`{3,}|~{3,})[ \t]*(?:diff|patch)\b[^\n]*\n.*?(?:^(?P=fence)[ \t]*$|\Z)"
)
_FENCED_GENERIC_PATTERN = re.compile(
    r"(?ms)^(?P<fence>`{3,}|~{3,})[^\n]*\n(?P<body>.*?)(?:^(?P=fence)[ \t]*$|\Z)"
)
_DIFF_HEADER_PATTERN = re.compile(
    r"^(?:diff --git |index [0-9a-f]+\.\.[0-9a-f]+|--- (?:a/|/dev/null)|\+\+\+ (?:b/|/dev/null)|"
    r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)"
)
_DIFF_META_PREFIXES = (
    "diff --git ",
    "index ",
    "--- ",
    "+++ ",
    "@@ ",
    "new file mode ",
    "deleted file mode ",
    "old mode ",
    "new mode ",
    "similarity index ",
    "dissimilarity index ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
    "Binary files ",
    "\\ No newline at end of file",
)
_COMMIT_SHA_CONTEXT_PATTERN = re.compile(
    r"\b(?:commit|sha|revert(?:s|ed|ing)?|merged\s+(?:as|commit))[:\s#`]+([0-9a-f]{7,40})\b",
    re.IGNORECASE,
)
_BACKTICK_SHA_PATTERN = re.compile(r"`([0-9a-f]{7,40})`", re.IGNORECASE)
_STOP_WORDS = frozenset({"a", "an", "and", "for", "in", "of", "on", "or", "the", "to"})
_TOKEN_SPLIT_PATTERN = re.compile(r"\s+")


def validate_repo(repo: str, allowed_repos: set[str]) -> str:
    """Validate owner/repo syntax and enforce the configured allowlist."""
    candidate = repo.strip()
    if (
        not candidate
        or not _REPO_PATTERN.match(candidate)
        or ".." in candidate
        or any(part.endswith(".") for part in candidate.split("/"))
    ):
        safe_repo = redact_secrets(candidate)
        raise ValidationConnectorError(
            source="github",
            error_code="REPO_NOT_ALLOWED",
            message=f"Invalid GitHub repository format: '{safe_repo}'. Expected 'owner/repo'.",
        )

    normalized_allowed = {entry.strip().lower() for entry in allowed_repos if entry.strip()}
    if candidate.lower() not in normalized_allowed:
        safe_repo = redact_secrets(candidate)
        raise ValidationConnectorError(
            source="github",
            error_code="REPO_NOT_ALLOWED",
            message=f"Repository '{safe_repo}' is not in the configured GitHub allowlist.",
        )
    return candidate


def _strip_diff_lines(text: str) -> str:
    """Remove raw unified diff hunks outside fenced code blocks."""
    kept_lines: list[str] = []
    in_diff = False

    for line in text.splitlines():
        if _DIFF_HEADER_PATTERN.match(line):
            in_diff = True
            continue

        if in_diff:
            stripped = line.strip()
            if not stripped:
                in_diff = False
                continue
            if line.startswith(("+", "-", " ")) or line.startswith(_DIFF_META_PREFIXES):
                continue
            in_diff = False

        kept_lines.append(line)

    return "\n".join(kept_lines)


def _replace_generic_diff_fence(match: re.Match[str]) -> str:
    """Drop unlabeled fenced blocks that contain unified diff markers."""
    body = match.group("body")
    if "diff --git " in body or re.search(r"(?m)^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", body):
        return " "
    return match.group(0)


def _truncate_text(text: str, max_chars: int) -> str:
    """Truncate text cleanly at a word boundary within max_chars."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]

    budget = max_chars - 3
    cut = text[:budget]
    last_space = cut.rfind(" ")
    if last_space >= budget // 2:
        cut = cut[:last_space]
    cut = cut.rstrip(" .,:;-")
    if not cut:
        cut = text[:budget].rstrip()
    result = f"{cut}..."
    return result if len(result) <= max_chars else result[:max_chars]


def sanitize_issue_summary(
    body: str,
    max_chars: int = DEFAULT_SUMMARY_MAX_CHARS,
    settings: GatewaySettings | None = None,
) -> str:
    """Strip diff hunks, collapse whitespace, redact secrets, and cap summary length."""
    if not body:
        return ""

    cleaned = _FENCED_DIFF_PATTERN.sub(" ", body)
    cleaned = _FENCED_GENERIC_PATTERN.sub(_replace_generic_diff_fence, cleaned)
    cleaned = _strip_diff_lines(cleaned)
    cleaned = redact_secrets(cleaned, settings=settings)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return _truncate_text(cleaned, max_chars)


def _extract_commit_sha(item: dict[str, Any]) -> str | None:
    """Return explicit commit_sha or extract a likely SHA referenced in title/body."""
    explicit = item.get("commit_sha")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    haystack = f"{item.get('title') or ''}\n{item.get('body') or ''}"
    match = _COMMIT_SHA_CONTEXT_PATTERN.search(haystack)
    if match:
        return match.group(1).lower()

    for candidate in _BACKTICK_SHA_PATTERN.findall(haystack):
        if any(char.isdigit() for char in candidate):
            return candidate.lower()
    return None


def _score_fixture_item(item: dict[str, Any], query: str) -> int:
    """Score a fixture item against a search query."""
    q = query.strip().lower()
    if not q:
        return 0

    labels = [str(lbl) for lbl in (item.get("labels") or [])]
    primary_text = " ".join(
        [
            str(item.get("title") or ""),
            " ".join(labels),
            str(item.get("commit_sha") or ""),
            str(item.get("kind") or ""),
        ]
    ).lower()
    body_text = str(item.get("body") or "").lower()
    full_text = f"{primary_text} {body_text}"

    score = 0
    if q in full_text:
        score += 100
        if q in primary_text:
            score += 25
        return score

    tokens = [tok for tok in _TOKEN_SPLIT_PATTERN.split(q) if tok]
    if not tokens:
        return 0

    matched_tokens = [tok for tok in tokens if tok in full_text]
    if len(matched_tokens) == len(tokens):
        return 50 + (5 * len(matched_tokens))

    meaningful = [tok for tok in matched_tokens if len(tok) >= 3 and tok not in _STOP_WORDS]
    for tok in meaningful:
        score += 10 if tok in primary_text else 5
    return score


def _load_fixture_payload(fixture_path: Path) -> dict[str, Any]:
    """Read and parse the GitHub issues fixture JSON file."""
    if not fixture_path.exists():
        raise NotFoundConnectorError(
            source="github",
            error_code="FIXTURE_NOT_FOUND",
            message=f"GitHub fixture file not found at {fixture_path}.",
        )
    try:
        raw = json.loads(fixture_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConnectorException(
            source="github",
            error_code="FIXTURE_INVALID",
            message=f"Failed to read GitHub fixture file: {exc}",
        ) from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
        raise ConnectorException(
            source="github",
            error_code="FIXTURE_INVALID",
            message="GitHub fixture JSON must be an object containing an 'items' list.",
        )
    return raw


def _format_http_error_message(response: httpx.Response, settings: GatewaySettings) -> str:
    """Build a short, redacted error message from an HTTP error response."""
    detail = ""
    try:
        payload = response.json()
        if isinstance(payload, dict) and payload.get("message"):
            detail = str(payload["message"])
    except ValueError:
        detail = response.text

    sanitized = redact_secrets(detail or response.reason_phrase or "Request failed", settings)
    sanitized = re.sub(r"\s+", " ", sanitized).strip()
    return f"GitHub API returned HTTP {response.status_code}: {_truncate_text(sanitized, 200)}"


class GitHubConnector(BaseConnector):
    """Connector for searching GitHub issues and pull requests."""

    source_name: ClassVar[str] = "github"

    def __init__(
        self,
        settings: GatewaySettings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(settings)
        self._http_client = http_client

    async def search_issues(
        self,
        req: SearchGitHubIssuesInput,
        repo: str | None = None,
    ) -> GitHubSearchData:
        """Search issues and PRs in an allowlisted GitHub repository."""
        target_repo = validate_repo(
            repo or self.settings.github_repo,
            self.settings.get_allowed_github_repos(),
        )
        query = req.query.strip()
        if not query:
            raise ValidationConnectorError(
                source=self.source_name,
                error_code="INVALID_QUERY",
                message="GitHub search query must not be empty.",
            )
        limit = max(1, min(20, req.limit))

        if self.settings.gateway_mode == "mock":
            return await self._search_mock(
                query=query,
                state=req.state,
                limit=limit,
                repo=target_repo,
            )
        return await self._search_live(query=query, state=req.state, limit=limit, repo=target_repo)

    async def _search_mock(
        self,
        *,
        query: str,
        state: str,
        limit: int,
        repo: str,
    ) -> GitHubSearchData:
        if self.settings.mock_latency_ms > 0:
            await asyncio.sleep(self.settings.mock_latency_ms / 1000.0)

        fixture_path = self.settings.fixtures_dir / "github_issues.json"
        try:
            payload = await asyncio.to_thread(_load_fixture_payload, fixture_path)
        except ConnectorException as exc:
            self.record_failure(redact_secrets(exc.message, self.settings))
            raise

        default_repo = str(payload.get("repo") or self.settings.github_repo)
        scored_items: list[tuple[int, str, int, dict[str, Any]]] = []

        for raw_item in payload["items"]:
            if not isinstance(raw_item, dict):
                continue
            item_repo = str(raw_item.get("repo") or default_repo)
            if item_repo.lower() != repo.lower():
                continue
            item_state = str(raw_item.get("state") or "open").lower()
            if state != "all" and item_state != state:
                continue

            score = _score_fixture_item(raw_item, query)
            if score > 0:
                scored_items.append(
                    (
                        score,
                        str(raw_item.get("updated_at") or ""),
                        int(raw_item.get("number") or 0),
                        raw_item,
                    )
                )

        scored_items.sort(key=lambda entry: (entry[0], entry[1], entry[2]), reverse=True)
        total_matched = len(scored_items)
        records = [
            GitHubIssueRecord(
                number=int(item["number"]),
                kind="pr" if item.get("kind") == "pr" else "issue",
                title=redact_secrets(str(item.get("title") or ""), self.settings),
                state="closed" if item.get("state") == "closed" else "open",
                repo=str(item.get("repo") or default_repo),
                author=str(item.get("author") or "unknown"),
                labels=[str(lbl) for lbl in (item.get("labels") or [])],
                created_at=str(item.get("created_at") or ""),
                updated_at=str(item.get("updated_at") or ""),
                url=str(item.get("url") or ""),
                commit_sha=_extract_commit_sha(item),
                summary=sanitize_issue_summary(
                    str(item.get("body") or ""),
                    max_chars=DEFAULT_SUMMARY_MAX_CHARS,
                    settings=self.settings,
                ),
            )
            for _, _, _, item in scored_items[:limit]
        ]

        self.record_success()
        return GitHubSearchData(
            query=query,
            repo=repo,
            state=state,  # type: ignore[arg-type]
            total_matched=total_matched,
            truncated=total_matched > limit,
            items=records,
        )

    def _build_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.settings.github_token.strip()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "enterprise-mcp-gateway/0.1.0",
        }

    async def _request_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = self._build_headers()
        timeout = self.settings.connector_timeout_seconds

        try:
            if self._http_client is not None:
                response = await self._http_client.get(
                    url,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.get(
                        url,
                        params=params,
                        headers=headers,
                        timeout=timeout,
                    )
        except httpx.TimeoutException as exc:
            msg = redact_secrets(
                f"GitHub API request timed out after {timeout:.1f}s.",
                self.settings,
            )
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="TIMEOUT",
                message=msg,
                status_code=504,
            ) from exc
        except httpx.TransportError as exc:
            msg = redact_secrets(f"GitHub API transport error: {exc}", self.settings)
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="TRANSPORT_ERROR",
                message=msg,
            ) from exc

        status = response.status_code
        if status >= 400:
            msg = _format_http_error_message(response, self.settings)
            self.record_failure(msg)
            if status in (401, 403):
                raise AuthConnectorError(
                    source=self.source_name,
                    error_code=f"HTTP_{status}",
                    message=msg,
                    status_code=status,
                )
            if status in (429, 502, 503, 504) or status >= 500:
                raise TransientConnectorError(
                    source=self.source_name,
                    error_code=f"HTTP_{status}",
                    message=msg,
                    status_code=status,
                )
            raise ValidationConnectorError(
                source=self.source_name,
                error_code=f"HTTP_{status}",
                message=msg,
                status_code=status,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            msg = redact_secrets("GitHub API returned invalid JSON.", self.settings)
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="INVALID_RESPONSE",
                message=msg,
            ) from exc

        if not isinstance(payload, dict):
            msg = "GitHub API returned an unexpected non-object response."
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="INVALID_RESPONSE",
                message=msg,
            )
        return payload

    async def _search_live(
        self,
        *,
        query: str,
        state: str,
        limit: int,
        repo: str,
    ) -> GitHubSearchData:
        if not self.settings.github_token.strip():
            msg = "GITHUB_TOKEN is required when GATEWAY_MODE=live."
            self.record_failure(msg)
            raise AuthConnectorError(
                source=self.source_name,
                error_code="MISSING_TOKEN",
                message=msg,
            )

        q_parts = [f"repo:{repo}", query]
        if state != "all":
            q_parts.append(f"state:{state}")

        payload = await self._request_json(
            f"{GITHUB_API_BASE}/search/issues",
            params={"q": " ".join(q_parts), "per_page": limit},
        )
        raw_items = payload.get("items") or []
        total_matched = int(payload.get("total_count", len(raw_items)))

        records: list[GitHubIssueRecord] = []
        for item in raw_items[:limit]:
            if not isinstance(item, dict):
                continue
            labels_raw = item.get("labels") or []
            labels = [
                str(lbl.get("name", "")) if isinstance(lbl, dict) else str(lbl)
                for lbl in labels_raw
                if (isinstance(lbl, dict) and lbl.get("name")) or not isinstance(lbl, dict)
            ]
            user = item.get("user")
            author = (
                str(user.get("login") or "unknown")
                if isinstance(user, dict)
                else str(user or "unknown")
            )
            is_pr = item.get("pull_request") is not None
            records.append(
                GitHubIssueRecord(
                    number=int(item.get("number") or 0),
                    kind="pr" if is_pr else "issue",
                    title=redact_secrets(str(item.get("title") or ""), self.settings),
                    state="closed" if item.get("state") == "closed" else "open",
                    repo=repo,
                    author=author,
                    labels=labels,
                    created_at=str(item.get("created_at") or ""),
                    updated_at=str(item.get("updated_at") or ""),
                    url=str(item.get("html_url") or item.get("url") or ""),
                    commit_sha=_extract_commit_sha(item),
                    summary=sanitize_issue_summary(
                        str(item.get("body") or ""),
                        max_chars=DEFAULT_SUMMARY_MAX_CHARS,
                        settings=self.settings,
                    ),
                )
            )

        self.record_success()
        return GitHubSearchData(
            query=query,
            repo=repo,
            state=state,  # type: ignore[arg-type]
            total_matched=total_matched,
            truncated=total_matched > len(records),
            items=records,
        )

    async def health_check(self) -> ConnectorHealthRecord:
        """Check GitHub connector readiness without raising unhandled exceptions."""
        start = time.perf_counter()
        healthy = False
        last_error: str | None = self._last_error

        try:
            target_repo = validate_repo(
                self.settings.github_repo,
                self.settings.get_allowed_github_repos(),
            )
            if self.settings.gateway_mode == "mock":
                fixture_path = self.settings.fixtures_dir / "github_issues.json"
                await asyncio.to_thread(_load_fixture_payload, fixture_path)
                healthy = self._circuit_state != "open"
            else:
                if not self.settings.github_token.strip():
                    last_error = "GITHUB_TOKEN is not configured."
                else:
                    await self._request_json(f"{GITHUB_API_BASE}/repos/{target_repo}")
                    healthy = self._circuit_state != "open"
                    last_error = None
        except ConnectorException as exc:
            healthy = False
            last_error = redact_secrets(exc.message, self.settings)
        except Exception as exc:
            healthy = False
            last_error = redact_secrets(f"Health check error: {exc}", self.settings)

        latency_ms = int((time.perf_counter() - start) * 1000)
        return ConnectorHealthRecord(
            source=self.source_name,
            mode=self.settings.gateway_mode,
            healthy=healthy,
            circuit_state=self._circuit_state,
            recent_failure_count=self._recent_failure_count,
            last_error=redact_secrets(last_error, self.settings) if last_error else None,
            latency_ms=latency_ms,
        )
