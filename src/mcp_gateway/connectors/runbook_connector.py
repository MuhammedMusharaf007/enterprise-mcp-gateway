"""Operational runbooks connector (Markdown fixtures + live Notion API)."""

from __future__ import annotations

import asyncio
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
    FetchRunbookInput,
    RunbookData,
)

NOTION_API_BASE = "https://api.notion.com/v1"
NOTION_API_VERSION = "2022-06-28"
_TRUNCATED_SUFFIX = "\n... [truncated]"
_SHORT_TRUNCATED_SUFFIX = "... [truncated]"
_GENERIC_STOP_WORDS = frozenset(
    {
        "a", "an", "and", "api", "app", "for", "in",
        "of", "on", "or", "runbook", "service", "the", "to",
    }
)


def parse_tags(raw_tags: str | list[str]) -> list[str]:
    """Parse comma-separated tag text or a list into cleaned tag strings."""
    if isinstance(raw_tags, list):
        return [str(tag).strip() for tag in raw_tags if str(tag).strip()]
    return [part.strip() for part in raw_tags.split(",") if part.strip()]


def parse_runbook_markdown(content: str, fallback_id: str = "") -> tuple[dict[str, Any], str]:
    """Parse YAML-lite frontmatter delimited by '---' and return (metadata, body)."""
    normalized = content.lstrip("\ufeff")
    metadata: dict[str, Any] = {}
    body = normalized

    lines = normalized.splitlines()
    if lines and lines[0].strip() == "---":
        closing_idx: int | None = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                closing_idx = idx
                break

        if closing_idx is not None:
            for fm_line in lines[1:closing_idx]:
                stripped = fm_line.strip()
                if not stripped or stripped.startswith("#") or ":" not in stripped:
                    continue
                key, value = stripped.split(":", 1)
                clean_key = key.strip().lower()
                clean_value = value.strip()
                if (
                    len(clean_value) >= 2
                    and clean_value[0] == clean_value[-1]
                    and clean_value[0] in ("'", '"')
                ):
                    clean_value = clean_value[1:-1]
                metadata[clean_key] = clean_value
            body = "\n".join(lines[closing_idx + 1 :])

    metadata.setdefault("id", fallback_id)
    metadata.setdefault("title", fallback_id or "Untitled Runbook")
    metadata.setdefault("service", "")
    metadata.setdefault("owner", "unknown")
    metadata.setdefault("escalation_channel", "")
    metadata.setdefault("last_updated", "")
    metadata["tags"] = parse_tags(metadata.get("tags", ""))
    return metadata, body.strip()


def truncate_markdown(text: str, max_chars: int) -> tuple[str, bool]:
    """Truncate Markdown cleanly on line/word boundaries so length <= max_chars."""
    if max_chars <= 0:
        return "", bool(text)
    if len(text) <= max_chars:
        return text, False

    if max_chars > len(_TRUNCATED_SUFFIX):
        suffix = _TRUNCATED_SUFFIX
    elif max_chars > len(_SHORT_TRUNCATED_SUFFIX):
        suffix = _SHORT_TRUNCATED_SUFFIX
    else:
        return text[:max_chars], True

    budget = max_chars - len(suffix)
    candidate = text[:budget]

    last_newline = candidate.rfind("\n")
    last_space = candidate.rfind(" ")
    if last_newline >= budget // 2:
        cut = candidate[:last_newline]
    elif last_space >= budget // 2:
        cut = candidate[:last_space]
    else:
        cut = candidate

    cut = cut.rstrip()
    result = f"{cut}{suffix}"
    if len(result) > max_chars:
        result = result[:max_chars]
    return result, True


def _score_runbook(metadata: dict[str, Any], body: str, topic: str) -> int:
    """Score how closely a runbook matches a service or topic query."""
    q = topic.strip().lower()
    if not q:
        return 0

    rb_id = str(metadata.get("id") or "").lower()
    service = str(metadata.get("service") or "").lower()
    title = str(metadata.get("title") or "").lower()
    tags = [str(tag).lower() for tag in (metadata.get("tags") or [])]
    body_lower = body.lower()

    score = 0
    if q == service and service:
        score += 200
    if q == rb_id and rb_id:
        score += 180
    if q in tags:
        score += 150
    if q in title:
        score += 120
    if service and q in service:
        score += 100
    if rb_id and q in rb_id:
        score += 90
    if q in body_lower:
        score += 60

    if score > 0:
        return score

    tokens = [tok for tok in q.split() if tok and tok not in _GENERIC_STOP_WORDS and len(tok) >= 3]
    for tok in tokens:
        if tok in service or tok in rb_id:
            score += 30
        elif tok in title or any(tok in tag for tag in tags):
            score += 20
        elif tok in body_lower:
            score += 5
    return score


def _load_local_runbooks(runbooks_dir: Path) -> list[tuple[dict[str, Any], str]]:
    """Read and parse all Markdown runbook files in the fixtures directory."""
    if not runbooks_dir.exists() or not runbooks_dir.is_dir():
        raise NotFoundConnectorError(
            source="runbooks",
            error_code="FIXTURE_NOT_FOUND",
            message=f"Runbooks directory not found at {runbooks_dir}.",
        )

    paths = sorted(runbooks_dir.glob("*.md"))
    if not paths:
        raise NotFoundConnectorError(
            source="runbooks",
            error_code="RUNBOOK_NOT_FOUND",
            message=f"No Markdown runbooks found in {runbooks_dir}.",
        )

    loaded: list[tuple[dict[str, Any], str]] = []
    for path in paths:
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConnectorException(
                source="runbooks",
                error_code="FIXTURE_INVALID",
                message=f"Failed to read runbook '{path.name}': {exc}",
            ) from exc
        loaded.append(parse_runbook_markdown(raw, fallback_id=path.stem))
    return loaded


def _extract_rich_text(rich_text_items: Any) -> str:
    """Flatten Notion rich_text array items into plain text."""
    if not isinstance(rich_text_items, list):
        return ""
    parts: list[str] = []
    for item in rich_text_items:
        if not isinstance(item, dict):
            continue
        plain = item.get("plain_text")
        if plain is None and isinstance(item.get("text"), dict):
            plain = item["text"].get("content")
        if plain:
            parts.append(str(plain))
    return "".join(parts)


def _extract_notion_property_text(prop: dict[str, Any]) -> str:
    """Extract a string value from common Notion database property types."""
    prop_type = prop.get("type")
    if prop_type == "title":
        return _extract_rich_text(prop.get("title"))
    if prop_type == "rich_text":
        return _extract_rich_text(prop.get("rich_text"))
    if prop_type == "select" and isinstance(prop.get("select"), dict):
        return str(prop["select"].get("name") or "")
    if prop_type == "multi_select" and isinstance(prop.get("multi_select"), list):
        return ", ".join(
            str(opt.get("name"))
            for opt in prop["multi_select"]
            if isinstance(opt, dict) and opt.get("name")
        )
    if prop_type == "people" and isinstance(prop.get("people"), list):
        return ", ".join(
            str(person.get("name") or person.get("id") or "")
            for person in prop["people"]
            if isinstance(person, dict)
        ).strip(", ")
    if prop_type == "date" and isinstance(prop.get("date"), dict):
        return str(prop["date"].get("start") or "")
    return ""


def _extract_notion_page_meta(page: dict[str, Any]) -> dict[str, Any]:
    """Normalize Notion page properties into runbook metadata fields."""
    props = page.get("properties") if isinstance(page.get("properties"), dict) else {}
    lower_props = {key.strip().lower(): val for key, val in props.items() if isinstance(val, dict)}

    title = ""
    for prop in props.values():
        if isinstance(prop, dict) and prop.get("type") == "title":
            title = _extract_notion_property_text(prop)
            if title:
                break

    def _pick(*names: str) -> str:
        for name in names:
            if name in lower_props:
                val = _extract_notion_property_text(lower_props[name]).strip()
                if val:
                    return val
        return ""

    page_id = str(page.get("id") or "")
    return {
        "id": _pick("id", "runbook_id", "runbook id") or page_id,
        "title": title or _pick("title", "name") or "Untitled Runbook",
        "service": _pick("service", "service_name", "service name"),
        "owner": _pick("owner", "team") or "unknown",
        "escalation_channel": _pick(
            "escalation_channel",
            "escalation channel",
            "escalation",
            "slack",
        ),
        "last_updated": _pick("last_updated", "last updated")
        or str(page.get("last_edited_time") or ""),
        "tags": parse_tags(_pick("tags", "labels", "topics")),
    }


def _notion_blocks_to_markdown(blocks: list[dict[str, Any]]) -> str:
    """Convert Notion block objects into readable Markdown."""
    rendered: list[str] = []

    for block in blocks:
        if not isinstance(block, dict):
            continue
        block_type = str(block.get("type") or "")
        payload = block.get(block_type)
        if block_type == "divider":
            rendered.append("---")
            continue
        if not isinstance(payload, dict):
            continue

        text = _extract_rich_text(payload.get("rich_text")).strip()
        if block_type == "heading_1" and text:
            rendered.append(f"# {text}")
        elif block_type == "heading_2" and text:
            rendered.append(f"## {text}")
        elif block_type == "heading_3" and text:
            rendered.append(f"### {text}")
        elif block_type == "bulleted_list_item" and text:
            rendered.append(f"- {text}")
        elif block_type == "numbered_list_item" and text:
            rendered.append(f"1. {text}")
        elif block_type == "to_do" and text:
            marker = "x" if payload.get("checked") else " "
            rendered.append(f"- [{marker}] {text}")
        elif block_type == "code":
            language = str(payload.get("language") or "")
            rendered.append(f"```{language}\n{text}\n```")
        elif block_type in ("quote", "callout") and text:
            rendered.append(f"> {text}")
        elif text:
            rendered.append(text)

    return "\n\n".join(rendered).strip()


def _format_notion_error(response: httpx.Response, settings: GatewaySettings) -> str:
    """Build a short, redacted error message from a Notion API response."""
    detail = ""
    try:
        payload = response.json()
        if isinstance(payload, dict) and payload.get("message"):
            detail = str(payload["message"])
    except ValueError:
        detail = response.text

    sanitized = redact_secrets(detail or response.reason_phrase or "Request failed", settings)
    sanitized = re.sub(r"\s+", " ", sanitized).strip()
    if len(sanitized) > 200:
        sanitized = sanitized[:197].rstrip() + "..."
    return f"Notion API returned HTTP {response.status_code}: {sanitized}"


class RunbookConnector(BaseConnector):
    """Connector for fetching operational runbooks from Markdown fixtures or Notion."""

    source_name: ClassVar[str] = "runbooks"

    def __init__(
        self,
        settings: GatewaySettings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(settings)
        self._http_client = http_client

    async def fetch_runbook(self, req: FetchRunbookInput) -> RunbookData:
        """Fetch the best-matching operational runbook for a service or topic."""
        topic = req.service_or_topic.strip()
        if not topic:
            raise ValidationConnectorError(
                source=self.source_name,
                error_code="INVALID_TOPIC",
                message="Runbook service_or_topic must not be empty.",
            )

        if self.settings.gateway_mode == "mock":
            return await self._fetch_mock(topic=topic, max_chars=req.max_chars)
        return await self._fetch_live(topic=topic, max_chars=req.max_chars)

    async def _fetch_mock(self, *, topic: str, max_chars: int) -> RunbookData:
        if self.settings.mock_latency_ms > 0:
            await asyncio.sleep(self.settings.mock_latency_ms / 1000.0)

        runbooks_dir = self.settings.fixtures_dir / "runbooks"
        try:
            runbooks = await asyncio.to_thread(_load_local_runbooks, runbooks_dir)
        except ConnectorException as exc:
            self.record_failure(redact_secrets(exc.message, self.settings))
            raise

        best_score = 0
        best_match: tuple[dict[str, Any], str] | None = None
        for metadata, body in runbooks:
            score = _score_runbook(metadata, body, topic)
            if score > best_score:
                best_score = score
                best_match = (metadata, body)

        if best_match is None or best_score == 0:
            safe_topic = redact_secrets(topic, self.settings)
            raise NotFoundConnectorError(
                source=self.source_name,
                error_code="RUNBOOK_NOT_FOUND",
                message=f"No runbook matched '{safe_topic}'.",
            )

        metadata, body = best_match
        safe_body = redact_secrets(body, self.settings)
        steps_markdown, truncated = truncate_markdown(safe_body, max_chars)

        self.record_success()
        return RunbookData(
            id=str(metadata["id"]),
            title=redact_secrets(str(metadata["title"]), self.settings),
            service=str(metadata["service"]),
            owner=str(metadata["owner"]),
            escalation_channel=str(metadata["escalation_channel"]),
            last_updated=str(metadata["last_updated"]),
            tags=[str(tag) for tag in metadata["tags"]],
            truncated=truncated,
            content_chars=len(steps_markdown),
            steps_markdown=steps_markdown,
        )

    def _build_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.settings.notion_api_key.strip()}",
            "Notion-Version": NOTION_API_VERSION,
            "Content-Type": "application/json",
        }

    async def _request_notion(
        self,
        method: str,
        url: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = self._build_headers()
        timeout = self.settings.connector_timeout_seconds

        try:
            if self._http_client is not None:
                response = await self._http_client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    params=params,
                    timeout=timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.request(
                        method,
                        url,
                        headers=headers,
                        json=json_body,
                        params=params,
                        timeout=timeout,
                    )
        except httpx.TimeoutException as exc:
            msg = redact_secrets(
                f"Notion API request timed out after {timeout:.1f}s.",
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
            msg = redact_secrets(f"Notion API transport error: {exc}", self.settings)
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="TRANSPORT_ERROR",
                message=msg,
            ) from exc

        status = response.status_code
        if status >= 400:
            msg = _format_notion_error(response, self.settings)
            self.record_failure(msg)
            if status in (401, 403):
                raise AuthConnectorError(
                    source=self.source_name,
                    error_code=f"HTTP_{status}",
                    message=msg,
                    status_code=status,
                )
            if status == 404:
                raise NotFoundConnectorError(
                    source=self.source_name,
                    error_code="HTTP_404",
                    message=msg,
                    status_code=404,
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
            msg = redact_secrets("Notion API returned invalid JSON.", self.settings)
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="INVALID_RESPONSE",
                message=msg,
            ) from exc

        if not isinstance(payload, dict):
            msg = "Notion API returned an unexpected non-object response."
            self.record_failure(msg)
            raise TransientConnectorError(
                source=self.source_name,
                error_code="INVALID_RESPONSE",
                message=msg,
            )
        return payload

    async def _fetch_live(self, *, topic: str, max_chars: int) -> RunbookData:
        api_key = self.settings.notion_api_key.strip()
        database_id = self.settings.notion_database_id.strip()
        if not api_key or not database_id:
            msg = "NOTION_API_KEY and NOTION_DATABASE_ID are required when GATEWAY_MODE=live."
            self.record_failure(msg)
            raise AuthConnectorError(
                source=self.source_name,
                error_code="MISSING_CREDENTIALS",
                message=msg,
            )

        query_payload = await self._request_notion(
            "POST",
            f"{NOTION_API_BASE}/databases/{database_id}/query",
            json_body={"page_size": 25},
        )
        results = query_payload.get("results") or []

        best_score = 0
        best_page: dict[str, Any] | None = None
        best_meta: dict[str, Any] | None = None
        for page in results:
            if not isinstance(page, dict):
                continue
            meta = _extract_notion_page_meta(page)
            score = _score_runbook(meta, "", topic)
            if score > best_score:
                best_score = score
                best_page = page
                best_meta = meta

        if best_page is None or best_meta is None or best_score == 0:
            safe_topic = redact_secrets(topic, self.settings)
            raise NotFoundConnectorError(
                source=self.source_name,
                error_code="RUNBOOK_NOT_FOUND",
                message=f"No Notion runbook matched '{safe_topic}'.",
            )

        page_id = str(best_page.get("id") or "")
        blocks_payload = await self._request_notion(
            "GET",
            f"{NOTION_API_BASE}/blocks/{page_id}/children",
            params={"page_size": 100},
        )
        blocks = blocks_payload.get("results") or []
        markdown = _notion_blocks_to_markdown(blocks)
        safe_markdown = redact_secrets(markdown, self.settings)
        steps_markdown, truncated = truncate_markdown(safe_markdown, max_chars)

        self.record_success()
        return RunbookData(
            id=str(best_meta["id"]),
            title=redact_secrets(str(best_meta["title"]), self.settings),
            service=str(best_meta["service"]),
            owner=str(best_meta["owner"]),
            escalation_channel=str(best_meta["escalation_channel"]),
            last_updated=str(best_meta["last_updated"]),
            tags=[str(tag) for tag in best_meta["tags"]],
            truncated=truncated,
            content_chars=len(steps_markdown),
            steps_markdown=steps_markdown,
        )

    async def health_check(self) -> ConnectorHealthRecord:
        """Check runbooks connector readiness without raising unhandled exceptions."""
        start = time.perf_counter()
        healthy = False
        last_error: str | None = self._last_error

        try:
            if self.settings.gateway_mode == "mock":
                runbooks_dir = self.settings.fixtures_dir / "runbooks"
                await asyncio.to_thread(_load_local_runbooks, runbooks_dir)
                healthy = self._circuit_state != "open"
            else:
                if (
                    not self.settings.notion_api_key.strip()
                    or not self.settings.notion_database_id.strip()
                ):
                    last_error = "NOTION_API_KEY and NOTION_DATABASE_ID are not configured."
                else:
                    await self._request_notion(
                        "GET",
                        f"{NOTION_API_BASE}/databases/{self.settings.notion_database_id.strip()}",
                    )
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
