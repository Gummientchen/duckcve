"""Advisory sources. Each one turns a public JSON API into :class:`FetchedAdvisory` records."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx2

from duckcve import __version__
from duckcve.models import Severity, Source
from duckcve.versions import AffectedSpec

USER_AGENT = f"duckCVE/{__version__}"
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_WAIT_SECONDS = 60.0

sleep: Callable[[float], None] = time.sleep
"""Replaced in tests."""


class SourceError(RuntimeError):
    """A source could not be read. Reported in the run history; other sources go on."""


@dataclass
class FetchedAdvisory:
    source: Source
    source_id: str
    aliases: set[str] = field(default_factory=set)
    title: str | None = None
    summary: str | None = None
    severity: Severity = Severity.UNKNOWN
    score: float | None = None
    url: str | None = None
    published: datetime | None = None
    modified: datetime | None = None
    affected: AffectedSpec = field(default_factory=AffectedSpec)

    def __post_init__(self) -> None:
        self.aliases.add(self.source_id)


def make_client(timeout: float = 30.0) -> httpx2.Client:
    return httpx2.Client(timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True)


def request_json(
    client: httpx2.Client,
    method: str,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    json: Any = None,
    retries: int = 3,
) -> tuple[Any, httpx2.Response]:
    """Send a request and decode JSON, retrying on rate limits, server errors and network errors."""
    for attempt in range(retries + 1):
        try:
            response = client.request(method, url, params=params, headers=headers, json=json)
        except httpx2.TransportError as exc:
            if attempt == retries:
                raise SourceError(f"{url}: {type(exc).__name__}: {exc}") from exc
            sleep(min(2.0 ** (attempt + 1), MAX_WAIT_SECONDS))
            continue
        if response.status_code in RETRY_STATUS and attempt < retries:
            sleep(_retry_after(response, attempt))
            continue
        if (
            response.status_code in (403, 429)
            and response.headers.get("x-ratelimit-remaining") == "0"
        ):
            raise SourceError(f"{url}: {_rate_limit_message(response)}")
        if response.status_code >= 400:
            raise SourceError(f"{url}: HTTP {response.status_code}")
        try:
            return response.json(), response
        except ValueError as exc:
            raise SourceError(f"{url}: response is not JSON") from exc
    raise AssertionError("unreachable")  # pragma: no cover


def _rate_limit_message(response: httpx2.Response) -> str:
    message = "rate limit reached"
    reset = response.headers.get("x-ratelimit-reset", "")
    if reset.isdigit():
        message += f", resets at {datetime.fromtimestamp(int(reset), UTC):%H:%M} UTC"
    if response.url.host == "api.github.com" and "authorization" not in response.request.headers:
        message += "; set DUCKCVE_GITHUB_TOKEN (60 requests per hour without a token)"
    return message


def _retry_after(response: httpx2.Response, attempt: int) -> float:
    header = response.headers.get("retry-after", "")
    try:
        wait = float(header)
    except ValueError:
        wait = 2.0 ** (attempt + 1)
    return max(0.0, min(wait, MAX_WAIT_SECONDS))


def parse_time(value: str | None) -> datetime | None:
    """ISO 8601 with or without zone; values without a zone are UTC (NVD)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def parse_severity(value: str | None) -> Severity:
    if not value:
        return Severity.UNKNOWN
    value = value.strip().lower()
    if value == "moderate":
        return Severity.MEDIUM
    try:
        return Severity(value)
    except ValueError:
        return Severity.UNKNOWN


def severity_from_score(score: float | None) -> Severity:
    """CVSS v3/v4 qualitative rating."""
    if score is None:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.UNKNOWN
