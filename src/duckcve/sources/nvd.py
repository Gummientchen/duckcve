"""NIST National Vulnerability Database, API 2.0.

Without an API key NVD allows 5 requests per 30 seconds, so requests are spaced out.
NVD is often weeks or months behind the maintainers' own advisories, but it covers products
that publish nothing on GitHub (firmware, closed-source software).
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import chain
from typing import Any

import httpx2

from duckcve import sources
from duckcve.models import Source
from duckcve.sources import (
    FetchedAdvisory,
    parse_severity,
    parse_time,
    request_json,
    severity_from_score,
)
from duckcve.versions import AffectedSpec, Interval, Op, is_plain_version

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_WINDOW = timedelta(days=120)
"""NVD rejects date ranges longer than 120 days."""


class NvdClient:
    def __init__(self, client: httpx2.Client, api_key: str | None = None) -> None:
        self.client = client
        self.headers = {"apiKey": api_key} if api_key else {}
        self.spacing = 0.7 if api_key else 6.5
        self._used = False

    def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        if self._used:
            sources.sleep(self.spacing)
        self._used = True
        data, _ = request_json(self.client, "GET", API, params=params, headers=self.headers)
        result: dict[str, Any] = data
        return result

    def _pages(self, params: dict[str, Any]) -> Iterator[dict[str, Any]]:
        start = 0
        while True:
            data = self._get({**params, "resultsPerPage": PAGE_SIZE, "startIndex": start})
            yield from data.get("vulnerabilities") or []
            start += data.get("resultsPerPage") or PAGE_SIZE
            if start >= (data.get("totalResults") or 0):
                return

    def by_cpe(self, cpe: str) -> list[FetchedAdvisory]:
        """Every CVE whose configurations match the product's CPE (vendor:product)."""
        return [
            advisory
            for item in self._pages({"virtualMatchString": cpe})
            if (advisory := parse(item["cve"], cpe)) is not None
        ]

    def by_keyword(
        self, keyword: str, lookback: timedelta, now: datetime | None = None
    ) -> list[FetchedAdvisory]:
        """CVEs published within ``lookback`` whose description contains ``keyword``.

        Keyword matches carry no version information, so their findings are ``unclear``.
        """
        now = now or datetime.now(UTC)
        start = now - lookback
        found: list[FetchedAdvisory] = []
        while start < now:
            end = min(start + MAX_WINDOW - timedelta(seconds=1), now)
            params = {
                "keywordSearch": keyword,
                "keywordExactMatch": "",
                "pubStartDate": _fmt(start),
                "pubEndDate": _fmt(end),
            }
            found.extend(
                advisory
                for item in self._pages(params)
                if (advisory := parse(item["cve"], None)) is not None
            )
            start = end + timedelta(seconds=1)
        return found


def _fmt(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")


def _metric(cve: dict[str, Any]) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        return data.get("baseScore"), data.get("baseSeverity") or entry.get("baseSeverity")
    return None, None


def parse(cve: dict[str, Any], cpe: str | None) -> FetchedAdvisory | None:
    if cve.get("vulnStatus") == "Rejected":
        return None
    score, severity_text = _metric(cve)
    severity = parse_severity(severity_text)
    if severity.value == "unknown":
        severity = severity_from_score(score)
    description = next(
        (d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None
    )
    # An empty spec would mean "nothing is affected", so say that nothing is known.
    affected = AffectedSpec(unparsed=["keyword match: no version data"])
    if cpe:
        affected = affected_from_configurations(cve.get("configurations") or [], cpe)
        if not affected.intervals and not affected.unparsed:
            # The CPE search also returns CVEs where the product is only the platform
            # ("vulnerable": false), e.g. an extension running on PostgreSQL.
            return None
        if not affected.intervals:
            affected = _affected_from_vendor(cve.get("affected") or [], cpe) or affected
    return FetchedAdvisory(
        source=Source.NVD,
        source_id=cve["id"],
        summary=description,
        severity=severity,
        score=float(score) if score is not None else None,
        url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        published=parse_time(cve.get("published")),
        modified=parse_time(cve.get("lastModified")),
        affected=affected,
    )


def _cpe_key(cpe: str) -> tuple[str, str, str]:
    parts = cpe.split(":")
    return (parts[2], parts[3], parts[4]) if len(parts) >= 5 else ("", "", "")


def affected_from_configurations(configurations: list[dict[str, Any]], cpe: str) -> AffectedSpec:
    spec = AffectedSpec()
    wanted = _cpe_key(cpe)
    for configuration in configurations:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or ""
                if not match.get("vulnerable") or _cpe_key(criteria) != wanted:
                    continue
                if _cpe_version(criteria) == "-" and not _has_range(match):
                    # "-" means "not applicable": no version to compare with.
                    note = f"NVD lists {criteria} without a version"
                    if note not in spec.unparsed:
                        spec.unparsed.append(note)
                    continue
                interval = _interval(criteria, match)
                if interval not in spec.intervals:
                    spec.intervals.append(interval)
                fixed = match.get("versionEndExcluding")
                if fixed and fixed not in spec.fixed:
                    spec.fixed.append(fixed)
    return spec


_NAME_WORD = re.compile(r"[a-z0-9]+")


def _is_product(entry: dict[str, Any], cpe: str) -> bool:
    """Whether a vendor's product name means the CPE's product, ignoring the vendor's name.

    "Microsoft Edge (Chromium-based)" is ``microsoft:edge_chromium``. Every word has to match:
    "Python extension for Visual Studio Code" is not ``microsoft:visual_studio_code``.
    """
    _, vendor, product = (set(_NAME_WORD.findall(part)) for part in _cpe_key(cpe))
    name = set(_NAME_WORD.findall((entry.get("product") or "").lower())) - {"based"}
    return bool(product) and name - vendor == product - vendor


def _affected_from_vendor(sources_: list[dict[str, Any]], cpe: str) -> AffectedSpec | None:
    """The ranges the vendor gave with the CVE, which NVD passes on next to its own matches.

    ``None`` unless every one of them can be read: a missed range would hide a real problem.
    """
    spec = AffectedSpec()
    entries = chain.from_iterable(source.get("affectedData") or [] for source in sources_)
    for entry in entries:
        if not _is_product(entry, cpe):
            continue
        if entry.get("defaultStatus") == "affected":
            return None  # the versions listed are the exceptions
        for version in entry.get("versions") or []:
            if version.get("status") == "unaffected":
                continue
            fixed, last = version.get("lessThan"), version.get("lessThanOrEqual")
            upper = fixed or last
            if not upper or not is_plain_version(upper) or version.get("versionType") == "git":
                return None
            constraints: list[tuple[Op, str]] = [("<" if fixed else "<=", upper)]
            start = version.get("version") or ""
            if is_plain_version(start):
                constraints.insert(0, (">=", start))
            interval = Interval(tuple(constraints))
            if interval not in spec.intervals:
                spec.intervals.append(interval)
            if fixed and fixed not in spec.fixed:
                spec.fixed.append(fixed)
    return spec if spec.intervals else None


def _cpe_version(criteria: str) -> str:
    parts = criteria.split(":")
    return parts[5] if len(parts) > 5 else "*"


def _has_range(match: dict[str, Any]) -> bool:
    return any(k.startswith("version") and match.get(k) for k in match)


def _interval(criteria: str, match: dict[str, Any]) -> Interval:
    constraints: list[tuple[Op, str]] = []
    for field_, op in (
        ("versionStartIncluding", ">="),
        ("versionStartExcluding", ">"),
        ("versionEndIncluding", "<="),
        ("versionEndExcluding", "<"),
    ):
        if match.get(field_):
            constraints.append((op, match[field_]))  # type: ignore[arg-type]
    if not constraints:
        parts = criteria.split(":")
        version = parts[5] if len(parts) > 5 else "*"
        update = parts[6] if len(parts) > 6 else "*"
        if version not in ("*", "-"):
            constraints.append(("==", version if update in ("*", "-") else f"{version}-{update}"))
    return Interval(tuple(constraints))
