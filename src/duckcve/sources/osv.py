"""OSV.dev: vulnerabilities per package (PyPI, npm, Go, ...)."""

import re
from typing import Any

import httpx2

from duckcve.models import Source
from duckcve.sources import FetchedAdvisory, parse_severity, parse_time, request_json
from duckcve.versions import AffectedSpec, Interval, Op

API = "https://api.osv.dev/v1/query"


def split_package(package: str) -> tuple[str, str]:
    """``"PyPI/django"`` → ``("PyPI", "django")``. Names may contain slashes (Go, npm scopes)."""
    ecosystem, name = package.split("/", 1)
    return ecosystem, name


def fetch(client: httpx2.Client, package: str) -> list[FetchedAdvisory]:
    ecosystem, name = split_package(package)
    body: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    advisories: list[FetchedAdvisory] = []
    while True:
        data, _ = request_json(client, "POST", API, json=body)
        advisories.extend(parse(v, ecosystem, name) for v in data.get("vulns") or [])
        token = data.get("next_page_token")
        if not token:
            return advisories
        body["page_token"] = token


def _normalise(ecosystem: str, name: str) -> str:
    if ecosystem.lower() == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def parse(vuln: dict[str, Any], ecosystem: str, name: str) -> FetchedAdvisory:
    spec = AffectedSpec()
    wanted = _normalise(ecosystem, name)
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if (package.get("ecosystem") or "").lower() != ecosystem.lower():
            continue
        if _normalise(ecosystem, package.get("name") or "") != wanted:
            continue
        _add_affected(spec, affected)
    if not spec.intervals and not spec.unparsed:
        spec.unparsed.append("OSV lists no versions")  # an empty spec means "not affected"
    database = vuln.get("database_specific") or {}
    return FetchedAdvisory(
        source=Source.OSV,
        source_id=vuln["id"],
        aliases={vuln["id"], *(vuln.get("aliases") or [])},
        title=vuln.get("summary"),
        summary=vuln.get("details"),
        severity=parse_severity(database.get("severity")),
        url=f"https://osv.dev/vulnerability/{vuln['id']}",
        published=parse_time(vuln.get("published")),
        modified=parse_time(vuln.get("modified")),
        affected=spec,
    )


def _add_affected(spec: AffectedSpec, affected: dict[str, Any]) -> None:
    usable = [r for r in affected.get("ranges") or [] if r.get("type") in ("SEMVER", "ECOSYSTEM")]
    for range_ in usable:
        _add_events(spec, range_.get("events") or [])
    if not usable:
        versions = affected.get("versions") or []
        if versions:
            spec.intervals.extend(Interval((("==", v),)) for v in versions)
        elif affected.get("ranges"):
            spec.unparsed.append("only git commit ranges")


def _add_events(spec: AffectedSpec, events: list[dict[str, str]]) -> None:
    start: str | None = None
    open_ = False
    for event in events:
        if "introduced" in event:
            start, open_ = event["introduced"], True
        elif "fixed" in event or "last_affected" in event:
            op: Op = "<" if "fixed" in event else "<="
            bound = event.get("fixed") or event["last_affected"]
            spec.intervals.append(Interval((*_lower(start), (op, bound))))
            if "fixed" in event and bound not in spec.fixed:
                spec.fixed.append(bound)
            start, open_ = None, False
    if open_:
        spec.intervals.append(Interval(_lower(start)))


def _lower(start: str | None) -> tuple[tuple[Op, str], ...]:
    if start in (None, "", "0"):
        return ()
    return ((">=", start),)
