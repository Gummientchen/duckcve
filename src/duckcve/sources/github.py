"""GitHub repository security advisories (published by the maintainers)."""

import re
from typing import Any

import httpx2

from duckcve.models import Source
from duckcve.sources import FetchedAdvisory, parse_severity, parse_time, request_json
from duckcve.versions import Op, named_majors, spec_from_ranges

API = "https://api.github.com"
_NEXT_LINK = re.compile(r'<([^>]+)>;\s*rel="next"')


def fetch(client: httpx2.Client, repo: str, token: str | None = None) -> list[FetchedAdvisory]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url: str | None = f"{API}/repos/{repo}/security-advisories"
    params: dict[str, Any] | None = {"per_page": 100, "state": "published"}
    advisories: list[FetchedAdvisory] = []
    while url:
        data, response = request_json(client, "GET", url, params=params, headers=headers)
        advisories.extend(parse(item, repo) for item in data if _is_live(item))
        match = _NEXT_LINK.search(response.headers.get("link", ""))
        url, params = (match.group(1), None) if match else (None, None)
    return advisories


def _is_live(item: dict[str, Any]) -> bool:
    return item.get("state", "published") == "published" and not item.get("withdrawn_at")


def parse(item: dict[str, Any], repo: str | None = None) -> FetchedAdvisory:
    aliases = {item["ghsa_id"]}
    if item.get("cve_id"):
        aliases.add(item["cve_id"])
    for identifier in item.get("identifiers") or []:
        if identifier.get("value"):
            aliases.add(identifier["value"])
    scores = [
        (item.get("cvss_severities") or {}).get(version, {}).get("score")
        for version in ("cvss_v4", "cvss_v3")
    ]
    scores.append((item.get("cvss") or {}).get("score"))
    valid = [float(s) for s in scores if s]
    vulns = _own_packages(item.get("vulnerabilities") or [], repo)
    affected = spec_from_ranges(
        [(v.get("vulnerable_version_range"), v.get("patched_versions")) for v in vulns],
        [_go_major(v, vulns) for v in vulns],
        [_package_key(v) for v in vulns],
    )
    if not vulns:
        # An empty spec means "not affected", which is only right for a range such as "N/A".
        affected.unparsed.append("GitHub lists no affected versions")
    return FetchedAdvisory(
        source=Source.GITHUB,
        source_id=item["ghsa_id"],
        aliases=aliases,
        title=item.get("summary"),
        summary=item.get("description"),
        severity=parse_severity(item.get("severity")),
        score=max(valid) if valid else None,
        url=item.get("html_url"),
        published=parse_time(item.get("published_at")),
        modified=parse_time(item.get("updated_at")),
        affected=affected,
    )


def _own_packages(vulns: list[dict[str, Any]], repo: str | None) -> list[dict[str, Any]]:
    """Drop entries for other packages that an advisory also lists.

    runc's advisories sometimes list ``github.com/opencontainers/selinux`` next to runc itself,
    with its own (much higher) version numbers. Kept: packages named after the repository, and
    product entries without an ecosystem (moby lists one called "Docker Engine").
    """
    if not repo or len(vulns) < 2:
        return vulns
    name = repo.split("/")[-1].lower()

    def own(vuln: dict[str, Any]) -> bool:
        package = vuln.get("package") or {}
        return name in (package.get("name") or "").lower() or not package.get("ecosystem")

    kept = [v for v in vulns if own(v)]
    return kept or vulns


_GO_MAJOR_SUFFIX = re.compile(r"/v(\d+)(?:/|$)")


def _package_key(vuln: dict[str, Any]) -> str | None:
    package = vuln.get("package") or {}
    name = (package.get("name") or "").lower()
    return f"{(package.get('ecosystem') or '').lower()}:{name}" if name else None


def _go_major(vuln: dict[str, Any], vulns: list[dict[str, Any]]) -> tuple[tuple[Op, str], ...]:
    """Go modules carry their major version in the path (``.../traefik/v3``).

    Advisories list one range per module, often with only an upper bound (``<= v3.1.2``), which
    without this would also match every older major line.

    A path without a suffix means 0.x or 1.x, but only for projects that follow the convention.
    Portainer and Moby publish 2.x and 20.x under their plain path: if any of the path's entries
    names a later major, the advisory's ranges are taken at their word.
    """
    package = vuln.get("package") or {}
    if (package.get("ecosystem") or "").lower() != "go" or not package.get("name"):
        return ()
    match = _GO_MAJOR_SUFFIX.search(package["name"])
    if match and int(match.group(1)) >= 2:
        return (("major", match.group(1)),)
    for entry in vulns:
        if _package_key(entry) == _package_key(vuln):
            named = named_majors(
                entry.get("vulnerable_version_range"), entry.get("patched_versions")
            )
            if any(major >= 2 for major in named):
                return ()
    return (("major", "0-1"),)
