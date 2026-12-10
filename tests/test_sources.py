from typing import Any

import httpx2
import pytest

from duckcve import sources
from duckcve.models import Severity, Source
from duckcve.sources import SourceError, github, nvd, osv, request_json
from duckcve.versions import Verdict, evaluate
from tests.fakes import ghsa


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waits: list[float] = []
    monkeypatch.setattr(sources, "sleep", waits.append)
    return waits


def test_github_parse() -> None:
    item = ghsa("GHSA-aaaa-bbbb-cccc", ">= 1.0, < 1.4.2", "1.4.2", cve_id="CVE-2026-1000")
    item["cvss_severities"]["cvss_v4"]["score"] = 8.1
    parsed = github.parse(item)
    assert parsed.source is Source.GITHUB
    assert parsed.aliases == {"GHSA-aaaa-bbbb-cccc", "CVE-2026-1000"}
    assert parsed.severity is Severity.HIGH
    assert parsed.score == 8.1
    assert parsed.affected.fixed == ["1.4.2"]
    assert evaluate(parsed.affected, "1.4.1") == Verdict.YES
    assert evaluate(parsed.affected, "1.4.2") == Verdict.NO


def test_github_follows_pagination_and_skips_withdrawn() -> None:
    first = [ghsa("GHSA-1111-1111-1111", "< 2.0")]
    withdrawn = ghsa("GHSA-3333-3333-3333", "< 2.0")
    withdrawn["withdrawn_at"] = "2026-01-01T00:00:00Z"
    second = [ghsa("GHSA-2222-2222-2222", "< 3.0"), withdrawn]

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.params.get("page") == "2":
            return httpx2.Response(200, json=second)
        next_url = "https://api.github.com/repos/o/r/security-advisories?page=2"
        return httpx2.Response(200, json=first, headers={"Link": f'<{next_url}>; rel="next"'})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    found = github.fetch(client, "o/r", token="secret")
    assert [a.source_id for a in found] == ["GHSA-1111-1111-1111", "GHSA-2222-2222-2222"]


def _osv_vuln(**overrides: Any) -> dict[str, Any]:
    vuln: dict[str, Any] = {
        "id": "GHSA-dddd-eeee-ffff",
        "aliases": ["CVE-2026-2000"],
        "summary": "SQL injection",
        "details": "Long text.",
        "published": "2026-10-01T00:00:00Z",
        "modified": "2026-10-02T00:00:00Z",
        "database_specific": {"severity": "MODERATE"},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Django"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "4.2.20"},
                            {"introduced": "5.0"},
                            {"fixed": "5.2.5"},
                        ],
                    },
                    {"type": "GIT", "events": [{"introduced": "abc123"}]},
                ],
            },
            {
                "package": {"ecosystem": "npm", "name": "django"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
            },
        ],
    }
    vuln.update(overrides)
    return vuln


def test_osv_parse_events_and_package_filter() -> None:
    parsed = osv.parse(_osv_vuln(), "PyPI", "django")
    assert parsed.aliases == {"GHSA-dddd-eeee-ffff", "CVE-2026-2000"}
    assert parsed.severity is Severity.MEDIUM
    assert parsed.affected.fixed == ["4.2.20", "5.2.5"]
    assert evaluate(parsed.affected, "5.2.4") == Verdict.YES
    assert evaluate(parsed.affected, "4.2.25") == Verdict.NO
    assert evaluate(parsed.affected, "5.2.5") == Verdict.NO
    assert evaluate(parsed.affected, "3.0") == Verdict.YES


def test_osv_last_affected_and_open_ranges() -> None:
    vuln = _osv_vuln(
        affected=[
            {
                "package": {"ecosystem": "PyPI", "name": "django"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0"}, {"last_affected": "1.5"}],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "3.0"}]},
                ],
            }
        ]
    )
    spec = osv.parse(vuln, "PyPI", "django").affected
    assert evaluate(spec, "1.5") == Verdict.YES
    assert evaluate(spec, "2.0") == Verdict.NO
    assert evaluate(spec, "9.9") == Verdict.YES


def test_osv_only_git_ranges_is_unclear() -> None:
    vuln = _osv_vuln(
        affected=[
            {
                "package": {"ecosystem": "PyPI", "name": "django"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}],
            }
        ]
    )
    assert evaluate(osv.parse(vuln, "PyPI", "django").affected, "1.0") == Verdict.UNCLEAR


def _nvd_cve(**overrides: Any) -> dict[str, Any]:
    cve: dict[str, Any] = {
        "id": "CVE-2026-3000",
        "vulnStatus": "Analyzed",
        "published": "2026-06-02T15:15:00.123",
        "lastModified": "2026-06-10T00:00:00.000",
        "descriptions": [{"lang": "es", "value": "No"}, {"lang": "en", "value": "Overflow."}],
        "metrics": {
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
                {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            ]
        },
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "2.0",
                                "versionEndExcluding": "2.4.1",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:acme:widget:1.9:*:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:acme:other:*:*:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                            },
                        ]
                    }
                ]
            }
        ],
    }
    cve.update(overrides)
    return cve


def test_nvd_parse_ranges_and_metrics() -> None:
    parsed = nvd.parse(_nvd_cve(), "cpe:2.3:a:acme:widget")
    assert parsed is not None
    assert parsed.summary == "Overflow."
    assert (parsed.severity, parsed.score) == (Severity.CRITICAL, 9.8)
    assert parsed.published is not None
    assert parsed.published.tzinfo is not None
    assert parsed.affected.fixed == ["2.4.1"]
    assert evaluate(parsed.affected, "2.4.0") == Verdict.YES
    assert evaluate(parsed.affected, "2.4.1") == Verdict.NO
    assert evaluate(parsed.affected, "1.9") == Verdict.YES
    assert evaluate(parsed.affected, "1.8") == Verdict.NO


def test_nvd_skips_rejected() -> None:
    assert nvd.parse(_nvd_cve(vulnStatus="Rejected"), "cpe:2.3:a:acme:widget") is None


def test_nvd_spaces_requests_and_pages(no_sleep: list[float]) -> None:
    pages = {0: ["CVE-1", "CVE-2"], 2: ["CVE-3"]}

    def handler(request: httpx2.Request) -> httpx2.Response:
        start = int(request.url.params["startIndex"])
        items = [{"cve": _nvd_cve(id=i)} for i in pages[start]]
        return httpx2.Response(
            200, json={"resultsPerPage": 2, "totalResults": 3, "vulnerabilities": items}
        )

    client = nvd.NvdClient(httpx2.Client(transport=httpx2.MockTransport(handler)))
    found = client.by_cpe("cpe:2.3:a:acme:widget")
    assert [a.source_id for a in found] == ["CVE-1", "CVE-2", "CVE-3"]
    assert no_sleep == [6.5]


def test_request_json_retries_then_fails(no_sleep: list[float]) -> None:
    calls = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return httpx2.Response(429, headers={"Retry-After": "2"})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    with pytest.raises(SourceError, match="HTTP 429"):
        request_json(client, "GET", "https://example.test/x")
    assert len(calls) == 4
    assert no_sleep == [2.0, 2.0, 2.0]


def test_request_json_recovers_after_server_error() -> None:
    responses = [httpx2.Response(503), httpx2.Response(200, json={"ok": True})]
    client = httpx2.Client(transport=httpx2.MockTransport(lambda r: responses.pop(0)))
    data, _ = request_json(client, "GET", "https://example.test/x")
    assert data == {"ok": True}


def test_github_go_module_ranges_are_limited_to_their_major() -> None:
    item = ghsa("GHSA-62c8-mh53-4cqv", "<= v1.7.34")
    item["vulnerabilities"] = [
        {
            "package": {"ecosystem": "go", "name": "github.com/traefik/traefik"},
            "vulnerable_version_range": "<= v1.7.34",
            "patched_versions": None,
        },
        {
            "package": {"ecosystem": "go", "name": "github.com/traefik/traefik/v2"},
            "vulnerable_version_range": "<= v2.11.8",
            "patched_versions": "v2.11.9",
        },
        {
            "package": {"ecosystem": "go", "name": "github.com/traefik/traefik/v3"},
            "vulnerable_version_range": "<= v3.1.2",
            "patched_versions": "v3.1.3",
        },
    ]
    spec = github.parse(item).affected
    assert evaluate(spec, "2.11.60") == Verdict.NO
    assert evaluate(spec, "3.1.0") == Verdict.YES
