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


EDGE = "cpe:2.3:a:microsoft:edge_chromium"


def _vendor_cve(product: str, *versions: dict[str, str], **entry: str) -> dict[str, Any]:
    """CVE-2026-57990: NVD matches the product without a version, the vendor gives a range."""
    match = {"vulnerable": True, "criteria": f"{EDGE}:-:*:*:*:*:*:*:*"}
    data = {"vendor": "Microsoft", "product": product, "versions": list(versions), **entry}
    return _nvd_cve(
        configurations=[{"nodes": [{"cpeMatch": [match]}]}],
        affected=[{"source": "secure@microsoft.com", "affectedData": [data]}],
    )


def _range(version: str, **bound: str) -> dict[str, str]:
    return {"version": version, "versionType": "custom", "status": "affected", **bound}


EDGE_NAME = "Microsoft Edge (Chromium-based)"
EDGE_RANGE = _range("1.0.0.0", lessThan="150.0.4078.99")


def test_nvd_uses_the_vendors_range_when_its_match_has_no_version() -> None:
    parsed = nvd.parse(_vendor_cve(EDGE_NAME, EDGE_RANGE), EDGE)
    assert parsed is not None
    assert parsed.affected.fixed == ["150.0.4078.99"]
    assert evaluate(parsed.affected, "150.0.4078.98") == Verdict.YES
    assert evaluate(parsed.affected, "150.0.4078.99") == Verdict.NO
    assert evaluate(parsed.affected, "158.0.4370.61") == Verdict.NO

    inclusive = _vendor_cve(EDGE_NAME, _range("unspecified", lessThanOrEqual="150.0"))
    parsed = nvd.parse(inclusive, EDGE)
    assert parsed is not None
    assert evaluate(parsed.affected, "150.0") == Verdict.YES
    assert evaluate(parsed.affected, "151.0") == Verdict.NO


@pytest.mark.parametrize(
    "cve",
    [
        # Another product, even if its name contains ours.
        _vendor_cve("PDF extension for Microsoft Edge (Chromium-based)", EDGE_RANGE),
        _vendor_cve("Microsoft Edge (EdgeHTML-based)", EDGE_RANGE),
        # Nothing to compare with.
        _vendor_cve(EDGE_NAME),
        _vendor_cve(EDGE_NAME, _range("-")),
        _vendor_cve(EDGE_NAME, _range("1.0.0")),
        _vendor_cve(EDGE_NAME, _range("1.0.0", lessThan="publication")),
        _vendor_cve(EDGE_NAME, _range("1.0.0", lessThan="1.4.2 LTS")),
        _vendor_cve(EDGE_NAME, _range("1.0.0", lessThan="150.*")),
        _vendor_cve(EDGE_NAME, _range("1a2b", lessThan="3c4d", versionType="git")),
        # One readable range does not make up for an unreadable one.
        _vendor_cve(EDGE_NAME, EDGE_RANGE, _range("151.0")),
        # Everything that is not listed is affected.
        _vendor_cve(EDGE_NAME, EDGE_RANGE, defaultStatus="affected"),
    ],
)
def test_nvd_stays_unclear_without_a_usable_vendor_range(cve: dict[str, Any]) -> None:
    parsed = nvd.parse(cve, EDGE)
    assert parsed is not None
    assert evaluate(parsed.affected, "158.0.4370.61") == Verdict.UNCLEAR


def test_nvd_prefers_its_own_versions_over_the_vendors() -> None:
    cve = _nvd_cve(
        affected=[
            {
                "affectedData": [
                    {"vendor": "acme", "product": "widget", "versions": [_range("0", lessThan="9")]}
                ]
            }
        ]
    )
    parsed = nvd.parse(cve, "cpe:2.3:a:acme:widget")
    assert parsed is not None
    assert evaluate(parsed.affected, "2.4.1") == Verdict.NO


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


def _go_advisory(*entries: tuple[str, str, str | None]) -> dict[str, Any]:
    item = ghsa("GHSA-aaaa-bbbb-cccc", "")
    item["vulnerabilities"] = [
        {
            "package": {"ecosystem": "go", "name": name},
            "vulnerable_version_range": vulnerable,
            "patched_versions": patched,
        }
        for name, vulnerable, patched in entries
    ]
    return item


PORTAINER = "github.com/portainer/portainer"


@pytest.mark.parametrize(
    ("entries", "version", "expected"),
    [
        # Portainer never adds the /vN suffix, so the range itself says which majors it means.
        (
            [(">= 2.20.0, < 2.45.5", "2.45.5"), (">= 3.0.0, < 3.2.0", "3.2.0")],
            "2.39.5",
            Verdict.YES,
        ),
        (
            [(">= 2.20.0, < 2.45.5", "2.45.5"), (">= 3.0.0, < 3.2.0", "3.2.0")],
            "2.45.5",
            Verdict.NO,
        ),
        (
            [(">= 2.20.0, < 2.45.5", "2.45.5"), (">= 3.0.0, < 3.2.0", "3.2.0")],
            "3.1.0",
            Verdict.YES,
        ),
        # Only an upper bound, which also covers the older majors.
        ([("< 2.39.9", "2.39.9")], "2.39.5", Verdict.YES),
        ([("< 2.39.9", "2.39.9")], "2.39.9", Verdict.NO),
        ([("< 2.39.9", None)], "1.24.0", Verdict.YES),
        # Only the patched version names the major.
        ([(">= 1.22.0", "2.39.9")], "2.39.5", Verdict.YES),
        ([("through current master", "2.39.9")], "2.39.5", Verdict.YES),
        ([("through current master", "2.39.9")], "2.39.9", Verdict.NO),
        # Another entry of the same path names the major.
        ([(">= 1.22.0", None), (">= 2.40.0, < 2.45.5", "2.45.5")], "2.39.5", Verdict.YES),
        # Nothing names a major above 1.
        ([("<= 1.24.1", None)], "2.39.5", Verdict.NO),
        ([(">= 1.20.0", None)], "2.39.5", Verdict.NO),
        ([("<= 1.24.1", "2.0.0")], "2.39.5", Verdict.NO),
    ],
)
def test_github_go_module_without_suffix_may_name_later_majors(
    entries: list[tuple[str, str | None]], version: str, expected: Verdict
) -> None:
    item = _go_advisory(*((PORTAINER, *entry) for entry in entries))
    assert evaluate(github.parse(item, "portainer/portainer").affected, version) == expected


def test_github_go_module_suffix_still_limits_the_major() -> None:
    """A range for ``/v3`` stays on 3.x, even where the unsuffixed entry names 2.x."""
    path = "github.com/acme/widget"
    item = _go_advisory((path, ">= 2.0.0, < 2.5.0", "2.5.0"), (f"{path}/v3", "< 3.2.0", "3.2.0"))
    spec = github.parse(item, "acme/widget").affected
    assert evaluate(spec, "2.4.0") == Verdict.YES
    assert evaluate(spec, "2.6.0") == Verdict.NO
    assert evaluate(spec, "3.1.0") == Verdict.YES
    assert evaluate(spec, "1.9.0") == Verdict.NO


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2.39.5", Verdict.YES),
        ("2.45.1", Verdict.YES),
        ("2.45.2", Verdict.NO),
        ("2.45.5", Verdict.NO),
        ("2.38.0", Verdict.NO),
    ],
)
def test_github_open_range_ends_at_the_packages_highest_fix(
    version: str, expected: Verdict
) -> None:
    """GHSA-jmr9-98g4-2phv: one entry has no fix, the next entry of the package lists it."""
    item = _go_advisory(
        (PORTAINER, ">= 2.40.0, < 2.45.2", "2.45.2"), (PORTAINER, ">= 2.39.0", None)
    )
    assert evaluate(github.parse(item).affected, version) == expected


def test_github_open_range_ignores_fixes_that_say_nothing_about_it() -> None:
    # Another package has its own version numbers.
    item = _go_advisory(("acme/widget", ">= 1.0.0", None), ("acme/widget-cli", "< 1.2.0", "1.2.0"))
    assert evaluate(github.parse(item).affected, "1.5.0") == Verdict.YES
    # The fix is for an older line than the open range.
    item = _go_advisory((PORTAINER, ">= 3.0.0", None), (PORTAINER, "< 2.45.5", "2.45.5"))
    assert evaluate(github.parse(item).affected, "3.1.0") == Verdict.YES
    # A line in between may still be unfixed: only the highest fix ends the range.
    item = _go_advisory(
        (PORTAINER, ">= 2.30.0", None),
        (PORTAINER, ">= 2.39.0, < 2.39.9", "2.39.9"),
        (PORTAINER, ">= 2.45.0, < 2.45.5", "2.45.5"),
    )
    assert evaluate(github.parse(item).affected, "2.41.0") == Verdict.YES


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("23.0.10", Verdict.YES),
        ("23.0.11", Verdict.NO),
        ("24.0.9", Verdict.YES),  # no entry of its own, so not known to be fixed
        ("25.0.4", Verdict.YES),
        ("25.0.5", Verdict.NO),
        ("25.0.9", Verdict.NO),
        ("26.0.0-rc2", Verdict.YES),
        ("26.0.0", Verdict.NO),
        ("20.10.27", Verdict.YES),
    ],
)
def test_github_upper_bounds_in_separate_entries(version: str, expected: Verdict) -> None:
    """GHSA-mq39-4gv4-mvpx: ``< 26.0.0-rc3`` doesn't undo the fix in 25.0.5."""
    name = "github.com/docker/docker"
    item = _go_advisory(
        (name, "< 26.0.0-rc3", "26.0.0-rc3"),
        (name, "< 25.0.5", "25.0.5"),
        (name, "< 23.0.11", "23.0.11"),
    )
    assert evaluate(github.parse(item).affected, version) == expected


def test_github_upper_bounds_on_the_same_release_line() -> None:
    item = _go_advisory((PORTAINER, "< 2.45.2", "2.45.2"), (PORTAINER, "<= 2.45.4", "2.45.5"))
    spec = github.parse(item).affected
    assert evaluate(spec, "2.45.4") == Verdict.YES
    assert evaluate(spec, "2.45.5") == Verdict.NO


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("4.2", Verdict.YES),  # typed as "< 4.2", but the fix is 4.3
        ("4.3", Verdict.NO),
        ("3.9.6", Verdict.YES),  # no fix listed for 3.9, so 3.9.6 may not have one
        ("5.4", Verdict.NO),
    ],
)
def test_github_upper_bounds_end_at_a_known_fix_only(version: str, expected: Verdict) -> None:
    """GHSA-cmxp-jcw7-jjjv: ``< 2023.4.2`` with 2023.4.3 as its fix, next to a later line."""
    item = _go_advisory(
        ("acme/widget", "< 2023.5.4", "2023.5.4"),
        ("acme/widget", "< 2023.4.2", "2023.4.3"),
        ("acme/widget", "<= 2023.3.9.5", None),
    )
    assert evaluate(github.parse(item).affected, f"2023.{version}") == expected


def test_github_upper_bounds_of_different_packages_stay_separate() -> None:
    item = _go_advisory(
        ("acme/widget", "< 2.0.0", "2.0.0"), ("acme/widget-cli", "< 1.2.0", "1.2.0")
    )
    assert evaluate(github.parse(item).affected, "1.2.5") == Verdict.YES


def test_github_advisory_keeps_only_the_repositorys_own_packages() -> None:
    """runc's advisory also lists go-selinux, whose ``<= 1.12.0`` would match runc 1.3.4."""
    from duckcve.sources import github

    item = {
        "ghsa_id": "GHSA-cgrx-mc8f-2prm",
        "severity": "high",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "go", "name": "github.com/opencontainers/runc"},
                "vulnerable_version_range": "<=1.2.7, <=1.3.2, <=1.4.0-rc.2",
                "patched_versions": "1.2.8, 1.3.3, 1.4.0-rc.3",
            },
            {
                "package": {"ecosystem": "go", "name": "github.com/opencontainers/selinux"},
                "vulnerable_version_range": "<=1.12.0",
                "patched_versions": "1.13.0",
            },
        ],
    }
    from duckcve.versions import Verdict, evaluate

    assert evaluate(github.parse(item, "opencontainers/runc").affected, "1.3.4") == Verdict.NO
    docker = {
        "ghsa_id": "GHSA-x86f-5xw2-fm2r",
        "severity": "high",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "go", "name": "github.com/moby/moby/v2/daemon"},
                "vulnerable_version_range": "< v2.0.0-beta.14",
                "patched_versions": "v2.0.0-beta.14",
            },
            {
                "package": {"ecosystem": "", "name": "Docker Engine"},
                "vulnerable_version_range": "< 29.5.1",
                "patched_versions": "29.5.1",
            },
        ],
    }
    assert evaluate(github.parse(docker, "moby/moby").affected, "29.1.3") == Verdict.YES


def test_nvd_skips_cves_where_the_product_is_only_the_platform() -> None:
    """The CPE search returns e.g. an OCaml binding CVE that lists PostgreSQL as "running on"."""
    from duckcve.sources import nvd

    cve = {
        "id": "CVE-2009-2943",
        "descriptions": [{"lang": "en", "value": "postgresql-ocaml bindings ..."}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:ocaml:postgresql-ocaml:1.5.4:*:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
                            },
                        ]
                    }
                ]
            }
        ],
    }
    assert nvd.parse(cve, "cpe:2.3:a:postgresql:postgresql") is None
    debian = {
        "id": "CVE-2017-8806",
        "descriptions": [],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:postgresql:postgresql:-:*:*:*:*:*:*:*",
                            },
                        ]
                    }
                ]
            }
        ],
    }
    parsed = nvd.parse(debian, "cpe:2.3:a:postgresql:postgresql")
    assert parsed is not None
    assert parsed.affected.unparsed  # "-": no version to compare, so unclear rather than "yes"


def test_github_rate_limit_explains_the_token() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1796932920"}
        )

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    with pytest.raises(SourceError, match=r"rate limit reached, resets at \d\d:\d\d UTC; set DUCK"):
        request_json(client, "GET", "https://api.github.com/repos/a/b/security-advisories")


def test_advisories_without_any_version_data_are_unclear() -> None:
    """An empty version list must not be read as "nothing is affected"."""
    item = ghsa("GHSA-aaaa-bbbb-dddd", "< 1.0")
    item["vulnerabilities"] = []
    assert evaluate(github.parse(item).affected, "1.0") == Verdict.UNCLEAR
    not_affected = github.parse(ghsa("GHSA-aaaa-bbbb-eeee", "N/A"))
    assert evaluate(not_affected.affected, "1.0") == Verdict.NO

    package = {"ecosystem": "PyPI", "name": "x"}
    vuln = {"id": "PYSEC-1", "affected": [{"package": package}]}
    assert evaluate(osv.parse(vuln, "PyPI", "x").affected, "1.0") == Verdict.UNCLEAR

    keyword = nvd.parse(_nvd_cve(), None)
    assert keyword is not None
    assert evaluate(keyword.affected, "1.0") == Verdict.UNCLEAR
