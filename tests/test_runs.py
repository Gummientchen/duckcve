from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from duckcve import sources
from duckcve.models import AdvisoryRecord, Finding
from tests.fakes import FakeApis, ghsa


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "sleep", lambda _seconds: None)


@pytest.fixture
def apis() -> FakeApis:
    return FakeApis()


@pytest.fixture
def api(make_client: Callable[..., TestClient], apis: FakeApis) -> TestClient:
    client = make_client()
    client.app.state.http_client_factory = apis.client  # type: ignore[attr-defined]
    return client


def run(api: TestClient, **body: Any) -> dict[str, Any]:
    response = api.post("/api/v1/runs", json=body or None)
    assert response.status_code == 202, response.text
    api.app.state.last_run_thread.join(timeout=30)  # type: ignore[attr-defined]
    result: dict[str, Any] = api.get(f"/api/v1/runs/{response.json()['id']}").json()
    return result


def setup_app(api: TestClient, version: str = "1.4.0", **sources_: Any) -> tuple[int, int]:
    product = api.post(
        "/api/v1/products",
        json={"name": "Widget", "github_repo": "acme/widget", **sources_},
    ).json()
    inst = api.post(
        "/api/v1/installations",
        json={
            "product_id": product["id"],
            "label": "widget",
            "version": version,
            "tags": ["exposure:public"],
        },
    ).json()
    return product["id"], inst["id"]


def findings(api: TestClient, **params: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = api.get("/api/v1/findings", params=params).json()
    return result


def test_first_run_is_baseline_later_ones_are_not(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    setup_app(api)
    result = run(api)
    assert result["status"] == "ok", result
    first = findings(api)
    assert [(f["advisory"]["key"], f["affected"], f["baseline"]) for f in first] == [
        ("GHSA-0001-0001-0001", "yes", True)
    ]
    assert first[0]["fixed_versions"] == ["1.5.0"]
    assert first[0]["impact"][0]["tags"] == ["exposure:public"]

    apis.github["acme/widget"].append(ghsa("GHSA-0002-0002-0002", "<= 1.4.0", "1.4.1"))
    run(api)
    new = [f for f in findings(api) if f["advisory"]["key"] == "GHSA-0002-0002-0002"]
    assert [f["baseline"] for f in new] == [False]


def test_not_affected_versions_create_no_finding(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.0.0", "1.0.0")]
    setup_app(api)
    run(api)
    assert findings(api, state="all") == []
    assert len(api.get("/api/v1/advisories").json()) == 1


def test_update_resolves_and_downgrade_reopens(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    _, inst_id = setup_app(api)
    run(api)

    api.patch(f"/api/v1/installations/{inst_id}", json={"version": "1.5.0"})
    assert findings(api) == []
    resolved = findings(api, state="resolved")
    assert [(f["affected"], f["state_changed_by"]) for f in resolved] == [("no", "api:anonymous")]

    api.patch(f"/api/v1/installations/{inst_id}", json={"version": "1.4.9"})
    reopened = findings(api)
    assert [(f["state"], f["baseline"]) for f in reopened] == [("new", False)]


def test_sources_merge_into_one_advisory(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [
        ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0", cve_id=None, score=7.5)
    ]
    apis.osv[("PyPI", "widget")] = [
        {
            "id": "PYSEC-2026-1",
            "aliases": ["GHSA-0001-0001-0001", "CVE-2026-1111"],
            "summary": "From OSV",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "widget"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}
                    ],
                }
            ],
        }
    ]
    apis.kev = [{"cveID": "CVE-2026-1111", "knownRansomwareCampaignUse": "Known"}]
    apis.epss = {"CVE-2026-1111": 0.42}
    setup_app(api, osv_package="PyPI/widget")
    result = run(api)
    assert result["status"] == "ok", result

    advisories = api.get("/api/v1/advisories").json()
    assert len(advisories) == 1
    advisory = advisories[0]
    assert advisory["key"] == "CVE-2026-1111"  # CVE id preferred once known
    assert advisory["aliases"] == ["CVE-2026-1111", "GHSA-0001-0001-0001", "PYSEC-2026-1"]
    assert advisory["title"] == "Problem GHSA-0001-0001-0001"  # GitHub text preferred
    assert (advisory["kev"], advisory["known_ransomware"], advisory["epss"]) == (True, True, 0.42)

    detail = api.get("/api/v1/advisories/PYSEC-2026-1").json()
    assert sorted(r["source"] for r in detail["records"]) == ["github", "osv"]
    assert len(findings(api)) == 1


def test_next_run_corrects_a_stored_range(api: TestClient, apis: FakeApis) -> None:
    """Records hold the parsed range. A run rewrites it even if GitHub's advisory is unchanged."""
    item = ghsa("GHSA-0001-0001-0001", ">= 2.20.0, < 2.45.5", "2.45.5")
    item["vulnerabilities"][0]["package"] = {"ecosystem": "go", "name": "github.com/acme/widget"}
    apis.github["acme/widget"] = [item]
    setup_app(api, version="2.39.5")
    run(api)
    with api.app.state.sessionmaker() as session:  # type: ignore[attr-defined]
        # As stored by duckCVE 0.2.0 and older.
        record = session.scalars(select(AdvisoryRecord)).one()
        record.affected = {
            "intervals": [[[">=", "2.20.0"], ["<", "2.45.5"], ["major", "0-1"]]],
            "fixed": ["2.45.5"],
            "unparsed": [],
        }
        session.execute(delete(Finding))
        session.commit()

    run(api)
    assert [(f["affected"], f["state"]) for f in findings(api)] == [("yes", "new")]


def test_failed_source_gives_partial_run(api: TestClient, apis: FakeApis) -> None:
    apis.fail = {"api.osv.dev"}
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    setup_app(api, osv_package="PyPI/widget")
    result = run(api)
    assert result["status"] == "partial"
    failed = [r for r in result["results"] if not r["ok"]]
    assert len(failed) == 1
    assert "osv" in failed[0]["step"]
    assert len(findings(api)) == 1


def test_withdrawn_advisory_resolves_finding(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    setup_app(api)
    run(api)
    apis.github["acme/widget"] = []
    run(api)
    assert findings(api) == []
    assert [f["state"] for f in findings(api, state="all")] == ["resolved"]


def test_acknowledge_and_not_affected(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    _, inst_id = setup_app(api)
    run(api)
    finding_id = findings(api)[0]["id"]
    assert (
        api.patch(f"/api/v1/findings/{finding_id}", json={"state": "resolved"}).status_code == 422
    )
    ack = api.patch(f"/api/v1/findings/{finding_id}", json={"state": "acknowledged"}).json()
    assert ack["state"] == "acknowledged"
    api.patch(f"/api/v1/findings/{finding_id}", json={"state": "not_affected"})
    run(api)
    assert findings(api) == []  # stays not_affected while the version is unchanged
    api.patch(f"/api/v1/installations/{inst_id}", json={"version": "1.4.1"})
    assert [f["state"] for f in findings(api)] == ["new"]  # a new version is re-checked


def test_installation_without_version_gets_no_findings(api: TestClient, apis: FakeApis) -> None:
    apis.github["acme/widget"] = [ghsa("GHSA-0001-0001-0001", "< 1.5.0", "1.5.0")]
    product = api.post(
        "/api/v1/products", json={"name": "Widget", "github_repo": "acme/widget"}
    ).json()
    inst = api.post(
        "/api/v1/installations", json={"product_id": product["id"], "label": "w"}
    ).json()
    run(api)
    assert findings(api) == []
    api.patch(f"/api/v1/installations/{inst['id']}", json={"version": "1.0"})
    assert [f["baseline"] for f in findings(api)] == [True]  # first version: baseline


def test_run_only_selected_products(api: TestClient, apis: FakeApis) -> None:
    product_id, _ = setup_app(api)
    api.post("/api/v1/products", json={"name": "Other", "github_repo": "acme/other"})
    result = run(api, product_ids=[product_id])
    steps = [r["step"] for r in result["results"]]
    assert steps == ["Widget: github (acme/widget)", "kev", "epss", "alerts"]


def test_github_token_is_sent(make_client: Callable[..., TestClient], apis: FakeApis) -> None:
    client = make_client(github_token="ghp_test")
    client.app.state.http_client_factory = apis.client  # type: ignore[attr-defined]
    setup_app(client)
    run(client)
    github_requests = [r for r in apis.requests if r.url.host == "api.github.com"]
    assert github_requests[0].headers["authorization"] == "Bearer ghp_test"
