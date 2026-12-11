from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from duckcve import notify, sources
from tests.fakes import FakeApis, ghsa

DISCORD = "discord://123456789/abcdefghijklmnopqrstuvwxyz"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "sleep", lambda _seconds: None)


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Captures messages instead of sending them."""
    messages: list[dict[str, str]] = []

    def fake(url: str, title: str, body: str) -> str | None:
        if "fail" in url:
            return "service unavailable"
        messages.append({"url": url, "title": title, "body": body})
        return None

    monkeypatch.setattr(notify, "deliver", fake)
    return messages


@pytest.fixture
def apis() -> FakeApis:
    return FakeApis()


@pytest.fixture
def api(make_client: Callable[..., TestClient], apis: FakeApis) -> TestClient:
    client = make_client(base_url="https://duckcve.example.org")
    client.app.state.http_client_factory = apis.client  # type: ignore[attr-defined]
    return client


def run(api: TestClient) -> dict[str, Any]:
    response = api.post("/api/v1/runs")
    api.app.state.last_run_thread.join(timeout=30)  # type: ignore[attr-defined]
    result: dict[str, Any] = api.get(f"/api/v1/runs/{response.json()['id']}").json()
    return result


def stack(api: TestClient) -> None:
    """paperless (public) uses django; django is the product with advisories."""
    django = api.post(
        "/api/v1/products", json={"name": "Django", "github_repo": "django/django"}
    ).json()
    paperless = api.post(
        "/api/v1/products", json={"name": "paperless-ngx", "github_repo": "p/paperless"}
    ).json()
    dj = api.post(
        "/api/v1/installations",
        json={"product_id": django["id"], "label": "django", "version": "5.2.4"},
    ).json()
    api.post(
        "/api/v1/installations",
        json={
            "product_id": paperless["id"],
            "label": "paperless",
            "version": "3.5.1",
            "uses": [dj["id"]],
            "tags": ["exposure:public"],
        },
    )


def target(api: TestClient, **fields: Any) -> dict[str, Any]:
    response = api.post(
        "/api/v1/notification-targets", json={"name": "discord", "apprise_url": DISCORD, **fields}
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def baseline_then(apis: FakeApis, api: TestClient, *advisories: dict[str, Any]) -> None:
    """First run records the baseline; the advisories appear in the second run."""
    run(api)
    apis.github["django/django"] = list(advisories)
    run(api)


def test_target_url_is_masked_and_validated(api: TestClient, sent: list[dict[str, str]]) -> None:
    created = target(api)
    assert "abcdefghijklmnopqrstuvwxyz" not in created["url"]
    assert created["url"].startswith("discord://")
    bad = api.post("/api/v1/notification-targets", json={"name": "x", "apprise_url": "nope://"})
    assert bad.status_code == 422
    listed = api.get("/api/v1/notification-targets").json()
    assert "abcdefghijklmnopqrstuvwxyz" not in str(listed)


def test_test_message(api: TestClient, sent: list[dict[str, str]]) -> None:
    created = target(api)
    result = api.post(f"/api/v1/notification-targets/{created['id']}/test").json()
    assert result == {"ok": True, "error": None}
    assert sent[0]["title"] == "duckCVE test message"


def test_critical_alert_has_chain_tags_and_fix(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api)
    baseline_then(
        apis,
        api,
        ghsa("GHSA-0001-0001-0001", "< 5.2.17", "5.2.17", severity="critical", score=9.8),
    )
    assert len(sent) == 1
    message = sent[0]
    assert message["title"] == "Critical: GHSA-0001-0001-0001 in paperless"
    assert "paperless 3.5.1 ← django 5.2.4" in message["body"]
    assert "update django 5.2.4 → 5.2.17" in message["body"]
    assert "exposure:public" in message["body"]
    assert "https://duckcve.example.org/findings/" in message["body"]
    assert "/api/" not in message["body"]  # a link people can open, not the API

    run(api)  # not sent twice
    assert len(sent) == 1


def test_baseline_findings_are_not_alerted(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api)
    apis.github["django/django"] = [
        ghsa("GHSA-0001-0001-0001", "< 5.2.17", "5.2.17", severity="critical")
    ]
    run(api)
    assert sent == []
    assert api.post("/api/v1/digest").json() == {"delivered": 0}


def test_high_goes_to_digest_not_alert(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api)
    baseline_then(apis, api, ghsa("GHSA-0002-0002-0002", "< 5.2.17", "5.2.17", severity="high"))
    assert sent == []
    assert api.post("/api/v1/digest").json() == {"delivered": 1}
    assert sent[0]["title"] == "duckCVE digest: 1 new finding"
    assert "**paperless** (exposure:public)" in sent[0]["body"]
    assert "high 7.5" in sent[0]["body"]
    assert sent[0]["body"].endswith("All findings: https://duckcve.example.org/findings")
    assert api.post("/api/v1/digest").json() == {"delivered": 0}  # only once


def test_known_exploited_alerts_even_when_medium(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api, min_severity="critical")
    apis.kev = [{"cveID": "CVE-2026-7777", "knownRansomwareCampaignUse": "Known"}]
    baseline_then(
        apis,
        api,
        ghsa(
            "GHSA-0003-0003-0003", "< 5.2.17", "5.2.17", severity="medium", cve_id="CVE-2026-7777"
        ),
    )
    assert [m["title"] for m in sent] == ["Known exploited: CVE-2026-7777 in paperless"]
    assert "known exploited (ransomware)" in sent[0]["body"]


def test_low_severity_is_not_important(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api)
    baseline_then(apis, api, ghsa("GHSA-0004-0004-0004", "< 5.2.17", "5.2.17", severity="low"))
    api.post("/api/v1/digest")
    assert sent == []
    assert api.get("/api/v1/overview").json() == []
    assert len(api.get("/api/v1/findings").json()) == 1  # still a finding, just not important


def test_target_rules(api: TestClient, apis: FakeApis, sent: list[dict[str, str]]) -> None:
    stack(api)
    target(api, name="only-dmz", tags=["exposure:dmz"])
    target(api, name="kev-only", apprise_url=DISCORD + "x", kev_only=True)
    target(api, name="all", apprise_url=DISCORD + "y")
    baseline_then(apis, api, ghsa("GHSA-0005-0005-0005", "< 5.2.17", "5.2.17", severity="critical"))
    assert [m["url"] for m in sent] == [DISCORD + "y"]


def test_failed_delivery_is_retried(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    broken = target(api, apprise_url=DISCORD + "fail")
    baseline_then(apis, api, ghsa("GHSA-0006-0006-0006", "< 5.2.17", "5.2.17", severity="critical"))
    assert sent == []
    status = api.get(f"/api/v1/notification-targets/{broken['id']}").json()
    assert status["last_error"] == "service unavailable"

    api.patch(f"/api/v1/notification-targets/{broken['id']}", json={"apprise_url": DISCORD})
    run(api)
    assert len(sent) == 1


def test_overview_ranks_kev_and_public_first(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    apis.kev = [{"cveID": "CVE-2026-0002"}]
    apis.github["django/django"] = [
        ghsa(
            "GHSA-0007-0007-0007",
            "< 5.2.17",
            "5.2.17",
            severity="critical",
            score=9.9,
            cve_id="CVE-2026-0001",
        ),
        ghsa(
            "GHSA-0008-0008-0008",
            "< 5.2.17",
            "5.2.17",
            severity="high",
            score=7.0,
            cve_id="CVE-2026-0002",
        ),
    ]
    run(api)
    items = api.get("/api/v1/overview").json()
    assert [(i["advisory"]["key"], i["urgent"], i["public"]) for i in items] == [
        ("CVE-2026-0002", True, True),
        ("CVE-2026-0001", True, True),
    ]


def test_settings_validation_and_defaults(api: TestClient) -> None:
    current = api.get("/api/v1/settings").json()
    assert current["fetch_cron"] == "0 5 * * *"
    assert current["next_fetch"] is None  # scheduler off in tests
    bad = api.patch("/api/v1/settings", json={"fetch_cron": "every day"})
    assert bad.status_code == 422
    assert "fetch_cron" in bad.json()["detail"]
    assert api.patch("/api/v1/settings", json={"timezone": "Mars/Base"}).status_code == 422
    updated = api.patch(
        "/api/v1/settings", json={"fetch_cron": "30 4 * * 1-5", "timezone": "Europe/Zurich"}
    ).json()
    assert (updated["fetch_cron"], updated["timezone"]) == ("30 4 * * 1-5", "Europe/Zurich")
    assert api.get("/api/v1/settings").json()["timezone"] == "Europe/Zurich"


def test_scheduler_picks_up_new_cron(make_client: Callable[..., TestClient]) -> None:
    client = make_client(scheduler_enabled=True)
    before = client.get("/api/v1/settings").json()
    assert before["next_fetch"] is not None
    after = client.patch(
        "/api/v1/settings", json={"fetch_cron": "15 3 * * *", "timezone": "Europe/Zurich"}
    ).json()
    assert after["next_fetch"].endswith("03:15:00+01:00") or after["next_fetch"].endswith(
        "03:15:00+02:00"
    )


def test_real_apprise_delivery_to_local_endpoint() -> None:
    """Uses Apprise itself (no fake) against a local HTTP server."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            received.append(json.loads(self.rfile.read(length)))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        assert notify.apprise_deliver(f"json://127.0.0.1:{port}", "Title", "**Body**") is None
        assert received[0]["title"] == "Title"
        assert "Body" in received[0]["message"]
    finally:
        server.shutdown()
        server.server_close()
    error = notify.apprise_deliver(f"json://127.0.0.1:{port}", "Title", "Body")
    assert error is not None  # server is gone


def test_reopened_finding_is_sent_again(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    target(api)
    baseline_then(apis, api, ghsa("GHSA-0009-0009-0009", "< 5.2.17", "5.2.17", severity="high"))
    api.post("/api/v1/digest")
    assert len(sent) == 1
    django = api.get("/api/v1/installations", params={"label": "django"}).json()[0]
    api.patch(f"/api/v1/installations/{django['id']}", json={"version": "5.2.17"})  # resolved
    api.patch(f"/api/v1/installations/{django['id']}", json={"version": "5.2.4"})  # reopened
    api.post("/api/v1/digest")
    assert len(sent) == 2


def test_old_cves_without_version_data_are_not_important(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    """NVD lists some old CVEs for "Chrome" with no version: unclear forever, whatever runs."""
    cpe = "cpe:2.3:a:google:chrome"
    product = {"name": "Chrome", "nvd_cpe": cpe}
    product_id = api.post("/api/v1/products", json=product).json()["id"]
    api.post(
        "/api/v1/installations",
        json={"product_id": product_id, "label": "chrome", "version": "159.0"},
    )
    target(api)
    run(api)  # baseline

    def cve(cve_id: str, age_days: int, version: str = "-", **match: str) -> dict[str, Any]:
        criteria = f"{cpe}:{version}:*:*:*:*:*:*:*"
        node = {"cpeMatch": [{"vulnerable": True, "criteria": criteria, **match}]}
        return {
            "id": cve_id,
            "published": (datetime.now(UTC) - timedelta(days=age_days)).isoformat(),
            "descriptions": [{"lang": "en", "value": "x"}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                    }
                ]
            },
            "configurations": [{"nodes": [node]}],
        }

    apis.nvd_cpe[cpe] = [
        cve("CVE-2013-0001", 3000),
        cve("CVE-2013-0002", 3000, version="*"),
        cve("CVE-2013-0003", 3000),  # known exploited
        cve("CVE-2013-0004", 3000, version="*", versionEndExcluding="200.0"),  # has a range
        cve("CVE-2026-0005", 100),  # recent: NVD may still add the version
    ]
    apis.kev = [{"cveID": "CVE-2013-0003"}]
    apis.epss = {"CVE-2013-0001": 0.9}
    run(api)

    expected = {"CVE-2013-0003", "CVE-2013-0004", "CVE-2026-0005"}
    overview = api.get("/api/v1/overview").json()
    assert {i["advisory"]["key"] for i in overview} == expected
    assert len(sent) == len(expected)
    api.post("/api/v1/digest")
    assert len(sent) == len(expected)
    assert len(api.get("/api/v1/findings").json()) == 5  # all still listed


def test_findings_of_disabled_installations_do_not_count(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    stack(api)
    baseline_then(apis, api, ghsa("GHSA-0009-0009-0009", "< 5.2.17", "5.2.17", severity="critical"))
    django = api.get("/api/v1/installations?label=django").json()[0]["id"]
    assert len(api.get("/api/v1/overview").json()) == 1

    api.patch(f"/api/v1/installations/{django}", json={"enabled": False})
    target(api)
    run(api)
    assert sent == []
    assert api.get("/api/v1/overview").json() == []
    assert api.get("/api/v1/findings").json() == []
    assert len(api.get("/api/v1/findings?state=all").json()) == 1  # kept

    api.patch(f"/api/v1/installations/{django}", json={"enabled": True})
    assert len(api.get("/api/v1/overview").json()) == 1


def test_keyword_products_get_unclear_findings(
    api: TestClient, apis: FakeApis, sent: list[dict[str, str]]
) -> None:
    product = {"name": "Widget", "keywords": ["widget"]}
    product_id = api.post("/api/v1/products", json=product).json()["id"]
    api.post(
        "/api/v1/installations",
        json={"product_id": product_id, "label": "widget", "version": "1.0"},
    )
    target(api)
    run(api)  # baseline
    apis.nvd_keyword["widget"] = [
        {
            "id": "CVE-2026-0009",
            "published": datetime.now(UTC).isoformat(),
            "descriptions": [{"lang": "en", "value": "A flaw in Widget."}],
            "metrics": {
                "cvssMetricV31": [
                    {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                ]
            },
        }
    ]
    run(api)
    (finding,) = api.get("/api/v1/overview").json()
    assert (finding["advisory"]["key"], finding["affected"]) == ("CVE-2026-0009", "unclear")
    assert len(sent) == 1
