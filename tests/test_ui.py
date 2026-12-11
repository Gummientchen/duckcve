import re
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

from duckcve import notify, sources
from duckcve.config import AuthMode
from tests.conftest import PROXY_IP
from tests.fakes import FakeApis, ghsa

HTML = {"Accept": "text/html"}
PAGES = [
    "/",
    "/findings",
    "/installations",
    "/products",
    "/notifications",
    "/settings",
    "/runs",
    "/about",
]


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "sleep", lambda _seconds: None)


@pytest.fixture
def ui(client: TestClient) -> TestClient:
    client.headers.update(HTML)
    return client


def csrf(client: TestClient, page: str = "/") -> str:
    response = client.get(page)
    match = re.search(r'name="csrf" value="([^"]+)"', response.text)
    assert match, "no CSRF field on " + page
    return match.group(1)


def post(client: TestClient, url: str, data: dict[str, Any], page: str = "/") -> Any:
    return client.post(url, data={"csrf": csrf(client, page), **data}, follow_redirects=False)


def add_product(ui: TestClient, name: str = "Django", repo: str = "django/django") -> int:
    response = post(ui, "/products", {"name": name, "github_repo": repo, "kind": "library"})
    assert response.status_code == 303, response.text
    return int(response.headers["location"].split("/")[2].split("?")[0])


def add_installation(ui: TestClient, **fields: Any) -> int:
    response = post(ui, "/installations", {"enabled": "on", **fields})
    assert response.status_code == 303, response.text
    return int(response.headers["location"].split("/")[2].split("?")[0])


@pytest.mark.parametrize("page", PAGES)
def test_empty_pages_render(ui: TestClient, page: str) -> None:
    response = ui.get(page)
    assert response.status_code == 200
    assert "<title>" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"


def test_empty_overview_explains_first_steps(ui: TestClient) -> None:
    assert "Nothing watched yet" in ui.get("/").text


def test_ui_requires_the_proxy_user(make_client: Callable[..., TestClient]) -> None:
    proxied = make_client(auth_mode=AuthMode.PROXY)
    assert proxied.get("/", headers=HTML).status_code == 401
    page = proxied.get("/", headers={**HTML, "X-authentik-username": "alice"})
    assert page.status_code == 200
    assert "alice" in page.text
    direct = make_client(client_ip="192.0.2.9", auth_mode=AuthMode.PROXY)
    assert direct.get("/", headers={**HTML, "X-authentik-username": "alice"}).status_code == 401


def test_forms_need_the_csrf_token(ui: TestClient) -> None:
    ui.get("/")  # sets the cookie
    no_token = ui.post("/products", data={"name": "X", "github_repo": "a/b"})
    assert no_token.status_code == 403
    wrong = ui.post("/products", data={"csrf": "nope", "name": "X", "github_repo": "a/b"})
    assert wrong.status_code == 403
    cross = ui.post(
        "/products",
        data={"csrf": csrf(ui), "name": "X", "github_repo": "a/b"},
        headers={"Origin": "https://evil.example"},
    )
    assert cross.status_code == 403
    assert ui.get("/api/v1/products").json() == []


def test_errors_are_html_for_browsers_and_json_for_the_api(ui: TestClient) -> None:
    page = ui.get("/products/999")
    assert page.status_code == 404
    assert "text/html" in page.headers["content-type"]
    api = ui.get("/api/v1/products/999", headers={"Accept": "application/json"})
    assert api.json() == {"detail": "product not found"}


def test_product_and_installation_flow(ui: TestClient) -> None:
    django = add_product(ui)
    paperless = add_product(ui, "paperless-ngx", "paperless-ngx/paperless-ngx")
    dj = add_installation(ui, product_id=django, label="django", version="5.2.4")
    app = add_installation(
        ui,
        product_id=paperless,
        label="paperless",
        version="2.0",
        uses=str(dj),
        tags="exposure:public, host:docker",
    )
    detail = ui.get(f"/installations/{dj}").text
    assert "paperless</a> 2.0" in detail  # impact chain
    listed = ui.get("/api/v1/installations").json()
    by_label = {i["label"]: i for i in listed}
    assert by_label["paperless"]["tags"] == ["exposure:public", "host:docker"]
    assert [u["id"] for u in by_label["paperless"]["uses"]] == [dj]

    quick = post(ui, f"/installations/{dj}/version", {"version": "5.2.8"}, "/installations")
    assert quick.status_code == 303
    assert ui.get(f"/api/v1/installations/{dj}").json()["version"] == "5.2.8"
    assert ui.get(f"/api/v1/installations/{dj}").json()["version_updated_by"] == ("user:anonymous")

    # editing without "enabled" unticks it; uses can be cleared
    edit = post(
        ui,
        f"/installations/{app}",
        {"product_id": paperless, "label": "paperless", "version": "2.1"},
        f"/installations/{app}",
    )
    assert edit.status_code == 303
    after = ui.get(f"/api/v1/installations/{app}").json()
    assert (after["enabled"], after["uses"], after["tags"]) == (False, [], [])


def test_invalid_input_is_shown_and_kept(ui: TestClient) -> None:
    response = post(ui, "/products", {"name": "Thing", "github_repo": "not a repo"})
    assert response.status_code == 422
    assert "owner/repo" in response.text
    assert 'value="Thing"' in response.text  # what was typed is kept
    no_source = post(ui, "/products", {"name": "Thing"})
    assert "at least one advisory source" in no_source.text


def test_cycle_is_rejected(ui: TestClient) -> None:
    product = add_product(ui)
    a = add_installation(ui, product_id=product, label="a")
    b = add_installation(ui, product_id=product, label="b", uses=str(a))
    response = post(
        ui,
        f"/installations/{a}",
        {"product_id": product, "label": "a", "uses": str(b)},
        f"/installations/{a}",
    )
    assert response.status_code == 422
    assert "cycle" in response.text


def test_product_delete_refused_while_installed(ui: TestClient) -> None:
    product = add_product(ui)
    add_installation(ui, product_id=product, label="x")
    response = post(ui, f"/products/{product}/delete", {})
    assert response.status_code == 303
    assert "error=" in response.headers["location"]
    assert len(ui.get("/api/v1/products").json()) == 1


def test_findings_overview_and_state(ui: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    apis = FakeApis()
    ui.app.state.http_client_factory = apis.client  # type: ignore[attr-defined]
    product = add_product(ui)
    add_installation(ui, product_id=product, label="django", version="5.2.4")
    apis.github["django/django"] = [
        ghsa("GHSA-0001-0001-0001", "< 5.2.8", "5.2.8", severity="critical", score=9.8)
    ]
    started = post(ui, "/runs", {})
    assert started.status_code == 303
    ui.app.state.last_run_thread.join(timeout=30)  # type: ignore[attr-defined]
    run_page = ui.get(started.headers["location"].split("?")[0])
    assert "Django: github" in run_page.text

    overview = ui.get("/").text
    assert "GHSA-0001-0001-0001" in overview
    assert "update django to <strong>5.2.8</strong>" in overview
    finding_id = ui.get("/api/v1/findings").json()[0]["id"]
    assert "GHSA-0001-0001-0001" in ui.get(f"/findings/{finding_id}").text

    back = "/findings?state=open&tag=x"
    response = post(ui, f"/findings/{finding_id}/state", {"state": "acknowledged", "back": back})
    assert response.headers["location"] == (
        "/findings?state=open&tag=x&ok=Finding+marked+acknowledged."
    )
    assert ui.get(f"/api/v1/findings/{finding_id}").json()["state"] == "acknowledged"
    evil = post(ui, f"/findings/{finding_id}/state", {"state": "new", "back": "//evil.example"})
    assert evil.headers["location"].startswith(f"/findings/{finding_id}?")


def test_acknowledging_keeps_the_order_of_findings(ui: TestClient) -> None:
    apis = FakeApis()
    ui.app.state.http_client_factory = apis.client  # type: ignore[attr-defined]
    product = add_product(ui)
    add_installation(ui, product_id=product, label="django", version="5.2.4")
    apis.github["django/django"] = [
        ghsa(f"GHSA-000{i}-0001-0001", "< 5.2.8", "5.2.8", severity="critical") for i in range(5)
    ]
    post(ui, "/runs", {})
    ui.app.state.last_run_thread.join(timeout=30)  # type: ignore[attr-defined]

    def order(page: str) -> list[str]:
        return re.findall(r'id="finding-(\d+)"', ui.get(page).text)

    before = {page: order(page) for page in ("/", "/findings")}
    assert len(before["/"]) == 5
    post(ui, f"/findings/{before['/'][3]}/state", {"state": "acknowledged", "back": "/"})
    assert {page: order(page) for page in before} == before


def test_notification_target_secret_stays_hidden(
    ui: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(notify, "deliver", lambda url, title, body: sent.append(title))
    secret = "abcdefghijklmnopqrstuvwxyz"
    response = post(
        ui,
        "/notifications",
        {
            "name": "discord",
            "apprise_url": f"discord://123456789/{secret}",
            "enabled": "on",
            "immediate": "on",
            "digest": "on",
            "min_severity": "high",
            "tags": "exposure:public",
        },
        "/notifications",
    )
    assert response.status_code == 303
    page = ui.get("/notifications").text
    assert "discord" in page
    assert secret not in page
    target = ui.get("/api/v1/notification-targets").json()[0]
    assert target["tags"] == ["exposure:public"]
    assert secret not in ui.get(f"/notifications/{target['id']}").text

    # saving with an empty URL keeps the stored one
    post(
        ui,
        f"/notifications/{target['id']}",
        {"name": "discord", "apprise_url": "", "enabled": "on", "min_severity": "critical"},
        f"/notifications/{target['id']}",
    )
    updated = ui.get("/api/v1/notification-targets").json()[0]
    assert updated["min_severity"] == "critical"
    assert updated["url"] == target["url"]
    assert (updated["immediate"], updated["digest"]) == (False, False)

    tested = post(ui, f"/notifications/{target['id']}/test", {})
    assert "ok=Test+message+sent" in tested.headers["location"]
    assert sent == ["duckCVE test message"]

    bad = post(ui, "/notifications", {"name": "x", "apprise_url": "nope://secret-value"})
    assert bad.status_code == 422
    assert "secret-value" not in bad.text


def test_settings_form(ui: TestClient) -> None:
    ok = post(
        ui,
        "/settings",
        {
            "fetch_cron": "30 4 * * *",
            "digest_cron": "0 8 * * 1-5",
            "timezone": "Europe/Zurich",
            "min_severity": "critical",
            "epss_threshold": "0.2",
            "public_tag": "internet",
        },
        "/settings",
    )
    assert ok.status_code == 303
    saved = ui.get("/api/v1/settings").json()
    assert (saved["fetch_cron"], saved["timezone"], saved["epss_threshold"]) == (
        "30 4 * * *",
        "Europe/Zurich",
        0.2,
    )
    bad = post(ui, "/settings", {"fetch_cron": "every day"}, "/settings")
    assert bad.status_code == 422
    assert "fetch_cron" in bad.text


def test_token_is_shown_once_and_works(make_client: Callable[..., TestClient]) -> None:
    ui = make_client(auth_mode=AuthMode.PROXY)
    ui.headers.update({**HTML, "X-authentik-username": "alice"})
    created = post(ui, "/tokens", {"name": "agent"}, "/settings")
    assert created.status_code == 200
    assert created.headers["cache-control"] == "no-store"
    token = re.search(r"<code>(dcve_[^<]+)</code>", created.text)
    assert token
    assert token.group(1) not in ui.get("/settings").text
    api = make_client(client_ip=PROXY_IP, auth_mode=AuthMode.PROXY)
    whoami = api.get("/api/v1/products", headers={"Authorization": f"Bearer {token.group(1)}"})
    assert whoami.status_code == 200
    duplicate = post(ui, "/tokens", {"name": "agent"}, "/settings")
    assert "exists" in duplicate.text

    token_id = re.search(r'action="/tokens/(\d+)/delete"', ui.get("/settings").text)
    assert token_id
    post(ui, f"/tokens/{token_id.group(1)}/delete", {}, "/settings")
    revoked = api.get("/api/v1/products", headers={"Authorization": f"Bearer {token.group(1)}"})
    assert revoked.status_code == 401


def test_settings_show_whether_source_keys_are_set(
    make_client: Callable[..., TestClient],
) -> None:
    without = make_client()
    page = without.get("/settings", headers=HTML).text
    assert "Strongly recommended" in page
    secret = "github_pat_example_value"
    with_keys = make_client(github_token=secret, nvd_api_key="nvd-example-value")
    page = with_keys.get("/settings", headers=HTML).text
    assert "5,000 requests per hour" in page
    assert secret not in page
    assert "nvd-example-value" not in page


def test_overview_points_to_the_token_after_a_rate_limit(ui: TestClient) -> None:
    from duckcve.models import Run, RunStatus

    add_product(ui)
    with ui.app.state.sessionmaker() as session:  # type: ignore[attr-defined]
        session.add(
            Run(
                trigger="test",
                status=RunStatus.PARTIAL,
                results=[{"step": "x", "ok": False, "error": "...: rate limit reached, resets"}],
            )
        )
        session.commit()
    assert "hit GitHub's rate limit" in ui.get("/").text


def test_pages_link_assets_by_path_not_by_absolute_url(ui: TestClient) -> None:
    # Behind a TLS-terminating proxy the app sees http://, so absolute URLs
    # would be blocked as mixed content.
    page = ui.get("/", headers=HTML).text
    assert 'href="/static/style.css?v=' in page
    assert 'src="/static/app.js?v=' in page
    assert "http://testserver" not in page
    assert ui.get("/static/style.css").status_code == 200


def test_notification_table_hides_apprise_options(ui: TestClient) -> None:
    data = {"name": "sink", "apprise_url": "json://localhost:9/", "min_severity": "high"}
    assert post(ui, "/notifications", data).status_code == 303
    page = ui.get("/notifications").text
    assert ">json://localhost:9/<" in page
    assert "method=POST" not in page  # Apprise's default options stay on the target's page
    assert 'class="actions"' in page
