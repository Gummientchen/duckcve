from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from duckcve.config import AuthMode
from tests.conftest import add_token


def test_auth_mode_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    from pydantic import ValidationError

    from duckcve.config import Settings

    monkeypatch.delenv("DUCKCVE_AUTH_MODE", raising=False)
    with pytest.raises(ValidationError):
        Settings()


def test_trusted_proxies_parsed_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from duckcve.config import Settings

    monkeypatch.setenv("DUCKCVE_AUTH_MODE", "proxy")
    monkeypatch.setenv("DUCKCVE_TRUSTED_PROXIES", "172.17.0.1, 10.0.0.0/8")
    settings = Settings()
    assert [str(n) for n in settings.trusted_proxies] == ["172.17.0.1/32", "10.0.0.0/8"]


def test_ui_proxy_mode_accepts_header_from_trusted_proxy(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(auth_mode=AuthMode.PROXY)
    response = client.get("/whoami", headers={"X-authentik-username": "alice"})
    assert response.status_code == 200
    assert response.json() == {"principal": "user:alice"}


def test_ui_proxy_mode_rejects_untrusted_source(make_client: Callable[..., TestClient]) -> None:
    client = make_client(client_ip="192.0.2.7", auth_mode=AuthMode.PROXY)
    response = client.get("/whoami", headers={"X-authentik-username": "alice"})
    assert response.status_code == 401


def test_ui_proxy_mode_rejects_missing_header(make_client: Callable[..., TestClient]) -> None:
    client = make_client(auth_mode=AuthMode.PROXY)
    assert client.get("/whoami").status_code == 401


def test_api_rejects_proxy_header(make_client: Callable[..., TestClient]) -> None:
    """The API route runs without forward auth, so the user header must not count there."""
    client = make_client(auth_mode=AuthMode.PROXY)
    response = client.get("/api/v1/products", headers={"X-authentik-username": "alice"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_api_accepts_valid_token(make_client: Callable[..., TestClient]) -> None:
    client = make_client(auth_mode=AuthMode.PROXY)
    token = add_token(client)
    response = client.get("/api/v1/products", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_api_rejects_wrong_token(make_client: Callable[..., TestClient]) -> None:
    client = make_client(auth_mode=AuthMode.PROXY)
    add_token(client)
    response = client.get("/api/v1/products", headers={"Authorization": "Bearer dcve_wrong"})
    assert response.status_code == 401


def test_version_change_records_token_name(make_client: Callable[..., TestClient]) -> None:
    client = make_client(auth_mode=AuthMode.PROXY)
    headers = {"Authorization": f"Bearer {add_token(client, 'updater')}"}
    product = client.post(
        "/api/v1/products", json={"name": "App", "github_repo": "o/app"}, headers=headers
    ).json()
    inst = client.post(
        "/api/v1/installations",
        json={"product_id": product["id"], "label": "app", "version": "1.0"},
        headers=headers,
    ).json()
    assert inst["version_updated_by"] == "api:updater"


def test_healthz_needs_no_auth(make_client: Callable[..., TestClient]) -> None:
    client = make_client(client_ip="192.0.2.7", auth_mode=AuthMode.PROXY)
    assert client.get("/healthz").status_code == 200
