from typing import Any

import pytest
from fastapi.testclient import TestClient


def _product(client: TestClient, name: str) -> int:
    response = client.post("/api/v1/products", json={"name": name, "keywords": [name.lower()]})
    assert response.status_code == 201
    product_id: int = response.json()["id"]
    return product_id


def _install(client: TestClient, product: str, label: str, **extra: Any) -> dict[str, Any]:
    response = client.post(
        "/api/v1/installations",
        json={"product_id": _product(client, product), "label": label, **extra},
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.fixture
def stack(client: TestClient) -> dict[str, dict[str, Any]]:
    """paperless and netbox both use one postgres; paperless also uses django."""
    pg = _install(client, "Postgres", "shared-db", version="18.1", tags=["host:server1"])
    dj = _install(client, "Django", "django-paperless", version="5.2.4")
    paperless = _install(
        client,
        "paperless-ngx",
        "paperless",
        version="3.5.1",
        uses=[pg["id"], dj["id"]],
        tags=["exposure:public", "Host:Server1"],
    )
    netbox = _install(client, "NetBox", "netbox", version="4.7.6", uses=[pg["id"]])
    return {"pg": pg, "dj": dj, "paperless": paperless, "netbox": netbox}


def test_links_show_both_directions(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    pg = client.get(f"/api/v1/installations/{stack['pg']['id']}").json()
    assert [r["label"] for r in pg["used_by"]] == ["netbox", "paperless"]
    paperless = stack["paperless"]
    assert [r["label"] for r in paperless["uses"]] == ["django-paperless", "shared-db"]


def test_tags_are_normalised(stack: dict[str, dict[str, Any]]) -> None:
    assert stack["paperless"]["tags"] == ["exposure:public", "host:server1"]


def test_impact_lists_every_top_level_installation(
    client: TestClient, stack: dict[str, dict[str, Any]]
) -> None:
    impact = client.get(f"/api/v1/installations/{stack['pg']['id']}/impact").json()
    assert [[r["label"] for r in p["path"]] for p in impact["paths"]] == [
        ["netbox", "shared-db"],
        ["paperless", "shared-db"],
    ]
    paperless_path = impact["paths"][1]
    assert paperless_path["tags"] == ["exposure:public", "host:server1"]


def test_impact_of_top_level_is_itself(
    client: TestClient, stack: dict[str, dict[str, Any]]
) -> None:
    impact = client.get(f"/api/v1/installations/{stack['netbox']['id']}/impact").json()
    assert [[r["label"] for r in p["path"]] for p in impact["paths"]] == [["netbox"]]


def test_cycles_are_rejected(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    response = client.patch(
        f"/api/v1/installations/{stack['pg']['id']}", json={"uses": [stack["paperless"]["id"]]}
    )
    assert response.status_code == 422
    assert "cycle" in response.json()["detail"]


def test_self_use_is_rejected(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    pg_id = stack["pg"]["id"]
    response = client.patch(f"/api/v1/installations/{pg_id}", json={"uses": [pg_id]})
    assert response.status_code == 422


def test_unknown_uses_id_is_rejected(client: TestClient) -> None:
    product_id = _product(client, "App")
    response = client.post(
        "/api/v1/installations", json={"product_id": product_id, "label": "a", "uses": [999]}
    )
    assert response.status_code == 422


def test_version_update_is_recorded(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    inst_id = stack["netbox"]["id"]
    before = client.get(f"/api/v1/installations/{inst_id}").json()
    after = client.patch(f"/api/v1/installations/{inst_id}", json={"version": "4.8.0"}).json()
    assert after["version"] == "4.8.0"
    assert after["version_updated_by"] == "api:anonymous"
    assert after["version_updated_at"] >= before["version_updated_at"]


def test_same_version_keeps_timestamp(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    inst_id = stack["netbox"]["id"]
    before = client.get(f"/api/v1/installations/{inst_id}").json()
    after = client.patch(f"/api/v1/installations/{inst_id}", json={"version": "4.7.6"}).json()
    assert after["version_updated_at"] == before["version_updated_at"]


def test_filter_by_tag(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    labels = [
        i["label"]
        for i in client.get("/api/v1/installations", params={"tag": "host:server1"}).json()
    ]
    assert labels == ["paperless", "shared-db"]


def test_tag_counts(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    assert client.get("/api/v1/tags").json() == [
        {"name": "exposure:public", "installations": 1},
        {"name": "host:server1", "installations": 2},
    ]


def test_delete_removes_links(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    assert client.delete(f"/api/v1/installations/{stack['pg']['id']}").status_code == 204
    paperless = client.get(f"/api/v1/installations/{stack['paperless']['id']}").json()
    assert [r["label"] for r in paperless["uses"]] == ["django-paperless"]


def test_duplicate_label_conflicts(client: TestClient, stack: dict[str, dict[str, Any]]) -> None:
    response = client.post(
        "/api/v1/installations",
        json={"product_id": stack["netbox"]["product_id"], "label": "netbox"},
    )
    assert response.status_code == 409
