from fastapi.testclient import TestClient


def test_create_and_get_product(client: TestClient) -> None:
    response = client.post(
        "/api/v1/products",
        json={
            "name": "Django",
            "vendor": "Django Software Foundation",
            "kind": "library",
            "osv_package": "PyPI/django",
        },
    )
    assert response.status_code == 201
    product = response.json()
    assert product["keywords"] == []
    assert client.get(f"/api/v1/products/{product['id']}").json()["name"] == "Django"


def test_product_needs_a_source(client: TestClient) -> None:
    response = client.post("/api/v1/products", json={"name": "Nothing"})
    assert response.status_code == 422


def test_product_source_formats_are_validated(client: TestClient) -> None:
    for field, value in [
        ("github_repo", "not a repo"),
        ("nvd_cpe", "cpe:/a:old:format"),
        ("osv_package", "django"),
    ]:
        response = client.post("/api/v1/products", json={"name": "X", field: value})
        assert response.status_code == 422, field


def test_unknown_fields_are_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/products", json={"name": "X", "keywords": ["xx"], "colour": "red"}
    )
    assert response.status_code == 422


def test_duplicate_name_conflicts(client: TestClient) -> None:
    body = {"name": "App", "github_repo": "owner/app"}
    assert client.post("/api/v1/products", json=body).status_code == 201
    assert client.post("/api/v1/products", json=body).status_code == 409


def test_patch_cannot_remove_last_source(client: TestClient) -> None:
    product = client.post(
        "/api/v1/products", json={"name": "App", "github_repo": "owner/app"}
    ).json()
    response = client.patch(f"/api/v1/products/{product['id']}", json={"github_repo": None})
    assert response.status_code == 422
    assert client.get(f"/api/v1/products/{product['id']}").json()["github_repo"] == "owner/app"


def test_patch_cannot_null_name(client: TestClient) -> None:
    product = client.post(
        "/api/v1/products", json={"name": "App", "github_repo": "owner/app"}
    ).json()
    assert client.patch(f"/api/v1/products/{product['id']}", json={"name": None}).status_code == 422


def test_delete_product_with_installation_conflicts(client: TestClient) -> None:
    product = client.post(
        "/api/v1/products", json={"name": "App", "github_repo": "owner/app"}
    ).json()
    client.post("/api/v1/installations", json={"product_id": product["id"], "label": "app"})
    assert client.delete(f"/api/v1/products/{product['id']}").status_code == 409


def test_filter_by_name(client: TestClient) -> None:
    client.post("/api/v1/products", json={"name": "A", "keywords": ["aa"]})
    client.post("/api/v1/products", json={"name": "B", "keywords": ["bb"]})
    names = [p["name"] for p in client.get("/api/v1/products", params={"name": "B"}).json()]
    assert names == ["B"]
