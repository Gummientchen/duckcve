from collections.abc import Callable, Iterator
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from duckcve.auth import hash_token, new_token
from duckcve.config import AuthMode, Settings
from duckcve.db import make_engine, make_sessionmaker
from duckcve.main import create_app
from duckcve.models import ApiToken

PROXY_IP = "10.0.0.2"


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "auth_mode": AuthMode.NONE,
        "database_url": f"sqlite:///{tmp_path / 'test.db'}",
        "trusted_proxies": [ip_network("10.0.0.0/24")],
        "proxy_user_header": "X-authentik-username",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def make_client(tmp_path: Path) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def factory(client_ip: str = PROXY_IP, **overrides: Any) -> TestClient:
        settings = make_settings(tmp_path, **overrides)
        client = TestClient(create_app(settings), client=(client_ip, 50000))
        client.__enter__()  # runs the lifespan (migrations)
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    """API client in auth mode ``none``."""
    return make_client()


def add_token(client: TestClient, name: str = "test") -> str:
    token = new_token()
    factory = make_sessionmaker(make_engine(client.app.state.settings.database_url))  # type: ignore[attr-defined]
    with factory() as session:
        session.add(ApiToken(name=name, token_hash=hash_token(token), prefix=token[:9]))
        session.commit()
    return token
