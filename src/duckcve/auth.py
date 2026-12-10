"""Authentication.

* The **web UI** has no login of its own. In ``proxy`` mode a forward-auth reverse proxy
  (authentik, Authelia, oauth2-proxy, ...) authenticates the user and passes the user name in a
  header. The header is only believed when the request comes from a trusted proxy address, and
  the proxy must overwrite any client-supplied value of that header.
* The **API** (``/api``) only accepts API tokens, never the proxy header: the API route is meant
  to be reachable without forward auth, so a client could set that header itself.
* In ``none`` mode nothing is checked. That is for local testing only.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.config import AuthMode, Settings
from duckcve.models import ApiToken

TOKEN_PREFIX = "dcve_"  # noqa: S105  # a public prefix, not a secret
_LAST_USED_RESOLUTION = timedelta(minutes=5)


@dataclass(frozen=True)
class Principal:
    name: str
    """``user:<name>`` for UI users, ``api:<token name>`` for API tokens."""


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    # Tokens are 256 bits of randomness, so a fast hash is enough (no password stretching).
    return hashlib.sha256(token.encode()).hexdigest()


def get_settings_dep(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_session(request: Request):  # type: ignore[no-untyped-def]  # generator dependency
    with request.app.state.sessionmaker() as session:
        yield session


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]
SessionDep = Annotated[Session, Depends(get_session)]

_bearer = HTTPBearer(auto_error=False, description="API token, created in the UI or with the CLI")


def _from_trusted_proxy(request: Request, settings: Settings) -> bool:
    if request.client is None:
        return False
    try:
        address = ip_address(request.client.host)
    except ValueError:
        return False
    return any(address in network for network in settings.trusted_proxies)


def require_user(request: Request, settings: SettingsDep) -> Principal:
    """Dependency for web UI routes."""
    if settings.auth_mode is AuthMode.NONE:
        return Principal("user:anonymous")
    user = request.headers.get(settings.proxy_user_header, "").strip()
    if not user or not _from_trusted_proxy(request, settings):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated by the proxy")
    return Principal(f"user:{user}")


def require_token(
    settings: SettingsDep,
    session: SessionDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    """Dependency for API routes."""
    if settings.auth_mode is AuthMode.NONE:
        return Principal("api:anonymous")
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "missing or invalid API token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or not credentials.credentials.startswith(TOKEN_PREFIX):
        raise unauthorized
    token = session.scalar(
        select(ApiToken).where(ApiToken.token_hash == hash_token(credentials.credentials))
    )
    if token is None:
        raise unauthorized
    now = datetime.now(UTC)
    last = token.last_used_at
    if last is not None and last.tzinfo is None:  # SQLite returns naive datetimes
        last = last.replace(tzinfo=UTC)
    if last is None or now - last > _LAST_USED_RESOLUTION:
        token.last_used_at = now
        session.commit()
    return Principal(f"api:{token.name}")


TokenPrincipal = Annotated[Principal, Depends(require_token)]
UserPrincipal = Annotated[Principal, Depends(require_user)]
