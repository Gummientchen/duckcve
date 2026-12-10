"""Settings, read from environment variables prefixed with ``DUCKCVE_``."""

from enum import StrEnum
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class AuthMode(StrEnum):
    """How the web UI is protected. There is deliberately no default."""

    PROXY = "proxy"
    """A forward-auth reverse proxy (authentik, Authelia, ...) authenticates users."""
    NONE = "none"
    """No UI authentication at all. Only for local testing."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DUCKCVE_", extra="ignore")

    auth_mode: AuthMode
    """Required. See :class:`AuthMode`."""

    proxy_user_header: str = "Remote-User"
    """Header in which the forward-auth proxy passes the authenticated user name."""

    trusted_proxies: Annotated[list[IPv4Network | IPv6Network], NoDecode] = Field(
        default_factory=list
    )
    """Comma-separated CIDRs of the reverse proxy. UI requests from anywhere else are rejected."""

    database_url: str = "sqlite:////data/duckcve.db"

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _split_cidrs(cls, value: object) -> object:
        if isinstance(value, str):
            return [
                ip_network(part.strip(), strict=False) for part in value.split(",") if part.strip()
            ]
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment
