"""Settings, read from environment variables prefixed with ``DUCKCVE_``."""

from enum import StrEnum
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Annotated

from pydantic import Field, SecretStr, field_validator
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

    github_token: SecretStr | None = None
    """Optional. Raises GitHub's API limit from 60 to 5000 requests per hour. Needs no scopes."""

    nvd_api_key: SecretStr | None = None
    """Optional. Raises NVD's limit from 5 to 50 requests per 30 seconds."""

    @field_validator("github_token", "nvd_api_key", mode="before")
    @classmethod
    def _empty_means_unset(cls, value: object) -> object:
        """``DUCKCVE_NVD_API_KEY=`` (an empty placeholder in an env file) means "no key"."""
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    keyword_lookback_days: int = Field(default=365, ge=1, le=3650)
    """How far back keyword searches (products without a CPE) look on NVD."""

    http_timeout: float = Field(default=30.0, gt=0)

    base_url: str | None = None
    """Optional public URL of this instance (``https://duckcve.example.org``), used for links in
    notifications."""

    scheduler_enabled: bool = True
    """Run fetches and digests on their cron schedule. Off for one-off CLI use and tests."""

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
