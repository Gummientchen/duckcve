"""Settings that can be changed at runtime through the API (and later the web UI)."""

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.triggers.cron import CronTrigger
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.models import SettingEntry, Severity


class RuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    fetch_cron: str = Field(default="0 5 * * *", description="when to fetch advisories")
    digest_cron: str = Field(default="0 7 * * *", description="when to send the daily digest")
    timezone: str = Field(default="UTC", description="IANA time zone for both cron expressions")
    min_severity: Severity = Field(
        default=Severity.HIGH,
        description="lowest severity that counts as important (known-exploited always counts)",
    )
    epss_threshold: float = Field(
        default=0.1,
        ge=0,
        le=1,
        description="EPSS probability from which a finding counts as important at any severity",
    )
    public_tag: str = Field(
        default="exposure:public",
        description="tag that marks internet-facing installations; ranks their findings first",
    )

    @model_validator(mode="after")
    def _check(self) -> RuntimeSettings:
        try:
            zone = ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone '{self.timezone}'") from exc
        for name in ("fetch_cron", "digest_cron"):
            try:
                CronTrigger.from_crontab(getattr(self, name), timezone=zone)
            except ValueError as exc:
                raise ValueError(f"{name}: {exc}") from exc
        return self


def load(session: Session) -> RuntimeSettings:
    stored = {e.key: e.value for e in session.scalars(select(SettingEntry))}
    known = {k: v for k, v in stored.items() if k in RuntimeSettings.model_fields}
    try:
        return RuntimeSettings.model_validate(known)
    except ValidationError:
        # A stored value became invalid (e.g. a removed time zone): fall back to defaults
        # rather than refusing to start.
        return RuntimeSettings()


def save(session: Session, settings: RuntimeSettings) -> None:
    for key, value in settings.model_dump(mode="json").items():
        entry = session.get(SettingEntry, key)
        if entry is None:
            session.add(SettingEntry(key=key, value=str(value)))
        else:
            entry.value = str(value)
