"""Database models.

The central split is :class:`Product` (what a piece of software is, and where its advisories come
from) versus :class:`Installation` (one place where it runs, at one version). Installations link to
each other with "uses" edges: if the ``paperless`` installation uses the ``django`` installation,
then a Django CVE puts paperless at risk.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Dialect,
    Float,
    ForeignKey,
    Index,
    String,
    Table,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from duckcve.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes, also on SQLite (which stores them without a zone)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime given; use timezone-aware UTC datetimes")
        return value.astimezone(UTC)

    def process_result_value(self, value: Any, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if not isinstance(value, datetime):
            raise TypeError(f"expected a datetime from the database, got {type(value).__name__}")
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class ProductKind(StrEnum):
    APP = "app"
    LIBRARY = "library"
    DATABASE = "database"
    FIRMWARE = "firmware"
    OS = "os"
    OTHER = "other"


installation_uses = Table(
    "installation_uses",
    Base.metadata,
    Column("consumer_id", ForeignKey("installation.id", ondelete="CASCADE"), primary_key=True),
    Column("dependency_id", ForeignKey("installation.id", ondelete="CASCADE"), primary_key=True),
)
"""Edge ``consumer uses dependency``: the consumer is at risk when the dependency is."""

installation_tags = Table(
    "installation_tags",
    Base.metadata,
    Column("installation_id", ForeignKey("installation.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tag.id", ondelete="CASCADE"), primary_key=True),
)


class Product(Base):
    __tablename__ = "product"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    vendor: Mapped[str | None] = mapped_column(String(200))
    kind: Mapped[ProductKind] = mapped_column(String(20), default=ProductKind.APP)
    github_repo: Mapped[str | None] = mapped_column(String(200))
    nvd_cpe: Mapped[str | None] = mapped_column(String(300))
    osv_package: Mapped[str | None] = mapped_column(String(300))
    keywords: Mapped[list[str]] = mapped_column(JSON, default=list)
    homepage: Mapped[str | None] = mapped_column(String(500))
    notes: Mapped[str | None] = mapped_column(Text)
    last_fetched_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    """When advisories were last fetched for this product. ``None`` until the first fetch, whose
    findings are a baseline and are not notified."""
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    installations: Mapped[list[Installation]] = relationship(back_populates="product")


class Tag(Base):
    __tablename__ = "tag"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)


class Installation(Base):
    __tablename__ = "installation"

    id: Mapped[int] = mapped_column(primary_key=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("product.id", ondelete="RESTRICT"))
    label: Mapped[str] = mapped_column(String(200), unique=True)
    version: Mapped[str | None] = mapped_column(String(100))
    version_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    version_updated_by: Mapped[str | None] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(default=True)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    product: Mapped[Product] = relationship(back_populates="installations", lazy="joined")
    tags: Mapped[list[Tag]] = relationship(secondary=installation_tags, lazy="selectin")
    uses: Mapped[list[Installation]] = relationship(
        secondary=installation_uses,
        primaryjoin=lambda: Installation.id == installation_uses.c.consumer_id,
        secondaryjoin=lambda: Installation.id == installation_uses.c.dependency_id,
        back_populates="used_by",
        lazy="selectin",
    )
    used_by: Mapped[list[Installation]] = relationship(
        secondary=installation_uses,
        primaryjoin=lambda: Installation.id == installation_uses.c.dependency_id,
        secondaryjoin=lambda: Installation.id == installation_uses.c.consumer_id,
        back_populates="uses",
        lazy="selectin",
    )


class ApiToken(Base):
    __tablename__ = "api_token"
    __table_args__ = (UniqueConstraint("token_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    prefix: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(200))
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


# --- advisories and findings ------------------------------------------------------------------


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        return ["unknown", "low", "medium", "high", "critical"].index(self.value)


class Source(StrEnum):
    GITHUB = "github"
    NVD = "nvd"
    OSV = "osv"


class Advisory(Base):
    """One vulnerability, merged across sources by its aliases (CVE, GHSA, OSV ids)."""

    __tablename__ = "advisory"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(100), unique=True)
    """Preferred id: the CVE id when one is known, else the first source id."""
    title: Mapped[str | None] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(String(20), default=Severity.UNKNOWN)
    score: Mapped[float | None] = mapped_column(Float)
    published: Mapped[datetime | None] = mapped_column(UTCDateTime)
    modified: Mapped[datetime | None] = mapped_column(UTCDateTime)
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    aliases: Mapped[list[AdvisoryAlias]] = relationship(
        back_populates="advisory", cascade="all, delete-orphan", lazy="selectin"
    )
    records: Mapped[list[AdvisoryRecord]] = relationship(
        back_populates="advisory", cascade="all, delete-orphan", lazy="selectin"
    )


class AdvisoryAlias(Base):
    __tablename__ = "advisory_alias"

    alias: Mapped[str] = mapped_column(String(100), primary_key=True)
    advisory_id: Mapped[int] = mapped_column(ForeignKey("advisory.id", ondelete="CASCADE"))

    advisory: Mapped[Advisory] = relationship(back_populates="aliases")


class AdvisoryRecord(Base):
    """What one source says about one advisory for one product."""

    __tablename__ = "advisory_record"
    __table_args__ = (UniqueConstraint("source", "source_id", "product_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    advisory_id: Mapped[int] = mapped_column(
        ForeignKey("advisory.id", ondelete="CASCADE"), index=True
    )
    product_id: Mapped[int] = mapped_column(
        ForeignKey("product.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[Source] = mapped_column(String(20))
    source_id: Mapped[str] = mapped_column(String(100))
    title: Mapped[str | None] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(String(20), default=Severity.UNKNOWN)
    score: Mapped[float | None] = mapped_column(Float)
    url: Mapped[str | None] = mapped_column(String(500))
    affected: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    """:class:`duckcve.versions.AffectedSpec` as JSON."""
    published: Mapped[datetime | None] = mapped_column(UTCDateTime)
    modified: Mapped[datetime | None] = mapped_column(UTCDateTime)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    advisory: Mapped[Advisory] = relationship(back_populates="records")
    product: Mapped[Product] = relationship(lazy="joined")


class FindingState(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    NOT_AFFECTED = "not_affected"


class Finding(Base):
    """An advisory applied to one installation. Only stored once it was ``yes`` or ``unclear``."""

    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("installation_id", "advisory_id"),
        Index("ix_finding_state", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    installation_id: Mapped[int] = mapped_column(
        ForeignKey("installation.id", ondelete="CASCADE"), index=True
    )
    advisory_id: Mapped[int] = mapped_column(
        ForeignKey("advisory.id", ondelete="CASCADE"), index=True
    )
    affected: Mapped[str] = mapped_column(String(10))
    """``yes``, ``no`` or ``unclear`` (:class:`duckcve.versions.Verdict`)."""
    evaluated_version: Mapped[str | None] = mapped_column(String(100))
    fixed_versions: Mapped[list[str]] = mapped_column(JSON, default=list)
    state: Mapped[FindingState] = mapped_column(String(20), default=FindingState.NEW)
    state_changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    state_changed_by: Mapped[str | None] = mapped_column(String(200))
    baseline: Mapped[bool] = mapped_column(default=False)
    """Found during the product's first fetch: already known, not to be notified."""
    notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    """When an immediate alert went out (critical or known exploited)."""
    digested_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    """When the finding was included in a daily digest."""
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    installation: Mapped[Installation] = relationship(lazy="joined")
    advisory: Mapped[Advisory] = relationship(lazy="joined")


class KevEntry(Base):
    """CISA Known Exploited Vulnerabilities catalog entry."""

    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(500))
    date_added: Mapped[str | None] = mapped_column(String(10))
    known_ransomware: Mapped[bool] = mapped_column(default=False)


class RunStatus(StrEnum):
    RUNNING = "running"
    OK = "ok"
    PARTIAL = "partial"
    FAILED = "failed"


class Run(Base):
    __tablename__ = "run"

    id: Mapped[int] = mapped_column(primary_key=True)
    trigger: Mapped[str] = mapped_column(String(100))
    status: Mapped[RunStatus] = mapped_column(String(20), default=RunStatus.RUNNING)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    """One entry per step: ``{"step", "ok", "advisories", "error"}``."""


# --- notifications and settings ---------------------------------------------------------------


class NotificationTarget(Base):
    """Where alerts go: one Apprise URL (Discord, email, ntfy, ...) with filter rules."""

    __tablename__ = "notification_target"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    apprise_url: Mapped[str] = mapped_column(Text)
    """Secret: contains tokens or passwords. Never returned in full."""
    enabled: Mapped[bool] = mapped_column(default=True)
    min_severity: Mapped[Severity] = mapped_column(String(20), default=Severity.HIGH)
    """Lowest severity to send. Known-exploited findings are always sent."""
    only_affected: Mapped[bool] = mapped_column(default=False)
    """Skip ``unclear`` findings."""
    kev_only: Mapped[bool] = mapped_column(default=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    """Only findings whose impact chain carries one of these tags. Empty: all."""
    immediate: Mapped[bool] = mapped_column(default=True)
    """Receive immediate alerts."""
    digest: Mapped[bool] = mapped_column(default=True)
    """Receive the daily digest."""
    last_sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class SettingEntry(Base):
    """Settings editable at runtime (schedule, thresholds). See :mod:`duckcve.runtime_settings`."""

    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
