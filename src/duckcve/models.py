"""Database models.

The central split is :class:`Product` (what a piece of software is, and where its advisories come
from) versus :class:`Installation` (one place where it runs, at one version). Installations link to
each other with "uses" edges: if the ``paperless`` installation uses the ``django`` installation,
then a Django CVE puts paperless at risk.
"""

from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import JSON, Column, DateTime, ForeignKey, String, Table, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from duckcve.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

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
    version_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version_updated_by: Mapped[str | None] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(default=True)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(200))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
