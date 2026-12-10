"""Storing fetched advisories: merging sources by alias and keeping the summary fields current."""

from collections.abc import Iterable

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from duckcve.models import (
    Advisory,
    AdvisoryAlias,
    AdvisoryRecord,
    Finding,
    Product,
    Severity,
    Source,
)
from duckcve.sources import FetchedAdvisory

_TEXT_PREFERENCE = (Source.GITHUB, Source.OSV, Source.NVD)


def preferred_key(aliases: Iterable[str]) -> str:
    aliases = sorted(aliases)
    cves = [a for a in aliases if a.startswith("CVE-")]
    ghsas = [a for a in aliases if a.startswith("GHSA-")]
    return (cves or ghsas or aliases)[0]


def store(session: Session, product: Product, fetched: FetchedAdvisory) -> Advisory:
    advisory = _advisory_for(session, fetched.aliases)
    record = session.scalar(
        select(AdvisoryRecord).where(
            AdvisoryRecord.source == fetched.source,
            AdvisoryRecord.source_id == fetched.source_id,
            AdvisoryRecord.product_id == product.id,
        )
    )
    if record is None:
        record = AdvisoryRecord(
            source=fetched.source, source_id=fetched.source_id, product_id=product.id
        )
        advisory.records.append(record)
    elif record.advisory_id != advisory.id:
        record.advisory = advisory
    record.title = fetched.title
    record.summary = fetched.summary
    record.severity = fetched.severity
    record.score = fetched.score
    record.url = fetched.url
    record.published = fetched.published
    record.modified = fetched.modified
    record.affected = fetched.affected.to_json()
    session.flush()
    refresh_summary(advisory)
    return advisory


def remove_stale(session: Session, product: Product, source: Source, keep: set[str]) -> int:
    """Delete records a source no longer reports for a product (withdrawn advisories)."""
    stale = select(AdvisoryRecord.id).where(
        AdvisoryRecord.product_id == product.id,
        AdvisoryRecord.source == source,
        AdvisoryRecord.source_id.not_in(keep) if keep else AdvisoryRecord.source_id.is_not(None),
    )
    ids = list(session.scalars(stale))
    if ids:
        session.execute(delete(AdvisoryRecord).where(AdvisoryRecord.id.in_(ids)))
        session.expire_all()
    return len(ids)


def _advisory_for(session: Session, aliases: set[str]) -> Advisory:
    rows = session.execute(
        select(AdvisoryAlias.alias, AdvisoryAlias.advisory_id).where(
            AdvisoryAlias.alias.in_(aliases)
        )
    ).all()
    ids = sorted({advisory_id for _, advisory_id in rows})
    if not ids:
        advisory = Advisory(key=preferred_key(aliases))
        session.add(advisory)
    else:
        advisory = session.get_one(Advisory, ids[0])
        for other_id in ids[1:]:
            _merge(session, advisory, session.get_one(Advisory, other_id))
    known = {a.alias for a in advisory.aliases}
    for alias in sorted(aliases - known):
        advisory.aliases.append(AdvisoryAlias(alias=alias))
    session.flush()
    return advisory


def _merge(session: Session, target: Advisory, other: Advisory) -> None:
    """Two advisories turned out to be the same vulnerability: move everything to ``target``."""
    for alias in list(other.aliases):
        alias.advisory = target
    for record in list(other.records):
        record.advisory = target
    taken = set(
        session.scalars(select(Finding.installation_id).where(Finding.advisory_id == target.id))
    )
    for finding in session.scalars(select(Finding).where(Finding.advisory_id == other.id)):
        if finding.installation_id in taken:
            session.delete(finding)
        else:
            finding.advisory_id = target.id
    session.flush()
    session.delete(other)
    session.flush()


def refresh_summary(advisory: Advisory) -> None:
    """Recompute the advisory's own fields from its source records."""
    records = advisory.records
    aliases = {a.alias for a in advisory.aliases}
    if aliases:
        advisory.key = preferred_key(aliases)
    if not records:
        return
    by_preference = sorted(records, key=lambda r: _TEXT_PREFERENCE.index(Source(r.source)))
    advisory.title = next((r.title for r in by_preference if r.title), None)
    advisory.summary = next((r.summary for r in by_preference if r.summary), None)
    advisory.severity = max(
        (Severity(r.severity) for r in records), key=lambda s: s.rank, default=Severity.UNKNOWN
    )
    scores = [r.score for r in records if r.score is not None]
    advisory.score = max(scores) if scores else None
    published = [r.published for r in records if r.published]
    modified = [r.modified for r in records if r.modified]
    advisory.published = min(published) if published else None
    advisory.modified = max(modified) if modified else None
