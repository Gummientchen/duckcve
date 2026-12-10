"""Advisories: vulnerabilities as reported by the sources, merged by alias."""

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import or_, select

from duckcve.auth import SessionDep
from duckcve.models import Advisory, AdvisoryAlias, AdvisoryRecord
from duckcve.schemas import AdvisoryBrief, AdvisoryOut
from duckcve.services import advisory_brief, advisory_out, kev_lookup

router = APIRouter(prefix="/advisories", tags=["advisories"])


@router.get("")
def list_advisories(
    session: SessionDep, product_id: int | None = None, q: str | None = None, limit: int = 100
) -> list[AdvisoryBrief]:
    query = (
        select(Advisory).order_by(Advisory.published.desc().nulls_last()).limit(min(limit, 1000))
    )
    if product_id is not None:
        query = query.where(
            Advisory.id.in_(
                select(AdvisoryRecord.advisory_id).where(AdvisoryRecord.product_id == product_id)
            )
        )
    if q:
        pattern = f"%{q}%"
        query = query.where(
            or_(
                Advisory.title.ilike(pattern),
                Advisory.id.in_(
                    select(AdvisoryAlias.advisory_id).where(AdvisoryAlias.alias.ilike(pattern))
                ),
            )
        )
    advisories = list(session.scalars(query))
    kev = kev_lookup(session, advisories)
    return [advisory_brief(a, kev) for a in advisories]


@router.get("/{alias}")
def get_advisory(alias: str, session: SessionDep) -> AdvisoryOut:
    """Look up by any id: CVE, GHSA or OSV."""
    advisory_id = session.scalar(
        select(AdvisoryAlias.advisory_id).where(AdvisoryAlias.alias == alias)
    )
    advisory = session.get(Advisory, advisory_id) if advisory_id is not None else None
    if advisory is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "advisory not found")
    return advisory_out(advisory, kev_lookup(session, [advisory]))
