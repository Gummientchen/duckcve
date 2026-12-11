"""Findings: advisories applied to installations."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from duckcve.auth import SessionDep, TokenPrincipal
from duckcve.importance import is_open
from duckcve.models import Finding, FindingState, Installation, Tag
from duckcve.schemas import FindingOut, FindingUpdate
from duckcve.services import finding_out, kev_lookup

router = APIRouter(prefix="/findings", tags=["findings"])

StateFilter = Literal["open", "all", "new", "acknowledged", "resolved", "not_affected"]


@router.get("")
def list_findings(
    session: SessionDep,
    state: StateFilter = "open",
    affected: Literal["yes", "unclear"] | None = None,
    installation_id: int | None = None,
    tag: str | None = None,
) -> list[FindingOut]:
    """``state=open`` (default) means new or acknowledged, on an enabled installation."""
    query = select(Finding).order_by(Finding.first_seen.desc(), Finding.id.desc())
    if state == "open":
        query = query.where(is_open())
    elif state != "all":
        query = query.where(Finding.state == state)
    if affected is not None:
        query = query.where(Finding.affected == affected)
    if installation_id is not None:
        query = query.where(Finding.installation_id == installation_id)
    if tag is not None:
        query = query.where(
            Finding.installation.has(Installation.tags.any(Tag.name == tag.strip().lower()))
        )
    findings = list(session.scalars(query).unique())
    kev = kev_lookup(session, [f.advisory for f in findings])
    return [finding_out(f, kev) for f in findings]


@router.get("/{finding_id}")
def get_finding(finding_id: int, session: SessionDep) -> FindingOut:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return finding_out(finding, kev_lookup(session, [finding.advisory]))


@router.patch("/{finding_id}")
def update_finding(
    finding_id: int, body: FindingUpdate, session: SessionDep, principal: TokenPrincipal
) -> FindingOut:
    """Acknowledge a finding, mark it not affected after checking, or set it back to new.

    ``resolved`` is set automatically when the installation's version passes the fix.
    """
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    if finding.state != body.state:
        finding.state = FindingState(body.state)
        finding.state_changed_by = principal.name
        finding.state_changed_at = datetime.now(UTC)
        session.commit()
    return finding_out(finding, kev_lookup(session, [finding.advisory]))
