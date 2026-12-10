"""Installations: where a product runs, at which version, and what it uses."""

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from duckcve.auth import SessionDep, TokenPrincipal
from duckcve.findings import evaluate_installation
from duckcve.models import Installation, Product, Tag
from duckcve.schemas import ImpactOut, InstallationCreate, InstallationOut, InstallationUpdate
from duckcve.services import (
    DomainError,
    get_or_create_tags,
    impact,
    installation_out,
    set_uses,
    set_version,
)

router = APIRouter(prefix="/installations", tags=["installations"])

_REQUIRED = {"product_id", "label", "enabled"}


def _get(session: SessionDep, installation_id: int) -> Installation:
    installation = session.get(Installation, installation_id)
    if installation is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "installation not found")
    return installation


def _check_product(session: SessionDep, product_id: int) -> None:
    if session.get(Product, product_id) is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown product_id")


def _commit(session: SessionDep) -> None:
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "an installation with this label exists"
        ) from exc


@router.get("")
def list_installations(
    session: SessionDep,
    tag: str | None = None,
    product_id: int | None = None,
    label: str | None = None,
) -> list[InstallationOut]:
    query = select(Installation).order_by(Installation.label)
    if tag is not None:
        query = query.where(Installation.tags.any(Tag.name == tag.strip().lower()))
    if product_id is not None:
        query = query.where(Installation.product_id == product_id)
    if label is not None:
        query = query.where(Installation.label == label)
    return [installation_out(i) for i in session.scalars(query)]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_installation(
    body: InstallationCreate, session: SessionDep, principal: TokenPrincipal
) -> InstallationOut:
    _check_product(session, body.product_id)
    installation = Installation(
        product_id=body.product_id, label=body.label, enabled=body.enabled, notes=body.notes
    )
    if body.version is not None:
        set_version(installation, body.version, principal.name)
    installation.tags = get_or_create_tags(session, body.tags)
    try:
        set_uses(session, installation, body.uses)
    except DomainError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    session.add(installation)
    _commit(session)
    # Advisories already known for the product are a baseline for a new installation.
    evaluate_installation(session, installation, baseline=True, actor=principal.name)
    session.commit()
    session.refresh(installation)
    return installation_out(installation)


@router.get("/{installation_id}")
def get_installation(installation_id: int, session: SessionDep) -> InstallationOut:
    return installation_out(_get(session, installation_id))


@router.patch("/{installation_id}")
def update_installation(
    installation_id: int,
    body: InstallationUpdate,
    session: SessionDep,
    principal: TokenPrincipal,
) -> InstallationOut:
    installation = _get(session, installation_id)
    before = (installation.version, installation.product_id, installation.enabled)
    changes = body.model_dump(exclude_unset=True)
    for field in _REQUIRED & changes.keys():
        if changes[field] is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"'{field}' cannot be null")
    if "product_id" in changes:
        _check_product(session, changes["product_id"])
    if "version" in changes:
        set_version(installation, changes.pop("version"), principal.name)
    if "tags" in changes:
        installation.tags = get_or_create_tags(session, changes.pop("tags") or [])
    if "uses" in changes:
        try:
            set_uses(session, installation, changes.pop("uses") or [])
        except DomainError as exc:
            session.rollback()
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    for field, value in changes.items():
        setattr(installation, field, value)
    _commit(session)
    if (installation.version, installation.product_id, installation.enabled) != before:
        # Setting a version for the first time is a baseline, like a new installation.
        evaluate_installation(
            session, installation, baseline=before[0] is None, actor=principal.name
        )
        session.commit()
    session.refresh(installation)
    return installation_out(installation)


@router.delete("/{installation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_installation(installation_id: int, session: SessionDep) -> Response:
    """Delete an installation. Its ``uses``/``used_by`` links go with it."""
    session.delete(_get(session, installation_id))
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{installation_id}/impact")
def get_impact(installation_id: int, session: SessionDep) -> ImpactOut:
    """Which top-level installations are put at risk by this one, and through which chain."""
    return impact(_get(session, installation_id))
