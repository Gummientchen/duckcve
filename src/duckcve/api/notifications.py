"""Notification targets: Apprise URLs with filter rules."""

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from duckcve import notify
from duckcve.auth import SessionDep
from duckcve.models import NotificationTarget
from duckcve.schemas import TargetCreate, TargetOut, TargetUpdate, TestResult

router = APIRouter(prefix="/notification-targets", tags=["notifications"])

_NOT_NULL = {
    "name",
    "apprise_url",
    "enabled",
    "min_severity",
    "only_affected",
    "kev_only",
    "immediate",
    "digest",
}


def _out(target: NotificationTarget) -> TargetOut:
    return TargetOut(
        id=target.id,
        name=target.name,
        url=notify.masked_url(target.apprise_url),
        enabled=target.enabled,
        min_severity=target.min_severity,
        only_affected=target.only_affected,
        kev_only=target.kev_only,
        tags=target.tags,
        immediate=target.immediate,
        digest=target.digest,
        last_sent_at=target.last_sent_at,
        last_error=target.last_error,
    )


def _get(session: SessionDep, target_id: int) -> NotificationTarget:
    target = session.get(NotificationTarget, target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "notification target not found")
    return target


def _check_url(url: str) -> None:
    if not notify.valid_url(url):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "not a valid Apprise URL; see https://github.com/caronc/apprise/wiki",
        )


def _commit(session: SessionDep) -> None:
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a target with this name exists") from exc


@router.get("")
def list_targets(session: SessionDep) -> list[TargetOut]:
    query = select(NotificationTarget).order_by(NotificationTarget.name)
    return [_out(t) for t in session.scalars(query)]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_target(body: TargetCreate, session: SessionDep) -> TargetOut:
    _check_url(body.apprise_url)
    target = NotificationTarget(**body.model_dump(exclude_none=True))
    session.add(target)
    _commit(session)
    return _out(target)


@router.get("/{target_id}")
def get_target(target_id: int, session: SessionDep) -> TargetOut:
    return _out(_get(session, target_id))


@router.patch("/{target_id}")
def update_target(target_id: int, body: TargetUpdate, session: SessionDep) -> TargetOut:
    target = _get(session, target_id)
    changes = body.model_dump(exclude_unset=True)
    for field in _NOT_NULL & changes.keys():
        if changes[field] is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"'{field}' cannot be null")
    if "apprise_url" in changes:
        _check_url(changes["apprise_url"])
    if "tags" in changes and changes["tags"] is None:
        changes["tags"] = []
    for field, value in changes.items():
        setattr(target, field, value)
    _commit(session)
    return _out(target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, session: SessionDep) -> Response:
    session.delete(_get(session, target_id))
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{target_id}/test")
def test_target(target_id: int, session: SessionDep) -> TestResult:
    """Send a test message to this target now."""
    target = _get(session, target_id)
    error = notify.send_test(target)
    session.commit()
    return TestResult(ok=error is None, error=error)
