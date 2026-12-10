"""Tags: free-form labels on installations."""

from fastapi import APIRouter
from sqlalchemy import func, select

from duckcve.auth import SessionDep
from duckcve.models import Tag, installation_tags
from duckcve.schemas import TagOut

router = APIRouter(prefix="/tags", tags=["tags"])


@router.get("")
def list_tags(session: SessionDep) -> list[TagOut]:
    """Tags that are in use, with the number of installations carrying them."""
    rows = session.execute(
        select(Tag.name, func.count(installation_tags.c.installation_id))
        .join(installation_tags, installation_tags.c.tag_id == Tag.id)
        .group_by(Tag.name)
        .order_by(Tag.name)
    )
    return [TagOut(name=name, installations=count) for name, count in rows]
